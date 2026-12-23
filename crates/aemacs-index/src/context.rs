//! Workspace context, capability-scoped root handles, lazy thread-pool ownership,
//! environment isolation, and post-commit modification notifications.
//!
//! # Security & Confinement
//!
//! - Holds a private [`ConfinedWorkspace`] root capability (`cap-std`) and never
//!   exposes mutable directory handles to `.aemacs-index/` through user tool paths.
//! - Environment lookups honor optional in-process `env_overrides` configured on
//!   [`WorkspaceContextBuilder::with_env_overrides`], keeping tests `0`-`unsafe` under
//!   Rust 2024.
//!
//! # Complexity / Invariants
//!
//! - [`WorkspaceContext::open`] and [`WorkspaceContextBuilder::build`] are lazy:
//!   zero `rayon` thread-pool spawns and zero filesystem writes occur until needed.
//! - Crash-journal recovery runs at most once per context via double-checked locking.

use core::fmt;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::error::AxError;
use crate::fs::{ConfinedWorkspace, FileModifiedEvent, TxJournal};
use crate::semantic::SemanticBackend;
use crate::store::IndexStore;
use crate::types::LspTrustMode;

/// Post-commit callback invoked with the workspace-relative [`Path`] of a modified file.
///
/// # Firing Law
///
/// Callbacks are invoked **exclusively** after durable sibling `rename(2)` + parent `fsync`
/// (and after all steps in a `batch_tools` transaction commit). Callbacks are never invoked
/// when `dry_run == true`, when a guard fails, or when a transaction rolls back.
pub type OnFileModified = Arc<dyn Fn(&Path) + Send + Sync>;

/// Private adapter bridging [`OnFileModified`] (`Arc<dyn Fn(&Path) + Send + Sync>`)
/// to the low-level [`crate::fs::OnFileModified`] trait used by `AtomicWriter` and `TxJournal`.
pub(crate) struct OnFileModifiedBridge<'a>(&'a OnFileModified);

impl OnFileModifiedBridge<'_> {
    pub(crate) fn as_dyn(&self) -> &dyn crate::fs::OnFileModified {
        self
    }
}

impl crate::fs::OnFileModified for OnFileModifiedBridge<'_> {
    fn on_file_modified(&self, event: &FileModifiedEvent) {
        (self.0)(Path::new(event.path.as_str()));
    }
}

/// Builder for constructing a configured [`WorkspaceContext`].
pub struct WorkspaceContextBuilder {
    repo_root: PathBuf,
    on_file_modified: Option<OnFileModified>,
    host_semantic_backend: Option<Arc<dyn SemanticBackend>>,
    lsp_trust: LspTrustMode,
    sandboxed: bool,
    env_overrides: Option<BTreeMap<OsString, OsString>>,
    rayon_threads: Option<usize>,
}

impl fmt::Debug for WorkspaceContextBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceContextBuilder")
            .field("repo_root", &self.repo_root)
            .field(
                "on_file_modified",
                &self.on_file_modified.as_ref().map(|_| "<callback>"),
            )
            .field(
                "host_semantic_backend",
                &self
                    .host_semantic_backend
                    .as_ref()
                    .map(|backend| backend.backend_name()),
            )
            .field("lsp_trust", &self.lsp_trust)
            .field("sandboxed", &self.sandboxed)
            .field(
                "env_overrides_keys",
                &self
                    .env_overrides
                    .as_ref()
                    .map(|map| map.keys().collect::<Vec<_>>()),
            )
            .field("rayon_threads", &self.rayon_threads)
            .finish()
    }
}

impl WorkspaceContextBuilder {
    /// Creates a new [`WorkspaceContextBuilder`] targeting `repo_root`.
    #[must_use]
    pub fn new(repo_root: impl Into<PathBuf>) -> Self {
        Self {
            repo_root: repo_root.into(),
            on_file_modified: None,
            host_semantic_backend: None,
            lsp_trust: LspTrustMode::Untrusted,
            sandboxed: false,
            env_overrides: None,
            rayon_threads: None,
        }
    }

    /// Registers an [`OnFileModified`] post-commit notification callback.
    #[must_use]
    pub fn with_on_file_modified(mut self, callback: OnFileModified) -> Self {
        self.on_file_modified = Some(callback);
        self
    }

    /// Registers a host-provided [`SemanticBackend`] for zero-`IPC` upstream
    /// embedding (for example, an in-process `Æmacs` language-server bridge).
    #[must_use]
    pub fn with_semantic_backend(mut self, backend: Arc<dyn SemanticBackend>) -> Self {
        self.host_semantic_backend = Some(backend);
        self
    }

    /// Configures the `LSP` workspace trust policy (defaults to [`LspTrustMode::Untrusted`]).
    #[must_use]
    pub const fn with_lsp_trust(mut self, lsp_trust: LspTrustMode) -> Self {
        self.lsp_trust = lsp_trust;
        self
    }

    /// Marks whether the engine is running inside a restricted sandbox environment.
    #[must_use]
    pub const fn with_sandboxed(mut self, sandboxed: bool) -> Self {
        self.sandboxed = sandboxed;
        self
    }

    /// Configures an explicit in-process environment variable table used instead of
    /// `std::env::vars_os()`, enabling `0`-`unsafe` quarantine testing under Rust 2024.
    #[must_use]
    pub fn with_env_overrides(mut self, env_overrides: BTreeMap<OsString, OsString>) -> Self {
        self.env_overrides = Some(env_overrides);
        self
    }

    /// Optionally overrides the worker thread count used when the lazy `rayon` pool initializes.
    #[must_use]
    pub const fn with_rayon_threads(mut self, num_threads: usize) -> Self {
        self.rayon_threads = Some(num_threads);
        self
    }

    /// Opens the capability-confined workspace root and constructs a [`WorkspaceContext`].
    ///
    /// Performs zero thread-pool spawns and zero filesystem writes.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::TargetNotFound`] (`exit 6`) if `repo_root` does not exist,
    /// [`AxError::ConfinementViolation`] (`exit 3`) if `repo_root` cannot be confined,
    /// or [`AxError::InternalIoOrIndexError`] (`exit 1`) on OS I/O failures.
    pub fn build(self) -> Result<WorkspaceContext, AxError> {
        let confined_ws = ConfinedWorkspace::open(&self.repo_root)?;
        let index_store = IndexStore::new(confined_ws.clone());

        Ok(WorkspaceContext {
            repo_root: self.repo_root,
            confined_ws,
            index_store,
            rayon_pool: OnceLock::new(),
            rayon_init_lock: Mutex::new(()),
            rayon_threads: self.rayon_threads,
            on_file_modified: self.on_file_modified,
            host_semantic_backend: self.host_semantic_backend,
            lsp_trust: self.lsp_trust,
            sandboxed: self.sandboxed,
            env_overrides: self.env_overrides,
            journal_recovered: AtomicBool::new(false),
            recovery_lock: Mutex::new(()),
        })
    }
}

/// Shared execution context owning the capability-confined workspace handle,
/// content-addressed index store, lazy `rayon` pool, trust policy, and hooks.
///
/// # Security & Confinement
///
/// - All workspace mutations and reads execute relative to the confined root directory
///   handle opened in [`WorkspaceContextBuilder::build`].
/// - [`OnFileModified`] callbacks fire strictly after durable sibling `rename(2)` and
///   parent `fsync`, never on `dry_run` or rolled-back transactions.
///
/// # Complexity / Invariants
///
/// - Thread-safe (`Send + Sync`) and shareable across concurrent tool calls without
///   spawning worker threads until [`Self::rayon_pool`] is first requested.
pub struct WorkspaceContext {
    repo_root: PathBuf,
    confined_ws: ConfinedWorkspace,
    index_store: IndexStore,
    rayon_pool: OnceLock<Arc<rayon::ThreadPool>>,
    rayon_init_lock: Mutex<()>,
    rayon_threads: Option<usize>,
    on_file_modified: Option<OnFileModified>,
    host_semantic_backend: Option<Arc<dyn SemanticBackend>>,
    lsp_trust: LspTrustMode,
    sandboxed: bool,
    env_overrides: Option<BTreeMap<OsString, OsString>>,
    journal_recovered: AtomicBool,
    recovery_lock: Mutex<()>,
}

impl fmt::Debug for WorkspaceContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceContext")
            .field("repo_root", &self.repo_root)
            .field("confined_ws", &self.confined_ws)
            .field("index_store", &self.index_store)
            .field("rayon_pool_initialized", &self.rayon_pool.get().is_some())
            .field(
                "on_file_modified",
                &self.on_file_modified.as_ref().map(|_| "<callback>"),
            )
            .field(
                "host_semantic_backend",
                &self
                    .host_semantic_backend
                    .as_ref()
                    .map(|backend| backend.backend_name()),
            )
            .field("lsp_trust", &self.lsp_trust)
            .field("sandboxed", &self.sandboxed)
            .field("env_overrides_configured", &self.env_overrides.is_some())
            .field(
                "journal_recovered",
                &self.journal_recovered.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl WorkspaceContext {
    /// Opens a [`WorkspaceContext`] for `repo_root` using default settings.
    ///
    /// Performs zero thread-pool spawns and zero filesystem writes.
    ///
    /// # Errors
    ///
    /// Propagates confinement or I/O errors from [`WorkspaceContextBuilder::build`].
    pub fn open(repo_root: impl AsRef<Path>) -> Result<Self, AxError> {
        Self::builder(repo_root.as_ref().to_path_buf()).build()
    }

    /// Creates a [`WorkspaceContextBuilder`] targeting `repo_root`.
    #[must_use]
    pub fn builder(repo_root: impl Into<PathBuf>) -> WorkspaceContextBuilder {
        WorkspaceContextBuilder::new(repo_root)
    }

    /// Returns the original repository root path passed when opening this context.
    #[must_use]
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    /// Returns the capability-confined workspace handle.
    #[must_use]
    pub const fn workspace(&self) -> &ConfinedWorkspace {
        &self.confined_ws
    }

    /// Returns the lazily initialized content-addressed [`IndexStore`].
    #[must_use]
    pub const fn index_store(&self) -> &IndexStore {
        &self.index_store
    }

    /// Returns the configured `LSP` trust policy.
    #[must_use]
    pub const fn lsp_trust(&self) -> LspTrustMode {
        self.lsp_trust
    }

    /// Returns `true` when sandbox mode is enabled on this context.
    #[must_use]
    pub const fn is_sandboxed(&self) -> bool {
        self.sandboxed
    }

    /// Returns the host-provided [`SemanticBackend`], if registered via
    /// [`WorkspaceContextBuilder::with_semantic_backend`].
    #[must_use]
    pub const fn host_semantic_backend(&self) -> Option<&Arc<dyn SemanticBackend>> {
        self.host_semantic_backend.as_ref()
    }

    /// Returns `true` if the lazy `rayon` thread pool has already been initialized.
    #[must_use]
    pub fn is_rayon_pool_initialized(&self) -> bool {
        self.rayon_pool.get().is_some()
    }

    /// Returns the lazily initialized `rayon` thread pool, spawning worker threads
    /// only on the first call.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if `rayon` fails to
    /// construct the worker thread pool.
    pub fn rayon_pool(&self) -> Result<&Arc<rayon::ThreadPool>, AxError> {
        if let Some(pool) = self.rayon_pool.get() {
            return Ok(pool);
        }

        let _guard = self
            .rayon_init_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(pool) = self.rayon_pool.get() {
            return Ok(pool);
        }

        let mut builder = rayon::ThreadPoolBuilder::new().thread_name(|idx| format!("ax-w-{idx}"));
        if let Some(threads) = self.rayon_threads {
            builder = builder.num_threads(threads);
        }

        let built = builder
            .build()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to initialize lazy rayon thread pool: {err}"),
            })?;

        let _ = self.rayon_pool.set(Arc::new(built));
        self.rayon_pool
            .get()
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: "lazy rayon thread pool cell unexpectedly empty after initialization"
                    .to_owned(),
            })
    }

    /// Returns the effective process environment map (`env_overrides` when configured,
    /// otherwise a snapshot of `std::env::vars_os()`).
    #[must_use]
    pub fn effective_env(&self) -> BTreeMap<OsString, OsString> {
        self.env_overrides
            .as_ref()
            .map_or_else(|| std::env::vars_os().collect(), Clone::clone)
    }

    /// Looks up an environment variable from `env_overrides` when configured, falling back
    /// to `std::env::var_os(key)` otherwise.
    #[must_use]
    pub fn effective_env_var(&self, key: impl AsRef<OsStr>) -> Option<OsString> {
        self.env_overrides.as_ref().map_or_else(
            || std::env::var_os(key.as_ref()),
            |overrides| overrides.get(key.as_ref()).cloned(),
        )
    }

    /// Opens the transactional journal under `.aemacs-index/tx/` and idempotently recovers
    /// any pending `AXJ1` crash journals on the first mutating operation.
    ///
    /// # Errors
    ///
    /// Propagates confinement (`exit 3`), precondition (`exit 4`), or journal I/O (`exit 1`)
    /// errors from [`IndexStore::ensure_initialized`], [`TxJournal::open`], or
    /// [`TxJournal::recover_pending`].
    pub fn open_for_mutation(&self) -> Result<TxJournal, AxError> {
        self.index_store.ensure_initialized()?;
        let journal = TxJournal::open(&self.confined_ws)?;
        self.recover_pending_once(&journal)?;
        Ok(journal)
    }

    /// Ensures any pre-existing crash-abandoned `AXJ1` journals in `.aemacs-index/tx/`
    /// have been idempotently recovered prior to performing a single-file mutation.
    ///
    /// Unlike [`Self::open_for_mutation`], this avoids creating `.aemacs-index/` when no
    /// index directory exists yet on disk.
    ///
    /// # Errors
    ///
    /// Propagates confinement (`exit 3`) or journal recovery (`exit 1`) errors.
    pub fn ensure_mutation_ready(&self) -> Result<(), AxError> {
        if self.journal_recovered.load(Ordering::Acquire) {
            return Ok(());
        }

        if self.index_store.try_existing_index_dir()?.is_some() {
            let journal = TxJournal::open(&self.confined_ws)?;
            return self.recover_pending_once(&journal);
        }

        let _guard = self
            .recovery_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if self.journal_recovered.load(Ordering::Acquire) {
            return Ok(());
        }

        if self.index_store.try_existing_index_dir()?.is_some() {
            let journal = TxJournal::open(&self.confined_ws)?;
            let _report = journal.recover_pending(&self.confined_ws)?;
        }

        self.journal_recovered.store(true, Ordering::Release);
        Ok(())
    }

    /// Returns a low-level [`crate::fs::OnFileModified`] bridge if a post-commit hook
    /// is registered on this context.
    pub(crate) fn on_file_modified_bridge(&self) -> Option<OnFileModifiedBridge<'_>> {
        self.on_file_modified.as_ref().map(OnFileModifiedBridge)
    }

    fn recover_pending_once(&self, journal: &TxJournal) -> Result<(), AxError> {
        if self.journal_recovered.load(Ordering::Acquire) {
            return Ok(());
        }

        let _guard = self
            .recovery_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if self.journal_recovered.load(Ordering::Acquire) {
            return Ok(());
        }

        let _report = journal.recover_pending(&self.confined_ws)?;
        self.journal_recovered.store(true, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use super::WorkspaceContext;
    use crate::fs::{TxJournal, VirtualOverlay};
    use crate::types::{LspTrustMode, RelPath};

    #[test]
    fn lazy_rayon_pool_and_env_overrides_and_debug_work() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let mut overrides = BTreeMap::new();
        overrides.insert(OsString::from("AX_TEST_KEY"), OsString::from("iron-core"));

        let events: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);

        let ctx = WorkspaceContext::builder(tmp.path())
            .with_lsp_trust(LspTrustMode::Trusted)
            .with_sandboxed(true)
            .with_env_overrides(overrides)
            .with_rayon_threads(2)
            .with_on_file_modified(Arc::new(move |rel| {
                if let Ok(mut guard) = events_clone.lock() {
                    guard.push(rel.to_path_buf());
                }
            }))
            .build()?;

        assert_eq!(ctx.lsp_trust(), LspTrustMode::Trusted);
        assert!(ctx.is_sandboxed());
        assert!(!ctx.is_rayon_pool_initialized());
        assert_eq!(
            ctx.effective_env_var("AX_TEST_KEY"),
            Some(OsString::from("iron-core"))
        );
        assert_eq!(ctx.effective_env_var("AX_NONEXISTENT_KEY_XYZ"), None);
        assert_eq!(ctx.effective_env().len(), 1);

        let debug_str = format!("{ctx:?}");
        assert!(debug_str.contains("WorkspaceContext"));
        assert!(debug_str.contains("<callback>"));

        let pool = ctx.rayon_pool()?;
        assert_eq!(pool.current_num_threads(), 2);
        assert!(ctx.is_rayon_pool_initialized());
        Ok(())
    }

    #[test]
    fn open_for_mutation_recovers_pending_crash_journal_idempotently()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("src").join("state.rs");
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(&target, "pub const V: u32 = 1;\n")?;

        let ctx = WorkspaceContext::open(tmp.path())?;
        let rel = RelPath::parse("src/state.rs")?;

        // Simulate a crashed mid-commit transaction leaving a PREPARED journal on disk.
        let mut overlay = VirtualOverlay::new();
        overlay.stage_write(
            ctx.workspace(),
            &rel,
            "pub const V: u32 = 2;\n".to_owned(),
            None,
            None,
        )?;
        let raw_journal = TxJournal::open(ctx.workspace())?;
        let _prepared = raw_journal.prepare(&overlay)?;
        std::fs::write(&target, "pub const V: u32 = 2;\n")?;

        // First mutating call recovers the pending journal and restores V = 1.
        let _journal = ctx.open_for_mutation()?;
        assert_eq!(std::fs::read_to_string(&target)?, "pub const V: u32 = 1;\n");

        // Second call is an idempotent no-op.
        let _journal_again = ctx.open_for_mutation()?;
        assert_eq!(std::fs::read_to_string(&target)?, "pub const V: u32 = 1;\n");
        Ok(())
    }
}
