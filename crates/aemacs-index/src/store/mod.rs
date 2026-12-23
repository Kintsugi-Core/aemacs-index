//! Content-addressed incremental index store (`BLAKE3`, `LZ4`, `postcard`) and
//! private capability-confined `<repo>/.aemacs-index/` layout management.

pub mod axb;
pub mod axs;

use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use cap_tempfile::TempFile;

use crate::error::AxError;
use crate::fs::ConfinedWorkspace;

pub use axb::{
    AXB_FORMAT_EPOCH, AXB_HEADER_BYTES, AXB_KEY_DOMAIN_SEPARATOR, AXB_MAGIC,
    AXB_MAX_UNCOMPRESSED_BYTES, AxbCache, AxbKey, AxbPayload, AxbProbe, HydrationBatchOutput,
    HydrationStats, compute_axb_key, compute_axb_key_with_epoch, decode_axb_frame,
    encode_axb_frame,
};
pub use axs::{
    AXS_FORMAT_EPOCH, AXS_HEADER_BYTES, AXS_MAGIC, AXS_SNAPSHOT_RETENTION_GENERATIONS,
    AXS_TRAILER_BYTES, AxsHeader, AxsSnapshot, AxsStore, SnapshotPublishReport,
    SnapshotSymbolRecord, build_snapshot_from_payloads, decode_axs_snapshot, encode_axs_snapshot,
    parse_axs_header,
};

/// Protected workspace-relative directory storing internal `aemacs-index` state.
pub const INDEX_DIR_NAME: &str = ".aemacs-index";

/// Cache directory tag filename following the standard Cache Directory Tagging Specification.
pub const CACHEDIR_TAG_FILENAME: &str = "CACHEDIR.TAG";

/// Required 43-byte standard `CACHEDIR.TAG` signature line.
pub const CACHEDIR_TAG_SIGNATURE: &str = "Signature: 8a477f597d28d172789f06886806bc55";

/// Exact verbatim bytes written atomically to `<repo>/.aemacs-index/CACHEDIR.TAG`.
pub const CACHEDIR_TAG_CONTENT: &str =
    "Signature: 8a477f597d28d172789f06886806bc55\n# Created by aemacs-index (ax)\n";

/// Subdirectory inside `.aemacs-index/` storing content-addressed `.axb` shards (`blobs/<h0..2>/`).
pub const BLOBS_SUBDIR: &str = "blobs";

/// Subdirectory inside `.aemacs-index/` reserved for graph/index snapshots.
pub const SNAPSHOTS_SUBDIR: &str = "snapshots";

/// Atomic pointer file inside `.aemacs-index/` naming the active `gen_*.axs` snapshot.
pub const HEAD_FILENAME: &str = "HEAD";

/// Subdirectory inside `.aemacs-index/` storing atomic transaction journals (`AXJ1`).
pub const TX_SUBDIR: &str = "tx";

/// Private capability-confined store managing `<repo>/.aemacs-index/`.
///
/// The `.aemacs-index/` directory handle is held privately inside [`IndexStore`] and is
/// never reachable through user-facing [`crate::fs::AtomicWriter`] paths. Construction is
/// strictly lazy: no directories or files are created on disk until the first write
/// (cache persistence, snapshot commit, or transaction journal creation).
#[derive(Debug)]
pub struct IndexStore {
    workspace: ConfinedWorkspace,
    index_dir: OnceLock<Dir>,
    write_initialized: AtomicBool,
    init_lock: Mutex<()>,
}

impl IndexStore {
    /// Creates a lazily initialized [`IndexStore`] bound to an existing [`ConfinedWorkspace`].
    ///
    /// Performs zero filesystem writes until [`Self::ensure_initialized`] or a write operation
    /// is invoked.
    #[must_use]
    pub const fn new(workspace: ConfinedWorkspace) -> Self {
        Self {
            workspace,
            index_dir: OnceLock::new(),
            write_initialized: AtomicBool::new(false),
            init_lock: Mutex::new(()),
        }
    }

    /// Opens a workspace root directory once and creates a lazily initialized [`IndexStore`].
    ///
    /// Performs zero filesystem writes until the first cache, snapshot, or journal write.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::TargetNotFound`] (`exit 6`) if `repo_root` does not exist.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if opening `repo_root` fails.
    pub fn open(repo_root: impl AsRef<Path>) -> Result<Self, AxError> {
        let workspace = ConfinedWorkspace::open(repo_root)?;
        Ok(Self::new(workspace))
    }

    /// Returns a shared reference to the confined workspace backing this store.
    #[must_use]
    pub const fn workspace(&self) -> &ConfinedWorkspace {
        &self.workspace
    }

    /// Returns `true` if this handle has completed write initialization of `.aemacs-index/`.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.write_initialized.load(Ordering::Acquire)
    }

    /// Returns a lightweight [`AxbCache`] view backed by this [`IndexStore`].
    #[must_use]
    pub const fn axb_cache(&self) -> AxbCache<'_> {
        AxbCache::new(self)
    }

    /// Returns a lightweight lock-free [`AxsStore`] view backed by this [`IndexStore`].
    #[must_use]
    pub const fn axs_store(&self) -> AxsStore<'_> {
        AxsStore::new(self)
    }

    /// Ensures `<repo>/.aemacs-index/`, `CACHEDIR.TAG`, `blobs/`, `snapshots/`, and `tx/`
    /// exist on disk without following symlinks.
    ///
    /// `CACHEDIR.TAG` is written atomically via a sibling temporary file and `rename(2)`
    /// before any blob, snapshot, or journal is persisted.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if `.aemacs-index`, `CACHEDIR.TAG`,
    ///   or any store subdirectory is a symbolic link.
    /// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) if `.aemacs-index` or a
    ///   required subdirectory exists as a non-directory entry (or `CACHEDIR.TAG` is a directory).
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on OS I/O errors.
    pub fn ensure_initialized(&self) -> Result<(), AxError> {
        let _dir = self.ensure_index_dir()?;
        Ok(())
    }

    /// Opens `<repo>/.aemacs-index/` read-only if it already exists, without creating any
    /// directories or files on disk.
    pub(crate) fn try_existing_index_dir(&self) -> Result<Option<&Dir>, AxError> {
        if let Some(dir) = self.index_dir.get() {
            return Ok(Some(dir));
        }

        let root = self.workspace.root_dir();
        match root.symlink_metadata(INDEX_DIR_NAME) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_violation(INDEX_DIR_NAME, INDEX_DIR_NAME));
                }
                if !meta.file_type().is_dir() {
                    return Err(AxError::PreconditionOrGuardFailed {
                        message: format!(
                            "cannot open '{INDEX_DIR_NAME}': existing non-directory entry"
                        ),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to inspect '{INDEX_DIR_NAME}': {err}"),
                });
            }
        }

        let dir_ref = {
            let _guard = self
                .init_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(dir) = self.index_dir.get() {
                Some(dir)
            } else {
                try_open_subdir_nofollow(root, INDEX_DIR_NAME, INDEX_DIR_NAME)?.and_then(|opened| {
                    let _ = self.index_dir.set(opened);
                    self.index_dir.get()
                })
            }
        };

        Ok(dir_ref)
    }

    /// Lazily initializes `<repo>/.aemacs-index/`, atomic `CACHEDIR.TAG`, `blobs/`,
    /// `snapshots/`, and `tx/`, returning the private `&Dir` capability handle.
    pub(crate) fn ensure_index_dir(&self) -> Result<&Dir, AxError> {
        if self.write_initialized.load(Ordering::Acquire)
            && let Some(dir) = self.index_dir.get()
        {
            return Ok(dir);
        }

        let dir_ref = {
            let _guard = self
                .init_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            if self.write_initialized.load(Ordering::Acquire)
                && let Some(dir) = self.index_dir.get()
            {
                return Ok(dir);
            }

            let root = self.workspace.root_dir();
            if self.index_dir.get().is_none() {
                let opened = ensure_subdir_nofollow(root, INDEX_DIR_NAME, INDEX_DIR_NAME)?;
                let _ = self.index_dir.set(opened);
            }

            let dir = self
                .index_dir
                .get()
                .ok_or_else(|| AxError::InternalIoOrIndexError {
                    message: "failed to acquire initialized .aemacs-index handle".to_owned(),
                })?;

            ensure_cachedir_tag(dir)?;
            let _blobs = ensure_subdir_nofollow(dir, BLOBS_SUBDIR, ".aemacs-index/blobs")?;
            let _snapshots =
                ensure_subdir_nofollow(dir, SNAPSHOTS_SUBDIR, ".aemacs-index/snapshots")?;
            let _tx = ensure_subdir_nofollow(dir, TX_SUBDIR, ".aemacs-index/tx")?;

            self.write_initialized.store(true, Ordering::Release);
            dir
        };

        Ok(dir_ref)
    }

    /// Probes `.aemacs-index/blobs/` read-only without creating `.aemacs-index/` on disk.
    pub(crate) fn try_open_blobs_dir(&self) -> Result<Option<Dir>, AxError> {
        let Some(index_dir) = self.try_existing_index_dir()? else {
            return Ok(None);
        };
        try_open_subdir_nofollow(index_dir, BLOBS_SUBDIR, ".aemacs-index/blobs")
    }

    /// Ensures the store is initialized and opens `.aemacs-index/blobs/`.
    pub(crate) fn open_blobs_dir(&self) -> Result<Dir, AxError> {
        let index_dir = self.ensure_index_dir()?;
        ensure_subdir_nofollow(index_dir, BLOBS_SUBDIR, ".aemacs-index/blobs")
    }

    /// Probes `.aemacs-index/snapshots/` read-only without creating `.aemacs-index/` on disk.
    pub(crate) fn try_open_snapshots_dir(&self) -> Result<Option<Dir>, AxError> {
        let Some(index_dir) = self.try_existing_index_dir()? else {
            return Ok(None);
        };
        try_open_subdir_nofollow(index_dir, SNAPSHOTS_SUBDIR, ".aemacs-index/snapshots")
    }

    /// Ensures the store is initialized and opens `.aemacs-index/snapshots/`.
    pub(crate) fn open_snapshots_dir(&self) -> Result<Dir, AxError> {
        let index_dir = self.ensure_index_dir()?;
        ensure_subdir_nofollow(index_dir, SNAPSHOTS_SUBDIR, ".aemacs-index/snapshots")
    }

    /// Ensures the store is initialized and opens `.aemacs-index/tx/`.
    #[allow(dead_code)]
    pub(crate) fn open_tx_dir(&self) -> Result<Dir, AxError> {
        let index_dir = self.ensure_index_dir()?;
        ensure_subdir_nofollow(index_dir, TX_SUBDIR, ".aemacs-index/tx")
    }
}

/// Ensures `CACHEDIR.TAG` exists inside `index_dir` and begins verbatim with
/// [`CACHEDIR_TAG_CONTENT`], writing it atomically via sibling `TempFile` + `rename(2)`.
fn ensure_cachedir_tag(index_dir: &Dir) -> Result<(), AxError> {
    let context_path = ".aemacs-index/CACHEDIR.TAG";
    match index_dir.symlink_metadata(CACHEDIR_TAG_FILENAME) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_violation(context_path, CACHEDIR_TAG_FILENAME));
            }
            if meta.file_type().is_dir() {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!("cannot write '{context_path}': target is a directory"),
                });
            }
            if cachedir_tag_has_valid_header(index_dir)? {
                return Ok(());
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to inspect '{context_path}': {err}"),
            });
        }
    }

    atomic_write_in_dir(
        index_dir,
        CACHEDIR_TAG_FILENAME,
        CACHEDIR_TAG_CONTENT.as_bytes(),
        context_path,
    )
}

/// Checks whether an existing `CACHEDIR.TAG` starts verbatim with [`CACHEDIR_TAG_CONTENT`].
fn cachedir_tag_has_valid_header(index_dir: &Dir) -> Result<bool, AxError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    opts.follow(FollowSymlinks::No);

    let mut file = match index_dir.open_with(CACHEDIR_TAG_FILENAME, &opts) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            if is_symlink_now(index_dir, CACHEDIR_TAG_FILENAME) {
                return Err(symlink_violation(
                    ".aemacs-index/CACHEDIR.TAG",
                    CACHEDIR_TAG_FILENAME,
                ));
            }
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to read '.aemacs-index/CACHEDIR.TAG': {err}"),
            });
        }
    };

    let expected = CACHEDIR_TAG_CONTENT.as_bytes();
    let mut prefix = vec![0_u8; expected.len()];
    let mut filled = 0_usize;
    while filled < expected.len() {
        let Some(dst) = prefix.get_mut(filled..) else {
            break;
        };
        let n = file
            .read(dst)
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to read '.aemacs-index/CACHEDIR.TAG': {err}"),
            })?;
        if n == 0 {
            return Ok(false);
        }
        filled = filled.saturating_add(n);
    }

    Ok(prefix.as_slice() == expected)
}

/// Atomically writes `bytes` to `leaf_name` inside `dir` via sibling [`cap_tempfile::TempFile`],
/// `sync_all()`, `replace()`, and parent directory `fsync`.
pub(crate) fn atomic_write_in_dir(
    dir: &Dir,
    leaf_name: &str,
    bytes: &[u8],
    context_path: &str,
) -> Result<(), AxError> {
    match dir.symlink_metadata(leaf_name) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_violation(context_path, leaf_name));
            }
            if meta.file_type().is_dir() {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!("cannot atomically replace directory '{context_path}'"),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to inspect target '{context_path}': {err}"),
            });
        }
    }

    let mut temp_file = TempFile::new(dir).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("failed to create sibling temporary file for '{context_path}': {err}"),
    })?;

    temp_file
        .write_all(bytes)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to write staged bytes for '{context_path}': {err}"),
        })?;

    temp_file
        .flush()
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to flush staged temporary file for '{context_path}': {err}"),
        })?;

    temp_file
        .as_file()
        .sync_all()
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to sync_all() staged file for '{context_path}': {err}"),
        })?;

    temp_file
        .replace(leaf_name)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to atomically replace '{context_path}': {err}"),
        })?;

    sync_dir(dir, context_path)
}

/// Opens an existing non-symlink subdirectory `segment` inside `parent`, returning `Ok(None)`
/// if `segment` does not exist.
pub(crate) fn try_open_subdir_nofollow(
    parent: &Dir,
    segment: &str,
    context_path: &str,
) -> Result<Option<Dir>, AxError> {
    match parent.symlink_metadata(segment) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_violation(context_path, segment));
            }
            if !meta.file_type().is_dir() {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!(
                        "cannot open directory '{context_path}': existing non-directory entry"
                    ),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to inspect directory '{context_path}': {err}"),
            });
        }
    }

    match parent.open_dir_nofollow(segment) {
        Ok(dir) => Ok(Some(dir)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => {
            if is_symlink_now(parent, segment) {
                return Err(symlink_violation(context_path, segment));
            }
            Err(AxError::InternalIoOrIndexError {
                message: format!("failed to open directory '{context_path}': {err}"),
            })
        }
    }
}

/// Ensures non-symlink subdirectory `segment` exists inside `parent` and opens it safely,
/// tolerating concurrent `AlreadyExists` directory creation races.
pub(crate) fn ensure_subdir_nofollow(
    parent: &Dir,
    segment: &str,
    context_path: &str,
) -> Result<Dir, AxError> {
    match parent.symlink_metadata(segment) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_violation(context_path, segment));
            }
            if !meta.file_type().is_dir() {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!(
                        "cannot create directory '{context_path}': existing non-directory entry"
                    ),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => match parent.create_dir(segment) {
            Ok(()) => {
                sync_dir(parent, context_path)?;
            }
            Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                let meta = parent.symlink_metadata(segment).map_err(|stat_err| {
                    AxError::InternalIoOrIndexError {
                        message: format!(
                            "failed to inspect concurrently created '{context_path}': {stat_err}"
                        ),
                    }
                })?;
                if meta.file_type().is_symlink() {
                    return Err(symlink_violation(context_path, segment));
                }
                if !meta.file_type().is_dir() {
                    return Err(AxError::PreconditionOrGuardFailed {
                        message: format!(
                            "cannot create directory '{context_path}': existing non-directory entry"
                        ),
                    });
                }
            }
            Err(create_err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to create directory '{context_path}': {create_err}"),
                });
            }
        },
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to inspect directory '{context_path}': {err}"),
            });
        }
    }

    parent.open_dir_nofollow(segment).map_err(|err| {
        if is_symlink_now(parent, segment) {
            symlink_violation(context_path, segment)
        } else {
            AxError::InternalIoOrIndexError {
                message: format!("failed to open directory '{context_path}': {err}"),
            }
        }
    })
}

/// Checks whether `segment` inside `parent` currently refers to a symbolic link.
pub(crate) fn is_symlink_now(parent: &Dir, segment: &str) -> bool {
    parent
        .symlink_metadata(segment)
        .is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Constructs a confinement error for a rejected symbolic link inside `.aemacs-index/`.
pub(crate) fn symlink_violation(context_path: &str, segment: &str) -> AxError {
    AxError::ConfinementViolation {
        path: context_path.to_owned(),
        reason: format!("symbolic link component '{segment}' is prohibited"),
    }
}

/// Fsyncs a directory entry on Unix targets to persist renames and subdirectory creations.
pub(crate) fn sync_dir(dir: &Dir, context_path: &str) -> Result<(), AxError> {
    #[cfg(unix)]
    {
        let dir_file = dir
            .open(".")
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to open directory '.' for fsync ({context_path}): {err}"),
            })?;
        dir_file
            .sync_all()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to fsync directory ({context_path}): {err}"),
            })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, context_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        BLOBS_SUBDIR, CACHEDIR_TAG_CONTENT, CACHEDIR_TAG_FILENAME, CACHEDIR_TAG_SIGNATURE,
        INDEX_DIR_NAME, IndexStore, SNAPSHOTS_SUBDIR, TX_SUBDIR,
    };
    use crate::error::{AxError, AxErrorCode};
    use crate::fs::{AtomicWriter, ConfinedWorkspace, WriteGuardOptions};
    use crate::types::RelPath;

    #[test]
    fn lazy_initialization_creates_cachedir_tag_and_subdirs_only_on_first_write()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let store = IndexStore::open(tmp.path())?;

        // Construction and read-only probes must NOT create .aemacs-index/ on disk.
        assert!(!store.is_initialized());
        assert!(!tmp.path().join(INDEX_DIR_NAME).exists());
        assert!(store.try_open_blobs_dir()?.is_none());
        assert!(!tmp.path().join(INDEX_DIR_NAME).exists());

        // Trigger explicit store initialization (first write barrier).
        store.ensure_initialized()?;
        assert!(store.is_initialized());

        let index_root = tmp.path().join(INDEX_DIR_NAME);
        assert!(index_root.is_dir());
        assert!(index_root.join(BLOBS_SUBDIR).is_dir());
        assert!(index_root.join(SNAPSHOTS_SUBDIR).is_dir());
        assert!(index_root.join(TX_SUBDIR).is_dir());

        let tag_bytes = std::fs::read_to_string(index_root.join(CACHEDIR_TAG_FILENAME))?;
        assert!(tag_bytes.starts_with(CACHEDIR_TAG_SIGNATURE));
        assert_eq!(tag_bytes, CACHEDIR_TAG_CONTENT);

        // User-facing AtomicWriter must NEVER be able to write into .aemacs-index/.
        let ws = ConfinedWorkspace::open(tmp.path())?;
        let writer = AtomicWriter::new(&ws);
        let forbidden = RelPath::parse(".aemacs-index/CACHEDIR.TAG")?;
        let Err(err) =
            writer.write_utf8(&forbidden, "tampered", &WriteGuardOptions::default(), None)
        else {
            return Err("expected AtomicWriter to block .aemacs-index/ writes".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrProtectedMetadata);
        assert_eq!(err.exit_code(), 3);
        assert!(matches!(err, AxError::ProtectedWorkspaceMetadata { .. }));

        Ok(())
    }

    #[test]
    fn corrupt_cachedir_tag_is_healed_atomically_on_init() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let index_root = tmp.path().join(INDEX_DIR_NAME);
        std::fs::create_dir(&index_root)?;
        std::fs::write(index_root.join(CACHEDIR_TAG_FILENAME), "corrupted-tag")?;

        let store = IndexStore::open(tmp.path())?;
        store.ensure_initialized()?;

        let healed = std::fs::read_to_string(index_root.join(CACHEDIR_TAG_FILENAME))?;
        assert_eq!(healed, CACHEDIR_TAG_CONTENT);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_index_directory_with_exit_3() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir()?;
        let workspace = tempfile::tempdir()?;
        symlink(outside.path(), workspace.path().join(INDEX_DIR_NAME))?;

        let store = IndexStore::open(workspace.path())?;
        let Err(err) = store.ensure_initialized() else {
            return Err("expected symlinked .aemacs-index to fail confinement".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrConfinement);
        assert_eq!(err.exit_code(), 3);
        Ok(())
    }
}
