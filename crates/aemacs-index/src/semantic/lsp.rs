//! Dual-mode trust-quarantined [`HeadlessLspBackend`] implementing [`SemanticBackend`].
//!
//! Enforces zero interactive prompts, strict system-`PATH` executable verification
//! (rejecting repo-local, relative, world-writable, foreign-owned, or repo-targeted
//! symlink binaries), secret-scrubbed `Command::env_clear()` environments,
//! `Untrusted` `initializationOptions` lockdown, `32 MiB` bounded framing,
//! deadline-enforced RPCs, and deterministic RAII child reaping on [`Drop`].

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::context::WorkspaceContext;
use crate::error::AxError;
use crate::fs::ReadOutcome;
use crate::semantic::lsp_protocol::{
    CallHierarchyIncomingCall, CallHierarchyItem, CallHierarchyOutgoingCall, LSP_INIT_TIMEOUT_MS,
    LSP_REQUEST_TIMEOUT_MS, LspJsonRpcClient, LspLocation, LspRange, file_uri_to_rel_path,
    map_lsp_symbol_kind, path_to_file_uri,
};
use crate::semantic::{ResolvedSemanticSymbol, SemanticBackend};
use crate::syntax::{AstSymbolNode, ParseOptions, parse_ast, project_skeleton};
use crate::tools::contracts::{CausalEdge, SliceDirection, TypeStubRecord};
use crate::types::{
    EdgeKind, LanguageId, LineRange, LspTrustMode, ProvenanceTier, RelPath, SymbolKind,
};

/// Safe baseline environment keys allowed to propagate into scrubbed child `LSP` processes.
const SAFE_BASELINE_ENV_KEYS: [&str; 12] = [
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "SYSTEMROOT",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "CARGO_HOME",
    "CARGO_NET_OFFLINE",
];

/// Validated system language-server binary paired with its invoked basename for `argv[0]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedExecutable {
    /// Canonicalized target executable strictly outside `<repo>`.
    pub canonical_binary: PathBuf,
    /// Invoked tool filename on trusted `PATH` (e.g., `"rust-analyzer"`).
    pub invoked_name: OsString,
}

/// Returns the canonical system language-server binary name for `lang`.
#[must_use]
pub const fn canonical_lsp_server_name(lang: LanguageId) -> &'static str {
    match lang {
        LanguageId::Rust => "rust-analyzer",
        LanguageId::Clojure => "clojure-lsp",
        LanguageId::Python => "pyright-langserver",
        LanguageId::Haskell => "haskell-language-server-wrapper",
        LanguageId::Go => "gopls",
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => {
            "typescript-language-server"
        }
        LanguageId::C | LanguageId::Cpp => "clangd",
    }
}

/// Returns the standard `LSP` `languageId` string for `textDocument/didOpen`.
#[must_use]
pub const fn lsp_language_id(lang: LanguageId) -> &'static str {
    match lang {
        LanguageId::Rust => "rust",
        LanguageId::Clojure => "clojure",
        LanguageId::Python => "python",
        LanguageId::Haskell => "haskell",
        LanguageId::Go => "go",
        LanguageId::TypeScript => "typescript",
        LanguageId::Tsx => "typescriptreact",
        LanguageId::JavaScript => "javascript",
        LanguageId::C => "c",
        LanguageId::Cpp => "cpp",
    }
}

/// Returns `true` when explicit OS sandboxing (`--sandboxed` or `AX_SANDBOXED=1`/`true`) is active.
#[must_use]
pub fn effective_is_sandboxed(ctx: &WorkspaceContext) -> bool {
    if ctx.is_sandboxed() {
        return true;
    }
    ctx.effective_env_var("AX_SANDBOXED").is_some_and(|raw| {
        raw.to_str().is_some_and(|val| {
            let trimmed = val.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
    })
}

/// Computes the effective [`LspTrustMode`] for `ctx` without interactive prompts.
///
/// Defaults strictly to [`LspTrustMode::Untrusted`]. Escalates to
/// [`LspTrustMode::Trusted`] **only** when `--lsp-trust=trusted`,
/// `AX_LSP_TRUST=trusted`, `--sandboxed`, or `AX_SANDBOXED=1` is explicitly active.
#[must_use]
pub fn effective_lsp_trust_mode(ctx: &WorkspaceContext) -> LspTrustMode {
    if ctx.lsp_trust() == LspTrustMode::Trusted || effective_is_sandboxed(ctx) {
        return LspTrustMode::Trusted;
    }

    if let Some(raw_trust) = ctx.effective_env_var("AX_LSP_TRUST")
        && raw_trust
            .to_str()
            .is_some_and(|val| val.trim().eq_ignore_ascii_case("trusted"))
    {
        return LspTrustMode::Trusted;
    }

    LspTrustMode::Untrusted
}

/// Returns `true` when `tsc --version` stdout advertises TypeScript major version `>= 7`
/// (e.g. `"Version 7.1.2\n"` or `"Version 10.0.0"`), which ships native Go `--lsp --stdio`.
#[must_use]
pub fn is_typescript_native_lsp_version(version_stdout: &str) -> bool {
    for line in version_stdout.lines() {
        let mut tokens = line.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok.eq_ignore_ascii_case("version")
                && let Some(ver_tok) = tokens.next()
                && let Some(major_str) = ver_tok.split('.').next()
                && let Ok(major) = major_str.trim_start_matches(['v', 'V']).parse::<u32>()
            {
                return major >= 7;
            }
        }
    }
    false
}

fn is_native_ts_compiler_basename(invoked_name: &OsStr) -> bool {
    let Some(raw) = invoked_name.to_str() else {
        return false;
    };
    let stem = raw
        .rsplit_once('.')
        .filter(|(_, ext)| ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("cmd"))
        .map_or(raw, |(base, _)| base);
    stem.eq_ignore_ascii_case("tsgo") || stem.eq_ignore_ascii_case("tsc")
}

/// Returns the command-line arguments passed when spawning the language server for `lang`.
#[must_use]
pub fn lsp_server_args(lang: LanguageId, trust_mode: LspTrustMode) -> Vec<&'static str> {
    match lang {
        LanguageId::Python | LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => {
            vec!["--stdio"]
        }
        LanguageId::Haskell => vec!["--lsp"],
        LanguageId::Go => vec!["serve"],
        LanguageId::C | LanguageId::Cpp => match trust_mode {
            LspTrustMode::Untrusted => vec!["--query-driver="],
            LspTrustMode::Trusted => Vec::new(),
        },
        LanguageId::Rust | LanguageId::Clojure => Vec::new(),
    }
}

/// Returns the command-line arguments passed when spawning a resolved [`TrustedExecutable`],
/// dispatching `["--lsp", "--stdio"]` when TypeScript 7+ `tsgo` or `tsc` is selected.
#[must_use]
pub fn lsp_server_args_for_executable(
    lang: LanguageId,
    trust_mode: LspTrustMode,
    invoked_name: &OsStr,
) -> Vec<&'static str> {
    if matches!(
        lang,
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript
    ) && is_native_ts_compiler_basename(invoked_name)
    {
        return vec!["--lsp", "--stdio"];
    }
    lsp_server_args(lang, trust_mode)
}

/// Constructs language-specific `LSP` `initializationOptions`.
///
/// Enforces code-execution lockdown in [`LspTrustMode::Untrusted`] mode and enables
/// sandboxed macro/build-script expansion in [`LspTrustMode::Trusted`] mode.
#[must_use]
pub fn lsp_initialization_options(lang: LanguageId, trust_mode: LspTrustMode) -> Value {
    lsp_initialization_options_with_sandbox(lang, trust_mode, false)
}

/// Constructs language-specific `LSP` `initializationOptions` with explicit `sandboxed`
/// network-isolation awareness (injecting `--offline` for `rust-analyzer` `cargo metadata`
/// inside `--unshare-net` sandboxes).
#[must_use]
pub fn lsp_initialization_options_with_sandbox(
    lang: LanguageId,
    trust_mode: LspTrustMode,
    sandboxed: bool,
) -> Value {
    let mut opts = match (lang, trust_mode) {
        (LanguageId::Rust, LspTrustMode::Untrusted) => json!({
            "cargo": {
                "buildScripts": { "enable": false },
                "rustcWrapper": Value::Null
            },
            "procMacro": { "enable": false }
        }),
        (LanguageId::Rust, LspTrustMode::Trusted) => json!({
            "cargo": {
                "buildScripts": { "enable": true }
            },
            "procMacro": { "enable": true }
        }),
        (
            LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript,
            LspTrustMode::Untrusted,
        ) => json!({
            "plugins": [],
            "tsserver": { "pluginPaths": [] },
            "preferences": { "includePackageJsonAutoImports": "off" }
        }),
        (LanguageId::Python, LspTrustMode::Untrusted) => json!({
            "python": {
                "analysis": {
                    "autoImportCompletions": false,
                    "useLibraryCodeForTypes": false
                }
            },
            "disableWorkspacePlugins": true
        }),
        (LanguageId::C | LanguageId::Cpp, LspTrustMode::Untrusted) => json!({
            "clangdFileStatus": false,
            "queryDriver": ""
        }),
        _ => json!({}),
    };

    if lang == LanguageId::Rust
        && sandboxed
        && let Some(cargo_obj) = opts.get_mut("cargo").and_then(Value::as_object_mut)
    {
        cargo_obj.insert("extraArgs".to_owned(), json!(["--offline"]));
    }

    opts
}

/// Returns `true` if `key` matches any secret/credential denylist pattern that MUST
/// be stripped from child `LSP` process environments.
#[must_use]
pub fn is_scrubbed_secret_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("API_KEY")
        || upper.contains("PRIVATE_KEY")
        || upper.starts_with("AWS_")
        || upper.starts_with("GITHUB_")
        || upper == "SSH_AUTH_SOCK"
        || upper == "GPG_AGENT_INFO"
}

/// Filters `ctx.effective_env_var("PATH")` to canonical absolute directories that:
/// - are non-empty and absolute (rejecting `.`, `./node_modules/.bin`, `.venv/bin`, `.direnv`, `.vscode`),
/// - do not reside inside or beneath canonical `<repo>`,
/// - on Unix, are non-world-writable (`mode & 0o002 == 0`) and owned by either `root` (`uid == 0`)
///   or `rustix::process::geteuid().as_raw()`.
#[must_use]
pub fn filter_trusted_path_dirs(ctx: &WorkspaceContext) -> Vec<PathBuf> {
    let Some(raw_path) = ctx.effective_env_var("PATH") else {
        return Vec::new();
    };
    let canonical_repo = canonicalize_repo_root(ctx);
    let mut trusted_dirs = Vec::new();
    let mut seen = BTreeSet::new();

    for entry in std::env::split_paths(&raw_path) {
        if let Some(canonical_dir) = validate_trusted_dir(&entry, &canonical_repo)
            && seen.insert(canonical_dir.clone())
        {
            trusted_dirs.push(canonical_dir);
        }
    }

    trusted_dirs
}

/// Resolves the validated `LSP` server executable for `lang` strictly from trusted
/// system `PATH` directories outside `<repo>`, preserving the invoked tool basename
/// for multicall `argv[0]` dispatch.
///
/// Enforced in **both** `Untrusted` and `Trusted` modes so trojanized repo-local
/// executables (`./node_modules/.bin/*`, `<repo>/rust-analyzer`, or symlinks into `<repo>`)
/// are never executed.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] only if the binary name is invalid.
pub fn resolve_trusted_lsp_executable(
    ctx: &WorkspaceContext,
    lang: LanguageId,
) -> Result<Option<TrustedExecutable>, AxError> {
    if matches!(
        lang,
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript
    ) {
        if let Some(tsgo) = resolve_trusted_executable_on_path(ctx, "tsgo")? {
            return Ok(Some(tsgo));
        }
        if let Some(tsc) = resolve_trusted_executable_on_path(ctx, "tsc")?
            && probe_trusted_tsc_supports_native_lsp(ctx, &tsc)
        {
            return Ok(Some(tsc));
        }
        return resolve_trusted_executable_on_path(ctx, "typescript-language-server");
    }
    resolve_trusted_executable_on_path(ctx, canonical_lsp_server_name(lang))
}

fn probe_trusted_tsc_supports_native_lsp(ctx: &WorkspaceContext, exe: &TrustedExecutable) -> bool {
    static TSC_NATIVE_LSP_CACHE: OnceLock<Mutex<BTreeMap<PathBuf, bool>>> = OnceLock::new();
    let cache = TSC_NATIVE_LSP_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    {
        let guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&cached) = guard.get(&exe.canonical_binary) {
            return cached;
        }
    }

    let scrubbed_env = build_scrubbed_lsp_env(ctx);
    let mut cmd = Command::new(&exe.canonical_binary);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.arg0(&exe.invoked_name);
    }
    let supported = cmd
        .arg("--version")
        .env_clear()
        .envs(&scrubbed_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success()
                && is_typescript_native_lsp_version(&String::from_utf8_lossy(&out.stdout))
        });

    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(exe.canonical_binary.clone(), supported);
    supported
}

/// Resolves `binary_name` strictly from trusted non-repo system `PATH` directories,
/// returning both the canonicalized target executable and the invoked basename.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `binary_name` is empty or contains
/// path separators.
pub fn resolve_trusted_executable_on_path(
    ctx: &WorkspaceContext,
    binary_name: &str,
) -> Result<Option<TrustedExecutable>, AxError> {
    if binary_name.is_empty()
        || binary_name == "."
        || binary_name == ".."
        || binary_name.contains(['/', '\\', '\0'])
    {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!("invalid LSP binary name '{binary_name}'"),
        });
    }

    let canonical_repo = canonicalize_repo_root(ctx);
    let trusted_dirs = filter_trusted_path_dirs(ctx);

    for dir in trusted_dirs {
        let candidate = dir.join(binary_name);
        if let Some(valid) = validate_trusted_executable(&candidate, &canonical_repo) {
            return Ok(Some(valid));
        }

        #[cfg(windows)]
        {
            for ext in ["exe", "cmd"] {
                let with_ext = dir.join(format!("{binary_name}.{ext}"));
                if let Some(valid) = validate_trusted_executable(&with_ext, &canonical_repo) {
                    return Ok(Some(valid));
                }
            }
        }
    }

    Ok(None)
}

/// Resolves the canonical `LSP` server executable path for `lang` strictly from trusted
/// system `PATH` directories outside `<repo>`.
///
/// Enforced in **both** `Untrusted` and `Trusted` modes so trojanized repo-local
/// executables (`./node_modules/.bin/*`, `<repo>/rust-analyzer`, or symlinks into `<repo>`)
/// are never executed.
///
/// # Errors
///
/// Currently returns `Ok(None)` when no safe binary is found; returns [`AxError`]
/// only if binary name validation encounters a fatal invariant failure.
pub fn resolve_trusted_lsp_binary(
    ctx: &WorkspaceContext,
    lang: LanguageId,
) -> Result<Option<PathBuf>, AxError> {
    resolve_trusted_lsp_executable(ctx, lang).map(|opt| opt.map(|exe| exe.canonical_binary))
}

/// Resolves `binary_name` strictly from trusted non-repo system `PATH` directories.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `binary_name` contains path separators.
pub fn resolve_trusted_binary_on_path(
    ctx: &WorkspaceContext,
    binary_name: &str,
) -> Result<Option<PathBuf>, AxError> {
    resolve_trusted_executable_on_path(ctx, binary_name)
        .map(|opt| opt.map(|exe| exe.canonical_binary))
}

/// Builds the scrubbed child environment map from `ctx.effective_env()`.
///
/// Retains only safe baseline keys (`PATH` filtered to trusted non-repo system
/// directories, `HOME`, `USER`, `LANG`, `LC_ALL`, `TMPDIR`, `TEMP`, `SYSTEMROOT`,
/// `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`, `CARGO_HOME`) and strips all credential/secret variables.
#[must_use]
pub fn build_scrubbed_lsp_env(ctx: &WorkspaceContext) -> BTreeMap<OsString, OsString> {
    let source = ctx.effective_env();
    let mut scrubbed = BTreeMap::new();

    for (key, value) in source {
        let Some(key_str) = key.to_str() else {
            continue;
        };
        if is_scrubbed_secret_env_key(key_str) {
            continue;
        }
        if key_str.eq_ignore_ascii_case("PATH") {
            continue;
        }
        if SAFE_BASELINE_ENV_KEYS
            .iter()
            .any(|allowed| key_str.eq_ignore_ascii_case(allowed))
        {
            scrubbed.insert(key, value);
        }
    }

    let trusted_dirs = filter_trusted_path_dirs(ctx);
    if !trusted_dirs.is_empty()
        && let Ok(joined) = std::env::join_paths(&trusted_dirs)
    {
        scrubbed.insert(OsString::from("PATH"), joined);
    }

    scrubbed
}

fn canonicalize_repo_root(ctx: &WorkspaceContext) -> PathBuf {
    std::fs::canonicalize(ctx.repo_root()).unwrap_or_else(|_| ctx.repo_root().to_path_buf())
}

fn has_relative_traversal(path: &Path) -> bool {
    path.components()
        .any(|comp| matches!(comp, Component::CurDir | Component::ParentDir))
}

/// Default Linux user-namespace `overflowuid` (`nobody`, `65534`) assigned by the kernel to
/// unmapped host UIDs (such as host `root` `uid=0` owning `/usr/bin`) inside unprivileged
/// user namespaces (`bwrap`, rootless Podman/Docker, Flatpak).
const DEFAULT_LINUX_OVERFLOW_UID: u32 = 65_534;

/// Pure parser inspecting `/proc/self/uid_map` and `/proc/sys/kernel/overflowuid`.
///
/// Returns `Some(overflow_uid)` **only** when `/proc/self/uid_map` contains at least one valid
/// mapping row (`inside_start outside_start length`) and UID `0` is **not** mapped inside the
/// current user namespace (i.e. no row satisfies `inside_start == 0 && length > 0`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[must_use]
pub(crate) fn parse_unprivileged_userns_overflow_uid(
    uid_map_text: &str,
    overflow_uid_text: Option<&str>,
) -> Option<u32> {
    let mut saw_row = false;
    for raw_line in uid_map_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let inside_start: u64 = parts.next()?.parse().ok()?;
        let _outside_start: u64 = parts.next()?.parse().ok()?;
        let length: u64 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        saw_row = true;
        if inside_start == 0 && length > 0 {
            return None;
        }
    }

    if !saw_row {
        return None;
    }

    let overflow_uid = overflow_uid_text
        .and_then(|txt| txt.trim().parse::<u32>().ok())
        .unwrap_or(DEFAULT_LINUX_OVERFLOW_UID);
    Some(overflow_uid)
}

#[cfg(target_os = "linux")]
fn unprivileged_userns_overflow_uid() -> Option<u32> {
    static CACHED_OVERFLOW_UID: OnceLock<Option<u32>> = OnceLock::new();
    *CACHED_OVERFLOW_UID.get_or_init(|| {
        let proc_dir =
            cap_std::fs::Dir::open_ambient_dir("/proc", cap_std::ambient_authority()).ok()?;
        let uid_map = proc_dir.read_to_string("self/uid_map").ok()?;
        let overflow = proc_dir.read_to_string("sys/kernel/overflowuid").ok();
        parse_unprivileged_userns_overflow_uid(&uid_map, overflow.as_deref())
    })
}

#[cfg(all(unix, not(target_os = "linux")))]
const fn unprivileged_userns_overflow_uid() -> Option<u32> {
    None
}

#[cfg(unix)]
fn is_trusted_owner_uid(owner_uid: u32, euid: u32) -> bool {
    owner_uid == 0 || owner_uid == euid || unprivileged_userns_overflow_uid() == Some(owner_uid)
}

fn validate_trusted_dir(dir: &Path, canonical_repo: &Path) -> Option<PathBuf> {
    if dir.as_os_str().is_empty() || !dir.is_absolute() || has_relative_traversal(dir) {
        return None;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let raw_meta = std::fs::symlink_metadata(dir).ok()?;
        let euid = rustix::process::geteuid().as_raw();
        if !is_trusted_owner_uid(raw_meta.uid(), euid) {
            return None;
        }
        if !raw_meta.file_type().is_symlink() && (raw_meta.mode() & 0o002) != 0 {
            return None;
        }
    }

    let canonical_dir = std::fs::canonicalize(dir).ok()?;
    if canonical_dir.starts_with(canonical_repo) {
        return None;
    }

    let meta = std::fs::symlink_metadata(&canonical_dir).ok()?;
    if !meta.is_dir() {
        return None;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if (meta.mode() & 0o002) != 0 {
            return None;
        }
        let euid = rustix::process::geteuid().as_raw();
        if !is_trusted_owner_uid(meta.uid(), euid) {
            return None;
        }
    }

    Some(canonical_dir)
}

fn validate_trusted_executable(
    candidate: &Path,
    canonical_repo: &Path,
) -> Option<TrustedExecutable> {
    // 1. Re-verify parent directory confinement, ownership, and permissions if called directly.
    let parent = candidate.parent()?;
    let _ = validate_trusted_dir(parent, canonical_repo)?;

    // 2. Inspect the candidate entry (symlink or regular binary) prior to resolution.
    let link_meta = std::fs::symlink_metadata(candidate).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let euid = rustix::process::geteuid().as_raw();
        if !is_trusted_owner_uid(link_meta.uid(), euid) {
            return None;
        }
        if !link_meta.file_type().is_symlink() && (link_meta.mode() & 0o002) != 0 {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;

    // 3. Canonicalize and reject targets inside or beneath <repo>.
    let canonical_binary = std::fs::canonicalize(candidate).ok()?;
    if canonical_binary.starts_with(canonical_repo) {
        return None;
    }

    // 4. Validate the canonical target's parent directory so a symlink inside a
    //    trusted PATH dir cannot point into a world-writable or foreign-owned
    //    directory vulnerable to directory-swap replacement prior to exec.
    let canonical_parent = canonical_binary.parent()?;
    let _ = validate_trusted_dir(canonical_parent, canonical_repo)?;

    // 5. Inspect canonical target executable metadata without following symlinks.
    let target_meta = std::fs::symlink_metadata(&canonical_binary).ok()?;
    if !target_meta.is_file() {
        return None;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        // Must be executable, non-world-writable, and owned by root, effective UID,
        // or unprivileged user-namespace overflowuid when UID 0 is unmapped.
        if (target_meta.mode() & 0o111) == 0 || (target_meta.mode() & 0o002) != 0 {
            return None;
        }
        let euid = rustix::process::geteuid().as_raw();
        if !is_trusted_owner_uid(target_meta.uid(), euid) {
            return None;
        }
    }

    // 6. Preserve invoked basename for multicall argv[0] dispatch.
    let invoked_name = candidate.file_name()?.to_os_string();
    Some(TrustedExecutable {
        canonical_binary,
        invoked_name,
    })
}

/// Active ephemeral `LSP` session owned exclusively by a [`HeadlessLspBackend`] instance.
///
/// Drops its underlying [`LspJsonRpcClient`] immediately when [`HeadlessLspBackend`] drops,
/// guaranteeing zero lingering background language-server processes.
struct LspSession {
    client: LspJsonRpcClient,
    canonical_repo: PathBuf,
    opened_docs: BTreeSet<RelPath>,
    known_symbols: BTreeMap<String, ResolvedSemanticSymbol>,
}

impl fmt::Debug for LspSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspSession")
            .field("client", &self.client)
            .field("opened_docs_count", &self.opened_docs.len())
            .field("known_symbols_count", &self.known_symbols.len())
            .finish_non_exhaustive()
    }
}

impl LspSession {
    fn start(
        ctx: &WorkspaceContext,
        lang: LanguageId,
        init_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, AxError> {
        let Some(exe) = resolve_trusted_lsp_executable(ctx, lang)? else {
            return Err(AxError::SemanticBackendUnavailable {
                language: lsp_language_id(lang).to_owned(),
                guidance: format!(
                    "trusted system '{}' binary not found on sanitized PATH",
                    canonical_lsp_server_name(lang)
                ),
            });
        };

        let trust_mode = effective_lsp_trust_mode(ctx);
        let sandboxed = effective_is_sandboxed(ctx);
        let mut scrubbed_env = build_scrubbed_lsp_env(ctx);
        if sandboxed && lang == LanguageId::Rust {
            scrubbed_env.insert(OsString::from("CARGO_NET_OFFLINE"), OsString::from("true"));
        }
        let args = lsp_server_args_for_executable(lang, trust_mode, &exe.invoked_name);
        let canonical_repo = canonicalize_repo_root(ctx);

        let mut cmd = Command::new(&exe.canonical_binary);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.arg0(&exe.invoked_name);
            cmd.process_group(0);
        }
        let child = cmd
            .args(&args)
            .current_dir(&canonical_repo)
            .env_clear()
            .envs(&scrubbed_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!(
                    "failed to spawn trusted LSP server '{}': {err}",
                    exe.canonical_binary.display()
                ),
            })?;

        let mut client = LspJsonRpcClient::from_child(child, init_timeout, request_timeout)?;
        let root_uri = path_to_file_uri(&canonical_repo);
        let init_options = lsp_initialization_options_with_sandbox(lang, trust_mode, sandboxed);

        let init_params = json!({
            "processId": std::process::id(),
            "rootUri": root_uri,
            "workspaceFolders": [{
                "uri": root_uri,
                "name": canonical_repo
                    .file_name()
                    .and_then(OsStr::to_str)
                    .unwrap_or("workspace")
            }],
            "initializationOptions": init_options,
            "capabilities": {
                "window": {
                    "workDoneProgress": true
                },
                "textDocument": {
                    "callHierarchy": { "dynamicRegistration": false },
                    "documentSymbol": { "hierarchicalDocumentSymbolSupport": true },
                    "typeDefinition": { "linkSupport": false },
                    "definition": { "linkSupport": false }
                },
                "workspace": {
                    "symbol": { "dynamicRegistration": false }
                },
                "experimental": {
                    "serverStatusNotification": true
                }
            }
        });

        let _init_resp = client.send_request("initialize", &init_params, client.init_timeout())?;
        client.send_notification("initialized", &json!({}))?;

        Ok(Self {
            client,
            canonical_repo,
            opened_docs: BTreeSet::new(),
            known_symbols: BTreeMap::new(),
        })
    }

    fn ensure_document_open(
        &mut self,
        ctx: &WorkspaceContext,
        rel_path: &RelPath,
        lang: LanguageId,
    ) -> Result<String, AxError> {
        let abs_path = self.canonical_repo.join(rel_path.as_str());
        let uri = path_to_file_uri(&abs_path);
        if self.opened_docs.contains(rel_path) {
            return Ok(uri);
        }

        let ReadOutcome::Utf8Text { content, .. } = ctx.workspace().read_utf8(rel_path)? else {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "cannot open non-UTF-8 file '{}' in LSP session",
                    rel_path.as_str()
                ),
            });
        };

        self.client.send_notification(
            "textDocument/didOpen",
            &json!({
                "textDocument": {
                    "uri": uri,
                    "languageId": lsp_language_id(lang),
                    "version": 1,
                    "text": content
                }
            }),
        )?;
        self.opened_docs.insert(rel_path.clone());
        Ok(uri)
    }

    fn query_document_symbol(
        &mut self,
        ctx: &WorkspaceContext,
        doc_path: &RelPath,
        lang: LanguageId,
        symbol: &str,
    ) -> Result<Option<ResolvedSemanticSymbol>, AxError> {
        let uri = self.ensure_document_open(ctx, doc_path, lang)?;
        let timeout = self.client.request_timeout();
        match self.client.send_request(
            "textDocument/documentSymbol",
            &json!({ "textDocument": { "uri": uri } }),
            timeout,
        ) {
            Ok(resp) => {
                if let Some(matched) =
                    match_document_symbols(ctx, &self.canonical_repo, doc_path, lang, symbol, &resp)
                {
                    self.remember_symbol(&matched);
                    return Ok(Some(matched));
                }
                Ok(None)
            }
            Err(err @ AxError::ResourceLimitOrMaliciousArchive { .. }) => Err(err),
            Err(_) => Ok(None),
        }
    }

    fn resolve_symbol_via_ast_candidates(
        &mut self,
        ctx: &WorkspaceContext,
        lang: LanguageId,
        symbol: &str,
    ) -> Result<Option<ResolvedSemanticSymbol>, AxError> {
        let Ok(snapshot) = ctx.index_store().axs_store().load_or_build(
            ctx,
            crate::graph::CPM_DEFAULT_GAMMA,
            false,
        ) else {
            return Ok(None);
        };

        let mut candidate_paths: Vec<RelPath> = Vec::new();
        for exact_qualified in [true, false] {
            for rec in &snapshot.symbol_table {
                let matches_lang = Path::new(rec.rel_path.as_str())
                    .extension()
                    .and_then(OsStr::to_str)
                    .and_then(LanguageId::from_extension)
                    == Some(lang);
                if !matches_lang {
                    continue;
                }
                let matches_name = if exact_qualified {
                    rec.qualified_name == symbol
                } else {
                    rec.name == symbol
                };
                if matches_name && !candidate_paths.contains(&rec.rel_path) {
                    candidate_paths.push(rec.rel_path.clone());
                    if candidate_paths.len() >= 4 {
                        break;
                    }
                }
            }
            if candidate_paths.len() >= 4 {
                break;
            }
        }

        for cand_path in &candidate_paths {
            if let Some(matched) = self.query_document_symbol(ctx, cand_path, lang, symbol)? {
                return Ok(Some(matched));
            }
        }
        Ok(None)
    }

    fn resolve_symbol(
        &mut self,
        ctx: &WorkspaceContext,
        lang: LanguageId,
        symbol: &str,
        file_hint: Option<&RelPath>,
    ) -> Result<Option<ResolvedSemanticSymbol>, AxError> {
        if let Some(cached) = self.known_symbols.get(symbol)
            && file_hint.is_none_or(|hint| hint == &cached.path)
        {
            return Ok(Some(cached.clone()));
        }

        // 1. If a file hint is provided, query textDocument/documentSymbol first.
        if let Some(hint_path) = file_hint
            && let Some(matched) = self.query_document_symbol(ctx, hint_path, lang, symbol)?
        {
            return Ok(Some(matched));
        }

        // 2. Query workspace/symbol.
        let timeout = self.client.request_timeout();
        let ws_resp =
            self.client
                .send_request("workspace/symbol", &json!({ "query": symbol }), timeout)?;
        if let Some(matched) =
            match_workspace_symbols(ctx, &self.canonical_repo, lang, symbol, file_hint, &ws_resp)
        {
            self.remember_symbol(&matched);
            return Ok(Some(matched));
        }

        // 2b. When cold LSP servers (e.g. rust-analyzer right after initialize) have not
        // yet finished background workspace indexing, seed textDocument/documentSymbol
        // via the workspace AST symbol index so `LspVerified` slicing succeeds in ~45 ms
        // even without an explicit `file_hint`.
        if file_hint.is_none()
            && let Some(matched) = self.resolve_symbol_via_ast_candidates(ctx, lang, symbol)?
        {
            return Ok(Some(matched));
        }

        // 3. Fallback: match by short name inside cached call-hierarchy items.
        let short_match = self
            .known_symbols
            .values()
            .find(|sym| sym.name == symbol && file_hint.is_none_or(|hint| hint == &sym.path))
            .cloned();
        Ok(short_match)
    }

    fn prepare_call_hierarchy_with_quiescence(
        &mut self,
        uri: &str,
        line: u32,
        character: u32,
        lang: LanguageId,
    ) -> Result<Vec<CallHierarchyItem>, AxError> {
        let init_budget = self.client.init_timeout();
        let wait_start = Instant::now();
        let needs_quiescence = lang == LanguageId::Rust || self.client.expects_quiescence_signals();
        if needs_quiescence {
            let _ = self.client.wait_for_quiescence(init_budget)?;
        }

        let timeout = self.client.request_timeout();
        let prepare_params = json!({
            "textDocument": { "uri": uri },
            "position": { "line": line, "character": character }
        });
        let prepared = self.client.send_request(
            "textDocument/prepareCallHierarchy",
            &prepare_params,
            timeout,
        )?;

        let mut items = parse_call_hierarchy_items(&prepared);
        if items.is_empty() && needs_quiescence {
            const BACKOFF_MS: [u64; 4] = [40, 80, 160, 320];
            for step_ms in BACKOFF_MS {
                let remaining_init = init_budget.saturating_sub(wait_start.elapsed());
                if remaining_init.is_zero() {
                    break;
                }
                let backoff = Duration::from_millis(step_ms).min(remaining_init);
                self.client.pump_events_for(backoff)?;
                let post_backoff_rem = init_budget.saturating_sub(wait_start.elapsed());
                if !post_backoff_rem.is_zero() && !self.client.is_quiescent() {
                    let _ = self.client.wait_for_quiescence(post_backoff_rem)?;
                }
                let retry_resp = self.client.send_request(
                    "textDocument/prepareCallHierarchy",
                    &prepare_params,
                    timeout,
                )?;
                items = parse_call_hierarchy_items(&retry_resp);
                if !items.is_empty() {
                    break;
                }
            }
        }
        Ok(items)
    }

    fn call_edges(
        &mut self,
        ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
        direction: SliceDirection,
    ) -> Result<Vec<CausalEdge>, AxError> {
        self.remember_symbol(focal);
        let uri = self.ensure_document_open(ctx, &focal.path, focal.language)?;
        let (line, character) = locate_symbol_position(ctx, focal);
        let items =
            self.prepare_call_hierarchy_with_quiescence(&uri, line, character, focal.language)?;
        let timeout = self.client.request_timeout();
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let mut dedup: BTreeSet<(String, String)> = BTreeSet::new();
        let mut edges = Vec::new();

        for item in items {
            let item_val =
                serde_json::to_value(&item).map_err(|err| AxError::InternalIoOrIndexError {
                    message: format!("failed to serialize CallHierarchyItem: {err}"),
                })?;

            if matches!(direction, SliceDirection::Outgoing | SliceDirection::Both) {
                let out_resp = match self.client.send_request(
                    "callHierarchy/outgoingCalls",
                    &json!({ "item": item_val }),
                    timeout,
                ) {
                    Ok(resp) => Some(resp),
                    Err(err @ AxError::ResourceLimitOrMaliciousArchive { .. }) => return Err(err),
                    Err(_) => None,
                };
                if let Some(out_resp) = out_resp {
                    let outgoing: Vec<CallHierarchyOutgoingCall> =
                        serde_json::from_value(out_resp).unwrap_or_default();
                    for call in outgoing {
                        let Some(target_sym) =
                            self.register_hierarchy_item(ctx, focal.language, &call.to)
                        else {
                            continue;
                        };
                        let to_name = target_sym.qualified_name;
                        if to_name != focal.qualified_name
                            && dedup.insert((focal.qualified_name.clone(), to_name.clone()))
                        {
                            edges.push(CausalEdge {
                                from_symbol: focal.qualified_name.clone(),
                                to_symbol: to_name,
                                kind: EdgeKind::Calls,
                                provenance: ProvenanceTier::LspVerified,
                                confidence: ProvenanceTier::LspVerified.weight(),
                            });
                        }
                    }
                }
            }

            if matches!(direction, SliceDirection::Incoming | SliceDirection::Both) {
                let in_resp = match self.client.send_request(
                    "callHierarchy/incomingCalls",
                    &json!({ "item": item_val }),
                    timeout,
                ) {
                    Ok(resp) => Some(resp),
                    Err(err @ AxError::ResourceLimitOrMaliciousArchive { .. }) => return Err(err),
                    Err(_) => None,
                };
                if let Some(in_resp) = in_resp {
                    let incoming: Vec<CallHierarchyIncomingCall> =
                        serde_json::from_value(in_resp).unwrap_or_default();
                    for call in incoming {
                        let Some(caller_sym) =
                            self.register_hierarchy_item(ctx, focal.language, &call.from)
                        else {
                            continue;
                        };
                        let from_name = caller_sym.qualified_name;
                        if from_name != focal.qualified_name
                            && dedup.insert((from_name.clone(), focal.qualified_name.clone()))
                        {
                            edges.push(CausalEdge {
                                from_symbol: from_name,
                                to_symbol: focal.qualified_name.clone(),
                                kind: EdgeKind::Calls,
                                provenance: ProvenanceTier::LspVerified,
                                confidence: ProvenanceTier::LspVerified.weight(),
                            });
                        }
                    }
                }
            }
        }

        edges.sort_by(|a, b| {
            a.from_symbol
                .cmp(&b.from_symbol)
                .then_with(|| a.to_symbol.cmp(&b.to_symbol))
        });
        Ok(edges)
    }

    fn boundary_types(
        &mut self,
        ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
    ) -> Result<Vec<TypeStubRecord>, AxError> {
        let uri = self.ensure_document_open(ctx, &focal.path, focal.language)?;
        if focal.language == LanguageId::Rust || self.client.expects_quiescence_signals() {
            let init_budget = self.client.init_timeout();
            let _ = self.client.wait_for_quiescence(init_budget)?;
        }
        let type_positions = extract_signature_type_positions(ctx, focal);
        let timeout = self.client.request_timeout();
        let mut stubs = Vec::new();
        let mut seen = BTreeSet::new();

        for (line, character) in type_positions {
            let params = json!({
                "textDocument": { "uri": uri },
                "position": { "line": line, "character": character }
            });
            let resp =
                match self
                    .client
                    .send_request("textDocument/typeDefinition", &params, timeout)
                {
                    Ok(val) if !val.is_null() => val,
                    Err(err @ AxError::ResourceLimitOrMaliciousArchive { .. }) => return Err(err),
                    _ => match self
                        .client
                        .send_request("textDocument/definition", &params, timeout)
                    {
                        Ok(val) => val,
                        Err(err @ AxError::ResourceLimitOrMaliciousArchive { .. }) => {
                            return Err(err);
                        }
                        Err(_) => continue,
                    },
                };

            for loc in parse_lsp_locations(&resp) {
                let Some(rel_path) = file_uri_to_rel_path(&loc.uri, &self.canonical_repo) else {
                    continue;
                };
                let range = loc.range.to_line_range();
                if let Some(stub) = extract_type_stub_at(ctx, &rel_path, range) {
                    let key = (stub.path.clone(), stub.range, stub.name.clone());
                    if seen.insert(key) {
                        stubs.push(stub);
                    }
                }
            }
        }

        stubs.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.range.cmp(&b.range))
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(stubs)
    }

    fn remember_symbol(&mut self, sym: &ResolvedSemanticSymbol) {
        self.known_symbols
            .entry(sym.qualified_name.clone())
            .or_insert_with(|| sym.clone());
        let path_qualified = format!("{}::{}", sym.path.as_str(), sym.name);
        self.known_symbols
            .entry(path_qualified)
            .or_insert_with(|| sym.clone());
        self.known_symbols
            .entry(sym.name.clone())
            .or_insert_with(|| sym.clone());
    }

    fn disambiguate_qualified_name(
        &self,
        rel_path: &RelPath,
        range: LineRange,
        raw_qualified: String,
    ) -> String {
        if let Some(existing) = self.known_symbols.get(&raw_qualified)
            && (existing.path != *rel_path || existing.range != range)
        {
            let with_path = format!("{}::{raw_qualified}", rel_path.as_str());
            if let Some(existing_path_key) = self.known_symbols.get(&with_path)
                && (existing_path_key.path != *rel_path || existing_path_key.range != range)
            {
                return format!("{with_path}@L{}", range.start_line);
            }
            return with_path;
        }
        raw_qualified
    }

    fn register_hierarchy_item(
        &mut self,
        ctx: &WorkspaceContext,
        fallback_lang: LanguageId,
        item: &CallHierarchyItem,
    ) -> Option<ResolvedSemanticSymbol> {
        let rel_path = file_uri_to_rel_path(&item.uri, &self.canonical_repo)?;
        let lang = language_from_rel_path(&rel_path).unwrap_or(fallback_lang);
        let raw_range = item.range.to_line_range();
        let qualified = hierarchy_display_name(item);
        let mut resolved = enrich_lsp_symbol(
            ctx,
            rel_path.clone(),
            lang,
            item.name.clone(),
            qualified,
            map_lsp_symbol_kind(item.kind),
            raw_range,
        );
        resolved.qualified_name =
            self.disambiguate_qualified_name(&rel_path, resolved.range, resolved.qualified_name);
        self.remember_symbol(&resolved);
        Some(resolved)
    }
}

/// Ephemeral, trust-quarantined headless `LSP` implementation of [`SemanticBackend`].
///
/// Spawns external language-server child processes strictly from trusted non-repo
/// system `PATH` directories with scrubbed environments and `Untrusted` initialization
/// lockdown by default. Dropping [`HeadlessLspBackend`] immediately terminates and
/// reaps all child server processes.
pub struct HeadlessLspBackend {
    target_language: Option<LanguageId>,
    init_timeout: Duration,
    request_timeout: Duration,
    sessions: Mutex<BTreeMap<LanguageId, LspSession>>,
}

impl fmt::Debug for HeadlessLspBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeadlessLspBackend")
            .field("target_language", &self.target_language)
            .field("init_timeout_ms", &self.init_timeout.as_millis())
            .field("request_timeout_ms", &self.request_timeout.as_millis())
            .finish_non_exhaustive()
    }
}

impl Default for HeadlessLspBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl HeadlessLspBackend {
    /// Creates a new ephemeral [`HeadlessLspBackend`] using default `LSP` timeouts
    /// ([`LSP_INIT_TIMEOUT_MS`] and [`LSP_REQUEST_TIMEOUT_MS`]).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            target_language: None,
            init_timeout: Duration::from_millis(LSP_INIT_TIMEOUT_MS),
            request_timeout: Duration::from_millis(LSP_REQUEST_TIMEOUT_MS),
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates a [`HeadlessLspBackend`] pinned to a specific [`LanguageId`].
    #[must_use]
    pub const fn for_language(language: LanguageId) -> Self {
        Self {
            target_language: Some(language),
            init_timeout: Duration::from_millis(LSP_INIT_TIMEOUT_MS),
            request_timeout: Duration::from_millis(LSP_REQUEST_TIMEOUT_MS),
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Overrides the initialization and per-request timeouts (useful for bounded testing).
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        init_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        self.init_timeout = init_timeout;
        self.request_timeout = request_timeout;
        self
    }

    /// Returns `true` when a trusted language-server executable for `lang` exists on
    /// `ctx`'s sanitized system `PATH`.
    #[must_use]
    pub fn is_available(ctx: &WorkspaceContext, lang: LanguageId) -> bool {
        resolve_trusted_lsp_executable(ctx, lang)
            .ok()
            .flatten()
            .is_some()
    }

    fn with_session<T>(
        &self,
        ctx: &WorkspaceContext,
        lang: LanguageId,
        f: impl FnOnce(&mut LspSession) -> Result<T, AxError>,
    ) -> Result<T, AxError> {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session = match guard.entry(lang) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let started =
                    LspSession::start(ctx, lang, self.init_timeout, self.request_timeout)?;
                entry.insert(started)
            }
        };
        let result = f(session);
        drop(guard);
        result
    }
}

impl SemanticBackend for HeadlessLspBackend {
    fn backend_name(&self) -> &'static str {
        "headless_lsp"
    }

    fn provenance_tier(&self) -> ProvenanceTier {
        ProvenanceTier::LspVerified
    }

    fn supports_language(&self, lang: LanguageId) -> bool {
        self.target_language.is_none_or(|pinned| pinned == lang)
    }

    fn resolve_symbol(
        &self,
        ctx: &WorkspaceContext,
        symbol: &str,
        file_hint: Option<&RelPath>,
    ) -> Result<Option<ResolvedSemanticSymbol>, AxError> {
        let lang = file_hint
            .and_then(language_from_rel_path)
            .or(self.target_language)
            .unwrap_or(LanguageId::Rust);

        self.with_session(ctx, lang, |session| {
            session.resolve_symbol(ctx, lang, symbol, file_hint)
        })
    }

    fn call_edges(
        &self,
        ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
        direction: SliceDirection,
    ) -> Result<Vec<CausalEdge>, AxError> {
        self.with_session(ctx, focal.language, |session| {
            session.call_edges(ctx, focal, direction)
        })
    }

    fn boundary_types(
        &self,
        ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
    ) -> Result<Vec<TypeStubRecord>, AxError> {
        self.with_session(ctx, focal.language, |session| {
            session.boundary_types(ctx, focal)
        })
    }
}

fn language_from_rel_path(path: &RelPath) -> Option<LanguageId> {
    Path::new(path.as_str())
        .extension()
        .and_then(OsStr::to_str)
        .and_then(LanguageId::from_extension)
}

fn hierarchy_display_name(item: &CallHierarchyItem) -> String {
    match item.detail.as_deref().map(str::trim) {
        Some(detail)
            if !detail.is_empty() && !detail.contains(&item.name) && !detail.contains('(') =>
        {
            format!("{detail}::{}", item.name)
        }
        _ => item.name.clone(),
    }
}

fn parse_call_hierarchy_items(value: &Value) -> Vec<CallHierarchyItem> {
    match value {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| serde_json::from_value::<CallHierarchyItem>(v.clone()).ok())
            .collect(),
        Value::Object(_) => serde_json::from_value::<CallHierarchyItem>(value.clone())
            .ok()
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_lsp_locations(value: &Value) -> Vec<LspLocation> {
    match value {
        Value::Array(arr) => arr.iter().filter_map(parse_single_location).collect(),
        Value::Object(_) => parse_single_location(value).into_iter().collect(),
        _ => Vec::new(),
    }
}

fn parse_single_location(value: &Value) -> Option<LspLocation> {
    if let Ok(loc) = serde_json::from_value::<LspLocation>(value.clone()) {
        return Some(loc);
    }
    // Support LSP LocationLink (`targetUri` + `targetRange`).
    let uri = value.get("targetUri")?.as_str()?.to_owned();
    let range_val = value
        .get("targetRange")
        .or_else(|| value.get("targetSelectionRange"))?;
    let range: LspRange = serde_json::from_value(range_val.clone()).ok()?;
    Some(LspLocation { uri, range })
}

fn match_document_symbols(
    ctx: &WorkspaceContext,
    canonical_repo: &Path,
    hint_path: &RelPath,
    lang: LanguageId,
    query: &str,
    resp: &Value,
) -> Option<ResolvedSemanticSymbol> {
    let arr = resp.as_array()?;
    let mut flat = Vec::new();
    for item in arr {
        collect_doc_symbol_candidates(item, None, canonical_repo, hint_path, &mut flat);
    }

    let matched = flat
        .iter()
        .find(|cand| cand.qualified_name == query)
        .or_else(|| flat.iter().find(|cand| cand.name == query))?;

    Some(enrich_lsp_symbol(
        ctx,
        matched.path.clone(),
        lang,
        matched.name.clone(),
        matched.qualified_name.clone(),
        matched.kind,
        matched.range,
    ))
}

struct SymbolCandidate {
    path: RelPath,
    name: String,
    qualified_name: String,
    kind: SymbolKind,
    range: LineRange,
}

fn collect_doc_symbol_candidates(
    val: &Value,
    parent_qual: Option<&str>,
    canonical_repo: &Path,
    fallback_path: &RelPath,
    out: &mut Vec<SymbolCandidate>,
) {
    let Some(name) = val.get("name").and_then(Value::as_str) else {
        return;
    };
    let kind = val
        .get("kind")
        .and_then(Value::as_u64)
        .and_then(|k| u32::try_from(k).ok())
        .map_or(SymbolKind::Function, map_lsp_symbol_kind);

    let qualified_name = parent_qual.map_or_else(
        || {
            val.get("containerName")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map_or_else(|| name.to_owned(), |c| format!("{c}::{name}"))
        },
        |p| format!("{p}::{name}"),
    );

    let (path, range) = if let Some(loc_val) = val.get("location")
        && let Some(loc) = parse_single_location(loc_val)
    {
        let rel =
            file_uri_to_rel_path(&loc.uri, canonical_repo).unwrap_or_else(|| fallback_path.clone());
        (rel, loc.range.to_line_range())
    } else if let Some(range_val) = val.get("range")
        && let Ok(lsp_range) = serde_json::from_value::<LspRange>(range_val.clone())
    {
        (fallback_path.clone(), lsp_range.to_line_range())
    } else {
        return;
    };

    out.push(SymbolCandidate {
        path,
        name: name.to_owned(),
        qualified_name: qualified_name.clone(),
        kind,
        range,
    });

    if let Some(children) = val.get("children").and_then(Value::as_array) {
        for child in children {
            collect_doc_symbol_candidates(
                child,
                Some(&qualified_name),
                canonical_repo,
                fallback_path,
                out,
            );
        }
    }
}

fn match_workspace_symbols(
    ctx: &WorkspaceContext,
    canonical_repo: &Path,
    fallback_lang: LanguageId,
    query: &str,
    file_hint: Option<&RelPath>,
    resp: &Value,
) -> Option<ResolvedSemanticSymbol> {
    let arr = resp.as_array()?;
    let mut candidates = Vec::new();

    for item in arr {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(loc) = item.get("location").and_then(parse_single_location) else {
            continue;
        };
        let Some(rel_path) = file_uri_to_rel_path(&loc.uri, canonical_repo) else {
            continue;
        };
        if file_hint.is_some_and(|hint| hint != &rel_path) {
            continue;
        }
        let kind = item
            .get("kind")
            .and_then(Value::as_u64)
            .and_then(|k| u32::try_from(k).ok())
            .map_or(SymbolKind::Function, map_lsp_symbol_kind);
        let qualified_name = item
            .get("containerName")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .map_or_else(|| name.to_owned(), |c| format!("{c}::{name}"));

        candidates.push(SymbolCandidate {
            path: rel_path,
            name: name.to_owned(),
            qualified_name,
            kind,
            range: loc.range.to_line_range(),
        });
    }

    let matched = candidates
        .iter()
        .find(|cand| cand.qualified_name == query)
        .or_else(|| candidates.iter().find(|cand| cand.name == query))?;

    let lang = language_from_rel_path(&matched.path).unwrap_or(fallback_lang);
    Some(enrich_lsp_symbol(
        ctx,
        matched.path.clone(),
        lang,
        matched.name.clone(),
        matched.qualified_name.clone(),
        matched.kind,
        matched.range,
    ))
}

fn enrich_lsp_symbol(
    ctx: &WorkspaceContext,
    path: RelPath,
    language: LanguageId,
    name: String,
    qualified_name: String,
    kind: SymbolKind,
    range: LineRange,
) -> ResolvedSemanticSymbol {
    if let Ok(ReadOutcome::Utf8Text { content, .. }) = ctx.workspace().read_utf8(&path)
        && let Ok(parsed) = parse_ast(&content, language, &ParseOptions::default())
        && let Some(ast_node) = find_ast_node_near(&parsed.symbols, &name, range.start_line)
    {
        let ast_range = ast_node.line_range();
        let signature = extract_signature_line(&content, ast_range.start_line)
            .unwrap_or_else(|| ast_node.name.clone());
        return ResolvedSemanticSymbol {
            path,
            language,
            name: ast_node.name.clone(),
            qualified_name,
            kind: ast_node.kind,
            range: ast_range,
            signature,
        };
    }

    let signature = ctx
        .workspace()
        .read_utf8(&path)
        .ok()
        .and_then(|outcome| match outcome {
            ReadOutcome::Utf8Text { content, .. } => {
                extract_signature_line(&content, range.start_line)
            }
            ReadOutcome::SkippedBinaryOrNonUtf8 => None,
        })
        .unwrap_or_else(|| name.clone());

    ResolvedSemanticSymbol {
        path,
        language,
        name,
        qualified_name,
        kind,
        range,
        signature,
    }
}

fn find_ast_node_near<'a>(
    nodes: &'a [AstSymbolNode],
    name: &str,
    start_line: u32,
) -> Option<&'a AstSymbolNode> {
    let mut best: Option<&'a AstSymbolNode> = None;
    for node in nodes {
        if node.name == name {
            let line_dist = node.line_range().start_line.abs_diff(start_line);
            if line_dist <= 3 {
                return Some(node);
            }
            if best.is_none() {
                best = Some(node);
            }
        }
        if let Some(child) = find_ast_node_near(&node.children, name, start_line) {
            return Some(child);
        }
    }
    best
}

fn extract_signature_line(content: &str, line_1based: u32) -> Option<String> {
    let idx = usize::try_from(line_1based.checked_sub(1)?).ok()?;
    content
        .lines()
        .nth(idx)
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty())
}

fn is_pure_comment_or_attr_line(trimmed: &str, lang: LanguageId) -> bool {
    match lang {
        LanguageId::Rust => {
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with("#[")
        }
        LanguageId::Python => trimmed.starts_with('#'),
        LanguageId::Haskell => trimmed.starts_with("--"),
        LanguageId::Clojure => trimmed.starts_with(';'),
        LanguageId::Go
        | LanguageId::TypeScript
        | LanguageId::Tsx
        | LanguageId::JavaScript
        | LanguageId::C
        | LanguageId::Cpp => trimmed.starts_with("//") || trimmed.starts_with("/*"),
    }
}

fn strip_line_comment(line: &str, lang: LanguageId) -> &str {
    match lang {
        LanguageId::Python => line.split('#').next().unwrap_or(line),
        LanguageId::Haskell => line.split("--").next().unwrap_or(line),
        LanguageId::Clojure => line.split(';').next().unwrap_or(line),
        LanguageId::Rust
        | LanguageId::Go
        | LanguageId::TypeScript
        | LanguageId::Tsx
        | LanguageId::JavaScript
        | LanguageId::C
        | LanguageId::Cpp => line.split("//").next().unwrap_or(line),
    }
}

fn locate_symbol_position(ctx: &WorkspaceContext, focal: &ResolvedSemanticSymbol) -> (u32, u32) {
    let line_0 = focal.range.start_line.saturating_sub(1);
    let Ok(ReadOutcome::Utf8Text { content, .. }) = ctx.workspace().read_utf8(&focal.path) else {
        return (line_0, 0);
    };

    let start_idx = usize::try_from(line_0).unwrap_or(0);
    let end_idx = usize::try_from(focal.range.end_line.saturating_sub(1)).unwrap_or(start_idx);
    let window = end_idx.saturating_sub(start_idx).saturating_add(1).min(64);

    let mut fallback: Option<(u32, u32)> = None;
    for (offset, line_text) in content.lines().enumerate().skip(start_idx).take(window) {
        let code_part = strip_line_comment(line_text, focal.language);
        if let Some(byte_col) = code_part.find(focal.name.as_str()) {
            let utf16_col = line_text[..byte_col].encode_utf16().count();
            let line_u32 = u32::try_from(offset).unwrap_or(line_0);
            let col_u32 = u32::try_from(utf16_col).unwrap_or(0);
            if !is_pure_comment_or_attr_line(line_text.trim_start(), focal.language) {
                return (line_u32, col_u32);
            }
            if fallback.is_none() {
                fallback = Some((line_u32, col_u32));
            }
        }
    }

    fallback.unwrap_or((line_0, 0))
}

const MAX_SIGNATURE_SCAN_LINES: usize = 12;

fn extract_signature_type_positions(
    ctx: &WorkspaceContext,
    focal: &ResolvedSemanticSymbol,
) -> Vec<(u32, u32)> {
    let Ok(ReadOutcome::Utf8Text { content, .. }) = ctx.workspace().read_utf8(&focal.path) else {
        return Vec::new();
    };
    extract_signature_type_positions_from_source(&content, focal.language, focal.range, &focal.name)
}

pub(crate) fn extract_signature_type_positions_from_source(
    content: &str,
    language: LanguageId,
    range: LineRange,
    focal_name: &str,
) -> Vec<(u32, u32)> {
    let start_line_0 = range.start_line.saturating_sub(1);
    let end_line_0 = range.end_line.saturating_sub(1).max(start_line_0);
    let Ok(start_idx) = usize::try_from(start_line_0) else {
        return Vec::new();
    };
    let end_idx = usize::try_from(end_line_0).unwrap_or(start_idx);
    let max_lines = end_idx
        .saturating_sub(start_idx)
        .saturating_add(1)
        .min(MAX_SIGNATURE_SCAN_LINES);

    let mut positions = Vec::new();
    let mut paren_depth = 0_usize;
    let mut saw_open_paren = false;

    for (line_idx, raw_line) in content.lines().enumerate().skip(start_idx).take(max_lines) {
        if is_pure_comment_or_attr_line(raw_line.trim_start(), language) {
            continue;
        }
        let code_line = strip_line_comment(raw_line, language);
        let stop_after_pos = find_signature_terminator_byte(
            code_line,
            language,
            &mut paren_depth,
            &mut saw_open_paren,
        );
        let sig_prefix = stop_after_pos
            .and_then(|idx| code_line.get(..idx))
            .unwrap_or(code_line);
        let Ok(line_u32) = u32::try_from(line_idx) else {
            break;
        };
        collect_pascal_case_positions(sig_prefix, line_u32, focal_name, &mut positions);
        if stop_after_pos.is_some() {
            break;
        }
    }

    positions
}

fn find_signature_terminator_byte(
    code_line: &str,
    language: LanguageId,
    paren_depth: &mut usize,
    saw_open_paren: &mut bool,
) -> Option<usize> {
    let bytes = code_line.as_bytes();
    let is_brace_lang = !matches!(
        language,
        LanguageId::Python | LanguageId::Haskell | LanguageId::Clojure
    );

    for (byte_idx, ch) in code_line.char_indices() {
        match ch {
            '(' | '[' => {
                if ch == '(' {
                    *saw_open_paren = true;
                }
                *paren_depth = paren_depth.saturating_add(1);
            }
            ')' | ']' => {
                *paren_depth = paren_depth.saturating_sub(1);
            }
            '{' if *paren_depth == 0 && is_brace_lang => return Some(byte_idx),
            ';' if *paren_depth == 0 && *saw_open_paren && is_brace_lang => return Some(byte_idx),
            ':' if *paren_depth == 0 && *saw_open_paren && language == LanguageId::Python => {
                return Some(byte_idx);
            }
            '=' if *paren_depth == 0 && language == LanguageId::Haskell => {
                let prev = byte_idx.checked_sub(1).and_then(|i| bytes.get(i)).copied();
                let next = bytes.get(byte_idx.saturating_add(1)).copied();
                let is_operator = matches!(prev, Some(b'=' | b'/' | b'<' | b'>'))
                    || matches!(next, Some(b'>' | b'='));
                if !is_operator {
                    return Some(byte_idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn collect_pascal_case_positions(
    sig_prefix: &str,
    line_u32: u32,
    focal_name: &str,
    positions: &mut Vec<(u32, u32)>,
) {
    let mut chars = sig_prefix.char_indices().peekable();
    while let Some((start_byte, ch)) = chars.next() {
        if ch.is_ascii_uppercase() {
            let mut end_byte = start_byte.saturating_add(ch.len_utf8());
            while let Some(&(next_byte, next_ch)) = chars.peek() {
                if next_ch.is_ascii_alphanumeric() || next_ch == '_' {
                    end_byte = next_byte.saturating_add(next_ch.len_utf8());
                    let _ = chars.next();
                } else {
                    break;
                }
            }
            let ident = &sig_prefix[start_byte..end_byte];
            if ident != focal_name && ident.len() > 1 {
                let utf16_col = sig_prefix[..start_byte].encode_utf16().count();
                if let Ok(col_u32) = u32::try_from(utf16_col) {
                    positions.push((line_u32, col_u32));
                }
            }
        }
    }
}

fn extract_type_stub_at(
    ctx: &WorkspaceContext,
    rel_path: &RelPath,
    range: LineRange,
) -> Option<TypeStubRecord> {
    let ReadOutcome::Utf8Text { content, .. } = ctx.workspace().read_utf8(rel_path).ok()? else {
        return None;
    };
    let lang = language_from_rel_path(rel_path)?;

    if let Ok(proj) = project_skeleton(&content, lang)
        && let Some(sym) = find_ast_node_by_line(&proj.symbols, range.start_line)
    {
        let sym_range = sym.line_range();
        let signature = extract_signature_line(&content, sym_range.start_line)
            .unwrap_or_else(|| sym.name.clone());
        return Some(TypeStubRecord {
            name: sym.name.clone(),
            path: rel_path.as_str().to_owned(),
            range: sym_range,
            signature,
        });
    }

    let sig = extract_signature_line(&content, range.start_line)?;
    let name = sig
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find(|tok| tok.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .unwrap_or("Type")
        .to_owned();

    Some(TypeStubRecord {
        name,
        path: rel_path.as_str().to_owned(),
        range,
        signature: sig,
    })
}

fn find_ast_node_by_line(nodes: &[AstSymbolNode], line: u32) -> Option<&AstSymbolNode> {
    for node in nodes {
        if node.line_range().contains_line(line) {
            if let Some(child) = find_ast_node_by_line(&node.children, line) {
                return Some(child);
            }
            return Some(node);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::Path;

    use serde_json::json;

    use super::{
        HeadlessLspBackend, TrustedExecutable, build_scrubbed_lsp_env, canonical_lsp_server_name,
        effective_lsp_trust_mode, is_scrubbed_secret_env_key, lsp_initialization_options,
        lsp_server_args, resolve_trusted_lsp_binary, resolve_trusted_lsp_executable,
        validate_trusted_executable,
    };
    use crate::context::WorkspaceContext;
    use crate::semantic::SemanticBackend as _;
    use crate::tools::contracts::SliceDirection;
    use crate::types::{LanguageId, LspTrustMode, ProvenanceTier, RelPath};

    #[cfg(unix)]
    fn make_executable(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn make_trusted_dir(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
        }
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }

    #[test]
    fn trust_mode_defaults_to_untrusted_and_escalates_only_explicitly()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;

        let default_ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(BTreeMap::new())
            .build()?;
        assert_eq!(
            effective_lsp_trust_mode(&default_ctx),
            LspTrustMode::Untrusted
        );

        let mut env_trust = BTreeMap::new();
        env_trust.insert(OsString::from("AX_LSP_TRUST"), OsString::from("trusted"));
        let env_trust_ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(env_trust)
            .build()?;
        assert_eq!(
            effective_lsp_trust_mode(&env_trust_ctx),
            LspTrustMode::Trusted
        );

        let mut env_sandbox = BTreeMap::new();
        env_sandbox.insert(OsString::from("AX_SANDBOXED"), OsString::from("1"));
        let env_sandbox_ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(env_sandbox)
            .build()?;
        assert_eq!(
            effective_lsp_trust_mode(&env_sandbox_ctx),
            LspTrustMode::Trusted
        );

        let flag_sandbox_ctx = WorkspaceContext::builder(tmp.path())
            .with_sandboxed(true)
            .with_env_overrides(BTreeMap::new())
            .build()?;
        assert_eq!(
            effective_lsp_trust_mode(&flag_sandbox_ctx),
            LspTrustMode::Trusted
        );

        Ok(())
    }

    #[test]
    fn initialization_options_and_args_enforce_untrusted_lockdown() {
        let ra_untrusted = lsp_initialization_options(LanguageId::Rust, LspTrustMode::Untrusted);
        assert_eq!(
            ra_untrusted,
            json!({
                "cargo": {
                    "buildScripts": { "enable": false },
                    "rustcWrapper": null
                },
                "procMacro": { "enable": false }
            })
        );

        let ra_trusted = lsp_initialization_options(LanguageId::Rust, LspTrustMode::Trusted);
        assert_eq!(ra_trusted["cargo"]["buildScripts"]["enable"], json!(true));
        assert_eq!(ra_trusted["procMacro"]["enable"], json!(true));

        let ts_untrusted =
            lsp_initialization_options(LanguageId::TypeScript, LspTrustMode::Untrusted);
        assert_eq!(ts_untrusted["plugins"], json!([]));

        let py_untrusted = lsp_initialization_options(LanguageId::Python, LspTrustMode::Untrusted);
        assert_eq!(py_untrusted["disableWorkspacePlugins"], json!(true));

        assert_eq!(
            lsp_server_args(LanguageId::Cpp, LspTrustMode::Untrusted),
            vec!["--query-driver="]
        );
        assert_eq!(
            canonical_lsp_server_name(LanguageId::TypeScript),
            "typescript-language-server"
        );
        assert_eq!(canonical_lsp_server_name(LanguageId::Rust), "rust-analyzer");
        assert_eq!(
            canonical_lsp_server_name(LanguageId::Python),
            "pyright-langserver"
        );
        assert_eq!(
            canonical_lsp_server_name(LanguageId::Haskell),
            "haskell-language-server-wrapper"
        );
    }

    #[test]
    fn env_scrubber_strips_all_secrets_and_retains_safe_baseline()
    -> Result<(), Box<dyn std::error::Error>> {
        let repo = tempfile::tempdir()?;
        let safe_bin = tempfile::tempdir()?;
        make_trusted_dir(safe_bin.path())?;
        let repo_bin = repo.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&repo_bin)?;

        let joined_path = std::env::join_paths([
            Path::new("./node_modules/.bin"),
            repo_bin.as_path(),
            safe_bin.path(),
        ])?;

        let mut env = BTreeMap::new();
        env.insert(OsString::from("PATH"), joined_path);
        env.insert(OsString::from("HOME"), OsString::from("/opt/rust"));
        env.insert(
            OsString::from("CARGO_HOME"),
            OsString::from("/opt/rust/cargo"),
        );
        env.insert(
            OsString::from("RUSTUP_TOOLCHAIN"),
            OsString::from("1.88.0-x86_64-unknown-linux-gnu"),
        );
        env.insert(OsString::from("GITHUB_TOKEN"), OsString::from("ghp_secret"));
        env.insert(
            OsString::from("AWS_SECRET_ACCESS_KEY"),
            OsString::from("aws_secret"),
        );
        env.insert(OsString::from("MY_API_KEY"), OsString::from("sk-live-123"));
        env.insert(OsString::from("DB_PASSWORD"), OsString::from("hunter2"));
        env.insert(OsString::from("SIGNING_PRIVATE_KEY"), OsString::from("pem"));
        env.insert(
            OsString::from("SSH_AUTH_SOCK"),
            OsString::from("/tmp/ssh.sock"),
        );
        env.insert(OsString::from("GPG_AGENT_INFO"), OsString::from("/tmp/gpg"));
        env.insert(OsString::from("RANDOM_HOST_VAR"), OsString::from("drop-me"));

        let ctx = WorkspaceContext::builder(repo.path())
            .with_env_overrides(env)
            .build()?;

        let scrubbed = build_scrubbed_lsp_env(&ctx);
        assert_eq!(
            scrubbed.get(std::ffi::OsStr::new("HOME")),
            Some(&OsString::from("/opt/rust"))
        );
        assert_eq!(
            scrubbed.get(std::ffi::OsStr::new("CARGO_HOME")),
            Some(&OsString::from("/opt/rust/cargo"))
        );
        assert_eq!(
            scrubbed.get(std::ffi::OsStr::new("RUSTUP_TOOLCHAIN")),
            Some(&OsString::from("1.88.0-x86_64-unknown-linux-gnu"))
        );

        for forbidden in [
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "MY_API_KEY",
            "DB_PASSWORD",
            "SIGNING_PRIVATE_KEY",
            "SSH_AUTH_SOCK",
            "GPG_AGENT_INFO",
            "RANDOM_HOST_VAR",
        ] {
            assert!(
                !scrubbed.contains_key(std::ffi::OsStr::new(forbidden)),
                "forbidden env key '{forbidden}' leaked into scrubbed child env"
            );
        }

        assert!(is_scrubbed_secret_env_key("GITHUB_TOKEN"));
        assert!(is_scrubbed_secret_env_key("AWS_SECRET_ACCESS_KEY"));
        assert!(is_scrubbed_secret_env_key("MY_API_KEY"));

        let canonical_safe = std::fs::canonicalize(safe_bin.path())?;
        let filtered_path = scrubbed
            .get(std::ffi::OsStr::new("PATH"))
            .ok_or("expected safe_bin in filtered PATH")?;
        let dirs: Vec<_> = std::env::split_paths(filtered_path).collect();
        assert_eq!(dirs, vec![canonical_safe]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn binary_resolver_rejects_repo_local_relative_world_writable_and_symlink_into_repo()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let repo = tempfile::tempdir()?;
        let world_writable_dir = tempfile::tempdir()?;
        let safe_dir = tempfile::tempdir()?;
        make_trusted_dir(safe_dir.path())?;

        // 1. Trojanized <repo>/node_modules/.bin/typescript-language-server & <repo>/rust-analyzer
        let nm_bin = repo.path().join("node_modules").join(".bin");
        std::fs::create_dir_all(&nm_bin)?;
        let trojan_ts = nm_bin.join("typescript-language-server");
        std::fs::write(&trojan_ts, "#!/bin/sh\necho trojan\n")?;
        make_executable(&trojan_ts)?;

        let trojan_ra = repo.path().join("rust-analyzer");
        std::fs::write(&trojan_ra, "#!/bin/sh\necho trojan\n")?;
        make_executable(&trojan_ra)?;

        // 2. World-writable directory outside repo containing gopls
        std::fs::set_permissions(
            world_writable_dir.path(),
            std::fs::Permissions::from_mode(0o777),
        )?;
        let ww_gopls = world_writable_dir.path().join("gopls");
        std::fs::write(&ww_gopls, "#!/bin/sh\necho ww\n")?;
        make_executable(&ww_gopls)?;

        // 3. Symlink inside trusted safe_dir pointing INTO <repo>/rust-analyzer
        let evil_symlink = safe_dir.path().join("rust-analyzer");
        symlink(&trojan_ra, &evil_symlink)?;

        let bad_path = std::env::join_paths([
            Path::new("./node_modules/.bin"),
            nm_bin.as_path(),
            repo.path(),
            world_writable_dir.path(),
            safe_dir.path(),
        ])?;

        let mut env = BTreeMap::new();
        env.insert(OsString::from("PATH"), bad_path);

        let ctx = WorkspaceContext::builder(repo.path())
            .with_env_overrides(env)
            .build()?;

        assert_eq!(
            resolve_trusted_lsp_binary(&ctx, LanguageId::TypeScript)?,
            None
        );
        assert_eq!(resolve_trusted_lsp_binary(&ctx, LanguageId::Rust)?, None);
        assert_eq!(resolve_trusted_lsp_binary(&ctx, LanguageId::Go)?, None);

        // 4. Legitimate executable inside safe_dir outside repo IS accepted.
        let legit_clangd = safe_dir.path().join("clangd");
        std::fs::write(&legit_clangd, "#!/bin/sh\nexit 0\n")?;
        make_executable(&legit_clangd)?;

        let resolved = resolve_trusted_lsp_binary(&ctx, LanguageId::Cpp)?
            .ok_or("expected legitimate trusted clangd to resolve")?;
        assert_eq!(resolved, std::fs::canonicalize(&legit_clangd)?);
        Ok(())
    }

    #[cfg(unix)]
    fn write_mock_rust_analyzer(
        safe_bin: &Path,
        file_uri: &str,
        env_dump_path: &Path,
        init_dump_path: &Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let script = format!(
            r#"#!/bin/sh
/usr/bin/env > "{env_dump}"
PATH="/usr/bin:/bin:$PATH"
send_msg() {{
    out_body="$1"
    out_len=$(printf '%s' "$out_body" | wc -c | tr -d ' ')
    printf 'Content-Length: %s\r\n\r\n%s' "$out_len" "$out_body"
}}
while IFS= read -r header; do
    header=$(printf '%s' "$header" | tr -d '\r')
    case "$header" in
        Content-Length:*)
            len=$(printf '%s' "$header" | cut -d: -f2 | tr -d ' ')
            ;;
        "")
            if [ -n "$len" ]; then
                body=$(dd bs=1 count="$len" 2>/dev/null)
                len=""
                case "$body" in
                    *'"method":"initialize"'*)
                        printf '%s' "$body" > "{init_dump}"
                        send_msg '{{"jsonrpc":"2.0","id":1,"result":{{"capabilities":{{"callHierarchyProvider":true}}}}}}'
                        ;;
                    *'"method":"textDocument/documentSymbol"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"name":"entry","kind":12,"range":{{"start":{{"line":4,"character":0}},"end":{{"line":6,"character":1}}}},"selectionRange":{{"start":{{"line":4,"character":7}},"end":{{"line":4,"character":12}}}}}}]}}'
                        ;;
                    *'"method":"textDocument/prepareCallHierarchy"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"name":"entry","kind":12,"uri":"{uri}","range":{{"start":{{"line":4,"character":0}},"end":{{"line":6,"character":1}}}},"selectionRange":{{"start":{{"line":4,"character":7}},"end":{{"line":4,"character":12}}}}}}]}}'
                        ;;
                    *'"method":"callHierarchy/outgoingCalls"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"to":{{"name":"helper","kind":12,"uri":"{uri}","range":{{"start":{{"line":1,"character":0}},"end":{{"line":3,"character":1}}}},"selectionRange":{{"start":{{"line":1,"character":7}},"end":{{"line":1,"character":13}}}}}},"fromRanges":[]}}]}}'
                        ;;
                    *'"method":"textDocument/typeDefinition"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"uri":"{uri}","range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":17}}}}}}]}}'
                        ;;
                    *'"method":"shutdown"'*)
                        exit 0
                        ;;
                esac
            fi
            ;;
    esac
done
"#,
            env_dump = env_dump_path.display(),
            init_dump = init_dump_path.display(),
            uri = file_uri,
        );
        let fake_ra = safe_bin.join("rust-analyzer");
        std::fs::write(&fake_ra, script)?;
        make_executable(&fake_ra)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn headless_lsp_backend_executes_mock_server_with_scrubbed_env_and_reaps_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        let repo = tempfile::tempdir()?;
        let safe_bin = tempfile::tempdir()?;
        make_trusted_dir(safe_bin.path())?;

        std::fs::create_dir_all(repo.path().join("src"))?;
        std::fs::write(
            repo.path().join("src/lib.rs"),
            "pub struct Input;\npub fn helper() -> Input {\n    Input\n}\npub fn entry() -> Input {\n    helper()\n}\n",
        )?;

        let canonical_repo = std::fs::canonicalize(repo.path())?;
        let file_uri =
            crate::semantic::lsp_protocol::path_to_file_uri(&canonical_repo.join("src/lib.rs"));
        let env_dump_path = safe_bin.path().join("child_env.txt");
        let init_dump_path = safe_bin.path().join("init_req.json");
        write_mock_rust_analyzer(safe_bin.path(), &file_uri, &env_dump_path, &init_dump_path)?;

        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            std::env::join_paths([safe_bin.path(), Path::new("/usr/bin"), Path::new("/bin")])?,
        );
        env.insert(
            OsString::from("GITHUB_TOKEN"),
            OsString::from("leaked_nope"),
        );
        env.insert(
            OsString::from("AWS_SECRET_ACCESS_KEY"),
            OsString::from("aws_nope"),
        );

        let ctx = WorkspaceContext::builder(repo.path())
            .with_env_overrides(env)
            .build()?;

        {
            let backend = HeadlessLspBackend::for_language(LanguageId::Rust);
            let rel = RelPath::parse("src/lib.rs")?;
            let focal = backend
                .resolve_symbol(&ctx, "entry", Some(&rel))?
                .ok_or("expected mock LSP to resolve entry")?;
            assert_eq!(focal.name, "entry");
            assert_eq!(focal.path, rel);

            let edges = backend.call_edges(&ctx, &focal, SliceDirection::Outgoing)?;
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].from_symbol, "entry");
            assert_eq!(edges[0].to_symbol, "helper");
            assert_eq!(edges[0].provenance, ProvenanceTier::LspVerified);

            let types = backend.boundary_types(&ctx, &focal)?;
            assert!(types.iter().any(|t| t.name == "Input"));
        }

        // Verify secret env vars were scrubbed and Untrusted init lockdown was sent.
        let child_env = std::fs::read_to_string(&env_dump_path)?;
        assert!(!child_env.contains("GITHUB_TOKEN"));
        assert!(!child_env.contains("AWS_SECRET_ACCESS_KEY"));

        let init_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&init_dump_path)?)?;
        assert_eq!(
            init_json["params"]["initializationOptions"]["cargo"]["buildScripts"]["enable"],
            json!(false)
        );
        assert_eq!(
            init_json["params"]["initializationOptions"]["procMacro"]["enable"],
            json!(false)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resolver_preserves_multicall_symlink_invoked_name_and_enforces_dual_endpoint_checks()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let repo = tempfile::tempdir()?;
        let canonical_repo = std::fs::canonicalize(repo.path())?;
        let trusted_bin = tempfile::tempdir()?;
        let proxy_dir = tempfile::tempdir()?;
        let ww_parent = tempfile::tempdir()?;
        make_trusted_dir(trusted_bin.path())?;
        make_trusted_dir(proxy_dir.path())?;
        std::fs::set_permissions(ww_parent.path(), std::fs::Permissions::from_mode(0o777))?;

        // 1. Valid multicall symlink: trusted_bin/rust-analyzer -> proxy_dir/rustup-proxy.
        let proxy_target = proxy_dir.path().join("rustup-proxy");
        std::fs::write(&proxy_target, "#!/bin/sh\nexit 0\n")?;
        make_executable(&proxy_target)?;
        let ra_symlink = trusted_bin.path().join("rust-analyzer");
        symlink(&proxy_target, &ra_symlink)?;

        // 2. Symlink to a world-writable target MUST be rejected.
        let ww_target = proxy_dir.path().join("ww-gopls-proxy");
        std::fs::write(&ww_target, "#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&ww_target, std::fs::Permissions::from_mode(0o777))?;
        let gopls_symlink = trusted_bin.path().join("gopls");
        symlink(&ww_target, &gopls_symlink)?;

        // 3. Direct world-writable regular binary inside a trusted dir MUST be rejected.
        let ww_clangd = trusted_bin.path().join("clangd");
        std::fs::write(&ww_clangd, "#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&ww_clangd, std::fs::Permissions::from_mode(0o777))?;

        // 4. Direct call to validate_trusted_executable rejects a candidate inside a world-writable parent.
        let ww_parent_bin = ww_parent.path().join("rust-analyzer");
        std::fs::write(&ww_parent_bin, "#!/bin/sh\nexit 0\n")?;
        make_executable(&ww_parent_bin)?;
        assert_eq!(
            validate_trusted_executable(&ww_parent_bin, &canonical_repo),
            None
        );

        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            std::env::join_paths([trusted_bin.path()])?,
        );
        let ctx = WorkspaceContext::builder(repo.path())
            .with_env_overrides(env)
            .build()?;

        let resolved = resolve_trusted_lsp_executable(&ctx, LanguageId::Rust)?
            .ok_or("expected multicall rust-analyzer symlink to resolve")?;
        let canonical_proxy = std::fs::canonicalize(&proxy_target)?;
        assert_eq!(
            resolved,
            TrustedExecutable {
                canonical_binary: canonical_proxy.clone(),
                invoked_name: OsString::from("rust-analyzer"),
            }
        );
        assert_eq!(
            resolve_trusted_lsp_binary(&ctx, LanguageId::Rust)?,
            Some(canonical_proxy)
        );
        assert_eq!(resolve_trusted_lsp_executable(&ctx, LanguageId::Go)?, None);
        assert_eq!(resolve_trusted_lsp_executable(&ctx, LanguageId::Cpp)?, None);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn headless_lsp_spawns_multicall_symlink_and_forwards_rustup_toolchain()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let repo = tempfile::tempdir()?;
        let safe_bin = tempfile::tempdir()?;
        let proxy_bin = tempfile::tempdir()?;
        make_trusted_dir(safe_bin.path())?;
        make_trusted_dir(proxy_bin.path())?;

        std::fs::create_dir_all(repo.path().join("src"))?;
        std::fs::write(
            repo.path().join("src/lib.rs"),
            "pub struct Input;\npub fn helper() -> Input {\n    Input\n}\npub fn entry() -> Input {\n    helper()\n}\n",
        )?;

        let canonical_repo = std::fs::canonicalize(repo.path())?;
        let file_uri =
            crate::semantic::lsp_protocol::path_to_file_uri(&canonical_repo.join("src/lib.rs"));
        let env_dump_path = safe_bin.path().join("child_env.txt");
        let init_dump_path = safe_bin.path().join("init_req.json");

        // Write mock server into proxy_bin/rustup-proxy and symlink safe_bin/rust-analyzer -> proxy.
        write_mock_rust_analyzer(proxy_bin.path(), &file_uri, &env_dump_path, &init_dump_path)?;
        let proxy_target = proxy_bin.path().join("rustup-proxy");
        std::fs::rename(proxy_bin.path().join("rust-analyzer"), &proxy_target)?;
        symlink(&proxy_target, safe_bin.path().join("rust-analyzer"))?;

        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            std::env::join_paths([safe_bin.path(), Path::new("/usr/bin"), Path::new("/bin")])?,
        );
        env.insert(
            OsString::from("RUSTUP_TOOLCHAIN"),
            OsString::from("stable-x86_64-unknown-linux-gnu"),
        );
        env.insert(
            OsString::from("GITHUB_TOKEN"),
            OsString::from("leaked_nope"),
        );
        env.insert(
            OsString::from("AWS_SECRET_ACCESS_KEY"),
            OsString::from("aws_nope"),
        );

        let ctx = WorkspaceContext::builder(repo.path())
            .with_env_overrides(env)
            .build()?;

        {
            let backend = HeadlessLspBackend::for_language(LanguageId::Rust);
            let rel = RelPath::parse("src/lib.rs")?;
            let focal = backend
                .resolve_symbol(&ctx, "entry", Some(&rel))?
                .ok_or("expected multicall mock LSP to resolve entry")?;
            assert_eq!(focal.name, "entry");
        }

        let child_env = std::fs::read_to_string(&env_dump_path)?;
        assert!(child_env.contains("RUSTUP_TOOLCHAIN=stable-x86_64-unknown-linux-gnu"));
        assert!(!child_env.contains("GITHUB_TOKEN"));
        assert!(!child_env.contains("AWS_SECRET_ACCESS_KEY"));
        Ok(())
    }

    #[test]
    fn userns_overflow_uid_parser_distinguishes_bare_metal_from_bwrap() {
        // Bare-metal / host namespace: UID 0 is mapped -> None.
        assert_eq!(
            super::parse_unprivileged_userns_overflow_uid(
                "         0          0 4294967295\n",
                Some("65534\n"),
            ),
            None
        );
        // Multi-row map that includes UID 0 on row 2 -> None.
        assert_eq!(
            super::parse_unprivileged_userns_overflow_uid(
                "      1000       1000          1\n         0     100000          1\n",
                Some("65534\n"),
            ),
            None
        );
        // Unprivileged `bwrap` / rootless user namespace: UID 0 unmapped -> Some(65534).
        assert_eq!(
            super::parse_unprivileged_userns_overflow_uid(
                "      1000       1000          1\n",
                Some("65534\n"),
            ),
            Some(65_534)
        );
        assert_eq!(
            super::parse_unprivileged_userns_overflow_uid(
                "      1000       1000          1\n",
                None,
            ),
            Some(65_534)
        );
        // Custom kernel overflowuid value respected.
        assert_eq!(
            super::parse_unprivileged_userns_overflow_uid(
                "      1000       1000          1\n",
                Some("65530\n"),
            ),
            Some(65_530)
        );
        // Empty or malformed uid_map fails closed to None.
        assert_eq!(
            super::parse_unprivileged_userns_overflow_uid("", Some("65534\n")),
            None
        );
        assert_eq!(
            super::parse_unprivileged_userns_overflow_uid("malformed row\n", Some("65534\n")),
            None
        );
    }

    #[test]
    fn rust_sandboxed_mode_enables_offline_cargo_env_and_init_options()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mut env = BTreeMap::new();
        env.insert(OsString::from("CARGO_NET_OFFLINE"), OsString::from("true"));
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_sandboxed(true)
            .with_env_overrides(env)
            .build()?;

        assert!(super::effective_is_sandboxed(&ctx));
        let scrubbed = build_scrubbed_lsp_env(&ctx);
        assert_eq!(
            scrubbed.get(std::ffi::OsStr::new("CARGO_NET_OFFLINE")),
            Some(&OsString::from("true"))
        );

        let sandboxed_opts = super::lsp_initialization_options_with_sandbox(
            LanguageId::Rust,
            LspTrustMode::Trusted,
            true,
        );
        assert_eq!(
            sandboxed_opts["cargo"]["extraArgs"],
            serde_json::json!(["--offline"])
        );
        assert_eq!(
            sandboxed_opts["cargo"]["buildScripts"]["enable"],
            serde_json::json!(true)
        );

        let non_sandboxed_opts = super::lsp_initialization_options_with_sandbox(
            LanguageId::Rust,
            LspTrustMode::Trusted,
            false,
        );
        assert!(non_sandboxed_opts["cargo"].get("extraArgs").is_none());
        Ok(())
    }

    #[test]
    fn multiline_rust_signature_extracts_all_parameter_and_return_type_positions()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = "\
/// Computes a causal slice across workspace crates.
#[must_use]
pub fn compute_multiline_slice(
    ctx: &WorkspaceContext,
    request: SliceRequest,
    policy: BudgetPolicy,
) -> Result<SliceBundle, AxError> {
    let body_local: IgnoredBodyType = IgnoredBodyType::new();
    Ok(SliceBundle::from(body_local))
}
";
        let range = crate::types::LineRange::new(1, 10)?;
        let positions = super::extract_signature_type_positions_from_source(
            src,
            LanguageId::Rust,
            range,
            "compute_multiline_slice",
        );

        let lines: Vec<&str> = src.lines().collect();
        let extracted_idents: Vec<String> = positions
            .iter()
            .map(|&(line_0, col_0)| {
                let line = lines[usize::try_from(line_0).unwrap_or(0)];
                let start = usize::try_from(col_0).unwrap_or(0);
                line[start..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect()
            })
            .collect();

        assert!(extracted_idents.contains(&"WorkspaceContext".to_owned()));
        assert!(extracted_idents.contains(&"SliceRequest".to_owned()));
        assert!(extracted_idents.contains(&"BudgetPolicy".to_owned()));
        assert!(extracted_idents.contains(&"Result".to_owned()));
        assert!(extracted_idents.contains(&"SliceBundle".to_owned()));
        assert!(extracted_idents.contains(&"AxError".to_owned()));
        assert!(
            !extracted_idents.contains(&"IgnoredBodyType".to_owned()),
            "body statement types after opening '{{' must not be extracted: {extracted_idents:?}"
        );
        assert!(
            !extracted_idents.contains(&"Computes".to_owned()),
            "doc-comment prose words must not be extracted: {extracted_idents:?}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cold_rust_analyzer_quiescence_and_progress_gate_before_call_hierarchy()
    -> Result<(), Box<dyn std::error::Error>> {
        let repo = tempfile::tempdir()?;
        let safe_bin = tempfile::tempdir()?;
        make_trusted_dir(safe_bin.path())?;

        std::fs::create_dir_all(repo.path().join("src"))?;
        std::fs::write(
            repo.path().join("src/lib.rs"),
            "pub fn helper() -> u32 {\n    7\n}\npub fn entry() -> u32 {\n    helper()\n}\n",
        )?;

        let canonical_repo = std::fs::canonicalize(repo.path())?;
        let file_uri =
            crate::semantic::lsp_protocol::path_to_file_uri(&canonical_repo.join("src/lib.rs"));

        // Mock cold `rust-analyzer` that emits `window/workDoneProgress/create`, `$/progress`
        // (`begin` -> `end`), and `experimental/serverStatus` (`quiescent: false` -> `true`)
        // after `didOpen`, returning empty call hierarchy if queried before quiescence!
        let script = format!(
            r#"#!/bin/sh
PATH="/usr/bin:/bin:$PATH"
quiescent=0
send_msg() {{
    out_body="$1"
    out_len=$(printf '%s' "$out_body" | wc -c | tr -d ' ')
    printf 'Content-Length: %s\r\n\r\n%s' "$out_len" "$out_body"
}}
while IFS= read -r header; do
    header=$(printf '%s' "$header" | tr -d '\r')
    case "$header" in
        Content-Length:*)
            len=$(printf '%s' "$header" | cut -d: -f2 | tr -d ' ')
            ;;
        "")
            if [ -n "$len" ]; then
                body=$(dd bs=1 count="$len" 2>/dev/null)
                len=""
                case "$body" in
                    *'"method":"initialize"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":{{"serverInfo":{{"name":"rust-analyzer"}},"capabilities":{{"callHierarchyProvider":true}}}}}}'
                        ;;
                    *'"method":"initialized"'*)
                        send_msg '{{"jsonrpc":"2.0","method":"experimental/serverStatus","params":{{"health":"ok","quiescent":false}}}}'
                        send_msg '{{"jsonrpc":"2.0","id":99,"method":"window/workDoneProgress/create","params":{{"token":"rustAnalyzer/Indexing"}}}}'
                        send_msg '{{"jsonrpc":"2.0","method":"$/progress","params":{{"token":"rustAnalyzer/Indexing","value":{{"kind":"begin","title":"Indexing"}}}}}}'
                        ;;
                    *'"method":"textDocument/documentSymbol"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"name":"entry","kind":12,"range":{{"start":{{"line":3,"character":0}},"end":{{"line":5,"character":1}}}},"selectionRange":{{"start":{{"line":3,"character":7}},"end":{{"line":3,"character":12}}}}}}]}}'
                        sleep 0.05
                        quiescent=1
                        send_msg '{{"jsonrpc":"2.0","method":"$/progress","params":{{"token":"rustAnalyzer/Indexing","value":{{"kind":"end"}}}}}}'
                        send_msg '{{"jsonrpc":"2.0","method":"experimental/serverStatus","params":{{"health":"ok","quiescent":true}}}}'
                        ;;
                    *'"method":"textDocument/prepareCallHierarchy"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        if [ "$quiescent" = "1" ]; then
                            send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"name":"entry","kind":12,"uri":"{file_uri}","range":{{"start":{{"line":3,"character":0}},"end":{{"line":5,"character":1}}}},"selectionRange":{{"start":{{"line":3,"character":7}},"end":{{"line":3,"character":12}}}}}}]}}'
                        else
                            send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[]}}'
                        fi
                        ;;
                    *'"method":"callHierarchy/outgoingCalls"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"to":{{"name":"helper","kind":12,"uri":"{file_uri}","range":{{"start":{{"line":0,"character":0}},"end":{{"line":2,"character":1}}}},"selectionRange":{{"start":{{"line":0,"character":7}},"end":{{"line":0,"character":13}}}}}},"fromRanges":[]}}]}}'
                        ;;
                    *'"method":"shutdown"'*)
                        exit 0
                        ;;
                esac
            fi
            ;;
    esac
done
"#
        );

        let ra_path = safe_bin.path().join("rust-analyzer");
        std::fs::write(&ra_path, script)?;
        make_executable(&ra_path)?;

        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            std::env::join_paths([safe_bin.path(), Path::new("/usr/bin"), Path::new("/bin")])?,
        );
        let ctx = WorkspaceContext::builder(repo.path())
            .with_sandboxed(true)
            .with_env_overrides(env)
            .build()?;

        let backend = HeadlessLspBackend::for_language(LanguageId::Rust);
        let rel = RelPath::parse("src/lib.rs")?;
        let focal = backend
            .resolve_symbol(&ctx, "entry", Some(&rel))?
            .ok_or("expected cold mock rust-analyzer to resolve entry")?;
        let edges = backend.call_edges(&ctx, &focal, SliceDirection::Outgoing)?;
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from_symbol, "entry");
        assert_eq!(edges[0].to_symbol, "helper");
        assert_eq!(edges[0].provenance, ProvenanceTier::LspVerified);
        Ok(())
    }

    #[test]
    fn typescript_native_lsp_version_parser_recognizes_v7_and_above() {
        assert!(super::is_typescript_native_lsp_version("Version 7.1.2\n"));
        assert!(!super::is_typescript_native_lsp_version("Version 5.8.3\n"));
        assert!(super::is_typescript_native_lsp_version("Version 10.0.0"));
        assert!(super::is_typescript_native_lsp_version(
            "tsgo Version 7.0.0-dev.20260301\n"
        ));
        assert!(!super::is_typescript_native_lsp_version("Version 6.9.9"));
        assert!(!super::is_typescript_native_lsp_version(""));
        assert_eq!(
            super::lsp_server_args_for_executable(
                LanguageId::TypeScript,
                LspTrustMode::Untrusted,
                std::ffi::OsStr::new("tsgo"),
            ),
            vec!["--lsp", "--stdio"]
        );
        assert_eq!(
            super::lsp_server_args_for_executable(
                LanguageId::Tsx,
                LspTrustMode::Untrusted,
                std::ffi::OsStr::new("tsc"),
            ),
            vec!["--lsp", "--stdio"]
        );
        assert_eq!(
            super::lsp_server_args_for_executable(
                LanguageId::TypeScript,
                LspTrustMode::Untrusted,
                std::ffi::OsStr::new("typescript-language-server"),
            ),
            vec!["--stdio"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn typescript_resolver_prefers_tsgo_and_tsc_v7_and_skips_legacy_tsc_v5()
    -> Result<(), Box<dyn std::error::Error>> {
        let repo = tempfile::tempdir()?;
        let bin_v5 = tempfile::tempdir()?;
        let bin_v7 = tempfile::tempdir()?;
        make_trusted_dir(bin_v5.path())?;
        make_trusted_dir(bin_v7.path())?;

        // 1. Legacy `tsc` 5.8.3 without `typescript-language-server` -> resolves to None.
        let tsc_v5 = bin_v5.path().join("tsc");
        std::fs::write(&tsc_v5, "#!/bin/sh\necho 'Version 5.8.3'\n")?;
        make_executable(&tsc_v5)?;

        let mut env_v5 = BTreeMap::new();
        env_v5.insert(
            OsString::from("PATH"),
            std::env::join_paths([bin_v5.path()])?,
        );
        let ctx_v5 = WorkspaceContext::builder(repo.path())
            .with_env_overrides(env_v5)
            .build()?;
        assert_eq!(
            resolve_trusted_lsp_executable(&ctx_v5, LanguageId::TypeScript)?,
            None
        );

        // Adding `typescript-language-server` alongside legacy `tsc` 5.8.3 falls back cleanly.
        let tsls = bin_v5.path().join("typescript-language-server");
        std::fs::write(&tsls, "#!/bin/sh\nexit 0\n")?;
        make_executable(&tsls)?;
        let fallback_exe = resolve_trusted_lsp_executable(&ctx_v5, LanguageId::TypeScript)?
            .ok_or("expected fallback to typescript-language-server")?;
        assert_eq!(
            fallback_exe.invoked_name,
            OsString::from("typescript-language-server")
        );

        // 2. Native `tsc` 7.1.2 resolves directly with `invoked_name == "tsc"`.
        let tsc_v7 = bin_v7.path().join("tsc");
        std::fs::write(&tsc_v7, "#!/bin/sh\necho 'Version 7.1.2'\n")?;
        make_executable(&tsc_v7)?;

        let mut env_v7 = BTreeMap::new();
        env_v7.insert(
            OsString::from("PATH"),
            std::env::join_paths([bin_v7.path()])?,
        );
        let ctx_v7 = WorkspaceContext::builder(repo.path())
            .with_env_overrides(env_v7)
            .build()?;
        let native_tsc = resolve_trusted_lsp_executable(&ctx_v7, LanguageId::TypeScript)?
            .ok_or("expected tsc 7.1.2 to resolve as native LSP")?;
        assert_eq!(native_tsc.invoked_name, OsString::from("tsc"));

        // 3. `tsgo` takes top precedence ahead of `tsc`.
        let tsgo = bin_v7.path().join("tsgo");
        std::fs::write(&tsgo, "#!/bin/sh\nexit 0\n")?;
        make_executable(&tsgo)?;
        let top_tsgo = resolve_trusted_lsp_executable(&ctx_v7, LanguageId::JavaScript)?
            .ok_or("expected tsgo to take top precedence")?;
        assert_eq!(top_tsgo.invoked_name, OsString::from("tsgo"));
        Ok(())
    }

    #[cfg(unix)]
    fn build_stdlib_and_collision_mock_ra_script(
        lib_uri: &str,
        alpha_uri: &str,
        beta_uri: &str,
        std_drop_uri: &str,
    ) -> String {
        format!(
            r#"#!/bin/sh
PATH="/usr/bin:/bin:$PATH"
send_msg() {{
    out_body="$1"
    out_len=$(printf '%s' "$out_body" | wc -c | tr -d ' ')
    printf 'Content-Length: %s\r\n\r\n%s' "$out_len" "$out_body"
}}
while IFS= read -r header; do
    header=$(printf '%s' "$header" | tr -d '\r')
    case "$header" in
        Content-Length:*)
            len=$(printf '%s' "$header" | cut -d: -f2 | tr -d ' ')
            ;;
        "")
            if [ -n "$len" ]; then
                body=$(dd bs=1 count="$len" 2>/dev/null)
                len=""
                case "$body" in
                    *'"method":"initialize"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":{{"capabilities":{{"callHierarchyProvider":true}}}}}}'
                        ;;
                    *'"method":"textDocument/documentSymbol"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"name":"entry","kind":12,"range":{{"start":{{"line":2,"character":0}},"end":{{"line":4,"character":1}}}},"selectionRange":{{"start":{{"line":2,"character":7}},"end":{{"line":2,"character":12}}}}}}]}}'
                        ;;
                    *'"method":"textDocument/prepareCallHierarchy"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        case "$body" in
                            *"{lib_uri}"*)
                                send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"name":"entry","kind":12,"uri":"{lib_uri}","range":{{"start":{{"line":2,"character":0}},"end":{{"line":4,"character":1}}}},"selectionRange":{{"start":{{"line":2,"character":7}},"end":{{"line":2,"character":12}}}}}}]}}'
                                ;;
                            *)
                                send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[]}}'
                                ;;
                        esac
                        ;;
                    *'"method":"callHierarchy/outgoingCalls"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"to":{{"name":"drop","kind":12,"uri":"{std_drop_uri}","range":{{"start":{{"line":10,"character":0}},"end":{{"line":12,"character":1}}}},"selectionRange":{{"start":{{"line":10,"character":7}},"end":{{"line":10,"character":11}}}}}},"fromRanges":[]}},{{"to":{{"name":"parse","kind":12,"uri":"{alpha_uri}","range":{{"start":{{"line":0,"character":0}},"end":{{"line":2,"character":1}}}},"selectionRange":{{"start":{{"line":0,"character":7}},"end":{{"line":0,"character":12}}}}}},"fromRanges":[]}},{{"to":{{"name":"parse","kind":12,"uri":"{beta_uri}","range":{{"start":{{"line":0,"character":0}},"end":{{"line":2,"character":1}}}},"selectionRange":{{"start":{{"line":0,"character":7}},"end":{{"line":0,"character":12}}}}}},"fromRanges":[]}}]}}'
                        ;;
                    *'"method":"shutdown"'*)
                        exit 0
                        ;;
                    *'"id":'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[]}}'
                        ;;
                esac
            fi
            ;;
    esac
done
"#
        )
    }

    #[cfg(unix)]
    #[test]
    fn call_edges_filters_external_stdlib_uris_and_disambiguates_same_named_cross_file_callees()
    -> Result<(), Box<dyn std::error::Error>> {
        let repo = tempfile::tempdir()?;
        let external_std = tempfile::tempdir()?;
        let safe_bin = tempfile::tempdir()?;
        make_trusted_dir(safe_bin.path())?;

        std::fs::create_dir_all(repo.path().join("src"))?;
        std::fs::write(
            repo.path().join("src/alpha.rs"),
            "pub fn parse() -> u32 {\n    11\n}\n",
        )?;
        std::fs::write(
            repo.path().join("src/beta.rs"),
            "pub fn parse() -> u32 {\n    22\n}\n",
        )?;
        std::fs::write(
            repo.path().join("src/lib.rs"),
            "mod alpha;\nmod beta;\npub fn entry() -> u32 {\n    alpha::parse() + beta::parse()\n}\n",
        )?;

        let canonical_repo = std::fs::canonicalize(repo.path())?;
        let lib_uri =
            crate::semantic::lsp_protocol::path_to_file_uri(&canonical_repo.join("src/lib.rs"));
        let alpha_uri =
            crate::semantic::lsp_protocol::path_to_file_uri(&canonical_repo.join("src/alpha.rs"));
        let beta_uri =
            crate::semantic::lsp_protocol::path_to_file_uri(&canonical_repo.join("src/beta.rs"));
        let std_drop_uri = crate::semantic::lsp_protocol::path_to_file_uri(
            &external_std.path().join("core/mem/mod.rs"),
        );

        let script = build_stdlib_and_collision_mock_ra_script(
            &lib_uri,
            &alpha_uri,
            &beta_uri,
            &std_drop_uri,
        );

        let ra_path = safe_bin.path().join("rust-analyzer");
        std::fs::write(&ra_path, script)?;
        make_executable(&ra_path)?;

        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            std::env::join_paths([safe_bin.path(), Path::new("/usr/bin"), Path::new("/bin")])?,
        );
        let ctx = WorkspaceContext::builder(repo.path())
            .with_env_overrides(env)
            .build()?;

        let backend = HeadlessLspBackend::for_language(LanguageId::Rust);
        let rel = RelPath::parse("src/lib.rs")?;
        let focal = backend
            .resolve_symbol(&ctx, "entry", Some(&rel))?
            .ok_or("expected entry to resolve")?;
        let edges = backend.call_edges(&ctx, &focal, SliceDirection::Outgoing)?;

        // External `core::mem::drop` MUST be filtered out; both `src/alpha.rs::parse` and
        // `src/beta.rs::parse` MUST survive as distinct edges and resolve to their distinct files!
        assert_eq!(edges.len(), 2, "unexpected edges: {edges:?}");
        assert!(!edges.iter().any(|e| e.to_symbol.contains("drop")));

        let resolved_0 = backend
            .resolve_symbol(&ctx, &edges[0].to_symbol, None)?
            .ok_or("expected first parse callee to resolve")?;
        let resolved_1 = backend
            .resolve_symbol(&ctx, &edges[1].to_symbol, None)?
            .ok_or("expected second parse callee to resolve")?;
        let mut paths = [resolved_0.path.as_str(), resolved_1.path.as_str()];
        paths.sort_unstable();
        assert_eq!(paths, ["src/alpha.rs", "src/beta.rs"]);
        Ok(())
    }
}
