//! Capability-confined, `TOCTOU`-free `.gitignore`-faithful workspace walker
//! and `list_files` (`#7a`) execution engine.
//!
//! Traverses workspace directories exclusively through [`ConfinedWorkspace`]
//! (`cap_std::fs::Dir::entries` + `FollowSymlinks::No` / `open_dir_nofollow`),
//! never invoking external binaries or raw `std::fs` path walkers.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read as _};
use std::path::Path;

use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};

use crate::error::AxError;
use crate::fs::{
    BINARY_SNIFF_WINDOW_BYTES, ConfinedWorkspace, IO_CHUNK_BYTES, VirtualFileState, VirtualOverlay,
};
use crate::tools::contracts::{FileListEntry, ListFilesInput, ListFilesOutput};
use crate::types::{LanguageId, RelPath};

/// Default maximum number of file entries returned by [`list_files`].
pub const DEFAULT_MAX_ENTRIES: u32 = 5_000;

/// Maximum byte size allowed for a single `.gitignore`, `.ignore`, or `.git/info/exclude` file (`4 MiB`).
const MAX_IGNORE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Configuration controlling confined workspace directory traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkOptions {
    /// Optional workspace-relative subdirectory root.
    pub root_subdir: Option<RelPath>,
    /// Optional include glob patterns.
    pub include_globs: Vec<String>,
    /// Optional exclude glob patterns.
    pub exclude_globs: Vec<String>,
    /// Optional maximum traversal depth relative to the walk root (`1` = direct children).
    pub max_depth: Option<u32>,
    /// Optional entry cap (`None` = unlimited during internal collection).
    pub max_entries: Option<u32>,
    /// Whether to honor `.git/info/exclude`, `.gitignore`, and `.ignore` rules.
    pub respect_gitignore: bool,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            root_subdir: None,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
            max_depth: None,
            max_entries: Some(DEFAULT_MAX_ENTRIES),
            respect_gitignore: true,
        }
    }
}

/// Deterministic metadata entry produced by [`walk_workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedFile {
    /// Validated workspace-relative `POSIX` path.
    pub path: RelPath,
    /// File length in bytes (reflects staged [`VirtualOverlay`] content when modified).
    pub byte_len: u64,
    /// Detected source language from file extension, if recognized.
    pub language: Option<LanguageId>,
    /// Known lowercase 8-character `BLAKE3` prefix when already available (e.g., from overlay).
    pub blake3_8: Option<String>,
}

/// Result returned by [`walk_workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkResult {
    /// Returned entries in deterministic lexicographic `POSIX` [`RelPath`] order.
    pub files: Vec<WalkedFile>,
    /// Total matched file count prior to `max_entries` truncation.
    pub total_matched: u32,
    /// `true` when `total_matched` exceeded `max_entries`.
    pub truncated: bool,
}

/// Single compiled ignore-file matcher scoped to a workspace-relative directory prefix.
#[derive(Debug, Clone)]
struct ScopedIgnore {
    /// Empty string for workspace root, or normalized directory path (e.g., `"src/nested"`).
    base_dir: String,
    matcher: Gitignore,
}

/// Explicit heap worklist frame preventing recursion stack overflow on deep directory trees
/// while keeping open directory descriptors bounded to `O(1)`.
#[derive(Debug, Clone)]
struct WalkFrame {
    rel_dir: String,
    depth: u32,
    ignore_stack: Vec<ScopedIgnore>,
}

/// Sound literal directory-prefix filter derived from `include_globs`.
///
/// Prunes disjoint directory subtrees before opening their directory descriptors when every
/// configured include glob begins with at least one concrete literal directory segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludePrefixPruner {
    prefixes: Vec<String>,
}

impl IncludePrefixPruner {
    /// Builds a sound directory-prefix pruner from `include_globs`.
    ///
    /// Returns `None` (disabling subtree pruning) whenever `include_globs` is empty or any
    /// pattern begins with a glob wildcard so no valid matches can ever be dropped. Root-level
    /// filename literals containing no `'/'` and no glob wildcards (e.g. `"Cargo.toml"`) match
    /// exclusively at workspace root `""` (depth `0`) and prune subdirectories unless another
    /// glob allows deeper paths.
    #[must_use]
    pub fn from_globs(include_globs: &[String]) -> Option<Self> {
        if include_globs.is_empty() {
            return None;
        }

        let mut prefixes = Vec::with_capacity(include_globs.len());
        for raw in include_globs {
            let mut trimmed = raw.as_str();
            while let Some(rest) = trimmed.strip_prefix("./") {
                trimmed = rest;
            }
            if !trimmed.is_empty() && !trimmed.contains(['/', '\\']) && !is_glob_pattern(trimmed) {
                continue;
            }
            let trimmed = trimmed.trim_end_matches('/');
            let segments: Vec<&str> = trimmed.split('/').filter(|seg| !seg.is_empty()).collect();
            if segments.is_empty() {
                return None;
            }

            let wildcard_idx = segments
                .iter()
                .position(|seg| is_glob_pattern(seg))
                .unwrap_or_else(|| segments.len().saturating_sub(1));
            if wildcard_idx == 0 {
                return None;
            }

            let prefix_segments = segments.get(..wildcard_idx)?;
            prefixes.push(prefix_segments.join("/"));
        }

        prefixes.sort();
        prefixes.dedup();
        Some(Self { prefixes })
    }

    /// Returns `true` when `candidate_rel_dir` is the workspace root (`""`), matches a
    /// required prefix, is an ancestor of a required prefix, or is a descendant of a
    /// required prefix.
    #[must_use]
    pub fn allows_dir(&self, candidate_rel_dir: &str) -> bool {
        if candidate_rel_dir.is_empty() {
            return true;
        }
        self.prefixes.iter().any(|prefix| {
            candidate_rel_dir == prefix
                || is_dir_ancestor_of(candidate_rel_dir, prefix)
                || is_dir_ancestor_of(prefix, candidate_rel_dir)
        })
    }
}

fn is_dir_ancestor_of(ancestor: &str, descendant: &str) -> bool {
    descendant
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` when `rel_path` starts with the `.cargo-home` path segment
/// (case-insensitively).
fn is_rooted_in_cargo_home(rel_path: &str) -> bool {
    rel_path
        .split('/')
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case(".cargo-home"))
}

/// Returns `true` when `segment` is a default-skipped local cache directory
/// (`.cargo-home`) and the walk is not explicitly rooted inside `.cargo-home`.
fn is_default_skipped_cache_dir(segment: &str, walk_start_rel: &str) -> bool {
    segment.eq_ignore_ascii_case(".cargo-home") && !is_rooted_in_cargo_home(walk_start_rel)
}

/// Returns `true` when `name` names a protected VCS or index directory that must
/// unconditionally be excluded from directory walks.
#[must_use]
pub const fn is_protected_dir_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case(".jj")
        || name.eq_ignore_ascii_case(".hg")
        || name.eq_ignore_ascii_case(".aemacs-index")
}

/// Returns `true` when `raw` contains glob wildcard metacharacters (`*`, `?`, `[`, `]`, `{`, `}`).
#[must_use]
pub fn is_glob_pattern(raw: &str) -> bool {
    raw.contains(['*', '?', '[', ']', '{', '}'])
}

/// Detects the [`LanguageId`] of `rel_path` from its filename extension, if recognized.
#[must_use]
pub fn detect_language(rel_path: &RelPath) -> Option<LanguageId> {
    Path::new(rel_path.as_str())
        .extension()
        .and_then(|ext| ext.to_str())
        .and_then(LanguageId::from_extension)
}

/// Lists workspace files matching [`ListFilesInput`] through `workspace`.
///
/// # Errors
///
/// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if `root_subdir` escapes workspace
///   confinement or traverses a symbolic link.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if `root_subdir` does not exist.
/// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) if `root_subdir` is not a directory.
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if any glob pattern is invalid.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unexpected OS I/O errors.
pub fn list_files(
    workspace: &ConfinedWorkspace,
    input: &ListFilesInput,
) -> Result<ListFilesOutput, AxError> {
    list_files_with_overlay(workspace, None, input)
}

/// Lists workspace files matching [`ListFilesInput`] with read-through visibility into `overlay`.
///
/// # Errors
///
/// Returns the same error taxonomy as [`list_files`].
pub fn list_files_with_overlay(
    workspace: &ConfinedWorkspace,
    overlay: Option<&VirtualOverlay>,
    input: &ListFilesInput,
) -> Result<ListFilesOutput, AxError> {
    let root_subdir = match input.root_subdir.as_deref() {
        Some(raw) => Some(RelPath::parse(raw)?),
        None => None,
    };

    let options = WalkOptions {
        root_subdir,
        include_globs: input.include_globs.clone().unwrap_or_default(),
        exclude_globs: input.exclude_globs.clone().unwrap_or_default(),
        max_depth: input.max_depth,
        max_entries: Some(input.max_entries.unwrap_or(DEFAULT_MAX_ENTRIES)),
        respect_gitignore: input.respect_gitignore.unwrap_or(true),
    };

    let walked = walk_workspace(workspace, overlay, &options)?;
    let entries = walked
        .files
        .into_iter()
        .map(|file| FileListEntry {
            path: file.path.as_str().to_owned(),
            byte_len: file.byte_len,
            language: file.language,
            blake3_8: file.blake3_8,
        })
        .collect();

    Ok(ListFilesOutput {
        entries,
        total_matched: walked.total_matched,
        truncated: walked.truncated,
    })
}

/// Walks the confined workspace according to `options`, optionally merging staged [`VirtualOverlay`]
/// entries for read-your-own-writes consistency.
///
/// # Errors
///
/// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if `options.root_subdir` traverses a
///   symbolic link.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if `options.root_subdir` does not exist.
/// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) if `options.root_subdir` is not a
///   directory.
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if any include/exclude glob fails to
///   compile.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unexpected OS I/O errors.
pub fn walk_workspace(
    workspace: &ConfinedWorkspace,
    overlay: Option<&VirtualOverlay>,
    options: &WalkOptions,
) -> Result<WalkResult, AxError> {
    let include_set = compile_optional_globset(&options.include_globs, "include_globs")?;
    let exclude_set = compile_optional_globset(&options.exclude_globs, "exclude_globs")?;
    let include_pruner = IncludePrefixPruner::from_globs(&options.include_globs);

    for raw in &options.include_globs {
        let normalized = raw.strip_prefix("./").unwrap_or(raw);
        if !is_glob_pattern(normalized)
            && let Ok(rel) = RelPath::parse(normalized)
        {
            workspace.verify_no_symlinks_on_existing_prefix(&rel)?;
        }
    }

    let mut ignore_stack = Vec::new();
    let root_dir_ref = workspace.root_dir().as_ref();

    if options.respect_gitignore {
        load_root_exclude_matcher(root_dir_ref, &mut ignore_stack)?;
        load_dir_ignore_matchers(root_dir_ref, "", overlay, false, &mut ignore_stack)?;
    }

    let (start_rel, root_blocked) = if let Some(sub) = options.root_subdir.as_ref() {
        resolve_walk_subdir(
            root_dir_ref,
            sub,
            options.respect_gitignore,
            overlay,
            &mut ignore_stack,
        )?
    } else {
        (String::new(), false)
    };

    if root_blocked {
        return Ok(WalkResult {
            files: Vec::new(),
            total_matched: 0,
            truncated: false,
        });
    }

    let eval_ctx = WalkEvalContext {
        start_rel: &start_rel,
        respect_gitignore: options.respect_gitignore,
        include_set: include_set.as_ref(),
        exclude_set: exclude_set.as_ref(),
        include_pruner: include_pruner.as_ref(),
    };

    let mut matched: BTreeMap<RelPath, WalkedFile> = BTreeMap::new();
    let initial_frame = WalkFrame {
        rel_dir: start_rel.clone(),
        depth: 0,
        ignore_stack,
    };
    execute_walk_worklist(
        root_dir_ref,
        overlay,
        options.max_depth,
        &eval_ctx,
        initial_frame,
        &mut matched,
    )?;

    if let Some(ov) = overlay {
        merge_overlay_entries(
            workspace,
            ov,
            &start_rel,
            options,
            include_set.as_ref(),
            exclude_set.as_ref(),
            &mut matched,
        )?;
    }

    let total_matched = u32::try_from(matched.len()).unwrap_or(u32::MAX);
    let (files, truncated) = match options.max_entries {
        Some(limit) => {
            let cap = usize::try_from(limit).unwrap_or(usize::MAX);
            let truncated = matched.len() > cap;
            let files = matched.into_values().take(cap).collect();
            (files, truncated)
        }
        None => (matched.into_values().collect(), false),
    };

    Ok(WalkResult {
        files,
        total_matched,
        truncated,
    })
}

/// Executes iterative depth-first traversal with lazy directory opening so at most `O(1)`
/// directory descriptors are simultaneously open across arbitrarily wide trees.
fn execute_walk_worklist(
    root_dir_ref: &Dir,
    overlay: Option<&VirtualOverlay>,
    max_depth: Option<u32>,
    eval_ctx: &WalkEvalContext<'_>,
    initial_frame: WalkFrame,
    matched: &mut BTreeMap<RelPath, WalkedFile>,
) -> Result<(), AxError> {
    let mut worklist = vec![initial_frame];

    while let Some(frame) = worklist.pop() {
        let next_depth = frame.depth.saturating_add(1);
        if max_depth.is_some_and(|limit| next_depth > limit) {
            continue;
        }

        let skip_permission_denied = frame.depth > 0;
        let owned_frame_dir = if frame.rel_dir.is_empty() {
            None
        } else {
            let Some(dir) =
                open_frame_dir_nofollow(root_dir_ref, &frame.rel_dir, skip_permission_denied)?
            else {
                continue;
            };
            Some(dir)
        };
        let active_dir_ref = owned_frame_dir.as_ref().unwrap_or(root_dir_ref);

        let mut active_stack = frame.ignore_stack;
        if eval_ctx.respect_gitignore && frame.depth > 0 {
            load_dir_ignore_matchers(
                active_dir_ref,
                &frame.rel_dir,
                overlay,
                true,
                &mut active_stack,
            )?;
        }

        let child_dir_rels = visit_walk_dir(
            active_dir_ref,
            &frame.rel_dir,
            &active_stack,
            eval_ctx,
            skip_permission_denied,
            matched,
        )?;

        // Explicitly close the active directory descriptor before pushing child frames so
        // simultaneously open directory descriptors remain bounded to O(1).
        drop(owned_frame_dir);

        // Push in reverse so pop() visits subdirectories in lexicographic order.
        for child_rel_dir in child_dir_rels.into_iter().rev() {
            worklist.push(WalkFrame {
                rel_dir: child_rel_dir,
                depth: next_depth,
                ignore_stack: active_stack.clone(),
            });
        }
    }

    Ok(())
}

/// Shared read-only traversal filters passed to [`visit_walk_dir`].
struct WalkEvalContext<'a> {
    start_rel: &'a str,
    respect_gitignore: bool,
    include_set: Option<&'a GlobSet>,
    exclude_set: Option<&'a GlobSet>,
    include_pruner: Option<&'a IncludePrefixPruner>,
}

/// Lazily opens a relative directory path component-by-component without following symlinks,
/// replacing the intermediate directory descriptor in place so at most one owned descriptor
/// is held at a time.
///
/// Returns `Ok(None)` if any segment vanished, was concurrently swapped to a symlink or
/// non-directory, or denied permissions at `depth > 0` during workspace traversal.
fn open_frame_dir_nofollow(
    root_dir: &Dir,
    rel_dir: &str,
    skip_permission_denied: bool,
) -> Result<Option<Dir>, AxError> {
    let mut owned_cur: Option<Dir> = None;
    for segment in rel_dir.split('/') {
        let parent = owned_cur.as_ref().unwrap_or(root_dir);
        let Some(next) =
            open_subdir_nofollow_skip_symlink(parent, segment, skip_permission_denied)?
        else {
            return Ok(None);
        };
        owned_cur = Some(next);
    }
    Ok(owned_cur)
}

fn collect_sorted_dir_entries(
    dir: &Dir,
    rel_dir: &str,
    skip_permission_denied: bool,
) -> Result<Vec<(String, cap_std::fs::FileType)>, AxError> {
    let entries = match dir.entries() {
        Ok(iter) => iter,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || (skip_permission_denied && err.kind() == io::ErrorKind::PermissionDenied) =>
        {
            return Ok(Vec::new());
        }
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to read directory '{rel_dir}': {err}"),
            });
        }
    };

    let mut child_names = Vec::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || (skip_permission_denied
                        && err.kind() == io::ErrorKind::PermissionDenied) =>
            {
                continue;
            }
            Err(err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to iterate directory entry under '{rel_dir}': {err}"),
                });
            }
        };

        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };

        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || (skip_permission_denied
                        && err.kind() == io::ErrorKind::PermissionDenied) =>
            {
                continue;
            }
            Err(err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to inspect file type for '{name}': {err}"),
                });
            }
        };

        // Wildcard traversal MUST skip symbolic links safely without failing the walk.
        if file_type.is_symlink() {
            continue;
        }

        child_names.push((name, file_type));
    }

    child_names.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(child_names)
}

fn visit_walk_dir(
    dir: &Dir,
    rel_dir: &str,
    active_stack: &[ScopedIgnore],
    ctx: &WalkEvalContext<'_>,
    skip_permission_denied: bool,
    matched: &mut BTreeMap<RelPath, WalkedFile>,
) -> Result<Vec<String>, AxError> {
    let child_names = collect_sorted_dir_entries(dir, rel_dir, skip_permission_denied)?;
    let mut child_dir_rels = Vec::new();

    for (name, file_type) in child_names {
        if is_protected_dir_name(&name) {
            continue;
        }

        let child_rel_str = join_rel(rel_dir, &name);

        if file_type.is_dir() {
            if is_default_skipped_cache_dir(&name, ctx.start_rel) {
                continue;
            }
            if ctx.respect_gitignore && is_ignored(active_stack, &child_rel_str, true) {
                continue;
            }
            if ctx
                .include_pruner
                .is_some_and(|pruner| !pruner.allows_dir(&child_rel_str))
            {
                continue;
            }
            child_dir_rels.push(child_rel_str);
        } else if file_type.is_file() {
            if ctx.respect_gitignore && is_ignored(active_stack, &child_rel_str, false) {
                continue;
            }

            let Ok(rel_path) = RelPath::parse(&child_rel_str) else {
                continue;
            };

            if !matches_glob_filters(rel_path.as_str(), ctx.include_set, ctx.exclude_set) {
                continue;
            }

            // Re-verify via no-follow lstat to stay TOCTOU-free even under concurrent swaps.
            let meta = match dir.symlink_metadata(&name) {
                Ok(meta) => meta,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(AxError::InternalIoOrIndexError {
                        message: format!("failed to stat file '{}': {err}", rel_path.as_str()),
                    });
                }
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }

            let language = detect_language(&rel_path);
            matched.insert(
                rel_path.clone(),
                WalkedFile {
                    path: rel_path,
                    byte_len: meta.len(),
                    language,
                    blake3_8: None,
                },
            );
        }
    }

    Ok(child_dir_rels)
}

/// Expands mixed explicit paths and wildcard glob patterns into a deduplicated,
/// lexicographically sorted list of workspace-relative [`RelPath`]s.
///
/// Rules enforced:
/// - Explicit non-wildcard file paths ALWAYS resolve directly without `.gitignore` filtering
///   even when `respect_gitignore` is `true`.
/// - Explicit symlink targets fail closed with [`AxError::ConfinementViolation`] (`exit 3`).
/// - Missing explicit paths fail with [`AxError::TargetNotFound`] (`exit 6`).
/// - Wildcard glob patterns walk via [`walk_workspace`], safely skipping symlinks, honoring
///   `respect_gitignore`, and unconditionally excluding `.git`, `.jj`, `.hg`, and `.aemacs-index`.
///
/// # Errors
///
/// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any explicit path or glob pattern
///   escapes workspace confinement, or if an explicit path traverses/targets a symbolic link.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if an explicit non-wildcard path does not exist.
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if a glob pattern fails to compile.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unexpected OS I/O errors.
pub fn resolve_paths_or_globs(
    workspace: &ConfinedWorkspace,
    overlay: Option<&VirtualOverlay>,
    paths_or_globs: &[String],
    respect_gitignore: bool,
) -> Result<Vec<RelPath>, AxError> {
    let mut resolved = BTreeSet::new();
    let mut wildcard_globs = Vec::new();

    for raw in paths_or_globs {
        if is_glob_pattern(raw) {
            validate_confined_glob(raw)?;
            wildcard_globs.push(raw.clone());
            continue;
        }

        let rel = RelPath::parse(raw)?;
        if overlay.is_some_and(|ov| ov.get(&rel).is_some()) {
            resolved.insert(rel);
            continue;
        }

        let kind = inspect_explicit_target(workspace, &rel)?;
        match kind {
            ExplicitTargetKind::File => {
                resolved.insert(rel);
            }
            ExplicitTargetKind::Directory => {
                let sub_walk = walk_workspace(
                    workspace,
                    overlay,
                    &WalkOptions {
                        root_subdir: Some(rel),
                        include_globs: Vec::new(),
                        exclude_globs: Vec::new(),
                        max_depth: None,
                        max_entries: None,
                        respect_gitignore,
                    },
                )?;
                for entry in sub_walk.files {
                    resolved.insert(entry.path);
                }
            }
        }
    }

    if !wildcard_globs.is_empty() {
        let walked = walk_workspace(
            workspace,
            overlay,
            &WalkOptions {
                root_subdir: None,
                include_globs: wildcard_globs,
                exclude_globs: Vec::new(),
                max_depth: None,
                max_entries: None,
                respect_gitignore,
            },
        )?;
        for entry in walked.files {
            resolved.insert(entry.path);
        }
    }

    Ok(resolved.into_iter().collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExplicitTargetKind {
    File,
    Directory,
}

/// Validates an explicit target path component-by-component without following symlinks.
fn inspect_explicit_target(
    workspace: &ConfinedWorkspace,
    rel_path: &RelPath,
) -> Result<ExplicitTargetKind, AxError> {
    let mut segments = rel_path.as_str().split('/').peekable();
    let mut current =
        workspace
            .root_dir()
            .try_clone()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!(
                    "failed to clone workspace root directory handle for '{}': {err}",
                    rel_path.as_str()
                ),
            })?;

    while let Some(segment) = segments.next() {
        let is_last = segments.peek().is_none();
        let meta = current.symlink_metadata(segment).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AxError::TargetNotFound {
                    target: rel_path.as_str().to_owned(),
                }
            } else {
                AxError::InternalIoOrIndexError {
                    message: format!(
                        "failed to inspect segment '{segment}' of '{}': {err}",
                        rel_path.as_str()
                    ),
                }
            }
        })?;

        if meta.file_type().is_symlink() {
            return Err(AxError::ConfinementViolation {
                path: rel_path.as_str().to_owned(),
                reason: format!("symbolic link component '{segment}' is prohibited"),
            });
        }

        if is_last {
            if meta.file_type().is_dir() {
                return Ok(ExplicitTargetKind::Directory);
            }
            if meta.file_type().is_file() {
                return Ok(ExplicitTargetKind::File);
            }
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "target '{}' is neither a regular file nor a directory",
                    rel_path.as_str()
                ),
            });
        }

        if !meta.file_type().is_dir() {
            return Err(AxError::TargetNotFound {
                target: rel_path.as_str().to_owned(),
            });
        }

        current = open_subdir_nofollow_strict(&current, segment, rel_path)?;
    }

    Err(AxError::TargetNotFound {
        target: rel_path.as_str().to_owned(),
    })
}

/// Resolves an explicit `root_subdir` component-by-component without following symlinks,
/// loading ancestor ignore files along the way when `respect_gitignore` is `true`.
///
/// Drops the temporary validation directory descriptor immediately before returning
/// `(normalized_rel_dir, blocked_by_protected_or_gitignore)`.
fn resolve_walk_subdir(
    root_dir: &Dir,
    subdir: &RelPath,
    respect_gitignore: bool,
    overlay: Option<&VirtualOverlay>,
    ignore_stack: &mut Vec<ScopedIgnore>,
) -> Result<(String, bool), AxError> {
    let mut owned_current: Option<Dir> = None;
    let mut current_rel = String::new();
    let mut blocked = false;

    for segment in subdir.as_str().split('/') {
        let parent_dir = owned_current.as_ref().unwrap_or(root_dir);
        let meta = parent_dir.symlink_metadata(segment).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AxError::TargetNotFound {
                    target: subdir.as_str().to_owned(),
                }
            } else {
                AxError::InternalIoOrIndexError {
                    message: format!(
                        "failed to inspect root_subdir segment '{segment}' of '{}': {err}",
                        subdir.as_str()
                    ),
                }
            }
        })?;

        if meta.file_type().is_symlink() {
            return Err(AxError::ConfinementViolation {
                path: subdir.as_str().to_owned(),
                reason: format!("symbolic link component '{segment}' is prohibited"),
            });
        }
        if !meta.file_type().is_dir() {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!("root_subdir '{}' is not a directory", subdir.as_str()),
            });
        }

        current_rel = join_rel(&current_rel, segment);
        if is_protected_dir_name(segment)
            || (respect_gitignore && is_ignored(ignore_stack, &current_rel, true))
        {
            blocked = true;
        }

        let next = open_subdir_nofollow_strict(parent_dir, segment, subdir)?;
        owned_current = Some(next);
        if respect_gitignore
            && !blocked
            && let Some(dir) = owned_current.as_ref()
        {
            load_dir_ignore_matchers(dir, &current_rel, overlay, false, ignore_stack)?;
        }
    }

    drop(owned_current);
    Ok((current_rel, blocked))
}

/// Merges staged [`VirtualOverlay`] files into `matched` so newly created or modified
/// staged buffers are immediately visible to `list_files`, `read_many_files`, and `grep_search`.
fn merge_overlay_entries(
    workspace: &ConfinedWorkspace,
    overlay: &VirtualOverlay,
    start_rel: &str,
    options: &WalkOptions,
    include_set: Option<&GlobSet>,
    exclude_set: Option<&GlobSet>,
    matched: &mut BTreeMap<RelPath, WalkedFile>,
) -> Result<(), AxError> {
    let prefix_with_slash = if start_rel.is_empty() {
        String::new()
    } else {
        format!("{start_rel}/")
    };

    for (rel_path, state) in overlay.entries() {
        let VirtualFileState::Modified {
            staged_content,
            post_blake3_8,
            ..
        } = state;

        let staged_len = u64::try_from(staged_content.len()).unwrap_or(u64::MAX);

        if let Some(existing) = matched.get_mut(rel_path) {
            existing.byte_len = staged_len;
            existing.blake3_8 = Some(post_blake3_8.clone());
            continue;
        }

        // Only consider staged entries inside start_rel.
        let relative_under_start = if prefix_with_slash.is_empty() {
            rel_path.as_str()
        } else {
            let Some(stripped) = rel_path.as_str().strip_prefix(&prefix_with_slash) else {
                continue;
            };
            stripped
        };

        if rel_path.as_str().split('/').any(is_protected_dir_name) {
            continue;
        }

        if !is_rooted_in_cargo_home(start_rel)
            && rel_path
                .as_str()
                .split('/')
                .any(|seg| seg.eq_ignore_ascii_case(".cargo-home"))
        {
            continue;
        }

        let depth = u32::try_from(relative_under_start.split('/').count()).unwrap_or(u32::MAX);
        if options.max_depth.is_some_and(|limit| depth > limit) {
            continue;
        }

        if !matches_glob_filters(rel_path.as_str(), include_set, exclude_set) {
            continue;
        }

        if options.respect_gitignore
            && is_path_ignored_from_root(workspace.root_dir().as_ref(), rel_path, Some(overlay))?
        {
            continue;
        }

        matched.insert(
            rel_path.clone(),
            WalkedFile {
                path: rel_path.clone(),
                byte_len: staged_len,
                language: detect_language(rel_path),
                blake3_8: Some(post_blake3_8.clone()),
            },
        );
    }

    Ok(())
}

/// Evaluates whether a path (possibly with newly staged non-existent parent dirs) is ignored
/// Checks whether an overlay file path (whose intermediate directories may not exist on disk) is
/// ignored by stacked `.git/info/exclude`, `.gitignore`, and `.ignore` rules from the workspace root.
fn is_path_ignored_from_root(
    root_dir: &Dir,
    rel_path: &RelPath,
    overlay: Option<&VirtualOverlay>,
) -> Result<bool, AxError> {
    let mut stack = Vec::new();
    load_root_exclude_matcher(root_dir, &mut stack)?;
    load_dir_ignore_matchers(root_dir, "", overlay, false, &mut stack)?;

    let mut current_dir: Option<Dir> =
        Some(
            root_dir
                .try_clone()
                .map_err(|err| AxError::InternalIoOrIndexError {
                    message: format!("failed to clone workspace root directory handle: {err}"),
                })?,
        );
    let mut current_rel = String::new();

    let segments: Vec<&str> = rel_path.as_str().split('/').collect();
    for (idx, segment) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        current_rel = join_rel(&current_rel, segment);

        if is_ignored(&stack, &current_rel, !is_last) {
            return Ok(true);
        }

        if !is_last
            && let Some(dir) = current_dir.as_ref()
            && let Some(sub) = open_subdir_nofollow_skip_symlink(dir, segment, true)?
        {
            load_dir_ignore_matchers(&sub, &current_rel, overlay, true, &mut stack)?;
            current_dir = Some(sub);
        } else if !is_last {
            current_dir = None;
        }
    }

    Ok(false)
}

/// Loads `.git/info/exclude` strictly through the confined workspace root without following
/// symlinks.
fn load_root_exclude_matcher(root_dir: &Dir, stack: &mut Vec<ScopedIgnore>) -> Result<(), AxError> {
    let Some(git_dir) = open_subdir_nofollow_skip_symlink(root_dir, ".git", true)? else {
        return Ok(());
    };
    let Some(info_dir) = open_subdir_nofollow_skip_symlink(&git_dir, "info", true)? else {
        return Ok(());
    };
    if let Some(content) = read_ignore_file_confined(&info_dir, "exclude", true)?
        && let Some(matcher) = compile_gitignore_rules(&content)
    {
        stack.push(ScopedIgnore {
            base_dir: String::new(),
            matcher,
        });
    }
    Ok(())
}

/// Loads `.gitignore` and `.ignore` (in precedence order: `.ignore` overrides `.gitignore`)
/// from a single confined directory handle (checking `overlay` first if present).
fn load_dir_ignore_matchers(
    dir: &Dir,
    rel_dir: &str,
    overlay: Option<&VirtualOverlay>,
    skip_permission_denied: bool,
    stack: &mut Vec<ScopedIgnore>,
) -> Result<(), AxError> {
    for filename in [".gitignore", ".ignore"] {
        let content = load_ignore_text(dir, rel_dir, filename, overlay, skip_permission_denied)?;
        if let Some(text) = content
            && let Some(matcher) = compile_gitignore_rules(&text)
        {
            stack.push(ScopedIgnore {
                base_dir: rel_dir.to_owned(),
                matcher,
            });
        }
    }
    Ok(())
}

fn load_ignore_text(
    dir: &Dir,
    rel_dir: &str,
    filename: &str,
    overlay: Option<&VirtualOverlay>,
    skip_permission_denied: bool,
) -> Result<Option<String>, AxError> {
    if let Some(ov) = overlay {
        let full_rel = join_rel(rel_dir, filename);
        if let Ok(rel_path) = RelPath::parse(&full_rel)
            && let Some(VirtualFileState::Modified { staged_content, .. }) = ov.get(&rel_path)
        {
            return Ok(Some(staged_content.clone()));
        }
    }
    read_ignore_file_confined(dir, filename, skip_permission_denied)
}

/// Reads an ignore file in `64 KiB` chunks without following symlinks, returning `Ok(None)`
/// if the file is absent, is a symlink/non-regular file, exceeds [`MAX_IGNORE_FILE_BYTES`],
/// or is binary/non-`UTF-8`.
fn read_ignore_file_confined(
    dir: &Dir,
    filename: &str,
    skip_permission_denied: bool,
) -> Result<Option<String>, AxError> {
    let meta = match dir.symlink_metadata(filename) {
        Ok(meta) => meta,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || (skip_permission_denied && err.kind() == io::ErrorKind::PermissionDenied) =>
        {
            return Ok(None);
        }
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to inspect ignore file '{filename}': {err}"),
            });
        }
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(None);
    }

    let mut opts = OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    let mut file = match dir.open_with(filename, &opts) {
        Ok(file) => file,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || (skip_permission_denied && err.kind() == io::ErrorKind::PermissionDenied) =>
        {
            return Ok(None);
        }
        Err(err) => {
            // Concurrent swap to symlink or permission issue on ignore file: skip safely if symlink.
            if dir
                .symlink_metadata(filename)
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                return Ok(None);
            }
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to open ignore file '{filename}': {err}"),
            });
        }
    };

    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    let mut raw = Vec::new();
    let mut sniffed = 0_usize;

    loop {
        let read_len = match file.read(&mut chunk) {
            Ok(n) => n,
            Err(err) if skip_permission_denied && err.kind() == io::ErrorKind::PermissionDenied => {
                return Ok(None);
            }
            Err(err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to read ignore file '{filename}': {err}"),
                });
            }
        };
        if read_len == 0 {
            break;
        }
        let slice = chunk.get(..read_len).unwrap_or(&[]);
        if sniffed < BINARY_SNIFF_WINDOW_BYTES {
            let window_end = BINARY_SNIFF_WINDOW_BYTES
                .saturating_sub(sniffed)
                .min(read_len);
            if slice.get(..window_end).is_some_and(|w| w.contains(&0_u8)) {
                return Ok(None);
            }
            sniffed = sniffed.saturating_add(read_len);
        }
        if raw.len().saturating_add(read_len) > MAX_IGNORE_FILE_BYTES {
            return Ok(None);
        }
        raw.extend_from_slice(slice);
    }

    Ok(String::from_utf8(raw).ok())
}

/// Compiles ignore rules from text using [`GitignoreBuilder`] rooted at `"."`.
fn compile_gitignore_rules(content: &str) -> Option<Gitignore> {
    let mut builder = GitignoreBuilder::new(".");
    let mut added_any = false;
    for (idx, raw_line) in content.lines().enumerate() {
        let line = if idx == 0 {
            raw_line.strip_prefix('\u{feff}').unwrap_or(raw_line)
        } else {
            raw_line
        };
        if builder.add_line(None, line).is_ok() {
            added_any = true;
        }
    }
    if !added_any {
        return None;
    }
    builder.build().ok().filter(|gi| !gi.is_empty())
}

/// Evaluates stacked ignore matchers from highest precedence (innermost) to lowest precedence
/// (workspace root / `.git/info/exclude`).
fn is_ignored(stack: &[ScopedIgnore], rel_path: &str, is_dir: bool) -> bool {
    for scoped in stack.iter().rev() {
        let candidate = if scoped.base_dir.is_empty() {
            rel_path
        } else {
            let Some(rest) = rel_path
                .strip_prefix(scoped.base_dir.as_str())
                .and_then(|s| s.strip_prefix('/'))
            else {
                continue;
            };
            rest
        };

        match scoped.matcher.matched(Path::new(candidate), is_dir) {
            Match::Ignore(_) => return true,
            Match::Whitelist(_) => return false,
            Match::None => {}
        }
    }
    false
}

fn compile_optional_globset(
    patterns: &[String],
    field_name: &str,
) -> Result<Option<GlobSet>, AxError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        validate_confined_glob(raw)?;
        let normalized = raw.strip_prefix("./").unwrap_or(raw);
        let glob = Glob::new(normalized).map_err(|err| AxError::SchemaOrUsageValidation {
            message: format!("invalid glob pattern '{raw}' in {field_name}: {err}"),
        })?;
        builder.add(glob);
    }
    let set = builder
        .build()
        .map_err(|err| AxError::SchemaOrUsageValidation {
            message: format!("failed to compile {field_name}: {err}"),
        })?;
    Ok(Some(set))
}

fn matches_glob_filters(
    rel_path: &str,
    include_set: Option<&GlobSet>,
    exclude_set: Option<&GlobSet>,
) -> bool {
    if include_set.is_some_and(|inc| !inc.is_match(rel_path)) {
        return false;
    }
    if exclude_set.is_some_and(|exc| exc.is_match(rel_path)) {
        return false;
    }
    true
}

pub(crate) fn validate_confined_glob(raw: &str) -> Result<(), AxError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(AxError::ConfinementViolation {
            path: raw.to_owned(),
            reason: "glob pattern must be non-empty and contain no NUL bytes".to_owned(),
        });
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(AxError::ConfinementViolation {
            path: raw.to_owned(),
            reason: "absolute glob patterns are prohibited".to_owned(),
        });
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
    {
        return Err(AxError::ConfinementViolation {
            path: raw.to_owned(),
            reason: "Windows drive-prefixed glob patterns are prohibited".to_owned(),
        });
    }
    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(AxError::ConfinementViolation {
            path: raw.to_owned(),
            reason: "parent directory traversal ('..') in glob patterns is prohibited".to_owned(),
        });
    }
    Ok(())
}

fn open_subdir_nofollow_skip_symlink(
    parent: &Dir,
    name: &str,
    skip_permission_denied: bool,
) -> Result<Option<Dir>, AxError> {
    match parent.open_dir_nofollow(name) {
        Ok(dir) => Ok(Some(dir)),
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || (skip_permission_denied && err.kind() == io::ErrorKind::PermissionDenied) =>
        {
            Ok(None)
        }
        Err(err) => {
            if let Ok(meta) = parent.symlink_metadata(name)
                && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
            {
                return Ok(None);
            }
            Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "failed to open directory '{name}' without following symlinks: {err}"
                ),
            })
        }
    }
}

fn open_subdir_nofollow_strict(
    parent: &Dir,
    segment: &str,
    rel_path: &RelPath,
) -> Result<Dir, AxError> {
    match parent.open_dir_nofollow(segment) {
        Ok(dir) => Ok(dir),
        Err(err) => {
            if parent
                .symlink_metadata(segment)
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(AxError::ConfinementViolation {
                    path: rel_path.as_str().to_owned(),
                    reason: format!("symbolic link component '{segment}' is prohibited"),
                });
            }
            if err.kind() == io::ErrorKind::NotFound {
                return Err(AxError::TargetNotFound {
                    target: rel_path.as_str().to_owned(),
                });
            }
            Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "failed to open directory '{segment}' for '{}': {err}",
                    rel_path.as_str()
                ),
            })
        }
    }
}

fn join_rel(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_MAX_ENTRIES, IncludePrefixPruner, detect_language, is_glob_pattern,
        is_protected_dir_name, list_files, list_files_with_overlay, resolve_paths_or_globs,
    };
    use crate::error::AxErrorCode;
    use crate::fs::{ConfinedWorkspace, VirtualOverlay};
    use crate::tools::contracts::ListFilesInput;
    use crate::types::{LanguageId, RelPath};

    fn populate_ignore_fixture(root: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
        for dir in [
            ".git/info",
            ".jj",
            ".hg",
            ".aemacs-index/blobs",
            "docs",
            "src/nested",
        ] {
            std::fs::create_dir_all(root.join(dir))?;
        }
        for (rel, body) in [
            (".git/config", "[core]\n"),
            (".git/info/exclude", "*.bak\n"),
            (".jj/repo", "jj\n"),
            (".hg/hgrc", "hg\n"),
            (".aemacs-index/HEAD", "head\n"),
            (".gitignore", "*.log\ndocs/\n/root_only.tmp\n"),
            (".ignore", "!keep.log\n"),
            ("src/.gitignore", "*.gen.rs\n!nested/allow.gen.rs\n"),
            ("a.bak", "excluded by .git/info/exclude"),
            ("drop.log", "ignored by root .gitignore"),
            ("keep.log", "whitelisted by root .ignore"),
            ("root_only.tmp", "anchored ignore at root"),
            ("docs/spec.org", "ignored dir"),
            ("src/root_only.tmp", "not ignored because anchored at root"),
            ("src/lib.rs", "pub fn lib() {}\n"),
            ("src/bad.gen.rs", "ignored by src/.gitignore"),
            ("src/nested/allow.gen.rs", "whitelisted in src/.gitignore"),
            ("src/nested/drop.gen.rs", "ignored in nested"),
        ] {
            std::fs::write(root.join(rel), body)?;
        }
        Ok(())
    }

    #[test]
    fn nested_gitignore_ignore_and_git_info_exclude_precedence()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        populate_ignore_fixture(tmp.path())?;
        let ws = ConfinedWorkspace::open(tmp.path())?;

        // Default respect_gitignore = true
        let default_out = list_files(
            &ws,
            &ListFilesInput {
                root_subdir: None,
                include_globs: None,
                exclude_globs: None,
                max_depth: None,
                max_entries: None,
                respect_gitignore: None,
            },
        )?;
        let default_paths: Vec<&str> = default_out
            .entries
            .iter()
            .map(|e| e.path.as_str())
            .collect();
        assert_eq!(
            default_paths,
            vec![
                ".gitignore",
                ".ignore",
                "keep.log",
                "src/.gitignore",
                "src/lib.rs",
                "src/nested/allow.gen.rs",
                "src/root_only.tmp",
            ]
        );
        assert!(!default_out.truncated);
        assert_eq!(default_out.total_matched, 7);

        // respect_gitignore = Some(false): sees docs/, *.log, *.bak, *.gen.rs
        // while STILL unconditionally excluding .git, .jj, .hg, .aemacs-index!
        let no_ignore_out = list_files(
            &ws,
            &ListFilesInput {
                root_subdir: None,
                include_globs: None,
                exclude_globs: None,
                max_depth: None,
                max_entries: None,
                respect_gitignore: Some(false),
            },
        )?;
        let no_ignore_paths: Vec<&str> = no_ignore_out
            .entries
            .iter()
            .map(|e| e.path.as_str())
            .collect();
        assert!(no_ignore_paths.contains(&"docs/spec.org"));
        assert!(no_ignore_paths.contains(&"a.bak"));
        assert!(no_ignore_paths.contains(&"drop.log"));
        assert!(no_ignore_paths.contains(&"src/bad.gen.rs"));
        assert!(no_ignore_paths.iter().all(|p| !p.starts_with(".git/")
            && !p.starts_with(".jj/")
            && !p.starts_with(".hg/")
            && !p.starts_with(".aemacs-index/")));

        // Explicit non-wildcard path resolves directly even if gitignored!
        let explicit = resolve_paths_or_globs(
            &ws,
            None,
            &["docs/spec.org".to_owned(), "src/**/*.rs".to_owned()],
            true,
        )?;
        let explicit_strs: Vec<&str> = explicit.iter().map(RelPath::as_str).collect();
        assert_eq!(
            explicit_strs,
            vec!["docs/spec.org", "src/lib.rs", "src/nested/allow.gen.rs"]
        );

        Ok(())
    }

    #[test]
    fn globs_max_depth_max_entries_and_overlay_consistency()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("a/b"))?;
        std::fs::write(root.join("top.rs"), "fn top() {}\n")?;
        std::fs::write(root.join("a/mid.rs"), "fn mid() {}\n")?;
        std::fs::write(root.join("a/b/deep.rs"), "fn deep() {}\n")?;
        std::fs::write(root.join("a/notes.txt"), "text\n")?;

        let ws = ConfinedWorkspace::open(root)?;
        let mut overlay = VirtualOverlay::new();
        let staged_digests = overlay.stage_write(
            &ws,
            &RelPath::parse("a/staged.rs")?,
            "pub fn staged() -> u32 { 42 }\n".to_owned(),
            None,
            None,
        )?;

        // max_depth = 2 includes top.rs (depth 1), a/mid.rs and a/staged.rs (depth 2),
        // excludes a/b/deep.rs (depth 3).
        let out = list_files_with_overlay(
            &ws,
            Some(&overlay),
            &ListFilesInput {
                root_subdir: None,
                include_globs: Some(vec!["*.rs".to_owned()]),
                exclude_globs: Some(vec!["*top*".to_owned()]),
                max_depth: Some(2),
                max_entries: Some(1),
                respect_gitignore: Some(true),
            },
        )?;

        assert_eq!(out.total_matched, 2);
        assert!(out.truncated);
        assert_eq!(out.entries.len(), 1);
        assert_eq!(out.entries[0].path, "a/mid.rs");
        assert_eq!(out.entries[0].language, Some(LanguageId::Rust));

        // Without cap, both a/mid.rs and a/staged.rs appear with staged metadata.
        let full = list_files_with_overlay(
            &ws,
            Some(&overlay),
            &ListFilesInput {
                root_subdir: None,
                include_globs: Some(vec!["*.rs".to_owned()]),
                exclude_globs: Some(vec!["*top*".to_owned()]),
                max_depth: Some(2),
                max_entries: Some(DEFAULT_MAX_ENTRIES),
                respect_gitignore: Some(true),
            },
        )?;
        assert_eq!(full.entries.len(), 2);
        assert_eq!(full.entries[1].path, "a/staged.rs");
        assert_eq!(
            full.entries[1].blake3_8.as_deref(),
            Some(staged_digests.blake3_8.as_str())
        );
        assert_eq!(
            detect_language(&RelPath::parse("src/main.rs")?),
            Some(LanguageId::Rust)
        );
        assert!(is_glob_pattern("src/**/*.rs"));
        assert!(!is_glob_pattern("src/main.rs"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn wildcard_walk_skips_symlinks_while_explicit_symlink_fails_exit_3()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir()?;
        let secret = outside.path().join("secret.rs");
        std::fs::write(&secret, "pub fn secret() {}\n")?;

        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(root.join("src/safe.rs"), "pub fn safe() {}\n")?;
        symlink(&secret, root.join("src/leak.rs"))?;
        symlink(outside.path(), root.join("escaped_dir"))?;

        let ws = ConfinedWorkspace::open(root)?;

        // Wildcard walk skips both symlink file and symlink dir safely.
        let listed = list_files(
            &ws,
            &ListFilesInput {
                root_subdir: None,
                include_globs: None,
                exclude_globs: None,
                max_depth: None,
                max_entries: None,
                respect_gitignore: Some(true),
            },
        )?;
        let paths: Vec<&str> = listed.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["src/safe.rs"]);

        // Explicit root_subdir symlink fails closed with exit 3.
        let Err(dir_err) = list_files(
            &ws,
            &ListFilesInput {
                root_subdir: Some("escaped_dir".to_owned()),
                include_globs: None,
                exclude_globs: None,
                max_depth: None,
                max_entries: None,
                respect_gitignore: Some(true),
            },
        ) else {
            return Err("expected symlink root_subdir to fail".into());
        };
        assert_eq!(dir_err.code(), AxErrorCode::AxErrConfinement);
        assert_eq!(dir_err.exit_code(), 3);

        // Explicit file symlink in resolve_paths_or_globs fails closed with exit 3.
        let Err(file_err) = resolve_paths_or_globs(&ws, None, &["src/leak.rs".to_owned()], true)
        else {
            return Err("expected explicit symlink file target to fail".into());
        };
        assert_eq!(file_err.code(), AxErrorCode::AxErrConfinement);
        assert_eq!(file_err.exit_code(), 3);
        Ok(())
    }

    #[test]
    fn cargo_home_skipped_by_default_even_without_gitignore_but_allowed_when_explicitly_targeted()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join(".cargo-home/registry/src"))?;
        std::fs::create_dir_all(root.join("crates/.cargo-home/bin"))?;
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(
            root.join(".cargo-home/registry/src/cached.rs"),
            "fn c() {}\n",
        )?;
        std::fs::write(root.join("crates/.cargo-home/bin/nested.rs"), "fn n() {}\n")?;
        std::fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n")?;

        // Protected set remains strictly the four VCS/index directories.
        assert!(!is_protected_dir_name(".cargo-home"));
        assert!(is_protected_dir_name(".git"));
        assert!(is_protected_dir_name(".jj"));
        assert!(is_protected_dir_name(".hg"));
        assert!(is_protected_dir_name(".aemacs-index"));

        let ws = ConfinedWorkspace::open(root)?;
        let mut overlay = VirtualOverlay::new();
        overlay.stage_write(
            &ws,
            &RelPath::parse(".cargo-home/staged.rs")?,
            "pub fn staged_cache() {}\n".to_owned(),
            None,
            None,
        )?;
        overlay.stage_write(
            &ws,
            &RelPath::parse("src/staged.rs")?,
            "pub fn staged_src() {}\n".to_owned(),
            None,
            None,
        )?;

        // Root walk with respect_gitignore = false still skips .cargo-home on disk and in overlay.
        let root_out = list_files_with_overlay(
            &ws,
            Some(&overlay),
            &ListFilesInput {
                root_subdir: None,
                include_globs: None,
                exclude_globs: None,
                max_depth: None,
                max_entries: None,
                respect_gitignore: Some(false),
            },
        )?;
        let root_paths: Vec<&str> = root_out.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(root_paths, vec!["src/lib.rs", "src/staged.rs"]);

        // Explicit root_subdir: Some(".cargo-home") enumerates both disk and overlay entries cleanly.
        let targeted_out = list_files_with_overlay(
            &ws,
            Some(&overlay),
            &ListFilesInput {
                root_subdir: Some(".cargo-home".to_owned()),
                include_globs: None,
                exclude_globs: None,
                max_depth: None,
                max_entries: None,
                respect_gitignore: Some(false),
            },
        )?;
        let targeted_paths: Vec<&str> = targeted_out
            .entries
            .iter()
            .map(|e| e.path.as_str())
            .collect();
        assert_eq!(
            targeted_paths,
            vec![
                ".cargo-home/registry/src/cached.rs",
                ".cargo-home/staged.rs"
            ]
        );

        // Explicit target in resolve_paths_or_globs succeeds for both file and subdir.
        let resolved_file = resolve_paths_or_globs(
            &ws,
            Some(&overlay),
            &[".cargo-home/registry/src/cached.rs".to_owned()],
            true,
        )?;
        assert_eq!(
            resolved_file
                .iter()
                .map(RelPath::as_str)
                .collect::<Vec<_>>(),
            vec![".cargo-home/registry/src/cached.rs"]
        );

        let resolved_dir = resolve_paths_or_globs(
            &ws,
            Some(&overlay),
            &[".cargo-home/registry".to_owned()],
            false,
        )?;
        assert_eq!(
            resolved_dir.iter().map(RelPath::as_str).collect::<Vec<_>>(),
            vec![".cargo-home/registry/src/cached.rs"]
        );

        Ok(())
    }

    #[test]
    fn include_prefix_pruner_prunes_disjoint_subtrees_and_deactivates_soundly()
    -> Result<(), Box<dyn std::error::Error>> {
        // Concrete directory prefix prunes disjoint subtrees.
        let Some(docs_pruner) = IncludePrefixPruner::from_globs(&["docs/**".to_owned()]) else {
            return Err("expected Some(IncludePrefixPruner) for docs/**".into());
        };
        assert!(docs_pruner.allows_dir(""));
        assert!(docs_pruner.allows_dir("docs"));
        assert!(docs_pruner.allows_dir("docs/nested"));
        assert!(!docs_pruner.allows_dir("docs2"));
        assert!(!docs_pruner.allows_dir("crates"));

        // Nested prefix allows ancestors, exact prefix, and descendants while pruning siblings.
        let Some(nested_pruner) =
            IncludePrefixPruner::from_globs(&["././crates/core/src/**/*.rs".to_owned()])
        else {
            return Err("expected Some(IncludePrefixPruner) for nested glob".into());
        };
        assert!(nested_pruner.allows_dir("crates"));
        assert!(nested_pruner.allows_dir("crates/core"));
        assert!(nested_pruner.allows_dir("crates/core/src"));
        assert!(nested_pruner.allows_dir("crates/core/src/search"));
        assert!(!nested_pruner.allows_dir("crates/cli"));
        assert!(!nested_pruner.allows_dir("crates/core2"));

        // Literal nested file path preserves its parent directory prefix.
        let Some(file_pruner) = IncludePrefixPruner::from_globs(&["docs/guide.md".to_owned()])
        else {
            return Err("expected Some(IncludePrefixPruner) for literal nested path".into());
        };
        assert!(file_pruner.allows_dir("docs"));
        assert!(!file_pruner.allows_dir("src"));

        // Soundness gate: any wildcard or single-segment literal deactivates pruning completely.
        assert_eq!(IncludePrefixPruner::from_globs(&[]), None);
        assert_eq!(
            IncludePrefixPruner::from_globs(&["docs/**".to_owned(), "**/*.rs".to_owned()]),
            None
        );
        assert_eq!(
            IncludePrefixPruner::from_globs(&["*.toml".to_owned()]),
            None
        );
        assert_eq!(
            IncludePrefixPruner::from_globs(&["{crates,docs}/**".to_owned()]),
            None
        );
        let Some(root_literal_pruner) = IncludePrefixPruner::from_globs(&["Cargo.toml".to_owned()])
        else {
            return Err("expected root-only IncludePrefixPruner for Cargo.toml".into());
        };
        assert!(root_literal_pruner.allows_dir(""));
        assert!(!root_literal_pruner.allows_dir("crates"));
        assert!(!root_literal_pruner.allows_dir("docs"));
        assert_eq!(IncludePrefixPruner::from_globs(&["docs/".to_owned()]), None);

        // End-to-end walk with prefix pruning returns exact matches across sibling trees.
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("docs/arch"))?;
        std::fs::create_dir_all(root.join("crates/core"))?;
        std::fs::write(root.join("docs/arch/overview.md"), "# Overview\n")?;
        std::fs::write(root.join("crates/core/lib.rs"), "pub fn core() {}\n")?;

        let ws = ConfinedWorkspace::open(root)?;
        let out = list_files(
            &ws,
            &ListFilesInput {
                root_subdir: None,
                include_globs: Some(vec!["docs/**".to_owned()]),
                exclude_globs: None,
                max_depth: None,
                max_entries: None,
                respect_gitignore: Some(true),
            },
        )?;
        let paths: Vec<&str> = out.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["docs/arch/overview.md"]);

        Ok(())
    }

    #[test]
    fn wide_sibling_tree_walks_deterministically_with_constant_fds()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();

        // Create >1024 sibling directories to exercise constant-FD traversal past typical soft limits.
        let sibling_count = 1_100_u32;
        for idx in 0..sibling_count {
            let dir = root.join(format!("dir_{idx:04}"));
            std::fs::create_dir(&dir)?;
            if idx == 0 || idx == 550 || idx + 1 == sibling_count {
                std::fs::write(dir.join("leaf.rs"), "pub fn leaf() {}\n")?;
            }
        }

        let ws = ConfinedWorkspace::open(root)?;
        let out = list_files(
            &ws,
            &ListFilesInput {
                root_subdir: None,
                include_globs: None,
                exclude_globs: None,
                max_depth: None,
                max_entries: None,
                respect_gitignore: Some(false),
            },
        )?;
        let paths: Vec<&str> = out.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["dir_0000/leaf.rs", "dir_0550/leaf.rs", "dir_1099/leaf.rs",]
        );
        Ok(())
    }
}
