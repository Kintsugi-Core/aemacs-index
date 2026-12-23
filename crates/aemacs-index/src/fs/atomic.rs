//! Crash-atomic sibling temporary file writer with precondition guards,
//! `POSIX` permission bit preservation, and post-commit modification hooks.

use std::io::{self, Write as _};

use cap_tempfile::TempFile;

use crate::error::AxError;
#[cfg(unix)]
use crate::fs::confined::extract_posix_mode;
use crate::fs::confined::{
    ConfinedWorkspace, FileDigests, compute_digests, ensure_writable_path, sync_dir,
};
use crate::types::RelPath;

/// Notification payload emitted strictly AFTER a mutation is atomically committed on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileModifiedEvent {
    /// Confined workspace-relative path of the committed file.
    pub path: RelPath,
    /// Updated dual digests of the committed file contents.
    pub digests: FileDigests,
    /// Number of lines in the committed file (`0` for non-UTF-8 raw restores).
    pub line_count: usize,
}

/// Observer invoked strictly AFTER atomic `rename(2)` and (for batches) journal commit complete.
///
/// Implementations MUST never be called during `dry_run`, on guard failure, or during rollback.
pub trait OnFileModified: Send + Sync {
    /// Handles a committed file modification notification.
    fn on_file_modified(&self, event: &FileModifiedEvent);
}

/// Preconditions and execution options for a single atomic `UTF-8` file write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteGuardOptions<'a> {
    /// Optional optimistic concurrency check against the target file's current `blake3_8`.
    pub expected_blake3_8: Option<&'a str>,
    /// Optional maximum permitted line count for the candidate file contents.
    pub max_lines_guard: Option<usize>,
    /// When `true`, validates all guards and computes digests without writing or invoking hooks.
    pub dry_run: bool,
}

/// Summary returned by [`AtomicWriter::write_utf8`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicWriteReport {
    /// Confined workspace-relative path targeted by the write.
    pub path: RelPath,
    /// Whether the target file existed prior to this write.
    pub existed_before: bool,
    /// Dual digests of the written (or dry-run validated) content.
    pub digests: FileDigests,
    /// Candidate line count validated against `max_lines_guard`.
    pub line_count: usize,
    /// Preserved or applied Unix mode bits (`mode & 0o7777`) when known on Unix targets.
    pub posix_mode: Option<u32>,
    /// `true` when executed in `dry_run` mode (no filesystem side effects).
    pub dry_run: bool,
}

/// Counts logical lines in a `UTF-8` buffer (`""` -> `0`, `"a\n"` -> `1`, `"a\nb"` -> `2`).
#[must_use]
pub fn count_lines(content: &str) -> usize {
    content.lines().count()
}

/// Crash-atomic writer scoped to a [`ConfinedWorkspace`].
///
/// Stages writes in a sibling [`cap_tempfile::TempFile`] inside the target's parent directory
/// (never OS `/tmp`), preserves Unix mode bits (`mode & 0o7777`), calls `sync_all()` on the
/// staged file, atomically commits via `replace()`, and `fsync`s the parent directory on Unix.
#[derive(Debug, Clone)]
pub struct AtomicWriter<'a> {
    workspace: &'a ConfinedWorkspace,
}

impl<'a> AtomicWriter<'a> {
    /// Creates an [`AtomicWriter`] bound to `workspace`.
    #[must_use]
    pub const fn new(workspace: &'a ConfinedWorkspace) -> Self {
        Self { workspace }
    }

    /// Atomically writes `UTF-8` `content` to `rel_path` after enforcing the protected metadata
    /// write barrier, symlink confinement, `expected_blake3_8`, and `max_lines_guard`.
    ///
    /// When `options.dry_run` is `true`, no directories or temporary files are created and
    /// `on_modified` is never invoked.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ProtectedWorkspaceMetadata`] (`exit 3`) if `rel_path` targets
    ///   `.git`, `.jj`, `.hg`, or `.aemacs-index`.
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any component is a symlink.
    /// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) if `expected_blake3_8`
    ///   does not match, `count_lines(content) > max_lines_guard`, or a path segment conflicts
    ///   with a non-directory / existing directory target.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on OS I/O errors.
    pub fn write_utf8(
        &self,
        rel_path: &RelPath,
        content: &str,
        options: &WriteGuardOptions<'_>,
        on_modified: Option<&dyn OnFileModified>,
    ) -> Result<AtomicWriteReport, AxError> {
        ensure_writable_path(rel_path)?;

        let line_count = count_lines(content);
        if let Some(limit) = options.max_lines_guard
            && line_count > limit
        {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "candidate line count {line_count} for '{}' exceeds max_lines_guard {limit}",
                    rel_path.as_str()
                ),
            });
        }

        // Verify symlink confinement across any existing prefix before touching disk.
        self.workspace
            .verify_no_symlinks_on_existing_prefix(rel_path)?;

        let current_digests = self.workspace.file_digests(rel_path)?;
        let existed_before = current_digests.is_some();

        if let Some(expected) = options.expected_blake3_8 {
            let actual = current_digests.as_ref().map(|d| d.blake3_8.as_str());
            if actual != Some(expected) {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!(
                        "optimistic concurrency mismatch for '{}': expected blake3_8 '{expected}', found {}",
                        rel_path.as_str(),
                        actual.map_or_else(|| "<missing>".to_owned(), |h| format!("'{h}'"))
                    ),
                });
            }
        }

        let digests = compute_digests(content.as_bytes());

        if options.dry_run {
            return Ok(AtomicWriteReport {
                path: rel_path.clone(),
                existed_before,
                digests,
                line_count,
                posix_mode: None,
                dry_run: true,
            });
        }

        let posix_mode = commit_raw_bytes(self.workspace, rel_path, content.as_bytes(), None)?;

        if let Some(hook) = on_modified {
            hook.on_file_modified(&FileModifiedEvent {
                path: rel_path.clone(),
                digests: digests.clone(),
                line_count,
            });
        }

        Ok(AtomicWriteReport {
            path: rel_path.clone(),
            existed_before,
            digests,
            line_count,
            posix_mode,
            dry_run: false,
        })
    }
}

/// Internal crash-atomic sibling temp-file commit shared by [`AtomicWriter`] and
/// [`crate::fs::TxJournal`].
///
/// Enforces the protected metadata barrier, non-symlink parent traversal, `0755`-preserving
/// Unix permission copying (or explicit `mode_override`), `sync_all()`, `replace()`, and
/// parent directory `fsync`.
pub(super) fn commit_raw_bytes(
    workspace: &ConfinedWorkspace,
    rel_path: &RelPath,
    bytes: &[u8],
    mode_override: Option<u32>,
) -> Result<Option<u32>, AxError> {
    let (parent_dir, leaf_name) = workspace.ensure_confined_parent_dir(rel_path)?;

    let existing_mode = match parent_dir.symlink_metadata(&leaf_name) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AxError::ConfinementViolation {
                    path: rel_path.as_str().to_owned(),
                    reason: format!("symbolic link target '{leaf_name}' is prohibited"),
                });
            }
            if meta.file_type().is_dir() {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!(
                        "cannot atomically overwrite directory '{}' as a regular file",
                        rel_path.as_str()
                    ),
                });
            }
            #[cfg(unix)]
            {
                Some(extract_posix_mode(&meta))
            }
            #[cfg(not(unix))]
            {
                None
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "failed to inspect existing target '{}': {err}",
                    rel_path.as_str()
                ),
            });
        }
    };

    let target_mode = mode_override.or(existing_mode);

    let mut temp_file =
        TempFile::new(&parent_dir).map_err(|err| AxError::InternalIoOrIndexError {
            message: format!(
                "failed to create sibling temporary file for '{}': {err}",
                rel_path.as_str()
            ),
        })?;

    temp_file
        .write_all(bytes)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!(
                "failed to stage bytes into sibling temporary file for '{}': {err}",
                rel_path.as_str()
            ),
        })?;

    temp_file
        .flush()
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!(
                "failed to flush sibling temporary file for '{}': {err}",
                rel_path.as_str()
            ),
        })?;

    let applied_mode = apply_posix_mode(&temp_file, target_mode, rel_path)?;

    temp_file
        .as_file()
        .sync_all()
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!(
                "failed to sync_all() sibling temporary file for '{}': {err}",
                rel_path.as_str()
            ),
        })?;

    temp_file
        .replace(&leaf_name)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!(
                "failed to atomically replace '{}' via sibling rename(2): {err}",
                rel_path.as_str()
            ),
        })?;

    sync_dir(&parent_dir, rel_path.as_str())?;

    Ok(applied_mode)
}

fn apply_posix_mode(
    temp_file: &TempFile<'_>,
    target_mode: Option<u32>,
    rel_path: &RelPath,
) -> Result<Option<u32>, AxError> {
    #[cfg(unix)]
    {
        use cap_std::fs::{Permissions, PermissionsExt as _};

        if let Some(raw_mode) = target_mode {
            let sanitized = raw_mode & 0o7777;
            let perms = Permissions::from_mode(sanitized);
            temp_file.as_file().set_permissions(perms).map_err(|err| {
                AxError::InternalIoOrIndexError {
                    message: format!(
                        "failed to preserve POSIX mode {sanitized:#o} for '{}': {err}",
                        rel_path.as_str()
                    ),
                }
            })?;
            return Ok(Some(sanitized));
        }
        Ok(None)
    }
    #[cfg(not(unix))]
    {
        let _ = (temp_file, target_mode, rel_path);
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{AtomicWriter, FileModifiedEvent, OnFileModified, WriteGuardOptions, count_lines};
    use crate::error::{AxError, AxErrorCode};
    use crate::fs::confined::{ConfinedWorkspace, ReadOutcome};
    use crate::types::RelPath;

    struct CountingHook {
        calls: AtomicUsize,
    }

    impl CountingHook {
        const fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }

        fn count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl OnFileModified for CountingHook {
        fn on_file_modified(&self, _event: &FileModifiedEvent) {
            self.calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn line_counting_matches_expected_semantics() {
        assert_eq!(count_lines(""), 0);
        assert_eq!(count_lines("one"), 1);
        assert_eq!(count_lines("one\n"), 1);
        assert_eq!(count_lines("one\ntwo"), 2);
        assert_eq!(count_lines("one\ntwo\n"), 2);
    }

    #[test]
    fn blocks_git_hooks_and_aemacs_index_writes_before_touching_disk()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = ConfinedWorkspace::open(tmp.path())?;
        let writer = AtomicWriter::new(&ws);
        let hook = CountingHook::new();

        for blocked in [".git/hooks/pre-commit", ".aemacs-index/HEAD"] {
            let rel = RelPath::parse(blocked)?;
            let Err(err) =
                writer.write_utf8(&rel, "pwned", &WriteGuardOptions::default(), Some(&hook))
            else {
                return Err(format!("expected write block for {blocked}").into());
            };
            assert_eq!(err.code(), AxErrorCode::AxErrProtectedMetadata);
            assert_eq!(err.exit_code(), 3);
            assert!(matches!(err, AxError::ProtectedWorkspaceMetadata { .. }));
        }

        assert_eq!(hook.count(), 0);
        // Must not have created `.git` or `.aemacs-index` directories either.
        assert!(!tmp.path().join(".git").exists());
        assert!(!tmp.path().join(".aemacs-index").exists());
        Ok(())
    }

    #[test]
    fn max_lines_guard_rejects_with_exit_4_and_leaves_zero_temp_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = ConfinedWorkspace::open(tmp.path())?;
        let writer = AtomicWriter::new(&ws);
        let hook = CountingHook::new();

        let rel = RelPath::parse("nested/script.rs")?;
        let opts = WriteGuardOptions {
            expected_blake3_8: None,
            max_lines_guard: Some(2),
            dry_run: false,
        };

        let Err(err) = writer.write_utf8(&rel, "line1\nline2\nline3\n", &opts, Some(&hook)) else {
            return Err("expected max_lines_guard to reject 3-line buffer".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrPreconditionFailed);
        assert_eq!(err.exit_code(), 4);
        assert_eq!(hook.count(), 0);

        // Workspace root must remain completely clean (0 parent dirs, 0 temp files).
        let entries_count = std::fs::read_dir(tmp.path())?.count();
        assert_eq!(entries_count, 0);
        Ok(())
    }

    #[test]
    fn expected_blake3_8_enforces_optimistic_concurrency_and_dry_run_skips_hooks()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = ConfinedWorkspace::open(tmp.path())?;
        let writer = AtomicWriter::new(&ws);
        let hook = CountingHook::new();
        let rel = RelPath::parse("src/lib.rs")?;

        let first = writer.write_utf8(
            &rel,
            "fn a() {}\n",
            &WriteGuardOptions::default(),
            Some(&hook),
        )?;
        assert!(!first.existed_before);
        assert_eq!(hook.count(), 1);

        // Wrong digest fails with exit 4.
        let bad_opts = WriteGuardOptions {
            expected_blake3_8: Some("00000000"),
            max_lines_guard: None,
            dry_run: false,
        };
        let Err(err) = writer.write_utf8(&rel, "fn b() {}\n", &bad_opts, Some(&hook)) else {
            return Err("expected stale blake3_8 to fail".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrPreconditionFailed);
        assert_eq!(err.exit_code(), 4);
        assert_eq!(hook.count(), 1);

        // Dry run with matching digest must neither overwrite disk nor fire hook.
        let dry_opts = WriteGuardOptions {
            expected_blake3_8: Some(&first.digests.blake3_8),
            max_lines_guard: Some(10),
            dry_run: true,
        };
        let dry_report = writer.write_utf8(&rel, "fn c() {}\n", &dry_opts, Some(&hook))?;
        assert!(dry_report.dry_run);
        assert_eq!(hook.count(), 1);

        let ReadOutcome::Utf8Text { content, .. } = ws.read_utf8(&rel)? else {
            return Err("expected utf8 content".into());
        };
        assert_eq!(content, "fn a() {}\n");

        // Real write with matching digest succeeds and invokes hook.
        let real_opts = WriteGuardOptions {
            expected_blake3_8: Some(&first.digests.blake3_8),
            max_lines_guard: Some(10),
            dry_run: false,
        };
        let second = writer.write_utf8(&rel, "fn c() {}\n", &real_opts, Some(&hook))?;
        assert!(second.existed_before);
        assert_eq!(hook.count(), 2);

        let ReadOutcome::Utf8Text { content, .. } = ws.read_utf8(&rel)? else {
            return Err("expected utf8 content after commit".into());
        };
        assert_eq!(content, "fn c() {}\n");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn preserves_0755_executable_permissions_on_unix_overwrite()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir()?;
        let script_path = tmp.path().join("bin").join("deploy.sh");
        std::fs::create_dir_all(tmp.path().join("bin"))?;
        std::fs::write(&script_path, "#!/bin/sh\necho v1\n")?;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))?;

        let ws = ConfinedWorkspace::open(tmp.path())?;
        let writer = AtomicWriter::new(&ws);
        let rel = RelPath::parse("bin/deploy.sh")?;

        let report = writer.write_utf8(
            &rel,
            "#!/bin/sh\necho v2\n",
            &WriteGuardOptions::default(),
            None,
        )?;
        assert!(report.existed_before);
        assert_eq!(report.posix_mode, Some(0o755));

        let actual_mode = std::fs::metadata(&script_path)?.permissions().mode() & 0o7777;
        assert_eq!(actual_mode, 0o755);

        // Verify zero leftover temporary files inside `bin/`.
        let bin_entries: Vec<_> =
            std::fs::read_dir(tmp.path().join("bin"))?.collect::<Result<Vec<_>, _>>()?;
        assert_eq!(bin_entries.len(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_writing_through_symlink_target_or_parent() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir()?;
        let outside_file = outside.path().join("victim.txt");
        std::fs::write(&outside_file, "intact")?;

        let ws_dir = tempfile::tempdir()?;
        symlink(&outside_file, ws_dir.path().join("link.txt"))?;
        symlink(outside.path(), ws_dir.path().join("link_dir"))?;

        let ws = ConfinedWorkspace::open(ws_dir.path())?;
        let writer = AtomicWriter::new(&ws);

        let Err(err1) = writer.write_utf8(
            &RelPath::parse("link.txt")?,
            "overwritten",
            &WriteGuardOptions::default(),
            None,
        ) else {
            return Err("expected leaf symlink write rejection".into());
        };
        assert_eq!(err1.code(), AxErrorCode::AxErrConfinement);
        assert_eq!(err1.exit_code(), 3);

        let Err(err2) = writer.write_utf8(
            &RelPath::parse("link_dir/new.txt")?,
            "overwritten",
            &WriteGuardOptions::default(),
            None,
        ) else {
            return Err("expected parent symlink write rejection".into());
        };
        assert_eq!(err2.code(), AxErrorCode::AxErrConfinement);
        assert_eq!(err2.exit_code(), 3);

        assert_eq!(std::fs::read_to_string(&outside_file)?, "intact");
        assert!(!outside.path().join("new.txt").exists());
        Ok(())
    }
}
