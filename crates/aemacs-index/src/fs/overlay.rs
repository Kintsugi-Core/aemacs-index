//! In-memory transactional virtual filesystem overlay (`VirtualOverlay`) for
//! sequential read-your-own-writes visibility during multi-step `batch_tools` execution.

use std::collections::BTreeMap;

use crate::error::AxError;
use crate::fs::atomic::count_lines;
use crate::fs::confined::{
    ConfinedWorkspace, FileDigests, ReadOutcome, compute_digests, ensure_writable_path,
};
use crate::types::RelPath;

/// Staged transactional file state tracked inside [`VirtualOverlay`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirtualFileState {
    /// File created or modified within the active transaction overlay.
    Modified {
        /// `true` if the file existed on disk prior to the first edit in this overlay.
        existed_before: bool,
        /// Exact pre-transaction disk bytes (`Vec::new()` when `!existed_before`).
        original_bytes: Vec<u8>,
        /// Original Unix permission bits (`mode & 0o7777`) when `existed_before` on Unix.
        original_mode: Option<u32>,
        /// Original 8-character `BLAKE3` prefix prior to the transaction (`None` for new files).
        pre_blake3_8: Option<String>,
        /// Latest staged `UTF-8` contents visible to subsequent steps.
        staged_content: String,
        /// Updated 8-character `BLAKE3` prefix of `staged_content`.
        post_blake3_8: String,
        /// Updated 8-character `SHA-256` prefix of `staged_content`.
        post_sha256_8: String,
    },
}

/// Deterministic ordered overlay of staged multi-file mutations.
///
/// Steps `j > i` in an atomic batch read step `i`'s staged buffer and updated `blake3_8`
/// without mutating the underlying filesystem until [`crate::fs::TxJournal::commit_overlay`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VirtualOverlay {
    entries: BTreeMap<RelPath, VirtualFileState>,
}

impl VirtualOverlay {
    /// Creates an empty [`VirtualOverlay`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Returns `true` when no file mutations have been staged.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of distinct files staged in this overlay.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Looks up the staged [`VirtualFileState`] for `rel_path`, if present.
    #[must_use]
    pub fn get(&self, rel_path: &RelPath) -> Option<&VirtualFileState> {
        self.entries.get(rel_path)
    }

    /// Returns an immutable reference to all staged entries in deterministic [`RelPath`] order.
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<RelPath, VirtualFileState> {
        &self.entries
    }

    /// Consumes this overlay and returns the ordered map of staged entries.
    #[must_use]
    pub fn into_entries(self) -> BTreeMap<RelPath, VirtualFileState> {
        self.entries
    }

    /// Reads a file through the overlay, returning staged contents and updated digests when
    /// present, or falling back to [`ConfinedWorkspace::read_utf8`].
    ///
    /// # Errors
    ///
    /// Propagates any confinement (`exit 3`), not-found (`exit 6`), or I/O (`exit 1`) error
    /// from [`ConfinedWorkspace::read_utf8`] when `rel_path` is not yet staged.
    pub fn read_utf8(
        &self,
        workspace: &ConfinedWorkspace,
        rel_path: &RelPath,
    ) -> Result<ReadOutcome, AxError> {
        if let Some(VirtualFileState::Modified {
            staged_content,
            post_blake3_8,
            post_sha256_8,
            ..
        }) = self.entries.get(rel_path)
        {
            let blake3_full = blake3::hash(staged_content.as_bytes()).to_hex().to_string();
            return Ok(ReadOutcome::Utf8Text {
                content: staged_content.clone(),
                blake3_full,
                blake3_8: post_blake3_8.clone(),
                sha256_8: post_sha256_8.clone(),
            });
        }

        workspace.read_utf8(rel_path)
    }

    /// Returns the currently visible `blake3_8` digest for `rel_path` (staged if modified,
    /// otherwise streamed from disk).
    ///
    /// # Errors
    ///
    /// Propagates symlink confinement (`exit 3`) or I/O (`exit 1`) errors from
    /// [`ConfinedWorkspace::file_digests`] when `rel_path` is not staged.
    pub fn current_blake3_8(
        &self,
        workspace: &ConfinedWorkspace,
        rel_path: &RelPath,
    ) -> Result<Option<String>, AxError> {
        if let Some(VirtualFileState::Modified { post_blake3_8, .. }) = self.entries.get(rel_path) {
            return Ok(Some(post_blake3_8.clone()));
        }
        Ok(workspace
            .file_digests(rel_path)?
            .map(|digests| digests.blake3_8))
    }

    /// Stages a `UTF-8` write for `rel_path` inside the overlay without modifying disk.
    ///
    /// - Enforces the protected metadata write barrier (`exit 3`).
    /// - Enforces `max_lines_guard` (`exit 4`) prior to mutating overlay state.
    /// - Validates `expected_blake3_8` against the latest visible digest (staged if previously
    ///   edited in this overlay, or disk pre-image on first touch).
    /// - Preserves original pre-transaction disk bytes and Unix mode bits across repeated edits
    ///   to the same file within one batch.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ProtectedWorkspaceMetadata`] (`exit 3`) for protected paths.
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if an existing component is a symlink.
    /// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) on digest mismatch or
    ///   `max_lines_guard` violation.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on disk snapshot I/O failures.
    pub fn stage_write(
        &mut self,
        workspace: &ConfinedWorkspace,
        rel_path: &RelPath,
        new_content: String,
        expected_blake3_8: Option<&str>,
        max_lines_guard: Option<usize>,
    ) -> Result<FileDigests, AxError> {
        ensure_writable_path(rel_path)?;

        let line_count = count_lines(&new_content);
        if let Some(limit) = max_lines_guard
            && line_count > limit
        {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "staged candidate line count {line_count} for '{}' exceeds max_lines_guard {limit}",
                    rel_path.as_str()
                ),
            });
        }

        if let Some(VirtualFileState::Modified {
            staged_content,
            post_blake3_8,
            post_sha256_8,
            ..
        }) = self.entries.get_mut(rel_path)
        {
            if let Some(expected) = expected_blake3_8
                && post_blake3_8.as_str() != expected
            {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!(
                        "staged optimistic concurrency mismatch for '{}': expected blake3_8 '{expected}', found '{post_blake3_8}'",
                        rel_path.as_str()
                    ),
                });
            }

            let digests = compute_digests(new_content.as_bytes());
            *staged_content = new_content;
            post_blake3_8.clone_from(&digests.blake3_8);
            post_sha256_8.clone_from(&digests.sha256_8);
            return Ok(digests);
        }

        // First touch of this path in the overlay: capture pre-image from disk.
        workspace.verify_no_symlinks_on_existing_prefix(rel_path)?;
        let snapshot = workspace.read_raw_if_exists(rel_path)?;

        if let Some(expected) = expected_blake3_8 {
            let actual = snapshot.as_ref().map(|s| s.digests.blake3_8.as_str());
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

        let digests = compute_digests(new_content.as_bytes());
        let state = match snapshot {
            Some(snap) => VirtualFileState::Modified {
                existed_before: true,
                original_bytes: snap.bytes,
                original_mode: snap.posix_mode,
                pre_blake3_8: Some(snap.digests.blake3_8),
                staged_content: new_content,
                post_blake3_8: digests.blake3_8.clone(),
                post_sha256_8: digests.sha256_8.clone(),
            },
            None => VirtualFileState::Modified {
                existed_before: false,
                original_bytes: Vec::new(),
                original_mode: None,
                pre_blake3_8: None,
                staged_content: new_content,
                post_blake3_8: digests.blake3_8.clone(),
                post_sha256_8: digests.sha256_8.clone(),
            },
        };

        self.entries.insert(rel_path.clone(), state);
        Ok(digests)
    }
}

#[cfg(test)]
mod tests {
    use super::{VirtualFileState, VirtualOverlay};
    use crate::error::AxErrorCode;
    use crate::fs::confined::{ConfinedWorkspace, ReadOutcome, compute_digests};
    use crate::types::RelPath;

    #[test]
    fn sequential_steps_see_staged_buffer_and_updated_blake3_while_preserving_original_preimage()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let file_path = tmp.path().join("src").join("alpha.rs");
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(&file_path, "fn v0() {}\n")?;

        let ws = ConfinedWorkspace::open(tmp.path())?;
        let rel = RelPath::parse("src/alpha.rs")?;
        let v0_digests = compute_digests(b"fn v0() {}\n");

        let mut overlay = VirtualOverlay::new();
        assert!(overlay.is_empty());

        // Step 1 edits disk version using v0 digest.
        let v1_digests = overlay.stage_write(
            &ws,
            &rel,
            "fn v1() {}\n".to_owned(),
            Some(&v0_digests.blake3_8),
            Some(10),
        )?;
        assert_eq!(overlay.len(), 1);
        assert_eq!(
            overlay.current_blake3_8(&ws, &rel)?,
            Some(v1_digests.blake3_8.clone())
        );

        // Step 2 reads step 1's staged buffer and updated blake3_8.
        let ReadOutcome::Utf8Text {
            content, blake3_8, ..
        } = overlay.read_utf8(&ws, &rel)?
        else {
            return Err("expected Utf8Text from overlay".into());
        };
        assert_eq!(content, "fn v1() {}\n");
        assert_eq!(blake3_8, v1_digests.blake3_8);

        // Step 2 using stale v0 digest MUST fail with exit 4.
        let Err(stale_err) = overlay.stage_write(
            &ws,
            &rel,
            "fn stale() {}\n".to_owned(),
            Some(&v0_digests.blake3_8),
            None,
        ) else {
            return Err("expected stale v0 digest to fail against staged v1".into());
        };
        assert_eq!(stale_err.code(), AxErrorCode::AxErrPreconditionFailed);
        assert_eq!(stale_err.exit_code(), 4);

        // Step 2 using step 1's v1 digest succeeds and preserves v0 original_bytes.
        let v2_digests = overlay.stage_write(
            &ws,
            &rel,
            "fn v2() {}\n".to_owned(),
            Some(&v1_digests.blake3_8),
            Some(10),
        )?;

        let Some(VirtualFileState::Modified {
            existed_before,
            original_bytes,
            pre_blake3_8,
            staged_content,
            post_blake3_8,
            post_sha256_8,
            ..
        }) = overlay.get(&rel)
        else {
            return Err("expected staged Modified entry".into());
        };

        assert!(*existed_before);
        assert_eq!(original_bytes, b"fn v0() {}\n");
        assert_eq!(pre_blake3_8.as_deref(), Some(v0_digests.blake3_8.as_str()));
        assert_eq!(staged_content, "fn v2() {}\n");
        assert_eq!(post_blake3_8, &v2_digests.blake3_8);
        assert_eq!(post_sha256_8, &v2_digests.sha256_8);

        // Underlying disk file MUST remain untouched while only staged.
        assert_eq!(std::fs::read_to_string(&file_path)?, "fn v0() {}\n");
        Ok(())
    }

    #[test]
    fn overlay_rejects_protected_metadata_and_max_lines_guard()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = ConfinedWorkspace::open(tmp.path())?;
        let mut overlay = VirtualOverlay::new();

        let Err(prot_err) = overlay.stage_write(
            &ws,
            &RelPath::parse(".git/hooks/pre-commit")?,
            "evil".to_owned(),
            None,
            None,
        ) else {
            return Err("expected protected metadata block in overlay".into());
        };
        assert_eq!(prot_err.code(), AxErrorCode::AxErrProtectedMetadata);
        assert_eq!(prot_err.exit_code(), 3);

        let Err(guard_err) = overlay.stage_write(
            &ws,
            &RelPath::parse("new.txt")?,
            "a\nb\nc\n".to_owned(),
            None,
            Some(2),
        ) else {
            return Err("expected max_lines_guard failure in overlay".into());
        };
        assert_eq!(guard_err.code(), AxErrorCode::AxErrPreconditionFailed);
        assert_eq!(guard_err.exit_code(), 4);
        assert!(overlay.is_empty());
        Ok(())
    }
}
