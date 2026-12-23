//! Sub-millisecond streaming dual-hash verification gate (`verify_hashes` `#13a`).
//!
//! Streams each target file in `64 KiB` chunks through [`ConfinedWorkspace`] (or reads staged
//! digests from [`VirtualOverlay`]) to classify targets as `CLEAN`, `STALE`, `NEW`, or `MISSING`.

use crate::error::AxError;
use crate::fs::{ConfinedWorkspace, VirtualFileState, VirtualOverlay};
use crate::tools::contracts::{
    HashStatus, HashVerificationRecord, VerifyHashesInput, VerifyHashesOutput,
};
use crate::types::RelPath;

/// Verifies cryptographic `BLAKE3` and `SHA-256` 8-hex prefixes for all targets in `input`.
///
/// Classification rules:
/// - Missing file -> [`HashStatus::Missing`] (`all_clean = false`).
/// - Existing file with both `expected_blake3_8` and `expected_sha256_8` set to `None` ->
///   [`HashStatus::New`] (leaves `all_clean` unchanged).
/// - Existing file matching all supplied expected digests case-insensitively ->
///   [`HashStatus::Clean`].
/// - Existing file differing on any supplied digest -> [`HashStatus::Stale`] (`all_clean = false`).
///
/// # Errors
///
/// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any target path escapes confinement
///   or traverses/targets a symbolic link.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unexpected OS I/O errors.
pub fn verify_hashes(
    workspace: &ConfinedWorkspace,
    input: &VerifyHashesInput,
) -> Result<VerifyHashesOutput, AxError> {
    verify_hashes_with_overlay(workspace, None, input)
}

/// Verifies cryptographic digests with read-through visibility into `overlay`.
///
/// # Errors
///
/// Returns the same error taxonomy as [`verify_hashes`].
pub fn verify_hashes_with_overlay(
    workspace: &ConfinedWorkspace,
    overlay: Option<&VirtualOverlay>,
    input: &VerifyHashesInput,
) -> Result<VerifyHashesOutput, AxError> {
    let mut results = Vec::with_capacity(input.targets.len());
    let mut all_clean = true;

    for target in &input.targets {
        let rel_path = RelPath::parse(&target.path)?;

        let actual_digests = if let Some(VirtualFileState::Modified {
            post_blake3_8,
            post_sha256_8,
            ..
        }) = overlay.and_then(|ov| ov.get(&rel_path))
        {
            Some((post_blake3_8.clone(), post_sha256_8.clone()))
        } else {
            workspace
                .file_digests(&rel_path)?
                .map(|digests| (digests.blake3_8, digests.sha256_8))
        };

        let record = match actual_digests {
            None => {
                all_clean = false;
                HashVerificationRecord {
                    path: rel_path.as_str().to_owned(),
                    status: HashStatus::Missing,
                    actual_blake3_8: None,
                    actual_sha256_8: None,
                    expected_blake3_8: target.expected_blake3_8.clone(),
                    expected_sha256_8: target.expected_sha256_8.clone(),
                }
            }
            Some((actual_b3, actual_sha)) => {
                let status = match (
                    target.expected_blake3_8.as_deref(),
                    target.expected_sha256_8.as_deref(),
                ) {
                    (None, None) => HashStatus::New,
                    (expected_b3, expected_sha) => {
                        let b3_matches =
                            expected_b3.is_none_or(|exp| exp.eq_ignore_ascii_case(&actual_b3));
                        let sha_matches =
                            expected_sha.is_none_or(|exp| exp.eq_ignore_ascii_case(&actual_sha));
                        if b3_matches && sha_matches {
                            HashStatus::Clean
                        } else {
                            all_clean = false;
                            HashStatus::Stale
                        }
                    }
                };

                HashVerificationRecord {
                    path: rel_path.as_str().to_owned(),
                    status,
                    actual_blake3_8: Some(actual_b3),
                    actual_sha256_8: Some(actual_sha),
                    expected_blake3_8: target.expected_blake3_8.clone(),
                    expected_sha256_8: target.expected_sha256_8.clone(),
                }
            }
        };

        results.push(record);
    }

    Ok(VerifyHashesOutput { results, all_clean })
}

#[cfg(test)]
mod tests {
    use super::{verify_hashes, verify_hashes_with_overlay};
    use crate::error::AxErrorCode;
    use crate::fs::{ConfinedWorkspace, VirtualOverlay, compute_digests};
    use crate::tools::contracts::{HashStatus, HashTarget, VerifyHashesInput};
    use crate::types::RelPath;

    #[test]
    fn classifies_clean_stale_new_and_missing_with_case_insensitive_hex()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();

        let alpha = b"pub fn alpha() -> u32 { 1 }\n";
        let beta = b"pub fn beta() -> u32 { 2 }\n";
        let gamma = b"pub fn gamma() -> u32 { 3 }\n";
        std::fs::write(root.join("alpha.rs"), alpha)?;
        std::fs::write(root.join("beta.rs"), beta)?;
        std::fs::write(root.join("gamma.rs"), gamma)?;

        let alpha_digests = compute_digests(alpha);
        let beta_digests = compute_digests(beta);
        let gamma_digests = compute_digests(gamma);

        let ws = ConfinedWorkspace::open(root)?;

        // Clean (uppercase expected hex) + New -> all_clean remains true!
        let clean_and_new = verify_hashes(
            &ws,
            &VerifyHashesInput {
                targets: vec![
                    HashTarget {
                        path: "alpha.rs".to_owned(),
                        expected_blake3_8: Some(alpha_digests.blake3_8.to_ascii_uppercase()),
                        expected_sha256_8: Some(alpha_digests.sha256_8.to_ascii_uppercase()),
                    },
                    HashTarget {
                        path: "gamma.rs".to_owned(),
                        expected_blake3_8: None,
                        expected_sha256_8: None,
                    },
                ],
            },
        )?;
        assert!(clean_and_new.all_clean);
        assert_eq!(clean_and_new.results[0].status, HashStatus::Clean);
        assert_eq!(clean_and_new.results[1].status, HashStatus::New);
        assert_eq!(
            clean_and_new.results[1].actual_blake3_8.as_deref(),
            Some(gamma_digests.blake3_8.as_str())
        );

        // Mixed CLEAN, STALE (blake3 ok, sha256 wrong), NEW, MISSING -> all_clean = false!
        let mixed = verify_hashes(
            &ws,
            &VerifyHashesInput {
                targets: vec![
                    HashTarget {
                        path: "alpha.rs".to_owned(),
                        expected_blake3_8: Some(alpha_digests.blake3_8),
                        expected_sha256_8: None,
                    },
                    HashTarget {
                        path: "beta.rs".to_owned(),
                        expected_blake3_8: Some(beta_digests.blake3_8),
                        expected_sha256_8: Some("00000000".to_owned()),
                    },
                    HashTarget {
                        path: "gamma.rs".to_owned(),
                        expected_blake3_8: None,
                        expected_sha256_8: None,
                    },
                    HashTarget {
                        path: "missing.rs".to_owned(),
                        expected_blake3_8: Some("deadbeef".to_owned()),
                        expected_sha256_8: None,
                    },
                ],
            },
        )?;
        assert!(!mixed.all_clean);
        assert_eq!(mixed.results[0].status, HashStatus::Clean);
        assert_eq!(mixed.results[1].status, HashStatus::Stale);
        assert_eq!(mixed.results[2].status, HashStatus::New);
        assert_eq!(mixed.results[3].status, HashStatus::Missing);
        assert!(mixed.results[3].actual_blake3_8.is_none());
        assert!(mixed.results[3].actual_sha256_8.is_none());

        Ok(())
    }

    #[test]
    fn overlay_staged_digests_override_disk_and_symlink_fails_exit_3()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::write(root.join("a.rs"), "fn v0() {}\n")?;

        let ws = ConfinedWorkspace::open(root)?;
        let mut overlay = VirtualOverlay::new();
        let staged = overlay.stage_write(
            &ws,
            &RelPath::parse("a.rs")?,
            "fn v1() {}\n".to_owned(),
            None,
            None,
        )?;

        let verified = verify_hashes_with_overlay(
            &ws,
            Some(&overlay),
            &VerifyHashesInput {
                targets: vec![HashTarget {
                    path: "a.rs".to_owned(),
                    expected_blake3_8: Some(staged.blake3_8.clone()),
                    expected_sha256_8: Some(staged.sha256_8),
                }],
            },
        )?;
        assert!(verified.all_clean);
        assert_eq!(verified.results[0].status, HashStatus::Clean);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(root.join("a.rs"), root.join("link.rs"))?;
            let Err(err) = verify_hashes(
                &ws,
                &VerifyHashesInput {
                    targets: vec![HashTarget {
                        path: "link.rs".to_owned(),
                        expected_blake3_8: None,
                        expected_sha256_8: None,
                    }],
                },
            ) else {
                return Err("expected symlink verify_hashes target to fail".into());
            };
            assert_eq!(err.code(), AxErrorCode::AxErrConfinement);
            assert_eq!(err.exit_code(), 3);
        }

        Ok(())
    }
}
