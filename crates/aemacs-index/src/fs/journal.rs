//! Crash-safe `AXJ1` binary undo journal (`TxJournal`) with `postcard` pre-images,
//! `BLAKE3-256` integrity verification, atomic multi-file rollback, and startup recovery.

use std::io::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use cap_tempfile::TempFile;
use serde::{Deserialize, Serialize};

use crate::error::AxError;
use crate::fs::atomic::{FileModifiedEvent, OnFileModified, commit_raw_bytes, count_lines};
use crate::fs::confined::{
    ConfinedWorkspace, FileDigests, compute_digests, ensure_writable_path, format_hex_prefix_8,
    stream_read_raw, sync_dir,
};
use crate::fs::overlay::{VirtualFileState, VirtualOverlay};
use crate::types::RelPath;

/// 4-byte binary magic prefix identifying `aemacs-index` transaction journals.
pub const JOURNAL_MAGIC: [u8; 4] = *b"AXJ1";

/// Binary journal wire format version.
pub const JOURNAL_VERSION: u32 = 1;

/// Fixed `AXJ1` header length in bytes (`4B magic + 4B version + 1B state + 4B payload_len`).
const JOURNAL_HEADER_BYTES: usize = 13;

/// Trailing `BLAKE3-256` checksum length in bytes.
const JOURNAL_CHECKSUM_BYTES: usize = 32;

/// Monotonic per-process sequence counter mixed into `hash8` to prevent same-millisecond collisions.
static TX_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Lifecycle state persisted inside the `AXJ1` binary header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum JournalState {
    /// Pre-images are synced on disk; target file mutations may be in flight (`0x01`).
    Prepared = 0x01,
    /// All target mutations have been atomically replaced and synced (`0x02`).
    Committed = 0x02,
    /// All mutations have been rolled back and tombstones removed (`0x03`).
    RolledBack = 0x03,
}

impl JournalState {
    /// Returns the wire-format `u8` discriminant for this state.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Prepared => 0x01,
            Self::Committed => 0x02,
            Self::RolledBack => 0x03,
        }
    }

    /// Decodes a wire-format state byte into [`JournalState`].
    ///
    /// # Errors
    ///
    /// Returns [`AxError::InternalIoOrIndexError`] if `byte` is not `0x01`, `0x02`, or `0x03`.
    pub fn from_u8(byte: u8) -> Result<Self, AxError> {
        match byte {
            0x01 => Ok(Self::Prepared),
            0x02 => Ok(Self::Committed),
            0x03 => Ok(Self::RolledBack),
            other => Err(AxError::InternalIoOrIndexError {
                message: format!("invalid AXJ1 journal state byte: 0x{other:02x}"),
            }),
        }
    }
}

/// Pre-image record stored in an `AXJ1` journal for one mutated workspace path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Confined workspace-relative path of the mutated file.
    pub path: RelPath,
    /// `true` if the file existed prior to the transaction; `false` for newly created tombstones.
    pub existed_before: bool,
    /// Original disk bytes when `existed_before == true` (empty for tombstones).
    pub original_bytes: Vec<u8>,
    /// Original Unix permission bits (`mode & 0o7777`) when `existed_before == true` on Unix.
    pub posix_mode: Option<u32>,
}

/// Serialized `postcard` payload embedded inside an `AXJ1` journal frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalPayload {
    /// Unique transaction identifier (`tx_<unix_ms>_<hash8>`).
    pub transaction_id: String,
    /// Pre-images for every file touched by this transaction in deterministic path order.
    pub entries: Vec<JournalEntry>,
}

/// Decoded `AXJ1` binary journal frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedJournal {
    /// Persisted transaction lifecycle state.
    pub state: JournalState,
    /// Deserialized pre-image payload.
    pub payload: JournalPayload,
}

/// Handle representing a durably synced `0x01` (`PREPARED`) transaction journal on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedTransaction {
    /// Unique transaction identifier (`tx_<unix_ms>_<hash8>`).
    pub transaction_id: String,
    /// Filename inside `.aemacs-index/tx/` (`tx_<unix_ms>_<hash8>.journal`).
    pub file_name: String,
    /// Pre-image payload recorded in the journal.
    pub payload: JournalPayload,
}

/// Summary of a single rolled-back transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackReport {
    /// Transaction identifier that was rolled back.
    pub transaction_id: String,
    /// Existing files restored to their pre-transaction bytes and `POSIX` mode bits.
    pub restored_files: Vec<RelPath>,
    /// Newly created (`existed_before == false`) tombstone files unlinked during rollback.
    pub removed_files: Vec<RelPath>,
}

/// Summary returned by [`TxJournal::commit_overlay`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReport {
    /// Transaction identifier when committed (`None` for empty overlays or `dry_run`).
    pub transaction_id: Option<String>,
    /// Paths committed (or validated in `dry_run`) in deterministic order.
    pub committed_files: Vec<RelPath>,
    /// `true` when executed in `dry_run` mode with zero filesystem side effects.
    pub dry_run: bool,
}

/// Summary returned by [`TxJournal::recover_pending`] on startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Pending `0x01` (`PREPARED`) journals that were idempotently rolled back and removed.
    pub rolled_back: Vec<RollbackReport>,
    /// Completed (`0x02` or `0x03`) stale journal filenames that were cleaned up.
    pub cleaned_completed_journals: Vec<String>,
}

/// Private capability-scoped manager for `.aemacs-index/tx/tx_<unix_ms>_<hash8>.journal`.
#[derive(Debug)]
pub struct TxJournal {
    tx_dir: Dir,
}

impl TxJournal {
    /// Opens or creates the private `.aemacs-index/tx/` capability directory beneath `workspace`.
    ///
    /// Rejects any symlink along `.aemacs-index` or `.aemacs-index/tx`.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if `.aemacs-index` or `tx` is a symlink.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on OS I/O errors.
    pub fn open(workspace: &ConfinedWorkspace) -> Result<Self, AxError> {
        let tx_dir = workspace.open_or_create_tx_dir()?;
        Ok(Self { tx_dir })
    }

    /// Persists all pre-images from `overlay` into a durably synced `0x01` (`PREPARED`)
    /// `AXJ1` journal inside `.aemacs-index/tx/`.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ProtectedWorkspaceMetadata`] (`exit 3`) if any entry targets
    ///   protected VCS or index metadata.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on serialization or OS I/O failure.
    pub fn prepare(&self, overlay: &VirtualOverlay) -> Result<PreparedTransaction, AxError> {
        let mut entries = Vec::with_capacity(overlay.len());
        for (rel_path, state) in overlay.entries() {
            ensure_writable_path(rel_path)?;
            let VirtualFileState::Modified {
                existed_before,
                original_bytes,
                original_mode,
                ..
            } = state;
            entries.push(JournalEntry {
                path: rel_path.clone(),
                existed_before: *existed_before,
                original_bytes: original_bytes.clone(),
                posix_mode: *original_mode,
            });
        }

        let unix_ms = current_unix_millis();
        let seq = TX_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let seed_bytes =
            postcard::to_stdvec(&entries).map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to serialize journal entries for tx id hash: {err}"),
            })?;
        let mut id_hasher = blake3::Hasher::new();
        id_hasher.update(&unix_ms.to_le_bytes());
        id_hasher.update(&seq.to_le_bytes());
        id_hasher.update(&seed_bytes);
        let hash8 = format_hex_prefix_8(id_hasher.finalize().as_bytes());

        let transaction_id = format!("tx_{unix_ms}_{hash8}");
        let file_name = format!("{transaction_id}.journal");
        let payload = JournalPayload {
            transaction_id: transaction_id.clone(),
            entries,
        };

        let frame = encode_journal_frame(JournalState::Prepared, &payload)?;
        self.write_journal_atomic(&file_name, &frame)?;

        Ok(PreparedTransaction {
            transaction_id,
            file_name,
            payload,
        })
    }

    /// Atomically commits all mutations staged in `overlay` using a `PREPARED` -> `COMMITTED`
    /// `AXJ1` journal lifecycle.
    ///
    /// If any target commit fails, [`Self::rollback`] is executed immediately to restore all
    /// modified files with original `POSIX` mode bits and unlink all newly created tombstones,
    /// returning [`AxError::BatchTransactionRolledBack`] (`exit 5`).
    ///
    /// `on_modified` is invoked strictly AFTER every `rename(2)` AND journal commit completes,
    /// and is NEVER called during `dry_run` or rollback.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ProtectedWorkspaceMetadata`] (`exit 3`) if any entry is protected.
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) on symlink violation.
    /// - Returns [`AxError::BatchTransactionRolledBack`] (`exit 5`) if any target commit fails
    ///   and rollback succeeds.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if journal I/O or rollback fails.
    pub fn commit_overlay(
        &self,
        workspace: &ConfinedWorkspace,
        overlay: &VirtualOverlay,
        dry_run: bool,
        on_modified: Option<&dyn OnFileModified>,
    ) -> Result<CommitReport, AxError> {
        let mut planned_paths = Vec::with_capacity(overlay.len());
        for rel_path in overlay.entries().keys() {
            ensure_writable_path(rel_path)?;
            workspace.verify_no_symlinks_on_existing_prefix(rel_path)?;
            planned_paths.push(rel_path.clone());
        }

        if dry_run {
            return Ok(CommitReport {
                transaction_id: None,
                committed_files: planned_paths,
                dry_run: true,
            });
        }

        if overlay.is_empty() {
            return Ok(CommitReport {
                transaction_id: None,
                committed_files: Vec::new(),
                dry_run: false,
            });
        }

        let tx = self.prepare(overlay)?;
        let mut events = Vec::with_capacity(overlay.len());

        for (rel_path, state) in overlay.entries() {
            let VirtualFileState::Modified {
                original_mode,
                staged_content,
                ..
            } = state;

            if let Err(commit_err) = commit_raw_bytes(
                workspace,
                rel_path,
                staged_content.as_bytes(),
                *original_mode,
            ) {
                self.rollback(workspace, &tx)?;
                return Err(AxError::BatchTransactionRolledBack {
                    transaction_id: tx.transaction_id,
                    failed_step_id: rel_path.as_str().to_owned(),
                    cause: commit_err.to_string(),
                });
            }

            let digests: FileDigests = compute_digests(staged_content.as_bytes());
            events.push(FileModifiedEvent {
                path: rel_path.clone(),
                digests,
                line_count: count_lines(staged_content),
            });
        }

        self.mark_committed(&tx)?;

        if let Some(hook) = on_modified {
            for event in &events {
                hook.on_file_modified(event);
            }
        }

        Ok(CommitReport {
            transaction_id: Some(tx.transaction_id),
            committed_files: planned_paths,
            dry_run: false,
        })
    }

    /// Rolls back a prepared transaction by restoring every `existed_before == true` pre-image
    /// via sibling atomic `rename(2)` with original `POSIX` mode bits, unlinking every
    /// `existed_before == false` tombstone, syncing parent directories, marking `state = 0x03`,
    /// and unlinking the journal file.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ProtectedWorkspaceMetadata`] (`exit 3`) if a journal entry references
    ///   a protected path.
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if a symlink is encountered.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on restoration or journal I/O errors.
    pub fn rollback(
        &self,
        workspace: &ConfinedWorkspace,
        tx: &PreparedTransaction,
    ) -> Result<RollbackReport, AxError> {
        let mut restored_files = Vec::new();
        let mut removed_files = Vec::new();

        for entry in tx.payload.entries.iter().rev() {
            ensure_writable_path(&entry.path)?;

            if entry.existed_before {
                let _ = commit_raw_bytes(
                    workspace,
                    &entry.path,
                    &entry.original_bytes,
                    entry.posix_mode,
                )?;
                restored_files.push(entry.path.clone());
            } else {
                let unlinked = unlink_tombstone_confined(workspace, &entry.path)?;
                if unlinked {
                    removed_files.push(entry.path.clone());
                }
            }
        }

        let rolled_back_frame = encode_journal_frame(JournalState::RolledBack, &tx.payload)?;
        self.write_journal_atomic(&tx.file_name, &rolled_back_frame)?;
        self.remove_journal_file(&tx.file_name)?;

        Ok(RollbackReport {
            transaction_id: tx.transaction_id.clone(),
            restored_files,
            removed_files,
        })
    }

    /// Replays any `0x01` (`PREPARED`) journal left in `.aemacs-index/tx/` from an abrupt crash
    /// idempotently on startup, and cleans up any stale `0x02`/`0x03` journals.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if a journal entry or target path
    ///   is a symbolic link.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if a journal file fails `AXJ1`
    ///   framing or `BLAKE3-256` checksum verification, or on OS I/O errors.
    pub fn recover_pending(
        &self,
        workspace: &ConfinedWorkspace,
    ) -> Result<RecoveryReport, AxError> {
        let journal_names = self.list_journal_filenames()?;
        let mut rolled_back = Vec::new();
        let mut cleaned_completed_journals = Vec::new();

        for file_name in journal_names {
            let decoded = self.read_and_decode_journal(&file_name)?;
            match decoded.state {
                JournalState::Prepared => {
                    let tx = PreparedTransaction {
                        transaction_id: decoded.payload.transaction_id.clone(),
                        file_name,
                        payload: decoded.payload,
                    };
                    let report = self.rollback(workspace, &tx)?;
                    rolled_back.push(report);
                }
                JournalState::Committed | JournalState::RolledBack => {
                    self.remove_journal_file(&file_name)?;
                    cleaned_completed_journals.push(file_name);
                }
            }
        }

        Ok(RecoveryReport {
            rolled_back,
            cleaned_completed_journals,
        })
    }

    /// Transitions a prepared journal to `0x02` (`COMMITTED`), syncs it, and unlinks it cleanly.
    fn mark_committed(&self, tx: &PreparedTransaction) -> Result<(), AxError> {
        let frame = encode_journal_frame(JournalState::Committed, &tx.payload)?;
        self.write_journal_atomic(&tx.file_name, &frame)?;
        self.remove_journal_file(&tx.file_name)?;
        Ok(())
    }

    fn write_journal_atomic(&self, file_name: &str, bytes: &[u8]) -> Result<(), AxError> {
        let mut temp_file =
            TempFile::new(&self.tx_dir).map_err(|err| AxError::InternalIoOrIndexError {
                message: format!(
                    "failed to create sibling temp file for journal '{file_name}': {err}"
                ),
            })?;

        temp_file
            .write_all(bytes)
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to write journal '{file_name}': {err}"),
            })?;
        temp_file
            .flush()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to flush journal '{file_name}': {err}"),
            })?;
        temp_file
            .as_file()
            .sync_all()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to sync_all() journal '{file_name}': {err}"),
            })?;
        temp_file
            .replace(file_name)
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to atomically replace journal '{file_name}': {err}"),
            })?;

        sync_dir(&self.tx_dir, ".aemacs-index/tx")
    }

    fn remove_journal_file(&self, file_name: &str) -> Result<(), AxError> {
        match self.tx_dir.remove_file(file_name) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to unlink journal '{file_name}': {err}"),
                });
            }
        }
        sync_dir(&self.tx_dir, ".aemacs-index/tx")
    }

    fn list_journal_filenames(&self) -> Result<Vec<String>, AxError> {
        let read_dir = self
            .tx_dir
            .entries()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to list '.aemacs-index/tx': {err}"),
            })?;

        let mut names = Vec::new();
        for entry_res in read_dir {
            let entry = entry_res.map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to read entry in '.aemacs-index/tx': {err}"),
            })?;
            let os_name = entry.file_name();
            let Some(name) = os_name.to_str() else {
                continue;
            };
            if !name.ends_with(".journal") {
                continue;
            }
            let meta = self.tx_dir.symlink_metadata(name).map_err(|err| {
                AxError::InternalIoOrIndexError {
                    message: format!("failed to stat journal '{name}': {err}"),
                }
            })?;
            if meta.file_type().is_symlink() {
                return Err(AxError::ConfinementViolation {
                    path: format!(".aemacs-index/tx/{name}"),
                    reason: "symbolic link journal file is prohibited".to_owned(),
                });
            }
            if meta.file_type().is_file() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    fn read_and_decode_journal(&self, file_name: &str) -> Result<DecodedJournal, AxError> {
        let meta = self.tx_dir.symlink_metadata(file_name).map_err(|err| {
            AxError::InternalIoOrIndexError {
                message: format!("failed to stat journal '{file_name}': {err}"),
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(AxError::ConfinementViolation {
                path: format!(".aemacs-index/tx/{file_name}"),
                reason: "symbolic link journal file is prohibited".to_owned(),
            });
        }

        let mut opts = OpenOptions::new();
        opts.read(true).follow(FollowSymlinks::No);
        let mut file = self.tx_dir.open_with(file_name, &opts).map_err(|err| {
            AxError::InternalIoOrIndexError {
                message: format!("failed to open journal '{file_name}': {err}"),
            }
        })?;

        let synthetic_path = RelPath::parse(&format!(".aemacs-index/tx/{file_name}"))?;
        let (raw, _digests) = stream_read_raw(&mut file, &synthetic_path)?;
        decode_journal_frame(&raw)
    }
}

/// Encodes an `AXJ1` binary journal frame:
/// `[b"AXJ1" (4B)][version: 1_u32 LE][state: u8][payload_len: u32 LE][postcard_bytes][blake3_256: [u8; 32]]`.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] if `postcard` serialization fails or payload
/// exceeds `u32::MAX` bytes.
pub fn encode_journal_frame(
    state: JournalState,
    payload: &JournalPayload,
) -> Result<Vec<u8>, AxError> {
    let payload_bytes =
        postcard::to_stdvec(payload).map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to postcard-encode AXJ1 payload: {err}"),
        })?;

    let payload_len =
        u32::try_from(payload_bytes.len()).map_err(|_| AxError::InternalIoOrIndexError {
            message: format!(
                "AXJ1 journal payload length {} exceeds u32::MAX",
                payload_bytes.len()
            ),
        })?;

    let total_len = JOURNAL_HEADER_BYTES
        .checked_add(payload_bytes.len())
        .and_then(|v| v.checked_add(JOURNAL_CHECKSUM_BYTES))
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXJ1 journal frame size overflow".to_owned(),
        })?;

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(&JOURNAL_MAGIC);
    frame.extend_from_slice(&JOURNAL_VERSION.to_le_bytes());
    frame.push(state.as_u8());
    frame.extend_from_slice(&payload_len.to_le_bytes());
    frame.extend_from_slice(&payload_bytes);

    let checksum = blake3::hash(&frame);
    frame.extend_from_slice(checksum.as_bytes());
    Ok(frame)
}

/// Decodes and integrity-verifies an `AXJ1` binary journal frame.
///
/// # Errors
///
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if the magic bytes, version,
///   state byte, length framing, `BLAKE3-256` checksum, or `postcard` payload are invalid.
/// - Returns [`AxError::ProtectedWorkspaceMetadata`] (`exit 3`) if any decoded entry targets
///   protected metadata.
pub fn decode_journal_frame(raw: &[u8]) -> Result<DecodedJournal, AxError> {
    let min_len = JOURNAL_HEADER_BYTES + JOURNAL_CHECKSUM_BYTES;
    if raw.len() < min_len {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "truncated AXJ1 journal frame: got {} bytes, minimum is {min_len}",
                raw.len()
            ),
        });
    }

    let Some(magic) = raw.get(0..4) else {
        return Err(AxError::InternalIoOrIndexError {
            message: "missing AXJ1 magic header".to_owned(),
        });
    };
    if magic != JOURNAL_MAGIC {
        return Err(AxError::InternalIoOrIndexError {
            message: "invalid AXJ1 journal magic header".to_owned(),
        });
    }

    let version_bytes: [u8; 4] = raw
        .get(4..8)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "missing AXJ1 version field".to_owned(),
        })?;
    let version = u32::from_le_bytes(version_bytes);
    if version != JOURNAL_VERSION {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "unsupported AXJ1 journal version {version} (expected {JOURNAL_VERSION})"
            ),
        });
    }

    let state_byte = *raw.get(8).ok_or_else(|| AxError::InternalIoOrIndexError {
        message: "missing AXJ1 state byte".to_owned(),
    })?;
    let state = JournalState::from_u8(state_byte)?;

    let payload_len_bytes: [u8; 4] = raw
        .get(9..13)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "missing AXJ1 payload length field".to_owned(),
        })?;
    let payload_len_u32 = u32::from_le_bytes(payload_len_bytes);
    let payload_len =
        usize::try_from(payload_len_u32).map_err(|_| AxError::InternalIoOrIndexError {
            message: format!("AXJ1 payload length {payload_len_u32} exceeds platform usize"),
        })?;

    let body_end = JOURNAL_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXJ1 payload end offset overflow".to_owned(),
        })?;
    let expected_total = body_end
        .checked_add(JOURNAL_CHECKSUM_BYTES)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXJ1 total frame length overflow".to_owned(),
        })?;

    if raw.len() != expected_total {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "AXJ1 frame length mismatch: header declares {expected_total} bytes, got {}",
                raw.len()
            ),
        });
    }

    let Some(body) = raw.get(..body_end) else {
        return Err(AxError::InternalIoOrIndexError {
            message: "failed to slice AXJ1 frame body".to_owned(),
        });
    };
    let stored_checksum_arr: [u8; 32] = raw
        .get(body_end..expected_total)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "failed to slice AXJ1 BLAKE3-256 checksum trailer".to_owned(),
        })?;

    let computed_checksum = blake3::hash(body);
    let stored_checksum = blake3::Hash::from_bytes(stored_checksum_arr);
    if computed_checksum != stored_checksum {
        return Err(AxError::InternalIoOrIndexError {
            message: "AXJ1 journal BLAKE3-256 checksum verification failed".to_owned(),
        });
    }

    let Some(payload_slice) = raw.get(JOURNAL_HEADER_BYTES..body_end) else {
        return Err(AxError::InternalIoOrIndexError {
            message: "failed to slice AXJ1 postcard payload".to_owned(),
        });
    };
    let payload: JournalPayload =
        postcard::from_bytes(payload_slice).map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to decode AXJ1 postcard payload: {err}"),
        })?;

    for entry in &payload.entries {
        ensure_writable_path(&entry.path)?;
    }

    Ok(DecodedJournal { state, payload })
}

/// Strictly internal tombstone unlinker invoked ONLY by [`TxJournal::rollback`] for
/// `existed_before == false` entries.
fn unlink_tombstone_confined(
    workspace: &ConfinedWorkspace,
    rel_path: &RelPath,
) -> Result<bool, AxError> {
    let Some((parent_dir, leaf_name)) = workspace.resolve_existing_writable_parent_dir(rel_path)?
    else {
        return Ok(false);
    };

    match parent_dir.symlink_metadata(&leaf_name) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(AxError::ConfinementViolation {
                    path: rel_path.as_str().to_owned(),
                    reason: format!("symbolic link tombstone '{leaf_name}' cannot be unlinked"),
                });
            }
            if !meta.file_type().is_file() {
                return Ok(false);
            }
            match parent_dir.remove_file(&leaf_name) {
                Ok(()) => {
                    sync_dir(&parent_dir, rel_path.as_str())?;
                    Ok(true)
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(err) => Err(AxError::InternalIoOrIndexError {
                    message: format!(
                        "failed to unlink rollback tombstone '{}': {err}",
                        rel_path.as_str()
                    ),
                }),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(AxError::InternalIoOrIndexError {
            message: format!(
                "failed to stat rollback tombstone '{}': {err}",
                rel_path.as_str()
            ),
        }),
    }
}

fn current_unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_millis())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        JOURNAL_MAGIC, JOURNAL_VERSION, JournalEntry, JournalPayload, JournalState, TxJournal,
        decode_journal_frame, encode_journal_frame,
    };
    use crate::error::{AxError, AxErrorCode};
    use crate::fs::atomic::{FileModifiedEvent, OnFileModified};
    use crate::fs::confined::ConfinedWorkspace;
    use crate::fs::overlay::VirtualOverlay;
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
    fn binary_axj1_frame_layout_roundtrips_and_detects_tampering()
    -> Result<(), Box<dyn std::error::Error>> {
        let payload = JournalPayload {
            transaction_id: "tx_1700000000000_deadbeef".to_owned(),
            entries: vec![
                JournalEntry {
                    path: RelPath::parse("src/main.rs")?,
                    existed_before: true,
                    original_bytes: b"fn main() {}\n".to_vec(),
                    posix_mode: Some(0o644),
                },
                JournalEntry {
                    path: RelPath::parse("src/new.rs")?,
                    existed_before: false,
                    original_bytes: Vec::new(),
                    posix_mode: None,
                },
            ],
        };

        let mut encoded = encode_journal_frame(JournalState::Prepared, &payload)?;
        assert_eq!(encoded.get(0..4), Some(JOURNAL_MAGIC.as_slice()));
        assert_eq!(
            encoded.get(4..8),
            Some(JOURNAL_VERSION.to_le_bytes().as_slice())
        );
        assert_eq!(encoded.get(8), Some(&0x01_u8));

        let decoded = decode_journal_frame(&encoded)?;
        assert_eq!(decoded.state, JournalState::Prepared);
        assert_eq!(decoded.payload, payload);

        // Flip a single bit in the payload and verify BLAKE3-256 rejects it.
        if let Some(byte) = encoded.get_mut(14) {
            *byte ^= 0x01;
        }
        let Err(tamper_err) = decode_journal_frame(&encoded) else {
            return Err("expected corrupted AXJ1 checksum to fail".into());
        };
        assert_eq!(tamper_err.code(), AxErrorCode::AxErrInternal);
        Ok(())
    }

    #[test]
    fn commit_overlay_succeeds_fires_hooks_after_commit_and_skips_hooks_on_dry_run()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(tmp.path().join("src/a.rs"), "old_a\n")?;

        let ws = ConfinedWorkspace::open(tmp.path())?;
        let journal = TxJournal::open(&ws)?;
        let mut overlay = VirtualOverlay::new();
        overlay.stage_write(
            &ws,
            &RelPath::parse("src/a.rs")?,
            "new_a\n".to_owned(),
            None,
            None,
        )?;
        overlay.stage_write(
            &ws,
            &RelPath::parse("src/b.rs")?,
            "new_b\n".to_owned(),
            None,
            None,
        )?;

        let hook = CountingHook::new();
        let dry = journal.commit_overlay(&ws, &overlay, true, Some(&hook))?;
        assert!(dry.dry_run);
        assert!(dry.transaction_id.is_none());
        assert_eq!(hook.count(), 0);
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("src/a.rs"))?,
            "old_a\n"
        );
        assert!(!tmp.path().join("src/b.rs").exists());

        let committed = journal.commit_overlay(&ws, &overlay, false, Some(&hook))?;
        assert!(!committed.dry_run);
        assert!(committed.transaction_id.is_some());
        assert_eq!(committed.committed_files.len(), 2);
        assert_eq!(hook.count(), 2);

        assert_eq!(
            std::fs::read_to_string(tmp.path().join("src/a.rs"))?,
            "new_a\n"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("src/b.rs"))?,
            "new_b\n"
        );

        // No leftover journal files after clean commit.
        let tx_entries = std::fs::read_dir(tmp.path().join(".aemacs-index/tx"))?.count();
        assert_eq!(tx_entries, 0);
        Ok(())
    }

    #[test]
    fn mid_batch_commit_failure_rolls_back_all_prior_writes_restores_mode_and_unlinks_tombstones()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let script_path = tmp.path().join("a_script.sh");
        std::fs::write(&script_path, "#!/bin/sh\necho original\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))?;
        }

        let ws = ConfinedWorkspace::open(tmp.path())?;
        let journal = TxJournal::open(&ws)?;
        let mut overlay = VirtualOverlay::new();

        // Alphabetical order in BTreeMap:
        // 1. a_script.sh (existed_before = true, 0755)
        // 2. b_created.txt (existed_before = false, tombstone)
        // 3. c_conflict (staged before being turned into a directory on disk -> fails step 3!)
        overlay.stage_write(
            &ws,
            &RelPath::parse("a_script.sh")?,
            "#!/bin/sh\necho mutated\n".to_owned(),
            None,
            None,
        )?;
        overlay.stage_write(
            &ws,
            &RelPath::parse("b_created.txt")?,
            "should be unlinked on rollback\n".to_owned(),
            None,
            None,
        )?;
        overlay.stage_write(
            &ws,
            &RelPath::parse("c_conflict")?,
            "will collide with directory\n".to_owned(),
            None,
            None,
        )?;

        // Introduce directory conflict at step 3 so steps 1 & 2 commit and step 3 fails.
        std::fs::create_dir(tmp.path().join("c_conflict"))?;

        let hook = CountingHook::new();
        let Err(err) = journal.commit_overlay(&ws, &overlay, false, Some(&hook)) else {
            return Err("expected step 3 conflict to trigger BatchTransactionRolledBack".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrBatchRolledBack);
        assert_eq!(err.exit_code(), 5);
        assert!(matches!(err, AxError::BatchTransactionRolledBack { .. }));
        // Hook MUST NOT fire on rolled-back batch.
        assert_eq!(hook.count(), 0);

        // Step 1 restored byte-for-byte with original 0755 mode.
        assert_eq!(
            std::fs::read_to_string(&script_path)?,
            "#!/bin/sh\necho original\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&script_path)?.permissions().mode() & 0o7777;
            assert_eq!(mode, 0o755);
        }

        // Step 2 tombstone cleanly unlinked.
        assert!(!tmp.path().join("b_created.txt").exists());

        // Journal cleanly marked 0x03 and unlinked.
        let tx_entries = std::fs::read_dir(tmp.path().join(".aemacs-index/tx"))?.count();
        assert_eq!(tx_entries, 0);
        Ok(())
    }

    #[test]
    fn simulated_crash_recovery_replays_prepared_journal_idempotently()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let existing_path = tmp.path().join("bin").join("run.sh");
        std::fs::create_dir_all(tmp.path().join("bin"))?;
        std::fs::write(&existing_path, "#!/bin/sh\necho safe\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&existing_path, std::fs::Permissions::from_mode(0o755))?;
        }

        let ws = ConfinedWorkspace::open(tmp.path())?;
        let journal = TxJournal::open(&ws)?;

        let mut overlay = VirtualOverlay::new();
        overlay.stage_write(
            &ws,
            &RelPath::parse("bin/run.sh")?,
            "#!/bin/sh\necho crashed_partial\n".to_owned(),
            None,
            None,
        )?;
        overlay.stage_write(
            &ws,
            &RelPath::parse("new_dir/orphan.txt")?,
            "partial orphan\n".to_owned(),
            None,
            None,
        )?;

        // Step 1: Durably prepare 0x01 journal.
        let prepared = journal.prepare(&overlay)?;
        assert!(
            tmp.path()
                .join(".aemacs-index/tx")
                .join(&prepared.file_name)
                .exists()
        );

        // Step 2: Simulate partial mutation followed by abrupt process crash (SIGKILL).
        std::fs::write(&existing_path, "#!/bin/sh\necho crashed_partial\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&existing_path, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::create_dir_all(tmp.path().join("new_dir"))?;
        std::fs::write(tmp.path().join("new_dir/orphan.txt"), "partial orphan\n")?;

        // Step 3: Simulate restart and run recover_pending().
        let restarted_ws = ConfinedWorkspace::open(tmp.path())?;
        let restarted_journal = TxJournal::open(&restarted_ws)?;
        let recovery = restarted_journal.recover_pending(&restarted_ws)?;

        assert_eq!(recovery.rolled_back.len(), 1);
        assert_eq!(
            recovery
                .rolled_back
                .first()
                .map(|r| r.transaction_id.as_str()),
            Some(prepared.transaction_id.as_str())
        );
        assert_eq!(
            std::fs::read_to_string(&existing_path)?,
            "#!/bin/sh\necho safe\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&existing_path)?.permissions().mode() & 0o7777;
            assert_eq!(mode, 0o755);
        }
        assert!(!tmp.path().join("new_dir/orphan.txt").exists());
        assert_eq!(
            std::fs::read_dir(tmp.path().join(".aemacs-index/tx"))?.count(),
            0
        );

        // Step 4: Running recover_pending() again is strictly idempotent.
        let second_recovery = restarted_journal.recover_pending(&restarted_ws)?;
        assert_eq!(
            second_recovery.rolled_back,
            Vec::<crate::fs::RollbackReport>::new()
        );
        assert_eq!(
            second_recovery.cleaned_completed_journals,
            Vec::<String>::new()
        );
        Ok(())
    }

    #[test]
    fn recover_pending_cleans_committed_journal_without_rolling_back()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("committed.txt");
        std::fs::write(&target, "final committed contents\n")?;

        let ws = ConfinedWorkspace::open(tmp.path())?;
        let journal = TxJournal::open(&ws)?;

        let payload = JournalPayload {
            transaction_id: "tx_1700000000001_12345678".to_owned(),
            entries: vec![JournalEntry {
                path: RelPath::parse("committed.txt")?,
                existed_before: true,
                original_bytes: b"stale pre-image\n".to_vec(),
                posix_mode: Some(0o644),
            }],
        };
        let committed_frame = encode_journal_frame(JournalState::Committed, &payload)?;
        let stale_path = tmp
            .path()
            .join(".aemacs-index/tx/tx_1700000000001_12345678.journal");
        std::fs::write(&stale_path, committed_frame)?;

        let recovery = journal.recover_pending(&ws)?;
        assert_eq!(
            recovery.rolled_back,
            Vec::<crate::fs::RollbackReport>::new()
        );
        assert_eq!(
            recovery.cleaned_completed_journals,
            vec!["tx_1700000000001_12345678.journal".to_owned()]
        );
        assert!(!stale_path.exists());
        // Committed contents must remain untouched!
        assert_eq!(
            std::fs::read_to_string(&target)?,
            "final committed contents\n"
        );
        Ok(())
    }
}
