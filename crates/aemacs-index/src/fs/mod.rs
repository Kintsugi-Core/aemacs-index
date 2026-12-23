//! Capability-scoped filesystem confinement, protected metadata write barrier,
//! crash-atomic sibling writer, transactional virtual overlay, and `AXJ1` undo journal.

pub mod atomic;
pub mod confined;
pub mod journal;
pub mod overlay;

pub use atomic::{
    AtomicWriteReport, AtomicWriter, FileModifiedEvent, OnFileModified, WriteGuardOptions,
    count_lines,
};
pub use confined::{
    BINARY_SNIFF_WINDOW_BYTES, ConfinedWorkspace, FileDigests, IO_CHUNK_BYTES, RawFileSnapshot,
    ReadOutcome, compute_digests, ensure_writable_path, format_hex_prefix_8,
};
pub use journal::{
    CommitReport, DecodedJournal, JOURNAL_MAGIC, JOURNAL_VERSION, JournalEntry, JournalPayload,
    JournalState, PreparedTransaction, RecoveryReport, RollbackReport, TxJournal,
    decode_journal_frame, encode_journal_frame,
};
pub use overlay::{VirtualFileState, VirtualOverlay};
