//! Deterministic confined workspace walking, `UTF-8` span hydration, token-budgeted
//! multi-file ingestion, `64 KiB` heap-buffered linear-time search, and dual-hash verification.

pub mod grep;
pub mod hashes;
pub mod many;
pub mod spans;
pub mod walker;

pub use grep::{
    DEFAULT_CONTEXT_LINES, DEFAULT_MAX_MATCHES, MAX_CONTEXT_LINES, REGEX_SIZE_LIMIT_BYTES,
    grep_search, grep_search_with_overlay,
};
pub use hashes::{verify_hashes, verify_hashes_with_overlay};
pub use many::{read_many_files, read_many_files_with_context};
pub use spans::{read_code_spans, read_code_spans_from_recipes, read_code_spans_with_overlay};
pub use walker::{
    DEFAULT_MAX_ENTRIES, WalkOptions, WalkResult, WalkedFile, detect_language, is_glob_pattern,
    is_protected_dir_name, list_files, list_files_with_overlay, resolve_paths_or_globs,
    walk_workspace,
};
