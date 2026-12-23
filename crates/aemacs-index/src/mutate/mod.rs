//! Pure in-memory structural `AST`/`CST` rewriting, syntactically scoped
//! replacement, Org/Markdown section injection, and deterministic unified diff
//! generation.
//!
//! Every transformation in this module is 100% pure (`&str -> Result<..., AxError>`)
//! and performs zero filesystem I/O; atomic persistence is handled separately
//! by higher-level workspace writers.

pub mod diff;
pub mod inject;
pub mod refactor;
pub mod scoped;

pub use diff::{count_lines_changed, unified_diff};
pub use inject::apply_inject_section_str;
pub use refactor::apply_ast_refactor_str;
pub use scoped::apply_scoped_replace_str;
