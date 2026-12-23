//! Deterministic unified diff generation and changed-line counting.
//!
//! All functions in this module are 100% pure in-memory transformations.

use similar::{ChangeTag, TextDiff};

use crate::types::RelPath;

/// Produces a deterministic 3-line-context unified diff between `before` and
/// `after` using POSIX `a/<path>` and `b/<path>` headers.
///
/// Returns an empty [`String`] when `before == after`.
#[must_use]
pub fn unified_diff(rel_path: &RelPath, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }

    let old_header = format!("a/{rel_path}");
    let new_header = format!("b/{rel_path}");

    TextDiff::from_lines(before, after)
        .unified_diff()
        .context_radius(3)
        .header(&old_header, &new_header)
        .to_string()
}

/// Counts the number of inserted and deleted lines between `before` and
/// `after` using line-level diffing.
///
/// Returns `0` when `before == after`.
#[must_use]
pub fn count_lines_changed(before: &str, after: &str) -> u32 {
    if before == after {
        return 0;
    }

    let diff = TextDiff::from_lines(before, after);
    let mut changed = 0_u32;
    for change in diff.iter_all_changes() {
        if matches!(change.tag(), ChangeTag::Insert | ChangeTag::Delete) {
            changed = changed.saturating_add(1);
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::{count_lines_changed, unified_diff};
    use crate::types::RelPath;

    #[test]
    fn identical_inputs_produce_empty_diff_and_zero_changed_lines()
    -> Result<(), Box<dyn std::error::Error>> {
        let rel = RelPath::parse("src/lib.rs")?;
        let text = "fn main() {}\n";
        assert_eq!(unified_diff(&rel, text, text), "");
        assert_eq!(count_lines_changed(text, text), 0);
        Ok(())
    }

    #[test]
    fn modified_input_renders_git_style_headers_and_context()
    -> Result<(), Box<dyn std::error::Error>> {
        let rel = RelPath::parse("src/mutate/diff.rs")?;
        let before = "line1\nline2\nold_line\nline4\n";
        let after = "line1\nline2\nnew_line\nline4\n";

        let diff = unified_diff(&rel, before, after);
        assert!(diff.contains("--- a/src/mutate/diff.rs\n"));
        assert!(diff.contains("+++ b/src/mutate/diff.rs\n"));
        assert!(diff.contains("-old_line\n"));
        assert!(diff.contains("+new_line\n"));
        assert_eq!(count_lines_changed(before, after), 2);
        Ok(())
    }
}
