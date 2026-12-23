//! Deterministic, table-free `O(N)` UTF-8 token estimator and packing cost math.
//!
//! # Complexity / Invariants
//!
//! - [`estimate_tokens`] scans UTF-8 scalar values in a single `O(N)` pass with `O(1)`
//!   auxiliary memory, zero lookup tables, and zero allocations.
//! - [`smoothed_celf_cost`] applies saturating integer addition so packing ratios remain
//!   finite and panic-free across the entire `u32` range.
//!
//! # Examples
//!
//! Deterministic token estimation combined with [`crate::RelPath::parse`] confinement validation:
//!
//! ```
//! use aemacs_index::token::{estimate_tokens, smoothed_celf_cost};
//! use aemacs_index::RelPath;
//!
//! // Empty input yields 0; camelCase/snake_case subwords split cleanly in O(N).
//! assert_eq!(estimate_tokens(""), 0);
//! assert_eq!(estimate_tokens("camelCase"), 3);
//! assert_eq!(estimate_tokens("snake_case_var"), 4);
//! assert_eq!(smoothed_celf_cost(10), 22);
//!
//! // Valid workspace-relative paths normalize Windows separators to '/'.
//! let rel = RelPath::parse("src\\lib.rs")?;
//! assert_eq!(rel.as_str(), "src/lib.rs");
//! assert!(!rel.is_protected_metadata());
//!
//! // Traversal, absolute, and NUL-containing paths are rejected without I/O.
//! assert!(RelPath::parse("../secret.rs").is_err());
//! assert!(RelPath::parse("/etc/passwd").is_err());
//! assert!(RelPath::parse("src/\0bad.rs").is_err());
//! # Ok::<(), aemacs_index::AxError>(())
//! ```

/// Computes $\lceil L_{\text{id}} / 4 \rceil$ without intermediate `u32` overflow.
const fn alnum_subword_tokens(len: u32) -> u32 {
    (len / 4).saturating_add(if len.is_multiple_of(4) { 0 } else { 1 })
}

/// Estimates the token count of `text` in a single table-free `O(N)` pass over UTF-8 chars.
///
/// Rules:
/// 1. Empty strings return `0`.
/// 2. At the start of each line, every run of `4` consecutive ASCII `' '` bytes or
///    `1` `'\t'` byte contributes `1` token; leftover `1..=3` leading spaces and
///    intra-line spaces/newlines contribute `0` tokens.
/// 3. Contiguous ASCII alphanumeric runs are split on `'_'` boundaries and lowercase-to-uppercase
///    `camelCase` transitions (`aB`). Each subword of length $L$ adds $\lceil L / 4 \rceil$ tokens.
/// 4. Each non-whitespace ASCII punctuation/operator byte (and standalone `'_'` not adjacent to
///    ASCII alphanumeric bytes) adds `1` token.
/// 5. Each non-ASCII UTF-8 `char` of encoded byte length $\ell \in \{2, 3, 4\}$ adds
///    $\lceil \ell / 2 \rceil$ tokens.
/// 6. Any non-empty input returns at least `1`, saturating at `u32::MAX`.
///
/// # Complexity / Invariants
///
/// - Runs in `O(text.len())` time and `O(1)` auxiliary space with zero allocations.
/// - Total and panic-free for all valid UTF-8 inputs; never overflows `u32`.
#[must_use]
pub fn estimate_tokens(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }

    let mut total = 0_u32;
    let mut at_line_start = true;
    let mut pending_spaces = 0_u32;
    let mut run_len = 0_u32;
    let mut prev_was_alnum = false;
    let mut prev_was_lower = false;

    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_alphanumeric() {
            at_line_start = false;
            pending_spaces = 0;
            if run_len > 0 && prev_was_lower && ch.is_ascii_uppercase() {
                total = total.saturating_add(alnum_subword_tokens(run_len));
                run_len = 0;
            }
            run_len = run_len.saturating_add(1);
            prev_was_alnum = true;
            prev_was_lower = ch.is_ascii_lowercase();
            continue;
        }

        if run_len > 0 {
            total = total.saturating_add(alnum_subword_tokens(run_len));
            run_len = 0;
        }

        match ch {
            '_' => {
                at_line_start = false;
                pending_spaces = 0;
                let next_is_alnum = chars.peek().is_some_and(char::is_ascii_alphanumeric);
                if !prev_was_alnum && !next_is_alnum {
                    total = total.saturating_add(1);
                }
            }
            ' ' => {
                if at_line_start {
                    pending_spaces = pending_spaces.saturating_add(1);
                    if pending_spaces == 4 {
                        total = total.saturating_add(1);
                        pending_spaces = 0;
                    }
                }
            }
            '\t' => {
                if at_line_start {
                    total = total.saturating_add(1);
                    pending_spaces = 0;
                }
            }
            '\n' => {
                at_line_start = true;
                pending_spaces = 0;
            }
            '\r' => {
                pending_spaces = 0;
            }
            c if c.is_ascii_whitespace() => {
                at_line_start = false;
                pending_spaces = 0;
            }
            c if c.is_ascii_punctuation() => {
                at_line_start = false;
                pending_spaces = 0;
                total = total.saturating_add(1);
            }
            c if c.is_ascii() => {
                at_line_start = false;
                pending_spaces = 0;
            }
            c => {
                at_line_start = false;
                pending_spaces = 0;
                let cost = match c.len_utf8() {
                    2 => 1_u32,
                    _ => 2_u32,
                };
                total = total.saturating_add(cost);
            }
        }

        prev_was_alnum = false;
        prev_was_lower = false;
    }

    if run_len > 0 {
        total = total.saturating_add(alnum_subword_tokens(run_len));
    }

    total.max(1)
}

/// Applies the additive smoothing floor used by CELF knapsack packing (`tokens + 12`).
///
/// # Complexity / Invariants
///
/// - `O(1)` `const fn`, saturating at `u32::MAX` to avoid division-by-zero and overflow.
#[must_use]
pub const fn smoothed_celf_cost(tokens: u32) -> u32 {
    tokens.saturating_add(12)
}

#[cfg(test)]
mod tests {
    use super::{estimate_tokens, smoothed_celf_cost};

    #[test]
    fn empty_and_whitespace_floor_behavior() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("   "), 1);
        assert_eq!(estimate_tokens("    "), 1);
        assert_eq!(estimate_tokens("        foo"), 3);
        assert_eq!(estimate_tokens("\t\tfoo"), 3);
        assert_eq!(estimate_tokens("  \n    x"), 2);
        assert_eq!(estimate_tokens("a   b"), 2);
    }

    #[test]
    fn camel_case_and_snake_case_splitting() {
        // "camel" (5 -> 2) + "Case" (4 -> 1) = 3
        assert_eq!(estimate_tokens("camelCase"), 3);
        // "a" (1 -> 1) + "B" (1 -> 1) = 2
        assert_eq!(estimate_tokens("aB"), 2);
        // "snake" (5 -> 2) + "case" (4 -> 1) + "var" (3 -> 1) = 4
        assert_eq!(estimate_tokens("snake_case_var"), 4);
        // standalone '_' counts as 1 punctuation token
        assert_eq!(estimate_tokens("_"), 1);
        // "let" (1) + "_" (1) + "=" (1) + "1" (1) = 4
        assert_eq!(estimate_tokens("let _ = 1"), 4);
    }

    #[test]
    fn punctuation_and_multibyte_utf8_safety() {
        // 4 spaces (1) + fn (1) + main (1) + ( + ) + { + } = 7
        assert_eq!(estimate_tokens("    fn main() {}"), 7);
        // Greek: 2 bytes each -> 1 token each
        assert_eq!(estimate_tokens("αβγ"), 3);
        // CJK: 3 bytes each -> 2 tokens each
        assert_eq!(estimate_tokens("日本語"), 6);
        // Emoji: 4 bytes -> 2 tokens
        assert_eq!(estimate_tokens("🦀"), 2);
        // Mixed ASCII + UTF-8
        assert_eq!(estimate_tokens("foo日本語bar"), 8);
    }

    #[test]
    fn smoothed_cost_saturates_safely() {
        assert_eq!(smoothed_celf_cost(0), 12);
        assert_eq!(smoothed_celf_cost(10), 22);
        assert_eq!(smoothed_celf_cost(u32::MAX), u32::MAX);
    }
}
