//! `UTF-8`-safe code span reader (`read_code_spans` `#6`) and `[READ_RECIPE]` unfolder.
//!
//! Reads source files through [`VirtualOverlay`] when staged or [`ConfinedWorkspace`]
//! (`64 KiB` chunked streaming), clamps out-of-bounds spans gracefully to `EOF`, emits plain
//! `"{line_no:>6} | {line_text}"` formatting with zero `ANSI` escape sequences, and computes
//! cryptographic file and span provenance hashes.

use core::fmt::Write as _;

use crate::error::AxError;
use crate::fs::{ConfinedWorkspace, ReadOutcome, VirtualOverlay, compute_digests};
use crate::pack::recipe::ReadRecipe;
use crate::token::estimate_tokens;
use crate::tools::contracts::{CodeSpanRecord, ReadCodeSpansInput, ReadCodeSpansOutput};
use crate::types::{LineRange, RelPath};

/// One source line indexed by exact `UTF-8` byte bounds in the parent file buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IndexedLine<'a> {
    /// Display text with trailing `\r\n` or `\n` removed.
    text: &'a str,
    /// Inclusive start byte offset in the source file.
    raw_start: usize,
    /// Exclusive end byte offset in the source file (includes trailing line terminator if present).
    raw_end: usize,
}

/// Hydrates requested line spans directly from `workspace`.
///
/// # Errors
///
/// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any path escapes confinement or
///   traverses/targets a symbolic link.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if any requested file does not exist.
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if any requested [`LineRange`] is
///   invalid (`start_line == 0` or `end_line < start_line`).
/// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) if a requested file is binary or
///   non-`UTF-8`.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on OS I/O failures.
pub fn read_code_spans(
    workspace: &ConfinedWorkspace,
    input: &ReadCodeSpansInput,
) -> Result<ReadCodeSpansOutput, AxError> {
    read_code_spans_with_overlay(workspace, None, input)
}

/// Hydrates requested line spans with read-through visibility into `overlay`.
///
/// # Errors
///
/// Returns the same error taxonomy as [`read_code_spans`].
pub fn read_code_spans_with_overlay(
    workspace: &ConfinedWorkspace,
    overlay: Option<&VirtualOverlay>,
    input: &ReadCodeSpansInput,
) -> Result<ReadCodeSpansOutput, AxError> {
    let mut spans = Vec::new();
    let mut total_tokens = 0_u32;

    for request in &input.requests {
        let rel_path = RelPath::parse(&request.path)?;
        for range in &request.ranges {
            if !range.is_valid() {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!(
                        "invalid 1-based inclusive line range {}:{} for '{}'",
                        range.start_line,
                        range.end_line,
                        rel_path.as_str()
                    ),
                });
            }
        }

        let outcome = match overlay {
            Some(ov) => ov.read_utf8(workspace, &rel_path)?,
            None => workspace.read_utf8(&rel_path)?,
        };

        let ReadOutcome::Utf8Text {
            content,
            blake3_8: file_blake3_8,
            sha256_8: file_sha256_8,
            ..
        } = outcome
        else {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "file '{}' is binary or non-UTF-8 and cannot be read as code spans",
                    rel_path.as_str()
                ),
            });
        };

        let stale_hash = request
            .expected_blake3_8
            .as_deref()
            .is_some_and(|expected| expected != file_blake3_8.as_str());

        let indexed_lines = index_utf8_lines(&content);
        let total_lines = u32::try_from(indexed_lines.len()).unwrap_or(u32::MAX);
        let ctx = FileSpanContext {
            rel_path: &rel_path,
            content: &content,
            indexed_lines: &indexed_lines,
            total_lines,
            file_blake3_8: &file_blake3_8,
            file_sha256_8: &file_sha256_8,
            stale_hash,
        };

        for &range in &request.ranges {
            let record = build_span_record(&ctx, range);
            total_tokens = total_tokens.saturating_add(record.tokens);
            spans.push(record);
        }
    }

    Ok(ReadCodeSpansOutput {
        spans,
        total_tokens,
    })
}

/// Parses one or more canonical single-line `[READ_RECIPE]` strings and unfolds their code spans.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if any recipe line is malformed.
/// - Propagates all errors from [`read_code_spans_with_overlay`].
pub fn read_code_spans_from_recipes(
    workspace: &ConfinedWorkspace,
    overlay: Option<&VirtualOverlay>,
    recipe_lines: &[&str],
) -> Result<ReadCodeSpansOutput, AxError> {
    let mut requests = Vec::with_capacity(recipe_lines.len());
    for line in recipe_lines {
        let recipe = ReadRecipe::parse_line(line)?;
        requests.push(recipe.to_span_request());
    }
    read_code_spans_with_overlay(workspace, overlay, &ReadCodeSpansInput { requests })
}

struct FileSpanContext<'a> {
    rel_path: &'a RelPath,
    content: &'a str,
    indexed_lines: &'a [IndexedLine<'a>],
    total_lines: u32,
    file_blake3_8: &'a str,
    file_sha256_8: &'a str,
    stale_hash: bool,
}

fn build_span_record(ctx: &FileSpanContext<'_>, range: LineRange) -> CodeSpanRecord {
    if ctx.total_lines == 0 || range.start_line > ctx.total_lines {
        let empty_hash = compute_digests(b"").blake3_8;
        return CodeSpanRecord {
            path: ctx.rel_path.as_str().to_owned(),
            file_blake3_8: ctx.file_blake3_8.to_owned(),
            file_sha256_8: ctx.file_sha256_8.to_owned(),
            stale_hash: ctx.stale_hash,
            start_line: range.start_line,
            end_line: ctx.total_lines,
            span_blake3_8: empty_hash,
            tokens: 0,
            numbered_text: String::new(),
        };
    }

    let clamped_end = range.end_line.min(ctx.total_lines);
    let start_idx = usize::try_from(range.start_line.saturating_sub(1)).unwrap_or(0);
    let end_idx_exclusive = usize::try_from(clamped_end).unwrap_or(ctx.indexed_lines.len());
    let slice = ctx
        .indexed_lines
        .get(start_idx..end_idx_exclusive)
        .unwrap_or(&[]);

    let raw_span_bytes = match (slice.first(), slice.last()) {
        (Some(first), Some(last)) => ctx
            .content
            .get(first.raw_start..last.raw_end)
            .unwrap_or("")
            .as_bytes(),
        _ => b"",
    };
    let span_blake3_8 = compute_digests(raw_span_bytes).blake3_8;

    let mut numbered_text = String::with_capacity(
        raw_span_bytes
            .len()
            .saturating_add(slice.len().saturating_mul(10)),
    );
    for (offset, line) in slice.iter().enumerate() {
        if offset > 0 {
            numbered_text.push('\n');
        }
        let line_no = range
            .start_line
            .saturating_add(u32::try_from(offset).unwrap_or(u32::MAX));
        let _ = write!(numbered_text, "{line_no:>6} | {}", line.text);
    }

    let tokens = estimate_tokens(&numbered_text);

    CodeSpanRecord {
        path: ctx.rel_path.as_str().to_owned(),
        file_blake3_8: ctx.file_blake3_8.to_owned(),
        file_sha256_8: ctx.file_sha256_8.to_owned(),
        stale_hash: ctx.stale_hash,
        start_line: range.start_line,
        end_line: clamped_end,
        span_blake3_8,
        tokens,
        numbered_text,
    }
}

/// Indexes every line of a `UTF-8` string with exact char-boundary byte offsets.
fn index_utf8_lines(content: &str) -> Vec<IndexedLine<'_>> {
    if content.is_empty() {
        return Vec::new();
    }

    let mut lines = Vec::new();
    let mut start = 0_usize;

    for (idx, byte) in content.bytes().enumerate() {
        if byte == b'\n' {
            let raw_end = idx.saturating_add(1);
            let mut text_end = idx;
            if text_end > start
                && content.as_bytes().get(text_end.saturating_sub(1)) == Some(&b'\r')
            {
                text_end = text_end.saturating_sub(1);
            }
            let text = content.get(start..text_end).unwrap_or("");
            lines.push(IndexedLine {
                text,
                raw_start: start,
                raw_end,
            });
            start = raw_end;
        }
    }

    if start < content.len() {
        let mut text_end = content.len();
        if text_end > start && content.as_bytes().get(text_end.saturating_sub(1)) == Some(&b'\r') {
            text_end = text_end.saturating_sub(1);
        }
        let text = content.get(start..text_end).unwrap_or("");
        lines.push(IndexedLine {
            text,
            raw_start: start,
            raw_end: content.len(),
        });
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::{read_code_spans, read_code_spans_from_recipes, read_code_spans_with_overlay};
    use crate::error::AxErrorCode;
    use crate::fs::{ConfinedWorkspace, VirtualOverlay, compute_digests};
    use crate::pack::recipe::ReadRecipe;
    use crate::token::estimate_tokens;
    use crate::tools::contracts::{ReadCodeSpansInput, SpanRequest};
    use crate::types::{LineRange, RelPath};

    #[test]
    fn greek_cjk_utf8_slicing_eof_clamping_zero_ansi_and_stale_hash()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let source = "let greek = \"αβγδε\";\nlet cjk = \"日本語テスト\";\nlet crab = \"🦀\";\n";
        std::fs::write(tmp.path().join("utf8.rs"), source)?;

        let digests = compute_digests(source.as_bytes());
        let ws = ConfinedWorkspace::open(tmp.path())?;

        // Out-of-bounds end_line (999) clamps gracefully to EOF (line 3), exact hash -> not stale.
        let out = read_code_spans(
            &ws,
            &ReadCodeSpansInput {
                requests: vec![SpanRequest {
                    path: "utf8.rs".to_owned(),
                    ranges: vec![LineRange::new(2, 999)?],
                    expected_blake3_8: Some(digests.blake3_8.clone()),
                }],
            },
        )?;

        assert_eq!(out.spans.len(), 1);
        let span = &out.spans[0];
        assert_eq!(span.path, "utf8.rs");
        assert_eq!(span.start_line, 2);
        assert_eq!(span.end_line, 3);
        assert_eq!(span.file_blake3_8, digests.blake3_8);
        assert_eq!(span.file_sha256_8, digests.sha256_8);
        assert!(!span.stale_hash);
        assert!(!span.numbered_text.contains('\x1b'));
        assert_eq!(
            span.numbered_text,
            "     2 | let cjk = \"日本語テスト\";\n     3 | let crab = \"🦀\";"
        );
        assert_eq!(span.tokens, estimate_tokens(&span.numbered_text));
        assert_eq!(out.total_tokens, span.tokens);

        let expected_span_hash =
            compute_digests("let cjk = \"日本語テスト\";\nlet crab = \"🦀\";\n".as_bytes())
                .blake3_8;
        assert_eq!(span.span_blake3_8, expected_span_hash);

        // Stale hash detection when expected_blake3_8 differs.
        let stale_out = read_code_spans(
            &ws,
            &ReadCodeSpansInput {
                requests: vec![SpanRequest {
                    path: "utf8.rs".to_owned(),
                    ranges: vec![LineRange::new(1, 1)?],
                    expected_blake3_8: Some("00000000".to_owned()),
                }],
            },
        )?;
        assert!(stale_out.spans[0].stale_hash);

        // Recipe unfolding round-trip.
        let recipe = ReadRecipe::new(
            RelPath::parse("utf8.rs")?,
            LineRange::new(1, 2)?,
            &digests.blake3_8,
            "utf8::demo",
        )?;
        let line = recipe.format_line();
        let unfolded = read_code_spans_from_recipes(&ws, None, &[line.as_str()])?;
        assert_eq!(unfolded.spans.len(), 1);
        assert!(!unfolded.spans[0].stale_hash);
        assert_eq!(unfolded.spans[0].start_line, 1);
        assert_eq!(unfolded.spans[0].end_line, 2);

        Ok(())
    }

    #[test]
    fn overlay_read_through_and_binary_rejection() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::write(tmp.path().join("live.rs"), "fn disk() {}\n")?;
        std::fs::write(tmp.path().join("bin.dat"), b"\x00\x01\x02binary\xff")?;

        let ws = ConfinedWorkspace::open(tmp.path())?;
        let mut overlay = VirtualOverlay::new();
        let staged = overlay.stage_write(
            &ws,
            &RelPath::parse("live.rs")?,
            "fn staged_a() {}\nfn staged_b() {}\n".to_owned(),
            None,
            None,
        )?;

        let out = read_code_spans_with_overlay(
            &ws,
            Some(&overlay),
            &ReadCodeSpansInput {
                requests: vec![SpanRequest {
                    path: "live.rs".to_owned(),
                    ranges: vec![LineRange::new(1, 2)?],
                    expected_blake3_8: Some(staged.blake3_8.clone()),
                }],
            },
        )?;
        assert_eq!(out.spans[0].file_blake3_8, staged.blake3_8);
        assert!(!out.spans[0].stale_hash);
        assert_eq!(
            out.spans[0].numbered_text,
            "     1 | fn staged_a() {}\n     2 | fn staged_b() {}"
        );

        let Err(bin_err) = read_code_spans(
            &ws,
            &ReadCodeSpansInput {
                requests: vec![SpanRequest {
                    path: "bin.dat".to_owned(),
                    ranges: vec![LineRange::new(1, 1)?],
                    expected_blake3_8: None,
                }],
            },
        ) else {
            return Err("expected binary file span read to fail".into());
        };
        assert_eq!(bin_err.code(), AxErrorCode::AxErrPreconditionFailed);
        assert_eq!(bin_err.exit_code(), 4);
        Ok(())
    }
}
