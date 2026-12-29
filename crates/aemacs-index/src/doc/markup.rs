//! Fence-aware structured markup heading skeleton and subtree extraction (`.md`, `.org`).
//!
//! Shares exact heading grammar, fence/block tracking (` ``` `, `~~~`, `#+begin_...`/`#+end_...`),
//! Org-mode title normalization (workflow keywords, `[#A]` priority cookies, `[0/7]`/`[50%]`
//! progress cookies, and `:tag1:tag2:` tag groups), and unique `heading_path` resolution between
//! `inspect_doc` and `inject_section`.

use crate::error::AxError;
use crate::token::estimate_tokens;
use crate::tools::contracts::DocMarkupFormat;
use crate::types::LineRange;

use super::RawSection;

/// Known Org-mode workflow keywords stripped from the start of a heading title
/// when normalizing a `heading_path` segment.
pub(crate) const ORG_TODO_KEYWORDS: &[&str] = &[
    "TODO",
    "DONE",
    "IN_PROGRESS",
    "NEXT",
    "WAITING",
    "WAIT",
    "HOLD",
    "CANCELLED",
    "CANCELED",
    "OPEN",
    "FINISHED",
    "BLOCKED",
    "WIP",
    "FIXME",
    "REVIEW",
    "VERIFY",
    "CLOSED",
    "ARCHIVED",
];

/// Active fenced code or verbatim block delimiter tracked while scanning lines.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FenceState {
    /// Markdown-style backtick or tilde fence with minimum run length.
    Markdown { ch: u8, len: usize },
    /// Org-mode `#+begin_<kind>` .. `#+end_<kind>` block (lowercased `<kind>`).
    OrgBlock(String),
}

/// Byte-accurate and 1-based line-numbered representation of a single source line.
#[derive(Debug, Clone, Copy)]
struct LineSpan<'a> {
    line_number: u32,
    start_byte: usize,
    end_byte: usize,
    text_no_eol: &'a str,
}

/// Parsed document heading outside any fenced code or verbatim block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedMarkupHeading {
    /// 1-based heading depth (`#` count for Markdown, `*` count for Org-mode).
    pub(crate) level: u32,
    /// Raw trimmed heading title (closing ATX `#` stripped for Markdown; keywords/tags intact for Org).
    pub(crate) raw_title: String,
    /// Normalized heading title with Org workflow keywords, priority/progress cookies, and tags stripped.
    pub(crate) normalized_title: String,
    /// 1-based line number of the heading line itself.
    pub(crate) heading_line: u32,
    /// Start byte offset of the heading line in the source buffer.
    pub(crate) line_start: usize,
    /// End byte offset of the heading line (immediately past its line terminator, if any).
    pub(crate) line_end: usize,
    /// End byte offset of this heading's full subtree (up to the next heading with `level <= self.level` or EOF).
    pub(crate) subtree_end_byte: usize,
    /// 1-based inclusive line span of this heading's full subtree.
    pub(crate) subtree_line_range: LineRange,
    /// Normalized hierarchical heading path from the root ancestor heading to this heading.
    pub(crate) heading_path: Vec<String>,
    /// Ordered indices into the document heading slice from root ancestor to `self`.
    pub(crate) ancestor_indices: Vec<usize>,
}

/// Intermediate heading parsed from a single line before subtree spans are finalized.
#[derive(Debug, Clone)]
struct RawHeading {
    level: u32,
    raw_title: String,
    normalized_title: String,
    heading_line: u32,
    line_start: usize,
    line_end: usize,
}

/// Validates that a `heading_path` query contains at least one segment and no blank segments.
pub(crate) fn validate_heading_path_query(path: &[String]) -> Result<(), AxError> {
    if path.is_empty() || path.iter().any(|segment| segment.trim().is_empty()) {
        return Err(AxError::SchemaOrUsageValidation {
            message: "heading_path must contain at least one non-empty heading title".to_owned(),
        });
    }
    Ok(())
}

/// Parses all non-fenced headings in `source`, computing hierarchical `heading_path`s and
/// full subtree byte/line spans.
pub(crate) fn parse_markup_headings(
    source: &str,
    format: DocMarkupFormat,
) -> Result<Vec<ParsedMarkupHeading>, AxError> {
    let lines = iter_lines(source)?;
    let total_lines =
        u32::try_from(lines.len()).map_err(|_| AxError::ResourceLimitOrMaliciousArchive {
            reason: "document line count exceeds u32 capacity".to_owned(),
        })?;

    let mut raw_headings: Vec<RawHeading> = Vec::new();
    let mut fence: Option<FenceState> = None;

    for line in lines {
        if let Some(active) = fence.as_ref() {
            if is_closing_fence(line.text_no_eol, active) {
                fence = None;
            }
            continue;
        }

        if let Some(opened) = detect_opening_fence(line.text_no_eol, format) {
            fence = Some(opened);
            continue;
        }

        let parsed = match format {
            DocMarkupFormat::Markdown => parse_markdown_heading(line),
            DocMarkupFormat::Org => parse_org_heading(line),
        };
        if let Some(heading) = parsed {
            raw_headings.push(heading);
        }
    }

    let mut headings: Vec<ParsedMarkupHeading> = Vec::with_capacity(raw_headings.len());
    let mut stack: Vec<(u32, usize, String)> = Vec::new();

    for (idx, current) in raw_headings.iter().enumerate() {
        while stack
            .last()
            .is_some_and(|&(lvl, _, _)| lvl >= current.level)
        {
            stack.pop();
        }
        let path_segment = if current.normalized_title.is_empty() {
            current.raw_title.clone()
        } else {
            current.normalized_title.clone()
        };
        stack.push((current.level, idx, path_segment));

        let heading_path: Vec<String> = stack.iter().map(|(_, _, seg)| seg.clone()).collect();
        let ancestor_indices: Vec<usize> = stack.iter().map(|&(_, h_idx, _)| h_idx).collect();

        let next_peer = raw_headings
            .get(idx.saturating_add(1)..)
            .and_then(|rest| rest.iter().find(|h| h.level <= current.level));

        let (subtree_end_byte, subtree_end_line) = next_peer.map_or_else(
            || (source.len(), total_lines.max(current.heading_line)),
            |peer| {
                (
                    peer.line_start,
                    peer.heading_line
                        .saturating_sub(1)
                        .max(current.heading_line),
                )
            },
        );

        let subtree_line_range =
            LineRange::new(current.heading_line, subtree_end_line).map_err(|err| {
                AxError::InternalIoOrIndexError {
                    message: format!("failed constructing heading subtree line range: {err}"),
                }
            })?;

        headings.push(ParsedMarkupHeading {
            level: current.level,
            raw_title: current.raw_title.clone(),
            normalized_title: current.normalized_title.clone(),
            heading_line: current.heading_line,
            line_start: current.line_start,
            line_end: current.line_end,
            subtree_end_byte,
            subtree_line_range,
            heading_path,
            ancestor_indices,
        });
    }

    Ok(headings)
}

/// Resolves a unique heading index matching `path`, failing closed with
/// [`AxError::SchemaOrUsageValidation`] (`exit 2`) on empty/blank segments and
/// [`AxError::TargetNotFound`] (`exit 6`) when missing or ambiguous.
pub(crate) fn resolve_unique_heading_path(
    headings: &[ParsedMarkupHeading],
    format: DocMarkupFormat,
    path: &[String],
) -> Result<usize, AxError> {
    validate_heading_path_query(path)?;

    let matches: Vec<usize> = headings
        .iter()
        .enumerate()
        .filter(|(_, h)| {
            h.ancestor_indices.len() == path.len()
                && h.ancestor_indices
                    .iter()
                    .zip(path.iter())
                    .all(|(&anc_idx, seg)| {
                        headings
                            .get(anc_idx)
                            .is_some_and(|anc| heading_matches_segment(anc, seg))
                    })
        })
        .map(|(idx, _)| idx)
        .collect();

    if let [single] = matches.as_slice() {
        return Ok(*single);
    }

    if matches.len() > 1 {
        // Allow an exact `raw_title` match on every segment to disambiguate siblings
        // that share the same normalized title (e.g. `* TODO Item` vs `* DONE Item`).
        let exact_raw: Vec<usize> = matches
            .iter()
            .copied()
            .filter(|&idx| {
                headings.get(idx).is_some_and(|h| {
                    h.ancestor_indices
                        .iter()
                        .zip(path.iter())
                        .all(|(&anc_idx, seg)| {
                            headings
                                .get(anc_idx)
                                .is_some_and(|anc| anc.raw_title == seg.trim())
                        })
                })
            })
            .collect();
        if let [single] = exact_raw.as_slice() {
            return Ok(*single);
        }

        return Err(AxError::TargetNotFound {
            target: format!(
                "{format:?} heading path [{}] matched {} times (ambiguous)",
                path.join(" > "),
                matches.len()
            ),
        });
    }

    // Fallback pass: normalize caller query segments (e.g. caller passed `"OPEN Task [1/7]"`
    // while the document was updated to `"IN_PROGRESS Task [2/7] :tag:"`).
    let normalized_query: Vec<String> = path
        .iter()
        .map(|seg| normalize_query_segment(format, seg))
        .collect();
    let fallback_matches: Vec<usize> = headings
        .iter()
        .enumerate()
        .filter(|(_, h)| {
            h.ancestor_indices.len() == normalized_query.len()
                && h.ancestor_indices.iter().zip(normalized_query.iter()).all(
                    |(&anc_idx, norm_seg)| {
                        !norm_seg.is_empty()
                            && headings
                                .get(anc_idx)
                                .is_some_and(|anc| anc.normalized_title == *norm_seg)
                    },
                )
        })
        .map(|(idx, _)| idx)
        .collect();

    match fallback_matches.as_slice() {
        [single] => return Ok(*single),
        [] => {}
        many => {
            return Err(AxError::TargetNotFound {
                target: format!(
                    "{format:?} heading path [{}] matched {} times (ambiguous)",
                    path.join(" > "),
                    many.len()
                ),
            });
        }
    }

    resolve_unique_suffix_heading_path(headings, format, path, &normalized_query)
}

fn resolve_unique_suffix_heading_path(
    headings: &[ParsedMarkupHeading],
    format: DocMarkupFormat,
    path: &[String],
    normalized_query: &[String],
) -> Result<usize, AxError> {
    // Pass 3: Unique contiguous ancestor-suffix match (allows omitting the top-level document
    // H1/L1 title when the trailing heading path uniquely identifies one section).
    let suffix_matches: Vec<usize> = headings
        .iter()
        .enumerate()
        .filter(|(_, h)| {
            if h.ancestor_indices.len() < path.len() {
                return false;
            }
            let suffix = &h.ancestor_indices[h.ancestor_indices.len().saturating_sub(path.len())..];
            suffix
                .iter()
                .zip(path.iter())
                .zip(normalized_query.iter())
                .all(|((&anc_idx, raw_seg), norm_seg)| {
                    headings.get(anc_idx).is_some_and(|anc| {
                        heading_matches_segment(anc, raw_seg)
                            || (!norm_seg.is_empty() && anc.normalized_title == *norm_seg)
                    })
                })
        })
        .map(|(idx, _)| idx)
        .collect();

    match suffix_matches.as_slice() {
        [single] => Ok(*single),
        [] => Err(AxError::TargetNotFound {
            target: format!("{format:?} heading path [{}] not found", path.join(" > ")),
        }),
        many => {
            let exact_raw_suffix: Vec<usize> = many
                .iter()
                .copied()
                .filter(|&idx| {
                    headings.get(idx).is_some_and(|h| {
                        let suffix = &h.ancestor_indices
                            [h.ancestor_indices.len().saturating_sub(path.len())..];
                        suffix.iter().zip(path.iter()).all(|(&anc_idx, seg)| {
                            headings
                                .get(anc_idx)
                                .is_some_and(|anc| anc.raw_title == seg.trim())
                        })
                    })
                })
                .collect();
            if let [single] = exact_raw_suffix.as_slice() {
                return Ok(*single);
            }
            Err(AxError::TargetNotFound {
                target: format!(
                    "{format:?} heading path [{}] matched {} times (ambiguous; include parent heading segments)",
                    path.join(" > "),
                    many.len()
                ),
            })
        }
    }
}

/// Extracts structured sections, heading outlines, or a targeted subtree from `.md` / `.org` bytes.
pub(crate) fn extract_markup_sections(
    path: &str,
    raw_bytes: &[u8],
    format: DocMarkupFormat,
    outline_only: Option<bool>,
    heading_path: Option<&[String]>,
) -> Result<(Vec<RawSection>, bool), AxError> {
    if raw_bytes.contains(&0) {
        return Err(AxError::PreconditionOrGuardFailed {
            message: format!("cannot inspect binary file '{path}' as {format:?} markup"),
        });
    }
    let source =
        std::str::from_utf8(raw_bytes).map_err(|_| AxError::PreconditionOrGuardFailed {
            message: format!("cannot inspect non-UTF-8 file '{path}' as {format:?} markup"),
        })?;

    if let Some(query_path) = heading_path {
        validate_heading_path_query(query_path)?;
    }

    let headings = parse_markup_headings(source, format)?;
    let is_outline = outline_only.unwrap_or(false);
    let doc_has_text = !source.trim().is_empty();

    if let Some(query_path) = heading_path {
        let target_idx = resolve_unique_heading_path(&headings, format, query_path)?;
        let target = headings
            .get(target_idx)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: "resolved heading index out of bounds".to_owned(),
            })?;

        if is_outline {
            let subtree_end_idx = headings
                .get(target_idx.saturating_add(1)..)
                .and_then(|rest| rest.iter().position(|h| h.level <= target.level))
                .map_or(headings.len(), |rel| {
                    target_idx.saturating_add(1).saturating_add(rel)
                });
            let slice = headings.get(target_idx..subtree_end_idx).unwrap_or(&[]);
            let sections = build_outline_sections(source, slice)?;
            return Ok((sections, doc_has_text));
        }

        let subtree_text = slice_source(source, target.line_start, target.subtree_end_byte)?;
        let subtree_tokens = estimate_tokens(subtree_text);
        let section = RawSection {
            index: 1,
            title: Some(target.raw_title.clone()),
            text: subtree_text.to_owned(),
            level: Some(target.level),
            heading_path: Some(target.heading_path.clone()),
            line_range: Some(target.subtree_line_range),
            subtree_tokens: Some(subtree_tokens),
            token_override: None,
            has_content: !subtree_text.trim().is_empty(),
        };
        return Ok((vec![section], !subtree_text.trim().is_empty()));
    }

    if is_outline {
        let sections = build_outline_sections(source, &headings)?;
        return Ok((sections, doc_has_text));
    }

    build_full_markup_sections(source, &headings, doc_has_text)
}

fn build_outline_sections(
    source: &str,
    headings: &[ParsedMarkupHeading],
) -> Result<Vec<RawSection>, AxError> {
    let mut sections = Vec::with_capacity(headings.len());
    for (offset, heading) in headings.iter().enumerate() {
        let sec_index = u32::try_from(offset.saturating_add(1)).map_err(|_| {
            AxError::InternalIoOrIndexError {
                message: "outline section index exceeds u32 capacity".to_owned(),
            }
        })?;
        let subtree_text = slice_source(source, heading.line_start, heading.subtree_end_byte)?;
        let subtree_tokens = estimate_tokens(subtree_text);
        let header_meta = format!(
            "L{} {} [{}..={}]",
            heading.level,
            heading.raw_title,
            heading.subtree_line_range.start_line,
            heading.subtree_line_range.end_line
        );
        let meta_tokens = estimate_tokens(&header_meta).max(1);
        sections.push(RawSection {
            index: sec_index,
            title: Some(heading.raw_title.clone()),
            text: String::new(),
            level: Some(heading.level),
            heading_path: Some(heading.heading_path.clone()),
            line_range: Some(heading.subtree_line_range),
            subtree_tokens: Some(subtree_tokens),
            token_override: Some(meta_tokens),
            has_content: !subtree_text.trim().is_empty(),
        });
    }
    Ok(sections)
}

fn build_full_markup_sections(
    source: &str,
    headings: &[ParsedMarkupHeading],
    doc_has_text: bool,
) -> Result<(Vec<RawSection>, bool), AxError> {
    let mut sections: Vec<RawSection> = Vec::new();
    let preamble_end_byte = headings
        .first()
        .map_or(source.len(), |first| first.line_start);
    let preamble_slice = slice_source(source, 0, preamble_end_byte)?;

    if !preamble_slice.trim().is_empty() {
        let preamble_lines = iter_lines(preamble_slice)?;
        let end_line = u32::try_from(preamble_lines.len().max(1)).map_err(|_| {
            AxError::ResourceLimitOrMaliciousArchive {
                reason: "preamble line count exceeds u32 capacity".to_owned(),
            }
        })?;
        let preamble_range =
            LineRange::new(1, end_line).map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("invalid preamble line range: {err}"),
            })?;
        sections.push(RawSection {
            index: 1,
            title: None,
            text: preamble_slice.to_owned(),
            level: None,
            heading_path: None,
            line_range: Some(preamble_range),
            subtree_tokens: None,
            token_override: None,
            has_content: true,
        });
    }

    for (idx, heading) in headings.iter().enumerate() {
        let sec_index = u32::try_from(sections.len().saturating_add(1)).map_err(|_| {
            AxError::InternalIoOrIndexError {
                message: "markup section count exceeds u32 capacity".to_owned(),
            }
        })?;
        let direct_end_byte = headings
            .get(idx.saturating_add(1))
            .map_or(source.len(), |next| next.line_start);
        let direct_text = slice_source(source, heading.line_start, direct_end_byte)?;
        let subtree_text = slice_source(source, heading.line_start, heading.subtree_end_byte)?;
        let subtree_tokens = estimate_tokens(subtree_text);

        sections.push(RawSection {
            index: sec_index,
            title: Some(heading.raw_title.clone()),
            text: direct_text.to_owned(),
            level: Some(heading.level),
            heading_path: Some(heading.heading_path.clone()),
            line_range: Some(heading.subtree_line_range),
            subtree_tokens: Some(subtree_tokens),
            token_override: None,
            has_content: !direct_text.trim().is_empty(),
        });
    }

    Ok((sections, doc_has_text))
}

fn slice_source(source: &str, start: usize, end: usize) -> Result<&str, AxError> {
    source
        .get(start..end)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("invalid markup byte slice {start}..{end}"),
        })
}

fn iter_lines(source: &str) -> Result<Vec<LineSpan<'_>>, AxError> {
    let mut lines = Vec::new();
    let mut offset = 0_usize;
    for (zero_idx, chunk) in source.split_inclusive('\n').enumerate() {
        let line_number = u32::try_from(zero_idx.saturating_add(1)).map_err(|_| {
            AxError::ResourceLimitOrMaliciousArchive {
                reason: "document line count exceeds u32 capacity".to_owned(),
            }
        })?;
        let end_byte = offset.saturating_add(chunk.len());
        let text_no_eol = chunk.trim_end_matches(['\r', '\n']);
        lines.push(LineSpan {
            line_number,
            start_byte: offset,
            end_byte,
            text_no_eol,
        });
        offset = end_byte;
    }
    Ok(lines)
}

fn detect_opening_fence(line: &str, format: DocMarkupFormat) -> Option<FenceState> {
    if let Some(md_fence) = detect_markdown_opening_fence(line) {
        return Some(md_fence);
    }

    if format == DocMarkupFormat::Org {
        return detect_org_opening_block(line);
    }

    None
}

fn detect_markdown_opening_fence(line: &str) -> Option<FenceState> {
    let bytes = line.as_bytes();
    let leading_spaces = bytes.iter().take_while(|&&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }

    let rest = bytes.get(leading_spaces..)?;
    let &ch = rest.first()?;
    if ch != b'`' && ch != b'~' {
        return None;
    }

    let len = rest.iter().take_while(|&&b| b == ch).count();
    if len < 3 {
        return None;
    }

    // Per CommonMark, backtick fence info strings may not contain backticks.
    if ch == b'`' && rest.get(len..).is_some_and(|info| info.contains(&b'`')) {
        return None;
    }

    Some(FenceState::Markdown { ch, len })
}

fn detect_org_opening_block(line: &str) -> Option<FenceState> {
    let trimmed = line.trim_start();
    let rest = strip_ascii_prefix_ignore_case(trimmed, "#+begin_")?;
    let kind_end = rest
        .bytes()
        .position(|b| b.is_ascii_whitespace() || b == b':')
        .unwrap_or(rest.len());
    let kind = rest.get(..kind_end)?;
    if kind.is_empty()
        || !kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }

    Some(FenceState::OrgBlock(kind.to_ascii_lowercase()))
}

fn is_closing_fence(line: &str, active: &FenceState) -> bool {
    match active {
        FenceState::Markdown { ch, len } => {
            let bytes = line.as_bytes();
            let leading_spaces = bytes.iter().take_while(|&&b| b == b' ').count();
            if leading_spaces > 3 {
                return false;
            }
            let Some(rest) = bytes.get(leading_spaces..) else {
                return false;
            };
            let run = rest.iter().take_while(|&&b| b == *ch).count();
            if run < *len {
                return false;
            }
            rest.get(run..)
                .is_some_and(|tail| tail.iter().all(u8::is_ascii_whitespace))
        }
        FenceState::OrgBlock(expected_kind) => {
            let trimmed = line.trim_start();
            let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "#+end_") else {
                return false;
            };
            let kind_end = rest
                .bytes()
                .position(|b| b.is_ascii_whitespace())
                .unwrap_or(rest.len());
            let Some(kind) = rest.get(..kind_end) else {
                return false;
            };
            let Some(tail) = rest.get(kind_end..) else {
                return false;
            };
            kind.eq_ignore_ascii_case(expected_kind) && tail.trim().is_empty()
        }
    }
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| input.get(prefix.len()..))
        .flatten()
}

fn parse_markdown_heading(line: LineSpan<'_>) -> Option<RawHeading> {
    let bytes = line.text_no_eol.as_bytes();
    let leading_spaces = bytes.iter().take_while(|&&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }

    let rest = line.text_no_eol.get(leading_spaces..)?;
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let level = u32::try_from(hashes).ok()?;

    let after_hashes = rest.get(hashes..)?;
    if !after_hashes.is_empty() && !after_hashes.starts_with([' ', '\t']) {
        return None;
    }

    let raw_trimmed = after_hashes.trim();
    let cleaned = strip_markdown_closing_hashes(raw_trimmed);
    Some(RawHeading {
        level,
        raw_title: cleaned.to_owned(),
        normalized_title: cleaned.to_owned(),
        heading_line: line.line_number,
        line_start: line.start_byte,
        line_end: line.end_byte,
    })
}

fn strip_markdown_closing_hashes(title: &str) -> &str {
    let without_hashes = title.trim_end_matches('#');
    if without_hashes.len() == title.len() {
        return title;
    }
    if without_hashes.is_empty() {
        return "";
    }
    if without_hashes.ends_with([' ', '\t']) {
        without_hashes.trim_end_matches([' ', '\t'])
    } else {
        title
    }
}

fn parse_org_heading(line: LineSpan<'_>) -> Option<RawHeading> {
    let stars = line.text_no_eol.bytes().take_while(|&b| b == b'*').count();
    if stars == 0 {
        return None;
    }
    let level = u32::try_from(stars).ok()?;

    let after_stars = line.text_no_eol.get(stars..)?;
    if !after_stars.starts_with([' ', '\t']) {
        return None;
    }

    let raw_title = after_stars.trim();
    let normalized_title = normalize_org_heading_title(raw_title);
    Some(RawHeading {
        level,
        raw_title: raw_title.to_owned(),
        normalized_title,
        heading_line: line.line_number,
        line_start: line.start_byte,
        line_end: line.end_byte,
    })
}

/// Normalizes an Org-mode heading title by stripping trailing `:tag1:tag2:` tags,
/// leading workflow keywords (`TODO`, `OPEN`, `IN_PROGRESS`, `FINISHED`, `DONE`, etc.),
/// priority cookies (`[#A]`), and statistics/progress cookies (`[0/7]`, `[50%]`, `[/]`, `[%]`).
#[must_use]
pub(crate) fn normalize_org_heading_title(raw: &str) -> String {
    let mut s = strip_org_trailing_tags(raw).trim();
    s = strip_trailing_org_progress_cookies(s);

    if let Some((first, rest)) = split_first_whitespace_token(s)
        && !rest.is_empty()
        && ORG_TODO_KEYWORDS.contains(&first)
    {
        s = rest;
    }

    loop {
        if let Some(after_priority) = strip_org_priority_cookie(s)
            && !after_priority.is_empty()
        {
            s = after_priority;
            continue;
        }
        if let Some(after_progress) = strip_leading_org_progress_cookie(s)
            && !after_progress.is_empty()
        {
            s = after_progress;
            continue;
        }
        break;
    }

    s = strip_trailing_org_progress_cookies(s);
    s.trim().to_owned()
}

fn normalize_query_segment(format: DocMarkupFormat, segment: &str) -> String {
    let trimmed = segment.trim();
    match format {
        DocMarkupFormat::Markdown => strip_markdown_closing_hashes(trimmed).trim().to_owned(),
        DocMarkupFormat::Org => normalize_org_heading_title(trimmed),
    }
}

fn strip_org_trailing_tags(input: &str) -> &str {
    let trimmed = input.trim_end();
    if !trimmed.ends_with(':') {
        return trimmed;
    }

    let last_ws = trimmed.rfind(|c: char| c.is_ascii_whitespace());
    let (head, candidate) = last_ws.map_or(("", trimmed), |idx| {
        let h = trimmed.get(..idx).unwrap_or_default();
        let c = trimmed
            .get(idx..)
            .map_or("", |tail| tail.trim_start_matches(char::is_whitespace));
        (h, c)
    });

    if is_valid_org_tag_group(candidate) && !head.trim().is_empty() {
        head.trim_end()
    } else if is_valid_org_tag_group(candidate) && head.is_empty() {
        ""
    } else {
        trimmed
    }
}

fn is_valid_org_tag_group(candidate: &str) -> bool {
    if candidate.len() < 3 || !candidate.starts_with(':') || !candidate.ends_with(':') {
        return false;
    }
    let Some(inner) = candidate.get(1..candidate.len().saturating_sub(1)) else {
        return false;
    };
    if inner.is_empty() || inner.contains("::") {
        return false;
    }
    inner
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '@' | '#' | '%' | ':'))
}

fn split_first_whitespace_token(input: &str) -> Option<(&str, &str)> {
    let ws_idx = input.find(char::is_whitespace)?;
    let first = input.get(..ws_idx)?;
    let rest = input.get(ws_idx..)?.trim_start();
    Some((first, rest))
}

fn strip_org_priority_cookie(input: &str) -> Option<&str> {
    let rest = input.strip_prefix("[#")?;
    let close_idx = rest.find(']')?;
    let inner = rest.get(..close_idx)?;
    if inner.is_empty() || inner.len() > 3 || !inner.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let tail = rest.get(close_idx.saturating_add(1)..)?;
    if tail.is_empty() || tail.starts_with(char::is_whitespace) {
        Some(tail.trim_start())
    } else {
        None
    }
}

fn is_org_progress_cookie(token: &str) -> bool {
    let Some(inner) = token.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return false;
    };
    if let Some((done, total)) = inner.split_once('/') {
        return done.bytes().all(|b| b.is_ascii_digit())
            && total.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(pct) = inner.strip_suffix('%') {
        return pct.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn strip_leading_org_progress_cookie(input: &str) -> Option<&str> {
    let (first, rest) = split_first_whitespace_token(input)?;
    is_org_progress_cookie(first).then_some(rest)
}

fn strip_trailing_org_progress_cookies(mut input: &str) -> &str {
    loop {
        let trimmed = input.trim_end();
        if !trimmed.ends_with(']') {
            return trimmed;
        }
        let Some(ws_idx) = trimmed.rfind(char::is_whitespace) else {
            return trimmed;
        };
        let head = trimmed.get(..ws_idx).unwrap_or_default().trim_end();
        let candidate = trimmed
            .get(ws_idx..)
            .map_or("", |tail| tail.trim_start_matches(char::is_whitespace));
        if !head.is_empty() && is_org_progress_cookie(candidate) {
            input = head;
        } else {
            return trimmed;
        }
    }
}

fn heading_matches_segment(heading: &ParsedMarkupHeading, expected: &str) -> bool {
    let expected_trimmed = expected.trim();
    heading.normalized_title == expected_trimmed || heading.raw_title == expected_trimmed
}

#[cfg(test)]
mod tests {
    use super::{
        extract_markup_sections, normalize_org_heading_title, parse_markup_headings,
        resolve_unique_heading_path,
    };
    use crate::error::AxError;
    use crate::tools::contracts::DocMarkupFormat;
    use crate::types::LineRange;

    #[test]
    fn org_normalization_strips_workflows_priorities_progress_cookies_and_tags() {
        assert_eq!(
            normalize_org_heading_title("OPEN [#A] Wave-1 Engine [0/7] :core:rust:"),
            "Wave-1 Engine"
        );
        assert_eq!(
            normalize_org_heading_title("IN_PROGRESS [50%] [#B] Subtree Extractor [/] :doc:"),
            "Subtree Extractor"
        );
        assert_eq!(
            normalize_org_heading_title("FINISHED Release Gate [7/7]"),
            "Release Gate"
        );
        assert_eq!(
            normalize_org_heading_title("TODO [100%] Ship v0.2.0 :release:"),
            "Ship v0.2.0"
        );
    }

    #[test]
    fn org_and_markdown_fences_and_subtrees_compute_exact_line_ranges() -> Result<(), AxError> {
        let org = "\
#+TITLE: Spec
Preamble line.
* OPEN [#A] Architecture [1/3] :core:
Intro under architecture.
#+begin_src org
* Fake Top Heading
** Fake Child Heading
#+end_src
** IN_PROGRESS Parser [0/2] :ast:
Parser line 1.
Parser line 2.
*** Leaf Detail
Deep leaf text.
** FINISHED Serializer [2/2]
Serializer text.
* Operations :ops:
Final section.
";
        let headings = parse_markup_headings(org, DocMarkupFormat::Org)?;
        assert_eq!(headings.len(), 5);
        assert_eq!(headings[0].heading_path, vec!["Architecture"]);
        assert_eq!(headings[0].subtree_line_range, LineRange::new(3, 15)?);
        assert_eq!(headings[1].heading_path, vec!["Architecture", "Parser"]);
        assert_eq!(headings[1].subtree_line_range, LineRange::new(9, 13)?);
        assert_eq!(
            headings[2].heading_path,
            vec!["Architecture", "Parser", "Leaf Detail"]
        );
        assert_eq!(headings[2].subtree_line_range, LineRange::new(12, 13)?);
        assert_eq!(headings[3].heading_path, vec!["Architecture", "Serializer"]);
        assert_eq!(headings[3].subtree_line_range, LineRange::new(14, 15)?);
        assert_eq!(headings[4].heading_path, vec!["Operations"]);
        assert_eq!(headings[4].subtree_line_range, LineRange::new(16, 17)?);

        let idx = resolve_unique_heading_path(
            &headings,
            DocMarkupFormat::Org,
            &["Architecture".to_owned(), "Parser".to_owned()],
        )?;
        assert_eq!(idx, 1);

        let (outline, has_text) = extract_markup_sections(
            "spec.org",
            org.as_bytes(),
            DocMarkupFormat::Org,
            Some(true),
            None,
        )?;
        assert!(has_text);
        assert_eq!(outline.len(), 5);
        assert!(outline.iter().all(|sec| sec.text.is_empty()));
        assert!(outline.iter().all(|sec| sec.subtree_tokens.is_some()));

        let query = vec!["Architecture".to_owned(), "Parser".to_owned()];
        let (subtree, sub_has_text) = extract_markup_sections(
            "spec.org",
            org.as_bytes(),
            DocMarkupFormat::Org,
            Some(false),
            Some(&query),
        )?;
        assert!(sub_has_text);
        assert_eq!(subtree.len(), 1);
        assert!(
            subtree[0]
                .text
                .contains("** IN_PROGRESS Parser [0/2] :ast:")
        );
        assert!(
            subtree[0]
                .text
                .contains("*** Leaf Detail\nDeep leaf text.\n")
        );
        assert!(!subtree[0].text.contains("Serializer"));
        Ok(())
    }

    #[test]
    fn duplicate_normalized_headings_fail_closed_unless_disambiguated_by_raw_title()
    -> Result<(), AxError> {
        let org = "* Parent\n** TODO Task\nBody A\n** DONE Task\nBody B\n";
        let headings = parse_markup_headings(org, DocMarkupFormat::Org)?;

        let ambig = resolve_unique_heading_path(
            &headings,
            DocMarkupFormat::Org,
            &["Parent".to_owned(), "Task".to_owned()],
        );
        assert!(matches!(ambig, Err(AxError::TargetNotFound { .. })));

        let exact = resolve_unique_heading_path(
            &headings,
            DocMarkupFormat::Org,
            &["Parent".to_owned(), "DONE Task".to_owned()],
        )?;
        assert_eq!(exact, 2);
        Ok(())
    }

    #[test]
    fn unique_suffix_heading_path_resolves_without_root_h1_and_ambiguous_suffix_fails_closed()
    -> Result<(), AxError> {
        let md = "# Document Title\n## Part A\n### Unique Leaf\nBody 1\n### Shared Leaf\nBody 2\n## Part B\n### Shared Leaf\nBody 3\n";
        let headings = parse_markup_headings(md, DocMarkupFormat::Markdown)?;

        // Omitting `# Document Title` and `## Part A` resolves `Unique Leaf` cleanly.
        let unique_idx = resolve_unique_heading_path(
            &headings,
            DocMarkupFormat::Markdown,
            &["Unique Leaf".to_owned()],
        )?;
        assert_eq!(headings[unique_idx].normalized_title, "Unique Leaf");

        // Ambiguous suffix `["Shared Leaf"]` still fails closed with TargetNotFound (exit 6).
        let ambig = resolve_unique_heading_path(
            &headings,
            DocMarkupFormat::Markdown,
            &["Shared Leaf".to_owned()],
        );
        assert!(matches!(ambig, Err(AxError::TargetNotFound { .. })));

        // Disambiguating via parent suffix `["Part B", "Shared Leaf"]` (still omitting H1) resolves cleanly!
        let disambig_idx = resolve_unique_heading_path(
            &headings,
            DocMarkupFormat::Markdown,
            &["Part B".to_owned(), "Shared Leaf".to_owned()],
        )?;
        assert_eq!(disambig_idx, 5);
        Ok(())
    }
}
