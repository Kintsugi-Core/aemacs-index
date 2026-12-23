//! Pure Org-mode, `CommonMark`/Markdown, and literal sentinel section
//! injection engine (`inject_section`).
//!
//! All transformations operate strictly in memory on `&str` buffers with zero
//! filesystem side effects.

use crate::error::AxError;
use crate::tools::contracts::{DocMarkupFormat, HeadingAction, InjectionTarget};

/// Known Org-mode workflow keywords stripped from the start of a heading title
/// when matching a `heading_path` segment.
const ORG_TODO_KEYWORDS: &[&str] = &[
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
];

/// Active fenced code or verbatim block delimiter tracked while scanning lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FenceState {
    /// Markdown-style backtick or tilde fence with minimum run length.
    Markdown { ch: u8, len: usize },
    /// Org-mode `#+begin_<kind>` .. `#+end_<kind>` verbatim/source block.
    OrgBlock(&'static str),
}

/// Byte-accurate representation of a single source line.
#[derive(Debug, Clone, Copy)]
struct LineSpan<'a> {
    start_byte: usize,
    end_byte: usize,
    text_no_eol: &'a str,
}

/// Parsed document heading outside any fenced code or verbatim block.
#[derive(Debug, Clone)]
struct ParsedHeading {
    level: usize,
    raw_title: String,
    normalized_title: String,
    line_start: usize,
    line_end: usize,
}

/// Pure in-memory section or placeholder injection powering `inject_section`.
///
/// Supports both literal sentinel [`InjectionTarget::Placeholder`] replacement
/// and hierarchical [`InjectionTarget::Heading`] surgery for Emacs Org-mode
/// (`*`) and ATX Markdown (`#`) documents while ignoring headings inside fenced
/// code or verbatim blocks (` ``` `, `~~~`, `#+begin_src`, `#+begin_example`).
///
/// Returns `(updated_source, injections_applied)` on success.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if a placeholder
///   `token` is empty or `heading_path` is empty / contains blank segments.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if a placeholder is absent
///   or matches multiple times while `allow_multiple` is `false` (default), or
///   if the hierarchical `heading_path` cannot be resolved.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if an internal byte
///   offset or match-count conversion invariant fails.
pub fn apply_inject_section_str(
    source: &str,
    target: &InjectionTarget,
    content: &str,
) -> Result<(String, u32), AxError> {
    match target {
        InjectionTarget::Placeholder {
            token,
            allow_multiple,
        } => inject_placeholder(source, token, allow_multiple.unwrap_or(false), content),
        InjectionTarget::Heading {
            format,
            heading_path,
            action,
        } => inject_heading(source, *format, heading_path, *action, content),
    }
}

fn inject_placeholder(
    source: &str,
    token: &str,
    allow_multiple: bool,
    content: &str,
) -> Result<(String, u32), AxError> {
    if token.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "placeholder token must not be empty".to_owned(),
        });
    }

    let matches: Vec<(usize, usize)> = source
        .match_indices(token)
        .map(|(start, matched)| (start, start.saturating_add(matched.len())))
        .collect();

    if matches.is_empty() {
        return Err(AxError::TargetNotFound {
            target: format!("placeholder token '{token}' not found"),
        });
    }

    if matches.len() > 1 && !allow_multiple {
        return Err(AxError::TargetNotFound {
            target: format!(
                "placeholder token '{token}' matched {} times (ambiguous; set allow_multiple=true)",
                matches.len()
            ),
        });
    }

    let mut out = String::with_capacity(source.len());
    let mut cursor = 0_usize;
    for &(start, end) in &matches {
        let prefix = source
            .get(cursor..start)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: format!("invalid placeholder byte slice {cursor}..{start}"),
            })?;
        out.push_str(prefix);
        out.push_str(content);
        cursor = end;
    }

    let suffix = source
        .get(cursor..)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("invalid placeholder tail byte offset {cursor}"),
        })?;
    out.push_str(suffix);

    let count = u32::try_from(matches.len()).map_err(|_| AxError::InternalIoOrIndexError {
        message: "placeholder replacement count overflowed u32".to_owned(),
    })?;

    Ok((out, count))
}

fn inject_heading(
    source: &str,
    format: DocMarkupFormat,
    heading_path: &[String],
    action: HeadingAction,
    content: &str,
) -> Result<(String, u32), AxError> {
    if heading_path.is_empty() || heading_path.iter().any(|segment| segment.trim().is_empty()) {
        return Err(AxError::SchemaOrUsageValidation {
            message: "heading_path must contain at least one non-empty heading title".to_owned(),
        });
    }

    let headings = parse_headings(source, format);
    let matched_idx =
        find_heading_path(&headings, heading_path).ok_or_else(|| AxError::TargetNotFound {
            target: format!(
                "{format:?} heading path [{}] not found",
                heading_path.join(" > ")
            ),
        })?;

    let target = headings
        .get(matched_idx)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "matched heading index out of bounds".to_owned(),
        })?;

    let body_start = target.line_end;
    let body_end = headings
        .get(matched_idx.saturating_add(1)..)
        .and_then(|rest| rest.iter().find(|h| h.level <= target.level))
        .map_or(source.len(), |next| next.line_start);

    let prefix = source
        .get(..body_start)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("invalid heading prefix slice ..{body_start}"),
        })?;
    let existing_body =
        source
            .get(body_start..body_end)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: format!("invalid heading body slice {body_start}..{body_end}"),
            })?;
    let suffix = source
        .get(body_end..)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("invalid heading suffix slice {body_end}.."),
        })?;

    let has_following_heading = body_end < source.len();
    let heading_has_newline = prefix.ends_with('\n');
    let new_body = compose_heading_body(
        existing_body,
        content,
        action,
        has_following_heading,
        heading_has_newline,
    );

    let mut out = String::with_capacity(
        prefix
            .len()
            .saturating_add(new_body.len())
            .saturating_add(suffix.len())
            .saturating_add(1),
    );
    out.push_str(prefix);
    if !heading_has_newline && !new_body.is_empty() {
        out.push('\n');
    }
    out.push_str(&new_body);
    out.push_str(suffix);

    Ok((out, 1))
}

fn compose_heading_body(
    existing_body: &str,
    content: &str,
    action: HeadingAction,
    has_following_heading: bool,
    heading_has_newline: bool,
) -> String {
    match action {
        HeadingAction::ReplaceBody => {
            let mut body = content.to_owned();
            if !body.is_empty()
                && !body.ends_with('\n')
                && (has_following_heading || existing_body.ends_with('\n') || !heading_has_newline)
            {
                body.push('\n');
            }
            body
        }
        HeadingAction::AppendBody => {
            if content.is_empty() {
                return existing_body.to_owned();
            }

            if existing_body.trim().is_empty() {
                let mut body = content.to_owned();
                if !body.ends_with('\n')
                    && (has_following_heading
                        || existing_body.ends_with('\n')
                        || !heading_has_newline)
                {
                    body.push('\n');
                }
                return body;
            }

            let trimmed_existing = existing_body.trim_end_matches(['\r', '\n']);
            let trailing_eols = existing_body
                .get(trimmed_existing.len()..)
                .unwrap_or_default();

            let mut body = String::with_capacity(
                existing_body
                    .len()
                    .saturating_add(content.len())
                    .saturating_add(2),
            );
            body.push_str(trimmed_existing);
            body.push('\n');
            body.push_str(content.trim_end_matches(['\r', '\n']));

            if !trailing_eols.is_empty() {
                body.push_str(trailing_eols);
            } else if content.ends_with('\n') || has_following_heading {
                body.push('\n');
            }
            body
        }
        HeadingAction::PrependBody => {
            if content.is_empty() {
                return existing_body.to_owned();
            }

            let mut body = String::with_capacity(
                existing_body
                    .len()
                    .saturating_add(content.len())
                    .saturating_add(2),
            );
            body.push_str(content);
            if !content.ends_with('\n') && (!existing_body.is_empty() || has_following_heading) {
                body.push('\n');
            }
            body.push_str(existing_body);
            body
        }
    }
}

fn iter_lines(source: &str) -> Vec<LineSpan<'_>> {
    let mut lines = Vec::new();
    let mut offset = 0_usize;
    for chunk in source.split_inclusive('\n') {
        let end_byte = offset.saturating_add(chunk.len());
        let text_no_eol = chunk.trim_end_matches(['\r', '\n']);
        lines.push(LineSpan {
            start_byte: offset,
            end_byte,
            text_no_eol,
        });
        offset = end_byte;
    }
    lines
}

fn parse_headings(source: &str, format: DocMarkupFormat) -> Vec<ParsedHeading> {
    let mut headings = Vec::new();
    let mut fence: Option<FenceState> = None;

    for line in iter_lines(source) {
        if let Some(active) = fence {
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
            headings.push(heading);
        }
    }

    headings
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
        .position(|b| b.is_ascii_whitespace())
        .unwrap_or(rest.len());
    let kind = rest.get(..kind_end)?;

    let canonical = match kind.to_ascii_lowercase().as_str() {
        "src" => "src",
        "example" => "example",
        "verbatim" => "verbatim",
        "export" => "export",
        "comment" => "comment",
        _ => return None,
    };

    Some(FenceState::OrgBlock(canonical))
}

fn is_closing_fence(line: &str, active: FenceState) -> bool {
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
            let run = rest.iter().take_while(|&&b| b == ch).count();
            if run < len {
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

fn parse_markdown_heading(line: LineSpan<'_>) -> Option<ParsedHeading> {
    let bytes = line.text_no_eol.as_bytes();
    let leading_spaces = bytes.iter().take_while(|&&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }

    let rest = line.text_no_eol.get(leading_spaces..)?;
    let level = rest.bytes().take_while(|&b| b == b'#').count();
    if level == 0 || level > 6 {
        return None;
    }

    let after_hashes = rest.get(level..)?;
    if !after_hashes.is_empty() && !after_hashes.starts_with([' ', '\t']) {
        return None;
    }

    let raw_trimmed = after_hashes.trim();
    let cleaned = strip_markdown_closing_hashes(raw_trimmed);
    Some(ParsedHeading {
        level,
        raw_title: cleaned.to_owned(),
        normalized_title: cleaned.to_owned(),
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

fn parse_org_heading(line: LineSpan<'_>) -> Option<ParsedHeading> {
    let level = line.text_no_eol.bytes().take_while(|&b| b == b'*').count();
    if level == 0 {
        return None;
    }

    let after_stars = line.text_no_eol.get(level..)?;
    if !after_stars.starts_with([' ', '\t']) {
        return None;
    }

    let raw_title = after_stars.trim();
    let normalized_title = normalize_org_heading_title(raw_title);
    Some(ParsedHeading {
        level,
        raw_title: raw_title.to_owned(),
        normalized_title,
        line_start: line.start_byte,
        line_end: line.end_byte,
    })
}

fn normalize_org_heading_title(raw: &str) -> String {
    let mut s = strip_org_trailing_tags(raw).trim();

    // Strip optional leading Org workflow keyword (e.g., TODO, DONE, IN_PROGRESS).
    if let Some((first, rest)) = split_first_whitespace_token(s)
        && !rest.is_empty()
        && ORG_TODO_KEYWORDS.contains(&first)
    {
        s = rest;
    }

    // Strip optional Org priority cookie `[#A]`..`[#Z]` / `[#0]`..`[#9]`.
    if let Some(after_priority) = strip_org_priority_cookie(s) {
        s = after_priority;
    }

    s.trim().to_owned()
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

    if is_valid_org_tag_group(candidate) {
        head.trim_end()
    } else {
        trimmed
    }
}

fn is_valid_org_tag_group(candidate: &str) -> bool {
    if candidate.len() < 3 || !candidate.starts_with(':') || !candidate.ends_with(':') {
        return false;
    }
    let inner = candidate.get(1..candidate.len().saturating_sub(1));
    let Some(inner) = inner else {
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
    let bytes = input.as_bytes();
    if bytes.len() < 4 || bytes.first() != Some(&b'[') || bytes.get(1) != Some(&b'#') {
        return None;
    }
    let priority_char = *bytes.get(2)?;
    if !priority_char.is_ascii_alphanumeric() || bytes.get(3) != Some(&b']') {
        return None;
    }
    let tail = input.get(4..)?;
    if tail.is_empty() || tail.starts_with(char::is_whitespace) {
        Some(tail.trim_start())
    } else {
        None
    }
}

fn heading_matches_segment(heading: &ParsedHeading, expected: &str) -> bool {
    let expected_trimmed = expected.trim();
    heading.normalized_title == expected_trimmed || heading.raw_title == expected_trimmed
}

fn find_heading_path(headings: &[ParsedHeading], path: &[String]) -> Option<usize> {
    let mut stack: Vec<(usize, usize)> = Vec::new();

    for (idx, heading) in headings.iter().enumerate() {
        while stack
            .last()
            .is_some_and(|&(level, _)| level >= heading.level)
        {
            stack.pop();
        }
        stack.push((heading.level, idx));

        if stack.len() == path.len() {
            let all_match = stack.iter().zip(path.iter()).all(|(&(_, h_idx), seg)| {
                headings
                    .get(h_idx)
                    .is_some_and(|h| heading_matches_segment(h, seg))
            });
            if all_match {
                return Some(idx);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::apply_inject_section_str;
    use crate::tools::contracts::{DocMarkupFormat, HeadingAction, InjectionTarget};

    #[test]
    fn placeholder_replaces_single_and_fails_closed_on_missing_or_duplicate()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = "Header\n<!-- SLOT -->\nFooter\n";
        let target = InjectionTarget::Placeholder {
            token: "<!-- SLOT -->".to_owned(),
            allow_multiple: None,
        };
        let (out, count) = apply_inject_section_str(src, &target, "Injected")?;
        assert_eq!(count, 1);
        assert_eq!(out, "Header\nInjected\nFooter\n");

        // Missing sentinel -> exit 6
        let missing = InjectionTarget::Placeholder {
            token: "<!-- MISSING -->".to_owned(),
            allow_multiple: Some(false),
        };
        let err = apply_inject_section_str(src, &missing, "X")
            .err()
            .ok_or("expected missing placeholder error")?;
        assert_eq!(err.exit_code(), 6);

        // Duplicate sentinel with allow_multiple == false -> exit 6
        let dup_src = "A <!-- X --> B <!-- X --> C";
        let dup_target = InjectionTarget::Placeholder {
            token: "<!-- X -->".to_owned(),
            allow_multiple: Some(false),
        };
        let err = apply_inject_section_str(dup_src, &dup_target, "Y")
            .err()
            .ok_or("expected duplicate placeholder error")?;
        assert_eq!(err.exit_code(), 6);

        // Duplicate sentinel with allow_multiple == true -> succeeds
        let multi_target = InjectionTarget::Placeholder {
            token: "<!-- X -->".to_owned(),
            allow_multiple: Some(true),
        };
        let (multi_out, multi_count) = apply_inject_section_str(dup_src, &multi_target, "Y")?;
        assert_eq!(multi_count, 2);
        assert_eq!(multi_out, "A Y B Y C");

        // Empty token -> exit 2
        let empty = InjectionTarget::Placeholder {
            token: String::new(),
            allow_multiple: Some(true),
        };
        let err = apply_inject_section_str(src, &empty, "Y")
            .err()
            .ok_or("expected empty token error")?;
        assert_eq!(err.exit_code(), 2);

        Ok(())
    }

    #[test]
    fn org_nested_heading_strips_todo_priority_tags_and_ignores_fenced_blocks()
    -> Result<(), Box<dyn std::error::Error>> {
        let org = "\
* TODO [#A] Parent :core:arch:
#+begin_src org
* Fake Root
** Child
fake body inside src block
#+end_src
#+begin_example
** Child
fake body inside example
#+end_example
** IN_PROGRESS [#B] Child :backend:
Old child body.
** Sibling
Sibling content stays intact.
* Next Top
Top sibling stays intact.
";

        let target = InjectionTarget::Heading {
            format: DocMarkupFormat::Org,
            heading_path: vec!["Parent".to_owned(), "Child".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let (replaced, count) = apply_inject_section_str(org, &target, "New child body.")?;
        assert_eq!(count, 1);
        assert!(replaced.contains("* Fake Root\n** Child\nfake body inside src block"));
        assert!(replaced.contains("#+begin_example\n** Child\nfake body inside example"));
        assert!(
            replaced.contains("** IN_PROGRESS [#B] Child :backend:\nNew child body.\n** Sibling")
        );
        assert!(replaced.contains("** Sibling\nSibling content stays intact.\n"));
        assert!(!replaced.contains("Old child body."));

        let append_target = InjectionTarget::Heading {
            format: DocMarkupFormat::Org,
            heading_path: vec!["Parent".to_owned(), "Child".to_owned()],
            action: HeadingAction::AppendBody,
        };
        let (appended, count) =
            apply_inject_section_str(&replaced, &append_target, "Second line.")?;
        assert_eq!(count, 1);
        assert!(appended.contains(
            "** IN_PROGRESS [#B] Child :backend:\nNew child body.\nSecond line.\n** Sibling"
        ));
        Ok(())
    }

    #[test]
    fn markdown_nested_heading_ignores_backtick_fences_and_supports_all_actions()
    -> Result<(), Box<dyn std::error::Error>> {
        let md = "\
# Parent
```markdown
# Parent
## Child
Inside fence!
```
## Child
Initial body.

## Sibling
Do not touch me.
";

        let append = InjectionTarget::Heading {
            format: DocMarkupFormat::Markdown,
            heading_path: vec!["Parent".to_owned(), "Child".to_owned()],
            action: HeadingAction::AppendBody,
        };
        let (after_append, count) = apply_inject_section_str(md, &append, "Appended line.")?;
        assert_eq!(count, 1);
        assert!(after_append.contains("```markdown\n# Parent\n## Child\nInside fence!\n```"));
        assert!(after_append.contains("## Child\nInitial body.\nAppended line.\n\n## Sibling"));
        assert!(after_append.contains("## Sibling\nDo not touch me.\n"));

        let prepend = InjectionTarget::Heading {
            format: DocMarkupFormat::Markdown,
            heading_path: vec!["Parent".to_owned(), "Child".to_owned()],
            action: HeadingAction::PrependBody,
        };
        let (after_prepend, count) =
            apply_inject_section_str(&after_append, &prepend, "Prepended line.")?;
        assert_eq!(count, 1);
        assert!(
            after_prepend
                .contains("## Child\nPrepended line.\nInitial body.\nAppended line.\n\n## Sibling")
        );

        // Missing heading -> exit 6
        let missing = InjectionTarget::Heading {
            format: DocMarkupFormat::Markdown,
            heading_path: vec!["Parent".to_owned(), "NonExistent".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let err = apply_inject_section_str(md, &missing, "X")
            .err()
            .ok_or("expected missing heading error")?;
        assert_eq!(err.exit_code(), 6);
        Ok(())
    }

    #[test]
    fn heading_at_eof_without_newline_uppercase_org_blocks_and_tilde_fences()
    -> Result<(), Box<dyn std::error::Error>> {
        // Org uppercase BEGIN_SRC + heading at EOF with no trailing newline
        let org_eof = "* Root\n#+BEGIN_SRC org\n** Leaf\n#+END_SRC\n** Leaf";
        let target = InjectionTarget::Heading {
            format: DocMarkupFormat::Org,
            heading_path: vec!["Root".to_owned(), "Leaf".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let (out, count) = apply_inject_section_str(org_eof, &target, "Fresh leaf body")?;
        assert_eq!(count, 1);
        assert_eq!(
            out,
            "* Root\n#+BEGIN_SRC org\n** Leaf\n#+END_SRC\n** Leaf\nFresh leaf body\n"
        );

        // Markdown tilde fence + closing hashes
        let md_tilde = "# Top\n~~~md\n## Target\n~~~\n## Target ##\nOld\n";
        let md_target = InjectionTarget::Heading {
            format: DocMarkupFormat::Markdown,
            heading_path: vec!["Top".to_owned(), "Target".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let (md_out, md_count) = apply_inject_section_str(md_tilde, &md_target, "New")?;
        assert_eq!(md_count, 1);
        assert_eq!(md_out, "# Top\n~~~md\n## Target\n~~~\n## Target ##\nNew\n");

        // Wrong parent path fails closed with exit 6
        let wrong_parent = InjectionTarget::Heading {
            format: DocMarkupFormat::Org,
            heading_path: vec!["Other".to_owned(), "Leaf".to_owned()],
            action: HeadingAction::ReplaceBody,
        };
        let err = apply_inject_section_str(org_eof, &wrong_parent, "X")
            .err()
            .ok_or("expected wrong parent to fail")?;
        assert_eq!(err.exit_code(), 6);

        Ok(())
    }
}
