//! `64 KiB` heap-buffered linear-time literal (`AhoCorasick`) and `ReDoS`-immune
//! regular-expression (`RegexBuilder` `10 MiB` DFA limit) search engine (`grep_search` `#8`).
//!
//! Streams files in `64 KiB` heap chunks with immediate `8 KiB` `NUL` sniffing and incremental
//! `UTF-8` validation so binary or non-`UTF-8` files are never loaded into `String`.

use std::collections::VecDeque;
use std::io;

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexBuilder};

use crate::error::AxError;
use crate::fs::{
    BINARY_SNIFF_WINDOW_BYTES, ConfinedWorkspace, IO_CHUNK_BYTES, VirtualFileState, VirtualOverlay,
};
use crate::search::walker::{WalkOptions, walk_workspace};
use crate::tools::contracts::{CaseMode, GrepMatchRecord, GrepSearchInput, GrepSearchOutput};
use crate::types::RelPath;

/// Maximum compiled NFA and lazy DFA memory budget for `regex` (`10 MiB`).
pub const REGEX_SIZE_LIMIT_BYTES: usize = 10_485_760;

/// Default number of surrounding context lines returned before and after each match.
pub const DEFAULT_CONTEXT_LINES: u8 = 2;

/// Hard upper bound for surrounding context lines per match.
pub const MAX_CONTEXT_LINES: u8 = 20;

/// Default maximum number of match records collected before deterministic truncation.
pub const DEFAULT_MAX_MATCHES: u32 = 200;

/// Compiled linear-time line matcher (`AhoCorasick` SIMD literal or bounded `Regex`).
#[derive(Debug)]
enum SearchMatcher {
    Literal(AhoCorasick),
    Regex(Regex),
}

impl SearchMatcher {
    fn compile(pattern: &str, is_regex: bool, case_mode: CaseMode) -> Result<Self, AxError> {
        if pattern.is_empty() {
            return Err(AxError::SchemaOrUsageValidation {
                message: "grep_search pattern must not be empty".to_owned(),
            });
        }

        let case_insensitive = match case_mode {
            CaseMode::Sensitive => false,
            CaseMode::Insensitive => true,
            CaseMode::Smart => !pattern.chars().any(char::is_uppercase),
        };

        if is_regex {
            let regex = build_bounded_regex(pattern, case_insensitive)?;
            return Ok(Self::Regex(regex));
        }

        if !case_insensitive || pattern.is_ascii() {
            let ac = AhoCorasick::builder()
                .ascii_case_insensitive(case_insensitive)
                .build([pattern])
                .map_err(|err| AxError::ResourceLimitOrMaliciousArchive {
                    reason: format!("failed to build literal matcher for pattern: {err}"),
                })?;
            return Ok(Self::Literal(ac));
        }

        // Full Unicode case-insensitive literal matching via escaped linear-time regex.
        let escaped = regex::escape(pattern);
        let regex = build_bounded_regex(&escaped, true)?;
        Ok(Self::Regex(regex))
    }

    fn for_each_match(&self, line: &str, mut on_match: impl FnMut(usize, usize)) {
        match self {
            Self::Literal(ac) => {
                for mat in ac.find_iter(line) {
                    on_match(mat.start(), mat.end());
                }
            }
            Self::Regex(re) => {
                for mat in re.find_iter(line) {
                    on_match(mat.start(), mat.end());
                }
            }
        }
    }
}

fn build_bounded_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, AxError> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .dfa_size_limit(REGEX_SIZE_LIMIT_BYTES)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .build()
        .map_err(|err| map_regex_error(&err))
}

fn map_regex_error(err: &regex::Error) -> AxError {
    match err {
        regex::Error::CompiledTooBig(limit) => AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "regular expression exceeded linear-time DFA/NFA size limit ({limit} bytes)"
            ),
        },
        regex::Error::Syntax(msg) => {
            if is_disallowed_backtracking_syntax(msg) {
                AxError::ResourceLimitOrMaliciousArchive {
                    reason: format!(
                        "unsupported backtracking regex syntax (look-around or backreference) rejected: {msg}"
                    ),
                }
            } else {
                AxError::SchemaOrUsageValidation {
                    message: format!("invalid regular expression syntax: {msg}"),
                }
            }
        }
        other => AxError::ResourceLimitOrMaliciousArchive {
            reason: format!("failed to compile regular expression safely: {other}"),
        },
    }
}

fn is_disallowed_backtracking_syntax(message: &str) -> bool {
    message.contains("look-around")
        || message.contains("look-ahead")
        || message.contains("look-behind")
        || message.contains("backreferences are not supported")
}

/// Searches workspace files matching [`GrepSearchInput`] through `workspace`.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if `pattern` is empty, a glob
///   pattern is invalid, or a regex has a non-backtracking syntax error.
/// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if a regex uses unsupported
///   look-around/backreference syntax or exceeds the `10 MiB` DFA/NFA compilation budget.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unexpected OS I/O errors.
pub fn grep_search(
    workspace: &ConfinedWorkspace,
    input: &GrepSearchInput,
) -> Result<GrepSearchOutput, AxError> {
    grep_search_with_overlay(workspace, None, input)
}

/// Searches workspace files matching [`GrepSearchInput`] with read-through visibility into
/// `overlay`.
///
/// # Errors
///
/// Returns the same error taxonomy as [`grep_search`].
pub fn grep_search_with_overlay(
    workspace: &ConfinedWorkspace,
    overlay: Option<&VirtualOverlay>,
    input: &GrepSearchInput,
) -> Result<GrepSearchOutput, AxError> {
    let is_regex = input.is_regex.unwrap_or(false);
    let case_mode = input.case_mode.unwrap_or(CaseMode::Smart);
    let context_lines = usize::from(
        input
            .context_lines
            .unwrap_or(DEFAULT_CONTEXT_LINES)
            .min(MAX_CONTEXT_LINES),
    );
    let max_matches =
        usize::try_from(input.max_matches.unwrap_or(DEFAULT_MAX_MATCHES)).unwrap_or(usize::MAX);
    let respect_gitignore = input.respect_gitignore.unwrap_or(true);

    let matcher = SearchMatcher::compile(&input.pattern, is_regex, case_mode)?;

    let walked = walk_workspace(
        workspace,
        overlay,
        &WalkOptions {
            root_subdir: None,
            include_globs: input.include_globs.clone().unwrap_or_default(),
            exclude_globs: input.exclude_globs.clone().unwrap_or_default(),
            max_depth: None,
            max_entries: None,
            respect_gitignore,
        },
    )?;

    let mut all_matches: Vec<GrepMatchRecord> = Vec::new();
    let mut files_searched = 0_u32;
    let mut truncated = false;
    let mut chunk_buf = vec![0_u8; IO_CHUNK_BYTES];

    for file in walked.files {
        let remaining_budget = max_matches.saturating_sub(all_matches.len());

        let outcome = if let Some(VirtualFileState::Modified { staged_content, .. }) =
            overlay.and_then(|ov| ov.get(&file.path))
        {
            let mut cursor = staged_content.as_bytes();
            scan_reader_streaming(
                &mut cursor,
                &file.path,
                &matcher,
                context_lines,
                remaining_budget,
                &mut chunk_buf,
            )?
        } else {
            let mut handle = match workspace.open_read(&file.path) {
                Ok(handle) => handle,
                Err(AxError::TargetNotFound { .. } | AxError::ConfinementViolation { .. }) => {
                    // Concurrent deletion or symlink swap during scan: skip safely.
                    continue;
                }
                Err(err) => return Err(err),
            };
            scan_reader_streaming(
                &mut handle,
                &file.path,
                &matcher,
                context_lines,
                remaining_budget,
                &mut chunk_buf,
            )?
        };

        if outcome.skipped_binary_or_non_utf8 {
            continue;
        }

        files_searched = files_searched.saturating_add(1);
        all_matches.extend(outcome.matches);
        if outcome.truncated {
            truncated = true;
            break;
        }
    }

    Ok(GrepSearchOutput {
        matches: all_matches,
        files_searched,
        truncated,
    })
}

#[derive(Debug)]
struct FileScanOutcome {
    matches: Vec<GrepMatchRecord>,
    truncated: bool,
    skipped_binary_or_non_utf8: bool,
}

/// Per-file streaming match accumulator tracking surrounding context windows.
struct FileMatchState<'a> {
    path: &'a str,
    matcher: &'a SearchMatcher,
    context_lines: usize,
    remaining_budget: usize,
    line_no: u32,
    ring_before: VecDeque<String>,
    pending_after: Vec<(usize, usize)>,
    matches: Vec<GrepMatchRecord>,
    truncated: bool,
}

impl<'a> FileMatchState<'a> {
    fn new(
        path: &'a str,
        matcher: &'a SearchMatcher,
        context_lines: usize,
        remaining_budget: usize,
    ) -> Self {
        Self {
            path,
            matcher,
            context_lines,
            remaining_budget,
            line_no: 0,
            ring_before: VecDeque::with_capacity(context_lines),
            pending_after: Vec::new(),
            matches: Vec::new(),
            truncated: false,
        }
    }

    fn process_line(&mut self, line_text: &str) {
        self.line_no = self.line_no.saturating_add(1);

        // Fill `context_after` for previously recorded matches still awaiting trailing lines.
        if !self.pending_after.is_empty() {
            let mut idx = 0_usize;
            while idx < self.pending_after.len() {
                let (match_idx, remaining) = self.pending_after[idx];
                if let Some(record) = self.matches.get_mut(match_idx) {
                    record.context_after.push(line_text.to_owned());
                }
                let next_rem = remaining.saturating_sub(1);
                if next_rem == 0 {
                    self.pending_after.swap_remove(idx);
                } else {
                    self.pending_after[idx].1 = next_rem;
                    idx = idx.saturating_add(1);
                }
            }
        }

        if !self.truncated {
            let path = self.path;
            let line_no = self.line_no;
            let context_lines = self.context_lines;
            let remaining_budget = self.remaining_budget;
            let ring_before = &self.ring_before;
            let matches = &mut self.matches;
            let pending_after = &mut self.pending_after;
            let truncated = &mut self.truncated;

            self.matcher
                .for_each_match(line_text, |byte_start, byte_end| {
                    if *truncated {
                        return;
                    }
                    if matches.len() >= remaining_budget {
                        *truncated = true;
                        return;
                    }

                    let prefix = line_text.get(..byte_start).unwrap_or("");
                    let column =
                        u32::try_from(prefix.chars().count().saturating_add(1)).unwrap_or(u32::MAX);
                    let matched_text = line_text.get(byte_start..byte_end).unwrap_or("").to_owned();

                    let match_idx = matches.len();
                    matches.push(GrepMatchRecord {
                        path: path.to_owned(),
                        line: line_no,
                        column,
                        matched_text,
                        line_text: line_text.to_owned(),
                        context_before: ring_before.iter().cloned().collect(),
                        context_after: Vec::with_capacity(context_lines),
                    });

                    if context_lines > 0 {
                        pending_after.push((match_idx, context_lines));
                    }
                });
        }

        if self.context_lines > 0 {
            if self.ring_before.len() == self.context_lines {
                self.ring_before.pop_front();
            }
            self.ring_before.push_back(line_text.to_owned());
        }
    }

    const fn can_stop_early(&self) -> bool {
        self.truncated && self.pending_after.is_empty()
    }
}

/// Streams a reader in `64 KiB` heap chunks with immediate `8 KiB` `NUL` sniffing and
/// chunk-boundary-safe `UTF-8` decoding, never loading binary files into `String`.
fn scan_reader_streaming<R: io::Read>(
    reader: &mut R,
    rel_path: &RelPath,
    matcher: &SearchMatcher,
    context_lines: usize,
    remaining_budget: usize,
    chunk_buf: &mut [u8],
) -> Result<FileScanOutcome, AxError> {
    let mut state =
        FileMatchState::new(rel_path.as_str(), matcher, context_lines, remaining_budget);
    let mut sniffed_bytes = 0_usize;
    let mut utf8_carry = [0_u8; 4];
    let mut utf8_carry_len = 0_usize;
    let mut current_line = String::new();
    let mut pending_cr = false;

    loop {
        let read_len = reader
            .read(chunk_buf)
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to stream file '{}': {err}", rel_path.as_str()),
            })?;
        if read_len == 0 {
            break;
        }

        let raw = chunk_buf.get(..read_len).unwrap_or(&[]);

        if sniffed_bytes < BINARY_SNIFF_WINDOW_BYTES {
            let window_end = BINARY_SNIFF_WINDOW_BYTES
                .saturating_sub(sniffed_bytes)
                .min(read_len);
            if raw.get(..window_end).is_some_and(|w| w.contains(&0_u8)) {
                return Ok(FileScanOutcome::skipped());
            }
            sniffed_bytes = sniffed_bytes.saturating_add(read_len);
        }

        if !decode_utf8_chunk(
            raw,
            &mut utf8_carry,
            &mut utf8_carry_len,
            &mut current_line,
            &mut pending_cr,
            &mut state,
        ) {
            return Ok(FileScanOutcome::skipped());
        }

        if state.can_stop_early() && sniffed_bytes >= BINARY_SNIFF_WINDOW_BYTES {
            break;
        }
    }

    if utf8_carry_len > 0 && !state.can_stop_early() {
        return Ok(FileScanOutcome::skipped());
    }

    if !state.can_stop_early() {
        if pending_cr {
            current_line.push('\r');
        }
        if !current_line.is_empty() {
            state.process_line(&current_line);
        }
    }

    Ok(FileScanOutcome {
        matches: state.matches,
        truncated: state.truncated,
        skipped_binary_or_non_utf8: false,
    })
}

impl FileScanOutcome {
    const fn skipped() -> Self {
        Self {
            matches: Vec::new(),
            truncated: false,
            skipped_binary_or_non_utf8: true,
        }
    }
}

/// Validates and feeds a `64 KiB` raw chunk into the streaming line scanner, preserving up to
/// 3 trailing incomplete `UTF-8` bytes across chunk boundaries. Returns `false` on invalid `UTF-8`.
fn decode_utf8_chunk(
    raw: &[u8],
    utf8_carry: &mut [u8; 4],
    utf8_carry_len: &mut usize,
    current_line: &mut String,
    pending_cr: &mut bool,
    state: &mut FileMatchState<'_>,
) -> bool {
    let Some(consumed) = decode_carry_boundary(
        utf8_carry,
        utf8_carry_len,
        raw,
        current_line,
        pending_cr,
        state,
    ) else {
        return false;
    };

    let mut rem = raw.get(consumed..).unwrap_or(&[]);
    while !rem.is_empty() {
        match std::str::from_utf8(rem) {
            Ok(valid_text) => {
                feed_utf8_text(valid_text, current_line, pending_cr, state);
                break;
            }
            Err(err) => {
                if err.error_len().is_some() {
                    return false;
                }
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0
                    && let Some(valid_bytes) = rem.get(..valid_up_to)
                    && let Ok(valid_text) = std::str::from_utf8(valid_bytes)
                {
                    feed_utf8_text(valid_text, current_line, pending_cr, state);
                }
                let tail = rem.get(valid_up_to..).unwrap_or(&[]);
                if tail.len() > utf8_carry.len() {
                    return false;
                }
                if let Some(dst) = utf8_carry.get_mut(..tail.len()) {
                    dst.copy_from_slice(tail);
                }
                *utf8_carry_len = tail.len();
                rem = &[];
            }
        }
    }
    true
}

/// Resolves a multi-byte `UTF-8` sequence split across the previous `64 KiB` chunk boundary.
///
/// Returns `Some(bytes_consumed_from_raw)` on valid `UTF-8`, or `None` if invalid `UTF-8` is
/// detected.
fn decode_carry_boundary(
    utf8_carry: &mut [u8; 4],
    utf8_carry_len: &mut usize,
    raw: &[u8],
    current_line: &mut String,
    pending_cr: &mut bool,
    state: &mut FileMatchState<'_>,
) -> Option<usize> {
    if *utf8_carry_len == 0 {
        return Some(0);
    }

    let carry_len = *utf8_carry_len;
    let need = utf8_carry.len().saturating_sub(carry_len).min(raw.len());
    let mut joined = [0_u8; 4];
    joined
        .get_mut(..carry_len)?
        .copy_from_slice(utf8_carry.get(..carry_len)?);
    joined
        .get_mut(carry_len..carry_len.saturating_add(need))?
        .copy_from_slice(raw.get(..need)?);
    let total = carry_len.saturating_add(need);
    let slice = joined.get(..total)?;

    match std::str::from_utf8(slice) {
        Ok(valid_text) => {
            feed_utf8_text(valid_text, current_line, pending_cr, state);
            *utf8_carry_len = 0;
        }
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if valid_up_to >= carry_len {
                let valid_bytes = slice.get(..valid_up_to)?;
                let valid_text = std::str::from_utf8(valid_bytes).ok()?;
                feed_utf8_text(valid_text, current_line, pending_cr, state);
                *utf8_carry_len = 0;
                return Some(valid_up_to.saturating_sub(carry_len));
            }
            if err.error_len().is_some() {
                return None;
            }
            // Still incomplete (e.g., 4-byte char arriving 1 byte at a time across reads).
            utf8_carry.get_mut(..total)?.copy_from_slice(slice);
            *utf8_carry_len = total;
        }
    }
    Some(need)
}

fn feed_utf8_text(
    text: &str,
    current_line: &mut String,
    pending_cr: &mut bool,
    state: &mut FileMatchState<'_>,
) {
    let mut rest = text;
    if *pending_cr && !rest.is_empty() {
        if let Some(after_lf) = rest.strip_prefix('\n') {
            *pending_cr = false;
            state.process_line(current_line);
            current_line.clear();
            rest = after_lf;
        } else {
            current_line.push('\r');
            *pending_cr = false;
        }
    }

    while let Some((head, tail)) = rest.split_once('\n') {
        let clean_head = head.strip_suffix('\r').unwrap_or(head);
        if current_line.is_empty() {
            state.process_line(clean_head);
        } else {
            current_line.push_str(clean_head);
            state.process_line(current_line);
            current_line.clear();
        }
        rest = tail;
    }

    if let Some(without_cr) = rest.strip_suffix('\r') {
        current_line.push_str(without_cr);
        *pending_cr = true;
    } else {
        current_line.push_str(rest);
    }
}

#[cfg(test)]
mod tests {
    use super::{grep_search, grep_search_with_overlay};
    use crate::error::AxErrorCode;
    use crate::fs::{ConfinedWorkspace, IO_CHUNK_BYTES, VirtualOverlay};
    use crate::tools::contracts::{CaseMode, GrepSearchInput};
    use crate::types::RelPath;

    #[test]
    fn literal_smart_case_context_lines_utf8_columns_and_binary_skip()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();

        std::fs::write(
            root.join("code.rs"),
            "line1\nline2\nαβγ NeedleValue here\nline4\nline5\n",
        )?;
        // Binary file containing matching ASCII text after NUL byte MUST be skipped.
        std::fs::write(root.join("blob.bin"), b"\x00\x01NeedleValue\xff")?;
        // Invalid UTF-8 file MUST be skipped cleanly.
        std::fs::write(root.join("bad_utf8.txt"), b"hello \xff\xfe NeedleValue\n")?;

        let ws = ConfinedWorkspace::open(root)?;

        // Smart case with lowercase pattern matches "NeedleValue" case-insensitively.
        let smart_lower = grep_search(
            &ws,
            &GrepSearchInput {
                pattern: "needlevalue".to_owned(),
                is_regex: Some(false),
                case_mode: Some(CaseMode::Smart),
                include_globs: None,
                exclude_globs: None,
                context_lines: Some(2),
                max_matches: Some(10),
                respect_gitignore: Some(true),
            },
        )?;
        assert_eq!(smart_lower.files_searched, 1);
        assert!(!smart_lower.truncated);
        assert_eq!(smart_lower.matches.len(), 1);
        let mat = &smart_lower.matches[0];
        assert_eq!(mat.path, "code.rs");
        assert_eq!(mat.line, 3);
        // "αβγ " is 4 UTF-8 chars -> 1-based column is 5.
        assert_eq!(mat.column, 5);
        assert_eq!(mat.matched_text, "NeedleValue");
        assert_eq!(mat.context_before, vec!["line1", "line2"]);
        assert_eq!(mat.context_after, vec!["line4", "line5"]);

        // Smart case with uppercase char is case-sensitive.
        let smart_upper_miss = grep_search(
            &ws,
            &GrepSearchInput {
                pattern: "NeedleVALUE".to_owned(),
                is_regex: Some(false),
                case_mode: Some(CaseMode::Smart),
                include_globs: None,
                exclude_globs: None,
                context_lines: Some(0),
                max_matches: Some(10),
                respect_gitignore: Some(true),
            },
        )?;
        assert_eq!(
            smart_upper_miss.matches,
            Vec::<crate::tools::contracts::GrepMatchRecord>::new()
        );

        Ok(())
    }

    #[test]
    fn lookaround_and_backreference_regex_rejected_with_exit_8()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::write(tmp.path().join("a.rs"), "foo bar foo\n")?;
        let ws = ConfinedWorkspace::open(tmp.path())?;

        for bad_pattern in [r"foo(?=bar)", r"(?<=foo)bar", r"(foo)\1"] {
            let Err(err) = grep_search(
                &ws,
                &GrepSearchInput {
                    pattern: bad_pattern.to_owned(),
                    is_regex: Some(true),
                    case_mode: Some(CaseMode::Sensitive),
                    include_globs: None,
                    exclude_globs: None,
                    context_lines: Some(0),
                    max_matches: Some(10),
                    respect_gitignore: Some(true),
                },
            ) else {
                return Err(format!("expected pattern {bad_pattern:?} to fail with exit 8").into());
            };
            assert_eq!(err.code(), AxErrorCode::AxErrResourceOrSecurityCap);
            assert_eq!(err.exit_code(), 8);
        }

        // Valid linear-time regex succeeds cleanly.
        let ok = grep_search(
            &ws,
            &GrepSearchInput {
                pattern: r"foo\s+bar".to_owned(),
                is_regex: Some(true),
                case_mode: Some(CaseMode::Sensitive),
                include_globs: None,
                exclude_globs: None,
                context_lines: Some(0),
                max_matches: Some(10),
                respect_gitignore: Some(true),
            },
        )?;
        assert_eq!(ok.matches.len(), 1);
        assert_eq!(ok.matches[0].matched_text, "foo bar");
        Ok(())
    }

    #[test]
    fn streaming_64kib_multibyte_utf8_boundary_truncation_and_overlay()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();

        // Place a 4-byte emoji exactly straddling the 64 KiB chunk boundary!
        let mut big = "a".repeat(IO_CHUNK_BYTES.saturating_sub(2));
        big.push_str("🦀\r\nFIND_ME_1\r\nFIND_ME_2\r\nFIND_ME_3\n");
        std::fs::write(root.join("big.txt"), &big)?;

        let ws = ConfinedWorkspace::open(root)?;
        let mut overlay = VirtualOverlay::new();
        overlay.stage_write(
            &ws,
            &RelPath::parse("staged.txt")?,
            "FIND_ME_STAGED\n".to_owned(),
            None,
            None,
        )?;

        let out = grep_search_with_overlay(
            &ws,
            Some(&overlay),
            &GrepSearchInput {
                pattern: "FIND_ME".to_owned(),
                is_regex: Some(false),
                case_mode: Some(CaseMode::Sensitive),
                include_globs: None,
                exclude_globs: None,
                context_lines: Some(1),
                max_matches: Some(2),
                respect_gitignore: Some(true),
            },
        )?;
        assert!(out.truncated);
        assert_eq!(out.matches.len(), 2);
        assert_eq!(out.matches[0].line, 2);
        assert_eq!(out.matches[0].line_text, "FIND_ME_1");
        assert_eq!(out.matches[1].line, 3);
        assert_eq!(out.matches[1].line_text, "FIND_ME_2");
        assert_eq!(out.matches[1].context_after, vec!["FIND_ME_3"]);

        // Searching with higher cap also discovers staged overlay file!
        let with_staged = grep_search_with_overlay(
            &ws,
            Some(&overlay),
            &GrepSearchInput {
                pattern: "FIND_ME_STAGED".to_owned(),
                is_regex: Some(false),
                case_mode: Some(CaseMode::Sensitive),
                include_globs: None,
                exclude_globs: None,
                context_lines: Some(0),
                max_matches: Some(10),
                respect_gitignore: Some(true),
            },
        )?;
        assert_eq!(with_staged.matches.len(), 1);
        assert_eq!(with_staged.matches[0].path, "staged.txt");
        Ok(())
    }
}
