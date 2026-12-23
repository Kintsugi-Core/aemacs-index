//! Lossless single-line `[READ_RECIPE]` codec for deferred span hydration.

use core::fmt::{self, Write as _};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::AxError;
use crate::tools::contracts::SpanRequest;
use crate::types::{LineRange, RelPath};

/// Wire prefix identifying a canonical single-line read recipe.
pub const READ_RECIPE_PREFIX: &str = "[READ_RECIPE] ";

const LINES_DELIM: &str = " | lines=";
const BLAKE3_DELIM: &str = " | blake3_8=";
const SYMBOL_DELIM: &str = " | symbol=";

/// Parsed representation of a canonical single-line `[READ_RECIPE]` pointer.
///
/// Format:
/// `[READ_RECIPE] <relative_posix_path> | lines=<start_line>:<end_line> | blake3_8=<8_lower_hex> | symbol="<escaped_qualified_symbol>"`
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadRecipe {
    /// Validated workspace-relative `POSIX` path.
    pub path: RelPath,
    /// 1-based inclusive line span within the file.
    pub range: LineRange,
    /// Lowercase 8-character hexadecimal `BLAKE3` prefix of the file or span.
    pub blake3_8: String,
    /// Qualified symbol name (escaped when formatted on the wire).
    pub symbol: String,
}

impl ReadRecipe {
    /// Constructs a validated [`ReadRecipe`].
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] if `range` is invalid or
    /// `blake3_8` is not exactly 8 lowercase ASCII hexadecimal characters.
    pub fn new(
        path: RelPath,
        range: LineRange,
        blake3_8: impl Into<String>,
        symbol: impl Into<String>,
    ) -> Result<Self, AxError> {
        let hash = blake3_8.into();
        if !range.is_valid() {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "invalid line range {}:{} in read recipe",
                    range.start_line, range.end_line
                ),
            });
        }
        if !is_lower_hex_8(&hash) {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "invalid blake3_8 digest '{hash}': expected exactly 8 lowercase hex characters"
                ),
            });
        }
        Ok(Self {
            path,
            range,
            blake3_8: hash,
            symbol: symbol.into(),
        })
    }

    /// Formats this recipe as a single canonical `[READ_RECIPE]` line.
    #[must_use]
    pub fn format_line(&self) -> String {
        let mut out = String::with_capacity(
            READ_RECIPE_PREFIX
                .len()
                .saturating_add(self.path.as_str().len())
                .saturating_add(LINES_DELIM.len())
                .saturating_add(BLAKE3_DELIM.len())
                .saturating_add(SYMBOL_DELIM.len())
                .saturating_add(self.blake3_8.len())
                .saturating_add(self.symbol.len())
                .saturating_add(16),
        );
        let _ = write!(
            out,
            "{READ_RECIPE_PREFIX}{}{LINES_DELIM}{}:{}{BLAKE3_DELIM}{}{SYMBOL_DELIM}\"{}\"",
            self.path.as_str(),
            self.range.start_line,
            self.range.end_line,
            self.blake3_8,
            escape_symbol(&self.symbol),
        );
        out
    }

    /// Parses a single canonical `[READ_RECIPE]` line into a validated [`ReadRecipe`].
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] if the line contains embedded
    /// newlines, misses a required prefix or delimiter, specifies an invalid line
    /// range or non-lowercase/wrong-length `blake3_8` digest, or contains an
    /// invalidly quoted/escaped symbol string. Returns
    /// [`AxError::ConfinementViolation`] if the path fails [`RelPath::parse`].
    pub fn parse_line(line: &str) -> Result<Self, AxError> {
        let schema_err = |msg: String| AxError::SchemaOrUsageValidation { message: msg };

        if line.contains(['\n', '\r']) {
            return Err(schema_err(
                "read recipe must be a single line without CR/LF characters".to_owned(),
            ));
        }

        let after_prefix = line.strip_prefix(READ_RECIPE_PREFIX).ok_or_else(|| {
            schema_err(format!(
                "read recipe must start with '{READ_RECIPE_PREFIX}'"
            ))
        })?;

        let (raw_path, after_path) = after_prefix
            .split_once(LINES_DELIM)
            .ok_or_else(|| schema_err(format!("read recipe missing '{LINES_DELIM}' delimiter")))?;
        let path = RelPath::parse(raw_path)?;

        let (range_str, after_range) = after_path
            .split_once(BLAKE3_DELIM)
            .ok_or_else(|| schema_err(format!("read recipe missing '{BLAKE3_DELIM}' delimiter")))?;
        let range = parse_line_range(range_str)?;

        let (hash_str, quoted_symbol) = after_range
            .split_once(SYMBOL_DELIM)
            .ok_or_else(|| schema_err(format!("read recipe missing '{SYMBOL_DELIM}' delimiter")))?;
        if !is_lower_hex_8(hash_str) {
            return Err(schema_err(format!(
                "invalid blake3_8 digest '{hash_str}': expected exactly 8 lowercase hex characters"
            )));
        }

        let inner = quoted_symbol
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(|| {
                schema_err("read recipe symbol field must be enclosed in double quotes".to_owned())
            })?;
        let symbol = unescape_symbol(inner)?;

        Ok(Self {
            path,
            range,
            blake3_8: hash_str.to_owned(),
            symbol,
        })
    }

    /// Converts this recipe into a [`SpanRequest`] suitable for `read_code_spans`.
    #[must_use]
    pub fn to_span_request(&self) -> SpanRequest {
        SpanRequest {
            path: self.path.as_str().to_owned(),
            ranges: vec![self.range],
            expected_blake3_8: Some(self.blake3_8.clone()),
        }
    }
}

impl fmt::Display for ReadRecipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{READ_RECIPE_PREFIX}{}{LINES_DELIM}{}:{}{BLAKE3_DELIM}{}{SYMBOL_DELIM}\"{}\"",
            self.path.as_str(),
            self.range.start_line,
            self.range.end_line,
            self.blake3_8,
            escape_symbol(&self.symbol),
        )
    }
}

/// Returns `true` when `digest` is exactly 8 lowercase ASCII hexadecimal characters.
#[must_use]
pub fn is_lower_hex_8(digest: &str) -> bool {
    digest.len() == 8
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_line_range(raw: &str) -> Result<LineRange, AxError> {
    let (start_raw, end_raw) =
        raw.split_once(':')
            .ok_or_else(|| AxError::SchemaOrUsageValidation {
                message: format!("invalid line range '{raw}': expected '<start>:<end>'"),
            })?;
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !is_digits(start_raw) || !is_digits(end_raw) {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!("invalid line range '{raw}': line numbers must be unsigned digits"),
        });
    }
    let start = start_raw
        .parse::<u32>()
        .map_err(|err| AxError::SchemaOrUsageValidation {
            message: format!("invalid start line '{start_raw}': {err}"),
        })?;
    let end = end_raw
        .parse::<u32>()
        .map_err(|err| AxError::SchemaOrUsageValidation {
            message: format!("invalid end line '{end_raw}': {err}"),
        })?;
    LineRange::new(start, end)
}

fn escape_symbol(symbol: &str) -> String {
    let mut out = String::with_capacity(symbol.len());
    for ch in symbol.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_symbol(escaped: &str) -> Result<String, AxError> {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let next = chars
                    .next()
                    .ok_or_else(|| AxError::SchemaOrUsageValidation {
                        message: "trailing backslash in escaped read recipe symbol".to_owned(),
                    })?;
                match next {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        return Err(AxError::SchemaOrUsageValidation {
                            message: format!(
                                "unsupported escape sequence '\\{other}' in read recipe symbol"
                            ),
                        });
                    }
                }
            }
            '"' => {
                return Err(AxError::SchemaOrUsageValidation {
                    message: "unescaped double quote inside read recipe symbol".to_owned(),
                });
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::ReadRecipe;
    use crate::types::{LineRange, RelPath};

    #[test]
    fn recipe_round_trips_quotes_backslashes_and_unicode() -> Result<(), Box<dyn std::error::Error>>
    {
        let path = RelPath::parse("crates/aemacs-index/src/lib.rs")?;
        let range = LineRange::new(12, 48)?;
        let symbol = "crate::foo::\"bar\"\\baz\nline2\t🦀|lines=1:2";
        let recipe = ReadRecipe::new(path.clone(), range, "0a1b2c3d", symbol)?;

        let formatted = recipe.format_line();
        assert_eq!(formatted, recipe.to_string());
        assert_eq!(
            formatted,
            "[READ_RECIPE] crates/aemacs-index/src/lib.rs | lines=12:48 | blake3_8=0a1b2c3d | symbol=\"crate::foo::\\\"bar\\\"\\\\baz\\nline2\\t🦀|lines=1:2\""
        );

        let parsed = ReadRecipe::parse_line(&formatted)?;
        assert_eq!(parsed, recipe);

        let span_req = parsed.to_span_request();
        assert_eq!(span_req.path, path.as_str());
        assert_eq!(span_req.ranges, vec![range]);
        assert_eq!(span_req.expected_blake3_8.as_deref(), Some("0a1b2c3d"));
        Ok(())
    }

    #[test]
    fn recipe_rejects_malformed_lines() {
        let invalid = [
            "",
            "src/lib.rs | lines=1:2 | blake3_8=01234567 | symbol=\"a\"",
            "[READ_RECIPE] ../escape.rs | lines=1:2 | blake3_8=01234567 | symbol=\"a\"",
            "[READ_RECIPE] src/lib.rs | lines=0:2 | blake3_8=01234567 | symbol=\"a\"",
            "[READ_RECIPE] src/lib.rs | lines=5:2 | blake3_8=01234567 | symbol=\"a\"",
            "[READ_RECIPE] src/lib.rs | lines=+1:2 | blake3_8=01234567 | symbol=\"a\"",
            "[READ_RECIPE] src/lib.rs | lines=1:2 | blake3_8=0123456G | symbol=\"a\"",
            "[READ_RECIPE] src/lib.rs | lines=1:2 | blake3_8=0123456A | symbol=\"a\"",
            "[READ_RECIPE] src/lib.rs | lines=1:2 | blake3_8=0123456 | symbol=\"a\"",
            "[READ_RECIPE] src/lib.rs | lines=1:2 | blake3_8=01234567 | symbol=unquoted",
            "[READ_RECIPE] src/lib.rs | lines=1:2 | blake3_8=01234567 | symbol=\"bad\\x\"",
            "[READ_RECIPE] src/lib.rs | lines=1:2 | blake3_8=01234567 | symbol=\"a\"b\"",
            "[READ_RECIPE] src/lib.rs | lines=1:2 | blake3_8=01234567 | symbol=\"a\\\"",
            "[READ_RECIPE] src/lib.rs | lines=1:2 | blake3_8=01234567 | symbol=\"a\"\nextra",
        ];
        for line in invalid {
            assert!(
                ReadRecipe::parse_line(line).is_err(),
                "expected ReadRecipe::parse_line({line:?}) to fail"
            );
        }
    }

    #[test]
    fn recipe_allows_empty_symbol_and_rejects_bad_constructor_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = RelPath::parse("src/main.rs")?;
        let range = LineRange::new(1, 1)?;
        let recipe = ReadRecipe::new(path.clone(), range, "deadbeef", "")?;
        let parsed = ReadRecipe::parse_line(&recipe.format_line())?;
        assert_eq!(parsed.symbol, "");

        assert!(
            ReadRecipe::new(
                path.clone(),
                LineRange {
                    start_line: 0,
                    end_line: 1
                },
                "deadbeef",
                "x"
            )
            .is_err()
        );
        assert!(ReadRecipe::new(path, range, "DEADBEEF", "x").is_err());
        Ok(())
    }
}
