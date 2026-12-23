//! Pure-Rust bounded document extraction (`.odt`, `.docx`, `.pdf`) without `mmap`,
//! external processes, `XXE`/`DTD` expansion, or async runtimes.

mod ooxml_odf;
mod pdf;

use std::path::Path;

use crate::error::AxError;
use crate::token::estimate_tokens;
use crate::tools::contracts::{DocFormat, DocSectionRecord, InspectDocOutput};
use crate::types::LineRange;

/// Default maximum raw and cumulative decompressed byte budget (`32 MiB`).
pub const INSPECT_DOC_DEFAULT_MAX_BYTES: u64 = 33_554_432;

/// Absolute hard ceiling for raw and cumulative decompressed byte budgets (`64 MiB`).
pub const INSPECT_DOC_HARD_CEILING_BYTES: u64 = 67_108_864;

/// Maximum allowed number of entries inside an `.odt` or `.docx` ZIP archive.
pub const INSPECT_DOC_MAX_ZIP_ENTRIES: usize = 2_048;

/// Maximum allowed number of indirect objects in a PDF document.
pub const PDF_MAX_OBJECTS: usize = 100_000;

/// Maximum allowed recursion depth while traversing the PDF page tree.
pub const PDF_MAX_RECURSION_DEPTH: u32 = 64;

/// Internal chunk size (`64 KiB`) used for bounded stream reads.
pub(crate) const READ_CHUNK_BYTES: usize = 65_536;

/// Intermediate extracted section prior to range filtering and token truncation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawSection {
    pub(crate) index: u32,
    pub(crate) title: Option<String>,
    pub(crate) text: String,
}

/// Computes the effective byte ceiling: `min(caller_cap.unwrap_or(32 MiB), 64 MiB)`.
#[must_use]
pub fn effective_max_bytes(caller_cap: Option<u64>) -> u64 {
    caller_cap
        .unwrap_or(INSPECT_DOC_DEFAULT_MAX_BYTES)
        .min(INSPECT_DOC_HARD_CEILING_BYTES)
}

/// Computes the lowercase 8-character `BLAKE3` hex prefix of `bytes`.
#[must_use]
pub fn blake3_8(bytes: &[u8]) -> String {
    let hex = blake3::hash(bytes).to_hex();
    let hex_str = hex.as_str();
    hex_str.get(..8).unwrap_or(hex_str).to_owned()
}

/// Detects the supported document format from an explicit hint, file extension, or magic bytes.
#[must_use]
pub fn detect_format(
    path: &str,
    format_hint: Option<DocFormat>,
    raw_bytes: &[u8],
) -> Option<DocFormat> {
    if let Some(hint) = format_hint {
        return Some(hint);
    }

    if let Some(ext) = Path::new(path).extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("odt") {
            return Some(DocFormat::Odt);
        }
        if ext.eq_ignore_ascii_case("docx") {
            return Some(DocFormat::Docx);
        }
        if ext.eq_ignore_ascii_case("pdf") {
            return Some(DocFormat::Pdf);
        }
    }

    if raw_bytes.starts_with(b"%PDF-") {
        return Some(DocFormat::Pdf);
    }

    None
}

/// Extracts bounded, token-counted plain text from an in-memory `.odt`, `.docx`, or `.pdf`.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if the document format cannot be
/// determined from `format_hint`, `path` extension, or PDF magic bytes.
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if `raw_bytes` exceeds the
/// effective byte ceiling, if a ZIP/XML archive breaches entry-count, decompression, or
/// `DTD`/`XXE` rules, or if a PDF is encrypted, malformed, or breaches object, recursion, or
/// decompression ceilings.
pub fn inspect_doc_bytes(
    path: &str,
    raw_bytes: &[u8],
    format_hint: Option<DocFormat>,
    page_or_section_range: Option<LineRange>,
    max_output_tokens: Option<u32>,
    max_decompressed_bytes: Option<u64>,
) -> Result<InspectDocOutput, AxError> {
    let effective_cap = effective_max_bytes(max_decompressed_bytes);
    let raw_len =
        u64::try_from(raw_bytes.len()).map_err(|_| AxError::ResourceLimitOrMaliciousArchive {
            reason: "input byte length exceeds u64 capacity".to_owned(),
        })?;
    if raw_len > effective_cap {
        return Err(AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "input document size {raw_len} bytes exceeds effective limit {effective_cap} bytes"
            ),
        });
    }

    let detected_format = detect_format(path, format_hint, raw_bytes).ok_or_else(|| {
        AxError::SchemaOrUsageValidation {
            message: format!(
                "unable to determine document format for '{path}'; \
                 expected .odt, .docx, or .pdf or an explicit format_hint"
            ),
        }
    })?;

    let raw_sections = match detected_format {
        DocFormat::Odt => ooxml_odf::extract_odt(raw_bytes, effective_cap)?,
        DocFormat::Docx => ooxml_odf::extract_docx(raw_bytes, effective_cap)?,
        DocFormat::Pdf => pdf::extract_pdf(raw_bytes, effective_cap)?,
    };

    let (sections, has_extractable_text, truncated, total_tokens) =
        apply_range_and_token_budget(raw_sections, page_or_section_range, max_output_tokens);

    Ok(InspectDocOutput {
        path: path.to_owned(),
        detected_format,
        blake3_8: blake3_8(raw_bytes),
        has_extractable_text,
        sections,
        truncated,
        total_tokens,
    })
}

/// Applies optional 1-based inclusive section/page range filtering and token truncation.
pub(crate) fn apply_range_and_token_budget(
    raw_sections: Vec<RawSection>,
    range: Option<LineRange>,
    max_output_tokens: Option<u32>,
) -> (Vec<DocSectionRecord>, bool, bool, u32) {
    let mut truncated = false;
    let mut in_range: Vec<RawSection> = Vec::new();

    for sec in raw_sections {
        if let Some(r) = range {
            if sec.index < r.start_line {
                continue;
            }
            if sec.index > r.end_line {
                truncated = true;
                continue;
            }
        }
        in_range.push(sec);
    }

    let has_extractable_text = in_range.iter().any(|sec| !sec.text.trim().is_empty());

    let mut emitted: Vec<DocSectionRecord> = Vec::new();
    let mut total_tokens = 0_u32;

    for sec in in_range {
        let tokens = estimate_tokens(&sec.text);

        if let Some(budget) = max_output_tokens {
            if total_tokens.saturating_add(tokens) <= budget {
                total_tokens = total_tokens.saturating_add(tokens);
                emitted.push(DocSectionRecord {
                    index: sec.index,
                    title: sec.title,
                    text: sec.text,
                    tokens,
                });
            } else if total_tokens < budget {
                let remaining = budget.saturating_sub(total_tokens);
                let clipped = truncate_text_to_token_budget(&sec.text, remaining);
                let clipped_tokens = estimate_tokens(&clipped);
                if !clipped.is_empty() && clipped_tokens <= remaining {
                    total_tokens = total_tokens.saturating_add(clipped_tokens);
                    emitted.push(DocSectionRecord {
                        index: sec.index,
                        title: sec.title,
                        text: clipped,
                        tokens: clipped_tokens,
                    });
                }
                truncated = true;
                break;
            } else {
                truncated = true;
                break;
            }
        } else {
            total_tokens = total_tokens.saturating_add(tokens);
            emitted.push(DocSectionRecord {
                index: sec.index,
                title: sec.title,
                text: sec.text,
                tokens,
            });
        }
    }

    (emitted, has_extractable_text, truncated, total_tokens)
}

/// Returns the longest UTF-8 char-aligned prefix of `text` whose estimated token count
/// does not exceed `token_budget`.
fn truncate_text_to_token_budget(text: &str, token_budget: u32) -> String {
    if token_budget == 0 || text.is_empty() {
        return String::new();
    }
    if estimate_tokens(text) <= token_budget {
        return text.to_owned();
    }

    // Collect valid end byte offsets along UTF-8 character boundaries.
    let mut boundaries: Vec<usize> = text.char_indices().map(|(idx, _)| idx).collect();
    boundaries.push(text.len());

    let mut low = 0_usize;
    let mut high = boundaries.len().saturating_sub(1);
    let mut best_end = 0_usize;

    while low <= high {
        let mid = low + (high - low) / 2;
        let Some(&end_byte) = boundaries.get(mid) else {
            break;
        };
        let Some(candidate) = text.get(..end_byte) else {
            break;
        };
        if estimate_tokens(candidate) <= token_budget {
            best_end = end_byte;
            low = mid.saturating_add(1);
        } else if mid == 0 {
            break;
        } else {
            high = mid - 1;
        }
    }

    text.get(..best_end).unwrap_or("").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_cap_clamps_to_hard_ceiling() {
        assert_eq!(effective_max_bytes(None), INSPECT_DOC_DEFAULT_MAX_BYTES);
        assert_eq!(effective_max_bytes(Some(1_024)), 1_024);
        assert_eq!(
            effective_max_bytes(Some(INSPECT_DOC_HARD_CEILING_BYTES + 1)),
            INSPECT_DOC_HARD_CEILING_BYTES
        );
    }

    #[test]
    fn detect_format_uses_hint_extension_and_magic() {
        assert_eq!(
            detect_format("unknown.bin", Some(DocFormat::Docx), b""),
            Some(DocFormat::Docx)
        );
        assert_eq!(detect_format("spec.ODT", None, b""), Some(DocFormat::Odt));
        assert_eq!(detect_format("spec.docx", None, b""), Some(DocFormat::Docx));
        assert_eq!(detect_format("spec.pdf", None, b""), Some(DocFormat::Pdf));
        assert_eq!(
            detect_format("noext", None, b"%PDF-1.7\n"),
            Some(DocFormat::Pdf)
        );
        assert_eq!(detect_format("notes.txt", None, b"plain text"), None);
    }

    #[test]
    fn raw_size_exceeding_effective_cap_returns_exit_8() {
        let payload = vec![b'a'; 128];
        let err = inspect_doc_bytes("spec.pdf", &payload, None, None, None, Some(64));
        assert!(matches!(
            err,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err {
            assert_eq!(e.exit_code(), 8);
        }
    }

    #[test]
    fn range_and_token_truncation_preserve_utf8_boundaries() -> Result<(), AxError> {
        let sections = vec![
            RawSection {
                index: 1,
                title: Some("Intro".to_owned()),
                text: "alpha beta gamma".to_owned(),
            },
            RawSection {
                index: 2,
                title: Some("Body".to_owned()),
                text: "日本語テスト文字列".to_owned(),
            },
            RawSection {
                index: 3,
                title: Some("End".to_owned()),
                text: "omega".to_owned(),
            },
        ];

        let range = LineRange::new(2, 2)?;
        let (emitted, has_text, truncated, tokens) =
            apply_range_and_token_budget(sections, Some(range), Some(4));
        assert!(has_text);
        assert!(truncated);
        assert!(tokens <= 4);
        assert_eq!(emitted.len(), 1);
        let first = emitted.first().ok_or_else(|| AxError::TargetNotFound {
            target: "section 0".to_owned(),
        })?;
        assert_eq!(first.index, 2);
        assert!(first.tokens <= 4);
        assert!(first.text.is_char_boundary(first.text.len()));
        Ok(())
    }
}
