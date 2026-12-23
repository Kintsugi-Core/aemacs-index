//! Bounded, `XXE`-free plain-text extraction for `.odt` (`ODF`) and `.docx` (`OOXML`) archives.

use std::io::{Cursor, Read};

use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use zip::ZipArchive;

use super::{INSPECT_DOC_MAX_ZIP_ENTRIES, READ_CHUNK_BYTES, RawSection};
use crate::error::AxError;

/// Maximum permitted XML element nesting depth to guard against stack/state exhaustion.
const MAX_XML_DEPTH: usize = 512;

/// Maximum space characters expanded from a single `<text:s text:c="..."/>` element.
const MAX_ODF_SPACE_RUN: usize = 1_024;

/// Maximum overlap tail bytes kept while scanning chunked sibling XML entries for DTD markers.
const DTD_OVERLAP_BYTES: usize = 16;

/// Target XML entry inside an `.odt` archive.
const ODT_CONTENT_XML: &str = "content.xml";

/// Target XML entry inside a `.docx` archive.
const DOCX_CONTENT_XML: &str = "word/document.xml";

/// Extracts ordered plain-text sections from an in-memory `.odt` archive.
///
/// # Errors
///
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the archive is corrupt,
/// encrypted, exceeds [`INSPECT_DOC_MAX_ZIP_ENTRIES`], exceeds `max_decompressed_bytes` across
/// cumulative decompressed entry bytes, contains `<!DOCTYPE`/`<!ENTITY` or `Event::DocType`,
/// or contains invalid/disallowed XML constructs.
pub(super) fn extract_odt(
    raw_bytes: &[u8],
    max_decompressed_bytes: u64,
) -> Result<Vec<RawSection>, AxError> {
    let xml_bytes = read_target_xml_safely(raw_bytes, ODT_CONTENT_XML, max_decompressed_bytes)?;
    parse_odt_xml(&xml_bytes, max_decompressed_bytes)
}

/// Extracts ordered plain-text sections from an in-memory `.docx` archive.
///
/// # Errors
///
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the archive is corrupt,
/// encrypted, exceeds [`INSPECT_DOC_MAX_ZIP_ENTRIES`], exceeds `max_decompressed_bytes` across
/// cumulative decompressed entry bytes, contains `<!DOCTYPE`/`<!ENTITY` or `Event::DocType`,
/// or contains invalid/disallowed XML constructs.
pub(super) fn extract_docx(
    raw_bytes: &[u8],
    max_decompressed_bytes: u64,
) -> Result<Vec<RawSection>, AxError> {
    let xml_bytes = read_target_xml_safely(raw_bytes, DOCX_CONTENT_XML, max_decompressed_bytes)?;
    parse_docx_xml(&xml_bytes, max_decompressed_bytes)
}

/// Opens a ZIP archive, checks entry count, enforces cumulative decompressed bytes across ALL
/// entries via `Read::take(remaining.saturating_add(1))` in `64 KiB` chunks (never trusting
/// `ZipFile::size()` metadata), rejects DTD markers in XML/rels entries, and returns the
/// target XML payload.
fn read_target_xml_safely(
    raw_bytes: &[u8],
    target_entry: &str,
    max_decompressed_bytes: u64,
) -> Result<Vec<u8>, AxError> {
    let mut archive = ZipArchive::new(Cursor::new(raw_bytes))
        .map_err(|err| malicious(format!("invalid zip archive: {err}")))?;

    if archive.len() > INSPECT_DOC_MAX_ZIP_ENTRIES {
        return Err(malicious(format!(
            "zip archive contains {} entries, exceeding limit {INSPECT_DOC_MAX_ZIP_ENTRIES}",
            archive.len()
        )));
    }

    let mut cumulative_bytes = 0_u64;
    let mut target_xml: Option<Vec<u8>> = None;
    let mut scratch = vec![0_u8; READ_CHUNK_BYTES];

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|err| malicious(format!("failed to open zip entry {idx}: {err}")))?;
        let name = entry
            .name()
            .map_err(|err| malicious(format!("invalid zip entry name at index {idx}: {err}")))?
            .into_owned();

        let remaining = max_decompressed_bytes.saturating_sub(cumulative_bytes);
        let is_target = name == target_entry;
        let is_xml_like = is_xml_or_rels_entry(&name);

        if is_target {
            if target_xml.is_some() {
                return Err(malicious(format!(
                    "duplicate target entry '{target_entry}' in zip archive"
                )));
            }
            let (bytes, read_len) = read_entry_into_vec(&mut entry, remaining, &mut scratch)?;
            cumulative_bytes = cumulative_bytes.saturating_add(read_len);
            target_xml = Some(bytes);
        } else {
            let read_len = drain_entry_and_scan(&mut entry, remaining, is_xml_like, &mut scratch)?;
            cumulative_bytes = cumulative_bytes.saturating_add(read_len);
        }
    }

    let xml_bytes = target_xml.ok_or_else(|| {
        malicious(format!(
            "missing required document entry '{target_entry}' in archive"
        ))
    })?;

    if contains_forbidden_dtd_bytes(&xml_bytes) {
        return Err(malicious(
            "forbidden DTD or entity declaration (<!DOCTYPE / <!ENTITY) detected in XML",
        ));
    }

    // Reject non-UTF-8 encodings (e.g., UTF-16/UTF-32) that could evade ASCII byte inspection.
    if core::str::from_utf8(&xml_bytes).is_err() {
        return Err(malicious("document XML is not valid UTF-8"));
    }

    Ok(xml_bytes)
}

/// Reads an entry through `Read::take(remaining.saturating_add(1))` using `64 KiB` chunks.
/// Never reads or trusts `ZipFile::size()` metadata headers.
fn read_entry_into_vec<R: Read>(
    reader: &mut R,
    remaining_budget: u64,
    scratch: &mut [u8],
) -> Result<(Vec<u8>, u64), AxError> {
    let mut limited = reader.take(remaining_budget.saturating_add(1));
    let mut out = Vec::new();
    let mut total_read = 0_u64;

    loop {
        let n = limited
            .read(scratch)
            .map_err(|err| malicious(format!("zip decompression failed: {err}")))?;
        if n == 0 {
            break;
        }
        let n_u64 =
            u64::try_from(n).map_err(|_| malicious("chunk byte count exceeds u64 capacity"))?;
        total_read = total_read.saturating_add(n_u64);
        if total_read > remaining_budget {
            return Err(malicious(format!(
                "decompressed archive size exceeds ceiling (remaining budget {remaining_budget} bytes)"
            )));
        }
        let Some(chunk) = scratch.get(..n) else {
            return Err(malicious("invalid chunk slice during zip read"));
        };
        out.extend_from_slice(chunk);
    }

    Ok((out, total_read))
}

/// Drains a non-target ZIP entry with `Read::take(remaining.saturating_add(1))` in `64 KiB`
/// chunks while optionally scanning XML/rels bytes for `<!DOCTYPE`/`<!ENTITY` using a small
/// rolling overlap window so markers split across chunk boundaries are still caught.
fn drain_entry_and_scan<R: Read>(
    reader: &mut R,
    remaining_budget: u64,
    scan_for_dtd: bool,
    scratch: &mut [u8],
) -> Result<u64, AxError> {
    let mut limited = reader.take(remaining_budget.saturating_add(1));
    let mut total_read = 0_u64;
    let mut overlap: Vec<u8> = Vec::with_capacity(DTD_OVERLAP_BYTES);
    let mut window: Vec<u8> = Vec::new();

    loop {
        let n = limited
            .read(scratch)
            .map_err(|err| malicious(format!("zip decompression failed: {err}")))?;
        if n == 0 {
            break;
        }
        let n_u64 =
            u64::try_from(n).map_err(|_| malicious("chunk byte count exceeds u64 capacity"))?;
        total_read = total_read.saturating_add(n_u64);
        if total_read > remaining_budget {
            return Err(malicious(format!(
                "decompressed archive size exceeds ceiling (remaining budget {remaining_budget} bytes)"
            )));
        }
        if scan_for_dtd {
            let Some(chunk) = scratch.get(..n) else {
                return Err(malicious("invalid chunk slice during zip scan"));
            };
            window.clear();
            window.extend_from_slice(&overlap);
            window.extend_from_slice(chunk);
            if contains_forbidden_dtd_bytes(&window) {
                return Err(malicious(
                    "forbidden DTD or entity declaration (<!DOCTYPE / <!ENTITY) detected in archive entry",
                ));
            }
            let keep = window.len().min(DTD_OVERLAP_BYTES);
            let start = window.len().saturating_sub(keep);
            overlap.clear();
            if let Some(tail) = window.get(start..) {
                overlap.extend_from_slice(tail);
            }
        }
    }

    Ok(total_read)
}

/// Returns `true` for XML or `OpenXML` relationship archive entries.
fn is_xml_or_rels_entry(name: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xml") || ext.eq_ignore_ascii_case("rels"))
}

/// Performs an ASCII case-insensitive linear scan for `<!doctype` or `<!entity`.
fn contains_forbidden_dtd_bytes(haystack: &[u8]) -> bool {
    contains_ascii_ci(haystack, b"<!doctype") || contains_ascii_ci(haystack, b"<!entity")
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|window| window.eq_ignore_ascii_case(needle_lower))
}

/// Resolves an XML `Event::GeneralRef`, permitting only XML predefined entities and numeric
/// character references. All custom/external entity references abort with `exit 8`.
fn resolve_general_ref(entity_ref: &BytesRef<'_>) -> Result<String, AxError> {
    if entity_ref.is_char_ref() {
        let ch = entity_ref
            .resolve_char_ref()
            .map_err(|err| malicious(format!("invalid XML character reference: {err}")))?
            .ok_or_else(|| malicious("unresolvable XML character reference"))?;
        return Ok(ch.to_string());
    }

    match entity_ref.as_ref() {
        "amp" => Ok("&".to_owned()),
        "lt" => Ok("<".to_owned()),
        "gt" => Ok(">".to_owned()),
        "apos" => Ok("'".to_owned()),
        "quot" => Ok("\"".to_owned()),
        other => Err(malicious(format!(
            "disallowed custom or external XML entity reference '&{other};'"
        ))),
    }
}

/// Appends `text` to `target` while enforcing a hard cumulative output byte ceiling.
fn push_bounded(target: &mut String, text: &str, budget: &mut u64) -> Result<(), AxError> {
    let len_u64 = u64::try_from(text.len())
        .map_err(|_| malicious("output text length exceeds u64 capacity"))?;
    let next = budget
        .checked_sub(len_u64)
        .ok_or_else(|| malicious("extracted document text exceeds effective byte ceiling"))?;
    *budget = next;
    target.push_str(text);
    Ok(())
}

/// Streaming state for parsing ODF `content.xml`.
#[derive(Debug)]
struct OdtParser {
    depth: usize,
    output_budget: u64,
    heading_depth: usize,
    para_depth: usize,
    current_heading: String,
    current_title: Option<String>,
    current_body: String,
    section_started: bool,
    sections: Vec<RawSection>,
}

impl OdtParser {
    const fn new(max_output_bytes: u64) -> Self {
        Self {
            depth: 0,
            output_budget: max_output_bytes,
            heading_depth: 0,
            para_depth: 0,
            current_heading: String::new(),
            current_title: None,
            current_body: String::new(),
            section_started: false,
            sections: Vec::new(),
        }
    }

    fn handle_start(&mut self, start: &BytesStart<'_>) -> Result<(), AxError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_XML_DEPTH {
            return Err(malicious(format!(
                "ODT XML nesting depth exceeds limit {MAX_XML_DEPTH}"
            )));
        }
        match start.name().as_ref() {
            "text:h" => {
                self.heading_depth = self.heading_depth.saturating_add(1);
                if self.heading_depth == 1 {
                    flush_section(
                        &mut self.sections,
                        &mut self.section_started,
                        &mut self.current_title,
                        &mut self.current_body,
                    )?;
                    self.current_heading.clear();
                }
            }
            "text:p" => {
                self.para_depth = self.para_depth.saturating_add(1);
                if self.heading_depth == 0 {
                    self.section_started = true;
                    if self.para_depth == 1
                        && !self.current_body.is_empty()
                        && !self.current_body.ends_with('\n')
                    {
                        push_bounded(&mut self.current_body, "\n", &mut self.output_budget)?;
                    }
                }
            }
            _ => self.handle_inline_element(start)?,
        }
        Ok(())
    }

    fn handle_inline_element(&mut self, elem: &BytesStart<'_>) -> Result<(), AxError> {
        match elem.name().as_ref() {
            "text:line-break" => append_odt_break(
                self.heading_depth,
                self.para_depth,
                &mut self.current_heading,
                &mut self.current_body,
                &mut self.output_budget,
            ),
            "text:tab" => self.push_inline("\t"),
            "text:s" => {
                let run = " ".repeat(odf_space_count(elem));
                self.push_inline(&run)
            }
            _ => Ok(()),
        }
    }

    fn handle_end(&mut self, name: &str) -> Result<(), AxError> {
        self.depth = self.depth.saturating_sub(1);
        match name {
            "text:h" => {
                self.heading_depth = self.heading_depth.saturating_sub(1);
                if self.heading_depth == 0 {
                    let trimmed = self.current_heading.trim();
                    self.current_title = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_owned())
                    };
                    self.current_heading.clear();
                    self.section_started = true;
                }
            }
            "text:p" => {
                self.para_depth = self.para_depth.saturating_sub(1);
                if self.heading_depth == 0
                    && self.para_depth == 0
                    && !self.current_body.is_empty()
                    && !self.current_body.ends_with('\n')
                {
                    push_bounded(&mut self.current_body, "\n", &mut self.output_budget)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn push_inline(&mut self, text: &str) -> Result<(), AxError> {
        append_odt_inline(
            self.heading_depth,
            self.para_depth,
            text,
            &mut self.current_heading,
            &mut self.current_body,
            &mut self.output_budget,
        )
    }

    fn finish(mut self) -> Result<Vec<RawSection>, AxError> {
        flush_section(
            &mut self.sections,
            &mut self.section_started,
            &mut self.current_title,
            &mut self.current_body,
        )?;
        Ok(self.sections)
    }
}

/// Parses an ODF `content.xml` payload into logical sections segmented on `<text:h>` headings.
fn parse_odt_xml(xml_bytes: &[u8], max_output_bytes: u64) -> Result<Vec<RawSection>, AxError> {
    let mut reader = Reader::from_reader(Cursor::new(xml_bytes));
    let mut buf = Vec::new();
    let mut parser = OdtParser::new(max_output_bytes);

    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|err| malicious(format!("malformed ODT XML: {err}")))?;

        match event {
            Event::Eof => break,
            Event::DocType(_) => {
                return Err(malicious("forbidden Event::DocType detected in ODT XML"));
            }
            Event::Start(start) => parser.handle_start(&start)?,
            Event::Empty(empty) => parser.handle_inline_element(&empty)?,
            Event::End(end) => parser.handle_end(end.name().as_ref())?,
            Event::Text(text) => parser.push_inline(&text.xml10_content())?,
            Event::CData(cdata) => parser.push_inline(&cdata.xml10_content())?,
            Event::GeneralRef(entity_ref) => {
                let resolved = resolve_general_ref(&entity_ref)?;
                parser.push_inline(&resolved)?;
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
        }

        buf.clear();
    }

    parser.finish()
}

fn append_odt_break(
    heading_depth: usize,
    para_depth: usize,
    heading: &mut String,
    body: &mut String,
    budget: &mut u64,
) -> Result<(), AxError> {
    if heading_depth > 0 {
        push_bounded(heading, " ", budget)
    } else if para_depth > 0 {
        push_bounded(body, "\n", budget)
    } else {
        Ok(())
    }
}

fn append_odt_inline(
    heading_depth: usize,
    para_depth: usize,
    text: &str,
    heading: &mut String,
    body: &mut String,
    budget: &mut u64,
) -> Result<(), AxError> {
    if heading_depth > 0 {
        push_bounded(heading, text, budget)
    } else if para_depth > 0 {
        push_bounded(body, text, budget)
    } else {
        Ok(())
    }
}

fn odf_space_count(elem: &BytesStart<'_>) -> usize {
    for attr_res in elem.attributes() {
        let Ok(attr) = attr_res else {
            continue;
        };
        if attr.key.as_ref() == "text:c"
            && let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0)
            && let Ok(parsed) = val.trim().parse::<usize>()
        {
            return parsed.min(MAX_ODF_SPACE_RUN);
        }
    }
    1
}

/// Active paragraph state while parsing OOXML `word/document.xml`.
#[derive(Debug, Default)]
struct DocxParaState {
    is_heading: bool,
    text: String,
}

/// Streaming state for parsing OOXML `word/document.xml`.
#[derive(Debug)]
struct DocxParser {
    depth: usize,
    output_budget: u64,
    para_stack: Vec<DocxParaState>,
    w_t_depth: usize,
    current_title: Option<String>,
    current_body: String,
    section_started: bool,
    sections: Vec<RawSection>,
}

impl DocxParser {
    const fn new(max_output_bytes: u64) -> Self {
        Self {
            depth: 0,
            output_budget: max_output_bytes,
            para_stack: Vec::new(),
            w_t_depth: 0,
            current_title: None,
            current_body: String::new(),
            section_started: false,
            sections: Vec::new(),
        }
    }

    fn handle_start(&mut self, start: &BytesStart<'_>) -> Result<(), AxError> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_XML_DEPTH {
            return Err(malicious(format!(
                "DOCX XML nesting depth exceeds limit {MAX_XML_DEPTH}"
            )));
        }
        match start.name().as_ref() {
            "w:p" => self.para_stack.push(DocxParaState::default()),
            "w:t" => self.w_t_depth = self.w_t_depth.saturating_add(1),
            _ => self.handle_para_marker(start)?,
        }
        Ok(())
    }

    fn handle_para_marker(&mut self, elem: &BytesStart<'_>) -> Result<(), AxError> {
        match elem.name().as_ref() {
            "w:pStyle" => {
                if is_heading_style(elem)
                    && let Some(para) = self.para_stack.last_mut()
                {
                    para.is_heading = true;
                }
            }
            "w:tab" => {
                if let Some(para) = self.para_stack.last_mut() {
                    push_bounded(&mut para.text, "\t", &mut self.output_budget)?;
                }
            }
            "w:br" | "w:cr" => {
                if let Some(para) = self.para_stack.last_mut() {
                    push_bounded(&mut para.text, "\n", &mut self.output_budget)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_end(&mut self, name: &str) -> Result<(), AxError> {
        self.depth = self.depth.saturating_sub(1);
        match name {
            "w:t" => self.w_t_depth = self.w_t_depth.saturating_sub(1),
            "w:p" => {
                if let Some(para) = self.para_stack.pop() {
                    if para.is_heading {
                        flush_section(
                            &mut self.sections,
                            &mut self.section_started,
                            &mut self.current_title,
                            &mut self.current_body,
                        )?;
                        let trimmed = para.text.trim();
                        self.current_title = if trimmed.is_empty() {
                            None
                        } else {
                            Some(trimmed.to_owned())
                        };
                        self.section_started = true;
                    } else if !para.text.is_empty() {
                        self.section_started = true;
                        if !self.current_body.is_empty() && !self.current_body.ends_with('\n') {
                            push_bounded(&mut self.current_body, "\n", &mut self.output_budget)?;
                        }
                        push_bounded(&mut self.current_body, &para.text, &mut self.output_budget)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn push_run_text(&mut self, text: &str) -> Result<(), AxError> {
        if self.w_t_depth > 0
            && let Some(para) = self.para_stack.last_mut()
        {
            push_bounded(&mut para.text, text, &mut self.output_budget)?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<RawSection>, AxError> {
        flush_section(
            &mut self.sections,
            &mut self.section_started,
            &mut self.current_title,
            &mut self.current_body,
        )?;
        Ok(self.sections)
    }
}

/// Parses an OOXML `word/document.xml` payload into sections segmented on `Heading*` paragraphs.
fn parse_docx_xml(xml_bytes: &[u8], max_output_bytes: u64) -> Result<Vec<RawSection>, AxError> {
    let mut reader = Reader::from_reader(Cursor::new(xml_bytes));
    let mut buf = Vec::new();
    let mut parser = DocxParser::new(max_output_bytes);

    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|err| malicious(format!("malformed DOCX XML: {err}")))?;

        match event {
            Event::Eof => break,
            Event::DocType(_) => {
                return Err(malicious("forbidden Event::DocType detected in DOCX XML"));
            }
            Event::Start(start) => parser.handle_start(&start)?,
            Event::Empty(empty) => parser.handle_para_marker(&empty)?,
            Event::End(end) => parser.handle_end(end.name().as_ref())?,
            Event::Text(text) => parser.push_run_text(&text.xml10_content())?,
            Event::CData(cdata) => parser.push_run_text(&cdata.xml10_content())?,
            Event::GeneralRef(entity_ref) => {
                let resolved = resolve_general_ref(&entity_ref)?;
                parser.push_run_text(&resolved)?;
            }
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
        }

        buf.clear();
    }

    parser.finish()
}

/// Returns `true` when `<w:pStyle>` carries `w:val="Heading*"` (ASCII case-insensitive).
fn is_heading_style(elem: &BytesStart<'_>) -> bool {
    for attr_res in elem.attributes() {
        let Ok(attr) = attr_res else {
            continue;
        };
        let key = attr.key.local_name();
        if key.as_ref() == "val"
            && let Ok(val) = attr.normalized_value(XmlVersion::Implicit1_0)
            && val.len() >= 7
            && val
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("heading"))
        {
            return true;
        }
    }
    false
}

fn flush_section(
    sections: &mut Vec<RawSection>,
    section_started: &mut bool,
    title: &mut Option<String>,
    body: &mut String,
) -> Result<(), AxError> {
    let trimmed_body = body.trim_end_matches('\n');
    if *section_started || title.is_some() || !trimmed_body.is_empty() {
        let next_index = u32::try_from(sections.len().saturating_add(1))
            .map_err(|_| malicious("document section count exceeds u32 capacity"))?;
        sections.push(RawSection {
            index: next_index,
            title: title.take(),
            text: trimmed_body.to_owned(),
        });
    }
    *section_started = false;
    body.clear();
    Ok(())
}

fn malicious(reason: impl Into<String>) -> AxError {
    AxError::ResourceLimitOrMaliciousArchive {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::doc::inspect_doc_bytes;
    use crate::tools::contracts::DocFormat;

    fn build_zip(
        entries: &[(&str, &[u8], CompressionMethod)],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            for (name, data, method) in entries {
                let options = SimpleFileOptions::default().compression_method(*method);
                writer.start_file(*name, options)?;
                writer.write_all(data)?;
            }
            writer.finish()?;
        }
        Ok(cursor.into_inner())
    }

    #[test]
    fn extracts_valid_odt_with_headings_breaks_tabs_and_entities()
    -> Result<(), Box<dyn std::error::Error>> {
        let content_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
  xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text>
    <text:h text:outline-level="1">Overview</text:h>
    <text:p>Alpha &amp; Beta<text:tab/>Gamma<text:line-break/>Delta<text:s text:c="2"/>Epsilon</text:p>
    <text:h text:outline-level="2">Next</text:h>
    <text:p>Second section</text:p>
  </office:text></office:body>
</office:document-content>"#;

        let archive = build_zip(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.text",
                CompressionMethod::Stored,
            ),
            ("content.xml", content_xml, CompressionMethod::Deflated),
        ])?;

        let out = inspect_doc_bytes("docs/spec.odt", &archive, None, None, None, None)?;
        assert_eq!(out.detected_format, DocFormat::Odt);
        assert!(out.has_extractable_text);
        assert!(!out.truncated);
        assert_eq!(out.sections.len(), 2);

        let s1 = out.sections.first().ok_or("missing section 1")?;
        assert_eq!(s1.index, 1);
        assert_eq!(s1.title.as_deref(), Some("Overview"));
        assert_eq!(s1.text, "Alpha & Beta\tGamma\nDelta  Epsilon");

        let s2 = out.sections.get(1).ok_or("missing section 2")?;
        assert_eq!(s2.index, 2);
        assert_eq!(s2.title.as_deref(), Some("Next"));
        assert_eq!(s2.text, "Second section");
        Ok(())
    }

    #[test]
    fn extracts_valid_docx_with_heading_styles_and_ignores_deleted_text()
    -> Result<(), Box<dyn std::error::Error>> {
        let document_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
      <w:r><w:t>Architecture</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>Hello</w:t><w:tab/><w:t>World</w:t><w:br/><w:t>&lt;safe&gt;</w:t></w:r>
      <w:del><w:r><w:delText>DELETED</w:delText></w:r></w:del>
    </w:p>
    <w:p>
      <w:pPr><w:pStyle w:val="Heading2"/></w:pPr>
      <w:r><w:t>Details</w:t></w:r>
    </w:p>
    <w:p>
      <w:r><w:t>Bounded extraction</w:t></w:r>
    </w:p>
  </w:body>
</w:document>"#;

        let archive = build_zip(&[(
            "word/document.xml",
            document_xml,
            CompressionMethod::Deflated,
        )])?;

        let out = inspect_doc_bytes("docs/spec.docx", &archive, None, None, None, None)?;
        assert_eq!(out.detected_format, DocFormat::Docx);
        assert!(out.has_extractable_text);
        assert_eq!(out.sections.len(), 2);

        let s1 = out.sections.first().ok_or("missing section 1")?;
        assert_eq!(s1.title.as_deref(), Some("Architecture"));
        assert_eq!(s1.text, "Hello\tWorld\n<safe>");
        assert!(!s1.text.contains("DELETED"));

        let s2 = out.sections.get(1).ok_or("missing section 2")?;
        assert_eq!(s2.title.as_deref(), Some("Details"));
        assert_eq!(s2.text, "Bounded extraction");
        Ok(())
    }

    #[test]
    fn rejects_high_ratio_deflate_zip_bomb_with_exit_8() -> Result<(), Box<dyn std::error::Error>> {
        // 512 KiB of zeroes deflates to only a few hundred bytes, easily slipping past raw size cap.
        let bomb_payload = vec![0_u8; 512 * 1024];
        let valid_xml =
            br"<w:document><w:body><w:p><w:r><w:t>ok</w:t></w:r></w:p></w:body></w:document>";
        let archive = build_zip(&[
            ("word/document.xml", valid_xml, CompressionMethod::Deflated),
            (
                "word/media/bomb.bin",
                &bomb_payload,
                CompressionMethod::Deflated,
            ),
        ])?;

        assert!(archive.len() < 8_192, "expected high-ratio compressed zip");
        let err = inspect_doc_bytes("bomb.docx", &archive, None, None, None, Some(32_768));
        assert!(matches!(
            err,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err {
            assert_eq!(e.exit_code(), 8);
        }
        Ok(())
    }

    #[test]
    fn rejects_xxe_doctype_and_entity_in_odt_and_docx_with_exit_8()
    -> Result<(), Box<dyn std::error::Error>> {
        let xxe_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
  xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text><text:p>&xxe;</text:p></office:text></office:body>
</office:document-content>"#;

        let odt_archive = build_zip(&[("content.xml", xxe_xml, CompressionMethod::Deflated)])?;
        let err_odt = inspect_doc_bytes("evil.odt", &odt_archive, None, None, None, None);
        assert!(matches!(
            err_odt,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err_odt {
            assert_eq!(e.exit_code(), 8);
        }

        let docx_archive =
            build_zip(&[("word/document.xml", xxe_xml, CompressionMethod::Deflated)])?;
        let err_docx = inspect_doc_bytes("evil.docx", &docx_archive, None, None, None, None);
        assert!(matches!(
            err_docx,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err_docx {
            assert_eq!(e.exit_code(), 8);
        }

        // Also reject DTD hidden inside a sibling XML entry.
        let safe_doc = br#"<office:document-content xmlns:office="urn:a" xmlns:text="urn:b"><office:body><office:text><text:p>hi</text:p></office:text></office:body></office:document-content>"#;
        let sibling_xxe = br#"<!DOCTYPE evil [<!ENTITY x "boom">]><styles/>"#;
        let sibling_archive = build_zip(&[
            ("content.xml", safe_doc, CompressionMethod::Deflated),
            ("styles.xml", sibling_xxe, CompressionMethod::Deflated),
        ])?;
        let err_sibling = inspect_doc_bytes("evil2.odt", &sibling_archive, None, None, None, None);
        assert!(matches!(
            err_sibling,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err_sibling {
            assert_eq!(e.exit_code(), 8);
        }
        Ok(())
    }

    #[test]
    fn rejects_custom_entity_without_doctype_with_exit_8() -> Result<(), Box<dyn std::error::Error>>
    {
        let custom_ref_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>&secret;</w:t></w:r></w:p></w:body>
</w:document>"#;

        let archive = build_zip(&[(
            "word/document.xml",
            custom_ref_xml,
            CompressionMethod::Deflated,
        )])?;
        let err = inspect_doc_bytes("custom_ent.docx", &archive, None, None, None, None);
        assert!(matches!(
            err,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err {
            assert_eq!(e.exit_code(), 8);
        }
        Ok(())
    }

    #[test]
    fn rejects_archive_exceeding_max_zip_entries_with_exit_8()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for i in 0..=INSPECT_DOC_MAX_ZIP_ENTRIES {
                writer.start_file(format!("e{i}.txt"), options)?;
            }
            writer.finish()?;
        }
        let archive = cursor.into_inner();
        let err = inspect_doc_bytes("many.odt", &archive, None, None, None, None);
        assert!(matches!(
            err,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err {
            assert_eq!(e.exit_code(), 8);
        }
        Ok(())
    }
}
