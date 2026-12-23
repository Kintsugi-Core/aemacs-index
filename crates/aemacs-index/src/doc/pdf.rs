//! Bounded, encryption-rejecting plain-text extraction for `.pdf` documents via `lopdf`.

use std::collections::{BTreeMap, HashSet};
use std::io::Cursor;

use lopdf::content::Content;
use lopdf::{
    DecompressError, Dictionary, Document, Encoding, Error as LopdfError, LoadOptions, Object,
    ObjectId,
};

use super::{PDF_MAX_OBJECTS, PDF_MAX_RECURSION_DEPTH, RawSection};
use crate::error::AxError;

/// Extracts ordered per-page plain-text sections from an in-memory PDF document.
///
/// # Errors
///
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the PDF is malformed,
/// encrypted (or carries a trailer `/Encrypt` entry), exceeds [`PDF_MAX_OBJECTS`], exceeds
/// [`PDF_MAX_RECURSION_DEPTH`] (`64`) or contains a cycle in the `/Pages` tree, or exceeds
/// `max_decompressed_bytes` cumulatively across decompressed streams.
pub(super) fn extract_pdf(
    raw_bytes: &[u8],
    max_decompressed_bytes: u64,
) -> Result<Vec<RawSection>, AxError> {
    let cap_usize = usize::try_from(max_decompressed_bytes).unwrap_or(usize::MAX);
    let options = LoadOptions::with_max_decompressed_size(cap_usize);
    let doc = Document::load_from_with_options(Cursor::new(raw_bytes), options)
        .map_err(|err| malicious(format!("invalid or oversized PDF document: {err}")))?;

    if doc.is_encrypted() || doc.trailer.get(b"Encrypt").is_ok() {
        return Err(malicious("encrypted PDF documents are not supported"));
    }

    if doc.objects.len() > PDF_MAX_OBJECTS {
        return Err(malicious(format!(
            "PDF object count {} exceeds limit {PDF_MAX_OBJECTS}",
            doc.objects.len()
        )));
    }

    let pages = collect_pages_bounded(&doc)?;
    let mut remaining_budget = cap_usize;
    let mut charged_to_unicode: HashSet<ObjectId> = HashSet::new();
    let mut sections: Vec<RawSection> = Vec::with_capacity(pages.len());

    for (idx, page_id) in pages.into_iter().enumerate() {
        let page_num = u32::try_from(idx.saturating_add(1))
            .map_err(|_| malicious("PDF page count exceeds u32 capacity"))?;
        let text = extract_single_page_text(
            &doc,
            page_id,
            &mut remaining_budget,
            &mut charged_to_unicode,
        )?;
        sections.push(RawSection {
            index: page_num,
            title: Some(format!("Page {page_num}")),
            text,
        });
    }

    Ok(sections)
}

/// Traverses the PDF `/Pages` tree prior to any stream decompression, enforcing
/// [`PDF_MAX_RECURSION_DEPTH`] (`64`) and cycle detection via `visited`.
fn collect_pages_bounded(doc: &Document) -> Result<Vec<ObjectId>, AxError> {
    let catalog = doc
        .catalog()
        .map_err(|err| malicious(format!("missing or invalid PDF catalog: {err}")))?;
    let pages_root_id = catalog
        .get(b"Pages")
        .and_then(Object::as_reference)
        .map_err(|err| malicious(format!("missing or invalid PDF /Pages root: {err}")))?;

    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut pages: Vec<ObjectId> = Vec::new();
    walk_page_tree(doc, pages_root_id, 0, &mut visited, &mut pages)?;
    Ok(pages)
}

fn walk_page_tree(
    doc: &Document,
    node_id: ObjectId,
    depth: u32,
    visited: &mut HashSet<ObjectId>,
    pages: &mut Vec<ObjectId>,
) -> Result<(), AxError> {
    if depth > PDF_MAX_RECURSION_DEPTH {
        return Err(malicious(format!(
            "PDF page tree recursion depth exceeds limit {PDF_MAX_RECURSION_DEPTH}"
        )));
    }
    if !visited.insert(node_id) {
        return Err(malicious(format!(
            "cyclic reference detected in PDF page tree at object {node_id:?}"
        )));
    }

    let dict = doc
        .get_dictionary(node_id)
        .map_err(|err| malicious(format!("invalid PDF page tree node {node_id:?}: {err}")))?;

    let node_type = dict.get(b"Type").and_then(Object::as_name).ok();
    match node_type {
        Some(b"Page") => {
            pages.push(node_id);
        }
        Some(b"Pages") => {
            let kids = dict
                .get_deref(b"Kids", doc)
                .and_then(Object::as_array)
                .map_err(|err| {
                    malicious(format!(
                        "invalid /Kids array in PDF node {node_id:?}: {err}"
                    ))
                })?;
            let next_depth = depth
                .checked_add(1)
                .ok_or_else(|| malicious("PDF page tree depth overflow"))?;
            for kid in kids {
                let kid_id = kid.as_reference().map_err(|err| {
                    malicious(format!("non-reference entry in PDF /Kids array: {err}"))
                })?;
                walk_page_tree(doc, kid_id, next_depth, visited, pages)?;
            }
        }
        _ => {
            if let Ok(kids) = dict.get_deref(b"Kids", doc).and_then(Object::as_array) {
                let next_depth = depth
                    .checked_add(1)
                    .ok_or_else(|| malicious("PDF page tree depth overflow"))?;
                for kid in kids {
                    let kid_id = kid.as_reference().map_err(|err| {
                        malicious(format!("non-reference entry in PDF /Kids array: {err}"))
                    })?;
                    walk_page_tree(doc, kid_id, next_depth, visited, pages)?;
                }
            } else {
                return Err(malicious(format!(
                    "unexpected PDF page tree node type at object {node_id:?}"
                )));
            }
        }
    }

    Ok(())
}

/// Decompresses a single page's content streams and referenced `ToUnicode` streams against the
/// cumulative document byte budget, then extracts plain text.
fn extract_single_page_text(
    doc: &Document,
    page_id: ObjectId,
    remaining_budget: &mut usize,
    charged_to_unicode: &mut HashSet<ObjectId>,
) -> Result<String, AxError> {
    let fonts = doc.get_page_fonts(page_id).map_err(|err| {
        malicious(format!(
            "invalid PDF font resources on page {page_id:?}: {err}"
        ))
    })?;
    let encodings = load_bounded_font_encodings(doc, &fonts, remaining_budget, charged_to_unicode)?;

    let content_bytes = read_page_content_cumulative(doc, page_id, remaining_budget)?;
    if content_bytes.is_empty() {
        return Ok(String::new());
    }

    let content = Content::decode(&content_bytes).map_err(|err| {
        malicious(format!(
            "malformed PDF content stream on page {page_id:?}: {err}"
        ))
    })?;

    let mut current_encoding: Option<&Encoding<'_>> = None;
    let mut out = String::new();

    for operation in &content.operations {
        match operation.operator.as_ref() {
            "Tf" => {
                if let Some(font_name) = operation.operands.first().and_then(|op| op.as_name().ok())
                {
                    current_encoding = encodings.get(font_name);
                } else {
                    current_encoding = None;
                }
            }
            "Tj" | "TJ" => {
                if let Some(encoding) = current_encoding {
                    let _ = collect_pdf_text(&mut out, encoding, &operation.operands);
                }
            }
            "'" => {
                if let Some(encoding) = current_encoding {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    let _ = collect_pdf_text(&mut out, encoding, &operation.operands);
                }
            }
            "\"" => {
                if let Some(encoding) = current_encoding {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    if let Some(string_operand) = operation.operands.get(2) {
                        let _ = collect_pdf_text(
                            &mut out,
                            encoding,
                            core::slice::from_ref(string_operand),
                        );
                    }
                }
            }
            "T*" | "ET" if !out.is_empty() && !out.ends_with('\n') => {
                out.push('\n');
            }
            "Td" | "TD" => {
                let moved_vertically = operation.operands.get(1).is_some_and(|op| match op {
                    Object::Integer(v) => *v != 0,
                    Object::Real(v) => v.abs() > f64::EPSILON,
                    _ => false,
                });
                if moved_vertically && !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            _ => {}
        }
    }

    Ok(out.trim().to_owned())
}

/// Charges each unique `ToUnicode` stream against `remaining_budget` before loading encodings
/// with `get_font_encoding_with_limit`.
fn load_bounded_font_encodings<'a>(
    doc: &'a Document,
    fonts: &BTreeMap<Vec<u8>, &'a Dictionary>,
    remaining_budget: &mut usize,
    charged_to_unicode: &mut HashSet<ObjectId>,
) -> Result<BTreeMap<Vec<u8>, Encoding<'a>>, AxError> {
    let mut encodings: BTreeMap<Vec<u8>, Encoding<'a>> = BTreeMap::new();

    for (name, font_dict) in fonts {
        if let Ok(to_unicode_obj) = font_dict.get(b"ToUnicode") {
            match to_unicode_obj {
                Object::Reference(stream_id) => {
                    if charged_to_unicode.insert(*stream_id)
                        && let Ok(stream) = doc.get_object(*stream_id).and_then(Object::as_stream)
                    {
                        charge_stream_decompression(stream, remaining_budget)?;
                    }
                }
                Object::Stream(stream) => {
                    charge_stream_decompression(stream, remaining_budget)?;
                }
                _ => {}
            }
        }

        match font_dict.get_font_encoding_with_limit(doc, (*remaining_budget).max(1)) {
            Ok(encoding) => {
                encodings.insert(name.clone(), encoding);
            }
            Err(LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
                return Err(malicious(
                    "decompressed PDF font ToUnicode stream exceeds byte ceiling",
                ));
            }
            Err(_) => {
                // Non-limit font encoding errors leave the font unmapped rather than failing
                // valid documents with exotic fonts.
            }
        }
    }

    Ok(encodings)
}

fn read_page_content_cumulative(
    doc: &Document,
    page_id: ObjectId,
    remaining_budget: &mut usize,
) -> Result<Vec<u8>, AxError> {
    let mut combined = Vec::new();
    for stream_id in doc.get_page_contents(page_id) {
        let Ok(stream) = doc.get_object(stream_id).and_then(Object::as_stream) else {
            continue;
        };
        let decompressed = decompress_and_charge(stream, remaining_budget)?;
        combined.extend_from_slice(&decompressed);
        combined.push(b'\n');
    }
    Ok(combined)
}

fn charge_stream_decompression(
    stream: &lopdf::Stream,
    remaining_budget: &mut usize,
) -> Result<(), AxError> {
    let _ = decompress_and_charge(stream, remaining_budget)?;
    Ok(())
}

fn decompress_and_charge(
    stream: &lopdf::Stream,
    remaining_budget: &mut usize,
) -> Result<Vec<u8>, AxError> {
    let data = stream
        .decompressed_content_with_limit(*remaining_budget)
        .map_err(|err| match err {
            LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. }) => {
                malicious("cumulative decompressed PDF stream size exceeds byte ceiling")
            }
            other => malicious(format!("failed to decode PDF stream: {other}")),
        })?;
    *remaining_budget = remaining_budget
        .checked_sub(data.len())
        .ok_or_else(|| malicious("cumulative decompressed PDF stream size exceeds byte ceiling"))?;
    Ok(data)
}

fn collect_pdf_text(
    out: &mut String,
    encoding: &Encoding<'_>,
    operands: &[Object],
) -> Result<(), LopdfError> {
    for operand in operands {
        match operand {
            Object::String(bytes, _) => {
                encoding.write_to_string(bytes, out)?;
            }
            Object::Array(items) => {
                collect_pdf_text(out, encoding, items)?;
            }
            Object::Integer(i) if *i < -100 => {
                out.push(' ');
            }
            Object::Real(r) if *r < -100.0 => {
                out.push(' ');
            }
            _ => {}
        }
    }
    Ok(())
}

fn malicious(reason: impl Into<String>) -> AxError {
    AxError::ResourceLimitOrMaliciousArchive {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use lopdf::content::{Content, Operation};
    use lopdf::{Document, Object, Stream, dictionary};

    use super::*;
    use crate::doc::inspect_doc_bytes;
    use crate::tools::contracts::DocFormat;
    use crate::types::LineRange;

    fn build_pdf_with_pages(
        page_streams: &[Vec<u8>],
        compress_streams: bool,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut doc = Document::with_version("1.5");
        let pages_root_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! {
                "F1" => font_id,
            },
        });

        let mut page_ids = Vec::with_capacity(page_streams.len());
        for raw_content in page_streams {
            let mut stream = Stream::new(dictionary! {}, raw_content.clone());
            if compress_streams {
                stream.compress()?;
            }
            let content_id = doc.add_object(stream);
            let page_id = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_root_id,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
                "Resources" => resources_id,
                "Contents" => content_id,
            });
            page_ids.push(Object::Reference(page_id));
        }

        let pages_count = i64::try_from(page_ids.len())?;
        let pages = dictionary! {
            "Type" => "Pages",
            "Kids" => page_ids,
            "Count" => pages_count,
        };
        doc.objects.insert(pages_root_id, Object::Dictionary(pages));

        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_root_id,
        });
        doc.trailer.set("Root", catalog_id);

        let mut buf = Vec::new();
        doc.save_to(&mut buf)?;
        Ok(buf)
    }

    fn text_page_ops(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let content = Content {
            operations: vec![
                Operation::new("BT", vec![]),
                Operation::new("Tf", vec!["F1".into(), 12.into()]),
                Operation::new("Tj", vec![Object::string_literal(text)]),
                Operation::new("ET", vec![]),
            ],
        };
        Ok(content.encode()?)
    }

    #[test]
    fn extracts_valid_multipage_pdf_and_applies_range() -> Result<(), Box<dyn std::error::Error>> {
        let p1 = text_page_ops("Hello from page one")?;
        let p2 = text_page_ops("Second page content")?;
        let pdf_bytes = build_pdf_with_pages(&[p1, p2], true)?;

        let full = inspect_doc_bytes("docs/spec.pdf", &pdf_bytes, None, None, None, None)?;
        assert_eq!(full.detected_format, DocFormat::Pdf);
        assert!(full.has_extractable_text);
        assert!(!full.truncated);
        assert_eq!(full.sections.len(), 2);
        let s1 = full.sections.first().ok_or("missing page 1")?;
        assert_eq!(s1.index, 1);
        assert_eq!(s1.title.as_deref(), Some("Page 1"));
        assert_eq!(s1.text, "Hello from page one");

        let ranged = inspect_doc_bytes(
            "docs/spec.pdf",
            &pdf_bytes,
            None,
            Some(LineRange::new(2, 2)?),
            None,
            None,
        )?;
        assert_eq!(ranged.sections.len(), 1);
        let s2 = ranged.sections.first().ok_or("missing page 2")?;
        assert_eq!(s2.index, 2);
        assert_eq!(s2.text, "Second page content");
        Ok(())
    }

    #[test]
    fn empty_image_only_pdf_returns_ok_with_has_extractable_text_false()
    -> Result<(), Box<dyn std::error::Error>> {
        // Simulates a scanned page drawing only an image XObject with zero text operators.
        let image_only_stream = b"q 612 0 0 792 0 0 cm /Im0 Do Q\n".to_vec();
        let pdf_bytes = build_pdf_with_pages(&[image_only_stream], false)?;

        let out = inspect_doc_bytes("scan.pdf", &pdf_bytes, None, None, None, None)?;
        assert_eq!(out.detected_format, DocFormat::Pdf);
        assert!(!out.has_extractable_text);
        assert_eq!(out.sections.len(), 1);
        let page = out.sections.first().ok_or("missing page 1")?;
        assert_eq!(page.text, "");
        assert_eq!(out.total_tokens, 0);
        Ok(())
    }

    #[test]
    fn rejects_encrypted_pdf_with_exit_8() -> Result<(), Box<dyn std::error::Error>> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => Vec::<Object>::new(),
                "Count" => 0,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        let encrypt_id = doc.add_object(dictionary! {
            "Filter" => "Standard",
            "V" => 2,
            "R" => 3,
            "Length" => 128,
            "P" => -4,
            "O" => Object::string_literal("0123456789abcdef0123456789abcdef"),
            "U" => Object::string_literal("fedcba9876543210fedcba9876543210"),
        });
        doc.trailer.set("Root", catalog_id);
        doc.trailer.set("Encrypt", encrypt_id);

        let mut buf = Vec::new();
        doc.save_to(&mut buf)?;

        let err = inspect_doc_bytes("secret.pdf", &buf, None, None, None, None);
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
    fn rejects_flate_stream_bomb_cumulatively_with_exit_8() -> Result<(), Box<dyn std::error::Error>>
    {
        // Two compressed pages each expanding to ~64 KiB of spaces exceeds a 96 KiB cap
        // cumulatively even though neither single page exceeds the cap on its own.
        let large_page = vec![b' '; 64 * 1024];
        let pdf_bytes = build_pdf_with_pages(&[large_page.clone(), large_page], true)?;

        assert!(pdf_bytes.len() < 16_384, "expected compact compressed PDF");
        let err = inspect_doc_bytes("bomb.pdf", &pdf_bytes, None, None, None, Some(96 * 1024));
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
    fn rejects_deeply_nested_page_tree_with_exit_8() -> Result<(), Box<dyn std::error::Error>> {
        let mut doc = Document::with_version("1.5");
        let leaf_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });

        let mut child_id = leaf_id;
        for _ in 0..=PDF_MAX_RECURSION_DEPTH {
            let parent_id = doc.add_object(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![Object::Reference(child_id)],
                "Count" => 1,
            });
            child_id = parent_id;
        }

        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => child_id,
        });
        doc.trailer.set("Root", catalog_id);

        let mut buf = Vec::new();
        doc.save_to(&mut buf)?;

        let err = inspect_doc_bytes("deep.pdf", &buf, None, None, None, None);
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
    fn rejects_cyclic_page_tree_and_malformed_pdf_with_exit_8()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut doc = Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => vec![Object::Reference(pages_id)],
                "Count" => 1,
            }),
        );
        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        doc.trailer.set("Root", catalog_id);

        let mut buf = Vec::new();
        doc.save_to(&mut buf)?;

        let err_cycle = inspect_doc_bytes("cycle.pdf", &buf, None, None, None, None);
        assert!(matches!(
            err_cycle,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err_cycle {
            assert_eq!(e.exit_code(), 8);
        }

        let err_bad = inspect_doc_bytes(
            "corrupt.pdf",
            b"%PDF-1.7\nnot valid",
            None,
            None,
            None,
            None,
        );
        assert!(matches!(
            err_bad,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err_bad {
            assert_eq!(e.exit_code(), 8);
        }
        Ok(())
    }
}
