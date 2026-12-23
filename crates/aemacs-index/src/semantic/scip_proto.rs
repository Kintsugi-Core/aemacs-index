//! Checked-in, `protoc`-free `prost::Message` wire definitions for Sourcegraph
//! `scip.proto` and mandatory pre-decode protobuf wire-bounds validation.
//!
//! Callers MUST run [`validate_scip_wire_bounds`] (or use [`decode_scip_index`])
//! before invoking [`prost::Message::decode`] on any untrusted `.scip` byte stream.

#![allow(
    clippy::cast_possible_truncation,
    clippy::as_conversions,
    clippy::must_use_candidate
)]

use prost::Message as _;

use crate::error::AxError;
use crate::types::LineRange;

/// Maximum permitted raw `.scip` index size (`512 MiB`).
pub const SCIP_MAX_TOTAL_INDEX_BYTES: u64 = 536_870_912;

/// Maximum permitted top-level tag `2` (`Document`) length-delimited frame size (`64 MiB`).
pub const SCIP_MAX_DOCUMENT_MESSAGE_BYTES: u64 = 67_108_864;

/// Maximum permitted nesting depth across length-delimited protobuf fields.
pub const SCIP_MAX_PROTOBUF_RECURSION_DEPTH: usize = 64;

/// Sourcegraph SCIP `SymbolRole.Definition` bitflag (`0x1`).
pub const SCIP_SYMBOL_ROLE_DEFINITION: i32 = 0x1;

/// Top-level protobuf field numbers for `scip.Index`.
const SCIP_INDEX_TAG_METADATA: u64 = 1;
const SCIP_INDEX_TAG_DOCUMENTS: u64 = 2;
const SCIP_INDEX_TAG_EXTERNAL_SYMBOLS: u64 = 3;

/// Maximum valid protobuf field number per the wire format specification (`2^29 - 1`).
const PROTOBUF_MAX_FIELD_NUMBER: u64 = 536_870_911;

/// Maximum number of bytes allowed in a single protobuf base-128 varint.
const PROTOBUF_MAX_VARINT_BYTES: u32 = 10;

/// Protobuf wire types.
const WIRE_TYPE_VARINT: u64 = 0;
const WIRE_TYPE_I64: u64 = 1;
const WIRE_TYPE_LEN: u64 = 2;
const WIRE_TYPE_I32: u64 = 5;

/// Root message of a Sourcegraph `.scip` index file (`scip.Index`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScipIndex {
    /// Index-level metadata (`tag = 1`).
    #[prost(message, optional, tag = "1")]
    pub metadata: Option<ScipMetadata>,
    /// Indexed source documents (`tag = 2`).
    #[prost(message, repeated, tag = "2")]
    pub documents: Vec<ScipDocument>,
    /// Symbol information for symbols defined outside the indexed documents (`tag = 3`).
    #[prost(message, repeated, tag = "3")]
    pub external_symbols: Vec<ScipSymbolInformation>,
}

/// Metadata header attached to a [`ScipIndex`] (`scip.Metadata`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScipMetadata {
    /// SCIP protocol version (`tag = 1`).
    #[prost(int32, tag = "1")]
    pub version: i32,
    /// Producer tool information (`tag = 2`).
    #[prost(message, optional, tag = "2")]
    pub tool_info: Option<ScipToolInfo>,
    /// Project root URI (`tag = 3`).
    #[prost(string, tag = "3")]
    pub project_root: String,
    /// Text document encoding enum value (`tag = 4`).
    #[prost(int32, tag = "4")]
    pub text_document_encoding: i32,
}

/// Metadata describing the SCIP producer tool (`scip.ToolInfo`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScipToolInfo {
    /// Producer name (`tag = 1`).
    #[prost(string, tag = "1")]
    pub name: String,
    /// Producer version string (`tag = 2`).
    #[prost(string, tag = "2")]
    pub version: String,
    /// Command-line arguments passed to the producer (`tag = 3`).
    #[prost(string, repeated, tag = "3")]
    pub arguments: Vec<String>,
}

/// Single indexed document inside a [`ScipIndex`] (`scip.Document`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScipDocument {
    /// Source language identifier (`tag = 4`).
    #[prost(string, tag = "4")]
    pub language: String,
    /// Workspace-relative POSIX document path (`tag = 1`).
    #[prost(string, tag = "1")]
    pub relative_path: String,
    /// Symbol occurrences within the document (`tag = 2`).
    #[prost(message, repeated, tag = "2")]
    pub occurrences: Vec<ScipOccurrence>,
    /// Symbol information records defined in the document (`tag = 3`).
    #[prost(message, repeated, tag = "3")]
    pub symbols: Vec<ScipSymbolInformation>,
}

/// Single symbol occurrence within a [`ScipDocument`] (`scip.Occurrence`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScipOccurrence {
    /// 0-based SCIP range: `[line, start_char, end_char]` or
    /// `[start_line, start_char, end_line, end_char]` (`tag = 1`).
    #[prost(int32, repeated, tag = "1")]
    pub range: Vec<i32>,
    /// Canonical SCIP symbol identifier (`tag = 2`).
    #[prost(string, tag = "2")]
    pub symbol: String,
    /// Bitset of SCIP `SymbolRole` flags; bit `0x1` marks definitions (`tag = 3`).
    #[prost(int32, tag = "3")]
    pub symbol_roles: i32,
    /// Optional 0-based enclosing range for definitions (`tag = 7`).
    #[prost(int32, repeated, tag = "7")]
    pub enclosing_range: Vec<i32>,
}

/// Detailed information for a single SCIP symbol (`scip.SymbolInformation`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScipSymbolInformation {
    /// Canonical SCIP symbol identifier (`tag = 1`).
    #[prost(string, tag = "1")]
    pub symbol: String,
    /// Markdown documentation paragraphs (`tag = 3`).
    #[prost(string, repeated, tag = "3")]
    pub documentation: Vec<String>,
    /// Relationships to other SCIP symbols (`tag = 4`).
    #[prost(message, repeated, tag = "4")]
    pub relationships: Vec<ScipRelationship>,
    /// SCIP `SymbolInformation.Kind` discriminant (`tag = 5`).
    #[prost(int32, tag = "5")]
    pub kind: i32,
    /// Human-readable short display name (`tag = 6`).
    #[prost(string, tag = "6")]
    pub display_name: String,
    /// Optional synthetic document describing the symbol signature (`tag = 7`).
    #[prost(message, optional, tag = "7")]
    pub signature_documentation: Option<ScipDocument>,
    /// Optional enclosing SCIP symbol identifier (`tag = 8`).
    #[prost(string, tag = "8")]
    pub enclosing_symbol: String,
}

/// Directed relationship between two SCIP symbols (`scip.Relationship`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScipRelationship {
    /// Target SCIP symbol identifier (`tag = 1`).
    #[prost(string, tag = "1")]
    pub symbol: String,
    /// Whether this represents a reference relationship (`tag = 2`).
    #[prost(bool, tag = "2")]
    pub is_reference: bool,
    /// Whether this represents an implementation relationship (`tag = 3`).
    #[prost(bool, tag = "3")]
    pub is_implementation: bool,
    /// Whether this represents a type-definition relationship (`tag = 4`).
    #[prost(bool, tag = "4")]
    pub is_type_definition: bool,
    /// Whether this represents a definition relationship (`tag = 5`).
    #[prost(bool, tag = "5")]
    pub is_definition: bool,
}

/// Returns `true` when `symbol_roles` has the SCIP definition bit (`0x1`) set.
pub const fn is_scip_definition(symbol_roles: i32) -> bool {
    (symbol_roles & SCIP_SYMBOL_ROLE_DEFINITION) != 0
}

/// Converts a 0-based SCIP range slice (`[line, start_char, end_char]` or
/// `[start_line, start_char, end_line, end_char]`) into a validated 1-based inclusive
/// [`LineRange`].
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if `range` does not have
/// length `3` or `4`, contains negative coordinates, overflows `u32`, or ends before
/// it starts.
pub fn scip_range_to_line_range(range: &[i32]) -> Result<LineRange, AxError> {
    let (start_zero, end_zero) = match range {
        [line, _start_char, _end_char] => (*line, *line),
        [start_line, _start_char, end_line, _end_char] => (*start_line, *end_line),
        _ => {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "invalid SCIP range length {}: expected 3 or 4 elements",
                    range.len()
                ),
            });
        }
    };

    let start_plus_one =
        start_zero
            .checked_add(1)
            .ok_or_else(|| AxError::SchemaOrUsageValidation {
                message: format!("SCIP start line overflowed i32: {start_zero}"),
            })?;
    let end_plus_one = end_zero
        .checked_add(1)
        .ok_or_else(|| AxError::SchemaOrUsageValidation {
            message: format!("SCIP end line overflowed i32: {end_zero}"),
        })?;

    let start_line =
        u32::try_from(start_plus_one).map_err(|_| AxError::SchemaOrUsageValidation {
            message: format!("SCIP start line must be non-negative: {start_zero}"),
        })?;
    let end_line = u32::try_from(end_plus_one).map_err(|_| AxError::SchemaOrUsageValidation {
        message: format!("SCIP end line must be non-negative: {end_zero}"),
    })?;

    LineRange::new(start_line, end_line)
}

/// Validates protobuf wire framing, size limits, and nesting depth on raw `.scip` bytes.
///
/// Uses the default security limits ([`SCIP_MAX_TOTAL_INDEX_BYTES`],
/// [`SCIP_MAX_DOCUMENT_MESSAGE_BYTES`], and [`SCIP_MAX_PROTOBUF_RECURSION_DEPTH`]).
/// Runs iteratively with an explicit bounded stack so deeply nested adversarial
/// inputs cannot overflow the call stack.
///
/// # Errors
///
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) on any size breach,
/// truncated or overflowing varint, invalid field number or wire type, truncated frame,
/// schema wire-type mismatch, invalid UTF-8 string field, or recursion depth `> 64`.
pub fn validate_scip_wire_bounds(bytes: &[u8]) -> Result<(), AxError> {
    validate_scip_wire_bounds_with_limits(
        bytes,
        SCIP_MAX_TOTAL_INDEX_BYTES,
        SCIP_MAX_DOCUMENT_MESSAGE_BYTES,
        SCIP_MAX_PROTOBUF_RECURSION_DEPTH,
    )
}

/// Validates protobuf wire framing and security limits on raw `.scip` bytes using
/// caller-supplied bounds.
///
/// # Errors
///
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if any limit or
/// protobuf wire invariant is violated.
pub fn validate_scip_wire_bounds_with_limits(
    bytes: &[u8],
    max_total_bytes: u64,
    max_document_bytes: u64,
    max_depth: usize,
) -> Result<(), AxError> {
    let total_len =
        u64::try_from(bytes.len()).map_err(|_| wire_err("SCIP index length exceeds u64"))?;
    if total_len > max_total_bytes {
        return Err(wire_err(format!(
            "SCIP index size {total_len} bytes exceeds limit {max_total_bytes} bytes"
        )));
    }

    let mut stack = vec![ScanFrame {
        kind: MessageKind::Index,
        start: 0,
        end: bytes.len(),
        depth: 0,
    }];

    while let Some(frame) = stack.pop() {
        scan_frame(bytes, frame, max_document_bytes, max_depth, &mut stack)?;
    }

    Ok(())
}

/// Validates `bytes` with [`validate_scip_wire_bounds`] and then decodes a [`ScipIndex`].
///
/// # Errors
///
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if pre-decode wire
/// validation fails or if `prost` reports a decode error.
pub fn decode_scip_index(bytes: &[u8]) -> Result<ScipIndex, AxError> {
    validate_scip_wire_bounds(bytes)?;
    ScipIndex::decode(bytes).map_err(|err| wire_err(format!("SCIP protobuf decode failed: {err}")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageKind {
    Index,
    Metadata,
    ToolInfo,
    Document,
    Occurrence,
    SymbolInformation,
    Relationship,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
struct ScanFrame {
    kind: MessageKind,
    start: usize,
    end: usize,
    depth: usize,
}

#[derive(Debug, Clone, Copy)]
enum LenFieldAction {
    Message(MessageKind),
    Utf8String,
    PackedVarints,
}

const fn classify_len_field(parent: MessageKind, field_number: u64) -> LenFieldAction {
    match (parent, field_number) {
        (MessageKind::Index, SCIP_INDEX_TAG_METADATA) => {
            LenFieldAction::Message(MessageKind::Metadata)
        }
        (MessageKind::Index, SCIP_INDEX_TAG_DOCUMENTS) | (MessageKind::SymbolInformation, 7) => {
            LenFieldAction::Message(MessageKind::Document)
        }
        (MessageKind::Index, SCIP_INDEX_TAG_EXTERNAL_SYMBOLS) | (MessageKind::Document, 3) => {
            LenFieldAction::Message(MessageKind::SymbolInformation)
        }
        (MessageKind::Metadata, 2) => LenFieldAction::Message(MessageKind::ToolInfo),
        (MessageKind::Metadata, 3)
        | (MessageKind::ToolInfo, 1..=3)
        | (MessageKind::Document, 1 | 4 | 5)
        | (MessageKind::Occurrence, 2 | 4)
        | (MessageKind::SymbolInformation, 1 | 3 | 6 | 8)
        | (MessageKind::Relationship, 1) => LenFieldAction::Utf8String,
        (MessageKind::Document, 2) => LenFieldAction::Message(MessageKind::Occurrence),
        (MessageKind::Occurrence, 1 | 7) => LenFieldAction::PackedVarints,
        (MessageKind::SymbolInformation, 4) => LenFieldAction::Message(MessageKind::Relationship),
        _ => LenFieldAction::Message(MessageKind::Unknown),
    }
}

fn check_known_wire_type(
    parent: MessageKind,
    field_number: u64,
    wire_type: u64,
) -> Result<(), AxError> {
    let valid = match (parent, field_number) {
        (MessageKind::Index | MessageKind::ToolInfo, 1..=3)
        | (MessageKind::Metadata, 2 | 3)
        | (MessageKind::Document, 1..=5)
        | (MessageKind::Occurrence, 2 | 4)
        | (MessageKind::SymbolInformation, 1 | 3 | 4 | 6 | 7 | 8)
        | (MessageKind::Relationship, 1) => wire_type == WIRE_TYPE_LEN,
        (MessageKind::Metadata, 1 | 4)
        | (MessageKind::Document, 6)
        | (MessageKind::Occurrence, 3 | 5)
        | (MessageKind::SymbolInformation, 5)
        | (MessageKind::Relationship, 2..=5) => wire_type == WIRE_TYPE_VARINT,
        (MessageKind::Occurrence, 1 | 7) => {
            wire_type == WIRE_TYPE_VARINT || wire_type == WIRE_TYPE_LEN
        }
        _ => true,
    };

    if valid {
        Ok(())
    } else {
        Err(wire_err(format!(
            "SCIP wire-type mismatch for {parent:?} field {field_number}: got wire type {wire_type}"
        )))
    }
}

fn scan_frame(
    bytes: &[u8],
    frame: ScanFrame,
    max_document_bytes: u64,
    max_depth: usize,
    stack: &mut Vec<ScanFrame>,
) -> Result<(), AxError> {
    let slice = bytes
        .get(frame.start..frame.end)
        .ok_or_else(|| wire_err("SCIP frame bounds outside input slice"))?;
    let mut pos: usize = 0;

    while pos < slice.len() {
        let tag = read_varint(slice, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;

        if field_number == 0 || field_number > PROTOBUF_MAX_FIELD_NUMBER {
            return Err(wire_err(format!(
                "invalid protobuf field number {field_number}"
            )));
        }

        check_known_wire_type(frame.kind, field_number, wire_type)?;

        match wire_type {
            WIRE_TYPE_VARINT => {
                let _val = read_varint(slice, &mut pos)?;
            }
            WIRE_TYPE_I64 => {
                advance_exact(slice.len(), &mut pos, 8, "truncated 64-bit protobuf field")?;
            }
            WIRE_TYPE_I32 => {
                advance_exact(slice.len(), &mut pos, 4, "truncated 32-bit protobuf field")?;
            }
            WIRE_TYPE_LEN => {
                let len_u64 = read_varint(slice, &mut pos)?;
                if frame.kind == MessageKind::Index
                    && field_number == SCIP_INDEX_TAG_DOCUMENTS
                    && len_u64 > max_document_bytes
                {
                    return Err(wire_err(format!(
                        "SCIP Document frame size {len_u64} bytes exceeds limit {max_document_bytes} bytes"
                    )));
                }
                let len = usize::try_from(len_u64)
                    .map_err(|_| wire_err("protobuf length-delimited field exceeds usize"))?;
                let payload_start = pos;
                advance_exact(
                    slice.len(),
                    &mut pos,
                    len,
                    "truncated length-delimited protobuf field",
                )?;
                let abs_start = frame
                    .start
                    .checked_add(payload_start)
                    .ok_or_else(|| wire_err("protobuf frame start overflow"))?;
                let abs_end = frame
                    .start
                    .checked_add(pos)
                    .ok_or_else(|| wire_err("protobuf frame end overflow"))?;

                match classify_len_field(frame.kind, field_number) {
                    LenFieldAction::Utf8String => {
                        let text_bytes = bytes
                            .get(abs_start..abs_end)
                            .ok_or_else(|| wire_err("SCIP string slice out of bounds"))?;
                        core::str::from_utf8(text_bytes).map_err(|_| {
                            wire_err(format!(
                                "invalid UTF-8 in SCIP {kind:?} field {field_number}",
                                kind = frame.kind
                            ))
                        })?;
                    }
                    LenFieldAction::PackedVarints => {
                        let packed = bytes
                            .get(abs_start..abs_end)
                            .ok_or_else(|| wire_err("SCIP packed field slice out of bounds"))?;
                        scan_packed_varints(packed)?;
                    }
                    LenFieldAction::Message(child_kind) => {
                        let next_depth = frame
                            .depth
                            .checked_add(1)
                            .ok_or_else(|| wire_err("protobuf recursion depth overflow"))?;
                        if next_depth > max_depth {
                            return Err(wire_err(format!(
                                "protobuf nesting depth {next_depth} exceeds limit {max_depth}"
                            )));
                        }
                        if abs_start < abs_end {
                            stack.push(ScanFrame {
                                kind: child_kind,
                                start: abs_start,
                                end: abs_end,
                                depth: next_depth,
                            });
                        }
                    }
                }
            }
            other => {
                return Err(wire_err(format!(
                    "unsupported or corrupt protobuf wire type {other}"
                )));
            }
        }
    }

    Ok(())
}

fn scan_packed_varints(slice: &[u8]) -> Result<(), AxError> {
    let mut pos: usize = 0;
    while pos < slice.len() {
        let _val = read_varint(slice, &mut pos)?;
    }
    Ok(())
}

fn advance_exact(
    total_len: usize,
    pos: &mut usize,
    count: usize,
    err_msg: &'static str,
) -> Result<(), AxError> {
    let next = pos.checked_add(count).ok_or_else(|| wire_err(err_msg))?;
    if next > total_len {
        return Err(wire_err(err_msg));
    }
    *pos = next;
    Ok(())
}

fn read_varint(slice: &[u8], pos: &mut usize) -> Result<u64, AxError> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;

    for byte_idx in 0..PROTOBUF_MAX_VARINT_BYTES {
        let Some(&byte) = slice.get(*pos) else {
            return Err(wire_err("truncated protobuf varint"));
        };
        *pos = pos
            .checked_add(1)
            .ok_or_else(|| wire_err("protobuf offset overflow"))?;
        if byte_idx == PROTOBUF_MAX_VARINT_BYTES - 1 && byte > 1 {
            return Err(wire_err("protobuf varint overflows u64"));
        }
        value |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift = shift.saturating_add(7);
    }

    Err(wire_err("protobuf varint exceeded 10 bytes"))
}

fn wire_err(reason: impl Into<String>) -> AxError {
    AxError::ResourceLimitOrMaliciousArchive {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::{
        SCIP_MAX_DOCUMENT_MESSAGE_BYTES, SCIP_MAX_PROTOBUF_RECURSION_DEPTH,
        SCIP_MAX_TOTAL_INDEX_BYTES, SCIP_SYMBOL_ROLE_DEFINITION, ScipDocument, ScipIndex,
        ScipMetadata, ScipOccurrence, ScipRelationship, ScipSymbolInformation, ScipToolInfo,
        decode_scip_index, is_scip_definition, scip_range_to_line_range, validate_scip_wire_bounds,
        validate_scip_wire_bounds_with_limits,
    };
    use crate::error::AxError;

    fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = u8::try_from(value & 0x7F).unwrap_or(0);
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn wrap_len_field(field_number: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint((field_number << 3) | 2, &mut out);
        encode_varint(u64::try_from(payload.len()).unwrap_or(0), &mut out);
        out.extend_from_slice(payload);
        out
    }

    fn build_nested_signature_doc(depth: usize) -> Vec<u8> {
        let mut doc = Vec::new();
        for _ in 0..depth {
            let sym = wrap_len_field(7, &doc);
            doc = wrap_len_field(3, &sym);
        }
        wrap_len_field(2, &doc)
    }

    #[test]
    fn constants_match_contract() {
        assert_eq!(SCIP_MAX_TOTAL_INDEX_BYTES, 536_870_912);
        assert_eq!(SCIP_MAX_DOCUMENT_MESSAGE_BYTES, 67_108_864);
        assert_eq!(SCIP_MAX_PROTOBUF_RECURSION_DEPTH, 64);
        assert!(is_scip_definition(SCIP_SYMBOL_ROLE_DEFINITION));
        assert!(is_scip_definition(0x5));
        assert!(!is_scip_definition(0x0));
        assert!(!is_scip_definition(0x8));
    }

    #[test]
    fn roundtrips_valid_scip_index() -> Result<(), Box<dyn std::error::Error>> {
        let index = ScipIndex {
            metadata: Some(ScipMetadata {
                version: 0,
                tool_info: Some(ScipToolInfo {
                    name: "rust-analyzer".to_owned(),
                    version: "2026.1".to_owned(),
                    arguments: vec!["scip".to_owned()],
                }),
                project_root: "file:///repo".to_owned(),
                text_document_encoding: 1,
            }),
            documents: vec![ScipDocument {
                language: "rust".to_owned(),
                relative_path: "src/lib.rs".to_owned(),
                occurrences: vec![ScipOccurrence {
                    range: vec![4, 7, 10],
                    symbol: "rust-analyzer cargo demo 0.1.0 run().".to_owned(),
                    symbol_roles: SCIP_SYMBOL_ROLE_DEFINITION,
                    enclosing_range: vec![4, 0, 12, 1],
                }],
                symbols: vec![ScipSymbolInformation {
                    symbol: "rust-analyzer cargo demo 0.1.0 run().".to_owned(),
                    documentation: vec!["```rust\npub fn run()\n```".to_owned()],
                    relationships: vec![ScipRelationship {
                        symbol: "rust-analyzer cargo demo 0.1.0 Runner#".to_owned(),
                        is_reference: false,
                        is_implementation: true,
                        is_type_definition: false,
                        is_definition: false,
                    }],
                    kind: 17,
                    display_name: "run".to_owned(),
                    signature_documentation: None,
                    enclosing_symbol: String::new(),
                }],
            }],
            external_symbols: Vec::new(),
        };

        let bytes = index.encode_to_vec();
        validate_scip_wire_bounds(&bytes)?;
        let decoded = decode_scip_index(&bytes)?;
        assert_eq!(decoded, index);

        let r3 = scip_range_to_line_range(&[4, 7, 10])?;
        assert_eq!((r3.start_line, r3.end_line), (5, 5));
        let r4 = scip_range_to_line_range(&[4, 0, 12, 1])?;
        assert_eq!((r4.start_line, r4.end_line), (5, 13));
        Ok(())
    }

    #[test]
    fn rejects_deeply_nested_scip_and_unknown_fields_with_exit_8() {
        // 32 iterations => Doc (1) + 32 * (Sym + Doc) = 65 levels (> 64).
        let over_nested = build_nested_signature_doc(32);
        let err = decode_scip_index(&over_nested);
        assert!(matches!(
            err,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err {
            assert_eq!(e.exit_code(), 8);
        }

        // Exact boundary: 31 iterations => 1 + 62 = 63 levels (<= 64).
        let ok_nested = build_nested_signature_doc(31);
        assert!(validate_scip_wire_bounds(&ok_nested).is_ok());

        // Unknown field 99 nested 65 times.
        let mut unknown_bomb = Vec::new();
        for _ in 0..65 {
            unknown_bomb = wrap_len_field(99, &unknown_bomb);
        }
        let err_unknown = validate_scip_wire_bounds(&unknown_bomb);
        assert!(matches!(
            err_unknown,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = err_unknown {
            assert_eq!(e.exit_code(), 8);
        }
    }

    #[test]
    fn rejects_truncated_varint_bad_wire_type_and_oversized_frames() {
        let cases: &[(&str, &[u8])] = &[
            ("truncated varint tag", &[0x80]),
            ("zero field number", &[0x00]),
            ("deprecated start-group wire type", &[0x0B]),
            ("invalid wire type 6", &[0x0E]),
            ("truncated i64", &[0x09, 0x01, 0x02]),
            ("truncated i32", &[0x0D, 0x01]),
            ("truncated len payload", &[0x12, 0x0A, 0x01, 0x02]),
            (
                "varint u64 overflow",
                &[
                    0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02,
                ],
            ),
            ("wire-type mismatch on index.documents", &[0x10, 0x01]),
            (
                "invalid utf8 in document.relative_path",
                &[0x12, 0x04, 0x0A, 0x02, 0xFF, 0xFE],
            ),
        ];

        for (label, bytes) in cases {
            let result = validate_scip_wire_bounds(bytes);
            assert!(
                matches!(result, Err(AxError::ResourceLimitOrMaliciousArchive { .. })),
                "expected exit 8 for {label}, got {result:?}"
            );
            if let Err(e) = result {
                assert_eq!(e.exit_code(), 8, "wrong exit code for {label}");
            }
        }

        // Oversized document frame rejected via custom limit check.
        let doc_frame = wrap_len_field(2, &wrap_len_field(1, b"src/big.rs"));
        let doc_err = validate_scip_wire_bounds_with_limits(&doc_frame, 1024, 4, 64);
        assert!(matches!(
            doc_err,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = doc_err {
            assert_eq!(e.exit_code(), 8);
        }

        // Oversized total index rejected via custom limit check.
        let total_err = validate_scip_wire_bounds_with_limits(&doc_frame, 4, 1024, 64);
        assert!(matches!(
            total_err,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = total_err {
            assert_eq!(e.exit_code(), 8);
        }
    }
}
