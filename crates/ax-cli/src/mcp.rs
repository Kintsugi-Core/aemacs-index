//! `FD 1`-pure Model Context Protocol (`MCP`) `stdio` JSON-RPC 2.0 server.
//!
//! Supports both newline-delimited JSON-RPC 2.0 frames and `Content-Length: <N>\r\n\r\n`
//! frames with a `64 KiB` read buffer and a hard `32 MiB` frame cap, handling
//! `MCP 2026-07-28` (`server/discover`) and stateful `initialize` across
//! `["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]`.

use std::io::{self, BufRead, BufReader, Write};

use aemacs_index::{AxError, AxToolRegistry, ToolCallResult, WorkspaceContext, engine_version};
use serde::Serialize;
use serde_json::{Value, json};

/// `64 KiB` heap-backed read buffer size for `stdin` framing.
pub(crate) const STDIN_BUFFER_BYTES: usize = 65_536;

/// Hard maximum accepted JSON-RPC frame size (`32 MiB`).
pub(crate) const MAX_JSONRPC_FRAME_BYTES: usize = 33_554_432;

/// Canonical MCP protocol versions supported by `ax serve --mcp` (newest first).
pub(crate) const SUPPORTED_PROTOCOL_VERSIONS: [&str; 5] = [
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

const META_PROTOCOL_VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";

const JSONRPC_PARSE_ERROR: i32 = -32700;
const JSONRPC_INVALID_REQUEST: i32 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
const JSONRPC_INVALID_PARAMS: i32 = -32602;
const JSONRPC_INTERNAL_ERROR: i32 = -32603;

/// Detected transport wire framing style so responses mirror the client's framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireFraming {
    NewlineDelimited,
    ContentLength,
}

#[derive(Debug)]
enum FrameReadOutcome {
    Eof,
    Frame {
        payload: Vec<u8>,
        framing: WireFraming,
    },
    FrameTooLarge {
        framing: WireFraming,
    },
    MalformedHeader {
        message: String,
    },
}

#[derive(Debug, Default)]
struct SessionState {
    negotiated_version: Option<&'static str>,
    initialized: bool,
}

/// Structured wire-serializable error payload for domain [`AxError`] values.
#[derive(Debug, Serialize)]
struct SerializedAxError<'a> {
    code: &'static str,
    exit_code: u8,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    transaction_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_step_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cause: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    language: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guidance: Option<&'a str>,
}

/// Serializes an [`AxError`] into a compact deterministic `JSON` string for `MCP` `isError`
/// tool responses and `CLI` `--json` `stderr` diagnostics.
#[must_use]
pub(crate) fn serialize_ax_error_json(err: &AxError) -> String {
    let mut payload = SerializedAxError {
        code: err.code().as_str(),
        exit_code: err.exit_code(),
        message: err.to_string(),
        transaction_id: None,
        failed_step_id: None,
        cause: None,
        path: None,
        reason: None,
        target: None,
        language: None,
        guidance: None,
    };

    match err {
        AxError::InternalIoOrIndexError { .. }
        | AxError::SchemaOrUsageValidation { .. }
        | AxError::PreconditionOrGuardFailed { .. } => {}
        AxError::ConfinementViolation { path, reason } => {
            payload.path = Some(path.as_str());
            payload.reason = Some(reason.as_str());
        }
        AxError::ProtectedWorkspaceMetadata { path } => {
            payload.path = Some(path.as_str());
        }
        AxError::BatchTransactionRolledBack {
            transaction_id,
            failed_step_id,
            cause,
        } => {
            payload.transaction_id = Some(transaction_id.as_str());
            payload.failed_step_id = Some(failed_step_id.as_str());
            payload.cause = Some(cause.as_str());
        }
        AxError::TargetNotFound { target } => {
            payload.target = Some(target.as_str());
        }
        AxError::SemanticBackendUnavailable { language, guidance } => {
            payload.language = Some(language.as_str());
            payload.guidance = Some(guidance.as_str());
        }
        AxError::ResourceLimitOrMaliciousArchive { reason } => {
            payload.reason = Some(reason.as_str());
        }
    }

    serde_json::to_string(&payload).unwrap_or_else(|_| {
        format!(
            "{{\"code\":\"{}\",\"exit_code\":{}}}",
            err.code().as_str(),
            err.exit_code()
        )
    })
}

/// Installs a custom process panic hook writing strictly to `FD 2 (stderr)` so `FD 1 (stdout)`
/// can never be polluted by panic diagnostics during `MCP` sessions.
pub(crate) fn install_stderr_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "ax fatal panic (redirected to stderr): {info}");
        let _ = stderr.flush();
    }));
}

/// Runs the `FD 1`-pure `MCP` server on standard `stdin`/`stdout` locks.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unrecoverable `stdio` I/O errors.
pub(crate) fn serve_mcp_stdio(
    ctx: &WorkspaceContext,
    registry: &AxToolRegistry,
) -> Result<(), AxError> {
    install_stderr_panic_hook();
    let stdin = io::stdin();
    let reader = BufReader::with_capacity(STDIN_BUFFER_BYTES, stdin.lock());
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    serve_mcp_io(ctx, registry, reader, &mut writer)
}

/// Runs the `MCP` JSON-RPC 2.0 server loop over arbitrary buffered `reader` and `writer` streams.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if reading or writing frames fails
/// with an OS I/O error.
pub(crate) fn serve_mcp_io<R: BufRead, W: Write>(
    ctx: &WorkspaceContext,
    registry: &AxToolRegistry,
    mut reader: R,
    writer: &mut W,
) -> Result<(), AxError> {
    let mut state = SessionState::default();

    loop {
        match read_next_frame(&mut reader)? {
            FrameReadOutcome::Eof => break,
            FrameReadOutcome::Frame { payload, framing } => {
                if let Some(response) = handle_raw_frame(ctx, registry, &mut state, &payload) {
                    write_frame(writer, framing, &response)?;
                }
            }
            FrameReadOutcome::FrameTooLarge { framing } => {
                let err_frame = jsonrpc_error(
                    &Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    &format!(
                        "JSON-RPC frame exceeds maximum permitted size of {MAX_JSONRPC_FRAME_BYTES} bytes"
                    ),
                );
                write_frame(writer, framing, &err_frame)?;
                if framing == WireFraming::ContentLength {
                    // Stop reading to avoid stream desynchronization after rejecting an
                    // oversized Content-Length payload.
                    break;
                }
            }
            FrameReadOutcome::MalformedHeader { message } => {
                let err_frame = jsonrpc_error(&Value::Null, JSONRPC_INVALID_REQUEST, &message);
                write_frame(writer, WireFraming::ContentLength, &err_frame)?;
                break;
            }
        }
    }

    Ok(())
}

/// Selects the closest supported `MCP` protocol version in a version-tolerant manner per spec.
#[must_use]
pub(crate) fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    let Some(req) = requested else {
        return SUPPORTED_PROTOCOL_VERSIONS[0];
    };

    if let Some(&exact) = SUPPORTED_PROTOCOL_VERSIONS.iter().find(|&&v| v == req) {
        return exact;
    }

    if is_iso_date_version(req) {
        if let Some(&closest) = SUPPORTED_PROTOCOL_VERSIONS.iter().find(|&&v| v <= req) {
            return closest;
        }
        return SUPPORTED_PROTOCOL_VERSIONS[SUPPORTED_PROTOCOL_VERSIONS.len() - 1];
    }

    SUPPORTED_PROTOCOL_VERSIONS[0]
}

fn is_iso_date_version(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
}

fn handle_raw_frame(
    ctx: &WorkspaceContext,
    registry: &AxToolRegistry,
    state: &mut SessionState,
    payload: &[u8],
) -> Option<Value> {
    let parsed: Value = match serde_json::from_slice(payload) {
        Ok(val) => val,
        Err(err) => {
            return Some(jsonrpc_error(
                &Value::Null,
                JSONRPC_PARSE_ERROR,
                &format!("parse error: {err}"),
            ));
        }
    };

    let Some(obj) = parsed.as_object() else {
        return Some(jsonrpc_error(
            &Value::Null,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON-RPC 2.0 request: expected JSON object",
        ));
    };

    let id = obj.get("id").cloned();

    let is_v2 = obj
        .get("jsonrpc")
        .and_then(Value::as_str)
        .is_some_and(|v| v == "2.0");
    if !is_v2 {
        let req_id = id.unwrap_or(Value::Null);
        return Some(jsonrpc_error(
            &req_id,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON-RPC 2.0 request: missing or unsupported \"jsonrpc\": \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        let req_id = id.unwrap_or(Value::Null);
        return Some(jsonrpc_error(
            &req_id,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON-RPC 2.0 request: missing string \"method\"",
        ));
    };

    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    if let Err(meta_err) = validate_optional_meta_protocol_version(&params) {
        return id.map(|req_id| jsonrpc_error(&req_id, JSONRPC_INVALID_PARAMS, &meta_err));
    }

    match method {
        "notifications/initialized" => {
            state.initialized = true;
            None
        }
        "server/discover" => id.map(|req_id| {
            jsonrpc_result(
                &req_id,
                &json!({
                    "protocolVersion": SUPPORTED_PROTOCOL_VERSIONS[0],
                    "supportedProtocolVersions": SUPPORTED_PROTOCOL_VERSIONS,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "aemacs-index",
                        "version": engine_version()
                    }
                }),
            )
        }),
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let negotiated = negotiate_protocol_version(requested);
            state.negotiated_version = Some(negotiated);
            id.map(|req_id| {
                jsonrpc_result(
                    &req_id,
                    &json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "aemacs-index",
                            "version": engine_version()
                        }
                    }),
                )
            })
        }
        "ping" => id.map(|req_id| jsonrpc_result(&req_id, &json!({}))),
        "tools/list" => id.map(|req_id| handle_tools_list(&req_id, registry)),
        "tools/call" => id.map(|req_id| handle_tools_call(&req_id, ctx, registry, &params)),
        unknown => id.map(|req_id| {
            jsonrpc_error(
                &req_id,
                JSONRPC_METHOD_NOT_FOUND,
                &format!("method not found: '{unknown}'"),
            )
        }),
    }
}

fn validate_optional_meta_protocol_version(params: &Value) -> Result<(), String> {
    let Some(meta) = params.get("_meta").and_then(Value::as_object) else {
        return Ok(());
    };
    let Some(raw_version) = meta.get(META_PROTOCOL_VERSION_KEY) else {
        return Ok(());
    };
    let Some(version_str) = raw_version.as_str() else {
        return Err(format!(
            "invalid _meta[\"{META_PROTOCOL_VERSION_KEY}\"]: expected string"
        ));
    };
    if SUPPORTED_PROTOCOL_VERSIONS.contains(&version_str) {
        Ok(())
    } else {
        Err(format!(
            "unsupported protocol version '{version_str}' in _meta[\"{META_PROTOCOL_VERSION_KEY}\"]"
        ))
    }
}

fn handle_tools_list(req_id: &Value, registry: &AxToolRegistry) -> Value {
    match registry.mcp_tools_list() {
        Ok(specs) => jsonrpc_result(req_id, &json!({ "tools": specs })),
        Err(err) => jsonrpc_error(req_id, JSONRPC_INTERNAL_ERROR, &err.to_string()),
    }
}

fn handle_tools_call(
    req_id: &Value,
    ctx: &WorkspaceContext,
    registry: &AxToolRegistry,
    params: &Value,
) -> Value {
    let Some(params_obj) = params.as_object() else {
        return jsonrpc_error(
            req_id,
            JSONRPC_INVALID_PARAMS,
            "tools/call params must be a JSON object",
        );
    };

    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(
            req_id,
            JSONRPC_INVALID_PARAMS,
            "tools/call requires a string \"name\" parameter",
        );
    };

    let arguments = match params_obj.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(obj @ Value::Object(_)) => obj.clone(),
        Some(_) => {
            return jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                "tools/call \"arguments\" must be a JSON object",
            );
        }
    };

    match registry.call_json(ctx, tool_name, arguments) {
        Ok(ToolCallResult { text, structured }) => jsonrpc_result(
            req_id,
            &json!({
                "content": [
                    {
                        "type": "text",
                        "text": text
                    }
                ],
                "structuredContent": structured,
                "isError": false
            }),
        ),
        Err(AxError::SchemaOrUsageValidation { message }) => {
            jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, &message)
        }
        Err(domain_err) => {
            let serialized = serialize_ax_error_json(&domain_err);
            jsonrpc_result(
                req_id,
                &json!({
                    "isError": true,
                    "content": [
                        {
                            "type": "text",
                            "text": serialized
                        }
                    ]
                }),
            )
        }
    }
}

fn jsonrpc_result(id: &Value, result: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn write_frame<W: Write>(
    writer: &mut W,
    framing: WireFraming,
    response: &Value,
) -> Result<(), AxError> {
    let encoded = serde_json::to_vec(response).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("failed to serialize MCP JSON-RPC response: {err}"),
    })?;

    match framing {
        WireFraming::NewlineDelimited => {
            writer
                .write_all(&encoded)
                .and_then(|()| writer.write_all(b"\n"))
                .and_then(|()| writer.flush())
                .map_err(|err| AxError::InternalIoOrIndexError {
                    message: format!("failed to write newline-delimited MCP frame: {err}"),
                })?;
        }
        WireFraming::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", encoded.len())
                .and_then(|()| writer.write_all(&encoded))
                .and_then(|()| writer.flush())
                .map_err(|err| AxError::InternalIoOrIndexError {
                    message: format!("failed to write Content-Length MCP frame: {err}"),
                })?;
        }
    }

    Ok(())
}

fn read_next_frame<R: BufRead>(reader: &mut R) -> Result<FrameReadOutcome, AxError> {
    let first_line = loop {
        match read_bounded_line(reader, MAX_JSONRPC_FRAME_BYTES)? {
            BoundedLine::Eof => return Ok(FrameReadOutcome::Eof),
            BoundedLine::TooLong => {
                return Ok(FrameReadOutcome::FrameTooLarge {
                    framing: WireFraming::NewlineDelimited,
                });
            }
            BoundedLine::Line(line) => {
                if !is_ascii_whitespace_only(&line) {
                    break line;
                }
            }
        }
    };

    if starts_with_header_prefix(&first_line) {
        return read_content_length_frame(reader, &first_line);
    }

    Ok(FrameReadOutcome::Frame {
        payload: trim_line_endings(first_line),
        framing: WireFraming::NewlineDelimited,
    })
}

fn read_content_length_frame<R: BufRead>(
    reader: &mut R,
    first_header_line: &[u8],
) -> Result<FrameReadOutcome, AxError> {
    const MAX_HEADER_LINE_BYTES: usize = 8_192;
    let mut content_length: Option<usize> = None;

    parse_header_line(first_header_line, &mut content_length)?;

    loop {
        match read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? {
            BoundedLine::Eof => {
                return Ok(FrameReadOutcome::MalformedHeader {
                    message: "unexpected EOF while reading Content-Length headers".to_owned(),
                });
            }
            BoundedLine::TooLong => {
                return Ok(FrameReadOutcome::MalformedHeader {
                    message: "header line exceeds maximum length".to_owned(),
                });
            }
            BoundedLine::Line(line) => {
                if is_ascii_whitespace_only(&line) {
                    break;
                }
                parse_header_line(&line, &mut content_length)?;
            }
        }
    }

    let Some(len) = content_length else {
        return Ok(FrameReadOutcome::MalformedHeader {
            message: "missing Content-Length header".to_owned(),
        });
    };

    if len > MAX_JSONRPC_FRAME_BYTES {
        return Ok(FrameReadOutcome::FrameTooLarge {
            framing: WireFraming::ContentLength,
        });
    }

    let mut payload = vec![0_u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to read {len}-byte Content-Length MCP body: {err}"),
        })?;

    Ok(FrameReadOutcome::Frame {
        payload,
        framing: WireFraming::ContentLength,
    })
}

fn parse_header_line(line: &[u8], content_length: &mut Option<usize>) -> Result<(), AxError> {
    let text = std::str::from_utf8(line).map_err(|_| AxError::SchemaOrUsageValidation {
        message: "non-UTF-8 MCP framing header".to_owned(),
    })?;
    let trimmed = text.trim();
    if let Some((name, value)) = trimmed.split_once(':')
        && name.trim().eq_ignore_ascii_case("content-length")
    {
        let parsed =
            value
                .trim()
                .parse::<usize>()
                .map_err(|_| AxError::SchemaOrUsageValidation {
                    message: format!("invalid Content-Length header value '{}'", value.trim()),
                })?;
        *content_length = Some(parsed);
    }
    Ok(())
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<BoundedLine, AxError> {
    let mut out = Vec::new();
    let mut exceeded = false;

    loop {
        let available = reader
            .fill_buf()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed reading MCP input stream: {err}"),
            })?;

        if available.is_empty() {
            if exceeded {
                return Ok(BoundedLine::TooLong);
            }
            if out.is_empty() {
                return Ok(BoundedLine::Eof);
            }
            return Ok(BoundedLine::Line(out));
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = newline_pos.saturating_add(1);
            if !exceeded {
                let candidate_len = out.len().saturating_add(chunk_len);
                if candidate_len > max_bytes {
                    exceeded = true;
                } else if let Some(slice) = available.get(..chunk_len) {
                    out.extend_from_slice(slice);
                }
            }
            reader.consume(chunk_len);
            return if exceeded {
                Ok(BoundedLine::TooLong)
            } else {
                Ok(BoundedLine::Line(out))
            };
        }

        let avail_len = available.len();
        if !exceeded {
            if out.len().saturating_add(avail_len) > max_bytes {
                exceeded = true;
                out.clear();
            } else {
                out.extend_from_slice(available);
            }
        }
        reader.consume(avail_len);
    }
}

fn is_ascii_whitespace_only(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii_whitespace)
}

fn starts_with_header_prefix(line: &[u8]) -> bool {
    let trimmed = line
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .and_then(|start| line.get(start..))
        .unwrap_or(line);

    let prefix_matches = |prefix: &[u8]| {
        trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };

    prefix_matches(b"content-length:") || prefix_matches(b"content-type:")
}

fn trim_line_endings(mut line: Vec<u8>) -> Vec<u8> {
    while line.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        line.pop();
    }
    line
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use aemacs_index::{AxToolRegistry, WorkspaceContext};
    use serde_json::{Value, json};

    use super::{
        MAX_JSONRPC_FRAME_BYTES, SUPPORTED_PROTOCOL_VERSIONS, negotiate_protocol_version,
        serve_mcp_io,
    };

    #[test]
    fn protocol_version_negotiation_is_version_tolerant() {
        for &ver in &SUPPORTED_PROTOCOL_VERSIONS {
            assert_eq!(negotiate_protocol_version(Some(ver)), ver);
        }
        assert_eq!(negotiate_protocol_version(None), "2026-07-28");
        assert_eq!(negotiate_protocol_version(Some("2099-01-01")), "2026-07-28");
        assert_eq!(negotiate_protocol_version(Some("2025-07-01")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(Some("2023-01-01")), "2024-11-05");
        assert_eq!(
            negotiate_protocol_version(Some("future-experimental-tag")),
            "2026-07-28"
        );
    }

    #[test]
    fn newline_framed_discover_initialize_list_call_and_errors_are_fd1_pure()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(
            tmp.path().join("src/lib.rs"),
            "pub fn forge() -> u32 {\n    7\n}\n",
        )?;

        let ctx = WorkspaceContext::open(tmp.path())?;
        let registry = AxToolRegistry::default();

        let requests = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "list_files", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "write_file", "arguments": {"path": "x.rs", "content": "a", "mode": "create_new", "dryRun": true}}}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "parse_ast", "arguments": {"path": "src/missing.rs"}}}),
            json!({"jsonrpc": "2.0", "id": 8, "method": "ping", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "1999-01-01"}}}),
        ];

        let mut wire_in = String::new();
        for req in &requests {
            wire_in.push_str(&serde_json::to_string(req)?);
            wire_in.push('\n');
        }

        let mut wire_out = Vec::new();
        serve_mcp_io(
            &ctx,
            &registry,
            Cursor::new(wire_in.as_bytes()),
            &mut wire_out,
        )?;

        let out_str = String::from_utf8(wire_out)?;
        let frames: Vec<Value> = out_str
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;

        // 8 responses (notifications/initialized produces 0 frames!)
        assert_eq!(frames.len(), 8);
        assert_eq!(frames[0]["id"], json!(1));
        assert_eq!(frames[0]["result"]["protocolVersion"], json!("2026-07-28"));

        assert_eq!(frames[1]["id"], json!(2));
        assert_eq!(frames[1]["result"]["protocolVersion"], json!("2025-11-25"));

        assert_eq!(frames[2]["id"], json!(3));
        assert_eq!(frames[2]["result"], json!({}));

        assert_eq!(frames[3]["id"], json!(4));
        let tools = frames[3]["result"]["tools"]
            .as_array()
            .ok_or("expected tools array")?;
        assert_eq!(tools.len(), 16);
        assert!(tools.iter().any(|t| t["name"] == json!("repo_map")));
        assert!(
            tools
                .iter()
                .any(|t| t["name"] == json!("symbol_graph_query"))
        );
        assert!(tools.iter().any(|t| t["name"] == json!("code_slice")));

        assert_eq!(frames[4]["id"], json!(5));
        assert_eq!(frames[4]["result"]["isError"], json!(false));
        assert!(
            frames[4]["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|t| t.contains("src/lib.rs"))
        );
        assert!(frames[4]["result"]["structuredContent"]["entries"].is_array());

        // Unknown dryRun key -> JSON-RPC -32602
        assert_eq!(frames[5]["id"], json!(6));
        assert_eq!(frames[5]["error"]["code"], json!(-32602));
        assert!(!tmp.path().join("x.rs").exists());

        // Domain TargetNotFound -> isError: true with serialized error JSON
        assert_eq!(frames[6]["id"], json!(7));
        assert_eq!(frames[6]["result"]["isError"], json!(true));
        let err_text = frames[6]["result"]["content"][0]["text"]
            .as_str()
            .ok_or("expected error text")?;
        let err_json: Value = serde_json::from_str(err_text)?;
        assert_eq!(err_json["code"], json!("AX_ERR_NOT_FOUND"));

        // Explicit invalid _meta["io.modelcontextprotocol/protocolVersion"] -> -32602
        assert_eq!(frames[7]["id"], json!(8));
        assert_eq!(frames[7]["error"]["code"], json!(-32602));
        Ok(())
    }

    #[test]
    fn content_length_framing_and_32mib_ceiling_work() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ctx = WorkspaceContext::open(tmp.path())?;
        let registry = AxToolRegistry::default();

        let body = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "ping"
        }))?;
        let oversized = format!(
            "Content-Length: {}\r\n\r\n{body}Content-Length: {}\r\n\r\n",
            body.len(),
            MAX_JSONRPC_FRAME_BYTES + 1
        );

        let mut wire_out = Vec::new();
        serve_mcp_io(
            &ctx,
            &registry,
            Cursor::new(oversized.as_bytes()),
            &mut wire_out,
        )?;

        let out_str = String::from_utf8(wire_out)?;
        assert!(out_str.contains("Content-Length:"));
        assert!(out_str.contains("\"id\":10"));
        assert!(out_str.contains("-32600"));
        Ok(())
    }
}
