//! Bounded `Content-Length` JSON-RPC 2.0 wire codec, deadline-enforced reader
//! worker transport, URI confinement helpers, and RAII [`ScopedChildProcess`]
//! lifecycle management for headless `LSP` servers.

use core::fmt::{self, Write as _};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::AxError;
use crate::types::{LineRange, RelPath, SymbolKind};

/// Hard maximum accepted `LSP` JSON-RPC 2.0 frame size (`32 MiB`).
pub const MAX_JSONRPC_FRAME_BYTES: usize = 33_554_432;

/// Default `LSP` `initialize` handshake timeout (`15 000 ms`).
pub const LSP_INIT_TIMEOUT_MS: u64 = 15_000;

/// Default per-request `LSP` RPC timeout (`5 000 ms`).
pub const LSP_REQUEST_TIMEOUT_MS: u64 = 5_000;

/// Hard maximum header line length (`8 KiB`) to prevent unbounded header reads.
const MAX_HEADER_LINE_BYTES: usize = 8_192;

/// Hard maximum number of header lines per `LSP` frame.
const MAX_HEADER_LINES: usize = 64;

/// Bounded queue depth between the reader worker thread and the caller thread.
const READER_CHANNEL_CAPACITY: usize = 64;

/// Zero-based `LSP` document position (`line`, `character`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LspPosition {
    /// Zero-based line index.
    pub line: u32,
    /// Zero-based UTF-16 code unit offset.
    pub character: u32,
}

/// Zero-based `LSP` document range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LspRange {
    /// Inclusive start position.
    pub start: LspPosition,
    /// Exclusive end position.
    pub end: LspPosition,
}

impl LspRange {
    /// Converts this zero-based `LSP` range into a validated 1-based inclusive [`LineRange`].
    #[must_use]
    pub fn to_line_range(self) -> LineRange {
        let start = self.start.line.saturating_add(1);
        let raw_end = if self.end.line > self.start.line && self.end.character == 0 {
            self.end.line
        } else {
            self.end.line.saturating_add(1)
        };
        let end = raw_end.max(start);
        LineRange {
            start_line: start,
            end_line: end,
        }
    }
}

/// `LSP` `Location` linking a file `URI` and a [`LspRange`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspLocation {
    /// `file://` URI locating the document.
    pub uri: String,
    /// Zero-based range within the document.
    pub range: LspRange,
}

/// `LSP` `CallHierarchyItem` returned by `textDocument/prepareCallHierarchy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallHierarchyItem {
    /// Symbol name.
    pub name: String,
    /// Numeric `LSP` `SymbolKind` discriminant.
    pub kind: u32,
    /// Optional detail string (e.g., module path or signature).
    #[serde(default)]
    pub detail: Option<String>,
    /// Document `file://` URI.
    pub uri: String,
    /// Full enclosing range of the symbol.
    pub range: LspRange,
    /// Selection range covering the symbol identifier.
    pub selection_range: LspRange,
    /// Opaque server-defined payload echoed back in call hierarchy queries.
    #[serde(default)]
    pub data: Option<Value>,
}

/// `LSP` `CallHierarchyIncomingCall` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallHierarchyIncomingCall {
    /// Calling symbol item.
    pub from: CallHierarchyItem,
    /// Call-site ranges within `from`.
    #[serde(default)]
    pub from_ranges: Vec<LspRange>,
}

/// `LSP` `CallHierarchyOutgoingCall` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallHierarchyOutgoingCall {
    /// Callee symbol item.
    pub to: CallHierarchyItem,
    /// Call-site ranges within the caller.
    #[serde(default)]
    pub from_ranges: Vec<LspRange>,
}

/// Maps a numeric `LSP` `SymbolKind` discriminant (`1..=26`) to an engine [`SymbolKind`].
#[must_use]
pub const fn map_lsp_symbol_kind(lsp_kind: u32) -> SymbolKind {
    match lsp_kind {
        2..=4 => SymbolKind::Module,
        5 => SymbolKind::Class,
        6 | 9 => SymbolKind::Method,
        10 => SymbolKind::Enum,
        11 => SymbolKind::Trait,
        12 => SymbolKind::Function,
        14 => SymbolKind::Constant,
        23 => SymbolKind::Struct,
        _ => SymbolKind::TypeAlias,
    }
}

/// Encodes a JSON-RPC 2.0 `Value` into a `Content-Length: <N>\r\n\r\n<payload>` wire frame.
///
/// # Errors
///
/// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the serialized payload
///   exceeds [`MAX_JSONRPC_FRAME_BYTES`] (`32 MiB`).
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if JSON serialization fails.
pub fn encode_lsp_frame(message: &Value) -> Result<Vec<u8>, AxError> {
    let body = serde_json::to_vec(message).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("failed to serialize LSP JSON-RPC payload: {err}"),
    })?;
    if body.len() > MAX_JSONRPC_FRAME_BYTES {
        return Err(AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "outgoing LSP JSON-RPC frame size {} exceeds {MAX_JSONRPC_FRAME_BYTES} byte ceiling",
                body.len()
            ),
        });
    }
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    let mut frame = Vec::with_capacity(header.len().saturating_add(body.len()));
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Writes and flushes a single `Content-Length` framed JSON-RPC 2.0 message to `writer`.
///
/// # Errors
///
/// Propagates frame-cap (`exit 8`) or writer I/O (`exit 1`) errors.
pub fn write_lsp_frame<W: Write>(writer: &mut W, message: &Value) -> Result<(), AxError> {
    let frame = encode_lsp_frame(message)?;
    writer
        .write_all(&frame)
        .and_then(|()| writer.flush())
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to write LSP JSON-RPC frame: {err}"),
        })
}

/// Reads one `Content-Length` framed JSON-RPC 2.0 message from `reader`, enforcing
/// [`MAX_JSONRPC_FRAME_BYTES`] (`32 MiB`, `exit 8` on exceed).
///
/// Returns `Ok(None)` on clean EOF before any header bytes are read.
///
/// # Errors
///
/// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if `Content-Length`
///   exceeds [`MAX_JSONRPC_FRAME_BYTES`] or headers exceed bounded limits.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on malformed headers, truncated
///   bodies, or invalid JSON.
pub fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Result<Option<Value>, AxError> {
    read_lsp_frame_with_limit(reader, MAX_JSONRPC_FRAME_BYTES)
}

/// Reads one `Content-Length` framed JSON-RPC 2.0 message enforcing an explicit `max_bytes` cap.
///
/// # Errors
///
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the declared payload
/// exceeds `max_bytes` or headers exceed bounded limits, or [`AxError::InternalIoOrIndexError`]
/// on malformed headers or invalid JSON.
pub fn read_lsp_frame_with_limit<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Value>, AxError> {
    let mut content_length: Option<usize> = None;
    let mut header_lines = 0_usize;

    loop {
        let Some(line) = read_bounded_header_line(reader)? else {
            if header_lines == 0 {
                return Ok(None);
            }
            return Err(AxError::InternalIoOrIndexError {
                message: "unexpected EOF inside LSP Content-Length header block".to_owned(),
            });
        };

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if header_lines == 0 {
                continue;
            }
            break;
        }

        header_lines = header_lines.saturating_add(1);
        if header_lines > MAX_HEADER_LINES {
            return Err(AxError::ResourceLimitOrMaliciousArchive {
                reason: format!("LSP frame exceeded maximum {MAX_HEADER_LINES} header lines"),
            });
        }

        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed =
                val.trim()
                    .parse::<usize>()
                    .map_err(|err| AxError::InternalIoOrIndexError {
                        message: format!("invalid LSP Content-Length header '{val}': {err}"),
                    })?;
            content_length = Some(parsed);
        }
    }

    let body_len = content_length.ok_or_else(|| AxError::InternalIoOrIndexError {
        message: "LSP frame missing required Content-Length header".to_owned(),
    })?;

    if body_len > max_bytes {
        return Err(AxError::ResourceLimitOrMaliciousArchive {
            reason: format!("LSP Content-Length {body_len} exceeds {max_bytes} byte ceiling"),
        });
    }

    let mut body = vec![0_u8; body_len];
    reader
        .read_exact(&mut body)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("truncated LSP JSON-RPC body (expected {body_len} bytes): {err}"),
        })?;

    let value: Value =
        serde_json::from_slice(&body).map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("malformed LSP JSON-RPC payload: {err}"),
        })?;

    Ok(Some(value))
}

fn read_bounded_header_line<R: BufRead>(reader: &mut R) -> Result<Option<String>, AxError> {
    let mut buf = Vec::with_capacity(64);
    loop {
        let available = reader
            .fill_buf()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed reading LSP header stream: {err}"),
            })?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }

        let (consume_len, found_newline) = available
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or((available.len(), false), |idx| {
                (idx.saturating_add(1), true)
            });

        let next_len = buf.len().saturating_add(consume_len);
        if next_len > MAX_HEADER_LINE_BYTES {
            return Err(AxError::ResourceLimitOrMaliciousArchive {
                reason: format!("LSP header line exceeded {MAX_HEADER_LINE_BYTES} byte limit"),
            });
        }

        buf.extend_from_slice(&available[..consume_len]);
        reader.consume(consume_len);
        if found_newline {
            break;
        }
    }

    String::from_utf8(buf)
        .map(Some)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("non-UTF-8 LSP header line: {err}"),
        })
}

/// RAII wrapper around an external child language-server [`Child`] process.
///
/// On [`Drop`], sends best-effort JSON-RPC `shutdown` + `exit` frames to `stdin`,
/// closes `stdin`, and unconditionally invokes `child.kill()` followed by
/// `child.wait()` so no zombie PIDs or background servers survive.
pub struct ScopedChildProcess {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    reaped: bool,
}

impl fmt::Debug for ScopedChildProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedChildProcess")
            .field("pid", &self.child.id())
            .field("stdin_open", &self.stdin.is_some())
            .field("reaped", &self.reaped)
            .finish()
    }
}

impl ScopedChildProcess {
    /// Wraps a spawned [`Child`] process, taking ownership of its piped `stdin`
    /// so [`Drop`] can emit graceful `shutdown`/`exit` notifications before reaping.
    #[must_use]
    pub fn new(mut child: Child) -> Self {
        let stdin = child.stdin.take().map(BufWriter::new);
        Self {
            child,
            stdin,
            reaped: false,
        }
    }

    /// Returns the OS process identifier of the child process.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// Takes the child's piped `stdout` handle, if still attached.
    pub const fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    /// Writes a framed JSON-RPC 2.0 message to the child's `stdin`.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::InternalIoOrIndexError`] if `stdin` is closed or writing fails,
    /// or [`AxError::ResourceLimitOrMaliciousArchive`] if the frame exceeds `32 MiB`.
    pub fn write_message(&mut self, message: &Value) -> Result<(), AxError> {
        let Some(writer) = self.stdin.as_mut() else {
            return Err(AxError::InternalIoOrIndexError {
                message: "LSP child process stdin pipe is closed".to_owned(),
            });
        };
        write_lsp_frame(writer, message)
    }

    /// Sends best-effort `shutdown` + `exit` frames, closes `stdin`, and
    /// unconditionally kills and waits on the child process.
    pub fn shutdown_and_reap(&mut self) {
        if self.reaped {
            return;
        }
        self.reaped = true;

        if let Some(mut writer) = self.stdin.take() {
            let shutdown_req = json!({
                "jsonrpc": "2.0",
                "id": 999_999_u64,
                "method": "shutdown",
                "params": Value::Null
            });
            let exit_notif = json!({
                "jsonrpc": "2.0",
                "method": "exit",
                "params": Value::Null
            });
            let _ = write_lsp_frame(&mut writer, &shutdown_req);
            let _ = write_lsp_frame(&mut writer, &exit_notif);
            let _ = writer.flush();
            drop(writer);
        }

        #[cfg(unix)]
        if let Some(pid) = i32::try_from(self.child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            && rustix::process::getpgid(Some(pid)) == Ok(pid)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }

        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ScopedChildProcess {
    fn drop(&mut self) {
        self.shutdown_and_reap();
    }
}

struct ReaderFinishGuard(Arc<AtomicBool>);

impl Drop for ReaderFinishGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ServerStatusPhase {
    #[default]
    Unobserved,
    Busy,
    Quiescent,
}

#[derive(Debug, Default)]
struct LspQuiescenceState {
    expects_quiescence_signals: bool,
    status_phase: ServerStatusPhase,
    saw_progress_cycle: bool,
    active_progress_tokens: BTreeSet<String>,
}

impl LspQuiescenceState {
    const fn is_quiescent(&self) -> bool {
        match self.status_phase {
            ServerStatusPhase::Quiescent => self.active_progress_tokens.is_empty(),
            ServerStatusPhase::Busy => false,
            ServerStatusPhase::Unobserved => {
                if self.saw_progress_cycle {
                    self.active_progress_tokens.is_empty()
                } else {
                    !self.expects_quiescence_signals
                }
            }
        }
    }
}

/// Deadline-enforced JSON-RPC 2.0 client driving a [`ScopedChildProcess`] via
/// a bounded reader worker thread and [`mpsc::Receiver::recv_timeout`].
pub struct LspJsonRpcClient {
    process: ScopedChildProcess,
    rx: Receiver<Result<Value, AxError>>,
    reader_finished: Arc<AtomicBool>,
    reader_thread: Option<JoinHandle<()>>,
    next_id: u64,
    init_timeout: Duration,
    request_timeout: Duration,
    quiescence: LspQuiescenceState,
}

impl fmt::Debug for LspJsonRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspJsonRpcClient")
            .field("process", &self.process)
            .field("next_id", &self.next_id)
            .field("init_timeout_ms", &self.init_timeout.as_millis())
            .field("request_timeout_ms", &self.request_timeout.as_millis())
            .finish_non_exhaustive()
    }
}

impl LspJsonRpcClient {
    /// Attaches a bounded reader worker thread to `child`'s `stdout` and creates
    /// a deadline-enforced [`LspJsonRpcClient`].
    ///
    /// # Errors
    ///
    /// Returns [`AxError::InternalIoOrIndexError`] if `child` lacks a piped `stdout`
    /// or spawning the reader worker thread fails.
    pub fn from_child(
        child: Child,
        init_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, AxError> {
        let mut process = ScopedChildProcess::new(child);
        let Some(stdout) = process.take_stdout() else {
            return Err(AxError::InternalIoOrIndexError {
                message: "LSP child process missing piped stdout".to_owned(),
            });
        };

        let (tx, rx) = mpsc::sync_channel::<Result<Value, AxError>>(READER_CHANNEL_CAPACITY);
        let reader_finished = Arc::new(AtomicBool::new(false));
        let finished_flag = Arc::clone(&reader_finished);
        let reader_thread = thread::Builder::new()
            .name("ax-lsp-reader".to_owned())
            .spawn(move || {
                let _finish_guard = ReaderFinishGuard(finished_flag);
                let mut reader = BufReader::with_capacity(65_536, stdout);
                loop {
                    match read_lsp_frame(&mut reader) {
                        Ok(Some(msg)) => {
                            if tx.send(Ok(msg)).is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            let _ = tx.send(Err(err));
                            break;
                        }
                    }
                }
            })
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to spawn LSP reader worker thread: {err}"),
            })?;

        Ok(Self {
            process,
            rx,
            reader_finished,
            reader_thread: Some(reader_thread),
            next_id: 1,
            init_timeout,
            request_timeout,
            quiescence: LspQuiescenceState::default(),
        })
    }

    /// Returns the configured initialization handshake timeout.
    #[must_use]
    pub const fn init_timeout(&self) -> Duration {
        self.init_timeout
    }

    /// Returns the configured per-request timeout.
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Sends a JSON-RPC 2.0 notification (no response awaited).
    ///
    /// # Errors
    ///
    /// Propagates framing (`exit 8`) or pipe I/O (`exit 1`) errors.
    pub fn send_notification(&mut self, method: &str, params: &Value) -> Result<(), AxError> {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        });
        self.process
            .write_message(&msg)
            .map_err(|err| self.prefer_queued_security_cap_error(err))
    }

    /// Sends a JSON-RPC 2.0 request and waits for the matching response up to `timeout`.
    ///
    /// Server-to-client requests (such as `window/workDoneProgress/create` or
    /// `workspace/configuration`) arriving before the response are acknowledged cleanly
    /// so strict language servers cannot deadlock.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if an incoming
    ///   server frame exceeds [`MAX_JSONRPC_FRAME_BYTES`].
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on timeout, EOF, pipe I/O
    ///   failure, or JSON-RPC error response.
    pub fn send_request(
        &mut self,
        method: &str,
        params: &Value,
        timeout: Duration,
    ) -> Result<Value, AxError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        if let Err(write_err) = self.process.write_message(&request) {
            return Err(self.prefer_queued_security_cap_error(write_err));
        }

        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!(
                        "LSP request '{method}' timed out after {} ms",
                        timeout.as_millis()
                    ),
                });
            }

            match self.rx.recv_timeout(remaining) {
                Ok(Ok(msg)) => {
                    if self.handle_non_response_message(&msg) {
                        continue;
                    }

                    let Some(resp_id) = msg.get("id").and_then(Value::as_u64) else {
                        continue;
                    };
                    if resp_id != id {
                        continue;
                    }

                    if let Some(err_val) = msg.get("error")
                        && !err_val.is_null()
                    {
                        return Err(AxError::InternalIoOrIndexError {
                            message: format!("LSP request '{method}' returned error: {err_val}"),
                        });
                    }

                    let result = msg.get("result").cloned().unwrap_or(Value::Null);
                    if method == "initialize"
                        && result
                            .get("serverInfo")
                            .and_then(|info| info.get("name"))
                            .and_then(Value::as_str)
                            .is_some_and(|name| name.eq_ignore_ascii_case("rust-analyzer"))
                    {
                        self.quiescence.expects_quiescence_signals = true;
                    }
                    return Ok(result);
                }
                Ok(Err(err)) => return Err(err),
                Err(RecvTimeoutError::Timeout) => {
                    return Err(AxError::InternalIoOrIndexError {
                        message: format!(
                            "LSP request '{method}' timed out after {} ms",
                            timeout.as_millis()
                        ),
                    });
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(AxError::InternalIoOrIndexError {
                        message: format!("LSP server closed stdout pipe while awaiting '{method}'"),
                    });
                }
            }
        }
    }

    /// Returns `true` when the connected language server has reported quiescence (or has
    /// never advertised asynchronous indexing/progress notifications).
    #[must_use]
    pub const fn is_quiescent(&self) -> bool {
        self.quiescence.is_quiescent()
    }

    /// Returns `true` if the server identified itself as `rust-analyzer` or emitted
    /// asynchronous progress / `experimental/serverStatus` notifications.
    #[must_use]
    pub const fn expects_quiescence_signals(&self) -> bool {
        self.quiescence.expects_quiescence_signals
    }

    /// Waits boundedly (up to `max_wait`) for the server to become quiescent, replying to
    /// server-to-client requests (`window/workDoneProgress/create`, `workspace/configuration`)
    /// and tracking `experimental/serverStatus` and `$/progress` frames.
    ///
    /// Returns `Ok(true)` once quiescent, or `Ok(false)` if `max_wait` expires before
    /// quiescence so callers can still attempt bounded RPCs without hard-failing prematurely.
    ///
    /// # Errors
    ///
    /// Propagates [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) or pipe EOF (`exit 1`).
    pub fn wait_for_quiescence(&mut self, max_wait: Duration) -> Result<bool, AxError> {
        self.drain_queued_non_responses()?;
        if !self.quiescence.expects_quiescence_signals {
            // Brief peek in case a server without `serverInfo` emits initial status/progress
            // notifications immediately after `initialized` / `didOpen`.
            let peek = max_wait.min(Duration::from_millis(12));
            if !peek.is_zero() {
                match self.rx.recv_timeout(peek) {
                    Ok(Ok(msg)) => {
                        let _ = self.handle_non_response_message(&msg);
                        self.drain_queued_non_responses()?;
                    }
                    Ok(Err(err)) => return Err(err),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        return Err(AxError::InternalIoOrIndexError {
                            message: "LSP server closed stdout pipe while awaiting quiescence"
                                .to_owned(),
                        });
                    }
                }
            }
        }

        if self.quiescence.is_quiescent() {
            return Ok(true);
        }

        let deadline = Instant::now()
            .checked_add(max_wait)
            .unwrap_or_else(Instant::now);

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(self.quiescence.is_quiescent());
            }

            match self.rx.recv_timeout(remaining) {
                Ok(Ok(msg)) => {
                    let _ = self.handle_non_response_message(&msg);
                    self.drain_queued_non_responses()?;
                    if self.quiescence.is_quiescent() {
                        return Ok(true);
                    }
                }
                Ok(Err(err)) => return Err(err),
                Err(RecvTimeoutError::Timeout) => return Ok(self.quiescence.is_quiescent()),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(AxError::InternalIoOrIndexError {
                        message: "LSP server closed stdout pipe while awaiting quiescence"
                            .to_owned(),
                    });
                }
            }
        }
    }

    /// Pumps incoming server requests and notifications for up to `delay` during a bounded
    /// retry backoff, waking early once an observed non-quiescent state settles to quiescent.
    ///
    /// # Errors
    ///
    /// Propagates [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) or pipe EOF (`exit 1`).
    pub fn pump_events_for(&mut self, delay: Duration) -> Result<(), AxError> {
        let start = Instant::now();
        let deadline = start.checked_add(delay).unwrap_or(start);
        let min_dwell = delay.min(Duration::from_millis(20));
        let mut saw_busy = !self.quiescence.is_quiescent();

        loop {
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                return Ok(());
            }
            if saw_busy
                && self.quiescence.is_quiescent()
                && now.saturating_duration_since(start) >= min_dwell
            {
                return Ok(());
            }

            match self.rx.recv_timeout(remaining) {
                Ok(Ok(msg)) => {
                    let _ = self.handle_non_response_message(&msg);
                    self.drain_queued_non_responses()?;
                    if !self.quiescence.is_quiescent() {
                        saw_busy = true;
                    }
                }
                Ok(Err(err)) => return Err(err),
                Err(RecvTimeoutError::Timeout) => return Ok(()),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(AxError::InternalIoOrIndexError {
                        message: "LSP server closed stdout pipe during retry backoff".to_owned(),
                    });
                }
            }
        }
    }

    fn drain_queued_non_responses(&mut self) -> Result<(), AxError> {
        loop {
            match self.rx.try_recv() {
                Ok(Ok(msg)) => {
                    let _ = self.handle_non_response_message(&msg);
                }
                Ok(Err(err)) => return Err(err),
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    return Err(AxError::InternalIoOrIndexError {
                        message: "LSP server closed stdout pipe".to_owned(),
                    });
                }
            }
        }
    }

    fn handle_non_response_message(&mut self, msg: &Value) -> bool {
        // Server-to-client request: reply cleanly so strict language servers never deadlock.
        if let (Some(req_id), Some(req_method)) =
            (msg.get("id"), msg.get("method").and_then(Value::as_str))
        {
            if req_method == "window/workDoneProgress/create" {
                self.quiescence.expects_quiescence_signals = true;
                self.quiescence.saw_progress_cycle = true;
            }
            let reply_result = if req_method == "workspace/configuration" {
                let count = msg
                    .get("params")
                    .and_then(|p| p.get("items"))
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                Value::Array(vec![Value::Null; count])
            } else {
                Value::Null
            };
            let reply = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": reply_result
            });
            let _ = self.process.write_message(&reply);
            return true;
        }

        // Server-to-client notification (no `id`).
        let Some(notif_method) = msg.get("method").and_then(Value::as_str) else {
            return false;
        };

        if notif_method == "experimental/serverStatus" {
            self.quiescence.expects_quiescence_signals = true;
            if let Some(quiescent) = msg
                .get("params")
                .and_then(|p| p.get("quiescent"))
                .and_then(Value::as_bool)
            {
                self.quiescence.status_phase = if quiescent {
                    ServerStatusPhase::Quiescent
                } else {
                    ServerStatusPhase::Busy
                };
            }
        } else if notif_method == "$/progress" {
            self.quiescence.expects_quiescence_signals = true;
            self.quiescence.saw_progress_cycle = true;
            if let Some(params) = msg.get("params")
                && let Some(token_key) = extract_progress_token_key(params.get("token"))
                && let Some(kind) = params
                    .get("value")
                    .and_then(|v| v.get("kind"))
                    .and_then(Value::as_str)
            {
                match kind {
                    "begin" => {
                        self.quiescence.active_progress_tokens.insert(token_key);
                    }
                    "end" => {
                        self.quiescence.active_progress_tokens.remove(&token_key);
                    }
                    _ => {}
                }
            }
        }
        true
    }

    fn prefer_queued_security_cap_error(&self, fallback_write_err: AxError) -> AxError {
        while let Ok(queued) = self.rx.recv_timeout(Duration::from_millis(50)) {
            if let Err(err @ AxError::ResourceLimitOrMaliciousArchive { .. }) = queued {
                return err;
            }
        }
        fallback_write_err
    }
}

fn extract_progress_token_key(token: Option<&Value>) -> Option<String> {
    match token? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

impl Drop for LspJsonRpcClient {
    fn drop(&mut self) {
        // Kill & reap child (and its process group when isolated) FIRST so stdout closes
        // promptly, then wait up to 100 ms before joining or detaching `reader_thread`.
        self.process.shutdown_and_reap();
        for _ in 0..20 {
            if self.reader_finished.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        if self.reader_finished.load(Ordering::Acquire)
            && let Some(handle) = self.reader_thread.take()
        {
            let _ = handle.join();
        }
    }
}

/// Encodes an absolute filesystem [`Path`] as a canonical RFC 8089 `file://` URI.
#[must_use]
pub fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let normalized = raw.replace('\\', "/");
    let mut uri = String::with_capacity(normalized.len().saturating_add(12));
    uri.push_str("file://");
    if !normalized.starts_with('/') {
        uri.push('/');
    }
    for byte in normalized.as_bytes() {
        if is_uri_path_unreserved(*byte) || *byte == b'/' || *byte == b':' {
            uri.push(char::from(*byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri
}

/// Converts a `file://` URI returned by an `LSP` server into a confined workspace
/// [`RelPath`], rejecting any URI pointing outside `canonical_repo_root`.
#[must_use]
pub fn file_uri_to_rel_path(uri: &str, canonical_repo_root: &Path) -> Option<RelPath> {
    let stripped = uri.strip_prefix("file://")?;
    let path_part = stripped.strip_prefix("localhost").unwrap_or(stripped);
    let decoded = percent_decode_utf8(path_part)?;

    let candidate = PathBuf::from(&decoded);
    let resolved = std::fs::canonicalize(&candidate).unwrap_or(candidate);
    let rel = resolved.strip_prefix(canonical_repo_root).ok()?;
    let rel_str = rel.to_str()?;
    RelPath::parse(rel_str).ok()
}

const fn is_uri_path_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hi = hex_nibble(*bytes.get(idx.checked_add(1)?)?)?;
            let lo = hex_nibble(*bytes.get(idx.checked_add(2)?)?)?;
            out.push((hi << 4) | lo);
            idx = idx.checked_add(3)?;
        } else {
            out.push(bytes[idx]);
            idx = idx.checked_add(1)?;
        }
    }
    String::from_utf8(out).ok()
}

/// Wraps a reader with a [`Read::take`] bound for defensive streaming.
#[must_use]
pub fn bounded_reader<R: Read>(reader: R, max_bytes: u64) -> std::io::Take<R> {
    reader.take(max_bytes)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::{
        MAX_JSONRPC_FRAME_BYTES, encode_lsp_frame, file_uri_to_rel_path, path_to_file_uri,
        read_lsp_frame,
    };
    use crate::error::AxErrorCode;

    #[test]
    fn content_length_frame_roundtrips_and_enforces_32_mib_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"rootUri": "file:///workspace/demo"}
        });
        let encoded = encode_lsp_frame(&payload)?;
        let mut cursor = Cursor::new(encoded);
        let decoded = read_lsp_frame(&mut cursor)?;
        assert_eq!(decoded, Some(payload));
        assert_eq!(read_lsp_frame(&mut cursor)?, None);

        // Exceeding MAX_JSONRPC_FRAME_BYTES (32 MiB) MUST fail closed with exit 8
        // without allocating the oversized buffer.
        let oversized = format!(
            "Content-Length: {}\r\n\r\n{{}}",
            MAX_JSONRPC_FRAME_BYTES.saturating_add(1)
        );
        let mut bad_cursor = Cursor::new(oversized.into_bytes());
        let Err(err) = read_lsp_frame(&mut bad_cursor) else {
            return Err("expected 32 MiB+ frame to be rejected".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrResourceOrSecurityCap);
        assert_eq!(err.exit_code(), 8);
        Ok(())
    }

    #[test]
    fn file_uri_roundtrip_confines_to_repo_root() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir)?;
        let file_path = src_dir.join("hello world.rs");
        std::fs::write(&file_path, "pub fn hi() {}\n")?;

        let canonical_repo = std::fs::canonicalize(tmp.path())?;
        let canonical_file = std::fs::canonicalize(&file_path)?;
        let uri = path_to_file_uri(&canonical_file);
        assert!(uri.starts_with("file:///"));
        assert!(uri.contains("hello%20world.rs"));

        let rel = file_uri_to_rel_path(&uri, &canonical_repo).ok_or("expected confined relpath")?;
        assert_eq!(rel.as_str(), "src/hello world.rs");

        // URI outside repo root must be rejected (None).
        let outside_uri = path_to_file_uri(std::path::Path::new("/etc/passwd"));
        assert_eq!(file_uri_to_rel_path(&outside_uri, &canonical_repo), None);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unresponsive_child_times_out_and_reaps_cleanly_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};

        use super::LspJsonRpcClient;

        for shell_cmd in ["exec sleep 30", "sleep 30"] {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", shell_cmd])
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let child = cmd.spawn()?;

            let mut client = LspJsonRpcClient::from_child(
                child,
                Duration::from_millis(120),
                Duration::from_millis(120),
            )?;

            let started = Instant::now();
            let Err(err) =
                client.send_request("initialize", &json!({}), Duration::from_millis(120))
            else {
                return Err("expected hanging child to time out".into());
            };
            assert!(
                err.to_string().contains("timed out"),
                "expected timeout error, got: {err}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "timeout exceeded expected bound"
            );

            let drop_start = Instant::now();
            drop(client);
            assert!(
                drop_start.elapsed() < Duration::from_millis(500),
                "Drop must kill + wait process group promptly (<500ms) for '{shell_cmd}'"
            );
        }
        Ok(())
    }
}
