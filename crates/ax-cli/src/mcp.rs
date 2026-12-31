//! `FD 1`-pure Model Context Protocol (`MCP`) `stdio` JSON-RPC 2.0 server.
//!
//! Supports both newline-delimited JSON-RPC 2.0 frames and `Content-Length: <N>\r\n\r\n`
//! frames with a `64 KiB` read buffer and a hard `32 MiB` frame cap, handling
//! `MCP 2026-07-28` (`server/discover`) and stateful `initialize` across
//! `["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]`.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use aemacs_index::{
    AxError, AxToolRegistry, LspTrustMode, MCP_CODE_SLICE_DEFAULT_TOKEN_BUDGET, ToolCallResult,
    WorkspaceContext, engine_version,
};
use serde::Serialize;
use serde_json::{Value, json};

/// `64 KiB` heap-backed read buffer size for `stdin` framing.
pub(crate) const STDIN_BUFFER_BYTES: usize = 65_536;

/// Hard maximum accepted JSON-RPC frame size (`32 MiB`).
pub(crate) const MAX_JSONRPC_FRAME_BYTES: usize = 33_554_432;

/// Default bounded capacity (`16` repositories) for the multi-workspace `LRU` pool.
pub(crate) const WORKSPACE_POOL_CAPACITY: usize = 16;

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
    client_supports_roots: bool,
    client_roots: Vec<PathBuf>,
}

/// Thread-safe bounded `LRU` cache of canonicalized [`WorkspaceContext`] handles for
/// dynamic multi-repository `MCP` sessions (`ax serve --mcp`).
#[derive(Debug)]
pub(crate) struct WorkspacePool {
    explicit_default_root: Option<PathBuf>,
    allowed_roots: Vec<PathBuf>,
    lsp_trust: LspTrustMode,
    sandboxed: bool,
    default_slice_budget: u32,
    capacity: usize,
    entries: Mutex<VecDeque<(PathBuf, Arc<WorkspaceContext>)>>,
}

impl WorkspacePool {
    /// Creates a bounded `WorkspacePool` with capacity [`WORKSPACE_POOL_CAPACITY`] (`16`).
    ///
    /// When `explicit_default_root` is `None`, no directory (not even `"."`) is opened eagerly.
    ///
    /// # Errors
    ///
    /// Returns [`AxError`] if any `--allow-root` directory cannot be canonicalized, is not a
    /// directory, or if an explicit `--repo` violates `--allow-root` or cannot be opened.
    pub(crate) fn new(
        explicit_default_root: Option<PathBuf>,
        allow_roots: &[PathBuf],
        lsp_trust: LspTrustMode,
        sandboxed: bool,
    ) -> Result<Self, AxError> {
        Self::with_capacity(
            explicit_default_root,
            allow_roots,
            lsp_trust,
            sandboxed,
            WORKSPACE_POOL_CAPACITY,
        )
    }

    /// Creates a bounded `WorkspacePool` with an explicit `capacity` (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`AxError`] if any `--allow-root` or explicit default root fails validation.
    pub(crate) fn with_capacity(
        explicit_default_root: Option<PathBuf>,
        allow_roots: &[PathBuf],
        lsp_trust: LspTrustMode,
        sandboxed: bool,
        capacity: usize,
    ) -> Result<Self, AxError> {
        let bounded_cap = capacity.max(1);
        let mut canonical_allows = Vec::with_capacity(allow_roots.len());
        for root in allow_roots {
            let canonical = std::fs::canonicalize(root).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    AxError::TargetNotFound {
                        target: root.display().to_string(),
                    }
                } else {
                    AxError::ConfinementViolation {
                        path: root.display().to_string(),
                        reason: format!("failed to canonicalize --allow-root directory: {err}"),
                    }
                }
            })?;
            if !canonical.is_dir() {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!("--allow-root path '{}' is not a directory", root.display()),
                });
            }
            if !canonical_allows.contains(&canonical) {
                canonical_allows.push(canonical);
            }
        }

        let mut pool = Self {
            explicit_default_root: None,
            allowed_roots: canonical_allows,
            lsp_trust,
            sandboxed,
            default_slice_budget: MCP_CODE_SLICE_DEFAULT_TOKEN_BUDGET,
            capacity: bounded_cap,
            entries: Mutex::new(VecDeque::with_capacity(bounded_cap)),
        };

        if let Some(default_path) = explicit_default_root {
            let canonical_default = pool.canonicalize_and_check_allowed(&default_path)?;
            let _prewarmed = pool.get_or_open(&canonical_default)?;
            pool.explicit_default_root = Some(canonical_default);
        }

        Ok(pool)
    }

    /// Overrides the server-level default `code_slice` token budget when `Some(budget)` is given.
    #[must_use]
    pub(crate) const fn with_default_slice_budget(mut self, budget: Option<u32>) -> Self {
        if let Some(tokens) = budget {
            self.default_slice_budget = tokens;
        }
        self
    }

    /// Returns the server-level default `code_slice` token budget applied when omitted per call.
    #[must_use]
    pub(crate) const fn default_slice_budget(&self) -> u32 {
        self.default_slice_budget
    }

    /// Returns the canonicalized explicit `--repo` startup default, if one was configured.
    #[must_use]
    pub(crate) fn explicit_default_root(&self) -> Option<&Path> {
        self.explicit_default_root.as_deref()
    }

    /// Resolves `requested`, enforces `--allow-root` confinement on canonicalized paths,
    /// and returns a cached or newly opened [`WorkspaceContext`], promoting it to `MRU`.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if `requested` resolves outside
    ///   `allow_roots`.
    /// - Returns [`AxError::TargetNotFound`] (`exit 6`) if `requested` does not exist.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unexpected OS I/O errors.
    pub(crate) fn get_or_open(&self, requested: &Path) -> Result<Arc<WorkspaceContext>, AxError> {
        let canonical = self.canonicalize_and_check_allowed(requested)?;

        {
            let mut guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(pos) = guard.iter().position(|(key, _)| key == &canonical)
                && let Some((key, ctx)) = guard.remove(pos)
            {
                let cloned = Arc::clone(&ctx);
                guard.push_back((key, ctx));
                drop(guard);
                return Ok(cloned);
            }
        }

        let opened = Arc::new(
            WorkspaceContext::builder(&canonical)
                .with_lsp_trust(self.lsp_trust)
                .with_sandboxed(self.sandboxed)
                .build()?,
        );

        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = guard.iter().position(|(key, _)| key == &canonical)
            && let Some((key, existing)) = guard.remove(pos)
        {
            let cloned = Arc::clone(&existing);
            guard.push_back((key, existing));
            drop(guard);
            return Ok(cloned);
        }

        while guard.len() >= self.capacity {
            let _evicted = guard.pop_front();
        }
        guard.push_back((canonical, Arc::clone(&opened)));
        drop(guard);
        Ok(opened)
    }

    fn canonicalize_and_check_allowed(&self, requested: &Path) -> Result<PathBuf, AxError> {
        match std::fs::canonicalize(requested) {
            Ok(canonical) => {
                self.enforce_allowed(&canonical)?;
                Ok(canonical)
            }
            Err(err) => {
                if !self.allowed_roots.is_empty()
                    && let Some(projected) = project_nonexistent_path(requested)
                {
                    self.enforce_allowed(&projected)?;
                }
                if err.kind() == io::ErrorKind::NotFound {
                    Err(AxError::TargetNotFound {
                        target: requested.display().to_string(),
                    })
                } else {
                    Err(AxError::InternalIoOrIndexError {
                        message: format!(
                            "failed to canonicalize workspace root '{}': {err}",
                            requested.display()
                        ),
                    })
                }
            }
        }
    }

    fn enforce_allowed(&self, canonical: &Path) -> Result<(), AxError> {
        if self.allowed_roots.is_empty() {
            return Ok(());
        }
        if self
            .allowed_roots
            .iter()
            .any(|allowed| canonical.starts_with(allowed))
        {
            Ok(())
        } else {
            Err(AxError::ConfinementViolation {
                path: canonical.display().to_string(),
                reason: format!(
                    "requested workspace root '{}' is outside allowed --allow-root directories",
                    canonical.display()
                ),
            })
        }
    }

    #[cfg(test)]
    fn cached_keys(&self) -> Vec<PathBuf> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let keys = guard.iter().map(|(k, _)| k.clone()).collect();
        drop(guard);
        keys
    }
}

const MAX_PROJECTED_SYMLINK_HOPS: usize = 40;

fn project_nonexistent_path(requested: &Path) -> Option<PathBuf> {
    let abs = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(requested)
    };

    let mut projected = PathBuf::new();
    let mut missing_depth = 0_usize;
    let mut symlink_hops = 0_usize;
    apply_projected_components(&abs, &mut projected, &mut missing_depth, &mut symlink_hops);
    if projected.as_os_str().is_empty() {
        None
    } else {
        Some(projected)
    }
}

fn apply_projected_components(
    path: &Path,
    projected: &mut PathBuf,
    missing_depth: &mut usize,
    symlink_hops: &mut usize,
) {
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                projected.clear();
                projected.push(p.as_os_str());
                *missing_depth = 0;
            }
            Component::RootDir => {
                if !projected
                    .components()
                    .all(|c| matches!(c, Component::Prefix(_)))
                {
                    projected.clear();
                }
                projected.push(comp.as_os_str());
                *missing_depth = 0;
                if let Ok(canon) = std::fs::canonicalize(&*projected) {
                    *projected = canon;
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if *missing_depth > 0 {
                    let _ = projected.pop();
                    *missing_depth = missing_depth.saturating_sub(1);
                    if *missing_depth == 0
                        && let Ok(canon) = std::fs::canonicalize(&*projected)
                    {
                        *projected = canon;
                    }
                } else {
                    let parent_candidate = projected.join(Component::ParentDir.as_os_str());
                    if let Ok(canon) = std::fs::canonicalize(&parent_candidate) {
                        *projected = canon;
                    } else {
                        let _ = projected.pop();
                        if let Ok(canon) = std::fs::canonicalize(&*projected) {
                            *projected = canon;
                        }
                    }
                }
            }
            Component::Normal(part) => {
                if *missing_depth > 0 {
                    projected.push(part);
                    *missing_depth = missing_depth.saturating_add(1);
                    continue;
                }

                let candidate = projected.join(part);
                if let Ok(canon) = std::fs::canonicalize(&candidate) {
                    *projected = canon;
                } else if *symlink_hops < MAX_PROJECTED_SYMLINK_HOPS
                    && let Ok(link_target) = std::fs::read_link(&candidate)
                {
                    *symlink_hops = symlink_hops.saturating_add(1);
                    apply_projected_components(
                        &link_target,
                        projected,
                        missing_depth,
                        symlink_hops,
                    );
                } else {
                    *projected = candidate;
                    *missing_depth = 1;
                }
            }
        }
    }
}

enum WorkspaceResolver<'a> {
    #[cfg(test)]
    Prebuilt {
        ctx: &'a WorkspaceContext,
        fallback_pool: WorkspacePool,
    },
    Pool(&'a WorkspacePool),
}

impl WorkspaceResolver<'_> {
    const fn default_slice_budget(&self) -> u32 {
        match self {
            #[cfg(test)]
            Self::Prebuilt { fallback_pool, .. } => fallback_pool.default_slice_budget(),
            Self::Pool(pool) => pool.default_slice_budget(),
        }
    }
}

fn apply_mcp_default_slice_budget(tool_name: &str, arguments: &mut Value, default_budget: u32) {
    if tool_name == "code_slice" {
        if let Some(map) = arguments.as_object_mut()
            && map.get("token_budget").is_none_or(Value::is_null)
        {
            map.insert("token_budget".to_owned(), Value::from(default_budget));
        }
    } else if tool_name == "batch_tools"
        && let Some(steps) = arguments.get_mut("steps").and_then(Value::as_array_mut)
    {
        for step in steps {
            let is_slice = step
                .get("tool")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "code_slice");
            if is_slice
                && let Some(step_args) = step.get_mut("arguments").and_then(Value::as_object_mut)
                && step_args.get("token_budget").is_none_or(Value::is_null)
            {
                step_args.insert("token_budget".to_owned(), Value::from(default_budget));
            }
        }
    }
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

/// Runs the `FD 1`-pure `MCP` server on standard `stdin`/`stdout` locks backed by a
/// multi-repository [`WorkspacePool`].
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unrecoverable `stdio` I/O errors.
pub(crate) fn serve_mcp_pool_stdio(
    pool: &WorkspacePool,
    registry: &AxToolRegistry,
) -> Result<(), AxError> {
    install_stderr_panic_hook();
    let stdin = io::stdin();
    let reader = BufReader::with_capacity(STDIN_BUFFER_BYTES, stdin.lock());
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    serve_mcp_pool_io(pool, registry, reader, &mut writer)
}

/// Runs the `MCP` JSON-RPC 2.0 server loop over arbitrary buffered `reader` and `writer` streams
/// backed by a bounded multi-workspace [`WorkspacePool`].
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if reading or writing frames fails
/// with an OS I/O error.
pub(crate) fn serve_mcp_pool_io<R: BufRead, W: Write>(
    pool: &WorkspacePool,
    registry: &AxToolRegistry,
    reader: R,
    writer: &mut W,
) -> Result<(), AxError> {
    serve_mcp_with_resolver(&WorkspaceResolver::Pool(pool), registry, reader, writer)
}

/// Runs the `MCP` JSON-RPC 2.0 server loop over arbitrary buffered `reader` and `writer` streams
/// against a pre-opened default [`WorkspaceContext`].
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if reading or writing frames fails
/// with an OS I/O error.
#[cfg(test)]
pub(crate) fn serve_mcp_io<R: BufRead, W: Write>(
    ctx: &WorkspaceContext,
    registry: &AxToolRegistry,
    reader: R,
    writer: &mut W,
) -> Result<(), AxError> {
    let fallback_pool = WorkspacePool::new(None, &[], ctx.lsp_trust(), ctx.is_sandboxed())?;
    let resolver = WorkspaceResolver::Prebuilt { ctx, fallback_pool };
    serve_mcp_with_resolver(&resolver, registry, reader, writer)
}

fn serve_mcp_with_resolver<R: BufRead, W: Write>(
    resolver: &WorkspaceResolver<'_>,
    registry: &AxToolRegistry,
    mut reader: R,
    writer: &mut W,
) -> Result<(), AxError> {
    let mut state = SessionState::default();

    loop {
        match read_next_frame(&mut reader)? {
            FrameReadOutcome::Eof => break,
            FrameReadOutcome::Frame { payload, framing } => {
                if let Some(response) = handle_raw_frame(resolver, registry, &mut state, &payload) {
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
    resolver: &WorkspaceResolver<'_>,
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

    // Handle duplex client JSON-RPC responses (e.g. a `roots/list` result frame).
    if !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error")) {
        if let Some(res_val) = obj.get("result")
            && let Ok(Some(roots)) = extract_client_roots_from_params(res_val)
        {
            state.client_roots = roots;
        }
        return None;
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

    dispatch_method(method, id.as_ref(), &params, resolver, registry, state)
}

fn dispatch_method(
    method: &str,
    id: Option<&Value>,
    params: &Value,
    resolver: &WorkspaceResolver<'_>,
    registry: &AxToolRegistry,
    state: &mut SessionState,
) -> Option<Value> {
    match method {
        "notifications/initialized" => {
            state.initialized = true;
            None
        }
        "notifications/roots/list_changed" => match extract_client_roots_from_params(params) {
            Ok(Some(roots)) => {
                state.client_roots = roots;
                id.map(|req_id| jsonrpc_result(req_id, &json!({})))
            }
            Ok(None) => id.map(|req_id| jsonrpc_result(req_id, &json!({}))),
            Err(err_msg) => {
                id.map(|req_id| jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, &err_msg))
            }
        },
        "roots/set" | "notifications/roots/set" => match extract_client_roots_from_params(params) {
            Ok(Some(roots)) => {
                state.client_roots = roots;
                let roots_json: Vec<String> = state
                    .client_roots
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                id.map(|req_id| jsonrpc_result(req_id, &json!({ "roots": roots_json })))
            }
            Ok(None) => {
                state.client_roots.clear();
                id.map(|req_id| jsonrpc_result(req_id, &json!({ "roots": [] })))
            }
            Err(err_msg) => {
                id.map(|req_id| jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, &err_msg))
            }
        },
        "server/discover" => id.map(|req_id| {
            jsonrpc_result(
                req_id,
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
            state.client_supports_roots = params
                .pointer("/capabilities/roots")
                .is_some_and(|v| !v.is_null());
            match extract_client_roots_from_params(params) {
                Ok(Some(roots)) => state.client_roots = roots,
                Ok(None) => {}
                Err(err_msg) => {
                    return id
                        .map(|req_id| jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, &err_msg));
                }
            }
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let negotiated = negotiate_protocol_version(requested);
            state.negotiated_version = Some(negotiated);
            id.map(|req_id| {
                jsonrpc_result(
                    req_id,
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
        "ping" => id.map(|req_id| jsonrpc_result(req_id, &json!({}))),
        "tools/list" => id.map(|req_id| handle_tools_list(req_id, registry)),
        "tools/call" => {
            id.map(|req_id| handle_tools_call(req_id, resolver, state, registry, params))
        }
        unknown => id.map(|req_id| {
            jsonrpc_error(
                req_id,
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
        Ok(mut specs) => {
            for spec in &mut specs {
                augment_schema_with_optional_repo(&mut spec.input_schema);
            }
            jsonrpc_result(req_id, &json!({ "tools": specs }))
        }
        Err(err) => jsonrpc_error(req_id, JSONRPC_INTERNAL_ERROR, &err.to_string()),
    }
}

fn augment_schema_with_optional_repo(schema: &mut Value) {
    let Some(schema_obj) = schema.as_object_mut() else {
        return;
    };
    let props_entry = schema_obj
        .entry("properties".to_owned())
        .or_insert_with(|| json!({}));
    if let Some(props_obj) = props_entry.as_object_mut() {
        props_obj.entry("repo".to_owned()).or_insert_with(|| {
            json!({
                "type": "string",
                "description": "Optional workspace/repository root directory path. Overrides session default root for multi-repository MCP usage."
            })
        });
    }
}

fn handle_tools_call(
    req_id: &Value,
    resolver: &WorkspaceResolver<'_>,
    state: &SessionState,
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

    let mut args_map = match params_obj.get("arguments") {
        None | Some(Value::Null) => serde_json::Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => {
            return jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                "tools/call \"arguments\" must be a JSON object",
            );
        }
    };

    let explicit_repo = match args_map.remove("repo") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw_repo)) => {
            let trimmed = raw_repo.trim();
            if trimmed.is_empty() {
                return jsonrpc_error(
                    req_id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call \"repo\" argument must not be empty",
                );
            }
            match parse_file_uri_or_path(trimmed) {
                Ok(path) => Some(path),
                Err(msg) => return jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, &msg),
            }
        }
        Some(_) => {
            return jsonrpc_error(
                req_id,
                JSONRPC_INVALID_PARAMS,
                "tools/call \"repo\" argument must be a string",
            );
        }
    };

    let mut cleaned_arguments = Value::Object(args_map);

    // Validate tool existence and strict `#[serde(deny_unknown_fields)]` schema prior to
    // opening or touching any workspace directory on disk.
    if let Err(AxError::SchemaOrUsageValidation { message }) =
        registry.validate_arguments(tool_name, &cleaned_arguments)
    {
        return jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, &message);
    }

    apply_mcp_default_slice_budget(
        tool_name,
        &mut cleaned_arguments,
        resolver.default_slice_budget(),
    );

    let target_ctx =
        match resolve_target_workspace(req_id, resolver, state, explicit_repo.as_deref()) {
            Ok(ws) => ws,
            Err(err_frame) => return err_frame,
        };

    execute_against_context(
        req_id,
        target_ctx.as_ref(),
        registry,
        tool_name,
        cleaned_arguments,
    )
}

#[cfg(test)]
enum ResolvedWorkspace<'a> {
    Borrowed(&'a WorkspaceContext),
    Pooled(Arc<WorkspaceContext>),
}

#[cfg(test)]
impl AsRef<WorkspaceContext> for ResolvedWorkspace<'_> {
    fn as_ref(&self) -> &WorkspaceContext {
        match self {
            Self::Borrowed(ctx) => ctx,
            Self::Pooled(arc) => arc.as_ref(),
        }
    }
}

#[cfg(not(test))]
enum ResolvedWorkspace {
    Pooled(Arc<WorkspaceContext>),
}

#[cfg(not(test))]
impl AsRef<WorkspaceContext> for ResolvedWorkspace {
    fn as_ref(&self) -> &WorkspaceContext {
        match self {
            Self::Pooled(arc) => arc.as_ref(),
        }
    }
}

#[cfg(test)]
type ResolvedWs<'a> = ResolvedWorkspace<'a>;
#[cfg(not(test))]
type ResolvedWs<'a> = ResolvedWorkspace;

fn resolve_target_workspace<'a>(
    req_id: &Value,
    resolver: &'a WorkspaceResolver<'a>,
    state: &SessionState,
    explicit_repo: Option<&Path>,
) -> Result<ResolvedWs<'a>, Value> {
    match resolver {
        #[cfg(test)]
        WorkspaceResolver::Prebuilt { ctx, fallback_pool } => {
            if let Some(repo_path) = explicit_repo {
                return fallback_pool
                    .get_or_open(repo_path)
                    .map(ResolvedWorkspace::Pooled)
                    .map_err(|err| format_domain_or_param_error(req_id, &err));
            }
            match state.client_roots.as_slice() {
                [] => Ok(ResolvedWorkspace::Borrowed(ctx)),
                [single] => fallback_pool
                    .get_or_open(single)
                    .map(ResolvedWorkspace::Pooled)
                    .map_err(|err| format_domain_or_param_error(req_id, &err)),
                many => Err(ambiguous_client_roots_error(req_id, many)),
            }
        }
        WorkspaceResolver::Pool(pool) => {
            // Tier 1: Explicit `"repo"` argument in `tools/call`.
            if let Some(repo_path) = explicit_repo {
                return pool
                    .get_or_open(repo_path)
                    .map(ResolvedWorkspace::Pooled)
                    .map_err(|err| format_domain_or_param_error(req_id, &err));
            }

            // Tier 2: Active client root from `SessionState.client_roots`.
            match state.client_roots.as_slice() {
                [single] => {
                    return pool
                        .get_or_open(single)
                        .map(ResolvedWorkspace::Pooled)
                        .map_err(|err| format_domain_or_param_error(req_id, &err));
                }
                [] => {}
                many => return Err(ambiguous_client_roots_error(req_id, many)),
            }

            // Tier 3: Explicit `--repo <PATH>` passed on CLI startup.
            if let Some(default_root) = pool.explicit_default_root() {
                return pool
                    .get_or_open(default_root)
                    .map(ResolvedWorkspace::Pooled)
                    .map_err(|err| format_domain_or_param_error(req_id, &err));
            }

            // Tier 4: Current working directory `.` fallback.
            pool.get_or_open(Path::new("."))
                .map(ResolvedWorkspace::Pooled)
                .map_err(|err| format_domain_or_param_error(req_id, &err))
        }
    }
}

fn ambiguous_client_roots_error(req_id: &Value, roots: &[PathBuf]) -> Value {
    let listed: Vec<String> = roots.iter().map(|p| p.display().to_string()).collect();
    jsonrpc_error(
        req_id,
        JSONRPC_INVALID_PARAMS,
        &format!(
            "multiple client workspace roots are active ([{}]); pass an explicit \"repo\" argument in tools/call to select the target repository",
            listed.join(", ")
        ),
    )
}

fn format_domain_or_param_error(req_id: &Value, err: &AxError) -> Value {
    if let AxError::SchemaOrUsageValidation { message } = err {
        jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, message)
    } else {
        let serialized = serialize_ax_error_json(err);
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

fn execute_against_context(
    req_id: &Value,
    ctx: &WorkspaceContext,
    registry: &AxToolRegistry,
    tool_name: &str,
    arguments: Value,
) -> Value {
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
        Err(err) => format_domain_or_param_error(req_id, &err),
    }
}

/// Extracts optional client workspace roots from `initialize`, `roots/set`,
/// `notifications/roots/list_changed`, or duplex `roots/list` result objects.
fn extract_client_roots_from_params(params: &Value) -> Result<Option<Vec<PathBuf>>, String> {
    let Some(obj) = params.as_object() else {
        return Ok(None);
    };

    if let Some(roots_val) = obj.get("roots")
        && !roots_val.is_null()
    {
        let arr = roots_val
            .as_array()
            .ok_or_else(|| "invalid \"roots\" parameter: expected JSON array".to_owned())?;
        return parse_root_entries_array(arr).map(Some);
    }

    if let Some(folders_val) = obj.get("workspaceFolders")
        && !folders_val.is_null()
    {
        let arr = folders_val.as_array().ok_or_else(|| {
            "invalid \"workspaceFolders\" parameter: expected JSON array".to_owned()
        })?;
        return parse_root_entries_array(arr).map(Some);
    }

    if let Some(root_uri_val) = obj.get("rootUri") {
        if root_uri_val.is_null() {
            return Ok(Some(Vec::new()));
        }
        let raw_uri = root_uri_val
            .as_str()
            .ok_or_else(|| "invalid \"rootUri\" parameter: expected string or null".to_owned())?;
        if raw_uri.trim().is_empty() {
            return Ok(Some(Vec::new()));
        }
        return Ok(Some(vec![parse_file_uri_or_path(raw_uri)?]));
    }

    if let Some(root_path_val) = obj.get("rootPath") {
        if root_path_val.is_null() {
            return Ok(Some(Vec::new()));
        }
        let raw_path = root_path_val
            .as_str()
            .ok_or_else(|| "invalid \"rootPath\" parameter: expected string or null".to_owned())?;
        if raw_path.trim().is_empty() {
            return Ok(Some(Vec::new()));
        }
        return Ok(Some(vec![parse_file_uri_or_path(raw_path)?]));
    }

    Ok(None)
}

fn parse_root_entries_array(entries: &[Value]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = if let Some(s) = entry.as_str() {
            s
        } else if let Some(uri) = entry.get("uri").and_then(Value::as_str) {
            uri
        } else {
            return Err(
                "invalid root entry: expected object with string \"uri\" or URI string".to_owned(),
            );
        };
        let path = parse_file_uri_or_path(raw)?;
        if !out.contains(&path) {
            out.push(path);
        }
    }
    Ok(out)
}

/// Parses a `file://` URI (with percent-decoding, `localhost` authority, and Windows drive-path
/// normalization) or a direct filesystem path into a [`PathBuf`].
pub(crate) fn parse_file_uri_or_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("workspace root path or URI must not be empty".to_owned());
    }
    if trimmed.contains('\0') {
        return Err("workspace root path or URI must not contain NUL bytes".to_owned());
    }

    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file://"))
    {
        let after_scheme = trimmed.get(7..).unwrap_or("");
        let raw_path = if after_scheme.starts_with('/') {
            after_scheme
        } else if after_scheme
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case("localhost/"))
        {
            after_scheme.get(9..).unwrap_or("/")
        } else if has_windows_drive_prefix(after_scheme) {
            after_scheme
        } else {
            return Err(format!(
                "unsupported non-local authority in file URI '{trimmed}'"
            ));
        };

        let decoded = percent_decode_utf8(raw_path)?;
        if decoded.contains('\0') {
            return Err("decoded file URI must not contain NUL bytes".to_owned());
        }

        // Normalize `/C:/work/...` -> `C:/work/...` for Windows drive URIs.
        let normalized =
            if decoded.starts_with('/') && decoded.get(1..).is_some_and(has_windows_drive_prefix) {
                decoded.get(1..).unwrap_or(&decoded)
            } else {
                decoded.as_str()
            };

        if normalized.is_empty() {
            return Err(format!("file URI '{trimmed}' resolved to an empty path"));
        }
        return Ok(PathBuf::from(normalized));
    }

    if trimmed.contains("://") {
        return Err(format!(
            "unsupported URI scheme in '{trimmed}'; expected file:// URI or filesystem path"
        ));
    }

    Ok(PathBuf::from(trimmed))
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && (bytes.len() == 2 || matches!(bytes.get(2), Some(b'/' | b'\\')))
}

fn percent_decode_utf8(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;

    while let Some(&b) = bytes.get(idx) {
        if b == b'%' {
            let hi = bytes
                .get(idx.saturating_add(1))
                .copied()
                .and_then(decode_hex_nibble)
                .ok_or_else(|| format!("malformed percent-encoding in URI path '{input}'"))?;
            let lo = bytes
                .get(idx.saturating_add(2))
                .copied()
                .and_then(decode_hex_nibble)
                .ok_or_else(|| format!("malformed percent-encoding in URI path '{input}'"))?;
            out.push((hi << 4) | lo);
            idx = idx.saturating_add(3);
        } else {
            out.push(b);
            idx = idx.saturating_add(1);
        }
    }

    String::from_utf8(out)
        .map_err(|err| format!("percent-decoded URI path is not valid UTF-8: {err}"))
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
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
    use std::path::PathBuf;
    use std::sync::Arc;

    use aemacs_index::{AxError, AxToolRegistry, LspTrustMode, WorkspaceContext};
    use serde_json::{Value, json};

    use super::{
        MAX_JSONRPC_FRAME_BYTES, SUPPORTED_PROTOCOL_VERSIONS, WorkspacePool,
        negotiate_protocol_version, parse_file_uri_or_path, serve_mcp_io, serve_mcp_pool_io,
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

    #[test]
    fn file_uri_parser_handles_percent_encoding_localhost_and_windows_drives()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            parse_file_uri_or_path("file:///tmp/my%20workspace/alpha")?,
            PathBuf::from("/tmp/my workspace/alpha")
        );
        assert_eq!(
            parse_file_uri_or_path("file://localhost/tmp/repo")?,
            PathBuf::from("/tmp/repo")
        );
        assert_eq!(
            parse_file_uri_or_path("file:///C:/work/project")?,
            PathBuf::from("C:/work/project")
        );
        assert_eq!(
            parse_file_uri_or_path("file:///c%3A/work/project")?,
            PathBuf::from("c:/work/project")
        );
        assert_eq!(
            parse_file_uri_or_path("file:///tmp/%E6%97%A5%E6%9C%AC%E8%AA%9E")?,
            PathBuf::from("/tmp/日本語")
        );
        assert!(parse_file_uri_or_path("file:///tmp/bad%00null").is_err());
        assert!(parse_file_uri_or_path("https://example.invalid/repo").is_err());
        assert!(parse_file_uri_or_path("   ").is_err());
        Ok(())
    }

    #[test]
    fn workspace_pool_enforces_lazy_open_lru_eviction_and_allow_root_confinement()
    -> Result<(), Box<dyn std::error::Error>> {
        let sandbox = tempfile::tempdir()?;
        let allowed_base = sandbox.path().join("allowed");
        let outside_dir = sandbox.path().join("outside");
        let repo_a = allowed_base.join("repo_a");
        let repo_b = allowed_base.join("repo_b");
        let repo_c = allowed_base.join("repo_c");
        for dir in [&repo_a, &repo_b, &repo_c, &outside_dir] {
            std::fs::create_dir_all(dir)?;
        }

        let pool = WorkspacePool::with_capacity(
            None,
            std::slice::from_ref(&allowed_base),
            LspTrustMode::Untrusted,
            true,
            2,
        )?;
        // Lazy startup when `--repo` was omitted: zero eagerly opened workspaces!
        assert_eq!(pool.cached_keys().len(), 0);
        assert!(pool.explicit_default_root().is_none());

        let ctx_a1 = pool.get_or_open(&repo_a)?;
        let ctx_a2 = pool.get_or_open(&repo_a)?;
        assert!(Arc::ptr_eq(&ctx_a1, &ctx_a2));
        assert!(ctx_a1.is_sandboxed());
        assert_eq!(pool.cached_keys().len(), 1);

        let _ctx_b = pool.get_or_open(&repo_b)?;
        // Touch `repo_a` so `repo_b` becomes LRU and gets evicted when `repo_c` opens.
        let _ctx_a3 = pool.get_or_open(&repo_a)?;
        let _ctx_c = pool.get_or_open(&repo_c)?;
        let keys = pool.cached_keys();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], std::fs::canonicalize(&repo_a)?);
        assert_eq!(keys[1], std::fs::canonicalize(&repo_c)?);

        // Existing directory outside `--allow-root` fails closed with ConfinementViolation (exit 3).
        let denied_existing = pool.get_or_open(&outside_dir);
        assert!(matches!(
            denied_existing,
            Err(AxError::ConfinementViolation { .. })
        ));

        // Nonexistent directory outside `--allow-root` also fails closed with ConfinementViolation
        // (preventing filesystem existence probing outside allowed roots).
        let denied_missing = pool.get_or_open(&outside_dir.join("nonexistent_probe"));
        assert!(matches!(
            denied_missing,
            Err(AxError::ConfinementViolation { .. })
        ));

        Ok(())
    }

    #[test]
    fn dynamic_multi_repo_mcp_session_resolves_tiers_and_augments_tool_schemas()
    -> Result<(), Box<dyn std::error::Error>> {
        let sandbox = tempfile::tempdir()?;
        let allowed = sandbox.path().join("allowed");
        let alpha_dir = allowed.join("alpha");
        let beta_dir = allowed.join("beta");
        std::fs::create_dir_all(alpha_dir.join("src"))?;
        std::fs::create_dir_all(beta_dir.join("docs"))?;

        std::fs::write(
            alpha_dir.join("src/alpha.rs"),
            "pub fn alpha() -> u32 { 1 }\n",
        )?;
        std::fs::write(
            beta_dir.join("docs/roadmap.org"),
            "* OPEN [#A] Milestone [0/2] :core:\nInitial body.\n",
        )?;

        let pool = WorkspacePool::new(
            None,
            std::slice::from_ref(&allowed),
            LspTrustMode::Untrusted,
            false,
        )?;
        assert_eq!(pool.cached_keys().len(), 0);

        let alpha_uri = format!("file://{}", alpha_dir.display());
        let beta_root = beta_dir.display().to_string();

        let requests = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "rootUri": alpha_uri,
                    "capabilities": { "roots": { "listChanged": true } }
                }
            }),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_files", "arguments": {} }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "inspect_doc",
                    "arguments": {
                        "repo": beta_root,
                        "path": "docs/roadmap.org",
                        "outline_only": true
                    }
                }
            }),
        ];

        let mut wire_in = String::new();
        for req in &requests {
            wire_in.push_str(&serde_json::to_string(req)?);
            wire_in.push('\n');
        }

        let registry = AxToolRegistry::default();
        let mut wire_out = Vec::new();
        serve_mcp_pool_io(
            &pool,
            &registry,
            Cursor::new(wire_in.as_bytes()),
            &mut wire_out,
        )?;

        let frames: Vec<Value> = String::from_utf8(wire_out)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(frames.len(), 4);

        let tools = frames[1]["result"]["tools"]
            .as_array()
            .ok_or("missing tools array")?;
        assert_eq!(tools.len(), 16);
        for tool in tools {
            assert_eq!(
                tool.pointer("/inputSchema/properties/repo/type"),
                Some(&json!("string"))
            );
        }

        assert!(
            frames[2]["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|t| t.contains("src/alpha.rs"))
        );
        assert_eq!(
            frames[3].pointer("/result/structuredContent/sections/0/heading_path"),
            Some(&json!(["Milestone"]))
        );
        assert!(
            frames[3]
                .pointer("/result/structuredContent/sha256")
                .and_then(Value::as_str)
                .is_some_and(|sha| sha.len() == 64)
        );
        Ok(())
    }

    #[test]
    fn dynamic_multi_repo_mcp_enforces_roots_ambiguity_and_confinement()
    -> Result<(), Box<dyn std::error::Error>> {
        let sandbox = tempfile::tempdir()?;
        let allowed = sandbox.path().join("allowed");
        let alpha_dir = allowed.join("alpha");
        let beta_dir = allowed.join("beta");
        let forbidden = sandbox.path().join("forbidden");
        std::fs::create_dir_all(&alpha_dir)?;
        std::fs::create_dir_all(&beta_dir)?;
        std::fs::create_dir_all(&forbidden)?;
        std::fs::write(beta_dir.join("note.md"), "# Note\nBody.\n")?;

        let pool = WorkspacePool::new(
            None,
            std::slice::from_ref(&allowed),
            LspTrustMode::Untrusted,
            false,
        )?;

        let alpha_uri = format!("file://{}", alpha_dir.display());
        let beta_uri = format!("file://{}", beta_dir.display());
        let alpha_root = alpha_dir.display().to_string();
        let forbidden_root = forbidden.display().to_string();

        let requests = [
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "roots/set",
                "params": { "roots": [{ "uri": alpha_uri }, { "uri": beta_uri }] }
            }),
            json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "list_files", "arguments": {} }
            }),
            json!({
                "jsonrpc": "2.0", "method": "notifications/roots/list_changed",
                "params": { "roots": [{ "uri": beta_uri }] }
            }),
            json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "list_files", "arguments": {} }
            }),
            json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "list_files", "arguments": { "repo": forbidden_root } }
            }),
            json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": { "name": "list_files", "arguments": { "repo": alpha_root, "unknownKey": true } }
            }),
        ];

        let frames = run_pool_ndjson_requests(&pool, &requests)?;
        assert_eq!(frames.len(), 5);
        assert_eq!(frames[1]["error"]["code"], json!(-32602));
        assert!(
            frames[2]["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|t| t.contains("note.md"))
        );
        assert_eq!(frames[3]["result"]["isError"], json!(true));
        let conf_err: Value = serde_json::from_str(
            frames[3]["result"]["content"][0]["text"]
                .as_str()
                .ok_or("missing confinement error JSON")?,
        )?;
        assert_eq!(conf_err["code"], json!("AX_ERR_CONFINEMENT"));
        assert_eq!(conf_err["exit_code"], json!(3));
        assert_eq!(frames[4]["error"]["code"], json!(-32602));
        Ok(())
    }

    fn run_pool_ndjson_requests(
        pool: &WorkspacePool,
        requests: &[Value],
    ) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
        let mut wire_in = String::new();
        for req in requests {
            wire_in.push_str(&serde_json::to_string(req)?);
            wire_in.push('\n');
        }
        let registry = AxToolRegistry::default();
        let mut wire_out = Vec::new();
        serve_mcp_pool_io(
            pool,
            &registry,
            Cursor::new(wire_in.as_bytes()),
            &mut wire_out,
        )?;
        let frames = String::from_utf8(wire_out)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(frames)
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_dir_traversal_does_not_leak_outside_existence_oracle()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let sandbox = tempfile::tempdir()?;
        let allowed = sandbox.path().join("allowed");
        let outside = sandbox.path().join("outside");
        let outside_sub = outside.join("sub");
        let outside_existing = outside.join("existing_repo");
        std::fs::create_dir_all(&allowed)?;
        std::fs::create_dir_all(&outside_sub)?;
        std::fs::create_dir_all(&outside_existing)?;

        // Symlink inside `allowed` pointing outside `--allow-root`.
        let escape_link = allowed.join("escape_link");
        symlink(&outside_sub, &escape_link)?;

        // Dangling symlink inside `allowed` also pointing outside `--allow-root`.
        let dangling_link = allowed.join("dangling_link");
        symlink(outside.join("missing_sub"), &dangling_link)?;

        let pool = WorkspacePool::new(
            None,
            std::slice::from_ref(&allowed),
            LspTrustMode::Untrusted,
            false,
        )?;

        // Both existing and non-existent probes outside `--allow-root` traversed via
        // `symlink/..` MUST fail identically with `AX_ERR_CONFINEMENT` (exit 3), never
        // `AX_ERR_TARGET_NOT_FOUND` (exit 6).
        let probe_existing = escape_link.join("..").join("existing_repo");
        let probe_missing = escape_link.join("..").join("nonexistent_secret_probe");
        let probe_dangling = dangling_link.join("..").join("nonexistent_secret_probe");
        let probe_climb_out = allowed
            .join("missing_inner")
            .join("..")
            .join("..")
            .join("outside")
            .join("nonexistent_secret_probe");

        for probe in [
            &probe_existing,
            &probe_missing,
            &probe_dangling,
            &probe_climb_out,
        ] {
            let Err(err) = pool.get_or_open(probe) else {
                return Err(format!("expected confinement error for {}", probe.display()).into());
            };
            assert_eq!(
                err.code(),
                aemacs_index::error::AxErrorCode::AxErrConfinement,
                "expected AX_ERR_CONFINEMENT for {}, got {err:?}",
                probe.display()
            );
            assert_eq!(err.exit_code(), 3);
        }

        // Genuine missing directory strictly inside `--allow-root` still returns TargetNotFound (exit 6).
        let inside_missing = allowed.join("missing_inner_repo");
        let Err(inside_err) = pool.get_or_open(&inside_missing) else {
            return Err("expected TargetNotFound for missing repo inside allowed root".into());
        };
        assert_eq!(
            inside_err.code(),
            aemacs_index::error::AxErrorCode::AxErrNotFound
        );
        assert_eq!(inside_err.exit_code(), 6);

        Ok(())
    }
}
