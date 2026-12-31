//! `SCIP` protobuf ingestion, semantic backend abstraction, and causal
//! program-slicing semantics.
//!
//! # Security & Confinement
//!
//! - Untrusted `.scip` payloads must pass [`validate_scip_wire_bounds`] (or
//!   [`decode_scip_index`]) before `prost` decoding, enforcing byte-size and recursion limits.
//! - Headless `LSP` spawning via [`HeadlessLspBackend`] is gated by
//!   [`crate::types::LspTrustMode`] and scrubs secret environment keys via
//!   [`build_scrubbed_lsp_env`].
//!
//! # Complexity / Invariants
//!
//! - Causal slicing bounds traversal depth between [`CODE_SLICE_MIN_DEPTH`] and
//!   [`CODE_SLICE_MAX_DEPTH`] and labels every emitted edge with its [`ProvenanceTier`].

pub mod lsp;
pub mod lsp_protocol;
pub mod scip;
pub mod scip_proto;
pub mod slice;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::context::WorkspaceContext;
use crate::error::AxError;
use crate::tools::contracts::{CausalEdge, SliceDirection, TypeStubRecord};
use crate::types::{LanguageId, LineRange, ProvenanceTier, RelPath, SymbolKind};

pub use lsp::{
    HeadlessLspBackend, build_scrubbed_lsp_env, canonical_lsp_server_name, effective_is_sandboxed,
    effective_lsp_trust_mode, filter_trusted_path_dirs, is_scrubbed_secret_env_key,
    is_typescript_native_lsp_version, lsp_initialization_options,
    lsp_initialization_options_with_sandbox, lsp_language_id, lsp_server_args,
    lsp_server_args_for_executable, resolve_trusted_binary_on_path, resolve_trusted_lsp_binary,
};
pub use lsp_protocol::{
    LSP_INIT_TIMEOUT_MS, LSP_REQUEST_TIMEOUT_MS, LspJsonRpcClient, LspLocation, LspPosition,
    LspRange, MAX_JSONRPC_FRAME_BYTES, ScopedChildProcess, encode_lsp_frame, file_uri_to_rel_path,
    path_to_file_uri, read_lsp_frame, write_lsp_frame,
};
pub use scip::{SCIP_INDEX_CANDIDATE_PATHS, ScipBackend};
pub use scip_proto::{
    SCIP_MAX_DOCUMENT_MESSAGE_BYTES, SCIP_MAX_PROTOBUF_RECURSION_DEPTH, SCIP_MAX_TOTAL_INDEX_BYTES,
    SCIP_SYMBOL_ROLE_DEFINITION, ScipDocument, ScipIndex, ScipMetadata, ScipOccurrence,
    ScipRelationship, ScipSymbolInformation, ScipToolInfo, decode_scip_index, is_scip_definition,
    scip_range_to_line_range, validate_scip_wire_bounds, validate_scip_wire_bounds_with_limits,
};
pub use slice::{
    CODE_SLICE_DEFAULT_TOKEN_BUDGET, CODE_SLICE_MAX_DEPTH, CODE_SLICE_MIN_DEPTH,
    MCP_CODE_SLICE_DEFAULT_TOKEN_BUDGET, execute_code_slice,
};

/// Canonical symbol resolution returned by a [`SemanticBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedSemanticSymbol {
    /// Workspace-relative defining file path.
    pub path: RelPath,
    /// Programming language of the defining file.
    pub language: LanguageId,
    /// Unqualified symbol identifier.
    pub name: String,
    /// Fully qualified symbol name.
    pub qualified_name: String,
    /// Structural symbol category.
    pub kind: SymbolKind,
    /// 1-based inclusive defining line range.
    pub range: LineRange,
    /// Rendered declaration signature stub.
    pub signature: String,
}

/// Pluggable semantic analysis provider supplying symbol resolution, directed
/// call edges, and boundary type stubs for causal slicing.
///
/// Upstream hosts (such as `Æmacs`) may implement this trait in-process and attach it
/// via [`crate::WorkspaceContextBuilder::with_semantic_backend`] to avoid spawning
/// external `LSP` subprocesses.
///
/// # Security & Confinement
///
/// - Implementations must return workspace-relative [`RelPath`] values and must not
///   escape the workspace root held by `ctx`.
///
/// # Complexity / Invariants
///
/// - Required to be `Send + Sync + Debug` so a single shared [`WorkspaceContext`] can
///   serve concurrent slicing requests deterministically.
pub trait SemanticBackend: Send + Sync + std::fmt::Debug {
    /// Returns the stable machine-readable backend identifier (e.g., `"scip"`).
    fn backend_name(&self) -> &'static str;

    /// Returns the [`ProvenanceTier`] assigned to edges emitted by this backend.
    fn provenance_tier(&self) -> ProvenanceTier;

    /// Returns `true` when this backend can analyze `lang`.
    fn supports_language(&self, lang: LanguageId) -> bool;

    /// Resolves `symbol` (with an optional workspace-relative file hint) to its
    /// canonical [`ResolvedSemanticSymbol`].
    ///
    /// # Errors
    ///
    /// Returns an [`AxError`] if the underlying semantic index is unavailable,
    /// violates confinement, fails wire-bounds validation, or encounters I/O errors.
    fn resolve_symbol(
        &self,
        ctx: &WorkspaceContext,
        symbol: &str,
        file_hint: Option<&RelPath>,
    ) -> Result<Option<ResolvedSemanticSymbol>, AxError>;

    /// Extracts directed incoming, outgoing, or bidirectional [`CausalEdge`]s
    /// connected to `focal`.
    ///
    /// # Errors
    ///
    /// Returns an [`AxError`] if the underlying semantic index cannot be loaded
    /// or validated.
    fn call_edges(
        &self,
        ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
        direction: SliceDirection,
    ) -> Result<Vec<CausalEdge>, AxError>;

    /// Extracts minimal [`TypeStubRecord`] boundary types referenced by `focal`.
    ///
    /// # Errors
    ///
    /// Returns an [`AxError`] if the underlying semantic index cannot be loaded
    /// or validated.
    fn boundary_types(
        &self,
        ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
    ) -> Result<Vec<TypeStubRecord>, AxError>;
}
