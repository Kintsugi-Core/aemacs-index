#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! `aemacs-index` — Zero-GUI, deterministic 4-layer code-intelligence,
//! structural graph ranking (Personalized `PageRank` & Leiden clustering),
//! `SCIP`/`LSP` causal program slicing, and crash-atomic `AST` refactoring engine.
//!
//! Dual-licensed under `MIT OR Apache-2.0` for standalone `CLI`/`MCP` execution
//! and zero-`IPC` upstream embedding (for example, inside `Æmacs`).
//!
//! # Architecture (4 Deterministic Layers)
//!
//! 1. **Layer 1 — Syntax & Structure ([`syntax`], [`search`], [`doc`]):**
//!    Multi-language `tree-sitter` parsing across all [`LanguageId`] variants,
//!    error-tolerant `AST` extraction, zero-error re-parseable skeleton projection,
//!    linear-time heap-buffered search, and bounded `.odt`/`.docx`/`.pdf` inspection.
//! 2. **Layer 2 — Graph & Context Packing ([`graph`], [`pack`], [`token`]):**
//!    Chiral Personalized `PageRank` (`PPR`) with Neumaier summation and Aitken
//!    acceleration, deterministic CPM-Leiden community clustering, modified `CELF`
//!    knapsack packing, and table-free `O(N)` token estimation.
//! 3. **Layer 3 — Causal Semantic Slicing ([`semantic`]):**
//!    `protoc`-free `SCIP` protobuf ingestion with mandatory pre-decode wire-bounds
//!    validation, trust-gated headless `LSP` client support, and the pluggable
//!    [`SemanticBackend`] trait for in-process host language-server bridges.
//! 4. **Layer 4 — Pure Mutation & Crash-Atomic Persistence ([`mutate`], [`fs`], [`store`]):**
//!    Pure in-memory `AST`/`CST` rewriting, capability-confined workspace I/O
//!    (`cap-std`), protected metadata write barriers, `AXJ1` undo journaling, and
//!    content-addressed `BLAKE3`/`LZ4`/`postcard` storage under `.aemacs-index/`.
//!
//! # Security & Confinement
//!
//! - Enforces `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]` crate-wide.
//! - Rejects `unwrap`/`expect`/`panic` in production code; every fallible operation
//!   returns a typed [`AxError`] mapped to stable exit codes (`1..=8`).
//! - Confines all workspace file access through capability handles in [`fs::ConfinedWorkspace`]
//!   and rejects traversal, NUL bytes, drive/UNC prefixes, and protected metadata
//!   (`.git`, `.jj`, `.hg`, `.aemacs-index`) via [`RelPath::parse`].
//! - Never spawns threads or writes to `.aemacs-index/` during [`WorkspaceContext::open`]
//!   or [`WorkspaceContextBuilder::build`].
//!
//! # Complexity / Invariants
//!
//! - Tool dispatch through [`AxToolRegistry`] preserves deterministic registration
//!   order and enforces strict `#[serde(deny_unknown_fields)]` input validation.
//! - All ranking, hashing, diffing, skeleton projection, and token estimation routines
//!   are deterministic across platforms and `rayon` scheduling orders.
//!
//! # Upstream Embedding Example
//!
//! The following runnable example constructs a [`WorkspaceContext`] over a scoped
//! `tempfile::tempdir()` workspace, wires a custom [`SemanticBackend`] and
//! [`OnFileModified`] post-commit callback, and executes `write_file` through
//! [`AxToolRegistry`]:
//!
//! ```
//! use std::path::PathBuf;
//! use std::sync::{Arc, Mutex};
//!
//! use aemacs_index::tools::contracts::{CausalEdge, SliceDirection, TypeStubRecord};
//! use aemacs_index::{
//!     AxError, AxToolRegistry, LanguageId, OnFileModified, ProvenanceTier, RelPath,
//!     ResolvedSemanticSymbol, SemanticBackend, WorkspaceContext,
//! };
//!
//! #[derive(Debug)]
//! struct HostBackend;
//!
//! impl SemanticBackend for HostBackend {
//!     fn backend_name(&self) -> &'static str {
//!         "host-bridge"
//!     }
//!
//!     fn provenance_tier(&self) -> ProvenanceTier {
//!         ProvenanceTier::LspVerified
//!     }
//!
//!     fn supports_language(&self, lang: LanguageId) -> bool {
//!         lang == LanguageId::Rust
//!     }
//!
//!     fn resolve_symbol(
//!         &self,
//!         _ctx: &WorkspaceContext,
//!         _symbol: &str,
//!         _file_hint: Option<&RelPath>,
//!     ) -> Result<Option<ResolvedSemanticSymbol>, AxError> {
//!         Ok(None)
//!     }
//!
//!     fn call_edges(
//!         &self,
//!         _ctx: &WorkspaceContext,
//!         _focal: &ResolvedSemanticSymbol,
//!         _direction: SliceDirection,
//!     ) -> Result<Vec<CausalEdge>, AxError> {
//!         Ok(Vec::new())
//!     }
//!
//!     fn boundary_types(
//!         &self,
//!         _ctx: &WorkspaceContext,
//!         _focal: &ResolvedSemanticSymbol,
//!     ) -> Result<Vec<TypeStubRecord>, AxError> {
//!         Ok(Vec::new())
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let temp = tempfile::tempdir()?;
//! let modified: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
//! let modified_hook = Arc::clone(&modified);
//! let hook: OnFileModified = Arc::new(move |rel_path| {
//!     if let Ok(mut guard) = modified_hook.lock() {
//!         guard.push(rel_path.to_path_buf());
//!     }
//! });
//!
//! let ctx = WorkspaceContext::builder(temp.path())
//!     .with_semantic_backend(Arc::new(HostBackend))
//!     .with_on_file_modified(hook)
//!     .with_sandboxed(true)
//!     .build()?;
//!
//! assert_eq!(
//!     ctx.host_semantic_backend().map(|b| b.backend_name()),
//!     Some("host-bridge")
//! );
//! assert!(!ctx.is_rayon_pool_initialized());
//!
//! let registry = AxToolRegistry::wave3();
//! let _result = registry.call_json(
//!     &ctx,
//!     "write_file",
//!     serde_json::json!({
//!         "path": "src/lib.rs",
//!         "content": "pub fn answer() -> u32 { 42 }\n",
//!         "mode": "create_new"
//!     }),
//! )?;
//!
//! let seen = modified.lock().map_err(|_| "mutex poisoned")?.clone();
//! assert_eq!(seen, vec![PathBuf::from("src/lib.rs")]);
//! # Ok(())
//! # }
//! ```

pub mod context;
pub mod doc;
pub mod error;
pub mod fs;
pub mod graph;
pub mod mutate;
pub mod pack;
pub mod search;
pub mod semantic;
pub mod store;
pub mod syntax;
pub mod token;
pub mod tools;
pub mod types;

pub use context::{OnFileModified, WorkspaceContext, WorkspaceContextBuilder};
pub use error::{AxError, AxErrorCode};
pub use semantic::{
    CODE_SLICE_DEFAULT_TOKEN_BUDGET, HeadlessLspBackend, MCP_CODE_SLICE_DEFAULT_TOKEN_BUDGET,
    ResolvedSemanticSymbol, ScipBackend, SemanticBackend,
};
pub use token::{estimate_tokens, smoothed_celf_cost};
pub use tools::{
    ALL_TOOL_DESCRIPTORS, AxTool, AxToolDescriptor, AxToolRegistry, McpToolAnnotations,
    McpToolSpec, ToolCallResult,
};
pub use types::{
    CommunityId, DeliveryWave, EdgeKind, LanguageId, LineRange, LspTrustMode, NodeId,
    ProvenanceTier, RelPath, SymbolKind,
};

/// Crate version string exposed for `CLI` and `MCP` capability handshakes.
///
/// # Complexity / Invariants
///
/// - `O(1)` compile-time constant `const fn` returning `env!("CARGO_PKG_VERSION")`.
#[must_use]
pub const fn engine_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
