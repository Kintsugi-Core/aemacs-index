//! Canonical machine-checked contracts for all 16 `AxTool` endpoints.
//!
//! All input structs, nested input helpers, and struct enum variants enforce
//! `#[serde(deny_unknown_fields)]` with exact `snake_case` field names so
//! unknown or `camelCase` keys (such as `dryRun`) fail closed before any
//! workspace I/O runs.

use core::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use crate::types::{
    CommunityId, DeliveryWave, EdgeKind, LanguageId, LineRange, NodeId, ProvenanceTier, SymbolKind,
};

// ---------------------------------------------------------------------------
// Strict nested LineRange serde/schema bridge (LineRange lives in types.rs)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct StrictLineRange {
    start_line: u32,
    end_line: u32,
}

impl StrictLineRange {
    fn into_line_range(self) -> Result<LineRange, String> {
        LineRange::new(self.start_line, self.end_line).map_err(|err| err.to_string())
    }
}

fn deserialize_opt_strict_line_range<'de, D>(deserializer: D) -> Result<Option<LineRange>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<StrictLineRange>::deserialize(deserializer)?;
    opt.map(StrictLineRange::into_line_range)
        .transpose()
        .map_err(serde::de::Error::custom)
}

fn deserialize_vec_strict_line_range<'de, D>(deserializer: D) -> Result<Vec<LineRange>, D::Error>
where
    D: Deserializer<'de>,
{
    let items = Vec::<StrictLineRange>::deserialize(deserializer)?;
    items
        .into_iter()
        .map(StrictLineRange::into_line_range)
        .collect::<Result<Vec<_>, _>>()
        .map_err(serde::de::Error::custom)
}

// ---------------------------------------------------------------------------
// MCP Annotations & Static Tool Descriptor Catalog
// ---------------------------------------------------------------------------

/// `MCP` behavioral annotation hints emitted alongside tool descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpToolAnnotations {
    /// Whether the tool performs strictly read-only inspection.
    pub read_only_hint: bool,
    /// Whether repeated identical invocations produce the same outcome.
    pub idempotent_hint: bool,
    /// Whether the tool can permanently destroy data without recovery.
    pub destructive_hint: bool,
}

impl McpToolAnnotations {
    /// Canonical annotation profile for the 11 read-only endpoints.
    pub const READ_ONLY: Self = Self {
        read_only_hint: true,
        idempotent_hint: true,
        destructive_hint: false,
    };

    /// Canonical annotation profile for the 5 guard-checked mutating endpoints.
    ///
    /// `destructive_hint` is `false` because file deletion is absent and all
    /// mutations are crash-atomically staged and journaled.
    pub const MUTATING: Self = Self {
        read_only_hint: false,
        idempotent_hint: false,
        destructive_hint: false,
    };
}

/// Pure static descriptor entry for one of the 16 canonical `aemacs-index` endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AxToolDescriptor {
    /// Canonical `MCP` / `batch_tools` endpoint name (`snake_case`).
    pub name: &'static str,
    /// Canonical `CLI` subcommand name (`kebab-case`).
    pub cli_subcommand: &'static str,
    /// Requirement family identifier (e.g., `"#1"`, `"#7a"`).
    pub family_id: &'static str,
    /// Incremental delivery wave label.
    pub wave: DeliveryWave,
    /// `MCP` safety annotation hints.
    pub annotations: McpToolAnnotations,
    /// Concise single-sentence tool summary.
    pub summary: &'static str,
}

/// Complete static catalog of all 16 canonical `aemacs-index` endpoints.
pub const ALL_TOOL_DESCRIPTORS: [AxToolDescriptor; 16] = [
    AxToolDescriptor {
        name: "repo_map",
        cli_subcommand: "map",
        family_id: "#1",
        wave: DeliveryWave::Wave2,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Builds a budget-bounded two-zone repository map ranked by Personalized PageRank.",
    },
    AxToolDescriptor {
        name: "repo_skeleton",
        cli_subcommand: "skeleton",
        family_id: "#2",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Extracts AST-level signature skeletons while folding implementation bodies.",
    },
    AxToolDescriptor {
        name: "code_slice",
        cli_subcommand: "slice",
        family_id: "#3",
        wave: DeliveryWave::Wave3,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Computes a causal program slice around a focal symbol with provenance tracking.",
    },
    AxToolDescriptor {
        name: "symbol_graph_query",
        cli_subcommand: "graph",
        family_id: "#4",
        wave: DeliveryWave::Wave2,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Queries shortest paths, neighborhoods, god nodes, and communities in the symbol graph.",
    },
    AxToolDescriptor {
        name: "parse_ast",
        cli_subcommand: "ast",
        family_id: "#5",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Parses a source file into structured AST symbols, diagnostics, and optional CST S-expressions.",
    },
    AxToolDescriptor {
        name: "read_code_spans",
        cli_subcommand: "spans",
        family_id: "#6",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Hydrates exact 1-based inclusive line spans with BLAKE3 and SHA-256 staleness checks.",
    },
    AxToolDescriptor {
        name: "list_files",
        cli_subcommand: "list-files",
        family_id: "#7a",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Lists confined workspace files matching include/exclude globs and depth bounds.",
    },
    AxToolDescriptor {
        name: "read_many_files",
        cli_subcommand: "read-many",
        family_id: "#7b",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Batch-ingests multiple files within a strict token budget with optional skeleton fallback.",
    },
    AxToolDescriptor {
        name: "grep_search",
        cli_subcommand: "search",
        family_id: "#8",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Searches confined workspace files using literal or regular-expression patterns.",
    },
    AxToolDescriptor {
        name: "ast_refactor",
        cli_subcommand: "refactor",
        family_id: "#9",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::MUTATING,
        summary: "Applies syntax-aware AST rewrite rules atomically with syntax and line-count guards.",
    },
    AxToolDescriptor {
        name: "scoped_replace",
        cli_subcommand: "replace",
        family_id: "#10",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::MUTATING,
        summary: "Replaces text or regex matches strictly inside targeted syntactic scopes.",
    },
    AxToolDescriptor {
        name: "write_file",
        cli_subcommand: "write",
        family_id: "#11a",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::MUTATING,
        summary: "Creates, overwrites, or appends a single confined file with optimistic hash guards.",
    },
    AxToolDescriptor {
        name: "inject_section",
        cli_subcommand: "inject",
        family_id: "#11b",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::MUTATING,
        summary: "Injects content at explicit placeholders or Org/Markdown heading targets.",
    },
    AxToolDescriptor {
        name: "batch_tools",
        cli_subcommand: "batch",
        family_id: "#12",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::MUTATING,
        summary: "Executes an ordered sequence of tool steps as one atomic rollback-safe transaction.",
    },
    AxToolDescriptor {
        name: "verify_hashes",
        cli_subcommand: "verify",
        family_id: "#13a",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Verifies expected BLAKE3 and SHA-256 digests across workspace files.",
    },
    AxToolDescriptor {
        name: "inspect_doc",
        cli_subcommand: "inspect-doc",
        family_id: "#13b",
        wave: DeliveryWave::Wave1,
        annotations: McpToolAnnotations::READ_ONLY,
        summary: "Extracts bounded text sections and heading outlines from ODT, DOCX, PDF, Markdown, and Org documents safely.",
    },
];

// ---------------------------------------------------------------------------
// Shared Input/Output Helper Types
// ---------------------------------------------------------------------------

/// Weighted seed symbol biasing Personalized `PageRank` during `repo_map`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SeedWeight {
    /// Target symbol or file path identifier.
    pub target: String,
    /// Non-negative personalization weight for the target.
    pub weight: f64,
}

/// Skeleton extraction record for a single source file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FileSkeletonRecord {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Detected source language.
    pub language: LanguageId,
    /// Lowercase 8-character `BLAKE3` prefix of the original file.
    pub blake3_8: String,
    /// Estimated token count of the full file.
    pub raw_tokens: u32,
    /// Estimated token count of the skeletonized output.
    pub skeleton_tokens: u32,
    /// Compression savings ratio in `0.0..=1.0`.
    pub savings_ratio: f64,
    /// Whether `tree-sitter` reported syntax error nodes.
    pub has_syntax_errors: bool,
    /// Rendered skeleton text.
    pub skeleton_text: String,
}

/// Traversal direction for call-graph slicing and neighborhood queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SliceDirection {
    /// Follow incoming caller/reference edges only.
    Incoming,
    /// Follow outgoing callee/dependency edges only.
    Outgoing,
    /// Follow both incoming and outgoing edges.
    Both,
}

/// Preferred semantic backend for `code_slice` resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Automatically pick the highest-provenance available backend.
    Auto,
    /// Prefer precomputed `SCIP` index data.
    Scip,
    /// Prefer a headless `LSP` backend.
    HeadlessLsp,
}

/// Compact summary of a resolved focal symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SymbolSummary {
    /// Short symbol name.
    pub name: String,
    /// Fully qualified symbol name.
    pub qualified_name: String,
    /// Structural symbol category.
    pub kind: SymbolKind,
    /// Workspace-relative defining file path.
    pub path: String,
    /// 1-based inclusive defining line range.
    pub range: LineRange,
    /// Lowercase 8-character `BLAKE3` prefix of the defining file.
    pub blake3_8: String,
}

/// Directed causal edge included in a `code_slice` result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CausalEdge {
    /// Source qualified symbol identifier.
    pub from_symbol: String,
    /// Target qualified symbol identifier.
    pub to_symbol: String,
    /// Relationship kind.
    pub kind: EdgeKind,
    /// Provenance tier of the edge.
    pub provenance: ProvenanceTier,
    /// Edge confidence score in `0.0..=1.0`.
    pub confidence: f64,
}

/// Minimal boundary type signature stub referenced by a slice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TypeStubRecord {
    /// Type name.
    pub name: String,
    /// Workspace-relative defining file path.
    pub path: String,
    /// 1-based inclusive defining line range.
    pub range: LineRange,
    /// Rendered type signature stub.
    pub signature: String,
}

/// Tagged query specification for `symbol_graph_query`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum GraphQuerySpec {
    /// Shortest weighted/unweighted path between two symbols.
    ShortestPath {
        /// Starting symbol identifier.
        from: String,
        /// Destination symbol identifier.
        to: String,
        /// Optional maximum hop limit.
        max_hops: Option<u8>,
        /// Whether to traverse directed edges only.
        directed: Option<bool>,
        /// Optional subset of allowed edge kinds.
        edge_filter: Option<Vec<EdgeKind>>,
    },
    /// Bounded k-hop neighborhood around a symbol.
    Neighbors {
        /// Focal symbol identifier.
        symbol: String,
        /// Edge traversal direction.
        direction: SliceDirection,
        /// Optional maximum traversal depth.
        depth: Option<u8>,
        /// Optional subset of allowed edge kinds.
        edge_filter: Option<Vec<EdgeKind>>,
    },
    /// Highest-centrality ("god") nodes globally or within one community.
    GodNodes {
        /// Optional limit on returned nodes.
        top_k: Option<u32>,
        /// Optional community identifier filter.
        community_id: Option<u32>,
    },
    /// Community membership lookup for a target symbol or path.
    Community {
        /// Target symbol or file path identifier.
        target: String,
    },
}

/// Node record returned by `symbol_graph_query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GraphNodeRecord {
    /// Stable node identifier.
    pub id: NodeId,
    /// Qualified symbol name.
    pub symbol: String,
    /// Structural symbol category.
    pub kind: SymbolKind,
    /// Workspace-relative defining file path.
    pub path: String,
    /// 1-based inclusive defining line range.
    pub range: LineRange,
    /// Assigned Leiden community identifier, if any.
    pub community_id: Option<CommunityId>,
    /// Sinkhole/`IDF`-damped Personalized or global `PageRank` score.
    pub ppr_score: f64,
    /// Raw structural incoming edge count.
    #[serde(default)]
    pub raw_in_deg: u32,
    /// Raw structural outgoing edge count.
    #[serde(default)]
    pub raw_out_deg: u32,
}

/// Directed edge record returned by `symbol_graph_query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GraphEdgeRecord {
    /// Source node identifier.
    pub from: NodeId,
    /// Target node identifier.
    pub to: NodeId,
    /// Relationship kind.
    pub kind: EdgeKind,
    /// Provenance confidence tier.
    pub provenance: ProvenanceTier,
    /// Effective edge weight.
    pub weight: f64,
}

/// Community summary record returned by `symbol_graph_query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CommunitySummary {
    /// Stable community identifier.
    pub id: CommunityId,
    /// Deterministic community label.
    pub label: String,
    /// Number of member nodes in the community.
    pub member_count: u32,
    /// Highest-ranked representative symbols.
    pub top_symbols: Vec<String>,
    /// Directed internal edge density (`internal_edges / (m * (m - 1))`, `0.0` when `m <= 1`).
    #[serde(default)]
    pub internal_edge_density: f64,
}

/// Syntax diagnostic reported by `tree-sitter` parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SyntaxDiagnostic {
    /// 1-based line number.
    pub line: u32,
    /// 1-based column number.
    pub column: u32,
    /// Diagnostic description.
    pub message: String,
}

/// Hierarchical `AST` symbol node emitted by `parse_ast`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AstSymbolNode {
    /// Short symbol name.
    pub name: String,
    /// Qualified symbol name within its file/container.
    pub qualified_name: String,
    /// Structural symbol category.
    pub kind: SymbolKind,
    /// 1-based inclusive span covering the symbol.
    pub range: LineRange,
    /// Optional extracted signature text.
    pub signature: Option<String>,
    /// Optional raw `CST` S-expression when requested.
    pub cst_sexp: Option<String>,
    /// Nested child symbols.
    pub children: Vec<Self>,
}

/// Span hydration request entry consumed by `read_code_spans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpanRequest {
    /// Workspace-relative file path.
    pub path: String,
    /// One or more 1-based inclusive line ranges to read.
    #[serde(deserialize_with = "deserialize_vec_strict_line_range")]
    #[schemars(with = "Vec<StrictLineRange>")]
    pub ranges: Vec<LineRange>,
    /// Optional expected lowercase 8-char `BLAKE3` prefix for staleness detection.
    pub expected_blake3_8: Option<String>,
}

/// Hydrated line-numbered source code span with cryptographic provenance hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CodeSpanRecord {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Lowercase 8-character `BLAKE3` prefix of the full file.
    pub file_blake3_8: String,
    /// Lowercase 8-character `SHA-256` prefix of the full file.
    pub file_sha256_8: String,
    /// Whether the file hash differed from the caller's expected hash.
    pub stale_hash: bool,
    /// First line of the returned span (1-based, inclusive).
    pub start_line: u32,
    /// Last line of the returned span (1-based, inclusive).
    pub end_line: u32,
    /// Lowercase 8-character `BLAKE3` prefix of the extracted span bytes.
    pub span_blake3_8: String,
    /// Estimated token count of `numbered_text`.
    pub tokens: u32,
    /// 1-based line-numbered source text.
    pub numbered_text: String,
}

/// File entry returned by `list_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileListEntry {
    /// Normalized workspace-relative path.
    pub path: String,
    /// File size in bytes.
    pub byte_len: u64,
    /// Detected source language, if recognized.
    pub language: Option<LanguageId>,
    /// Optional lowercase 8-character `BLAKE3` prefix.
    pub blake3_8: Option<String>,
}

/// File record returned by `read_many_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IngestedFileRecord {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Lowercase 8-character `BLAKE3` prefix of the original file.
    pub blake3_8: String,
    /// Estimated token count of `content`.
    pub tokens: u32,
    /// Whether the file was folded to its skeleton to fit budget.
    pub skeletonized: bool,
    /// Ingested full or skeletonized content.
    pub content: String,
}

/// Case-sensitivity mode for `grep_search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaseMode {
    /// Case-insensitive unless the pattern contains uppercase characters.
    Smart,
    /// Always case-sensitive.
    Sensitive,
    /// Always case-insensitive.
    Insensitive,
}

/// Single search match record returned by `grep_search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrepMatchRecord {
    /// Normalized workspace-relative path.
    pub path: String,
    /// 1-based matching line number.
    pub line: u32,
    /// 1-based column number.
    pub column: u32,
    /// Exact matched substring.
    pub matched_text: String,
    /// Full text of the matching line.
    pub line_text: String,
    /// Preceding context lines.
    pub context_before: Vec<String>,
    /// Following context lines.
    pub context_after: Vec<String>,
}

/// Pattern syntax mode for `AstRewriteRule`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AstPatternMode {
    /// Metavariable code pattern matching (default).
    #[default]
    CodePattern,
    /// Raw `tree-sitter` S-expression query syntax.
    TreeSitterQuery,
}

/// Constraint filtering matched `AST` metavariables in `ast_refactor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AstConstraint {
    /// Metavariable text must match `pattern`.
    Regex {
        /// Captured metavariable identifier.
        metavariable: String,
        /// Regular expression pattern.
        pattern: String,
    },
    /// Metavariable text must NOT match `pattern`.
    NotRegex {
        /// Captured metavariable identifier.
        metavariable: String,
        /// Regular expression pattern.
        pattern: String,
    },
    /// Metavariable node must have the specified `tree-sitter` node kind.
    Kind {
        /// Captured metavariable identifier.
        metavariable: String,
        /// Expected grammar node kind name.
        node_kind: String,
    },
}

/// Declarative structural rewrite rule consumed by `ast_refactor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AstRewriteRule {
    /// Deterministic rule identifier for audit logs.
    pub id: String,
    /// Pattern string to match.
    pub pattern: String,
    /// Interpretation mode for `pattern` (defaults to `CodePattern`).
    pub pattern_mode: Option<AstPatternMode>,
    /// Rewrite template string.
    pub rewrite: String,
    /// Optional metavariable constraints.
    pub constraints: Option<Vec<AstConstraint>>,
}

/// Per-file diff and hash report returned by mutating endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MutationFileReport {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Lowercase 8-character `BLAKE3` prefix prior to mutation.
    pub pre_blake3_8: String,
    /// Lowercase 8-character `BLAKE3` prefix after mutation.
    pub post_blake3_8: String,
    /// Number of replacements applied in this file.
    pub replacements: u32,
    /// Number of lines modified by the change.
    pub lines_changed: u32,
    /// Unified diff text representing the change.
    pub unified_diff: String,
}

/// Syntactic scope restricting where `scoped_replace` applies edits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SyntacticScope {
    /// All comment nodes.
    Comments,
    /// Documentation comment nodes only.
    DocComments,
    /// String literal nodes only.
    Strings,
    /// Import / use declaration nodes only.
    Imports,
    /// Body of the named function or method.
    Function {
        /// Target function identifier.
        name: String,
    },
    /// Body of the named struct/record definition.
    Struct {
        /// Target struct identifier.
        name: String,
    },
    /// Explicit 1-based inclusive line range.
    LineRange {
        /// First line (1-based, inclusive).
        start_line: u32,
        /// Last line (1-based, inclusive).
        end_line: u32,
    },
}

/// File-writing semantics for `write_file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WriteMode {
    /// Fail if the destination file already exists.
    CreateNew,
    /// Replace the full contents of the destination file.
    Overwrite,
    /// Append content to the end of the destination file.
    Append,
}

/// Structured markup format for heading-targeted `inject_section` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DocMarkupFormat {
    /// Emacs Org-mode markup.
    Org,
    /// `CommonMark` / GitHub-Flavored Markdown markup.
    Markdown,
}

/// Mutation action applied under a matched heading in `inject_section`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeadingAction {
    /// Replace the body beneath the matched heading.
    ReplaceBody,
    /// Append content to the end of the matched heading body.
    AppendBody,
    /// Prepend content at the start of the matched heading body.
    PrependBody,
}

/// Target selector describing where `inject_section` performs its insertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InjectionTarget {
    /// Replace an explicit literal placeholder token.
    Placeholder {
        /// Exact placeholder token string.
        token: String,
        /// Whether multiple occurrences may be replaced (defaults to `false`).
        allow_multiple: Option<bool>,
    },
    /// Mutate the body beneath a structured document heading path.
    Heading {
        /// Markup format (`org` or `markdown`).
        format: DocMarkupFormat,
        /// Ordered path of heading titles from root to target.
        heading_path: Vec<String>,
        /// Body mutation action.
        action: HeadingAction,
    },
}

/// Single step specification inside a `batch_tools` transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchStepSpec {
    /// Caller-chosen unique identifier for this step within the batch.
    pub step_id: String,
    /// Canonical endpoint name to execute.
    pub tool: String,
    /// Strict `JSON` argument payload forwarded to `tool`.
    pub arguments: serde_json::Value,
}

/// Result record for a single executed step in `batch_tools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BatchStepResult {
    /// Step identifier matching [`BatchStepSpec::step_id`].
    pub step_id: String,
    /// Canonical endpoint name executed.
    pub tool: String,
    /// Whether the step succeeded.
    pub ok: bool,
    /// Serialized step output or error payload.
    pub output: serde_json::Value,
}

/// Expected digest specification for a single file checked by `verify_hashes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HashTarget {
    /// Workspace-relative file path.
    pub path: String,
    /// Optional expected lowercase 8-character `BLAKE3` prefix.
    pub expected_blake3_8: Option<String>,
    /// Optional expected lowercase 8-character `SHA-256` prefix.
    pub expected_sha256_8: Option<String>,
}

/// Verification outcome classification returned by `verify_hashes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HashStatus {
    /// Actual digest matches all expected digests.
    Clean,
    /// File exists but digest differs from an expected digest.
    Stale,
    /// File exists with no expected digest provided.
    New,
    /// Expected file is absent from disk.
    Missing,
}

/// Per-file digest verification record returned by `verify_hashes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HashVerificationRecord {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Verification status outcome.
    pub status: HashStatus,
    /// Actual lowercase 8-character `BLAKE3` prefix when the file exists.
    pub actual_blake3_8: Option<String>,
    /// Actual lowercase 8-character `SHA-256` prefix when the file exists.
    pub actual_sha256_8: Option<String>,
    /// Expected `BLAKE3` prefix supplied by caller.
    pub expected_blake3_8: Option<String>,
    /// Expected `SHA-256` prefix supplied by caller.
    pub expected_sha256_8: Option<String>,
}

/// Supported binary document container and structured markup formats for `inspect_doc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DocFormat {
    /// `OpenDocument` Text (`.odt`).
    Odt,
    /// Office Open XML Document (`.docx`).
    Docx,
    /// Portable Document Format (`.pdf`).
    Pdf,
    /// `CommonMark` / GitHub-Flavored Markdown (`.md`, `.markdown`).
    Markdown,
    /// Emacs Org-mode structured markup (`.org`).
    Org,
}

/// Extracted document section, heading outline node, or page record emitted by `inspect_doc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DocSectionRecord {
    /// 1-based page or section index.
    pub index: u32,
    /// Optional section heading or title.
    pub title: Option<String>,
    /// Extracted plain text content (empty when `outline_only` is `true`).
    pub text: String,
    /// Estimated token count of this emitted record (`text` or outline header metadata).
    pub tokens: u32,
    /// Optional 1-based heading depth for structured `.md`/`.org` headings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u32>,
    /// Optional normalized hierarchical heading path from root heading to this heading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heading_path: Option<Vec<String>>,
    /// Optional 1-based inclusive line span covering this section or full heading subtree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_range: Option<LineRange>,
    /// Optional estimated token count of the full heading subtree (populated even in outline mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtree_tokens: Option<u32>,
}

// ---------------------------------------------------------------------------
// 1. repo_map (#1, Wave 2, CLI `map`)
// ---------------------------------------------------------------------------

/// Input schema for `repo_map`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepoMapInput {
    /// Total token budget allocated across Zone A and Zone B.
    pub token_budget: u32,
    /// Optional Personalized `PageRank` seed symbols and weights.
    pub seed_symbols: Option<Vec<SeedWeight>>,
    /// Optional damping or personalization decay parameter `gamma`.
    pub gamma: Option<f64>,
    /// Optional fraction of `token_budget` reserved for static Zone A.
    pub zone_a_ratio: Option<f64>,
    /// Optional flag requesting evaluation against a frozen snapshot.
    pub frozen_snapshot: Option<bool>,
}

/// Output schema for `repo_map`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RepoMapOutput {
    /// Deterministic snapshot identifier used to build this map.
    pub snapshot_id: String,
    /// Preformatted static Zone A backbone text.
    pub zone_a_text: String,
    /// Preformatted dynamic Zone B hot-focus text.
    pub zone_b_text: String,
    /// Canonical single-line `[READ_RECIPE]` pointers for deferred hydration.
    pub read_recipes: Vec<String>,
    /// Token count consumed by Zone A.
    pub zone_a_tokens: u32,
    /// Token count consumed by Zone B.
    pub zone_b_tokens: u32,
    /// Combined token count (`zone_a_tokens + zone_b_tokens`).
    pub total_tokens: u32,
    /// Lowercase 8-character `BLAKE3` prefix of `zone_a_text`.
    pub zone_a_blake3_8: String,
}

impl RepoMapOutput {
    /// Renders unescaped `MCP` `content[0].text` starting at byte 0 with Zone A.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        if !self.zone_a_text.starts_with("=== [ZONE_A:") {
            out.push_str("=== [ZONE_A: STATIC_REPOSITORY_BACKBONE] ===\n");
        }
        out.push_str(&self.zone_a_text);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !self.zone_b_text.starts_with("=== [ZONE_B:") {
            out.push_str("=== [ZONE_B: DYNAMIC_TASK_FOCUS] ===\n");
        }
        out.push_str(&self.zone_b_text);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !self.read_recipes.is_empty() && !self.zone_b_text.contains("[READ_RECIPE]") {
            const MAX_MCP_PREVIEW_RECIPES: usize = 16;
            out.push_str("=== [READ_RECIPES] ===\n");
            for recipe in self.read_recipes.iter().take(MAX_MCP_PREVIEW_RECIPES) {
                out.push_str(recipe);
                out.push('\n');
            }
            if self.read_recipes.len() > MAX_MCP_PREVIEW_RECIPES {
                let omitted = self
                    .read_recipes
                    .len()
                    .saturating_sub(MAX_MCP_PREVIEW_RECIPES);
                let _ = writeln!(
                    out,
                    "# ... (+{omitted} further deferred symbols omitted to honor token_budget; query via repo_skeleton or code_slice)"
                );
            }
        }
        let _ = writeln!(
            out,
            "snapshot={} zone_a_tokens={} zone_b_tokens={} total_tokens={} zone_a_blake3_8={}",
            self.snapshot_id,
            self.zone_a_tokens,
            self.zone_b_tokens,
            self.total_tokens,
            self.zone_a_blake3_8
        );
        out
    }
}

// ---------------------------------------------------------------------------
// 2. repo_skeleton (#2, Wave 1, CLI `skeleton`)
// ---------------------------------------------------------------------------

/// Input schema for `repo_skeleton`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepoSkeletonInput {
    /// Workspace-relative paths or directories to skeletonize.
    pub paths: Vec<String>,
    /// Optional language allowlist filter.
    pub languages: Option<Vec<LanguageId>>,
    /// Optional token budget limit.
    pub token_budget: Option<u32>,
    /// Whether to honor `.gitignore` rules (defaults to `true`).
    pub respect_gitignore: Option<bool>,
}

/// Output schema for `repo_skeleton`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RepoSkeletonOutput {
    /// Skeletonized file records fitting within budget.
    pub files: Vec<FileSkeletonRecord>,
    /// Canonical `[READ_RECIPE]` pointers for deferred files.
    pub deferred_recipes: Vec<String>,
}

impl RepoSkeletonOutput {
    /// Renders unescaped `MCP` text output for `repo_skeleton`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        for file in &self.files {
            let _ = writeln!(
                out,
                "=== {} [blake3_8={} raw={} skel={} savings={:.2} errors={}] ===",
                file.path,
                file.blake3_8,
                file.raw_tokens,
                file.skeleton_tokens,
                file.savings_ratio,
                file.has_syntax_errors
            );
            out.push_str(&file.skeleton_text);
            if !file.skeleton_text.ends_with('\n') {
                out.push('\n');
            }
        }
        for recipe in &self.deferred_recipes {
            out.push_str(recipe);
            out.push('\n');
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 3. code_slice (#3, Wave 3, CLI `slice`)
// ---------------------------------------------------------------------------

/// Input schema for `code_slice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CodeSliceInput {
    /// Focal symbol identifier to slice around.
    pub symbol: String,
    /// Optional workspace-relative file hint to disambiguate `symbol`.
    pub file_hint: Option<String>,
    /// Edge traversal direction.
    pub direction: SliceDirection,
    /// Maximum causal call/dependency depth.
    pub max_depth: u8,
    /// Optional token budget limit.
    pub token_budget: Option<u32>,
    /// Optional preferred semantic backend.
    pub backend_preference: Option<BackendKind>,
    /// Whether falling back to `AST`-only edges is permitted.
    pub allow_ast_fallback: Option<bool>,
}

/// Output schema for `code_slice`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CodeSliceOutput {
    /// Resolved focal symbol metadata.
    pub focal_symbol: SymbolSummary,
    /// Backend identifier that produced the slice.
    pub resolved_backend: String,
    /// Aggregate provenance tier of the slice.
    pub provenance_tier: ProvenanceTier,
    /// Whether provenance degraded below semantic verification.
    pub degraded_provenance: bool,
    /// Causal edges retained in the slice.
    pub call_edges: Vec<CausalEdge>,
    /// Hydrated participating function/method bodies.
    pub participating_bodies: Vec<CodeSpanRecord>,
    /// Referenced boundary type signature stubs.
    pub boundary_types: Vec<TypeStubRecord>,
    /// Canonical `[READ_RECIPE]` pointers for folded spans.
    pub folded_recipes: Vec<String>,
    /// Combined token count across the slice.
    pub total_tokens: u32,
}

impl CodeSliceOutput {
    /// Renders unescaped `MCP` text output for `code_slice`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "=== [CODE_SLICE: {}] backend={} provenance={:?} degraded={} tokens={} ===",
            self.focal_symbol.qualified_name,
            self.resolved_backend,
            self.provenance_tier,
            self.degraded_provenance,
            self.total_tokens
        );
        let max_rendered_edges = 32_usize;
        for edge in self.call_edges.iter().take(max_rendered_edges) {
            let _ = writeln!(
                out,
                "edge {} -> {} [{:?}]",
                edge.from_symbol, edge.to_symbol, edge.kind
            );
        }
        if self.call_edges.len() > max_rendered_edges {
            let omitted = self.call_edges.len().saturating_sub(max_rendered_edges);
            let _ = writeln!(out, "# ... (+{omitted} further edges)");
        }
        for body in &self.participating_bodies {
            let _ = writeln!(
                out,
                "--- {}:{}..={} [blake3_8={}] ---",
                body.path, body.start_line, body.end_line, body.span_blake3_8
            );
            out.push_str(&body.numbered_text);
            if !body.numbered_text.ends_with('\n') {
                out.push('\n');
            }
        }
        for stub in &self.boundary_types {
            let _ = writeln!(
                out,
                "type {} ({}:{}): {}",
                stub.name, stub.path, stub.range, stub.signature
            );
        }
        let max_folded_recipes = 16_usize;
        for recipe in self.folded_recipes.iter().take(max_folded_recipes) {
            out.push_str(recipe);
            out.push('\n');
        }
        if self.folded_recipes.len() > max_folded_recipes {
            let omitted = self.folded_recipes.len().saturating_sub(max_folded_recipes);
            let _ = writeln!(
                out,
                "# ... (+{omitted} further folded recipes omitted; pass --token-budget <N> or --json for full list)"
            );
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 4. symbol_graph_query (#4, Wave 2, CLI `graph`)
// ---------------------------------------------------------------------------

/// Input schema for `symbol_graph_query`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SymbolGraphQueryInput {
    /// Tagged graph query operation.
    pub query: GraphQuerySpec,
    /// Optional flag requesting evaluation against a frozen snapshot.
    pub frozen_snapshot: Option<bool>,
}

/// Output schema for `symbol_graph_query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SymbolGraphQueryOutput {
    /// Deterministic snapshot identifier queried.
    pub snapshot_id: String,
    /// Matched symbol graph nodes.
    pub nodes: Vec<GraphNodeRecord>,
    /// Matched directed graph edges.
    pub edges: Vec<GraphEdgeRecord>,
    /// Relevant Leiden community summaries.
    pub communities: Vec<CommunitySummary>,
}

impl SymbolGraphQueryOutput {
    /// Renders unescaped `MCP` text output for `symbol_graph_query`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "=== [SYMBOL_GRAPH_QUERY] snapshot={} nodes={} edges={} communities={} ===",
            self.snapshot_id,
            self.nodes.len(),
            self.edges.len(),
            self.communities.len()
        );
        for node in &self.nodes {
            let _ = writeln!(
                out,
                "node#{} {} ({}:{}) ppr={:.6} in={} out={}",
                node.id,
                node.symbol,
                node.path,
                node.range,
                node.ppr_score,
                node.raw_in_deg,
                node.raw_out_deg
            );
        }
        for edge in &self.edges {
            let _ = writeln!(
                out,
                "edge {} -> {} {:?} {:?} weight={:.4}",
                edge.from, edge.to, edge.kind, edge.provenance, edge.weight
            );
        }
        for comm in &self.communities {
            let _ = writeln!(
                out,
                "community#{} '{}' members={} density={:.4}",
                comm.id, comm.label, comm.member_count, comm.internal_edge_density
            );
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 5. parse_ast (#5, Wave 1, CLI `ast`)
// ---------------------------------------------------------------------------

/// Input schema for `parse_ast`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ParseAstInput {
    /// Workspace-relative source file path.
    pub path: String,
    /// Optional substring/name filter for extracted symbols.
    pub symbol_filter: Option<String>,
    /// Optional 1-based inclusive line range filter.
    #[serde(default, deserialize_with = "deserialize_opt_strict_line_range")]
    #[schemars(with = "Option<StrictLineRange>")]
    pub line_range: Option<LineRange>,
    /// Whether to include raw `CST` S-expressions per node.
    pub include_cst_sexp: Option<bool>,
}

/// Output schema for `parse_ast`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParseAstOutput {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Detected source language.
    pub language: LanguageId,
    /// Lowercase 8-character `BLAKE3` prefix of the file.
    pub blake3_8: String,
    /// Whether syntax errors were detected.
    pub has_syntax_errors: bool,
    /// Detailed syntax diagnostics.
    pub syntax_errors: Vec<SyntaxDiagnostic>,
    /// Top-level extracted symbol hierarchy.
    pub symbols: Vec<AstSymbolNode>,
}

impl ParseAstOutput {
    /// Renders unescaped `MCP` text output for `parse_ast`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "=== [AST: {}] lang={:?} blake3_8={} errors={} symbols={} ===",
            self.path,
            self.language,
            self.blake3_8,
            self.syntax_errors.len(),
            self.symbols.len()
        );
        for err in &self.syntax_errors {
            let _ = writeln!(out, "error {}:{}: {}", err.line, err.column, err.message);
        }
        for sym in &self.symbols {
            let _ = writeln!(out, "{:?} {} [{}]", sym.kind, sym.qualified_name, sym.range);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 6. read_code_spans (#6, Wave 1, CLI `spans`)
// ---------------------------------------------------------------------------

/// Input schema for `read_code_spans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadCodeSpansInput {
    /// Ordered list of file span requests to hydrate.
    pub requests: Vec<SpanRequest>,
}

/// Output schema for `read_code_spans`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadCodeSpansOutput {
    /// Hydrated code span records.
    pub spans: Vec<CodeSpanRecord>,
    /// Combined token count across all returned spans.
    pub total_tokens: u32,
}

impl ReadCodeSpansOutput {
    /// Renders unescaped `MCP` text output for `read_code_spans`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        for span in &self.spans {
            let _ = writeln!(
                out,
                "=== {}:{}..={} [file_blake3_8={} span_blake3_8={} stale={} tokens={}] ===",
                span.path,
                span.start_line,
                span.end_line,
                span.file_blake3_8,
                span.span_blake3_8,
                span.stale_hash,
                span.tokens
            );
            out.push_str(&span.numbered_text);
            if !span.numbered_text.ends_with('\n') {
                out.push('\n');
            }
        }
        let _ = writeln!(out, "total_tokens={}", self.total_tokens);
        out
    }
}

// ---------------------------------------------------------------------------
// 7. list_files (#7a, Wave 1, CLI `list-files`)
// ---------------------------------------------------------------------------

/// Input schema for `list_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListFilesInput {
    /// Optional workspace-relative subdirectory root.
    pub root_subdir: Option<String>,
    /// Optional include glob patterns.
    pub include_globs: Option<Vec<String>>,
    /// Optional exclude glob patterns.
    pub exclude_globs: Option<Vec<String>>,
    /// Optional maximum directory traversal depth.
    pub max_depth: Option<u32>,
    /// Optional maximum number of returned entries.
    pub max_entries: Option<u32>,
    /// Whether to honor `.gitignore` rules (defaults to `true`).
    pub respect_gitignore: Option<bool>,
}

/// Output schema for `list_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ListFilesOutput {
    /// Returned file entries.
    pub entries: Vec<FileListEntry>,
    /// Total matched file count before truncation.
    pub total_matched: u32,
    /// Whether results were capped by `max_entries`.
    pub truncated: bool,
}

impl ListFilesOutput {
    /// Renders unescaped `MCP` text output for `list_files`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        for entry in &self.entries {
            let _ = writeln!(out, "{} ({} bytes)", entry.path, entry.byte_len);
        }
        let _ = writeln!(
            out,
            "total_matched={} truncated={}",
            self.total_matched, self.truncated
        );
        out
    }
}

// ---------------------------------------------------------------------------
// 8. read_many_files (#7b, Wave 1, CLI `read-many`)
// ---------------------------------------------------------------------------

/// Input schema for `read_many_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadManyFilesInput {
    /// Workspace-relative paths or glob patterns.
    pub paths_or_globs: Vec<String>,
    /// Total token budget across ingested files.
    pub token_budget: u32,
    /// Whether to fall back to AST skeletons when budget is tight.
    pub skeleton_fallback: Option<bool>,
    /// Whether to honor `.gitignore` rules (defaults to `true`).
    pub respect_gitignore: Option<bool>,
}

/// Output schema for `read_many_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadManyFilesOutput {
    /// Ingested full or skeletonized file records.
    pub ingested: Vec<IngestedFileRecord>,
    /// Canonical `[READ_RECIPE]` pointers for deferred files.
    pub deferred_recipes: Vec<String>,
    /// Combined token count across ingested files.
    pub total_tokens: u32,
}

impl ReadManyFilesOutput {
    /// Renders unescaped `MCP` text output for `read_many_files`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        for item in &self.ingested {
            let _ = writeln!(
                out,
                "=== {} [blake3_8={} tokens={} skeletonized={}] ===",
                item.path, item.blake3_8, item.tokens, item.skeletonized
            );
            out.push_str(&item.content);
            if !item.content.ends_with('\n') {
                out.push('\n');
            }
        }
        for recipe in &self.deferred_recipes {
            out.push_str(recipe);
            out.push('\n');
        }
        let _ = writeln!(out, "total_tokens={}", self.total_tokens);
        out
    }
}

// ---------------------------------------------------------------------------
// 9. grep_search (#8, Wave 1, CLI `search`)
// ---------------------------------------------------------------------------

/// Input schema for `grep_search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrepSearchInput {
    /// Literal or regular-expression search pattern.
    pub pattern: String,
    /// Whether `pattern` is evaluated as a regular expression.
    pub is_regex: Option<bool>,
    /// Case matching strategy.
    pub case_mode: Option<CaseMode>,
    /// Optional include glob patterns.
    pub include_globs: Option<Vec<String>>,
    /// Optional exclude glob patterns.
    pub exclude_globs: Option<Vec<String>>,
    /// Number of surrounding context lines per match.
    pub context_lines: Option<u8>,
    /// Optional maximum match count before truncation.
    pub max_matches: Option<u32>,
    /// Whether to honor `.gitignore` rules (defaults to `true`).
    pub respect_gitignore: Option<bool>,
}

/// Output schema for `grep_search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrepSearchOutput {
    /// Ordered match records.
    pub matches: Vec<GrepMatchRecord>,
    /// Total number of files scanned.
    pub files_searched: u32,
    /// Whether match collection stopped at `max_matches`.
    pub truncated: bool,
}

impl GrepSearchOutput {
    /// Renders unescaped `MCP` text output for `grep_search`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        for m in &self.matches {
            let _ = writeln!(out, "{}:{}:{}: {}", m.path, m.line, m.column, m.line_text);
        }
        let _ = writeln!(
            out,
            "files_searched={} matches={} truncated={}",
            self.files_searched,
            self.matches.len(),
            self.truncated
        );
        out
    }
}

// ---------------------------------------------------------------------------
// 10. ast_refactor (#9, Wave 1, CLI `refactor`)
// ---------------------------------------------------------------------------

/// Input schema for `ast_refactor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AstRefactorInput {
    /// Target source language grammar.
    pub language: LanguageId,
    /// Workspace-relative paths or glob patterns.
    pub paths_or_globs: Vec<String>,
    /// Ordered structural rewrite rules.
    pub rules: Vec<AstRewriteRule>,
    /// When `true`, preview diffs without writing files.
    pub dry_run: Option<bool>,
    /// Optional maximum allowed lines modified per file.
    pub max_lines_guard: Option<u32>,
    /// Whether files with syntax errors may still be rewritten.
    pub allow_syntax_errors: Option<bool>,
    /// Whether to honor `.gitignore` rules (defaults to `true`).
    pub respect_gitignore: Option<bool>,
}

/// Output schema for `ast_refactor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AstRefactorOutput {
    /// Whether the execution ran in dry-run preview mode.
    pub dry_run: bool,
    /// Total number of files matching the target selector.
    pub files_matched: u32,
    /// Total number of rewrite replacements across all files.
    pub total_replacements: u32,
    /// Per-file mutation and diff reports.
    pub file_changes: Vec<MutationFileReport>,
}

impl AstRefactorOutput {
    /// Renders unescaped `MCP` text output for `ast_refactor`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        render_mutation_summary(
            "AST_REFACTOR",
            self.dry_run,
            self.total_replacements,
            &self.file_changes,
        )
    }
}

// ---------------------------------------------------------------------------
// 11. scoped_replace (#10, Wave 1, CLI `replace`)
// ---------------------------------------------------------------------------

/// Input schema for `scoped_replace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScopedReplaceInput {
    /// Workspace-relative paths or glob patterns.
    pub paths_or_globs: Vec<String>,
    /// Syntactic scope restricting edits.
    pub scope: SyntacticScope,
    /// Literal or regex search expression.
    pub search: String,
    /// Replacement string.
    pub replacement: String,
    /// Whether `search` is evaluated as a regular expression.
    pub is_regex: Option<bool>,
    /// When `true`, preview diffs without writing files.
    pub dry_run: Option<bool>,
    /// Optional expected lowercase 8-character `BLAKE3` guard.
    pub expected_blake3_8: Option<String>,
    /// Optional maximum allowed lines modified per file.
    pub max_lines_guard: Option<u32>,
    /// Whether to honor `.gitignore` rules (defaults to `true`).
    pub respect_gitignore: Option<bool>,
}

/// Output schema for `scoped_replace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScopedReplaceOutput {
    /// Whether the execution ran in dry-run preview mode.
    pub dry_run: bool,
    /// Total number of replacements across all files.
    pub total_replacements: u32,
    /// Per-file mutation and diff reports.
    pub file_changes: Vec<MutationFileReport>,
}

impl ScopedReplaceOutput {
    /// Renders unescaped `MCP` text output for `scoped_replace`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        render_mutation_summary(
            "SCOPED_REPLACE",
            self.dry_run,
            self.total_replacements,
            &self.file_changes,
        )
    }
}

// ---------------------------------------------------------------------------
// 12. write_file (#11a, Wave 1, CLI `write`)
// ---------------------------------------------------------------------------

/// Input schema for `write_file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteFileInput {
    /// Workspace-relative destination file path.
    pub path: String,
    /// Full content (or appended content in [`WriteMode::Append`]).
    pub content: String,
    /// File write semantics.
    pub mode: WriteMode,
    /// Optional expected lowercase 8-character `BLAKE3` precondition.
    pub expected_blake3_8: Option<String>,
    /// Optional maximum allowed lines written.
    pub max_lines_guard: Option<u32>,
    /// When `true`, preview hash/diff without writing the file.
    pub dry_run: Option<bool>,
}

/// Output schema for `write_file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WriteFileOutput {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Whether the execution ran in dry-run preview mode.
    pub dry_run: bool,
    /// Previous lowercase 8-character `BLAKE3` prefix when file existed.
    pub pre_blake3_8: Option<String>,
    /// Resulting lowercase 8-character `BLAKE3` prefix.
    pub post_blake3_8: String,
    /// Resulting lowercase 8-character `SHA-256` prefix.
    pub post_sha256_8: String,
    /// Total number of lines written.
    pub lines_written: u32,
    /// Optional unified diff when modifying an existing file.
    pub unified_diff: Option<String>,
}

impl WriteFileOutput {
    /// Renders unescaped `MCP` text output for `write_file`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "=== [WRITE_FILE: {}] dry_run={} lines={} post_blake3_8={} post_sha256_8={} ===",
            self.path, self.dry_run, self.lines_written, self.post_blake3_8, self.post_sha256_8
        );
        if let Some(diff) = &self.unified_diff {
            out.push_str(diff);
            if !diff.ends_with('\n') {
                out.push('\n');
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 13. inject_section (#11b, Wave 1, CLI `inject`)
// ---------------------------------------------------------------------------

/// Input schema for `inject_section`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InjectSectionInput {
    /// Workspace-relative destination document path.
    pub path: String,
    /// Placeholder or heading injection target.
    pub target: InjectionTarget,
    /// Content to inject.
    pub content: String,
    /// Optional expected lowercase 8-character `BLAKE3` precondition.
    #[serde(default)]
    pub expected_blake3_8: Option<String>,
    /// Optional expected full 64-character hexadecimal `SHA-256` file digest precondition.
    #[serde(default)]
    pub expected_file_sha256: Option<String>,
    /// Optional maximum allowed lines modified.
    #[serde(default)]
    pub max_lines_guard: Option<u32>,
    /// When `true`, preview diff without writing the file.
    #[serde(default)]
    pub dry_run: Option<bool>,
}

/// Output schema for `inject_section`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InjectSectionOutput {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Whether the execution ran in dry-run preview mode.
    pub dry_run: bool,
    /// Number of injection sites updated.
    pub injections_applied: u32,
    /// Previous lowercase 8-character `BLAKE3` prefix.
    pub pre_blake3_8: String,
    /// Resulting lowercase 8-character `BLAKE3` prefix.
    pub post_blake3_8: String,
    /// Total line count of the updated document.
    pub total_lines: u32,
    /// Unified diff representing the injection.
    pub unified_diff: String,
}

impl InjectSectionOutput {
    /// Renders unescaped `MCP` text output for `inject_section`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "=== [INJECT_SECTION: {}] dry_run={} applied={} pre={} post={} total_lines={} ===",
            self.path,
            self.dry_run,
            self.injections_applied,
            self.pre_blake3_8,
            self.post_blake3_8,
            self.total_lines
        );
        out.push_str(&self.unified_diff);
        if !self.unified_diff.ends_with('\n') {
            out.push('\n');
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 14. batch_tools (#12, Wave 1, CLI `batch`)
// ---------------------------------------------------------------------------

/// Input schema for `batch_tools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BatchToolsInput {
    /// Ordered sequence of tool invocations forming one atomic transaction.
    pub steps: Vec<BatchStepSpec>,
    /// When `true`, validate and simulate without committing changes.
    pub dry_run: Option<bool>,
}

/// Output schema for `batch_tools`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BatchToolsOutput {
    /// Whether the execution ran in dry-run preview mode.
    pub dry_run: bool,
    /// Deterministic or unique transaction identifier.
    pub transaction_id: String,
    /// Whether all mutations committed cleanly.
    pub committed: bool,
    /// Ordered per-step execution results.
    pub step_results: Vec<BatchStepResult>,
    /// Cumulative per-file mutation reports across the batch.
    pub cumulative_diffs: Vec<MutationFileReport>,
}

impl BatchToolsOutput {
    /// Renders unescaped `MCP` text output for `batch_tools`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "=== [BATCH_TOOLS] tx={} dry_run={} committed={} steps={} ===",
            self.transaction_id,
            self.dry_run,
            self.committed,
            self.step_results.len()
        );
        for step in &self.step_results {
            let _ = writeln!(out, "step {} ({}): ok={}", step.step_id, step.tool, step.ok);
        }
        for file in &self.cumulative_diffs {
            let _ = writeln!(
                out,
                "--- {} [{} -> {} replacements={}] ---",
                file.path, file.pre_blake3_8, file.post_blake3_8, file.replacements
            );
            out.push_str(&file.unified_diff);
            if !file.unified_diff.ends_with('\n') {
                out.push('\n');
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 15. verify_hashes (#13a, Wave 1, CLI `verify`)
// ---------------------------------------------------------------------------

/// Input schema for `verify_hashes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyHashesInput {
    /// File targets and expected digests to check.
    pub targets: Vec<HashTarget>,
}

/// Output schema for `verify_hashes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifyHashesOutput {
    /// Per-target verification outcomes.
    pub results: Vec<HashVerificationRecord>,
    /// `true` iff every target reported [`HashStatus::Clean`].
    pub all_clean: bool,
}

impl VerifyHashesOutput {
    /// Renders unescaped `MCP` text output for `verify_hashes`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        for rec in &self.results {
            let _ = writeln!(
                out,
                "{:?} {} actual_blake3_8={}",
                rec.status,
                rec.path,
                rec.actual_blake3_8.as_deref().unwrap_or("-")
            );
        }
        let _ = writeln!(out, "all_clean={}", self.all_clean);
        out
    }
}

// ---------------------------------------------------------------------------
// 16. inspect_doc (#13b, Wave 1, CLI `inspect-doc`)
// ---------------------------------------------------------------------------

/// Input schema for `inspect_doc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InspectDocInput {
    /// Workspace-relative document path.
    pub path: String,
    /// Optional explicit document format hint overriding extension detection.
    #[serde(default)]
    pub format_hint: Option<DocFormat>,
    /// Optional 1-based inclusive page or section range.
    #[serde(default, deserialize_with = "deserialize_opt_strict_line_range")]
    #[schemars(with = "Option<StrictLineRange>")]
    pub page_or_section_range: Option<LineRange>,
    /// Optional output token cap.
    #[serde(default)]
    pub max_output_tokens: Option<u32>,
    /// Optional zip-bomb decompression byte ceiling.
    #[serde(default)]
    pub max_decompressed_bytes: Option<u64>,
    /// When `true`, emit only heading skeleton metadata with empty section bodies.
    #[serde(default)]
    pub outline_only: Option<bool>,
    /// Optional hierarchical heading path (`[root, ..., target]`) for `.md`/`.org` subtree extraction.
    #[serde(default)]
    pub heading_path: Option<Vec<String>>,
}

/// Output schema for `inspect_doc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InspectDocOutput {
    /// Normalized workspace-relative path.
    pub path: String,
    /// Detected document container or markup format.
    pub detected_format: DocFormat,
    /// Lowercase 8-character `BLAKE3` prefix of the document.
    pub blake3_8: String,
    /// Full lowercase 64-character `SHA-256` digest of raw document bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Whether extractable plain text was found.
    pub has_extractable_text: bool,
    /// Ordered extracted page, heading outline, or section records.
    pub sections: Vec<DocSectionRecord>,
    /// Whether extraction stopped early due to token or range limits.
    pub truncated: bool,
    /// Total estimated tokens emitted.
    pub total_tokens: u32,
}

impl InspectDocOutput {
    /// Renders unescaped `MCP` text output for `inspect_doc`.
    #[must_use]
    pub fn render_mcp_text(&self) -> String {
        let mut out = String::new();
        if let Some(sha) = self.sha256.as_deref() {
            let _ = writeln!(
                out,
                "=== [INSPECT_DOC: {}] format={:?} blake3_8={} sha256={sha} extractable={} truncated={} tokens={} ===",
                self.path,
                self.detected_format,
                self.blake3_8,
                self.has_extractable_text,
                self.truncated,
                self.total_tokens
            );
        } else {
            let _ = writeln!(
                out,
                "=== [INSPECT_DOC: {}] format={:?} blake3_8={} extractable={} truncated={} tokens={} ===",
                self.path,
                self.detected_format,
                self.blake3_8,
                self.has_extractable_text,
                self.truncated,
                self.total_tokens
            );
        }
        for sec in &self.sections {
            if sec.text.is_empty()
                && let Some(lvl) = sec.level
            {
                let depth_indent = usize::try_from(lvl.saturating_sub(1)).unwrap_or(0).min(8);
                let indent = "  ".repeat(depth_indent);
                let title = sec.title.as_deref().unwrap_or("");
                let range_str = sec.line_range.map_or_else(String::new, |r| {
                    format!("lines={}..={} ", r.start_line, r.end_line)
                });
                let sub_str = sec
                    .subtree_tokens
                    .map_or_else(String::new, |t| format!("subtree_tokens={t}"));
                let _ = writeln!(out, "{indent}L{lvl} [{range_str}{sub_str}] {title}");
                continue;
            }

            let mut header = format!("--- section {}", sec.index);
            if let Some(lvl) = sec.level {
                let _ = write!(header, " L{lvl}");
            }
            if let Some(title) = sec.title.as_deref()
                && !title.is_empty()
            {
                let _ = write!(header, " {title}");
            }
            let mut attrs = Vec::with_capacity(4);
            if let Some(range) = sec.line_range {
                attrs.push(format!("lines={}..={}", range.start_line, range.end_line));
            }
            if self.sections.len() <= 3
                && let Some(path) = sec.heading_path.as_ref()
                && !path.is_empty()
            {
                attrs.push(format!("path=\"{}\"", path.join(" > ")));
            }
            attrs.push(format!("tokens={}", sec.tokens));
            if let Some(sub_tok) = sec.subtree_tokens {
                attrs.push(format!("subtree_tokens={sub_tok}"));
            }
            let _ = writeln!(out, "{header} [{}] ---", attrs.join(" "));
            if !sec.text.is_empty() {
                out.push_str(&sec.text);
                if !sec.text.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Internal Rendering Helpers
// ---------------------------------------------------------------------------

fn render_mutation_summary(
    label: &str,
    dry_run: bool,
    total_replacements: u32,
    file_changes: &[MutationFileReport],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "=== [{label}] dry_run={dry_run} replacements={total_replacements} files={} ===",
        file_changes.len()
    );
    for file in file_changes {
        let _ = writeln!(
            out,
            "--- {} [{} -> {} replacements={} lines_changed={}] ---",
            file.path, file.pre_blake3_8, file.post_blake3_8, file.replacements, file.lines_changed
        );
        out.push_str(&file.unified_diff);
        if !file.unified_diff.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::{
        ALL_TOOL_DESCRIPTORS, AstRefactorInput, BatchToolsInput, CodeSliceInput, GrepSearchInput,
        HashStatus, InjectSectionInput, InspectDocInput, ListFilesInput, McpToolAnnotations,
        ParseAstInput, ReadCodeSpansInput, ReadManyFilesInput, RepoMapInput, RepoMapOutput,
        RepoSkeletonInput, ScopedReplaceInput, SymbolGraphQueryInput, VerifyHashesInput,
        WriteFileInput,
    };
    use crate::tools::{find_tool_descriptor, tool_input_schema, tool_output_schema};

    fn assert_rejects_unknown<T: DeserializeOwned>(label: &str, mut payload: Value, key: &str) {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(key.to_owned(), json!(true));
        }
        assert!(
            serde_json::from_value::<T>(payload).is_err(),
            "{label} must reject unknown/camelCase key '{key}'"
        );
    }

    #[test]
    fn descriptors_match_16_endpoints_and_annotations() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(ALL_TOOL_DESCRIPTORS.len(), 16);

        let mut names = BTreeSet::new();
        let mut subcommands = BTreeSet::new();
        let mut read_only_count = 0_usize;
        let mut mutating_count = 0_usize;

        for desc in ALL_TOOL_DESCRIPTORS {
            assert!(names.insert(desc.name), "duplicate tool name {}", desc.name);
            assert!(
                subcommands.insert(desc.cli_subcommand),
                "duplicate cli subcommand {}",
                desc.cli_subcommand
            );
            assert_eq!(find_tool_descriptor(desc.name), Some(&desc));

            if desc.annotations == McpToolAnnotations::READ_ONLY {
                read_only_count += 1;
                assert!(desc.annotations.read_only_hint);
                assert!(desc.annotations.idempotent_hint);
            } else {
                mutating_count += 1;
                assert_eq!(desc.annotations, McpToolAnnotations::MUTATING);
                assert!(!desc.annotations.read_only_hint);
                assert!(!desc.annotations.idempotent_hint);
            }
            assert!(!desc.annotations.destructive_hint);
        }

        assert_eq!(read_only_count, 11);
        assert_eq!(mutating_count, 5);
        assert!(find_tool_descriptor("nonexistent_tool").is_none());

        let wire = serde_json::to_value(McpToolAnnotations::READ_ONLY)?;
        assert_eq!(
            wire,
            json!({
                "readOnlyHint": true,
                "idempotentHint": true,
                "destructiveHint": false
            })
        );
        assert_eq!(serde_json::to_string(&HashStatus::Clean)?, "\"CLEAN\"");
        assert_eq!(serde_json::to_string(&HashStatus::Stale)?, "\"STALE\"");
        assert_eq!(serde_json::to_string(&HashStatus::New)?, "\"NEW\"");
        assert_eq!(serde_json::to_string(&HashStatus::Missing)?, "\"MISSING\"");
        Ok(())
    }

    #[test]
    fn all_16_inputs_reject_unknown_and_camelcase_fields() {
        let valid_cases = [
            ("repo_map", json!({"token_budget": 1000})),
            ("repo_skeleton", json!({"paths": ["src"]})),
            (
                "code_slice",
                json!({"symbol": "foo", "direction": "both", "max_depth": 2}),
            ),
            (
                "symbol_graph_query",
                json!({"query": {"mode": "god_nodes", "top_k": 5}}),
            ),
            ("parse_ast", json!({"path": "src/lib.rs"})),
            (
                "read_code_spans",
                json!({"requests": [{"path": "src/lib.rs", "ranges": [{"start_line": 1, "end_line": 3}]}]}),
            ),
            ("list_files", json!({})),
            (
                "read_many_files",
                json!({"paths_or_globs": ["src/*.rs"], "token_budget": 2048}),
            ),
            ("grep_search", json!({"pattern": "fn main"})),
            (
                "ast_refactor",
                json!({
                    "language": "rust",
                    "paths_or_globs": ["src/*.rs"],
                    "rules": [{"id": "r1", "pattern": "a()", "rewrite": "b()"}]
                }),
            ),
            (
                "scoped_replace",
                json!({
                    "paths_or_globs": ["src/*.rs"],
                    "scope": "comments",
                    "search": "old",
                    "replacement": "new"
                }),
            ),
            (
                "write_file",
                json!({"path": "a.txt", "content": "hi", "mode": "create_new"}),
            ),
            (
                "inject_section",
                json!({
                    "path": "README.md",
                    "target": {"placeholder": {"token": "<!-- SLOT -->"}},
                    "content": "body"
                }),
            ),
            (
                "batch_tools",
                json!({"steps": [{"step_id": "s1", "tool": "list_files", "arguments": {}}]}),
            ),
            (
                "verify_hashes",
                json!({"targets": [{"path": "src/lib.rs"}]}),
            ),
            ("inspect_doc", json!({"path": "docs/spec.pdf"})),
        ];

        for (name, val) in valid_cases {
            match name {
                "repo_map" => assert_rejects_unknown::<RepoMapInput>(name, val, "dryRun"),
                "repo_skeleton" => assert_rejects_unknown::<RepoSkeletonInput>(name, val, "dryRun"),
                "code_slice" => assert_rejects_unknown::<CodeSliceInput>(name, val, "dryRun"),
                "symbol_graph_query" => {
                    assert_rejects_unknown::<SymbolGraphQueryInput>(name, val, "dryRun");
                }
                "parse_ast" => assert_rejects_unknown::<ParseAstInput>(name, val, "dryRun"),
                "read_code_spans" => {
                    assert_rejects_unknown::<ReadCodeSpansInput>(name, val, "dryRun");
                }
                "list_files" => assert_rejects_unknown::<ListFilesInput>(name, val, "dryRun"),
                "read_many_files" => {
                    assert_rejects_unknown::<ReadManyFilesInput>(name, val, "dryRun");
                }
                "grep_search" => assert_rejects_unknown::<GrepSearchInput>(name, val, "dryRun"),
                "ast_refactor" => assert_rejects_unknown::<AstRefactorInput>(name, val, "dryRun"),
                "scoped_replace" => {
                    assert_rejects_unknown::<ScopedReplaceInput>(name, val, "dryRun");
                }
                "write_file" => assert_rejects_unknown::<WriteFileInput>(name, val, "dryRun"),
                "inject_section" => {
                    assert_rejects_unknown::<InjectSectionInput>(name, val, "dryRun");
                }
                "batch_tools" => assert_rejects_unknown::<BatchToolsInput>(name, val, "dryRun"),
                "verify_hashes" => assert_rejects_unknown::<VerifyHashesInput>(name, val, "dryRun"),
                "inspect_doc" => assert_rejects_unknown::<InspectDocInput>(name, val, "dryRun"),
                _ => assert!(name.is_empty(), "unexpected tool name {name}"),
            }
        }
    }

    #[test]
    fn nested_structs_and_enum_variants_fail_closed() {
        assert!(
            serde_json::from_value::<RepoMapInput>(json!({
                "token_budget": 100,
                "seed_symbols": [{"target": "foo", "weight": 1.0, "extraKey": 1}]
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<SymbolGraphQueryInput>(json!({
                "query": {"mode": "god_nodes", "topK": 5}
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ParseAstInput>(json!({
                "path": "src/lib.rs",
                "line_range": {"start_line": 1, "end_line": 5, "extra": true}
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ParseAstInput>(json!({
                "path": "src/lib.rs",
                "line_range": {"start_line": 0, "end_line": 5}
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ReadCodeSpansInput>(json!({
                "requests": [{"path": "src/lib.rs", "ranges": [{"start_line": 1, "end_line": 2}], "extra": 1}]
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ReadCodeSpansInput>(json!({
                "requests": [{"path": "src/lib.rs", "ranges": [{"start_line": 1, "end_line": 2, "startLine": 1}]}]
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ScopedReplaceInput>(json!({
                "paths_or_globs": ["src/*.rs"],
                "scope": {"function": {"name": "main", "extraField": true}},
                "search": "a",
                "replacement": "b"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<InjectSectionInput>(json!({
                "path": "doc.org",
                "target": {"heading": {"format": "org", "heading_path": ["Top"], "action": "replace_body", "extra": 1}},
                "content": "x"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<AstRefactorInput>(json!({
                "language": "rust",
                "paths_or_globs": ["src/*.rs"],
                "rules": [{
                    "id": "r1",
                    "pattern": "a",
                    "rewrite": "b",
                    "constraints": [{"kind": "regex", "metavariable": "X", "pattern": ".*", "extra": 1}]
                }]
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<BatchToolsInput>(json!({
                "steps": [{"step_id": "s1", "tool": "list_files", "arguments": {}, "dryRun": true}]
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<VerifyHashesInput>(json!({
                "targets": [{"path": "a.rs", "expectedBlake3": "deadbeef"}]
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<InspectDocInput>(json!({
                "path": "a.pdf",
                "page_or_section_range": {"start_line": 1, "end_line": 2, "extra": 1}
            }))
            .is_err()
        );
    }

    #[test]
    fn schemars_generates_valid_schemas_for_all_16_endpoints()
    -> Result<(), Box<dyn std::error::Error>> {
        for desc in ALL_TOOL_DESCRIPTORS {
            let input_schema = tool_input_schema(desc.name)?;
            assert!(
                input_schema.is_object(),
                "input schema for '{}' must be a JSON object",
                desc.name
            );
            assert_eq!(
                input_schema.get("type").and_then(Value::as_str),
                Some("object"),
                "input schema for '{}' must have type=object",
                desc.name
            );
            assert_eq!(
                input_schema
                    .get("additionalProperties")
                    .and_then(Value::as_bool),
                Some(false),
                "input schema for '{}' must set additionalProperties=false",
                desc.name
            );

            let output_schema = tool_output_schema(desc.name)?;
            assert!(
                output_schema.is_object(),
                "output schema for '{}' must be a JSON object",
                desc.name
            );
            assert_eq!(
                output_schema.get("type").and_then(Value::as_str),
                Some("object"),
                "output schema for '{}' must have type=object",
                desc.name
            );
        }

        assert!(tool_input_schema("unknown").is_err());
        assert!(tool_output_schema("unknown").is_err());
        Ok(())
    }

    #[test]
    fn repo_map_render_mcp_text_starts_at_byte_zero() {
        let output = RepoMapOutput {
            snapshot_id: "snap-1".to_owned(),
            zone_a_text: "src/lib.rs\n  pub fn engine_version() -> &'static str".to_owned(),
            zone_b_text: "src/tools/contracts.rs\n  pub struct RepoMapInput".to_owned(),
            read_recipes: vec![
                "[READ_RECIPE] src/lib.rs | lines=1:35 | blake3_8=01234567 | symbol=\"engine_version\"".to_owned(),
            ],
            zone_a_tokens: 12,
            zone_b_tokens: 10,
            total_tokens: 22,
            zone_a_blake3_8: "deadbeef".to_owned(),
        };
        let rendered = output.render_mcp_text();
        assert!(rendered.starts_with("=== [ZONE_A: STATIC_REPOSITORY_BACKBONE] ===\n"));
        assert!(rendered.contains("=== [ZONE_B: DYNAMIC_TASK_FOCUS] ===\n"));
        assert!(rendered.contains("[READ_RECIPE] src/lib.rs"));
        assert!(!rendered.contains("\\n"));
    }

    #[test]
    fn code_slice_render_mcp_text_displays_call_edges_and_bounds_overflow()
    -> Result<(), Box<dyn std::error::Error>> {
        let edges: Vec<super::CausalEdge> = (0..35_u32)
            .map(|idx| super::CausalEdge {
                from_symbol: "engine::entry".to_owned(),
                to_symbol: format!("engine::callee_{idx:02}"),
                kind: crate::types::EdgeKind::Calls,
                provenance: crate::types::ProvenanceTier::LspVerified,
                confidence: 1.0,
            })
            .collect();

        let output = super::CodeSliceOutput {
            focal_symbol: super::SymbolSummary {
                name: "entry".to_owned(),
                qualified_name: "engine::entry".to_owned(),
                kind: crate::types::SymbolKind::Function,
                path: "src/engine.rs".to_owned(),
                range: crate::types::LineRange::new(1, 5)?,
                blake3_8: "deadbeef".to_owned(),
            },
            resolved_backend: "headless_lsp".to_owned(),
            provenance_tier: crate::types::ProvenanceTier::LspVerified,
            degraded_provenance: false,
            call_edges: edges,
            participating_bodies: Vec::new(),
            boundary_types: Vec::new(),
            folded_recipes: Vec::new(),
            total_tokens: 42,
        };

        let rendered = output.render_mcp_text();
        assert!(rendered.contains("edge engine::entry -> engine::callee_00 [Calls]\n"));
        assert!(rendered.contains("edge engine::entry -> engine::callee_31 [Calls]\n"));
        assert!(!rendered.contains("edge engine::entry -> engine::callee_32 [Calls]\n"));
        assert!(rendered.contains("# ... (+3 further edges)\n"));
        Ok(())
    }
}
