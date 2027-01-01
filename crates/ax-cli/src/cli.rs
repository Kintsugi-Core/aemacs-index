//! Command-line argument parsing (`clap`) and deterministic subcommand dispatch for `ax`.

use std::io::{self, Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use aemacs_index::pack::recipe::ReadRecipe;
use aemacs_index::tools::contracts::{
    AstRefactorInput, AstRewriteRule, BackendKind, BatchStepSpec, BatchToolsInput, CaseMode,
    CodeSliceInput, DocFormat, DocMarkupFormat, GraphQuerySpec, GrepSearchInput, HashTarget,
    HeadingAction, InjectSectionInput, InjectionTarget, InspectDocInput, ListFilesInput,
    ParseAstInput, ReadCodeSpansInput, ReadManyFilesInput, RepoMapInput, RepoSkeletonInput,
    ScopedReplaceInput, SeedWeight, SliceDirection, SpanRequest, SymbolGraphQueryInput,
    SyntacticScope, VerifyHashesInput, WriteFileInput, WriteMode,
};
use aemacs_index::tools::{
    AstRefactorTool, BatchToolsTool, CodeSliceTool, GrepSearchTool, InjectSectionTool,
    InspectDocTool, ListFilesTool, ParseAstTool, ReadCodeSpansTool, ReadManyFilesTool, RepoMapTool,
    RepoSkeletonTool, ScopedReplaceTool, SymbolGraphQueryTool, VerifyHashesTool, WriteFileTool,
};
use aemacs_index::{
    AxError, AxTool, AxToolRegistry, EdgeKind, LanguageId, LineRange, LspTrustMode,
    WorkspaceContext, engine_version,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::mcp::{self, serialize_ax_error_json};

/// Top-level `ax` command-line interface.
#[derive(Debug, Parser)]
#[command(
    name = "ax",
    version = engine_version(),
    about = "Deterministic code-intelligence CLI and FD 1-pure MCP server for aemacs-index"
)]
pub(crate) struct Cli {
    /// Target repository workspace root directory (defaults to `.` for one-shot commands;
    /// optional session default root for `ax serve --mcp`).
    #[arg(long, global = true)]
    pub(crate) repo: Option<PathBuf>,

    /// Emit structured JSON output on FD 1 (stdout).
    #[arg(long, global = true, default_value_t = false)]
    pub(crate) json: bool,

    /// Emit JSONL phase timing metrics strictly on FD 2 (stderr).
    #[arg(long, global = true, default_value_t = false)]
    pub(crate) timings: bool,

    /// Disable `.gitignore` filtering on traversal, search, skeleton, and rewrite commands.
    #[arg(long, global = true, default_value_t = false)]
    pub(crate) no_ignore: bool,

    /// Global `LSP` workspace trust and sandbox flags.
    #[command(flatten)]
    pub(crate) trust: TrustArgs,

    /// Active subcommand to execute.
    #[command(subcommand)]
    pub(crate) command: Commands,
}

/// Global `LSP` trust policy and sandbox execution flags shared across subcommands.
#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct TrustArgs {
    /// LSP workspace trust mode (`untrusted` default or `trusted`).
    #[arg(
        long,
        global = true,
        value_enum,
        env = "AX_LSP_TRUST",
        default_value_t = CliLspTrust::Untrusted
    )]
    pub(crate) lsp_trust: CliLspTrust,

    /// Enable sandboxed execution policy (escalates headless LSP trust inside sandboxes).
    #[arg(long, global = true, env = "AX_SANDBOXED", default_value_t = false)]
    pub(crate) sandboxed: bool,
}

/// All 16 canonical tool subcommands (Wave 1 + Wave 2 + Wave 3) plus `serve --mcp`.
#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Build a budget-bounded two-zone repository map ranked by Personalized PageRank.
    Map(MapArgs),
    /// Extract AST-level signature skeletons while folding implementation bodies.
    Skeleton(SkeletonArgs),
    /// Compute a causal program slice around a focal symbol with provenance tracking.
    Slice(SliceArgs),
    /// Query shortest paths, neighborhoods, god nodes, and communities in the symbol graph.
    Graph(GraphArgs),
    /// Parse a source file into structured AST symbols and diagnostics.
    Ast(AstArgs),
    /// Hydrate exact 1-based inclusive line spans with BLAKE3/SHA-256 checks.
    Spans(SpansArgs),
    /// List confined workspace files matching include/exclude globs and depth bounds.
    #[command(name = "list-files")]
    ListFiles(ListFilesArgs),
    /// Batch-ingest multiple files within a strict token budget.
    #[command(name = "read-many")]
    ReadMany(ReadManyArgs),
    /// Search confined workspace files using literal or regular-expression patterns.
    Search(SearchArgs),
    /// Apply syntax-aware AST rewrite rules atomically.
    Refactor(RefactorArgs),
    /// Replace text or regex matches strictly inside targeted syntactic scopes.
    Replace(ReplaceArgs),
    /// Create, overwrite, or append a single confined file with hash guards.
    Write(WriteArgs),
    /// Inject content at placeholders or Org/Markdown heading targets.
    Inject(InjectArgs),
    /// Execute an ordered sequence of tool steps as one atomic rollback-safe transaction.
    Batch(BatchArgs),
    /// Verify expected BLAKE3 and SHA-256 digests across workspace files.
    Verify(VerifyArgs),
    /// Extract bounded text sections from ODT, DOCX, and PDF documents safely.
    #[command(name = "inspect-doc")]
    InspectDoc(InspectDocArgs),
    /// Run the FD 1-pure Model Context Protocol (MCP) stdio server.
    Serve(ServeArgs),
    /// Emit a ready-to-pipe agent system-prompt block (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, Copilot, etc.) on `FD 1`.
    #[command(visible_alias = "prompt")]
    Instructions(InstructionsArgs),
}

/// CLI enum mirroring [`LspTrustMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliLspTrust {
    /// Untrusted workspace mode (quarantined, default).
    Untrusted,
    /// Explicitly trusted workspace mode.
    Trusted,
}

impl From<CliLspTrust> for LspTrustMode {
    fn from(value: CliLspTrust) -> Self {
        match value {
            CliLspTrust::Untrusted => Self::Untrusted,
            CliLspTrust::Trusted => Self::Trusted,
        }
    }
}

/// CLI enum mirroring [`CaseMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliCaseMode {
    /// Case-sensitive matching.
    Sensitive,
    /// Case-insensitive matching.
    Insensitive,
    /// Smart case (insensitive unless uppercase present).
    Smart,
}

impl From<CliCaseMode> for CaseMode {
    fn from(value: CliCaseMode) -> Self {
        match value {
            CliCaseMode::Sensitive => Self::Sensitive,
            CliCaseMode::Insensitive => Self::Insensitive,
            CliCaseMode::Smart => Self::Smart,
        }
    }
}

/// CLI enum mirroring [`WriteMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliWriteMode {
    /// Fail if destination already exists.
    #[value(name = "create_new", alias = "create-new")]
    CreateNew,
    /// Replace full contents.
    Overwrite,
    /// Append to existing file.
    Append,
}

impl From<CliWriteMode> for WriteMode {
    fn from(value: CliWriteMode) -> Self {
        match value {
            CliWriteMode::CreateNew => Self::CreateNew,
            CliWriteMode::Overwrite => Self::Overwrite,
            CliWriteMode::Append => Self::Append,
        }
    }
}

/// CLI enum mirroring [`DocMarkupFormat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliMarkupFormat {
    /// Emacs Org-mode.
    Org,
    /// CommonMark / GFM Markdown.
    Markdown,
}

impl From<CliMarkupFormat> for DocMarkupFormat {
    fn from(value: CliMarkupFormat) -> Self {
        match value {
            CliMarkupFormat::Org => Self::Org,
            CliMarkupFormat::Markdown => Self::Markdown,
        }
    }
}

/// CLI enum mirroring [`HeadingAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliHeadingAction {
    /// Replace heading body.
    #[value(name = "replace_body", alias = "replace-body")]
    Replace,
    /// Append to heading body.
    #[value(name = "append_body", alias = "append-body")]
    Append,
    /// Prepend to heading body.
    #[value(name = "prepend_body", alias = "prepend-body")]
    Prepend,
}

impl From<CliHeadingAction> for HeadingAction {
    fn from(value: CliHeadingAction) -> Self {
        match value {
            CliHeadingAction::Replace => Self::ReplaceBody,
            CliHeadingAction::Append => Self::AppendBody,
            CliHeadingAction::Prepend => Self::PrependBody,
        }
    }
}

/// CLI enum mirroring [`DocFormat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliDocFormat {
    /// OpenDocument Text.
    Odt,
    /// Office Open XML WordprocessingML.
    Docx,
    /// Portable Document Format.
    Pdf,
    /// CommonMark / GitHub-Flavored Markdown.
    #[value(alias = "md")]
    Markdown,
    /// Emacs Org-mode structured markup.
    Org,
}

impl From<CliDocFormat> for DocFormat {
    fn from(value: CliDocFormat) -> Self {
        match value {
            CliDocFormat::Odt => Self::Odt,
            CliDocFormat::Docx => Self::Docx,
            CliDocFormat::Pdf => Self::Pdf,
            CliDocFormat::Markdown => Self::Markdown,
            CliDocFormat::Org => Self::Org,
        }
    }
}

/// CLI enum mirroring [`SliceDirection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliSliceDirection {
    /// Follow incoming caller/reference edges only.
    Incoming,
    /// Follow outgoing callee/dependency edges only.
    Outgoing,
    /// Follow both incoming and outgoing edges.
    Both,
}

impl From<CliSliceDirection> for SliceDirection {
    fn from(value: CliSliceDirection) -> Self {
        match value {
            CliSliceDirection::Incoming => Self::Incoming,
            CliSliceDirection::Outgoing => Self::Outgoing,
            CliSliceDirection::Both => Self::Both,
        }
    }
}

/// CLI enum mirroring [`BackendKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliBackendKind {
    /// Automatically pick the highest-provenance available backend.
    Auto,
    /// Prefer precomputed SCIP index data.
    Scip,
    /// Prefer a trust-quarantined headless LSP backend.
    #[value(name = "headless-lsp", alias = "headless_lsp")]
    HeadlessLsp,
}

impl From<CliBackendKind> for BackendKind {
    fn from(value: CliBackendKind) -> Self {
        match value {
            CliBackendKind::Auto => Self::Auto,
            CliBackendKind::Scip => Self::Scip,
            CliBackendKind::HeadlessLsp => Self::HeadlessLsp,
        }
    }
}

/// Arguments for `ax slice`.
#[derive(Debug, Args)]
pub(crate) struct SliceArgs {
    /// Focal symbol identifier to slice around.
    pub(crate) symbol: Option<String>,
    /// Optional workspace-relative file hint to disambiguate `symbol`.
    #[arg(long)]
    pub(crate) file_hint: Option<String>,
    /// Traversal direction (`incoming`, `outgoing`, or `both`).
    #[arg(long, value_enum, default_value_t = CliSliceDirection::Both)]
    pub(crate) direction: CliSliceDirection,
    /// Maximum causal traversal depth (`1..=6`).
    #[arg(long, visible_alias = "depth", default_value_t = 2)]
    pub(crate) max_depth: u8,
    /// Optional token budget limit (folds excess spans into `[READ_RECIPE]` pointers).
    #[arg(long)]
    pub(crate) token_budget: Option<u32>,
    /// Optional preferred semantic backend (`auto`, `scip`, `headless-lsp`).
    #[arg(long, value_enum)]
    pub(crate) backend: Option<CliBackendKind>,
    /// Permit degraded Layer-2 `.axs` `AST_EXTRACTED` fallback when no semantic backend is available.
    #[arg(long, default_value_t = false)]
    pub(crate) allow_ast_fallback: bool,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// CLI selector for the 4 [`GraphQuerySpec`] modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliGraphMode {
    /// Shortest deterministic BFS path between two symbols.
    #[value(name = "shortest-path", alias = "shortest_path")]
    ShortestPath,
    /// Bounded k-hop incoming/outgoing/both neighborhood.
    Neighbors,
    /// Top-k architectural hub nodes ranked by damped global PPR.
    #[value(name = "god-nodes", alias = "god_nodes")]
    GodNodes,
    /// Community member list, density, and inter-community boundary edges.
    Community,
}

/// Arguments for `ax map`.
#[derive(Debug, Args)]
pub(crate) struct MapArgs {
    /// Total token budget allocated across Zone A and Zone B.
    #[arg(long, default_value_t = 4_000)]
    pub(crate) token_budget: u32,
    /// Optional PPR seed targets (`SYMBOL_OR_PATH` or `SYMBOL_OR_PATH=WEIGHT`, repeatable).
    #[arg(long = "seed")]
    pub(crate) seeds: Vec<String>,
    /// Optional CPM-Leiden resolution parameter `gamma` in `[0.02, 0.15]`.
    #[arg(long)]
    pub(crate) gamma: Option<f64>,
    /// Optional fraction of `token_budget` reserved for static Zone A in `[0.30, 0.40]`.
    #[arg(long)]
    pub(crate) zone_a_ratio: Option<f64>,
    /// Evaluate strictly against the existing `HEAD` snapshot without rebuilding.
    #[arg(long, default_value_t = false)]
    pub(crate) frozen_snapshot: bool,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax graph`.
#[derive(Debug, Args)]
pub(crate) struct GraphArgs {
    /// Graph query mode (`shortest-path`, `neighbors`, `god-nodes`, `community`).
    #[arg(long, value_enum)]
    pub(crate) mode: Option<CliGraphMode>,
    /// Starting symbol for `shortest-path`.
    #[arg(long)]
    pub(crate) from: Option<String>,
    /// Destination symbol for `shortest-path`.
    #[arg(long)]
    pub(crate) to: Option<String>,
    /// Maximum hop bound for `shortest-path` (default `8`).
    #[arg(long)]
    pub(crate) max_hops: Option<u8>,
    /// Traverse edges as undirected in `shortest-path`.
    #[arg(long, default_value_t = false)]
    pub(crate) undirected: bool,
    /// Focal symbol for `neighbors`.
    #[arg(long)]
    pub(crate) symbol: Option<String>,
    /// Traversal direction for `neighbors` (`incoming`, `outgoing`, `both`).
    #[arg(long, value_enum, default_value_t = CliSliceDirection::Both)]
    pub(crate) direction: CliSliceDirection,
    /// Maximum hop depth for `neighbors` (`1..=6`, default `1`).
    #[arg(long)]
    pub(crate) depth: Option<u8>,
    /// Restrict traversal to specific edge kinds (repeatable, e.g. `--edge-kind calls`).
    #[arg(long = "edge-kind", value_parser = parse_edge_kind)]
    pub(crate) edge_kinds: Vec<EdgeKind>,
    /// Top-k hub limit for `god-nodes` (default `20`).
    #[arg(long, visible_alias = "limit")]
    pub(crate) top_k: Option<u32>,
    /// Optional community filter for `god-nodes`.
    #[arg(long)]
    pub(crate) community_id: Option<u32>,
    /// Community ID or member symbol/path for `community`.
    #[arg(long)]
    pub(crate) target: Option<String>,
    /// Evaluate strictly against the existing `HEAD` snapshot without rebuilding.
    #[arg(long, default_value_t = false)]
    pub(crate) frozen_snapshot: bool,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax skeleton`.
#[derive(Debug, Args)]
pub(crate) struct SkeletonArgs {
    /// Workspace-relative paths, directories, or globs (defaults to `**/*`).
    pub(crate) paths: Vec<String>,
    /// Optional language allowlist (repeatable, e.g. `--lang rust`).
    #[arg(long = "lang", value_parser = parse_language_id)]
    pub(crate) languages: Vec<LanguageId>,
    /// Optional token budget cap.
    #[arg(long)]
    pub(crate) token_budget: Option<u32>,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax ast`.
#[derive(Debug, Args)]
pub(crate) struct AstArgs {
    /// Workspace-relative source file path.
    pub(crate) path: Option<String>,
    /// Optional substring filter over symbol names.
    #[arg(long)]
    pub(crate) symbol_filter: Option<String>,
    /// Optional 1-based inclusive line span (`START:END`).
    #[arg(long, value_parser = parse_line_range)]
    pub(crate) lines: Option<LineRange>,
    /// Include raw CST S-expressions per node.
    #[arg(long, default_value_t = false)]
    pub(crate) include_cst_sexp: bool,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax spans`.
#[derive(Debug, Args)]
pub(crate) struct SpansArgs {
    /// Workspace-relative source file path.
    pub(crate) path: Option<String>,
    /// 1-based inclusive line spans (`START:END`, repeatable).
    #[arg(long = "lines", value_parser = parse_line_range)]
    pub(crate) lines: Vec<LineRange>,
    /// Optional expected lowercase 8-character BLAKE3 prefix.
    #[arg(long)]
    pub(crate) expected_blake3: Option<String>,
    /// Canonical `[READ_RECIPE]` line(s) to hydrate (repeatable).
    #[arg(long = "recipe")]
    pub(crate) recipes: Vec<String>,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax list-files`.
#[derive(Debug, Args)]
pub(crate) struct ListFilesArgs {
    /// Optional workspace-relative subdirectory root.
    pub(crate) root_subdir: Option<String>,
    /// Include glob patterns (repeatable).
    #[arg(long = "include")]
    pub(crate) include_globs: Vec<String>,
    /// Exclude glob patterns (repeatable).
    #[arg(long = "exclude")]
    pub(crate) exclude_globs: Vec<String>,
    /// Optional maximum directory traversal depth.
    #[arg(long)]
    pub(crate) max_depth: Option<u32>,
    /// Optional maximum returned file entries.
    #[arg(long)]
    pub(crate) max_entries: Option<u32>,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax read-many`.
#[derive(Debug, Args)]
pub(crate) struct ReadManyArgs {
    /// Workspace-relative paths or glob patterns.
    pub(crate) paths: Vec<String>,
    /// Total token budget across ingested files.
    #[arg(long, default_value_t = 8_192)]
    pub(crate) token_budget: u32,
    /// Disable automatic AST skeleton fallback when budget is tight.
    #[arg(long, default_value_t = false)]
    pub(crate) no_skeleton_fallback: bool,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax search`.
#[derive(Debug, Args)]
pub(crate) struct SearchArgs {
    /// Literal or regular-expression search pattern.
    pub(crate) pattern: Option<String>,
    /// Evaluate `pattern` as a linear-time regular expression.
    #[arg(long, default_value_t = false)]
    pub(crate) regex: bool,
    /// Case matching strategy.
    #[arg(long = "case", value_enum)]
    pub(crate) case_mode: Option<CliCaseMode>,
    /// Include glob patterns (repeatable).
    #[arg(long = "include")]
    pub(crate) include_globs: Vec<String>,
    /// Exclude glob patterns (repeatable).
    #[arg(long = "exclude")]
    pub(crate) exclude_globs: Vec<String>,
    /// Number of surrounding context lines per match.
    #[arg(short = 'C', long)]
    pub(crate) context: Option<u8>,
    /// Maximum match count before truncation.
    #[arg(long)]
    pub(crate) max_matches: Option<u32>,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax refactor`.
#[derive(Debug, Args)]
pub(crate) struct RefactorArgs {
    /// Target source language grammar.
    #[arg(long = "lang", value_parser = parse_language_id)]
    pub(crate) language: Option<LanguageId>,
    /// Target paths or globs (repeatable).
    #[arg(long = "path")]
    pub(crate) paths_or_globs: Vec<String>,
    /// JSON array of `AstRewriteRule` definitions (or `-` for stdin).
    #[arg(long)]
    pub(crate) rules_json: Option<String>,
    /// Preview diffs without writing files.
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
    /// Optional maximum allowed modified lines per file.
    #[arg(long)]
    pub(crate) max_lines_guard: Option<u32>,
    /// Permit rewriting files containing existing syntax errors.
    #[arg(long, default_value_t = false)]
    pub(crate) allow_syntax_errors: bool,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax replace`.
#[derive(Debug, Args)]
pub(crate) struct ReplaceArgs {
    /// Target paths or globs (repeatable).
    #[arg(long = "path")]
    pub(crate) paths_or_globs: Vec<String>,
    /// Target syntactic scope (`comments`, `doc_comments`, `strings`, `imports`,
    /// `function:NAME`, `struct:NAME`, or `lines:START:END`).
    #[arg(long, value_parser = parse_scope)]
    pub(crate) scope: Option<SyntacticScope>,
    /// Literal or regex search expression.
    #[arg(long)]
    pub(crate) search: Option<String>,
    /// Replacement string.
    #[arg(long)]
    pub(crate) replacement: Option<String>,
    /// Evaluate `search` as a regular expression.
    #[arg(long, default_value_t = false)]
    pub(crate) regex: bool,
    /// Preview diffs without writing files.
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
    /// Optional expected lowercase 8-character BLAKE3 guard.
    #[arg(long)]
    pub(crate) expected_blake3: Option<String>,
    /// Optional maximum allowed lines modified per file.
    #[arg(long)]
    pub(crate) max_lines_guard: Option<u32>,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax write`.
#[derive(Debug, Args)]
pub(crate) struct WriteArgs {
    /// Workspace-relative destination file path.
    pub(crate) path: Option<String>,
    /// UTF-8 file content to write or append.
    #[arg(long)]
    pub(crate) content: Option<String>,
    /// Read raw UTF-8 file content from stdin.
    #[arg(long, default_value_t = false)]
    pub(crate) content_stdin: bool,
    /// Write mode (`create_new`, `overwrite`, `append`).
    #[arg(long, value_enum, default_value_t = CliWriteMode::Overwrite)]
    pub(crate) mode: CliWriteMode,
    /// Optional expected lowercase 8-character BLAKE3 guard.
    #[arg(long)]
    pub(crate) expected_blake3: Option<String>,
    /// Optional maximum allowed lines written.
    #[arg(long)]
    pub(crate) max_lines_guard: Option<u32>,
    /// Preview hash/diff without writing the file.
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax inject`.
#[derive(Debug, Args)]
pub(crate) struct InjectArgs {
    /// Workspace-relative destination document path.
    pub(crate) path: Option<String>,
    /// Literal placeholder token target.
    #[arg(long)]
    pub(crate) placeholder: Option<String>,
    /// Allow replacing multiple placeholder occurrences.
    #[arg(long, default_value_t = false)]
    pub(crate) allow_multiple: bool,
    /// Document markup format for heading injection (`org` or `markdown`).
    #[arg(long, value_enum)]
    pub(crate) format: Option<CliMarkupFormat>,
    /// Heading path segments from root to target (repeatable).
    #[arg(long = "heading")]
    pub(crate) heading_path: Vec<String>,
    /// Heading body mutation action (`replace_body`, `append_body`, `prepend_body`).
    #[arg(long, value_enum)]
    pub(crate) action: Option<CliHeadingAction>,
    /// Content to inject.
    #[arg(long)]
    pub(crate) content: Option<String>,
    /// Optional expected lowercase 8-character BLAKE3 guard.
    #[arg(long)]
    pub(crate) expected_blake3: Option<String>,
    /// Optional expected full 64-character hexadecimal SHA-256 file digest guard.
    #[arg(long, visible_alias = "expected-sha256")]
    pub(crate) expected_file_sha256: Option<String>,
    /// Optional maximum allowed lines modified.
    #[arg(long)]
    pub(crate) max_lines_guard: Option<u32>,
    /// Preview diff without writing the file.
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax batch`.
#[derive(Debug, Args)]
pub(crate) struct BatchArgs {
    /// JSON array of `BatchStepSpec` steps (or `-` for stdin).
    #[arg(long)]
    pub(crate) steps_json: Option<String>,
    /// Validate and simulate without committing disk writes.
    #[arg(long, default_value_t = false)]
    pub(crate) dry_run: bool,
    /// Raw JSON `BatchToolsInput` payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax verify`.
#[derive(Debug, Args)]
pub(crate) struct VerifyArgs {
    /// Target specifications formatted as `PATH`, `PATH:BLAKE3_8`, or `PATH:blake3=H[,sha256=H]`.
    pub(crate) targets: Vec<String>,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax inspect-doc`.
#[derive(Debug, Args)]
pub(crate) struct InspectDocArgs {
    /// Workspace-relative document path (`.odt`, `.docx`, `.pdf`, `.md`, `.org`).
    pub(crate) path: Option<String>,
    /// Optional explicit document format hint.
    #[arg(long, value_enum)]
    pub(crate) format: Option<CliDocFormat>,
    /// Emit heading skeleton outline metadata only without section bodies (`.md`, `.org`).
    #[arg(long, default_value_t = false)]
    pub(crate) outline: bool,
    /// Hierarchical heading path segment(s) from root to target subtree (repeatable, `.md`/`.org`).
    #[arg(long = "heading")]
    pub(crate) heading_path: Vec<String>,
    /// Optional 1-based inclusive page or section range (`START:END`).
    #[arg(long, value_parser = parse_line_range)]
    pub(crate) range: Option<LineRange>,
    /// Optional output token cap.
    #[arg(long)]
    pub(crate) max_output_tokens: Option<u32>,
    /// Optional zip-bomb decompression byte cap.
    #[arg(long)]
    pub(crate) max_decompressed_bytes: Option<u64>,
    /// Raw JSON input payload (or `-` to read from stdin).
    #[arg(long)]
    pub(crate) input_json: Option<String>,
}

/// Arguments for `ax serve`.
#[derive(Debug, Clone, Args)]
pub(crate) struct ServeArgs {
    /// Start the FD 1-pure stdio MCP JSON-RPC 2.0 server.
    #[arg(long, default_value_t = false)]
    pub(crate) mcp: bool,
    /// Restrict dynamic MCP workspace resolution to directories inside these root(s) (repeatable).
    #[arg(long = "allow-root")]
    pub(crate) allow_roots: Vec<PathBuf>,
    /// Default token budget for MCP causal slices when omitted per call (defaults to 2300).
    #[arg(long = "default-slice-budget", value_name = "TOKENS")]
    pub(crate) default_slice_budget: Option<u32>,
}

/// Shell fallback profile for `ax instructions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliShellToolsProfile {
    /// Portable zero-extra-dependency shell boundary (compilers, tests, `Git`, and paths outside `ax` roots).
    Standard,
    /// Enforces modern `Rust` `CLI` companions (`fd`, `rg`, `bat`, `sd`, `ast-grep`, `srgn`) for remaining non-`ax` shell commands.
    ModernRust,
}

impl CliShellToolsProfile {
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::ModernRust => "modern-rust",
        }
    }
}

/// Semantic `LSP` fallback policy for `ax instructions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CliLspPolicy {
    /// Fail closed when a headless `LSP` is missing or broken on `LSP`-supported languages (default).
    FailClosed,
    /// Permit explicit syntactic `AST` fallback (`allow_ast_fallback: true`) when no headless `LSP` is installed.
    AllowAstFallback,
}

impl CliLspPolicy {
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::FailClosed => "fail-closed",
            Self::AllowAstFallback => "allow-ast-fallback",
        }
    }
}

/// Arguments for `ax instructions` (alias `ax prompt`).
#[derive(Debug, Clone, Args)]
pub(crate) struct InstructionsArgs {
    /// Registered `MCP` server identifier in your client configuration.
    #[arg(long = "server-name", default_value = "aemacs-index")]
    pub(crate) server_name: String,
    /// Shell fallback profile for commands outside `ax`'s confined roots.
    #[arg(
        long = "shell-tools",
        value_enum,
        default_value_t = CliShellToolsProfile::Standard
    )]
    pub(crate) shell_tools: CliShellToolsProfile,
    /// Semantic `LSP` fallback policy in generated `code_slice` guidance.
    #[arg(
        long = "lsp-policy",
        value_enum,
        default_value_t = CliLspPolicy::FailClosed
    )]
    pub(crate) lsp_policy: CliLspPolicy,
}

#[derive(Debug, Clone, Copy)]
struct OutputOptions {
    json_mode: bool,
    timings: bool,
    no_ignore: bool,
}

fn resolve_effective_trust(lsp_trust: CliLspTrust, sandboxed: bool) -> LspTrustMode {
    if sandboxed {
        LspTrustMode::Trusted
    } else {
        lsp_trust.into()
    }
}

/// Executes a parsed [`Cli`] invocation against process `stdout`/`stderr` and returns
/// the deterministic process exit code.
#[must_use]
pub(crate) fn run(cli: Cli) -> i32 {
    if let Commands::Serve(ref serve_args) = cli.command {
        let json_mode = cli.json;
        let effective_trust = resolve_effective_trust(cli.trust.lsp_trust, cli.trust.sandboxed);
        return match run_serve(cli.repo, serve_args, effective_trust, cli.trust.sandboxed) {
            Ok(()) => 0,
            Err(err) => {
                let stderr = io::stderr();
                let mut err_lock = stderr.lock();
                emit_error(&mut err_lock, &err, json_mode);
                i32::from(err.exit_code())
            }
        };
    }

    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out_lock = stdout.lock();
    let mut err_lock = stderr.lock();
    run_with_io(cli, &mut out_lock, &mut err_lock)
}

/// Executes a non-`serve` [`Cli`] command writing `FD 1` data to `stdout` and diagnostics/timings
/// strictly to `stderr`.
#[must_use]
pub(crate) fn run_with_io<W1: Write, W2: Write>(cli: Cli, stdout: &mut W1, stderr: &mut W2) -> i32 {
    let json_mode = cli.json;
    match execute_cli_to_writers(cli, stdout, stderr) {
        Ok(exit_code) => exit_code,
        Err(err) => {
            emit_error(stderr, &err, json_mode);
            i32::from(err.exit_code())
        }
    }
}

fn run_serve(
    repo: Option<PathBuf>,
    serve_args: &ServeArgs,
    lsp_trust: LspTrustMode,
    sandboxed: bool,
) -> Result<(), AxError> {
    if !serve_args.mcp {
        return Err(AxError::SchemaOrUsageValidation {
            message: "ax serve currently requires --mcp".to_owned(),
        });
    }
    mcp::install_stderr_panic_hook();
    let pool = mcp::WorkspacePool::new(repo, &serve_args.allow_roots, lsp_trust, sandboxed)?
        .with_default_slice_budget(serve_args.default_slice_budget);
    let registry = AxToolRegistry::wave3();
    mcp::serve_mcp_pool_stdio(&pool, &registry)
}

fn execute_cli_to_writers<W1: Write, W2: Write>(
    cli: Cli,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<i32, AxError> {
    let opts = OutputOptions {
        json_mode: cli.json,
        timings: cli.timings,
        no_ignore: cli.no_ignore,
    };

    if let Commands::Instructions(ref args) = cli.command {
        let start = Instant::now();
        let res = emit_instructions_output(args, opts.json_mode, stdout);
        if opts.timings {
            emit_timing_jsonl(stderr, "instructions", None, start, res.is_ok());
        }
        res?;
        return Ok(0);
    }

    let open_start = Instant::now();
    let effective_trust = resolve_effective_trust(cli.trust.lsp_trust, cli.trust.sandboxed);
    let repo_path = cli.repo.as_deref().unwrap_or_else(|| Path::new("."));
    let ctx = WorkspaceContext::builder(repo_path)
        .with_lsp_trust(effective_trust)
        .with_sandboxed(cli.trust.sandboxed)
        .build()?;
    if opts.timings {
        emit_timing_jsonl(stderr, "context_open", None, open_start, true);
    }

    dispatch_tool_command(&ctx, cli.command, opts, stdout, stderr)
}

fn dispatch_tool_command<W1: Write, W2: Write>(
    ctx: &WorkspaceContext,
    command: Commands,
    opts: OutputOptions,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<i32, AxError> {
    match command {
        Commands::Map(args) => {
            let input = build_map_input(&args)?;
            run_tool::<RepoMapTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Skeleton(args) => {
            let mut input = build_skeleton_input(args)?;
            if opts.no_ignore {
                input.respect_gitignore = Some(false);
            }
            run_tool::<RepoSkeletonTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Slice(args) => {
            let input = build_slice_input(args)?;
            run_tool::<CodeSliceTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Graph(args) => {
            let input = build_graph_input(args)?;
            run_tool::<SymbolGraphQueryTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Ast(args) => {
            let input = build_ast_input(args)?;
            run_tool::<ParseAstTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Spans(args) => {
            let input = build_spans_input(args)?;
            run_tool::<ReadCodeSpansTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::ListFiles(args) => {
            let mut input = build_list_files_input(args)?;
            if opts.no_ignore {
                input.respect_gitignore = Some(false);
            }
            run_tool::<ListFilesTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::ReadMany(args) => {
            let mut input = build_read_many_input(args)?;
            if opts.no_ignore {
                input.respect_gitignore = Some(false);
            }
            run_tool::<ReadManyFilesTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Search(args) => {
            let mut input = build_search_input(args)?;
            if opts.no_ignore {
                input.respect_gitignore = Some(false);
            }
            run_tool::<GrepSearchTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Refactor(args) => {
            let mut input = build_refactor_input(args)?;
            if opts.no_ignore {
                input.respect_gitignore = Some(false);
            }
            run_tool::<AstRefactorTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Replace(args) => {
            let mut input = build_replace_input(args)?;
            if opts.no_ignore {
                input.respect_gitignore = Some(false);
            }
            run_tool::<ScopedReplaceTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Write(args) => {
            let input = build_write_input(args)?;
            run_tool::<WriteFileTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Inject(args) => {
            let input = build_inject_input(args)?;
            run_tool::<InjectSectionTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Batch(args) => {
            let input = build_batch_input(&args)?;
            run_tool::<BatchToolsTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Verify(args) => {
            let input = build_verify_input(&args)?;
            let start = Instant::now();
            let output = VerifyHashesTool::execute(ctx, input)?;
            if opts.timings {
                emit_timing_jsonl(
                    stderr,
                    "tool_execute",
                    Some(VerifyHashesTool::NAME),
                    start,
                    true,
                );
            }
            let exit_code = if output.all_clean { 0 } else { 4 };
            emit_tool_output::<VerifyHashesTool, _>(stdout, &output, opts.json_mode)?;
            Ok(exit_code)
        }
        Commands::InspectDoc(args) => {
            let input = build_inspect_doc_input(args)?;
            run_tool::<InspectDocTool, _, _>(ctx, input, opts, stdout, stderr)
        }
        Commands::Serve(_) | Commands::Instructions(_) => Ok(0),
    }
}

fn validate_instructions_server_name(raw: &str) -> Result<&str, AxError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '`' | '"' | '\\'))
    {
        return Err(AxError::SchemaOrUsageValidation {
            message: "--server-name must be a single non-empty identifier without whitespace, control characters, quotes, or backticks".to_owned(),
        });
    }
    Ok(trimmed)
}

#[must_use]
fn render_agent_instructions_markdown(
    server_name: &str,
    shell_tools: CliShellToolsProfile,
    lsp_policy: CliLspPolicy,
) -> String {
    let lsp_rule = match lsp_policy {
        CliLspPolicy::FailClosed => {
            "**Fail-Closed LSP Rule:** Never set `allow_ast_fallback: true` on LSP-supported languages (`Rust`, `Clojure`, `Python`, `Haskell`, `Go`, `TS/JS`, `C/C++`)—missing or broken headless LSPs must fail loudly rather than degrading silently to syntactic AST!"
        }
        CliLspPolicy::AllowAstFallback => {
            "**Semantic-First Slicing Rule:** Prefer `SCIP` or headless `LSP` provenance by default; pass `allow_ast_fallback: true` only when no offline `.scip` index or headless `LSP` binary is installed for the target language."
        }
    };

    let shell_companion_rule = match shell_tools {
        CliShellToolsProfile::Standard => format!(
            "   - For any file inspection or text processing outside `{server_name}`'s `--allow-root` confinement, prefer modern Rust CLI companions (`fd`, `rg`, `bat`, `sd`, `ast-grep`, `srgn`) when installed, and avoid destructive in-place `sed -i` or `awk` mutations."
        ),
        CliShellToolsProfile::ModernRust => format!(
            "   - In those remaining shell commands outside `{server_name}`'s `--allow-root` confinement, bundle modern Rust CLI tools (`fd`, `rg`, `bat --style=numbers,header --color=never --paging=never`, `sd --fixed-strings`, `ast-grep`, `srgn`); legacy POSIX tools (`ls`, `grep`, `find`, `cat`, `head`, `tail`, `sed -i`, `awk`) are strictly forbidden everywhere."
        ),
    };

    [
        format!(
            "## Mandatory `{server_name}` (`ax`) MCP & Shell Tooling Standard (Strict Zero-Overlap Partition)"
        ),
        String::new(),
        format!(
            "1. **DOMAIN 1 — Code, AST, Graph, Causal Slicing, Docs (`.org`/`.md`/`PDF`/`DOCX`/`ODT`) & File Mutations Inside Any Accessible Directory or Repository (`# {server_name}` MCP EXCLUSIVE — NEVER fall back to `fd`, `rg`, `bat`, `sd`, `ast-grep`, `srgn`, or built-in text `read_file` / `edit_file` loops for these!):**"
        ),
        format!(
            "   Whenever `{server_name}` is connected as an MCP server, execute **all** file discovery, literal/regex search, AST skeleton/span reading, symbol-graph queries, causal program slicing, structured document inspection/injection, scoped replacements, structural AST refactorings, and file writes **exclusively** through `{server_name}` MCP tools — across **both Git repositories and non-Git directories** accessible to the server (your active MCP client workspace root by default when `\"repo\"` is omitted, or **any** directory permitted by OS/sandbox permissions and optional `--allow-root` boundaries—including MCP tool schema files, step overflow outputs, or `/tmp` when unconfined—by passing `\"repo\": \"/abs/path\"` on any tool call without spawning shell commands):"
        ),
        "   - **File discovery (replaces `fd` / `find`):** `list_files` (`include_globs`, `exclude_globs`, `root_subdir`, `max_depth`, `respect_gitignore`, optional `repo`).".to_owned(),
        "   - **Regex & literal search (replaces `rg` / `grep`):** `grep_search` (`pattern`, `is_regex`, `include_globs`, `exclude_globs`, `context_lines`, `respect_gitignore`, optional `repo`).".to_owned(),
        format!(
            "   - **Architecture, symbol graph & causal slicing:** `repo_map` (`token_budget`), `symbol_graph_query` (`query: {{\"mode\": \"god_nodes\" | \"shortest_path\" | \"neighbors\" | \"community\", ...}}`), and `code_slice` (`symbol`, `direction: \"both\" | \"incoming\" | \"outgoing\"`, `max_depth`, `token_budget`). {lsp_rule}"
        ),
        "   - **Token-efficient code & AST reading (replaces `bat` / `cat` / full-file reads):** `repo_skeleton` (`paths`, `token_budget` — always inspect signatures before reading full implementation bodies!), `read_code_spans` (`requests: [{\"path\", \"ranges\": [{\"start_line\", \"end_line\"}]}]`), `read_many_files`, `parse_ast`.".to_owned(),
        "   - **Structured `.org` / `.md` / `.pdf` / `.docx` / `.odt` reading & section surgery:** `inspect_doc` (`path`, `outline_only: true` or `heading_path: [...]`) and `inject_section` (`path`, `target`, `content`, `expected_blake3_8` / `expected_file_sha256`).".to_owned(),
        "   - **Syntactically scoped text/regex replacement (replaces BOTH `sd` and `srgn` — zero shell single-quote hazards on `'a`!):** `scoped_replace` (`paths_or_globs`, `scope: \"comments\" | \"doc_comments\" | \"strings\" | \"imports\" | {\"function\": {\"name\": \"...\"}} | {\"struct\": {\"name\": \"...\"}} | {\"line_range\": {\"start_line\": N, \"end_line\": M}}`, `search`, `replacement`, `is_regex`, `expected_blake3_8`).".to_owned(),
        "   - **Structural AST refactoring (replaces `ast-grep` CLI!):** `ast_refactor` (`paths_or_globs`, `language`, `rules: [{\"id\": \"...\", \"pattern\": \"...\", \"rewrite\": \"...\"}]`, `dry_run`).".to_owned(),
        "   - **File writes, hash verification & ACID multi-step transactions:** `write_file` (`path`, `content`, `mode: \"create_new\" | \"overwrite\" | \"append\"`, `expected_blake3_8`), `verify_hashes` (`targets: [{\"path\", ...}]`), and **`batch_tools`** (`steps: [{\"step_id\": \"...\", \"tool\": \"...\", \"arguments\": {...}}]` — atomic `AXJ1` rollback across multiple edits/files in one call!).".to_owned(),
        format!(
            "2. **DOMAIN 2 — Shell Command Execution (ONLY for Compilers/Tests/Git & Paths Outside `{server_name}` `--allow-root` Confinement):**"
        ),
        format!(
            "   - Reserve shell execution **only** for: **(a)** running compilers, test suites, linters, package managers, build scripts, and version control (`cargo`, `just`, `git`, `pytest`, `pnpm`, `go test`, etc.), or **(b)** system diagnostics and paths strictly outside `{server_name}`'s `--allow-root` confinement (e.g., `/tmp`, `/etc`, or environments where `{server_name}` is unavailable)."
        ),
        shell_companion_rule,
        "3. **DOMAIN 3 — Built-in Multimodal & Streaming Exceptions:**".to_owned(),
        format!(
            "   - Reserve built-in client file readers **exclusively** for multimodal binary media (images, audio, video, spreadsheets, or visual PDF page rendering), and built-in streaming writers only for large append-only streams or non-workspace artifacts outside `{server_name}` confinement.\n"
        ),
    ]
    .join("\n")
}

fn emit_instructions_output<W: Write>(
    args: &InstructionsArgs,
    json_mode: bool,
    stdout: &mut W,
) -> Result<(), AxError> {
    let server_name = validate_instructions_server_name(&args.server_name)?;
    let markdown =
        render_agent_instructions_markdown(server_name, args.shell_tools, args.lsp_policy);
    if json_mode {
        let payload = json!({
            "version": engine_version(),
            "server_name": server_name,
            "shell_tools": args.shell_tools.as_str(),
            "lsp_policy": args.lsp_policy.as_str(),
            "markdown": markdown,
        });
        let serialized =
            serde_json::to_string(&payload).map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to serialize instructions JSON payload: {err}"),
            })?;
        write_cli_stdout_pipe_safe(stdout, &serialized, true)
    } else {
        write_cli_stdout_pipe_safe(stdout, &markdown, true)
    }
}

fn run_tool<T: AxTool, W1: Write, W2: Write>(
    ctx: &WorkspaceContext,
    input: T::Input,
    opts: OutputOptions,
    stdout: &mut W1,
    stderr: &mut W2,
) -> Result<i32, AxError> {
    let start = Instant::now();
    let result = T::execute(ctx, input);
    if opts.timings {
        emit_timing_jsonl(stderr, "tool_execute", Some(T::NAME), start, result.is_ok());
    }
    let output = result?;
    emit_tool_output::<T, _>(stdout, &output, opts.json_mode)?;
    Ok(0)
}

/// Writes rendered CLI `FD 1` output to `writer`, silently treating downstream
/// [`io::ErrorKind::BrokenPipe`] (`EPIPE`) closures as clean termination while
/// failing closed on every other I/O error.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on any non-`BrokenPipe`
/// I/O error during writing or flushing.
pub(crate) fn write_cli_stdout_pipe_safe<W: Write>(
    writer: &mut W,
    text: &str,
    ensure_newline: bool,
) -> Result<(), AxError> {
    let write_res = writer
        .write_all(text.as_bytes())
        .and_then(|()| {
            if ensure_newline && !text.is_empty() && !text.ends_with('\n') {
                writer.write_all(b"\n")
            } else {
                Ok(())
            }
        })
        .and_then(|()| writer.flush());

    match write_res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(AxError::InternalIoOrIndexError {
            message: format!("failed writing CLI output to stdout: {err}"),
        }),
    }
}

fn emit_tool_output<T: AxTool, W: Write>(
    writer: &mut W,
    output: &T::Output,
    json_mode: bool,
) -> Result<(), AxError> {
    if json_mode {
        let rendered = serde_json::to_string_pretty(output).map_err(|err| {
            AxError::InternalIoOrIndexError {
                message: format!("failed to serialize CLI JSON output: {err}"),
            }
        })?;
        write_cli_stdout_pipe_safe(writer, &rendered, true)?;
    } else {
        let rendered = T::render_mcp_text(output);
        write_cli_stdout_pipe_safe(writer, &rendered, true)?;
    }

    Ok(())
}

fn emit_error<W: Write>(stderr: &mut W, err: &AxError, json_mode: bool) {
    if json_mode {
        let _ = writeln!(stderr, "{}", serialize_ax_error_json(err));
    } else {
        let _ = writeln!(stderr, "error [{}]: {err}", err.code());
    }
    let _ = stderr.flush();
}

fn emit_timing_jsonl<W: Write>(
    stderr: &mut W,
    phase: &str,
    tool: Option<&str>,
    start: Instant,
    ok: bool,
) {
    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let record = tool.map_or_else(
        || {
            json!({
                "phase": phase,
                "elapsed_us": elapsed_us,
                "ok": ok
            })
        },
        |name| {
            json!({
                "phase": phase,
                "tool": name,
                "elapsed_us": elapsed_us,
                "ok": ok
            })
        },
    );
    if let Ok(line) = serde_json::to_string(&record) {
        let _ = writeln!(stderr, "{line}");
        let _ = stderr.flush();
    }
}

fn build_map_input(args: &MapArgs) -> Result<RepoMapInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let seed_symbols = if args.seeds.is_empty() {
        None
    } else {
        let parsed = args
            .seeds
            .iter()
            .map(|raw| parse_seed_weight(raw))
            .collect::<Result<Vec<_>, _>>()?;
        Some(parsed)
    };
    Ok(RepoMapInput {
        token_budget: args.token_budget,
        seed_symbols,
        gamma: args.gamma,
        zone_a_ratio: args.zone_a_ratio,
        frozen_snapshot: args.frozen_snapshot.then_some(true),
    })
}

fn build_slice_input(args: SliceArgs) -> Result<CodeSliceInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let symbol = args
        .symbol
        .ok_or_else(|| AxError::SchemaOrUsageValidation {
            message: "ax slice requires a focal <SYMBOL> or --input-json".to_owned(),
        })?;
    Ok(CodeSliceInput {
        symbol,
        file_hint: args.file_hint,
        direction: args.direction.into(),
        max_depth: args.max_depth,
        token_budget: args.token_budget,
        backend_preference: args.backend.map(Into::into),
        allow_ast_fallback: args.allow_ast_fallback.then_some(true),
    })
}

fn build_graph_input(args: GraphArgs) -> Result<SymbolGraphQueryInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let mode = args.mode.ok_or_else(|| AxError::SchemaOrUsageValidation {
        message:
            "ax graph requires --mode <shortest-path|neighbors|god-nodes|community> or --input-json"
                .to_owned(),
    })?;
    let edge_filter = (!args.edge_kinds.is_empty()).then_some(args.edge_kinds);
    let query = match mode {
        CliGraphMode::ShortestPath => {
            let from = args.from.ok_or_else(|| AxError::SchemaOrUsageValidation {
                message: "ax graph --mode shortest-path requires --from <SYMBOL>".to_owned(),
            })?;
            let to = args.to.ok_or_else(|| AxError::SchemaOrUsageValidation {
                message: "ax graph --mode shortest-path requires --to <SYMBOL>".to_owned(),
            })?;
            GraphQuerySpec::ShortestPath {
                from,
                to,
                max_hops: args.max_hops,
                directed: Some(!args.undirected),
                edge_filter,
            }
        }
        CliGraphMode::Neighbors => {
            let symbol = args
                .symbol
                .ok_or_else(|| AxError::SchemaOrUsageValidation {
                    message: "ax graph --mode neighbors requires --symbol <SYMBOL>".to_owned(),
                })?;
            GraphQuerySpec::Neighbors {
                symbol,
                direction: args.direction.into(),
                depth: args.depth,
                edge_filter,
            }
        }
        CliGraphMode::GodNodes => GraphQuerySpec::GodNodes {
            top_k: args.top_k,
            community_id: args.community_id,
        },
        CliGraphMode::Community => {
            let target = args
                .target
                .ok_or_else(|| AxError::SchemaOrUsageValidation {
                    message: "ax graph --mode community requires --target <ID_OR_SYMBOL>"
                        .to_owned(),
                })?;
            GraphQuerySpec::Community { target }
        }
    };
    Ok(SymbolGraphQueryInput {
        query,
        frozen_snapshot: args.frozen_snapshot.then_some(true),
    })
}

fn parse_seed_weight(raw: &str) -> Result<SeedWeight, AxError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "empty --seed target is not permitted".to_owned(),
        });
    }
    if let Some((target, weight_str)) = trimmed.rsplit_once('=') {
        let target_clean = target.trim();
        if target_clean.is_empty() {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!("invalid --seed '{raw}': target must not be empty"),
            });
        }
        let weight =
            weight_str
                .trim()
                .parse::<f64>()
                .map_err(|err| AxError::SchemaOrUsageValidation {
                    message: format!("invalid weight in --seed '{raw}': {err}"),
                })?;
        Ok(SeedWeight {
            target: target_clean.to_owned(),
            weight,
        })
    } else {
        Ok(SeedWeight {
            target: trimmed.to_owned(),
            weight: 1.0_f64,
        })
    }
}

fn parse_edge_kind(raw: &str) -> Result<EdgeKind, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "calls" => Ok(EdgeKind::Calls),
        "uses_type" | "uses-type" => Ok(EdgeKind::UsesType),
        "implements" => Ok(EdgeKind::Implements),
        "defines" => Ok(EdgeKind::Defines),
        "imports" => Ok(EdgeKind::Imports),
        "references_doc" | "references-doc" => Ok(EdgeKind::ReferencesDoc),
        other => Err(format!("unsupported edge kind '{other}'")),
    }
}

fn build_skeleton_input(args: SkeletonArgs) -> Result<RepoSkeletonInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let paths = if args.paths.is_empty() {
        vec!["**/*".to_owned()]
    } else {
        args.paths
    };
    Ok(RepoSkeletonInput {
        paths,
        languages: (!args.languages.is_empty()).then_some(args.languages),
        token_budget: args.token_budget,
        respect_gitignore: None,
    })
}

fn build_ast_input(args: AstArgs) -> Result<ParseAstInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let path = args.path.ok_or_else(|| AxError::SchemaOrUsageValidation {
        message: "ax ast requires a <PATH> argument or --input-json".to_owned(),
    })?;
    Ok(ParseAstInput {
        path,
        symbol_filter: args.symbol_filter,
        line_range: args.lines,
        include_cst_sexp: args.include_cst_sexp.then_some(true),
    })
}

fn build_spans_input(args: SpansArgs) -> Result<ReadCodeSpansInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }

    let mut requests = Vec::new();
    for line in &args.recipes {
        let recipe = ReadRecipe::parse_line(line)?;
        requests.push(recipe.to_span_request());
    }

    if let Some(path) = args.path {
        if args.lines.is_empty() {
            return Err(AxError::SchemaOrUsageValidation {
                message: "ax spans requires at least one --lines START:END for <PATH>".to_owned(),
            });
        }
        requests.push(SpanRequest {
            path,
            ranges: args.lines,
            expected_blake3_8: args.expected_blake3,
        });
    }

    if requests.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "ax spans requires <PATH> --lines START:END, --recipe, or --input-json"
                .to_owned(),
        });
    }

    Ok(ReadCodeSpansInput { requests })
}

fn build_list_files_input(args: ListFilesArgs) -> Result<ListFilesInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    Ok(ListFilesInput {
        root_subdir: args.root_subdir,
        include_globs: (!args.include_globs.is_empty()).then_some(args.include_globs),
        exclude_globs: (!args.exclude_globs.is_empty()).then_some(args.exclude_globs),
        max_depth: args.max_depth,
        max_entries: args.max_entries,
        respect_gitignore: None,
    })
}

fn build_read_many_input(args: ReadManyArgs) -> Result<ReadManyFilesInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    if args.paths.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "ax read-many requires at least one <PATH_OR_GLOB> or --input-json".to_owned(),
        });
    }
    Ok(ReadManyFilesInput {
        paths_or_globs: args.paths,
        token_budget: args.token_budget,
        skeleton_fallback: args.no_skeleton_fallback.then_some(false),
        respect_gitignore: None,
    })
}

fn build_search_input(args: SearchArgs) -> Result<GrepSearchInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let pattern = args
        .pattern
        .ok_or_else(|| AxError::SchemaOrUsageValidation {
            message: "ax search requires a <PATTERN> argument or --input-json".to_owned(),
        })?;
    Ok(GrepSearchInput {
        pattern,
        is_regex: args.regex.then_some(true),
        case_mode: args.case_mode.map(Into::into),
        include_globs: (!args.include_globs.is_empty()).then_some(args.include_globs),
        exclude_globs: (!args.exclude_globs.is_empty()).then_some(args.exclude_globs),
        context_lines: args.context,
        max_matches: args.max_matches,
        respect_gitignore: None,
    })
}

fn build_refactor_input(args: RefactorArgs) -> Result<AstRefactorInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let language = args
        .language
        .ok_or_else(|| AxError::SchemaOrUsageValidation {
            message: "ax refactor requires --lang or --input-json".to_owned(),
        })?;
    let rules_raw = args
        .rules_json
        .ok_or_else(|| AxError::SchemaOrUsageValidation {
            message: "ax refactor requires --rules-json or --input-json".to_owned(),
        })?;
    let rules: Vec<AstRewriteRule> = load_json_input(&rules_raw)?;
    if args.paths_or_globs.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "ax refactor requires at least one --path or --input-json".to_owned(),
        });
    }
    Ok(AstRefactorInput {
        language,
        paths_or_globs: args.paths_or_globs,
        rules,
        dry_run: args.dry_run.then_some(true),
        max_lines_guard: args.max_lines_guard,
        allow_syntax_errors: args.allow_syntax_errors.then_some(true),
        respect_gitignore: None,
    })
}

fn build_replace_input(args: ReplaceArgs) -> Result<ScopedReplaceInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    if args.paths_or_globs.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "ax replace requires at least one --path or --input-json".to_owned(),
        });
    }
    let scope = args.scope.ok_or_else(|| AxError::SchemaOrUsageValidation {
        message: "ax replace requires --scope or --input-json".to_owned(),
    })?;
    let search = args
        .search
        .ok_or_else(|| AxError::SchemaOrUsageValidation {
            message: "ax replace requires --search or --input-json".to_owned(),
        })?;
    let replacement = args
        .replacement
        .ok_or_else(|| AxError::SchemaOrUsageValidation {
            message: "ax replace requires --replacement or --input-json".to_owned(),
        })?;

    Ok(ScopedReplaceInput {
        paths_or_globs: args.paths_or_globs,
        scope,
        search,
        replacement,
        is_regex: args.regex.then_some(true),
        dry_run: args.dry_run.then_some(true),
        expected_blake3_8: args.expected_blake3,
        max_lines_guard: args.max_lines_guard,
        respect_gitignore: None,
    })
}

fn build_write_input(args: WriteArgs) -> Result<WriteFileInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let path = args.path.ok_or_else(|| AxError::SchemaOrUsageValidation {
        message: "ax write requires <PATH> or --input-json".to_owned(),
    })?;
    let content = if args.content_stdin {
        read_stdin_utf8()?
    } else {
        args.content
            .ok_or_else(|| AxError::SchemaOrUsageValidation {
                message: "ax write requires --content, --content-stdin, or --input-json".to_owned(),
            })?
    };

    Ok(WriteFileInput {
        path,
        content,
        mode: args.mode.into(),
        expected_blake3_8: args.expected_blake3,
        max_lines_guard: args.max_lines_guard,
        dry_run: args.dry_run.then_some(true),
    })
}

fn build_inject_input(args: InjectArgs) -> Result<InjectSectionInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let path = args.path.ok_or_else(|| AxError::SchemaOrUsageValidation {
        message: "ax inject requires <PATH> or --input-json".to_owned(),
    })?;
    let content = args
        .content
        .ok_or_else(|| AxError::SchemaOrUsageValidation {
            message: "ax inject requires --content or --input-json".to_owned(),
        })?;

    let target = if let Some(token) = args.placeholder {
        InjectionTarget::Placeholder {
            token,
            allow_multiple: args.allow_multiple.then_some(true),
        }
    } else if let (Some(format), Some(action)) = (args.format, args.action) {
        if args.heading_path.is_empty() {
            return Err(AxError::SchemaOrUsageValidation {
                message: "ax inject heading target requires at least one --heading".to_owned(),
            });
        }
        InjectionTarget::Heading {
            format: format.into(),
            heading_path: args.heading_path,
            action: action.into(),
        }
    } else {
        return Err(AxError::SchemaOrUsageValidation {
            message:
                "ax inject requires either --placeholder or (--format, --heading, --action) or --input-json"
                    .to_owned(),
        });
    };

    Ok(InjectSectionInput {
        path,
        target,
        content,
        expected_blake3_8: args.expected_blake3,
        expected_file_sha256: args.expected_file_sha256,
        max_lines_guard: args.max_lines_guard,
        dry_run: args.dry_run.then_some(true),
    })
}

fn build_batch_input(args: &BatchArgs) -> Result<BatchToolsInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        let mut parsed: BatchToolsInput = load_json_input(raw)?;
        if args.dry_run {
            parsed.dry_run = Some(true);
        }
        return Ok(parsed);
    }
    if let Some(raw_steps) = args.steps_json.as_deref() {
        let steps: Vec<BatchStepSpec> = load_json_input(raw_steps)?;
        return Ok(BatchToolsInput {
            steps,
            dry_run: args.dry_run.then_some(true),
        });
    }
    let mut parsed: BatchToolsInput = load_json_input("-")?;
    if args.dry_run {
        parsed.dry_run = Some(true);
    }
    Ok(parsed)
}

fn build_verify_input(args: &VerifyArgs) -> Result<VerifyHashesInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    if args.targets.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "ax verify requires at least one PATH, PATH:BLAKE3_8, or PATH:blake3=H[,sha256=H] target or --input-json"
                .to_owned(),
        });
    }
    let targets = args
        .targets
        .iter()
        .map(|raw| parse_hash_target(raw))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(VerifyHashesInput { targets })
}

fn build_inspect_doc_input(args: InspectDocArgs) -> Result<InspectDocInput, AxError> {
    if let Some(raw) = args.input_json.as_deref() {
        return load_json_input(raw);
    }
    let path = args.path.ok_or_else(|| AxError::SchemaOrUsageValidation {
        message: "ax inspect-doc requires <PATH> or --input-json".to_owned(),
    })?;
    Ok(InspectDocInput {
        path,
        format_hint: args.format.map(Into::into),
        page_or_section_range: args.range,
        max_output_tokens: args.max_output_tokens,
        max_decompressed_bytes: args.max_decompressed_bytes,
        outline_only: args.outline.then_some(true),
        heading_path: (!args.heading_path.is_empty()).then_some(args.heading_path),
    })
}

fn load_json_input<T: DeserializeOwned>(raw: &str) -> Result<T, AxError> {
    let text = if raw == "-" {
        read_stdin_utf8()?
    } else {
        raw.to_owned()
    };
    serde_json::from_str::<T>(&text).map_err(|err| AxError::SchemaOrUsageValidation {
        message: format!("invalid JSON input payload: {err}"),
    })
}

fn read_stdin_utf8() -> Result<String, AxError> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed reading UTF-8 payload from stdin: {err}"),
        })?;
    Ok(buf)
}

fn parse_language_id(raw: &str) -> Result<LanguageId, String> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "rust" | "rs" => Ok(LanguageId::Rust),
        "clojure" | "clj" | "cljs" | "cljc" | "edn" => Ok(LanguageId::Clojure),
        "python" | "py" | "pyi" => Ok(LanguageId::Python),
        "haskell" | "hs" => Ok(LanguageId::Haskell),
        "go" => Ok(LanguageId::Go),
        "typescript" | "ts" => Ok(LanguageId::TypeScript),
        "tsx" => Ok(LanguageId::Tsx),
        "javascript" | "js" | "jsx" | "mjs" | "cjs" => Ok(LanguageId::JavaScript),
        "c" => Ok(LanguageId::C),
        "cpp" | "c++" | "cc" | "cxx" => Ok(LanguageId::Cpp),
        other => Err(format!("unsupported language '{other}'")),
    }
}

fn parse_line_range(raw: &str) -> Result<LineRange, String> {
    let (start_s, end_s) = raw
        .split_once(':')
        .or_else(|| raw.split_once("..="))
        .or_else(|| raw.split_once('-'))
        .ok_or_else(|| format!("invalid line range '{raw}': expected START:END"))?;
    let start = start_s
        .trim()
        .parse::<u32>()
        .map_err(|err| format!("invalid start_line in '{raw}': {err}"))?;
    let end = end_s
        .trim()
        .parse::<u32>()
        .map_err(|err| format!("invalid end_line in '{raw}': {err}"))?;
    LineRange::new(start, end).map_err(|err| err.to_string())
}

fn parse_scope(raw: &str) -> Result<SyntacticScope, String> {
    let trimmed = raw.trim();
    match trimmed {
        "comments" => return Ok(SyntacticScope::Comments),
        "doc_comments" | "doc-comments" => return Ok(SyntacticScope::DocComments),
        "strings" => return Ok(SyntacticScope::Strings),
        "imports" => return Ok(SyntacticScope::Imports),
        _ => {}
    }

    if let Some(name) = trimmed.strip_prefix("function:") {
        if name.is_empty() {
            return Err("function scope requires a non-empty name (function:NAME)".to_owned());
        }
        return Ok(SyntacticScope::Function {
            name: name.to_owned(),
        });
    }
    if let Some(name) = trimmed.strip_prefix("struct:") {
        if name.is_empty() {
            return Err("struct scope requires a non-empty name (struct:NAME)".to_owned());
        }
        return Ok(SyntacticScope::Struct {
            name: name.to_owned(),
        });
    }
    if let Some(range_raw) = trimmed.strip_prefix("lines:") {
        let range = parse_line_range(range_raw)?;
        return Ok(SyntacticScope::LineRange {
            start_line: range.start_line,
            end_line: range.end_line,
        });
    }

    Err(format!(
        "unknown scope '{raw}': expected comments, doc_comments, strings, imports, function:NAME, struct:NAME, or lines:START:END"
    ))
}

fn parse_hash_target(raw: &str) -> Result<HashTarget, AxError> {
    if raw.trim().is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "verify target must not be empty; expected PATH, PATH:BLAKE3_8, or PATH:blake3=H[,sha256=H]"
                .to_owned(),
        });
    }

    let Some((path, spec)) = raw.split_once(':') else {
        return Ok(HashTarget {
            path: raw.to_owned(),
            expected_blake3_8: None,
            expected_sha256_8: None,
        });
    };

    if path.trim().is_empty() || spec.trim().is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "invalid verify target '{raw}': expected PATH, PATH:BLAKE3_8, or PATH:blake3=H[,sha256=H]"
            ),
        });
    }

    if spec.contains('=') {
        let mut expected_blake3_8 = None;
        let mut expected_sha256_8 = None;
        for part in spec.split(',') {
            if part.trim().is_empty() {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!("empty digest entry in verify target '{raw}'"),
                });
            }
            let Some((k, v)) = part.split_once('=') else {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!("invalid digest spec '{part}' in verify target '{raw}'"),
                });
            };
            let value = v.trim();
            if value.is_empty() {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!("empty digest value for '{k}' in verify target '{raw}'"),
                });
            }
            match k.trim() {
                "blake3" | "blake3_8" => expected_blake3_8 = Some(value.to_owned()),
                "sha256" | "sha256_8" => expected_sha256_8 = Some(value.to_owned()),
                other => {
                    return Err(AxError::SchemaOrUsageValidation {
                        message: format!(
                            "unknown digest algorithm '{other}' in verify target '{raw}'"
                        ),
                    });
                }
            }
        }
        Ok(HashTarget {
            path: path.to_owned(),
            expected_blake3_8,
            expected_sha256_8,
        })
    } else {
        Ok(HashTarget {
            path: path.to_owned(),
            expected_blake3_8: Some(spec.trim().to_owned()),
            expected_sha256_8: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use aemacs_index::AxError;

    use super::{VerifyArgs, build_verify_input, parse_hash_target, write_cli_stdout_pipe_safe};

    struct BrokenPipeSink {
        fail_on_flush_only: bool,
    }

    impl BrokenPipeSink {
        const fn on_write() -> Self {
            Self {
                fail_on_flush_only: false,
            }
        }

        const fn on_flush() -> Self {
            Self {
                fail_on_flush_only: true,
            }
        }
    }

    impl Write for BrokenPipeSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_on_flush_only {
                Ok(buf.len())
            } else {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    struct PermissionDeniedSink {
        fail_on_flush_only: bool,
    }

    impl PermissionDeniedSink {
        const fn on_write() -> Self {
            Self {
                fail_on_flush_only: false,
            }
        }

        const fn on_flush() -> Self {
            Self {
                fail_on_flush_only: true,
            }
        }
    }

    impl Write for PermissionDeniedSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_on_flush_only {
                Ok(buf.len())
            } else {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
    }

    #[test]
    fn parse_hash_target_covers_full_grammar_matrix() -> Result<(), Box<dyn std::error::Error>> {
        let bare = parse_hash_target("Cargo.toml")?;
        assert_eq!(bare.path, "Cargo.toml");
        assert_eq!(bare.expected_blake3_8, None);
        assert_eq!(bare.expected_sha256_8, None);

        let positional = parse_hash_target("Cargo.toml:a1b2c3d4")?;
        assert_eq!(positional.path, "Cargo.toml");
        assert_eq!(positional.expected_blake3_8.as_deref(), Some("a1b2c3d4"));
        assert_eq!(positional.expected_sha256_8, None);

        let keyed = parse_hash_target("Cargo.toml:blake3=a1b2c3d4,sha256=e5f60718")?;
        assert_eq!(keyed.path, "Cargo.toml");
        assert_eq!(keyed.expected_blake3_8.as_deref(), Some("a1b2c3d4"));
        assert_eq!(keyed.expected_sha256_8.as_deref(), Some("e5f60718"));

        for invalid in [
            "",
            "   ",
            "Cargo.toml:",
            ":a1b2c3d4",
            "Cargo.toml:md5=12345678",
            "Cargo.toml:blake3=",
        ] {
            let err = parse_hash_target(invalid);
            assert!(
                matches!(err, Err(AxError::SchemaOrUsageValidation { .. })),
                "expected SchemaOrUsageValidation for {invalid:?}, got {err:?}"
            );
        }

        let empty_args = VerifyArgs {
            targets: Vec::new(),
            input_json: None,
        };
        assert!(matches!(
            build_verify_input(&empty_args),
            Err(AxError::SchemaOrUsageValidation { .. })
        ));
        Ok(())
    }

    #[test]
    fn write_cli_stdout_pipe_safe_handles_broken_pipe_and_permission_denied() {
        for ensure_newline in [false, true] {
            let mut broken_write = BrokenPipeSink::on_write();
            assert!(
                write_cli_stdout_pipe_safe(&mut broken_write, "payload", ensure_newline).is_ok()
            );

            let mut broken_flush = BrokenPipeSink::on_flush();
            assert!(
                write_cli_stdout_pipe_safe(&mut broken_flush, "payload", ensure_newline).is_ok()
            );

            let mut denied_write = PermissionDeniedSink::on_write();
            let write_err =
                write_cli_stdout_pipe_safe(&mut denied_write, "payload", ensure_newline);
            assert!(matches!(
                write_err,
                Err(AxError::InternalIoOrIndexError { .. })
            ));

            let mut denied_flush = PermissionDeniedSink::on_flush();
            let flush_err =
                write_cli_stdout_pipe_safe(&mut denied_flush, "payload", ensure_newline);
            assert!(matches!(
                flush_err,
                Err(AxError::InternalIoOrIndexError { .. })
            ));
        }
    }
}
