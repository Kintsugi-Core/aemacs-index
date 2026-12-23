//! Executable [`AxTool`] trait and type-erased [`AxToolRegistry`] for Wave-1+ dispatch.
//!
//! # Security & Confinement
//!
//! - Every tool's input contract enforces strict `#[serde(deny_unknown_fields)]`
//!   deserialization before dispatching against [`WorkspaceContext`].
//!
//! # Complexity / Invariants
//!
//! - Registration order is preserved deterministically for stable `MCP` `tools/list`
//!   serialization across platforms.

use core::fmt;

use schemars::{JsonSchema, schema_for};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::context::WorkspaceContext;
use crate::error::AxError;
use crate::tools::batch::BatchToolsTool;
use crate::tools::contracts::{AxToolDescriptor, McpToolAnnotations};
use crate::tools::wave1::{
    AstRefactorTool, GrepSearchTool, InjectSectionTool, InspectDocTool, ListFilesTool,
    ParseAstTool, ReadCodeSpansTool, ReadManyFilesTool, RepoSkeletonTool, ScopedReplaceTool,
    VerifyHashesTool, WriteFileTool,
};
use crate::tools::wave2::{RepoMapTool, SymbolGraphQueryTool};
use crate::tools::wave3::CodeSliceTool;
use crate::types::DeliveryWave;

/// Strongly typed, executable `aemacs-index` tool contract shared by library callers,
/// the `ax` CLI, and the `MCP` stdio server.
///
/// # Security & Confinement
///
/// - Implementations must validate all paths through [`crate::RelPath::parse`] and
///   [`crate::fs::ConfinedWorkspace`], and must document side-effect behavior via
///   [`Self::ANNOTATIONS`].
///
/// # Complexity / Invariants
///
/// - `Self::NAME` (`snake_case`) and `Self::CLI_SUBCOMMAND` (`kebab-case`) uniquely
///   identify the tool within an [`AxToolRegistry`].
pub trait AxTool: Send + Sync + fmt::Debug {
    /// Strict `#[serde(deny_unknown_fields)]` input contract.
    type Input: DeserializeOwned + Serialize + JsonSchema + Send;
    /// Structured output contract.
    type Output: Serialize + JsonSchema + Send;

    /// Canonical `MCP` / `batch_tools` endpoint name (`snake_case`).
    const NAME: &'static str;
    /// Canonical `CLI` subcommand name (`kebab-case`).
    const CLI_SUBCOMMAND: &'static str;
    /// Requirement family identifier (e.g., `"#2"`, `"#12"`).
    const FAMILY_ID: &'static str;
    /// Incremental delivery wave label.
    const WAVE: DeliveryWave;
    /// `MCP` behavioral annotation hints.
    const ANNOTATIONS: McpToolAnnotations;
    /// Concise single-sentence tool summary.
    const SUMMARY: &'static str;

    /// Executes this tool against `ctx` using strictly validated `input`.
    ///
    /// # Errors
    ///
    /// Returns a typed [`AxError`] on schema/usage, confinement, precondition,
    /// transaction rollback, missing target, resource limit, or I/O failures.
    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError>;

    /// Renders unescaped `MCP` text output for `output`.
    #[must_use]
    fn render_mcp_text(output: &Self::Output) -> String;
}

/// Dual-format result returned by [`AxToolRegistry::call_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallResult {
    /// Unescaped `MCP` text representation produced by [`AxTool::render_mcp_text`].
    pub text: String,
    /// Structured `JSON` representation of [`AxTool::Output`].
    pub structured: serde_json::Value,
}

/// Wire-ready `MCP` `tools/list` tool specification entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolSpec {
    /// Canonical `snake_case` tool name.
    pub name: String,
    /// Human-readable single-sentence tool summary.
    pub description: String,
    /// Strict `JSON` Schema generated from [`AxTool::Input`].
    pub input_schema: serde_json::Value,
    /// `MCP` behavioral safety annotations.
    pub annotations: McpToolAnnotations,
}

struct RegisteredTool {
    descriptor: AxToolDescriptor,
    input_schema: fn() -> Result<serde_json::Value, AxError>,
    output_schema: fn() -> Result<serde_json::Value, AxError>,
    validate_json: fn(&serde_json::Value) -> Result<(), AxError>,
    execute_json: fn(&WorkspaceContext, serde_json::Value) -> Result<ToolCallResult, AxError>,
}

impl fmt::Debug for RegisteredTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredTool")
            .field("descriptor", &self.descriptor)
            .finish_non_exhaustive()
    }
}

/// Deterministic registry of executable [`AxTool`] implementations.
///
/// Preserves registration order for stable `MCP` `tools/list` output and supports
/// zero-boilerplate registration of future waves without changing dispatch call sites.
#[derive(Debug)]
pub struct AxToolRegistry {
    tools: Vec<RegisteredTool>,
}

impl Default for AxToolRegistry {
    fn default() -> Self {
        Self::wave3()
    }
}

impl AxToolRegistry {
    /// Creates an empty [`AxToolRegistry`].
    #[must_use]
    pub const fn new() -> Self {
        Self { tools: Vec::new() }
    }

    /// Creates an [`AxToolRegistry`] populated with all **13 Wave-1** tools.
    ///
    /// Preserved for Wave-1 compatibility checks; Wave-2 (`repo_map`, `symbol_graph_query`)
    /// and Wave-3 (`code_slice`) endpoints are omitted in this profile.
    #[must_use]
    pub fn wave1() -> Self {
        let mut registry = Self::new();
        registry.register::<RepoSkeletonTool>();
        registry.register::<ParseAstTool>();
        registry.register::<ReadCodeSpansTool>();
        registry.register::<ListFilesTool>();
        registry.register::<ReadManyFilesTool>();
        registry.register::<GrepSearchTool>();
        registry.register::<AstRefactorTool>();
        registry.register::<ScopedReplaceTool>();
        registry.register::<WriteFileTool>();
        registry.register::<InjectSectionTool>();
        registry.register::<BatchToolsTool>();
        registry.register::<VerifyHashesTool>();
        registry.register::<InspectDocTool>();
        registry
    }

    /// Creates an [`AxToolRegistry`] populated with all **15 Wave-1 + Wave-2** tools
    /// (adding `repo_map` and `symbol_graph_query` while keeping Wave-3 `code_slice` hidden).
    #[must_use]
    pub fn wave2() -> Self {
        let mut registry = Self::new();
        registry.register::<RepoMapTool>();
        registry.register::<RepoSkeletonTool>();
        registry.register::<SymbolGraphQueryTool>();
        registry.register::<ParseAstTool>();
        registry.register::<ReadCodeSpansTool>();
        registry.register::<ListFilesTool>();
        registry.register::<ReadManyFilesTool>();
        registry.register::<GrepSearchTool>();
        registry.register::<AstRefactorTool>();
        registry.register::<ScopedReplaceTool>();
        registry.register::<WriteFileTool>();
        registry.register::<InjectSectionTool>();
        registry.register::<BatchToolsTool>();
        registry.register::<VerifyHashesTool>();
        registry.register::<InspectDocTool>();
        registry
    }

    /// Creates an [`AxToolRegistry`] populated with all **16** canonical tools
    /// (Wave-1 + Wave-2 + Wave-3 `code_slice`) in canonical catalog order.
    #[must_use]
    pub fn wave3() -> Self {
        let mut registry = Self::new();
        registry.register::<RepoMapTool>();
        registry.register::<RepoSkeletonTool>();
        registry.register::<CodeSliceTool>();
        registry.register::<SymbolGraphQueryTool>();
        registry.register::<ParseAstTool>();
        registry.register::<ReadCodeSpansTool>();
        registry.register::<ListFilesTool>();
        registry.register::<ReadManyFilesTool>();
        registry.register::<GrepSearchTool>();
        registry.register::<AstRefactorTool>();
        registry.register::<ScopedReplaceTool>();
        registry.register::<WriteFileTool>();
        registry.register::<InjectSectionTool>();
        registry.register::<BatchToolsTool>();
        registry.register::<VerifyHashesTool>();
        registry.register::<InspectDocTool>();
        registry
    }

    /// Registers a concrete [`AxTool`] type, replacing any prior registration with the
    /// same canonical `NAME`.
    pub fn register<T: AxTool + 'static>(&mut self) {
        let entry = RegisteredTool {
            descriptor: AxToolDescriptor {
                name: T::NAME,
                cli_subcommand: T::CLI_SUBCOMMAND,
                family_id: T::FAMILY_ID,
                wave: T::WAVE,
                annotations: T::ANNOTATIONS,
                summary: T::SUMMARY,
            },
            input_schema: schema_for_input::<T>,
            output_schema: schema_for_output::<T>,
            validate_json: validate_input_json::<T>,
            execute_json: execute_tool_json::<T>,
        };

        if let Some(existing) = self
            .tools
            .iter_mut()
            .find(|tool| tool.descriptor.name == T::NAME)
        {
            *existing = entry;
        } else {
            self.tools.push(entry);
        }
    }

    /// Returns the number of registered tools.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.tools.len()
    }

    /// Returns `true` if no tools are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Returns `true` if a tool with canonical `name` is registered.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.find(name).is_some()
    }

    /// Returns static descriptors for all registered tools in deterministic registration order.
    #[must_use]
    pub fn descriptors(&self) -> Vec<AxToolDescriptor> {
        self.tools.iter().map(|tool| tool.descriptor).collect()
    }

    /// Looks up the static [`AxToolDescriptor`] for `name`.
    #[must_use]
    pub fn descriptor(&self, name: &str) -> Option<AxToolDescriptor> {
        self.find(name).map(|tool| tool.descriptor)
    }

    /// Looks up the static [`AxToolDescriptor`] by its `CLI` subcommand name.
    #[must_use]
    pub fn descriptor_by_cli(&self, cli_subcommand: &str) -> Option<AxToolDescriptor> {
        self.tools
            .iter()
            .find(|tool| tool.descriptor.cli_subcommand == cli_subcommand)
            .map(|tool| tool.descriptor)
    }

    /// Generates the strict `JSON` input schema for registered tool `name`.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::TargetNotFound`] (`exit 6`) if `name` is not registered,
    /// or [`AxError::InternalIoOrIndexError`] (`exit 1`) on serialization failure.
    pub fn input_schema(&self, name: &str) -> Result<serde_json::Value, AxError> {
        let entry = self.require(name)?;
        (entry.input_schema)()
    }

    /// Generates the `JSON` output schema for registered tool `name`.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::TargetNotFound`] (`exit 6`) if `name` is not registered,
    /// or [`AxError::InternalIoOrIndexError`] (`exit 1`) on serialization failure.
    pub fn output_schema(&self, name: &str) -> Result<serde_json::Value, AxError> {
        let entry = self.require(name)?;
        (entry.output_schema)()
    }

    /// Strictly validates `arguments` against registered tool `name`'s input schema
    /// without performing any workspace I/O.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`, JSON-RPC `-32602`) if
    /// `name` is unknown or `arguments` fails `#[serde(deny_unknown_fields)]` deserialization.
    pub fn validate_arguments(
        &self,
        name: &str,
        arguments: &serde_json::Value,
    ) -> Result<(), AxError> {
        let Some(entry) = self.find(name) else {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!("unknown or unregistered tool '{name}'"),
            });
        };
        (entry.validate_json)(arguments)
    }

    /// Strictly deserializes `arguments`, executes registered tool `name` against `ctx`,
    /// and returns both unescaped `MCP` text and structured `JSON` output.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`, JSON-RPC `-32602`) if
    /// `name` is unknown or `arguments` fails strict schema validation, or propagates
    /// the tool's domain [`AxError`].
    pub fn call_json(
        &self,
        ctx: &WorkspaceContext,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<ToolCallResult, AxError> {
        let Some(entry) = self.find(name) else {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!("unknown or unregistered tool '{name}'"),
            });
        };
        (entry.execute_json)(ctx, arguments)
    }

    /// Builds the canonical `MCP` `tools/list` payload for all currently registered tools.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if any tool's input schema
    /// fails to serialize to `JSON`.
    pub fn mcp_tools_list(&self) -> Result<Vec<McpToolSpec>, AxError> {
        let mut specs = Vec::with_capacity(self.tools.len());
        for entry in &self.tools {
            let input_schema = (entry.input_schema)()?;
            specs.push(McpToolSpec {
                name: entry.descriptor.name.to_owned(),
                description: entry.descriptor.summary.to_owned(),
                input_schema,
                annotations: entry.descriptor.annotations,
            });
        }
        Ok(specs)
    }

    fn find(&self, name: &str) -> Option<&RegisteredTool> {
        self.tools.iter().find(|tool| tool.descriptor.name == name)
    }

    fn require(&self, name: &str) -> Result<&RegisteredTool, AxError> {
        self.find(name).ok_or_else(|| AxError::TargetNotFound {
            target: name.to_owned(),
        })
    }
}

fn schema_for_input<T: AxTool>() -> Result<serde_json::Value, AxError> {
    serde_json::to_value(schema_for!(T::Input)).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("failed to serialize input schema for '{}': {err}", T::NAME),
    })
}

fn schema_for_output<T: AxTool>() -> Result<serde_json::Value, AxError> {
    serde_json::to_value(schema_for!(T::Output)).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("failed to serialize output schema for '{}': {err}", T::NAME),
    })
}

fn validate_input_json<T: AxTool>(arguments: &serde_json::Value) -> Result<(), AxError> {
    serde_json::from_value::<T::Input>(arguments.clone()).map_err(|err| {
        AxError::SchemaOrUsageValidation {
            message: format!("invalid arguments for '{}': {err}", T::NAME),
        }
    })?;
    Ok(())
}

fn execute_tool_json<T: AxTool>(
    ctx: &WorkspaceContext,
    arguments: serde_json::Value,
) -> Result<ToolCallResult, AxError> {
    let input = serde_json::from_value::<T::Input>(arguments).map_err(|err| {
        AxError::SchemaOrUsageValidation {
            message: format!("invalid arguments for '{}': {err}", T::NAME),
        }
    })?;
    let output = T::execute(ctx, input)?;
    let text = T::render_mcp_text(&output);
    let structured =
        serde_json::to_value(&output).map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to serialize output for '{}': {err}", T::NAME),
        })?;
    Ok(ToolCallResult { text, structured })
}
