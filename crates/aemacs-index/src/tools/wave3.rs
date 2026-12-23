//! Wave-3 (`#3` `code_slice`) executable [`AxTool`] implementation.

use crate::context::WorkspaceContext;
use crate::error::AxError;
use crate::semantic::slice::execute_code_slice as run_code_slice;
use crate::tools::contracts::{CodeSliceInput, CodeSliceOutput, McpToolAnnotations};
use crate::tools::registry::AxTool;
use crate::types::DeliveryWave;

/// Executable Wave-3 tool for `code_slice` (`ax slice`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CodeSliceTool;

impl AxTool for CodeSliceTool {
    type Input = CodeSliceInput;
    type Output = CodeSliceOutput;

    const NAME: &'static str = "code_slice";
    const CLI_SUBCOMMAND: &'static str = "slice";
    const FAMILY_ID: &'static str = "#3";
    const WAVE: DeliveryWave = DeliveryWave::Wave3;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str =
        "Computes a causal program slice around a focal symbol with provenance tracking.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_code_slice(ctx, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

/// Executes `code_slice` (`#3`) against `ctx`, delegating to the causal program slicer.
///
/// # Errors
///
/// Propagates validation (`exit 2`), confinement (`exit 3`), missing symbol (`exit 6`),
/// missing semantic backend (`exit 7`), resource cap (`exit 8`), and I/O (`exit 1`) errors
/// from [`crate::semantic::slice::execute_code_slice`].
pub fn execute_code_slice(
    ctx: &WorkspaceContext,
    input: &CodeSliceInput,
) -> Result<CodeSliceOutput, AxError> {
    run_code_slice(ctx, input)
}
