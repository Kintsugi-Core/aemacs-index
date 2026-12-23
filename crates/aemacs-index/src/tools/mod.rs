//! Deterministic tool-dispatch facade, executable [`AxTool`] registry, Wave-1
//! tool implementations, `batch_tools` ACID coordinator, and `JSON` schema contracts.

pub mod batch;
pub mod contracts;
pub mod registry;
pub mod wave1;
pub mod wave2;
pub mod wave3;

use schemars::schema_for;

use crate::error::AxError;

pub use batch::BatchToolsTool;
pub use contracts::{ALL_TOOL_DESCRIPTORS, AxToolDescriptor, McpToolAnnotations};
pub use registry::{AxTool, AxToolRegistry, McpToolSpec, ToolCallResult};
pub use wave1::{
    AstRefactorTool, GrepSearchTool, InjectSectionTool, InspectDocTool, ListFilesTool,
    ParseAstTool, ReadCodeSpansTool, ReadManyFilesTool, RepoSkeletonTool, ScopedReplaceTool,
    VerifyHashesTool, WriteFileTool,
};
pub use wave2::{RepoMapTool, SymbolGraphQueryTool, execute_repo_map, execute_symbol_graph_query};
pub use wave3::{CodeSliceTool, execute_code_slice};

/// Looks up the static [`AxToolDescriptor`] matching an exact canonical tool `name`.
#[must_use]
pub fn find_tool_descriptor(name: &str) -> Option<&'static AxToolDescriptor> {
    ALL_TOOL_DESCRIPTORS.iter().find(|desc| desc.name == name)
}

/// Generates the canonical `JSON` Schema for a tool's input payload by `name`.
///
/// # Errors
///
/// Returns [`AxError::TargetNotFound`] if `name` is not one of the 16 canonical
/// endpoints, or [`AxError::InternalIoOrIndexError`] if schema serialization fails.
pub fn tool_input_schema(name: &str) -> Result<serde_json::Value, AxError> {
    let schema = match name {
        "repo_map" => schema_for!(contracts::RepoMapInput),
        "repo_skeleton" => schema_for!(contracts::RepoSkeletonInput),
        "code_slice" => schema_for!(contracts::CodeSliceInput),
        "symbol_graph_query" => schema_for!(contracts::SymbolGraphQueryInput),
        "parse_ast" => schema_for!(contracts::ParseAstInput),
        "read_code_spans" => schema_for!(contracts::ReadCodeSpansInput),
        "list_files" => schema_for!(contracts::ListFilesInput),
        "read_many_files" => schema_for!(contracts::ReadManyFilesInput),
        "grep_search" => schema_for!(contracts::GrepSearchInput),
        "ast_refactor" => schema_for!(contracts::AstRefactorInput),
        "scoped_replace" => schema_for!(contracts::ScopedReplaceInput),
        "write_file" => schema_for!(contracts::WriteFileInput),
        "inject_section" => schema_for!(contracts::InjectSectionInput),
        "batch_tools" => schema_for!(contracts::BatchToolsInput),
        "verify_hashes" => schema_for!(contracts::VerifyHashesInput),
        "inspect_doc" => schema_for!(contracts::InspectDocInput),
        other => {
            return Err(AxError::TargetNotFound {
                target: other.to_owned(),
            });
        }
    };
    serde_json::to_value(schema).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("failed to serialize input schema for '{name}': {err}"),
    })
}

/// Generates the canonical `JSON` Schema for a tool's output payload by `name`.
///
/// # Errors
///
/// Returns [`AxError::TargetNotFound`] if `name` is not one of the 16 canonical
/// endpoints, or [`AxError::InternalIoOrIndexError`] if schema serialization fails.
pub fn tool_output_schema(name: &str) -> Result<serde_json::Value, AxError> {
    let schema = match name {
        "repo_map" => schema_for!(contracts::RepoMapOutput),
        "repo_skeleton" => schema_for!(contracts::RepoSkeletonOutput),
        "code_slice" => schema_for!(contracts::CodeSliceOutput),
        "symbol_graph_query" => schema_for!(contracts::SymbolGraphQueryOutput),
        "parse_ast" => schema_for!(contracts::ParseAstOutput),
        "read_code_spans" => schema_for!(contracts::ReadCodeSpansOutput),
        "list_files" => schema_for!(contracts::ListFilesOutput),
        "read_many_files" => schema_for!(contracts::ReadManyFilesOutput),
        "grep_search" => schema_for!(contracts::GrepSearchOutput),
        "ast_refactor" => schema_for!(contracts::AstRefactorOutput),
        "scoped_replace" => schema_for!(contracts::ScopedReplaceOutput),
        "write_file" => schema_for!(contracts::WriteFileOutput),
        "inject_section" => schema_for!(contracts::InjectSectionOutput),
        "batch_tools" => schema_for!(contracts::BatchToolsOutput),
        "verify_hashes" => schema_for!(contracts::VerifyHashesOutput),
        "inspect_doc" => schema_for!(contracts::InspectDocOutput),
        other => {
            return Err(AxError::TargetNotFound {
                target: other.to_owned(),
            });
        }
    };
    serde_json::to_value(schema).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("failed to serialize output schema for '{name}': {err}"),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::{AxToolRegistry, BatchToolsTool, WriteFileTool};
    use crate::context::WorkspaceContext;
    use crate::error::{AxError, AxErrorCode};
    use crate::fs::compute_digests;
    use crate::tools::contracts::{BatchStepSpec, BatchToolsInput, WriteFileInput, WriteMode};
    use crate::tools::registry::AxTool;

    #[test]
    fn wave1_registry_exposes_exact_13_tools_and_hides_wave2_wave3()
    -> Result<(), Box<dyn std::error::Error>> {
        let registry = AxToolRegistry::wave1();
        assert_eq!(registry.len(), 13);

        let names: Vec<&str> = registry.descriptors().into_iter().map(|d| d.name).collect();
        for expected in [
            "repo_skeleton",
            "parse_ast",
            "read_code_spans",
            "list_files",
            "read_many_files",
            "grep_search",
            "ast_refactor",
            "scoped_replace",
            "write_file",
            "inject_section",
            "batch_tools",
            "verify_hashes",
            "inspect_doc",
        ] {
            assert!(
                names.contains(&expected),
                "missing Wave-1 tool '{expected}' in registry"
            );
        }

        for deferred in ["repo_map", "symbol_graph_query", "code_slice"] {
            assert!(
                !registry.contains(deferred),
                "Wave-2/3 tool '{deferred}' must NOT be exposed in Wave-1 registry"
            );
        }

        let mcp_specs = registry.mcp_tools_list()?;
        assert_eq!(mcp_specs.len(), 13);
        Ok(())
    }

    #[test]
    fn wave2_exposes_15_tools_and_wave3_default_exposes_all_16_tools()
    -> Result<(), Box<dyn std::error::Error>> {
        let wave2 = AxToolRegistry::wave2();
        assert_eq!(wave2.len(), 15);
        assert!(wave2.contains("repo_map"));
        assert!(wave2.contains("symbol_graph_query"));
        assert!(!wave2.contains("code_slice"));
        assert_eq!(wave2.mcp_tools_list()?.len(), 15);

        let registry = AxToolRegistry::default();
        assert_eq!(registry.len(), 16);
        assert_eq!(AxToolRegistry::wave3().len(), 16);
        assert!(registry.contains("repo_map"));
        assert!(registry.contains("symbol_graph_query"));
        assert!(registry.contains("code_slice"));

        let mcp_specs = registry.mcp_tools_list()?;
        assert_eq!(mcp_specs.len(), 16);
        Ok(())
    }

    #[test]
    fn unknown_json_key_fails_closed_with_exit_2_and_zero_writes()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let modified: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
        let modified_clone = Arc::clone(&modified);

        let ctx = WorkspaceContext::builder(tmp.path())
            .with_on_file_modified(Arc::new(move |rel| {
                if let Ok(mut guard) = modified_clone.lock() {
                    guard.push(rel.to_path_buf());
                }
            }))
            .build()?;

        let registry = AxToolRegistry::wave1();
        let Err(err) = registry.call_json(
            &ctx,
            "write_file",
            json!({
                "path": "src/new.rs",
                "content": "fn main() {}\n",
                "mode": "create_new",
                "dryRun": true
            }),
        ) else {
            return Err("expected unknown camelCase key dryRun to be rejected".into());
        };

        assert_eq!(err.code(), AxErrorCode::AxErrSchemaValidation);
        assert_eq!(err.exit_code(), 2);
        assert_eq!(err.json_rpc_code(), Some(-32602));
        assert!(!tmp.path().join("src/new.rs").exists());
        assert!(modified.lock().map_or(true, |guard| guard.is_empty()));
        Ok(())
    }

    #[test]
    fn batch_tools_rejects_empty_nested_and_upfront_invalid_step_before_step_1()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ctx = WorkspaceContext::open(tmp.path())?;

        // Empty batch -> exit 2
        let Err(empty_err) = BatchToolsTool::execute(
            &ctx,
            BatchToolsInput {
                steps: Vec::new(),
                dry_run: None,
            },
        ) else {
            return Err("expected empty batch to fail".into());
        };
        assert_eq!(empty_err.exit_code(), 2);

        // Nested batch_tools -> exit 2
        let Err(nested_err) = BatchToolsTool::execute(
            &ctx,
            BatchToolsInput {
                steps: vec![BatchStepSpec {
                    step_id: "nested".to_owned(),
                    tool: "batch_tools".to_owned(),
                    arguments: json!({ "steps": [] }),
                }],
                dry_run: None,
            },
        ) else {
            return Err("expected nested batch_tools to fail".into());
        };
        assert_eq!(nested_err.exit_code(), 2);

        // Step 1 valid write, Step 2 has unknown key -> rejected BEFORE Step 1 runs (0 disk writes)
        let Err(upfront_err) = BatchToolsTool::execute(
            &ctx,
            BatchToolsInput {
                steps: vec![
                    BatchStepSpec {
                        step_id: "s1".to_owned(),
                        tool: "write_file".to_owned(),
                        arguments: json!({
                            "path": "a.rs",
                            "content": "pub fn a() {}\n",
                            "mode": "create_new"
                        }),
                    },
                    BatchStepSpec {
                        step_id: "s2".to_owned(),
                        tool: "write_file".to_owned(),
                        arguments: json!({
                            "path": "b.rs",
                            "content": "pub fn b() {}\n",
                            "mode": "create_new",
                            "dryRun": true
                        }),
                    },
                ],
                dry_run: Some(false),
            },
        ) else {
            return Err("expected upfront schema rejection on step 2".into());
        };
        assert_eq!(upfront_err.exit_code(), 2);
        assert!(!tmp.path().join("a.rs").exists());
        Ok(())
    }

    #[test]
    fn batch_tools_dry_run_and_rollback_fire_zero_hooks() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let alpha_path = tmp.path().join("src").join("alpha.rs");
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(&alpha_path, "// old note\npub fn alpha() -> u32 { 1 }\n")?;
        let initial_hash = compute_digests(b"// old note\npub fn alpha() -> u32 { 1 }\n").blake3_8;

        let modified: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
        let modified_clone = Arc::clone(&modified);
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_on_file_modified(Arc::new(move |rel| {
                if let Ok(mut guard) = modified_clone.lock() {
                    guard.push(rel.to_path_buf());
                }
            }))
            .build()?;

        // 1) dry_run: Step 1 stages alpha.rs, Step 2 reads staged alpha.rs and verifies new hash.
        let step1_content = "// updated note\npub fn alpha() -> u32 { 42 }\n";
        let step1_hash = compute_digests(step1_content.as_bytes()).blake3_8;

        let dry_out = BatchToolsTool::execute(
            &ctx,
            BatchToolsInput {
                steps: vec![
                    BatchStepSpec {
                        step_id: "step_write".to_owned(),
                        tool: "write_file".to_owned(),
                        arguments: json!({
                            "path": "src/alpha.rs",
                            "content": step1_content,
                            "mode": "overwrite",
                            "expected_blake3_8": initial_hash
                        }),
                    },
                    BatchStepSpec {
                        step_id: "step_verify_staged".to_owned(),
                        tool: "verify_hashes".to_owned(),
                        arguments: json!({
                            "targets": [{
                                "path": "src/alpha.rs",
                                "expected_blake3_8": step1_hash
                            }]
                        }),
                    },
                ],
                dry_run: Some(true),
            },
        )?;
        assert!(dry_out.dry_run);
        assert!(!dry_out.committed);
        assert_eq!(dry_out.step_results.len(), 2);
        assert_eq!(dry_out.step_results[1].output["all_clean"], json!(true));
        assert_eq!(dry_out.cumulative_diffs.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&alpha_path)?,
            "// old note\npub fn alpha() -> u32 { 1 }\n"
        );
        assert!(modified.lock().is_ok_and(|g| g.is_empty()));

        // 2) Rollback: Step 1 stages write, Step 2 fails precondition -> exit 5 naming failed_step_id, 0 hooks.
        let Err(rollback_err) = BatchToolsTool::execute(
            &ctx,
            BatchToolsInput {
                steps: vec![
                    BatchStepSpec {
                        step_id: "step_ok".to_owned(),
                        tool: "write_file".to_owned(),
                        arguments: json!({
                            "path": "src/alpha.rs",
                            "content": step1_content,
                            "mode": "overwrite",
                            "expected_blake3_8": initial_hash
                        }),
                    },
                    BatchStepSpec {
                        step_id: "step_fail_guard".to_owned(),
                        tool: "write_file".to_owned(),
                        arguments: json!({
                            "path": "src/alpha.rs",
                            "content": "pub fn bad() {}\n",
                            "mode": "overwrite",
                            "expected_blake3_8": "00000000"
                        }),
                    },
                ],
                dry_run: Some(false),
            },
        ) else {
            return Err("expected batch transaction rollback".into());
        };
        assert_eq!(rollback_err.exit_code(), 5);
        match rollback_err {
            AxError::BatchTransactionRolledBack { failed_step_id, .. } => {
                assert_eq!(failed_step_id, "step_fail_guard");
            }
            other => return Err(format!("unexpected error variant: {other:?}").into()),
        }
        assert_eq!(
            std::fs::read_to_string(&alpha_path)?,
            "// old note\npub fn alpha() -> u32 { 1 }\n"
        );
        assert!(modified.lock().is_ok_and(|g| g.is_empty()));
        Ok(())
    }

    #[test]
    fn batch_tools_acid_commit_fires_post_commit_hooks() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let alpha_path = tmp.path().join("src").join("alpha.rs");
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(&alpha_path, "// old note\npub fn alpha() -> u32 { 1 }\n")?;
        let initial_hash = compute_digests(b"// old note\npub fn alpha() -> u32 { 1 }\n").blake3_8;
        let step1_content = "// updated note\npub fn alpha() -> u32 { 42 }\n";

        let modified: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
        let modified_clone = Arc::clone(&modified);
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_on_file_modified(Arc::new(move |rel| {
                if let Ok(mut guard) = modified_clone.lock() {
                    guard.push(rel.to_path_buf());
                }
            }))
            .build()?;

        let commit_out = BatchToolsTool::execute(
            &ctx,
            BatchToolsInput {
                steps: vec![
                    BatchStepSpec {
                        step_id: "s_alpha".to_owned(),
                        tool: "write_file".to_owned(),
                        arguments: json!({
                            "path": "src/alpha.rs",
                            "content": step1_content,
                            "mode": "overwrite",
                            "expected_blake3_8": initial_hash
                        }),
                    },
                    BatchStepSpec {
                        step_id: "s_beta".to_owned(),
                        tool: "write_file".to_owned(),
                        arguments: json!({
                            "path": "src/beta.rs",
                            "content": "pub fn beta() -> u32 { 7 }\n",
                            "mode": "create_new"
                        }),
                    },
                ],
                dry_run: Some(false),
            },
        )?;
        assert!(commit_out.committed);
        assert!(!commit_out.dry_run);
        assert_eq!(std::fs::read_to_string(&alpha_path)?, step1_content);
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("src/beta.rs"))?,
            "pub fn beta() -> u32 { 7 }\n"
        );
        let hooks = modified.lock().map_err(|_| "mutex poisoned")?.clone();
        assert_eq!(
            hooks,
            vec![PathBuf::from("src/alpha.rs"), PathBuf::from("src/beta.rs")]
        );

        let before_count = hooks.len();
        let _dry_single = WriteFileTool::execute(
            &ctx,
            WriteFileInput {
                path: "src/beta.rs".to_owned(),
                content: "pub fn beta() -> u32 { 99 }\n".to_owned(),
                mode: WriteMode::Overwrite,
                expected_blake3_8: None,
                max_lines_guard: None,
                dry_run: Some(true),
            },
        )?;
        let after_count = modified.lock().map_err(|_| "mutex poisoned")?.len();
        assert_eq!(before_count, after_count);
        Ok(())
    }
}
