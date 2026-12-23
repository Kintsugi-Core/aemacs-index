//! Atomic multi-step `batch_tools` coordinator over [`VirtualOverlay`] and [`crate::fs::TxJournal`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::context::{OnFileModifiedBridge, WorkspaceContext};
use crate::error::AxError;
use crate::fs::{
    VirtualFileState, VirtualOverlay, compute_digests, ensure_writable_path, format_hex_prefix_8,
};
use crate::mutate::{count_lines_changed, unified_diff};
use crate::search::{
    grep_search_with_overlay, is_glob_pattern, list_files_with_overlay,
    read_code_spans_with_overlay, read_many_files_with_context, verify_hashes_with_overlay,
    walker::validate_confined_glob,
};
use crate::tools::contracts::{
    AstRefactorInput, BatchStepResult, BatchStepSpec, BatchToolsInput, BatchToolsOutput,
    GrepSearchInput, InjectSectionInput, InspectDocInput, ListFilesInput, McpToolAnnotations,
    MutationFileReport, ParseAstInput, ReadCodeSpansInput, ReadManyFilesInput, RepoSkeletonInput,
    ScopedReplaceInput, VerifyHashesInput, WriteFileInput,
};
use crate::tools::registry::AxTool;
use crate::tools::wave1::{
    BatchOverlaySink, execute_ast_refactor, execute_inject_section, execute_inspect_doc,
    execute_parse_ast, execute_repo_skeleton, execute_scoped_replace, execute_write_file,
    validate_mutating_paths_or_globs,
};
use crate::types::{DeliveryWave, RelPath};

static BATCH_TX_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Executable Wave-1 tool for `batch_tools` (`ax batch`).
#[derive(Debug, Default, Clone, Copy)]
pub struct BatchToolsTool;

impl AxTool for BatchToolsTool {
    type Input = BatchToolsInput;
    type Output = BatchToolsOutput;

    const NAME: &'static str = "batch_tools";
    const CLI_SUBCOMMAND: &'static str = "batch";
    const FAMILY_ID: &'static str = "#12";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::MUTATING;
    const SUMMARY: &'static str =
        "Executes an ordered sequence of tool steps as one atomic rollback-safe transaction.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_batch_tools(ctx, input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

enum ParsedStepInput {
    RepoSkeleton(RepoSkeletonInput),
    ParseAst(ParseAstInput),
    ReadCodeSpans(ReadCodeSpansInput),
    ListFiles(ListFilesInput),
    ReadManyFiles(ReadManyFilesInput),
    GrepSearch(GrepSearchInput),
    AstRefactor(AstRefactorInput),
    ScopedReplace(ScopedReplaceInput),
    WriteFile(WriteFileInput),
    InjectSection(InjectSectionInput),
    VerifyHashes(VerifyHashesInput),
    InspectDoc(InspectDocInput),
}

struct ParsedStep {
    step_id: String,
    tool: String,
    input: ParsedStepInput,
}

fn execute_batch_tools(
    ctx: &WorkspaceContext,
    input: BatchToolsInput,
) -> Result<BatchToolsOutput, AxError> {
    if input.steps.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "batch_tools requires at least one step".to_owned(),
        });
    }

    // Steps 1 & 2: Reject nested batch_tools, strictly deserialize ALL step schemas,
    // and enforce confinement & protected metadata barriers upfront BEFORE executing Step 1
    // so unknown fields (exit 2) and security violations (exit 3) fail closed with 0 staging.
    let parsed_steps = parse_all_steps_upfront(input.steps)?;
    validate_steps_security_upfront(&parsed_steps)?;
    let dry_run = input.dry_run.unwrap_or(false);

    // Step 3: Execute steps 1..=M sequentially against a shared VirtualOverlay.
    let mut overlay = VirtualOverlay::new();
    let mut replacements_by_path: BTreeMap<RelPath, u32> = BTreeMap::new();
    let mut last_writer_step: BTreeMap<RelPath, String> = BTreeMap::new();
    let mut step_results = Vec::with_capacity(parsed_steps.len());

    for step in parsed_steps {
        let step_outcome = execute_parsed_step(
            ctx,
            &step.step_id,
            step.input,
            &mut overlay,
            &mut replacements_by_path,
            &mut last_writer_step,
        );

        match step_outcome {
            Ok(output_json) => {
                step_results.push(BatchStepResult {
                    step_id: step.step_id,
                    tool: step.tool,
                    ok: true,
                    output: output_json,
                });
            }
            Err(step_err) => {
                if dry_run
                    || matches!(
                        step_err,
                        AxError::ConfinementViolation { .. }
                            | AxError::ProtectedWorkspaceMetadata { .. }
                    )
                {
                    return Err(step_err);
                }

                // Step 5 (overlay-phase failure): exercise TxJournal rollback if anything was
                // staged so pre-batch files and POSIX modes are verified intact with 0 hooks,
                // and return BatchTransactionRolledBack (exit 5) naming failed_step_id.
                let transaction_id = if overlay.is_empty() {
                    synthetic_tx_id("rollback", &step.step_id)
                } else {
                    let journal = ctx.open_for_mutation()?;
                    let prepared = journal.prepare(&overlay)?;
                    let tx_id = prepared.transaction_id.clone();
                    let _rollback_report = journal.rollback(ctx.workspace(), &prepared)?;
                    tx_id
                };

                return Err(AxError::BatchTransactionRolledBack {
                    transaction_id,
                    failed_step_id: step.step_id,
                    cause: step_err.to_string(),
                });
            }
        }
    }

    let cumulative_diffs = build_cumulative_diffs(&overlay, &replacements_by_path);

    // Step 4: dry_run == true -> 0 disk writes, 0 OnFileModified invocations.
    if dry_run {
        let tx_seed = step_results
            .first()
            .map_or("dry", |first| first.step_id.as_str());
        return Ok(BatchToolsOutput {
            dry_run: true,
            transaction_id: synthetic_tx_id("dry", tx_seed),
            committed: false,
            step_results,
            cumulative_diffs,
        });
    }

    // Step 5: dry_run == false -> ACID commit via TxJournal (or no-op if read-only batch).
    commit_batch_overlay(
        ctx,
        &overlay,
        &last_writer_step,
        step_results,
        cumulative_diffs,
    )
}

fn commit_batch_overlay(
    ctx: &WorkspaceContext,
    overlay: &VirtualOverlay,
    last_writer_step: &BTreeMap<RelPath, String>,
    step_results: Vec<BatchStepResult>,
    cumulative_diffs: Vec<MutationFileReport>,
) -> Result<BatchToolsOutput, AxError> {
    if overlay.is_empty() {
        let tx_seed = step_results
            .first()
            .map_or("noop", |first| first.step_id.as_str());
        return Ok(BatchToolsOutput {
            dry_run: false,
            transaction_id: synthetic_tx_id("ro", tx_seed),
            committed: true,
            step_results,
            cumulative_diffs,
        });
    }

    let journal = ctx.open_for_mutation()?;
    let hook = ctx.on_file_modified_bridge();
    let hook_ref = hook.as_ref().map(OnFileModifiedBridge::as_dyn);

    match journal.commit_overlay(ctx.workspace(), overlay, false, hook_ref) {
        Ok(commit_report) => {
            let transaction_id = commit_report
                .transaction_id
                .unwrap_or_else(|| synthetic_tx_id("commit", "batch"));
            Ok(BatchToolsOutput {
                dry_run: false,
                transaction_id,
                committed: true,
                step_results,
                cumulative_diffs,
            })
        }
        Err(AxError::BatchTransactionRolledBack {
            transaction_id,
            failed_step_id,
            cause,
        }) => {
            let mapped_step_id = RelPath::parse(&failed_step_id)
                .ok()
                .and_then(|rel| last_writer_step.get(&rel).cloned())
                .unwrap_or(failed_step_id);
            Err(AxError::BatchTransactionRolledBack {
                transaction_id,
                failed_step_id: mapped_step_id,
                cause,
            })
        }
        Err(other) => Err(other),
    }
}

fn parse_all_steps_upfront(steps: Vec<BatchStepSpec>) -> Result<Vec<ParsedStep>, AxError> {
    let mut parsed = Vec::with_capacity(steps.len());

    for step in steps {
        if step.step_id.trim().is_empty() {
            return Err(AxError::SchemaOrUsageValidation {
                message: "batch_tools step_id must not be empty".to_owned(),
            });
        }

        if step.tool == BatchToolsTool::NAME {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!("nested batch_tools is forbidden in step '{}'", step.step_id),
            });
        }

        let input = parse_single_step_input(&step.step_id, &step.tool, step.arguments)?;
        parsed.push(ParsedStep {
            step_id: step.step_id,
            tool: step.tool,
            input,
        });
    }

    Ok(parsed)
}

fn validate_steps_security_upfront(steps: &[ParsedStep]) -> Result<(), AxError> {
    for step in steps {
        match &step.input {
            ParsedStepInput::WriteFile(input) => {
                let rel = RelPath::parse(&input.path)?;
                ensure_writable_path(&rel)?;
            }
            ParsedStepInput::InjectSection(input) => {
                let rel = RelPath::parse(&input.path)?;
                ensure_writable_path(&rel)?;
            }
            ParsedStepInput::AstRefactor(input) => {
                validate_mutating_paths_or_globs(&input.paths_or_globs)?;
            }
            ParsedStepInput::ScopedReplace(input) => {
                validate_mutating_paths_or_globs(&input.paths_or_globs)?;
            }
            ParsedStepInput::ParseAst(input) => {
                let _ = RelPath::parse(&input.path)?;
            }
            ParsedStepInput::InspectDoc(input) => {
                let _ = RelPath::parse(&input.path)?;
            }
            ParsedStepInput::ReadCodeSpans(input) => {
                for req in &input.requests {
                    let _ = RelPath::parse(&req.path)?;
                }
            }
            ParsedStepInput::VerifyHashes(input) => {
                for target in &input.targets {
                    let _ = RelPath::parse(&target.path)?;
                }
            }
            ParsedStepInput::RepoSkeleton(input) => {
                validate_confined_paths_or_globs(&input.paths)?;
            }
            ParsedStepInput::ReadManyFiles(input) => {
                validate_confined_paths_or_globs(&input.paths_or_globs)?;
            }
            ParsedStepInput::ListFiles(input) => {
                if let Some(sub) = input.root_subdir.as_deref() {
                    let _ = RelPath::parse(sub)?;
                }
                if let Some(globs) = input.include_globs.as_deref() {
                    for g in globs {
                        validate_confined_glob(g)?;
                    }
                }
                if let Some(globs) = input.exclude_globs.as_deref() {
                    for g in globs {
                        validate_confined_glob(g)?;
                    }
                }
            }
            ParsedStepInput::GrepSearch(input) => {
                if let Some(globs) = input.include_globs.as_deref() {
                    for g in globs {
                        validate_confined_glob(g)?;
                    }
                }
                if let Some(globs) = input.exclude_globs.as_deref() {
                    for g in globs {
                        validate_confined_glob(g)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_confined_paths_or_globs(paths_or_globs: &[String]) -> Result<(), AxError> {
    for raw in paths_or_globs {
        if is_glob_pattern(raw) {
            validate_confined_glob(raw)?;
        } else {
            let _ = RelPath::parse(raw)?;
        }
    }
    Ok(())
}

fn parse_single_step_input(
    step_id: &str,
    tool: &str,
    arguments: serde_json::Value,
) -> Result<ParsedStepInput, AxError> {
    let map_err = |err: serde_json::Error| AxError::SchemaOrUsageValidation {
        message: format!("invalid arguments for batch step '{step_id}' ({tool}): {err}"),
    };

    match tool {
        "repo_skeleton" => serde_json::from_value(arguments)
            .map(ParsedStepInput::RepoSkeleton)
            .map_err(map_err),
        "parse_ast" => serde_json::from_value(arguments)
            .map(ParsedStepInput::ParseAst)
            .map_err(map_err),
        "read_code_spans" => serde_json::from_value(arguments)
            .map(ParsedStepInput::ReadCodeSpans)
            .map_err(map_err),
        "list_files" => serde_json::from_value(arguments)
            .map(ParsedStepInput::ListFiles)
            .map_err(map_err),
        "read_many_files" => serde_json::from_value(arguments)
            .map(ParsedStepInput::ReadManyFiles)
            .map_err(map_err),
        "grep_search" => serde_json::from_value(arguments)
            .map(ParsedStepInput::GrepSearch)
            .map_err(map_err),
        "ast_refactor" => serde_json::from_value(arguments)
            .map(ParsedStepInput::AstRefactor)
            .map_err(map_err),
        "scoped_replace" => serde_json::from_value(arguments)
            .map(ParsedStepInput::ScopedReplace)
            .map_err(map_err),
        "write_file" => serde_json::from_value(arguments)
            .map(ParsedStepInput::WriteFile)
            .map_err(map_err),
        "inject_section" => serde_json::from_value(arguments)
            .map(ParsedStepInput::InjectSection)
            .map_err(map_err),
        "verify_hashes" => serde_json::from_value(arguments)
            .map(ParsedStepInput::VerifyHashes)
            .map_err(map_err),
        "inspect_doc" => serde_json::from_value(arguments)
            .map(ParsedStepInput::InspectDoc)
            .map_err(map_err),
        other => Err(AxError::SchemaOrUsageValidation {
            message: format!("unsupported or unknown tool '{other}' in batch step '{step_id}'"),
        }),
    }
}

fn execute_parsed_step(
    ctx: &WorkspaceContext,
    step_id: &str,
    step_input: ParsedStepInput,
    overlay: &mut VirtualOverlay,
    replacements_by_path: &mut BTreeMap<RelPath, u32>,
    last_writer_step: &mut BTreeMap<RelPath, String>,
) -> Result<serde_json::Value, AxError> {
    match step_input {
        ParsedStepInput::RepoSkeleton(input) => {
            serialize_step_output(step_id, &execute_repo_skeleton(ctx, Some(overlay), &input)?)
        }
        ParsedStepInput::ParseAst(input) => {
            serialize_step_output(step_id, &execute_parse_ast(ctx, Some(overlay), &input)?)
        }
        ParsedStepInput::ReadCodeSpans(input) => serialize_step_output(
            step_id,
            &read_code_spans_with_overlay(ctx.workspace(), Some(overlay), &input)?,
        ),
        ParsedStepInput::ListFiles(input) => serialize_step_output(
            step_id,
            &list_files_with_overlay(ctx.workspace(), Some(overlay), &input)?,
        ),
        ParsedStepInput::ReadManyFiles(input) => {
            let cache = ctx.index_store().axb_cache();
            serialize_step_output(
                step_id,
                &read_many_files_with_context(
                    ctx.workspace(),
                    Some(overlay),
                    Some(&cache),
                    &input,
                )?,
            )
        }
        ParsedStepInput::GrepSearch(input) => serialize_step_output(
            step_id,
            &grep_search_with_overlay(ctx.workspace(), Some(overlay), &input)?,
        ),
        ParsedStepInput::AstRefactor(input) => {
            let mut sink = BatchOverlaySink {
                overlay,
                replacements_by_path,
                last_writer_step,
                step_id,
            };
            serialize_step_output(
                step_id,
                &execute_ast_refactor(ctx, Some(&mut sink), &input)?,
            )
        }
        ParsedStepInput::ScopedReplace(input) => {
            let mut sink = BatchOverlaySink {
                overlay,
                replacements_by_path,
                last_writer_step,
                step_id,
            };
            serialize_step_output(
                step_id,
                &execute_scoped_replace(ctx, Some(&mut sink), &input)?,
            )
        }
        ParsedStepInput::WriteFile(input) => {
            let mut sink = BatchOverlaySink {
                overlay,
                replacements_by_path,
                last_writer_step,
                step_id,
            };
            serialize_step_output(step_id, &execute_write_file(ctx, Some(&mut sink), &input)?)
        }
        ParsedStepInput::InjectSection(input) => {
            let mut sink = BatchOverlaySink {
                overlay,
                replacements_by_path,
                last_writer_step,
                step_id,
            };
            serialize_step_output(
                step_id,
                &execute_inject_section(ctx, Some(&mut sink), &input)?,
            )
        }
        ParsedStepInput::VerifyHashes(input) => serialize_step_output(
            step_id,
            &verify_hashes_with_overlay(ctx.workspace(), Some(overlay), &input)?,
        ),
        ParsedStepInput::InspectDoc(input) => {
            serialize_step_output(step_id, &execute_inspect_doc(ctx, Some(overlay), &input)?)
        }
    }
}

fn serialize_step_output<T: serde::Serialize>(
    step_id: &str,
    output: &T,
) -> Result<serde_json::Value, AxError> {
    serde_json::to_value(output).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("failed to serialize output for batch step '{step_id}': {err}"),
    })
}

fn build_cumulative_diffs(
    overlay: &VirtualOverlay,
    replacements_by_path: &BTreeMap<RelPath, u32>,
) -> Vec<MutationFileReport> {
    let empty_hash = compute_digests(b"").blake3_8;
    let mut reports = Vec::with_capacity(overlay.len());

    for (rel_path, state) in overlay.entries() {
        let VirtualFileState::Modified {
            existed_before,
            original_bytes,
            pre_blake3_8,
            staged_content,
            post_blake3_8,
            ..
        } = state;

        let before = if *existed_before {
            String::from_utf8_lossy(original_bytes)
        } else {
            std::borrow::Cow::Borrowed("")
        };
        let pre_hash = pre_blake3_8.clone().unwrap_or_else(|| empty_hash.clone());
        let diff = unified_diff(rel_path, before.as_ref(), staged_content);
        let lines_changed = count_lines_changed(before.as_ref(), staged_content);
        let replacements = replacements_by_path.get(rel_path).copied().unwrap_or(1);

        reports.push(MutationFileReport {
            path: rel_path.as_str().to_owned(),
            pre_blake3_8: pre_hash,
            post_blake3_8: post_blake3_8.clone(),
            replacements,
            lines_changed,
            unified_diff: diff,
        });
    }

    reports
}

fn synthetic_tx_id(tag: &str, seed: &str) -> String {
    let seq = BATCH_TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = blake3::Hasher::new();
    hasher.update(tag.as_bytes());
    hasher.update(&seq.to_le_bytes());
    hasher.update(seed.as_bytes());
    let hash8 = format_hex_prefix_8(hasher.finalize().as_bytes());
    format!("tx_{tag}_{seq}_{hash8}")
}
