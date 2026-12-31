//! Wave-1 (`#2`, `#5`, `#6`, `#7a`, `#7b`, `#8`, `#9`, `#10`, `#11a`, `#11b`, `#13a`, `#13b`)
//! concrete [`AxTool`] implementations and `VirtualOverlay`-aware execution helpers.

use std::collections::BTreeMap;
use std::io::Read as _;

use rayon::prelude::*;

use crate::context::{OnFileModifiedBridge, WorkspaceContext};
use crate::doc::{effective_max_bytes, inspect_doc_bytes_with_options, sha256_hex};
use crate::error::AxError;
use crate::fs::{
    AtomicWriter, IO_CHUNK_BYTES, ReadOutcome, VirtualFileState, VirtualOverlay, WriteGuardOptions,
    compute_digests, count_lines, ensure_writable_path,
};
use crate::mutate::{
    apply_ast_refactor_str, apply_inject_section_str, apply_scoped_replace_str,
    count_lines_changed, scoped::compile_linear_regex, unified_diff,
};
use crate::pack::recipe::ReadRecipe;
use crate::search::{
    detect_language, grep_search_with_overlay, is_glob_pattern, is_protected_dir_name,
    list_files_with_overlay, read_code_spans_with_overlay, read_many_files_with_context,
    resolve_paths_or_globs, verify_hashes_with_overlay, walker::validate_confined_glob,
};
use crate::store::compute_axb_key_with_epoch;
use crate::syntax::{AstSymbolNode, ParseOptions, parse_ast, project_skeleton};
use crate::token::estimate_tokens;
use crate::tools::contracts::{
    AstRefactorInput, AstRefactorOutput, FileSkeletonRecord, GrepSearchInput, GrepSearchOutput,
    InjectSectionInput, InjectSectionOutput, InspectDocInput, InspectDocOutput, ListFilesInput,
    ListFilesOutput, McpToolAnnotations, MutationFileReport, ParseAstInput, ParseAstOutput,
    ReadCodeSpansInput, ReadCodeSpansOutput, ReadManyFilesInput, ReadManyFilesOutput,
    RepoSkeletonInput, RepoSkeletonOutput, ScopedReplaceInput, ScopedReplaceOutput,
    VerifyHashesInput, VerifyHashesOutput, WriteFileInput, WriteFileOutput, WriteMode,
};
use crate::tools::registry::AxTool;
use crate::types::{DeliveryWave, LanguageId, LineRange, RelPath, SymbolKind};

const DEFERRED_FILE_SYMBOL: &str = "<file>";

/// Overlay-aware mutation tracker updated when a mutating tool executes inside `batch_tools`.
pub(crate) struct BatchOverlaySink<'a> {
    pub(crate) overlay: &'a mut VirtualOverlay,
    pub(crate) replacements_by_path: &'a mut BTreeMap<RelPath, u32>,
    pub(crate) last_writer_step: &'a mut BTreeMap<RelPath, String>,
    pub(crate) step_id: &'a str,
}

impl BatchOverlaySink<'_> {
    fn record_mutation(&mut self, rel_path: &RelPath, replacements: u32) {
        let entry = self
            .replacements_by_path
            .entry(rel_path.clone())
            .or_insert(0);
        *entry = entry.saturating_add(replacements);
        self.last_writer_step
            .insert(rel_path.clone(), self.step_id.to_owned());
    }
}

// ---------------------------------------------------------------------------
// 1. repo_skeleton (#2, Wave 1, CLI `skeleton`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `repo_skeleton` (`ax skeleton`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RepoSkeletonTool;

impl AxTool for RepoSkeletonTool {
    type Input = RepoSkeletonInput;
    type Output = RepoSkeletonOutput;

    const NAME: &'static str = "repo_skeleton";
    const CLI_SUBCOMMAND: &'static str = "skeleton";
    const FAMILY_ID: &'static str = "#2";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str =
        "Extracts AST-level signature skeletons while folding implementation bodies.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_repo_skeleton(ctx, None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

struct SkeletonCandidate {
    rel_path: RelPath,
    line_count: u32,
    record: FileSkeletonRecord,
    symbols: Vec<AstSymbolNode>,
}

pub(crate) fn execute_repo_skeleton(
    ctx: &WorkspaceContext,
    overlay: Option<&VirtualOverlay>,
    input: &RepoSkeletonInput,
) -> Result<RepoSkeletonOutput, AxError> {
    let respect_gitignore = input.respect_gitignore.unwrap_or(true);
    let resolved =
        resolve_paths_or_globs(ctx.workspace(), overlay, &input.paths, respect_gitignore)?;

    let targets: Vec<(RelPath, LanguageId)> = resolved
        .into_iter()
        .filter_map(|rel_path| {
            let lang = detect_language(&rel_path)?;
            if let Some(allowed) = &input.languages
                && !allowed.contains(&lang)
            {
                return None;
            }
            Some((rel_path, lang))
        })
        .collect();

    let is_explicit_single_file = targets.len() == 1
        && input.paths.len() == 1
        && !is_glob_pattern(&input.paths[0])
        && RelPath::parse(input.paths[0].strip_prefix("./").unwrap_or(&input.paths[0]))
            .is_ok_and(|req_rel| req_rel == targets[0].0);

    let candidates = if overlay.is_none() && targets.len() > 1 {
        let pool = ctx.rayon_pool()?;
        pool.install(|| {
            targets
                .par_iter()
                .map(|(rel_path, lang)| project_one_skeleton(ctx, None, rel_path, *lang))
                .collect::<Result<Vec<_>, AxError>>()
        })?
    } else {
        targets
            .iter()
            .map(|(rel_path, lang)| project_one_skeleton(ctx, overlay, rel_path, *lang))
            .collect::<Result<Vec<_>, AxError>>()?
    };

    let mut files = Vec::new();
    let mut deferred_recipes = Vec::new();
    let mut used_tokens = 0_u32;

    for candidate in candidates.into_iter().flatten() {
        if let Some(budget) = input.token_budget {
            if let Some(next_total) = used_tokens.checked_add(candidate.record.skeleton_tokens)
                && next_total <= budget
            {
                used_tokens = next_total;
                files.push(candidate.record);
            } else if is_explicit_single_file
                && budget > 0
                && used_tokens == 0
                && let Some((partial_record, partial_recipes)) =
                    pack_single_file_skeleton_within_budget(&candidate, budget)?
            {
                used_tokens = used_tokens.saturating_add(partial_record.skeleton_tokens);
                files.push(partial_record);
                deferred_recipes.extend(partial_recipes);
            } else {
                let end_line = candidate.line_count.max(1);
                let recipe = ReadRecipe::new(
                    candidate.rel_path,
                    LineRange::new(1, end_line)?,
                    candidate.record.blake3_8,
                    DEFERRED_FILE_SYMBOL,
                )?;
                deferred_recipes.push(recipe.format_line());
            }
        } else {
            files.push(candidate.record);
        }
    }

    Ok(RepoSkeletonOutput {
        files,
        deferred_recipes,
    })
}

fn is_inline_test_symbol(sym: &AstSymbolNode) -> bool {
    (sym.kind == SymbolKind::Module && sym.name.eq_ignore_ascii_case("tests"))
        || sym.attributes.iter().any(|attr| attr.contains("cfg(test)"))
}

const fn line_comment_prefix(lang: LanguageId) -> &'static str {
    match lang {
        LanguageId::Python => "#",
        LanguageId::Haskell => "--",
        LanguageId::Clojure => ";;",
        LanguageId::Rust
        | LanguageId::Go
        | LanguageId::TypeScript
        | LanguageId::Tsx
        | LanguageId::JavaScript
        | LanguageId::C
        | LanguageId::Cpp => "//",
    }
}

fn format_symbol_stub_line(
    indent: &str,
    signature: &str,
    start_line: u32,
    end_line: u32,
    lang: LanguageId,
) -> String {
    let comment = line_comment_prefix(lang);
    let compact_sig = signature.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("{indent}{compact_sig} {comment} L{start_line}-L{end_line}\n")
}

fn render_top_level_production_item(sym: &AstSymbolNode, lang: LanguageId) -> String {
    let mut block = format_symbol_stub_line("", &sym.signature, sym.start_line, sym.end_line, lang);
    for child in &sym.children {
        if !is_inline_test_symbol(child) {
            block.push_str(&format_symbol_stub_line(
                "  ",
                &child.signature,
                child.start_line,
                child.end_line,
                lang,
            ));
        }
    }
    block
}

fn pack_single_file_skeleton_within_budget(
    candidate: &SkeletonCandidate,
    budget: u32,
) -> Result<Option<(FileSkeletonRecord, Vec<String>)>, AxError> {
    if candidate.symbols.is_empty() || budget == 0 {
        return Ok(None);
    }

    let lang = candidate.record.language;
    let mut prod_items = Vec::new();
    let mut test_items = Vec::new();
    for sym in &candidate.symbols {
        if is_inline_test_symbol(sym) {
            test_items.push(sym);
        } else {
            prod_items.push(sym);
        }
    }

    let mut partial_text = String::new();
    let mut deferred_syms: Vec<&AstSymbolNode> = Vec::new();
    let mut exhausted = false;

    for sym in prod_items {
        if exhausted {
            deferred_syms.push(sym);
            continue;
        }
        let item_block = render_top_level_production_item(sym, lang);
        let mut next = partial_text.clone();
        next.push_str(&item_block);
        if estimate_tokens(&next) <= budget {
            partial_text = next;
        } else {
            if !sym.children.is_empty() {
                let header_only =
                    format_symbol_stub_line("", &sym.signature, sym.start_line, sym.end_line, lang);
                let mut try_hdr = partial_text.clone();
                try_hdr.push_str(&header_only);
                if estimate_tokens(&try_hdr) <= budget {
                    partial_text = try_hdr;
                }
            }
            exhausted = true;
            deferred_syms.push(sym);
        }
    }

    deferred_syms.extend(test_items);

    if partial_text.is_empty() {
        return Ok(None);
    }

    let partial_tokens = estimate_tokens(&partial_text);
    let raw_tokens = candidate.record.raw_tokens;
    let savings_ratio = if raw_tokens == 0 {
        0.0
    } else {
        (f64::from(raw_tokens.saturating_sub(partial_tokens)) / f64::from(raw_tokens))
            .clamp(0.0, 1.0)
    };

    let mut recipes = Vec::with_capacity(deferred_syms.len());
    for sym in deferred_syms {
        let recipe = ReadRecipe::new(
            candidate.rel_path.clone(),
            sym.line_range(),
            candidate.record.blake3_8.clone(),
            sym.qualified_name.clone(),
        )?;
        recipes.push(recipe.format_line());
    }

    Ok(Some((
        FileSkeletonRecord {
            skeleton_tokens: partial_tokens,
            savings_ratio,
            skeleton_text: partial_text,
            ..candidate.record.clone()
        },
        recipes,
    )))
}

fn project_one_skeleton(
    ctx: &WorkspaceContext,
    overlay: Option<&VirtualOverlay>,
    rel_path: &RelPath,
    language: LanguageId,
) -> Result<Option<SkeletonCandidate>, AxError> {
    let outcome = match overlay {
        Some(ov) => ov.read_utf8(ctx.workspace(), rel_path)?,
        None => ctx.workspace().read_utf8(rel_path)?,
    };

    let ReadOutcome::Utf8Text { content, .. } = outcome else {
        return Ok(None);
    };

    let line_count = u32::try_from(count_lines(&content)).unwrap_or(u32::MAX);
    let cache = ctx.index_store().axb_cache();
    let key = compute_axb_key_with_epoch(cache.effective_epoch(), language, content.as_bytes());
    if let Some(payload) = cache.get(&key)? {
        let record = payload.to_file_skeleton_record(rel_path.as_str().to_owned());
        return Ok(Some(SkeletonCandidate {
            rel_path: rel_path.clone(),
            line_count,
            record,
            symbols: payload.symbols,
        }));
    }

    let projected = project_skeleton(&content, language)?;
    let record = projected.to_file_skeleton_record(rel_path.as_str().to_owned());
    Ok(Some(SkeletonCandidate {
        rel_path: rel_path.clone(),
        line_count,
        record,
        symbols: projected.symbols,
    }))
}

// ---------------------------------------------------------------------------
// 2. parse_ast (#5, Wave 1, CLI `ast`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `parse_ast` (`ax ast`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ParseAstTool;

impl AxTool for ParseAstTool {
    type Input = ParseAstInput;
    type Output = ParseAstOutput;

    const NAME: &'static str = "parse_ast";
    const CLI_SUBCOMMAND: &'static str = "ast";
    const FAMILY_ID: &'static str = "#5";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str = "Parses a source file into structured AST symbols, diagnostics, and optional CST S-expressions.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_parse_ast(ctx, None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

pub(crate) fn execute_parse_ast(
    ctx: &WorkspaceContext,
    overlay: Option<&VirtualOverlay>,
    input: &ParseAstInput,
) -> Result<ParseAstOutput, AxError> {
    let rel_path = RelPath::parse(&input.path)?;
    ctx.workspace()
        .verify_no_symlinks_on_existing_prefix(&rel_path)?;
    let language = detect_language(&rel_path).ok_or_else(|| AxError::SchemaOrUsageValidation {
        message: format!(
            "unsupported source language for '{}': unrecognized file extension",
            rel_path.as_str()
        ),
    })?;

    let outcome = match overlay {
        Some(ov) => ov.read_utf8(ctx.workspace(), &rel_path)?,
        None => ctx.workspace().read_utf8(&rel_path)?,
    };

    let ReadOutcome::Utf8Text { content, .. } = outcome else {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "cannot parse AST for '{}': file is binary or not valid UTF-8",
                rel_path.as_str()
            ),
        });
    };

    let options = ParseOptions {
        symbol_filter: input.symbol_filter.clone(),
        line_range: input.line_range,
        include_cst_sexp: input.include_cst_sexp.unwrap_or(false),
    };
    let parsed = parse_ast(&content, language, &options)?;
    Ok(parsed.to_parse_ast_output(rel_path.as_str().to_owned()))
}

// ---------------------------------------------------------------------------
// 3. read_code_spans (#6, Wave 1, CLI `spans`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `read_code_spans` (`ax spans`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ReadCodeSpansTool;

impl AxTool for ReadCodeSpansTool {
    type Input = ReadCodeSpansInput;
    type Output = ReadCodeSpansOutput;

    const NAME: &'static str = "read_code_spans";
    const CLI_SUBCOMMAND: &'static str = "spans";
    const FAMILY_ID: &'static str = "#6";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str =
        "Hydrates exact 1-based inclusive line spans with BLAKE3 and SHA-256 staleness checks.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        read_code_spans_with_overlay(ctx.workspace(), None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

// ---------------------------------------------------------------------------
// 4. list_files (#7a, Wave 1, CLI `list-files`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `list_files` (`ax list-files`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ListFilesTool;

impl AxTool for ListFilesTool {
    type Input = ListFilesInput;
    type Output = ListFilesOutput;

    const NAME: &'static str = "list_files";
    const CLI_SUBCOMMAND: &'static str = "list-files";
    const FAMILY_ID: &'static str = "#7a";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str =
        "Lists confined workspace files matching include/exclude globs and depth bounds.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        list_files_with_overlay(ctx.workspace(), None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

// ---------------------------------------------------------------------------
// 5. read_many_files (#7b, Wave 1, CLI `read-many`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `read_many_files` (`ax read-many`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ReadManyFilesTool;

impl AxTool for ReadManyFilesTool {
    type Input = ReadManyFilesInput;
    type Output = ReadManyFilesOutput;

    const NAME: &'static str = "read_many_files";
    const CLI_SUBCOMMAND: &'static str = "read-many";
    const FAMILY_ID: &'static str = "#7b";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str = "Batch-ingests multiple files within a strict token budget with optional skeleton fallback.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        let cache = ctx.index_store().axb_cache();
        read_many_files_with_context(ctx.workspace(), None, Some(&cache), &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

// ---------------------------------------------------------------------------
// 6. grep_search (#8, Wave 1, CLI `search`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `grep_search` (`ax search`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GrepSearchTool;

impl AxTool for GrepSearchTool {
    type Input = GrepSearchInput;
    type Output = GrepSearchOutput;

    const NAME: &'static str = "grep_search";
    const CLI_SUBCOMMAND: &'static str = "search";
    const FAMILY_ID: &'static str = "#8";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str =
        "Searches confined workspace files using literal or regular-expression patterns.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        grep_search_with_overlay(ctx.workspace(), None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

// ---------------------------------------------------------------------------
// 7. ast_refactor (#9, Wave 1, CLI `refactor`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `ast_refactor` (`ax refactor`).
#[derive(Debug, Default, Clone, Copy)]
pub struct AstRefactorTool;

impl AxTool for AstRefactorTool {
    type Input = AstRefactorInput;
    type Output = AstRefactorOutput;

    const NAME: &'static str = "ast_refactor";
    const CLI_SUBCOMMAND: &'static str = "refactor";
    const FAMILY_ID: &'static str = "#9";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::MUTATING;
    const SUMMARY: &'static str =
        "Applies syntax-aware AST rewrite rules atomically with syntax and line-count guards.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_ast_refactor(ctx, None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

struct PlannedMutation {
    rel_path: RelPath,
    pre_blake3_8: String,
    after: String,
    report: MutationFileReport,
}

/// Pre-validates explicit paths and wildcard globs for mutating tools (`ast_refactor`,
/// `scoped_replace`, and `batch_tools`) prior to disk traversal, language filtering, or staging.
pub(crate) fn validate_mutating_paths_or_globs(paths_or_globs: &[String]) -> Result<(), AxError> {
    for raw in paths_or_globs {
        if is_glob_pattern(raw) {
            validate_confined_glob(raw)?;
            let normalized = raw.strip_prefix("./").unwrap_or(raw);
            if let Some(first_seg) = normalized.split(['/', '\\']).next()
                && is_protected_dir_name(first_seg)
            {
                return Err(AxError::ProtectedWorkspaceMetadata { path: raw.clone() });
            }
        } else {
            let rel = RelPath::parse(raw)?;
            ensure_writable_path(&rel)?;
        }
    }
    Ok(())
}

pub(crate) fn execute_ast_refactor(
    ctx: &WorkspaceContext,
    batch_sink: Option<&mut BatchOverlaySink<'_>>,
    input: &AstRefactorInput,
) -> Result<AstRefactorOutput, AxError> {
    validate_mutating_paths_or_globs(&input.paths_or_globs)?;
    let dry_run = input.dry_run.unwrap_or(false);
    let allow_syntax_errors = input.allow_syntax_errors.unwrap_or(false);
    let respect_gitignore = input.respect_gitignore.unwrap_or(true);

    let targets = {
        let overlay_ref = batch_sink.as_deref().map(|sink| &*sink.overlay);
        resolve_paths_or_globs(
            ctx.workspace(),
            overlay_ref,
            &input.paths_or_globs,
            respect_gitignore,
        )?
    };

    let matching: Vec<RelPath> = targets
        .into_iter()
        .filter(|rel_path| detect_language(rel_path) == Some(input.language))
        .collect();

    let files_matched = u32::try_from(matching.len()).unwrap_or(u32::MAX);
    let mut planned = Vec::new();
    let mut total_replacements = 0_u32;

    for rel_path in matching {
        ensure_writable_path(&rel_path)?;

        let outcome = match batch_sink.as_deref() {
            Some(sink) => sink.overlay.read_utf8(ctx.workspace(), &rel_path)?,
            None => ctx.workspace().read_utf8(&rel_path)?,
        };

        let ReadOutcome::Utf8Text {
            content: before,
            blake3_8: pre_blake3_8,
            ..
        } = outcome
        else {
            continue;
        };

        let (after, replacements) =
            apply_ast_refactor_str(input.language, &before, &input.rules, allow_syntax_errors)?;
        if replacements == 0 || after == before {
            continue;
        }

        let lines_changed = count_lines_changed(&before, &after);
        if let Some(limit) = input.max_lines_guard
            && lines_changed > limit
        {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "ast_refactor modified {lines_changed} lines in '{}', exceeding max_lines_guard {limit}",
                    rel_path.as_str()
                ),
            });
        }

        let post_digests = compute_digests(after.as_bytes());
        let diff = unified_diff(&rel_path, &before, &after);
        total_replacements = total_replacements.saturating_add(replacements);
        planned.push(PlannedMutation {
            report: MutationFileReport {
                path: rel_path.as_str().to_owned(),
                pre_blake3_8: pre_blake3_8.clone(),
                post_blake3_8: post_digests.blake3_8,
                replacements,
                lines_changed,
                unified_diff: diff,
            },
            rel_path,
            pre_blake3_8,
            after,
        });
    }

    let file_changes = commit_or_stage_planned_mutations(ctx, batch_sink, dry_run, planned)?;

    Ok(AstRefactorOutput {
        dry_run,
        files_matched,
        total_replacements,
        file_changes,
    })
}

// ---------------------------------------------------------------------------
// 8. scoped_replace (#10, Wave 1, CLI `replace`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `scoped_replace` (`ax replace`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ScopedReplaceTool;

impl AxTool for ScopedReplaceTool {
    type Input = ScopedReplaceInput;
    type Output = ScopedReplaceOutput;

    const NAME: &'static str = "scoped_replace";
    const CLI_SUBCOMMAND: &'static str = "replace";
    const FAMILY_ID: &'static str = "#10";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::MUTATING;
    const SUMMARY: &'static str =
        "Replaces text or regex matches strictly inside targeted syntactic scopes.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_scoped_replace(ctx, None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

pub(crate) fn execute_scoped_replace(
    ctx: &WorkspaceContext,
    batch_sink: Option<&mut BatchOverlaySink<'_>>,
    input: &ScopedReplaceInput,
) -> Result<ScopedReplaceOutput, AxError> {
    validate_mutating_paths_or_globs(&input.paths_or_globs)?;
    let dry_run = input.dry_run.unwrap_or(false);
    let is_regex = input.is_regex.unwrap_or(false);
    if is_regex {
        let _ = compile_linear_regex(&input.search)?;
    }
    let respect_gitignore = input.respect_gitignore.unwrap_or(true);

    let targets = {
        let overlay_ref = batch_sink.as_deref().map(|sink| &*sink.overlay);
        resolve_paths_or_globs(
            ctx.workspace(),
            overlay_ref,
            &input.paths_or_globs,
            respect_gitignore,
        )?
    };

    let mut planned = Vec::new();
    let mut total_replacements = 0_u32;

    for rel_path in targets {
        ensure_writable_path(&rel_path)?;

        let outcome = match batch_sink.as_deref() {
            Some(sink) => sink.overlay.read_utf8(ctx.workspace(), &rel_path)?,
            None => ctx.workspace().read_utf8(&rel_path)?,
        };

        let ReadOutcome::Utf8Text {
            content: before,
            blake3_8: pre_blake3_8,
            ..
        } = outcome
        else {
            continue;
        };

        if let Some(expected) = input.expected_blake3_8.as_deref()
            && pre_blake3_8 != expected
        {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "optimistic concurrency mismatch for '{}': expected blake3_8 '{expected}', found '{pre_blake3_8}'",
                    rel_path.as_str()
                ),
            });
        }

        let lang = detect_language(&rel_path);
        let (after, replacements) = apply_scoped_replace_str(
            lang,
            &before,
            &input.scope,
            &input.search,
            &input.replacement,
            is_regex,
        )?;
        if replacements == 0 || after == before {
            continue;
        }

        let lines_changed = count_lines_changed(&before, &after);
        if let Some(limit) = input.max_lines_guard
            && lines_changed > limit
        {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "scoped_replace modified {lines_changed} lines in '{}', exceeding max_lines_guard {limit}",
                    rel_path.as_str()
                ),
            });
        }

        let post_digests = compute_digests(after.as_bytes());
        let diff = unified_diff(&rel_path, &before, &after);
        total_replacements = total_replacements.saturating_add(replacements);
        planned.push(PlannedMutation {
            report: MutationFileReport {
                path: rel_path.as_str().to_owned(),
                pre_blake3_8: pre_blake3_8.clone(),
                post_blake3_8: post_digests.blake3_8,
                replacements,
                lines_changed,
                unified_diff: diff,
            },
            rel_path,
            pre_blake3_8,
            after,
        });
    }

    let file_changes = commit_or_stage_planned_mutations(ctx, batch_sink, dry_run, planned)?;

    Ok(ScopedReplaceOutput {
        dry_run,
        total_replacements,
        file_changes,
    })
}

fn commit_or_stage_planned_mutations(
    ctx: &WorkspaceContext,
    batch_sink: Option<&mut BatchOverlaySink<'_>>,
    dry_run: bool,
    planned: Vec<PlannedMutation>,
) -> Result<Vec<MutationFileReport>, AxError> {
    if dry_run || planned.is_empty() {
        return Ok(planned.into_iter().map(|item| item.report).collect());
    }

    if let Some(sink) = batch_sink {
        let mut reports = Vec::with_capacity(planned.len());
        for item in planned {
            let _digests = sink.overlay.stage_write(
                ctx.workspace(),
                &item.rel_path,
                item.after,
                Some(&item.pre_blake3_8),
                None,
            )?;
            sink.record_mutation(&item.rel_path, item.report.replacements);
            reports.push(item.report);
        }
        return Ok(reports);
    }

    let hook = ctx.on_file_modified_bridge();
    let hook_ref = hook.as_ref().map(OnFileModifiedBridge::as_dyn);

    if planned.len() == 1 {
        ctx.ensure_mutation_ready()?;
        let writer = AtomicWriter::new(ctx.workspace());
        let mut reports = Vec::with_capacity(1);
        for item in planned {
            let opts = WriteGuardOptions {
                expected_blake3_8: Some(&item.pre_blake3_8),
                max_lines_guard: None,
                dry_run: false,
            };
            let _write_report = writer.write_utf8(&item.rel_path, &item.after, &opts, hook_ref)?;
            reports.push(item.report);
        }
        return Ok(reports);
    }

    let mut local_overlay = VirtualOverlay::new();
    let mut reports = Vec::with_capacity(planned.len());
    for item in planned {
        let _digests = local_overlay.stage_write(
            ctx.workspace(),
            &item.rel_path,
            item.after,
            Some(&item.pre_blake3_8),
            None,
        )?;
        reports.push(item.report);
    }

    let journal = ctx.open_for_mutation()?;
    let _commit_report =
        journal.commit_overlay(ctx.workspace(), &local_overlay, false, hook_ref)?;
    Ok(reports)
}

// ---------------------------------------------------------------------------
// 9. write_file (#11a, Wave 1, CLI `write`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `write_file` (`ax write`).
#[derive(Debug, Default, Clone, Copy)]
pub struct WriteFileTool;

impl AxTool for WriteFileTool {
    type Input = WriteFileInput;
    type Output = WriteFileOutput;

    const NAME: &'static str = "write_file";
    const CLI_SUBCOMMAND: &'static str = "write";
    const FAMILY_ID: &'static str = "#11a";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::MUTATING;
    const SUMMARY: &'static str =
        "Creates, overwrites, or appends a single confined file with optimistic hash guards.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_write_file(ctx, None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

pub(crate) fn execute_write_file(
    ctx: &WorkspaceContext,
    batch_sink: Option<&mut BatchOverlaySink<'_>>,
    input: &WriteFileInput,
) -> Result<WriteFileOutput, AxError> {
    let rel_path = RelPath::parse(&input.path)?;
    ensure_writable_path(&rel_path)?;
    let dry_run = input.dry_run.unwrap_or(false);

    let (existed, pre_text, pre_blake3_8) =
        inspect_existing_state(ctx, batch_sink.as_deref().map(|s| &*s.overlay), &rel_path)?;

    let final_content = resolve_write_content(
        &rel_path,
        input.mode,
        existed,
        pre_text.as_deref(),
        &input.content,
    )?;

    validate_write_guards(
        &rel_path,
        pre_blake3_8.as_deref(),
        input.expected_blake3_8.as_deref(),
        &final_content,
        input.max_lines_guard,
    )?;

    let line_count = count_lines(&final_content);
    let max_lines_usize = input
        .max_lines_guard
        .map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));
    let diff = pre_text
        .as_deref()
        .map(|before| unified_diff(&rel_path, before, &final_content));

    let digests = if let Some(sink) = batch_sink {
        if dry_run {
            compute_digests(final_content.as_bytes())
        } else {
            let staged = sink.overlay.stage_write(
                ctx.workspace(),
                &rel_path,
                final_content,
                input.expected_blake3_8.as_deref(),
                max_lines_usize,
            )?;
            sink.record_mutation(&rel_path, 1);
            staged
        }
    } else {
        if !dry_run {
            ctx.ensure_mutation_ready()?;
        }
        let hook = ctx.on_file_modified_bridge();
        let hook_ref = hook.as_ref().map(OnFileModifiedBridge::as_dyn);
        let opts = WriteGuardOptions {
            expected_blake3_8: input.expected_blake3_8.as_deref(),
            max_lines_guard: max_lines_usize,
            dry_run,
        };
        let report = AtomicWriter::new(ctx.workspace()).write_utf8(
            &rel_path,
            &final_content,
            &opts,
            hook_ref,
        )?;
        report.digests
    };

    Ok(WriteFileOutput {
        path: rel_path.as_str().to_owned(),
        dry_run,
        pre_blake3_8,
        post_blake3_8: digests.blake3_8,
        post_sha256_8: digests.sha256_8,
        lines_written: u32::try_from(line_count).unwrap_or(u32::MAX),
        unified_diff: diff,
    })
}

fn resolve_write_content(
    rel_path: &RelPath,
    mode: WriteMode,
    existed: bool,
    pre_text: Option<&str>,
    content: &str,
) -> Result<String, AxError> {
    match mode {
        WriteMode::CreateNew => {
            if existed {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!(
                        "cannot create_new '{}': file already exists",
                        rel_path.as_str()
                    ),
                });
            }
            Ok(content.to_owned())
        }
        WriteMode::Overwrite => Ok(content.to_owned()),
        WriteMode::Append => {
            if existed {
                let existing = pre_text.ok_or_else(|| AxError::PreconditionOrGuardFailed {
                    message: format!(
                        "cannot append UTF-8 content to binary file '{}'",
                        rel_path.as_str()
                    ),
                })?;
                let mut combined =
                    String::with_capacity(existing.len().saturating_add(content.len()));
                combined.push_str(existing);
                combined.push_str(content);
                Ok(combined)
            } else {
                Ok(content.to_owned())
            }
        }
    }
}

fn validate_write_guards(
    rel_path: &RelPath,
    pre_blake3_8: Option<&str>,
    expected_blake3_8: Option<&str>,
    final_content: &str,
    max_lines_guard: Option<u32>,
) -> Result<(), AxError> {
    if let Some(expected) = expected_blake3_8
        && pre_blake3_8 != Some(expected)
    {
        return Err(AxError::PreconditionOrGuardFailed {
            message: format!(
                "optimistic concurrency mismatch for '{}': expected blake3_8 '{expected}', found {}",
                rel_path.as_str(),
                pre_blake3_8.map_or_else(|| "<missing>".to_owned(), |hash| format!("'{hash}'"))
            ),
        });
    }

    let line_count = count_lines(final_content);
    let max_lines_usize = max_lines_guard.map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));
    if let Some(limit) = max_lines_usize
        && line_count > limit
    {
        return Err(AxError::PreconditionOrGuardFailed {
            message: format!(
                "candidate line count {line_count} for '{}' exceeds max_lines_guard {limit}",
                rel_path.as_str()
            ),
        });
    }
    Ok(())
}

fn inspect_existing_state(
    ctx: &WorkspaceContext,
    overlay: Option<&VirtualOverlay>,
    rel_path: &RelPath,
) -> Result<(bool, Option<String>, Option<String>), AxError> {
    if let Some(ov) = overlay
        && let Some(VirtualFileState::Modified {
            staged_content,
            post_blake3_8,
            ..
        }) = ov.get(rel_path)
    {
        return Ok((
            true,
            Some(staged_content.clone()),
            Some(post_blake3_8.clone()),
        ));
    }

    match ctx.workspace().read_utf8(rel_path) {
        Ok(ReadOutcome::Utf8Text {
            content, blake3_8, ..
        }) => Ok((true, Some(content), Some(blake3_8))),
        Ok(ReadOutcome::SkippedBinaryOrNonUtf8) => {
            let blake3_8 = ctx.workspace().file_digests(rel_path)?.map(|d| d.blake3_8);
            Ok((true, None, blake3_8))
        }
        Err(AxError::TargetNotFound { .. }) => Ok((false, None, None)),
        Err(err) => Err(err),
    }
}

// ---------------------------------------------------------------------------
// 10. inject_section (#11b, Wave 1, CLI `inject`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `inject_section` (`ax inject`).
#[derive(Debug, Default, Clone, Copy)]
pub struct InjectSectionTool;

impl AxTool for InjectSectionTool {
    type Input = InjectSectionInput;
    type Output = InjectSectionOutput;

    const NAME: &'static str = "inject_section";
    const CLI_SUBCOMMAND: &'static str = "inject";
    const FAMILY_ID: &'static str = "#11b";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::MUTATING;
    const SUMMARY: &'static str =
        "Injects content at explicit placeholders or Org/Markdown heading targets.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_inject_section(ctx, None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

pub(crate) fn execute_inject_section(
    ctx: &WorkspaceContext,
    batch_sink: Option<&mut BatchOverlaySink<'_>>,
    input: &InjectSectionInput,
) -> Result<InjectSectionOutput, AxError> {
    let rel_path = RelPath::parse(&input.path)?;
    ensure_writable_path(&rel_path)?;
    let dry_run = input.dry_run.unwrap_or(false);

    let outcome = match batch_sink.as_deref() {
        Some(sink) => sink.overlay.read_utf8(ctx.workspace(), &rel_path)?,
        None => ctx.workspace().read_utf8(&rel_path)?,
    };

    let ReadOutcome::Utf8Text {
        content: before,
        blake3_8: pre_blake3_8,
        ..
    } = outcome
    else {
        return Err(AxError::PreconditionOrGuardFailed {
            message: format!(
                "cannot inject section into binary or non-UTF-8 file '{}'",
                rel_path.as_str()
            ),
        });
    };

    if let Some(expected) = input.expected_blake3_8.as_deref()
        && pre_blake3_8 != expected
    {
        return Err(AxError::PreconditionOrGuardFailed {
            message: format!(
                "optimistic concurrency mismatch for '{}': expected blake3_8 '{expected}', found '{pre_blake3_8}'",
                rel_path.as_str()
            ),
        });
    }

    if let Some(expected_sha) = input.expected_file_sha256.as_deref() {
        let actual_sha = sha256_hex(before.as_bytes());
        if !actual_sha.eq_ignore_ascii_case(expected_sha.trim()) {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "optimistic concurrency mismatch for '{}': expected file sha256 '{expected_sha}', found '{actual_sha}'",
                    rel_path.as_str()
                ),
            });
        }
    }

    let (after, injections_applied) =
        apply_inject_section_str(&before, &input.target, &input.content)?;

    let lines_changed = count_lines_changed(&before, &after);
    if let Some(limit) = input.max_lines_guard
        && lines_changed > limit
    {
        return Err(AxError::PreconditionOrGuardFailed {
            message: format!(
                "inject_section modified {lines_changed} lines in '{}', exceeding max_lines_guard {limit}",
                rel_path.as_str()
            ),
        });
    }

    let diff = unified_diff(&rel_path, &before, &after);
    let total_lines = u32::try_from(count_lines(&after)).unwrap_or(u32::MAX);

    let post_digests = if let Some(sink) = batch_sink {
        if dry_run {
            compute_digests(after.as_bytes())
        } else {
            let staged = sink.overlay.stage_write(
                ctx.workspace(),
                &rel_path,
                after,
                Some(&pre_blake3_8),
                None,
            )?;
            sink.record_mutation(&rel_path, injections_applied);
            staged
        }
    } else {
        if !dry_run {
            ctx.ensure_mutation_ready()?;
        }
        let hook = ctx.on_file_modified_bridge();
        let hook_ref = hook.as_ref().map(OnFileModifiedBridge::as_dyn);
        let opts = WriteGuardOptions {
            expected_blake3_8: Some(&pre_blake3_8),
            max_lines_guard: None,
            dry_run,
        };
        let report =
            AtomicWriter::new(ctx.workspace()).write_utf8(&rel_path, &after, &opts, hook_ref)?;
        report.digests
    };

    Ok(InjectSectionOutput {
        path: rel_path.as_str().to_owned(),
        dry_run,
        injections_applied,
        pre_blake3_8,
        post_blake3_8: post_digests.blake3_8,
        total_lines,
        unified_diff: diff,
    })
}

// ---------------------------------------------------------------------------
// 11. verify_hashes (#13a, Wave 1, CLI `verify`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `verify_hashes` (`ax verify`).
#[derive(Debug, Default, Clone, Copy)]
pub struct VerifyHashesTool;

impl AxTool for VerifyHashesTool {
    type Input = VerifyHashesInput;
    type Output = VerifyHashesOutput;

    const NAME: &'static str = "verify_hashes";
    const CLI_SUBCOMMAND: &'static str = "verify";
    const FAMILY_ID: &'static str = "#13a";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str =
        "Verifies expected BLAKE3 and SHA-256 digests across workspace files.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        verify_hashes_with_overlay(ctx.workspace(), None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

// ---------------------------------------------------------------------------
// 12. inspect_doc (#13b, Wave 1, CLI `inspect-doc`)
// ---------------------------------------------------------------------------

/// Executable Wave-1 tool for `inspect_doc` (`ax inspect-doc`).
#[derive(Debug, Default, Clone, Copy)]
pub struct InspectDocTool;

impl AxTool for InspectDocTool {
    type Input = InspectDocInput;
    type Output = InspectDocOutput;

    const NAME: &'static str = "inspect_doc";
    const CLI_SUBCOMMAND: &'static str = "inspect-doc";
    const FAMILY_ID: &'static str = "#13b";
    const WAVE: DeliveryWave = DeliveryWave::Wave1;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str = "Extracts bounded text sections and heading outlines from ODT, DOCX, PDF, Markdown, and Org documents safely.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_inspect_doc(ctx, None, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

pub(crate) fn execute_inspect_doc(
    ctx: &WorkspaceContext,
    overlay: Option<&VirtualOverlay>,
    input: &InspectDocInput,
) -> Result<InspectDocOutput, AxError> {
    let rel_path = RelPath::parse(&input.path)?;
    let effective_cap = effective_max_bytes(input.max_decompressed_bytes);

    let raw_bytes = if let Some(ov) = overlay
        && let Some(VirtualFileState::Modified { staged_content, .. }) = ov.get(&rel_path)
    {
        let bytes = staged_content.as_bytes();
        let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len_u64 > effective_cap {
            return Err(AxError::ResourceLimitOrMaliciousArchive {
                reason: format!(
                    "staged document '{}' size {len_u64} bytes exceeds effective limit {effective_cap} bytes",
                    rel_path.as_str()
                ),
            });
        }
        bytes.to_vec()
    } else {
        read_confined_bounded(ctx, &rel_path, effective_cap)?
    };

    inspect_doc_bytes_with_options(
        rel_path.as_str(),
        &raw_bytes,
        input.format_hint,
        input.page_or_section_range,
        input.max_output_tokens,
        input.max_decompressed_bytes,
        input.outline_only,
        input.heading_path.as_deref(),
    )
}

fn read_confined_bounded(
    ctx: &WorkspaceContext,
    rel_path: &RelPath,
    effective_cap: u64,
) -> Result<Vec<u8>, AxError> {
    let file = ctx.workspace().open_read(rel_path)?;
    let mut limited = file.take(effective_cap.saturating_add(1));
    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    let mut out = Vec::new();
    let mut total_read = 0_u64;

    loop {
        let n = limited
            .read(&mut chunk)
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed reading document '{}': {err}", rel_path.as_str()),
            })?;
        if n == 0 {
            break;
        }
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        total_read = total_read.saturating_add(n_u64);
        if total_read > effective_cap {
            return Err(AxError::ResourceLimitOrMaliciousArchive {
                reason: format!(
                    "input document '{}' exceeds effective byte limit {effective_cap} bytes",
                    rel_path.as_str()
                ),
            });
        }
        if let Some(slice) = chunk.get(..n) {
            out.extend_from_slice(slice);
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;

    use super::{AxTool as _, RepoSkeletonInput, RepoSkeletonTool};
    use crate::context::WorkspaceContext;

    #[test]
    fn single_file_repo_skeleton_emits_top_level_production_signatures_up_to_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::create_dir_all(tmp.path().join("src"))?;
        let mut src = String::new();
        for idx in 0..16_u32 {
            let _ = write!(
                src,
                "pub fn prod_fn_{idx:02}(alpha: u64, beta: u64) -> u64 {{\n    alpha.saturating_add(beta).saturating_add({idx})\n}}\n\n"
            );
        }
        src.push_str(
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn hidden_inline_test() {\n        assert_eq!(super::prod_fn_00(1, 2), 3);\n    }\n}\n",
        );
        std::fs::write(tmp.path().join("src/large_single.rs"), &src)?;

        let ctx = WorkspaceContext::open(tmp.path())?;
        let full = RepoSkeletonTool::execute(
            &ctx,
            RepoSkeletonInput {
                paths: vec!["src/large_single.rs".to_owned()],
                languages: None,
                token_budget: None,
                respect_gitignore: Some(true),
            },
        )?;
        assert_eq!(full.files.len(), 1);
        let full_tokens = full.files[0].skeleton_tokens;
        let partial_budget = (full_tokens / 3).max(40);

        let partial = RepoSkeletonTool::execute(
            &ctx,
            RepoSkeletonInput {
                paths: vec!["src/large_single.rs".to_owned()],
                languages: None,
                token_budget: Some(partial_budget),
                respect_gitignore: Some(true),
            },
        )?;

        assert_eq!(
            partial.files.len(),
            1,
            "explicit single file exceeding budget must emit partial production signatures instead of 0 files"
        );
        assert!(partial.files[0].skeleton_tokens <= partial_budget);
        assert!(partial.files[0].skeleton_text.contains("prod_fn_00"));
        assert!(!partial.files[0].skeleton_text.contains("mod tests"));
        assert_ne!(partial.deferred_recipes, Vec::<String>::new());
        assert!(
            partial
                .deferred_recipes
                .iter()
                .any(|r| r.contains("symbol=\"tests\"")),
            "expected inline mod tests to be folded into [READ_RECIPE], got: {:?}",
            partial.deferred_recipes
        );
        Ok(())
    }
}
