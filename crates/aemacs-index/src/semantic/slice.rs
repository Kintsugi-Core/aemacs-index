//! Causal program slicer (`code_slice`, Requirement Family `#3`).
//!
//! Enforces strict backend resolution, `Policy P4` fail-closed `AST` fallback
//! gating, verbatim callable body hydration, boundary type stubs, and
//! `[READ_RECIPE]` budget folding.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::path::Path;

use crate::context::WorkspaceContext;
use crate::error::AxError;
use crate::graph::CPM_DEFAULT_GAMMA;
use crate::pack::recipe::ReadRecipe;
use crate::search::{WalkOptions, read_code_spans, walk_workspace};
use crate::semantic::lsp::{HeadlessLspBackend, canonical_lsp_server_name, lsp_language_id};
use crate::semantic::{ResolvedSemanticSymbol, ScipBackend, SemanticBackend};
use crate::store::{AxsSnapshot, SnapshotSymbolRecord};
use crate::token::estimate_tokens;
use crate::tools::contracts::{
    BackendKind, CausalEdge, CodeSliceInput, CodeSliceOutput, CodeSpanRecord, ReadCodeSpansInput,
    SliceDirection, SpanRequest, SymbolSummary, TypeStubRecord,
};
use crate::types::{EdgeKind, LanguageId, LineRange, NodeId, ProvenanceTier, RelPath, SymbolKind};

/// Minimum permitted causal slice traversal depth.
pub const CODE_SLICE_MIN_DEPTH: u8 = 1;

/// Maximum permitted causal slice traversal depth.
pub const CODE_SLICE_MAX_DEPTH: u8 = 6;

/// Default causal slice token budget (`3,500` tokens) for direct in-process library calls
/// (e.g. `Æmacs`) and CLI `ax slice` when the caller omits `token_budget`.
pub const CODE_SLICE_DEFAULT_TOKEN_BUDGET: u32 = 3_500;

/// Default transport-aware causal slice token budget (`2,300` tokens) for `ax serve --mcp`.
///
/// Applied when `token_budget` is omitted over MCP so rendered slice payloads stay `< 10 KiB`
/// inline without host truncation (overridable via `--default-slice-budget <TOKENS>`).
pub const MCP_CODE_SLICE_DEFAULT_TOKEN_BUDGET: u32 = 2_300;

/// Executes `code_slice` (`#3`) against `ctx`, returning a bounded causal subgraph
/// centered on `input.symbol` with explicit provenance tracking.
///
/// # Backend Resolution Order
///
/// Respecting `input.backend_preference` (default [`BackendKind::Auto`]):
/// 1. Host-injected [`WorkspaceContext::host_semantic_backend`] (when `Auto` and language-compatible).
/// 2. [`ScipBackend`] (when `Auto` or `Scip` and a confined `.scip` index exists).
/// 3. Ephemeral [`HeadlessLspBackend`] (when `Auto` or `HeadlessLsp` and a trusted system
///    language-server binary exists on sanitized `PATH`). When `Auto` is active with
///    `allow_ast_fallback == Some(true)`, operational LSP runtime failures degrade to
///    `AST_EXTRACTED` fallback while security/resource/validation errors propagate untouched.
/// 4. `Policy P4` fallback gate:
///    - When `preference == BackendKind::HeadlessLsp`: always fails closed with
///      [`AxError::SemanticBackendUnavailable`] (`exit 7`) when no trusted server is available,
///      even if `allow_ast_fallback == Some(true)`.
///    - When `allow_ast_fallback.unwrap_or(false) == false`: fails closed with
///      [`AxError::SemanticBackendUnavailable`] (`exit 7`).
///    - When `allow_ast_fallback == Some(true)` (and not `HeadlessLsp`): traverses Layer-2 `.axs`
///      `AST_EXTRACTED` edges with `provenance_tier = ProvenanceTier::AstExtracted` and
///      `degraded_provenance = true`.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if `max_depth` is outside `1..=6`
///   or `symbol` is empty.
/// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if `file_hint` escapes confinement.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if the focal symbol cannot be resolved.
/// - Returns [`AxError::SemanticBackendUnavailable`] (`exit 7`) when no semantic backend is
///   available and `allow_ast_fallback` is not enabled.
/// - Propagates resource/security cap (`exit 8`) and I/O (`exit 1`) errors.
pub fn execute_code_slice(
    ctx: &WorkspaceContext,
    input: &CodeSliceInput,
) -> Result<CodeSliceOutput, AxError> {
    validate_slice_input(input)?;

    let file_hint = input.file_hint.as_deref().map(RelPath::parse).transpose()?;
    if let Some(hint) = file_hint.as_ref() {
        ctx.workspace()
            .verify_no_symlinks_on_existing_prefix(hint)?;
    }

    let (target_lang, effective_hint) =
        infer_target_language_and_hint(ctx, &input.symbol, file_hint.as_ref());
    let preference = input.backend_preference.unwrap_or(BackendKind::Auto);

    // 1. Host-provided SemanticBackend (zero-IPC upstream embedding, Auto only).
    if preference == BackendKind::Auto
        && let Some(host_backend) = ctx.host_semantic_backend()
        && target_lang.is_none_or(|lang| host_backend.supports_language(lang))
    {
        return slice_with_semantic_backend(ctx, host_backend.as_ref(), input, file_hint.as_ref());
    }

    // 2. Precomputed SCIP index backend (Auto or Scip).
    if matches!(preference, BackendKind::Auto | BackendKind::Scip) && ScipBackend::has_index_in(ctx)
    {
        let scip = ScipBackend::new();
        if target_lang.is_none_or(|lang| scip.supports_language(lang)) {
            return slice_with_semantic_backend(ctx, &scip, input, file_hint.as_ref());
        }
    }

    // 3. Trust-quarantined ephemeral HeadlessLspBackend (Auto or HeadlessLsp).
    let allow_fallback = input.allow_ast_fallback.unwrap_or(false);
    if matches!(preference, BackendKind::Auto | BackendKind::HeadlessLsp)
        && let Some(lang) = target_lang
        && HeadlessLspBackend::is_available(ctx, lang)
    {
        let lsp = HeadlessLspBackend::for_language(lang);
        match slice_with_semantic_backend(ctx, &lsp, input, effective_hint.as_ref()) {
            Ok(output) => return Ok(output),
            Err(err)
                if preference == BackendKind::Auto
                    && allow_fallback
                    && is_degradable_lsp_runtime_error(&err) =>
            {
                return slice_with_ast_fallback(ctx, input, effective_hint.as_ref());
            }
            Err(err) => return Err(err),
        }
    }

    // 4. Policy P4 fallback gate.
    // Explicit HeadlessLsp requests always fail closed when no trusted server is available.
    if allow_fallback && preference != BackendKind::HeadlessLsp {
        return slice_with_ast_fallback(ctx, input, effective_hint.as_ref());
    }

    let lang_label = target_lang.map_or("unknown", lsp_language_id);
    let server_hint = target_lang.map_or("a language server", canonical_lsp_server_name);
    Err(AxError::SemanticBackendUnavailable {
        language: lang_label.to_owned(),
        guidance: format!(
            "no SCIP index or trusted system '{server_hint}' found; generate index.scip, install '{server_hint}' on a trusted system PATH, or pass allow_ast_fallback=true for degraded AST_EXTRACTED slicing"
        ),
    })
}

const fn is_degradable_lsp_runtime_error(err: &AxError) -> bool {
    matches!(
        err,
        AxError::InternalIoOrIndexError { .. }
            | AxError::SemanticBackendUnavailable { .. }
            | AxError::TargetNotFound { .. }
    )
}

fn validate_slice_input(input: &CodeSliceInput) -> Result<(), AxError> {
    if !(CODE_SLICE_MIN_DEPTH..=CODE_SLICE_MAX_DEPTH).contains(&input.max_depth) {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "invalid code_slice max_depth {}: expected inclusive range {CODE_SLICE_MIN_DEPTH}..={CODE_SLICE_MAX_DEPTH}",
                input.max_depth
            ),
        });
    }
    if input.symbol.trim().is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "code_slice requires a non-empty symbol identifier".to_owned(),
        });
    }
    Ok(())
}

fn infer_target_language_and_hint(
    ctx: &WorkspaceContext,
    symbol: &str,
    file_hint: Option<&RelPath>,
) -> (Option<LanguageId>, Option<RelPath>) {
    if let Some(hint) = file_hint {
        let lang = language_from_rel_path(hint).or_else(|| infer_majority_workspace_language(ctx));
        return (lang, Some(hint.clone()));
    }

    let query = symbol.trim();
    if !query.is_empty()
        && let Ok(snapshot) =
            ctx.index_store()
                .axs_store()
                .load_or_build(ctx, CPM_DEFAULT_GAMMA, false)
        && let Some((axs_lang, axs_hint)) = infer_language_from_axs_snapshot(&snapshot, query)
    {
        return (Some(axs_lang), axs_hint);
    }

    (infer_majority_workspace_language(ctx), None)
}

fn infer_language_from_axs_snapshot(
    snapshot: &AxsSnapshot,
    query: &str,
) -> Option<(LanguageId, Option<RelPath>)> {
    let mut matched: Vec<(&SnapshotSymbolRecord, LanguageId)> = snapshot
        .symbol_table
        .iter()
        .filter(|rec| rec.qualified_name == query)
        .filter_map(|rec| language_from_rel_path(&rec.rel_path).map(|lang| (rec, lang)))
        .collect();

    if matched.is_empty() {
        matched = snapshot
            .symbol_table
            .iter()
            .filter(|rec| rec.name == query)
            .filter_map(|rec| language_from_rel_path(&rec.rel_path).map(|lang| (rec, lang)))
            .collect();
    }
    if matched.is_empty() {
        return None;
    }

    let non_test: Vec<(&SnapshotSymbolRecord, LanguageId)> = matched
        .iter()
        .copied()
        .filter(|(rec, _)| {
            !crate::pack::two_zone::is_test_path_or_symbol(
                rec.rel_path.as_str(),
                rec.qualified_name.as_str(),
            )
        })
        .collect();
    let preferred = if non_test.is_empty() {
        &matched
    } else {
        &non_test
    };

    let mut counts: BTreeMap<u8, (LanguageId, usize)> = BTreeMap::new();
    for &(_, lang) in preferred {
        let slot = counts
            .entry(lang.discriminant_u8())
            .or_insert((lang, 0_usize));
        slot.1 = slot.1.saturating_add(1);
    }

    let (chosen_lang, _) =
        counts
            .into_values()
            .max_by(|(lang_a, count_a), (lang_b, count_b)| {
                count_a
                    .cmp(count_b)
                    .then_with(|| lang_b.discriminant_u8().cmp(&lang_a.discriminant_u8()))
            })?;

    let mut distinct_paths: BTreeSet<&RelPath> = BTreeSet::new();
    for &(rec, lang) in preferred {
        if lang == chosen_lang {
            distinct_paths.insert(&rec.rel_path);
        }
    }
    let unique_hint = if distinct_paths.len() == 1 {
        distinct_paths.into_iter().next().cloned()
    } else {
        None
    };

    Some((chosen_lang, unique_hint))
}

fn infer_majority_workspace_language(ctx: &WorkspaceContext) -> Option<LanguageId> {
    let walked = walk_workspace(ctx.workspace(), None, &WalkOptions::default()).ok()?;
    let mut counts: BTreeMap<u8, (LanguageId, usize)> = BTreeMap::new();
    for entry in walked.files {
        if let Some(lang) = language_from_rel_path(&entry.path) {
            let slot = counts
                .entry(lang.discriminant_u8())
                .or_insert((lang, 0_usize));
            slot.1 = slot.1.saturating_add(1);
        }
    }

    counts
        .into_values()
        .max_by(|(lang_a, count_a), (lang_b, count_b)| {
            count_a
                .cmp(count_b)
                .then_with(|| lang_b.discriminant_u8().cmp(&lang_a.discriminant_u8()))
        })
        .map(|(lang, _)| lang)
}

fn language_from_rel_path(path: &RelPath) -> Option<LanguageId> {
    Path::new(path.as_str())
        .extension()
        .and_then(OsStr::to_str)
        .and_then(LanguageId::from_extension)
}

const fn is_callable_kind(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function
            | SymbolKind::Method
            | SymbolKind::Defn
            | SymbolKind::Defmacro
            | SymbolKind::Macro
    )
}

const fn is_type_kind(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Struct
            | SymbolKind::Enum
            | SymbolKind::Trait
            | SymbolKind::Class
            | SymbolKind::TypeAlias
            | SymbolKind::SpecSchema
    )
}

struct RankedBodyCandidate {
    distance: u8,
    is_focal: bool,
    qualified_name: String,
    span: CodeSpanRecord,
}

struct RankedTypeStub {
    distance: u8,
    stub: TypeStubRecord,
    blake3_8: Option<String>,
}

fn slice_with_semantic_backend(
    ctx: &WorkspaceContext,
    backend: &dyn SemanticBackend,
    input: &CodeSliceInput,
    file_hint: Option<&RelPath>,
) -> Result<CodeSliceOutput, AxError> {
    let Some(focal) = backend.resolve_symbol(ctx, &input.symbol, file_hint)? else {
        return Err(AxError::TargetNotFound {
            target: input.symbol.clone(),
        });
    };

    let provenance_tier = backend.provenance_tier();
    let degraded_provenance = provenance_tier != ProvenanceTier::LspVerified;

    let mut visited: BTreeMap<String, (ResolvedSemanticSymbol, u8)> = BTreeMap::new();
    let mut queue: VecDeque<(ResolvedSemanticSymbol, u8)> = VecDeque::new();
    visited.insert(focal.qualified_name.clone(), (focal.clone(), 0));
    queue.push_back((focal.clone(), 0));

    let mut edge_dedup: BTreeSet<(String, String, u8)> = BTreeSet::new();
    let mut call_edges: Vec<CausalEdge> = Vec::new();
    let mut stub_candidates: Vec<RankedTypeStub> = Vec::new();

    while let Some((current, depth)) = queue.pop_front() {
        for stub in backend.boundary_types(ctx, &current)? {
            let hash = lookup_file_blake3_8(ctx, &stub.path);
            stub_candidates.push(RankedTypeStub {
                distance: depth,
                stub,
                blake3_8: hash,
            });
        }

        if depth >= input.max_depth {
            continue;
        }

        let edges = backend.call_edges(ctx, &current, input.direction)?;
        for edge in edges {
            let dedup_key = (
                edge.from_symbol.clone(),
                edge.to_symbol.clone(),
                edge.kind.discriminant_u8(),
            );
            if edge_dedup.insert(dedup_key) {
                call_edges.push(edge.clone());
            }

            let next_symbols = neighbor_symbol_names(&current, &edge, input.direction);
            for next_name in next_symbols {
                if visited.contains_key(next_name) {
                    continue;
                }
                if let Some(resolved_next) = backend.resolve_symbol(ctx, next_name, None)? {
                    let next_depth = depth.saturating_add(1);
                    if !visited.contains_key(&resolved_next.qualified_name) {
                        visited.insert(
                            resolved_next.qualified_name.clone(),
                            (resolved_next.clone(), next_depth),
                        );
                        queue.push_back((resolved_next, next_depth));
                    }
                }
            }
        }
    }

    call_edges.sort_by(|a, b| {
        a.from_symbol
            .cmp(&b.from_symbol)
            .then_with(|| a.to_symbol.cmp(&b.to_symbol))
            .then_with(|| a.kind.discriminant_u8().cmp(&b.kind.discriminant_u8()))
    });

    let mut body_candidates = Vec::new();
    hydrate_semantic_bodies(
        ctx,
        &focal,
        &visited,
        &mut body_candidates,
        &mut stub_candidates,
    )?;

    let focal_blake3_8 =
        lookup_file_blake3_8(ctx, focal.path.as_str()).unwrap_or_else(|| "00000000".to_owned());
    let focal_summary = SymbolSummary {
        name: focal.name,
        qualified_name: focal.qualified_name,
        kind: focal.kind,
        path: focal.path.as_str().to_owned(),
        range: focal.range,
        blake3_8: focal_blake3_8,
    };

    let resolved_backend = backend.backend_name().to_owned();
    let effective_budget = input.token_budget.or(Some(CODE_SLICE_DEFAULT_TOKEN_BUDGET));
    let wrapper = SliceWrapperContext {
        focal_qualified_name: &focal_summary.qualified_name,
        resolved_backend: &resolved_backend,
        provenance_tier,
        degraded_provenance,
        call_edges: &call_edges,
    };
    let packed = pack_slice_budget(body_candidates, stub_candidates, &wrapper, effective_budget);

    Ok(CodeSliceOutput {
        focal_symbol: focal_summary,
        resolved_backend,
        provenance_tier,
        degraded_provenance,
        call_edges,
        participating_bodies: packed.participating_bodies,
        boundary_types: packed.boundary_types,
        folded_recipes: packed.folded_recipes,
        total_tokens: packed.total_tokens,
    })
}

fn hydrate_semantic_bodies(
    ctx: &WorkspaceContext,
    focal: &ResolvedSemanticSymbol,
    visited: &BTreeMap<String, (ResolvedSemanticSymbol, u8)>,
    body_candidates: &mut Vec<RankedBodyCandidate>,
    stub_candidates: &mut Vec<RankedTypeStub>,
) -> Result<(), AxError> {
    for (sym, dist) in visited.values() {
        let is_focal = sym.qualified_name == focal.qualified_name && sym.path == focal.path;
        if !is_focal && is_type_kind(sym.kind) {
            stub_candidates.push(RankedTypeStub {
                distance: *dist,
                stub: TypeStubRecord {
                    name: sym.name.clone(),
                    path: sym.path.as_str().to_owned(),
                    range: sym.range,
                    signature: sym.signature.clone(),
                },
                blake3_8: lookup_file_blake3_8(ctx, sym.path.as_str()),
            });
            continue;
        }

        if (is_focal || is_callable_kind(sym.kind))
            && let Some(span) = hydrate_symbol_span(ctx, &sym.path, sym.range)?
        {
            body_candidates.push(RankedBodyCandidate {
                distance: *dist,
                is_focal,
                qualified_name: sym.qualified_name.clone(),
                span,
            });
        }
    }
    Ok(())
}

fn neighbor_symbol_names<'a>(
    current: &ResolvedSemanticSymbol,
    edge: &'a CausalEdge,
    direction: SliceDirection,
) -> Vec<&'a str> {
    let mut names = Vec::new();
    let matches_from =
        edge.from_symbol == current.qualified_name || edge.from_symbol == current.name;
    let matches_to = edge.to_symbol == current.qualified_name || edge.to_symbol == current.name;

    if matches!(direction, SliceDirection::Outgoing | SliceDirection::Both) && matches_from {
        names.push(edge.to_symbol.as_str());
    }
    if matches!(direction, SliceDirection::Incoming | SliceDirection::Both) && matches_to {
        names.push(edge.from_symbol.as_str());
    }
    names
}

fn slice_with_ast_fallback(
    ctx: &WorkspaceContext,
    input: &CodeSliceInput,
    file_hint: Option<&RelPath>,
) -> Result<CodeSliceOutput, AxError> {
    let snapshot = ctx
        .index_store()
        .axs_store()
        .load_or_build(ctx, CPM_DEFAULT_GAMMA, false)?;

    let Some(focal_id) = resolve_snapshot_focal(&snapshot, &input.symbol, file_hint) else {
        return Err(AxError::TargetNotFound {
            target: input.symbol.clone(),
        });
    };

    let Some(focal_rec) = snapshot.symbol(focal_id).cloned() else {
        return Err(AxError::TargetNotFound {
            target: input.symbol.clone(),
        });
    };

    let (visited_dist, call_edges) =
        traverse_ast_subgraph(&snapshot, focal_id, input.direction, input.max_depth);
    let (body_candidates, stub_candidates) =
        hydrate_ast_bodies_and_stubs(ctx, &snapshot, focal_id, &visited_dist)?;

    let focal_summary = SymbolSummary {
        name: focal_rec.name,
        qualified_name: focal_rec.qualified_name,
        kind: focal_rec.kind,
        path: focal_rec.rel_path.as_str().to_owned(),
        range: focal_rec.line_range,
        blake3_8: focal_rec.blake3_8,
    };

    let effective_budget = input.token_budget.or(Some(CODE_SLICE_DEFAULT_TOKEN_BUDGET));
    let wrapper = SliceWrapperContext {
        focal_qualified_name: &focal_summary.qualified_name,
        resolved_backend: "ast_fallback",
        provenance_tier: ProvenanceTier::AstExtracted,
        degraded_provenance: true,
        call_edges: &call_edges,
    };
    let packed = pack_slice_budget(body_candidates, stub_candidates, &wrapper, effective_budget);

    Ok(CodeSliceOutput {
        focal_symbol: focal_summary,
        resolved_backend: "ast_fallback".to_owned(),
        provenance_tier: ProvenanceTier::AstExtracted,
        degraded_provenance: true,
        call_edges,
        participating_bodies: packed.participating_bodies,
        boundary_types: packed.boundary_types,
        folded_recipes: packed.folded_recipes,
        total_tokens: packed.total_tokens,
    })
}

fn traverse_ast_subgraph(
    snapshot: &AxsSnapshot,
    focal_id: NodeId,
    direction: SliceDirection,
    max_depth: u8,
) -> (BTreeMap<NodeId, u8>, Vec<CausalEdge>) {
    let mut outgoing: BTreeMap<NodeId, Vec<(NodeId, EdgeKind)>> = BTreeMap::new();
    let mut incoming: BTreeMap<NodeId, Vec<(NodeId, EdgeKind)>> = BTreeMap::new();

    for edge in snapshot.structural_edges() {
        if !matches!(
            edge.kind,
            EdgeKind::Calls | EdgeKind::UsesType | EdgeKind::Implements | EdgeKind::Defines
        ) {
            continue;
        }
        outgoing
            .entry(edge.from)
            .or_default()
            .push((edge.to, edge.kind));
        incoming
            .entry(edge.to)
            .or_default()
            .push((edge.from, edge.kind));
    }

    let mut visited_dist: BTreeMap<NodeId, u8> = BTreeMap::new();
    let mut queue: VecDeque<(NodeId, u8)> = VecDeque::new();
    visited_dist.insert(focal_id, 0);
    queue.push_back((focal_id, 0));

    let mut edge_dedup: BTreeSet<(NodeId, NodeId, u8)> = BTreeSet::new();
    let mut call_edges: Vec<CausalEdge> = Vec::new();

    let focal_is_callable = snapshot
        .symbol(focal_id)
        .is_some_and(|s| matches!(s.kind, SymbolKind::Function | SymbolKind::Method));

    while let Some((node, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        let next_depth = depth.saturating_add(1);
        let node_is_non_focal_type = node != focal_id
            && snapshot
                .symbol(node)
                .is_some_and(|s| !matches!(s.kind, SymbolKind::Function | SymbolKind::Method));
        if node_is_non_focal_type {
            continue;
        }

        if matches!(direction, SliceDirection::Outgoing | SliceDirection::Both)
            && let Some(neighbors) = outgoing.get(&node)
        {
            for &(to_id, kind) in neighbors {
                push_ast_edge(
                    snapshot,
                    node,
                    to_id,
                    kind,
                    &mut edge_dedup,
                    &mut call_edges,
                );
                if let std::collections::btree_map::Entry::Vacant(entry) = visited_dist.entry(to_id)
                {
                    entry.insert(next_depth);
                    let target_is_callable = snapshot.symbol(to_id).is_some_and(|s| {
                        matches!(s.kind, SymbolKind::Function | SymbolKind::Method)
                    });
                    if kind == EdgeKind::Calls
                        || target_is_callable
                        || (!focal_is_callable && node == focal_id)
                    {
                        queue.push_back((to_id, next_depth));
                    }
                }
            }
        }

        if matches!(direction, SliceDirection::Incoming | SliceDirection::Both)
            && let Some(neighbors) = incoming.get(&node)
        {
            for &(from_id, kind) in neighbors {
                push_ast_edge(
                    snapshot,
                    from_id,
                    node,
                    kind,
                    &mut edge_dedup,
                    &mut call_edges,
                );
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    visited_dist.entry(from_id)
                {
                    entry.insert(next_depth);
                    if kind == EdgeKind::Calls || (!focal_is_callable && node == focal_id) {
                        queue.push_back((from_id, next_depth));
                    }
                }
            }
        }
    }

    call_edges.sort_by(|a, b| {
        a.from_symbol
            .cmp(&b.from_symbol)
            .then_with(|| a.to_symbol.cmp(&b.to_symbol))
            .then_with(|| a.kind.discriminant_u8().cmp(&b.kind.discriminant_u8()))
    });

    (visited_dist, call_edges)
}

fn push_ast_edge(
    snapshot: &AxsSnapshot,
    from_id: NodeId,
    to_id: NodeId,
    kind: EdgeKind,
    edge_dedup: &mut BTreeSet<(NodeId, NodeId, u8)>,
    call_edges: &mut Vec<CausalEdge>,
) {
    if edge_dedup.insert((from_id, to_id, kind.discriminant_u8()))
        && let (Some(from_sym), Some(to_sym)) = (snapshot.symbol(from_id), snapshot.symbol(to_id))
    {
        call_edges.push(CausalEdge {
            from_symbol: from_sym.qualified_name.clone(),
            to_symbol: to_sym.qualified_name.clone(),
            kind,
            provenance: ProvenanceTier::AstExtracted,
            confidence: ProvenanceTier::AstExtracted.weight(),
        });
    }
}

fn hydrate_ast_bodies_and_stubs(
    ctx: &WorkspaceContext,
    snapshot: &AxsSnapshot,
    focal_id: NodeId,
    visited_dist: &BTreeMap<NodeId, u8>,
) -> Result<(Vec<RankedBodyCandidate>, Vec<RankedTypeStub>), AxError> {
    let mut body_candidates = Vec::new();
    let mut stub_candidates = Vec::new();

    for (&node_id, &dist) in visited_dist {
        let Some(rec) = snapshot.symbol(node_id) else {
            continue;
        };
        let is_focal = node_id == focal_id;

        if is_focal || is_callable_kind(rec.kind) {
            if let Some(span) = hydrate_symbol_span(ctx, &rec.rel_path, rec.line_range)? {
                body_candidates.push(RankedBodyCandidate {
                    distance: dist,
                    is_focal,
                    qualified_name: rec.qualified_name.clone(),
                    span,
                });
            }
            for &type_node_id in &rec.signature_type_closure {
                if let Some(type_rec) = snapshot.symbol(type_node_id) {
                    stub_candidates.push(RankedTypeStub {
                        distance: dist,
                        stub: snapshot_record_to_type_stub(type_rec),
                        blake3_8: Some(type_rec.blake3_8.clone()),
                    });
                }
            }
        } else if is_type_kind(rec.kind) {
            stub_candidates.push(RankedTypeStub {
                distance: dist,
                stub: snapshot_record_to_type_stub(rec),
                blake3_8: Some(rec.blake3_8.clone()),
            });
        }
    }

    Ok((body_candidates, stub_candidates))
}

fn resolve_snapshot_focal(
    snapshot: &AxsSnapshot,
    query: &str,
    file_hint: Option<&RelPath>,
) -> Option<NodeId> {
    let hint_matches =
        |rec: &SnapshotSymbolRecord| file_hint.is_none_or(|hint| hint == &rec.rel_path);

    snapshot
        .symbol_table
        .iter()
        .find(|rec| hint_matches(rec) && rec.qualified_name == query)
        .or_else(|| {
            snapshot
                .symbol_table
                .iter()
                .find(|rec| hint_matches(rec) && rec.name == query)
        })
        .map(|rec| rec.node_id)
}

fn snapshot_record_to_type_stub(rec: &SnapshotSymbolRecord) -> TypeStubRecord {
    TypeStubRecord {
        name: rec.name.clone(),
        path: rec.rel_path.as_str().to_owned(),
        range: rec.line_range,
        signature: rec.skeleton_stub.clone(),
    }
}

fn hydrate_symbol_span(
    ctx: &WorkspaceContext,
    path: &RelPath,
    range: LineRange,
) -> Result<Option<CodeSpanRecord>, AxError> {
    let request = ReadCodeSpansInput {
        requests: vec![SpanRequest {
            path: path.as_str().to_owned(),
            ranges: vec![range],
            expected_blake3_8: None,
        }],
    };
    let output = read_code_spans(ctx.workspace(), &request)?;
    Ok(output.spans.into_iter().next())
}

fn lookup_file_blake3_8(ctx: &WorkspaceContext, raw_path: &str) -> Option<String> {
    if raw_path.is_empty() {
        return None;
    }
    let rel = RelPath::parse(raw_path).ok()?;
    ctx.workspace()
        .file_digests(&rel)
        .ok()
        .flatten()
        .map(|d| d.blake3_8)
}

struct PackedSlice {
    participating_bodies: Vec<CodeSpanRecord>,
    boundary_types: Vec<TypeStubRecord>,
    folded_recipes: Vec<String>,
    total_tokens: u32,
}

struct SliceWrapperContext<'a> {
    focal_qualified_name: &'a str,
    resolved_backend: &'a str,
    provenance_tier: ProvenanceTier,
    degraded_provenance: bool,
    call_edges: &'a [CausalEdge],
}

enum LayerPayload {
    Body(CodeSpanRecord),
    Stub(TypeStubRecord),
}

struct LayerItem {
    admitted_tokens: u32,
    is_cheaper_than_recipe: bool,
    recipe_line: Option<String>,
    payload: LayerPayload,
}

impl LayerItem {
    fn new(admitted_tokens: u32, recipe_line: Option<String>, payload: LayerPayload) -> Self {
        let is_cheaper_than_recipe = recipe_line
            .as_deref()
            .is_some_and(|line| admitted_tokens < estimate_tokens(line));
        Self {
            admitted_tokens,
            is_cheaper_than_recipe,
            recipe_line,
            payload,
        }
    }
}

fn estimate_body_tokens(span: &CodeSpanRecord) -> u32 {
    let framing_header = format!(
        "--- {}:{}..={} [blake3_8={}] ---\n",
        span.path, span.start_line, span.end_line, span.span_blake3_8
    );
    let body_tokens = if span.numbered_text.is_empty() {
        span.tokens
    } else {
        estimate_tokens(&span.numbered_text).max(span.tokens)
    };
    body_tokens.saturating_add(estimate_tokens(&framing_header))
}

fn estimate_stub_tokens(stub: &TypeStubRecord) -> u32 {
    let rendered = format!(
        "type {} ({}:{}): {}\n",
        stub.name, stub.path, stub.range, stub.signature
    );
    estimate_tokens(&rendered)
}

fn estimate_wrapper_prefix_tokens(wrapper: &SliceWrapperContext<'_>) -> u32 {
    use core::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "=== [CODE_SLICE: {}] backend={} provenance={:?} degraded={} tokens=00000 ===",
        wrapper.focal_qualified_name,
        wrapper.resolved_backend,
        wrapper.provenance_tier,
        wrapper.degraded_provenance
    );
    let max_rendered_edges = 32_usize;
    for edge in wrapper.call_edges.iter().take(max_rendered_edges) {
        let _ = writeln!(
            out,
            "edge {} -> {} [{:?}]",
            edge.from_symbol, edge.to_symbol, edge.kind
        );
    }
    if wrapper.call_edges.len() > max_rendered_edges {
        let omitted = wrapper.call_edges.len().saturating_sub(max_rendered_edges);
        let _ = writeln!(out, "# ... (+{omitted} further edges)");
    }
    estimate_tokens(&out)
}

fn estimate_rendered_footer_tokens<'a, I>(folded_so_far: &'a [String], trailing_recipes: I) -> u32
where
    I: Iterator<Item = &'a str> + Clone,
{
    use core::fmt::Write as _;

    let max_folded_recipes = 16_usize;
    let total_recipes = folded_so_far
        .len()
        .saturating_add(trailing_recipes.clone().count());
    if total_recipes == 0 {
        return 0;
    }

    let mut footer = String::new();
    for recipe in folded_so_far
        .iter()
        .map(String::as_str)
        .chain(trailing_recipes)
        .take(max_folded_recipes)
    {
        footer.push_str(recipe);
        footer.push('\n');
    }
    if total_recipes > max_folded_recipes {
        let omitted = total_recipes.saturating_sub(max_folded_recipes);
        let _ = writeln!(
            footer,
            "# ... (+{omitted} further folded recipes omitted; pass --token-budget <N> or --json for full list)"
        );
    }
    estimate_tokens(&footer)
}

fn estimate_min_trailing_tokens(folded_so_far: &[String], trailing: &[LayerItem]) -> u32 {
    let all_folded_cost = estimate_rendered_footer_tokens(
        folded_so_far,
        trailing
            .iter()
            .filter_map(|item| item.recipe_line.as_deref()),
    );
    let cheap_admit_sum = trailing
        .iter()
        .filter(|item| item.is_cheaper_than_recipe)
        .fold(0_u32, |acc, item| acc.saturating_add(item.admitted_tokens));
    let expensive_folded_cost = estimate_rendered_footer_tokens(
        folded_so_far,
        trailing
            .iter()
            .filter(|item| !item.is_cheaper_than_recipe)
            .filter_map(|item| item.recipe_line.as_deref()),
    );
    all_folded_cost.min(cheap_admit_sum.saturating_add(expensive_folded_cost))
}

fn sort_and_dedup_slice_candidates(
    bodies: &mut Vec<RankedBodyCandidate>,
    stubs: &mut Vec<RankedTypeStub>,
) {
    let focal_path = bodies
        .iter()
        .find(|cand| cand.is_focal)
        .map(|cand| cand.span.path.clone());

    bodies.sort_by(|a, b| {
        let a_other_file = focal_path.as_deref() != Some(a.span.path.as_str());
        let b_other_file = focal_path.as_deref() != Some(b.span.path.as_str());
        a.distance
            .cmp(&b.distance)
            .then_with(|| b.is_focal.cmp(&a.is_focal))
            .then_with(|| a_other_file.cmp(&b_other_file))
            .then_with(|| a.span.path.cmp(&b.span.path))
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.qualified_name.cmp(&b.qualified_name))
    });

    let mut seen_bodies: BTreeSet<(String, u32, u32)> = BTreeSet::new();
    bodies.retain(|cand| {
        seen_bodies.insert((
            cand.span.path.clone(),
            cand.span.start_line,
            cand.span.end_line,
        ))
    });

    stubs.sort_by(|a, b| {
        let a_other_file = focal_path.as_deref() != Some(a.stub.path.as_str());
        let b_other_file = focal_path.as_deref() != Some(b.stub.path.as_str());
        a.distance
            .cmp(&b.distance)
            .then_with(|| a_other_file.cmp(&b_other_file))
            .then_with(|| a.stub.path.cmp(&b.stub.path))
            .then_with(|| a.stub.range.cmp(&b.stub.range))
            .then_with(|| a.stub.name.cmp(&b.stub.name))
    });

    let mut seen_stubs: BTreeSet<(String, LineRange, String)> = BTreeSet::new();
    stubs.retain(|cand| {
        seen_stubs.insert((
            cand.stub.path.clone(),
            cand.stub.range,
            cand.stub.name.clone(),
        ))
    });
}

fn build_distance_layered_items(
    bodies: Vec<RankedBodyCandidate>,
    stubs: Vec<RankedTypeStub>,
) -> Vec<LayerItem> {
    let mut distances = BTreeSet::new();
    let mut bodies_by_dist: BTreeMap<u8, Vec<RankedBodyCandidate>> = BTreeMap::new();
    for cand in bodies {
        distances.insert(cand.distance);
        bodies_by_dist.entry(cand.distance).or_default().push(cand);
    }
    let mut stubs_by_dist: BTreeMap<u8, Vec<RankedTypeStub>> = BTreeMap::new();
    for cand in stubs {
        distances.insert(cand.distance);
        stubs_by_dist.entry(cand.distance).or_default().push(cand);
    }

    let mut ordered = Vec::new();
    for dist in distances {
        if let Some(layer_bodies) = bodies_by_dist.remove(&dist) {
            for cand in layer_bodies {
                let admitted_tokens = estimate_body_tokens(&cand.span);
                let recipe_line = RelPath::parse(&cand.span.path)
                    .ok()
                    .and_then(|rel| {
                        LineRange::new(cand.span.start_line, cand.span.end_line)
                            .ok()
                            .map(|range| (rel, range))
                    })
                    .and_then(|(rel, range)| {
                        ReadRecipe::new(
                            rel,
                            range,
                            cand.span.file_blake3_8.clone(),
                            cand.qualified_name,
                        )
                        .ok()
                    })
                    .map(|recipe| recipe.format_line());
                ordered.push(LayerItem::new(
                    admitted_tokens,
                    recipe_line,
                    LayerPayload::Body(cand.span),
                ));
            }
        }
        if let Some(layer_stubs) = stubs_by_dist.remove(&dist) {
            for cand in layer_stubs {
                let admitted_tokens = estimate_stub_tokens(&cand.stub);
                let recipe_line = cand
                    .blake3_8
                    .and_then(|hash| RelPath::parse(&cand.stub.path).ok().map(|rel| (rel, hash)))
                    .and_then(|(rel, hash)| {
                        ReadRecipe::new(rel, cand.stub.range, hash, cand.stub.name.clone()).ok()
                    })
                    .map(|recipe| recipe.format_line());
                ordered.push(LayerItem::new(
                    admitted_tokens,
                    recipe_line,
                    LayerPayload::Stub(cand.stub),
                ));
            }
        }
    }
    ordered
}

fn pack_slice_budget(
    mut bodies: Vec<RankedBodyCandidate>,
    mut stubs: Vec<RankedTypeStub>,
    wrapper: &SliceWrapperContext<'_>,
    token_budget: Option<u32>,
) -> PackedSlice {
    sort_and_dedup_slice_candidates(&mut bodies, &mut stubs);
    let items = build_distance_layered_items(bodies, stubs);
    let wrapper_prefix_tokens = estimate_wrapper_prefix_tokens(wrapper);

    let mut participating_bodies = Vec::new();
    let mut boundary_types = Vec::new();
    let mut folded_recipes = Vec::new();
    let mut admitted_content_tokens = 0_u32;

    for idx in 0..items.len() {
        let trailing = items.get(idx.saturating_add(1)..).unwrap_or(&[]);
        let item_cost = items[idx].admitted_tokens;
        let min_trailing_reserve = estimate_min_trailing_tokens(&folded_recipes, trailing);
        let projected_total = wrapper_prefix_tokens
            .saturating_add(admitted_content_tokens)
            .saturating_add(item_cost)
            .saturating_add(min_trailing_reserve);
        let fits = token_budget.is_none_or(|budget| projected_total <= budget);

        if fits {
            admitted_content_tokens = admitted_content_tokens.saturating_add(item_cost);
            match &items[idx].payload {
                LayerPayload::Body(span) => participating_bodies.push(span.clone()),
                LayerPayload::Stub(stub) => boundary_types.push(stub.clone()),
            }
        } else if let Some(ref recipe) = items[idx].recipe_line {
            // Always emit `[READ_RECIPE]` for every folded item (Zero-Drop `folded_recipes`).
            folded_recipes.push(recipe.clone());
        }
    }

    let final_footer_tokens = estimate_rendered_footer_tokens(&folded_recipes, core::iter::empty());
    let raw_total = wrapper_prefix_tokens
        .saturating_add(admitted_content_tokens)
        .saturating_add(final_footer_tokens);
    let total_tokens = match token_budget {
        Some(budget) if admitted_content_tokens == 0 => raw_total.min(budget),
        _ => raw_total,
    };

    PackedSlice {
        participating_bodies,
        boundary_types,
        folded_recipes,
        total_tokens,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::sync::Arc;

    use super::{execute_code_slice, is_degradable_lsp_runtime_error};
    use crate::context::WorkspaceContext;
    use crate::error::{AxError, AxErrorCode};
    use crate::semantic::{ResolvedSemanticSymbol, SemanticBackend};
    use crate::tools::contracts::{
        BackendKind, CausalEdge, CodeSliceInput, SliceDirection, TypeStubRecord,
    };
    use crate::types::{EdgeKind, LanguageId, LineRange, ProvenanceTier, RelPath, SymbolKind};

    fn create_rust_fixture() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(
            tmp.path().join("src/types.rs"),
            "pub struct Order {\n    pub amount: u64,\n}\n\npub enum OrderError {\n    Empty,\n}\n",
        )?;
        std::fs::write(
            tmp.path().join("src/engine.rs"),
            "use crate::types::{Order, OrderError};\n\npub fn validate(order: &Order) -> Result<u64, OrderError> {\n    if order.amount == 0 {\n        return Err(OrderError::Empty);\n    }\n    let baseline = order.amount.saturating_mul(2);\n    let adjusted = baseline.saturating_add(order.amount);\n    let normalized = adjusted / 3;\n    Ok(normalized)\n}\n\npub fn settle(order: &Order) -> Result<u64, OrderError> {\n    let checked = validate(order)?;\n    Ok(checked.saturating_add(1))\n}\n",
        )?;
        Ok(tmp)
    }

    #[derive(Debug)]
    struct MockHostBackend;

    impl SemanticBackend for MockHostBackend {
        fn backend_name(&self) -> &'static str {
            "aemacs-host-lsp"
        }

        fn provenance_tier(&self) -> ProvenanceTier {
            ProvenanceTier::LspVerified
        }

        fn supports_language(&self, lang: LanguageId) -> bool {
            lang == LanguageId::Rust
        }

        fn resolve_symbol(
            &self,
            _ctx: &WorkspaceContext,
            symbol: &str,
            _file_hint: Option<&RelPath>,
        ) -> Result<Option<ResolvedSemanticSymbol>, AxError> {
            match symbol {
                "settle" => Ok(Some(ResolvedSemanticSymbol {
                    path: RelPath::parse("src/engine.rs")?,
                    language: LanguageId::Rust,
                    name: "settle".to_owned(),
                    qualified_name: "settle".to_owned(),
                    kind: SymbolKind::Function,
                    range: LineRange::new(13, 16)?,
                    signature: "pub fn settle(order: &Order) -> Result<u64, OrderError>".to_owned(),
                })),
                "validate" => Ok(Some(ResolvedSemanticSymbol {
                    path: RelPath::parse("src/engine.rs")?,
                    language: LanguageId::Rust,
                    name: "validate".to_owned(),
                    qualified_name: "validate".to_owned(),
                    kind: SymbolKind::Function,
                    range: LineRange::new(3, 11)?,
                    signature: "pub fn validate(order: &Order) -> Result<u64, OrderError>"
                        .to_owned(),
                })),
                _ => Ok(None),
            }
        }

        fn call_edges(
            &self,
            _ctx: &WorkspaceContext,
            focal: &ResolvedSemanticSymbol,
            direction: SliceDirection,
        ) -> Result<Vec<CausalEdge>, AxError> {
            if focal.name == "settle"
                && matches!(direction, SliceDirection::Outgoing | SliceDirection::Both)
            {
                return Ok(vec![CausalEdge {
                    from_symbol: "settle".to_owned(),
                    to_symbol: "validate".to_owned(),
                    kind: EdgeKind::Calls,
                    provenance: ProvenanceTier::LspVerified,
                    confidence: 1.0,
                }]);
            }
            Ok(Vec::new())
        }

        fn boundary_types(
            &self,
            _ctx: &WorkspaceContext,
            focal: &ResolvedSemanticSymbol,
        ) -> Result<Vec<TypeStubRecord>, AxError> {
            if focal.name == "settle" {
                return Ok(vec![TypeStubRecord {
                    name: "Order".to_owned(),
                    path: "src/types.rs".to_owned(),
                    range: LineRange::new(1, 3)?,
                    signature: "pub struct Order".to_owned(),
                }]);
            }
            Ok(Vec::new())
        }
    }

    #[test]
    fn max_depth_outside_1_to_6_fails_closed_with_exit_2() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = create_rust_fixture()?;
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(BTreeMap::new())
            .build()?;

        for bad_depth in [0_u8, 7_u8, 255_u8] {
            let Err(err) = execute_code_slice(
                &ctx,
                &CodeSliceInput {
                    symbol: "settle".to_owned(),
                    file_hint: Some("src/engine.rs".to_owned()),
                    direction: SliceDirection::Outgoing,
                    max_depth: bad_depth,
                    token_budget: None,
                    backend_preference: None,
                    allow_ast_fallback: Some(true),
                },
            ) else {
                return Err(format!("expected max_depth={bad_depth} to fail").into());
            };
            assert_eq!(err.code(), AxErrorCode::AxErrSchemaValidation);
            assert_eq!(err.exit_code(), 2);
        }
        Ok(())
    }

    #[test]
    fn policy_p4_fails_closed_with_exit_7_or_degrades_to_ast_extracted()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_rust_fixture()?;
        // Empty PATH -> no LSP binary, no .scip index, no host backend.
        let mut env = BTreeMap::new();
        env.insert(OsString::from("PATH"), OsString::new());
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(env)
            .build()?;

        let Err(err) = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "settle".to_owned(),
                file_hint: Some("src/engine.rs".to_owned()),
                direction: SliceDirection::Outgoing,
                max_depth: 2,
                token_budget: None,
                backend_preference: Some(BackendKind::Auto),
                allow_ast_fallback: Some(false),
            },
        ) else {
            return Err("expected missing semantic backend to fail with exit 7".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrSemanticUnavailable);
        assert_eq!(err.exit_code(), 7);

        let fallback = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "settle".to_owned(),
                file_hint: Some("src/engine.rs".to_owned()),
                direction: SliceDirection::Outgoing,
                max_depth: 2,
                token_budget: None,
                backend_preference: Some(BackendKind::Auto),
                allow_ast_fallback: Some(true),
            },
        )?;
        assert_eq!(fallback.resolved_backend, "ast_fallback");
        assert_eq!(fallback.provenance_tier, ProvenanceTier::AstExtracted);
        assert!(fallback.degraded_provenance);
        assert_eq!(fallback.focal_symbol.name, "settle");
        assert!(fallback.participating_bodies.len() >= 2);
        assert!(fallback.boundary_types.iter().any(|t| t.name == "Order"));
        Ok(())
    }

    #[test]
    fn host_semantic_backend_and_token_budget_folding_work()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_rust_fixture()?;
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(BTreeMap::new())
            .with_semantic_backend(Arc::new(MockHostBackend))
            .build()?;

        let full = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "settle".to_owned(),
                file_hint: Some("src/engine.rs".to_owned()),
                direction: SliceDirection::Outgoing,
                max_depth: 2,
                token_budget: None,
                backend_preference: Some(BackendKind::Auto),
                allow_ast_fallback: Some(false),
            },
        )?;
        assert_eq!(full.resolved_backend, "aemacs-host-lsp");
        assert_eq!(full.provenance_tier, ProvenanceTier::LspVerified);
        assert!(!full.degraded_provenance);
        assert_eq!(full.participating_bodies.len(), 2);
        assert_eq!(full.boundary_types.len(), 1);
        assert_eq!(full.folded_recipes, Vec::<String>::new());

        // Set a tight budget strictly below `full.total_tokens` so `d=1` `validate` folds into
        // `[READ_RECIPE]` while `d=0` `settle` body + `Order` boundary type stub remain admitted.
        let tight_budget = full.total_tokens.saturating_sub(15);
        let folded = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "settle".to_owned(),
                file_hint: Some("src/engine.rs".to_owned()),
                direction: SliceDirection::Outgoing,
                max_depth: 2,
                token_budget: Some(tight_budget),
                backend_preference: Some(BackendKind::Auto),
                allow_ast_fallback: Some(false),
            },
        )?;
        assert!(folded.total_tokens <= tight_budget);
        assert_eq!(folded.participating_bodies.len(), 1);
        assert_ne!(folded.folded_recipes, Vec::<String>::new());
        assert!(folded.folded_recipes[0].starts_with("[READ_RECIPE] "));
        Ok(())
    }

    #[test]
    fn degradable_lsp_error_predicate_preserves_security_and_validation_exit_codes() {
        assert!(is_degradable_lsp_runtime_error(
            &AxError::InternalIoOrIndexError {
                message: "handshake EOF".to_owned(),
            }
        ));
        assert!(is_degradable_lsp_runtime_error(
            &AxError::SemanticBackendUnavailable {
                language: "rust".to_owned(),
                guidance: "missing server".to_owned(),
            }
        ));
        assert!(is_degradable_lsp_runtime_error(&AxError::TargetNotFound {
            target: "settle".to_owned(),
        }));

        assert!(!is_degradable_lsp_runtime_error(
            &AxError::SchemaOrUsageValidation {
                message: "bad max_depth".to_owned(),
            }
        ));
        assert!(!is_degradable_lsp_runtime_error(
            &AxError::ConfinementViolation {
                path: "../escape".to_owned(),
                reason: "outside repo".to_owned(),
            }
        ));
        assert!(!is_degradable_lsp_runtime_error(
            &AxError::ProtectedWorkspaceMetadata {
                path: ".git/config".to_owned(),
            }
        ));
        assert!(!is_degradable_lsp_runtime_error(
            &AxError::PreconditionOrGuardFailed {
                message: "hash mismatch".to_owned(),
            }
        ));
        assert!(!is_degradable_lsp_runtime_error(
            &AxError::BatchTransactionRolledBack {
                transaction_id: "tx-1".to_owned(),
                failed_step_id: "step-1".to_owned(),
                cause: "guard".to_owned(),
            }
        ));
        assert!(!is_degradable_lsp_runtime_error(
            &AxError::ResourceLimitOrMaliciousArchive {
                reason: "LSP frame exceeds 32 MiB cap".to_owned(),
            }
        ));
    }

    #[test]
    fn explicit_headless_lsp_missing_binary_fails_closed_even_with_allow_ast_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_rust_fixture()?;
        let mut env = BTreeMap::new();
        env.insert(OsString::from("PATH"), OsString::new());
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(env)
            .build()?;

        let Err(err) = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "settle".to_owned(),
                file_hint: Some("src/engine.rs".to_owned()),
                direction: SliceDirection::Outgoing,
                max_depth: 2,
                token_budget: None,
                backend_preference: Some(BackendKind::HeadlessLsp),
                allow_ast_fallback: Some(true),
            },
        ) else {
            return Err("expected explicit HeadlessLsp without binary to fail closed".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrSemanticUnavailable);
        assert_eq!(err.exit_code(), 7);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn auto_lsp_handshake_failure_degrades_to_ast_while_headless_lsp_and_exit_8_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = create_rust_fixture()?;
        let safe_bin = tempfile::tempdir()?;
        std::fs::set_permissions(safe_bin.path(), std::fs::Permissions::from_mode(0o755))?;

        // 1. Failing LSP server (immediate exit 1 during initialize handshake).
        let failing_ra = safe_bin.path().join("rust-analyzer");
        std::fs::write(&failing_ra, "#!/bin/sh\nexit 1\n")?;
        std::fs::set_permissions(&failing_ra, std::fs::Permissions::from_mode(0o755))?;

        let mut env = BTreeMap::new();
        env.insert(
            OsString::from("PATH"),
            std::env::join_paths([safe_bin.path()])?,
        );
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(env)
            .build()?;

        // Auto + allow_ast_fallback=false fails closed.
        assert!(
            execute_code_slice(
                &ctx,
                &CodeSliceInput {
                    symbol: "settle".to_owned(),
                    file_hint: Some("src/engine.rs".to_owned()),
                    direction: SliceDirection::Outgoing,
                    max_depth: 2,
                    token_budget: None,
                    backend_preference: Some(BackendKind::Auto),
                    allow_ast_fallback: Some(false),
                },
            )
            .is_err()
        );

        // HeadlessLsp + allow_ast_fallback=true fails closed (never degrades explicit LSP).
        assert!(
            execute_code_slice(
                &ctx,
                &CodeSliceInput {
                    symbol: "settle".to_owned(),
                    file_hint: Some("src/engine.rs".to_owned()),
                    direction: SliceDirection::Outgoing,
                    max_depth: 2,
                    token_budget: None,
                    backend_preference: Some(BackendKind::HeadlessLsp),
                    allow_ast_fallback: Some(true),
                },
            )
            .is_err()
        );

        // Auto + allow_ast_fallback=true degrades cleanly to ast_fallback.
        let degraded = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "settle".to_owned(),
                file_hint: Some("src/engine.rs".to_owned()),
                direction: SliceDirection::Outgoing,
                max_depth: 2,
                token_budget: None,
                backend_preference: Some(BackendKind::Auto),
                allow_ast_fallback: Some(true),
            },
        )?;
        assert_eq!(degraded.resolved_backend, "ast_fallback");
        assert_eq!(degraded.provenance_tier, ProvenanceTier::AstExtracted);
        assert!(degraded.degraded_provenance);
        assert_eq!(degraded.focal_symbol.name, "settle");
        assert!(degraded.participating_bodies.len() >= 2);

        // 2. Malicious > 32 MiB JSON-RPC frame MUST propagate exit 8 even under Auto + allow_ast_fallback=true,
        // both when the server stays open reading stdin AND when it exits immediately causing an EPIPE race.
        for bomb_script in [
            "#!/bin/sh\nprintf 'Content-Length: 40000000\\r\\n\\r\\n'\nIFS= read -r _hdr || true\n",
            "#!/bin/sh\nprintf 'Content-Length: 40000000\\r\\n\\r\\n'\n",
        ] {
            std::fs::write(&failing_ra, bomb_script)?;
            std::fs::set_permissions(&failing_ra, std::fs::Permissions::from_mode(0o755))?;

            let Err(cap_err) = execute_code_slice(
                &ctx,
                &CodeSliceInput {
                    symbol: "settle".to_owned(),
                    file_hint: Some("src/engine.rs".to_owned()),
                    direction: SliceDirection::Outgoing,
                    max_depth: 2,
                    token_budget: None,
                    backend_preference: Some(BackendKind::Auto),
                    allow_ast_fallback: Some(true),
                },
            ) else {
                return Err("expected oversized LSP frame to fail with exit 8".into());
            };
            assert_eq!(cap_err.code(), AxErrorCode::AxErrResourceOrSecurityCap);
            assert_eq!(cap_err.exit_code(), 8);
        }
        Ok(())
    }

    #[test]
    fn distance_layered_packing_preserves_focal_boundary_types_over_d1_neighbor_bodies()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::tools::contracts::CodeSpanRecord;

        let focal_span = CodeSpanRecord {
            path: "src/engine.rs".to_owned(),
            start_line: 1,
            end_line: 6,
            file_blake3_8: "11111111".to_owned(),
            file_sha256_8: "22222222".to_owned(),
            span_blake3_8: "aaaaaaaa".to_owned(),
            stale_hash: false,
            tokens: 24,
            numbered_text: "1 | pub fn settle(order: Order) -> Result<(), OrderError> {}\n"
                .to_owned(),
        };
        let d1_heavy_span = CodeSpanRecord {
            path: "src/validate.rs".to_owned(),
            start_line: 10,
            end_line: 90,
            file_blake3_8: "33333333".to_owned(),
            file_sha256_8: "44444444".to_owned(),
            span_blake3_8: "bbbbbbbb".to_owned(),
            stale_hash: false,
            tokens: 200,
            numbered_text: "10 | pub fn heavy_neighbor() {}\n".to_owned(),
        };
        let focal_stub = TypeStubRecord {
            name: "Order".to_owned(),
            path: "src/types.rs".to_owned(),
            range: LineRange::new(1, 3)?,
            signature: "pub struct Order { pub amount: u64 }".to_owned(),
        };

        let wrapper = super::SliceWrapperContext {
            focal_qualified_name: "engine::settle",
            resolved_backend: "aemacs-host-lsp",
            provenance_tier: ProvenanceTier::LspVerified,
            degraded_provenance: false,
            call_edges: &[],
        };
        let budget = super::estimate_wrapper_prefix_tokens(&wrapper)
            .saturating_add(super::estimate_body_tokens(&focal_span))
            .saturating_add(super::estimate_stub_tokens(&focal_stub))
            .saturating_add(40);

        let packed = super::pack_slice_budget(
            vec![
                super::RankedBodyCandidate {
                    distance: 0,
                    is_focal: true,
                    qualified_name: "engine::settle".to_owned(),
                    span: focal_span,
                },
                super::RankedBodyCandidate {
                    distance: 1,
                    is_focal: false,
                    qualified_name: "validate::heavy_neighbor".to_owned(),
                    span: d1_heavy_span,
                },
            ],
            vec![super::RankedTypeStub {
                distance: 0,
                stub: focal_stub,
                blake3_8: Some("55555555".to_owned()),
            }],
            &wrapper,
            Some(budget),
        );

        assert!(packed.total_tokens <= budget);
        assert_eq!(packed.participating_bodies.len(), 1);
        assert_eq!(packed.participating_bodies[0].path, "src/engine.rs");
        assert_eq!(
            packed.boundary_types.len(),
            1,
            "focal d=0 boundary_types must be packed before d=1 neighbor bodies"
        );
        assert_eq!(packed.boundary_types[0].name, "Order");
        assert_eq!(packed.folded_recipes.len(), 1);
        assert!(packed.folded_recipes[0].contains("validate::heavy_neighbor"));
        Ok(())
    }

    #[test]
    fn zero_hint_polyglot_axs_lookup_selects_minority_python_language()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::create_dir_all(tmp.path().join("scripts"))?;

        // 20 Rust files (majority language) + 1 Python file defining `scan_text`.
        for idx in 0..20_u32 {
            std::fs::write(
                tmp.path().join(format!("src/mod_{idx:02}.rs")),
                format!("pub fn rust_fn_{idx:02}() -> u32 {{ {idx} }}\n"),
            )?;
        }
        std::fs::write(
            tmp.path().join("scripts/hygiene.py"),
            "def helper_norm(raw: str) -> str:\n    return raw.strip()\n\ndef scan_text(payload: str) -> str:\n    return helper_norm(payload)\n",
        )?;

        let mut empty_path_env = BTreeMap::new();
        empty_path_env.insert(OsString::from("PATH"), OsString::new());
        let ctx = WorkspaceContext::builder(tmp.path())
            .with_env_overrides(empty_path_env)
            .build()?;

        // 1. With `allow_ast_fallback: false` and empty PATH, `SemanticBackendUnavailable` MUST
        //    report `"python"` (`pyright-langserver`), NOT `"rust"` (`rust-analyzer`)!
        let Err(AxError::SemanticBackendUnavailable { language, guidance }) = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "scan_text".to_owned(),
                file_hint: None,
                direction: SliceDirection::Outgoing,
                max_depth: 1,
                token_budget: None,
                backend_preference: Some(BackendKind::Auto),
                allow_ast_fallback: Some(false),
            },
        ) else {
            return Err("expected SemanticBackendUnavailable for zero-hint Python slice".into());
        };
        assert_eq!(language, "python");
        assert!(guidance.contains("pyright-langserver"));

        // 2. With `allow_ast_fallback: true` and `file_hint: None`, slices `scripts/hygiene.py::scan_text`.
        let fallback = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "scan_text".to_owned(),
                file_hint: None,
                direction: SliceDirection::Outgoing,
                max_depth: 1,
                token_budget: None,
                backend_preference: Some(BackendKind::Auto),
                allow_ast_fallback: Some(true),
            },
        )?;
        assert_eq!(fallback.focal_symbol.path, "scripts/hygiene.py");
        assert_eq!(fallback.focal_symbol.name, "scan_text");
        Ok(())
    }

    fn build_locality_and_2300_budget_candidates() -> Vec<super::RankedBodyCandidate> {
        use core::fmt::Write as _;

        use crate::token::estimate_tokens;
        use crate::tools::contracts::CodeSpanRecord;

        let mut focal_numbered = String::new();
        for line_no in 1..=25_u32 {
            let _ = writeln!(
                focal_numbered,
                "{line_no:>6} |     let step_{line_no} = compute_focal_value({line_no});"
            );
        }
        let mut bodies = vec![super::RankedBodyCandidate {
            distance: 0,
            is_focal: true,
            qualified_name: "z_focal::entry".to_owned(),
            span: CodeSpanRecord {
                path: "src/z_focal.rs".to_owned(),
                start_line: 1,
                end_line: 25,
                file_blake3_8: "aaaa1111".to_owned(),
                file_sha256_8: "bbbb2222".to_owned(),
                span_blake3_8: "cccc3333".to_owned(),
                stale_hash: false,
                tokens: estimate_tokens(&focal_numbered),
                numbered_text: focal_numbered,
            },
        }];

        let mut same_file_text = String::new();
        for line_no in 30..=45_u32 {
            let _ = writeln!(
                same_file_text,
                "{line_no:>6} |     let local_{line_no} = validate_same_file({line_no});"
            );
        }
        bodies.push(super::RankedBodyCandidate {
            distance: 1,
            is_focal: false,
            qualified_name: "z_focal::same_file_helper".to_owned(),
            span: CodeSpanRecord {
                path: "src/z_focal.rs".to_owned(),
                start_line: 30,
                end_line: 45,
                file_blake3_8: "aaaa1111".to_owned(),
                file_sha256_8: "bbbb2222".to_owned(),
                span_blake3_8: "dddd4444".to_owned(),
                stale_hash: false,
                tokens: estimate_tokens(&same_file_text),
                numbered_text: same_file_text,
            },
        });

        for idx in 0..24_u32 {
            let mut heavy_text = String::new();
            for line_no in 1..=32_u32 {
                let _ = writeln!(
                    heavy_text,
                    "{line_no:>6} |     let item_{idx}_{line_no} = process_cross_file_work({idx}, {line_no});"
                );
            }
            bodies.push(super::RankedBodyCandidate {
                distance: 1,
                is_focal: false,
                qualified_name: format!("a_other_{idx:02}::worker_{idx:02}"),
                span: CodeSpanRecord {
                    path: format!("src/a_other_{idx:02}.rs"),
                    start_line: 1,
                    end_line: 32,
                    file_blake3_8: "eeee5555".to_owned(),
                    file_sha256_8: "ffff6666".to_owned(),
                    span_blake3_8: "12345678".to_owned(),
                    stale_hash: false,
                    tokens: estimate_tokens(&heavy_text),
                    numbered_text: heavy_text,
                },
            });
        }
        bodies
    }

    #[test]
    fn same_file_locality_zero_drop_recipes_and_wrapper_honest_2300_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::token::estimate_tokens;
        use crate::tools::contracts::{CodeSliceOutput, SymbolSummary};

        let bodies = build_locality_and_2300_budget_candidates();

        let edges: Vec<CausalEdge> = (0..20_u32)
            .map(|idx| CausalEdge {
                from_symbol: "z_focal::entry".to_owned(),
                to_symbol: format!("a_other_{idx:02}::worker_{idx:02}"),
                kind: EdgeKind::Calls,
                provenance: ProvenanceTier::LspVerified,
                confidence: 1.0,
            })
            .collect();

        let wrapper = super::SliceWrapperContext {
            focal_qualified_name: "z_focal::entry",
            resolved_backend: "headless_lsp",
            provenance_tier: ProvenanceTier::LspVerified,
            degraded_provenance: false,
            call_edges: &edges,
        };

        let budget = 2_300_u32;
        let total_candidates = bodies.len();
        let packed = super::pack_slice_budget(bodies, Vec::new(), &wrapper, Some(budget));

        assert!(
            packed.participating_bodies.len() >= 2,
            "expected focal + same-file d=1 helper to fit"
        );
        assert_eq!(packed.participating_bodies[0].path, "src/z_focal.rs");
        assert_eq!(
            packed.participating_bodies[1].path, "src/z_focal.rs",
            "same-file d=1 helper must sort ahead of alphabetically earlier src/a_other_00.rs"
        );
        // Zero-drop invariant: every single non-admitted body has a folded `[READ_RECIPE]`.
        assert_eq!(
            packed
                .participating_bodies
                .len()
                .saturating_add(packed.folded_recipes.len()),
            total_candidates
        );
        assert!(packed.folded_recipes.len() >= 20);

        let output = CodeSliceOutput {
            focal_symbol: SymbolSummary {
                name: "entry".to_owned(),
                qualified_name: "z_focal::entry".to_owned(),
                kind: SymbolKind::Function,
                path: "src/z_focal.rs".to_owned(),
                range: LineRange::new(1, 25)?,
                blake3_8: "aaaa1111".to_owned(),
            },
            resolved_backend: "headless_lsp".to_owned(),
            provenance_tier: ProvenanceTier::LspVerified,
            degraded_provenance: false,
            call_edges: edges,
            participating_bodies: packed.participating_bodies,
            boundary_types: packed.boundary_types,
            folded_recipes: packed.folded_recipes,
            total_tokens: packed.total_tokens,
        };

        let rendered = output.render_mcp_text();
        assert!(
            estimate_tokens(&rendered) <= budget,
            "rendered tokens {} exceeded budget {budget}",
            estimate_tokens(&rendered)
        );
        assert!(
            rendered.len() < 10_240,
            "expected rendered MCP slice at budget=2300 to stay < 10_240 bytes, got {} bytes",
            rendered.len()
        );
        Ok(())
    }
}
