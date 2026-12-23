//! Wave-2 (`#1` `repo_map`, `#4` `symbol_graph_query`) executable [`AxTool`] implementations.

use std::collections::{BTreeMap, BTreeSet};

use crate::context::WorkspaceContext;
use crate::error::AxError;
use crate::fs::ReadOutcome;
use crate::graph::{CPM_DEFAULT_GAMMA, execute_graph_query, validate_cpm_gamma};
use crate::pack::{
    BODY_UPGRADE_MAX_SEED_DISTANCE, DEFAULT_ZONE_A_RATIO, PackNode, PackNodeSpec, TwoZoneRequest,
    compute_bfs_distances, format_two_zone_map, validate_zone_a_ratio,
};
use crate::store::AxsSnapshot;
use crate::tools::contracts::{
    McpToolAnnotations, RepoMapInput, RepoMapOutput, SeedWeight, SymbolGraphQueryInput,
    SymbolGraphQueryOutput,
};
use crate::tools::registry::AxTool;
use crate::types::{CommunityId, DeliveryWave, NodeId, RelPath, SymbolKind};

// ---------------------------------------------------------------------------
// 1. repo_map (#1, Wave 2, CLI `map`)
// ---------------------------------------------------------------------------

/// Executable Wave-2 tool for `repo_map` (`ax map`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RepoMapTool;

impl AxTool for RepoMapTool {
    type Input = RepoMapInput;
    type Output = RepoMapOutput;

    const NAME: &'static str = "repo_map";
    const CLI_SUBCOMMAND: &'static str = "map";
    const FAMILY_ID: &'static str = "#1";
    const WAVE: DeliveryWave = DeliveryWave::Wave2;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str =
        "Builds a budget-bounded two-zone repository map ranked by Personalized PageRank.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_repo_map(ctx, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

/// Executes `repo_map` (`#1`) against `ctx`, loading or rebuilding the `.axs` snapshot and
/// rendering a KV-prefix-stable Two-Zone map (`ZONE_A` + `ZONE_B`).
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if `gamma`, `zone_a_ratio`, or any
///   seed weight is invalid.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if `frozen_snapshot == Some(true)` and no
///   snapshot exists yet.
/// - Propagates confinement (`exit 3`) or I/O (`exit 1`) errors.
pub fn execute_repo_map(
    ctx: &WorkspaceContext,
    input: &RepoMapInput,
) -> Result<RepoMapOutput, AxError> {
    let gamma = validate_cpm_gamma(input.gamma.unwrap_or(CPM_DEFAULT_GAMMA))?;
    let zone_a_ratio = validate_zone_a_ratio(input.zone_a_ratio.unwrap_or(DEFAULT_ZONE_A_RATIO))?;
    let frozen_snapshot = input.frozen_snapshot.unwrap_or(false);

    if let Some(ref seeds) = input.seed_symbols {
        for seed in seeds {
            if !seed.weight.is_finite() || seed.weight < 0.0_f64 {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!(
                        "invalid seed weight {} for '{}': expected finite non-negative number",
                        seed.weight, seed.target
                    ),
                });
            }
        }
    }

    let snapshot = ctx
        .index_store()
        .axs_store()
        .load_or_build(ctx, gamma, frozen_snapshot)?;

    let (seed_weights, seed_nodes) =
        resolve_seed_weights(&snapshot, input.seed_symbols.as_deref().unwrap_or(&[]));

    let seeded_scores = if seed_weights.is_empty() {
        snapshot.global_ppr.clone()
    } else {
        let csr = snapshot.build_chiral_csr()?;
        csr.solve_ppr(&seed_weights).scores
    };

    let edges = collect_edge_pairs(&snapshot);
    let seed_distances = if seed_nodes.is_empty() {
        Vec::new()
    } else {
        compute_bfs_distances(snapshot.symbol_table.len(), &edges, &seed_nodes)
    };

    let body_cache = load_upgrade_candidate_sources(ctx, &snapshot, &seed_distances);
    let pack_nodes = build_pack_nodes(&snapshot, &seed_distances, &body_cache)?;

    let two_zone = format_two_zone_map(&TwoZoneRequest {
        nodes: &pack_nodes,
        edges: &edges,
        unseeded_scores: &snapshot.global_ppr,
        seeded_scores: &seeded_scores,
        seed_nodes: &seed_nodes,
        token_budget: input.token_budget,
        zone_a_ratio: Some(zone_a_ratio),
    })?;

    Ok(RepoMapOutput {
        snapshot_id: snapshot.snapshot_id,
        zone_a_text: two_zone.zone_a_text,
        zone_b_text: two_zone.zone_b_text,
        read_recipes: two_zone.read_recipes,
        zone_a_tokens: two_zone.zone_a_tokens,
        zone_b_tokens: two_zone.zone_b_tokens,
        total_tokens: two_zone.total_tokens,
        zone_a_blake3_8: two_zone.zone_a_blake3_8,
    })
}

// ---------------------------------------------------------------------------
// 2. symbol_graph_query (#4, Wave 2, CLI `graph`)
// ---------------------------------------------------------------------------

/// Executable Wave-2 tool for `symbol_graph_query` (`ax graph`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SymbolGraphQueryTool;

impl AxTool for SymbolGraphQueryTool {
    type Input = SymbolGraphQueryInput;
    type Output = SymbolGraphQueryOutput;

    const NAME: &'static str = "symbol_graph_query";
    const CLI_SUBCOMMAND: &'static str = "graph";
    const FAMILY_ID: &'static str = "#4";
    const WAVE: DeliveryWave = DeliveryWave::Wave2;
    const ANNOTATIONS: McpToolAnnotations = McpToolAnnotations::READ_ONLY;
    const SUMMARY: &'static str =
        "Queries shortest paths, neighborhoods, god nodes, and communities in the symbol graph.";

    fn execute(ctx: &WorkspaceContext, input: Self::Input) -> Result<Self::Output, AxError> {
        execute_symbol_graph_query(ctx, &input)
    }

    fn render_mcp_text(output: &Self::Output) -> String {
        output.render_mcp_text()
    }
}

/// Executes `symbol_graph_query` (`#4`) against `ctx`, loading or rebuilding the `.axs`
/// snapshot before running the tagged 4-mode graph query.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if query parameters are out of
///   bounds (e.g., `Neighbors.depth > 6`).
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if `frozen_snapshot == Some(true)` and no
///   snapshot exists yet, or if a referenced symbol/community is missing.
/// - Propagates confinement (`exit 3`) or I/O (`exit 1`) errors.
pub fn execute_symbol_graph_query(
    ctx: &WorkspaceContext,
    input: &SymbolGraphQueryInput,
) -> Result<SymbolGraphQueryOutput, AxError> {
    let frozen_snapshot = input.frozen_snapshot.unwrap_or(false);
    let snapshot =
        ctx.index_store()
            .axs_store()
            .load_or_build(ctx, CPM_DEFAULT_GAMMA, frozen_snapshot)?;
    execute_graph_query(&snapshot, &input.query)
}

fn resolve_seed_weights(
    snapshot: &AxsSnapshot,
    seeds: &[SeedWeight],
) -> (Vec<(NodeId, f64)>, Vec<NodeId>) {
    let mut weight_by_node: BTreeMap<NodeId, f64> = BTreeMap::new();

    for seed in seeds {
        if seed.weight <= 0.0_f64 {
            continue;
        }
        let target = seed.target.trim();
        if target.is_empty() {
            continue;
        }

        let matched = match_seed_nodes(snapshot, target);
        if matched.is_empty() {
            continue;
        }
        let share_denom = u32::try_from(matched.len()).unwrap_or(u32::MAX).max(1);
        let share = seed.weight / f64::from(share_denom);
        for id in matched {
            let entry = weight_by_node.entry(id).or_insert(0.0_f64);
            *entry += share;
        }
    }

    let seed_weights: Vec<(NodeId, f64)> = weight_by_node.iter().map(|(&id, &w)| (id, w)).collect();
    let seed_nodes: Vec<NodeId> = weight_by_node.keys().copied().collect();
    (seed_weights, seed_nodes)
}

fn match_seed_nodes(snapshot: &AxsSnapshot, target: &str) -> Vec<NodeId> {
    if let Some(id_str) = target.strip_prefix("node#")
        && let Ok(id_u32) = id_str.parse::<u32>()
        && id_u32 < snapshot.node_count
    {
        return vec![NodeId(id_u32)];
    }

    if let Some((path_part, sym_part)) = target.split_once(':')
        && !sym_part.starts_with(':')
    {
        let scoped: Vec<NodeId> = snapshot
            .symbol_table
            .iter()
            .filter(|rec| {
                rec.rel_path.as_str() == path_part
                    && (rec.qualified_name == sym_part || rec.name == sym_part)
            })
            .map(|rec| rec.node_id)
            .collect();
        if !scoped.is_empty() {
            return scoped;
        }
    }

    let exact_qual: Vec<NodeId> = snapshot
        .symbol_table
        .iter()
        .filter(|rec| rec.qualified_name == target)
        .map(|rec| rec.node_id)
        .collect();
    if !exact_qual.is_empty() {
        return exact_qual;
    }

    let by_path: Vec<NodeId> = snapshot
        .symbol_table
        .iter()
        .filter(|rec| rec.rel_path.as_str() == target)
        .map(|rec| rec.node_id)
        .collect();
    if !by_path.is_empty() {
        return by_path;
    }

    snapshot
        .symbol_table
        .iter()
        .filter(|rec| rec.name == target)
        .map(|rec| rec.node_id)
        .collect()
}

fn collect_edge_pairs(snapshot: &AxsSnapshot) -> Vec<(NodeId, NodeId)> {
    let mut pairs = Vec::with_capacity(snapshot.col_idx.len());
    for u in 0..snapshot.symbol_table.len() {
        let Ok(u_u32) = u32::try_from(u) else {
            continue;
        };
        let Some(range) = snapshot.outgoing_range(NodeId(u_u32)) else {
            continue;
        };
        for e in range {
            if let Some(&to) = snapshot.col_idx.get(e) {
                pairs.push((NodeId(u_u32), NodeId(to)));
            }
        }
    }
    pairs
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

fn load_upgrade_candidate_sources(
    ctx: &WorkspaceContext,
    snapshot: &AxsSnapshot,
    seed_distances: &[Option<u32>],
) -> BTreeMap<RelPath, String> {
    if seed_distances.is_empty() {
        return BTreeMap::new();
    }

    let mut needed_paths: BTreeSet<RelPath> = BTreeSet::new();
    for (idx, rec) in snapshot.symbol_table.iter().enumerate() {
        if is_callable_kind(rec.kind)
            && seed_distances
                .get(idx)
                .copied()
                .flatten()
                .is_some_and(|d| d <= BODY_UPGRADE_MAX_SEED_DISTANCE)
        {
            needed_paths.insert(rec.rel_path.clone());
        }
    }

    let mut cache = BTreeMap::new();
    for rel_path in needed_paths {
        if let Ok(ReadOutcome::Utf8Text { content, .. }) = ctx.workspace().read_utf8(&rel_path) {
            cache.insert(rel_path, content);
        }
    }
    cache
}

fn build_pack_nodes(
    snapshot: &AxsSnapshot,
    seed_distances: &[Option<u32>],
    body_cache: &BTreeMap<RelPath, String>,
) -> Result<Vec<PackNode>, AxError> {
    let mut nodes = Vec::with_capacity(snapshot.symbol_table.len());

    for (idx, rec) in snapshot.symbol_table.iter().enumerate() {
        let community = snapshot
            .community_id
            .get(idx)
            .copied()
            .unwrap_or(CommunityId(0));

        let full_body_text = if is_callable_kind(rec.kind)
            && seed_distances
                .get(idx)
                .copied()
                .flatten()
                .is_some_and(|d| d <= BODY_UPGRADE_MAX_SEED_DISTANCE)
        {
            extract_symbol_body(body_cache.get(&rec.rel_path), rec.start_byte, rec.end_byte)
        } else {
            None
        };

        let node = PackNode::new(PackNodeSpec {
            node_id: rec.node_id,
            community,
            rel_path: rec.rel_path.clone(),
            line_range: rec.line_range,
            start_byte: rec.start_byte,
            blake3_8: rec.blake3_8.clone(),
            qualified_name: rec.qualified_name.clone(),
            kind: rec.kind,
            skeleton_text: rec.skeleton_stub.clone(),
            full_body_text,
            signature_type_closure: rec.signature_type_closure.clone(),
        })?;
        nodes.push(node);
    }

    Ok(nodes)
}

fn extract_symbol_body(source: Option<&String>, start_byte: u32, end_byte: u32) -> Option<String> {
    let text = source?;
    let start = usize::try_from(start_byte).ok()?;
    let end = usize::try_from(end_byte).ok()?;
    if start < end
        && end <= text.len()
        && text.is_char_boundary(start)
        && text.is_char_boundary(end)
    {
        text.get(start..end).map(str::to_owned)
    } else {
        None
    }
}
