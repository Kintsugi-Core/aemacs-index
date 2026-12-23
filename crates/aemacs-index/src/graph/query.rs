//! Deterministic 4-mode `symbol_graph_query` (`#4`) engine over `.axs` flat `CSR`
//! snapshots (`ShortestPath`, `Neighbors`, `GodNodes`, `Community`).

use std::collections::{BTreeMap, BTreeSet};

use crate::error::AxError;
use crate::graph::{PprRankMeta, cmp_ranked_meta};
use crate::store::AxsSnapshot;
use crate::tools::contracts::{
    CommunitySummary, GraphEdgeRecord, GraphNodeRecord, GraphQuerySpec, SliceDirection,
    SymbolGraphQueryOutput,
};
use crate::types::{CommunityId, EdgeKind, NodeId, ProvenanceTier};

/// Default hop ceiling for [`GraphQuerySpec::ShortestPath`].
pub const DEFAULT_SHORTEST_PATH_MAX_HOPS: u8 = 8;

/// Default traversal depth for [`GraphQuerySpec::Neighbors`].
pub const DEFAULT_NEIGHBORS_DEPTH: u8 = 1;

/// Hard maximum traversal depth for [`GraphQuerySpec::Neighbors`].
pub const MAX_NEIGHBORS_DEPTH: u8 = 6;

/// Default node limit for [`GraphQuerySpec::GodNodes`].
pub const DEFAULT_GOD_NODES_TOP_K: u32 = 20;

/// Executes a tagged [`GraphQuerySpec`] against an immutable [`AxsSnapshot`].
///
/// All four modes are strictly single-threaded, panic-free, and byte-identically repeatable.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if `Neighbors.depth` is `0` or
///   greater than [`MAX_NEIGHBORS_DEPTH`] (`6`).
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if a required symbol (`from`, `to`,
///   `symbol`) or community `target` does not exist in `snapshot`.
pub fn execute_graph_query(
    snapshot: &AxsSnapshot,
    spec: &GraphQuerySpec,
) -> Result<SymbolGraphQueryOutput, AxError> {
    match spec {
        GraphQuerySpec::ShortestPath {
            from,
            to,
            max_hops,
            directed,
            edge_filter,
        } => query_shortest_path(
            snapshot,
            from,
            to,
            max_hops.unwrap_or(DEFAULT_SHORTEST_PATH_MAX_HOPS),
            directed.unwrap_or(true),
            edge_filter.as_deref(),
        ),
        GraphQuerySpec::Neighbors {
            symbol,
            direction,
            depth,
            edge_filter,
        } => query_neighbors(
            snapshot,
            symbol,
            *direction,
            depth.unwrap_or(DEFAULT_NEIGHBORS_DEPTH),
            edge_filter.as_deref(),
        ),
        GraphQuerySpec::GodNodes {
            top_k,
            community_id,
        } => Ok(query_god_nodes(
            snapshot,
            top_k.unwrap_or(DEFAULT_GOD_NODES_TOP_K),
            *community_id,
        )),
        GraphQuerySpec::Community { target } => query_community(snapshot, target),
    }
}

/// Resolves a symbol selector string (`node#<id>`, `<rel_path>:<symbol>`, exact
/// `qualified_name`, or exact short `name`) deterministically to a [`NodeId`].
///
/// # Errors
///
/// Returns [`AxError::TargetNotFound`] (`exit 6`) if no symbol in `snapshot` matches `target`.
pub fn resolve_symbol_node(snapshot: &AxsSnapshot, target: &str) -> Result<NodeId, AxError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(AxError::TargetNotFound {
            target: target.to_owned(),
        });
    }

    // 1. Explicit `node#<id>` selector.
    if let Some(id_str) = trimmed.strip_prefix("node#")
        && let Ok(id_u32) = id_str.parse::<u32>()
        && id_u32 < snapshot.node_count
    {
        return Ok(NodeId(id_u32));
    }

    // 2. Explicit `<rel_path>:<symbol>` selector.
    if let Some((path_part, sym_part)) = trimmed.split_once(':')
        && !sym_part.starts_with(':')
        && let Some(rec) = snapshot.symbol_table.iter().find(|rec| {
            rec.rel_path.as_str() == path_part
                && (rec.qualified_name == sym_part || rec.name == sym_part)
        })
    {
        return Ok(rec.node_id);
    }

    // 3. Exact `qualified_name` match (lowest canonical NodeId wins on collision).
    if let Some(rec) = snapshot
        .symbol_table
        .iter()
        .find(|rec| rec.qualified_name == trimmed)
    {
        return Ok(rec.node_id);
    }

    // 4. Exact short `name` match (lowest canonical NodeId wins on collision).
    if let Some(rec) = snapshot.symbol_table.iter().find(|rec| rec.name == trimmed) {
        return Ok(rec.node_id);
    }

    Err(AxError::TargetNotFound {
        target: target.to_owned(),
    })
}

/// Compact edge descriptor stored in adjacency views during graph traversal.
#[derive(Debug, Clone, Copy, PartialEq)]
struct EdgeRef {
    from: NodeId,
    to: NodeId,
    kind: EdgeKind,
    tier: ProvenanceTier,
    prob: f32,
}

impl EdgeRef {
    fn to_record(self) -> GraphEdgeRecord {
        GraphEdgeRecord {
            from: self.from,
            to: self.to,
            kind: self.kind,
            provenance: self.tier,
            weight: f64::from(self.prob),
        }
    }
}

fn edge_allowed(kind: EdgeKind, filter: Option<&[EdgeKind]>) -> bool {
    filter.is_none_or(|allowed| allowed.contains(&kind))
}

fn outgoing_edges(snapshot: &AxsSnapshot, u: NodeId, filter: Option<&[EdgeKind]>) -> Vec<EdgeRef> {
    let Some(range) = snapshot.outgoing_range(u) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(range.len());
    for e in range {
        let Some(&to) = snapshot.col_idx.get(e) else {
            continue;
        };
        let Some(&kind) = snapshot.edge_kind.get(e) else {
            continue;
        };
        if !edge_allowed(kind, filter) {
            continue;
        }
        let Some(&tier) = snapshot.edge_tier.get(e) else {
            continue;
        };
        let Some(&prob) = snapshot.edge_prob.get(e) else {
            continue;
        };
        out.push(EdgeRef {
            from: u,
            to: NodeId(to),
            kind,
            tier,
            prob,
        });
    }
    out
}

fn build_incoming_index(snapshot: &AxsSnapshot, filter: Option<&[EdgeKind]>) -> Vec<Vec<EdgeRef>> {
    let n = snapshot.symbol_table.len();
    let mut incoming: Vec<Vec<EdgeRef>> = vec![Vec::new(); n];
    for u in 0..n {
        let Ok(u_u32) = u32::try_from(u) else {
            continue;
        };
        for edge in outgoing_edges(snapshot, NodeId(u_u32), filter) {
            if let Ok(to_idx) = usize::try_from(edge.to.0)
                && let Some(bucket) = incoming.get_mut(to_idx)
            {
                bucket.push(edge);
            }
        }
    }
    for bucket in &mut incoming {
        bucket.sort_by(|a, b| {
            a.from
                .cmp(&b.from)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.tier.cmp(&b.tier))
        });
    }
    incoming
}

/// Candidate key encoding exact lexicographic `(NodeId, EdgeKind)` path priority.
type PathCandKey = (usize, NodeId, EdgeKind, ProvenanceTier, NodeId, NodeId);

fn expand_shortest_path_layer(
    snapshot: &AxsSnapshot,
    frontier: &[(usize, NodeId)],
    visited: &BTreeSet<NodeId>,
    incoming: Option<&[Vec<EdgeRef>]>,
    edge_filter: Option<&[EdgeKind]>,
) -> BTreeMap<NodeId, (PathCandKey, NodeId, EdgeRef)> {
    let mut next_best: BTreeMap<NodeId, (PathCandKey, NodeId, EdgeRef)> = BTreeMap::new();

    for &(parent_rank, u) in frontier {
        for edge in outgoing_edges(snapshot, u, edge_filter) {
            consider_shortest_candidate(&mut next_best, visited, parent_rank, u, edge.to, edge);
        }

        if let Some(inc) = incoming
            && let Ok(u_idx) = usize::try_from(u.0)
            && let Some(inc_edges) = inc.get(u_idx)
        {
            for &edge in inc_edges {
                consider_shortest_candidate(
                    &mut next_best,
                    visited,
                    parent_rank,
                    u,
                    edge.from,
                    edge,
                );
            }
        }
    }

    next_best
}

fn consider_shortest_candidate(
    next_best: &mut BTreeMap<NodeId, (PathCandKey, NodeId, EdgeRef)>,
    visited: &BTreeSet<NodeId>,
    parent_rank: usize,
    prev: NodeId,
    next_node: NodeId,
    edge: EdgeRef,
) {
    if visited.contains(&next_node) {
        return;
    }
    let key: PathCandKey = (
        parent_rank,
        next_node,
        edge.kind,
        edge.tier,
        edge.from,
        edge.to,
    );
    let replace = next_best
        .get(&next_node)
        .is_none_or(|(existing_key, _, _)| key < *existing_key);
    if replace {
        next_best.insert(next_node, (key, prev, edge));
    }
}

/// Mode 1: Deterministic BFS shortest path breaking ties strictly by lexicographic
/// `(NodeId, EdgeKind)` sequence.
fn query_shortest_path(
    snapshot: &AxsSnapshot,
    from: &str,
    to: &str,
    max_hops: u8,
    directed: bool,
    edge_filter: Option<&[EdgeKind]>,
) -> Result<SymbolGraphQueryOutput, AxError> {
    let from_id = resolve_symbol_node(snapshot, from)?;
    let to_id = resolve_symbol_node(snapshot, to)?;

    if from_id == to_id {
        let nodes = node_record(snapshot, from_id)
            .into_iter()
            .collect::<Vec<_>>();
        let communities = summarize_communities_for_nodes(snapshot, &[from_id]);
        return Ok(SymbolGraphQueryOutput {
            snapshot_id: snapshot.snapshot_id.clone(),
            nodes,
            edges: Vec::new(),
            communities,
        });
    }

    if max_hops == 0 {
        return Ok(SymbolGraphQueryOutput {
            snapshot_id: snapshot.snapshot_id.clone(),
            nodes: Vec::new(),
            edges: Vec::new(),
            communities: Vec::new(),
        });
    }

    let incoming = (!directed).then(|| build_incoming_index(snapshot, edge_filter));
    let mut visited: BTreeSet<NodeId> = BTreeSet::new();
    visited.insert(from_id);

    let mut parent: BTreeMap<NodeId, (NodeId, EdgeRef)> = BTreeMap::new();
    let mut frontier: Vec<(usize, NodeId)> = vec![(0, from_id)];
    let mut found = false;

    for _hop in 0..max_hops {
        let next_best = expand_shortest_path_layer(
            snapshot,
            &frontier,
            &visited,
            incoming.as_deref(),
            edge_filter,
        );
        if next_best.is_empty() {
            break;
        }

        let mut ranked_next: Vec<(PathCandKey, NodeId, NodeId, EdgeRef)> = next_best
            .into_iter()
            .map(|(node, (key, prev, edge))| (key, node, prev, edge))
            .collect();
        ranked_next.sort_by_key(|a| a.0);

        frontier.clear();
        for (new_rank, (_key, node, prev, edge)) in ranked_next.into_iter().enumerate() {
            visited.insert(node);
            parent.insert(node, (prev, edge));
            if node == to_id {
                found = true;
            }
            frontier.push((new_rank, node));
        }

        if found {
            break;
        }
    }

    if !found {
        return Ok(SymbolGraphQueryOutput {
            snapshot_id: snapshot.snapshot_id.clone(),
            nodes: Vec::new(),
            edges: Vec::new(),
            communities: Vec::new(),
        });
    }

    let (path_nodes, path_edges) = reconstruct_shortest_path(from_id, to_id, &parent);
    let nodes: Vec<GraphNodeRecord> = path_nodes
        .iter()
        .filter_map(|&id| node_record(snapshot, id))
        .collect();
    let communities = summarize_communities_for_nodes(snapshot, &path_nodes);

    Ok(SymbolGraphQueryOutput {
        snapshot_id: snapshot.snapshot_id.clone(),
        nodes,
        edges: path_edges,
        communities,
    })
}

fn reconstruct_shortest_path(
    from_id: NodeId,
    to_id: NodeId,
    parent: &BTreeMap<NodeId, (NodeId, EdgeRef)>,
) -> (Vec<NodeId>, Vec<GraphEdgeRecord>) {
    let mut path_nodes: Vec<NodeId> = vec![to_id];
    let mut path_edges: Vec<GraphEdgeRecord> = Vec::new();
    let mut cursor = to_id;
    while cursor != from_id {
        let Some(&(prev, edge)) = parent.get(&cursor) else {
            break;
        };
        path_edges.push(edge.to_record());
        path_nodes.push(prev);
        cursor = prev;
    }
    path_nodes.reverse();
    path_edges.reverse();
    (path_nodes, path_edges)
}

fn record_neighbor_edge(
    focal_id: NodeId,
    target: NodeId,
    combined: f32,
    visited: &BTreeSet<NodeId>,
    best_neighbor_prob: &mut BTreeMap<NodeId, f32>,
    next_frontier_best: &mut BTreeMap<NodeId, f32>,
) {
    if target == focal_id {
        return;
    }
    let entry = best_neighbor_prob.entry(target).or_insert(0.0_f32);
    if combined.total_cmp(entry).is_gt() {
        *entry = combined;
    }
    if !visited.contains(&target) {
        let nf = next_frontier_best.entry(target).or_insert(0.0_f32);
        if combined.total_cmp(nf).is_gt() {
            *nf = combined;
        }
    }
}

/// Mode 2: Bounded k-hop (`1..=6`) incoming/outgoing/both neighborhood ordered strictly
/// descending by transition weight via `(b.edge_prob.total_cmp(&a.edge_prob), a.target_node_id)`.
fn query_neighbors(
    snapshot: &AxsSnapshot,
    symbol: &str,
    direction: SliceDirection,
    depth: u8,
    edge_filter: Option<&[EdgeKind]>,
) -> Result<SymbolGraphQueryOutput, AxError> {
    if depth == 0 || depth > MAX_NEIGHBORS_DEPTH {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!("invalid neighbors depth {depth}: expected 1..={MAX_NEIGHBORS_DEPTH}"),
        });
    }

    let focal_id = resolve_symbol_node(snapshot, symbol)?;
    let need_incoming = matches!(direction, SliceDirection::Incoming | SliceDirection::Both);
    let need_outgoing = matches!(direction, SliceDirection::Outgoing | SliceDirection::Both);
    let incoming = need_incoming.then(|| build_incoming_index(snapshot, edge_filter));

    let mut best_neighbor_prob: BTreeMap<NodeId, f32> = BTreeMap::new();
    let mut collected_edges: BTreeMap<(NodeId, NodeId, EdgeKind, ProvenanceTier), EdgeRef> =
        BTreeMap::new();

    let mut frontier: Vec<(NodeId, f32)> = vec![(focal_id, 1.0_f32)];
    let mut visited: BTreeSet<NodeId> = BTreeSet::new();
    visited.insert(focal_id);

    for _hop in 0..depth {
        let mut next_frontier_best: BTreeMap<NodeId, f32> = BTreeMap::new();

        for &(u, path_prob) in &frontier {
            if need_outgoing {
                for edge in outgoing_edges(snapshot, u, edge_filter) {
                    collected_edges
                        .entry((edge.from, edge.to, edge.kind, edge.tier))
                        .or_insert(edge);
                    record_neighbor_edge(
                        focal_id,
                        edge.to,
                        path_prob * edge.prob,
                        &visited,
                        &mut best_neighbor_prob,
                        &mut next_frontier_best,
                    );
                }
            }

            if let Some(ref inc) = incoming
                && let Ok(u_idx) = usize::try_from(u.0)
                && let Some(inc_edges) = inc.get(u_idx)
            {
                for &edge in inc_edges {
                    collected_edges
                        .entry((edge.from, edge.to, edge.kind, edge.tier))
                        .or_insert(edge);
                    record_neighbor_edge(
                        focal_id,
                        edge.from,
                        path_prob * edge.prob,
                        &visited,
                        &mut best_neighbor_prob,
                        &mut next_frontier_best,
                    );
                }
            }
        }

        if next_frontier_best.is_empty() {
            break;
        }
        frontier.clear();
        for (node, prob) in next_frontier_best {
            visited.insert(node);
            frontier.push((node, prob));
        }
    }

    let mut ranked_neighbors: Vec<(NodeId, f32)> = best_neighbor_prob.into_iter().collect();
    ranked_neighbors.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let neighbor_ids: Vec<NodeId> = ranked_neighbors.iter().map(|&(id, _)| id).collect();
    let nodes: Vec<GraphNodeRecord> = neighbor_ids
        .iter()
        .filter_map(|&id| node_record(snapshot, id))
        .collect();

    let mut edges: Vec<GraphEdgeRecord> = collected_edges
        .into_values()
        .map(EdgeRef::to_record)
        .collect();
    edges.sort_by(|a, b| {
        b.weight
            .total_cmp(&a.weight)
            .then_with(|| a.to.cmp(&b.to))
            .then_with(|| a.from.cmp(&b.from))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.provenance.cmp(&b.provenance))
    });

    let communities = summarize_communities_for_nodes(snapshot, &neighbor_ids);

    Ok(SymbolGraphQueryOutput {
        snapshot_id: snapshot.snapshot_id.clone(),
        nodes,
        edges,
        communities,
    })
}

/// Mode 3: Top-k architectural hubs ranked by sinkhole/IDF-damped `global_ppr`, reporting both
/// `ppr_score` (`damped_ppr`) and `(raw_in_deg, raw_out_deg)`.
fn query_god_nodes(
    snapshot: &AxsSnapshot,
    top_k: u32,
    community_filter: Option<u32>,
) -> SymbolGraphQueryOutput {
    if top_k == 0 || snapshot.symbol_table.is_empty() {
        return SymbolGraphQueryOutput {
            snapshot_id: snapshot.snapshot_id.clone(),
            nodes: Vec::new(),
            edges: Vec::new(),
            communities: Vec::new(),
        };
    }

    let mut candidates: Vec<(usize, f64, PprRankMeta)> = snapshot
        .symbol_table
        .iter()
        .enumerate()
        .filter(|&(idx, _rec)| {
            community_filter
                .is_none_or(|cid| snapshot.community_id.get(idx).is_some_and(|c| c.0 == cid))
        })
        .map(|(idx, rec)| {
            let score = snapshot.global_ppr.get(idx).copied().unwrap_or(0.0_f64);
            let meta = PprRankMeta {
                node_id: rec.node_id,
                rel_path: rec.rel_path.clone(),
                start_byte: rec.start_byte,
                symbol_name: rec.name.clone(),
            };
            (idx, score, meta)
        })
        .collect();

    candidates.sort_by(|a, b| cmp_ranked_meta(a.1, &a.2, b.1, &b.2));

    let limit = usize::try_from(top_k).unwrap_or(usize::MAX);
    candidates.truncate(limit);

    let selected_ids: Vec<NodeId> = candidates.iter().map(|(_, _, meta)| meta.node_id).collect();
    let nodes: Vec<GraphNodeRecord> = selected_ids
        .iter()
        .filter_map(|&id| node_record(snapshot, id))
        .collect();
    let communities = summarize_communities_for_nodes(snapshot, &selected_ids);

    SymbolGraphQueryOutput {
        snapshot_id: snapshot.snapshot_id.clone(),
        nodes,
        edges: Vec::new(),
        communities,
    }
}

/// Mode 4: Resolves `CommunityId` (numeric ID string or member symbol name/path) and returns
/// full member list, internal edge density, and inter-community boundary edges.
fn query_community(
    snapshot: &AxsSnapshot,
    target: &str,
) -> Result<SymbolGraphQueryOutput, AxError> {
    let comm_id = resolve_community_target(snapshot, target)?;

    let mut member_set: BTreeSet<NodeId> = BTreeSet::new();
    let mut member_entries: Vec<(NodeId, f64, PprRankMeta)> = Vec::new();
    for (idx, rec) in snapshot.symbol_table.iter().enumerate() {
        if snapshot.community_id.get(idx).copied() == Some(comm_id) {
            member_set.insert(rec.node_id);
            let score = snapshot.global_ppr.get(idx).copied().unwrap_or(0.0_f64);
            member_entries.push((
                rec.node_id,
                score,
                PprRankMeta {
                    node_id: rec.node_id,
                    rel_path: rec.rel_path.clone(),
                    start_byte: rec.start_byte,
                    symbol_name: rec.name.clone(),
                },
            ));
        }
    }

    if member_entries.is_empty() {
        return Err(AxError::TargetNotFound {
            target: target.to_owned(),
        });
    }

    member_entries.sort_by(|a, b| cmp_ranked_meta(a.1, &a.2, b.1, &b.2));

    let mut boundary_edges: Vec<GraphEdgeRecord> = Vec::new();
    let mut internal_directed_edges = 0_u64;

    for u in 0..snapshot.symbol_table.len() {
        let Ok(u_u32) = u32::try_from(u) else {
            continue;
        };
        let u_id = NodeId(u_u32);
        let src_in_comm = member_set.contains(&u_id);
        for edge in outgoing_edges(snapshot, u_id, None) {
            let dst_in_comm = member_set.contains(&edge.to);
            if src_in_comm && dst_in_comm {
                internal_directed_edges = internal_directed_edges.saturating_add(1);
            } else if src_in_comm ^ dst_in_comm {
                boundary_edges.push(edge.to_record());
            }
        }
    }

    boundary_edges.sort_by(|a, b| {
        a.from
            .cmp(&b.from)
            .then_with(|| a.to.cmp(&b.to))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.provenance.cmp(&b.provenance))
    });

    let member_ids: Vec<NodeId> = member_entries.iter().map(|&(id, _, _)| id).collect();
    let nodes: Vec<GraphNodeRecord> = member_ids
        .iter()
        .filter_map(|&id| node_record(snapshot, id))
        .collect();

    let summary = build_community_summary(snapshot, comm_id, &member_ids, internal_directed_edges);

    Ok(SymbolGraphQueryOutput {
        snapshot_id: snapshot.snapshot_id.clone(),
        nodes,
        edges: boundary_edges,
        communities: vec![summary],
    })
}

fn resolve_community_target(snapshot: &AxsSnapshot, target: &str) -> Result<CommunityId, AxError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(AxError::TargetNotFound {
            target: target.to_owned(),
        });
    }

    // 1. Numeric ID string (e.g. `"0"`, `"3"`) or `"C0"` / `"c0"` prefix.
    let numeric_candidate = trimmed
        .strip_prefix('C')
        .or_else(|| trimmed.strip_prefix('c'))
        .unwrap_or(trimmed);
    if let Ok(cid) = numeric_candidate.parse::<u32>()
        && snapshot.community_id.contains(&CommunityId(cid))
    {
        return Ok(CommunityId(cid));
    }

    // 2. Member symbol name resolution.
    if let Ok(node_id) = resolve_symbol_node(snapshot, trimmed)
        && let Ok(idx) = usize::try_from(node_id.0)
        && let Some(&comm_id) = snapshot.community_id.get(idx)
    {
        return Ok(comm_id);
    }

    // 3. Member file path resolution.
    if let Some((idx, _rec)) = snapshot
        .symbol_table
        .iter()
        .enumerate()
        .find(|(_, rec)| rec.rel_path.as_str() == trimmed)
        && let Some(&comm_id) = snapshot.community_id.get(idx)
    {
        return Ok(comm_id);
    }

    Err(AxError::TargetNotFound {
        target: target.to_owned(),
    })
}

fn node_record(snapshot: &AxsSnapshot, node_id: NodeId) -> Option<GraphNodeRecord> {
    let idx = usize::try_from(node_id.0).ok()?;
    let rec = snapshot.symbol_table.get(idx)?;
    let community_id = snapshot.community_id.get(idx).copied();
    let ppr_score = snapshot.global_ppr.get(idx).copied().unwrap_or(0.0_f64);
    let raw_in_deg = snapshot.raw_in_deg.get(idx).copied().unwrap_or(0);
    let raw_out_deg = snapshot.raw_out_deg.get(idx).copied().unwrap_or(0);

    Some(GraphNodeRecord {
        id: rec.node_id,
        symbol: rec.qualified_name.clone(),
        kind: rec.kind,
        path: rec.rel_path.as_str().to_owned(),
        range: rec.line_range,
        community_id,
        ppr_score,
        raw_in_deg,
        raw_out_deg,
    })
}

fn summarize_communities_for_nodes(
    snapshot: &AxsSnapshot,
    node_ids: &[NodeId],
) -> Vec<CommunitySummary> {
    let mut unique_comms: BTreeSet<CommunityId> = BTreeSet::new();
    for &id in node_ids {
        if let Ok(idx) = usize::try_from(id.0)
            && let Some(&comm) = snapshot.community_id.get(idx)
        {
            unique_comms.insert(comm);
        }
    }

    let mut summaries = Vec::with_capacity(unique_comms.len());
    for comm_id in unique_comms {
        let mut members: Vec<(NodeId, f64, PprRankMeta)> = Vec::new();
        let mut member_set: BTreeSet<NodeId> = BTreeSet::new();
        for (idx, rec) in snapshot.symbol_table.iter().enumerate() {
            if snapshot.community_id.get(idx).copied() == Some(comm_id) {
                member_set.insert(rec.node_id);
                let score = snapshot.global_ppr.get(idx).copied().unwrap_or(0.0_f64);
                members.push((
                    rec.node_id,
                    score,
                    PprRankMeta {
                        node_id: rec.node_id,
                        rel_path: rec.rel_path.clone(),
                        start_byte: rec.start_byte,
                        symbol_name: rec.name.clone(),
                    },
                ));
            }
        }
        members.sort_by(|a, b| cmp_ranked_meta(a.1, &a.2, b.1, &b.2));

        let mut internal_edges = 0_u64;
        for &m_id in &member_set {
            for edge in outgoing_edges(snapshot, m_id, None) {
                if member_set.contains(&edge.to) {
                    internal_edges = internal_edges.saturating_add(1);
                }
            }
        }

        let ordered_ids: Vec<NodeId> = members.into_iter().map(|(id, _, _)| id).collect();
        summaries.push(build_community_summary(
            snapshot,
            comm_id,
            &ordered_ids,
            internal_edges,
        ));
    }

    summaries
}

fn build_community_summary(
    snapshot: &AxsSnapshot,
    comm_id: CommunityId,
    ranked_member_ids: &[NodeId],
    internal_directed_edges: u64,
) -> CommunitySummary {
    let member_count = u32::try_from(ranked_member_ids.len()).unwrap_or(u32::MAX);
    let top_symbols: Vec<String> = ranked_member_ids
        .iter()
        .take(5)
        .filter_map(|&id| snapshot.symbol(id).map(|rec| rec.qualified_name.clone()))
        .collect();

    let label = ranked_member_ids
        .first()
        .and_then(|&id| snapshot.symbol(id))
        .map_or_else(
            || format!("C{}", comm_id.0),
            |rec| format!("C{}:{}", comm_id.0, rec.rel_path.as_str()),
        );

    let internal_edge_density = compute_directed_density(member_count, internal_directed_edges);

    CommunitySummary {
        id: comm_id,
        label,
        member_count,
        top_symbols,
        internal_edge_density,
    }
}

fn compute_directed_density(member_count: u32, internal_directed_edges: u64) -> f64 {
    if member_count <= 1 {
        return 0.0_f64;
    }
    let m = f64::from(member_count);
    let max_possible = m * (m - 1.0_f64);
    if max_possible <= 0.0_f64 {
        return 0.0_f64;
    }
    let edges_u32 = u32::try_from(internal_directed_edges).unwrap_or(u32::MAX);
    (f64::from(edges_u32) / max_possible).clamp(0.0_f64, 1.0_f64)
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_GOD_NODES_TOP_K, DEFAULT_SHORTEST_PATH_MAX_HOPS, MAX_NEIGHBORS_DEPTH,
        execute_graph_query,
    };
    use crate::error::AxErrorCode;
    use crate::store::{AXS_FORMAT_EPOCH, AxsSnapshot, SnapshotSymbolRecord};
    use crate::tools::contracts::{GraphQuerySpec, SliceDirection};
    use crate::types::{
        CommunityId, EdgeKind, LineRange, NodeId, ProvenanceTier, RelPath, SymbolKind,
    };

    fn make_symbol(
        id: u32,
        path: &str,
        name: &str,
    ) -> Result<SnapshotSymbolRecord, Box<dyn std::error::Error>> {
        Ok(SnapshotSymbolRecord {
            node_id: NodeId(id),
            rel_path: RelPath::parse(path)?,
            name: name.to_owned(),
            qualified_name: name.to_owned(),
            kind: SymbolKind::Function,
            start_byte: id * 10,
            end_byte: id * 10 + 9,
            line_range: LineRange::new(1, 3)?,
            blake3_8: "01234567".to_owned(),
            skeleton_stub: format!("pub fn {name}()"),
            skeleton_tokens: 4,
            full_tokens: 10,
            signature_type_closure: Vec::new(),
        })
    }

    fn build_fixture_snapshot() -> Result<AxsSnapshot, Box<dyn std::error::Error>> {
        // 5 nodes:
        // 0: alpha (C0) -> 1: beta (C0, prob=0.30, Calls), 2: gamma (C0, prob=0.70, Calls)
        // 1: beta  (C0) -> 3: delta (C1, prob=1.00, UsesType)
        // 2: gamma (C0) -> 3: delta (C1, prob=1.00, Calls)
        // 3: delta (C1) -> 4: omega (C1, prob=1.00, Calls)
        // 4: omega (C1) -> (no outgoing edges)
        //
        // Notice: from 0 (alpha) to 3 (delta), there are TWO 2-hop paths:
        //   Path A: 0 -> 1 (beta)  -> 3 (delta)   [(NodeId(1), Calls), (NodeId(3), UsesType)]
        //   Path B: 0 -> 2 (gamma) -> 3 (delta)   [(NodeId(2), Calls), (NodeId(3), Calls)]
        // Lexicographic (NodeId, EdgeKind) tie-breaking MUST deterministically select Path A
        // because NodeId(1) < NodeId(2)!
        let symbol_table = vec![
            make_symbol(0, "src/a.rs", "alpha")?,
            make_symbol(1, "src/a.rs", "beta")?,
            make_symbol(2, "src/a.rs", "gamma")?,
            make_symbol(3, "src/b.rs", "delta")?,
            make_symbol(4, "src/b.rs", "omega")?,
        ];

        Ok(AxsSnapshot {
            snapshot_id: "gen_0000000000001_deadbeef".to_owned(),
            format_epoch: AXS_FORMAT_EPOCH,
            node_count: 5,
            edge_count: 5,
            community_count: 2,
            file_count: 2,
            gamma: 0.05_f64,
            workspace_manifest_blake3_8: [1, 2, 3, 4, 5, 6, 7, 8],
            blake3_digest: [0xAB; 32],
            row_ptr: vec![0, 2, 3, 4, 5, 5],
            col_idx: vec![1, 2, 3, 3, 4],
            edge_kind: vec![
                EdgeKind::Calls,
                EdgeKind::Calls,
                EdgeKind::UsesType,
                EdgeKind::Calls,
                EdgeKind::Calls,
            ],
            edge_tier: vec![
                ProvenanceTier::AstExtracted,
                ProvenanceTier::AstExtracted,
                ProvenanceTier::LspVerified,
                ProvenanceTier::AstExtracted,
                ProvenanceTier::AstExtracted,
            ],
            edge_prob: vec![0.30_f32, 0.70_f32, 1.0_f32, 1.0_f32, 1.0_f32],
            community_id: vec![
                CommunityId(0),
                CommunityId(0),
                CommunityId(0),
                CommunityId(1),
                CommunityId(1),
            ],
            global_ppr: vec![0.10, 0.15, 0.20, 0.35, 0.20],
            raw_in_deg: vec![0, 1, 1, 2, 1],
            raw_out_deg: vec![2, 1, 1, 1, 0],
            ref_file_count: vec![0, 1, 1, 1, 1],
            symbol_table,
        })
    }

    #[test]
    fn shortest_path_tie_breaking_missing_target_and_unreachable()
    -> Result<(), Box<dyn std::error::Error>> {
        let snap = build_fixture_snapshot()?;

        // Deterministic lexicographic tie-breaking selects 0 -> 1 -> 3 over 0 -> 2 -> 3.
        let spec = GraphQuerySpec::ShortestPath {
            from: "alpha".to_owned(),
            to: "delta".to_owned(),
            max_hops: Some(DEFAULT_SHORTEST_PATH_MAX_HOPS),
            directed: Some(true),
            edge_filter: None,
        };
        let out1 = execute_graph_query(&snap, &spec)?;
        let out2 = execute_graph_query(&snap, &spec)?;
        assert_eq!(serde_json::to_vec(&out1)?, serde_json::to_vec(&out2)?);

        let ids: Vec<NodeId> = out1.nodes.iter().map(|n| n.id).collect();
        assert_eq!(ids, vec![NodeId(0), NodeId(1), NodeId(3)]);
        assert_eq!(out1.edges.len(), 2);
        assert_eq!(out1.edges[1].kind, EdgeKind::UsesType);
        assert_eq!(out1.edges[1].provenance, ProvenanceTier::LspVerified);

        // Edge filter restricting to `Calls` only must force 0 -> 2 -> 3.
        let calls_only = execute_graph_query(
            &snap,
            &GraphQuerySpec::ShortestPath {
                from: "alpha".to_owned(),
                to: "delta".to_owned(),
                max_hops: None,
                directed: Some(true),
                edge_filter: Some(vec![EdgeKind::Calls]),
            },
        )?;
        assert_eq!(
            calls_only.nodes.iter().map(|n| n.id).collect::<Vec<_>>(),
            vec![NodeId(0), NodeId(2), NodeId(3)]
        );

        // Unreachable direction returns empty path (not an error).
        let unreachable = execute_graph_query(
            &snap,
            &GraphQuerySpec::ShortestPath {
                from: "omega".to_owned(),
                to: "alpha".to_owned(),
                max_hops: Some(8),
                directed: Some(true),
                edge_filter: None,
            },
        )?;
        assert_eq!(
            unreachable.nodes,
            Vec::<crate::tools::contracts::GraphNodeRecord>::new()
        );
        assert_eq!(
            unreachable.edges,
            Vec::<crate::tools::contracts::GraphEdgeRecord>::new()
        );

        // Missing symbol fails with TargetNotFound (exit 6).
        let Err(err) = execute_graph_query(
            &snap,
            &GraphQuerySpec::ShortestPath {
                from: "nonexistent".to_owned(),
                to: "delta".to_owned(),
                max_hops: None,
                directed: None,
                edge_filter: None,
            },
        ) else {
            return Err("expected missing symbol to fail with TargetNotFound".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrNotFound);
        assert_eq!(err.exit_code(), 6);

        Ok(())
    }

    #[test]
    fn neighbors_orders_strictly_by_edge_prob_descending_and_bounds_depth()
    -> Result<(), Box<dyn std::error::Error>> {
        let snap = build_fixture_snapshot()?;

        // Outgoing 1-hop from alpha: gamma (0.70) MUST precede beta (0.30).
        let out = execute_graph_query(
            &snap,
            &GraphQuerySpec::Neighbors {
                symbol: "alpha".to_owned(),
                direction: SliceDirection::Outgoing,
                depth: Some(1),
                edge_filter: None,
            },
        )?;
        let neighbor_ids: Vec<NodeId> = out.nodes.iter().map(|n| n.id).collect();
        assert_eq!(neighbor_ids, vec![NodeId(2), NodeId(1)]);

        // Incoming 1-hop into delta: beta (1.0) precedes gamma (1.0) by NodeId tie-break.
        let inc = execute_graph_query(
            &snap,
            &GraphQuerySpec::Neighbors {
                symbol: "delta".to_owned(),
                direction: SliceDirection::Incoming,
                depth: Some(1),
                edge_filter: None,
            },
        )?;
        assert_eq!(
            inc.nodes.iter().map(|n| n.id).collect::<Vec<_>>(),
            vec![NodeId(1), NodeId(2)]
        );

        // Depth > 6 must fail with SchemaOrUsageValidation (exit 2).
        let Err(err) = execute_graph_query(
            &snap,
            &GraphQuerySpec::Neighbors {
                symbol: "alpha".to_owned(),
                direction: SliceDirection::Both,
                depth: Some(MAX_NEIGHBORS_DEPTH + 1),
                edge_filter: None,
            },
        ) else {
            return Err("expected depth > 6 to be rejected".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrSchemaValidation);
        assert_eq!(err.exit_code(), 2);

        Ok(())
    }

    #[test]
    fn god_nodes_and_community_modes_return_metrics_density_and_boundary_edges()
    -> Result<(), Box<dyn std::error::Error>> {
        let snap = build_fixture_snapshot()?;

        let gods = execute_graph_query(
            &snap,
            &GraphQuerySpec::GodNodes {
                top_k: Some(DEFAULT_GOD_NODES_TOP_K),
                community_id: None,
            },
        )?;
        assert_eq!(gods.nodes.len(), 5);
        // delta has highest global_ppr (0.35), raw_in_deg = 2, raw_out_deg = 1.
        assert_eq!(gods.nodes[0].id, NodeId(3));
        assert_eq!(gods.nodes[0].raw_in_deg, 2);
        assert_eq!(gods.nodes[0].raw_out_deg, 1);

        // Community lookup by numeric ID and by member symbol produce byte-identical output.
        let by_id = execute_graph_query(
            &snap,
            &GraphQuerySpec::Community {
                target: "0".to_owned(),
            },
        )?;
        let by_symbol = execute_graph_query(
            &snap,
            &GraphQuerySpec::Community {
                target: "beta".to_owned(),
            },
        )?;
        assert_eq!(serde_json::to_vec(&by_id)?, serde_json::to_vec(&by_symbol)?);

        // Community 0 has 3 members (alpha, beta, gamma), 2 internal edges (0->1, 0->2),
        // density = 2 / (3 * 2) = 1/3, and 2 boundary edges (1->3, 2->3).
        assert_eq!(by_id.nodes.len(), 3);
        assert_eq!(by_id.edges.len(), 2);
        assert_eq!(by_id.communities.len(), 1);
        assert_eq!(by_id.communities[0].member_count, 3);
        assert!((by_id.communities[0].internal_edge_density - (1.0_f64 / 3.0_f64)).abs() < 1e-12);

        Ok(())
    }
}
