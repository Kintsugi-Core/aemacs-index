//! Two-Zone (`ZONE_A` / `ZONE_B`) `KV`-prefix-stable `repo_map` formatter.
//!
//! Leading `ZONE_A` is computed exclusively from static snapshot metadata,
//! `CPM`-Leiden community overview lines, and unseeded global `PageRank` scores,
//! guaranteeing `100 %` byte-for-byte invariance across arbitrary task seed sets.

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::AxError;
use crate::pack::celf::{
    CelfRequest, PackNode, compute_bfs_distances, format_symbol_block, run_modified_celf,
};
use crate::pack::recipe::ReadRecipe;
use crate::token::estimate_tokens;
use crate::types::{CommunityId, NodeId};

/// Canonical header prefixing `ZONE_A` (static repository backbone).
pub const ZONE_A_HEADER: &str = "=== [ZONE_A: STATIC_REPOSITORY_BACKBONE] ===\n";

/// Canonical header prefixing `ZONE_B` (dynamic task focus).
pub const ZONE_B_HEADER: &str = "=== [ZONE_B: DYNAMIC_TASK_FOCUS] ===\n";

/// Default fraction of the total token budget reserved for static `ZONE_A`.
pub const DEFAULT_ZONE_A_RATIO: f64 = 0.35_f64;

/// Minimum allowed `zone_a_ratio` (`0.30`).
pub const MIN_ZONE_A_RATIO: f64 = 0.30_f64;

/// Maximum allowed `zone_a_ratio` (`0.40`).
pub const MAX_ZONE_A_RATIO: f64 = 0.40_f64;

/// Immutable inputs to [`format_two_zone_map`].
#[derive(Debug, Clone)]
pub struct TwoZoneRequest<'a> {
    /// Immutable symbol nodes indexed contiguously by `NodeId(0..nodes.len())`.
    pub nodes: &'a [PackNode],
    /// Directed or undirected structural edges used only for Zone-B `BFS` seed distance.
    pub edges: &'a [(NodeId, NodeId)],
    /// Unseeded global `PageRank` score vector ($\mathbf{p}_{\text{unif}}$) driving `ZONE_A`.
    pub unseeded_scores: &'a [f64],
    /// Task-seeded Chiral `PPR` score vector driving `ZONE_B`.
    pub seeded_scores: &'a [f64],
    /// Task seed nodes `S_0` (may be empty or disjoint from `nodes`).
    pub seed_nodes: &'a [NodeId],
    /// Total token budget $B$ shared across `ZONE_A` and `ZONE_B`.
    pub token_budget: u32,
    /// Optional fraction of `token_budget` reserved for `ZONE_A` (defaults to `0.35`).
    pub zone_a_ratio: Option<f64>,
}

/// Deterministic formatted Two-Zone `repo_map` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoZoneMap {
    /// Complete `ZONE_A` text beginning with [`ZONE_A_HEADER`] (or truncated header / empty at tight budgets).
    pub zone_a_text: String,
    /// Complete `ZONE_B` text beginning with [`ZONE_B_HEADER`] (or truncated header / empty at tight budgets).
    pub zone_b_text: String,
    /// Canonical single-line `[READ_RECIPE]` pointers for deferred oversized callables.
    pub read_recipes: Vec<String>,
    /// Node IDs whose skeletons (and atomic signature-type closures) were admitted in `ZONE_A`.
    pub zone_a_selected: Vec<NodeId>,
    /// Node IDs whose skeletons were newly admitted in `ZONE_B`.
    pub zone_b_selected: Vec<NodeId>,
    /// Callable node IDs rendered with verbatim implementation bodies in `ZONE_B`.
    pub upgraded_bodies: Vec<NodeId>,
    /// Exact token count consumed by `zone_a_text`.
    pub zone_a_tokens: u32,
    /// Exact token count consumed by `zone_b_text`.
    pub zone_b_tokens: u32,
    /// Exact sum `zone_a_tokens + zone_b_tokens` (guaranteed `<= token_budget`).
    pub total_tokens: u32,
    /// Lowercase 8-character hexadecimal `BLAKE3` prefix computed over `zone_a_text`.
    pub zone_a_blake3_8: String,
}

impl TwoZoneMap {
    /// Concatenates `zone_a_text` and `zone_b_text` directly with `ZONE_A` starting at byte `0`.
    #[must_use]
    pub fn render_combined(&self) -> String {
        let mut out = String::with_capacity(
            self.zone_a_text
                .len()
                .saturating_add(self.zone_b_text.len()),
        );
        out.push_str(&self.zone_a_text);
        out.push_str(&self.zone_b_text);
        out
    }
}

/// Validates that `ratio` is finite and lies inside `[0.30, 0.40]`.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] (exit code `2`) when `ratio` is
/// non-finite or outside `[MIN_ZONE_A_RATIO, MAX_ZONE_A_RATIO]`.
pub fn validate_zone_a_ratio(ratio: f64) -> Result<f64, AxError> {
    if !ratio.is_finite() || !(MIN_ZONE_A_RATIO..=MAX_ZONE_A_RATIO).contains(&ratio) {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "invalid zone_a_ratio ({ratio}): expected finite value in [{MIN_ZONE_A_RATIO:.2}, {MAX_ZONE_A_RATIO:.2}]"
            ),
        });
    }
    Ok(ratio)
}

/// Computes the lowercase 8-character hexadecimal `BLAKE3` prefix of `text`.
#[must_use]
pub fn compute_blake3_8(text: &str) -> String {
    let digest = blake3::hash(text.as_bytes());
    let mut hex = String::with_capacity(8);
    for byte in digest.as_bytes().iter().take(4) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Formats a `KV`-prefix-stable Two-Zone (`ZONE_A` / `ZONE_B`) `repo_map` purely in memory.
///
/// Zero disk reads, timestamps, or random identifiers are permitted inside this function.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `zone_a_ratio` is outside `[0.30, 0.40]`,
/// if score vector lengths mismatch `nodes.len()`, if any score is non-finite, if node IDs
/// are non-contiguous, or if a deferred node fails `[READ_RECIPE]` validation.
pub fn format_two_zone_map(request: &TwoZoneRequest<'_>) -> Result<TwoZoneMap, AxError> {
    let ratio = validate_zone_a_ratio(request.zone_a_ratio.unwrap_or(DEFAULT_ZONE_A_RATIO))?;
    let budget = request.token_budget;

    if budget == 0 {
        let empty_hash = compute_blake3_8("");
        let recipes = build_read_recipes(request.nodes, &collect_all_callable_ids(request.nodes))?;
        return Ok(TwoZoneMap {
            zone_a_text: String::new(),
            zone_b_text: String::new(),
            read_recipes: recipes,
            zone_a_selected: Vec::new(),
            zone_b_selected: Vec::new(),
            upgraded_bodies: Vec::new(),
            zone_a_tokens: 0,
            zone_b_tokens: 0,
            total_tokens: 0,
            zone_a_blake3_8: empty_hash,
        });
    }

    // --- ZONE A: Strictly invariant static backbone (zero S_0 / recipe / body leakage) ---
    let damped_unseeded = damp_unseeded_test_scores(request.nodes, request.unseeded_scores);
    let b_a = floor_ratio_u32(budget, ratio);
    let zone_a = build_zone_a(request.nodes, &damped_unseeded, b_a)?;
    let zone_a_blake3_8 = compute_blake3_8(&zone_a.text);

    // --- ZONE B: Absorbs unused Zone-A slack (B_B = B - zone_a_tokens) ---
    let b_b = budget.saturating_sub(zone_a.tokens);
    let seed_distances =
        compute_bfs_distances(request.nodes.len(), request.edges, request.seed_nodes);
    let has_valid_seeds = seed_distances.iter().any(Option::is_some);

    let zone_b_header = truncate_to_token_budget(ZONE_B_HEADER, b_b);
    let zone_b_header_tokens = estimate_tokens(&zone_b_header);
    let zone_b_celf_budget = b_b.saturating_sub(zone_b_header_tokens);

    let damped_zone_b;
    let effective_zone_b_scores: &[f64] = if has_valid_seeds {
        request.seeded_scores
    } else {
        damped_zone_b = damp_unseeded_test_scores(request.nodes, request.seeded_scores);
        &damped_zone_b
    };

    let celf_b = run_modified_celf(&CelfRequest {
        nodes: request.nodes,
        scores: effective_zone_b_scores,
        budget: zone_b_celf_budget,
        initial_selected: &zone_a.selected,
        seed_distances: Some(&seed_distances),
        allow_body_upgrades: has_valid_seeds,
    })?;

    let read_recipes = build_read_recipes(request.nodes, &celf_b.deferred_recipes)?;
    let (zone_b_text, rendered_upgrades) = render_zone_b_text(
        request.nodes,
        &zone_b_header,
        b_b,
        &zone_a.selected,
        &celf_b.selected_skeletons,
        &celf_b.upgraded_bodies,
        &read_recipes,
    );
    let zone_b_tokens = estimate_tokens(&zone_b_text);
    let total_tokens = zone_a.tokens.saturating_add(zone_b_tokens);

    Ok(TwoZoneMap {
        zone_a_text: zone_a.text,
        zone_b_text,
        read_recipes,
        zone_a_selected: zone_a.selected,
        zone_b_selected: celf_b.selected_skeletons,
        upgraded_bodies: rendered_upgrades,
        zone_a_tokens: zone_a.tokens,
        zone_b_tokens,
        total_tokens,
        zone_a_blake3_8,
    })
}

#[derive(Debug)]
struct ZoneAOutput {
    text: String,
    tokens: u32,
    selected: Vec<NodeId>,
}

fn build_zone_a(
    nodes: &[PackNode],
    unseeded_scores: &[f64],
    b_a: u32,
) -> Result<ZoneAOutput, AxError> {
    if b_a == 0 {
        // Still validate inputs even when Zone A receives 0 tokens.
        let _ = run_modified_celf(&CelfRequest {
            nodes,
            scores: unseeded_scores,
            budget: 0,
            initial_selected: &[],
            seed_distances: None,
            allow_body_upgrades: false,
        })?;
        return Ok(ZoneAOutput {
            text: String::new(),
            tokens: 0,
            selected: Vec::new(),
        });
    }

    let header = truncate_to_token_budget(ZONE_A_HEADER, b_a);
    let header_tokens = estimate_tokens(&header);
    let mut prefix = header;

    let overview_cap = if b_a >= 64 {
        (b_a / 4).min(b_a.saturating_sub(header_tokens))
    } else {
        0
    };
    if overview_cap > 0 {
        let overview = format_community_overviews(nodes, unseeded_scores, overview_cap);
        if !overview.is_empty() {
            let mut candidate = prefix.clone();
            candidate.push_str(&overview);
            if estimate_tokens(&candidate) <= b_a {
                prefix = candidate;
            }
        }
    }

    let prefix_tokens = estimate_tokens(&prefix);
    let celf_budget = b_a.saturating_sub(prefix_tokens);
    let mut celf_a = run_modified_celf(&CelfRequest {
        nodes,
        scores: unseeded_scores,
        budget: celf_budget,
        initial_selected: &[],
        seed_distances: None,
        allow_body_upgrades: false,
    })?;

    // Render selected Zone-A skeletons in canonical (RelPath, start_line, start_byte, NodeId) order.
    let mut text = prefix.clone();
    let mut sorted_ids = celf_a.selected_skeletons.clone();
    sort_nodes_canonically(nodes, &mut sorted_ids);
    for &id in &sorted_ids {
        if let Some(node) = node_by_id(nodes, id) {
            text.push_str(&format_symbol_block(node, false));
        }
    }

    // Defensive post-check: if boundary concatenation ever exceeds `b_a`, tighten budget
    // and re-solve so atomic signature-type closures are never split.
    if estimate_tokens(&text) > b_a {
        let mut adjusted_budget = celf_budget;
        while estimate_tokens(&text) > b_a && adjusted_budget > 0 {
            let overshoot = estimate_tokens(&text).saturating_sub(b_a).max(1);
            adjusted_budget = adjusted_budget.saturating_sub(overshoot);
            celf_a = run_modified_celf(&CelfRequest {
                nodes,
                scores: unseeded_scores,
                budget: adjusted_budget,
                initial_selected: &[],
                seed_distances: None,
                allow_body_upgrades: false,
            })?;
            text.clone_from(&prefix);
            sorted_ids.clone_from(&celf_a.selected_skeletons);
            sort_nodes_canonically(nodes, &mut sorted_ids);
            for &id in &sorted_ids {
                if let Some(node) = node_by_id(nodes, id) {
                    text.push_str(&format_symbol_block(node, false));
                }
            }
        }
        if estimate_tokens(&text) > b_a {
            text = truncate_to_token_budget(&prefix, b_a);
            celf_a.selected_skeletons.clear();
        }
    }

    let tokens = estimate_tokens(&text);
    Ok(ZoneAOutput {
        text,
        tokens,
        selected: celf_a.selected_skeletons,
    })
}

fn format_community_overviews(
    nodes: &[PackNode],
    unseeded_scores: &[f64],
    max_tokens: u32,
) -> String {
    if nodes.is_empty() || max_tokens == 0 {
        return String::new();
    }
    let mut communities: BTreeMap<CommunityId, (usize, f64, BTreeSet<&str>)> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        let node_score = unseeded_scores
            .get(idx)
            .copied()
            .filter(|s| s.is_finite() && *s > 0.0_f64)
            .unwrap_or(0.0_f64);
        let entry = communities
            .entry(node.community)
            .or_insert_with(|| (0, 0.0_f64, BTreeSet::new()));
        entry.0 = entry.0.saturating_add(1);
        entry.1 += node_score;
        entry.2.insert(node.rel_path.as_str());
    }

    let mut ranked: Vec<(CommunityId, usize, f64, BTreeSet<&str>)> = communities
        .into_iter()
        .map(|(comm_id, (count, score_sum, paths))| (comm_id, count, score_sum, paths))
        .collect();
    ranked.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));

    let mut out = String::new();
    for (comm_id, count, _score_sum, paths) in ranked {
        let mut line = String::new();
        let _ = write!(line, "# C{}: {count} symbols", comm_id.0);
        let mut sample_iter = paths.into_iter().take(2);
        if let Some(first) = sample_iter.next() {
            line.push_str(" (");
            line.push_str(first);
            if let Some(second) = sample_iter.next() {
                line.push_str(", ");
                line.push_str(second);
            }
            line.push(')');
        }
        line.push('\n');

        let mut candidate = out.clone();
        candidate.push_str(&line);
        if estimate_tokens(&candidate) > max_tokens {
            break;
        }
        out = candidate;
    }
    out
}

/// Damping factor (`0.15`) applied to test symbols and containers during unseeded `repo_map`
/// utility scoring so production architecture is prioritized over test harnesses.
pub const TEST_SYMBOL_UNSEEDED_DAMPING: f64 = 0.15_f64;

fn damp_unseeded_test_scores(nodes: &[PackNode], scores: &[f64]) -> Vec<f64> {
    scores
        .iter()
        .enumerate()
        .map(|(idx, &score)| {
            if score.is_finite() && score > 0.0_f64 && nodes.get(idx).is_some_and(is_test_pack_node)
            {
                score * TEST_SYMBOL_UNSEEDED_DAMPING
            } else {
                score
            }
        })
        .collect()
}

fn is_test_pack_node(node: &PackNode) -> bool {
    is_test_path_or_symbol(node.rel_path.as_str(), node.qualified_name.as_str())
}

pub(crate) fn is_test_path_or_symbol(rel_path: &str, qualified_name: &str) -> bool {
    if qualified_name == "tests"
        || qualified_name.starts_with("tests::")
        || qualified_name.ends_with("::tests")
        || qualified_name.contains("::tests::")
    {
        return true;
    }

    let mut segments = rel_path.split('/').peekable();
    while let Some(seg) = segments.next() {
        let is_leaf = segments.peek().is_none();
        if is_leaf {
            let lower = seg.to_ascii_lowercase();
            if lower.contains(".test.") || lower.contains(".spec.") {
                return true;
            }
            let stem = lower
                .rsplit_once('.')
                .map_or(lower.as_str(), |(base, _)| base);
            if stem == "tests"
                || stem == "test"
                || stem.ends_with("_test")
                || stem.ends_with("_tests")
                || stem.starts_with("test_")
            {
                return true;
            }
        } else if seg.eq_ignore_ascii_case("tests")
            || seg.eq_ignore_ascii_case("test")
            || seg.eq_ignore_ascii_case("__tests__")
            || seg.eq_ignore_ascii_case("benches")
        {
            return true;
        }
    }
    false
}

fn render_zone_b_text(
    nodes: &[PackNode],
    header: &str,
    b_b: u32,
    backbone_selected: &[NodeId],
    focus_selected: &[NodeId],
    upgraded_bodies: &[NodeId],
    read_recipes: &[String],
) -> (String, Vec<NodeId>) {
    let mut out = header.to_owned();
    if b_b == 0 {
        return (String::new(), Vec::new());
    }

    let backbone_set: BTreeSet<NodeId> = backbone_selected.iter().copied().collect();
    let upgrade_set: BTreeSet<NodeId> = upgraded_bodies.iter().copied().collect();
    let mut rendered_upgrades = BTreeSet::new();

    // Render newly admitted Zone-B symbols in canonical (RelPath, start_line, start_byte, NodeId) order.
    let mut focus_ids = focus_selected.to_vec();
    sort_nodes_canonically(nodes, &mut focus_ids);
    for &id in &focus_ids {
        let Some(node) = node_by_id(nodes, id) else {
            continue;
        };
        let wants_full = upgrade_set.contains(&id) && node.full_body_text.is_some();
        let full_block = format_symbol_block(node, wants_full);
        let mut candidate = out.clone();
        candidate.push_str(&full_block);
        if estimate_tokens(&candidate) <= b_b {
            out = candidate;
            if wants_full {
                rendered_upgrades.insert(id);
            }
        } else if wants_full {
            // Fall back to skeleton if full body expansion would overflow `b_b`.
            let skel_block = format_symbol_block(node, false);
            let mut skel_candidate = out.clone();
            skel_candidate.push_str(&skel_block);
            if estimate_tokens(&skel_candidate) <= b_b {
                out = skel_candidate;
            }
        }
    }

    // Render verbatim body upgrades for callables whose skeletons live in Zone A.
    let mut backbone_upgrade_ids: Vec<NodeId> = upgraded_bodies
        .iter()
        .copied()
        .filter(|id| backbone_set.contains(id))
        .collect();
    sort_nodes_canonically(nodes, &mut backbone_upgrade_ids);
    for &id in &backbone_upgrade_ids {
        let Some(node) = node_by_id(nodes, id) else {
            continue;
        };
        if node.full_body_text.is_none() {
            continue;
        }
        let block = format_symbol_block(node, true);
        let mut candidate = out.clone();
        candidate.push_str(&block);
        if estimate_tokens(&candidate) <= b_b {
            out = candidate;
            rendered_upgrades.insert(id);
        }
    }

    // Append trailing single-line `[READ_RECIPE]` pointers while strictly respecting `b_b`.
    for recipe in read_recipes {
        let mut candidate = out.clone();
        candidate.push_str(recipe);
        candidate.push('\n');
        if estimate_tokens(&candidate) > b_b {
            continue;
        }
        out = candidate;
    }

    (out, rendered_upgrades.into_iter().collect())
}

fn build_read_recipes(nodes: &[PackNode], deferred_ids: &[NodeId]) -> Result<Vec<String>, AxError> {
    let mut seen = BTreeSet::new();
    let mut recipes = Vec::new();
    for &id in deferred_ids {
        if !seen.insert(id) {
            continue;
        }
        let Some(node) = node_by_id(nodes, id) else {
            continue;
        };
        let recipe = ReadRecipe::new(
            node.rel_path.clone(),
            node.line_range,
            node.blake3_8.clone(),
            node.qualified_name.clone(),
        )?;
        recipes.push(recipe.format_line());
    }
    Ok(recipes)
}

fn collect_all_callable_ids(nodes: &[PackNode]) -> Vec<NodeId> {
    nodes
        .iter()
        .filter(|n| crate::pack::celf::is_callable_kind(n.kind))
        .map(|n| n.node_id)
        .collect()
}

fn sort_nodes_canonically(nodes: &[PackNode], ids: &mut [NodeId]) {
    ids.sort_unstable_by(|&a, &b| {
        let na = node_by_id(nodes, a);
        let nb = node_by_id(nodes, b);
        match (na, nb) {
            (Some(x), Some(y)) => x
                .rel_path
                .as_str()
                .cmp(y.rel_path.as_str())
                .then_with(|| x.line_range.start_line.cmp(&y.line_range.start_line))
                .then_with(|| x.start_byte.cmp(&y.start_byte))
                .then_with(|| x.node_id.cmp(&y.node_id)),
            _ => a.cmp(&b),
        }
    });
}

fn node_by_id(nodes: &[PackNode], id: NodeId) -> Option<&PackNode> {
    let idx = usize::try_from(id.0).ok()?;
    nodes.get(idx)
}

/// Computes `floor(budget * ratio)` without `as` casts via exact integer binary search.
fn floor_ratio_u32(budget: u32, ratio: f64) -> u32 {
    let target = (f64::from(budget) * ratio).floor();
    if !target.is_finite() || target <= 0.0_f64 {
        return 0;
    }
    let mut lo = 0_u32;
    let mut hi = budget;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if f64::from(mid) <= target {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Truncates `text` strictly on valid UTF-8 char boundaries so `estimate_tokens(out) <= max_tokens`.
#[must_use]
pub fn truncate_to_token_budget(text: &str, max_tokens: u32) -> String {
    if max_tokens == 0 || text.is_empty() {
        return String::new();
    }
    if estimate_tokens(text) <= max_tokens {
        return text.to_owned();
    }

    let mut boundaries: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    boundaries.push(text.len());

    let mut lo = 0_usize;
    let mut hi = boundaries.len().saturating_sub(1);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let end = boundaries.get(mid).copied().unwrap_or(0);
        let candidate = text.get(..end).unwrap_or("");
        if estimate_tokens(candidate) <= max_tokens {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }

    let end = boundaries.get(lo).copied().unwrap_or(0);
    text.get(..end).unwrap_or("").to_owned()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        DEFAULT_ZONE_A_RATIO, TwoZoneRequest, ZONE_A_HEADER, ZONE_B_HEADER, compute_blake3_8,
        format_two_zone_map, truncate_to_token_budget, validate_zone_a_ratio,
    };
    use crate::pack::celf::{PackNode, PackNodeSpec, compute_bfs_distances, is_callable_kind};
    use crate::pack::recipe::ReadRecipe;
    use crate::token::estimate_tokens;
    use crate::types::{CommunityId, LineRange, NodeId, RelPath, SymbolKind};

    struct SampleGraph {
        nodes: Vec<PackNode>,
        edges: Vec<(NodeId, NodeId)>,
        unseeded: Vec<f64>,
    }

    struct NodeFixture<'a> {
        id: u32,
        comm: u32,
        path: &'a str,
        start_line: u32,
        kind: SymbolKind,
        skel: &'a str,
        body: Option<&'a str>,
        closure: Vec<u32>,
    }

    fn make_node(f: NodeFixture<'_>) -> Result<PackNode, Box<dyn std::error::Error>> {
        let node = PackNode::new(PackNodeSpec {
            node_id: NodeId(f.id),
            community: CommunityId(f.comm),
            rel_path: RelPath::parse(f.path)?,
            line_range: LineRange::new(f.start_line, f.start_line + 12)?,
            start_byte: f.start_line * 10,
            blake3_8: format!("{:08x}", f.id),
            qualified_name: format!("crate::m{}::sym_{}", f.comm, f.id),
            kind: f.kind,
            skeleton_text: f.skel.to_owned(),
            full_body_text: f.body.map(str::to_owned),
            signature_type_closure: f.closure.into_iter().map(NodeId).collect(),
        })?;
        Ok(node)
    }

    fn build_sample_graph() -> Result<SampleGraph, Box<dyn std::error::Error>> {
        let mut nodes = Vec::new();
        // 4 type stubs (0..4) across 4 communities.
        for t in 0_u32..4 {
            let path = format!("src/types/t{t}.rs");
            let skel = format!("pub struct Type{t} {{ pub id: u64 }}");
            nodes.push(make_node(NodeFixture {
                id: t,
                comm: t,
                path: &path,
                start_line: 1 + t * 5,
                kind: SymbolKind::Struct,
                skel: &skel,
                body: None,
                closure: vec![],
            })?);
        }
        // 16 callables (4..20), each referencing a type stub and carrying a verbatim body marker.
        for i in 4_u32..20 {
            let comm = i % 4;
            let path = format!("src/mod_{comm}/f{i}.rs");
            let skel = format!("pub fn func_{i}(x: Type{comm}) -> u64");
            let body = format!(
                "pub fn func_{i}(x: Type{comm}) -> u64 {{\n    let VERBATIM_BODY_{i} = x.id + {i};\n    VERBATIM_BODY_{i}\n}}"
            );
            nodes.push(make_node(NodeFixture {
                id: i,
                comm,
                path: &path,
                start_line: 10 + i,
                kind: SymbolKind::Function,
                skel: &skel,
                body: Some(&body),
                closure: vec![comm],
            })?);
        }

        // Chain edges connecting callables across communities for BFS distance testing.
        let mut edges = Vec::new();
        for i in 4_u32..19 {
            edges.push((NodeId(i), NodeId(i + 1)));
        }
        for i in 4_u32..20 {
            edges.push((NodeId(i), NodeId(i % 4)));
        }

        let unseeded: Vec<f64> = (0_u32..20)
            .map(|i| f64::from(20 - i).mul_add(0.003_f64, 0.02_f64))
            .collect();
        Ok(SampleGraph {
            nodes,
            edges,
            unseeded,
        })
    }

    #[test]
    fn zone_a_ratio_validation_enforces_bounds() -> Result<(), Box<dyn std::error::Error>> {
        for ok in [0.30_f64, DEFAULT_ZONE_A_RATIO, 0.40_f64] {
            let validated = validate_zone_a_ratio(ok)?;
            assert!((validated - ok).abs() < f64::EPSILON);
        }
        for bad in [0.2999_f64, 0.4001_f64, -0.35_f64, f64::NAN, f64::INFINITY] {
            let err = validate_zone_a_ratio(bad);
            assert!(err.is_err(), "expected error for ratio={bad}");
            if let Err(e) = err {
                assert_eq!(e.exit_code(), 2);
            }
        }
        Ok(())
    }

    #[test]
    fn zone_a_is_byte_identical_across_ten_disjoint_seed_sets()
    -> Result<(), Box<dyn std::error::Error>> {
        let SampleGraph {
            nodes,
            edges,
            unseeded,
        } = build_sample_graph()?;
        let seed_sets: [Vec<NodeId>; 10] = [
            vec![NodeId(4)],
            vec![NodeId(5)],
            vec![NodeId(6)],
            vec![NodeId(7)],
            vec![NodeId(8)],
            vec![NodeId(9)],
            vec![NodeId(10)],
            vec![NodeId(11)],
            vec![NodeId(12)],
            vec![NodeId(13)],
        ];

        let mut baseline_text: Option<String> = None;
        let mut baseline_hash: Option<String> = None;
        let mut distinct_zone_b = BTreeSet::new();

        for seeds in &seed_sets {
            let seeded: Vec<f64> = (0_u32..20)
                .map(|i| {
                    if seeds.contains(&NodeId(i)) {
                        0.45_f64
                    } else {
                        0.01_f64
                    }
                })
                .collect();

            let map = format_two_zone_map(&TwoZoneRequest {
                nodes: &nodes,
                edges: &edges,
                unseeded_scores: &unseeded,
                seeded_scores: &seeded,
                seed_nodes: seeds,
                token_budget: 700,
                zone_a_ratio: Some(0.35),
            })?;

            assert!(map.zone_a_text.starts_with(ZONE_A_HEADER));
            assert!(map.zone_b_text.starts_with(ZONE_B_HEADER));
            assert_eq!(map.zone_a_blake3_8, compute_blake3_8(&map.zone_a_text));
            assert_eq!(map.total_tokens, map.zone_a_tokens + map.zone_b_tokens);
            assert!(map.total_tokens <= 700);
            assert!(!map.zone_a_text.contains("VERBATIM_BODY_"));
            assert!(!map.zone_a_text.contains("[READ_RECIPE]"));

            if let (Some(exp_text), Some(exp_hash)) = (&baseline_text, &baseline_hash) {
                assert_eq!(&map.zone_a_text, exp_text);
                assert_eq!(&map.zone_a_blake3_8, exp_hash);
            } else {
                baseline_text = Some(map.zone_a_text.clone());
                baseline_hash = Some(map.zone_a_blake3_8.clone());
            }
            distinct_zone_b.insert(map.zone_b_text);
        }

        assert!(distinct_zone_b.len() > 1);
        Ok(())
    }

    #[test]
    fn closure_is_complete_and_bodies_appear_only_within_seed_distance_2()
    -> Result<(), Box<dyn std::error::Error>> {
        let SampleGraph {
            nodes,
            edges,
            unseeded,
        } = build_sample_graph()?;
        let seeds = [NodeId(10)];
        let seeded: Vec<f64> = (0_u32..20)
            .map(|i| if i == 10 { 0.45_f64 } else { 0.04_f64 })
            .collect();
        let dists = compute_bfs_distances(nodes.len(), &edges, &seeds);

        let map = format_two_zone_map(&TwoZoneRequest {
            nodes: &nodes,
            edges: &edges,
            unseeded_scores: &unseeded,
            seeded_scores: &seeded,
            seed_nodes: &seeds,
            token_budget: 1400,
            zone_a_ratio: Some(0.35),
        })?;

        let all_selected: BTreeSet<NodeId> = map
            .zone_a_selected
            .iter()
            .chain(map.zone_b_selected.iter())
            .copied()
            .collect();

        // Every selected callable includes all of its in-repo signature_type_closure stubs.
        for &id in &all_selected {
            let idx = usize::try_from(id.0)?;
            let node = &nodes[idx];
            if is_callable_kind(node.kind) {
                for &dep in &node.signature_type_closure {
                    assert!(
                        all_selected.contains(&dep),
                        "callable {id} missing closure type {dep}"
                    );
                }
            }
        }

        // Verbatim bodies appear strictly in Zone B and strictly when d(S_0, v) <= 2.
        assert!(!map.zone_a_text.contains("VERBATIM_BODY_"));
        for &id in &map.upgraded_bodies {
            let idx = usize::try_from(id.0)?;
            let d = dists[idx].unwrap_or(u32::MAX);
            assert!(d <= 2, "upgraded node {id} had distance {d} > 2");
        }
        for i in 4_u32..20 {
            let idx = usize::try_from(i)?;
            let marker = format!("VERBATIM_BODY_{i}");
            if dists[idx].is_none_or(|d| d > 2) {
                assert!(
                    !map.zone_b_text.contains(&marker),
                    "node {i} beyond distance 2 leaked verbatim body"
                );
            }
        }

        // Disjoint seed set produces zero verbatim bodies anywhere.
        let disjoint_map = format_two_zone_map(&TwoZoneRequest {
            nodes: &nodes,
            edges: &edges,
            unseeded_scores: &unseeded,
            seeded_scores: &seeded,
            seed_nodes: &[NodeId(999)],
            token_budget: 1400,
            zone_a_ratio: Some(0.35),
        })?;
        assert_eq!(disjoint_map.upgraded_bodies, Vec::<NodeId>::new());
        assert!(!disjoint_map.zone_b_text.contains("VERBATIM_BODY_"));
        Ok(())
    }

    #[test]
    fn tight_budgets_never_panic_and_defer_oversized_callables()
    -> Result<(), Box<dyn std::error::Error>> {
        let huge_struct = "pub struct Oversized { pub a: String, pub b: String, pub c: String, pub d: String, pub e: String, pub f: String, pub g: String, pub h: String, pub i: String, pub j: String }";
        let nodes = vec![
            make_node(NodeFixture {
                id: 0,
                comm: 0,
                path: "src/huge.rs",
                start_line: 1,
                kind: SymbolKind::Struct,
                skel: huge_struct,
                body: None,
                closure: vec![],
            })?,
            make_node(NodeFixture {
                id: 1,
                comm: 0,
                path: "src/huge.rs",
                start_line: 20,
                kind: SymbolKind::Function,
                skel: "pub fn uses_huge(o: Oversized) -> bool",
                body: Some("pub fn uses_huge(o: Oversized) -> bool { !o.a.is_empty() }"),
                closure: vec![0],
            })?,
        ];
        let scores = vec![0.3_f64, 0.7_f64];

        for budget in [0_u32, 16_u32, 32_u32, 50_u32] {
            let map = format_two_zone_map(&TwoZoneRequest {
                nodes: &nodes,
                edges: &[(NodeId(1), NodeId(0))],
                unseeded_scores: &scores,
                seeded_scores: &scores,
                seed_nodes: &[NodeId(1)],
                token_budget: budget,
                zone_a_ratio: Some(0.35),
            })?;

            assert_eq!(map.total_tokens, map.zone_a_tokens + map.zone_b_tokens);
            assert!(
                map.total_tokens <= budget,
                "budget={budget} exceeded: {}",
                map.total_tokens
            );
            assert_eq!(map.zone_a_blake3_8, compute_blake3_8(&map.zone_a_text));

            if budget == 0 {
                assert_eq!(map.zone_a_text, "");
                assert_eq!(map.zone_b_text, "");
                assert_eq!(map.total_tokens, 0);
            }
            assert_ne!(map.read_recipes, Vec::<String>::new());
            for recipe_line in &map.read_recipes {
                let parsed = ReadRecipe::parse_line(recipe_line)?;
                assert_eq!(parsed.path.as_str(), "src/huge.rs");
            }
        }

        // UTF-8 multi-byte safe truncation.
        let truncated = truncate_to_token_budget("日本語🦀hello", 4);
        assert!(estimate_tokens(&truncated) <= 4);
        Ok(())
    }

    #[test]
    fn zone_b_absorbs_unused_zone_a_slack() -> Result<(), Box<dyn std::error::Error>> {
        let nodes = vec![make_node(NodeFixture {
            id: 0,
            comm: 0,
            path: "src/a.rs",
            start_line: 1,
            kind: SymbolKind::Function,
            skel: "pub fn a()",
            body: None,
            closure: vec![],
        })?];
        let scores = vec![1.0_f64];
        let map = format_two_zone_map(&TwoZoneRequest {
            nodes: &nodes,
            edges: &[],
            unseeded_scores: &scores,
            seeded_scores: &scores,
            seed_nodes: &[NodeId(0)],
            token_budget: 500,
            zone_a_ratio: Some(0.40),
        })?;
        // Zone A only uses ~40 tokens (< floor(0.40 * 500) = 200), leaving slack for Zone B.
        assert!(map.zone_a_tokens < 200);
        assert!(map.total_tokens <= 500);
        assert!(map.zone_b_text.starts_with(ZONE_B_HEADER));
        Ok(())
    }

    #[test]
    fn mismatched_score_lengths_return_schema_error() -> Result<(), Box<dyn std::error::Error>> {
        let nodes = vec![make_node(NodeFixture {
            id: 0,
            comm: 0,
            path: "src/a.rs",
            start_line: 1,
            kind: SymbolKind::Function,
            skel: "pub fn a()",
            body: None,
            closure: vec![],
        })?];
        let err = format_two_zone_map(&TwoZoneRequest {
            nodes: &nodes,
            edges: &[],
            unseeded_scores: &[1.0_f64, 2.0_f64],
            seeded_scores: &[1.0_f64],
            seed_nodes: &[],
            token_budget: 200,
            zone_a_ratio: None,
        });
        assert!(err.is_err());
        Ok(())
    }

    #[test]
    fn community_overview_ranking_and_test_symbol_damping_prioritize_production_architecture()
    -> Result<(), Box<dyn std::error::Error>> {
        // Node 0: test harness symbol in Community 0 (`tests/harness.rs`) with higher raw score.
        // Node 1: inline `mod tests` symbol in Community 1 (`src/parser.rs`) with higher raw score.
        // Node 2: production architecture symbol in Community 2 (`src/engine.rs`) with moderate score.
        let nodes = vec![
            PackNode::new(PackNodeSpec {
                node_id: NodeId(0),
                community: CommunityId(0),
                rel_path: RelPath::parse("tests/harness.rs")?,
                line_range: LineRange::new(1, 10)?,
                start_byte: 0,
                blake3_8: "00000000".to_owned(),
                qualified_name: "harness::run_suite".to_owned(),
                kind: SymbolKind::Function,
                skeleton_text: "pub fn run_suite()".to_owned(),
                full_body_text: None,
                signature_type_closure: vec![],
            })?,
            PackNode::new(PackNodeSpec {
                node_id: NodeId(1),
                community: CommunityId(1),
                rel_path: RelPath::parse("src/parser.rs")?,
                line_range: LineRange::new(40, 55)?,
                start_byte: 400,
                blake3_8: "11111111".to_owned(),
                qualified_name: "crate::parser::tests::smoke_test".to_owned(),
                kind: SymbolKind::Function,
                skeleton_text: "fn smoke_test()".to_owned(),
                full_body_text: None,
                signature_type_closure: vec![],
            })?,
            PackNode::new(PackNodeSpec {
                node_id: NodeId(2),
                community: CommunityId(2),
                rel_path: RelPath::parse("src/engine.rs")?,
                line_range: LineRange::new(1, 15)?,
                start_byte: 0,
                blake3_8: "22222222".to_owned(),
                qualified_name: "crate::engine::execute_core".to_owned(),
                kind: SymbolKind::Function,
                skeleton_text: "pub fn execute_core()".to_owned(),
                full_body_text: None,
                signature_type_closure: vec![],
            })?,
        ];

        // Raw score 0.40 on test nodes * 0.15 damping = 0.06 < production node's 0.20!
        let unseeded = [0.40_f64, 0.40_f64, 0.20_f64];
        let tight_map = format_two_zone_map(&TwoZoneRequest {
            nodes: &nodes,
            edges: &[],
            unseeded_scores: &unseeded,
            seeded_scores: &unseeded,
            seed_nodes: &[],
            token_budget: 150,
            zone_a_ratio: Some(0.40_f64),
        })?;
        assert_eq!(
            tight_map.zone_a_selected,
            vec![NodeId(2)],
            "expected production node to beat damped test nodes under tight ZONE_A budget"
        );

        let overview_map = format_two_zone_map(&TwoZoneRequest {
            nodes: &nodes,
            edges: &[],
            unseeded_scores: &unseeded,
            seeded_scores: &unseeded,
            seed_nodes: &[],
            token_budget: 480,
            zone_a_ratio: Some(0.40_f64),
        })?;

        // Community 2 (production, mass 0.20) must render ahead of damped test communities C0/C1 (mass 0.06, tie-broken C0 < C1).
        let c2_pos = overview_map
            .zone_a_text
            .find("# C2:")
            .ok_or("expected # C2: overview line in ZONE_A")?;
        let c0_pos = overview_map
            .zone_a_text
            .find("# C0:")
            .ok_or("expected # C0: overview line in ZONE_A")?;
        let c1_pos = overview_map
            .zone_a_text
            .find("# C1:")
            .ok_or("expected # C1: overview line in ZONE_A")?;
        assert!(
            c2_pos < c0_pos && c0_pos < c1_pos,
            "expected # C2 < # C0 < # C1 in ZONE_A overview:\n{}",
            overview_map.zone_a_text
        );
        Ok(())
    }
}
