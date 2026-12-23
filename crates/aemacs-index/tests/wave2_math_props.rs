#![forbid(unsafe_code)]
//! Wave-2 deterministic `proptest` mathematical invariant suite for `aemacs-index`.
//!
//! Verifies:
//! 1. `CPM`-Leiden empty-graph safety, 50-run shuffled-edge bit-determinism, and
//!    disconnected-component (`G_1 ⊔ G_2`) partition equivalence-class scale invariance.
//! 2. Chiral `PPR` probability-simplex conservation, dangling-mass teleportation,
//!    bipartite oscillation & star-sinkhole damping (`p(u_core) > p(u_log)`),
//!    and bit-identical `f64::to_bits()` reproducibility.
//! 3. `Modified CELF` strict budget adherence across `B ∈ {0, 1, 16, 32, 64, 256, 1024, 4096}`,
//!    `100 %` atomic `signature_type_closure` completeness, valid parseable `[READ_RECIPE]`
//!    deferral, body-upgrade distance locality (`S_0 ∩ V ≠ ∅ ∧ d(S_0, v) ≤ 2`),
//!    and 10-turn strict byte-for-byte `ZONE_A` identity over fixed `.axs` snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use aemacs_index::context::WorkspaceContext;
use aemacs_index::error::AxError;
use aemacs_index::graph::{
    CPM_MAX_GAMMA, CPM_MIN_GAMMA, ChiralCsr, ChiralWeightedEdge, NodeSortKey, PPR_SIMPLEX_SUM_TOL,
    StructuralEdge, cluster_cpm_leiden, cluster_weighted_cpm_leiden, compute_damped_chiral_edges,
    cpm_quality, neumaier_sum,
};
use aemacs_index::pack::recipe::{READ_RECIPE_PREFIX, ReadRecipe};
use aemacs_index::pack::{
    BODY_UPGRADE_MAX_SEED_DISTANCE, MAX_ZONE_A_RATIO, MIN_ZONE_A_RATIO, PackNode, PackNodeSpec,
    TwoZoneMap, TwoZoneRequest, compute_bfs_distances, compute_blake3_8, format_two_zone_map,
    is_callable_kind, is_signature_type_kind,
};
use aemacs_index::store::{INDEX_DIR_NAME, SNAPSHOTS_SUBDIR};
use aemacs_index::tools::contracts::{RepoMapInput, SeedWeight};
use aemacs_index::tools::execute_repo_map;
use aemacs_index::types::{
    CommunityId, EdgeKind, LineRange, NodeId, ProvenanceTier, RelPath, SymbolKind,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

const REQUIRED_BUDGETS: [u32; 8] = [0, 1, 16, 32, 64, 256, 1024, 4096];
const SHUFFLE_RUNS: usize = 50;
const TEN_TURNS: usize = 10;
const PROPTEST_CASES: u32 = 128;

// ---------------------------------------------------------------------------
// Deterministic local helpers (zero external deps, zero network/subprocesses)
// ---------------------------------------------------------------------------

fn deterministic_config(seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases: PROPTEST_CASES,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15_u64);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9_u64);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB_u64);
        z ^ (z >> 31)
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        let len = slice.len();
        if len < 2 {
            return;
        }
        for i in (1..len).rev() {
            let modulus = u64::try_from(i + 1).unwrap_or(1);
            let raw = self.next_u64() % modulus;
            let j = usize::try_from(raw).unwrap_or(0);
            slice.swap(i, j);
        }
    }
}

const fn edge_kind_from_u8(v: u8) -> EdgeKind {
    match v % 6 {
        0 => EdgeKind::Calls,
        1 => EdgeKind::UsesType,
        2 => EdgeKind::Implements,
        3 => EdgeKind::Defines,
        4 => EdgeKind::Imports,
        _ => EdgeKind::ReferencesDoc,
    }
}

const fn tier_from_u8(v: u8) -> ProvenanceTier {
    match v % 3 {
        0 => ProvenanceTier::LspVerified,
        1 => ProvenanceTier::AstExtracted,
        _ => ProvenanceTier::DocReferenced,
    }
}

const fn callable_kind_from_u8(v: u8) -> SymbolKind {
    match v % 4 {
        0 => SymbolKind::Function,
        1 => SymbolKind::Method,
        2 => SymbolKind::Defn,
        _ => SymbolKind::Macro,
    }
}

const fn type_kind_from_u8(v: u8) -> SymbolKind {
    match v % 4 {
        0 => SymbolKind::Struct,
        1 => SymbolKind::Enum,
        2 => SymbolKind::Trait,
        _ => SymbolKind::TypeAlias,
    }
}

fn make_rel_path(path: &str) -> Result<RelPath, AxError> {
    RelPath::parse(path)
}

fn make_node_keys(count: u32, file_ids: &[u32], prefix: &str) -> Result<Vec<NodeSortKey>, AxError> {
    let mut keys = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    for idx in 0..count {
        let f_id = usize::try_from(idx)
            .ok()
            .and_then(|i| file_ids.get(i).copied())
            .unwrap_or(0);
        let rel_path = make_rel_path(&format!("src/{prefix}_f{f_id:03}.rs"))?;
        keys.push(NodeSortKey {
            rel_path,
            symbol_name: format!("{prefix}_sym_{idx:03}"),
            start_byte: idx.saturating_mul(32),
        });
    }
    Ok(keys)
}

/// Maps any sequence of community labels onto canonical first-appearance
/// equivalence-class identifiers so partitions can be compared strictly up to
/// label permutation.
fn canonical_partition(labels: &[CommunityId]) -> Vec<usize> {
    let mut remap: BTreeMap<CommunityId, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(labels.len());
    for &label in labels {
        let next_id = remap.len();
        let canonical = *remap.entry(label).or_insert(next_id);
        out.push(canonical);
    }
    out
}

fn f64_bits(values: &[f64]) -> Vec<u64> {
    values.iter().copied().map(f64::to_bits).collect()
}

const fn structural_edge_from_raw(raw: (u32, u32, u8, u8), n: u32) -> StructuralEdge {
    StructuralEdge {
        from: NodeId(raw.0 % n),
        to: NodeId(raw.1 % n),
        kind: edge_kind_from_u8(raw.2),
        tier: tier_from_u8(raw.3),
    }
}

fn make_weighted_edges_with_offset(
    raw_edges: &[(u32, u32, u8, u8)],
    n: u32,
    file_count: u32,
    node_files: &[u32],
    offset: u32,
) -> Result<Vec<ChiralWeightedEdge>, AxError> {
    let edges: Vec<StructuralEdge> = raw_edges
        .iter()
        .map(|&raw| structural_edge_from_raw(raw, n))
        .collect();
    let weighted = compute_damped_chiral_edges(n, file_count, node_files, &edges)?;
    Ok(weighted
        .into_iter()
        .map(|e| ChiralWeightedEdge {
            from: NodeId(e.from.0.saturating_add(offset)),
            to: NodeId(e.to.0.saturating_add(offset)),
            weight: e.weight,
        })
        .collect())
}

fn node_header_marker(node: &PackNode) -> String {
    format!(
        "// {}:{}-{} [",
        node.rel_path.as_str(),
        node.line_range.start_line,
        node.line_range.end_line,
    )
}

fn node_qualified_header(node: &PackNode) -> String {
    format!("] {}\n", node.qualified_name)
}

fn text_contains_node(text: &str, node: &PackNode) -> bool {
    let prefix = node_header_marker(node);
    let suffix = node_qualified_header(node);
    text.lines()
        .any(|line| line.starts_with(&prefix) && line.ends_with(suffix.trim_end_matches('\n')))
}

fn assert_simplex_and_finite(scores: &[f64], node_count: usize) -> Result<(), TestCaseError> {
    prop_assert_eq!(scores.len(), node_count);
    if node_count == 0 {
        return Ok(());
    }
    for (idx, &p) in scores.iter().enumerate() {
        prop_assert!(!p.is_nan(), "score[{idx}] is NaN");
        prop_assert!(!p.is_infinite(), "score[{idx}] is infinite");
        prop_assert!(p >= 0.0_f64, "score[{idx}] = {p} < 0.0");
    }
    let sum = neumaier_sum(scores);
    let err = (sum - 1.0_f64).abs();
    prop_assert!(
        err <= PPR_SIMPLEX_SUM_TOL,
        "simplex sum drifted: sum={sum:.12}, |sum-1|={err:.3e} > {PPR_SIMPLEX_SUM_TOL:.1e}"
    );
    Ok(())
}

fn assert_valid_read_recipe_line(
    line: &str,
    by_path_symbol: &BTreeMap<(String, String), &PackNode>,
) -> Result<(), TestCaseError> {
    prop_assert!(
        line.starts_with(READ_RECIPE_PREFIX),
        "recipe missing prefix: {line}"
    );
    let parsed = ReadRecipe::parse_line(line)
        .map_err(|e| TestCaseError::fail(format!("failed to parse recipe '{line}': {e}")))?;
    let key = (parsed.path.as_str().to_owned(), parsed.symbol.clone());
    let Some(node) = by_path_symbol.get(&key) else {
        return Err(TestCaseError::fail(format!(
            "recipe references unknown node path='{}' symbol='{}'",
            key.0, key.1
        )));
    };
    prop_assert_eq!(parsed.range, node.line_range);
    prop_assert_eq!(parsed.blake3_8.as_str(), node.blake3_8.as_str());
    Ok(())
}

fn assert_signature_type_closure(
    map: &TwoZoneMap,
    nodes: &[PackNode],
) -> Result<(), TestCaseError> {
    let zone_a_set: BTreeSet<NodeId> = map.zone_a_selected.iter().copied().collect();
    let selected_all: BTreeSet<NodeId> = map
        .zone_a_selected
        .iter()
        .chain(map.zone_b_selected.iter())
        .copied()
        .collect();
    let node_by_id: BTreeMap<NodeId, &PackNode> = nodes.iter().map(|n| (n.node_id, n)).collect();

    for node in nodes {
        if !is_callable_kind(node.kind) {
            continue;
        }
        let selected_in_zone_a = zone_a_set.contains(&node.node_id);
        let selected_in_zone_b = map.zone_b_selected.contains(&node.node_id);
        let rendered_in_zone_a = text_contains_node(&map.zone_a_text, node);
        let rendered_in_zone_b = text_contains_node(&map.zone_b_text, node);

        for &dep_id in &node.signature_type_closure {
            let Some(dep) = node_by_id.get(&dep_id) else {
                continue;
            };
            if !is_signature_type_kind(dep.kind) {
                continue;
            }
            if selected_in_zone_a {
                prop_assert!(
                    zone_a_set.contains(&dep_id),
                    "Zone-A callable {:?} missing closure type {:?} in zone_a_selected",
                    node.node_id,
                    dep_id
                );
            }
            if selected_in_zone_b {
                prop_assert!(
                    selected_all.contains(&dep_id),
                    "Zone-B callable {:?} missing closure type {:?} in selected set",
                    node.node_id,
                    dep_id
                );
            }
            if rendered_in_zone_a {
                prop_assert!(
                    text_contains_node(&map.zone_a_text, dep),
                    "Zone-A text renders callable {:?} without closure stub {:?}",
                    node.node_id,
                    dep_id
                );
            }
            if rendered_in_zone_b {
                prop_assert!(
                    text_contains_node(&map.zone_a_text, dep)
                        || text_contains_node(&map.zone_b_text, dep),
                    "Zone-B text renders callable {:?} without closure stub {:?} in ZONE_A or ZONE_B",
                    node.node_id,
                    dep_id
                );
            }
        }
    }
    Ok(())
}

fn assert_body_upgrade_locality(
    map: &TwoZoneMap,
    nodes: &[PackNode],
    edges: &[(NodeId, NodeId)],
    seed_nodes: &[NodeId],
) -> Result<(), TestCaseError> {
    let distances = compute_bfs_distances(nodes.len(), edges, seed_nodes);
    let has_in_graph_seed = distances.iter().any(Option::is_some);
    if !has_in_graph_seed {
        prop_assert!(
            map.upgraded_bodies.is_empty(),
            "upgraded_bodies must be empty when S_0 ∩ V == ∅"
        );
        prop_assert!(!map.zone_b_text.contains(":full]"));
        prop_assert!(!map.zone_b_text.contains("BODY_MARKER_"));
    }

    let upgrade_set: BTreeSet<NodeId> = map.upgraded_bodies.iter().copied().collect();
    for &up_id in &upgrade_set {
        let idx = usize::try_from(up_id.0).unwrap_or(usize::MAX);
        let dist = distances.get(idx).copied().flatten();
        prop_assert!(
            dist.is_some_and(|d| d <= BODY_UPGRADE_MAX_SEED_DISTANCE),
            "upgraded node {:?} has invalid seed distance {dist:?}",
            up_id
        );
    }

    for node in nodes {
        let idx = usize::try_from(node.node_id.0).unwrap_or(usize::MAX);
        let dist = distances.get(idx).copied().flatten();
        let allowed = dist.is_some_and(|d| d <= BODY_UPGRADE_MAX_SEED_DISTANCE);
        let marker = format!("BODY_MARKER_{:03}", node.node_id.0);
        if !allowed {
            prop_assert!(
                !map.zone_b_text.contains(&marker),
                "forbidden body {marker} rendered for node with distance {dist:?}"
            );
        }
    }
    Ok(())
}

fn assert_two_zone_invariants(
    map: &TwoZoneMap,
    nodes: &[PackNode],
    edges: &[(NodeId, NodeId)],
    seed_nodes: &[NodeId],
    budget: u32,
) -> Result<(), TestCaseError> {
    // 1. Exact token accounting and strict hard budget bound.
    prop_assert_eq!(
        map.zone_a_tokens.saturating_add(map.zone_b_tokens),
        map.total_tokens
    );
    prop_assert!(
        map.total_tokens <= budget,
        "total_tokens {} exceeded budget {budget}",
        map.total_tokens
    );
    let expected_hash = compute_blake3_8(&map.zone_a_text);
    prop_assert_eq!(map.zone_a_blake3_8.as_str(), expected_hash.as_str());

    // 2. Zero body or recipe leakage inside ZONE_A.
    prop_assert!(!map.zone_a_text.contains(":full]"));
    prop_assert!(!map.zone_a_text.contains("BODY_MARKER_"));
    prop_assert!(!map.zone_a_text.contains(READ_RECIPE_PREFIX));

    // 3. Valid parseable [READ_RECIPE] pointers everywhere they appear.
    let by_path_symbol: BTreeMap<(String, String), &PackNode> = nodes
        .iter()
        .map(|n| {
            (
                (n.rel_path.as_str().to_owned(), n.qualified_name.clone()),
                n,
            )
        })
        .collect();
    for recipe in &map.read_recipes {
        assert_valid_read_recipe_line(recipe, &by_path_symbol)?;
    }
    for line in map.zone_b_text.lines() {
        if line.starts_with(READ_RECIPE_PREFIX) {
            assert_valid_read_recipe_line(line, &by_path_symbol)?;
        }
    }

    // 4. Atomic 100% signature_type_closure completeness for rendered callables.
    assert_signature_type_closure(map, nodes)?;

    // 5. Verbatim bodies ONLY when S_0 ∩ V != ∅ and d(S_0, v) <= 2.
    assert_body_upgrade_locality(map, nodes, edges, seed_nodes)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Property 1: CPM-Leiden Determinism, Empty Graph & Disconnected Scale-Inv.
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(deterministic_config(0x4158_3031_365F_5031_u64))]

    #[test]
    fn prop_cpm_leiden_empty_graph_and_50_shuffled_runs_are_bit_identical(
        gamma in CPM_MIN_GAMMA..=CPM_MAX_GAMMA,
        node_count in 1_u32..=120_u32,
        file_seed in prop::collection::vec(0_u32..=40_u32, 0..=120),
        raw_edges in prop::collection::vec(
            (0_u32..120_u32, 0_u32..120_u32, 0_u8..6_u8, 0_u8..3_u8),
            0..=120,
        ),
        shuffle_seed in any::<u64>(),
    ) {
        // Empty graph invariant (|V| == 0 => C == ∅).
        let empty_res = cluster_cpm_leiden(0, 0, &[], &[], &[], gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(empty_res.assignments.is_empty());
        prop_assert_eq!(empty_res.community_count, 0);
        prop_assert_eq!(empty_res.quality.to_bits(), 0.0_f64.to_bits());
        prop_assert_eq!(empty_res.passes_run, 0);

        let empty_weighted = cluster_weighted_cpm_leiden(0, &[], &[], gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(empty_weighted, empty_res);

        // Build multigraph with node_count in [1, 120].
        let n_usize = usize::try_from(node_count).unwrap_or(1);
        let max_files = (node_count / 3).max(1);
        let node_files: Vec<u32> = (0..n_usize)
            .map(|i| file_seed.get(i).copied().unwrap_or(0) % max_files)
            .collect();
        let file_count = node_files.iter().copied().max().unwrap_or(0).saturating_add(1);
        let node_keys = make_node_keys(node_count, &node_files, "g")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let base_edges: Vec<StructuralEdge> = raw_edges
            .iter()
            .map(|&raw| structural_edge_from_raw(raw, node_count))
            .collect();

        let baseline = cluster_cpm_leiden(
            node_count,
            file_count,
            &node_files,
            &base_edges,
            &node_keys,
            gamma,
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(baseline.assignments.len(), n_usize);

        // 50 repeated runs over shuffled input edge presentation order.
        let mut rng = SplitMix64::new(shuffle_seed);
        let mut shuffled = base_edges;
        for run in 0..SHUFFLE_RUNS {
            rng.shuffle(&mut shuffled);
            let current = cluster_cpm_leiden(
                node_count,
                file_count,
                &node_files,
                &shuffled,
                &node_keys,
                gamma,
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(
                &current.assignments,
                &baseline.assignments,
                "CommunityId assignments diverged on shuffle run {}",
                run
            );
            prop_assert_eq!(current.community_count, baseline.community_count);
            prop_assert_eq!(current.quality.to_bits(), baseline.quality.to_bits());
            prop_assert_eq!(current.passes_run, baseline.passes_run);
        }
    }

    #[test]
    fn prop_cpm_leiden_disconnected_component_scale_invariance(
        gamma in CPM_MIN_GAMMA..=CPM_MAX_GAMMA,
        n1 in 1_u32..=60_u32,
        n2 in 1_u32..=60_u32,
        f1_raw in prop::collection::vec(0_u32..=20_u32, 0..=60),
        f2_raw in prop::collection::vec(0_u32..=20_u32, 0..=60),
        e1_raw in prop::collection::vec(
            (0_u32..60_u32, 0_u32..60_u32, 0_u8..6_u8, 0_u8..3_u8),
            0..=140,
        ),
        e2_raw in prop::collection::vec(
            (0_u32..60_u32, 0_u32..60_u32, 0_u8..6_u8, 0_u8..3_u8),
            0..=140,
        ),
    ) {
        let n1_usize = usize::try_from(n1).unwrap_or(1);
        let n2_usize = usize::try_from(n2).unwrap_or(1);

        let files1: Vec<u32> = (0..n1_usize)
            .map(|i| f1_raw.get(i).copied().unwrap_or(0) % n1.max(1))
            .collect();
        let files2: Vec<u32> = (0..n2_usize)
            .map(|i| f2_raw.get(i).copied().unwrap_or(0) % n2.max(1))
            .collect();
        let fc1 = files1.iter().copied().max().unwrap_or(0).saturating_add(1);
        let fc2 = files2.iter().copied().max().unwrap_or(0).saturating_add(1);

        let keys1 = make_node_keys(n1, &files1, "a")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let keys2 = make_node_keys(n2, &files2, "b")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Pre-damped weighted CPM-Leiden: exact G_1 ⊔ G_2 invariance.
        let w1 = make_weighted_edges_with_offset(&e1_raw, n1, fc1, &files1, 0)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let w2 = make_weighted_edges_with_offset(&e2_raw, n2, fc2, &files2, 0)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let w2_shifted = make_weighted_edges_with_offset(&e2_raw, n2, fc2, &files2, n1)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let mut w_union = Vec::with_capacity(w1.len().saturating_add(w2_shifted.len()));
        w_union.extend_from_slice(&w1);
        w_union.extend_from_slice(&w2_shifted);

        let mut keys_union = Vec::with_capacity(keys1.len().saturating_add(keys2.len()));
        keys_union.extend_from_slice(&keys1);
        keys_union.extend_from_slice(&keys2);

        let res1 = cluster_weighted_cpm_leiden(n1, &w1, &keys1, gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let res2 = cluster_weighted_cpm_leiden(n2, &w2, &keys2, gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let res_union = cluster_weighted_cpm_leiden(n1 + n2, &w_union, &keys_union, gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        prop_assert_eq!(
            canonical_partition(&res1.assignments),
            canonical_partition(&res_union.assignments[..n1_usize]),
            "G_1 internal partition equivalence classes drifted after union with G_2"
        );
        prop_assert_eq!(
            canonical_partition(&res2.assignments),
            canonical_partition(&res_union.assignments[n1_usize..]),
            "G_2 internal partition equivalence classes drifted after union with G_1"
        );
        prop_assert_eq!(
            res_union.community_count,
            res1.community_count.saturating_add(res2.community_count)
        );

        let q1 = cpm_quality(n1, &w1, &res1.assignments, gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let q2 = cpm_quality(n2, &w2, &res2.assignments, gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let q_union = cpm_quality(n1 + n2, &w_union, &res_union.assignments, gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            (q_union - (q1 + q2)).abs() <= 1e-9_f64,
            "CPM quality not additive across disjoint union: {q_union} vs {}",
            q1 + q2
        );

        // 2. End-to-end cluster_cpm_leiden with shared fixed file_count: also strictly invariant.
        let shared_fc = fc1.max(fc2);
        let se1: Vec<StructuralEdge> = e1_raw
            .iter()
            .map(|&raw| structural_edge_from_raw(raw, n1))
            .collect();
        let se2: Vec<StructuralEdge> = e2_raw
            .iter()
            .map(|&raw| structural_edge_from_raw(raw, n2))
            .collect();
        let mut se_union = se1.clone();
        se_union.extend(se2.iter().map(|e| StructuralEdge {
            from: NodeId(e.from.0.saturating_add(n1)),
            to: NodeId(e.to.0.saturating_add(n1)),
            kind: e.kind,
            tier: e.tier,
        }));
        let mut files_union = files1.clone();
        files_union.extend_from_slice(&files2);

        let full1 = cluster_cpm_leiden(n1, shared_fc, &files1, &se1, &keys1, gamma)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let full_union = cluster_cpm_leiden(
            n1 + n2,
            shared_fc,
            &files_union,
            &se_union,
            &keys_union,
            gamma,
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            canonical_partition(&full1.assignments),
            canonical_partition(&full_union.assignments[..n1_usize])
        );
    }
}

// ---------------------------------------------------------------------------
// Property 2: Chiral PPR Probability Simplex, Dangling Mass & Sinkhole Damping
// ---------------------------------------------------------------------------

fn seed_weight_strategy() -> impl Strategy<Value = f64> {
    prop::num::f64::ANY
}

proptest! {
    #![proptest_config(deterministic_config(0x4158_3031_365F_5032_u64))]

    #[test]
    fn prop_chiral_ppr_simplex_dangling_and_determinism(
        node_count in 0_u32..=80_u32,
        file_seed in prop::collection::vec(0_u32..=30_u32, 0..=80),
        raw_edges in prop::collection::vec(
            (0_u32..80_u32, 0_u32..80_u32, 0_u8..6_u8, 0_u8..3_u8),
            0..=240,
        ),
        raw_seeds in prop::collection::vec(
            (0_u32..100_u32, seed_weight_strategy()),
            0..=30,
        ),
    ) {
        let n_usize = usize::try_from(node_count).unwrap_or(0);
        let node_files: Vec<u32> = (0..n_usize)
            .map(|i| file_seed.get(i).copied().unwrap_or(0) % node_count.max(1))
            .collect();
        let file_count = if node_count == 0 {
            0
        } else {
            node_files.iter().copied().max().unwrap_or(0).saturating_add(1)
        };
        let edges: Vec<StructuralEdge> = if node_count == 0 {
            Vec::new()
        } else {
            raw_edges
                .iter()
                .map(|&raw| structural_edge_from_raw(raw, node_count))
                .collect()
        };

        let csr = ChiralCsr::from_edges(node_count, file_count, &node_files, &edges)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Build arbitrary seeds including unmatched IDs, zero/negative/NaN/Inf weights.
        let seeds: Vec<(NodeId, f64)> = raw_seeds
            .iter()
            .map(|&(id, w)| (NodeId(id), w))
            .collect();

        // 1. Seeded PPR.
        let seeded_1 = csr.solve_ppr(&seeds);
        let seeded_2 = csr.solve_ppr(&seeds);
        assert_simplex_and_finite(&seeded_1.scores, n_usize)?;
        prop_assert!(seeded_1.residual_l1.is_finite() && seeded_1.residual_l1 >= 0.0_f64);
        prop_assert_eq!(f64_bits(&seeded_1.scores), f64_bits(&seeded_2.scores));
        prop_assert_eq!(seeded_1.iterations, seeded_2.iterations);
        prop_assert_eq!(seeded_1.residual_l1.to_bits(), seeded_2.residual_l1.to_bits());

        // 2. Empty seed set (unseeded global PPR).
        let unseeded_1 = csr.solve_unseeded();
        let unseeded_2 = csr.solve_ppr(&[]);
        assert_simplex_and_finite(&unseeded_1.scores, n_usize)?;
        prop_assert_eq!(f64_bits(&unseeded_1.scores), f64_bits(&unseeded_2.scores));

        // 3. Unmatched-only seed set falls back cleanly onto the simplex.
        let unmatched = [(NodeId(node_count.saturating_add(7)), 3.0_f64)];
        let unmatched_res = csr.solve_ppr(&unmatched);
        assert_simplex_and_finite(&unmatched_res.scores, n_usize)?;
        prop_assert_eq!(f64_bits(&unmatched_res.scores), f64_bits(&unseeded_1.scores));

        // 4. All-dangling graph (|E| == 0, D == V).
        let dangling_csr = ChiralCsr::from_edges(node_count, file_count, &node_files, &[])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(dangling_csr.dangling_count(), n_usize);
        let dangling_res = dangling_csr.solve_ppr(&seeds);
        assert_simplex_and_finite(&dangling_res.scores, n_usize)?;

        // 5. Bipartite oscillation graph (even/odd two-cycle oscillation).
        if node_count >= 2 {
            let mut bip_edges = Vec::new();
            let half = node_count / 2;
            for left in 0..half {
                let right = half + (left % (node_count - half));
                bip_edges.push(ChiralWeightedEdge {
                    from: NodeId(left),
                    to: NodeId(right),
                    weight: 1.0_f64,
                });
                bip_edges.push(ChiralWeightedEdge {
                    from: NodeId(right),
                    to: NodeId(left),
                    weight: 1.0_f64,
                });
            }
            let bip_csr = ChiralCsr::from_weighted_edges(node_count, &bip_edges)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let bip_res_1 = bip_csr.solve_ppr(&[(NodeId(0), 1.0_f64)]);
            let bip_res_2 = bip_csr.solve_ppr(&[(NodeId(0), 1.0_f64)]);
            assert_simplex_and_finite(&bip_res_1.scores, n_usize)?;
            prop_assert_eq!(f64_bits(&bip_res_1.scores), f64_bits(&bip_res_2.scores));
        }
    }

    #[test]
    fn prop_chiral_ppr_star_sinkhole_is_damped_below_core_orchestrator(
        leaf_files in 25_u32..=60_u32,
        core_size in 4_u32..=7_u32,
    ) {
        // Node 0: u_log (utility logger called by >= 95% of all files).
        // Nodes 1..=core_size: cohesive core cluster with Node 1 = u_core orchestrator.
        // Nodes (core_size + 1)..(core_size + 1 + leaf_files): leaf callers belonging
        // to realistic modules (so each leaf also calls a local domain sibling while
        // referencing u_log; on pure out-degree-1 leaves, row normalization cancels any
        // target-side multiplicative damping identically).
        let u_log = NodeId(0);
        let u_core = NodeId(1);
        let core_end = 1 + core_size;
        let total_nodes = core_end + leaf_files;

        let mut node_files = Vec::with_capacity(usize::try_from(total_nodes).unwrap_or(0));
        for idx in 0..total_nodes {
            node_files.push(idx);
        }
        let file_count = total_nodes;

        let mut edges = Vec::new();
        for leaf in core_end..total_nodes {
            edges.push(StructuralEdge {
                from: NodeId(leaf),
                to: u_log,
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            });
            // Intra-module domain neighbor ring so leaves have realistic out-degree >= 2.
            let next_leaf = if leaf + 1 < total_nodes {
                leaf + 1
            } else {
                core_end
            };
            edges.push(StructuralEdge {
                from: NodeId(leaf),
                to: NodeId(next_leaf),
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            });
        }
        for core_node in 1..core_end {
            edges.push(StructuralEdge {
                from: NodeId(core_node),
                to: u_log,
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::AstExtracted,
            });
        }

        // Cohesive core orchestrator cluster: u_core coordinates all core peers.
        for peer in 2..core_end {
            edges.push(StructuralEdge {
                from: u_core,
                to: NodeId(peer),
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            });
            edges.push(StructuralEdge {
                from: NodeId(peer),
                to: u_core,
                kind: EdgeKind::UsesType,
                tier: ProvenanceTier::LspVerified,
            });
            let next_peer = if peer + 1 < core_end { peer + 1 } else { 2 };
            edges.push(StructuralEdge {
                from: NodeId(peer),
                to: NodeId(next_peer),
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            });
        }

        let csr = ChiralCsr::from_edges(total_nodes, file_count, &node_files, &edges)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let res_1 = csr.solve_unseeded();
        let res_2 = csr.solve_unseeded();

        assert_simplex_and_finite(&res_1.scores, usize::try_from(total_nodes).unwrap_or(0))?;
        prop_assert_eq!(f64_bits(&res_1.scores), f64_bits(&res_2.scores));

        let p_log = res_1.scores[0];
        let p_core = res_1.scores[1];
        prop_assert!(
            p_core > p_log,
            "sinkhole damping failed: p(u_core)={p_core:.6} <= p(u_log)={p_log:.6} (leaf_files={leaf_files}, core_size={core_size})"
        );
    }
}

// ---------------------------------------------------------------------------
// Property 3: Modified CELF Budget, Closure, Recipes, Bodies & 10-Turn ZONE_A
// ---------------------------------------------------------------------------

type PackGraph = (Vec<PackNode>, Vec<(NodeId, NodeId)>);

fn build_pack_graph(
    n_types: usize,
    n_callables: usize,
    raw_closures: &[Vec<u8>],
    raw_edges: &[(u8, u8)],
    raw_communities: &[u8],
) -> Result<PackGraph, AxError> {
    let total = n_types + n_callables;
    let mut nodes = Vec::with_capacity(total);

    // Type stubs occupy 0..n_types.
    for i in 0..n_types {
        let i_u32 = u32::try_from(i).unwrap_or(0);
        let comm = u32::from(raw_communities.get(i).copied().unwrap_or(0) % 4);
        let kind = type_kind_from_u8(u8::try_from(i % 4).unwrap_or(0));
        let line_start = i_u32.saturating_mul(10).saturating_add(1);
        let digest = format!(
            "{:08x}",
            i_u32.wrapping_mul(0x9E37_79B9_u32).wrapping_add(1)
        );
        nodes.push(PackNode::new(PackNodeSpec {
            node_id: NodeId(i_u32),
            community: CommunityId(comm),
            rel_path: make_rel_path(&format!("src/types_{:02}.rs", i % 3))?,
            line_range: LineRange {
                start_line: line_start,
                end_line: line_start.saturating_add(4),
            },
            start_byte: i_u32.saturating_mul(64),
            blake3_8: digest,
            qualified_name: format!("types::Type{i:02}"),
            kind,
            skeleton_text: format!("pub struct Type{i:02} {{ pub id: u64 }}"),
            full_body_text: None,
            signature_type_closure: Vec::new(),
        })?);
    }

    // Callables occupy n_types..total with distinct BODY_MARKER_XXX bodies.
    for c in 0..n_callables {
        let idx = n_types + c;
        let idx_u32 = u32::try_from(idx).unwrap_or(0);
        let comm = u32::from(raw_communities.get(idx).copied().unwrap_or(0) % 4);
        let kind = callable_kind_from_u8(u8::try_from(c % 4).unwrap_or(0));
        let line_start = idx_u32.saturating_mul(20).saturating_add(1);
        let digest = format!(
            "{:08x}",
            idx_u32.wrapping_mul(0x85EB_CA6B_u32).wrapping_add(7)
        );
        let mut closure: Vec<NodeId> = if n_types == 0 {
            Vec::new()
        } else {
            raw_closures.get(c).map_or_default(|list| {
                list.iter()
                    .map(|&t| NodeId(u32::from(t) % u32::try_from(n_types).unwrap_or(1)))
                    .collect()
            })
        };
        closure.sort_unstable();
        closure.dedup();
        let skel = format!(
            "pub fn call_{c:02}(x: u64) -> u64 {{ /* L{line_start}-L{} */ }}",
            line_start + 12
        );
        let full = format!(
            "pub fn call_{c:02}(x: u64) -> u64 {{\n    // BODY_MARKER_{idx_u32:03}\n    let y = x.wrapping_mul({idx_u32} + 3);\n    y ^ 0x55aa\n}}"
        );
        nodes.push(PackNode::new(PackNodeSpec {
            node_id: NodeId(idx_u32),
            community: CommunityId(comm),
            rel_path: make_rel_path(&format!("src/mod_{:02}.rs", c % 4))?,
            line_range: LineRange {
                start_line: line_start,
                end_line: line_start.saturating_add(12),
            },
            start_byte: idx_u32.saturating_mul(128),
            blake3_8: digest,
            qualified_name: format!("mod_{:02}::call_{c:02}", c % 4),
            kind,
            skeleton_text: skel,
            full_body_text: Some(full),
            signature_type_closure: closure,
        })?);
    }

    let total_u32 = u32::try_from(total).unwrap_or(1);
    let mut edges: Vec<(NodeId, NodeId)> = raw_edges
        .iter()
        .map(|&(u, v)| {
            (
                NodeId(u32::from(u) % total_u32),
                NodeId(u32::from(v) % total_u32),
            )
        })
        .collect();
    edges.sort_unstable();
    edges.dedup();

    Ok((nodes, edges))
}

fn solve_scores_for_pack(
    nodes: &[PackNode],
    edges: &[(NodeId, NodeId)],
    seed_nodes: &[NodeId],
) -> Result<(Vec<f64>, Vec<f64>), AxError> {
    let n = u32::try_from(nodes.len()).unwrap_or(0);
    let node_files: Vec<u32> = (0..n).map(|i| i % n.max(1)).collect();
    let struct_edges: Vec<StructuralEdge> = edges
        .iter()
        .map(|&(from, to)| StructuralEdge {
            from,
            to,
            kind: EdgeKind::Calls,
            tier: ProvenanceTier::LspVerified,
        })
        .collect();
    let csr = ChiralCsr::from_edges(n, n.max(1), &node_files, &struct_edges)?;
    let unseeded = csr.solve_unseeded().scores;
    let seed_weights: Vec<(NodeId, f64)> = seed_nodes.iter().map(|&id| (id, 1.0_f64)).collect();
    let seeded = csr.solve_ppr(&seed_weights).scores;
    Ok((unseeded, seeded))
}

proptest! {
    #![proptest_config(deterministic_config(0x4158_3031_365F_5033_u64))]

    #[test]
    fn prop_celf_budget_closure_recipes_locality_and_10_turn_zone_a_identity(
        n_types in 1_usize..=5_usize,
        n_callables in 4_usize..=11_usize,
        raw_closures in prop::collection::vec(prop::collection::vec(0_u8..5_u8, 0..=2), 0..=11),
        raw_edges in prop::collection::vec((0_u8..16_u8, 0_u8..16_u8), 0..=32),
        raw_communities in prop::collection::vec(0_u8..4_u8, 0..=16),
        ratio in MIN_ZONE_A_RATIO..=MAX_ZONE_A_RATIO,
        turn_budget_idx in 0_usize..3_usize,
    ) {
        let (nodes, edges) = build_pack_graph(
            n_types,
            n_callables,
            &raw_closures,
            &raw_edges,
            &raw_communities,
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let n_total = nodes.len();
        let n_u32 = u32::try_from(n_total).unwrap_or(1);

        // Precompute unseeded backbone score vector once for this snapshot.
        let (unseeded, _) = solve_scores_for_pack(&nodes, &edges, &[])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. Strict budget adherence across all required budgets B ∈ {0,1,16,32,64,256,1024,4096}.
        let probe_seed = [NodeId(n_u32.saturating_sub(1))];
        let (_, probe_seeded) = solve_scores_for_pack(&nodes, &edges, &probe_seed)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        for &budget in &REQUIRED_BUDGETS {
            let map = format_two_zone_map(&TwoZoneRequest {
                nodes: &nodes,
                edges: &edges,
                unseeded_scores: &unseeded,
                seeded_scores: &probe_seeded,
                seed_nodes: &probe_seed,
                token_budget: budget,
                zone_a_ratio: Some(ratio),
            })
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            assert_two_zone_invariants(&map, &nodes, &edges, &probe_seed, budget)?;
            if budget == 0 {
                prop_assert_eq!(map.total_tokens, 0);
                prop_assert!(!map.read_recipes.is_empty());
            }
        }

        // 2. 10 disjoint task seed sets S_0^(0)..S_0^(9) at fixed B >= 128 and fixed zone_a_ratio.
        let turn_budgets = [256_u32, 1024_u32, 4096_u32];
        let fixed_budget = turn_budgets[turn_budget_idx];
        let mut baseline_zone_a_bytes: Option<Vec<u8>> = None;
        let mut baseline_zone_a_hash: Option<String> = None;

        for turn in 0..TEN_TURNS {
            let seed_vec: Vec<NodeId> = match turn {
                // Turn 0: empty seed set (S_0 = ∅).
                0 => Vec::new(),
                // Turn 1: unmatched seed outside V (S_0 ∩ V = ∅).
                1 => vec![NodeId(n_u32.saturating_add(999))],
                // Turns 2..10: disjoint single-node task seeds cycling across V.
                t => {
                    let target = u32::try_from((t - 2) % n_total).unwrap_or(0);
                    vec![NodeId(target)]
                }
            };
            let (_, seeded) = solve_scores_for_pack(&nodes, &edges, &seed_vec)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;

            let map = format_two_zone_map(&TwoZoneRequest {
                nodes: &nodes,
                edges: &edges,
                unseeded_scores: &unseeded,
                seeded_scores: &seeded,
                seed_nodes: &seed_vec,
                token_budget: fixed_budget,
                zone_a_ratio: Some(ratio),
            })
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

            assert_two_zone_invariants(&map, &nodes, &edges, &seed_vec, fixed_budget)?;

            let zone_a_bytes = map.zone_a_text.as_bytes().to_vec();
            if let (Some(expected_bytes), Some(expected_hash)) =
                (&baseline_zone_a_bytes, &baseline_zone_a_hash)
            {
                prop_assert_eq!(
                    zone_a_bytes.as_slice(),
                    expected_bytes.as_slice(),
                    "ZONE_A bytes drifted on turn {} (budget={}, ratio={:.4})",
                    turn,
                    fixed_budget,
                    ratio
                );
                prop_assert_eq!(
                    map.zone_a_blake3_8.as_str(),
                    expected_hash.as_str(),
                    "ZONE_A blake3_8 drifted on turn {}",
                    turn
                );
            } else {
                baseline_zone_a_bytes = Some(zone_a_bytes);
                baseline_zone_a_hash = Some(map.zone_a_blake3_8);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// End-to-end frozen .axs snapshot: 10-turn ZONE_A byte identity & budgets
// ---------------------------------------------------------------------------

fn write_fixture_workspace(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir)?;

    let files: [(&str, &str); 10] = [
        (
            "types.rs",
            "pub struct PacketHeader {\n    pub magic: u32,\n    pub length: u32,\n}\n\npub enum RouteMode {\n    Direct,\n    Relay,\n}\n",
        ),
        (
            "codec.rs",
            "use crate::types::PacketHeader;\n\npub fn encode_header(hdr: &PacketHeader) -> u64 {\n    (u64::from(hdr.magic) << 32) | u64::from(hdr.length)\n}\n",
        ),
        (
            "router.rs",
            "use crate::types::{PacketHeader, RouteMode};\nuse crate::codec::encode_header;\n\npub fn dispatch_packet(hdr: &PacketHeader, mode: RouteMode) -> u64 {\n    let base = encode_header(hdr);\n    match mode {\n        RouteMode::Direct => base,\n        RouteMode::Relay => base ^ 0x55,\n    }\n}\n",
        ),
        (
            "validator.rs",
            "use crate::types::PacketHeader;\n\npub fn check_magic(hdr: &PacketHeader) -> bool {\n    hdr.magic == 0x4158_5331\n}\n",
        ),
        (
            "metrics.rs",
            "pub struct Counter {\n    pub hits: u64,\n}\n\npub fn record_hit(counter: &mut Counter) -> u64 {\n    counter.hits = counter.hits.saturating_add(1);\n    counter.hits\n}\n",
        ),
        (
            "scheduler.rs",
            "use crate::metrics::{Counter, record_hit};\n\npub fn schedule_tick(counter: &mut Counter, slot: u32) -> u64 {\n    record_hit(counter).saturating_add(u64::from(slot))\n}\n",
        ),
        (
            "audit.rs",
            "use crate::validator::check_magic;\nuse crate::types::PacketHeader;\n\npub fn verify_frame(hdr: &PacketHeader) -> u8 {\n    if check_magic(hdr) { 1 } else { 0 }\n}\n",
        ),
        (
            "planner.rs",
            "use crate::router::dispatch_packet;\nuse crate::types::{PacketHeader, RouteMode};\n\npub fn plan_route(hdr: &PacketHeader) -> u64 {\n    dispatch_packet(hdr, RouteMode::Direct)\n}\n",
        ),
        (
            "storage.rs",
            "pub struct RecordSlot {\n    pub id: u32,\n}\n\npub fn read_slot(slot: &RecordSlot) -> u32 {\n    slot.id\n}\n",
        ),
        (
            "ledger.rs",
            "use crate::storage::{RecordSlot, read_slot};\n\npub fn commit_slot(slot: &RecordSlot) -> u64 {\n    u64::from(read_slot(slot)).saturating_mul(2)\n}\n",
        ),
    ];

    for (name, body) in files {
        fs::write(src_dir.join(name), body)?;
    }
    Ok(())
}

#[test]
fn ten_turn_frozen_axs_snapshot_preserves_exact_zone_a_bytes_and_budgets()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    write_fixture_workspace(tmp.path())?;

    let ctx = WorkspaceContext::open(tmp.path())?;

    // Build and persist the .axs snapshot on disk.
    let initial = execute_repo_map(
        &ctx,
        &RepoMapInput {
            token_budget: 512,
            seed_symbols: None,
            gamma: Some(0.05),
            zone_a_ratio: Some(0.35),
            frozen_snapshot: Some(false),
        },
    )?;

    let snapshots_dir = tmp.path().join(INDEX_DIR_NAME).join(SNAPSHOTS_SUBDIR);
    let has_axs = fs::read_dir(&snapshots_dir)?
        .filter_map(Result::ok)
        .any(|entry| entry.path().extension().and_then(|s| s.to_str()) == Some("axs"));
    assert!(
        has_axs,
        "expected persisted .axs snapshot under {snapshots_dir:?}"
    );

    let zone_a_bytes_0 = initial.zone_a_text.as_bytes().to_vec();
    let zone_a_hash_0 = initial.zone_a_blake3_8.clone();

    // 10 disjoint seed sets over the exact frozen .axs snapshot.
    let disjoint_seeds: [&str; TEN_TURNS] = [
        "encode_header",
        "dispatch_packet",
        "check_magic",
        "record_hit",
        "schedule_tick",
        "verify_frame",
        "plan_route",
        "read_slot",
        "commit_slot",
        "nonexistent_seed_symbol",
    ];

    for (turn, target) in disjoint_seeds.iter().enumerate() {
        let out = execute_repo_map(
            &ctx,
            &RepoMapInput {
                token_budget: 512,
                seed_symbols: Some(vec![SeedWeight {
                    target: (*target).to_owned(),
                    weight: 1.0,
                }]),
                gamma: Some(0.05),
                zone_a_ratio: Some(0.35),
                frozen_snapshot: Some(true),
            },
        )?;

        assert_eq!(out.snapshot_id, initial.snapshot_id);
        assert_eq!(
            out.zone_a_tokens.saturating_add(out.zone_b_tokens),
            out.total_tokens
        );
        assert!(out.total_tokens <= 512);
        assert_eq!(
            out.zone_a_text.as_bytes(),
            zone_a_bytes_0.as_slice(),
            "frozen .axs ZONE_A bytes diverged on turn {turn} (seed={target})"
        );
        assert_eq!(
            out.zone_a_blake3_8, zone_a_hash_0,
            "frozen .axs ZONE_A blake3_8 diverged on turn {turn} (seed={target})"
        );
        for recipe in &out.read_recipes {
            let _ = ReadRecipe::parse_line(recipe)?;
        }
    }

    // Strict budget adherence across all required boundary budgets over the frozen .axs snapshot.
    for &budget in &REQUIRED_BUDGETS {
        let out = execute_repo_map(
            &ctx,
            &RepoMapInput {
                token_budget: budget,
                seed_symbols: Some(vec![SeedWeight {
                    target: "dispatch_packet".to_owned(),
                    weight: 1.0,
                }]),
                gamma: Some(0.05),
                zone_a_ratio: Some(0.35),
                frozen_snapshot: Some(true),
            },
        )?;
        assert_eq!(
            out.zone_a_tokens.saturating_add(out.zone_b_tokens),
            out.total_tokens
        );
        assert!(out.total_tokens <= budget);
        for recipe in &out.read_recipes {
            let _ = ReadRecipe::parse_line(recipe)?;
        }
    }

    Ok(())
}

#[test]
fn subnormal_seed_and_edge_weights_normalize_without_nan_or_inf()
-> Result<(), Box<dyn std::error::Error>> {
    let subnormal_w = 1.935_056_871_325_89e-309_f64;
    // Use n >= 4 so build_sparse_personalization takes the sparse path (1 <= n / 4).
    let edges = vec![ChiralWeightedEdge {
        from: NodeId(0),
        to: NodeId(0),
        weight: subnormal_w,
    }];
    let csr = ChiralCsr::from_weighted_edges(8, &edges)?;
    let raw_seeds = [(NodeId(0), subnormal_w)];
    let res = csr.solve_ppr(&raw_seeds);

    assert_eq!(res.scores.len(), 8);
    assert!(res.scores.iter().all(|&s| s.is_finite() && s >= 0.0_f64));
    assert_eq!(res.scores.first().copied(), Some(1.0_f64));
    assert!(res.scores.iter().skip(1).all(|&s| s == 0.0_f64));
    let sum = neumaier_sum(&res.scores);
    assert!(
        (sum - 1.0_f64).abs() <= PPR_SIMPLEX_SUM_TOL,
        "simplex sum drifted for subnormal weight: sum={sum}"
    );
    Ok(())
}
