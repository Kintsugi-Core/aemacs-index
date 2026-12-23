//! Pure scale-invariant Constant Potts Model (`CPM`) Leiden clustering solver.
//!
//! Operates strictly single-threaded over flat `Vec`-backed structures with a
//! deterministic `SplitMix64` PRNG seeded at [`CPM_LEIDEN_SEED`]. Disconnected
//! components are decomposed and solved independently so adding a disconnected
//! component leaves existing sub-partitions invariant.

use std::collections::VecDeque;

use crate::error::AxError;
use crate::graph::ppr::{
    ChiralWeightedEdge, NeumaierSum, StructuralEdge, compute_damped_chiral_edges, u32_to_usize,
};
use crate::types::{CommunityId, NodeId, RelPath};

/// Default `CPM` resolution parameter ($\gamma = 0.05$).
pub const CPM_DEFAULT_GAMMA: f64 = 0.05_f64;

/// Minimum allowed `CPM` resolution parameter ($\gamma \ge 0.02$).
pub const CPM_MIN_GAMMA: f64 = 0.02_f64;

/// Maximum allowed `CPM` resolution parameter ($\gamma \le 0.15$).
pub const CPM_MAX_GAMMA: f64 = 0.15_f64;

/// Maximum number of Leiden local-moving / refinement / aggregation passes.
pub const CPM_MAX_PASSES: u32 = 16_u32;

/// Fixed deterministic `SplitMix64` seed (`"KINTSUGI"` in ASCII hex).
pub const CPM_LEIDEN_SEED: u64 = 0x4B49_4E54_5355_4749_u64;

/// Minimum strictly positive $\Delta \mathcal{H}_{\text{CPM}}$ gain required to move a node.
const CPM_GAIN_EPS: f64 = 1e-12_f64;

/// Softmax temperature used during Leiden well-connected refinement sampling.
const CPM_REFINE_THETA: f64 = 0.01_f64;

/// Canonical metadata key used to relabel communities lexicographically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSortKey {
    /// Normalized workspace-relative file path.
    pub rel_path: RelPath,
    /// Symbol name identifier.
    pub symbol_name: String,
    /// Byte offset of the symbol definition within its file.
    pub start_byte: u32,
}

/// Output of `CPM`-Leiden macro-clustering.
#[derive(Debug, Clone, PartialEq)]
pub struct LeidenResult {
    /// Community assignment per node, indexed by `NodeId(0..node_count)`.
    pub assignments: Vec<CommunityId>,
    /// Number of distinct communities produced (`0` for empty graphs).
    pub community_count: u32,
    /// Total `CPM` objective $\mathcal{H}_{\text{CPM}}(\mathcal{C})$ across all communities.
    pub quality: f64,
    /// Maximum pass count executed across non-trivial connected components.
    pub passes_run: u32,
}

/// Pure deterministic `SplitMix64` pseudorandom number generator.
#[derive(Debug, Clone, Copy)]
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

    fn next_usize_bounded(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let bound_u64 = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound_u64).unwrap_or(0)
    }

    fn next_unit_f64(&mut self) -> f64 {
        // Exact 53-bit uniform mantissa in [0.0, 1.0) without `as` casts.
        let r = self.next_u64() >> 11;
        let hi = u32::try_from(r >> 26).unwrap_or(0);
        let lo = u32::try_from(r & ((1_u64 << 26) - 1)).unwrap_or(0);
        f64::from(hi).mul_add(67_108_864.0_f64, f64::from(lo)) / 9_007_199_254_740_992.0_f64
    }

    fn shuffle(&mut self, slice: &mut [usize]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize_bounded(i + 1);
            slice.swap(i, j);
        }
    }
}

/// Validates that the `CPM` resolution parameter lies within `[0.02, 0.15]`.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `gamma` is `NaN`, infinite, or
/// outside `[CPM_MIN_GAMMA, CPM_MAX_GAMMA]`.
pub fn validate_cpm_gamma(gamma: f64) -> Result<f64, AxError> {
    if !gamma.is_finite() || !(CPM_MIN_GAMMA..=CPM_MAX_GAMMA).contains(&gamma) {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "invalid CPM resolution gamma {gamma}: expected finite value in \
                 [{CPM_MIN_GAMMA}, {CPM_MAX_GAMMA}]"
            ),
        });
    }
    Ok(gamma)
}

/// Undirected weighted supergraph with zero self-loops and sorted adjacency lists.
#[derive(Debug, Clone)]
struct WeightedGraph {
    node_sizes: Vec<u32>,
    row_offsets: Vec<usize>,
    neighbors: Vec<usize>,
    weights: Vec<f64>,
}

impl WeightedGraph {
    const fn node_count(&self) -> usize {
        self.node_sizes.len()
    }

    fn size_of(&self, node: usize) -> u32 {
        self.node_sizes.get(node).copied().unwrap_or(0)
    }

    fn adj(&self, node: usize) -> (&[usize], &[f64]) {
        let start = self.row_offsets.get(node).copied().unwrap_or(0);
        let end = self.row_offsets.get(node + 1).copied().unwrap_or(start);
        (
            self.neighbors.get(start..end).unwrap_or(&[]),
            self.weights.get(start..end).unwrap_or(&[]),
        )
    }

    fn from_undirected_pairs(node_sizes: Vec<u32>, mut pairs: Vec<(usize, usize, f64)>) -> Self {
        let n = node_sizes.len();
        pairs.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut merged: Vec<(usize, usize, f64)> = Vec::with_capacity(pairs.len());
        for (u, v, w) in pairs {
            if u == v || w <= 0.0_f64 {
                continue;
            }
            if let Some(last) = merged.last_mut()
                && last.0 == u
                && last.1 == v
            {
                last.2 += w;
            } else {
                merged.push((u, v, w));
            }
        }

        let mut row_offsets = vec![0_usize; n + 1];
        for &(u, _v, _w) in &merged {
            if let Some(slot) = row_offsets.get_mut(u + 1) {
                *slot += 1;
            }
        }
        for i in 0..n {
            let prev = row_offsets.get(i).copied().unwrap_or(0);
            if let Some(cur) = row_offsets.get_mut(i + 1) {
                *cur += prev;
            }
        }

        let mut neighbors = Vec::with_capacity(merged.len());
        let mut weights = Vec::with_capacity(merged.len());
        for (_u, v, w) in merged {
            neighbors.push(v);
            weights.push(w);
        }

        Self {
            node_sizes,
            row_offsets,
            neighbors,
            weights,
        }
    }
}

/// Builds symmetrized undirected adjacency $A^{\text{sym}}_{uv} = \frac{1}{2}(\widetilde{w}(u\to v) + \widetilde{w}(v\to u))$
/// with self-loops zeroed.
fn build_symmetrized_graph(
    node_count: u32,
    directed_weights: &[ChiralWeightedEdge],
) -> Result<WeightedGraph, AxError> {
    let n = u32_to_usize(node_count, "node_count")?;
    let mut undirected_raw: Vec<(usize, usize, f64)> = Vec::with_capacity(directed_weights.len());

    for edge in directed_weights {
        if !edge.weight.is_finite() || edge.weight < 0.0_f64 {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "invalid chiral edge weight {} for ({}, {}): expected finite non-negative value",
                    edge.weight, edge.from.0, edge.to.0
                ),
            });
        }
        let u = u32_to_usize(edge.from.0, "edge.from")?;
        let v = u32_to_usize(edge.to.0, "edge.to")?;
        if u >= n || v >= n {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "edge ({}, {}) references node outside 0..{node_count}",
                    edge.from.0, edge.to.0
                ),
            });
        }
        if u == v || edge.weight == 0.0_f64 {
            continue;
        }
        let (lo, hi) = if u < v { (u, v) } else { (v, u) };
        undirected_raw.push((lo, hi, 0.5_f64 * edge.weight));
    }

    undirected_raw.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut sym_pairs: Vec<(usize, usize, f64)> = Vec::with_capacity(undirected_raw.len() * 2);
    let mut iter = undirected_raw.into_iter();
    if let Some((first_lo, first_hi, first_w)) = iter.next() {
        let mut cur_lo = first_lo;
        let mut cur_hi = first_hi;
        let mut acc = NeumaierSum::default();
        acc.add(first_w);

        for (lo, hi, w) in iter {
            if lo != cur_lo || hi != cur_hi {
                let total = acc.finish();
                if total > 0.0_f64 {
                    sym_pairs.push((cur_lo, cur_hi, total));
                    sym_pairs.push((cur_hi, cur_lo, total));
                }
                cur_lo = lo;
                cur_hi = hi;
                acc = NeumaierSum::default();
            }
            acc.add(w);
        }

        let total = acc.finish();
        if total > 0.0_f64 {
            sym_pairs.push((cur_lo, cur_hi, total));
            sym_pairs.push((cur_hi, cur_lo, total));
        }
    }

    Ok(WeightedGraph::from_undirected_pairs(
        vec![1_u32; n],
        sym_pairs,
    ))
}

/// Evaluates `H_CPM(C) = sum_c (E_c - gamma * n_c * (n_c - 1) / 2)`.
fn evaluate_cpm_quality(graph: &WeightedGraph, assignments: &[usize], gamma: f64) -> f64 {
    let n = graph.node_count();
    if n == 0 {
        return 0.0_f64;
    }

    let max_comm = assignments.iter().copied().max().unwrap_or(0);
    let mut comm_sizes = vec![0_u32; max_comm + 1];
    let mut internal_double_acc = vec![NeumaierSum::default(); max_comm + 1];

    for (u, &c_u) in assignments.iter().enumerate() {
        if let Some(sz) = comm_sizes.get_mut(c_u) {
            *sz = sz.saturating_add(graph.size_of(u));
        }
        let (nbrs, weights) = graph.adj(u);
        for (&v, &w) in nbrs.iter().zip(weights.iter()) {
            if assignments.get(v).copied() == Some(c_u)
                && let Some(acc) = internal_double_acc.get_mut(c_u)
            {
                acc.add(w);
            }
        }
    }

    let mut total = NeumaierSum::default();
    for (c, &n_c) in comm_sizes.iter().enumerate() {
        if n_c == 0 {
            continue;
        }
        let e_c = internal_double_acc
            .get(c)
            .map_or(0.0_f64, |acc| 0.5_f64 * acc.finish());
        let n_c_f = f64::from(n_c);
        let penalty = gamma * 0.5_f64 * n_c_f * (n_c_f - 1.0_f64);
        total.add(e_c - penalty);
    }

    total.finish()
}

/// Phase 1: Fast local moving optimizing $\mathcal{H}_{\text{CPM}}$.
///
/// Returns `true` if at least one supernode changed community.
fn move_nodes_fast(
    graph: &WeightedGraph,
    comm: &mut [usize],
    comm_sizes: &mut [u32],
    gamma: f64,
    rng: &mut SplitMix64,
) -> bool {
    let n = graph.node_count();
    let mut order: Vec<usize> = (0..n).collect();
    rng.shuffle(&mut order);

    let mut queue: VecDeque<usize> = order.into_iter().collect();
    let mut in_queue = vec![true; n];
    let mut free_comms: Vec<usize> = comm_sizes
        .iter()
        .enumerate()
        .rev()
        .filter_map(|(cid, &sz)| if sz == 0 { Some(cid) } else { None })
        .collect();

    let mut comm_weight = vec![0.0_f64; n];
    let mut touched: Vec<usize> = Vec::new();
    let mut any_moved = false;

    while let Some(v) = queue.pop_front() {
        if let Some(flag) = in_queue.get_mut(v) {
            *flag = false;
        }

        let Some(&old_comm) = comm.get(v) else {
            continue;
        };
        let s_v = graph.size_of(v);
        let s_v_f = f64::from(s_v);

        let (nbrs, weights) = graph.adj(v);
        for (&u, &w) in nbrs.iter().zip(weights.iter()) {
            let Some(&c_u) = comm.get(u) else {
                continue;
            };
            if let Some(acc) = comm_weight.get_mut(c_u) {
                if *acc == 0.0_f64 {
                    touched.push(c_u);
                }
                *acc += w;
            }
        }

        let k_v_old = comm_weight.get(old_comm).copied().unwrap_or(0.0_f64);
        let old_size = comm_sizes.get(old_comm).copied().unwrap_or(s_v);
        let n_old_without_v = old_size.saturating_sub(s_v);
        let remove_term = gamma.mul_add(-s_v_f * f64::from(n_old_without_v), k_v_old);

        let mut best_comm = old_comm;
        // Consider moving to a fresh singleton community if v is not already isolated.
        let (mut best_gain, mut split_to_new) =
            if n_old_without_v > 0 && -remove_term > CPM_GAIN_EPS {
                (-remove_term, true)
            } else {
                (0.0_f64, false)
            };

        touched.sort_unstable();
        for &cand in &touched {
            if cand == old_comm {
                continue;
            }
            let k_v_c = comm_weight.get(cand).copied().unwrap_or(0.0_f64);
            let n_c = comm_sizes.get(cand).copied().unwrap_or(0);
            let gain = gamma.mul_add(-s_v_f * f64::from(n_c), k_v_c) - remove_term;
            if gain > best_gain + CPM_GAIN_EPS {
                best_gain = gain;
                best_comm = cand;
                split_to_new = false;
            }
        }

        for &cand in &touched {
            if let Some(acc) = comm_weight.get_mut(cand) {
                *acc = 0.0_f64;
            }
        }
        touched.clear();

        if split_to_new && let Some(new_cid) = free_comms.pop() {
            best_comm = new_cid;
        }

        if best_comm != old_comm {
            any_moved = true;
            if let Some(c_slot) = comm.get_mut(v) {
                *c_slot = best_comm;
            }
            if let Some(old_slot) = comm_sizes.get_mut(old_comm) {
                *old_slot = old_slot.saturating_sub(s_v);
                if *old_slot == 0 {
                    free_comms.push(old_comm);
                }
            }
            if let Some(new_slot) = comm_sizes.get_mut(best_comm) {
                *new_slot = new_slot.saturating_add(s_v);
            }

            for &u in nbrs {
                if comm.get(u).copied() != Some(best_comm)
                    && let Some(flag) = in_queue.get_mut(u)
                    && !*flag
                {
                    *flag = true;
                    queue.push_back(u);
                }
            }
        }
    }

    any_moved
}

/// Scratch buffers reused across Leiden refinement steps to avoid per-node allocations.
struct RefineScratch<'a> {
    graph: &'a WeightedGraph,
    coarse_comm: &'a [usize],
    gamma: f64,
    refined: Vec<usize>,
    sub_size: Vec<u32>,
    sub_cut_to_c: Vec<f64>,
    cut_to_c: Vec<f64>,
    sub_weight: Vec<f64>,
    touched_subs: Vec<usize>,
    candidates: Vec<(usize, f64, f64)>,
}

impl<'a> RefineScratch<'a> {
    fn new(graph: &'a WeightedGraph, coarse_comm: &'a [usize], gamma: f64) -> Self {
        let n = graph.node_count();
        Self {
            graph,
            coarse_comm,
            gamma,
            refined: (0..n).collect(),
            sub_size: graph.node_sizes.clone(),
            sub_cut_to_c: vec![0.0_f64; n],
            cut_to_c: vec![0.0_f64; n],
            sub_weight: vec![0.0_f64; n],
            touched_subs: Vec::new(),
            candidates: Vec::new(),
        }
    }

    fn try_merge_node(&mut self, v: usize, n_c: u32, rng: &mut SplitMix64) {
        let s_v = self.graph.size_of(v);
        if self.refined.get(v).copied() != Some(v) || self.sub_size.get(v).copied() != Some(s_v) {
            return;
        }

        let v_cut = self.cut_to_c.get(v).copied().unwrap_or(0.0_f64);
        let v_thresh = self.gamma * f64::from(s_v) * f64::from(n_c.saturating_sub(s_v));
        if v_cut + CPM_GAIN_EPS < v_thresh {
            return;
        }

        let c_v = self.coarse_comm.get(v).copied();
        let (nbrs, weights) = self.graph.adj(v);
        for (&u, &w) in nbrs.iter().zip(weights.iter()) {
            if self.coarse_comm.get(u).copied() != c_v {
                continue;
            }
            let Some(&r) = self.refined.get(u) else {
                continue;
            };
            if r == v {
                continue;
            }
            if let Some(acc) = self.sub_weight.get_mut(r) {
                if *acc == 0.0_f64 {
                    self.touched_subs.push(r);
                }
                *acc += w;
            }
        }

        self.touched_subs.sort_unstable();
        self.candidates.clear();
        let s_v_f = f64::from(s_v);

        for &r in &self.touched_subs {
            let r_size = self.sub_size.get(r).copied().unwrap_or(0);
            if r_size == 0 {
                continue;
            }
            let r_cut = self.sub_cut_to_c.get(r).copied().unwrap_or(0.0_f64);
            let r_thresh = self.gamma * f64::from(r_size) * f64::from(n_c.saturating_sub(r_size));
            if r_cut + CPM_GAIN_EPS < r_thresh {
                continue;
            }
            let k_v_r = self.sub_weight.get(r).copied().unwrap_or(0.0_f64);
            let gain = self.gamma.mul_add(-s_v_f * f64::from(r_size), k_v_r);
            if gain >= -CPM_GAIN_EPS {
                self.candidates.push((r, gain, k_v_r));
            }
        }

        for &r in &self.touched_subs {
            if let Some(acc) = self.sub_weight.get_mut(r) {
                *acc = 0.0_f64;
            }
        }
        self.touched_subs.clear();

        if let Some(&(target_r, _gain, k_v_r)) = select_refinement_target(&self.candidates, rng) {
            if let Some(rep) = self.refined.get_mut(v) {
                *rep = target_r;
            }
            if let Some(sz) = self.sub_size.get_mut(target_r) {
                *sz = sz.saturating_add(s_v);
            }
            if let Some(sz) = self.sub_size.get_mut(v) {
                *sz = 0;
            }
            if let Some(cut) = self.sub_cut_to_c.get_mut(target_r) {
                *cut = 2.0_f64.mul_add(-k_v_r, *cut + v_cut).max(0.0_f64);
            }
        }
    }
}

/// Phase 2: Leiden well-connected subnetwork refinement within each coarse community.
fn refine_partition(
    graph: &WeightedGraph,
    coarse_comm: &[usize],
    gamma: f64,
    rng: &mut SplitMix64,
) -> Vec<usize> {
    let n = graph.node_count();
    let mut scratch = RefineScratch::new(graph, coarse_comm, gamma);

    // Group supernodes by coarse community ID in ascending order.
    let mut comm_members: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (v, &cid) in coarse_comm.iter().enumerate() {
        if let Some(bucket) = comm_members.get_mut(cid) {
            bucket.push(v);
        }
    }

    for members in &mut comm_members {
        if members.len() <= 1 {
            continue;
        }
        let mut n_c = 0_u32;
        for &v in members.iter() {
            n_c = n_c.saturating_add(graph.size_of(v));
            let c_v = coarse_comm.get(v).copied();
            let (nbrs, weights) = graph.adj(v);
            let mut acc = NeumaierSum::default();
            for (&u, &w) in nbrs.iter().zip(weights.iter()) {
                if coarse_comm.get(u).copied() == c_v {
                    acc.add(w);
                }
            }
            let total = acc.finish();
            if let Some(slot) = scratch.cut_to_c.get_mut(v) {
                *slot = total;
            }
            if let Some(slot) = scratch.sub_cut_to_c.get_mut(v) {
                *slot = total;
            }
        }

        rng.shuffle(members);
        for &v in members.iter() {
            scratch.try_merge_node(v, n_c, rng);
        }
    }

    scratch.refined
}

/// Deterministically samples a refinement target subcommunity proportional to
/// $\exp(\Delta \mathcal{H}_{\text{CPM}} / \theta)$ using [`SplitMix64`].
fn select_refinement_target<'a>(
    candidates: &'a [(usize, f64, f64)],
    rng: &mut SplitMix64,
) -> Option<&'a (usize, f64, f64)> {
    if candidates.is_empty() {
        return None;
    }
    if candidates.len() == 1 {
        return candidates.first();
    }

    let max_gain = candidates
        .iter()
        .map(|&(_r, gain, _k)| gain)
        .fold(f64::NEG_INFINITY, f64::max);

    let mut total_acc = NeumaierSum::default();
    let mut probs: Vec<f64> = Vec::with_capacity(candidates.len());
    for &(_r, gain, _k) in candidates {
        let p = ((gain - max_gain) / CPM_REFINE_THETA).exp();
        probs.push(p);
        total_acc.add(p);
    }

    let total = total_acc.finish();
    if !total.is_finite() || total <= 0.0_f64 {
        return candidates.first();
    }

    let threshold = rng.next_unit_f64() * total;
    let mut cum = NeumaierSum::default();
    for (idx, &p) in probs.iter().enumerate() {
        cum.add(p);
        if cum.finish() >= threshold {
            return candidates.get(idx);
        }
    }

    candidates.last()
}

/// Compacts a sparse partition vector to dense IDs `0..count` in ascending ID order.
fn compact_partition(ids: &[usize]) -> (Vec<usize>, usize) {
    let n = ids.len();
    let mut mapping = vec![usize::MAX; n];
    let mut sorted_unique = ids.to_vec();
    sorted_unique.sort_unstable();
    sorted_unique.dedup();

    for (dense_id, &raw_id) in sorted_unique.iter().enumerate() {
        if let Some(slot) = mapping.get_mut(raw_id) {
            *slot = dense_id;
        }
    }

    let dense: Vec<usize> = ids
        .iter()
        .map(|&raw_id| mapping.get(raw_id).copied().unwrap_or(0))
        .collect();
    (dense, sorted_unique.len())
}

/// Runs `CPM`-Leiden on a single connected component with a fresh [`SplitMix64`] seed.
fn run_leiden_component(graph: &WeightedGraph, gamma: f64) -> (Vec<usize>, f64, u32) {
    let orig_n = graph.node_count();
    if orig_n <= 1 {
        return (vec![0; orig_n], 0.0_f64, 0);
    }

    let mut rng = SplitMix64::new(CPM_LEIDEN_SEED);
    let mut current = graph.clone();
    let mut origin_to_super: Vec<usize> = (0..orig_n).collect();
    let mut comm: Vec<usize> = (0..orig_n).collect();
    let mut passes_run = 0_u32;

    for pass in 1..=CPM_MAX_PASSES {
        let cur_n = current.node_count();
        let mut comm_sizes = vec![0_u32; cur_n];
        for (v, &cid) in comm.iter().enumerate() {
            if let Some(slot) = comm_sizes.get_mut(cid) {
                *slot = slot.saturating_add(current.size_of(v));
            }
        }

        let moved = move_nodes_fast(&current, &mut comm, &mut comm_sizes, gamma, &mut rng);
        passes_run = pass;

        if !moved && pass > 1 {
            break;
        }

        let refined_raw = refine_partition(&current, &comm, gamma, &mut rng);
        let (refined, refined_count) = compact_partition(&refined_raw);

        if refined_count == cur_n || pass == CPM_MAX_PASSES {
            break;
        }

        // Aggregate supergraph by refined subcommunities, preserving Phase-1 coarse partition.
        let mut new_sizes = vec![0_u32; refined_count];
        let mut rep_coarse = vec![0_usize; refined_count];
        for (v, &r) in refined.iter().enumerate() {
            if let Some(sz) = new_sizes.get_mut(r) {
                *sz = sz.saturating_add(current.size_of(v));
            }
            if let Some(slot) = rep_coarse.get_mut(r) {
                *slot = comm.get(v).copied().unwrap_or(0);
            }
        }

        let mut agg_pairs: Vec<(usize, usize, f64)> = Vec::new();
        for (u, &r_u) in refined.iter().enumerate() {
            let (nbrs, weights) = current.adj(u);
            for (&v, &w) in nbrs.iter().zip(weights.iter()) {
                let r_v = refined.get(v).copied().unwrap_or(r_u);
                if r_u != r_v {
                    agg_pairs.push((r_u, r_v, w));
                }
            }
        }

        for mapped in &mut origin_to_super {
            *mapped = refined.get(*mapped).copied().unwrap_or(0);
        }

        current = WeightedGraph::from_undirected_pairs(new_sizes, agg_pairs);
        let (next_comm, _coarse_count) = compact_partition(&rep_coarse);
        comm = next_comm;
    }

    let final_assignments: Vec<usize> = origin_to_super
        .iter()
        .map(|&s| comm.get(s).copied().unwrap_or(0))
        .collect();
    let (dense_final, _count) = compact_partition(&final_assignments);
    // Evaluate exact CPM quality on the original unaggregated component graph so
    // intra-supernode edge weights dropped during aggregation are preserved.
    let final_quality = evaluate_cpm_quality(graph, &dense_final, gamma);

    (dense_final, final_quality, passes_run)
}

/// Evaluates the exact `CPM` objective $\mathcal{H}_{\text{CPM}}(\mathcal{C})$ on the
/// symmetrized undirected graph derived from `directed_weights`.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `gamma` is invalid, if
/// `assignments.len() != node_count`, or if any edge is out of range or non-finite.
pub fn cpm_quality(
    node_count: u32,
    directed_weights: &[ChiralWeightedEdge],
    assignments: &[CommunityId],
    gamma: f64,
) -> Result<f64, AxError> {
    let valid_gamma = validate_cpm_gamma(gamma)?;
    let n = u32_to_usize(node_count, "node_count")?;
    if assignments.len() != n {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "assignments length {} does not match node_count {node_count}",
                assignments.len()
            ),
        });
    }
    if n == 0 {
        return Ok(0.0_f64);
    }

    let graph = build_symmetrized_graph(node_count, directed_weights)?;
    let raw_ids: Vec<usize> = assignments
        .iter()
        .map(|cid| u32_to_usize(cid.0, "community_id"))
        .collect::<Result<Vec<_>, _>>()?;
    let (dense, _count) = compact_partition_arbitrary(&raw_ids);
    Ok(evaluate_cpm_quality(&graph, &dense, valid_gamma))
}

/// Compacts arbitrary non-contiguous `usize` community IDs to `0..count` deterministically.
fn compact_partition_arbitrary(ids: &[usize]) -> (Vec<usize>, usize) {
    let mut unique = ids.to_vec();
    unique.sort_unstable();
    unique.dedup();

    let dense = ids
        .iter()
        .map(|id| unique.binary_search(id).unwrap_or(0))
        .collect();
    (dense, unique.len())
}

/// Runs scale-invariant `CPM`-Leiden clustering directly from raw structural edges.
///
/// Computes damped chiral weights via [`compute_damped_chiral_edges`], symmetrizes
/// $A^{\text{sym}}_{uv} = \frac{1}{2}(\widetilde{w}(u\to v) + \widetilde{w}(v\to u))$
/// (zeroing self-loops), clusters each connected component independently with
/// `SplitMix64` seeded at [`CPM_LEIDEN_SEED`], and relabels communities lexicographically
/// by $\min_{v \in c}(\text{RelPath}(v),\, \text{symbol\_name}(v),\, \text{start\_byte}(v))$.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `gamma` is outside `[0.02, 0.15]`
/// or `NaN`, if `node_files` or `node_keys` length mismatches `node_count`, or if
/// any edge references an invalid [`NodeId`].
pub fn cluster_cpm_leiden(
    node_count: u32,
    file_count: u32,
    node_files: &[u32],
    edges: &[StructuralEdge],
    node_keys: &[NodeSortKey],
    gamma: f64,
) -> Result<LeidenResult, AxError> {
    let valid_gamma = validate_cpm_gamma(gamma)?;
    let n = u32_to_usize(node_count, "node_count")?;
    if node_keys.len() != n {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "node_keys length {} does not match node_count {node_count}",
                node_keys.len()
            ),
        });
    }
    let directed = compute_damped_chiral_edges(node_count, file_count, node_files, edges)?;
    cluster_weighted_cpm_leiden(node_count, &directed, node_keys, valid_gamma)
}

/// Runs scale-invariant `CPM`-Leiden clustering over pre-damped directed weights.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `gamma` is outside `[0.02, 0.15]`
/// or `NaN`, if `node_keys.len() != node_count`, or if any edge is out of range or
/// has a negative/non-finite weight.
pub fn cluster_weighted_cpm_leiden(
    node_count: u32,
    directed_weights: &[ChiralWeightedEdge],
    node_keys: &[NodeSortKey],
    gamma: f64,
) -> Result<LeidenResult, AxError> {
    let valid_gamma = validate_cpm_gamma(gamma)?;
    let n = u32_to_usize(node_count, "node_count")?;
    if node_keys.len() != n {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "node_keys length {} does not match node_count {node_count}",
                node_keys.len()
            ),
        });
    }
    if n == 0 {
        return Ok(LeidenResult {
            assignments: Vec::new(),
            community_count: 0,
            quality: 0.0_f64,
            passes_run: 0,
        });
    }

    let full_graph = build_symmetrized_graph(node_count, directed_weights)?;
    let mut visited = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut raw_assignments = vec![0_usize; n];
    let mut next_raw_comm = 0_usize;
    let mut max_passes = 0_u32;
    let mut total_quality = NeumaierSum::default();

    for start in 0..n {
        if visited.get(start).copied().unwrap_or(true) {
            continue;
        }
        let mut comp_nodes: Vec<usize> = Vec::new();
        stack.push(start);
        if let Some(flag) = visited.get_mut(start) {
            *flag = true;
        }

        while let Some(u) = stack.pop() {
            comp_nodes.push(u);
            let (nbrs, _weights) = full_graph.adj(u);
            for &v in nbrs {
                if let Some(flag) = visited.get_mut(v)
                    && !*flag
                {
                    *flag = true;
                    stack.push(v);
                }
            }
        }

        if comp_nodes.len() == 1 {
            if let Some(slot) = raw_assignments.get_mut(start) {
                *slot = next_raw_comm;
            }
            next_raw_comm = next_raw_comm.saturating_add(1);
            continue;
        }

        comp_nodes.sort_unstable();
        let comp_n = comp_nodes.len();
        let mut global_to_local: Vec<(usize, usize)> = comp_nodes
            .iter()
            .enumerate()
            .map(|(local, &global)| (global, local))
            .collect();
        global_to_local.sort_unstable_by_key(|&(global, _local)| global);

        let mut local_pairs: Vec<(usize, usize, f64)> = Vec::new();
        for (local_u, &global_u) in comp_nodes.iter().enumerate() {
            let (nbrs, weights) = full_graph.adj(global_u);
            for (&global_v, &w) in nbrs.iter().zip(weights.iter()) {
                if let Ok(pos) =
                    global_to_local.binary_search_by_key(&global_v, |&(global, _local)| global)
                    && let Some(&(_g, local_v)) = global_to_local.get(pos)
                {
                    local_pairs.push((local_u, local_v, w));
                }
            }
        }

        let comp_graph = WeightedGraph::from_undirected_pairs(vec![1_u32; comp_n], local_pairs);
        let (comp_comms, comp_quality, comp_passes) =
            run_leiden_component(&comp_graph, valid_gamma);
        total_quality.add(comp_quality);
        max_passes = max_passes.max(comp_passes);

        let (dense_comp, comp_comm_count) = compact_partition(&comp_comms);
        for (local_idx, &global_idx) in comp_nodes.iter().enumerate() {
            let local_cid = dense_comp.get(local_idx).copied().unwrap_or(0);
            if let Some(slot) = raw_assignments.get_mut(global_idx) {
                *slot = next_raw_comm.saturating_add(local_cid);
            }
        }
        next_raw_comm = next_raw_comm.saturating_add(comp_comm_count);
    }

    let (assignments, community_count) =
        relabel_communities(&raw_assignments, next_raw_comm, node_keys)?;

    Ok(LeidenResult {
        assignments,
        community_count,
        quality: total_quality.finish(),
        passes_run: max_passes,
    })
}

/// Relabels communities `CommunityId(0..|C|)` sorted lexicographically by
/// $\min_{v \in c}(\text{RelPath}(v),\, \text{symbol\_name}(v),\, \text{start\_byte}(v))$.
fn relabel_communities(
    raw_assignments: &[usize],
    raw_count: usize,
    node_keys: &[NodeSortKey],
) -> Result<(Vec<CommunityId>, u32), AxError> {
    let mut min_members: Vec<Option<(&RelPath, &str, u32)>> = vec![None; raw_count];

    for (idx, &raw_cid) in raw_assignments.iter().enumerate() {
        let Some(key) = node_keys.get(idx) else {
            continue;
        };
        let tuple = (&key.rel_path, key.symbol_name.as_str(), key.start_byte);
        if let Some(slot) = min_members.get_mut(raw_cid) {
            match *slot {
                None => *slot = Some(tuple),
                Some(current) if tuple < current => *slot = Some(tuple),
                Some(_) => {}
            }
        }
    }

    let mut ordered: Vec<(usize, (&RelPath, &str, u32))> = min_members
        .into_iter()
        .enumerate()
        .filter_map(|(raw_cid, maybe_key)| maybe_key.map(|k| (raw_cid, k)))
        .collect();

    ordered.sort_unstable_by(|&(id_a, key_a), &(id_b, key_b)| {
        key_a.cmp(&key_b).then_with(|| id_a.cmp(&id_b))
    });

    let mut remap = vec![CommunityId(0); raw_count];
    for (new_idx, &(raw_cid, _key)) in ordered.iter().enumerate() {
        let cid_u32 = u32::try_from(new_idx).map_err(|_| AxError::SchemaOrUsageValidation {
            message: format!("community count {new_idx} exceeds u32::MAX"),
        })?;
        if let Some(slot) = remap.get_mut(raw_cid) {
            *slot = CommunityId(cid_u32);
        }
    }

    let final_count =
        u32::try_from(ordered.len()).map_err(|_| AxError::SchemaOrUsageValidation {
            message: format!("community count {} exceeds u32::MAX", ordered.len()),
        })?;

    let assignments: Vec<CommunityId> = raw_assignments
        .iter()
        .map(|&raw_cid| remap.get(raw_cid).copied().unwrap_or(CommunityId(0)))
        .collect();

    Ok((assignments, final_count))
}

/// Helper converting a list of `(NodeId, NodeId)` pairs into symmetric [`ChiralWeightedEdge`]
/// entries for testing and external undirected callers.
#[must_use]
pub fn symmetric_unit_edges(pairs: &[(NodeId, NodeId)]) -> Vec<ChiralWeightedEdge> {
    let mut out = Vec::with_capacity(pairs.len().saturating_mul(2));
    for &(u, v) in pairs {
        out.push(ChiralWeightedEdge {
            from: u,
            to: v,
            weight: 1.0_f64,
        });
        out.push(ChiralWeightedEdge {
            from: v,
            to: u,
            weight: 1.0_f64,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        CPM_DEFAULT_GAMMA, CPM_MAX_GAMMA, CPM_MIN_GAMMA, NodeSortKey, cluster_cpm_leiden,
        cluster_weighted_cpm_leiden, cpm_quality, symmetric_unit_edges, validate_cpm_gamma,
    };
    use crate::graph::ppr::{ChiralWeightedEdge, StructuralEdge};
    use crate::types::{CommunityId, EdgeKind, NodeId, ProvenanceTier, RelPath};

    fn make_key(
        path: &str,
        name: &str,
        start_byte: u32,
    ) -> Result<NodeSortKey, Box<dyn std::error::Error>> {
        Ok(NodeSortKey {
            rel_path: RelPath::parse(path)?,
            symbol_name: name.into(),
            start_byte,
        })
    }

    fn partition_groups(assignments: &[CommunityId], count: usize) -> Vec<Vec<usize>> {
        let mut groups: BTreeMap<CommunityId, Vec<usize>> = BTreeMap::new();
        for (idx, &cid) in assignments.iter().take(count).enumerate() {
            groups.entry(cid).or_default().push(idx);
        }
        let mut out: Vec<Vec<usize>> = groups.into_values().collect();
        out.sort();
        out
    }

    #[test]
    fn gamma_validation_rejects_out_of_range_and_nan() {
        assert!(validate_cpm_gamma(CPM_DEFAULT_GAMMA).is_ok());
        assert!(validate_cpm_gamma(CPM_MIN_GAMMA).is_ok());
        assert!(validate_cpm_gamma(CPM_MAX_GAMMA).is_ok());

        for bad in [
            0.019_f64,
            0.151_f64,
            0.0_f64,
            -0.05_f64,
            f64::NAN,
            f64::INFINITY,
        ] {
            let err = validate_cpm_gamma(bad);
            assert!(err.is_err(), "expected gamma={bad} to fail");
            if let Err(ax_err) = err {
                assert_eq!(ax_err.exit_code(), 2);
            }
        }
    }

    #[test]
    fn empty_graph_returns_empty_communities() -> Result<(), Box<dyn std::error::Error>> {
        let res = cluster_cpm_leiden(0, 0, &[], &[], &[], CPM_DEFAULT_GAMMA)?;
        assert_eq!(res.assignments, Vec::<CommunityId>::new());
        assert_eq!(res.community_count, 0);
        assert_eq!(res.passes_run, 0);
        Ok(())
    }

    #[test]
    fn two_cliques_separate_and_relabel_lexicographically() -> Result<(), Box<dyn std::error::Error>>
    {
        // Two 5-cliques connected by a single weak edge (0.01).
        let mut edges = Vec::new();
        for i in 0..5_u32 {
            for j in (i + 1)..5_u32 {
                edges.push(ChiralWeightedEdge {
                    from: NodeId(i),
                    to: NodeId(j),
                    weight: 1.0,
                });
                edges.push(ChiralWeightedEdge {
                    from: NodeId(j),
                    to: NodeId(i),
                    weight: 1.0,
                });
            }
        }
        for i in 5..10_u32 {
            for j in (i + 1)..10_u32 {
                edges.push(ChiralWeightedEdge {
                    from: NodeId(i),
                    to: NodeId(j),
                    weight: 1.0,
                });
                edges.push(ChiralWeightedEdge {
                    from: NodeId(j),
                    to: NodeId(i),
                    weight: 1.0,
                });
            }
        }
        // Weak inter-clique bridge (strictly below gamma = 0.05 * 5 * 5 = 1.25).
        edges.push(ChiralWeightedEdge {
            from: NodeId(4),
            to: NodeId(5),
            weight: 0.01,
        });
        edges.push(ChiralWeightedEdge {
            from: NodeId(5),
            to: NodeId(4),
            weight: 0.01,
        });

        // Give clique 5..10 a lexicographically earlier rel_path so it MUST become CommunityId(0).
        let mut keys = Vec::new();
        for i in 0..5_u32 {
            keys.push(make_key("src/zeta.rs", &format!("z_{i}"), i * 10)?);
        }
        for i in 5..10_u32 {
            keys.push(make_key("src/alpha.rs", &format!("a_{i}"), i * 10)?);
        }

        let res = cluster_weighted_cpm_leiden(10, &edges, &keys, 0.10)?;
        assert_eq!(res.community_count, 2);
        for cid in res.assignments.iter().take(5) {
            assert_eq!(*cid, CommunityId(1));
        }
        for cid in res.assignments.iter().skip(5) {
            assert_eq!(*cid, CommunityId(0));
        }

        let q = cpm_quality(10, &edges, &res.assignments, 0.10)?;
        assert!((q - res.quality).abs() <= 1e-9_f64);
        Ok(())
    }

    #[test]
    fn adding_disconnected_component_leaves_existing_partitions_invariant()
    -> Result<(), Box<dyn std::error::Error>> {
        // Base graph: two 4-cliques bridged lightly + one isolated pair.
        let mut base_pairs = Vec::new();
        for i in 0..4_u32 {
            for j in (i + 1)..4_u32 {
                base_pairs.push((NodeId(i), NodeId(j)));
            }
        }
        for i in 4..8_u32 {
            for j in (i + 1)..8_u32 {
                base_pairs.push((NodeId(i), NodeId(j)));
            }
        }
        base_pairs.push((NodeId(8), NodeId(9)));

        let mut base_edges = symmetric_unit_edges(&base_pairs);
        base_edges.push(ChiralWeightedEdge {
            from: NodeId(3),
            to: NodeId(4),
            weight: 0.02,
        });
        base_edges.push(ChiralWeightedEdge {
            from: NodeId(4),
            to: NodeId(3),
            weight: 0.02,
        });

        let base_keys: Vec<NodeSortKey> = (0..10_u32)
            .map(|i| make_key(&format!("src/base_{i}.rs"), &format!("sym_{i}"), i))
            .collect::<Result<Vec<_>, _>>()?;

        let base_res = cluster_weighted_cpm_leiden(10, &base_edges, &base_keys, CPM_DEFAULT_GAMMA)?;

        // Extended graph adds a completely disconnected 6-clique (nodes 10..16) with earlier names.
        let mut ext_edges = base_edges;
        let mut extra_pairs = Vec::new();
        for i in 10..16_u32 {
            for j in (i + 1)..16_u32 {
                extra_pairs.push((NodeId(i), NodeId(j)));
            }
        }
        ext_edges.extend(symmetric_unit_edges(&extra_pairs));

        let mut ext_keys = base_keys;
        for i in 10..16_u32 {
            ext_keys.push(make_key(&format!("a/new_{i}.rs"), &format!("ext_{i}"), i)?);
        }

        let ext_res = cluster_weighted_cpm_leiden(16, &ext_edges, &ext_keys, CPM_DEFAULT_GAMMA)?;

        // Existing node sub-partitions (equivalence classes over nodes 0..10) must be identical.
        assert_eq!(
            partition_groups(&base_res.assignments, 10),
            partition_groups(&ext_res.assignments, 10)
        );
        // The added 6-clique should become CommunityId(0) due to lexicographical relabeling.
        assert_eq!(ext_res.assignments.get(10).copied(), Some(CommunityId(0)));
        Ok(())
    }

    #[test]
    fn relabeling_uses_path_then_symbol_name_then_start_byte()
    -> Result<(), Box<dyn std::error::Error>> {
        // Three isolated nodes -> three singleton communities.
        // Order MUST be (rel_path, symbol_name, start_byte), NOT start_byte before symbol_name.
        let keys = vec![
            make_key("src/a.rs", "zeta", 1)?,
            make_key("src/a.rs", "alpha", 999)?,
            make_key("src/a.rs", "alpha", 10)?,
        ];
        let res = cluster_cpm_leiden(3, 1, &[0, 0, 0], &[], &keys, CPM_DEFAULT_GAMMA)?;
        assert_eq!(res.community_count, 3);
        assert_eq!(
            res.assignments,
            vec![CommunityId(2), CommunityId(1), CommunityId(0)]
        );
        Ok(())
    }

    #[test]
    fn structural_edges_cluster_deterministically() -> Result<(), Box<dyn std::error::Error>> {
        let edges = [
            StructuralEdge {
                from: NodeId(0),
                to: NodeId(1),
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            },
            StructuralEdge {
                from: NodeId(1),
                to: NodeId(2),
                kind: EdgeKind::UsesType,
                tier: ProvenanceTier::LspVerified,
            },
            StructuralEdge {
                from: NodeId(2),
                to: NodeId(0),
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            },
            StructuralEdge {
                from: NodeId(3),
                to: NodeId(4),
                kind: EdgeKind::Implements,
                tier: ProvenanceTier::AstExtracted,
            },
        ];
        let keys: Vec<NodeSortKey> = (0..5_u32)
            .map(|i| make_key("src/lib.rs", &format!("f{i}"), i * 5))
            .collect::<Result<Vec<_>, _>>()?;
        // Use a realistic repository file count (20 files) so domain-local edges are not
        // damped down to the universal sinkhole IDF floor (0.05) as they are when |F| == 1.
        let r1 = cluster_cpm_leiden(5, 20, &[0, 0, 0, 1, 1], &edges, &keys, CPM_DEFAULT_GAMMA)?;
        let r2 = cluster_cpm_leiden(5, 20, &[0, 0, 0, 1, 1], &edges, &keys, CPM_DEFAULT_GAMMA)?;
        assert_eq!(r1.assignments, r2.assignments);
        assert_eq!(r1.quality.to_bits(), r2.quality.to_bits());
        assert_eq!(r1.community_count, 2);
        Ok(())
    }
}
