//! Bit-deterministic single-threaded Chiral Personalized `PageRank` (`PPR`) solver
//! with spectral sinkhole / `IDF` damping, Neumaier compensated summation, and
//! monotone-gated Aitken acceleration.

use core::cmp::Ordering;

use crate::error::AxError;
use crate::types::{EdgeKind, NodeId, ProvenanceTier, RelPath};

/// Default teleportation damping factor ($\alpha = 0.85$).
pub const PPR_ALPHA: f64 = 0.85_f64;

/// `L1` convergence tolerance for power iteration and Aitken acceptance.
pub const PPR_L1_CONVERGENCE_TOL: f64 = 1e-6_f64;

/// Simplex mass conservation tolerance (`|sum_i p_i - 1| <= 1e-5`).
pub const PPR_SIMPLEX_SUM_TOL: f64 = 1e-5_f64;

/// Hard upper bound on power-iteration sweeps.
pub const PPR_MAX_ITERATIONS: u32 = 100_u32;

/// Period between candidate Kamvar/Aitken quadratic extrapolation steps.
pub const PPR_AITKEN_STRIDE: u32 = 4_u32;

/// Additive floor on the `IDF` damping multiplier so universal nodes retain non-zero weight.
pub const PPR_IDF_FLOOR: f64 = 0.05_f64;

/// Denominator threshold below which a component falls back from Aitken extrapolation.
pub const PPR_AITKEN_DENOM_EPS: f64 = 1e-15_f64;

/// Resolved directed structural edge input for chiral graph construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StructuralEdge {
    /// Source node identifier.
    pub from: NodeId,
    /// Target node identifier.
    pub to: NodeId,
    /// Semantic/syntactic edge relation kind.
    pub kind: EdgeKind,
    /// Provenance confidence tier.
    pub tier: ProvenanceTier,
}

/// Damped, parallel-summed directed chiral edge weight $\widetilde{w}(x \to y)$.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ChiralWeightedEdge {
    /// Source node identifier.
    pub from: NodeId,
    /// Target node identifier.
    pub to: NodeId,
    /// Unnormalized damped transition weight $\widetilde{w}(x \to y)$.
    pub weight: f64,
}

/// Result returned by [`ChiralCsr::solve_ppr`] and [`ChiralCsr::solve_unseeded`].
#[derive(Debug, Clone, PartialEq)]
pub struct PprResult {
    /// Stationary score vector over `NodeId(0..node_count)`.
    pub scores: Vec<f64>,
    /// Number of power iterations executed (`0` for empty graphs).
    pub iterations: u32,
    /// Final `L1` residual `||p^(k) - p^(k-1)||_1`.
    pub residual_l1: f64,
    /// Whether the residual fell strictly below [`PPR_L1_CONVERGENCE_TOL`].
    pub converged: bool,
}

/// Metadata required for deterministic `PPR` score ranking tie-breaking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PprRankMeta {
    /// Graph node identifier matching an index in the `PPR` score vector.
    pub node_id: NodeId,
    /// Normalized workspace-relative file path.
    pub rel_path: RelPath,
    /// Byte offset of the symbol definition within its file.
    pub start_byte: u32,
    /// Symbol name identifier.
    pub symbol_name: String,
}

/// Ranked `PPR` entry ordered by score descending and canonical tie-breaker.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedNode {
    /// Graph node identifier.
    pub node_id: NodeId,
    /// Stationary `PPR` score.
    pub score: f64,
}

/// Reusable Neumaier compensated floating-point accumulator.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NeumaierSum {
    sum: f64,
    compensation: f64,
}

impl NeumaierSum {
    #[inline]
    pub(crate) fn add(&mut self, value: f64) {
        let next = self.sum + value;
        if self.sum.abs() >= value.abs() {
            self.compensation += (self.sum - next) + value;
        } else {
            self.compensation += (value - next) + self.sum;
        }
        self.sum = next;
    }

    #[inline]
    pub(crate) fn add_non_negative(&mut self, value: f64) {
        let next = self.sum + value;
        if self.sum >= value {
            self.compensation += (self.sum - next) + value;
        } else {
            self.compensation += (value - next) + self.sum;
        }
        self.sum = next;
    }

    #[inline]
    pub(crate) const fn finish(self) -> f64 {
        self.sum + self.compensation
    }
}

/// Computes a compensated floating-point sum using Neumaier's algorithm.
///
/// Reduces catastrophic cancellation relative to naive left-to-right summation
/// while remaining strictly single-threaded and bit-deterministic.
#[must_use]
pub fn neumaier_sum(values: &[f64]) -> f64 {
    let mut acc = NeumaierSum::default();
    for &value in values {
        acc.add(value);
    }
    acc.finish()
}

/// Converts a `u32` node count or identifier into a `usize` without `as` casts.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] on targets where `u32` does not
/// fit in `usize`.
pub(crate) fn u32_to_usize(value: u32, label: &str) -> Result<usize, AxError> {
    usize::try_from(value).map_err(|_| AxError::SchemaOrUsageValidation {
        message: format!("{label} value {value} does not fit in usize on this platform"),
    })
}

/// Validates node bounds and builds damped, parallel-summed chiral directed edges.
///
/// Each input relation $u \xrightarrow{\kappa, \tau} v$ emits both forward
/// $(u \to v, \beta_\kappa^+)$ and backward $(v \to u, \beta_\kappa^-)$ transitions.
/// Target damping computes each target $y$'s distinct chiral incoming neighbor count
/// $\deg_{\text{chiral}}^{-}(y)$ and distinct connected file count $|F_{\text{chiral}}(y)|$:
///
/// $$\widetilde{w}(x \to y) = \frac{w_{\text{tier}}(\tau)\cdot \beta_\kappa}{\sqrt{1 + \deg_{\text{chiral}}^{-}(y)}} \cdot \left(\ln\!\left(\frac{|F| + 1}{1 + |F_{\text{chiral}}(y)|}\right) + 0.05\right)$$
///
/// Parallel transitions $(x, y)$ are summed in ascending `(from, to)` order using
/// Neumaier compensated summation.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `node_files.len() != node_count`,
/// if `node_count > 0 && file_count == 0`, or if any edge references a [`NodeId`]
/// outside `0..node_count`.
pub fn compute_damped_chiral_edges(
    node_count: u32,
    file_count: u32,
    node_files: &[u32],
    edges: &[StructuralEdge],
) -> Result<Vec<ChiralWeightedEdge>, AxError> {
    let n = u32_to_usize(node_count, "node_count")?;
    if node_files.len() != n {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "node_files length {} does not match node_count {node_count}",
                node_files.len()
            ),
        });
    }
    if n == 0 {
        return Ok(Vec::new());
    }
    if file_count == 0 {
        return Err(AxError::SchemaOrUsageValidation {
            message: "file_count must be >= 1 when node_count > 0".into(),
        });
    }

    let mut raw_transitions: Vec<(u32, u32, f64)> =
        Vec::with_capacity(edges.len().saturating_mul(2));
    let mut incoming_pairs: Vec<(u32, u32)> = Vec::with_capacity(edges.len().saturating_mul(2));
    let mut incoming_files: Vec<(u32, u32)> = Vec::with_capacity(edges.len().saturating_mul(2));

    for edge in edges {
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
        let file_u = node_files.get(u).copied().unwrap_or(0);
        let file_v = node_files.get(v).copied().unwrap_or(0);
        let tier_weight = edge.tier.weight();
        let (forward_weight, backward_weight) = edge.kind.chiral_weights();

        // Forward chiral transition: u -> v.
        raw_transitions.push((edge.from.0, edge.to.0, tier_weight * forward_weight));
        incoming_pairs.push((edge.to.0, edge.from.0));
        incoming_files.push((edge.to.0, file_u));

        // Backward chiral transition: v -> u.
        raw_transitions.push((edge.to.0, edge.from.0, tier_weight * backward_weight));
        incoming_pairs.push((edge.from.0, edge.to.0));
        incoming_files.push((edge.from.0, file_v));
    }

    if raw_transitions.is_empty() {
        return Ok(Vec::new());
    }

    incoming_pairs.sort_unstable();
    incoming_pairs.dedup();
    let mut chiral_in_deg: Vec<u32> = vec![0; n];
    for (target, _source) in incoming_pairs {
        if let Ok(idx) = usize::try_from(target)
            && let Some(slot) = chiral_in_deg.get_mut(idx)
        {
            *slot = slot.saturating_add(1);
        }
    }

    incoming_files.sort_unstable();
    incoming_files.dedup();
    let mut chiral_file_deg: Vec<u32> = vec![0; n];
    for (target, _file_id) in incoming_files {
        if let Ok(idx) = usize::try_from(target)
            && let Some(slot) = chiral_file_deg.get_mut(idx)
        {
            *slot = slot.saturating_add(1);
        }
    }

    let numerator = f64::from(file_count) + 1.0_f64;
    let mut target_damping: Vec<f64> = Vec::with_capacity(n);
    for idx in 0..n {
        let in_deg = chiral_in_deg.get(idx).copied().unwrap_or(0);
        let file_deg = chiral_file_deg.get(idx).copied().unwrap_or(0);
        let deg_factor = 1.0_f64 / (1.0_f64 + f64::from(in_deg)).sqrt();
        let idf_ratio = numerator / (1.0_f64 + f64::from(file_deg));
        let idf_factor = idf_ratio.ln().max(0.0_f64) + PPR_IDF_FLOOR;
        target_damping.push(deg_factor * idf_factor);
    }

    Ok(merge_damped_transitions(raw_transitions, &target_damping))
}

/// Sums parallel damped chiral transitions `(from, to, raw_w)` in ascending `(from, to)`
/// order using Neumaier compensated summation.
fn merge_damped_transitions(
    mut raw_transitions: Vec<(u32, u32, f64)>,
    target_damping: &[f64],
) -> Vec<ChiralWeightedEdge> {
    raw_transitions.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut result: Vec<ChiralWeightedEdge> = Vec::with_capacity(raw_transitions.len());
    let mut iter = raw_transitions.into_iter();
    let Some((first_from, first_to, first_raw)) = iter.next() else {
        return result;
    };

    let mut cur_from = first_from;
    let mut cur_to = first_to;
    let mut cur_acc = NeumaierSum::default();
    let first_damp = usize::try_from(cur_to)
        .ok()
        .and_then(|i| target_damping.get(i).copied())
        .unwrap_or(0.0_f64);
    cur_acc.add(first_raw * first_damp);

    for (from, to, raw_w) in iter {
        let target_damp = usize::try_from(to)
            .ok()
            .and_then(|i| target_damping.get(i).copied())
            .unwrap_or(0.0_f64);
        if from != cur_from || to != cur_to {
            let total = cur_acc.finish();
            if total > 0.0_f64 {
                result.push(ChiralWeightedEdge {
                    from: NodeId(cur_from),
                    to: NodeId(cur_to),
                    weight: total,
                });
            }
            cur_from = from;
            cur_to = to;
            cur_acc = NeumaierSum::default();
        }
        cur_acc.add(raw_w * target_damp);
    }

    let total = cur_acc.finish();
    if total > 0.0_f64 {
        result.push(ChiralWeightedEdge {
            from: NodeId(cur_from),
            to: NodeId(cur_to),
            weight: total,
        });
    }

    result
}

/// Immutable, row-normalized chiral transition matrix in compressed sparse row (`CSR`) format.
#[derive(Debug, Clone, PartialEq)]
pub struct ChiralCsr {
    node_count: u32,
    row_offsets: Vec<usize>,
    col_indices: Vec<u32>,
    probs: Vec<f64>,
    dangling: Vec<usize>,
}

impl ChiralCsr {
    /// Builds a row-normalized chiral `CSR` transition matrix directly from resolved
    /// structural edges and per-node file identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] if `node_files.len() != node_count`,
    /// if `node_count > 0 && file_count == 0`, or if any edge references an out-of-range
    /// [`NodeId`].
    pub fn from_edges(
        node_count: u32,
        file_count: u32,
        node_files: &[u32],
        edges: &[StructuralEdge],
    ) -> Result<Self, AxError> {
        let weighted = compute_damped_chiral_edges(node_count, file_count, node_files, edges)?;
        Self::from_weighted_edges(node_count, &weighted)
    }

    /// Builds a row-normalized chiral `CSR` transition matrix from pre-damped directed
    /// weights, summing parallel `(from, to)` entries in ascending [`NodeId`] order.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] if any edge references a [`NodeId`]
    /// outside `0..node_count` or contains a non-finite or negative weight.
    pub fn from_weighted_edges(
        node_count: u32,
        weighted_edges: &[ChiralWeightedEdge],
    ) -> Result<Self, AxError> {
        let n = u32_to_usize(node_count, "node_count")?;
        if n == 0 {
            return Ok(Self {
                node_count: 0,
                row_offsets: vec![0],
                col_indices: Vec::new(),
                probs: Vec::new(),
                dangling: Vec::new(),
            });
        }

        let mut sorted: Vec<(usize, usize, f64)> = Vec::with_capacity(weighted_edges.len());
        for edge in weighted_edges {
            if !edge.weight.is_finite() || edge.weight < 0.0_f64 {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!(
                        "invalid edge weight {} for ({}, {}): expected finite non-negative value",
                        edge.weight, edge.from.0, edge.to.0
                    ),
                });
            }
            let from = u32_to_usize(edge.from.0, "edge.from")?;
            let to = u32_to_usize(edge.to.0, "edge.to")?;
            if from >= n || to >= n {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!(
                        "edge ({}, {}) references node outside 0..{node_count}",
                        edge.from.0, edge.to.0
                    ),
                });
            }
            if edge.weight > 0.0_f64 {
                sorted.push((from, to, edge.weight));
            }
        }

        sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut merged: Vec<(usize, usize, f64)> = Vec::with_capacity(sorted.len());
        for (from, to, weight) in sorted {
            if let Some(last) = merged.last_mut()
                && last.0 == from
                && last.1 == to
            {
                last.2 += weight;
            } else {
                merged.push((from, to, weight));
            }
        }

        let mut row_offsets: Vec<usize> = vec![0; n + 1];
        for &(from, _to, _weight) in &merged {
            if let Some(next_slot) = row_offsets.get_mut(from + 1) {
                *next_slot += 1;
            }
        }
        for i in 0..n {
            let prev = row_offsets.get(i).copied().unwrap_or(0);
            if let Some(cur) = row_offsets.get_mut(i + 1) {
                *cur += prev;
            }
        }

        let mut col_indices: Vec<u32> = Vec::with_capacity(merged.len());
        let mut probs: Vec<f64> = Vec::with_capacity(merged.len());
        let mut dangling: Vec<usize> = Vec::new();

        for row in 0..n {
            let start = row_offsets.get(row).copied().unwrap_or(0);
            let end = row_offsets.get(row + 1).copied().unwrap_or(start);
            let row_slice = merged.get(start..end).unwrap_or(&[]);

            let mut row_sum_acc = NeumaierSum::default();
            for &(_from, _to, w) in row_slice {
                row_sum_acc.add(w);
            }
            let row_sum = row_sum_acc.finish();

            if !row_sum.is_finite() || row_sum <= 0.0_f64 {
                dangling.push(row);
            } else {
                for &(_from, to, w) in row_slice {
                    let col_u32 =
                        u32::try_from(to).map_err(|_| AxError::SchemaOrUsageValidation {
                            message: format!("column index {to} exceeds u32::MAX"),
                        })?;
                    let prob = w / row_sum;
                    if !prob.is_finite() {
                        return Err(AxError::SchemaOrUsageValidation {
                            message: format!(
                                "non-finite normalized transition probability for row {row} -> {to}"
                            ),
                        });
                    }
                    col_indices.push(col_u32);
                    probs.push(prob);
                }
            }
        }

        Ok(Self {
            node_count,
            row_offsets,
            col_indices,
            probs,
            dangling,
        })
    }

    /// Returns the number of vertices $|V|$ in the graph.
    #[must_use]
    pub const fn node_count(&self) -> u32 {
        self.node_count
    }

    /// Returns the number of stored non-zero chiral directed transitions.
    #[must_use]
    pub const fn edge_count(&self) -> usize {
        self.col_indices.len()
    }

    /// Returns the number of dangling nodes $|D|$ with zero outgoing transition mass.
    #[must_use]
    pub const fn dangling_count(&self) -> usize {
        self.dangling.len()
    }

    /// Returns `true` if `node` is in range and has no outgoing transition probability mass.
    #[must_use]
    pub fn is_dangling(&self, node: NodeId) -> bool {
        let Ok(idx) = usize::try_from(node.0) else {
            return false;
        };
        let (Some(&start), Some(&end)) = (self.row_offsets.get(idx), self.row_offsets.get(idx + 1))
        else {
            return false;
        };
        start == end
    }

    /// Computes a single power-iteration step $\mathcal{T}(\mathbf{current})$ into `out`.
    fn power_step(&self, current: &[f64], personalization: &[f64], out: &mut [f64]) {
        let mut dangling_acc = NeumaierSum::default();
        for &d_idx in &self.dangling {
            if let Some(&val) = current.get(d_idx) {
                dangling_acc.add(val);
            }
        }
        let teleport_coeff = PPR_ALPHA.mul_add(dangling_acc.finish(), 1.0_f64 - PPR_ALPHA);

        for (dst, &v_i) in out.iter_mut().zip(personalization.iter()) {
            *dst = teleport_coeff * v_i;
        }

        for (row, &p_x) in current.iter().enumerate() {
            if p_x == 0.0_f64 {
                continue;
            }
            let scaled_p = PPR_ALPHA * p_x;
            let start = self.row_offsets.get(row).copied().unwrap_or(0);
            let end = self.row_offsets.get(row + 1).copied().unwrap_or(start);
            let cols = self.col_indices.get(start..end).unwrap_or(&[]);
            let weights = self.probs.get(start..end).unwrap_or(&[]);

            for (&col_u32, &prob) in cols.iter().zip(weights.iter()) {
                let Ok(col) = usize::try_from(col_u32) else {
                    continue;
                };
                if let Some(target) = out.get_mut(col) {
                    // Avoid `f64::mul_add`: baseline targets without hardware FMA lower it to a
                    // `libm::fma` call in this hot loop, regressing the `< 1.5 ms` 100k-node PPR budget.
                    #[allow(clippy::suboptimal_flops)]
                    {
                        *target += scaled_p * prob;
                    }
                }
            }
        }
    }

    /// Builds a normalized personalization vector `v` on the probability simplex
    /// together with the strictly ascending list of active positive seed indices.
    ///
    /// Falls back to uniform `1 / N` when no valid positive seed remains.
    #[cfg(test)]
    fn build_personalization(&self, seeds: &[(NodeId, f64)]) -> (Vec<f64>, Vec<usize>) {
        let n = self.row_offsets.len().saturating_sub(1);
        let mut v = vec![0.0_f64; n];

        let mut valid_seeds: Vec<(usize, f64)> = seeds
            .iter()
            .filter_map(|&(node, weight)| {
                let idx = usize::try_from(node.0).ok()?;
                if idx < n && weight.is_finite() && weight > 0.0_f64 {
                    Some((idx, weight))
                } else {
                    None
                }
            })
            .collect();

        if valid_seeds.is_empty() {
            let uniform = 1.0_f64 / f64::from(self.node_count);
            v.fill(uniform);
            return (v, (0..n).collect());
        }

        // Canonical ascending NodeId order ensures order-independent seed accumulation.
        valid_seeds.sort_unstable_by_key(|&(idx, _w)| idx);
        let mut total_acc = NeumaierSum::default();
        let mut active: Vec<usize> = Vec::with_capacity(valid_seeds.len());
        for (idx, weight) in valid_seeds {
            if let Some(slot) = v.get_mut(idx) {
                if *slot == 0.0_f64 {
                    active.push(idx);
                }
                *slot += weight;
            }
            total_acc.add(weight);
        }

        let total = total_acc.finish();
        if !total.is_finite() || total <= 0.0_f64 {
            let uniform = 1.0_f64 / f64::from(self.node_count);
            v.fill(uniform);
            return (v, (0..n).collect());
        }

        for &idx in &active {
            if let Some(slot) = v.get_mut(idx) {
                let normalized = *slot / total;
                if !normalized.is_finite() {
                    let uniform = 1.0_f64 / f64::from(self.node_count);
                    v.fill(uniform);
                    return (v, (0..n).collect());
                }
                *slot = normalized;
            }
        }
        (v, active)
    }
}

/// Sparse bitset-tracked workspace for bit-exact seeded `PPR` iteration.
///
/// Uses a single `N`-wide scatter accumulator (`accum`) reused directly as the
/// returned score vector, paired with a compact `u64` word bitset (`dirty_bits`,
/// `12.5 KB` at `100k` nodes) to emit active entries in strictly ascending order
/// without `sort_unstable()` and without allocating six dense `N`-wide arrays.
struct SparsePprWorkspace<'a> {
    csr: &'a ChiralCsr,
    personalization: &'a [(usize, f64)],
    accum: Vec<f64>,
    dirty_bits: Vec<u64>,
    dirty_words: Vec<usize>,
}

impl<'a> SparsePprWorkspace<'a> {
    fn new(csr: &'a ChiralCsr, n: usize, personalization: &'a [(usize, f64)]) -> Self {
        let words = n.div_ceil(64);
        Self {
            csr,
            personalization,
            accum: vec![0.0_f64; n],
            dirty_bits: vec![0_u64; words],
            dirty_words: Vec::with_capacity(personalization.len().max(64)),
        }
    }

    /// Computes a single sparse-active power step identical bit-for-bit to dense [`ChiralCsr::power_step`].
    ///
    /// Leaves `self.accum` and `self.dirty_bits` completely zeroed upon return so the
    /// next step and final result reuse the same allocation with zero extra passes.
    fn step(&mut self, current: &[(usize, f64)], out: &mut Vec<(usize, f64)>) {
        let teleport_coeff = if self.csr.dangling.is_empty() {
            1.0_f64 - PPR_ALPHA
        } else {
            let mut dangling_acc = NeumaierSum::default();
            for &(row, val) in current {
                let start = self.csr.row_offsets.get(row).copied().unwrap_or(0);
                let end = self.csr.row_offsets.get(row + 1).copied().unwrap_or(start);
                if start == end {
                    dangling_acc.add(val);
                }
            }
            PPR_ALPHA.mul_add(dangling_acc.finish(), 1.0_f64 - PPR_ALPHA)
        };

        let accum = &mut self.accum;
        let dirty_bits = &mut self.dirty_bits;
        let dirty_words = &mut self.dirty_words;
        let row_offsets = &self.csr.row_offsets;
        let col_indices = &self.csr.col_indices;
        let probs = &self.csr.probs;

        dirty_words.clear();

        // Initialize seed entries first (guaranteed positive personalization mass).
        for &(seed_idx, v_i) in self.personalization {
            let w_idx = seed_idx >> 6;
            let bit = 1_u64 << (seed_idx & 63);
            if let Some(word) = dirty_bits.get_mut(w_idx) {
                let prev = *word;
                if (prev & bit) == 0 {
                    if prev == 0 {
                        dirty_words.push(w_idx);
                    }
                    *word = prev | bit;
                }
            }
            if let Some(dst) = accum.get_mut(seed_idx) {
                *dst = teleport_coeff * v_i;
            }
        }

        // Accumulate transitions in ascending source-row order for exact bit-determinism.
        for &(row, p_x) in current {
            if p_x == 0.0_f64 {
                continue;
            }
            let scaled_p = PPR_ALPHA * p_x;
            let (Some(&start), Some(&end)) = (row_offsets.get(row), row_offsets.get(row + 1))
            else {
                continue;
            };
            let (Some(cols), Some(weights)) = (col_indices.get(start..end), probs.get(start..end))
            else {
                continue;
            };

            for (&col_u32, &prob) in cols.iter().zip(weights.iter()) {
                let Ok(col) = usize::try_from(col_u32) else {
                    continue;
                };
                let w_idx = col >> 6;
                let bit = 1_u64 << (col & 63);
                if let Some(word) = dirty_bits.get_mut(w_idx) {
                    let prev = *word;
                    if (prev & bit) == 0 {
                        if prev == 0 {
                            dirty_words.push(w_idx);
                        }
                        *word = prev | bit;
                    }
                }
                if let Some(dst) = accum.get_mut(col) {
                    // Keep bit-identical separate multiply-add matching the dense step and avoiding
                    // software `libm::fma` overhead on targets without hardware FMA.
                    #[allow(clippy::suboptimal_flops)]
                    {
                        *dst += scaled_p * prob;
                    }
                }
            }
        }

        // Harvest active indices in strictly ascending order directly from dirty 64-node words.
        out.clear();
        if dirty_words.len() > 1 {
            dirty_words.sort_unstable();
        }
        let accum_len = accum.len();
        for &word_idx in dirty_words.iter() {
            let Some(word_slot) = dirty_bits.get_mut(word_idx) else {
                continue;
            };
            let mut bits = *word_slot;
            *word_slot = 0;
            let base = word_idx << 6;
            let end_col = (base + 64).min(accum_len);
            let Some(chunk) = accum.get_mut(base..end_col) else {
                continue;
            };
            while bits != 0 {
                let tz = usize::try_from(bits.trailing_zeros()).unwrap_or(0);
                bits &= bits - 1;
                if let Some(slot) = chunk.get_mut(tz) {
                    let val = *slot;
                    *slot = 0.0_f64;
                    out.push((base | tz, val));
                }
            }
        }
    }

    /// Consumes the already-zeroed accumulator to materialize final scores with zero extra allocation.
    fn finish_into_dense(mut self, sparse: &[(usize, f64)]) -> Vec<f64> {
        for &(idx, val) in sparse {
            if let Some(dst) = self.accum.get_mut(idx) {
                *dst = val;
            }
        }
        self.accum
    }

    /// Two-pointer sparse `L1` distance removed — fused directly into `SparsePprWorkspace::step_with_l1`.
    fn aitken_extrapolate(
        prev2: &[(usize, f64)],
        prev1: &[(usize, f64)],
        current: &[(usize, f64)],
        out: &mut Vec<(usize, f64)>,
    ) -> bool {
        out.clear();
        out.reserve(current.len());
        let mut p2 = prev2;
        let mut p1 = prev1;
        let mut p0 = current;

        while let (Some((&(k0, v0), r2)), Some((&(k1, v1), r1)), Some((&(k2, v2), r0))) =
            (p2.split_first(), p1.split_first(), p0.split_first())
        {
            if k0 == k1 && k1 == k2 {
                p2 = r2;
                p1 = r1;
                p0 = r0;
                out.push((k0, aitken_component(v0, v1, v2)));
                // Stay in the aligned fast path across consecutive matching runs.
                while let (
                    Some((&(ak0, av0), ar2)),
                    Some((&(ak1, av1), ar1)),
                    Some((&(ak2, av2), ar0)),
                ) = (p2.split_first(), p1.split_first(), p0.split_first())
                    && ak0 == ak1
                    && ak1 == ak2
                {
                    p2 = ar2;
                    p1 = ar1;
                    p0 = ar0;
                    out.push((ak0, aitken_component(av0, av1, av2)));
                }
            } else {
                let min_k = k0.min(k1).min(k2);
                let x0 = if k0 == min_k {
                    p2 = r2;
                    v0
                } else {
                    0.0_f64
                };
                let x1 = if k1 == min_k {
                    p1 = r1;
                    v1
                } else {
                    0.0_f64
                };
                let x2 = if k2 == min_k {
                    p0 = r0;
                    v2
                } else {
                    0.0_f64
                };
                out.push((min_k, aitken_component(x0, x1, x2)));
            }
        }

        // Drain any remaining tail once at least one slice is exhausted.
        loop {
            let k0 = p2.first().map_or(usize::MAX, |&(k, _)| k);
            let k1 = p1.first().map_or(usize::MAX, |&(k, _)| k);
            let k2 = p0.first().map_or(usize::MAX, |&(k, _)| k);
            let min_k = k0.min(k1).min(k2);
            if min_k == usize::MAX {
                break;
            }
            let x0 = if let Some((&(k, v), rest)) = p2.split_first()
                && k == min_k
            {
                p2 = rest;
                v
            } else {
                0.0_f64
            };
            let x1 = if let Some((&(k, v), rest)) = p1.split_first()
                && k == min_k
            {
                p1 = rest;
                v
            } else {
                0.0_f64
            };
            let x2 = if let Some((&(k, v), rest)) = p0.split_first()
                && k == min_k
            {
                p0 = rest;
                v
            } else {
                0.0_f64
            };
            out.push((min_k, aitken_component(x0, x1, x2)));
        }

        let mut sum_acc = NeumaierSum::default();
        for &(_idx, val) in out.iter() {
            sum_acc.add_non_negative(val);
        }

        let total = sum_acc.finish();
        if !total.is_finite() || total <= 0.0_f64 {
            return false;
        }

        for (_idx, val) in out.iter_mut() {
            let normalized = *val / total;
            if !normalized.is_finite() {
                return false;
            }
            *val = normalized;
        }
        true
    }
}

/// Two-pointer sparse `L1` distance over strictly ascending deduplicated `(idx, val)` slices.
fn l1_distance_sparse_neumaier(mut a: &[(usize, f64)], mut b: &[(usize, f64)]) -> f64 {
    let mut acc = NeumaierSum::default();
    while let (Some((&(ia, va), a_rest)), Some((&(ib, vb), b_rest))) =
        (a.split_first(), b.split_first())
    {
        match ia.cmp(&ib) {
            Ordering::Equal => {
                acc.add_non_negative((va - vb).abs());
                a = a_rest;
                b = b_rest;
                // Stay in the aligned fast path across consecutive matching runs.
                while let (Some((&(aa, ava), ar)), Some((&(ab, avb), br))) =
                    (a.split_first(), b.split_first())
                    && aa == ab
                {
                    acc.add_non_negative((ava - avb).abs());
                    a = ar;
                    b = br;
                }
            }
            Ordering::Less => {
                acc.add_non_negative(va.abs());
                a = a_rest;
            }
            Ordering::Greater => {
                acc.add_non_negative(vb.abs());
                b = b_rest;
            }
        }
    }
    for &(_ia, va) in a {
        acc.add_non_negative(va.abs());
    }
    for &(_ib, vb) in b {
        acc.add_non_negative(vb.abs());
    }
    acc.finish()
}

/// Computes a single component's clamped Kamvar/Aitken `Delta^2` extrapolation.
#[inline]
fn aitken_component(x0: f64, x1: f64, x2: f64) -> f64 {
    let dx0 = x1 - x0;
    let dx1 = x2 - x1;
    let denom = dx1 - dx0;
    let raw = if denom.abs() <= PPR_AITKEN_DENOM_EPS || !denom.is_finite() {
        x2
    } else {
        let candidate = x2 - (dx1 * dx1) / denom;
        if candidate.is_finite() { candidate } else { x2 }
    };
    raw.max(0.0_f64)
}

/// Pre-allocated dense iteration buffers shared between dense solve and sparse-to-dense handoff.
struct DenseBuffers {
    prev2: Vec<f64>,
    prev1: Vec<f64>,
    current: Vec<f64>,
    next: Vec<f64>,
    extrap: Vec<f64>,
    extrap_eval: Vec<f64>,
}

/// Expands a compact sparse `(idx, val)` slice into a zero-initialized `N`-wide vector.
fn expand_sparse(n: usize, sparse: &[(usize, f64)]) -> Vec<f64> {
    let mut dense = vec![0.0_f64; n];
    for &(idx, val) in sparse {
        if let Some(dst) = dense.get_mut(idx) {
            *dst = val;
        }
    }
    dense
}

impl ChiralCsr {
    /// Solves unseeded global Chiral `PPR` using uniform personalization.
    #[must_use]
    pub fn solve_unseeded(&self) -> PprResult {
        self.solve_ppr(&[])
    }

    /// Solves bit-deterministic single-threaded Chiral Personalized `PageRank`
    /// with Neumaier compensated summation and monotone-gated Kamvar/Aitken acceleration.
    ///
    /// Empty graphs (`N == 0`) return an empty vector in `0` iterations. Empty or
    /// non-positive seed sets fall back to uniform personalization.
    #[must_use]
    pub fn solve_ppr(&self, seeds: &[(NodeId, f64)]) -> PprResult {
        let n = self.row_offsets.len().saturating_sub(1);
        if n == 0 {
            return PprResult {
                scores: Vec::new(),
                iterations: 0,
                residual_l1: 0.0_f64,
                converged: true,
            };
        }

        self.build_sparse_personalization(seeds).map_or_else(
            || {
                let uniform = 1.0_f64 / f64::from(self.node_count);
                self.solve_dense(&vec![uniform; n])
            },
            |personal| self.solve_sparse(n, &personal),
        )
    }

    /// Builds a sparse normalized personalization vector if `0 < |S_0| <= N / 4`,
    /// or `None` when falling back to uniform personalization.
    fn build_sparse_personalization(&self, seeds: &[(NodeId, f64)]) -> Option<Vec<(usize, f64)>> {
        let n = self.row_offsets.len().saturating_sub(1);
        let mut valid_seeds: Vec<(usize, f64)> = seeds
            .iter()
            .filter_map(|&(node, weight)| {
                let idx = usize::try_from(node.0).ok()?;
                if idx < n && weight.is_finite() && weight > 0.0_f64 {
                    Some((idx, weight))
                } else {
                    None
                }
            })
            .collect();

        if valid_seeds.is_empty() {
            return None;
        }

        valid_seeds.sort_unstable_by_key(|&(idx, _w)| idx);
        let mut merged: Vec<(usize, f64)> = Vec::with_capacity(valid_seeds.len());
        let mut total_acc = NeumaierSum::default();
        for (idx, weight) in valid_seeds {
            if let Some(last) = merged.last_mut()
                && last.0 == idx
            {
                last.1 += weight;
            } else {
                merged.push((idx, weight));
            }
            total_acc.add(weight);
        }

        let total = total_acc.finish();
        if !total.is_finite() || total <= 0.0_f64 {
            return None;
        }

        for (_idx, val) in &mut merged {
            let normalized = *val / total;
            if !normalized.is_finite() {
                return None;
            }
            *val = normalized;
        }
        (merged.len() <= n / 4).then_some(merged)
    }

    /// Runs the sparse-active solver, falling back to dense if the active frontier exceeds `N / 2`.
    fn solve_sparse(&self, n: usize, personalization: &[(usize, f64)]) -> PprResult {
        let cap = n.min(4096);
        let mut prev2: Vec<(usize, f64)> = Vec::with_capacity(cap);
        let mut prev1: Vec<(usize, f64)> = Vec::with_capacity(cap);
        let mut current: Vec<(usize, f64)> = Vec::with_capacity(cap);
        current.extend_from_slice(personalization);
        let mut next: Vec<(usize, f64)> = Vec::with_capacity(cap);
        let mut extrap: Vec<(usize, f64)> = Vec::with_capacity(cap);
        let mut extrap_eval: Vec<(usize, f64)> = Vec::with_capacity(cap);

        let mut ws = SparsePprWorkspace::new(self, n, personalization);
        let mut history_len = 1_u32;
        let mut residual_l1 = f64::INFINITY;
        let mut iterations = 0_u32;
        let mut converged = false;

        for iter in 1..=PPR_MAX_ITERATIONS {
            if current.len() > n / 2 {
                let dense_p = expand_sparse(n, personalization);
                let bufs = DenseBuffers {
                    prev2: expand_sparse(n, &prev2),
                    prev1: expand_sparse(n, &prev1),
                    current: expand_sparse(n, &current),
                    next: vec![0.0_f64; n],
                    extrap: vec![0.0_f64; n],
                    extrap_eval: vec![0.0_f64; n],
                };
                return self.finish_dense(&dense_p, bufs, iter, history_len);
            }

            ws.step(&current, &mut next);
            residual_l1 = l1_distance_sparse_neumaier(&next, &current);

            core::mem::swap(&mut prev2, &mut prev1);
            core::mem::swap(&mut prev1, &mut current);
            core::mem::swap(&mut current, &mut next);
            history_len = history_len.saturating_add(1);
            iterations = iter;

            if residual_l1 < PPR_L1_CONVERGENCE_TOL {
                converged = true;
                break;
            }

            if iter >= 2
                && iter.is_multiple_of(PPR_AITKEN_STRIDE)
                && history_len >= 3
                && SparsePprWorkspace::aitken_extrapolate(&prev2, &prev1, &current, &mut extrap)
            {
                ws.step(&extrap, &mut extrap_eval);
                let extrap_res = l1_distance_sparse_neumaier(&extrap_eval, &extrap);
                if extrap_res.is_finite() && extrap_res < residual_l1 {
                    core::mem::swap(&mut prev1, &mut extrap);
                    core::mem::swap(&mut current, &mut extrap_eval);
                    residual_l1 = extrap_res;
                    history_len = 2;

                    if residual_l1 < PPR_L1_CONVERGENCE_TOL {
                        converged = true;
                        break;
                    }
                }
            }
        }

        PprResult {
            scores: ws.finish_into_dense(&current),
            iterations,
            residual_l1,
            converged,
        }
    }

    /// Runs the dense solver for uniform or broad-seed personalization vectors.
    fn solve_dense(&self, personalization: &[f64]) -> PprResult {
        let n = personalization.len();
        let bufs = DenseBuffers {
            prev2: vec![0.0_f64; n],
            prev1: vec![0.0_f64; n],
            current: personalization.to_vec(),
            next: vec![0.0_f64; n],
            extrap: vec![0.0_f64; n],
            extrap_eval: vec![0.0_f64; n],
        };
        self.finish_dense(personalization, bufs, 1, 1)
    }

    fn finish_dense(
        &self,
        personalization: &[f64],
        mut bufs: DenseBuffers,
        start_iter: u32,
        mut history_len: u32,
    ) -> PprResult {
        let mut residual_l1 = f64::INFINITY;
        let mut iterations = start_iter.saturating_sub(1);
        let mut converged = false;

        for iter in start_iter..=PPR_MAX_ITERATIONS {
            self.power_step(&bufs.current, personalization, &mut bufs.next);
            residual_l1 = l1_distance_neumaier(&bufs.next, &bufs.current);

            core::mem::swap(&mut bufs.prev2, &mut bufs.prev1);
            core::mem::swap(&mut bufs.prev1, &mut bufs.current);
            core::mem::swap(&mut bufs.current, &mut bufs.next);
            history_len = history_len.saturating_add(1);
            iterations = iter;

            if residual_l1 < PPR_L1_CONVERGENCE_TOL {
                converged = true;
                break;
            }

            if iter >= 2
                && iter.is_multiple_of(PPR_AITKEN_STRIDE)
                && history_len >= 3
                && compute_aitken_extrapolate(
                    &bufs.prev2,
                    &bufs.prev1,
                    &bufs.current,
                    &mut bufs.extrap,
                )
            {
                self.power_step(&bufs.extrap, personalization, &mut bufs.extrap_eval);
                let extrap_res = l1_distance_neumaier(&bufs.extrap_eval, &bufs.extrap);
                if extrap_res.is_finite() && extrap_res < residual_l1 {
                    core::mem::swap(&mut bufs.prev1, &mut bufs.extrap);
                    core::mem::swap(&mut bufs.current, &mut bufs.extrap_eval);
                    residual_l1 = extrap_res;
                    history_len = 2;

                    if residual_l1 < PPR_L1_CONVERGENCE_TOL {
                        converged = true;
                        break;
                    }
                }
            }
        }

        PprResult {
            scores: bufs.current,
            iterations,
            residual_l1,
            converged,
        }
    }
}

/// Computes the `L1` distance `||a - b||_1` using Neumaier summation.
fn l1_distance_neumaier(a: &[f64], b: &[f64]) -> f64 {
    let mut acc = NeumaierSum::default();
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc.add((x - y).abs());
    }
    acc.finish()
}

/// Computes the per-component Kamvar/Aitken $\Delta^2$ extrapolate and projects it
/// onto the probability simplex $\Delta^{N-1}$.
///
/// Returns `false` if the projected sum is non-finite or non-positive.
fn compute_aitken_extrapolate(
    prev2: &[f64],
    prev1: &[f64],
    current: &[f64],
    out: &mut [f64],
) -> bool {
    let mut sum_acc = NeumaierSum::default();

    for (((&x0, &x1), &x2), dst) in prev2
        .iter()
        .zip(prev1.iter())
        .zip(current.iter())
        .zip(out.iter_mut())
    {
        let raw = aitken_component(x0, x1, x2);
        *dst = raw;
        sum_acc.add(raw);
    }

    let total = sum_acc.finish();
    if !total.is_finite() || total <= 0.0_f64 {
        return false;
    }

    for slot in out.iter_mut() {
        let normalized = *slot / total;
        if !normalized.is_finite() {
            return false;
        }
        *slot = normalized;
    }
    true
}

/// Ranks `PPR` scores strictly descending with deterministic tie-breaking:
/// `(p[v].total_cmp(&p[u]), rel_path, start_byte, symbol_name)`.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if any [`PprRankMeta::node_id`] is
/// out of range for `scores`.
pub fn rank_ppr_scores(
    scores: &[f64],
    metadata: &[PprRankMeta],
) -> Result<Vec<RankedNode>, AxError> {
    let mut entries: Vec<(&PprRankMeta, f64)> = Vec::with_capacity(metadata.len());
    for meta in metadata {
        let idx = u32_to_usize(meta.node_id.0, "meta.node_id")?;
        let Some(&score) = scores.get(idx) else {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "metadata node_id {} is out of bounds for scores len {}",
                    meta.node_id.0,
                    scores.len()
                ),
            });
        };
        entries.push((meta, score));
    }

    // Note: score comparison (v.total_cmp(&u)) already orders higher scores first.
    entries.sort_unstable_by(|&(meta_u, score_u), &(meta_v, score_v)| {
        score_v
            .total_cmp(&score_u)
            .then_with(|| meta_u.rel_path.cmp(&meta_v.rel_path))
            .then_with(|| meta_u.start_byte.cmp(&meta_v.start_byte))
            .then_with(|| meta_u.symbol_name.cmp(&meta_v.symbol_name))
            .then_with(|| meta_u.node_id.cmp(&meta_v.node_id))
    });

    Ok(entries
        .into_iter()
        .map(|(meta, score)| RankedNode {
            node_id: meta.node_id,
            score,
        })
        .collect())
}

/// Deterministic comparison helper matching [`rank_ppr_scores`] order without allocation.
#[must_use]
pub fn cmp_ranked_meta(
    score_u: f64,
    meta_u: &PprRankMeta,
    score_v: f64,
    meta_v: &PprRankMeta,
) -> Ordering {
    score_v
        .total_cmp(&score_u)
        .then_with(|| meta_u.rel_path.cmp(&meta_v.rel_path))
        .then_with(|| meta_u.start_byte.cmp(&meta_v.start_byte))
        .then_with(|| meta_u.symbol_name.cmp(&meta_v.symbol_name))
        .then_with(|| meta_u.node_id.cmp(&meta_v.node_id))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::{
        ChiralCsr, ChiralWeightedEdge, PPR_L1_CONVERGENCE_TOL, PPR_SIMPLEX_SUM_TOL, PprRankMeta,
        StructuralEdge, neumaier_sum, rank_ppr_scores,
    };
    use crate::types::{EdgeKind, NodeId, ProvenanceTier, RelPath};

    fn assert_simplex_valid(scores: &[f64]) {
        assert!(scores.iter().all(|&s| s.is_finite() && s >= 0.0_f64));
        let sum = neumaier_sum(scores);
        assert!(
            (sum - 1.0_f64).abs() <= PPR_SIMPLEX_SUM_TOL,
            "simplex conservation failed: sum={sum}"
        );
    }

    #[test]
    fn neumaier_sum_prevents_catastrophic_cancellation() {
        let vals = [1.0_f64, 1e100_f64, 1.0_f64, -1e100_f64];
        assert!((neumaier_sum(&vals) - 2.0_f64).abs() <= f64::EPSILON);
    }

    #[test]
    fn empty_graph_returns_empty_in_zero_iterations() -> Result<(), Box<dyn std::error::Error>> {
        let csr = ChiralCsr::from_edges(0, 0, &[], &[])?;
        let res = csr.solve_ppr(&[]);
        assert_eq!(res.scores, Vec::<f64>::new());
        assert_eq!(res.iterations, 0);
        assert!(res.converged);
        Ok(())
    }

    #[test]
    fn dangling_only_and_empty_seed_conserve_simplex() -> Result<(), Box<dyn std::error::Error>> {
        let files = [0_u32, 1, 2, 3, 4];
        let csr = ChiralCsr::from_edges(5, 5, &files, &[])?;
        assert_eq!(csr.dangling_count(), 5);

        // Empty seed set falls back to uniform personalization.
        let unseeded = csr.solve_ppr(&[]);
        assert!(unseeded.converged);
        assert_simplex_valid(&unseeded.scores);
        for &score in &unseeded.scores {
            assert!((score - 0.2_f64).abs() <= 1e-12_f64);
        }

        // All non-positive seeds also fall back to uniform.
        let bad_seeds = csr.solve_ppr(&[(NodeId(0), 0.0), (NodeId(1), -5.0), (NodeId(99), 1.0)]);
        assert_eq!(bad_seeds.scores, unseeded.scores);

        // Seeded dangling-only graph places mass strictly on the seed.
        let seeded = csr.solve_ppr(&[(NodeId(2), 3.0)]);
        assert!(seeded.converged);
        assert_simplex_valid(&seeded.scores);
        assert!((seeded.scores.get(2).copied().unwrap_or(0.0) - 1.0_f64).abs() <= 1e-12_f64);
        Ok(())
    }

    #[test]
    fn bipartite_cycle_aitken_stress_converges_monotonically()
    -> Result<(), Box<dyn std::error::Error>> {
        // Complete bipartite K_{4,4}: eigenvalue -1 drives strong odd/even oscillation.
        let n = 8_u32;
        let mut edges = Vec::new();
        for a in 0..4_u32 {
            for b in 4..8_u32 {
                edges.push(ChiralWeightedEdge {
                    from: NodeId(a),
                    to: NodeId(b),
                    weight: 1.0_f64,
                });
                edges.push(ChiralWeightedEdge {
                    from: NodeId(b),
                    to: NodeId(a),
                    weight: 1.0_f64,
                });
            }
        }

        let csr = ChiralCsr::from_weighted_edges(n, &edges)?;
        let res = csr.solve_ppr(&[(NodeId(0), 1.0)]);
        assert_simplex_valid(&res.scores);
        assert!(res.converged, "residual={}", res.residual_l1);
        assert!(res.residual_l1 < PPR_L1_CONVERGENCE_TOL);
        Ok(())
    }

    #[test]
    fn utility_sinkhole_ranks_below_domain_orchestrator() -> Result<(), Box<dyn std::error::Error>>
    {
        // 100 files: node 0 is a utility logger called by 95% of files.
        // Nodes 100..=103 form a tight domain orchestrator subsystem across 2 files.
        let file_count = 100_u32;
        let mut node_files: Vec<u32> = (0..file_count).collect();
        node_files.extend([98_u32, 98, 99, 99]);
        let node_count = u32::try_from(node_files.len())?;

        let logger = NodeId(0);
        let orch = NodeId(100);
        let svc_a = NodeId(101);
        let svc_b = NodeId(102);
        let svc_c = NodeId(103);

        let mut edges = Vec::new();
        for caller in 1..96_u32 {
            edges.push(StructuralEdge {
                from: NodeId(caller),
                to: logger,
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            });
        }
        for target in [svc_a, svc_b, svc_c] {
            edges.push(StructuralEdge {
                from: orch,
                to: target,
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            });
            edges.push(StructuralEdge {
                from: target,
                to: orch,
                kind: EdgeKind::UsesType,
                tier: ProvenanceTier::LspVerified,
            });
        }
        edges.push(StructuralEdge {
            from: orch,
            to: logger,
            kind: EdgeKind::Calls,
            tier: ProvenanceTier::LspVerified,
        });

        let csr = ChiralCsr::from_edges(node_count, file_count, &node_files, &edges)?;
        let res = csr.solve_ppr(&[(orch, 1.0)]);
        assert_simplex_valid(&res.scores);
        let score_logger = res.scores.first().copied().unwrap_or(f64::MAX);
        let score_orch = res.scores.get(100).copied().unwrap_or(0.0);
        let score_svc_a = res.scores.get(101).copied().unwrap_or(0.0);
        assert!(
            score_logger < score_orch,
            "sinkhole logger ({score_logger}) should rank below orchestrator ({score_orch})"
        );
        assert!(
            score_logger < score_svc_a,
            "sinkhole logger ({score_logger}) should rank below domain service ({score_svc_a})"
        );
        Ok(())
    }

    #[test]
    fn tie_breaking_matches_contract_order() -> Result<(), Box<dyn std::error::Error>> {
        let scores = [0.25_f64, 0.50, 0.50, 0.50];
        let meta = vec![
            PprRankMeta {
                node_id: NodeId(0),
                rel_path: RelPath::parse("src/a.rs")?,
                start_byte: 1,
                symbol_name: "aaa".into(),
            },
            PprRankMeta {
                node_id: NodeId(1),
                rel_path: RelPath::parse("src/b.rs")?,
                start_byte: 20,
                symbol_name: "alpha".into(),
            },
            PprRankMeta {
                node_id: NodeId(2),
                rel_path: RelPath::parse("src/b.rs")?,
                start_byte: 10,
                symbol_name: "zeta".into(),
            },
            PprRankMeta {
                node_id: NodeId(3),
                rel_path: RelPath::parse("src/a.rs")?,
                start_byte: 50,
                symbol_name: "omega".into(),
            },
        ];

        let ranked = rank_ppr_scores(&scores, &meta)?;
        let order: Vec<NodeId> = ranked.iter().map(|r| r.node_id).collect();
        assert_eq!(order, vec![NodeId(3), NodeId(2), NodeId(1), NodeId(0)]);
        Ok(())
    }

    #[test]
    fn ppr_is_bit_identical_across_repeated_runs() -> Result<(), Box<dyn std::error::Error>> {
        let n = 64_u32;
        let files: Vec<u32> = (0..n).map(|i| i / 4).collect();
        let mut edges = Vec::new();
        for i in 0..n {
            edges.push(StructuralEdge {
                from: NodeId(i),
                to: NodeId((i + 1) % n),
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::AstExtracted,
            });
            edges.push(StructuralEdge {
                from: NodeId(i),
                to: NodeId((i * 7 + 3) % n),
                kind: EdgeKind::UsesType,
                tier: ProvenanceTier::LspVerified,
            });
        }
        let csr = ChiralCsr::from_edges(n, 16, &files, &edges)?;
        let seeds_a = [(NodeId(1), 0.7), (NodeId(9), 0.3)];
        let seeds_b = [(NodeId(9), 0.3), (NodeId(1), 0.7)];
        let run1 = csr.solve_ppr(&seeds_a);
        let run2 = csr.solve_ppr(&seeds_b);
        assert_eq!(run1.iterations, run2.iterations);
        for (a, b) in run1.scores.iter().zip(run2.scores.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }
        Ok(())
    }

    #[test]
    fn sparse_matches_dense_bit_for_bit() -> Result<(), Box<dyn std::error::Error>> {
        let n = 40_u32;
        let mut edges = Vec::new();
        for i in 0..36_u32 {
            edges.push(ChiralWeightedEdge {
                from: NodeId(i),
                to: NodeId((i + 1) % 36),
                weight: 1.0_f64,
            });
            if i % 3 == 0 {
                edges.push(ChiralWeightedEdge {
                    from: NodeId(i),
                    to: NodeId(36 + (i % 4)), // dangling leaves
                    weight: 0.4_f64,
                });
            }
        }
        let csr = ChiralCsr::from_weighted_edges(n, &edges)?;
        let (personalization, _personal_active) =
            csr.build_personalization(&[(NodeId(0), 1.0), (NodeId(5), 2.0)]);
        let sparse_personal = csr
            .build_sparse_personalization(&[(NodeId(0), 1.0), (NodeId(5), 2.0)])
            .ok_or("expected sparse personalization")?;
        let sparse = csr.solve_sparse(usize::try_from(n)?, &sparse_personal);
        let dense = csr.solve_dense(&personalization);

        assert_eq!(sparse.iterations, dense.iterations);
        assert_eq!(sparse.converged, dense.converged);
        assert_eq!(sparse.residual_l1.to_bits(), dense.residual_l1.to_bits());
        for (s, d) in sparse.scores.iter().zip(dense.scores.iter()) {
            assert_eq!(s.to_bits(), d.to_bits());
        }
        Ok(())
    }

    #[test]
    fn synthetic_100k_node_csr_ppr_benchmark() -> Result<(), Box<dyn std::error::Error>> {
        let n = 100_000_u32;
        let file_count = 5_000_u32;
        let node_files: Vec<u32> = (0..n).map(|i| i / 20).collect();
        let mut struct_edges = Vec::with_capacity(200_000);
        for i in 0..n {
            let base = (i / 20) * 20;
            struct_edges.push(StructuralEdge {
                from: NodeId(i),
                to: NodeId(base + ((i + 1) % 20)),
                kind: EdgeKind::Calls,
                tier: ProvenanceTier::LspVerified,
            });
            if i % 20 == 0 {
                // Cross-module dependency linking adjacent subsystems.
                struct_edges.push(StructuralEdge {
                    from: NodeId(i),
                    to: NodeId((base + 20) % n),
                    kind: EdgeKind::Imports,
                    tier: ProvenanceTier::AstExtracted,
                });
            }
        }
        let csr = ChiralCsr::from_edges(n, file_count, &node_files, &struct_edges)?;
        let t0 = Instant::now();
        let res = csr.solve_ppr(&[(NodeId(0), 1.0)]);
        let elapsed = t0.elapsed();

        assert_simplex_valid(&res.scores);
        assert!(res.converged, "residual={}", res.residual_l1);
        let _ = elapsed;
        #[cfg(not(debug_assertions))]
        assert!(
            elapsed.as_secs_f64() < 0.0015_f64,
            "100k-node release PPR took {elapsed:?}, expected < 1.5ms"
        );
        let _ = elapsed;
        Ok(())
    }
}
