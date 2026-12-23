//! Pure diversity-regularized `Modified CELF` knapsack optimizer with indivisible
//! signature-type closure and distance-gated body upgrades.

use core::cmp::Ordering;
use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use crate::error::AxError;
use crate::token::{estimate_tokens, smoothed_celf_cost};
use crate::types::{CommunityId, LineRange, NodeId, RelPath, SymbolKind};

/// Concave community-diversity weight ($\omega = 0.30$) in the `Modified CELF` objective.
pub const CELF_DIVERSITY_OMEGA: f64 = 0.30_f64;

/// Additive token-cost smoothing offset ($\widetilde{c}(e) = c(e) + 12$) preventing tiny-node bias.
pub const CELF_SMOOTHED_COST_OFFSET: u32 = 12_u32;

/// Maximum unweighted `BFS` distance from `S_0 ∩ V` eligible for Zone-B body upgrades.
pub const BODY_UPGRADE_MAX_SEED_DISTANCE: u32 = 2_u32;

/// Candidate operation scheduled on the `Modified CELF` lazy max-heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CandidateKind {
    /// Admit a symbol skeleton together with its missing signature-type closure.
    Skeleton(NodeId),
    /// Upgrade an already-admitted callable skeleton to its verbatim implementation body.
    BodyUpgrade(NodeId),
}

impl CandidateKind {
    /// Returns the underlying graph node identifier.
    #[must_use]
    pub const fn node_id(self) -> NodeId {
        match self {
            Self::Skeleton(id) | Self::BodyUpgrade(id) => id,
        }
    }

    const fn kind_rank(self) -> u8 {
        match self {
            Self::Skeleton(_) => 0,
            Self::BodyUpgrade(_) => 1,
        }
    }
}

impl Ord for CandidateKind {
    fn cmp(&self, other: &Self) -> Ordering {
        self.node_id()
            .cmp(&other.node_id())
            .then_with(|| self.kind_rank().cmp(&other.kind_rank()))
    }
}

impl PartialOrd for CandidateKind {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Immutable in-memory symbol metadata consumed by the pure packing engine.
///
/// No disk I/O is ever performed against these records; skeleton and optional
/// full-body text are supplied directly by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackNode {
    /// Graph node identifier (expected to match its index `0..nodes.len()`).
    pub node_id: NodeId,
    /// `CPM`-Leiden community assignment for this symbol.
    pub community: CommunityId,
    /// Validated workspace-relative `POSIX` path.
    pub rel_path: RelPath,
    /// 1-based inclusive line span within `rel_path`.
    pub line_range: LineRange,
    /// Zero-based byte offset of the symbol definition inside its file.
    pub start_byte: u32,
    /// Lowercase 8-character hexadecimal `BLAKE3` prefix for `[READ_RECIPE]`.
    pub blake3_8: String,
    /// Qualified symbol name.
    pub qualified_name: String,
    /// Structural symbol category.
    pub kind: SymbolKind,
    /// Pre-extracted compact signature or skeleton text.
    pub skeleton_text: String,
    /// Optional verbatim implementation body (eligible only in Zone B when `d(S_0, v) <= 2`).
    pub full_body_text: Option<String>,
    /// In-repository signature-type node IDs referenced in this symbol's signature.
    pub signature_type_closure: Vec<NodeId>,
    /// Exact token cost of the formatted skeleton block (including its canonical header).
    pub skeleton_tokens: u32,
    /// Exact token cost of the formatted full-body block when `full_body_text` is `Some`.
    pub full_body_tokens: u32,
}

/// Descriptor bundle passed to [`PackNode::new`] to avoid wide constructor argument lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackNodeSpec {
    /// Graph node identifier.
    pub node_id: NodeId,
    /// `CPM`-Leiden community assignment.
    pub community: CommunityId,
    /// Validated workspace-relative `POSIX` path.
    pub rel_path: RelPath,
    /// 1-based inclusive line span.
    pub line_range: LineRange,
    /// Zero-based byte offset of the symbol definition.
    pub start_byte: u32,
    /// Lowercase 8-character hexadecimal `BLAKE3` prefix.
    pub blake3_8: String,
    /// Qualified symbol name.
    pub qualified_name: String,
    /// Structural symbol category.
    pub kind: SymbolKind,
    /// Compact signature or skeleton text.
    pub skeleton_text: String,
    /// Optional verbatim implementation body.
    pub full_body_text: Option<String>,
    /// Referenced in-repository signature-type node IDs.
    pub signature_type_closure: Vec<NodeId>,
}

impl PackNode {
    /// Constructs a validated [`PackNode`] with exact formatted-block token counts.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] if `spec.line_range` is invalid or
    /// `spec.blake3_8` is not exactly 8 lowercase ASCII hexadecimal characters.
    pub fn new(spec: PackNodeSpec) -> Result<Self, AxError> {
        if !spec.line_range.is_valid() {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "invalid line range {}:{} for node {}",
                    spec.line_range.start_line, spec.line_range.end_line, spec.node_id
                ),
            });
        }
        if !is_lower_hex_8(&spec.blake3_8) {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "invalid blake3_8 '{}' for node {}: expected 8 lowercase hex chars",
                    spec.blake3_8, spec.node_id
                ),
            });
        }

        let mut node = Self {
            node_id: spec.node_id,
            community: spec.community,
            rel_path: spec.rel_path,
            line_range: spec.line_range,
            start_byte: spec.start_byte,
            blake3_8: spec.blake3_8,
            qualified_name: spec.qualified_name,
            kind: spec.kind,
            skeleton_text: spec.skeleton_text,
            full_body_text: spec.full_body_text,
            signature_type_closure: spec.signature_type_closure,
            skeleton_tokens: 0,
            full_body_tokens: 0,
        };
        node.skeleton_tokens = estimate_tokens(&format_symbol_block(&node, false));
        node.full_body_tokens = if node.full_body_text.is_some() {
            estimate_tokens(&format_symbol_block(&node, true))
        } else {
            0
        };
        Ok(node)
    }

    /// Incremental token cost $\Delta c_{\text{body}}(v) = \max(1, c_{\text{full}}(v) - c_{\text{skel}}(v))$
    /// for upgrading this symbol from skeleton to full body.
    #[must_use]
    pub const fn body_upgrade_delta_tokens(&self) -> u32 {
        let diff = self.full_body_tokens.saturating_sub(self.skeleton_tokens);
        if diff == 0 { 1 } else { diff }
    }
}

/// Configuration for a single pure `Modified CELF` optimization pass.
#[derive(Debug, Clone)]
pub struct CelfRequest<'a> {
    /// Immutable slice of graph nodes indexed by `NodeId(0..nodes.len())`.
    pub nodes: &'a [PackNode],
    /// Finite non-negative ranking score vector (`scores.len() == nodes.len()`).
    pub scores: &'a [f64],
    /// Hard token budget for this zone pass.
    pub budget: u32,
    /// Nodes already admitted before this pass (empty for Zone A; Zone-A set for Zone B).
    pub initial_selected: &'a [NodeId],
    /// Optional unweighted `BFS` distances from `S_0 ∩ V` (Zone B only).
    pub seed_distances: Option<&'a [Option<u32>]>,
    /// Whether `CandidateKind::BodyUpgrade` is allowed during this pass (strictly Zone B).
    pub allow_body_upgrades: bool,
}

/// Result produced by [`run_modified_celf`].
#[derive(Debug, Clone, PartialEq)]
pub struct CelfResult {
    /// Newly admitted skeleton/type nodes (excluding `initial_selected`), sorted by `NodeId`.
    pub selected_skeletons: Vec<NodeId>,
    /// Callables selected for verbatim body upgrade (strictly empty when disallowed), sorted by `NodeId`.
    pub upgraded_bodies: Vec<NodeId>,
    /// Deferred oversized candidate node IDs to emit as `[READ_RECIPE]` pointers.
    pub deferred_recipes: Vec<NodeId>,
    /// Exact sum of token costs consumed by newly admitted skeletons and body upgrades (`<= budget`).
    pub used_tokens: u32,
    /// Value of the concave submodular objective $F(S_{\text{init}} \cup S_{\text{win}})$.
    pub objective_value: f64,
    /// Value achieved by the lazy greedy branch $F(S_{\text{init}} \cup S_{\text{CELF}})$.
    pub greedy_objective_value: f64,
    /// Value achieved by the best single feasible bundle $F(S_{\text{init}} \cup S_{\text{best}})$.
    pub single_best_objective_value: f64,
    /// Whether the single-best bundle branch strictly beat the greedy branch.
    pub chose_single_best: bool,
}

/// Returns `true` if `kind` represents a signature-type stub eligible for atomic closure.
#[must_use]
pub const fn is_signature_type_kind(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Struct
            | SymbolKind::Enum
            | SymbolKind::Trait
            | SymbolKind::TypeAlias
            | SymbolKind::SpecSchema
            | SymbolKind::Class
    )
}

/// Returns `true` if `kind` represents a callable symbol eligible for Zone-B body upgrade.
#[must_use]
pub const fn is_callable_kind(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Function
            | SymbolKind::Method
            | SymbolKind::Defn
            | SymbolKind::Defmacro
            | SymbolKind::Macro
    )
}

/// Formats a deterministic single-symbol block with a canonical pure-ASCII header.
///
/// Always terminates with `'\n'` so concatenated block token counts remain clean
/// and predictable. Never emits timestamps or random identifiers.
#[must_use]
pub fn format_symbol_block(node: &PackNode, include_full_body: bool) -> String {
    let body = if include_full_body {
        node.full_body_text
            .as_deref()
            .unwrap_or(node.skeleton_text.as_str())
    } else {
        node.skeleton_text.as_str()
    };
    let mode = if include_full_body && node.full_body_text.is_some() {
        "full"
    } else {
        "skel"
    };
    let mut out = String::with_capacity(
        node.rel_path
            .as_str()
            .len()
            .saturating_add(node.qualified_name.len())
            .saturating_add(body.len())
            .saturating_add(48),
    );
    let _ = writeln!(
        out,
        "// {}:{}-{} [{}:{}] {}",
        node.rel_path.as_str(),
        node.line_range.start_line,
        node.line_range.end_line,
        symbol_kind_label(node.kind),
        mode,
        node.qualified_name,
    );
    out.push_str(body);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Computes the exact distance-decayed relevance multiplier $2^{-d}$ for body upgrades.
///
/// Returns `0.0` for any distance strictly greater than [`BODY_UPGRADE_MAX_SEED_DISTANCE`].
#[must_use]
pub const fn body_upgrade_decay(distance: u32) -> f64 {
    match distance {
        0 => 1.0_f64,
        1 => 0.5_f64,
        2 => 0.25_f64,
        _ => 0.0_f64,
    }
}

/// Computes unweighted shortest-path `BFS` distances from valid seeds `S_0 ∩ V`
/// over the symmetric (undirected) projection of `edges`.
///
/// Out-of-range node IDs in `edges` or `seeds` are silently ignored. If
/// `S_0 ∩ V` is empty, every entry in the returned vector is `None`.
#[must_use]
pub fn compute_bfs_distances(
    node_count: usize,
    edges: &[(NodeId, NodeId)],
    seeds: &[NodeId],
) -> Vec<Option<u32>> {
    let mut distances = vec![None; node_count];
    if node_count == 0 || seeds.is_empty() {
        return distances;
    }

    let mut queue = VecDeque::new();
    let mut sorted_seeds: Vec<usize> = seeds
        .iter()
        .filter_map(|id| usize::try_from(id.0).ok().filter(|&idx| idx < node_count))
        .collect();
    sorted_seeds.sort_unstable();
    sorted_seeds.dedup();
    if sorted_seeds.is_empty() {
        return distances;
    }

    for seed in sorted_seeds {
        if let Some(slot) = distances.get_mut(seed) {
            *slot = Some(0);
            queue.push_back(seed);
        }
    }

    let mut adjacency = vec![Vec::new(); node_count];
    for &(from, to) in edges {
        let Ok(u) = usize::try_from(from.0) else {
            continue;
        };
        let Ok(v) = usize::try_from(to.0) else {
            continue;
        };
        if u >= node_count || v >= node_count || u == v {
            continue;
        }
        if let Some(adj_u) = adjacency.get_mut(u) {
            adj_u.push(v);
        }
        if let Some(adj_v) = adjacency.get_mut(v) {
            adj_v.push(u);
        }
    }
    for neighbors in &mut adjacency {
        neighbors.sort_unstable();
        neighbors.dedup();
    }

    while let Some(u) = queue.pop_front() {
        let Some(Some(dist_u)) = distances.get(u).copied() else {
            continue;
        };
        let next_dist = dist_u.saturating_add(1);
        if let Some(neighbors) = adjacency.get(u) {
            for &v in neighbors {
                if let Some(slot) = distances.get_mut(v)
                    && slot.is_none()
                {
                    *slot = Some(next_dist);
                    queue.push_back(v);
                }
            }
        }
    }

    distances
}

/// Evaluates the exact concave submodular objective $F(S)$ over a node subset and optional
/// body upgrades.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `scores.len() != nodes.len()`, any score
/// is non-finite, or `nodes` are not indexed contiguously by `NodeId(0..nodes.len())`.
pub fn evaluate_objective(
    nodes: &[PackNode],
    scores: &[f64],
    selected: &[NodeId],
    body_upgrades: &[(NodeId, u32)],
) -> Result<f64, AxError> {
    validate_node_inputs(nodes, scores)?;
    let comm_index = build_community_index(nodes);
    let mut comm_mass = vec![0.0_f64; comm_index.count];
    let mut linear = 0.0_f64;

    let mut seen = vec![false; nodes.len()];
    let mut sorted_selected = selected.to_vec();
    sorted_selected.sort_unstable();
    sorted_selected.dedup();

    for id in sorted_selected {
        let Some(idx) = valid_node_index(id, nodes.len()) else {
            continue;
        };
        if let Some(flag) = seen.get_mut(idx) {
            if *flag {
                continue;
            }
            *flag = true;
        }
        let score = clean_score(scores.get(idx).copied().unwrap_or(0.0_f64));
        linear += score;
        if let Some(&c_idx) = comm_index.node_comm.get(idx)
            && let Some(m) = comm_mass.get_mut(c_idx)
        {
            *m += score;
        }
    }

    let mut sorted_upgrades = body_upgrades.to_vec();
    sorted_upgrades.sort_unstable_by_key(|&(id, _)| id);
    let mut seen_upgrade = vec![false; nodes.len()];
    for (id, dist) in sorted_upgrades {
        if dist > BODY_UPGRADE_MAX_SEED_DISTANCE {
            continue;
        }
        let Some(idx) = valid_node_index(id, nodes.len()) else {
            continue;
        };
        if let Some(flag) = seen_upgrade.get_mut(idx) {
            if *flag {
                continue;
            }
            *flag = true;
        }
        let base_score = clean_score(scores.get(idx).copied().unwrap_or(0.0_f64));
        let body_weight = body_upgrade_decay(dist) * base_score;
        linear += body_weight;
        if let Some(&c_idx) = comm_index.node_comm.get(idx)
            && let Some(m) = comm_mass.get_mut(c_idx)
        {
            *m += body_weight;
        }
    }

    Ok(combine_objective(linear, &comm_mass))
}

/// Runs the pure diversity-regularized `Modified CELF` knapsack optimizer with indivisible
/// signature-type closure and exact reverse-closure heap re-push.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `request.scores.len() != request.nodes.len()`,
/// any score is non-finite, `request.nodes` are not indexed contiguously as `NodeId(0..n)`,
/// or `request.seed_distances` (when provided) does not match `request.nodes.len()`.
pub fn run_modified_celf(request: &CelfRequest<'_>) -> Result<CelfResult, AxError> {
    let nodes = request.nodes;
    let scores = request.scores;
    let n = nodes.len();
    validate_node_inputs(nodes, scores)?;

    if let Some(dists) = request.seed_distances
        && dists.len() != n
    {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "seed_distances length ({}) does not match node count ({n})",
                dists.len()
            ),
        });
    }

    let clean_scores: Vec<f64> = scores.iter().copied().map(clean_score).collect();
    let comm_index = build_community_index(nodes);
    let closures = build_sanitized_closures(nodes);
    let dependents_of_type = build_dependents_of_type(&closures, n);

    let mut init_state = ObjectiveState::new(n, comm_index.count);
    for &id in request.initial_selected {
        if let Some(idx) = valid_node_index(id, n) {
            init_state.admit_skeleton(idx, &clean_scores, &comm_index.node_comm);
        }
    }
    let init_selected_snapshot = init_state.selected.clone();

    if n == 0 || request.budget == 0 {
        let mut deferred = Vec::new();
        if n > 0 {
            for (idx, node) in nodes.iter().enumerate() {
                if !init_selected_snapshot.get(idx).copied().unwrap_or(false)
                    && is_callable_kind(node.kind)
                {
                    deferred.push(node.node_id);
                }
            }
        }
        let base_val = init_state.objective();
        return Ok(CelfResult {
            selected_skeletons: Vec::new(),
            upgraded_bodies: Vec::new(),
            deferred_recipes: deferred,
            used_tokens: 0,
            objective_value: base_val,
            greedy_objective_value: base_val,
            single_best_objective_value: base_val,
            chose_single_best: false,
        });
    }

    let mut scratch = GainScratch::new(comm_index.count);
    let single_best = find_single_best_bundle(
        request,
        &clean_scores,
        &comm_index.node_comm,
        &closures,
        &init_state,
        &mut scratch,
    );

    let greedy = run_lazy_celf_greedy(
        request,
        &clean_scores,
        &comm_index.node_comm,
        &closures,
        &dependents_of_type,
        init_state,
        &mut scratch,
    );

    let chose_single_best = single_best
        .objective_value
        .total_cmp(&greedy.objective_value)
        == Ordering::Greater;

    if chose_single_best {
        let mut deferred: BTreeSet<NodeId> = greedy.deferred_recipes.into_iter().collect();
        for &id in &single_best.selected_skeletons {
            deferred.remove(&id);
        }
        Ok(CelfResult {
            selected_skeletons: single_best.selected_skeletons,
            upgraded_bodies: single_best.upgraded_bodies,
            deferred_recipes: deferred.into_iter().collect(),
            used_tokens: single_best.used_tokens,
            objective_value: single_best.objective_value,
            greedy_objective_value: greedy.objective_value,
            single_best_objective_value: single_best.objective_value,
            chose_single_best: true,
        })
    } else {
        Ok(CelfResult {
            selected_skeletons: greedy.selected_skeletons,
            upgraded_bodies: greedy.upgraded_bodies,
            deferred_recipes: greedy.deferred_recipes,
            used_tokens: greedy.used_tokens,
            objective_value: greedy.objective_value,
            greedy_objective_value: greedy.objective_value,
            single_best_objective_value: single_best.objective_value,
            chose_single_best: false,
        })
    }
}

#[derive(Debug)]
struct CommunityIndex {
    node_comm: Vec<usize>,
    count: usize,
}

#[derive(Debug, Clone)]
struct ObjectiveState {
    selected: Vec<bool>,
    upgraded: Vec<bool>,
    linear_mass: f64,
    comm_mass: Vec<f64>,
}

impl ObjectiveState {
    fn new(node_count: usize, comm_count: usize) -> Self {
        Self {
            selected: vec![false; node_count],
            upgraded: vec![false; node_count],
            linear_mass: 0.0_f64,
            comm_mass: vec![0.0_f64; comm_count],
        }
    }

    fn admit_skeleton(&mut self, idx: usize, scores: &[f64], node_comm: &[usize]) -> bool {
        let Some(flag) = self.selected.get_mut(idx) else {
            return false;
        };
        if *flag {
            return false;
        }
        *flag = true;
        let score = scores.get(idx).copied().unwrap_or(0.0_f64);
        self.linear_mass += score;
        if let Some(&c_idx) = node_comm.get(idx)
            && let Some(m) = self.comm_mass.get_mut(c_idx)
        {
            *m += score;
        }
        true
    }

    fn admit_body_upgrade(&mut self, idx: usize, body_weight: f64, node_comm: &[usize]) -> bool {
        let Some(flag) = self.upgraded.get_mut(idx) else {
            return false;
        };
        if *flag {
            return false;
        }
        *flag = true;
        self.linear_mass += body_weight;
        if let Some(&c_idx) = node_comm.get(idx)
            && let Some(m) = self.comm_mass.get_mut(c_idx)
        {
            *m += body_weight;
        }
        true
    }

    fn objective(&self) -> f64 {
        combine_objective(self.linear_mass, &self.comm_mass)
    }
}

#[derive(Debug)]
struct GainScratch {
    deltas: Vec<f64>,
    touched: Vec<usize>,
    bundle: Vec<usize>,
}

impl GainScratch {
    fn new(comm_count: usize) -> Self {
        Self {
            deltas: vec![0.0_f64; comm_count],
            touched: Vec::new(),
            bundle: Vec::new(),
        }
    }

    fn fill_skeleton_bundle(
        &mut self,
        idx: usize,
        closures: &[Vec<usize>],
        selected: &[bool],
        nodes: &[PackNode],
    ) -> u32 {
        self.bundle.clear();
        let mut cost = 0_u32;
        if !selected.get(idx).copied().unwrap_or(true) {
            self.bundle.push(idx);
            if let Some(node) = nodes.get(idx) {
                cost = cost.saturating_add(node.skeleton_tokens);
            }
        }
        if let Some(deps) = closures.get(idx) {
            for &dep in deps {
                if dep != idx && !selected.get(dep).copied().unwrap_or(true) {
                    self.bundle.push(dep);
                    if let Some(node) = nodes.get(dep) {
                        cost = cost.saturating_add(node.skeleton_tokens);
                    }
                }
            }
        }
        cost
    }

    fn marginal_gain_for_bundle(
        &mut self,
        scores: &[f64],
        node_comm: &[usize],
        state: &ObjectiveState,
    ) -> f64 {
        self.touched.clear();
        let mut delta_linear = 0.0_f64;
        for &idx in &self.bundle {
            let score = scores.get(idx).copied().unwrap_or(0.0_f64);
            delta_linear += score;
            if let Some(&c_idx) = node_comm.get(idx)
                && let Some(slot) = self.deltas.get_mut(c_idx)
            {
                if *slot == 0.0_f64 {
                    self.touched.push(c_idx);
                }
                *slot += score;
            }
        }
        self.touched.sort_unstable();
        let mut delta_sqrt = 0.0_f64;
        for &c_idx in &self.touched {
            let delta_m = self.deltas.get(c_idx).copied().unwrap_or(0.0_f64);
            let cur_m = state.comm_mass.get(c_idx).copied().unwrap_or(0.0_f64);
            delta_sqrt += (cur_m + delta_m).sqrt() - cur_m.sqrt();
            if let Some(slot) = self.deltas.get_mut(c_idx) {
                *slot = 0.0_f64;
            }
        }
        (1.0_f64 - CELF_DIVERSITY_OMEGA).mul_add(delta_linear, CELF_DIVERSITY_OMEGA * delta_sqrt)
    }

    fn marginal_gain_single(weight: f64, comm_idx: usize, state: &ObjectiveState) -> f64 {
        let cur_m = state.comm_mass.get(comm_idx).copied().unwrap_or(0.0_f64);
        let delta_sqrt = (cur_m + weight).sqrt() - cur_m.sqrt();
        (1.0_f64 - CELF_DIVERSITY_OMEGA).mul_add(weight, CELF_DIVERSITY_OMEGA * delta_sqrt)
    }
}

#[derive(Debug, Clone, Copy)]
struct HeapEntry {
    density: f64,
    cost: u32,
    kind: CandidateKind,
    epoch: u32,
    last_eval_step: usize,
}

impl PartialEq for HeapEntry {
    fn eq(&self, other: &Self) -> bool {
        self.density.total_cmp(&other.density) == Ordering::Equal
            && self.kind == other.kind
            && self.epoch == other.epoch
            && self.last_eval_step == other.last_eval_step
            && self.cost == other.cost
    }
}

impl Eq for HeapEntry {}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.density
            .total_cmp(&other.density)
            // Smaller canonical NodeId (and Skeleton before BodyUpgrade) wins ties.
            .then_with(|| other.kind.cmp(&self.kind))
            .then_with(|| self.epoch.cmp(&other.epoch))
            .then_with(|| self.last_eval_step.cmp(&other.last_eval_step))
    }
}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug)]
struct BranchOutcome {
    selected_skeletons: Vec<NodeId>,
    upgraded_bodies: Vec<NodeId>,
    deferred_recipes: Vec<NodeId>,
    used_tokens: u32,
    objective_value: f64,
}

fn find_single_best_bundle(
    request: &CelfRequest<'_>,
    scores: &[f64],
    node_comm: &[usize],
    closures: &[Vec<usize>],
    init_state: &ObjectiveState,
    scratch: &mut GainScratch,
) -> BranchOutcome {
    let base_val = init_state.objective();
    let mut best_gain = 0.0_f64;
    let mut best_kind: Option<CandidateKind> = None;
    let mut best_cost = 0_u32;
    let mut best_nodes: Vec<NodeId> = Vec::new();

    for (idx, node) in request.nodes.iter().enumerate() {
        if !init_state.selected.get(idx).copied().unwrap_or(false) {
            let cost =
                scratch.fill_skeleton_bundle(idx, closures, &init_state.selected, request.nodes);
            if cost <= request.budget {
                let gain = scratch.marginal_gain_for_bundle(scores, node_comm, init_state);
                let kind = CandidateKind::Skeleton(node.node_id);
                let is_better = gain.total_cmp(&best_gain) == Ordering::Greater
                    || (gain.total_cmp(&best_gain) == Ordering::Equal
                        && gain > 0.0_f64
                        && best_kind.is_none_or(|cur| kind < cur));
                if is_better {
                    best_gain = gain;
                    best_kind = Some(kind);
                    best_cost = cost;
                    best_nodes = scratch
                        .bundle
                        .iter()
                        .filter_map(|&b_idx| request.nodes.get(b_idx).map(|n| n.node_id))
                        .collect();
                    best_nodes.sort_unstable();
                }
            }
        } else if let Some(dist) = eligible_body_upgrade_distance(request, idx) {
            let cost = node.body_upgrade_delta_tokens();
            if cost <= request.budget {
                let weight = body_upgrade_decay(dist) * scores.get(idx).copied().unwrap_or(0.0_f64);
                let c_idx = node_comm.get(idx).copied().unwrap_or(0);
                let gain = GainScratch::marginal_gain_single(weight, c_idx, init_state);
                let kind = CandidateKind::BodyUpgrade(node.node_id);
                let is_better = gain.total_cmp(&best_gain) == Ordering::Greater
                    || (gain.total_cmp(&best_gain) == Ordering::Equal
                        && gain > 0.0_f64
                        && best_kind.is_none_or(|cur| kind < cur));
                if is_better {
                    best_gain = gain;
                    best_kind = Some(kind);
                    best_cost = cost;
                    best_nodes = vec![node.node_id];
                }
            }
        }
    }

    match best_kind {
        Some(CandidateKind::Skeleton(_)) => BranchOutcome {
            selected_skeletons: best_nodes,
            upgraded_bodies: Vec::new(),
            deferred_recipes: Vec::new(),
            used_tokens: best_cost,
            objective_value: base_val + best_gain,
        },
        Some(CandidateKind::BodyUpgrade(id)) => BranchOutcome {
            selected_skeletons: Vec::new(),
            upgraded_bodies: vec![id],
            deferred_recipes: Vec::new(),
            used_tokens: best_cost,
            objective_value: base_val + best_gain,
        },
        None => BranchOutcome {
            selected_skeletons: Vec::new(),
            upgraded_bodies: Vec::new(),
            deferred_recipes: Vec::new(),
            used_tokens: 0,
            objective_value: base_val,
        },
    }
}

struct CelfContext<'a> {
    request: &'a CelfRequest<'a>,
    scores: &'a [f64],
    node_comm: &'a [usize],
    closures: &'a [Vec<usize>],
    dependents_of_type: &'a [Vec<usize>],
}

struct GreedyState {
    obj: ObjectiveState,
    bundle_epoch: Vec<u32>,
    heap: BinaryHeap<HeapEntry>,
    selected_skeletons: Vec<NodeId>,
    upgraded_bodies: Vec<NodeId>,
    deferred_set: BTreeSet<NodeId>,
    dirty_dependents: BTreeSet<usize>,
    used_tokens: u32,
    step: usize,
}

impl GreedyState {
    fn seed_initial_heap(&mut self, ctx: &CelfContext<'_>, scratch: &mut GainScratch) {
        for (idx, node) in ctx.request.nodes.iter().enumerate() {
            if !self.obj.selected.get(idx).copied().unwrap_or(false) {
                let cost = scratch.fill_skeleton_bundle(
                    idx,
                    ctx.closures,
                    &self.obj.selected,
                    ctx.request.nodes,
                );
                let gain = scratch.marginal_gain_for_bundle(ctx.scores, ctx.node_comm, &self.obj);
                self.heap.push(HeapEntry {
                    density: compute_density(gain, cost),
                    cost,
                    kind: CandidateKind::Skeleton(node.node_id),
                    epoch: 0,
                    last_eval_step: 0,
                });
            } else if let Some(dist) = eligible_body_upgrade_distance(ctx.request, idx) {
                self.push_body_upgrade(ctx, idx, node.node_id, dist, 0);
            }
        }
    }

    fn push_body_upgrade(
        &mut self,
        ctx: &CelfContext<'_>,
        idx: usize,
        node_id: NodeId,
        dist: u32,
        last_eval_step: usize,
    ) {
        let Some(node) = ctx.request.nodes.get(idx) else {
            return;
        };
        let cost = node.body_upgrade_delta_tokens();
        let weight = body_upgrade_decay(dist) * ctx.scores.get(idx).copied().unwrap_or(0.0_f64);
        let c_idx = ctx.node_comm.get(idx).copied().unwrap_or(0);
        let gain = GainScratch::marginal_gain_single(weight, c_idx, &self.obj);
        self.heap.push(HeapEntry {
            density: compute_density(gain, cost),
            cost,
            kind: CandidateKind::BodyUpgrade(node_id),
            epoch: 0,
            last_eval_step,
        });
    }

    fn admit_skeleton_bundle(
        &mut self,
        ctx: &CelfContext<'_>,
        cost: u32,
        scratch: &mut GainScratch,
    ) {
        self.used_tokens = self.used_tokens.saturating_add(cost);
        self.step = self.step.saturating_add(1);
        self.dirty_dependents.clear();

        let mut newly_admitted = Vec::with_capacity(scratch.bundle.len());
        for &b_idx in &scratch.bundle {
            if self.obj.admit_skeleton(b_idx, ctx.scores, ctx.node_comm) {
                newly_admitted.push(b_idx);
            }
        }
        newly_admitted.sort_unstable();

        for admitted_idx in newly_admitted {
            if let Some(admitted_node) = ctx.request.nodes.get(admitted_idx) {
                self.selected_skeletons.push(admitted_node.node_id);
                self.deferred_set.remove(&admitted_node.node_id);
                if let Some(dist) = eligible_body_upgrade_distance(ctx.request, admitted_idx) {
                    self.push_body_upgrade(
                        ctx,
                        admitted_idx,
                        admitted_node.node_id,
                        dist,
                        self.step,
                    );
                }
            }
            if let Some(deps) = ctx.dependents_of_type.get(admitted_idx) {
                for &dep_idx in deps {
                    if !self.obj.selected.get(dep_idx).copied().unwrap_or(true) {
                        self.dirty_dependents.insert(dep_idx);
                    }
                }
            }
        }

        // Exact reverse-closure heap re-push: admitting a shared type shrinks
        // dependent bundles' smoothed costs and can raise their density keys.
        let dirty: Vec<usize> = self.dirty_dependents.iter().copied().collect();
        for dep_idx in dirty {
            let Some(dep_node) = ctx.request.nodes.get(dep_idx) else {
                continue;
            };
            let Some(slot) = self.bundle_epoch.get_mut(dep_idx) else {
                continue;
            };
            *slot = slot.saturating_add(1);
            let new_epoch = *slot;
            let dep_cost = scratch.fill_skeleton_bundle(
                dep_idx,
                ctx.closures,
                &self.obj.selected,
                ctx.request.nodes,
            );
            let dep_gain = scratch.marginal_gain_for_bundle(ctx.scores, ctx.node_comm, &self.obj);
            self.heap.push(HeapEntry {
                density: compute_density(dep_gain, dep_cost),
                cost: dep_cost,
                kind: CandidateKind::Skeleton(dep_node.node_id),
                epoch: new_epoch,
                last_eval_step: self.step,
            });
        }
    }
}

fn run_lazy_celf_greedy(
    request: &CelfRequest<'_>,
    scores: &[f64],
    node_comm: &[usize],
    closures: &[Vec<usize>],
    dependents_of_type: &[Vec<usize>],
    obj: ObjectiveState,
    scratch: &mut GainScratch,
) -> BranchOutcome {
    let n = request.nodes.len();
    let ctx = CelfContext {
        request,
        scores,
        node_comm,
        closures,
        dependents_of_type,
    };
    let mut gs = GreedyState {
        obj,
        bundle_epoch: vec![0_u32; n],
        heap: BinaryHeap::new(),
        selected_skeletons: Vec::new(),
        upgraded_bodies: Vec::new(),
        deferred_set: BTreeSet::new(),
        dirty_dependents: BTreeSet::new(),
        used_tokens: 0,
        step: 0,
    };
    gs.seed_initial_heap(&ctx, scratch);

    while let Some(entry) = gs.heap.pop() {
        let Some(idx) = valid_node_index(entry.kind.node_id(), n) else {
            continue;
        };
        let remaining = request.budget.saturating_sub(gs.used_tokens);

        match entry.kind {
            CandidateKind::Skeleton(node_id) => {
                if gs.obj.selected.get(idx).copied().unwrap_or(true) {
                    continue;
                }
                let current_epoch = gs.bundle_epoch.get(idx).copied().unwrap_or(0);
                if entry.epoch != current_epoch {
                    continue;
                }
                let cost =
                    scratch.fill_skeleton_bundle(idx, closures, &gs.obj.selected, request.nodes);
                if cost > remaining {
                    gs.deferred_set.insert(node_id);
                    continue;
                }
                if entry.last_eval_step < gs.step {
                    let gain = scratch.marginal_gain_for_bundle(scores, node_comm, &gs.obj);
                    gs.heap.push(HeapEntry {
                        density: compute_density(gain, cost),
                        cost,
                        kind: CandidateKind::Skeleton(node_id),
                        epoch: current_epoch,
                        last_eval_step: gs.step,
                    });
                    continue;
                }
                gs.admit_skeleton_bundle(&ctx, cost, scratch);
            }
            CandidateKind::BodyUpgrade(node_id) => {
                if gs.obj.upgraded.get(idx).copied().unwrap_or(true) || entry.cost > remaining {
                    continue;
                }
                let Some(dist) = eligible_body_upgrade_distance(request, idx) else {
                    continue;
                };
                if entry.last_eval_step < gs.step {
                    gs.push_body_upgrade(&ctx, idx, node_id, dist, gs.step);
                    continue;
                }
                let weight = body_upgrade_decay(dist) * scores.get(idx).copied().unwrap_or(0.0_f64);
                if gs.obj.admit_body_upgrade(idx, weight, node_comm) {
                    gs.used_tokens = gs.used_tokens.saturating_add(entry.cost);
                    gs.step = gs.step.saturating_add(1);
                    gs.upgraded_bodies.push(node_id);
                }
            }
        }
    }

    gs.selected_skeletons.sort_unstable();
    gs.selected_skeletons.dedup();
    gs.upgraded_bodies.sort_unstable();
    gs.upgraded_bodies.dedup();

    BranchOutcome {
        selected_skeletons: gs.selected_skeletons,
        upgraded_bodies: gs.upgraded_bodies,
        deferred_recipes: gs.deferred_set.into_iter().collect(),
        used_tokens: gs.used_tokens,
        objective_value: gs.obj.objective(),
    }
}

fn eligible_body_upgrade_distance(request: &CelfRequest<'_>, idx: usize) -> Option<u32> {
    if !request.allow_body_upgrades {
        return None;
    }
    let node = request.nodes.get(idx)?;
    if !is_callable_kind(node.kind) || node.full_body_text.is_none() {
        return None;
    }
    let dist = request.seed_distances?.get(idx).copied().flatten()?;
    if dist <= BODY_UPGRADE_MAX_SEED_DISTANCE {
        Some(dist)
    } else {
        None
    }
}

fn validate_node_inputs(nodes: &[PackNode], scores: &[f64]) -> Result<(), AxError> {
    if nodes.len() != scores.len() {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "score vector length ({}) does not match node count ({})",
                scores.len(),
                nodes.len()
            ),
        });
    }
    for (idx, node) in nodes.iter().enumerate() {
        let expected = u32::try_from(idx).map_err(|_| AxError::SchemaOrUsageValidation {
            message: format!("node count exceeds u32 index space at {idx}"),
        })?;
        if node.node_id.0 != expected {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "nodes must be indexed contiguously: expected NodeId({expected}) at index {idx}, got NodeId({})",
                    node.node_id.0
                ),
            });
        }
    }
    for (idx, &score) in scores.iter().enumerate() {
        if !score.is_finite() {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!("non-finite score ({score}) at NodeId({idx})"),
            });
        }
    }
    Ok(())
}

fn build_community_index(nodes: &[PackNode]) -> CommunityIndex {
    let mut mapping: BTreeMap<CommunityId, usize> = BTreeMap::new();
    let mut node_comm = Vec::with_capacity(nodes.len());
    for node in nodes {
        let next_id = mapping.len();
        let comm_idx = *mapping.entry(node.community).or_insert(next_id);
        node_comm.push(comm_idx);
    }
    CommunityIndex {
        node_comm,
        count: mapping.len(),
    }
}

fn build_sanitized_closures(nodes: &[PackNode]) -> Vec<Vec<usize>> {
    let n = nodes.len();
    nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let mut deps: Vec<usize> = node
                .signature_type_closure
                .iter()
                .filter_map(|&dep_id| {
                    let dep_idx = valid_node_index(dep_id, n)?;
                    if dep_idx == idx {
                        return None;
                    }
                    let dep_node = nodes.get(dep_idx)?;
                    is_signature_type_kind(dep_node.kind).then_some(dep_idx)
                })
                .collect();
            deps.sort_unstable();
            deps.dedup();
            deps
        })
        .collect()
}

fn build_dependents_of_type(closures: &[Vec<usize>], node_count: usize) -> Vec<Vec<usize>> {
    let mut dependents = vec![Vec::new(); node_count];
    for (v_idx, deps) in closures.iter().enumerate() {
        for &t_idx in deps {
            if let Some(list) = dependents.get_mut(t_idx) {
                list.push(v_idx);
            }
        }
    }
    for list in &mut dependents {
        list.sort_unstable();
        list.dedup();
    }
    dependents
}

fn combine_objective(linear_mass: f64, comm_mass: &[f64]) -> f64 {
    let sqrt_sum: f64 = comm_mass.iter().copied().map(f64::sqrt).sum();
    (1.0_f64 - CELF_DIVERSITY_OMEGA).mul_add(linear_mass, CELF_DIVERSITY_OMEGA * sqrt_sum)
}

fn compute_density(gain: f64, cost: u32) -> f64 {
    if !gain.is_finite() || gain <= 0.0_f64 {
        return 0.0_f64;
    }
    let smoothed = f64::from(smoothed_celf_cost(cost));
    if smoothed <= 0.0_f64 {
        0.0_f64
    } else {
        gain / smoothed
    }
}

fn valid_node_index(id: NodeId, len: usize) -> Option<usize> {
    usize::try_from(id.0).ok().filter(|&idx| idx < len)
}

const fn clean_score(score: f64) -> f64 {
    if score > 0.0_f64 { score } else { 0.0_f64 }
}

fn is_lower_hex_8(value: &str) -> bool {
    value.len() == 8
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const fn symbol_kind_label(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Function => "function",
        SymbolKind::Method => "method",
        SymbolKind::Struct => "struct",
        SymbolKind::Enum => "enum",
        SymbolKind::Trait => "trait",
        SymbolKind::Impl => "impl",
        SymbolKind::TypeAlias => "type_alias",
        SymbolKind::Constant => "constant",
        SymbolKind::Module => "module",
        SymbolKind::Macro => "macro",
        SymbolKind::Namespace => "namespace",
        SymbolKind::Defn => "defn",
        SymbolKind::Defmacro => "defmacro",
        SymbolKind::SpecSchema => "spec_schema",
        SymbolKind::Class => "class",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BODY_UPGRADE_MAX_SEED_DISTANCE, CELF_DIVERSITY_OMEGA, CELF_SMOOTHED_COST_OFFSET,
        CelfRequest, PackNode, PackNodeSpec, body_upgrade_decay, compute_bfs_distances,
        evaluate_objective, is_callable_kind, is_signature_type_kind, run_modified_celf,
    };
    use crate::token::smoothed_celf_cost;
    use crate::types::{CommunityId, LineRange, NodeId, RelPath, SymbolKind};

    fn make_node(
        id: u32,
        comm: u32,
        kind: SymbolKind,
        skel: &str,
        body: Option<&str>,
        closure: Vec<u32>,
    ) -> Result<PackNode, Box<dyn std::error::Error>> {
        let range = LineRange::new(1, 10)?;
        let path = RelPath::parse(&format!("src/n{id}.rs"))?;
        let node = PackNode::new(PackNodeSpec {
            node_id: NodeId(id),
            community: CommunityId(comm),
            rel_path: path,
            line_range: range,
            start_byte: 0,
            blake3_8: format!("{id:08x}"),
            qualified_name: format!("crate::sym_{id}"),
            kind,
            skeleton_text: skel.to_owned(),
            full_body_text: body.map(str::to_owned),
            signature_type_closure: closure.into_iter().map(NodeId).collect(),
        })?;
        Ok(node)
    }

    #[test]
    fn constants_and_kind_classifiers_match_spec() {
        assert!((CELF_DIVERSITY_OMEGA - 0.30_f64).abs() < f64::EPSILON);
        assert_eq!(CELF_SMOOTHED_COST_OFFSET, 12_u32);
        assert_eq!(smoothed_celf_cost(10), 22);
        assert_eq!(BODY_UPGRADE_MAX_SEED_DISTANCE, 2_u32);
        assert!((body_upgrade_decay(0) - 1.0_f64).abs() < f64::EPSILON);
        assert!((body_upgrade_decay(1) - 0.5_f64).abs() < f64::EPSILON);
        assert!((body_upgrade_decay(2) - 0.25_f64).abs() < f64::EPSILON);
        assert!(body_upgrade_decay(3).abs() < f64::EPSILON);

        for k in [
            SymbolKind::Struct,
            SymbolKind::Enum,
            SymbolKind::Trait,
            SymbolKind::TypeAlias,
            SymbolKind::SpecSchema,
            SymbolKind::Class,
        ] {
            assert!(is_signature_type_kind(k));
        }
        assert!(!is_signature_type_kind(SymbolKind::Function));
        assert!(is_callable_kind(SymbolKind::Function));
        assert!(is_callable_kind(SymbolKind::Method));
        assert!(is_callable_kind(SymbolKind::Defn));
        assert!(!is_callable_kind(SymbolKind::Struct));
    }

    #[test]
    fn objective_matches_closed_form_and_rewards_diversity()
    -> Result<(), Box<dyn std::error::Error>> {
        let nodes = vec![
            make_node(0, 0, SymbolKind::Function, "fn a()", None, vec![])?,
            make_node(1, 0, SymbolKind::Function, "fn b()", None, vec![])?,
            make_node(2, 1, SymbolKind::Function, "fn c()", None, vec![])?,
        ];
        let scores = vec![0.4_f64, 0.4_f64, 0.4_f64];

        let same_comm = evaluate_objective(&nodes, &scores, &[NodeId(0), NodeId(1)], &[])?;
        let diff_comm = evaluate_objective(&nodes, &scores, &[NodeId(0), NodeId(2)], &[])?;

        let expected_same = 0.70_f64.mul_add(0.8_f64, 0.30_f64 * 0.8_f64.sqrt());
        let expected_diff = 0.70_f64.mul_add(0.8_f64, 0.30_f64 * (0.4_f64.sqrt() + 0.4_f64.sqrt()));
        assert!((same_comm - expected_same).abs() < 1e-12);
        assert!((diff_comm - expected_diff).abs() < 1e-12);
        assert!(diff_comm > same_comm);
        Ok(())
    }

    #[test]
    fn shared_type_admission_re_pushes_dependent_with_higher_density()
    -> Result<(), Box<dyn std::error::Error>> {
        // Shared type T (node 0) is large; fn_a (node 1) pulls T in first.
        // Once T is in S, fn_b (node 2) no longer pays T's cost, so its density
        // spikes above standalone fn_u (node 3), which initially outranked fn_b.
        let big_struct = "pub struct SharedCtx { pub alpha: String, pub beta: String, pub gamma: String, pub delta: String, pub epsilon: String, pub zeta: String, pub eta: String, pub theta: String, pub iota: String, pub kappa: String }";
        let nodes = vec![
            make_node(0, 0, SymbolKind::Struct, big_struct, None, vec![])?,
            make_node(
                1,
                0,
                SymbolKind::Function,
                "pub fn a(c: SharedCtx)",
                None,
                vec![0],
            )?,
            make_node(
                2,
                1,
                SymbolKind::Function,
                "pub fn b(c: SharedCtx)",
                None,
                vec![0],
            )?,
            make_node(3, 2, SymbolKind::Function, "pub fn u(x: i32)", None, vec![])?,
        ];
        // Give T high enough score so {1, 0} wins step 1; give node 2 slightly higher score than node 3
        // so that AFTER T is free, node 2 strictly beats node 3, even though BEFORE T is free
        // node 3 had higher density than {2, 0}.
        let scores = vec![0.40_f64, 0.45_f64, 0.14_f64, 0.12_f64];
        let budget = nodes[0].skeleton_tokens + nodes[1].skeleton_tokens + nodes[2].skeleton_tokens;
        let res = run_modified_celf(&CelfRequest {
            nodes: &nodes,
            scores: &scores,
            budget,
            initial_selected: &[],
            seed_distances: None,
            allow_body_upgrades: false,
        })?;

        assert!(res.selected_skeletons.contains(&NodeId(0)));
        assert!(res.selected_skeletons.contains(&NodeId(1)));
        assert!(res.selected_skeletons.contains(&NodeId(2)));
        assert!(!res.selected_skeletons.contains(&NodeId(3)));
        assert!(res.used_tokens <= budget);
        Ok(())
    }

    #[test]
    fn modified_celf_picks_single_best_when_greedy_misses_it()
    -> Result<(), Box<dyn std::error::Error>> {
        // Node 0 is cheap (high density after +12? Make node 0 small and node 1 large with huge score).
        let big_sig = "pub fn critical(a: Alpha, b: Beta, c: Gamma, d: Delta, e: Epsilon, f: Zeta, g: Eta, h: Theta, i: Iota, j: Kappa, k: Lambda, l: Mu, m: Nu, n: Xi) -> Result<Output, Error>";
        let nodes = vec![
            make_node(0, 0, SymbolKind::Function, "fn tiny()", None, vec![])?,
            make_node(1, 1, SymbolKind::Function, big_sig, None, vec![])?,
        ];
        let budget = nodes[1].skeleton_tokens;
        assert!(nodes[0].skeleton_tokens < budget);
        // Set scores so tiny wins density (score / (cost_0 + 12)) > big_score / (cost_1 + 12),
        // yet tiny + big > budget and big_score >> tiny_score.
        let scores = vec![0.40_f64, 0.90_f64];
        let res = run_modified_celf(&CelfRequest {
            nodes: &nodes,
            scores: &scores,
            budget,
            initial_selected: &[],
            seed_distances: None,
            allow_body_upgrades: false,
        })?;

        assert!(res.chose_single_best);
        assert_eq!(res.selected_skeletons, vec![NodeId(1)]);
        assert!(res.single_best_objective_value > res.greedy_objective_value);
        assert!(res.used_tokens <= budget);
        Ok(())
    }

    #[test]
    fn oversized_bundle_is_deferred_while_smaller_item_packs()
    -> Result<(), Box<dyn std::error::Error>> {
        let huge = "pub struct Huge { pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64 }";
        let nodes = vec![
            make_node(0, 0, SymbolKind::Struct, huge, None, vec![])?,
            make_node(
                1,
                0,
                SymbolKind::Function,
                "pub fn big(h: Huge)",
                None,
                vec![0],
            )?,
            make_node(2, 1, SymbolKind::Function, "pub fn ok()", None, vec![])?,
        ];
        let budget = nodes[2].skeleton_tokens + 2;
        let scores = vec![0.10_f64, 0.90_f64, 0.20_f64];
        let res = run_modified_celf(&CelfRequest {
            nodes: &nodes,
            scores: &scores,
            budget,
            initial_selected: &[],
            seed_distances: None,
            allow_body_upgrades: false,
        })?;

        assert_eq!(res.selected_skeletons, vec![NodeId(2)]);
        assert!(res.deferred_recipes.contains(&NodeId(1)));
        assert!(res.used_tokens <= budget);
        Ok(())
    }

    #[test]
    fn body_upgrades_are_gated_by_valid_seed_and_distance_le_2()
    -> Result<(), Box<dyn std::error::Error>> {
        let body = "pub fn f() {\n    let a = 1;\n    let b = 2;\n    let c = a + b;\n    println!(\"{c}\");\n}";
        let nodes = vec![
            make_node(
                0,
                0,
                SymbolKind::Function,
                "pub fn f0()",
                Some(body),
                vec![],
            )?,
            make_node(
                1,
                0,
                SymbolKind::Function,
                "pub fn f1()",
                Some(body),
                vec![],
            )?,
            make_node(
                2,
                0,
                SymbolKind::Function,
                "pub fn f2()",
                Some(body),
                vec![],
            )?,
            make_node(
                3,
                0,
                SymbolKind::Function,
                "pub fn f3()",
                Some(body),
                vec![],
            )?,
        ];
        let edges = vec![
            (NodeId(0), NodeId(1)),
            (NodeId(1), NodeId(2)),
            (NodeId(2), NodeId(3)),
        ];
        let scores = vec![0.25_f64; 4];

        // Disjoint seed set S0 ∩ V == ∅ -> no distances, zero upgrades.
        let empty_dists = compute_bfs_distances(nodes.len(), &edges, &[NodeId(99)]);
        assert!(empty_dists.iter().all(Option::is_none));
        let no_seed_res = run_modified_celf(&CelfRequest {
            nodes: &nodes,
            scores: &scores,
            budget: 1000,
            initial_selected: &[NodeId(0), NodeId(1), NodeId(2), NodeId(3)],
            seed_distances: Some(&empty_dists),
            allow_body_upgrades: true,
        })?;
        assert_eq!(no_seed_res.upgraded_bodies, Vec::<NodeId>::new());

        // Valid seed at NodeId(0): distances 0, 1, 2 eligible; 3 strictly excluded.
        let dists = compute_bfs_distances(nodes.len(), &edges, &[NodeId(0)]);
        assert_eq!(dists, vec![Some(0), Some(1), Some(2), Some(3)]);
        let res = run_modified_celf(&CelfRequest {
            nodes: &nodes,
            scores: &scores,
            budget: 1000,
            initial_selected: &[NodeId(0), NodeId(1), NodeId(2), NodeId(3)],
            seed_distances: Some(&dists),
            allow_body_upgrades: true,
        })?;
        assert_eq!(res.upgraded_bodies, vec![NodeId(0), NodeId(1), NodeId(2)]);
        assert!(!res.upgraded_bodies.contains(&NodeId(3)));
        Ok(())
    }

    #[test]
    fn zero_budget_and_non_finite_scores_behave_safely() -> Result<(), Box<dyn std::error::Error>> {
        let nodes = vec![make_node(
            0,
            0,
            SymbolKind::Function,
            "fn a()",
            None,
            vec![],
        )?];
        let zero_res = run_modified_celf(&CelfRequest {
            nodes: &nodes,
            scores: &[0.5_f64],
            budget: 0,
            initial_selected: &[],
            seed_distances: None,
            allow_body_upgrades: false,
        })?;
        assert_eq!(zero_res.used_tokens, 0);
        assert_eq!(zero_res.selected_skeletons, Vec::<NodeId>::new());
        assert_eq!(zero_res.deferred_recipes, vec![NodeId(0)]);

        let err = run_modified_celf(&CelfRequest {
            nodes: &nodes,
            scores: &[f64::NAN],
            budget: 100,
            initial_selected: &[],
            seed_distances: None,
            allow_body_upgrades: false,
        });
        assert!(err.is_err());
        Ok(())
    }
}
