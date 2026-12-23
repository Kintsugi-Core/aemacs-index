//! Dependency graph construction, Personalized `PageRank`, and Leiden community clustering.

pub mod leiden;
pub mod ppr;
pub mod query;

pub use leiden::{
    CPM_DEFAULT_GAMMA, CPM_LEIDEN_SEED, CPM_MAX_GAMMA, CPM_MAX_PASSES, CPM_MIN_GAMMA, LeidenResult,
    NodeSortKey, cluster_cpm_leiden, cluster_weighted_cpm_leiden, cpm_quality,
    symmetric_unit_edges, validate_cpm_gamma,
};
pub use ppr::{
    ChiralCsr, ChiralWeightedEdge, PPR_AITKEN_DENOM_EPS, PPR_AITKEN_STRIDE, PPR_ALPHA,
    PPR_IDF_FLOOR, PPR_L1_CONVERGENCE_TOL, PPR_MAX_ITERATIONS, PPR_SIMPLEX_SUM_TOL, PprRankMeta,
    PprResult, RankedNode, StructuralEdge, cmp_ranked_meta, compute_damped_chiral_edges,
    neumaier_sum, rank_ppr_scores,
};
pub use query::{
    DEFAULT_GOD_NODES_TOP_K, DEFAULT_NEIGHBORS_DEPTH, DEFAULT_SHORTEST_PATH_MAX_HOPS,
    MAX_NEIGHBORS_DEPTH, execute_graph_query, resolve_symbol_node,
};
