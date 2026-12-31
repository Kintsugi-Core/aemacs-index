//! Budget-bounded context packing and deterministic hierarchical summarization.

pub mod celf;
pub mod recipe;
pub mod two_zone;

pub use celf::{
    BODY_UPGRADE_MAX_SEED_DISTANCE, CELF_DIVERSITY_OMEGA, CELF_SMOOTHED_COST_OFFSET, CandidateKind,
    CelfRequest, CelfResult, PackNode, PackNodeSpec, body_upgrade_decay, compute_bfs_distances,
    evaluate_objective, format_symbol_block, is_callable_kind, is_signature_type_kind,
    run_modified_celf,
};
pub use two_zone::{
    DEFAULT_ZONE_A_RATIO, MAX_ZONE_A_RATIO, MIN_ZONE_A_RATIO, TEST_SYMBOL_UNSEEDED_DAMPING,
    TwoZoneMap, TwoZoneRequest, ZONE_A_HEADER, ZONE_B_HEADER, compute_blake3_8,
    format_two_zone_map, truncate_to_token_budget, validate_zone_a_ratio,
};
