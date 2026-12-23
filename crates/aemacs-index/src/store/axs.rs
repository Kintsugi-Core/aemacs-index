//! Lock-free `.axs` (`AXS1`) flat `CSR` multigraph snapshot store and atomic `HEAD` publisher.
//!
//! Provides a deterministic 4-stage cross-file symbol linker, `64 KiB` integrity-checked heap
//! loading, and 2-generation snapshot garbage collection.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, OpenOptions};
use cap_tempfile::TempFile;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::context::WorkspaceContext;
use crate::error::AxError;
use crate::fs::IO_CHUNK_BYTES;
use crate::graph::{
    ChiralCsr, NodeSortKey, PPR_IDF_FLOOR, StructuralEdge, cluster_cpm_leiden, neumaier_sum,
    validate_cpm_gamma,
};
use crate::search::{WalkOptions, walk_workspace};
use crate::store::{
    AxbKey, AxbPayload, HEAD_FILENAME, IndexStore, atomic_write_in_dir, compute_axb_key,
    is_symlink_now, symlink_violation, sync_dir,
};
use crate::syntax::{AstSymbolNode, RawReference, grammar_abi_epoch};
use crate::token::estimate_tokens;
use crate::types::{
    CommunityId, EdgeKind, LanguageId, LineRange, NodeId, ProvenanceTier, RelPath, SymbolKind,
};

/// 4-byte binary wire magic header for `.axs` graph snapshots.
pub const AXS_MAGIC: [u8; 4] = *b"AXS1";

/// Current `AXS1` binary wire format epoch.
pub const AXS_FORMAT_EPOCH: u32 = 1;

/// Fixed Little-Endian header size (`4 + 4 + 4 + 4 + 4 + 4 + 8 + 8 + 24 = 64` bytes).
pub const AXS_HEADER_BYTES: usize = 64;

/// Trailing full `BLAKE3-256` digest length (`32` bytes).
pub const AXS_TRAILER_BYTES: usize = 32;

/// Number of newest `gen_*.axs` snapshot generations retained during garbage collection.
pub const AXS_SNAPSHOT_RETENTION_GENERATIONS: usize = 2;

/// Domain separator hashed into workspace manifest freshness digests.
const AXS_MANIFEST_DOMAIN_SEPARATOR: &[u8] = b"AXS_MANIFEST_V1";

/// Hard upper bound (`128 MiB`) on `.axs` files loaded into heap memory.
const AXS_MAX_FILE_BYTES: usize = 128 * 1024 * 1024;

/// Hard upper bound (`64 MiB`) on decompressed `symbol_table` postcard bytes.
const AXS_MAX_SYMBOL_TABLE_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Number of bytes per node in the `node_metrics` section (`4 + 8 + 4 + 4 + 4`).
const NODE_METRICS_STRIDE_BYTES: usize = 24;

/// Process-local monotonic timestamp generator ensuring distinct `gen_<unix_ms>_<hash8>.axs`
/// filenames across rapid back-to-back builds without file locks.
static LAST_GENERATION_MS: AtomicU64 = AtomicU64::new(0);

/// Canonical symbol metadata stored in the `LZ4` + `postcard` `symbol_table` section.
///
/// Ordered canonically by `(rel_path, start_byte, name)` so `NodeId(0..node_count)` is
/// completely deterministic across platforms and runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSymbolRecord {
    /// Deterministic graph node identifier (`0..node_count`).
    pub node_id: NodeId,
    /// Normalized workspace-relative defining path.
    pub rel_path: RelPath,
    /// Unqualified symbol identifier.
    pub name: String,
    /// Qualified symbol name within its enclosing container.
    pub qualified_name: String,
    /// Structural symbol category.
    pub kind: SymbolKind,
    /// Zero-based UTF-8 starting byte offset inside `rel_path`.
    pub start_byte: u32,
    /// Zero-based UTF-8 exclusive ending byte offset inside `rel_path`.
    pub end_byte: u32,
    /// 1-based inclusive line span within `rel_path`.
    pub line_range: LineRange,
    /// Lowercase 8-character hexadecimal `BLAKE3` prefix of the defining source file.
    pub blake3_8: String,
    /// Pre-extracted compact signature / skeleton stub.
    pub skeleton_stub: String,
    /// Estimated token cost of [`Self::skeleton_stub`].
    pub skeleton_tokens: u32,
    /// Estimated token cost of the full symbol definition.
    pub full_tokens: u32,
    /// Sorted unique in-repository signature-type [`NodeId`] closure referenced by this symbol.
    pub signature_type_closure: Vec<NodeId>,
}

/// Decoded fixed 64-byte Little-Endian `AXS1` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AxsHeader {
    /// Format epoch (`1`).
    pub format_epoch: u32,
    /// Total number of graph nodes.
    pub node_count: u32,
    /// Total number of directed multigraph `CSR` edges.
    pub edge_count: u32,
    /// Number of Leiden communities.
    pub community_count: u32,
    /// Number of indexed source files.
    pub file_count: u32,
    /// `f64::to_bits` of the `CPM`-Leiden resolution parameter `gamma`.
    pub gamma_bits: u64,
    /// First 8 raw bytes of the workspace source-manifest `BLAKE3` digest.
    pub workspace_manifest_blake3_8: [u8; 8],
    /// Exact byte lengths of the 6 binary payload sections.
    pub section_byte_lengths: [u32; 6],
}

/// Complete, integrity-verified in-memory `.axs` flat `CSR` multigraph snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct AxsSnapshot {
    /// Deterministic snapshot identifier (generation filename stem, e.g., `gen_<ms>_<hash8>`).
    pub snapshot_id: String,
    /// Format epoch active when serialized.
    pub format_epoch: u32,
    /// Total number of graph nodes.
    pub node_count: u32,
    /// Total number of directed multigraph edges.
    pub edge_count: u32,
    /// Number of Leiden communities.
    pub community_count: u32,
    /// Number of indexed source files.
    pub file_count: u32,
    /// `CPM`-Leiden resolution parameter `gamma`.
    pub gamma: f64,
    /// First 8 raw bytes of the workspace manifest `BLAKE3` digest.
    pub workspace_manifest_blake3_8: [u8; 8],
    /// Trailing full 32-byte `BLAKE3` digest over the serialized `.axs` payload.
    pub blake3_digest: [u8; 32],
    /// Monotonic `CSR` row offsets (`len == node_count + 1`, `row_ptr[node_count] == edge_count`).
    pub row_ptr: Vec<u32>,
    /// Directed edge target node indices (`len == edge_count`).
    pub col_idx: Vec<u32>,
    /// Directed edge semantic kind (`len == edge_count`).
    pub edge_kind: Vec<EdgeKind>,
    /// Directed edge provenance confidence tier (`len == edge_count`).
    pub edge_tier: Vec<ProvenanceTier>,
    /// Row-normalized damped transition probability (`len == edge_count`).
    pub edge_prob: Vec<f32>,
    /// Per-node `CPM`-Leiden community assignment (`len == node_count`).
    pub community_id: Vec<CommunityId>,
    /// Per-node unseeded sinkhole/IDF-damped global `PPR` score (`len == node_count`).
    pub global_ppr: Vec<f64>,
    /// Per-node raw structural incoming edge count (`len == node_count`).
    pub raw_in_deg: Vec<u32>,
    /// Per-node raw structural outgoing edge count (`len == node_count`).
    pub raw_out_deg: Vec<u32>,
    /// Per-node count of distinct referencing source files (`len == node_count`).
    pub ref_file_count: Vec<u32>,
    /// Canonical symbol table ordered by `(rel_path, start_byte, name)` (`len == node_count`).
    pub symbol_table: Vec<SnapshotSymbolRecord>,
}

/// Summary of an atomic snapshot publication and garbage-collection pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPublishReport {
    /// Published generation filename inside `.aemacs-index/snapshots/` (`gen_<ms>_<hash8>.axs`).
    pub filename: String,
    /// Snapshot identifier stem (`gen_<ms>_<hash8>`).
    pub snapshot_id: String,
    /// Number of stale older `gen_*.axs` files unlinked by 2-generation GC.
    pub gc_removed: u32,
}

impl AxsSnapshot {
    /// Returns the outgoing `CSR` edge slice range for `node`, if in bounds.
    #[must_use]
    pub fn outgoing_range(&self, node: NodeId) -> Option<core::ops::Range<usize>> {
        let idx = usize::try_from(node.0).ok()?;
        let start = usize::try_from(*self.row_ptr.get(idx)?).ok()?;
        let end = usize::try_from(*self.row_ptr.get(idx.checked_add(1)?)?).ok()?;
        (start <= end && end <= self.col_idx.len()).then_some(start..end)
    }

    /// Returns a symbol record by [`NodeId`], if in bounds.
    #[must_use]
    pub fn symbol(&self, node: NodeId) -> Option<&SnapshotSymbolRecord> {
        let idx = usize::try_from(node.0).ok()?;
        self.symbol_table.get(idx)
    }

    /// Returns all structural directed edges stored in this snapshot.
    #[must_use]
    pub fn structural_edges(&self) -> Vec<StructuralEdge> {
        let mut edges = Vec::with_capacity(self.col_idx.len());
        for u in 0..self.symbol_table.len() {
            let Ok(u_u32) = u32::try_from(u) else {
                continue;
            };
            let Some(range) = self.outgoing_range(NodeId(u_u32)) else {
                continue;
            };
            for e in range {
                if let (Some(&to), Some(&kind), Some(&tier)) = (
                    self.col_idx.get(e),
                    self.edge_kind.get(e),
                    self.edge_tier.get(e),
                ) {
                    edges.push(StructuralEdge {
                        from: NodeId(u_u32),
                        to: NodeId(to),
                        kind,
                        tier,
                    });
                }
            }
        }
        edges
    }

    /// Reconstructs the row-normalized [`ChiralCsr`] transition matrix for task-seeded `PPR`.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] if internal snapshot invariants fail
    /// `ChiralCsr` validation.
    pub fn build_chiral_csr(&self) -> Result<ChiralCsr, AxError> {
        let (effective_file_count, node_files) =
            compute_node_file_ids(&self.symbol_table, self.file_count);
        let edges = self.structural_edges();
        ChiralCsr::from_edges(self.node_count, effective_file_count, &node_files, &edges)
    }

    /// Encodes this snapshot into the exact `AXS1` Little-Endian binary layout with trailing
    /// 32-byte `BLAKE3` digest.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::InternalIoOrIndexError`] if postcard serialization or length bounds
    /// fail.
    pub fn encode_bytes(&self) -> Result<Vec<u8>, AxError> {
        encode_axs_snapshot(self)
    }

    /// Verifies trailing `BLAKE3` seal and header/section invariants before decoding `raw`.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::ResourceLimitOrMaliciousArchive`] if the decompressed symbol table
    /// exceeds hard bounds, or [`AxError::InternalIoOrIndexError`] on corrupt magic, epoch,
    /// checksum, truncated sections, or invalid `CSR` offsets/discriminants.
    pub fn decode_bytes(raw: &[u8], snapshot_id: impl Into<String>) -> Result<Self, AxError> {
        decode_axs_snapshot(raw, snapshot_id)
    }
}

/// Lock-free `.axs` snapshot store backed by a capability-confined [`IndexStore`].
#[derive(Debug, Clone, Copy)]
pub struct AxsStore<'a> {
    store: &'a IndexStore,
}

impl<'a> AxsStore<'a> {
    /// Creates a lightweight [`AxsStore`] view over `store`.
    #[must_use]
    pub const fn new(store: &'a IndexStore) -> Self {
        Self { store }
    }

    /// Reads the current snapshot filename from `.aemacs-index/HEAD` without creating any
    /// directories on disk.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::ConfinementViolation`] if `HEAD` is a symlink, or
    /// [`AxError::InternalIoOrIndexError`] on malformed `HEAD` contents or OS I/O errors.
    pub fn read_head_filename(&self) -> Result<Option<String>, AxError> {
        let Some(index_dir) = self.store.try_existing_index_dir()? else {
            return Ok(None);
        };
        read_head_from_dir(index_dir)
    }

    /// Loads and integrity-checks the snapshot referenced by `.aemacs-index/HEAD` using
    /// `64 KiB` heap chunks (`0` `mmap`).
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::TargetNotFound`] (`exit 6`) if `.aemacs-index/HEAD` or its target
    ///   snapshot does not exist yet.
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if `HEAD` or the snapshot file is
    ///   a symlink or attempts path traversal.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) or
    ///   [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the snapshot fails integrity
    ///   or bounds validation.
    pub fn load_head(&self) -> Result<AxsSnapshot, AxError> {
        let Some(filename) = self.read_head_filename()? else {
            return Err(AxError::TargetNotFound {
                target: ".aemacs-index/HEAD".to_owned(),
            });
        };
        let Some(snapshots_dir) = self.store.try_open_snapshots_dir()? else {
            return Err(AxError::TargetNotFound {
                target: format!(".aemacs-index/snapshots/{filename}"),
            });
        };
        load_snapshot_from_dir(&snapshots_dir, &filename)
    }

    /// Loads the current `.axs` snapshot if fresh and valid, or rebuilds from `.axb` cache and
    /// atomically publishes a new generation + `HEAD`.
    ///
    /// When `frozen_snapshot == true`, loads `HEAD` directly without staleness checks or rebuilds
    /// (failing with [`AxError::TargetNotFound`] exit `6` if no snapshot exists yet).
    ///
    /// When `frozen_snapshot == false`, verifies trailing `BLAKE3`, header bounds, `gamma`, and
    /// the current workspace source manifest digest; any missing, stale, or corrupt snapshot is
    /// seamlessly rebuilt from `.axb` blobs and atomically published with 2-generation GC.
    ///
    /// # Errors
    ///
    /// Propagates validation (`exit 2`), confinement (`exit 3`), missing frozen snapshot
    /// (`exit 6`), or I/O (`exit 1`) errors.
    pub fn load_or_build(
        &self,
        ctx: &WorkspaceContext,
        gamma: f64,
        frozen_snapshot: bool,
    ) -> Result<AxsSnapshot, AxError> {
        let valid_gamma = validate_cpm_gamma(gamma)?;

        if frozen_snapshot {
            return self.load_head();
        }

        let source_entries = discover_source_files(ctx)?;
        let manifest_digest = compute_workspace_manifest_digest(ctx, &source_entries)?;

        if let Ok(existing) = self.load_head()
            && existing.format_epoch == AXS_FORMAT_EPOCH
            && existing.workspace_manifest_blake3_8 == manifest_digest
            && existing.gamma.to_bits() == valid_gamma.to_bits()
        {
            return Ok(existing);
        }

        self.rebuild_and_publish_entries(ctx, &source_entries, manifest_digest, valid_gamma)
    }

    /// Rebuilds the `.axs` snapshot unconditionally from the workspace's `.axb` cache and
    /// atomically publishes a new generation file + `HEAD` with 2-generation GC.
    ///
    /// # Errors
    ///
    /// Propagates validation, confinement, hydration, clustering, or atomic publication errors.
    pub fn rebuild_and_publish(
        &self,
        ctx: &WorkspaceContext,
        gamma: f64,
    ) -> Result<AxsSnapshot, AxError> {
        let valid_gamma = validate_cpm_gamma(gamma)?;
        let source_entries = discover_source_files(ctx)?;
        let manifest_digest = compute_workspace_manifest_digest(ctx, &source_entries)?;
        self.rebuild_and_publish_entries(ctx, &source_entries, manifest_digest, valid_gamma)
    }

    /// Publishes an already-constructed [`AxsSnapshot`] to a brand-new
    /// `.aemacs-index/snapshots/gen_<unix_ms>_<hash8>.axs` file, atomically swaps
    /// `.aemacs-index/HEAD`, and runs 2-generation garbage collection.
    ///
    /// Never overwrites an existing `gen_*.axs` file in place.
    ///
    /// # Errors
    ///
    /// Propagates confinement, serialization, or OS I/O errors.
    pub fn publish_snapshot(
        &self,
        snapshot: &mut AxsSnapshot,
    ) -> Result<SnapshotPublishReport, AxError> {
        let raw_bytes = encode_axs_snapshot(snapshot)?;
        if raw_bytes.len() < AXS_TRAILER_BYTES {
            return Err(AxError::InternalIoOrIndexError {
                message: "encoded .axs snapshot unexpectedly shorter than BLAKE3 trailer"
                    .to_owned(),
            });
        }
        let trailer_start = raw_bytes.len().saturating_sub(AXS_TRAILER_BYTES);
        let mut digest = [0_u8; 32];
        if let Some(tail) = raw_bytes.get(trailer_start..) {
            digest.copy_from_slice(tail);
        }
        snapshot.blake3_digest = digest;

        let hash8 = blake3_prefix_8_hex(&digest);
        let snapshots_dir = self.store.open_snapshots_dir()?;
        let index_dir = self.store.ensure_index_dir()?;

        let filename = allocate_unique_generation_filename(&snapshots_dir, &hash8)?;
        let snapshot_id = filename
            .strip_suffix(".axs")
            .unwrap_or(filename.as_str())
            .to_owned();
        let snap_ctx = format!(".aemacs-index/snapshots/{filename}");

        write_new_generation_file(&snapshots_dir, &filename, &raw_bytes, &snap_ctx)?;

        let head_payload = format!("{filename}\n");
        atomic_write_in_dir(
            index_dir,
            HEAD_FILENAME,
            head_payload.as_bytes(),
            ".aemacs-index/HEAD",
        )?;

        snapshot.snapshot_id.clone_from(&snapshot_id);
        let gc_removed = gc_old_generations(&snapshots_dir, index_dir, &filename)?;

        Ok(SnapshotPublishReport {
            filename,
            snapshot_id,
            gc_removed,
        })
    }

    fn rebuild_and_publish_entries(
        self,
        ctx: &WorkspaceContext,
        source_entries: &[(RelPath, LanguageId)],
        manifest_digest: [u8; 8],
        valid_gamma: f64,
    ) -> Result<AxsSnapshot, AxError> {
        let pool = ctx.rayon_pool()?;
        let payloads = self.store.axb_cache().hydrate_batch(source_entries, pool)?;
        let mut snapshot = build_snapshot_from_payloads(&payloads, manifest_digest, valid_gamma)?;
        let _report = self.publish_snapshot(&mut snapshot)?;
        Ok(snapshot)
    }
}

/// Resolved edge list and per-node signature-type closures produced by the 4-stage linker.
struct LinkedEdgesOutput {
    resolved_edges: BTreeSet<(u32, u32, EdgeKind, ProvenanceTier)>,
    signature_closures: Vec<BTreeSet<NodeId>>,
}

fn link_workspace_symbols(
    raw_symbols: &[FlattenedSymbol],
    file_imports: &BTreeMap<RelPath, FileImportIndex>,
) -> LinkedEdgesOutput {
    let linker_index = SymbolLinkerIndex::build(raw_symbols);
    let mut resolved_edges: BTreeSet<(u32, u32, EdgeKind, ProvenanceTier)> = BTreeSet::new();
    let mut signature_closures: Vec<BTreeSet<NodeId>> = vec![BTreeSet::new(); raw_symbols.len()];

    for (src_idx, sym) in raw_symbols.iter().enumerate() {
        let Ok(src_u32) = u32::try_from(src_idx) else {
            continue;
        };
        let imports = file_imports.get(&sym.rel_path);

        if let Some(ref parent_qual) = sym.parent_qualified_name
            && let Some(parent_id) = linker_index.resolve_intra_file(&sym.rel_path, parent_qual)
            && parent_id.0 != src_u32
        {
            resolved_edges.insert((
                parent_id.0,
                src_u32,
                EdgeKind::Defines,
                ProvenanceTier::AstExtracted,
            ));
        }

        for reference in &sym.references {
            let Some(target_id) = linker_index.resolve_reference(&sym.rel_path, reference, imports)
            else {
                continue;
            };
            if target_id.0 == src_u32 {
                continue;
            }
            resolved_edges.insert((src_u32, target_id.0, reference.kind, reference.tier));

            if reference.kind == EdgeKind::UsesType
                && let Some(target_sym) = usize::try_from(target_id.0)
                    .ok()
                    .and_then(|i| raw_symbols.get(i))
                && is_signature_type_kind(target_sym.kind)
                && (sym.signature.contains(&target_sym.name) || is_signature_type_kind(sym.kind))
                && let Some(closure) = signature_closures.get_mut(src_idx)
            {
                closure.insert(target_id);
            }
        }
    }

    LinkedEdgesOutput {
        resolved_edges,
        signature_closures,
    }
}

struct CsrMetricsBundle {
    row_ptr: Vec<u32>,
    col_idx: Vec<u32>,
    edge_kind: Vec<EdgeKind>,
    edge_tier: Vec<ProvenanceTier>,
    edge_prob: Vec<f32>,
    raw_in_deg: Vec<u32>,
    raw_out_deg: Vec<u32>,
    ref_file_count: Vec<u32>,
    structural_edges: Vec<StructuralEdge>,
}

fn assemble_csr_and_degrees(
    node_count_usize: usize,
    effective_file_count: u32,
    node_files: &[u32],
    resolved_edges: &BTreeSet<(u32, u32, EdgeKind, ProvenanceTier)>,
) -> CsrMetricsBundle {
    let mut row_ptr: Vec<u32> = vec![0; node_count_usize.saturating_add(1)];
    let mut col_idx: Vec<u32> = Vec::with_capacity(resolved_edges.len());
    let mut edge_kind: Vec<EdgeKind> = Vec::with_capacity(resolved_edges.len());
    let mut edge_tier: Vec<ProvenanceTier> = Vec::with_capacity(resolved_edges.len());
    let mut structural_edges: Vec<StructuralEdge> = Vec::with_capacity(resolved_edges.len());
    let mut raw_in_deg: Vec<u32> = vec![0; node_count_usize];
    let mut raw_out_deg: Vec<u32> = vec![0; node_count_usize];
    let mut ref_file_pairs: Vec<(u32, u32)> = Vec::with_capacity(resolved_edges.len());

    for &(from, to, kind, tier) in resolved_edges {
        if let Ok(from_idx) = usize::try_from(from) {
            if let Some(slot) = row_ptr.get_mut(from_idx.saturating_add(1)) {
                *slot = slot.saturating_add(1);
            }
            if let Some(slot) = raw_out_deg.get_mut(from_idx) {
                *slot = slot.saturating_add(1);
            }
            let src_file_id = node_files.get(from_idx).copied().unwrap_or(0);
            ref_file_pairs.push((to, src_file_id));
        }
        if let Ok(to_idx) = usize::try_from(to)
            && let Some(slot) = raw_in_deg.get_mut(to_idx)
        {
            *slot = slot.saturating_add(1);
        }
        col_idx.push(to);
        edge_kind.push(kind);
        edge_tier.push(tier);
        structural_edges.push(StructuralEdge {
            from: NodeId(from),
            to: NodeId(to),
            kind,
            tier,
        });
    }

    for i in 0..node_count_usize {
        let prev = row_ptr.get(i).copied().unwrap_or(0);
        if let Some(cur) = row_ptr.get_mut(i.saturating_add(1)) {
            *cur = cur.saturating_add(prev);
        }
    }

    ref_file_pairs.sort_unstable();
    ref_file_pairs.dedup();
    let mut ref_file_count: Vec<u32> = vec![0; node_count_usize];
    for (target, _file_id) in ref_file_pairs {
        if let Ok(idx) = usize::try_from(target)
            && let Some(slot) = ref_file_count.get_mut(idx)
        {
            *slot = slot.saturating_add(1);
        }
    }

    let edge_prob = compute_row_edge_probs(
        node_count_usize,
        effective_file_count,
        &row_ptr,
        &col_idx,
        &edge_kind,
        &edge_tier,
        &raw_in_deg,
        &ref_file_count,
    );

    CsrMetricsBundle {
        row_ptr,
        col_idx,
        edge_kind,
        edge_tier,
        edge_prob,
        raw_in_deg,
        raw_out_deg,
        ref_file_count,
        structural_edges,
    }
}

fn collect_sorted_symbols_and_imports(
    payloads: &BTreeMap<RelPath, AxbPayload>,
) -> (Vec<FlattenedSymbol>, BTreeMap<RelPath, FileImportIndex>) {
    let mut raw_symbols: Vec<FlattenedSymbol> = Vec::new();
    let mut file_imports: BTreeMap<RelPath, FileImportIndex> = BTreeMap::new();
    for (rel_path, payload) in payloads {
        file_imports.insert(
            rel_path.clone(),
            FileImportIndex::from_references(&payload.references),
        );
        flatten_ast_symbols(
            rel_path,
            &payload.blake3_8,
            &payload.symbols,
            None,
            &mut raw_symbols,
        );
    }

    raw_symbols.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.start_byte.cmp(&b.start_byte))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.qualified_name.cmp(&b.qualified_name))
            .then_with(|| a.end_byte.cmp(&b.end_byte))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    (raw_symbols, file_imports)
}

/// Pure, deterministic builder constructing an in-memory [`AxsSnapshot`] directly from
/// hydrated `.axb` payloads using the 4-stage cross-file symbol linker, Chiral `PPR`, and
/// `CPM`-Leiden clustering.
///
/// # Errors
///
/// Returns [`AxError::SchemaOrUsageValidation`] if `gamma` is outside `[0.02, 0.15]` or `NaN`,
/// or [`AxError::InternalIoOrIndexError`] if node/edge counts exceed `u32::MAX`.
pub fn build_snapshot_from_payloads(
    payloads: &BTreeMap<RelPath, AxbPayload>,
    workspace_manifest_blake3_8: [u8; 8],
    gamma: f64,
) -> Result<AxsSnapshot, AxError> {
    let valid_gamma = validate_cpm_gamma(gamma)?;
    let file_count =
        u32::try_from(payloads.len()).map_err(|_| AxError::InternalIoOrIndexError {
            message: "workspace file count exceeds u32::MAX".to_owned(),
        })?;

    let (raw_symbols, file_imports) = collect_sorted_symbols_and_imports(payloads);

    let node_count_usize = raw_symbols.len();
    let node_count =
        u32::try_from(node_count_usize).map_err(|_| AxError::InternalIoOrIndexError {
            message: "workspace symbol count exceeds u32::MAX".to_owned(),
        })?;

    let path_to_file_id: BTreeMap<RelPath, u32> = payloads
        .keys()
        .enumerate()
        .map(|(idx, rel_path)| (rel_path.clone(), u32::try_from(idx).unwrap_or(u32::MAX)))
        .collect();
    let node_files: Vec<u32> = raw_symbols
        .iter()
        .map(|s| path_to_file_id.get(&s.rel_path).copied().unwrap_or(0))
        .collect();

    let linked = link_workspace_symbols(&raw_symbols, &file_imports);
    let edge_count = u32::try_from(linked.resolved_edges.len()).map_err(|_| {
        AxError::InternalIoOrIndexError {
            message: "resolved edge count exceeds u32::MAX".to_owned(),
        }
    })?;
    let effective_file_count = if node_count > 0 {
        file_count.max(1)
    } else {
        file_count
    };
    let csr = assemble_csr_and_degrees(
        node_count_usize,
        effective_file_count,
        &node_files,
        &linked.resolved_edges,
    );

    let chiral_csr = ChiralCsr::from_edges(
        node_count,
        effective_file_count,
        &node_files,
        &csr.structural_edges,
    )?;
    let ppr_result = chiral_csr.solve_unseeded();
    let node_sort_keys: Vec<NodeSortKey> = raw_symbols
        .iter()
        .map(|s| NodeSortKey {
            rel_path: s.rel_path.clone(),
            symbol_name: s.name.clone(),
            start_byte: s.start_byte,
        })
        .collect();
    let leiden = cluster_cpm_leiden(
        node_count,
        effective_file_count,
        &node_files,
        &csr.structural_edges,
        &node_sort_keys,
        valid_gamma,
    )?;

    let symbol_table = assemble_symbol_table(raw_symbols, linked.signature_closures);
    let mut snapshot = AxsSnapshot {
        snapshot_id: String::from("in-memory"),
        format_epoch: AXS_FORMAT_EPOCH,
        node_count,
        edge_count,
        community_count: leiden.community_count,
        file_count,
        gamma: valid_gamma,
        workspace_manifest_blake3_8,
        blake3_digest: [0_u8; 32],
        row_ptr: csr.row_ptr,
        col_idx: csr.col_idx,
        edge_kind: csr.edge_kind,
        edge_tier: csr.edge_tier,
        edge_prob: csr.edge_prob,
        community_id: leiden.assignments,
        global_ppr: ppr_result.scores,
        raw_in_deg: csr.raw_in_deg,
        raw_out_deg: csr.raw_out_deg,
        ref_file_count: csr.ref_file_count,
        symbol_table,
    };

    let encoded = encode_axs_snapshot(&snapshot)?;
    if let Some(tail) = encoded.get(encoded.len().saturating_sub(AXS_TRAILER_BYTES)..) {
        snapshot.blake3_digest.copy_from_slice(tail);
    }
    snapshot.snapshot_id = format!("mem_{}", blake3_prefix_8_hex(&snapshot.blake3_digest));
    Ok(snapshot)
}

fn assemble_symbol_table(
    raw_symbols: Vec<FlattenedSymbol>,
    signature_closures: Vec<BTreeSet<NodeId>>,
) -> Vec<SnapshotSymbolRecord> {
    let mut symbol_table = Vec::with_capacity(raw_symbols.len());
    for (idx, (sym, closure)) in raw_symbols.into_iter().zip(signature_closures).enumerate() {
        let node_id = NodeId(u32::try_from(idx).unwrap_or(u32::MAX));
        let skeleton_stub = build_skeleton_stub(&sym);
        let skeleton_tokens = estimate_tokens(&skeleton_stub);
        let span_bytes = sym.end_byte.saturating_sub(sym.start_byte);
        let approx_full = span_bytes.div_ceil(4).max(skeleton_tokens);

        symbol_table.push(SnapshotSymbolRecord {
            node_id,
            rel_path: sym.rel_path,
            name: sym.name,
            qualified_name: sym.qualified_name,
            kind: sym.kind,
            start_byte: sym.start_byte,
            end_byte: sym.end_byte,
            line_range: sym.line_range,
            blake3_8: sym.file_blake3_8,
            skeleton_stub,
            skeleton_tokens,
            full_tokens: approx_full,
            signature_type_closure: closure.into_iter().collect(),
        });
    }
    symbol_table
}

/// Encodes an [`AxsSnapshot`] into the exact `AXS1` Little-Endian wire layout with trailing
/// 32-byte `BLAKE3` seal.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] if array lengths are inconsistent with
/// `node_count` / `edge_count` or if `postcard` serialization fails.
pub fn encode_axs_snapshot(snapshot: &AxsSnapshot) -> Result<Vec<u8>, AxError> {
    validate_snapshot_lengths_for_encode(snapshot)?;

    let postcard_bytes = postcard::to_stdvec(&snapshot.symbol_table).map_err(|err| {
        AxError::InternalIoOrIndexError {
            message: format!("failed to serialize AXS1 symbol_table via postcard: {err}"),
        }
    })?;
    if postcard_bytes.len() > AXS_MAX_SYMBOL_TABLE_UNCOMPRESSED_BYTES {
        return Err(AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "AXS1 symbol_table uncompressed size {} exceeds {AXS_MAX_SYMBOL_TABLE_UNCOMPRESSED_BYTES} byte ceiling",
                postcard_bytes.len()
            ),
        });
    }
    let symbol_table_lz4 = lz4_flex::block::compress_prepend_size(&postcard_bytes);
    let section_lengths = compute_expected_section_lengths(
        snapshot.node_count,
        snapshot.edge_count,
        symbol_table_lz4.len(),
    )?;

    let total_payload_bytes: usize = section_lengths
        .iter()
        .try_fold(AXS_HEADER_BYTES, |acc, &len| {
            let len_usize = usize::try_from(len).ok()?;
            acc.checked_add(len_usize)
        })
        .and_then(|sum| sum.checked_add(AXS_TRAILER_BYTES))
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXS1 total wire byte length overflow".to_owned(),
        })?;

    let mut out = Vec::with_capacity(total_payload_bytes);
    write_axs_header(&mut out, snapshot, &section_lengths);
    write_axs_sections(&mut out, snapshot, &symbol_table_lz4);

    let digest = blake3::hash(&out);
    out.extend_from_slice(digest.as_bytes());
    debug_assert_eq!(out.len(), total_payload_bytes);
    Ok(out)
}

fn validate_snapshot_lengths_for_encode(snapshot: &AxsSnapshot) -> Result<(), AxError> {
    let n = usize::try_from(snapshot.node_count).map_err(|_| AxError::InternalIoOrIndexError {
        message: "node_count overflows usize".to_owned(),
    })?;
    let m = usize::try_from(snapshot.edge_count).map_err(|_| AxError::InternalIoOrIndexError {
        message: "edge_count overflows usize".to_owned(),
    })?;
    if snapshot.row_ptr.len() != n.saturating_add(1)
        || snapshot.col_idx.len() != m
        || snapshot.edge_kind.len() != m
        || snapshot.edge_tier.len() != m
        || snapshot.edge_prob.len() != m
        || snapshot.community_id.len() != n
        || snapshot.global_ppr.len() != n
        || snapshot.raw_in_deg.len() != n
        || snapshot.raw_out_deg.len() != n
        || snapshot.ref_file_count.len() != n
        || snapshot.symbol_table.len() != n
    {
        return Err(AxError::InternalIoOrIndexError {
            message: "inconsistent AxsSnapshot array lengths during AXS1 encoding".to_owned(),
        });
    }
    Ok(())
}

fn compute_expected_section_lengths(
    node_count: u32,
    edge_count: u32,
    symbol_table_lz4_len: usize,
) -> Result<[u32; 6], AxError> {
    let row_ptr_bytes = checked_mul_u32(
        node_count
            .checked_add(1)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: "node_count + 1 overflow".to_owned(),
            })?,
        4,
        "row_ptr_bytes",
    )?;
    let col_idx_bytes = checked_mul_u32(edge_count, 4, "col_idx_bytes")?;
    let edge_meta_bytes = checked_mul_u32(edge_count, 2, "edge_meta_bytes")?;
    let edge_prob_bytes = checked_mul_u32(edge_count, 4, "edge_prob_bytes")?;
    let node_metrics_bytes = checked_mul_u32(
        node_count,
        u32::try_from(NODE_METRICS_STRIDE_BYTES).unwrap_or(24),
        "node_metrics_bytes",
    )?;
    let symbol_table_lz4_bytes =
        u32::try_from(symbol_table_lz4_len).map_err(|_| AxError::InternalIoOrIndexError {
            message: "AXS1 compressed symbol_table exceeds u32::MAX".to_owned(),
        })?;
    Ok([
        row_ptr_bytes,
        col_idx_bytes,
        edge_meta_bytes,
        edge_prob_bytes,
        node_metrics_bytes,
        symbol_table_lz4_bytes,
    ])
}

fn write_axs_header(out: &mut Vec<u8>, snapshot: &AxsSnapshot, section_lengths: &[u32; 6]) {
    out.extend_from_slice(&AXS_MAGIC);
    out.extend_from_slice(&snapshot.format_epoch.to_le_bytes());
    out.extend_from_slice(&snapshot.node_count.to_le_bytes());
    out.extend_from_slice(&snapshot.edge_count.to_le_bytes());
    out.extend_from_slice(&snapshot.community_count.to_le_bytes());
    out.extend_from_slice(&snapshot.file_count.to_le_bytes());
    out.extend_from_slice(&snapshot.gamma.to_bits().to_le_bytes());
    out.extend_from_slice(&snapshot.workspace_manifest_blake3_8);
    for &sec_len in section_lengths {
        out.extend_from_slice(&sec_len.to_le_bytes());
    }
    debug_assert_eq!(out.len(), AXS_HEADER_BYTES);
}

fn write_axs_sections(out: &mut Vec<u8>, snapshot: &AxsSnapshot, symbol_table_lz4: &[u8]) {
    for &ptr in &snapshot.row_ptr {
        out.extend_from_slice(&ptr.to_le_bytes());
    }
    for &col in &snapshot.col_idx {
        out.extend_from_slice(&col.to_le_bytes());
    }
    for &kind in &snapshot.edge_kind {
        out.push(kind.discriminant_u8());
    }
    for &tier in &snapshot.edge_tier {
        out.push(tier.discriminant_u8());
    }
    for &prob in &snapshot.edge_prob {
        out.extend_from_slice(&prob.to_le_bytes());
    }
    for &cid in &snapshot.community_id {
        out.extend_from_slice(&cid.0.to_le_bytes());
    }
    for &score in &snapshot.global_ppr {
        out.extend_from_slice(&score.to_le_bytes());
    }
    for &deg in &snapshot.raw_in_deg {
        out.extend_from_slice(&deg.to_le_bytes());
    }
    for &deg in &snapshot.raw_out_deg {
        out.extend_from_slice(&deg.to_le_bytes());
    }
    for &files in &snapshot.ref_file_count {
        out.extend_from_slice(&files.to_le_bytes());
    }
    out.extend_from_slice(symbol_table_lz4);
}

struct DecodedSections<'a> {
    row_ptr: &'a [u8],
    col_idx: &'a [u8],
    edge_meta: &'a [u8],
    edge_prob: &'a [u8],
    node_metrics: &'a [u8],
    symbol_table_lz4: &'a [u8],
}

/// Decodes and integrity-verifies an `AXS1` binary snapshot from heap bytes.
///
/// Strictly verifies the trailing 32-byte `BLAKE3` digest and all header section lengths and
/// `CSR` bounds *before* trusting any offset or allocating large vectors.
///
/// # Errors
///
/// Returns [`AxError::ResourceLimitOrMaliciousArchive`] if the decompressed symbol table
/// exceeds hard bounds, or [`AxError::InternalIoOrIndexError`] on corrupt magic, epoch,
/// checksum, truncated sections, or invalid `CSR` offsets/discriminants.
pub fn decode_axs_snapshot(
    raw: &[u8],
    snapshot_id: impl Into<String>,
) -> Result<AxsSnapshot, AxError> {
    let (body, blake3_digest) = verify_axs_blake3_trailer(raw)?;
    let (header, gamma, sections) = validate_header_and_slice_sections(body)?;

    let n = usize::try_from(header.node_count).map_err(|_| AxError::InternalIoOrIndexError {
        message: "AXS1 node_count overflows usize".to_owned(),
    })?;
    let m = usize::try_from(header.edge_count).map_err(|_| AxError::InternalIoOrIndexError {
        message: "AXS1 edge_count overflows usize".to_owned(),
    })?;

    let (row_ptr, col_idx, edge_kind, edge_tier, edge_prob) =
        decode_csr_sections(&header, n, m, &sections)?;
    let (community_id, global_ppr, raw_in_deg, raw_out_deg, ref_file_count) =
        decode_node_metrics_section(sections.node_metrics, n)?;
    let symbol_table = decode_symbol_table_section(sections.symbol_table_lz4, n)?;

    Ok(AxsSnapshot {
        snapshot_id: snapshot_id.into(),
        format_epoch: header.format_epoch,
        node_count: header.node_count,
        edge_count: header.edge_count,
        community_count: header.community_count,
        file_count: header.file_count,
        gamma,
        workspace_manifest_blake3_8: header.workspace_manifest_blake3_8,
        blake3_digest,
        row_ptr,
        col_idx,
        edge_kind,
        edge_tier,
        edge_prob,
        community_id,
        global_ppr,
        raw_in_deg,
        raw_out_deg,
        ref_file_count,
        symbol_table,
    })
}

fn verify_axs_blake3_trailer(raw: &[u8]) -> Result<(&[u8], [u8; 32]), AxError> {
    let min_len = AXS_HEADER_BYTES.saturating_add(AXS_TRAILER_BYTES);
    if raw.len() < min_len {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "corrupt AXS1 snapshot: length {} is smaller than minimum {min_len} bytes",
                raw.len()
            ),
        });
    }
    let body_len = raw.len().saturating_sub(AXS_TRAILER_BYTES);
    let body = raw
        .get(..body_len)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot body slice".to_owned(),
        })?;
    let expected_trailer = raw
        .get(body_len..)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot trailer slice".to_owned(),
        })?;
    let computed_hash = blake3::hash(body);
    if computed_hash.as_bytes().as_slice() != expected_trailer {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: trailing BLAKE3 digest mismatch".to_owned(),
        });
    }
    Ok((body, *computed_hash.as_bytes()))
}

fn validate_header_and_slice_sections(
    body: &[u8],
) -> Result<(AxsHeader, f64, DecodedSections<'_>), AxError> {
    let header = parse_axs_header(body)?;
    if header.format_epoch != AXS_FORMAT_EPOCH {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "unsupported AXS1 format_epoch {} (expected {AXS_FORMAT_EPOCH})",
                header.format_epoch
            ),
        });
    }
    let gamma = f64::from_bits(header.gamma_bits);
    if !gamma.is_finite() {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: non-finite gamma".to_owned(),
        });
    }

    let expected_prefix = compute_expected_section_lengths(
        header.node_count,
        header.edge_count,
        usize::try_from(header.section_byte_lengths[5]).unwrap_or(0),
    )?;
    if header.section_byte_lengths[..5] != expected_prefix[..5] {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: section_byte_lengths mismatch header counts"
                .to_owned(),
        });
    }

    let expected_body_len = header
        .section_byte_lengths
        .iter()
        .try_fold(AXS_HEADER_BYTES, |acc, &sec_len| {
            let s = usize::try_from(sec_len).ok()?;
            acc.checked_add(s)
        })
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: section length sum overflow".to_owned(),
        })?;
    if expected_body_len != body.len() {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "corrupt AXS1 snapshot: header declares {expected_body_len} body bytes but file has {}",
                body.len()
            ),
        });
    }

    let mut cursor = AXS_HEADER_BYTES;
    let sections = DecodedSections {
        row_ptr: take_section(body, &mut cursor, header.section_byte_lengths[0])?,
        col_idx: take_section(body, &mut cursor, header.section_byte_lengths[1])?,
        edge_meta: take_section(body, &mut cursor, header.section_byte_lengths[2])?,
        edge_prob: take_section(body, &mut cursor, header.section_byte_lengths[3])?,
        node_metrics: take_section(body, &mut cursor, header.section_byte_lengths[4])?,
        symbol_table_lz4: take_section(body, &mut cursor, header.section_byte_lengths[5])?,
    };
    Ok((header, gamma, sections))
}

type DecodedCsrTuple = (
    Vec<u32>,
    Vec<u32>,
    Vec<EdgeKind>,
    Vec<ProvenanceTier>,
    Vec<f32>,
);

fn decode_csr_sections(
    header: &AxsHeader,
    n: usize,
    m: usize,
    sections: &DecodedSections<'_>,
) -> Result<DecodedCsrTuple, AxError> {
    let row_ptr = read_u32_vec(sections.row_ptr, n.saturating_add(1))?;
    if row_ptr.first().copied() != Some(0) {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: row_ptr[0] must be 0".to_owned(),
        });
    }
    for pair in row_ptr.windows(2) {
        if let [prev, next] = *pair
            && prev > next
        {
            return Err(AxError::InternalIoOrIndexError {
                message: "corrupt AXS1 snapshot: row_ptr is not monotonic".to_owned(),
            });
        }
    }
    if row_ptr.last().copied() != Some(header.edge_count) {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: row_ptr[node_count] != edge_count".to_owned(),
        });
    }

    let col_idx = read_u32_vec(sections.col_idx, m)?;
    for &col in &col_idx {
        if col >= header.node_count {
            return Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "corrupt AXS1 snapshot: col_idx {col} out of bounds for node_count {}",
                    header.node_count
                ),
            });
        }
    }

    let kind_bytes =
        sections
            .edge_meta
            .get(..m)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: "corrupt AXS1 snapshot: truncated edge_kind array".to_owned(),
            })?;
    let tier_bytes = sections
        .edge_meta
        .get(m..m.saturating_mul(2))
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: truncated edge_tier array".to_owned(),
        })?;
    let mut edge_kind = Vec::with_capacity(m);
    for &b in kind_bytes {
        edge_kind.push(edge_kind_from_u8(b)?);
    }
    let mut edge_tier = Vec::with_capacity(m);
    for &b in tier_bytes {
        edge_tier.push(provenance_tier_from_u8(b)?);
    }

    let edge_prob = read_f32_vec(sections.edge_prob, m)?;
    for &prob in &edge_prob {
        if !prob.is_finite() || prob < 0.0_f32 {
            return Err(AxError::InternalIoOrIndexError {
                message: "corrupt AXS1 snapshot: invalid edge_prob value".to_owned(),
            });
        }
    }
    Ok((row_ptr, col_idx, edge_kind, edge_tier, edge_prob))
}

type DecodedNodeMetricsTuple = (Vec<CommunityId>, Vec<f64>, Vec<u32>, Vec<u32>, Vec<u32>);

fn decode_node_metrics_section(
    node_metrics_slice: &[u8],
    n: usize,
) -> Result<DecodedNodeMetricsTuple, AxError> {
    let mut m_cursor = 0_usize;
    let u32_array_bytes = n.saturating_mul(4);
    let f64_array_bytes = n.saturating_mul(8);
    let comm_slice = take_slice(node_metrics_slice, &mut m_cursor, u32_array_bytes)?;
    let ppr_slice = take_slice(node_metrics_slice, &mut m_cursor, f64_array_bytes)?;
    let in_deg_slice = take_slice(node_metrics_slice, &mut m_cursor, u32_array_bytes)?;
    let out_deg_slice = take_slice(node_metrics_slice, &mut m_cursor, u32_array_bytes)?;
    let ref_file_slice = take_slice(node_metrics_slice, &mut m_cursor, u32_array_bytes)?;

    let community_id: Vec<CommunityId> = read_u32_vec(comm_slice, n)?
        .into_iter()
        .map(CommunityId)
        .collect();
    let global_ppr = read_f64_vec(ppr_slice, n)?;
    for &score in &global_ppr {
        if !score.is_finite() || score < 0.0_f64 {
            return Err(AxError::InternalIoOrIndexError {
                message: "corrupt AXS1 snapshot: invalid global_ppr value".to_owned(),
            });
        }
    }
    let raw_in_deg = read_u32_vec(in_deg_slice, n)?;
    let raw_out_deg = read_u32_vec(out_deg_slice, n)?;
    let ref_file_count = read_u32_vec(ref_file_slice, n)?;
    Ok((
        community_id,
        global_ppr,
        raw_in_deg,
        raw_out_deg,
        ref_file_count,
    ))
}

fn decode_symbol_table_section(
    symbol_table_lz4_slice: &[u8],
    n: usize,
) -> Result<Vec<SnapshotSymbolRecord>, AxError> {
    let uncompressed_prefix =
        symbol_table_lz4_slice
            .get(..4)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: "corrupt AXS1 snapshot: truncated LZ4 size prefix in symbol_table"
                    .to_owned(),
            })?;
    let declared_uncompressed = u32::from_le_bytes(slice_to_array_4(uncompressed_prefix)?);
    let declared_usize =
        usize::try_from(declared_uncompressed).map_err(|_| AxError::InternalIoOrIndexError {
            message: "AXS1 symbol_table uncompressed length overflows usize".to_owned(),
        })?;
    if declared_usize > AXS_MAX_SYMBOL_TABLE_UNCOMPRESSED_BYTES {
        return Err(AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "AXS1 symbol_table declared uncompressed length {declared_usize} exceeds {AXS_MAX_SYMBOL_TABLE_UNCOMPRESSED_BYTES} byte ceiling"
            ),
        });
    }

    let decompressed =
        lz4_flex::block::decompress_size_prepended(symbol_table_lz4_slice).map_err(|err| {
            AxError::InternalIoOrIndexError {
                message: format!("corrupt AXS1 snapshot: LZ4 decompression failed: {err}"),
            }
        })?;
    let symbol_table: Vec<SnapshotSymbolRecord> =
        postcard::from_bytes(&decompressed).map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("corrupt AXS1 snapshot: postcard symbol_table decode failed: {err}"),
        })?;

    if symbol_table.len() != n {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "corrupt AXS1 snapshot: symbol_table len {} != node_count {n}",
                symbol_table.len()
            ),
        });
    }
    for (idx, rec) in symbol_table.iter().enumerate() {
        let expected_id = u32::try_from(idx).unwrap_or(u32::MAX);
        if rec.node_id.0 != expected_id {
            return Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "corrupt AXS1 snapshot: symbol_table[{idx}] has node_id {} (expected {expected_id})",
                    rec.node_id.0
                ),
            });
        }
    }
    Ok(symbol_table)
}

/// Parses the fixed 64-byte Little-Endian `AXS1` header from `bytes`.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] if `bytes.len() < 64` or `magic != b"AXS1"`.
pub fn parse_axs_header(bytes: &[u8]) -> Result<AxsHeader, AxError> {
    if bytes.len() < AXS_HEADER_BYTES {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "AXS1 header requires {AXS_HEADER_BYTES} bytes, found {}",
                bytes.len()
            ),
        });
    }
    if bytes.get(0..4) != Some(AXS_MAGIC.as_slice()) {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: invalid magic header".to_owned(),
        });
    }

    let format_epoch = read_u32_at(bytes, 4)?;
    let node_count = read_u32_at(bytes, 8)?;
    let edge_count = read_u32_at(bytes, 12)?;
    let community_count = read_u32_at(bytes, 16)?;
    let file_count = read_u32_at(bytes, 20)?;
    let gamma_bits = read_u64_at(bytes, 24)?;

    let mut manifest = [0_u8; 8];
    let manifest_slice = bytes
        .get(32..40)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "truncated AXS1 manifest digest".to_owned(),
        })?;
    manifest.copy_from_slice(manifest_slice);

    let section_byte_lengths = [
        read_u32_at(bytes, 40)?,
        read_u32_at(bytes, 44)?,
        read_u32_at(bytes, 48)?,
        read_u32_at(bytes, 52)?,
        read_u32_at(bytes, 56)?,
        read_u32_at(bytes, 60)?,
    ];

    Ok(AxsHeader {
        format_epoch,
        node_count,
        edge_count,
        community_count,
        file_count,
        gamma_bits,
        workspace_manifest_blake3_8: manifest,
        section_byte_lengths,
    })
}

/// Discovers all confined, `.gitignore`-honoring source files with supported [`LanguageId`]s
/// in deterministic lexicographic [`RelPath`] order.
fn discover_source_files(ctx: &WorkspaceContext) -> Result<Vec<(RelPath, LanguageId)>, AxError> {
    let walk = walk_workspace(
        ctx.workspace(),
        None,
        &WalkOptions {
            max_entries: None,
            respect_gitignore: true,
            ..WalkOptions::default()
        },
    )?;

    Ok(walk
        .files
        .into_iter()
        .filter_map(|entry| entry.language.map(|lang| (entry.path, lang)))
        .collect())
}

type ManifestKeyEntry<'a> = (&'a RelPath, LanguageId, Option<AxbKey>);

/// Computes the 8-byte workspace manifest freshness digest across all source files by streaming
/// `64 KiB` chunks and hashing `(RelPath, LanguageId, AxbKey)` in deterministic order.
fn compute_workspace_manifest_digest(
    ctx: &WorkspaceContext,
    entries: &[(RelPath, LanguageId)],
) -> Result<[u8; 8], AxError> {
    let key_results: Result<Vec<ManifestKeyEntry<'_>>, AxError> = if entries.len() > 1 {
        let pool = ctx.rayon_pool()?;
        pool.install(|| {
            entries
                .par_iter()
                .map(|(rel_path, lang)| {
                    let key = compute_file_axb_key_streaming(ctx, rel_path, *lang)?;
                    Ok((rel_path, *lang, key))
                })
                .collect()
        })
    } else {
        entries
            .iter()
            .map(|(rel_path, lang)| {
                let key = compute_file_axb_key_streaming(ctx, rel_path, *lang)?;
                Ok((rel_path, *lang, key))
            })
            .collect()
    };

    let mut hasher = blake3::Hasher::new();
    hasher.update(AXS_MANIFEST_DOMAIN_SEPARATOR);
    hasher.update(&AXS_FORMAT_EPOCH.to_le_bytes());
    hasher.update(&grammar_abi_epoch().to_le_bytes());

    for (rel_path, lang, key_opt) in key_results? {
        let Some(key) = key_opt else {
            continue;
        };
        let path_bytes = rel_path.as_str().as_bytes();
        let path_len = u64::try_from(path_bytes.len()).unwrap_or(u64::MAX);
        hasher.update(&path_len.to_le_bytes());
        hasher.update(path_bytes);
        hasher.update(&[lang.discriminant_u8()]);
        hasher.update(key.as_bytes());
    }

    let full = hasher.finalize();
    let mut out = [0_u8; 8];
    if let Some(prefix) = full.as_bytes().get(..8) {
        out.copy_from_slice(prefix);
    }
    Ok(out)
}

/// Streams a workspace file in `64 KiB` chunks through [`crate::fs::ConfinedWorkspace`] to
/// compute its [`AxbKey`] without holding full files in memory unnecessarily.
fn compute_file_axb_key_streaming(
    ctx: &WorkspaceContext,
    rel_path: &RelPath,
    language: LanguageId,
) -> Result<Option<AxbKey>, AxError> {
    let Some(snapshot) = ctx.workspace().read_raw_if_exists(rel_path)? else {
        return Ok(None);
    };
    Ok(Some(compute_axb_key(language, &snapshot.bytes)))
}

/// Reads `.aemacs-index/HEAD` using `FollowSymlinks::No` and validates that it names a single
/// safe leaf `gen_*.axs` filename with zero path separators or traversal segments.
fn read_head_from_dir(index_dir: &Dir) -> Result<Option<String>, AxError> {
    let context_path = ".aemacs-index/HEAD";
    match index_dir.symlink_metadata(HEAD_FILENAME) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_violation(context_path, HEAD_FILENAME));
            }
            if meta.file_type().is_dir() {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("'{context_path}' is unexpectedly a directory"),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to inspect '{context_path}': {err}"),
            });
        }
    }

    let bytes = read_file_chunked_nofollow(index_dir, HEAD_FILENAME, context_path, 4_096)?;
    let text = String::from_utf8(bytes).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("corrupt '{context_path}': invalid UTF-8: {err}"),
    })?;
    let line = text.trim();
    if line.is_empty() {
        return Ok(None);
    }
    validate_generation_filename(line)?;
    Ok(Some(line.to_owned()))
}

/// Loads and validates one `gen_*.axs` file from `.aemacs-index/snapshots/` via `64 KiB`
/// heap chunks (`0` `mmap`).
fn load_snapshot_from_dir(snapshots_dir: &Dir, filename: &str) -> Result<AxsSnapshot, AxError> {
    validate_generation_filename(filename)?;
    let context_path = format!(".aemacs-index/snapshots/{filename}");

    match snapshots_dir.symlink_metadata(filename) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_violation(&context_path, filename));
            }
            if meta.file_type().is_dir() {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("'{context_path}' is unexpectedly a directory"),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(AxError::TargetNotFound {
                target: context_path,
            });
        }
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to inspect '{context_path}': {err}"),
            });
        }
    }

    let raw =
        read_file_chunked_nofollow(snapshots_dir, filename, &context_path, AXS_MAX_FILE_BYTES)?;
    let snapshot_id = filename.strip_suffix(".axs").unwrap_or(filename).to_owned();
    decode_axs_snapshot(&raw, snapshot_id)
}

/// Reads a file inside `dir` in `64 KiB` (`IO_CHUNK_BYTES`) heap chunks with `FollowSymlinks::No`
/// and a strict maximum byte ceiling (`0` `mmap`).
fn read_file_chunked_nofollow(
    dir: &Dir,
    leaf_name: &str,
    context_path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, AxError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    opts.follow(FollowSymlinks::No);

    let mut file = dir.open_with(leaf_name, &opts).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            AxError::TargetNotFound {
                target: context_path.to_owned(),
            }
        } else if is_symlink_now(dir, leaf_name) {
            symlink_violation(context_path, leaf_name)
        } else {
            AxError::InternalIoOrIndexError {
                message: format!("failed to open '{context_path}': {err}"),
            }
        }
    })?;

    let mut out = Vec::new();
    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    loop {
        let read_n = file
            .read(&mut chunk)
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed reading '{context_path}': {err}"),
            })?;
        if read_n == 0 {
            break;
        }
        if out.len().saturating_add(read_n) > max_bytes {
            return Err(AxError::ResourceLimitOrMaliciousArchive {
                reason: format!("'{context_path}' exceeds maximum {max_bytes} byte ceiling"),
            });
        }
        if let Some(slice) = chunk.get(..read_n) {
            out.extend_from_slice(slice);
        }
    }
    Ok(out)
}

/// Validates that `name` strictly matches `gen_<digits>_<8lowerhex>.axs` with zero path
/// separators.
fn validate_generation_filename(name: &str) -> Result<u64, AxError> {
    if name.contains(['/', '\\', '\0']) {
        return Err(AxError::ConfinementViolation {
            path: name.to_owned(),
            reason: "snapshot filename must not contain path separators".to_owned(),
        });
    }
    parse_generation_timestamp(name).ok_or_else(|| AxError::InternalIoOrIndexError {
        message: format!("invalid snapshot filename '{name}': expected gen_<unix_ms>_<hash8>.axs"),
    })
}

/// Parses the numeric `<unix_ms>` timestamp from a valid `gen_<unix_ms>_<hash8>.axs` filename.
fn parse_generation_timestamp(name: &str) -> Option<u64> {
    let stem = name.strip_prefix("gen_")?.strip_suffix(".axs")?;
    let (ts_str, hash8) = stem.split_once('_')?;
    if ts_str.is_empty() || !ts_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if hash8.len() != 8
        || !hash8
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    ts_str.parse::<u64>().ok()
}

/// Allocates a strictly unique `gen_<unix_ms>_<hash8>.axs` filename that does not already exist
/// inside `snapshots_dir`, guaranteeing existing generation files are never overwritten in place.
fn allocate_unique_generation_filename(
    snapshots_dir: &Dir,
    hash8: &str,
) -> Result<String, AxError> {
    let wall_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_u64, |dur| {
            u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
        });

    let mut max_existing_ms = 0_u64;
    if let Ok(entries) = snapshots_dir.entries() {
        for entry in entries.flatten() {
            if let Ok(name) = entry.file_name().into_string()
                && let Some(ts) = parse_generation_timestamp(&name)
            {
                max_existing_ms = max_existing_ms.max(ts);
            }
        }
    }

    let floor_ms = wall_ms.max(max_existing_ms.saturating_add(1));
    let mut ts_ms = advance_monotonic_ms(floor_ms);

    for _ in 0..10_000_u32 {
        let candidate = format!("gen_{ts_ms:013}_{hash8}.axs");
        match snapshots_dir.symlink_metadata(&candidate) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => {
                ts_ms = advance_monotonic_ms(ts_ms.saturating_add(1));
            }
            Err(err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to probe snapshot filename '{candidate}': {err}"),
                });
            }
        }
    }

    Err(AxError::InternalIoOrIndexError {
        message: "exhausted attempts to allocate unique .axs snapshot generation filename"
            .to_owned(),
    })
}

fn advance_monotonic_ms(floor_ms: u64) -> u64 {
    let mut current = LAST_GENERATION_MS.load(Ordering::Acquire);
    loop {
        let next = current.saturating_add(1).max(floor_ms);
        match LAST_GENERATION_MS.compare_exchange_weak(
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return next,
            Err(observed) => current = observed,
        }
    }
}

/// Writes a brand-new generation `.axs` file atomically via sibling `TempFile` + `sync_all()` +
/// `replace()` onto a verified non-existent leaf name, then fsyncs the parent directory.
fn write_new_generation_file(
    snapshots_dir: &Dir,
    filename: &str,
    bytes: &[u8],
    context_path: &str,
) -> Result<(), AxError> {
    // Double-check non-existence so we never overwrite an existing generation in place.
    match snapshots_dir.symlink_metadata(filename) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "refusing to overwrite existing snapshot generation '{context_path}' in place"
                ),
            });
        }
        Err(err) => {
            return Err(AxError::InternalIoOrIndexError {
                message: format!("failed to inspect snapshot target '{context_path}': {err}"),
            });
        }
    }

    let mut temp_file =
        TempFile::new(snapshots_dir).map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to stage sibling temp file for '{context_path}': {err}"),
        })?;
    temp_file
        .write_all(bytes)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed writing staged bytes for '{context_path}': {err}"),
        })?;
    temp_file
        .flush()
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed flushing staged file for '{context_path}': {err}"),
        })?;
    temp_file
        .as_file()
        .sync_all()
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed syncing staged file for '{context_path}': {err}"),
        })?;
    temp_file
        .replace(filename)
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed publishing snapshot generation '{context_path}': {err}"),
        })?;

    sync_dir(snapshots_dir, ".aemacs-index/snapshots")
}

/// Retains the [`AXS_SNAPSHOT_RETENTION_GENERATIONS`] (`2`) newest `gen_*.axs` files (plus the
/// active `HEAD` generation) and safely unlinks older unreferenced generations.
fn gc_old_generations(
    snapshots_dir: &Dir,
    index_dir: &Dir,
    just_published: &str,
) -> Result<u32, AxError> {
    let active_head = read_head_from_dir(index_dir).ok().flatten();
    let mut generations: Vec<(u64, String)> = Vec::new();

    let entries = snapshots_dir
        .entries()
        .map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to list '.aemacs-index/snapshots' for GC: {err}"),
        })?;

    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some(ts) = parse_generation_timestamp(&name) else {
            continue;
        };
        if let Ok(meta) = snapshots_dir.symlink_metadata(&name)
            && (meta.file_type().is_symlink() || meta.file_type().is_dir())
        {
            continue;
        }
        generations.push((ts, name));
    }

    // Sort newest first by (timestamp desc, filename desc).
    generations.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut removed = 0_u32;
    for (rank, (_ts, name)) in generations.into_iter().enumerate() {
        if rank < AXS_SNAPSHOT_RETENTION_GENERATIONS {
            continue;
        }
        if name == just_published || active_head.as_deref() == Some(name.as_str()) {
            continue;
        }
        match snapshots_dir.remove_file(&name) {
            Ok(()) => {
                removed = removed.saturating_add(1);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!(
                        "failed to unlink expired snapshot '.aemacs-index/snapshots/{name}': {err}"
                    ),
                });
            }
        }
    }

    if removed > 0 {
        sync_dir(snapshots_dir, ".aemacs-index/snapshots")?;
    }
    Ok(removed)
}

// ===========================================================================
// 4-Stage Deterministic Cross-File Symbol Linker
// ===========================================================================

#[derive(Debug, Clone)]
struct FlattenedSymbol {
    rel_path: RelPath,
    file_blake3_8: String,
    name: String,
    qualified_name: String,
    parent_qualified_name: Option<String>,
    kind: SymbolKind,
    start_byte: u32,
    end_byte: u32,
    line_range: LineRange,
    signature: String,
    docstring: Option<String>,
    references: Vec<RawReference>,
}

fn flatten_ast_symbols(
    rel_path: &RelPath,
    file_blake3_8: &str,
    symbols: &[AstSymbolNode],
    parent_qualified_name: Option<&str>,
    out: &mut Vec<FlattenedSymbol>,
) {
    for sym in symbols {
        let start_line = sym.start_line.max(1);
        let end_line = sym.end_line.max(start_line);
        let line_range = LineRange {
            start_line,
            end_line,
        };
        let start_byte = u32::try_from(sym.start_byte).unwrap_or(u32::MAX);
        let end_byte = u32::try_from(sym.end_byte).unwrap_or(u32::MAX);

        out.push(FlattenedSymbol {
            rel_path: rel_path.clone(),
            file_blake3_8: file_blake3_8.to_owned(),
            name: sym.name.clone(),
            qualified_name: sym.qualified_name.clone(),
            parent_qualified_name: parent_qualified_name.map(str::to_owned),
            kind: sym.kind,
            start_byte,
            end_byte,
            line_range,
            signature: sym.signature.clone(),
            docstring: sym.docstring.clone(),
            references: sym.references.clone(),
        });

        if !sym.children.is_empty() {
            flatten_ast_symbols(
                rel_path,
                file_blake3_8,
                &sym.children,
                Some(sym.qualified_name.as_str()),
                out,
            );
        }
    }
}

/// Parsed file-level import clauses extracted from `EdgeKind::Imports` references.
#[derive(Debug, Default)]
struct FileImportIndex {
    /// Explicitly imported `(module_segments, symbol_name)` bindings.
    imported_symbols: Vec<(Vec<String>, String)>,
    /// Imported module path segment lists (e.g., `["crate", "alpha"]` or `["utils", "math"]`).
    imported_modules: Vec<Vec<String>>,
}

impl FileImportIndex {
    fn from_references(refs: &[RawReference]) -> Self {
        let mut index = Self::default();
        for r in refs {
            if r.kind == EdgeKind::Imports {
                index.ingest_import_clause(&r.target_name);
            }
        }
        index
    }

    fn ingest_import_clause(&mut self, raw: &str) {
        let trimmed = raw
            .trim()
            .trim_start_matches("use ")
            .trim_start_matches("pub use ")
            .trim_end_matches(';')
            .trim();
        if trimmed.is_empty() {
            return;
        }

        // Python `from a.b import c, d as e` (only `*` opens the entire module).
        if let Some(rest) = trimmed.strip_prefix("from ")
            && let Some((mod_part, sym_part)) = rest.split_once(" import ")
        {
            let mod_segs = split_module_segments(mod_part);
            for item in sym_part.trim_matches(['(', ')']).split(',') {
                let sym = strip_import_alias(item);
                if sym == "*" {
                    if !mod_segs.is_empty() {
                        self.imported_modules.push(mod_segs.clone());
                    }
                } else if !sym.is_empty() {
                    self.imported_symbols
                        .push((mod_segs.clone(), sym.to_owned()));
                }
            }
            return;
        }

        // Python `import a.b, c`
        if let Some(rest) = trimmed.strip_prefix("import ") {
            for item in rest.split(',') {
                let target = strip_import_alias(item);
                let segs = split_module_segments(target);
                if !segs.is_empty() {
                    if let Some((leaf, prefix)) = segs.split_last() {
                        self.imported_symbols.push((prefix.to_vec(), leaf.clone()));
                    }
                    self.imported_modules.push(segs);
                }
            }
            return;
        }

        // Rust brace groups: `crate::foo::{Bar, Baz as Qux}` (only `*` or `self` opens `foo`).
        if let Some((prefix, brace_rest)) = trimmed.split_once('{') {
            let mod_segs = split_module_segments(prefix);
            let inside = brace_rest.split('}').next().unwrap_or(brace_rest);
            for item in inside.split(',') {
                let cleaned = strip_import_alias(item);
                if cleaned.is_empty() {
                    continue;
                }
                if cleaned == "*" || cleaned == "self" {
                    if !mod_segs.is_empty() {
                        self.imported_modules.push(mod_segs.clone());
                    }
                    continue;
                }
                let item_segs = split_module_segments(cleaned);
                if let Some((leaf, extra_prefix)) = item_segs.split_last() {
                    let mut full_mod = mod_segs.clone();
                    full_mod.extend_from_slice(extra_prefix);
                    self.imported_symbols.push((full_mod, leaf.clone()));
                }
            }
            return;
        }

        // Wildcard `crate::foo::*` opens the entire `foo` module.
        let cleaned = strip_import_alias(trimmed);
        if let Some(prefix) = cleaned.strip_suffix("::*") {
            let mod_segs = split_module_segments(prefix);
            if !mod_segs.is_empty() {
                self.imported_modules.push(mod_segs);
            }
            return;
        }

        // Simple single import path:
        // - `crate::foo::Bar` binds explicit symbol `Bar` in module `foo`, and treats the full
        //   path `["foo", "Bar"]` as a potential submodule (NEVER opening sibling symbols in `foo`).
        // - Module paths like `./foo/bar`, `pkg/mod`, `foo/bar.h`, or `crate::foo` match their
        //   full module path `segs` directly.
        let segs = split_module_segments(cleaned);
        if segs.is_empty() {
            return;
        }
        self.imported_modules.push(segs.clone());
        if let Some((leaf, prefix)) = segs.split_last()
            && leaf != "*"
        {
            self.imported_symbols.push((prefix.to_vec(), leaf.clone()));
        }
    }

    /// Returns `true` if `candidate_path` + `candidate_name` matches an explicit import in this
    /// file, together with whether the match is an exact imported-symbol match (higher priority)
    /// versus a module-level import match.
    fn match_priority(
        &self,
        candidate_path_segments: &[String],
        candidate_name: &str,
        candidate_qualified: &str,
    ) -> Option<u8> {
        // Priority 2: Explicit symbol import matching both symbol name and (if present) module path.
        for (mod_segs, sym_name) in &self.imported_symbols {
            if (sym_name == candidate_name || sym_name == candidate_qualified)
                && (mod_segs.is_empty()
                    || module_segments_match_path(mod_segs, candidate_path_segments))
            {
                return Some(2);
            }
        }

        // Priority 1: Candidate lives in a module explicitly imported by this file.
        for mod_segs in &self.imported_modules {
            if module_segments_match_path(mod_segs, candidate_path_segments) {
                return Some(1);
            }
        }

        None
    }
}

struct SymbolLinkerIndex {
    node_paths: Vec<RelPath>,
    node_path_segments: Vec<Vec<String>>,
    node_names: Vec<String>,
    node_qualified: Vec<String>,
    by_qualified: BTreeMap<String, Vec<NodeId>>,
    by_file_and_qualified: BTreeMap<(RelPath, String), Vec<NodeId>>,
    by_file_and_name: BTreeMap<(RelPath, String), Vec<NodeId>>,
    by_short_name: BTreeMap<String, Vec<NodeId>>,
}

impl SymbolLinkerIndex {
    fn build(symbols: &[FlattenedSymbol]) -> Self {
        let mut node_paths = Vec::with_capacity(symbols.len());
        let mut node_path_segments = Vec::with_capacity(symbols.len());
        let mut node_names = Vec::with_capacity(symbols.len());
        let mut node_qualified = Vec::with_capacity(symbols.len());
        let mut by_qualified: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();
        let mut by_file_and_qualified: BTreeMap<(RelPath, String), Vec<NodeId>> = BTreeMap::new();
        let mut by_file_and_name: BTreeMap<(RelPath, String), Vec<NodeId>> = BTreeMap::new();
        let mut by_short_name: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();

        for (idx, sym) in symbols.iter().enumerate() {
            let Ok(id_u32) = u32::try_from(idx) else {
                continue;
            };
            let id = NodeId(id_u32);
            node_paths.push(sym.rel_path.clone());
            node_path_segments.push(rel_path_module_segments(&sym.rel_path));
            node_names.push(sym.name.clone());
            node_qualified.push(sym.qualified_name.clone());

            by_qualified
                .entry(sym.qualified_name.clone())
                .or_default()
                .push(id);
            by_file_and_qualified
                .entry((sym.rel_path.clone(), sym.qualified_name.clone()))
                .or_default()
                .push(id);
            by_file_and_name
                .entry((sym.rel_path.clone(), sym.name.clone()))
                .or_default()
                .push(id);
            by_short_name.entry(sym.name.clone()).or_default().push(id);
        }

        Self {
            node_paths,
            node_path_segments,
            node_names,
            node_qualified,
            by_qualified,
            by_file_and_qualified,
            by_file_and_name,
            by_short_name,
        }
    }

    fn resolve_intra_file(&self, rel_path: &RelPath, target: &str) -> Option<NodeId> {
        let key = (rel_path.clone(), target.to_owned());
        if let Some(matches) = self.by_file_and_qualified.get(&key)
            && matches.len() == 1
        {
            return matches.first().copied();
        }
        if let Some(matches) = self.by_file_and_name.get(&key)
            && matches.len() == 1
        {
            return matches.first().copied();
        }
        None
    }

    /// Deterministic 4-stage cross-file symbol linker:
    /// 1. Exact `qualified_name` match (or unique module-path-qualified match).
    /// 2. Intra-file match (`same RelPath`).
    /// 3. Match inside a module/symbol explicitly imported by the source file.
    /// 4. Unique workspace-wide short-name match (`global_matches.len() == 1`).
    ///
    /// Drops ambiguous unimported short names (`len() > 1`) instead of creating spurious edges.
    fn resolve_reference(
        &self,
        src_file: &RelPath,
        reference: &RawReference,
        imports: Option<&FileImportIndex>,
    ) -> Option<NodeId> {
        let cleaned = normalize_reference_target(&reference.target_name);
        if cleaned.is_empty() {
            return None;
        }

        let (qualifier_segments, leaf_name) = split_target_qualifier(&cleaned);
        let is_self_qualified = qualifier_segments.len() == 1
            && matches!(
                qualifier_segments.first().map(String::as_str),
                Some("self" | "Self" | "this")
            );
        let has_external_qualifier = !qualifier_segments.is_empty() && !is_self_qualified;

        // Stage 1: Exact `qualified_name` match (unique globally) OR module-path-qualified match.
        if let Some(matches) = self.by_qualified.get(&cleaned) {
            if matches.len() == 1 {
                return matches.first().copied();
            }
            // If exact qualified match exists in the same file uniquely, prefer it (Stage 1+2).
            let same_file: Vec<NodeId> = matches
                .iter()
                .copied()
                .filter(|id| self.path_of(*id) == Some(src_file))
                .collect();
            if same_file.len() == 1 {
                return same_file.first().copied();
            }
        }

        if has_external_qualifier && let Some(matches) = self.by_short_name.get(leaf_name) {
            let mod_matched: Vec<NodeId> = matches
                .iter()
                .copied()
                .filter(|id| {
                    self.path_segments_of(*id)
                        .is_some_and(|segs| module_segments_match_path(&qualifier_segments, segs))
                })
                .collect();
            if mod_matched.len() == 1 {
                return mod_matched.first().copied();
            }
        }

        // Stage 2: Intra-file match (`same RelPath`).
        if !has_external_qualifier {
            if let Some(id) = self.resolve_intra_file(src_file, &cleaned) {
                return Some(id);
            }
            if leaf_name != cleaned
                && let Some(id) = self.resolve_intra_file(src_file, leaf_name)
            {
                return Some(id);
            }
        }

        // Stage 3: Match inside a module/symbol explicitly imported by `src_file`.
        if let Some(import_idx) = imports {
            let candidates = self
                .by_qualified
                .get(&cleaned)
                .or_else(|| self.by_short_name.get(leaf_name));

            if let Some(candidates) = candidates {
                let mut best_priority = 0_u8;
                let mut best_matches: Vec<NodeId> = Vec::new();
                for &cand in candidates {
                    let Some(path_segs) = self.path_segments_of(cand) else {
                        continue;
                    };
                    let Some(name) = self.name_of(cand) else {
                        continue;
                    };
                    let Some(qual) = self.qualified_of(cand) else {
                        continue;
                    };
                    if has_external_qualifier
                        && !module_segments_match_path(&qualifier_segments, path_segs)
                    {
                        continue;
                    }
                    if let Some(prio) = import_idx.match_priority(path_segs, name, qual) {
                        if prio > best_priority {
                            best_priority = prio;
                            best_matches.clear();
                            best_matches.push(cand);
                        } else if prio == best_priority {
                            best_matches.push(cand);
                        }
                    }
                }
                if best_matches.len() == 1 {
                    return best_matches.first().copied();
                }
            }
        }

        // Stage 4: Unique workspace-wide short-name match (`global_matches.len() == 1`).
        // Ambiguous unimported short names (`len() > 1`) are explicitly dropped!
        if !has_external_qualifier
            && let Some(global_matches) = self.by_short_name.get(leaf_name)
            && global_matches.len() == 1
        {
            return global_matches.first().copied();
        }

        None
    }

    fn path_of(&self, id: NodeId) -> Option<&RelPath> {
        usize::try_from(id.0)
            .ok()
            .and_then(|idx| self.node_paths.get(idx))
    }

    fn path_segments_of(&self, id: NodeId) -> Option<&[String]> {
        usize::try_from(id.0)
            .ok()
            .and_then(|idx| self.node_path_segments.get(idx))
            .map(Vec::as_slice)
    }

    fn name_of(&self, id: NodeId) -> Option<&str> {
        usize::try_from(id.0)
            .ok()
            .and_then(|idx| self.node_names.get(idx))
            .map(String::as_str)
    }

    fn qualified_of(&self, id: NodeId) -> Option<&str> {
        usize::try_from(id.0)
            .ok()
            .and_then(|idx| self.node_qualified.get(idx))
            .map(String::as_str)
    }
}

fn strip_import_alias(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .split_once(" as ")
        .map_or(trimmed, |(lhs, _rhs)| lhs.trim())
}

fn split_module_segments(raw: &str) -> Vec<String> {
    let mut segs = Vec::new();
    // Split on "::", ".", and "/" cleanly.
    for part in raw.split("::") {
        for sub in part.split(['/', '.']) {
            let cleaned = sub
                .trim()
                .trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | ';' | '{' | '}'));
            if cleaned.is_empty()
                || matches!(
                    cleaned,
                    "crate" | "super" | "self" | "src" | "mod" | "lib" | "index" | "__init__"
                )
            {
                continue;
            }
            // Strip common source/header file extensions when present on import paths.
            let stem = strip_known_extension(cleaned);
            if !stem.is_empty() {
                segs.push(stem.to_owned());
            }
        }
    }
    segs
}

fn rel_path_module_segments(rel_path: &RelPath) -> Vec<String> {
    let mut segs = Vec::new();
    for part in rel_path.as_str().split('/') {
        let stem = strip_known_extension(part);
        if stem.is_empty() || matches!(stem, "src" | "mod" | "lib" | "index" | "__init__") {
            continue;
        }
        segs.push(stem.to_owned());
    }
    segs
}

fn strip_known_extension(segment: &str) -> &str {
    for ext in [
        ".rs", ".py", ".pyi", ".go", ".hs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".clj",
        ".cljs", ".cljc", ".edn", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx",
    ] {
        if let Some(stripped) = segment.strip_suffix(ext) {
            return stripped;
        }
    }
    segment
}

fn module_segments_match_path(import_segs: &[String], file_segs: &[String]) -> bool {
    if import_segs.is_empty() || file_segs.is_empty() {
        return false;
    }
    if file_segs.len() >= import_segs.len()
        && file_segs
            .get(file_segs.len().saturating_sub(import_segs.len())..)
            .is_some_and(|suffix| suffix == import_segs)
    {
        return true;
    }
    // Also match when the import includes a crate/package prefix not present in relative path,
    // e.g. `my_crate::alpha::beta` matching `src/alpha/beta.rs` (segments `["alpha", "beta"]`).
    if import_segs.len() > file_segs.len()
        && import_segs
            .get(import_segs.len().saturating_sub(file_segs.len())..)
            .is_some_and(|suffix| suffix == file_segs)
    {
        return true;
    }
    // Or single leaf module match when file ends with that module stem.
    import_segs.len() == 1 && file_segs.last() == import_segs.last()
}

fn normalize_reference_target(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("mut ") {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("*const ") {
            s = rest.trim_start();
            continue;
        }
        if let Some(rest) = s.strip_prefix("*mut ") {
            s = rest.trim_start();
            continue;
        }
        break;
    }
    // Strip trailing generic parameter list `<...>` or call parens `(...)` if present.
    if let Some((before, _)) = s.split_once('<') {
        s = before.trim();
    }
    if let Some((before, _)) = s.split_once('(') {
        s = before.trim();
    }
    s.trim_end_matches(';').trim().to_owned()
}

fn split_target_qualifier(cleaned: &str) -> (Vec<String>, &str) {
    if let Some((prefix, leaf)) = cleaned.rsplit_once("::") {
        let segs = split_module_segments(prefix);
        return (segs, leaf.trim());
    }
    if let Some((prefix, leaf)) = cleaned.rsplit_once('.') {
        if matches!(prefix.trim(), "self" | "this") {
            return (vec![prefix.trim().to_owned()], leaf.trim());
        }
        let segs = split_module_segments(prefix);
        return (segs, leaf.trim());
    }
    if let Some((prefix, leaf)) = cleaned.rsplit_once('/') {
        let segs = split_module_segments(prefix);
        return (segs, leaf.trim());
    }
    (Vec::new(), cleaned)
}

const fn is_signature_type_kind(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Struct
            | SymbolKind::Enum
            | SymbolKind::Trait
            | SymbolKind::TypeAlias
            | SymbolKind::Class
            | SymbolKind::SpecSchema
    )
}

fn build_skeleton_stub(sym: &FlattenedSymbol) -> String {
    let sig = sym.signature.trim();
    let base = if sig.is_empty() {
        sym.qualified_name.as_str()
    } else {
        sig
    };
    if let Some(ref doc) = sym.docstring {
        let first_doc = doc.lines().find(|l| !l.trim().is_empty()).map(str::trim);
        if let Some(line) = first_doc {
            return format!("{line}\n{base}");
        }
    }
    base.to_owned()
}

#[allow(clippy::too_many_arguments)]
fn compute_row_edge_probs(
    node_count: usize,
    file_count: u32,
    row_ptr: &[u32],
    col_idx: &[u32],
    edge_kind: &[EdgeKind],
    edge_tier: &[ProvenanceTier],
    raw_in_deg: &[u32],
    ref_file_count: &[u32],
) -> Vec<f32> {
    let edge_count = col_idx.len();
    if node_count == 0 || edge_count == 0 {
        return Vec::new();
    }

    let numerator = f64::from(file_count.max(1)) + 1.0_f64;
    let mut target_damping = Vec::with_capacity(node_count);
    for idx in 0..node_count {
        let in_deg = raw_in_deg.get(idx).copied().unwrap_or(0);
        let file_deg = ref_file_count.get(idx).copied().unwrap_or(0);
        let deg_factor = 1.0_f64 / (1.0_f64 + f64::from(in_deg)).sqrt();
        let idf_ratio = numerator / (1.0_f64 + f64::from(file_deg));
        let idf_factor = idf_ratio.ln().max(0.0_f64) + PPR_IDF_FLOOR;
        target_damping.push(deg_factor * idf_factor);
    }

    let mut edge_prob = vec![0.0_f32; edge_count];
    let mut row_weights = Vec::new();

    for row in 0..node_count {
        let start = row_ptr
            .get(row)
            .and_then(|&v| usize::try_from(v).ok())
            .unwrap_or(0);
        let end = row_ptr
            .get(row.saturating_add(1))
            .and_then(|&v| usize::try_from(v).ok())
            .unwrap_or(start);
        if start >= end || end > edge_count {
            continue;
        }

        row_weights.clear();
        for e in start..end {
            let target = col_idx
                .get(e)
                .and_then(|&c| usize::try_from(c).ok())
                .unwrap_or(0);
            let damp = target_damping.get(target).copied().unwrap_or(PPR_IDF_FLOOR);
            let kind_w = edge_kind.get(e).map_or(1.0_f64, |k| k.chiral_weights().0);
            let tier_w = edge_tier.get(e).map_or(1.0_f64, |t| t.weight());
            row_weights.push(kind_w * tier_w * damp);
        }

        let sum = neumaier_sum(&row_weights);
        if sum > 0.0_f64 {
            for (offset, &w) in row_weights.iter().enumerate() {
                if let Some(slot) = edge_prob.get_mut(start.saturating_add(offset)) {
                    *slot = f64_to_f32_non_neg(w / sum);
                }
            }
        }
    }

    edge_prob
}

fn compute_node_file_ids(
    symbols: &[SnapshotSymbolRecord],
    declared_file_count: u32,
) -> (u32, Vec<u32>) {
    let mut path_map: BTreeMap<&str, u32> = BTreeMap::new();
    let mut node_files = Vec::with_capacity(symbols.len());
    for rec in symbols {
        let next_id = u32::try_from(path_map.len()).unwrap_or(u32::MAX);
        let fid = *path_map.entry(rec.rel_path.as_str()).or_insert(next_id);
        node_files.push(fid);
    }
    let unique_files = u32::try_from(path_map.len()).unwrap_or(u32::MAX);
    let effective = if symbols.is_empty() {
        declared_file_count
    } else {
        declared_file_count.max(unique_files).max(1)
    };
    (effective, node_files)
}

// ===========================================================================
// Endian-Safe Binary & Numeric Helpers (Zero `as` casts)
// ===========================================================================

fn checked_mul_u32(a: u32, b: u32, label: &str) -> Result<u32, AxError> {
    a.checked_mul(b)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("AXS1 integer overflow computing {label}"),
        })
}

fn slice_to_array_4(slice: &[u8]) -> Result<[u8; 4], AxError> {
    let mut arr = [0_u8; 4];
    if slice.len() != 4 {
        return Err(AxError::InternalIoOrIndexError {
            message: "AXS1 expected 4-byte slice".to_owned(),
        });
    }
    arr.copy_from_slice(slice);
    Ok(arr)
}

fn slice_to_array_8(slice: &[u8]) -> Result<[u8; 8], AxError> {
    let mut arr = [0_u8; 8];
    if slice.len() != 8 {
        return Err(AxError::InternalIoOrIndexError {
            message: "AXS1 expected 8-byte slice".to_owned(),
        });
    }
    arr.copy_from_slice(slice);
    Ok(arr)
}

fn read_u32_at(bytes: &[u8], offset: usize) -> Result<u32, AxError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXS1 header offset overflow".to_owned(),
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXS1 header truncated reading u32".to_owned(),
        })?;
    Ok(u32::from_le_bytes(slice_to_array_4(slice)?))
}

fn read_u64_at(bytes: &[u8], offset: usize) -> Result<u64, AxError> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXS1 header offset overflow".to_owned(),
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXS1 header truncated reading u64".to_owned(),
        })?;
    Ok(u64::from_le_bytes(slice_to_array_8(slice)?))
}

fn take_section<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len_u32: u32,
) -> Result<&'a [u8], AxError> {
    let len = usize::try_from(len_u32).map_err(|_| AxError::InternalIoOrIndexError {
        message: "AXS1 section length overflows usize".to_owned(),
    })?;
    take_slice(bytes, cursor, len)
}

fn take_slice<'a>(bytes: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], AxError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXS1 section cursor overflow".to_owned(),
        })?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: section extends past EOF".to_owned(),
        })?;
    *cursor = end;
    Ok(slice)
}

fn read_u32_vec(slice: &[u8], expected_count: usize) -> Result<Vec<u32>, AxError> {
    if slice.len() != expected_count.saturating_mul(4) {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: unexpected u32 section byte length".to_owned(),
        });
    }
    let mut out = Vec::with_capacity(expected_count);
    for chunk in slice.as_chunks::<4>().0 {
        out.push(u32::from_le_bytes(*chunk));
    }
    Ok(out)
}

fn read_f32_vec(slice: &[u8], expected_count: usize) -> Result<Vec<f32>, AxError> {
    if slice.len() != expected_count.saturating_mul(4) {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: unexpected f32 section byte length".to_owned(),
        });
    }
    let mut out = Vec::with_capacity(expected_count);
    for chunk in slice.as_chunks::<4>().0 {
        out.push(f32::from_le_bytes(*chunk));
    }
    Ok(out)
}

fn read_f64_vec(slice: &[u8], expected_count: usize) -> Result<Vec<f64>, AxError> {
    if slice.len() != expected_count.saturating_mul(8) {
        return Err(AxError::InternalIoOrIndexError {
            message: "corrupt AXS1 snapshot: unexpected f64 section byte length".to_owned(),
        });
    }
    let mut out = Vec::with_capacity(expected_count);
    for chunk in slice.as_chunks::<8>().0 {
        out.push(f64::from_le_bytes(*chunk));
    }
    Ok(out)
}

fn edge_kind_from_u8(raw: u8) -> Result<EdgeKind, AxError> {
    match raw {
        0 => Ok(EdgeKind::Calls),
        1 => Ok(EdgeKind::UsesType),
        2 => Ok(EdgeKind::Implements),
        3 => Ok(EdgeKind::Defines),
        4 => Ok(EdgeKind::Imports),
        5 => Ok(EdgeKind::ReferencesDoc),
        other => Err(AxError::InternalIoOrIndexError {
            message: format!("corrupt AXS1 snapshot: unknown edge_kind discriminant {other}"),
        }),
    }
}

fn provenance_tier_from_u8(raw: u8) -> Result<ProvenanceTier, AxError> {
    match raw {
        0 => Ok(ProvenanceTier::LspVerified),
        1 => Ok(ProvenanceTier::AstExtracted),
        2 => Ok(ProvenanceTier::DocReferenced),
        other => Err(AxError::InternalIoOrIndexError {
            message: format!("corrupt AXS1 snapshot: unknown edge_tier discriminant {other}"),
        }),
    }
}

fn blake3_prefix_8_hex(digest: &[u8; 32]) -> String {
    use core::fmt::Write as _;
    let mut hex = String::with_capacity(8);
    for byte in digest.iter().take(4) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Converts a finite non-negative `f64` into IEEE-754 `f32` using round-to-nearest-even without
/// `as` casts.
#[must_use]
pub(crate) fn f64_to_f32_non_neg(value: f64) -> f32 {
    if !value.is_finite() || value <= 0.0_f64 {
        return 0.0_f32;
    }
    let bits = value.to_bits();
    let exp64 = i32::try_from((bits >> 52) & 0x7FF).unwrap_or(0) - 1023;
    let frac64 = bits & 0x000F_FFFF_FFFF_FFFF_u64;

    if exp64 > 127 {
        return f32::MAX;
    }
    if exp64 < -149 {
        return 0.0_f32;
    }

    if exp64 < -126 {
        let mant = (1_u64 << 52) | frac64;
        let shift = u32::try_from((-126 - exp64) + 29).unwrap_or(63);
        if shift >= 64 {
            return 0.0_f32;
        }
        let shifted = mant >> shift;
        let half = 1_u64 << shift.saturating_sub(1);
        let rem = mant & ((1_u64 << shift) - 1);
        let rounded = if rem > half || (rem == half && (shifted & 1) == 1) {
            shifted.saturating_add(1)
        } else {
            shifted
        };
        return f32::from_bits(u32::try_from(rounded).unwrap_or(0));
    }

    let exp32 = u32::try_from(exp64 + 127).unwrap_or(0);
    let frac23 = frac64 >> 29;
    let rem = frac64 & ((1_u64 << 29) - 1);
    let half = 1_u64 << 28;
    let rounded_frac = if rem > half || (rem == half && (frac23 & 1) == 1) {
        frac23.saturating_add(1)
    } else {
        frac23
    };

    let (final_exp, final_frac) = if rounded_frac >= (1_u64 << 23) {
        let next_exp = exp32.saturating_add(1);
        if next_exp >= 255 {
            return f32::MAX;
        }
        (next_exp, 0_u32)
    } else {
        (exp32, u32::try_from(rounded_frac).unwrap_or(0))
    };

    f32::from_bits((final_exp << 23) | final_frac)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::{
        AXS_FORMAT_EPOCH, AXS_HEADER_BYTES, AXS_MAGIC, AXS_SNAPSHOT_RETENTION_GENERATIONS,
        AXS_TRAILER_BYTES, AxsStore, decode_axs_snapshot, encode_axs_snapshot, f64_to_f32_non_neg,
        parse_axs_header,
    };
    use crate::context::WorkspaceContext;
    use crate::error::AxErrorCode;
    use crate::graph::CPM_DEFAULT_GAMMA;
    use crate::store::{HEAD_FILENAME, INDEX_DIR_NAME, SNAPSHOTS_SUBDIR};

    fn create_sample_workspace() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src)?;

        std::fs::write(
            src.join("types.rs"),
            r"pub struct Config {
    pub limit: u32,
}

pub fn new() -> Config {
    Config { limit: 10 }
}
",
        )?;
        std::fs::write(
            src.join("other.rs"),
            r"pub struct Other;

pub fn new() -> Other {
    Other
}

pub fn unique_helper() -> u32 {
    42
}
",
        )?;
        std::fs::write(
            src.join("engine.rs"),
            r"use crate::types::Config;

pub fn run(cfg: &Config) -> u32 {
    let _ = new();
    let _ = unique_helper();
    local_step(cfg.limit)
}

fn local_step(x: u32) -> u32 {
    x + 1
}
",
        )?;
        Ok(tmp)
    }

    #[test]
    fn four_stage_linker_resolves_imports_intrafile_unique_and_drops_ambiguous_short_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_sample_workspace()?;
        let ctx = WorkspaceContext::open(tmp.path())?;
        let store = AxsStore::new(ctx.index_store());

        let snap = store.load_or_build(&ctx, CPM_DEFAULT_GAMMA, false)?;
        assert_eq!(snap.format_epoch, AXS_FORMAT_EPOCH);
        assert_eq!(snap.file_count, 3);
        assert!(snap.node_count >= 6);

        let run_node = snap
            .symbol_table
            .iter()
            .find(|s| s.rel_path.as_str() == "src/engine.rs" && s.name == "run")
            .ok_or("missing engine::run")?;
        let local_node = snap
            .symbol_table
            .iter()
            .find(|s| s.rel_path.as_str() == "src/engine.rs" && s.name == "local_step")
            .ok_or("missing engine::local_step")?;
        let config_node = snap
            .symbol_table
            .iter()
            .find(|s| s.rel_path.as_str() == "src/types.rs" && s.name == "Config")
            .ok_or("missing types::Config")?;
        let unique_node = snap
            .symbol_table
            .iter()
            .find(|s| s.rel_path.as_str() == "src/other.rs" && s.name == "unique_helper")
            .ok_or("missing other::unique_helper")?;
        let new_nodes: Vec<_> = snap
            .symbol_table
            .iter()
            .filter(|s| s.name == "new")
            .map(|s| s.node_id)
            .collect();
        assert_eq!(new_nodes.len(), 2);

        let out_range = snap
            .outgoing_range(run_node.node_id)
            .ok_or("missing outgoing range for run")?;
        let targets: Vec<_> = snap.col_idx[out_range].to_vec();

        // Stage 2 (intra-file): run -> local_step
        assert!(targets.contains(&local_node.node_id.0));
        // Stage 3 (imported): run -> Config
        assert!(targets.contains(&config_node.node_id.0));
        assert!(
            run_node
                .signature_type_closure
                .contains(&config_node.node_id)
        );
        // Stage 4 (unique workspace-wide short name): run -> unique_helper
        assert!(targets.contains(&unique_node.node_id.0));
        // Ambiguous unimported short name `new` (2 definitions) MUST be dropped!
        for new_id in new_nodes {
            assert!(
                !targets.contains(&new_id.0),
                "ambiguous unimported short name `new` should be dropped"
            );
        }

        Ok(())
    }

    #[test]
    fn axs_binary_layout_roundtrip_sub_5ms_reload_and_corrupt_auto_rebuild()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_sample_workspace()?;
        let ctx = WorkspaceContext::open(tmp.path())?;
        let store = AxsStore::new(ctx.index_store());

        // Frozen snapshot must fail with TargetNotFound (exit 6) before any snapshot exists.
        let Err(missing_err) = store.load_or_build(&ctx, CPM_DEFAULT_GAMMA, true) else {
            return Err("expected frozen_snapshot=true to fail before first build".into());
        };
        assert_eq!(missing_err.code(), AxErrorCode::AxErrNotFound);
        assert_eq!(missing_err.exit_code(), 6);

        // First build creates HEAD + gen_*.axs.
        let built = store.load_or_build(&ctx, CPM_DEFAULT_GAMMA, false)?;
        let raw = encode_axs_snapshot(&built)?;
        assert_eq!(&raw[0..4], &AXS_MAGIC);
        let header = parse_axs_header(&raw)?;
        assert_eq!(header.node_count, built.node_count);
        assert_eq!(header.edge_count, built.edge_count);
        let decoded = decode_axs_snapshot(&raw, built.snapshot_id.clone())?;
        assert_eq!(decoded, built);

        // Warm < 5.0 ms heap reload via HEAD.
        let t0 = Instant::now();
        let reloaded = store.load_head()?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0_f64;
        assert_eq!(reloaded.blake3_digest, built.blake3_digest);
        assert!(
            elapsed_ms < 5.0_f64,
            "expected < 5.0 ms .axs reload, took {elapsed_ms:.3} ms"
        );

        // Frozen snapshot now succeeds directly from HEAD.
        let frozen = store.load_or_build(&ctx, CPM_DEFAULT_GAMMA, true)?;
        assert_eq!(frozen.snapshot_id, built.snapshot_id);

        // Corrupt a payload byte inside the published .axs file -> decode must reject checksum,
        // and load_or_build(frozen=false) must auto-rebuild into a NEW generation file!
        let head_name = store
            .read_head_filename()?
            .ok_or("expected HEAD to exist")?;
        let head_path = tmp
            .path()
            .join(INDEX_DIR_NAME)
            .join(SNAPSHOTS_SUBDIR)
            .join(&head_name);
        let mut corrupted = std::fs::read(&head_path)?;
        let flip_idx = AXS_HEADER_BYTES.min(corrupted.len().saturating_sub(AXS_TRAILER_BYTES + 1));
        corrupted[flip_idx] ^= 0xFF;
        std::fs::write(&head_path, &corrupted)?;

        assert!(store.load_head().is_err());

        let healed = store.load_or_build(&ctx, CPM_DEFAULT_GAMMA, false)?;
        assert_ne!(healed.snapshot_id, built.snapshot_id);
        assert_eq!(healed.blake3_digest, built.blake3_digest);

        // Verify HEAD points to the new generation, and old file was not overwritten.
        let new_head =
            std::fs::read_to_string(tmp.path().join(INDEX_DIR_NAME).join(HEAD_FILENAME))?;
        assert_eq!(new_head.trim(), format!("{}.axs", healed.snapshot_id));
        assert_ne!(new_head.trim(), head_name);

        Ok(())
    }

    #[test]
    fn two_generation_gc_retains_only_two_newest_generations()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_sample_workspace()?;
        let ctx = WorkspaceContext::open(tmp.path())?;
        let store = AxsStore::new(ctx.index_store());

        let mut seen_ids = Vec::new();
        for _ in 0..5_u32 {
            let snap = store.rebuild_and_publish(&ctx, CPM_DEFAULT_GAMMA)?;
            seen_ids.push(snap.snapshot_id);
        }

        // All 5 generation IDs must be distinct (never overwritten in place).
        let unique: std::collections::BTreeSet<_> = seen_ids.iter().collect();
        assert_eq!(unique.len(), 5);

        let snaps_dir = tmp.path().join(INDEX_DIR_NAME).join(SNAPSHOTS_SUBDIR);
        let remaining: Vec<String> = std::fs::read_dir(&snaps_dir)?
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| super::parse_generation_timestamp(n).is_some())
            .collect();
        assert_eq!(
            remaining.len(),
            AXS_SNAPSHOT_RETENTION_GENERATIONS,
            "expected exactly 2 retained generations, found {remaining:?}"
        );

        let active_head = store
            .read_head_filename()?
            .ok_or("expected HEAD after rebuilds")?;
        assert!(remaining.contains(&active_head));

        Ok(())
    }

    #[test]
    fn f64_to_f32_non_neg_matches_ieee754() {
        assert_eq!(f64_to_f32_non_neg(0.0).to_bits(), 0.0_f32.to_bits());
        assert_eq!(f64_to_f32_non_neg(-1.0).to_bits(), 0.0_f32.to_bits());
        assert_eq!(f64_to_f32_non_neg(1.0).to_bits(), 1.0_f32.to_bits());
        assert_eq!(f64_to_f32_non_neg(0.5).to_bits(), 0.5_f32.to_bits());
        assert_eq!(
            f64_to_f32_non_neg(1.0_f64 / 3.0_f64).to_bits(),
            (1.0_f32 / 3.0_f32).to_bits()
        );
        assert_eq!(f64_to_f32_non_neg(f64::NAN).to_bits(), 0.0_f32.to_bits());
    }
}
