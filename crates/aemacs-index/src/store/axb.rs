//! Content-addressed `AXB1` binary cache (`BLAKE3-256` + safe `LZ4` + `postcard`)
//! and bounded `Rayon` multi-thread batch hydration for Layer-1 AST/skeleton projections.

use core::fmt;
use std::collections::BTreeMap;
use std::io::{self, Read as _};

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::OpenOptions;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::error::AxError;
use crate::fs::{
    BINARY_SNIFF_WINDOW_BYTES, FileDigests, IO_CHUNK_BYTES, ReadOutcome, compute_digests,
    count_lines,
};
use crate::store::{
    IndexStore, atomic_write_in_dir, ensure_subdir_nofollow, is_symlink_now, symlink_violation,
    try_open_subdir_nofollow,
};
use crate::syntax::{
    AstSymbolNode, ProjectedFile, RawReference, SyntaxDiagnostic, grammar_abi_epoch,
    project_skeleton,
};
use crate::tools::contracts::FileSkeletonRecord;
use crate::types::{LanguageId, RelPath};

/// Domain separation prefix hashed into every 256-bit `.axb` CAS key.
pub const AXB_KEY_DOMAIN_SEPARATOR: &[u8] = b"AXB_KEY_V1";

/// 4-byte binary wire magic header for `.axb` blobs.
pub const AXB_MAGIC: [u8; 4] = *b"AXB1";

/// Current `AXB1` binary wire format epoch.
pub const AXB_FORMAT_EPOCH: u32 = 1;

/// Fixed byte length of the `AXB1` frame header (`4 + 4 + 4 + 32 = 44` bytes).
pub const AXB_HEADER_BYTES: usize = 44;

/// Hard upper bound (`64 MiB`) enforced on `uncompressed_len` prior to allocation.
pub const AXB_MAX_UNCOMPRESSED_BYTES: u32 = 67_108_864;

/// Hard upper bound on total on-disk `.axb` frame size read into memory (header + worst-case LZ4).
const AXB_MAX_FRAME_BYTES: usize = AXB_HEADER_BYTES + 67_108_864 + (67_108_864 / 255) + 1_024;

/// 256-bit content-addressed `.axb` cache key (`BLAKE3`).
///
/// Computed as `BLAKE3("AXB_KEY_V1" || grammar_abi_epoch.to_le_bytes() || [lang_id] || raw_bytes)`
/// and sharded on disk at `blobs/<key[0..2]>/<key>.axb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AxbKey([u8; 32]);

impl AxbKey {
    /// Constructs an [`AxbKey`] directly from raw 32-byte `BLAKE3` digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte `BLAKE3` key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats this key as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        blake3::Hash::from_bytes(self.0).to_hex().to_string()
    }

    /// Returns the 2-character lowercase hexadecimal shard prefix (`key[0..2]`).
    #[must_use]
    pub fn shard_prefix(&self) -> String {
        format!("{:02x}", self.0[0])
    }

    /// Returns the leaf `.axb` filename (`<64-hex>.axb`).
    #[must_use]
    pub fn blob_filename(&self) -> String {
        format!("{}.axb", self.to_hex())
    }

    /// Returns the store-relative path (`blobs/<key[0..2]>/<key>.axb`).
    #[must_use]
    pub fn relative_blob_path(&self) -> String {
        format!("blobs/{}/{}", self.shard_prefix(), self.blob_filename())
    }
}

impl fmt::Display for AxbKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(blake3::Hash::from_bytes(self.0).to_hex().as_str())
    }
}

/// Initializes a streaming `BLAKE3` hasher for an [`AxbKey`].
fn new_key_hasher(grammar_epoch: u32, language: LanguageId) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AXB_KEY_DOMAIN_SEPARATOR);
    hasher.update(&grammar_epoch.to_le_bytes());
    hasher.update(&[language.discriminant_u8()]);
    hasher
}

/// Computes the 256-bit `.axb` CAS key using the active runtime [`grammar_abi_epoch`].
#[must_use]
pub fn compute_axb_key(language: LanguageId, raw_file_bytes: &[u8]) -> AxbKey {
    compute_axb_key_with_epoch(grammar_abi_epoch(), language, raw_file_bytes)
}

/// Computes the 256-bit `.axb` CAS key for an explicit `grammar_epoch`, `language`, and raw bytes.
#[must_use]
pub fn compute_axb_key_with_epoch(
    grammar_epoch: u32,
    language: LanguageId,
    raw_file_bytes: &[u8],
) -> AxbKey {
    let mut hasher = new_key_hasher(grammar_epoch, language);
    hasher.update(raw_file_bytes);
    AxbKey::from_bytes(*hasher.finalize().as_bytes())
}

/// Persisted Layer-1 AST, reference, diagnostic, and skeleton payload stored in `.axb` blobs.
///
/// Explicitly retains `has_syntax_errors` and `syntax_errors` so broken source files are
/// never misreported as clean skeletons on warm cache hits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AxbPayload {
    /// Grammar ABI epoch active when this record was generated.
    pub grammar_abi_epoch: u32,
    /// Language grammar used to parse and project the source file.
    pub language: LanguageId,
    /// Full 64-character lowercase hexadecimal `BLAKE3-256` digest of the source file.
    pub blake3_full: String,
    /// Lowercase 8-character `BLAKE3` prefix of the source file.
    pub blake3_8: String,
    /// Lowercase 8-character `SHA-256` prefix of the source file.
    pub sha256_8: String,
    /// Raw byte length of the source file.
    pub byte_len: u64,
    /// Logical line count of the source file.
    pub line_count: u32,
    /// `true` when the original CST contained any `ERROR` or `MISSING` node.
    pub has_syntax_errors: bool,
    /// All collected 1-based CST syntax diagnostics.
    pub syntax_errors: Vec<SyntaxDiagnostic>,
    /// Extracted top-level symbol hierarchy.
    pub symbols: Vec<AstSymbolNode>,
    /// Deduplicated file-wide outgoing structural references.
    pub references: Vec<RawReference>,
    /// Estimated token count of the original source buffer.
    pub raw_tokens: u32,
    /// Estimated token count of [`Self::skeleton_text`].
    pub skeleton_tokens: u32,
    /// Compression savings ratio clamped to `0.0..=1.0`.
    pub savings_ratio: f64,
    /// Re-parseable skeleton text with callable bodies replaced by `L<start>-L<end>` stubs.
    pub skeleton_text: String,
}

impl AxbPayload {
    /// Constructs an [`AxbPayload`] from a freshly projected [`ProjectedFile`] and file digests.
    #[must_use]
    pub fn from_projected(
        projected: ProjectedFile,
        digests: &FileDigests,
        byte_len: u64,
        line_count: u32,
        grammar_epoch: u32,
    ) -> Self {
        Self {
            grammar_abi_epoch: grammar_epoch,
            language: projected.language,
            blake3_full: digests.blake3_full.clone(),
            blake3_8: digests.blake3_8.clone(),
            sha256_8: digests.sha256_8.clone(),
            byte_len,
            line_count,
            has_syntax_errors: projected.has_syntax_errors,
            syntax_errors: projected.syntax_errors,
            symbols: projected.symbols,
            references: projected.references,
            raw_tokens: projected.raw_tokens,
            skeleton_tokens: projected.skeleton_tokens,
            savings_ratio: projected.savings_ratio,
            skeleton_text: projected.skeleton_text,
        }
    }

    /// Converts this cached payload back into a Layer-1 [`ProjectedFile`].
    #[must_use]
    pub fn to_projected_file(&self) -> ProjectedFile {
        ProjectedFile {
            language: self.language,
            blake3_8: self.blake3_8.clone(),
            has_syntax_errors: self.has_syntax_errors,
            syntax_errors: self.syntax_errors.clone(),
            symbols: self.symbols.clone(),
            references: self.references.clone(),
            raw_tokens: self.raw_tokens,
            skeleton_tokens: self.skeleton_tokens,
            savings_ratio: self.savings_ratio,
            skeleton_text: self.skeleton_text.clone(),
        }
    }

    /// Converts this cached payload into the MCP/CLI [`FileSkeletonRecord`] contract.
    #[must_use]
    pub fn to_file_skeleton_record(&self, path: String) -> FileSkeletonRecord {
        FileSkeletonRecord {
            path,
            language: self.language,
            blake3_8: self.blake3_8.clone(),
            raw_tokens: self.raw_tokens,
            skeleton_tokens: self.skeleton_tokens,
            savings_ratio: self.savings_ratio,
            has_syntax_errors: self.has_syntax_errors,
            skeleton_text: self.skeleton_text.clone(),
        }
    }
}

/// Encodes an [`AxbPayload`] into an integrity-protected `AXB1` binary frame:
/// `[magic 4B][epoch u32 LE][uncompressed_len u32 LE][payload_blake3 32B][lz4_block]`.
///
/// # Errors
///
/// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the serialized
///   `postcard` payload exceeds [`AXB_MAX_UNCOMPRESSED_BYTES`] (`64 MiB`).
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on `postcard` serialization failure
///   or frame size arithmetic overflow.
pub fn encode_axb_frame(payload: &AxbPayload) -> Result<Vec<u8>, AxError> {
    let postcard_bytes =
        postcard::to_stdvec(payload).map_err(|err| AxError::InternalIoOrIndexError {
            message: format!("failed to serialize AxbPayload via postcard: {err}"),
        })?;

    let uncompressed_len = u32::try_from(postcard_bytes.len()).map_err(|_| {
        AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "AXB1 uncompressed payload size {} exceeds u32 maximum",
                postcard_bytes.len()
            ),
        }
    })?;

    if uncompressed_len > AXB_MAX_UNCOMPRESSED_BYTES {
        return Err(AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "AXB1 uncompressed payload size {uncompressed_len} exceeds 64 MiB cap ({AXB_MAX_UNCOMPRESSED_BYTES})"
            ),
        });
    }

    let payload_blake3 = blake3::hash(&postcard_bytes);
    let compressed = lz4_flex::compress(&postcard_bytes);

    let total_len = AXB_HEADER_BYTES
        .checked_add(compressed.len())
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "AXB1 frame size arithmetic overflow".to_owned(),
        })?;

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(&AXB_MAGIC);
    frame.extend_from_slice(&AXB_FORMAT_EPOCH.to_le_bytes());
    frame.extend_from_slice(&uncompressed_len.to_le_bytes());
    frame.extend_from_slice(payload_blake3.as_bytes());
    frame.extend_from_slice(&compressed);
    Ok(frame)
}

/// Decodes and integrity-verifies an `AXB1` binary frame without trusting on-disk lengths.
///
/// Enforces the `64 MiB` (`67_108_864`-byte) cap on `uncompressed_len` strictly BEFORE
/// allocating any decompression buffer, decompresses via safe `LZ4` (`safe-decode` +
/// `checked-decode`), verifies the full 256-bit `BLAKE3` digest, and deserializes via `postcard`.
///
/// # Errors
///
/// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the header declares an
///   `uncompressed_len` greater than [`AXB_MAX_UNCOMPRESSED_BYTES`].
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if the frame is truncated, has an
///   invalid magic/epoch, fails `LZ4` decompression, fails `BLAKE3-256` verification, or fails
///   `postcard` decoding.
pub fn decode_axb_frame(raw: &[u8]) -> Result<AxbPayload, AxError> {
    if raw.len() < AXB_HEADER_BYTES {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "truncated AXB1 frame: got {} bytes, minimum header is {AXB_HEADER_BYTES}",
                raw.len()
            ),
        });
    }

    let Some(magic) = raw.get(0..4) else {
        return Err(AxError::InternalIoOrIndexError {
            message: "missing AXB1 magic bytes".to_owned(),
        });
    };
    if magic != AXB_MAGIC {
        return Err(AxError::InternalIoOrIndexError {
            message: "invalid AXB1 magic header".to_owned(),
        });
    }

    let epoch_bytes: [u8; 4] = raw
        .get(4..8)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "missing AXB1 format epoch field".to_owned(),
        })?;
    let epoch = u32::from_le_bytes(epoch_bytes);
    if epoch != AXB_FORMAT_EPOCH {
        return Err(AxError::InternalIoOrIndexError {
            message: format!("unsupported AXB1 format epoch {epoch} (expected {AXB_FORMAT_EPOCH})"),
        });
    }

    let uncompressed_len_bytes: [u8; 4] = raw
        .get(8..12)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "missing AXB1 uncompressed_len field".to_owned(),
        })?;
    let uncompressed_len_u32 = u32::from_le_bytes(uncompressed_len_bytes);
    if uncompressed_len_u32 > AXB_MAX_UNCOMPRESSED_BYTES {
        return Err(AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "AXB1 header uncompressed_len {uncompressed_len_u32} exceeds 64 MiB cap ({AXB_MAX_UNCOMPRESSED_BYTES})"
            ),
        });
    }

    let uncompressed_len =
        usize::try_from(uncompressed_len_u32).map_err(|_| AxError::InternalIoOrIndexError {
            message: format!("AXB1 uncompressed_len {uncompressed_len_u32} exceeds platform usize"),
        })?;

    let stored_blake3_arr: [u8; 32] = raw
        .get(12..44)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: "missing AXB1 payload BLAKE3-256 checksum".to_owned(),
        })?;

    let Some(compressed_slice) = raw.get(AXB_HEADER_BYTES..) else {
        return Err(AxError::InternalIoOrIndexError {
            message: "missing AXB1 compressed payload slice".to_owned(),
        });
    };

    let decompressed = lz4_flex::decompress(compressed_slice, uncompressed_len).map_err(|err| {
        AxError::InternalIoOrIndexError {
            message: format!("AXB1 LZ4 decompression failed: {err}"),
        }
    })?;

    if decompressed.len() != uncompressed_len {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "AXB1 decompressed length mismatch: expected {uncompressed_len}, got {}",
                decompressed.len()
            ),
        });
    }

    let computed_hash = blake3::hash(&decompressed);
    let stored_hash = blake3::Hash::from_bytes(stored_blake3_arr);
    if computed_hash != stored_hash {
        return Err(AxError::InternalIoOrIndexError {
            message: "AXB1 payload BLAKE3-256 integrity verification failed".to_owned(),
        });
    }

    postcard::from_bytes(&decompressed).map_err(|err| AxError::InternalIoOrIndexError {
        message: format!("AXB1 postcard deserialization failed: {err}"),
    })
}

/// Outcome of probing a single `.axb` cache key on disk.
#[derive(Debug, Clone, PartialEq)]
pub enum AxbProbe {
    /// Integrity-verified cache hit.
    Hit(Box<AxbPayload>),
    /// No cached `.axb` blob existed for the key.
    Miss,
    /// A `.axb` blob existed on disk but failed frame/LZ4/BLAKE3/postcard validation.
    Corrupt {
        /// Diagnostic reason the cached blob was rejected for self-healing.
        reason: String,
    },
}

/// Deterministic counters produced by a batch hydration pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HydrationStats {
    /// Files served directly from `.axb` cache with `0` `Tree-sitter` parses.
    pub cache_hits: usize,
    /// Files parsed on cold cache miss and persisted atomically.
    pub cache_misses: usize,
    /// Files whose corrupt `.axb` blob was transparently re-projected and atomically replaced.
    pub corrupt_healed: usize,
    /// Files skipped because they contained binary `NUL` bytes or invalid `UTF-8`.
    pub skipped_binary: usize,
}

/// Deterministic output of [`AxbCache::hydrate_batch_with_projector`].
#[derive(Debug, Clone, PartialEq)]
pub struct HydrationBatchOutput {
    /// Deterministically sorted map of hydrated relative paths to Layer-1 payloads.
    pub payloads: BTreeMap<RelPath, AxbPayload>,
    /// Aggregate hit/miss/heal/skip counters for the batch.
    pub stats: HydrationStats,
}

/// Content-addressed `.axb` AST/skeleton cache backed by an [`IndexStore`].
///
/// Reads `.axb` blobs strictly via `64 KiB` heap-allocated chunk buffers (`0` `mmap`),
/// persists blobs atomically via sibling [`cap_tempfile::TempFile`] + `rename(2)`, and
/// transparently self-heals corrupt blobs without panicking.
#[derive(Debug, Clone, Copy)]
pub struct AxbCache<'a> {
    store: &'a IndexStore,
    epoch_override: Option<u32>,
}

impl<'a> AxbCache<'a> {
    /// Creates an [`AxbCache`] view backed by `store` using the active [`grammar_abi_epoch`].
    #[must_use]
    pub const fn new(store: &'a IndexStore) -> Self {
        Self {
            store,
            epoch_override: None,
        }
    }

    /// Creates an [`AxbCache`] view with an explicit `grammar_epoch` override.
    #[must_use]
    pub const fn with_epoch(store: &'a IndexStore, grammar_epoch: u32) -> Self {
        Self {
            store,
            epoch_override: Some(grammar_epoch),
        }
    }

    /// Returns the effective grammar ABI epoch used for key derivation and payload checks.
    #[must_use]
    pub fn effective_epoch(&self) -> u32 {
        self.epoch_override.unwrap_or_else(grammar_abi_epoch)
    }

    /// Probes `.aemacs-index/blobs/<key[0..2]>/<key>.axb` using `64 KiB` heap-buffered reads
    /// (`0` `mmap`) without creating `.aemacs-index/` if it does not yet exist.
    ///
    /// Any framing, epoch, length-cap, `LZ4`, `BLAKE3`, or `postcard` error is returned as
    /// [`AxbProbe::Corrupt`] rather than a hard error so callers can transparently self-heal.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any directory or blob file
    ///   inside `.aemacs-index/blobs/` is a symbolic link.
    /// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) if a directory component
    ///   collides with a non-directory entry.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on unexpected OS I/O errors.
    pub fn probe(&self, key: &AxbKey) -> Result<AxbProbe, AxError> {
        let Some(blobs_dir) = self.store.try_open_blobs_dir()? else {
            return Ok(AxbProbe::Miss);
        };

        let shard = key.shard_prefix();
        let shard_ctx = format!(".aemacs-index/blobs/{shard}");
        let Some(shard_dir) = try_open_subdir_nofollow(&blobs_dir, &shard, &shard_ctx)? else {
            return Ok(AxbProbe::Miss);
        };

        let filename = key.blob_filename();
        let blob_ctx = format!("{shard_ctx}/{filename}");

        match shard_dir.symlink_metadata(&filename) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(symlink_violation(&blob_ctx, &filename));
                }
                if !meta.file_type().is_file() {
                    return Ok(AxbProbe::Corrupt {
                        reason: format!("blob entry '{blob_ctx}' is not a regular file"),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(AxbProbe::Miss),
            Err(err) => {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to inspect cached blob '{blob_ctx}': {err}"),
                });
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.follow(FollowSymlinks::No);

        let mut file = match shard_dir.open_with(&filename, &opts) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(AxbProbe::Miss),
            Err(err) => {
                if is_symlink_now(&shard_dir, &filename) {
                    return Err(symlink_violation(&blob_ctx, &filename));
                }
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to open cached blob '{blob_ctx}': {err}"),
                });
            }
        };

        let Some(raw_bytes) = read_bounded_chunks(&mut file, AXB_MAX_FRAME_BYTES, &blob_ctx)?
        else {
            return Ok(AxbProbe::Corrupt {
                reason: format!("cached blob '{blob_ctx}' exceeds maximum frame size"),
            });
        };

        match decode_axb_frame(&raw_bytes) {
            Ok(payload) => Ok(AxbProbe::Hit(Box::new(payload))),
            Err(err) => Ok(AxbProbe::Corrupt {
                reason: err.to_string(),
            }),
        }
    }

    /// Reads and verifies a cached `.axb` payload, treating both missing and corrupt blobs
    /// as `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Propagates confinement or OS I/O errors from [`Self::probe`].
    pub fn get(&self, key: &AxbKey) -> Result<Option<AxbPayload>, AxError> {
        match self.probe(key)? {
            AxbProbe::Hit(payload) => Ok(Some(*payload)),
            AxbProbe::Miss | AxbProbe::Corrupt { .. } => Ok(None),
        }
    }

    /// Encodes and atomically persists `payload` at `.aemacs-index/blobs/<key[0..2]>/<key>.axb`.
    ///
    /// Lazily initializes `.aemacs-index/`, atomic `CACHEDIR.TAG`, and required subdirectories
    /// before staging the blob via sibling [`cap_tempfile::TempFile`] + `rename(2)`.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the serialized
    ///   payload exceeds `64 MiB`.
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any directory or blob entry
    ///   is a symbolic link.
    /// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) on directory/file type
    ///   conflicts.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on serialization or OS I/O errors.
    pub fn put(&self, key: &AxbKey, payload: &AxbPayload) -> Result<(), AxError> {
        let frame = encode_axb_frame(payload)?;
        let blobs_dir = self.store.open_blobs_dir()?;
        let shard = key.shard_prefix();
        let shard_ctx = format!(".aemacs-index/blobs/{shard}");
        let shard_dir = ensure_subdir_nofollow(&blobs_dir, &shard, &shard_ctx)?;
        let filename = key.blob_filename();
        let blob_ctx = format!("{shard_ctx}/{filename}");
        atomic_write_in_dir(&shard_dir, &filename, &frame, &blob_ctx)
    }

    /// Hydrates a slice of confined `(RelPath, LanguageId)` entries across a bounded
    /// [`rayon::ThreadPool`], returning a deterministic [`BTreeMap<RelPath, AxbPayload>`].
    ///
    /// Each file is streamed and hashed in `64 KiB` chunks; warm cache hits perform `0`
    /// `Tree-sitter` parses, while misses and corrupt `.axb` blobs are parsed via thread-local
    /// `Tree-sitter` parsers and atomically persisted.
    ///
    /// # Errors
    ///
    /// Propagates confinement, missing-file, serialization, parser, or OS I/O errors from
    /// any entry in the batch.
    pub fn hydrate_batch(
        &self,
        entries: &[(RelPath, LanguageId)],
        pool: &rayon::ThreadPool,
    ) -> Result<BTreeMap<RelPath, AxbPayload>, AxError> {
        let output = self.hydrate_batch_with_projector(entries, pool, project_skeleton)?;
        Ok(output.payloads)
    }

    /// Hydrates a slice of confined `(RelPath, LanguageId)` entries across `pool` using a
    /// caller-supplied `projector` closure (invoked strictly on cache misses and corrupt
    /// self-heals), returning both the deterministic [`BTreeMap`] and [`HydrationStats`].
    ///
    /// # Errors
    ///
    /// Propagates confinement, missing-file, serialization, projector, or OS I/O errors from
    /// any entry in the batch.
    pub fn hydrate_batch_with_projector<F>(
        &self,
        entries: &[(RelPath, LanguageId)],
        pool: &rayon::ThreadPool,
        projector: F,
    ) -> Result<HydrationBatchOutput, AxError>
    where
        F: Fn(&str, LanguageId) -> Result<ProjectedFile, AxError> + Sync,
    {
        if entries.is_empty() {
            return Ok(HydrationBatchOutput {
                payloads: BTreeMap::new(),
                stats: HydrationStats::default(),
            });
        }

        let epoch = self.effective_epoch();
        let results: Result<Vec<(RelPath, EntryHydration)>, AxError> = pool.install(|| {
            entries
                .par_iter()
                .map(|(rel_path, language)| {
                    let outcome = self.hydrate_one(rel_path, *language, epoch, &projector)?;
                    Ok((rel_path.clone(), outcome))
                })
                .collect()
        });

        let mut payloads = BTreeMap::new();
        let mut stats = HydrationStats::default();

        for (rel_path, outcome) in results? {
            match outcome {
                EntryHydration::Hit(payload) => {
                    stats.cache_hits = stats.cache_hits.saturating_add(1);
                    payloads.insert(rel_path, *payload);
                }
                EntryHydration::Miss(payload) => {
                    stats.cache_misses = stats.cache_misses.saturating_add(1);
                    payloads.insert(rel_path, *payload);
                }
                EntryHydration::CorruptHealed(payload) => {
                    stats.corrupt_healed = stats.corrupt_healed.saturating_add(1);
                    payloads.insert(rel_path, *payload);
                }
                EntryHydration::SkippedBinary => {
                    stats.skipped_binary = stats.skipped_binary.saturating_add(1);
                }
            }
        }

        Ok(HydrationBatchOutput { payloads, stats })
    }

    /// Hydrates a single confined source file: `64 KiB` chunked stream-hash -> `.axb` probe ->
    /// project & atomic persist on miss or corruption.
    fn hydrate_one<F>(
        &self,
        rel_path: &RelPath,
        language: LanguageId,
        epoch: u32,
        projector: &F,
    ) -> Result<EntryHydration, AxError>
    where
        F: Fn(&str, LanguageId) -> Result<ProjectedFile, AxError>,
    {
        let streamed = self.stream_hash_confined(rel_path, language, epoch)?;
        let StreamHashOutcome::Hashed { key, inline_bytes } = streamed else {
            return Ok(EntryHydration::SkippedBinary);
        };

        let was_corrupt = match self.probe(&key)? {
            AxbProbe::Hit(payload) => {
                if payload.grammar_abi_epoch == epoch && payload.language == language {
                    return Ok(EntryHydration::Hit(payload));
                }
                true
            }
            AxbProbe::Miss => false,
            AxbProbe::Corrupt { .. } => true,
        };

        let (source, digests, actual_key) = if let Some(raw_bytes) = inline_bytes {
            let Ok(text) = String::from_utf8(raw_bytes) else {
                return Ok(EntryHydration::SkippedBinary);
            };
            let computed_digests = compute_digests(text.as_bytes());
            (text, computed_digests, key)
        } else {
            match self.store.workspace().read_utf8(rel_path)? {
                ReadOutcome::SkippedBinaryOrNonUtf8 => return Ok(EntryHydration::SkippedBinary),
                ReadOutcome::Utf8Text {
                    content,
                    blake3_full,
                    blake3_8,
                    sha256_8,
                } => {
                    let recomputed_key =
                        compute_axb_key_with_epoch(epoch, language, content.as_bytes());
                    let file_digests = FileDigests {
                        blake3_full,
                        blake3_8,
                        sha256_8,
                    };
                    (content, file_digests, recomputed_key)
                }
            }
        };

        let projected = projector(&source, language)?;
        let byte_len = u64::try_from(source.len()).unwrap_or(u64::MAX);
        let line_count = u32::try_from(count_lines(&source)).unwrap_or(u32::MAX);
        let payload = AxbPayload::from_projected(projected, &digests, byte_len, line_count, epoch);

        self.put(&actual_key, &payload)?;

        if was_corrupt {
            Ok(EntryHydration::CorruptHealed(Box::new(payload)))
        } else {
            Ok(EntryHydration::Miss(Box::new(payload)))
        }
    }

    /// Streams a confined workspace file in `64 KiB` chunks, sniffing the first `8 KiB` for
    /// `NUL` bytes while computing its 256-bit `.axb` CAS key.
    ///
    /// Files fitting within a single `64 KiB` chunk retain their already-read bytes inline
    /// to avoid a second open on cold misses, while larger files keep peak per-file memory
    /// strictly bounded to `64 KiB` on warm cache hits.
    fn stream_hash_confined(
        &self,
        rel_path: &RelPath,
        language: LanguageId,
        epoch: u32,
    ) -> Result<StreamHashOutcome, AxError> {
        let mut file = self.store.workspace().open_read(rel_path)?;
        let mut key_hasher = new_key_hasher(epoch, language);
        let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
        let mut inline_buf: Option<Vec<u8>> = Some(Vec::new());
        let mut sniffed_bytes = 0_usize;

        loop {
            let n = file
                .read(&mut chunk)
                .map_err(|err| AxError::InternalIoOrIndexError {
                    message: format!(
                        "failed to read '{}' in 64 KiB chunks: {err}",
                        rel_path.as_str()
                    ),
                })?;
            if n == 0 {
                break;
            }
            let Some(valid) = chunk.get(..n) else {
                break;
            };

            if sniffed_bytes < BINARY_SNIFF_WINDOW_BYTES {
                let remaining = BINARY_SNIFF_WINDOW_BYTES.saturating_sub(sniffed_bytes);
                let check_len = remaining.min(valid.len());
                if let Some(window) = valid.get(..check_len)
                    && window.contains(&0_u8)
                {
                    return Ok(StreamHashOutcome::SkippedBinary);
                }
                sniffed_bytes = sniffed_bytes.saturating_add(check_len);
            }

            key_hasher.update(valid);

            if let Some(buf) = inline_buf.as_mut() {
                if buf.len().saturating_add(valid.len()) <= IO_CHUNK_BYTES {
                    buf.extend_from_slice(valid);
                } else {
                    inline_buf = None;
                }
            }
        }

        let key = AxbKey::from_bytes(*key_hasher.finalize().as_bytes());
        Ok(StreamHashOutcome::Hashed {
            key,
            inline_bytes: inline_buf,
        })
    }
}

/// Internal per-entry hydration classification.
enum EntryHydration {
    Hit(Box<AxbPayload>),
    Miss(Box<AxbPayload>),
    CorruptHealed(Box<AxbPayload>),
    SkippedBinary,
}

/// Internal result of streaming and hashing a confined file in `64 KiB` chunks.
enum StreamHashOutcome {
    Hashed {
        key: AxbKey,
        inline_bytes: Option<Vec<u8>>,
    },
    SkippedBinary,
}

/// Reads an open file in `64 KiB` heap-allocated chunks (`0` `mmap`), returning `Ok(None)` if
/// the file exceeds `max_bytes`.
fn read_bounded_chunks(
    file: &mut cap_std::fs::File,
    max_bytes: usize,
    context_path: &str,
) -> Result<Option<Vec<u8>>, AxError> {
    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    let mut out = Vec::new();

    loop {
        let n = file
            .read(&mut chunk)
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to read '{context_path}': {err}"),
            })?;
        if n == 0 {
            break;
        }
        let Some(valid) = chunk.get(..n) else {
            break;
        };
        let Some(new_len) = out.len().checked_add(valid.len()) else {
            return Ok(None);
        };
        if new_len > max_bytes {
            return Ok(None);
        }
        out.extend_from_slice(valid);
    }

    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        AXB_FORMAT_EPOCH, AXB_HEADER_BYTES, AXB_MAGIC, AXB_MAX_UNCOMPRESSED_BYTES, AxbCache,
        AxbProbe, compute_axb_key, compute_axb_key_with_epoch, decode_axb_frame, encode_axb_frame,
    };
    use crate::error::AxErrorCode;
    use crate::fs::IO_CHUNK_BYTES;
    use crate::store::{
        CACHEDIR_TAG_CONTENT, CACHEDIR_TAG_FILENAME, CACHEDIR_TAG_SIGNATURE, INDEX_DIR_NAME,
        IndexStore,
    };
    use crate::syntax::{grammar_abi_epoch, project_skeleton};
    use crate::types::{LanguageId, RelPath};

    fn test_pool(threads: usize) -> Result<rayon::ThreadPool, Box<dyn std::error::Error>> {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()?;
        Ok(pool)
    }

    #[test]
    fn axb_key_format_and_sharding_match_contract() {
        let k1 = compute_axb_key(LanguageId::Rust, b"pub fn alpha() {}\n");
        let hex = k1.to_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(k1.shard_prefix(), hex.get(..2).unwrap_or_default());
        assert_eq!(k1.to_string(), hex);
        assert_eq!(
            k1.relative_blob_path(),
            format!("blobs/{}/{hex}.axb", k1.shard_prefix())
        );

        // Changing language or grammar epoch produces a distinct 256-bit key.
        let k_diff_lang = compute_axb_key(LanguageId::Go, b"pub fn alpha() {}\n");
        assert_ne!(k1, k_diff_lang);

        let k_epoch_a = compute_axb_key_with_epoch(1, LanguageId::Rust, b"fn a() {}");
        let k_epoch_b = compute_axb_key_with_epoch(2, LanguageId::Rust, b"fn a() {}");
        assert_ne!(k_epoch_a, k_epoch_b);
    }

    #[test]
    fn cold_to_warm_batch_hydration_performs_zero_reparses_and_creates_cachedir_tag()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir)?;

        let rust_src = "/// Greets a caller.\npub fn greet(name: &str) -> String {\n    format!(\"hi {name}\")\n}\n";
        let py_src = "def compute(x: int) -> int:\n    \"\"\"Doubles x.\"\"\"\n    return x * 2\n";
        // Include a > 64 KiB file to exercise the multi-chunk streaming path on both cold & warm passes.
        let mut big_go = String::from("package main\n\n");
        for i in 0..1_800_u32 {
            writeln!(big_go, "func Fn{i}(v int) int {{\n\treturn v + {i}\n}}")?;
        }
        assert!(big_go.len() > IO_CHUNK_BYTES);

        std::fs::write(src_dir.join("lib.rs"), rust_src)?;
        std::fs::write(src_dir.join("calc.py"), py_src)?;
        std::fs::write(src_dir.join("big.go"), &big_go)?;
        std::fs::write(src_dir.join("binary.rs"), b"ELF\x00not-utf8-source")?;

        let entries = vec![
            (RelPath::parse("src/big.go")?, LanguageId::Go),
            (RelPath::parse("src/binary.rs")?, LanguageId::Rust),
            (RelPath::parse("src/calc.py")?, LanguageId::Python),
            (RelPath::parse("src/lib.rs")?, LanguageId::Rust),
        ];

        let pool = test_pool(4)?;

        // --- Pass 1: Cold hydration ---
        let store_cold = IndexStore::open(tmp.path())?;
        assert!(!tmp.path().join(INDEX_DIR_NAME).exists());

        let cold_parses = AtomicUsize::new(0);
        let cold_out =
            store_cold
                .axb_cache()
                .hydrate_batch_with_projector(&entries, &pool, |src, lang| {
                    cold_parses.fetch_add(1, Ordering::Relaxed);
                    project_skeleton(src, lang)
                })?;

        assert_eq!(cold_parses.load(Ordering::Relaxed), 3);
        assert_eq!(cold_out.stats.cache_hits, 0);
        assert_eq!(cold_out.stats.cache_misses, 3);
        assert_eq!(cold_out.stats.corrupt_healed, 0);
        assert_eq!(cold_out.stats.skipped_binary, 1);

        // Deterministic BTreeMap ordering of valid UTF-8 source files.
        let keys: Vec<&str> = cold_out.payloads.keys().map(RelPath::as_str).collect();
        assert_eq!(keys, vec!["src/big.go", "src/calc.py", "src/lib.rs"]);

        // Verify CACHEDIR.TAG was created atomically with exact 32-hex signature header.
        let tag_path = tmp.path().join(INDEX_DIR_NAME).join(CACHEDIR_TAG_FILENAME);
        let tag_content = std::fs::read_to_string(&tag_path)?;
        assert!(tag_content.starts_with(CACHEDIR_TAG_SIGNATURE));
        assert_eq!(tag_content, CACHEDIR_TAG_CONTENT);

        // --- Pass 2: Warm hydration on a brand-new IndexStore handle (simulating new process) ---
        let store_warm = IndexStore::open(tmp.path())?;
        let warm_parses = AtomicUsize::new(0);
        let warm_out =
            store_warm
                .axb_cache()
                .hydrate_batch_with_projector(&entries, &pool, |src, lang| {
                    warm_parses.fetch_add(1, Ordering::Relaxed);
                    project_skeleton(src, lang)
                })?;

        assert_eq!(
            warm_parses.load(Ordering::Relaxed),
            0,
            "warm cache pass must execute 0 Tree-sitter parses"
        );
        assert_eq!(warm_out.stats.cache_hits, 3);
        assert_eq!(warm_out.stats.cache_misses, 0);
        assert_eq!(warm_out.stats.corrupt_healed, 0);
        assert_eq!(warm_out.stats.skipped_binary, 1);
        assert_eq!(warm_out.payloads, cold_out.payloads);

        Ok(())
    }

    #[test]
    fn bit_flipped_and_corrupt_axb_blobs_transparently_self_heal()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let rel = RelPath::parse("broken_and_clean.rs")?;
        let src = "pub fn stable() -> u32 {\n    42\n}\n";
        std::fs::write(tmp.path().join("broken_and_clean.rs"), src)?;

        let store = IndexStore::open(tmp.path())?;
        let cache = store.axb_cache();
        let pool = test_pool(2)?;
        let entries = vec![(rel.clone(), LanguageId::Rust)];

        // Cold populate.
        let initial = cache.hydrate_batch(&entries, &pool)?;
        let initial_payload = initial.get(&rel).ok_or("missing initial payload")?;

        let key = compute_axb_key(LanguageId::Rust, src.as_bytes());
        let blob_path = tmp
            .path()
            .join(INDEX_DIR_NAME)
            .join(key.relative_blob_path());
        assert!(blob_path.is_file());

        // 1. Bit-flip compressed payload byte near the end of the AXB1 blob.
        let mut corrupted = std::fs::read(&blob_path)?;
        assert!(corrupted.len() > AXB_HEADER_BYTES);
        if let Some(last) = corrupted.last_mut() {
            *last ^= 0xff;
        }
        std::fs::write(&blob_path, &corrupted)?;

        assert!(matches!(cache.probe(&key)?, AxbProbe::Corrupt { .. }));

        // Hydrating transparently self-heals via atomic TempFile replace without panicking.
        let heal_parses = AtomicUsize::new(0);
        let healed_out = cache.hydrate_batch_with_projector(&entries, &pool, |s, lang| {
            heal_parses.fetch_add(1, Ordering::Relaxed);
            project_skeleton(s, lang)
        })?;
        assert_eq!(heal_parses.load(Ordering::Relaxed), 1);
        assert_eq!(healed_out.stats.corrupt_healed, 1);
        assert_eq!(healed_out.payloads.get(&rel), Some(initial_payload));

        // Subsequent pass hits the healed blob with 0 parses.
        let post_heal_parses = AtomicUsize::new(0);
        let warm_after = cache.hydrate_batch_with_projector(&entries, &pool, |s, lang| {
            post_heal_parses.fetch_add(1, Ordering::Relaxed);
            project_skeleton(s, lang)
        })?;
        assert_eq!(post_heal_parses.load(Ordering::Relaxed), 0);
        assert_eq!(warm_after.stats.cache_hits, 1);

        // 2. Corrupt magic header & oversized uncompressed_len (> 64 MiB) must also self-heal.
        let mut oversized_header = Vec::with_capacity(AXB_HEADER_BYTES + 4);
        oversized_header.extend_from_slice(&AXB_MAGIC);
        oversized_header.extend_from_slice(&AXB_FORMAT_EPOCH.to_le_bytes());
        oversized_header.extend_from_slice(&(AXB_MAX_UNCOMPRESSED_BYTES + 1).to_le_bytes());
        oversized_header.extend_from_slice(&[0_u8; 32]);
        oversized_header.extend_from_slice(&[0_u8; 4]);

        let Err(cap_err) = decode_axb_frame(&oversized_header) else {
            return Err("expected 64 MiB cap error on oversized uncompressed_len".into());
        };
        assert_eq!(cap_err.code(), AxErrorCode::AxErrResourceOrSecurityCap);
        assert_eq!(cap_err.exit_code(), 8);

        std::fs::write(&blob_path, &oversized_header)?;
        let healed_cap = cache.hydrate_batch(&entries, &pool)?;
        assert_eq!(healed_cap.get(&rel), Some(initial_payload));

        // 3. Corrupt magic header.
        let mut bad_magic = std::fs::read(&blob_path)?;
        if let Some(first) = bad_magic.first_mut() {
            *first = b'X';
        }
        std::fs::write(&blob_path, &bad_magic)?;
        let healed_magic = cache.hydrate_batch(&entries, &pool)?;
        assert_eq!(healed_magic.get(&rel), Some(initial_payload));

        Ok(())
    }

    #[test]
    fn broken_syntax_diagnostics_are_preserved_across_cache_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let broken_rel = RelPath::parse("broken.rs")?;
        let broken_src = "pub fn broken_fn( {\n    let x = ;\n}\n";
        std::fs::write(tmp.path().join("broken.rs"), broken_src)?;

        let store = IndexStore::open(tmp.path())?;
        let pool = test_pool(2)?;
        let entries = vec![(broken_rel.clone(), LanguageId::Rust)];

        let cold = store.axb_cache().hydrate_batch(&entries, &pool)?;
        let cold_payload = cold.get(&broken_rel).ok_or("missing broken payload")?;
        assert!(cold_payload.has_syntax_errors);
        assert_ne!(
            cold_payload.syntax_errors,
            Vec::<crate::syntax::ast::SyntaxDiagnostic>::new()
        );

        // Frame encode/decode roundtrip preserves diagnostics identically.
        let frame = encode_axb_frame(cold_payload)?;
        let decoded = decode_axb_frame(&frame)?;
        assert_eq!(decoded, *cold_payload);
        assert!(decoded.has_syntax_errors);
        assert_eq!(decoded.syntax_errors, cold_payload.syntax_errors);

        // Warm hit on a fresh store still reports syntax errors (never clean!).
        let warm_store = IndexStore::open(tmp.path())?;
        let warm_parses = AtomicUsize::new(0);
        let warm =
            warm_store
                .axb_cache()
                .hydrate_batch_with_projector(&entries, &pool, |s, lang| {
                    warm_parses.fetch_add(1, Ordering::Relaxed);
                    project_skeleton(s, lang)
                })?;
        assert_eq!(warm_parses.load(Ordering::Relaxed), 0);
        let warm_payload = warm
            .payloads
            .get(&broken_rel)
            .ok_or("missing warm broken payload")?;
        assert!(warm_payload.has_syntax_errors);
        assert_eq!(warm_payload.syntax_errors, cold_payload.syntax_errors);
        assert_eq!(warm_payload.grammar_abi_epoch, grammar_abi_epoch());

        Ok(())
    }

    #[test]
    fn git_switch_style_content_toggle_reuses_both_versions_with_zero_reparses()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let rel = RelPath::parse("module.rs")?;
        let branch_a = "pub fn mode() -> u32 {\n    1\n}\n";
        let branch_b = "pub fn mode() -> u32 {\n    2\n}\n";

        let store = IndexStore::open(tmp.path())?;
        let pool = test_pool(2)?;
        let entries = vec![(rel.clone(), LanguageId::Rust)];

        // Branch A cold -> 1 parse.
        std::fs::write(tmp.path().join("module.rs"), branch_a)?;
        let parses_a = AtomicUsize::new(0);
        let out_a =
            store
                .axb_cache()
                .hydrate_batch_with_projector(&entries, &pool, |s, lang| {
                    parses_a.fetch_add(1, Ordering::Relaxed);
                    project_skeleton(s, lang)
                })?;
        assert_eq!(parses_a.load(Ordering::Relaxed), 1);

        // Switch to Branch B -> 1 parse.
        std::fs::write(tmp.path().join("module.rs"), branch_b)?;
        let parses_b = AtomicUsize::new(0);
        let out_b =
            store
                .axb_cache()
                .hydrate_batch_with_projector(&entries, &pool, |s, lang| {
                    parses_b.fetch_add(1, Ordering::Relaxed);
                    project_skeleton(s, lang)
                })?;
        assert_eq!(parses_b.load(Ordering::Relaxed), 1);
        assert_ne!(out_a.payloads.get(&rel), out_b.payloads.get(&rel));

        // Switch BACK to Branch A -> 0 parses!
        std::fs::write(tmp.path().join("module.rs"), branch_a)?;
        let parses_back = AtomicUsize::new(0);
        let out_back =
            store
                .axb_cache()
                .hydrate_batch_with_projector(&entries, &pool, |s, lang| {
                    parses_back.fetch_add(1, Ordering::Relaxed);
                    project_skeleton(s, lang)
                })?;
        assert_eq!(parses_back.load(Ordering::Relaxed), 0);
        assert_eq!(out_back.stats.cache_hits, 1);
        assert_eq!(out_back.payloads.get(&rel), out_a.payloads.get(&rel));

        // Switching to a different epoch cleanly misses without reading stale epoch blobs.
        let custom_cache = AxbCache::with_epoch(&store, grammar_abi_epoch().wrapping_add(1));
        let parses_epoch = AtomicUsize::new(0);
        let out_epoch = custom_cache.hydrate_batch_with_projector(&entries, &pool, |s, lang| {
            parses_epoch.fetch_add(1, Ordering::Relaxed);
            project_skeleton(s, lang)
        })?;
        assert_eq!(parses_epoch.load(Ordering::Relaxed), 1);
        assert_eq!(out_epoch.stats.cache_misses, 1);

        Ok(())
    }
}
