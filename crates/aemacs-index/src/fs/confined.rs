//! Capability-confined workspace I/O with component-wise non-symlink traversal,
//! streaming dual digests, and the protected metadata write barrier.

use std::io::{self, Read as _};
use std::path::Path;
use std::sync::Arc;

use cap_fs_ext::{DirExt as _, FollowSymlinks, OpenOptionsFollowExt as _};
use cap_std::fs::{Dir, File, Metadata, OpenOptions};
use sha2::{Digest as _, Sha256};

use crate::error::AxError;
use crate::types::RelPath;

/// Fixed heap-allocated streaming read buffer size (`64 KiB`).
pub const IO_CHUNK_BYTES: usize = 65_536;

/// Initial byte window (`8 KiB`) sniffed for `NUL` bytes or invalid `UTF-8`.
pub const BINARY_SNIFF_WINDOW_BYTES: usize = 8_192;

/// Protected internal directory name for `aemacs-index` metadata.
const INDEX_METADATA_DIR: &str = ".aemacs-index";

/// Subdirectory inside `.aemacs-index` storing `AXJ1` transaction journals.
const TX_JOURNAL_DIR: &str = "tx";

/// Dual cryptographic digests computed over a file's raw byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigests {
    /// Full 64-character lowercase hexadecimal `BLAKE3-256` digest.
    pub blake3_full: String,
    /// Truncated 8-character lowercase hexadecimal `BLAKE3` prefix.
    pub blake3_8: String,
    /// Truncated 8-character lowercase hexadecimal `SHA-256` prefix.
    pub sha256_8: String,
}

/// Outcome of streaming a confined workspace file with binary/`UTF-8` sniffing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    /// File passed binary sniffing and full `UTF-8` decoding.
    Utf8Text {
        /// Decoded `UTF-8` file contents.
        content: String,
        /// Full 64-character lowercase hexadecimal `BLAKE3-256` digest.
        blake3_full: String,
        /// Truncated 8-character lowercase hexadecimal `BLAKE3` prefix.
        blake3_8: String,
        /// Truncated 8-character lowercase hexadecimal `SHA-256` prefix.
        sha256_8: String,
    },
    /// File contained a `NUL` byte in the initial `8 KiB` sniff window or invalid `UTF-8`.
    SkippedBinaryOrNonUtf8,
}

/// Raw byte snapshot and metadata captured from a confined file without following symlinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFileSnapshot {
    /// Exact raw bytes read from disk.
    pub bytes: Vec<u8>,
    /// Dual digests computed during streaming read.
    pub digests: FileDigests,
    /// Unix permission mode bits (`mode & 0o7777`) on Unix targets, or `None` elsewhere.
    pub posix_mode: Option<u32>,
}

/// Capability-confined handle rooted at a workspace directory.
///
/// All path lookups traverse component-by-component beneath `root_dir` via `cap-std`
/// with `FollowSymlinks::No` and explicit `symlink_metadata` checks at every segment.
#[derive(Debug, Clone)]
pub struct ConfinedWorkspace {
    root_dir: Arc<Dir>,
}

impl ConfinedWorkspace {
    /// Opens a workspace root directory once using ambient authority.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::TargetNotFound`] if `repo_root` does not exist, or
    /// [`AxError::InternalIoOrIndexError`] if opening the directory fails.
    pub fn open(repo_root: impl AsRef<Path>) -> Result<Self, AxError> {
        let path = repo_root.as_ref();
        let dir = Dir::open_ambient_dir(path, cap_std::ambient_authority()).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AxError::TargetNotFound {
                    target: path.display().to_string(),
                }
            } else {
                AxError::InternalIoOrIndexError {
                    message: format!("failed to open workspace root '{}': {err}", path.display()),
                }
            }
        })?;
        Ok(Self {
            root_dir: Arc::new(dir),
        })
    }

    /// Constructs a [`ConfinedWorkspace`] from an already opened capability directory handle.
    #[must_use]
    pub const fn from_arc_dir(root_dir: Arc<Dir>) -> Self {
        Self { root_dir }
    }

    /// Returns a shared reference to the underlying root `cap-std` directory handle.
    #[must_use]
    pub const fn root_dir(&self) -> &Arc<Dir> {
        &self.root_dir
    }

    /// Opens an existing confined file strictly for reading without following symlinks.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any intermediate directory
    ///   or the leaf target is a symbolic link.
    /// - Returns [`AxError::TargetNotFound`] (`exit 6`) if any component does not exist.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on other OS I/O failures.
    pub fn open_read(&self, rel_path: &RelPath) -> Result<File, AxError> {
        let (parent, leaf) = self.resolve_existing_parent(rel_path)?;
        open_leaf_read_nofollow(parent.as_dir(), leaf, rel_path)
    }

    /// Streams a confined file in `64 KiB` heap-allocated chunks, sniffing the initial `8 KiB`
    /// for `NUL` bytes or invalid `UTF-8` while computing dual `BLAKE3` and `SHA-256` digests.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any path component is a symlink.
    /// - Returns [`AxError::TargetNotFound`] (`exit 6`) if the file does not exist.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on OS I/O errors.
    pub fn read_utf8(&self, rel_path: &RelPath) -> Result<ReadOutcome, AxError> {
        let mut file = self.open_read(rel_path)?;
        stream_read_utf8(&mut file, rel_path)
    }

    /// Streams raw bytes, dual digests, and Unix mode bits from an existing confined file.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any path component is a symlink.
    /// - Returns [`AxError::TargetNotFound`] (`exit 6`) if the file does not exist.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on OS I/O errors.
    pub fn read_raw(&self, rel_path: &RelPath) -> Result<RawFileSnapshot, AxError> {
        let (parent, leaf) = self.resolve_existing_parent(rel_path)?;
        let meta = inspect_leaf_nofollow(parent.as_dir(), leaf, rel_path)?;
        #[cfg(unix)]
        let posix_mode = Some(extract_posix_mode(&meta));
        #[cfg(not(unix))]
        let posix_mode = None;
        let mut file = open_leaf_read_nofollow(parent.as_dir(), leaf, rel_path)?;
        let (bytes, digests) = stream_read_raw(&mut file, rel_path)?;
        Ok(RawFileSnapshot {
            bytes,
            digests,
            posix_mode,
        })
    }

    /// Streams raw bytes and metadata if `rel_path` exists, or returns `Ok(None)` if absent.
    ///
    /// Symlinks along any existing prefix or at the target still fail closed with
    /// [`AxError::ConfinementViolation`].
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any existing path component
    ///   is a symbolic link.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on non-`NotFound` OS errors.
    pub fn read_raw_if_exists(
        &self,
        rel_path: &RelPath,
    ) -> Result<Option<RawFileSnapshot>, AxError> {
        match self.read_raw(rel_path) {
            Ok(snapshot) => Ok(Some(snapshot)),
            Err(AxError::TargetNotFound { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Computes streaming `64 KiB` dual digests for an existing confined file without buffering
    /// the entire file contents in memory. Returns `Ok(None)` if the file does not exist.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any existing component is a
    ///   symbolic link.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on non-`NotFound` OS errors.
    pub fn file_digests(&self, rel_path: &RelPath) -> Result<Option<FileDigests>, AxError> {
        let mut file = match self.open_read(rel_path) {
            Ok(file) => file,
            Err(AxError::TargetNotFound { .. }) => return Ok(None),
            Err(err) => return Err(err),
        };
        let digests = stream_hash_only(&mut file, rel_path)?;
        Ok(Some(digests))
    }

    /// Verifies that no existing component along `rel_path` is a symlink.
    ///
    /// Missing trailing directories or leaf targets are permitted (`Ok(())`).
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any existing component is a
    ///   symbolic link.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on non-`NotFound` OS errors.
    pub fn verify_no_symlinks_on_existing_prefix(&self, rel_path: &RelPath) -> Result<(), AxError> {
        let (parent_segments, leaf) = split_rel_path(rel_path);
        let mut current = DirHandle::Borrowed(&self.root_dir);

        for segment in parent_segments {
            match current.as_dir().symlink_metadata(segment) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(symlink_violation(rel_path, segment));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(AxError::PreconditionOrGuardFailed {
                            message: format!(
                                "parent segment '{segment}' of '{}' is not a directory",
                                rel_path.as_str()
                            ),
                        });
                    }
                    let next = open_subdir_nofollow(current.as_dir(), segment, rel_path)?;
                    current = DirHandle::Owned(next);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err) => {
                    return Err(io_error(
                        rel_path,
                        format!("failed to stat segment '{segment}'"),
                        &err,
                    ));
                }
            }
        }

        match current.as_dir().symlink_metadata(leaf) {
            Ok(meta) if meta.file_type().is_symlink() => Err(symlink_violation(rel_path, leaf)),
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(io_error(
                rel_path,
                format!("failed to stat target '{leaf}'"),
                &err,
            )),
        }
    }

    /// Creates missing confined parent directories for a writable `rel_path` without following
    /// symlinks, returning the leaf parent [`Dir`] handle and leaf filename.
    ///
    /// Enforces the protected metadata write barrier prior to touching the filesystem.
    ///
    /// # Errors
    ///
    /// - Returns [`AxError::ProtectedWorkspaceMetadata`] (`exit 3`) if `rel_path` targets
    ///   `.git`, `.jj`, `.hg`, or `.aemacs-index`.
    /// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any component is a symlink.
    /// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) if a parent component exists
    ///   and is not a directory.
    /// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on other OS I/O failures.
    pub(super) fn ensure_confined_parent_dir(
        &self,
        rel_path: &RelPath,
    ) -> Result<(Dir, String), AxError> {
        ensure_writable_path(rel_path)?;
        let (parent_segments, leaf) = split_rel_path(rel_path);
        let mut current = self.root_dir.try_clone().map_err(|err| {
            io_error(
                rel_path,
                "failed to clone workspace root directory handle",
                &err,
            )
        })?;

        for segment in parent_segments {
            current = ensure_subdir_nofollow(&current, segment, rel_path)?;
        }

        // Reject symlink leaf targets up front before staging temp files.
        match current.symlink_metadata(leaf) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(symlink_violation(rel_path, leaf));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(io_error(
                    rel_path,
                    format!("failed to inspect target '{leaf}'"),
                    &err,
                ));
            }
        }

        Ok((current, leaf.to_owned()))
    }

    /// Resolves an existing confined parent directory for a writable `rel_path` without creating
    /// any missing directories. Returns `Ok(None)` if any parent directory does not exist.
    pub(super) fn resolve_existing_writable_parent_dir(
        &self,
        rel_path: &RelPath,
    ) -> Result<Option<(Dir, String)>, AxError> {
        ensure_writable_path(rel_path)?;
        let (parent_segments, leaf) = split_rel_path(rel_path);
        let mut current = self.root_dir.try_clone().map_err(|err| {
            io_error(
                rel_path,
                "failed to clone workspace root directory handle",
                &err,
            )
        })?;

        for segment in parent_segments {
            match current.symlink_metadata(segment) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(symlink_violation(rel_path, segment));
                    }
                    if !meta.file_type().is_dir() {
                        return Ok(None);
                    }
                    current = open_subdir_nofollow(&current, segment, rel_path)?;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => {
                    return Err(io_error(
                        rel_path,
                        format!("failed to stat parent segment '{segment}'"),
                        &err,
                    ));
                }
            }
        }

        Ok(Some((current, leaf.to_owned())))
    }

    /// Opens or creates the private `.aemacs-index/tx/` capability directory handle for
    /// [`crate::fs::TxJournal`], rejecting symlinks at `.aemacs-index` or `tx`.
    pub(super) fn open_or_create_tx_dir(&self) -> Result<Dir, AxError> {
        let synthetic = RelPath::parse(".aemacs-index/tx")?;
        let meta_dir = ensure_subdir_nofollow(&self.root_dir, INDEX_METADATA_DIR, &synthetic)?;
        ensure_subdir_nofollow(&meta_dir, TX_JOURNAL_DIR, &synthetic)
    }

    /// Walks existing parent directories without following symlinks.
    fn resolve_existing_parent<'a>(
        &'a self,
        rel_path: &'a RelPath,
    ) -> Result<(DirHandle<'a>, &'a str), AxError> {
        let (parent_segments, leaf) = split_rel_path(rel_path);
        let mut current = DirHandle::Borrowed(&self.root_dir);

        for segment in parent_segments {
            let meta = current
                .as_dir()
                .symlink_metadata(segment)
                .map_err(|err| map_lookup_error(rel_path, segment, &err))?;
            if meta.file_type().is_symlink() {
                return Err(symlink_violation(rel_path, segment));
            }
            if !meta.file_type().is_dir() {
                return Err(AxError::TargetNotFound {
                    target: rel_path.as_str().to_owned(),
                });
            }
            let next = open_subdir_nofollow(current.as_dir(), segment, rel_path)?;
            current = DirHandle::Owned(next);
        }

        Ok((current, leaf))
    }
}

/// Enforces the unconditional protected workspace metadata write barrier.
///
/// Rejects `.git`, `.jj`, `.hg`, and `.aemacs-index` (ASCII case-insensitively) with
/// [`AxError::ProtectedWorkspaceMetadata`] (`exit 3`).
///
/// # Errors
///
/// Returns [`AxError::ProtectedWorkspaceMetadata`] when `rel_path.is_protected_metadata()`
/// evaluates to `true`.
pub fn ensure_writable_path(rel_path: &RelPath) -> Result<(), AxError> {
    if rel_path.is_protected_metadata() {
        return Err(AxError::ProtectedWorkspaceMetadata {
            path: rel_path.as_str().to_owned(),
        });
    }
    Ok(())
}

/// Computes deterministic `BLAKE3` (`64`-char and `8`-char) and `SHA-256` (`8`-char) digests
/// for an in-memory byte slice.
#[must_use]
pub fn compute_digests(bytes: &[u8]) -> FileDigests {
    let blake3_full = blake3::hash(bytes).to_hex().to_string();
    let blake3_8 = blake3_full.get(..8).unwrap_or(&blake3_full).to_owned();
    let sha256_bytes = Sha256::digest(bytes);
    let sha256_8 = format_hex_prefix_8(sha256_bytes.as_slice());
    FileDigests {
        blake3_full,
        blake3_8,
        sha256_8,
    }
}

/// Formats the first 4 bytes of a digest slice as 8 lowercase hexadecimal characters.
#[must_use]
pub fn format_hex_prefix_8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(8);
    for &byte in bytes.iter().take(4) {
        out.push(nibble_to_hex(byte >> 4));
        out.push(nibble_to_hex(byte));
    }
    out
}

/// Extracts Unix permission bits (`mode & 0o7777`) from `cap-std` [`Metadata`].
#[cfg(unix)]
#[must_use]
pub(super) fn extract_posix_mode(meta: &Metadata) -> u32 {
    use cap_std::fs::PermissionsExt as _;
    meta.permissions().mode() & 0o7777
}

/// Fsyncs a directory entry on Unix targets to ensure rename/unlink durability.
pub(super) fn sync_dir(dir: &Dir, context_path: &str) -> Result<(), AxError> {
    #[cfg(unix)]
    {
        let dir_file = dir
            .open(".")
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to open directory '.' for fsync ({context_path}): {err}"),
            })?;
        dir_file
            .sync_all()
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed to fsync parent directory ({context_path}): {err}"),
            })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, context_path);
    }
    Ok(())
}

/// Lightweight handle avoiding `dup(2)` when operating directly on `root_dir`.
enum DirHandle<'a> {
    Borrowed(&'a Dir),
    Owned(Dir),
}

impl DirHandle<'_> {
    const fn as_dir(&self) -> &Dir {
        match self {
            Self::Borrowed(dir) => dir,
            Self::Owned(dir) => dir,
        }
    }
}

/// Splits a validated [`RelPath`] into its parent directory segments and leaf filename.
fn split_rel_path(rel_path: &RelPath) -> (impl Iterator<Item = &str>, &str) {
    let (parent, leaf) = match rel_path.as_str().rsplit_once('/') {
        Some((parent, leaf)) => (Some(parent), leaf),
        None => (None, rel_path.as_str()),
    };
    (parent.into_iter().flat_map(|p| p.split('/')), leaf)
}

const fn nibble_to_hex(nibble: u8) -> char {
    match nibble & 0x0f {
        0 => '0',
        1 => '1',
        2 => '2',
        3 => '3',
        4 => '4',
        5 => '5',
        6 => '6',
        7 => '7',
        8 => '8',
        9 => '9',
        10 => 'a',
        11 => 'b',
        12 => 'c',
        13 => 'd',
        14 => 'e',
        _ => 'f',
    }
}

fn symlink_violation(rel_path: &RelPath, segment: &str) -> AxError {
    AxError::ConfinementViolation {
        path: rel_path.as_str().to_owned(),
        reason: format!("symbolic link component '{segment}' is prohibited"),
    }
}

fn io_error(rel_path: &RelPath, action: impl AsRef<str>, err: &io::Error) -> AxError {
    AxError::InternalIoOrIndexError {
        message: format!("{} for '{}': {err}", action.as_ref(), rel_path.as_str()),
    }
}

fn map_lookup_error(rel_path: &RelPath, segment: &str, err: &io::Error) -> AxError {
    if err.kind() == io::ErrorKind::NotFound {
        AxError::TargetNotFound {
            target: rel_path.as_str().to_owned(),
        }
    } else {
        io_error(
            rel_path,
            format!("failed to inspect segment '{segment}'"),
            err,
        )
    }
}

fn open_subdir_nofollow(parent: &Dir, segment: &str, rel_path: &RelPath) -> Result<Dir, AxError> {
    match parent.open_dir_nofollow(segment) {
        Ok(dir) => Ok(dir),
        Err(err) => {
            if is_symlink_now(parent, segment) {
                return Err(symlink_violation(rel_path, segment));
            }
            if err.kind() == io::ErrorKind::NotFound {
                return Err(AxError::TargetNotFound {
                    target: rel_path.as_str().to_owned(),
                });
            }
            Err(io_error(
                rel_path,
                format!("failed to open directory '{segment}' without following symlinks"),
                &err,
            ))
        }
    }
}

fn ensure_subdir_nofollow(parent: &Dir, segment: &str, rel_path: &RelPath) -> Result<Dir, AxError> {
    match parent.symlink_metadata(segment) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(symlink_violation(rel_path, segment));
            }
            if !meta.file_type().is_dir() {
                return Err(AxError::PreconditionOrGuardFailed {
                    message: format!(
                        "cannot create directory '{segment}' for '{}': existing non-directory entry",
                        rel_path.as_str()
                    ),
                });
            }
            open_subdir_nofollow(parent, segment, rel_path)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            match parent.create_dir(segment) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    // Concurrent creation race: re-verify that it is a real directory, not a symlink.
                    let meta = parent.symlink_metadata(segment).map_err(|meta_err| {
                        io_error(
                            rel_path,
                            format!("failed to re-stat '{segment}'"),
                            &meta_err,
                        )
                    })?;
                    if meta.file_type().is_symlink() {
                        return Err(symlink_violation(rel_path, segment));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(AxError::PreconditionOrGuardFailed {
                            message: format!(
                                "cannot create directory '{segment}' for '{}': existing non-directory entry",
                                rel_path.as_str()
                            ),
                        });
                    }
                }
                Err(create_err) => {
                    return Err(io_error(
                        rel_path,
                        format!("failed to create directory '{segment}'"),
                        &create_err,
                    ));
                }
            }
            #[cfg(unix)]
            sync_dir(parent, rel_path.as_str())?;
            open_subdir_nofollow(parent, segment, rel_path)
        }
        Err(err) => Err(io_error(
            rel_path,
            format!("failed to stat parent segment '{segment}'"),
            &err,
        )),
    }
}

fn inspect_leaf_nofollow(
    parent: &Dir,
    leaf: &str,
    rel_path: &RelPath,
) -> Result<Metadata, AxError> {
    let meta = parent
        .symlink_metadata(leaf)
        .map_err(|err| map_lookup_error(rel_path, leaf, &err))?;
    if meta.file_type().is_symlink() {
        return Err(symlink_violation(rel_path, leaf));
    }
    Ok(meta)
}

fn open_leaf_read_nofollow(parent: &Dir, leaf: &str, rel_path: &RelPath) -> Result<File, AxError> {
    let _ = inspect_leaf_nofollow(parent, leaf, rel_path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    match parent.open_with(leaf, &opts) {
        Ok(file) => Ok(file),
        Err(err) => {
            if is_symlink_now(parent, leaf) {
                return Err(symlink_violation(rel_path, leaf));
            }
            if err.kind() == io::ErrorKind::NotFound {
                return Err(AxError::TargetNotFound {
                    target: rel_path.as_str().to_owned(),
                });
            }
            Err(io_error(
                rel_path,
                format!("failed to open file '{leaf}' with FollowSymlinks::No"),
                &err,
            ))
        }
    }
}

fn is_symlink_now(parent: &Dir, segment: &str) -> bool {
    parent
        .symlink_metadata(segment)
        .is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Checks whether a sniff window prefix contains a `NUL` byte or a confirmed invalid `UTF-8`
/// byte sequence (ignoring an incomplete multi-byte trailing sequence at the window edge when
/// `is_eof == false`).
fn sniff_window_is_binary_or_invalid_utf8(window: &[u8], is_eof: bool) -> bool {
    if window.contains(&0_u8) {
        return true;
    }
    match core::str::from_utf8(window) {
        Ok(_) => false,
        Err(err) => err.error_len().is_some() || is_eof,
    }
}

fn stream_read_utf8(file: &mut File, rel_path: &RelPath) -> Result<ReadOutcome, AxError> {
    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    let mut blake3_hasher = blake3::Hasher::new();
    let mut sha256_hasher = Sha256::new();
    let mut bytes = Vec::new();
    let mut sniff_checked = false;

    loop {
        let read_len = file
            .read(&mut chunk)
            .map_err(|err| io_error(rel_path, "failed to stream-read file", &err))?;
        if read_len == 0 {
            break;
        }
        let Some(slice) = chunk.get(..read_len) else {
            return Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "read returned out-of-bounds byte count {read_len} for '{}'",
                    rel_path.as_str()
                ),
            });
        };

        blake3_hasher.update(slice);
        sha256_hasher.update(slice);
        bytes.extend_from_slice(slice);

        if !sniff_checked && bytes.len() >= BINARY_SNIFF_WINDOW_BYTES {
            let Some(window) = bytes.get(..BINARY_SNIFF_WINDOW_BYTES) else {
                return Err(AxError::InternalIoOrIndexError {
                    message: format!("failed to slice sniff window for '{}'", rel_path.as_str()),
                });
            };
            if sniff_window_is_binary_or_invalid_utf8(window, false) {
                return Ok(ReadOutcome::SkippedBinaryOrNonUtf8);
            }
            sniff_checked = true;
        }
    }

    if !sniff_checked && sniff_window_is_binary_or_invalid_utf8(&bytes, true) {
        return Ok(ReadOutcome::SkippedBinaryOrNonUtf8);
    }

    let Ok(content) = String::from_utf8(bytes) else {
        return Ok(ReadOutcome::SkippedBinaryOrNonUtf8);
    };

    let blake3_full = blake3_hasher.finalize().to_hex().to_string();
    let blake3_8 = blake3_full.get(..8).unwrap_or(&blake3_full).to_owned();
    let sha256_digest = sha256_hasher.finalize();
    let sha256_8 = format_hex_prefix_8(sha256_digest.as_slice());

    Ok(ReadOutcome::Utf8Text {
        content,
        blake3_full,
        blake3_8,
        sha256_8,
    })
}

pub(super) fn stream_read_raw(
    file: &mut File,
    rel_path: &RelPath,
) -> Result<(Vec<u8>, FileDigests), AxError> {
    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    let mut blake3_hasher = blake3::Hasher::new();
    let mut sha256_hasher = Sha256::new();
    let mut bytes = Vec::new();

    loop {
        let read_len = file
            .read(&mut chunk)
            .map_err(|err| io_error(rel_path, "failed to stream-read raw file", &err))?;
        if read_len == 0 {
            break;
        }
        let Some(slice) = chunk.get(..read_len) else {
            return Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "read returned out-of-bounds byte count {read_len} for '{}'",
                    rel_path.as_str()
                ),
            });
        };
        blake3_hasher.update(slice);
        sha256_hasher.update(slice);
        bytes.extend_from_slice(slice);
    }

    let blake3_full = blake3_hasher.finalize().to_hex().to_string();
    let blake3_8 = blake3_full.get(..8).unwrap_or(&blake3_full).to_owned();
    let sha256_digest = sha256_hasher.finalize();
    let sha256_8 = format_hex_prefix_8(sha256_digest.as_slice());

    Ok((
        bytes,
        FileDigests {
            blake3_full,
            blake3_8,
            sha256_8,
        },
    ))
}

fn stream_hash_only(file: &mut File, rel_path: &RelPath) -> Result<FileDigests, AxError> {
    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    let mut blake3_hasher = blake3::Hasher::new();
    let mut sha256_hasher = Sha256::new();

    loop {
        let read_len = file
            .read(&mut chunk)
            .map_err(|err| io_error(rel_path, "failed to stream-hash file", &err))?;
        if read_len == 0 {
            break;
        }
        let Some(slice) = chunk.get(..read_len) else {
            return Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "read returned out-of-bounds byte count {read_len} for '{}'",
                    rel_path.as_str()
                ),
            });
        };
        blake3_hasher.update(slice);
        sha256_hasher.update(slice);
    }

    let blake3_full = blake3_hasher.finalize().to_hex().to_string();
    let blake3_8 = blake3_full.get(..8).unwrap_or(&blake3_full).to_owned();
    let sha256_digest = sha256_hasher.finalize();
    let sha256_8 = format_hex_prefix_8(sha256_digest.as_slice());

    Ok(FileDigests {
        blake3_full,
        blake3_8,
        sha256_8,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{
        BINARY_SNIFF_WINDOW_BYTES, ConfinedWorkspace, IO_CHUNK_BYTES, ReadOutcome, compute_digests,
        ensure_writable_path,
    };
    use crate::error::{AxError, AxErrorCode};
    use crate::types::RelPath;

    #[test]
    fn streams_large_utf8_and_computes_consistent_dual_digests()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = ConfinedWorkspace::open(tmp.path())?;

        // Build > 64 KiB UTF-8 payload with a 3-byte CJK character straddling the 8 KiB boundary.
        let mut payload = "a".repeat(BINARY_SNIFF_WINDOW_BYTES.saturating_sub(1));
        payload.push('漢');
        payload.push_str(&"z".repeat(IO_CHUNK_BYTES + 123));

        let target = tmp.path().join("src").join("big.txt");
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(&target, payload.as_bytes())?;

        let rel = RelPath::parse("src/big.txt")?;
        let outcome = ws.read_utf8(&rel)?;
        let expected = compute_digests(payload.as_bytes());

        let ReadOutcome::Utf8Text {
            content,
            blake3_full,
            blake3_8,
            sha256_8,
        } = outcome
        else {
            return Err("expected Utf8Text for valid multi-chunk UTF-8 file".into());
        };

        assert_eq!(content, payload);
        assert_eq!(blake3_full, expected.blake3_full);
        assert_eq!(blake3_8, expected.blake3_8);
        assert_eq!(sha256_8, expected.sha256_8);
        assert_eq!(blake3_8.len(), 8);
        assert_eq!(sha256_8.len(), 8);

        let streamed_digests = ws.file_digests(&rel)?;
        assert_eq!(streamed_digests, Some(expected));
        Ok(())
    }

    #[test]
    fn binary_nul_and_invalid_utf8_are_skipped() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ws = ConfinedWorkspace::open(tmp.path())?;

        let nul_path = tmp.path().join("bin.dat");
        let mut nul_file = std::fs::File::create(&nul_path)?;
        nul_file.write_all(b"ELF\x00binary_payload")?;

        let invalid_utf8_path = tmp.path().join("latin1.txt");
        std::fs::write(&invalid_utf8_path, [0xff_u8, 0xfe_u8, 0xfd_u8])?;

        assert_eq!(
            ws.read_utf8(&RelPath::parse("bin.dat")?)?,
            ReadOutcome::SkippedBinaryOrNonUtf8
        );
        assert_eq!(
            ws.read_utf8(&RelPath::parse("latin1.txt")?)?,
            ReadOutcome::SkippedBinaryOrNonUtf8
        );
        Ok(())
    }

    #[test]
    fn write_barrier_blocks_protected_metadata_case_insensitively()
    -> Result<(), Box<dyn std::error::Error>> {
        for blocked in [
            ".git/hooks/pre-commit",
            ".GIT/config",
            ".jj/repo/store",
            ".hg/dirstate",
            ".aemacs-index/HEAD",
            ".AEMACS-INDEX/tx/foo.journal",
        ] {
            let rel = RelPath::parse(blocked)?;
            let Err(err) = ensure_writable_path(&rel) else {
                return Err(format!("expected ProtectedWorkspaceMetadata for {blocked}").into());
            };
            assert_eq!(err.code(), AxErrorCode::AxErrProtectedMetadata);
            assert_eq!(err.exit_code(), 3);
            assert!(matches!(err, AxError::ProtectedWorkspaceMetadata { .. }));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_leaf_and_intermediate_symlinks_with_exit_3() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::symlink;

        let outside = tempfile::tempdir()?;
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "top-secret")?;

        let workspace_dir = tempfile::tempdir()?;
        let ws = ConfinedWorkspace::open(workspace_dir.path())?;

        // Leaf symlink pointing outside workspace.
        symlink(&secret, workspace_dir.path().join("escape.txt"))?;
        let leaf_err = ws.read_utf8(&RelPath::parse("escape.txt")?);
        let Err(err) = leaf_err else {
            return Err("expected leaf symlink to be rejected".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrConfinement);
        assert_eq!(err.exit_code(), 3);

        // Intermediate directory symlink pointing outside workspace.
        symlink(outside.path(), workspace_dir.path().join("linked_dir"))?;
        let dir_err = ws.read_utf8(&RelPath::parse("linked_dir/secret.txt")?);
        let Err(err) = dir_err else {
            return Err("expected intermediate symlink to be rejected".into());
        };
        assert_eq!(err.code(), AxErrorCode::AxErrConfinement);
        assert_eq!(err.exit_code(), 3);
        Ok(())
    }
}
