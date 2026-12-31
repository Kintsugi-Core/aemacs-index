//! Core deterministic domain types, identifiers, spans, and serialization schemas.

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::AxError;

/// Lossless `u32`-indexed graph node identifier.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct NodeId(pub u32);

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Lossless `u32`-indexed graph community identifier.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct CommunityId(pub u32);

impl fmt::Display for CommunityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// 1-based inclusive line span within a source file.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct LineRange {
    /// First line of the span (1-based, inclusive).
    pub start_line: u32,
    /// Last line of the span (1-based, inclusive; must be `>= start_line`).
    pub end_line: u32,
}

impl LineRange {
    /// Constructs a validated 1-based inclusive [`LineRange`].
    ///
    /// # Errors
    ///
    /// Returns [`AxError::SchemaOrUsageValidation`] if `start_line == 0` or
    /// `end_line < start_line`.
    pub fn new(start_line: u32, end_line: u32) -> Result<Self, AxError> {
        if start_line == 0 || end_line < start_line {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!(
                    "invalid 1-based inclusive line range {start_line}..={end_line}: \
                     expected start_line >= 1 and end_line >= start_line"
                ),
            });
        }
        Ok(Self {
            start_line,
            end_line,
        })
    }

    /// Returns `true` when `start_line >= 1` and `end_line >= start_line`.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.start_line >= 1 && self.end_line >= self.start_line
    }

    /// Returns the number of lines covered by this inclusive range, or `0` if invalid.
    #[must_use]
    pub const fn len_lines(&self) -> u32 {
        if self.is_valid() {
            self.end_line
                .saturating_sub(self.start_line)
                .saturating_add(1)
        } else {
            0
        }
    }

    /// Returns `true` when `line` falls within `start_line..=end_line`.
    #[must_use]
    pub const fn contains_line(&self, line: u32) -> bool {
        line >= self.start_line && line <= self.end_line
    }
}

impl fmt::Display for LineRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.start_line, self.end_line)
    }
}

/// Validated, normalized workspace-relative POSIX path.
///
/// Invariants guaranteed by [`RelPath::parse`] (and fail-closed `Deserialize`):
/// - Non-empty and contains no `NUL` (`'\0'`) bytes.
/// - No leading `'/'` or `'\\'` and no Windows drive/UNC prefix (e.g., `C:`, `\\server`).
/// - Internal `'\\'` separators are normalized to `'/'`.
/// - Trailing `'/'` / `'\\'` separators are stripped without producing an empty path.
/// - Contains no empty internal, `'.'`, or `'..'` path segments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(transparent)]
pub struct RelPath(String);

impl RelPath {
    /// Parses and normalizes a workspace-relative path without touching the filesystem.
    ///
    /// # Security & Confinement
    ///
    /// Rejects absolute paths, UNC prefixes, Windows drive prefixes (e.g., `C:`),
    /// embedded NUL bytes, empty internal segments, and `.` / `..` traversal segments.
    /// Callers enforcing write barriers must additionally check
    /// [`Self::is_protected_metadata`] (performed automatically by
    /// [`crate::fs::ensure_writable_path`]).
    ///
    /// # Complexity / Invariants
    ///
    /// - Single `O(raw.len())` lexical scan with zero filesystem I/O.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::ConfinementViolation`] if `raw` is empty, contains `'\0'`,
    /// starts with `'/'` or `'\\'`, has a Windows drive or UNC prefix, contains any
    /// empty internal segment, or contains any `'.'` or `'..'` path segment.
    pub fn parse(raw: &str) -> Result<Self, AxError> {
        let violation = |reason: &str| AxError::ConfinementViolation {
            path: raw.to_owned(),
            reason: reason.to_owned(),
        };

        if raw.is_empty() {
            return Err(violation("path must not be empty"));
        }
        if raw.contains('\0') {
            return Err(violation("path must not contain NUL bytes"));
        }
        if raw.starts_with('/') || raw.starts_with('\\') {
            return Err(violation("absolute or UNC path is not permitted"));
        }
        if matches!(raw.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()) {
            return Err(violation("Windows drive prefix is not permitted"));
        }

        let trimmed = raw.trim_end_matches(['/', '\\']);
        if trimmed.is_empty() {
            return Err(violation(
                "path must not be empty after trimming separators",
            ));
        }

        let mut normalized = String::with_capacity(trimmed.len());
        for (idx, segment) in trimmed.split(['/', '\\']).enumerate() {
            if segment.is_empty() {
                return Err(violation("empty internal path segment is not permitted"));
            }
            if segment == "." || segment == ".." {
                return Err(violation("'.' and '..' path segments are not permitted"));
            }
            if idx > 0 {
                normalized.push('/');
            }
            normalized.push_str(segment);
        }

        Ok(Self(normalized))
    }

    /// Returns the normalized relative path string using `'/'` separators.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the first path component before any `'/'` separator.
    #[must_use]
    pub fn first_segment(&self) -> &str {
        self.0.split('/').next().unwrap_or(self.0.as_str())
    }

    /// Returns `true` if any path segment names protected VCS or index metadata.
    ///
    /// Inspects all `/`-separated segments (protecting nested submodules and worktrees at any
    /// depth), strips NTFS alternate data stream suffixes (`:...`) and trailing ASCII dots or
    /// spaces, and matches `.git`, `.jj`, `.hg`, `.aemacs-index`, and canonical Windows NTFS
    /// 8.3 short-name aliases (`git~N`, `giXXXX~N`, `jj~N`, `hg~N`, `aemacs~N`, `aeXXXX~N`)
    /// ASCII case-insensitively.
    #[must_use]
    pub fn is_protected_metadata(&self) -> bool {
        self.0.split('/').any(is_protected_metadata_segment)
    }
}

fn is_protected_metadata_segment(seg: &str) -> bool {
    let base = seg.split(':').next().unwrap_or(seg);
    let cleaned = base.trim_end_matches(['.', ' ']);
    cleaned.eq_ignore_ascii_case(".git")
        || cleaned.eq_ignore_ascii_case(".jj")
        || cleaned.eq_ignore_ascii_case(".hg")
        || cleaned.eq_ignore_ascii_case(".aemacs-index")
        || has_ntfs_tilde_digits(cleaned, "git")
        || has_ntfs_hashed_tilde_digits(cleaned, "gi")
        || has_ntfs_tilde_digits(cleaned, "jj")
        || has_ntfs_hashed_tilde_digits(cleaned, "jj")
        || has_ntfs_tilde_digits(cleaned, "hg")
        || has_ntfs_hashed_tilde_digits(cleaned, "hg")
        || has_ntfs_tilde_digits(cleaned, "aemacs")
        || has_ntfs_hashed_tilde_digits(cleaned, "ae")
}

fn has_ascii_digits_only(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn has_ntfs_tilde_digits(cleaned: &str, prefix: &str) -> bool {
    let Some((head, tail)) = cleaned.split_once('~') else {
        return false;
    };
    head.eq_ignore_ascii_case(prefix) && has_ascii_digits_only(tail)
}

fn has_ntfs_hashed_tilde_digits(cleaned: &str, two_char_prefix: &str) -> bool {
    let Some((head, tail)) = cleaned.split_once('~') else {
        return false;
    };
    if head.len() != two_char_prefix.len().saturating_add(4) || !has_ascii_digits_only(tail) {
        return false;
    }
    let Some(lead) = head.get(..two_char_prefix.len()) else {
        return false;
    };
    let Some(hex_part) = head.get(two_char_prefix.len()..) else {
        return false;
    };
    lead.eq_ignore_ascii_case(two_char_prefix) && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

impl<'de> Deserialize<'de> for RelPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl AsRef<str> for RelPath {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported source-code languages with compact `u8` discriminants.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum LanguageId {
    /// Rust (`.rs`).
    Rust = 0,
    /// Clojure / ClojureScript / EDN (`.clj`, `.cljs`, `.cljc`, `.edn`).
    Clojure = 1,
    /// Python (`.py`, `.pyi`).
    Python = 2,
    /// Haskell (`.hs`).
    Haskell = 3,
    /// Go (`.go`).
    Go = 4,
    /// TypeScript (`.ts`).
    TypeScript = 5,
    /// TypeScript with JSX (`.tsx`).
    Tsx = 6,
    /// JavaScript / JSX (`.js`, `.mjs`, `.cjs`, `.jsx`).
    JavaScript = 7,
    /// C (`.c`, `.h`).
    C = 8,
    /// C++ (`.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx`).
    Cpp = 9,
}

impl LanguageId {
    /// Resolves a [`LanguageId`] from a file extension (with or without a leading `'.'`).
    ///
    /// Matching is ASCII case-insensitive. Returns `None` for unknown extensions.
    #[must_use]
    pub fn from_extension(ext: &str) -> Option<Self> {
        let normalized = ext.strip_prefix('.').unwrap_or(ext);
        let mut buf = [0_u8; 4];
        let len = normalized.len();
        if len == 0 || len > buf.len() || !normalized.is_ascii() {
            return None;
        }
        let target = buf.get_mut(..len)?;
        target.copy_from_slice(normalized.as_bytes());
        target.make_ascii_lowercase();

        match &*target {
            b"rs" => Some(Self::Rust),
            b"clj" | b"cljs" | b"cljc" | b"edn" => Some(Self::Clojure),
            b"py" | b"pyi" => Some(Self::Python),
            b"hs" => Some(Self::Haskell),
            b"go" => Some(Self::Go),
            b"ts" => Some(Self::TypeScript),
            b"tsx" => Some(Self::Tsx),
            b"js" | b"mjs" | b"cjs" | b"jsx" => Some(Self::JavaScript),
            b"c" | b"h" => Some(Self::C),
            b"cc" | b"cpp" | b"cxx" | b"hpp" | b"hh" | b"hxx" => Some(Self::Cpp),
            _ => None,
        }
    }

    /// Returns the stable compact `u8` discriminant for binary storage.
    #[must_use]
    pub const fn discriminant_u8(self) -> u8 {
        match self {
            Self::Rust => 0,
            Self::Clojure => 1,
            Self::Python => 2,
            Self::Haskell => 3,
            Self::Go => 4,
            Self::TypeScript => 5,
            Self::Tsx => 6,
            Self::JavaScript => 7,
            Self::C => 8,
            Self::Cpp => 9,
        }
    }
}

/// Structural symbol categories extracted across supported languages.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    /// Free function.
    Function,
    /// Associated or instance method.
    Method,
    /// Record or struct definition.
    Struct,
    /// Algebraic data type or enum definition.
    Enum,
    /// Trait, interface, or typeclass definition.
    Trait,
    /// Trait/interface implementation block.
    Impl,
    /// Type alias or synonym.
    TypeAlias,
    /// Constant or static binding.
    Constant,
    /// Module declaration or file root.
    Module,
    /// Syntactic macro definition.
    Macro,
    /// Namespace declaration.
    Namespace,
    /// Clojure `defn` / function definition.
    Defn,
    /// Clojure `defmacro` definition.
    Defmacro,
    /// Schema or specification definition (e.g., Malli / `clojure.spec`).
    SpecSchema,
    /// Class definition.
    Class,
}

/// Directed edge kinds connecting symbols, modules, and documentation nodes.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[repr(u8)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EdgeKind {
    /// Caller invokes callee.
    Calls = 0,
    /// Symbol references a type.
    UsesType = 1,
    /// Type implements a trait or interface.
    Implements = 2,
    /// Container defines a child symbol.
    Defines = 3,
    /// Module imports another module or symbol.
    Imports = 4,
    /// Documentation or comment references a symbol.
    ReferencesDoc = 5,
}

impl EdgeKind {
    /// Returns the forward and backward chiral traversal weights `(forward, backward)`.
    #[must_use]
    pub const fn chiral_weights(self) -> (f64, f64) {
        match self {
            Self::Calls => (1.00, 0.45),
            Self::UsesType => (0.95, 0.35),
            Self::Implements => (0.85, 0.85),
            Self::Defines => (0.80, 0.60),
            Self::Imports => (0.50, 0.15),
            Self::ReferencesDoc => (0.35, 0.35),
        }
    }

    /// Returns the stable compact `u8` discriminant for binary storage.
    #[must_use]
    pub const fn discriminant_u8(self) -> u8 {
        match self {
            Self::Calls => 0,
            Self::UsesType => 1,
            Self::Implements => 2,
            Self::Defines => 3,
            Self::Imports => 4,
            Self::ReferencesDoc => 5,
        }
    }
}

/// Provenance confidence tier for extracted graph edges.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[repr(u8)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProvenanceTier {
    /// Verified by a semantic `LSP`/`SCIP` indexer (`weight = 1.0`).
    LspVerified = 0,
    /// Extracted purely from syntactic `AST` parsing (`weight = 0.7`).
    AstExtracted = 1,
    /// Inferred from documentation or comment cross-references (`weight = 0.4`).
    DocReferenced = 2,
}

impl ProvenanceTier {
    /// Returns the scalar confidence multiplier for this provenance tier.
    #[must_use]
    pub const fn weight(self) -> f64 {
        match self {
            Self::LspVerified => 1.0,
            Self::AstExtracted => 0.7,
            Self::DocReferenced => 0.4,
        }
    }

    /// Returns the stable compact `u8` discriminant for binary storage.
    #[must_use]
    pub const fn discriminant_u8(self) -> u8 {
        match self {
            Self::LspVerified => 0,
            Self::AstExtracted => 1,
            Self::DocReferenced => 2,
        }
    }
}

/// Incremental capability delivery wave label.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryWave {
    /// Initial core foundation wave.
    Wave1,
    /// Secondary expansion wave.
    Wave2,
    /// Advanced capability wave.
    Wave3,
}

/// Trust posture governing external `LSP` / semantic-indexer execution.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LspTrustMode {
    /// External language servers are not trusted to execute arbitrary code (default).
    #[default]
    Untrusted,
    /// External language servers are explicitly trusted by the caller.
    Trusted,
}

#[cfg(test)]
mod tests {
    use super::{
        CommunityId, DeliveryWave, EdgeKind, LanguageId, LineRange, LspTrustMode, NodeId,
        ProvenanceTier, RelPath, SymbolKind,
    };

    #[test]
    fn rel_path_rejects_invalid_and_escaping_paths() {
        let invalid = [
            "",
            "/etc/passwd",
            "../outside.rs",
            "a/../../b",
            r"C:\Windows",
            "c:/windows",
            "D:",
            r"\\server\share",
            "foo\0bar",
            ".",
            "a/./b",
            "a//b",
            "///",
        ];

        for raw in invalid {
            let result = RelPath::parse(raw);
            assert!(result.is_err(), "expected RelPath::parse({raw:?}) to fail");
            if let Err(err) = result {
                assert_eq!(err.exit_code(), 3, "unexpected exit code for {raw:?}");
            }
        }
    }

    #[test]
    fn rel_path_normalizes_and_detects_protected_metadata() -> Result<(), Box<dyn std::error::Error>>
    {
        let normalized = RelPath::parse(r"src\foo\bar.rs/")?;
        assert_eq!(normalized.as_str(), "src/foo/bar.rs");
        assert_eq!(normalized.first_segment(), "src");
        assert!(!normalized.is_protected_metadata());

        let protected = [
            ".git/hooks/pre-commit",
            ".GIT/config",
            "subcrate/.git/hooks/post-checkout",
            "a/b/.Git/config",
            ".git./hooks/post-checkout",
            ".git   ./config",
            ".git::$INDEX_ALLOCATION/hooks/post-checkout",
            "GIT~1/hooks/post-checkout",
            "gi7e29~1/config",
            ".jj/repo",
            "JJ~1/repo",
            ".hg/hgrc",
            "HG~2/hgrc",
            ".aemacs-index/HEAD",
            ".AEMACS-INDEX/cache",
            "AEMACS~1/tx/test",
            "ae1a2b~1/tx/test",
        ];
        for raw in protected {
            let path = RelPath::parse(raw)?;
            assert!(
                path.is_protected_metadata(),
                "expected protected metadata flag for {raw:?}"
            );
        }

        let allowed = [
            ".gitignore",
            ".gitmodules",
            ".github/workflows/ci.yml",
            "src/git_helper.rs",
            "crates/aemacs-index/src/lib.rs",
        ];
        for raw in allowed {
            let path = RelPath::parse(raw)?;
            assert!(
                !path.is_protected_metadata(),
                "did not expect protected metadata flag for {raw:?}"
            );
        }

        let deserialized_err: Result<RelPath, _> = serde_json::from_str("\"../escape.rs\"");
        assert!(deserialized_err.is_err());

        let json = serde_json::to_string(&normalized)?;
        assert_eq!(json, "\"src/foo/bar.rs\"");
        let roundtrip: RelPath = serde_json::from_str(&json)?;
        assert_eq!(roundtrip, normalized);
        Ok(())
    }

    #[test]
    fn line_range_validates_inclusive_bounds() -> Result<(), Box<dyn std::error::Error>> {
        assert!(LineRange::new(0, 1).is_err());
        assert!(LineRange::new(5, 4).is_err());

        let range = LineRange::new(3, 7)?;
        assert!(range.is_valid());
        assert_eq!(range.len_lines(), 5);
        assert!(range.contains_line(3));
        assert!(range.contains_line(7));
        assert!(!range.contains_line(2));
        assert!(!range.contains_line(8));
        assert_eq!(range.to_string(), "3:7");
        Ok(())
    }

    #[test]
    fn enums_and_ids_match_contract() -> Result<(), serde_json::Error> {
        assert_eq!(NodeId(7).to_string(), "7");
        assert_eq!(CommunityId(3).to_string(), "3");
        assert_eq!(LspTrustMode::default(), LspTrustMode::Untrusted);

        let exts = [
            (".rs", Some(LanguageId::Rust)),
            ("RS", Some(LanguageId::Rust)),
            ("clj", Some(LanguageId::Clojure)),
            (".edn", Some(LanguageId::Clojure)),
            ("pyi", Some(LanguageId::Python)),
            ("hs", Some(LanguageId::Haskell)),
            ("go", Some(LanguageId::Go)),
            ("ts", Some(LanguageId::TypeScript)),
            ("tsx", Some(LanguageId::Tsx)),
            ("mjs", Some(LanguageId::JavaScript)),
            ("h", Some(LanguageId::C)),
            ("hxx", Some(LanguageId::Cpp)),
            ("unknown", None),
            ("", None),
        ];
        for (ext, expected) in exts {
            assert_eq!(LanguageId::from_extension(ext), expected, "ext={ext:?}");
        }

        assert_eq!(LanguageId::Rust.discriminant_u8(), 0);
        assert_eq!(LanguageId::Cpp.discriminant_u8(), 9);
        assert_eq!(EdgeKind::Calls.chiral_weights(), (1.00, 0.45));
        assert_eq!(EdgeKind::UsesType.chiral_weights(), (0.95, 0.35));
        assert_eq!(EdgeKind::Implements.chiral_weights(), (0.85, 0.85));
        assert_eq!(EdgeKind::Defines.chiral_weights(), (0.80, 0.60));
        assert_eq!(EdgeKind::Imports.chiral_weights(), (0.50, 0.15));
        assert_eq!(EdgeKind::ReferencesDoc.chiral_weights(), (0.35, 0.35));
        assert!((ProvenanceTier::LspVerified.weight() - 1.0).abs() < f64::EPSILON);
        assert!((ProvenanceTier::AstExtracted.weight() - 0.7).abs() < f64::EPSILON);
        assert!((ProvenanceTier::DocReferenced.weight() - 0.4).abs() < f64::EPSILON);

        assert_eq!(serde_json::to_string(&EdgeKind::UsesType)?, "\"USES_TYPE\"");
        assert_eq!(
            serde_json::to_string(&ProvenanceTier::LspVerified)?,
            "\"LSP_VERIFIED\""
        );
        assert_eq!(
            serde_json::to_string(&SymbolKind::SpecSchema)?,
            "\"spec_schema\""
        );
        assert_eq!(serde_json::to_string(&DeliveryWave::Wave2)?, "\"wave2\"");
        Ok(())
    }
}
