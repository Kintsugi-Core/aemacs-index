//! Safe, zero-`unsafe` nine-language-family `tree-sitter` grammar registry and
//! thread-local parser pool.

use std::cell::RefCell;
use std::sync::OnceLock;

use tree_sitter::{Language, Parser, Tree};
use tree_sitter_language::LanguageFn;

use crate::error::AxError;
use crate::types::LanguageId;

/// Canonical ordered list of all 10 supported [`LanguageId`] variants across
/// the 9 compiled grammar families.
pub const ALL_LANGUAGES: [LanguageId; 10] = [
    LanguageId::Rust,
    LanguageId::Clojure,
    LanguageId::Python,
    LanguageId::Haskell,
    LanguageId::Go,
    LanguageId::TypeScript,
    LanguageId::Tsx,
    LanguageId::JavaScript,
    LanguageId::C,
    LanguageId::Cpp,
];

const LANGUAGE_SLOT_COUNT: usize = ALL_LANGUAGES.len();

/// Cached deterministic `BLAKE3`-derived ABI epoch across runtime and grammars.
static GRAMMAR_ABI_EPOCH: OnceLock<u32> = OnceLock::new();

thread_local! {
    /// Per-thread reusable parser pool indexed by [`LanguageId::discriminant_u8`].
    ///
    /// Parsers are temporarily taken out of their slot while a callback executes so
    /// re-entrant calls on the same thread never trigger a `RefCell` borrow panic.
    static THREAD_PARSERS: RefCell<[Option<Parser>; LANGUAGE_SLOT_COUNT]> =
        const { RefCell::new([const { None }; LANGUAGE_SLOT_COUNT]) };
}

/// RAII guard returning a borrowed [`Parser`] back to its thread-local slot on drop.
struct PooledParserGuard {
    slot: usize,
    parser: Option<Parser>,
}

impl PooledParserGuard {
    fn acquire(lang: LanguageId) -> Result<Self, AxError> {
        let slot = usize::from(lang.discriminant_u8());
        let existing = THREAD_PARSERS.with(|cell| {
            cell.try_borrow_mut()
                .ok()
                .and_then(|mut pool| pool.get_mut(slot).and_then(Option::take))
        });

        let mut parser = if let Some(p) = existing {
            p
        } else {
            let mut fresh = Parser::new();
            let ts_lang = language(lang);
            fresh
                .set_language(&ts_lang)
                .map_err(|err| AxError::InternalIoOrIndexError {
                    message: format!("failed to load tree-sitter grammar for {lang:?}: {err}"),
                })?;
            fresh
        };

        parser.reset();
        Ok(Self {
            slot,
            parser: Some(parser),
        })
    }

    fn parser_mut(&mut self) -> Result<&mut Parser, AxError> {
        self.parser
            .as_mut()
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: "thread-local tree-sitter parser slot unexpectedly empty".to_owned(),
            })
    }
}

impl Drop for PooledParserGuard {
    fn drop(&mut self) {
        if let Some(parser) = self.parser.take() {
            let slot = self.slot;
            let _ = THREAD_PARSERS.try_with(|cell| {
                if let Ok(mut pool) = cell.try_borrow_mut()
                    && let Some(entry) = pool.get_mut(slot)
                    && entry.is_none()
                {
                    *entry = Some(parser);
                }
            });
        }
    }
}

/// Returns the safe [`LanguageFn`] descriptor for the given [`LanguageId`].
///
/// Uses the compiled grammar constants directly with zero `unsafe` code.
#[must_use]
pub const fn language_fn(lang: LanguageId) -> LanguageFn {
    match lang {
        LanguageId::Rust => tree_sitter_rust::LANGUAGE,
        LanguageId::Clojure => tree_sitter_clojure_orchard::LANGUAGE,
        LanguageId::Python => tree_sitter_python::LANGUAGE,
        LanguageId::Haskell => tree_sitter_haskell::LANGUAGE,
        LanguageId::Go => tree_sitter_go::LANGUAGE,
        LanguageId::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
        LanguageId::Tsx => tree_sitter_typescript::LANGUAGE_TSX,
        LanguageId::JavaScript => tree_sitter_javascript::LANGUAGE,
        LanguageId::C => tree_sitter_c::LANGUAGE,
        LanguageId::Cpp => tree_sitter_cpp::LANGUAGE,
    }
}

/// Instantiates the safe [`tree_sitter::Language`] for `lang`.
#[must_use]
pub fn language(lang: LanguageId) -> Language {
    Language::from(language_fn(lang))
}

/// Computes a deterministic 32-bit epoch fingerprint combining
/// [`tree_sitter::LANGUAGE_VERSION`] and every registered grammar's ABI version
/// and node-kind table size.
///
/// Downstream caches (e.g., `.axb`) embed this epoch so any runtime or grammar
/// upgrade deterministically invalidates stale syntax artifacts.
#[must_use]
pub fn grammar_abi_epoch() -> u32 {
    *GRAMMAR_ABI_EPOCH.get_or_init(|| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aemacs-index::syntax::grammar_abi_epoch::v1");
        let runtime_ver = u64::try_from(tree_sitter::LANGUAGE_VERSION).unwrap_or(u64::MAX);
        hasher.update(&runtime_ver.to_le_bytes());

        for lang in ALL_LANGUAGES {
            let ts_lang = language(lang);
            let abi_ver = u64::try_from(ts_lang.abi_version()).unwrap_or(u64::MAX);
            let node_kinds = u64::try_from(ts_lang.node_kind_count()).unwrap_or(u64::MAX);
            hasher.update(&[lang.discriminant_u8()]);
            hasher.update(&abi_ver.to_le_bytes());
            hasher.update(&node_kinds.to_le_bytes());
        }

        let digest = hasher.finalize();
        let bytes = digest.as_bytes();
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    })
}

/// Executes `f` with a thread-local [`tree_sitter::Parser`] pre-configured for
/// `lang`.
///
/// The parser is reset prior to invoking `f` and returned to the thread-local
/// pool when `f` completes. Re-entrant invocations on the same thread safely
/// allocate an ephemeral parser instead of panicking.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] if the underlying grammar cannot
/// be bound to the `tree-sitter` runtime (for example, due to an incompatible
/// ABI version).
pub fn with_parser<R>(lang: LanguageId, f: impl FnOnce(&mut Parser) -> R) -> Result<R, AxError> {
    let mut guard = PooledParserGuard::acquire(lang)?;
    let parser = guard.parser_mut()?;
    Ok(f(parser))
}

/// Parses an in-memory UTF-8 source buffer into a [`tree_sitter::Tree`] using
/// the thread-local parser pool.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] if parser initialization fails
/// or if `tree-sitter` declines to produce a syntax tree.
pub fn parse_tree(lang: LanguageId, source: &str) -> Result<Tree, AxError> {
    let maybe_tree = with_parser(lang, |parser| parser.parse(source, None))?;
    maybe_tree.ok_or_else(|| AxError::InternalIoOrIndexError {
        message: format!("tree-sitter parser returned no tree for {lang:?}"),
    })
}

#[cfg(test)]
mod tests {
    use super::{ALL_LANGUAGES, grammar_abi_epoch, language, parse_tree, with_parser};
    use crate::types::LanguageId;

    #[test]
    fn all_ten_grammars_load_and_report_compatible_abi() -> Result<(), Box<dyn std::error::Error>> {
        let epoch_first = grammar_abi_epoch();
        let epoch_second = grammar_abi_epoch();
        assert_eq!(epoch_first, epoch_second);
        assert_ne!(epoch_first, 0);

        for lang in ALL_LANGUAGES {
            let ts_lang = language(lang);
            assert!(
                ts_lang.abi_version() >= tree_sitter::MIN_COMPATIBLE_LANGUAGE_VERSION,
                "grammar {lang:?} ABI version {} below runtime minimum",
                ts_lang.abi_version()
            );
            assert!(ts_lang.node_kind_count() > 0);
            let tree = parse_tree(lang, "")?;
            assert!(!tree.root_node().has_error());
        }
        Ok(())
    }

    #[test]
    fn reentrant_with_parser_does_not_panic() -> Result<(), Box<dyn std::error::Error>> {
        let nested_ok = with_parser(LanguageId::Rust, |outer| {
            let outer_tree = outer.parse("fn outer() {}", None);
            let inner_result = with_parser(LanguageId::Rust, |inner| {
                inner.parse("fn inner() {}", None).is_some()
            });
            outer_tree.is_some() && matches!(inner_result, Ok(true))
        })?;
        assert!(nested_ok);
        Ok(())
    }
}
