//! Multi-language `tree-sitter` grammar registry, error-tolerant `AST`
//! extraction, and zero-error re-parseable skeleton projection.
//!
//! Serves both the internal `aemacs-index` indexing pipeline and zero-duplication
//! upstream embedding via `aemacs_index::syntax`.
//!
//! # Complexity / Invariants
//!
//! - Supports all 10 [`crate::LanguageId`] variants in [`ALL_LANGUAGES`] using
//!   thread-local pooled `tree-sitter` parsers via [`with_parser`] (zero cross-thread lock
//!   contention under `rayon`).
//! - For every syntactically clean source file, [`project_skeleton`] produces a
//!   [`ProjectedFile::skeleton_text`] that re-parses with `0` `ERROR` and `0` `MISSING` nodes.
//!
//! # Examples
//!
//! In-memory zero-error skeleton projection across Rust and Clojure snippets:
//!
//! ```
//! use aemacs_index::syntax::{project_skeleton, with_parser};
//! use aemacs_index::LanguageId;
//!
//! let rust_src = "pub fn add(a: u32, b: u32) -> u32 {\n    let sum = a + b;\n    sum\n}\n";
//! let rust_proj = project_skeleton(rust_src, LanguageId::Rust)?;
//! assert!(!rust_proj.has_syntax_errors);
//! assert!(rust_proj.skeleton_text.contains("pub fn add"));
//! let rust_reparsed = with_parser(LanguageId::Rust, |p| p.parse(&rust_proj.skeleton_text, None))?
//!     .ok_or("rust skeleton re-parse returned None")?;
//! assert!(!rust_reparsed.root_node().has_error());
//!
//! let clj_src = "(ns demo.core)\n\n(defn greet [who]\n  (str \"hi \" who))\n";
//! let clj_proj = project_skeleton(clj_src, LanguageId::Clojure)?;
//! assert!(!clj_proj.has_syntax_errors);
//! assert!(clj_proj.skeleton_text.contains("defn greet"));
//! let clj_reparsed = with_parser(LanguageId::Clojure, |p| p.parse(&clj_proj.skeleton_text, None))?
//!     .ok_or("clojure skeleton re-parse returned None")?;
//! assert!(!clj_reparsed.root_node().has_error());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod ast;
pub mod registry;
pub mod skeleton;

pub use ast::{
    AstSymbolNode, ParseOptions, ParsedFile, RawReference, SyntaxDiagnostic, parse_ast,
    parse_source,
};
pub use registry::{
    ALL_LANGUAGES, grammar_abi_epoch, language, language_fn, parse_tree, with_parser,
};
pub use skeleton::{ProjectedFile, project_skeleton};

#[cfg(test)]
mod tests {
    use rayon::prelude::*;

    use super::{
        ALL_LANGUAGES, AstSymbolNode, ParseOptions, parse_ast, parse_source, parse_tree,
        project_skeleton, with_parser,
    };
    use crate::types::{EdgeKind, LanguageId, LineRange, ProvenanceTier, SymbolKind};

    fn assert_reparse_zero_errors(
        lang: LanguageId,
        skeleton: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let reparsed = with_parser(lang, |parser| parser.parse(skeleton, None))?
            .ok_or("re-parse returned None")?;
        let root = reparsed.root_node();
        assert!(
            !root.has_error(),
            "re-parsed {lang:?} skeleton contained ERROR/MISSING nodes!\n--- SKELETON ---\n{skeleton}\n--- SEXP ---\n{}",
            root.to_sexp()
        );
        Ok(())
    }

    fn find_symbol<'a>(symbols: &'a [AstSymbolNode], name: &str) -> Option<&'a AstSymbolNode> {
        for sym in symbols {
            if sym.name == name {
                return Some(sym);
            }
            if let Some(child) = find_symbol(&sym.children, name) {
                return Some(child);
            }
        }
        None
    }

    #[test]
    fn rust_multi_construct_ast_and_skeleton() -> Result<(), Box<dyn std::error::Error>> {
        let src = r"use std::collections::BTreeMap;

/// Configuration for the forge engine — café naïve 🦀.
#[derive(Debug, Clone)]
pub struct ForgeConfig<'a> {
    pub label: &'a str,
    pub max_heat: u32,
}

/// Domain error returned by forge operations.
pub enum ForgeError {
    Overheated,
}

pub trait Smelter {
    fn heat_level(&self) -> u32;
}

impl Smelter for ForgeConfig<'_> {
    /// Returns the configured maximum heat.
    pub fn heat_level(&self) -> u32 {
        let base = self.max_heat;
        let bonus = base.saturating_add(10);
        bonus
    }
}

/// Runs a forging cycle and returns the resulting report.
#[must_use]
pub fn run_forge<'a>(cfg: &'a ForgeConfig<'a>) -> Result<BTreeMap<String, u32>, ForgeError> {
    let mut map = BTreeMap::new();
    let heat = cfg.heat_level();
    map.insert(cfg.label.to_owned(), heat);
    if heat > 1000 {
        return Err(ForgeError::Overheated);
    }
    Ok(map)
}
";

        let proj = project_skeleton(src, LanguageId::Rust)?;
        assert!(!proj.has_syntax_errors);
        assert_eq!(
            proj.syntax_errors,
            Vec::<crate::syntax::ast::SyntaxDiagnostic>::new()
        );
        assert_reparse_zero_errors(LanguageId::Rust, &proj.skeleton_text)?;

        assert!(proj.skeleton_text.contains("pub struct ForgeConfig<'a>"));
        assert!(proj.skeleton_text.contains("pub enum ForgeError"));
        assert!(proj.skeleton_text.contains("/// Runs a forging cycle"));
        assert!(proj.skeleton_text.contains("{ /* body: L"));
        assert!(
            !proj
                .skeleton_text
                .contains("return Err(ForgeError::Overheated)")
        );
        assert!(proj.skeleton_tokens < proj.raw_tokens);

        let run_fn = find_symbol(&proj.symbols, "run_forge").ok_or("missing run_forge")?;
        assert_eq!(run_fn.kind, SymbolKind::Function);
        assert_eq!(run_fn.visibility.as_deref(), Some("pub"));
        assert!(run_fn.attributes.iter().any(|a| a.contains("must_use")));
        assert!(
            run_fn
                .docstring
                .as_deref()
                .is_some_and(|d| d.contains("forging cycle"))
        );
        // Signature Type Closure checks
        assert!(run_fn.references.iter().any(|r| {
            r.target_name == "ForgeConfig"
                && r.kind == EdgeKind::UsesType
                && r.tier == ProvenanceTier::AstExtracted
        }));
        assert!(
            run_fn
                .references
                .iter()
                .any(|r| { r.target_name == "ForgeError" && r.kind == EdgeKind::UsesType })
        );
        assert!(
            proj.references
                .iter()
                .any(|r| r.target_name == "Smelter" && r.kind == EdgeKind::Implements)
        );
        assert!(
            proj.references
                .iter()
                .any(|r| r.target_name.contains("BTreeMap") && r.kind == EdgeKind::Imports)
        );

        let contract_skel = proj.to_file_skeleton_record("src/forge.rs".to_owned());
        assert_eq!(contract_skel.language, LanguageId::Rust);
        assert!(!contract_skel.has_syntax_errors);
        Ok(())
    }

    const CLOJURE_FIXTURE: &str = r#"(ns kintsugi.forge.core
  "Core forging pipeline in Clojure."
  (:require [clojure.spec.alpha :as s]
            [malli.core :as m]))

(s/def ::temperature pos-int?)

(def VesselSchema
  [:map
   [:id :uuid]
   [:heat :int]])

(defprotocol Smeltable
  "Protocol for metallic vessels."
  (melt [this target-temp] "Melts the vessel."))

(defrecord IronVessel [id heat]
  Smeltable
  (melt [this target-temp]
    (assoc this :heat target-temp)))

(defmulti dispatch-alloy :kind)

(defmethod dispatch-alloy :steel [alloy]
  (let [temp (:temp alloy)
        scaled (* temp 2)]
    (assoc alloy :scaled scaled)))

(defmacro with-forge
  "Executes body inside a forge context."
  [binding & body]
  `(let ~binding
     ~@body))

(defn ^:private ^String format-alloy
  "Formats an alloy label — naïve UTF-8."
  {:added "1.0"}
  [^IronVessel vessel]
  (let [id (:id vessel)
        heat (:heat vessel)]
    (str id ":" heat)))

(defn- helper-sum [x y] (+ x y))

(defn multi-calc
  "Multi-arity calculator."
  ([x] (inc x))
  ([x y]
   (let [s (+ x y)]
     (* s 2))))
"#;

    #[test]
    fn clojure_tier1_fidelity_and_mandatory_newline_skeleton()
    -> Result<(), Box<dyn std::error::Error>> {
        let proj = project_skeleton(CLOJURE_FIXTURE, LanguageId::Clojure)?;
        assert!(!proj.has_syntax_errors);
        assert_reparse_zero_errors(LanguageId::Clojure, &proj.skeleton_text)?;

        // Mandatory newline after `;;` stub comment before closing `)`
        assert!(proj.skeleton_text.contains(";; body: L"));
        assert!(proj.skeleton_text.contains("\n  nil)"));
        // Retained contracts: ns, s/def, Malli schema, defprotocol, defrecord, docstrings, attr-map
        assert!(proj.skeleton_text.contains("(ns kintsugi.forge.core"));
        assert!(
            proj.skeleton_text
                .contains("(s/def ::temperature pos-int?)")
        );
        assert!(proj.skeleton_text.contains("[:id :uuid]"));
        assert!(proj.skeleton_text.contains("(defprotocol Smeltable"));
        assert!(
            proj.skeleton_text
                .contains("(defrecord IronVessel [id heat]")
        );
        assert!(proj.skeleton_text.contains("{:added \"1.0\"}"));
        assert!(proj.skeleton_text.contains("\"Multi-arity calculator.\""));
        assert!(!proj.skeleton_text.contains("(assoc alloy :scaled scaled)"));

        // Verify Tier-1 symbol extraction
        let ns_sym = find_symbol(&proj.symbols, "kintsugi.forge.core").ok_or("missing ns")?;
        assert_eq!(ns_sym.kind, SymbolKind::Namespace);
        assert!(
            ns_sym
                .references
                .iter()
                .any(|r| r.target_name == "clojure.spec.alpha" && r.kind == EdgeKind::Imports)
        );

        let spec_sym = find_symbol(&proj.symbols, "::temperature").ok_or("missing s/def")?;
        assert_eq!(spec_sym.kind, SymbolKind::SpecSchema);

        let malli_sym = find_symbol(&proj.symbols, "VesselSchema").ok_or("missing Malli schema")?;
        assert_eq!(malli_sym.kind, SymbolKind::SpecSchema);

        let fmt_sym = find_symbol(&proj.symbols, "format-alloy").ok_or("missing format-alloy")?;
        assert_eq!(fmt_sym.kind, SymbolKind::Defn);
        assert_eq!(fmt_sym.visibility.as_deref(), Some("private"));
        assert_eq!(fmt_sym.qualified_name, "kintsugi.forge.core/format-alloy");
        assert!(
            fmt_sym
                .docstring
                .as_deref()
                .is_some_and(|d| d.contains("Formats an alloy"))
        );
        assert!(
            fmt_sym
                .references
                .iter()
                .any(|r| r.target_name == "IronVessel" && r.kind == EdgeKind::UsesType)
        );

        let helper_sym = find_symbol(&proj.symbols, "helper-sum").ok_or("missing helper-sum")?;
        assert_eq!(helper_sym.visibility.as_deref(), Some("private"));

        let macro_sym = find_symbol(&proj.symbols, "with-forge").ok_or("missing with-forge")?;
        assert_eq!(macro_sym.kind, SymbolKind::Defmacro);

        let proto_sym = find_symbol(&proj.symbols, "Smeltable").ok_or("missing Smeltable")?;
        assert_eq!(proto_sym.kind, SymbolKind::Trait);
        assert!(find_symbol(&proj.symbols, "melt").is_some());

        let rec_sym = find_symbol(&proj.symbols, "IronVessel").ok_or("missing IronVessel")?;
        assert_eq!(rec_sym.kind, SymbolKind::Struct);
        assert!(
            rec_sym
                .references
                .iter()
                .any(|r| r.target_name == "Smeltable" && r.kind == EdgeKind::Implements)
        );

        assert!(find_symbol(&proj.symbols, "dispatch-alloy").is_some());
        assert!(find_symbol(&proj.symbols, "dispatch-alloy :steel").is_some());
        Ok(())
    }

    #[test]
    fn python_indentation_and_docstring_preservation() -> Result<(), Box<dyn std::error::Error>> {
        let src = r#"from dataclasses import dataclass
from typing import Optional

@dataclass
class AlloySpec:
    """Alloy specification record."""
    name: str
    density: float

    @property
    def summary(self) -> str:
        """Returns a formatted alloy summary."""
        label = self.name.upper()
        return f"{label}:{self.density}"

    def only_docstring(self) -> None:
        """Abstract placeholder."""

def calculate_mass(spec: AlloySpec, volume: float) -> Optional[float]:
    """Calculates mass from spec density and volume."""
    if volume <= 0.0:
        return None
    result = spec.density * volume
    return result

def inline_add(a: int, b: int) -> int: return a + b
"#;

        let proj = project_skeleton(src, LanguageId::Python)?;
        assert!(!proj.has_syntax_errors);
        assert_reparse_zero_errors(LanguageId::Python, &proj.skeleton_text)?;

        assert!(
            proj.skeleton_text
                .contains("\"\"\"Returns a formatted alloy summary.\"\"\"")
        );
        assert!(
            proj.skeleton_text
                .contains("\"\"\"Calculates mass from spec density and volume.\"\"\"")
        );
        assert!(proj.skeleton_text.contains("        ...  # body: L"));
        assert!(proj.skeleton_text.contains("    ...  # body: L"));
        assert!(proj.skeleton_text.contains("@dataclass"));
        assert!(proj.skeleton_text.contains("@property"));
        assert!(
            !proj
                .skeleton_text
                .contains("result = spec.density * volume")
        );

        let calc = find_symbol(&proj.symbols, "calculate_mass").ok_or("missing calculate_mass")?;
        assert_eq!(calc.kind, SymbolKind::Function);
        assert!(
            calc.docstring
                .as_deref()
                .is_some_and(|d| d.contains("Calculates mass"))
        );
        assert!(
            calc.references
                .iter()
                .any(|r| r.target_name == "AlloySpec" && r.kind == EdgeKind::UsesType)
        );
        Ok(())
    }

    #[test]
    fn haskell_offside_layout_guards_and_where() -> Result<(), Box<dyn std::error::Error>> {
        let src = r#"module Forge.Core (Alloy(..), classify, computeTotal) where

import Data.List (foldl')

data Alloy = Iron Int | Steel Int String
  deriving (Eq, Show)

class Measurable a where
  measure :: a -> Int

instance Measurable Alloy where
  measure (Iron n) =
    let doubled = n * 2
    in doubled + 1
  measure (Steel n _) = n

-- | Classifies alloy strength using guards.
classify :: Alloy -> String
classify a
  | measure a > 100 = "heavy"
  | otherwise       = "light"

computeTotal :: [Alloy] -> Int
computeTotal xs = foldl' step 0 xs
  where
    step acc item = acc + measure item
"#;

        let proj = project_skeleton(src, LanguageId::Haskell)?;
        assert!(!proj.has_syntax_errors);
        assert_reparse_zero_errors(LanguageId::Haskell, &proj.skeleton_text)?;

        assert!(proj.skeleton_text.contains("module Forge.Core"));
        assert!(
            proj.skeleton_text
                .contains("data Alloy = Iron Int | Steel Int String")
        );
        assert!(proj.skeleton_text.contains("classify :: Alloy -> String"));
        assert!(proj.skeleton_text.contains("= undefined -- body: L"));
        assert!(!proj.skeleton_text.contains("let doubled = n * 2"));
        assert!(!proj.skeleton_text.contains("step acc item"));

        let classify = find_symbol(&proj.symbols, "classify").ok_or("missing classify")?;
        assert!(classify.signature.contains("Alloy -> String"));
        assert!(
            classify
                .references
                .iter()
                .any(|r| r.target_name == "Alloy" && r.kind == EdgeKind::UsesType)
        );
        Ok(())
    }

    fn assert_brace_family_fixtures(
        fixtures: &[(LanguageId, &str, &str)],
    ) -> Result<(), Box<dyn std::error::Error>> {
        for &(lang, src, expected_sym) in fixtures {
            let proj = project_skeleton(src, lang)?;
            assert!(
                !proj.has_syntax_errors,
                "unexpected syntax errors for {lang:?}: {:?}",
                proj.syntax_errors
            );
            assert_reparse_zero_errors(lang, &proj.skeleton_text)?;
            assert!(
                proj.skeleton_text.contains("{ /* body: L"),
                "expected brace body stub for {lang:?}:\n{}",
                proj.skeleton_text
            );
            assert!(
                find_symbol(&proj.symbols, expected_sym).is_some(),
                "expected symbol '{expected_sym}' in {lang:?}, found: {:?}",
                proj.symbols.iter().map(|s| &s.name).collect::<Vec<_>>()
            );
        }
        Ok(())
    }

    #[test]
    fn go_ts_tsx_js_reparse_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        let fixtures: [(LanguageId, &str, &str); 4] = [
            (
                LanguageId::Go,
                r#"package forge

import "fmt"

type Ingot struct {
    Weight int
}

// Describe formats the ingot details.
func (i *Ingot) Describe(prefix string) string {
    msg := fmt.Sprintf("%s:%d", prefix, i.Weight)
    return msg
}

func Smelt(input Ingot) Ingot {
    next := input.Weight + 1
    return Ingot{Weight: next}
}
"#,
                "Smelt",
            ),
            (
                LanguageId::TypeScript,
                r#"import { Metrics } from "./metrics";

export interface ForgePlan {
    readonly targetTemp: number;
}

export class Furnace {
    /** Starts heating to the plan target. */
    heat(plan: ForgePlan): Metrics {
        const delta = plan.targetTemp - 20;
        return { delta } as unknown as Metrics;
    }
}

export const computeDelta = (plan: ForgePlan): number => {
    const base = 20;
    return plan.targetTemp - base;
};
"#,
                "Furnace",
            ),
            (
                LanguageId::Tsx,
                r#"import React from "react";

export interface BadgeProps {
    label: string;
    heat: number;
}

export function HeatBadge(props: BadgeProps): React.ReactElement {
    const text = `${props.label}: ${props.heat}`;
    return <span className="heat">{text}</span>;
}
"#,
                "HeatBadge",
            ),
            (
                LanguageId::JavaScript,
                r#"import { render } from "react-dom";

/** Formats a JSX heat badge. */
export function StatusCard({ title, count }) {
    const doubled = count * 2;
    return (
        <section>
            <h1>{title}</h1>
            <p>{doubled}</p>
        </section>
    );
}
"#,
                "StatusCard",
            ),
        ];

        assert_brace_family_fixtures(&fixtures)?;
        assert_eq!(ALL_LANGUAGES.len(), 10);
        Ok(())
    }

    #[test]
    fn c_and_cpp_reparse_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        let fixtures: [(LanguageId, &str, &str); 2] = [
            (
                LanguageId::C,
                r"#include <stdint.h>

typedef struct AlloyHeader {
    uint32_t magic;
    uint32_t length;
} AlloyHeader;

uint32_t checksum_header(const AlloyHeader *hdr);

/** Computes a simple header checksum. */
uint32_t checksum_header(const AlloyHeader *hdr) {
    uint32_t sum = hdr->magic ^ hdr->length;
    return sum + 42U;
}
",
                "checksum_header",
            ),
            (
                LanguageId::Cpp,
                r"#include <string>

namespace forge {

struct Reading {
    int temp;
};

template <typename T>
class Sensor {
public:
    T read_value(const Reading& r) const {
        int adjusted = r.temp + 1;
        return static_cast<T>(adjusted);
    }
};

} // namespace forge
",
                "Sensor",
            ),
        ];

        assert_brace_family_fixtures(&fixtures)
    }

    #[test]
    fn broken_syntax_unclosed_delimiters_recover_gracefully()
    -> Result<(), Box<dyn std::error::Error>> {
        let broken_cases: [(LanguageId, &str, &str); 4] = [
            (
                LanguageId::Rust,
                r"pub fn valid_before(x: u32) -> u32 {
    x + 1
}

pub fn broken_unclosed(y: u32) -> u32 {
    let z = (y + 2;
",
                "valid_before",
            ),
            (
                LanguageId::Clojure,
                r"(defn healthy [x]
  (+ x 1))

(defn unclosed-fn [y]
  (let [z (+ y 1)
",
                "healthy",
            ),
            (
                LanguageId::Python,
                r"def ok_fn(x: int) -> int:
    return x + 1

def broken_fn(a, b:
    return a +
",
                "ok_fn",
            ),
            (
                LanguageId::TypeScript,
                r"export function intact(x: number): number {
    return x * 2;
}

export function broken(a: number {
    return a +
",
                "intact",
            ),
        ];

        for (lang, src, expected_valid_sibling) in broken_cases {
            let proj = project_skeleton(src, lang)?;
            assert!(
                proj.has_syntax_errors,
                "expected has_syntax_errors == true for broken {lang:?}"
            );
            assert!(
                !proj.syntax_errors.is_empty(),
                "expected non-empty syntax diagnostics for broken {lang:?}"
            );
            for diag in &proj.syntax_errors {
                assert!(diag.start_line >= 1);
                assert!(diag.start_col >= 1);
                assert!(diag.end_line >= diag.start_line);
            }
            assert!(
                find_symbol(&proj.symbols, expected_valid_sibling).is_some(),
                "valid sibling '{expected_valid_sibling}' should still be extracted in {lang:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn parse_options_filtering_and_cst_sexp_work() -> Result<(), Box<dyn std::error::Error>> {
        let src = "pub fn alpha() -> u32 { 1 }\npub fn beta() -> u32 { 2 }\n";
        let opts = ParseOptions {
            symbol_filter: Some("BETA".to_owned()),
            line_range: Some(LineRange::new(2, 2)?),
            include_cst_sexp: true,
        };
        let parsed = parse_ast(src, LanguageId::Rust, &opts)?;
        assert_eq!(parsed.symbols.len(), 1);
        let sym = parsed.symbols.first().ok_or("expected 1 symbol")?;
        assert_eq!(sym.name, "beta");
        assert!(
            sym.cst_sexp
                .as_deref()
                .is_some_and(|s| s.contains("function_item"))
        );

        let contract = parsed.to_parse_ast_output("src/sample.rs".to_owned());
        assert_eq!(contract.symbols.len(), 1);
        assert_eq!(contract.path, "src/sample.rs");
        Ok(())
    }

    #[test]
    fn rayon_parallel_thread_local_parsers_are_deterministic()
    -> Result<(), Box<dyn std::error::Error>> {
        let jobs: Vec<(LanguageId, &str)> = ALL_LANGUAGES
            .iter()
            .copied()
            .cycle()
            .take(40)
            .map(|lang| {
                let sample = match lang {
                    LanguageId::Rust => "pub fn f() -> u32 { 1 }",
                    LanguageId::Clojure => "(defn f [x] (+ x 1))",
                    LanguageId::Python => "def f(x: int) -> int:\n    return x\n",
                    LanguageId::Haskell => "f :: Int -> Int\nf x = x + 1\n",
                    LanguageId::Go => "package p\nfunc F() int { return 1 }\n",
                    LanguageId::TypeScript => "export function f(x: number): number { return x; }",
                    LanguageId::Tsx => "export function F(): JSX.Element { return <div />; }",
                    LanguageId::JavaScript => "export function f(x) { return x; }",
                    LanguageId::C | LanguageId::Cpp => "int f(int x) { return x; }",
                };
                (lang, sample)
            })
            .collect();

        let results: Result<Vec<_>, _> = jobs
            .par_iter()
            .map(|(lang, src)| {
                let tree = parse_tree(*lang, src)?;
                let parsed = parse_source(src, *lang)?;
                let proj = project_skeleton(src, *lang)?;
                Ok::<_, crate::error::AxError>((
                    !tree.root_node().has_error(),
                    !parsed.has_syntax_errors,
                    !proj.has_syntax_errors,
                    proj.blake3_8,
                ))
            })
            .collect();

        let items = results?;
        assert_eq!(items.len(), 40);
        for (tree_ok, ast_ok, skel_ok, hash) in items {
            assert!(tree_ok);
            assert!(ast_ok);
            assert!(skel_ok);
            assert_eq!(hash.len(), 8);
        }
        Ok(())
    }
}
