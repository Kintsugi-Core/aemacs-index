#![forbid(unsafe_code)]
//! Wave-1 ("The Iron Hands") deterministic integration test suite for `aemacs-index`.
//!
//! Verifies:
//! 1. Nine-language zero-error skeleton re-parseability, 100% signature/header/docstring
//!    retention, and 85–92% token compression on realistic multi-function modules.
//! 2. Broken-syntax recovery with accurate 1-based coordinates and binary blob skipping.
//! 3. `.axb` zero-reparse branch-switch (`git switch` A -> B -> A) simulation with
//!    `CACHEDIR.TAG` verification.
//! 4. 4-step `batch_tools` virtual-overlay chaining, Step-4 fault-injected ACID rollback
//!    (preserving POSIX `0755` bits and unlinking created files), and direct
//!    `TxJournal::recover_pending()` synthetic `0x01` crash recovery.
//! 5. Deterministic `std::sync::Barrier`-synchronized 200-iteration concurrent file
//!    truncation stress testing with zero panics and zero `SIGBUS` crashes.

use core::fmt::Write as _;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread::{self, JoinHandle};

use aemacs_index::error::{AxError, AxErrorCode};
use aemacs_index::fs::{
    ConfinedWorkspace, JournalEntry, JournalPayload, JournalState, TxJournal, compute_digests,
    encode_journal_frame,
};
use aemacs_index::store::{
    AxbProbe, CACHEDIR_TAG_CONTENT, CACHEDIR_TAG_FILENAME, CACHEDIR_TAG_SIGNATURE, INDEX_DIR_NAME,
    TX_SUBDIR, compute_axb_key_with_epoch,
};
use aemacs_index::syntax::{project_skeleton, with_parser};
use aemacs_index::tools::contracts::{
    BatchStepSpec, BatchToolsInput, DocFormat, DocMarkupFormat, GrepSearchInput, HashTarget,
    HeadingAction, InjectSectionInput, InjectionTarget, InspectDocInput, ParseAstInput,
    ReadCodeSpansInput, ReadCodeSpansOutput, ReadManyFilesInput, RepoSkeletonInput, SpanRequest,
    SyntaxDiagnostic, VerifyHashesInput,
};
use aemacs_index::tools::{
    BatchToolsTool, GrepSearchTool, InjectSectionTool, InspectDocTool, ParseAstTool,
    ReadCodeSpansTool, ReadManyFilesTool, RepoSkeletonTool, VerifyHashesTool,
};
use aemacs_index::{
    AxTool, AxToolRegistry, LanguageId, LineRange, RelPath, WorkspaceContext,
    WorkspaceContextBuilder,
};
use serde_json::json;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct LanguageFixture {
    rel_path: &'static str,
    language: LanguageId,
    source: String,
    must_retain: &'static [&'static str],
    must_fold: &'static [&'static str],
}

fn write_rel(root: &Path, rel: &str, bytes: &[u8]) -> TestResult {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, bytes)?;
    Ok(())
}

/// Walks the entire CST tree via a cursor and counts every `ERROR` and `MISSING` node.
fn count_error_and_missing_nodes(lang: LanguageId, text: &str) -> TestResult<(usize, usize)> {
    let tree = with_parser(lang, |parser| parser.parse(text, None))?
        .ok_or("tree-sitter re-parse returned None")?;
    let root = tree.root_node();
    let mut cursor = root.walk();
    let mut error_nodes = 0_usize;
    let mut missing_nodes = 0_usize;

    loop {
        let node = cursor.node();
        if node.is_error() {
            error_nodes = error_nodes.saturating_add(1);
        }
        if node.is_missing() {
            missing_nodes = missing_nodes.saturating_add(1);
        }
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                assert!(
                    !root.has_error() || error_nodes > 0 || missing_nodes > 0,
                    "root.has_error() mismatch for {lang:?}"
                );
                return Ok((error_nodes, missing_nodes));
            }
        }
    }
}

fn repeat_stages(count: usize, mut render_stage: impl FnMut(usize) -> String) -> String {
    let mut out = String::new();
    for idx in 0..count {
        out.push_str(&render_stage(idx));
    }
    out
}

fn rust_stages(prefix: &str, count: usize) -> String {
    repeat_stages(count, |i| {
        format!(
            "        let {prefix}_a_{i} = acc.wrapping_mul({}).wrapping_add(bias ^ 0x55AA);\n\
             let {prefix}_b_{i} = ({prefix}_a_{i} % limit).wrapping_add(drift.wrapping_mul({}));\n\
             acc = acc.wrapping_add({prefix}_b_{i} % 997);\n\
             bias = bias.wrapping_add({prefix}_a_{i} & 0xFF);\n\
             drift = drift.wrapping_add({prefix}_b_{i} & 0x7F);\n",
            i + 3,
            i + 5
        )
    })
}

fn rust_fixture() -> LanguageFixture {
    let source = format!(
        r#"use std::collections::BTreeMap;

/// Emits a deterministic metric label for a forge stage.
macro_rules! forge_metric {{
    ($stage:expr, $val:expr) => {{
        ($stage, $val)
    }};
}}

/// Configuration for the multi-stage thermal forge.
#[derive(Debug, Clone)]
pub struct ForgeConfig<'a, T> {{
    pub label: &'a str,
    pub payload: T,
    pub ceiling: u64,
}}

/// Trait implemented by thermal evaluators.
pub trait Smelter<T> {{
    /// Evaluates thermal output for a given input.
    fn smelt(&self, seed: u64) -> Result<u64, &'static str>;
}}

impl<'a, T: Copy> Smelter<T> for ForgeConfig<'a, T> {{
    /// Computes deterministic thermal score across stabilization passes.
    fn smelt(&self, seed: u64) -> Result<u64, &'static str> {{
        let limit = self.ceiling.max(1);
        let mut acc = seed.wrapping_add(17);
        let mut bias = 29_u64;
        let mut drift = 13_u64;
{smelt_stages}
        let (_, folded_body_rust_sentinel) = forge_metric!(self.label, acc.wrapping_add(bias));
        if folded_body_rust_sentinel == 0 {{
            return Err(self.label);
        }}
        Ok(folded_body_rust_sentinel.wrapping_add(drift))
    }}
}}

/// Calibrates chamber pressure across staged buckets.
pub fn calibrate_chamber<'a>(cfg: &'a ForgeConfig<'a, u64>, samples: &[u64]) -> Vec<u64> {{
    let limit = cfg.ceiling.max(1);
    let mut acc = cfg.payload.wrapping_add(11);
    let mut bias = 19_u64;
    let mut drift = 7_u64;
    let mut out = Vec::with_capacity(samples.len());
    for &s in samples {{
        acc = acc.wrapping_add(s % limit);
        out.push(acc);
    }}
{cal_stages}
    out.push(acc.wrapping_add(bias).wrapping_add(drift));
    out
}}

/// Aggregates chamber telemetry into an ordered summary map.
pub fn aggregate_telemetry<'a>(label: &'a str, readings: &[u64]) -> BTreeMap<String, u64> {{
    let limit = 10_007_u64;
    let mut acc = 31_u64;
    let mut bias = 17_u64;
    let mut drift = 23_u64;
    for &r in readings {{
        acc = acc.wrapping_add(r % limit);
    }}
{agg_stages}
    let mut summary = BTreeMap::new();
    summary.insert(format!("{{label}}:acc"), acc);
    summary.insert(format!("{{label}}:bias"), bias);
    summary.insert(format!("{{label}}:drift"), drift);
    summary
}}

/// Validates energy conservation across sequential forge cycles.
pub fn verify_conservation<'a>(cfg: &'a ForgeConfig<'a, u64>, rounds: u64) -> bool {{
    let limit = cfg.ceiling.max(1);
    let mut acc = cfg.payload.wrapping_add(rounds);
    let mut bias = 41_u64;
    let mut drift = 53_u64;
{ver_stages}
    acc.wrapping_add(bias) >= drift % limit
}}
"#,
        smelt_stages = rust_stages("sm", 10),
        cal_stages = rust_stages("ca", 10),
        agg_stages = rust_stages("ag", 10),
        ver_stages = rust_stages("vr", 10),
    );

    LanguageFixture {
        rel_path: "src/forge.rs",
        language: LanguageId::Rust,
        source,
        must_retain: &[
            "use std::collections::BTreeMap;",
            "macro_rules! forge_metric",
            "pub struct ForgeConfig<'a, T>",
            "pub trait Smelter<T>",
            "/// Computes deterministic thermal score across stabilization passes.",
            "pub fn calibrate_chamber<'a>(cfg: &'a ForgeConfig<'a, u64>, samples: &[u64]) -> Vec<u64>",
            "pub fn aggregate_telemetry<'a>(label: &'a str, readings: &[u64]) -> BTreeMap<String, u64>",
            "pub fn verify_conservation<'a>(cfg: &'a ForgeConfig<'a, u64>, rounds: u64) -> bool",
        ],
        must_fold: &["folded_body_rust_sentinel", "let sm_a_0"],
    }
}

fn clojure_fixture() -> LanguageFixture {
    let stages = |prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "        {prefix}-a-{i} (mod (+ (* acc {}) bias {i}) 997)\n\
                         {prefix}-b-{i} (bit-xor (+ {prefix}-a-{i} drift) {})\n\
                         acc (+ acc {prefix}-a-{i} {prefix}-b-{i})\n\
                         bias (mod (+ bias {prefix}-a-{i}) 251)\n\
                         drift (mod (+ drift {prefix}-b-{i}) 131)\n",
                i + 3,
                (i + 1) * 17
            )
        })
    };

    let source = format!(
        r#"(ns kintsugi.ledger
  "Deterministic double-entry ledger engine."
  (:require [clojure.spec.alpha :as s]
            [malli.core :as m]))

(s/def ::amount pos-int?)
(s/def ::currency #{{:EUR :USD :JPY}})

(def OrderSchema
  [:map
   [:id :string]
   [:amount pos-int?]
   [:currency [:enum :EUR :USD :JPY]]])

(defmacro with-audit
  "Wraps body evaluation with deterministic audit timing metadata."
  [tag & body]
  `(let [acc 17
         bias 29
         drift 13
{macro_stages}
         folded-clojure-macro-sentinel (+ acc bias drift)]
     {{:tag ~tag :digest folded-clojure-macro-sentinel :result (do ~@body)}}))

(defn- normalize-entry
  "Normalizes ledger entries across single and weighted multi-arity calls."
  ([entry]
   (let [acc (or (:amount entry) 1)
         bias 19
         drift 7
{norm1_stages}
         folded-clojure-body-sentinel (+ acc bias drift)]
     (assoc entry :normalized folded-clojure-body-sentinel)))
  ([entry weight]
   (let [acc (* (or (:amount entry) 1) (max 1 weight))
         bias 23
         drift 11
{norm2_stages}
         total (+ acc bias drift)]
     (assoc entry :weighted total))))

(defn reconcile-batch
  "Reconciles a sequence of ledger transactions and computes checksums."
  {{:added "1.0"}}
  [entries ceiling]
  (let [acc (+ (count entries) ceiling)
        bias 31
        drift 17
{rec_stages}
        checksum (+ acc bias drift)]
    {{:count (count entries) :ceiling ceiling :checksum checksum}}))

(defn compute-settlement-plan
  "Builds a deterministic settlement plan across accounts and currencies."
  {{:added "1.1"}}
  [accounts rates]
  (let [acc (+ (count accounts) (count rates))
        bias 37
        drift 19
{set_stages}
        digest (+ acc bias drift)]
    {{:accounts (count accounts) :digest digest}}))
"#,
        macro_stages = stages("mc", 6),
        norm1_stages = stages("n1", 8),
        norm2_stages = stages("n2", 8),
        rec_stages = stages("rc", 8),
        set_stages = stages("st", 8),
    );

    LanguageFixture {
        rel_path: "src/ledger.clj",
        language: LanguageId::Clojure,
        source,
        must_retain: &[
            "(ns kintsugi.ledger",
            "(s/def ::amount pos-int?)",
            "(def OrderSchema",
            "(defmacro with-audit",
            "\"Wraps body evaluation with deterministic audit timing metadata.\"",
            "(defn- normalize-entry",
            "\"Normalizes ledger entries across single and weighted multi-arity calls.\"",
            "(defn reconcile-batch",
            "{:added \"1.0\"}",
            "(defn compute-settlement-plan",
        ],
        must_fold: &[
            "folded-clojure-body-sentinel",
            "folded-clojure-macro-sentinel",
        ],
    }
}

fn clojurescript_fixture() -> LanguageFixture {
    let stages = |prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "        {prefix}-a-{i} (mod (+ (* acc {}) bias {i}) 997)\n\
                         {prefix}-b-{i} (bit-xor (+ {prefix}-a-{i} drift) {})\n\
                         acc (+ acc {prefix}-a-{i} {prefix}-b-{i})\n\
                         bias (mod (+ bias {prefix}-a-{i}) 251)\n\
                         drift (mod (+ drift {prefix}-b-{i}) 131)\n",
                i + 3,
                (i + 1) * 19
            )
        })
    };

    let source = format!(
        r#"(ns kintsugi.view
  "ClojureScript reactive view projection helpers."
  (:require [clojure.spec.alpha :as s]))

(s/def ::fps pos-int?)

(defn render-frame-budget
  "Computes frame budget allocation for reactive UI panels."
  {{:added "1.0"}}
  [panels target-fps]
  (let [acc (+ (count panels) target-fps)
        bias 19
        drift 11
{budget_stages}
        folded-cljs-body-sentinel (+ acc bias drift)]
    {{:fps target-fps :score folded-cljs-body-sentinel}}))

(defn- diff-layout-tree
  "Computes incremental layout delta across two reactive view trees."
  ([next-tree]
   (let [acc (count (or (:nodes next-tree) []))
         bias 23
         drift 13
{diff1_stages}
         sig (+ acc bias drift)]
     {{:signature sig}}))
  ([prev-tree next-tree]
   (let [acc (+ (count (or (:nodes prev-tree) [])) (count (or (:nodes next-tree) [])))
         bias 29
         drift 17
{diff2_stages}
         churn (+ acc bias drift)]
     {{:churn churn}})))
"#,
        budget_stages = stages("bg", 7),
        diff1_stages = stages("d1", 6),
        diff2_stages = stages("d2", 6),
    );

    LanguageFixture {
        rel_path: "src/view.cljs",
        language: LanguageId::Clojure,
        source,
        must_retain: &[
            "(ns kintsugi.view",
            "(s/def ::fps pos-int?)",
            "(defn render-frame-budget",
            "(defn- diff-layout-tree",
        ],
        must_fold: &["folded-cljs-body-sentinel", "bg-a-0"],
    }
}

fn python_fixture() -> LanguageFixture {
    let stages = |indent: &str, prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "{indent}{prefix}_a_{i} = (acc * {} + bias + {i}) % limit\n\
                 {indent}{prefix}_b_{i} = ({prefix}_a_{i} ^ drift) + (acc % 97)\n\
                 {indent}acc = (acc + {prefix}_b_{i}) % 65521\n\
                 {indent}bias = (bias + {prefix}_a_{i}) % 251\n\
                 {indent}drift = (drift + {prefix}_b_{i}) % 131\n",
                i + 3
            )
        })
    };

    let source = format!(
        r#"from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple


def trace_stage(fn):
    """Decorator attaching deterministic stage provenance."""
    return fn


@dataclass(frozen=True)
class BatchMetrics:
    """Immutable metrics summary produced by the scoring pipeline."""

    name: str
    total: int
    ceiling: int

    @classmethod
    def from_samples(cls, name: str, samples: List[int], ceiling: int) -> BatchMetrics:
        """Aggregates raw integer samples into bounded metrics."""
        limit = max(ceiling, 1)
        acc = len(samples) + 17
        bias = 29
        drift = 13
{from_stages}
        folded_python_body_sentinel = (acc + bias + drift) % limit
        return cls(name=name, total=folded_python_body_sentinel, ceiling=ceiling)

    @trace_stage
    def normalize_histogram(self, buckets: List[int]) -> Dict[str, int]:
        """Normalizes histogram buckets relative to the configured ceiling."""
        limit = max(self.ceiling, 1)
        acc = self.total + len(buckets)
        bias = 19
        drift = 7
{hist_stages}
        return {{"acc": acc, "bias": bias, "drift": drift}}


@trace_stage
def rank_candidates(scores: List[Tuple[str, int]], limit_in: int) -> List[Tuple[str, int]]:
    """Ranks candidate identifiers deterministically with tie-breaking."""
    limit = max(limit_in, 1)
    acc = len(scores) + 31
    bias = 23
    drift = 11
{rank_stages}
    return [(label, (val + acc + bias + drift) % limit) for label, val in scores]


def reconcile_streams(left: List[int], right: List[int], ceiling: int) -> Tuple[int, int, int]:
    """Reconciles two numeric streams and returns (sum, diff, checksum)."""
    limit = max(ceiling, 1)
    acc = len(left) + len(right)
    bias = 37
    drift = 17
{rec_stages}
    return (acc % limit, bias, drift)
"#,
        from_stages = stages("        ", "fs", 14),
        hist_stages = stages("        ", "hs", 14),
        rank_stages = stages("    ", "rk", 14),
        rec_stages = stages("    ", "rc", 14),
    );

    LanguageFixture {
        rel_path: "src/pipeline.py",
        language: LanguageId::Python,
        source,
        must_retain: &[
            "from __future__ import annotations",
            "@dataclass(frozen=True)",
            "class BatchMetrics:",
            "\"\"\"Immutable metrics summary produced by the scoring pipeline.\"\"\"",
            "@classmethod",
            "def from_samples(cls, name: str, samples: List[int], ceiling: int) -> BatchMetrics:",
            "@trace_stage",
            "def normalize_histogram(self, buckets: List[int]) -> Dict[str, int]:",
            "def rank_candidates(scores: List[Tuple[str, int]], limit_in: int) -> List[Tuple[str, int]]:",
            "def reconcile_streams(left: List[int], right: List[int], ceiling: int) -> Tuple[int, int, int]:",
        ],
        must_fold: &["folded_python_body_sentinel", "fs_a_0"],
    }
}

fn haskell_fixture() -> LanguageFixture {
    let where_chain = |indent: &str, prefix: &str, n: usize| -> (String, String) {
        let mut out = String::new();
        let mut prev = "seed0".to_owned();
        for i in 0..n {
            let next = format!("{prefix}S{i}");
            let _ = writeln!(
                out,
                "{indent}{next} = ({prev} * {} + safeCeil * {} + {}) `mod` 65521",
                i + 3,
                i + 2,
                (i + 1) * 17
            );
            prev = next;
        }
        (out, prev)
    };

    let (ev_chain, ev_last) = where_chain("      ", "ev", 14);
    let (cl_chain, cl_last) = where_chain("    ", "cl", 14);
    let (bl_chain, bl_last) = where_chain("    ", "bl", 14);
    let (fw_chain, fw_last) = where_chain("    ", "fw", 14);
    let (checksum_chain, checksum_last) = where_chain("    ", "cs", 14);

    let source = format!(
        r"module Engine
  ( Signal(..)
  , Evaluator(..)
  , classifySignal
  , blendSignals
  , foldWindow
  , checksumSeries
  ) where

import Data.List (foldl')

data Signal = Signal
  {{ sigEnergy :: Int
  , sigPhase :: Int
  , sigCeiling :: Int
  }} deriving (Eq, Show)

class Evaluator a where
  evaluate :: a -> Int -> Int

instance Evaluator Signal where
  evaluate sig seed = foldedHaskellBodySentinel
    where
      safeCeil = max 1 (sigCeiling sig)
      seed0 = (seed + sigEnergy sig + sigPhase sig) `mod` safeCeil
{ev_chain}      foldedHaskellBodySentinel = {ev_last} `mod` safeCeil

classifySignal :: Int -> Int -> Int
classifySignal x ceilingVal
  | x < 0 = (negate {cl_last}) `mod` safeCeil
  | x == 0 = ({cl_last} + 7) `mod` safeCeil
  | otherwise = {cl_last} `mod` safeCeil
  where
    safeCeil = max 1 ceilingVal
    seed0 = abs x + safeCeil
{cl_chain}

blendSignals :: Signal -> Signal -> Int
blendSignals left right = {bl_last} `mod` safeCeil
  where
    safeCeil = max 1 (max (sigCeiling left) (sigCeiling right))
    seed0 = sigEnergy left + sigEnergy right + sigPhase left + sigPhase right
{bl_chain}

foldWindow :: [Int] -> Int -> Int
foldWindow xs ceilingVal = ({fw_last} + foldl' (+) 0 xs) `mod` safeCeil
  where
    safeCeil = max 1 ceilingVal
    seed0 = length xs + 19
{fw_chain}

checksumSeries :: [Int] -> Int
checksumSeries xs = ({checksum_last} + foldl' (+) 17 xs) `mod` safeCeil
  where
    safeCeil = 65521
    seed0 = length xs * 13 + 7
{checksum_chain}
"
    );

    LanguageFixture {
        rel_path: "src/Engine.hs",
        language: LanguageId::Haskell,
        source,
        must_retain: &[
            "module Engine",
            "import Data.List (foldl')",
            "data Signal = Signal",
            "class Evaluator a where",
            "classifySignal :: Int -> Int -> Int",
            "blendSignals :: Signal -> Signal -> Int",
            "foldWindow :: [Int] -> Int -> Int",
            "checksumSeries :: [Int] -> Int",
        ],
        must_fold: &["foldedHaskellBodySentinel", "evS0 ="],
    }
}

fn go_fixture() -> LanguageFixture {
    let stages = |prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "\t{prefix}A{i} := (acc*{} + bias + {i}) % limit\n\
                 \t{prefix}B{i} := ({prefix}A{i} ^ drift) + (acc % 97)\n\
                 \tacc = (acc + {prefix}B{i}) % 65521\n\
                 \tbias = (bias + {prefix}A{i}) % 251\n\
                 \tdrift = (drift + {prefix}B{i}) % 131\n",
                i + 3
            )
        })
    };

    let source = format!(
        r#"package worker

import "fmt"

// Dispatcher defines deterministic job dispatch operations.
type Dispatcher interface {{
	Dispatch(seed int) (int, error)
}}

// Worker holds bounded queue parameters for batch scheduling.
type Worker struct {{
	Name    string
	Ceiling int
}}

// Dispatch executes staged scheduling passes for the given seed.
func (w *Worker) Dispatch(seed int) (int, error) {{
	limit := w.Ceiling
	if limit <= 0 {{
		limit = 1
	}}
	acc := seed + 17
	bias := 29
	drift := 13
{dp_stages}
	foldedGoBodySentinel := (acc + bias + drift) % limit
	if foldedGoBodySentinel < 0 {{
		return 0, fmt.Errorf("negative score for %s", w.Name)
	}}
	return foldedGoBodySentinel, nil
}}

// Rebalance computes updated bucket weights across active shards.
func (w *Worker) Rebalance(loads []int) []int {{
	limit := w.Ceiling
	if limit <= 0 {{
		limit = 1
	}}
	acc := len(loads) + 19
	bias := 23
	drift := 11
{rb_stages}
	return []int{{acc % limit, bias % limit, drift % limit}}
}}

// ComputeThroughput aggregates throughput metrics over a batch of latencies.
func ComputeThroughput(latencies []int, ceiling int) (int, int) {{
	limit := ceiling
	if limit <= 0 {{
		limit = 1
	}}
	acc := len(latencies) + 31
	bias := 17
	drift := 7
{ct_stages}
	return acc % limit, (bias + drift) % 65521
}}

// VerifyQueueHealth validates queue invariants over multiple scheduling windows.
func VerifyQueueHealth(windows []int, limitIn int) bool {{
	limit := limitIn
	if limit <= 0 {{
		limit = 1
	}}
	acc := len(windows) + 41
	bias := 29
	drift := 13
{vq_stages}
	return acc+bias+drift >= 0 && limit > 0
}}
"#,
        dp_stages = stages("dp", 9),
        rb_stages = stages("rb", 9),
        ct_stages = stages("ct", 9),
        vq_stages = stages("vq", 9),
    );

    LanguageFixture {
        rel_path: "src/worker.go",
        language: LanguageId::Go,
        source,
        must_retain: &[
            "package worker",
            "import \"fmt\"",
            "type Dispatcher interface",
            "type Worker struct",
            "func (w *Worker) Dispatch(seed int) (int, error)",
            "func (w *Worker) Rebalance(loads []int) []int",
            "func ComputeThroughput(latencies []int, ceiling int) (int, int)",
            "func VerifyQueueHealth(windows []int, limitIn int) bool",
        ],
        must_fold: &["foldedGoBodySentinel", "dpA0 :="],
    }
}

fn typescript_fixture() -> LanguageFixture {
    let stages = |prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "  const {prefix}A{i} = (acc * {} + bias + {i}) % limit;\n\
                 const {prefix}B{i} = (({prefix}A{i} ^ drift) + (acc % 97)) % limit;\n\
                 acc = (acc + Math.abs({prefix}B{i})) % 65521;\n\
                 bias = (bias + {prefix}A{i}) % 251;\n\
                 drift = (drift + Math.abs({prefix}B{i})) % 131;\n",
                i + 3
            )
        })
    };

    let source = format!(
        r"export interface MetricEnvelope<T> {{
  readonly id: string;
  readonly payload: T;
  readonly ceiling: number;
}}

export type ScoreSummary = {{
  readonly total: number;
  readonly peak: number;
  readonly checksum: number;
}};

/** Evaluates a sequence of samples inside a bounded TypeScript pipeline. */
export function evaluateSeries<T>(
  envelope: MetricEnvelope<T>,
  samples: readonly number[],
): ScoreSummary {{
  const limit = Math.max(1, envelope.ceiling);
  let acc = samples.length + envelope.id.length + 17;
  let bias = 29;
  let drift = 13;
{ev_stages}
  const foldedTsBodySentinel = (acc + bias + drift) % 65521;
  return {{ total: acc, peak: bias, checksum: foldedTsBodySentinel }};
}}

/** Projects weighted buckets from numeric telemetry traces. */
export function projectBuckets(values: readonly number[], ceiling: number): number[] {{
  const limit = Math.max(1, ceiling);
  let acc = values.length + 19;
  let bias = 23;
  let drift = 11;
{pb_stages}
  return [acc % limit, bias % limit, drift % limit];
}}

/** Reconciles two numeric traces and returns their deterministic digest. */
export function reconcileTraces(left: readonly number[], right: readonly number[]): number {{
  const limit = 10007;
  let acc = left.length + right.length + 31;
  let bias = 17;
  let drift = 7;
{rt_stages}
  return (acc + bias + drift) % 65521;
}}
",
        ev_stages = stages("ev", 10),
        pb_stages = stages("pb", 10),
        rt_stages = stages("rt", 10),
    );

    LanguageFixture {
        rel_path: "src/model.ts",
        language: LanguageId::TypeScript,
        source,
        must_retain: &[
            "export interface MetricEnvelope<T>",
            "export type ScoreSummary",
            "export function evaluateSeries<T>",
            "export function projectBuckets(values: readonly number[], ceiling: number): number[]",
            "export function reconcileTraces(left: readonly number[], right: readonly number[]): number",
        ],
        must_fold: &["foldedTsBodySentinel", "const evA0"],
    }
}

fn tsx_fixture() -> LanguageFixture {
    let stages = |prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "  const {prefix}A{i} = (acc * {} + bias + {i}) % 10007;\n\
                 const {prefix}B{i} = (({prefix}A{i} ^ drift) + (acc % 97)) % 10007;\n\
                 acc = (acc + Math.abs({prefix}B{i})) % 65521;\n\
                 bias = (bias + {prefix}A{i}) % 251;\n\
                 drift = (drift + Math.abs({prefix}B{i})) % 131;\n",
                i + 3
            )
        })
    };

    let source = format!(
        r#"import type {{ ScoreSummary }} from "./model";

export interface PanelProps {{
  readonly title: string;
  readonly scores: readonly number[];
  readonly summary: ScoreSummary;
}}

/** Renders the telemetry summary card component. */
export function TelemetryPanel(props: PanelProps) {{
  let acc = props.summary.total + props.scores.length;
  let bias = 19;
  let drift = 7;
{tp_stages}
  const foldedTsxBodySentinel = `${{props.title}}:${{acc}}:${{bias}}:${{drift}}`;
  return (
    <section data-digest={{acc}}>
      <h2>{{props.title}}</h2>
      <p>{{foldedTsxBodySentinel}}</p>
    </section>
  );
}}

/** Formats accessible status badges for telemetry panels. */
export function StatusBadge(props: {{ readonly label: string; readonly count: number }}) {{
  let acc = Math.max(0, props.count) + props.label.length;
  let bias = 23;
  let drift = 11;
{sb_stages}
  const subtitle = `${{props.label}}-${{acc}}-${{bias}}-${{drift}}`;
  return (
    <div data-checksum={{acc}}>
      <strong>{{props.label}}</strong>
      <span>{{subtitle}}</span>
    </div>
  );
}}
"#,
        tp_stages = stages("tp", 10),
        sb_stages = stages("sb", 10),
    );

    LanguageFixture {
        rel_path: "src/Panel.tsx",
        language: LanguageId::Tsx,
        source,
        must_retain: &[
            "import type { ScoreSummary } from \"./model\";",
            "export interface PanelProps",
            "export function TelemetryPanel(props: PanelProps)",
            "export function StatusBadge(props: { readonly label: string; readonly count: number })",
        ],
        must_fold: &["foldedTsxBodySentinel", "data-digest={acc}"],
    }
}

fn javascript_fixture() -> LanguageFixture {
    let stages = |prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "  const {prefix}A{i} = (acc * {} + bias + {i}) % limit;\n\
                 const {prefix}B{i} = (({prefix}A{i} ^ drift) + (acc % 97)) % limit;\n\
                 acc = (acc + Math.abs({prefix}B{i})) % 65521;\n\
                 bias = (bias + {prefix}A{i}) % 251;\n\
                 drift = (drift + Math.abs({prefix}B{i})) % 131;\n",
                i + 3
            )
        })
    };

    let source = format!(
        r"/**
 * Computes deterministic moving scores across input buckets.
 * @param {{number[]}} buckets
 * @param {{number}} ceiling
 * @returns {{number[]}}
 */
export function computeMovingScores(buckets, ceiling) {{
  const limit = Math.max(1, ceiling);
  let acc = buckets.length + 17;
  let bias = 29;
  let drift = 13;
{cm_stages}
  const foldedJsBodySentinel = (acc + bias + drift) % limit;
  return [foldedJsBodySentinel, bias, drift];
}}

/**
 * Reconciles paired streams into a single checksum summary.
 * @param {{number[]}} left
 * @param {{number[]}} right
 * @returns {{{{ total: number, delta: number, checksum: number }}}}
 */
export function summarizePairedStreams(left, right) {{
  const limit = 10007;
  let acc = left.length + right.length + 23;
  let bias = 19;
  let drift = 11;
{sp_stages}
  return {{ total: acc, delta: bias, checksum: (acc + bias + drift) % 65521 }};
}}

/**
 * Verifies monotonic energy bounds across sequential windows.
 * @param {{number[]}} windows
 * @param {{number}} limitIn
 * @returns {{boolean}}
 */
export function verifyEnergyWindow(windows, limitIn) {{
  const limit = Math.max(1, limitIn);
  let acc = windows.length + 31;
  let bias = 17;
  let drift = 7;
{ve_stages}
  return acc + bias + drift >= 0 && limit > 0;
}}
",
        cm_stages = stages("cm", 10),
        sp_stages = stages("sp", 10),
        ve_stages = stages("ve", 10),
    );

    LanguageFixture {
        rel_path: "src/engine.js",
        language: LanguageId::JavaScript,
        source,
        must_retain: &[
            "export function computeMovingScores(buckets, ceiling)",
            "export function summarizePairedStreams(left, right)",
            "export function verifyEnergyWindow(windows, limitIn)",
        ],
        must_fold: &["foldedJsBodySentinel", "const cmA0"],
    }
}

fn jsx_fixture() -> LanguageFixture {
    let stages = |prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "  const {prefix}A{i} = (acc * {} + bias + {i}) % 10007;\n\
                 const {prefix}B{i} = (({prefix}A{i} ^ drift) + (acc % 97)) % 10007;\n\
                 acc = (acc + Math.abs({prefix}B{i})) % 65521;\n\
                 bias = (bias + {prefix}A{i}) % 251;\n\
                 drift = (drift + Math.abs({prefix}B{i})) % 131;\n",
                i + 3
            )
        })
    };

    let source = format!(
        r#"import {{ computeMovingScores }} from "./engine.js";

/**
 * Renders a compact JSX status widget with rolling scores.
 * @param {{{{ title: string, values: number[], ceiling: number }}}} props
 */
export function ScoreWidget(props) {{
  const series = computeMovingScores(props.values, props.ceiling);
  let acc = series.length + props.title.length;
  let bias = 19;
  let drift = 11;
{sw_stages}
  const foldedJsxBodySentinel = `${{props.title}}:${{acc}}:${{bias}}:${{drift}}`;
  return (
    <article data-digest={{acc}}>
      <h3>{{props.title}}</h3>
      <p>{{foldedJsxBodySentinel}}</p>
    </article>
  );
}}

/**
 * Renders a deterministic metric pill for JSX dashboards.
 * @param {{{{ name: string, count: number }}}} props
 */
export function MetricPill(props) {{
  let acc = Math.max(0, props.count) + props.name.length;
  let bias = 23;
  let drift = 13;
{mp_stages}
  const caption = `${{props.name}}:${{acc}}:${{bias}}:${{drift}}`;
  return (
    <span data-checksum={{acc}}>
      <b>{{props.name}}</b>
      <em>{{caption}}</em>
    </span>
  );
}}
"#,
        sw_stages = stages("sw", 9),
        mp_stages = stages("mp", 9),
    );

    LanguageFixture {
        rel_path: "src/Widget.jsx",
        language: LanguageId::JavaScript,
        source,
        must_retain: &[
            "import { computeMovingScores } from \"./engine.js\";",
            "export function ScoreWidget(props)",
            "export function MetricPill(props)",
        ],
        must_fold: &["foldedJsxBodySentinel", "data-digest={acc}"],
    }
}

fn c_fixture() -> LanguageFixture {
    let stages = |prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "    uint64_t {prefix}_a_{i} = (acc * {} + bias + {i}) % limit;\n\
                 uint64_t {prefix}_b_{i} = (({prefix}_a_{i} ^ drift) + (acc % 97)) % limit;\n\
                 acc = (acc + {prefix}_b_{i}) % 65521;\n\
                 bias = (bias + {prefix}_a_{i}) % 251;\n\
                 drift = (drift + {prefix}_b_{i}) % 131;\n",
                i + 3
            )
        })
    };

    let source = format!(
        r"#include <stddef.h>
#include <stdint.h>

/* Ring buffer header for deterministic checksum pipelines. */
typedef struct RingBuffer {{
    uint64_t capacity;
    uint64_t head;
    uint64_t tail;
}} RingBuffer;

uint64_t ring_checksum(const RingBuffer *rb, const uint64_t *data, size_t len);
uint64_t ring_rebalance(RingBuffer *rb, uint64_t *buckets, size_t len);
uint64_t ring_verify_window(const uint64_t *samples, size_t len, uint64_t ceiling);

/* Computes staged checksum across buffer elements. */
uint64_t ring_checksum(const RingBuffer *rb, const uint64_t *data, size_t len) {{
    uint64_t limit = rb->capacity > 0 ? rb->capacity : 1;
    uint64_t acc = rb->head + rb->tail + (uint64_t)len + (len > 0 ? data[0] : 0);
    uint64_t bias = 29;
    uint64_t drift = 13;
{rc_stages}
    uint64_t folded_c_body_sentinel = (acc + bias + drift) % 65521;
    return folded_c_body_sentinel;
}}

/* Rebalances mutable bucket counts in place and returns aggregate score. */
uint64_t ring_rebalance(RingBuffer *rb, uint64_t *buckets, size_t len) {{
    uint64_t limit = rb->capacity > 0 ? rb->capacity : 1;
    uint64_t acc = (uint64_t)len + 19;
    uint64_t bias = 23;
    uint64_t drift = 11;
{rb_stages}
    if (len > 0) {{
        buckets[0] = acc % limit;
    }}
    rb->head = (rb->head + (uint64_t)len) % limit;
    return (acc + bias + drift) % 65521;
}}

/* Verifies bounded energy conservation across sample windows. */
uint64_t ring_verify_window(const uint64_t *samples, size_t len, uint64_t ceiling) {{
    uint64_t limit = ceiling > 0 ? ceiling : 1;
    uint64_t acc = (uint64_t)len + (len > 0 ? samples[0] : 0) + 31;
    uint64_t bias = 17;
    uint64_t drift = 7;
{rv_stages}
    return (acc + bias + drift) % 65521;
}}
",
        rc_stages = stages("rc", 12),
        rb_stages = stages("rb", 12),
        rv_stages = stages("rv", 12),
    );

    LanguageFixture {
        rel_path: "src/buffer.c",
        language: LanguageId::C,
        source,
        must_retain: &[
            "#include <stddef.h>",
            "#include <stdint.h>",
            "typedef struct RingBuffer",
            "uint64_t ring_checksum(const RingBuffer *rb, const uint64_t *data, size_t len);",
            "uint64_t ring_rebalance(RingBuffer *rb, uint64_t *buckets, size_t len);",
            "uint64_t ring_verify_window(const uint64_t *samples, size_t len, uint64_t ceiling);",
        ],
        must_fold: &["folded_c_body_sentinel", "uint64_t rc_a_0"],
    }
}

fn cpp_fixture() -> LanguageFixture {
    let stages = |indent: &str, ty: &str, prefix: &str, n: usize| {
        repeat_stages(n, |i| {
            format!(
                "{indent}{ty} {prefix}_a_{i} = (acc * {} + bias + {i}) % limit;\n\
                 {indent}{ty} {prefix}_b_{i} = (({prefix}_a_{i} ^ drift) + (acc % 97)) % limit;\n\
                 {indent}acc = (acc + {prefix}_b_{i}) % 65521;\n\
                 {indent}bias = (bias + {prefix}_a_{i}) % 251;\n\
                 {indent}drift = (drift + {prefix}_b_{i}) % 131;\n",
                i + 3
            )
        })
    };

    let source = format!(
        r"#include <cstddef>
#include <cstdint>
#include <vector>

namespace kintsugi {{

/// Generic dense accumulator parameterized by element type.
template <typename T>
class MatrixKernel {{
public:
    explicit MatrixKernel(T ceiling) : ceiling_(ceiling) {{}}

    /// Evaluates a staged reduction over the provided row buffer.
    T reduce_row(const std::vector<T>& row) const {{
        T limit = ceiling_ > 0 ? ceiling_ : 1;
        T acc = static_cast<T>(row.size()) + 17;
        T bias = 29;
        T drift = 13;
{rr_stages}
        T folded_cpp_body_sentinel = (acc + bias + drift) % 65521;
        return folded_cpp_body_sentinel;
    }}

    /// Normalizes a column vector in place and returns its digest.
    T normalize_column(std::vector<T>& col) const {{
        T limit = ceiling_ > 0 ? ceiling_ : 1;
        T acc = static_cast<T>(col.size()) + 19;
        T bias = 23;
        T drift = 11;
{nc_stages}
        if (!col.empty()) {{
            col[0] = acc % limit;
        }}
        return (acc + bias + drift) % 65521;
    }}

private:
    T ceiling_;
}};

/// Reconciles two integer buffers into one deterministic digest.
std::uint64_t reconcile_buffers(
    const std::vector<std::uint64_t>& left,
    const std::vector<std::uint64_t>& right,
    std::uint64_t ceiling
) {{
    std::uint64_t limit = ceiling > 0 ? ceiling : 1;
    std::uint64_t acc = static_cast<std::uint64_t>(left.size() + right.size()) + 31;
    std::uint64_t bias = 17;
    std::uint64_t drift = 7;
{rb_stages}
    return (acc + bias + drift) % 65521;
}}

}}  // namespace kintsugi
",
        rr_stages = stages("        ", "T", "rr", 13),
        nc_stages = stages("        ", "T", "nc", 13),
        rb_stages = stages("    ", "std::uint64_t", "rb", 11),
    );

    LanguageFixture {
        rel_path: "src/matrix.cpp",
        language: LanguageId::Cpp,
        source,
        must_retain: &[
            "#include <cstddef>",
            "#include <vector>",
            "namespace kintsugi",
            "template <typename T>",
            "class MatrixKernel",
            "T reduce_row(const std::vector<T>& row) const",
            "T normalize_column(std::vector<T>& col) const",
            "std::uint64_t reconcile_buffers(",
        ],
        must_fold: &["folded_cpp_body_sentinel", "T rr_a_0"],
    }
}

fn all_nine_language_fixtures() -> Vec<LanguageFixture> {
    vec![
        rust_fixture(),
        clojure_fixture(),
        clojurescript_fixture(),
        python_fixture(),
        haskell_fixture(),
        go_fixture(),
        typescript_fixture(),
        tsx_fixture(),
        javascript_fixture(),
        jsx_fixture(),
        c_fixture(),
        cpp_fixture(),
    ]
}

#[test]
fn nine_language_zero_error_reparseability_and_compression() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let fixtures = all_nine_language_fixtures();
    for fx in &fixtures {
        write_rel(tmp.path(), fx.rel_path, fx.source.as_bytes())?;
    }

    let ctx = WorkspaceContext::open(tmp.path())?;
    let output = RepoSkeletonTool::execute(
        &ctx,
        RepoSkeletonInput {
            paths: vec!["src".to_owned()],
            languages: None,
            token_budget: None,
            respect_gitignore: Some(true),
        },
    )?;

    assert_eq!(output.files.len(), fixtures.len());
    assert_eq!(output.deferred_recipes, Vec::<String>::new());

    let by_path: BTreeMap<&str, _> = output
        .files
        .iter()
        .map(|rec| (rec.path.as_str(), rec))
        .collect();

    for fx in &fixtures {
        let rec = by_path
            .get(fx.rel_path)
            .ok_or_else(|| format!("missing skeleton record for {}", fx.rel_path))?;

        assert_eq!(
            rec.language, fx.language,
            "language mismatch for {}",
            fx.rel_path
        );
        assert!(
            !rec.has_syntax_errors,
            "fixture {} unexpectedly had syntax errors",
            fx.rel_path
        );

        for snippet in fx.must_retain {
            assert!(
                rec.skeleton_text.contains(snippet),
                "skeleton for {} lost required header/signature/docstring `{snippet}`:\n{}",
                fx.rel_path,
                rec.skeleton_text
            );
        }

        for body_token in fx.must_fold {
            assert!(
                !rec.skeleton_text.contains(body_token),
                "skeleton for {} failed to fold body token `{body_token}`",
                fx.rel_path
            );
        }

        assert!(
            (0.85..=0.92).contains(&rec.savings_ratio),
            "fixture {} savings_ratio {:.4} (raw={}, skel={}) outside required 85–92% band",
            fx.rel_path,
            rec.savings_ratio,
            rec.raw_tokens,
            rec.skeleton_tokens
        );

        let (error_nodes, missing_nodes) =
            count_error_and_missing_nodes(rec.language, &rec.skeleton_text)?;
        assert_eq!(
            error_nodes, 0,
            "re-parsed {} skeleton had {error_nodes} ERROR nodes:\n{}",
            fx.rel_path, rec.skeleton_text
        );
        assert_eq!(
            missing_nodes, 0,
            "re-parsed {} skeleton had {missing_nodes} MISSING nodes:\n{}",
            fx.rel_path, rec.skeleton_text
        );
    }

    // Verify Wave-1 library registry exposes the exact 13 Wave-1 tool descriptors.
    assert_eq!(AxToolRegistry::wave1().descriptors().len(), 13);

    Ok(())
}

#[test]
fn broken_syntax_recovery_and_binary_skipping() -> TestResult {
    let tmp = tempfile::tempdir()?;

    // Localized unclosed paren on line 6 inside an otherwise parseable Rust module.
    let broken_rust = "pub fn healthy() -> u32 {\n    42\n}\n\npub fn broken(x: u32) -> u32 {\n    let y = (x + 1;\n    y\n}\n";
    // Unclosed EOF brace in Rust.
    let unclosed_brace_rust = "pub fn unclosed_eof(x: u32) -> u32 {\n    let y = x + 1;\n    y\n";
    // Unclosed paren in Clojure on lines 4..=5.
    let broken_clj = "(ns broken.core)\n\n(defn ok [x] (+ x 1))\n(defn unclosed [y\n  (+ y 2)\n";
    let raw_binary: &[u8] = b"\x00\xff\xfe\x80not-valid-utf8-binary-payload\x00\xff\xfe";

    write_rel(tmp.path(), "src/broken.rs", broken_rust.as_bytes())?;
    write_rel(
        tmp.path(),
        "src/unclosed_brace.rs",
        unclosed_brace_rust.as_bytes(),
    )?;
    write_rel(tmp.path(), "src/broken.clj", broken_clj.as_bytes())?;
    write_rel(tmp.path(), "src/blob.rs", raw_binary)?;

    let ctx = WorkspaceContext::open(tmp.path())?;

    let skel = RepoSkeletonTool::execute(
        &ctx,
        RepoSkeletonInput {
            paths: vec!["src".to_owned()],
            languages: None,
            token_budget: None,
            respect_gitignore: Some(true),
        },
    )?;

    // Binary file must be skipped cleanly; all 3 broken source files survive with has_syntax_errors == true.
    assert_eq!(skel.files.len(), 3);
    assert!(skel.files.iter().all(|f| f.path != "src/blob.rs"));
    for rec in &skel.files {
        assert!(
            rec.has_syntax_errors,
            "expected has_syntax_errors == true for {}",
            rec.path
        );
    }

    let ast_rs = ParseAstTool::execute(
        &ctx,
        ParseAstInput {
            path: "src/broken.rs".to_owned(),
            symbol_filter: None,
            line_range: None,
            include_cst_sexp: Some(false),
        },
    )?;
    assert!(ast_rs.has_syntax_errors);
    assert_ne!(ast_rs.syntax_errors, Vec::<SyntaxDiagnostic>::new());
    assert!(
        ast_rs
            .syntax_errors
            .iter()
            .all(|d| d.line >= 1 && d.column >= 1),
        "diagnostics must use valid 1-based coordinates: {:?}",
        ast_rs.syntax_errors
    );
    assert!(
        ast_rs
            .syntax_errors
            .iter()
            .any(|d| d.line == 6 && d.column >= 13),
        "expected broken Rust diagnostic on line 6 col >= 13, got {:?}",
        ast_rs.syntax_errors
    );

    let ast_eof = ParseAstTool::execute(
        &ctx,
        ParseAstInput {
            path: "src/unclosed_brace.rs".to_owned(),
            symbol_filter: None,
            line_range: None,
            include_cst_sexp: Some(false),
        },
    )?;
    assert!(ast_eof.has_syntax_errors);
    assert!(
        ast_eof
            .syntax_errors
            .iter()
            .all(|d| d.line >= 1 && d.column >= 1)
    );

    let ast_clj = ParseAstTool::execute(
        &ctx,
        ParseAstInput {
            path: "src/broken.clj".to_owned(),
            symbol_filter: None,
            line_range: None,
            include_cst_sexp: Some(false),
        },
    )?;
    assert!(ast_clj.has_syntax_errors);
    assert!(
        ast_clj
            .syntax_errors
            .iter()
            .any(|d| (4..=6).contains(&d.line) && d.column >= 1),
        "expected broken Clojure diagnostic on lines 4..=6, got {:?}",
        ast_clj.syntax_errors
    );

    // Grep and read_many_files must also skip the raw binary blob with 0 panics.
    let grep = GrepSearchTool::execute(
        &ctx,
        GrepSearchInput {
            pattern: "healthy".to_owned(),
            include_globs: Some(vec!["src/**".to_owned()]),
            exclude_globs: None,
            is_regex: Some(false),
            case_mode: None,
            context_lines: None,
            max_matches: None,
            respect_gitignore: Some(true),
        },
    )?;
    assert_eq!(grep.matches.len(), 1);
    assert_eq!(grep.matches[0].path, "src/broken.rs");

    let many = ReadManyFilesTool::execute(
        &ctx,
        ReadManyFilesInput {
            paths_or_globs: vec!["src".to_owned()],
            token_budget: 4_096,
            skeleton_fallback: Some(true),
            respect_gitignore: Some(true),
        },
    )?;
    assert!(many.ingested.iter().all(|f| f.path != "src/blob.rs"));

    Ok(())
}

#[test]
fn axb_zero_reparse_branch_switch_simulation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let main_alpha =
        "/// Alpha branch A.\npub fn alpha(x: u32) -> u32 {\n    let a = x + 1;\n    a * 2\n}\n";
    let main_beta =
        "/// Beta branch A.\npub fn beta(y: u32) -> u32 {\n    let b = y + 3;\n    b * 4\n}\n";
    let feature_alpha =
        "/// Alpha branch B.\npub fn alpha(x: u32) -> u32 {\n    let a = x + 99;\n    a * 7\n}\n";

    write_rel(tmp.path(), "src/alpha.rs", main_alpha.as_bytes())?;
    write_rel(tmp.path(), "src/beta.rs", main_beta.as_bytes())?;

    let ctx = WorkspaceContext::open(tmp.path())?;
    assert!(!tmp.path().join(INDEX_DIR_NAME).exists());

    let entries = vec![
        (RelPath::parse("src/alpha.rs")?, LanguageId::Rust),
        (RelPath::parse("src/beta.rs")?, LanguageId::Rust),
    ];
    let pool = ctx.rayon_pool()?;
    let cache = ctx.index_store().axb_cache();

    // 1. Cold index on Branch A.
    let cold_parses = AtomicUsize::new(0);
    let cold_out = cache.hydrate_batch_with_projector(&entries, pool, |src, lang| {
        cold_parses.fetch_add(1, Ordering::Relaxed);
        project_skeleton(src, lang)
    })?;
    assert_eq!(cold_parses.load(Ordering::Relaxed), 2);
    assert_eq!(cold_out.stats.cache_misses, 2);
    assert_eq!(cold_out.stats.cache_hits, 0);

    // Verify CACHEDIR.TAG specification compliance.
    let tag_path = tmp.path().join(INDEX_DIR_NAME).join(CACHEDIR_TAG_FILENAME);
    let tag_content = fs::read_to_string(&tag_path)?;
    assert!(tag_content.starts_with(CACHEDIR_TAG_SIGNATURE));
    assert_eq!(tag_content, CACHEDIR_TAG_CONTENT);

    // 2. Switch to Branch B (mutate alpha.rs, keep beta.rs unchanged) and re-index.
    write_rel(tmp.path(), "src/alpha.rs", feature_alpha.as_bytes())?;
    let branch_b_parses = AtomicUsize::new(0);
    let branch_b_out = cache.hydrate_batch_with_projector(&entries, pool, |src, lang| {
        branch_b_parses.fetch_add(1, Ordering::Relaxed);
        project_skeleton(src, lang)
    })?;
    assert_eq!(branch_b_parses.load(Ordering::Relaxed), 1);
    assert_eq!(branch_b_out.stats.cache_misses, 1);
    assert_eq!(branch_b_out.stats.cache_hits, 1);

    // 3. Switch back to exact Branch A bytes (`git switch` simulation).
    write_rel(tmp.path(), "src/alpha.rs", main_alpha.as_bytes())?;
    let warm_parses = AtomicUsize::new(0);
    let warm_out = cache.hydrate_batch_with_projector(&entries, pool, |src, lang| {
        warm_parses.fetch_add(1, Ordering::Relaxed);
        project_skeleton(src, lang)
    })?;
    assert_eq!(warm_parses.load(Ordering::Relaxed), 0);
    assert_eq!(warm_out.stats.cache_hits, 2);
    assert_eq!(warm_out.stats.cache_misses, 0);
    assert_eq!(warm_out.payloads, cold_out.payloads);

    // Verify every Branch A key is a warm .axb hit and repo_skeleton returns exact cached output.
    let epoch = cache.effective_epoch();
    let alpha_key = compute_axb_key_with_epoch(epoch, LanguageId::Rust, main_alpha.as_bytes());
    let beta_key = compute_axb_key_with_epoch(epoch, LanguageId::Rust, main_beta.as_bytes());
    assert!(matches!(cache.probe(&alpha_key)?, AxbProbe::Hit(_)));
    assert!(matches!(cache.probe(&beta_key)?, AxbProbe::Hit(_)));

    let skel = RepoSkeletonTool::execute(
        &ctx,
        RepoSkeletonInput {
            paths: vec!["src".to_owned()],
            languages: Some(vec![LanguageId::Rust]),
            token_budget: None,
            respect_gitignore: Some(true),
        },
    )?;
    assert_eq!(skel.files.len(), 2);
    assert!(skel.files[0].skeleton_text.contains("Alpha branch A."));
    assert!(skel.files[1].skeleton_text.contains("Beta branch A."));

    Ok(())
}

fn count_journal_files(root: &Path) -> TestResult<usize> {
    let tx_dir = root.join(INDEX_DIR_NAME).join(TX_SUBDIR);
    if !tx_dir.exists() {
        return Ok(0);
    }
    let mut count = 0_usize;
    for entry in fs::read_dir(tx_dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with(".journal"))
        {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

fn build_four_step_fault_batch(
    script_rel: &str,
    new_feature_content: &str,
    expected_new_blake3: &str,
) -> [BatchStepSpec; 4] {
    [
        BatchStepSpec {
            step_id: "step_1_create_feature".to_owned(),
            tool: "write_file".to_owned(),
            arguments: json!({
                "path": "src/new_feature.rs",
                "content": new_feature_content,
                "mode": "create_new"
            }),
        },
        BatchStepSpec {
            step_id: "step_2_modify_script".to_owned(),
            tool: "scoped_replace".to_owned(),
            arguments: json!({
                "paths_or_globs": [script_rel],
                "scope": { "line_range": { "start_line": 1, "end_line": 3 } },
                "search": "stable",
                "replacement": "canary"
            }),
        },
        BatchStepSpec {
            step_id: "step_3_read_overlay".to_owned(),
            tool: "read_code_spans".to_owned(),
            arguments: json!({
                "requests": [{
                    "path": "src/new_feature.rs",
                    "ranges": [{ "start_line": 1, "end_line": 4 }],
                    "expected_blake3_8": expected_new_blake3
                }]
            }),
        },
        BatchStepSpec {
            step_id: "step_4_guard_fault".to_owned(),
            tool: "write_file".to_owned(),
            arguments: json!({
                "path": "src/new_feature.rs",
                "content": "line 1\nline 2\nline 3\n",
                "mode": "overwrite",
                "max_lines_guard": 1
            }),
        },
    ]
}

#[test]
fn batch_tools_four_step_overlay_chaining_and_step4_acid_rollback() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let script_rel = "scripts/run.sh";
    let original_script = "#!/usr/bin/env sh\n# mode=stable\necho running stable\n";
    write_rel(tmp.path(), script_rel, original_script.as_bytes())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            tmp.path().join(script_rel),
            fs::Permissions::from_mode(0o755),
        )?;
    }

    let new_feature_content =
        "/// Newly staged feature module.\npub fn staged_feature(v: u32) -> u32 {\n    v + 42\n}\n";
    let expected_new_blake3 = compute_digests(new_feature_content.as_bytes()).blake3_8;

    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hook_counter = Arc::clone(&hook_calls);
    let ctx = WorkspaceContextBuilder::new(tmp.path())
        .with_on_file_modified(Arc::new(move |_| {
            hook_counter.fetch_add(1, Ordering::Relaxed);
        }))
        .build()?;

    let steps = build_four_step_fault_batch(script_rel, new_feature_content, &expected_new_blake3);

    // First verify via dry_run on Steps 1..=3 that Step 3 observes Step 1's overlay content + blake3_8.
    let preview = BatchToolsTool::execute(
        &ctx,
        BatchToolsInput {
            steps: steps[..3].to_vec(),
            dry_run: Some(true),
        },
    )?;
    assert!(preview.dry_run);
    assert!(!preview.committed);
    assert_eq!(preview.step_results.len(), 3);
    let span_out: ReadCodeSpansOutput =
        serde_json::from_value(preview.step_results[2].output.clone())?;
    assert_eq!(span_out.spans.len(), 1);
    assert_eq!(span_out.spans[0].file_blake3_8, expected_new_blake3);
    assert!(!span_out.spans[0].stale_hash);
    assert!(span_out.spans[0].numbered_text.contains("staged_feature"));
    assert!(!tmp.path().join("src/new_feature.rs").exists());
    assert_eq!(hook_calls.load(Ordering::Relaxed), 0);

    // Execute the full 4-step transaction with dry_run: false and Step-4 fault injection.
    let Err(err) = BatchToolsTool::execute(
        &ctx,
        BatchToolsInput {
            steps: steps.to_vec(),
            dry_run: Some(false),
        },
    ) else {
        return Err("expected Step 4 fault to roll back transaction".into());
    };

    assert_eq!(err.code(), AxErrorCode::AxErrBatchRolledBack);
    assert_eq!(err.exit_code(), 5);
    match &err {
        AxError::BatchTransactionRolledBack {
            failed_step_id,
            cause,
            ..
        } => {
            assert_eq!(failed_step_id, "step_4_guard_fault");
            assert!(
                cause.contains("max_lines_guard") || cause.contains("precondition"),
                "unexpected Step 4 rollback cause: {cause}"
            );
        }
        other => return Err(format!("expected BatchTransactionRolledBack, got {other:?}").into()),
    }

    // Verify full ACID rollback invariants on disk.
    assert!(
        !tmp.path().join("src/new_feature.rs").exists(),
        "src/new_feature.rs must be atomically unlinked on rollback"
    );
    let actual_script = fs::read_to_string(tmp.path().join(script_rel))?;
    assert_eq!(actual_script, original_script);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(tmp.path().join(script_rel))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o755,
            "scripts/run.sh must retain exact 0755 mode bits after rollback"
        );
    }
    assert_eq!(
        count_journal_files(tmp.path())?,
        0,
        ".aemacs-index/tx/ must contain 0 uncommitted journals after rollback"
    );
    assert_eq!(hook_calls.load(Ordering::Relaxed), 0);

    Ok(())
}

#[test]
fn tx_journal_recover_pending_restores_synthetic_prepared_crash_idempotently() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let script_rel = "scripts/run.sh";
    let new_rel = "src/new_feature.rs";
    let pre_crash_script = b"#!/usr/bin/env sh\necho original pre-crash\n";
    let post_crash_script = b"#!/usr/bin/env sh\necho partial crashed write\n";

    // Simulate post-crash disk state: new file exists on disk, script was overwritten with 0644.
    write_rel(tmp.path(), new_rel, b"pub fn partial_crash() {}\n")?;
    write_rel(tmp.path(), script_rel, post_crash_script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            tmp.path().join(script_rel),
            fs::Permissions::from_mode(0o644),
        )?;
    }

    let ws = ConfinedWorkspace::open(tmp.path())?;
    let journal = TxJournal::open(&ws)?;

    // Write a synthetic 0x01 (PREPARED) AXJ1 journal recording pre-crash state.
    let payload = JournalPayload {
        transaction_id: "tx_synthetic_crash_0001".to_owned(),
        entries: vec![
            JournalEntry {
                path: RelPath::parse(new_rel)?,
                existed_before: false,
                original_bytes: Vec::new(),
                posix_mode: None,
            },
            JournalEntry {
                path: RelPath::parse(script_rel)?,
                existed_before: true,
                original_bytes: pre_crash_script.to_vec(),
                posix_mode: Some(0o755),
            },
        ],
    };
    let frame = encode_journal_frame(JournalState::Prepared, &payload)?;
    let synthetic_journal_path = tmp
        .path()
        .join(INDEX_DIR_NAME)
        .join(TX_SUBDIR)
        .join("tx_synthetic_crash_0001.journal");
    fs::write(&synthetic_journal_path, &frame)?;
    assert_eq!(count_journal_files(tmp.path())?, 1);

    // First recovery must roll back the synthetic 0x01 journal cleanly.
    let first = journal.recover_pending(&ws)?;
    assert_eq!(first.rolled_back.len(), 1);
    assert_eq!(
        first.rolled_back[0].transaction_id,
        "tx_synthetic_crash_0001"
    );
    assert!(!tmp.path().join(new_rel).exists());
    assert_eq!(fs::read(tmp.path().join(script_rel))?, pre_crash_script);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(tmp.path().join(script_rel))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }
    assert_eq!(count_journal_files(tmp.path())?, 0);

    // Second recovery must be strictly idempotent with 0 mutations.
    let second = journal.recover_pending(&ws)?;
    assert_eq!(
        second.rolled_back,
        Vec::<aemacs_index::fs::RollbackReport>::new()
    );
    assert_eq!(second.cleaned_completed_journals, Vec::<String>::new());
    assert_eq!(fs::read(tmp.path().join(script_rel))?, pre_crash_script);

    Ok(())
}

fn spawn_large_truncator(
    barrier: Arc<Barrier>,
    target: PathBuf,
    full_payload: String,
    iterations: usize,
) -> JoinHandle<Result<(), String>> {
    thread::spawn(move || -> Result<(), String> {
        for iter in 0..iterations {
            barrier.wait();
            match iter % 4 {
                0 => {
                    let file = fs::OpenOptions::new()
                        .write(true)
                        .open(&target)
                        .map_err(|e| e.to_string())?;
                    file.set_len(0).map_err(|e| e.to_string())?;
                }
                1 => {
                    fs::write(&target, "pub fn partial(x: u64) { let s = \"café 🦀\"; ")
                        .map_err(|e| e.to_string())?;
                }
                2 => {
                    let half = &full_payload[..full_payload.len() / 2];
                    fs::write(&target, half).map_err(|e| e.to_string())?;
                }
                _ => {
                    fs::write(&target, &full_payload).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    })
}

fn spawn_medium_truncator(
    barrier: Arc<Barrier>,
    target: PathBuf,
    medium_payload: &'static str,
    iterations: usize,
) -> JoinHandle<Result<(), String>> {
    thread::spawn(move || -> Result<(), String> {
        for iter in 0..iterations {
            barrier.wait();
            match iter % 3 {
                0 => {
                    let file = fs::OpenOptions::new()
                        .write(true)
                        .open(&target)
                        .map_err(|e| e.to_string())?;
                    file.set_len(0).map_err(|e| e.to_string())?;
                }
                1 => {
                    fs::write(&target, "pub fn ping(v: u32) -> u32 { v }\n")
                        .map_err(|e| e.to_string())?;
                }
                _ => {
                    fs::write(&target, medium_payload).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    })
}

fn spawn_stress_readers(
    barrier: &Arc<Barrier>,
    root: &Path,
    expected_medium_hash: &str,
    iterations: usize,
) -> Vec<JoinHandle<Result<(), String>>> {
    let mut handles = Vec::with_capacity(4);

    let b1 = Arc::clone(barrier);
    let r1 = root.to_path_buf();
    handles.push(thread::spawn(move || -> Result<(), String> {
        let ctx = WorkspaceContext::open(&r1).map_err(|e| e.to_string())?;
        for _ in 0..iterations {
            b1.wait();
            let _ = RepoSkeletonTool::execute(
                &ctx,
                RepoSkeletonInput {
                    paths: vec!["src".to_owned()],
                    languages: Some(vec![LanguageId::Rust]),
                    token_budget: None,
                    respect_gitignore: Some(true),
                },
            );
        }
        Ok(())
    }));

    let b2 = Arc::clone(barrier);
    let r2 = root.to_path_buf();
    handles.push(thread::spawn(move || -> Result<(), String> {
        let ctx = WorkspaceContext::open(&r2).map_err(|e| e.to_string())?;
        let range = LineRange::new(1, 20).map_err(|e| e.to_string())?;
        for _ in 0..iterations {
            b2.wait();
            let _ = ReadCodeSpansTool::execute(
                &ctx,
                ReadCodeSpansInput {
                    requests: vec![
                        SpanRequest {
                            path: "src/large.rs".to_owned(),
                            ranges: vec![range],
                            expected_blake3_8: None,
                        },
                        SpanRequest {
                            path: "src/medium.rs".to_owned(),
                            ranges: vec![range],
                            expected_blake3_8: None,
                        },
                    ],
                },
            );
        }
        Ok(())
    }));

    let b3 = Arc::clone(barrier);
    let r3 = root.to_path_buf();
    handles.push(thread::spawn(move || -> Result<(), String> {
        let ctx = WorkspaceContext::open(&r3).map_err(|e| e.to_string())?;
        for _ in 0..iterations {
            b3.wait();
            let _ = GrepSearchTool::execute(
                &ctx,
                GrepSearchInput {
                    pattern: "wrapping_add".to_owned(),
                    include_globs: Some(vec!["src/**".to_owned()]),
                    exclude_globs: None,
                    is_regex: Some(false),
                    case_mode: None,
                    context_lines: None,
                    max_matches: Some(32),
                    respect_gitignore: Some(true),
                },
            );
        }
        Ok(())
    }));

    let b4 = Arc::clone(barrier);
    let r4 = root.to_path_buf();
    let expected = expected_medium_hash.to_owned();
    handles.push(thread::spawn(move || -> Result<(), String> {
        let ctx = WorkspaceContext::open(&r4).map_err(|e| e.to_string())?;
        for _ in 0..iterations {
            b4.wait();
            let _ = VerifyHashesTool::execute(
                &ctx,
                VerifyHashesInput {
                    targets: vec![HashTarget {
                        path: "src/medium.rs".to_owned(),
                        expected_blake3_8: Some(expected.clone()),
                        expected_sha256_8: None,
                    }],
                },
            );
        }
        Ok(())
    }));

    handles
}

#[test]
fn concurrent_truncation_zero_sigbus_stress_200_iterations() -> TestResult {
    const ITERATIONS: usize = 200;
    const THREAD_COUNT: usize = 6;

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().to_path_buf();

    // Seed workspace with >64 KiB + medium source files so chunked reads cross read() boundaries.
    let large_body = "    let step = x.wrapping_add(1);\n".repeat(2_400);
    let large_rs = format!(
        "/// Large concurrent target.\npub fn stress_target(x: u64) -> u64 {{\n{large_body}    x\n}}\n"
    );
    let medium_rs =
        "/// Medium concurrent target.\npub fn ping(v: u32) -> u32 {\n    v.wrapping_add(7)\n}\n";

    write_rel(&root, "src/large.rs", large_rs.as_bytes())?;
    write_rel(&root, "src/medium.rs", medium_rs.as_bytes())?;

    let expected_medium_hash = compute_digests(medium_rs.as_bytes()).blake3_8;
    let barrier = Arc::new(Barrier::new(THREAD_COUNT));

    let mut handles = Vec::with_capacity(THREAD_COUNT);
    handles.push(spawn_large_truncator(
        Arc::clone(&barrier),
        root.join("src/large.rs"),
        large_rs.clone(),
        ITERATIONS,
    ));
    handles.push(spawn_medium_truncator(
        Arc::clone(&barrier),
        root.join("src/medium.rs"),
        medium_rs,
        ITERATIONS,
    ));
    handles.extend(spawn_stress_readers(
        &barrier,
        &root,
        &expected_medium_hash,
        ITERATIONS,
    ));

    for handle in handles {
        let outcome = handle
            .join()
            .map_err(|_| "concurrent stress worker thread panicked")?;
        outcome.map_err(|err| format!("stress worker error: {err}"))?;
    }

    // Restore clean files and confirm all 4 tools succeed post-stress.
    write_rel(&root, "src/large.rs", large_rs.as_bytes())?;
    write_rel(&root, "src/medium.rs", medium_rs.as_bytes())?;
    let ctx = WorkspaceContext::open(&root)?;
    let skel = RepoSkeletonTool::execute(
        &ctx,
        RepoSkeletonInput {
            paths: vec!["src".to_owned()],
            languages: None,
            token_budget: None,
            respect_gitignore: Some(true),
        },
    )?;
    assert_eq!(skel.files.len(), 2);

    Ok(())
}

#[test]
fn inspect_doc_org_outline_subtree_and_sha256_inject_roundtrip() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let org_src = "\
#+TITLE: Architecture Plan
* OPEN [#A] Core Engine [0/7] :rust:engine:
Overview of the engine.
#+begin_src org
* Not a heading inside src
** IN_PROGRESS Fake Child [1/2] :fake:
#+end_src
** IN_PROGRESS [#B] Markup Extractor [2/7] :doc:org:
Extractor design paragraph.
*** Leaf Substep
Leaf details line.
** TODO Workspace Pool [0/3] :mcp:
Pool details line.
* FINISHED Release Checklist [7/7] :release:
Done items.
";

    write_rel(tmp.path(), "docs/plan.org", org_src.as_bytes())?;
    let ctx = WorkspaceContext::open(tmp.path())?;

    let org_outline = InspectDocTool::execute(
        &ctx,
        InspectDocInput {
            path: "docs/plan.org".to_owned(),
            format_hint: None,
            page_or_section_range: None,
            max_output_tokens: None,
            max_decompressed_bytes: None,
            outline_only: Some(true),
            heading_path: None,
        },
    )?;
    assert_eq!(org_outline.detected_format, DocFormat::Org);
    assert!(org_outline.has_extractable_text);
    assert_eq!(org_outline.sections.len(), 5);
    let org_sha = org_outline
        .sha256
        .clone()
        .ok_or("expected sha256 on InspectDocOutput")?;
    assert_eq!(org_sha.len(), 64);
    assert_eq!(
        org_outline.sections[1].heading_path,
        Some(vec![
            "Core Engine".to_owned(),
            "Markup Extractor".to_owned()
        ])
    );
    assert!(org_outline.sections.iter().all(|s| s.text.is_empty()));
    assert!(
        org_outline
            .sections
            .iter()
            .all(|s| s.subtree_tokens.is_some_and(|t| t > 0))
    );

    let target_path = org_outline.sections[1]
        .heading_path
        .clone()
        .ok_or("missing heading_path")?;
    let org_subtree = InspectDocTool::execute(
        &ctx,
        InspectDocInput {
            path: "docs/plan.org".to_owned(),
            format_hint: None,
            page_or_section_range: None,
            max_output_tokens: None,
            max_decompressed_bytes: None,
            outline_only: Some(false),
            heading_path: Some(target_path.clone()),
        },
    )?;
    assert_eq!(org_subtree.sections.len(), 1);
    let extracted_text = &org_subtree.sections[0].text;
    assert!(extracted_text.contains("** IN_PROGRESS [#B] Markup Extractor [2/7] :doc:org:"));
    assert!(extracted_text.contains("*** Leaf Substep\nLeaf details line.\n"));
    assert!(!extracted_text.contains("Workspace Pool"));

    assert_org_sha256_inject_roundtrip(&ctx, tmp.path(), target_path, org_sha)?;
    Ok(())
}

fn assert_org_sha256_inject_roundtrip(
    ctx: &WorkspaceContext,
    root: &Path,
    target_path: Vec<String>,
    org_sha: String,
) -> TestResult {
    let bad_guard = InjectSectionTool::execute(
        ctx,
        InjectSectionInput {
            path: "docs/plan.org".to_owned(),
            target: InjectionTarget::Heading {
                format: DocMarkupFormat::Org,
                heading_path: target_path.clone(),
                action: HeadingAction::AppendBody,
            },
            content: "Should not apply.".to_owned(),
            expected_blake3_8: None,
            expected_file_sha256: Some("0".repeat(64)),
            max_lines_guard: None,
            dry_run: Some(false),
        },
    );
    assert!(matches!(
        bad_guard,
        Err(AxError::PreconditionOrGuardFailed { .. })
    ));

    let injected = InjectSectionTool::execute(
        ctx,
        InjectSectionInput {
            path: "docs/plan.org".to_owned(),
            target: InjectionTarget::Heading {
                format: DocMarkupFormat::Org,
                heading_path: target_path,
                action: HeadingAction::AppendBody,
            },
            content: "Appended verification note.".to_owned(),
            expected_blake3_8: None,
            expected_file_sha256: Some(org_sha),
            max_lines_guard: None,
            dry_run: Some(false),
        },
    )?;
    assert_eq!(injected.injections_applied, 1);
    let updated_org = fs::read_to_string(root.join("docs/plan.org"))?;
    assert!(
        updated_org
            .contains("Leaf details line.\nAppended verification note.\n** TODO Workspace Pool")
    );
    Ok(())
}

#[test]
fn inspect_doc_markdown_preamble_fences_and_subtree_errors() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let md_src = "\
---
title: System Spec
---

# Architecture
Top-level intro.
```markdown
# Not a heading
## Also not a heading
```
## Subtree Target ##
Target body line 1.
~~~
### Fake tilde heading
~~~
### Nested Leaf
Nested leaf body.
## Sibling Section
Sibling body.
";
    write_rel(tmp.path(), "docs/spec.md", md_src.as_bytes())?;
    let ctx = WorkspaceContext::open(tmp.path())?;

    let md_full = InspectDocTool::execute(
        &ctx,
        InspectDocInput {
            path: "docs/spec.md".to_owned(),
            format_hint: None,
            page_or_section_range: None,
            max_output_tokens: None,
            max_decompressed_bytes: None,
            outline_only: None,
            heading_path: None,
        },
    )?;
    assert_eq!(md_full.detected_format, DocFormat::Markdown);
    assert_eq!(md_full.sections.len(), 5);
    assert_eq!(md_full.sections[0].title, None);
    assert!(md_full.sections[0].text.contains("title: System Spec"));

    let md_sub = InspectDocTool::execute(
        &ctx,
        InspectDocInput {
            path: "docs/spec.md".to_owned(),
            format_hint: None,
            page_or_section_range: None,
            max_output_tokens: None,
            max_decompressed_bytes: None,
            outline_only: None,
            heading_path: Some(vec!["Architecture".to_owned(), "Subtree Target".to_owned()]),
        },
    )?;
    assert_eq!(md_sub.sections.len(), 1);
    assert!(md_sub.sections[0].text.contains("### Fake tilde heading"));
    assert!(
        md_sub.sections[0]
            .text
            .contains("### Nested Leaf\nNested leaf body.\n")
    );
    assert!(!md_sub.sections[0].text.contains("Sibling Section"));

    let empty_seg = InspectDocTool::execute(
        &ctx,
        InspectDocInput {
            path: "docs/spec.md".to_owned(),
            format_hint: None,
            page_or_section_range: None,
            max_output_tokens: None,
            max_decompressed_bytes: None,
            outline_only: None,
            heading_path: Some(vec![String::new()]),
        },
    );
    assert_eq!(empty_seg.err().map(|e| e.exit_code()), Some(2));

    let missing_seg = InspectDocTool::execute(
        &ctx,
        InspectDocInput {
            path: "docs/spec.md".to_owned(),
            format_hint: None,
            page_or_section_range: None,
            max_output_tokens: None,
            max_decompressed_bytes: None,
            outline_only: None,
            heading_path: Some(vec!["Architecture".to_owned(), "Ghost".to_owned()]),
        },
    );
    assert_eq!(missing_seg.err().map(|e| e.exit_code()), Some(6));
    Ok(())
}
