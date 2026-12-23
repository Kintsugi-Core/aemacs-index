# Architecture of `aemacs-index` (`ax`)

This document explains how `aemacs-index` (`ax`) turns a raw multi-language repository into compact, cache-friendly context and rollback-safe edits — without shell pipelines, unsafe memory mapping, or opaque summarization models.

Every mechanism below is organized as a **4-layer funnel**. Each layer discards irrelevant bytes while preserving structural truth, provenance, and exact line coordinates so humans and AI coding agents can zoom in on demand without ever losing grounding.

---

## System Overview

`aemacs-index` is split cleanly into two Rust workspace crates:

- **`crates/aemacs-index`** — A pure synchronous/`rayon` library crate containing all capability-confined I/O, Tree-sitter parsing, binary caching, graph extraction, ranking, semantic slicing, packing, and transactional mutation logic. It can be embedded directly in-process by editors or IDEs with zero IPC overhead.
- **`crates/ax-cli`** — A thin binary frontend wrapping the exact same 16 registered tool contracts as both `clap`-parsed CLI subcommands and an `FD 1`-pure Model Context Protocol (`MCP`) stdio JSON-RPC 2.0 server (`ax serve --mcp`).

```mermaid
flowchart TD
    Caller["Human CLI / AI Agent / In-Process Editor"] --> Surface["Unified Tool Contract (16 Fail-Closed Endpoints)"]
    Surface --> L1["Layer 1: Confinement, AXB1 Cache & Tree-sitter Skeletons"]
    L1 --> L2["Layer 2: AXS1 Symbol Graph, Chiral PPR & CPM-Leiden"]
    L2 --> L3["Layer 3: Causal Slicing (Offline SCIP / Quarantined LSP)"]
    L3 --> L4["Layer 4: Two-Zone Packing, ReadRecipe & AXJ1 Atomic Edits"]
    L4 --> Result["Compact Context / Verified Spans / Rolled-Back or Committed Diff"]
```

---

## Layer 1: Workspace Confinement, Incremental Indexing & Lossless Skeletons

Before any parser or graph algorithm runs, Layer 1 enforces strict filesystem boundaries and avoids wasting CPU re-parsing unchanged files.

### Capability-Scoped Filesystem Confinement

Instead of concatenating path strings and hoping a subsequent syscall lands inside the repository, `ax` opens the workspace root once as a capability handle via `cap-std` and `rustix`. Every relative path goes through `RelPath` validation before touching disk:

- Windows separators are normalized to POSIX `/` paths.
- Absolute paths, parent traversals (`..`), and embedded `NUL` bytes are rejected immediately with no filesystem I/O.
- Directories are traversed component-by-component without following symlinks that could escape the workspace root.
- Writes targeting sensitive metadata directories (`.git/`, `.jj/`, `.hg/`, and `.aemacs-index/`) are hard-blocked by a write barrier so autonomous edits cannot tamper with VCS hooks or the index cache itself.

Reads stream in fixed `64 KiB` heap buffers, sniff the opening `8 KiB` window to skip binary files (`NUL` bytes or invalid UTF-8), and compute dual cryptographic digests in a single pass: **`BLAKE3`** (64-char full and 8-char prefix) and **`SHA-256`** (8-char prefix). Those short `blake3_8` prefixes follow every symbol and line span through the entire pipeline to catch stale reads before any edit commits.

### Content-Addressed `AXB1` Cache (Zero `mmap`)

Incremental speed comes from storing parsed AST/skeleton projections inside `.aemacs-index/` as `AXB1` binary blobs:

- **Cache Key:** Domain-separated (`AXB_KEY_V1`) over the file's `BLAKE3-256` digest and the active Tree-sitter grammar ABI epoch, so upgrading a grammar automatically invalidates stale entries without manual cache clearing.
- **Wire Format:** Fixed 44-byte `AXB1` header + `postcard`-serialized projection compressed with **pure-safe `LZ4`** (`safe-encode`, `safe-decode`, `checked-decode`) and capped at `64 MiB` on decompression.
- **Why Zero `mmap`?** Memory-mapping files that another process (like `git checkout` or an editor) truncates mid-read can trigger an unrecoverable `SIGBUS` crash. Streaming heap reads in `64 KiB` chunks cost virtually nothing on modern SSDs and eliminate that failure class completely.

### Lossless Tree-sitter Skeleton Projection

`ax` compiles 10 Tree-sitter grammars directly into the binary — **Rust, Clojure, Python, Haskell, Go, TypeScript, TSX, JavaScript, C, and C++** — and keeps a per-thread reusable parser pool to avoid allocation churn during parallel `rayon` scans.

When producing a skeleton (`repo_skeleton`), `ax` keeps everything that defines a module's contract — imports, type definitions, traits/interfaces, visibility modifiers, lifetimes, function signatures, and doc comments — and replaces implementation bodies with concise line-range placeholders such as `/* body: L61-L157 (97 lines) */`. Because the output remains valid, readable source syntax, a reader or model grasps the full public API of a file at a fraction of the token cost.

To keep token budgeting deterministic across machines and free of heavyweight tokenizer downloads, `ax` estimates tokens in a single linear pass over UTF-8 characters: it counts leading indentation blocks (4 spaces or 1 tab), splits identifiers on underscores and `camelCase` boundaries, charges subwords roughly by 4-character chunks, counts punctuation individually, and scales multibyte UTF-8 characters smoothly without allocations or overflow.

---

## Layer 2: Multi-Language Symbol Graph, Cross-File Linking & Topological Ranking

Syntax skeletons tell you *what* each file declares, but they do not tell you *which symbols matter most* when working on a specific task. Layer 2 builds a directed, typed multigraph across the entire repository and ranks it deterministically.

### Flat `AXS1` CSR Snapshots

Once Layer 1 finishes extracting definitions and raw references in parallel, `ax` links references across files and writes the resulting graph into a flat Compressed Sparse Row (`CSR`) snapshot (`AXS1` format: 64-byte header, flat node/edge arrays, 32-byte trailer).

Instead of mutating a shared database in place, new snapshots are written atomically to a sibling file and promoted via an atomic `HEAD` pointer swap. Old snapshots are garbage-collected automatically while keeping the 2 most recent generations on disk, so concurrent readers stay lock-free and never observe a half-written graph.

### Deterministic 4-Stage Cross-File Linker

Resolving an identifier like `parse` or `Config` without running a full compiler requires predictable precedence rules. The linker runs four ordered stages for every raw reference and stops at the first unambiguous match:

1. **Exact Qualified Match:** Matches a globally unique fully qualified name or explicit module-path-qualified symbol.
2. **Intra-File Match:** Prefers a definition located in the exact same file.
3. **Imported Scope Match:** Searches modules or symbols explicitly imported by the referencing file.
4. **Unique Workspace-Wide Fallback:** Links to a short name only when exactly one definition with that name exists across the entire workspace.

When multiple candidates remain ambiguous, the linker refuses to invent a false edge.

### Chiral Edge Weights

Not every relationship carries equal architectural weight, and following an edge forward means something different than following it backward. For example, knowing that `checkout` calls `charge_card` is a stronger dependency signal than knowing `charge_card` happens to be called by one of fifty handlers.

`ax` therefore stores **chiral** (direction-aware) weights for all 6 edge kinds:

| Edge Kind | Forward Weight | Backward Weight | Architectural Meaning |
| :--- | :---: | :---: | :--- |
| `Calls` | `1.00` | `0.45` | Direct caller-to-callee invocation |
| `UsesType` | `0.95` | `0.35` | Function or struct depends on a type |
| `Implements` | `0.85` | `0.85` | Type implements a trait or interface |
| `Defines` | `0.80` | `0.60` | Container defines a nested child symbol |
| `Imports` | `0.50` | `0.15` | Module imports another module or symbol |
| `ReferencesDoc` | `0.35` | `0.35` | Documentation comment mentions a symbol |

### Personalized PageRank (Without Hub Dominance)

Imagine dropping a curious reader onto your task's focal symbols (the **seeds**) and letting them wander through the code graph:

- On each step, with probability **0.85**, the reader follows one of the outgoing chiral edges — preferring strong call and type links over weak imports or doc mentions.
- With the remaining **0.15** probability (or when landing on a dead-end node with no outgoing edges), the reader jumps straight back to your focal seeds.

Run that random walk until the visit probabilities settle (up to 100 iterations, stopping early when total L1 drift drops below one part in a million), and you get a natural relevance score for every symbol in the repository.

Three engineering safeguards make this ranking genuinely useful on real codebases:

- **IDF Hub Damping (floor `0.05`):** Utility symbols like `log`, `Result`, or `Error` get referenced everywhere. Inverse-document-frequency damping gently lowers their pull so core business logic stays near the top instead of drowning under utility plumbing.
- **Aitken Acceleration:** Every 4 iterations, `ax` applies Aitken sequence extrapolation to converge faster on tightly coupled graphs without changing the final fixed point.
- **Bit-Deterministic Summation:** Parallel floating-point reductions can reorder additions and shift rankings by tiny rounding differences between runs. The PageRank solver runs single-threaded over the compact CSR arrays using **Neumaier compensated summation**, guaranteeing bit-identical scores across runs and machines.

### CPM-Leiden Community Detection

To group symbols into meaningful subsystems (for `repo_map` diversity and `symbol_graph_query --mode community`), `ax` runs deterministic **Constant Potts Model (CPM) Leiden clustering** using a fixed seed and up to 16 refinement passes.

Unlike classic modularity clustering, CPM does not suffer from a resolution limit that accidentally merges small, cohesive modules into giant blobs on large monorepos. You can tune cluster granularity with `--gamma` between `0.02` (broader subsystems) and `0.15` (tighter modules), defaulting to `0.05`.

---

## Layer 3: Causal Program Slicing & Trust-Quarantined Semantics

Syntactic AST graphs are fast and self-contained, but dynamic dispatch, traits, and overloaded method names sometimes require full compiler-grade type resolution. Layer 3 adds an optional semantic tier for `code_slice` while strictly protecting the host machine from untrusted repository side effects.

```mermaid
flowchart TD
    Req["code_slice(symbol, direction, max_depth 1..=6)"] --> Auto{"Preferred Backend?"}
    Auto -->|"auto or scip"| Scip["Offline .scip Index (index.scip / .aemacs-index/index.scip)"]
    Scip -->|"Found"| LspTier["Provenance: LspVerified (weight 1.0)"]
    Scip -->|"Missing & auto"| LspGate{"LSP Trust Gate"}
    Auto -->|"headless-lsp"| LspGate
    LspGate -->|"Trusted / Sandboxed"| Lsp["Headless JSON-RPC LSP (11-Key Scrubbed Env)"]
    Lsp -->|"Resolved"| LspTier
    LspGate -->|"Untrusted (Default)"| FallbackCheck{"allow_ast_fallback == true?"}
    Lsp -->|"Unavailable"| FallbackCheck
    Scip -->|"Missing & forced scip"| FallbackCheck
    FallbackCheck -->|"false (Fail-Closed)"| Err["Exit 7: AX_ERR_SEMANTIC_UNAVAILABLE"]
    FallbackCheck -->|"true (Explicit Opt-In)"| AstTier["Provenance: AstExtracted (weight 0.7)"]
```

### Zero-Daemon Offline `.scip` Reader

If a repository contains a precomputed `index.scip` or `.aemacs-index/index.scip`, `ax` reads it directly through the same `cap-std` confinement handle in `64 KiB` heap chunks — **zero spawned processes**, **zero `mmap`**, and strict protobuf wire-bounds validation before decoding. Edges sourced from `.scip` carry the highest provenance tier (`LspVerified`, weight `1.0`).

### Quarantined Headless LSP Backend

Language servers often execute arbitrary build scripts, proc-macros, or project plugins when opened inside a repository. Because `ax` may inspect untrusted codebases, headless LSP execution is **quarantined by default**:

- **Default Mode (`untrusted`):** No external language server is launched unless you explicitly opt in via `--lsp-trust=trusted`, `AX_LSP_TRUST=trusted`, `--sandboxed`, or `AX_SANDBOXED=1`.
- **Scrubbed Environment Allowlist:** When an LSP process *is* spawned, it inherits only 10 safe baseline environment variables (`PATH`, `HOME`, `USER`, `LANG`, `LC_ALL`, `TMPDIR`, `TEMP`, `SYSTEMROOT`, `RUSTUP_HOME`, `CARGO_HOME`), preventing API tokens or cloud credentials from leaking into project plugins.

### Fail-Closed Provenance Tracking

Every edge returned by `code_slice` declares how it was discovered:

- **`LspVerified` (`1.0`):** Confirmed by a semantic `.scip` index or headless LSP server.
- **`AstExtracted` (`0.7`):** Derived purely from Tree-sitter syntactic analysis.
- **`DocReferenced` (`0.4`):** Inferred from documentation or comment cross-references.

When no semantic backend is available (or trust policy blocks headless LSP), `code_slice` **fails closed** with exit code `7` (`AX_ERR_SEMANTIC_UNAVAILABLE`) rather than silently downgrading accuracy. Passing `--allow-ast-fallback` explicitly permits degraded `AST_EXTRACTED` slicing and marks `degraded_provenance: true` in the response. Traversal depth is bounded to `1..=6` hops (default `2`).

---

## Layer 4: Two-Zone Budget Packing, `ReadRecipe` Provenance & Atomic Mutations

Having ranked symbols and causal slices is only half the battle. Layer 4 turns them into **cache-friendly prompts** and **crash-atomic edits**.

### Marginal-Gain Packing (Modified CELF)

Packing a fixed token budget is a classic trade-off: a single huge function might score slightly higher than three crisp structs, yet including those three structs gives far better understanding per token spent.

`ax` uses a lazy greedy packer (`Modified CELF`) with three domain-specific refinements:

1. **Smoothed Cost Floor:** Every item's cost adds a small constant offset (`tokens + 12`) so tiny 1-token identifiers cannot crowd out meaningful API definitions by exploiting division-by-tiny-numbers.
2. **Diversity Damping (`omega = 0.30`):** As more symbols from the same file or CPM-Leiden community are picked, the marginal bonus for taking yet another item from that same neighborhood tapers off smoothly — giving you a representative cross-section of the architecture instead of 40 lines from one file.
3. **Atomic Signature-Type Closure & Near-Seed Body Upgrades:** Selecting a function signature pulls along its referenced signature types so nothing dangles unexplained, and callables within **2 hops** of your focal seeds are eligible to upgrade from folded skeleton stubs to full implementation bodies when budget allows.

### Two-Zone KV-Prefix-Cache Layout

Modern LLM inference engines cache the computed attention state (KV-cache) of identical prompt prefixes. If a tool mixes changing task details into the very top of its repository map, the entire prefix misses the cache on every turn.

`ax map` solves this structurally by dividing output into two explicitly delimited zones:

```text
=== [ZONE_A: STATIC_REPOSITORY_BACKBONE] ===
... high-centrality architectural hubs (30%–40% of budget, default 35%) ...
=== [ZONE_B: DYNAMIC_TASK_FOCUS] ===
... seed-biased frontier, causal neighbors & upgraded bodies (remaining budget) ...
```

Because **Zone A** reflects only the repository's structural backbone (independent of the current turn's ephemeral seeds), its text stays byte-for-byte stable across tasks until the repository itself changes. Only **Zone B** shifts as you move from bug to bug.

### Deferred Hydration with `[READ_RECIPE]` Pointers

When a budget fills up during `repo_map` or `code_slice`, `ax` does not silently truncate code and hope the caller notices. Excess spans fold into lossless single-line pointers:

```text
[READ_RECIPE] crates/aemacs-index/src/token.rs | lines=61:157 | blake3_8=831ff3a5 | symbol="estimate_tokens"
```

Later, passing that exact line to `ax spans --recipe "<line>"` (or `read_code_spans`) re-hydrates lines `61..=157` verbatim and checks `blake3_8` to guarantee the file has not drifted in the meantime.

### Crash-Atomic & Rollback-Safe Mutations

All five mutating endpoints (`ast_refactor`, `scoped_replace`, `write_file`, `inject_section`, and `batch_tools`) follow strict safety invariants — and none of them provide file deletion:

- **Syntax-Aware & Scoped Edits:** `ast_refactor` parses files before rewriting, rejects files with syntax errors unless `--allow-syntax-errors` is set, and guards against unexpected blast radius via `--max-lines-guard`. `scoped_replace` resolves exact disjoint Tree-sitter byte ranges (`comments`, `doc_comments`, `strings`, `imports`, `function:NAME`, `struct:NAME`, or `lines:START:END`) and guarantees every byte outside those ranges remains untouched. Regex searches compile with a `10 MiB` automaton cap and reject backtracking constructs (lookaround and backreferences).
- **Optimistic Hash Guards & Sibling Temp Commits:** Every file write can require an expected `blake3_8` digest. Modified contents write to a sibling temporary file inside the same confined directory, preserve POSIX permission bits on Unix, and swap atomically via rename + directory sync.
- **Transactional Batching (`VirtualOverlay` + `AXJ1` Undo Journal):** Multi-step `batch_tools` transactions execute sequentially against an in-memory `VirtualOverlay` so later steps see earlier uncommitted edits immediately (read-your-own-writes). On commit, pre-images of every touched file (original bytes, mode, and `BLAKE3-256` frame checksum) are persisted to a binary `AXJ1` journal inside `.aemacs-index/`. If any step fails — or if the process dies mid-commit — `ax` rolls back every file to its exact prior state and surfaces exit code `5` (`AX_ERR_BATCH_ROLLED_BACK`). On startup, interrupted journals recover cleanly.

```mermaid
sequenceDiagram
    participant Agent as Caller / Agent
    participant Batch as batch_tools
    participant Overlay as VirtualOverlay (In-Memory)
    participant Journal as AXJ1 Undo Journal
    participant Disk as Confined Workspace

    Agent->>Batch: Ordered steps (optional dry_run)
    loop Each step
        Batch->>Overlay: Validate guards & apply edit in memory
        Overlay-->>Batch: Read-your-own-writes state
    end
    alt Any step fails guard or validation
        Batch-->>Agent: Exit 5 (zero disk writes performed)
    else All steps succeed
        Batch->>Journal: Write AXJ1 pre-images + BLAKE3 checksum
        Journal->>Disk: Atomic sibling temp-file commits
        alt Commit error or crash
            Journal->>Disk: Restore exact pre-images & modes
            Batch-->>Agent: Exit 5 (AX_ERR_BATCH_ROLLED_BACK)
        else All commits succeed
            Journal->>Journal: Mark committed
            Batch-->>Agent: Unified diffs + updated blake3_8 digests
        end
    end
```

---

## Wire Protocols, Diagnostics & Document Bounds

### `FD 1`-Pure MCP Server

`ax serve --mcp` treats file descriptor separation as an inviolable contract:

- **FD 1 (`stdout`):** Strictly valid JSON-RPC 2.0 frames (mirroring either newline-delimited JSON or `Content-Length` headers sent by the client).
- **FD 2 (`stderr`):** Diagnostics, optional `--timings` JSONL phase metrics, and a custom panic hook that ensures panics never corrupt a JSON-RPC stream.
- **Framing & Versions:** `64 KiB` heap-buffered reader, `32 MiB` hard frame cap, and version negotiation across `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`.

### Safe Document Inspection Limits

`inspect_doc` extracts bounded text from `.odt`, `.docx`, and `.pdf` files without invoking external office suites or Python scripts, enforcing hard limits against malformed or adversarial archives:

| Format | Safety Guard | Limit |
| :--- | :--- | :--- |
| ZIP / ODF / OOXML | Default decompressed byte cap | `32 MiB` (`33,554,432` bytes) |
| ZIP / ODF / OOXML | Maximum archive entries | `2,048` entries |
| ODF / OOXML | Maximum XML nesting depth | `512` levels |
| ODF | Maximum repeated space-run expansion | `1,024` spaces |
| PDF | Maximum parsed objects | `100,000` objects |
| PDF | Maximum recursion depth | `64` levels |

Exceeding any resource limit, regex limit, or JSON-RPC frame cap fails cleanly with exit code `8` (`AX_ERR_RESOURCE_OR_SECURITY_CAP`).

---

## Verification & Supply Chain

Every workspace crate compiles with `#![forbid(unsafe_code)]`, strict Clippy lints denying `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, and narrowing `as` conversions, and property-based tests validating graph determinism and confinement invariants.

To regenerate offline CycloneDX v1.7 (`ECMA-424`) SBOMs and verify all transitive licenses against `deny.toml`, run:

```bash
./scripts/generate_sbom.sh
```

---

## Design Evolution Chronicle

For the prose-first narrative behind the four core engineering trade-offs — lossless AST skeletons, lock-free `AXB1`/`AXS1` storage over `mmap`, utility-sinkhole damping and prefix-cache stability, and zero-shell capability confinement with monorepo traversal hardening — see [CHRONICLE.md](CHRONICLE.md).
