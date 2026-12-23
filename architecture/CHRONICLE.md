# Design Evolution Chronicle of `aemacs-index` (`ax`)

This chronicle records the four foundational engineering trade-offs behind `aemacs-index` (`ax`). Rather than burying design rationale under formal notation, each chapter walks through the real failure mode we hit, the alternatives we rejected, and the exact mechanism that survived in pure safe Rust.

For layer-by-layer mechanics, wire formats, and tool contracts, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Why Lossless AST Skeletons Beat "Scout LLM" Summaries

Early attempts to compress large repositories for AI coding workflows almost always converge on the same tempting shortcut: hire a smaller, cheaper "scout LLM" to read every file and write a brief prose summary of what each module does. In practice, that shortcut breaks down the moment the primary engineer or agent tries to write code that actually compiles.

Probabilistic prose summaries optimize for gist rather than contract fidelity. When a language model summarizes a module in natural language, it quietly drops the exact details compilers refuse to forgive:

- **Lifetimes and generic bounds** vanish into phrases like "accepts a reference to a slice."
- **Visibility modifiers and ownership shapes** (`pub(crate)`, borrowed views vs. owned values, interior mutability) flatten into vague descriptions.
- **Exhaustive error enums and match obligations** shrink to "returns an error on failure."
- **Macro contracts** in Rust and Clojure lose their exact expansion arguments, quoting shape, and structural invariants.

Worse still, a scout LLM introduces a second bill of tokens, adds network round-trips of several seconds per cache miss, and produces subtly different wording across repeated runs. Two sessions looking at the exact same Git commit end up reasoning over slightly different mental models.

`ax` rejects secondary-model summarization in favor of **deterministic Tree-sitter body-folding skeletons**. Ten compiled Tree-sitter grammars spanning nine language families — **Rust, Clojure, Python, Haskell, Go, TypeScript, TSX, JavaScript, C, and C++** (with TSX sharing TypeScript's family) — are baked directly into the native binary and run through per-thread reusable parser pools across `rayon`.

To fold a file, `ax` parses its concrete syntax tree purely in memory, preserves every contract-bearing node verbatim (imports, module declarations, type and struct definitions, traits and interfaces, visibility qualifiers, lifetimes, generic bounds, function signatures, and doc comments), and replaces callable implementation bodies with compact line-range placeholders such as `/* body: L61-L157 (97 lines) */` using reverse byte-offset edits anchored on strict UTF-8 character boundaries.

That design buys three guarantees simultaneously:

1. **85-92% token reduction on body-heavy modules** (with signature-dense Rust libraries like `aemacs-index` itself still shrinking by roughly 71% across the full workspace).
2. **Zero signature loss:** every identifier, bound, error variant, lifetime, and docstring passes through byte-for-byte intact.
3. **Zero-error re-parseability:** every valid source file folds into a valid skeleton that parses cleanly with the same grammar, preserving exact line coordinates so downstream hydration can pull back any omitted body verbatim.

---

## 2. Lock-Free CAS + Flat CSR Snapshots Over mmap Databases

Memory-mapping (`mmap`) an embedded database or graph store looks irresistible on paper: let the operating system page cache serve reads directly from disk with zero deserialization code. In real developer environments, however, `mmap` carries a failure mode that Rust's type system cannot prevent.

Developer workspaces are aggressively mutable. Switching branches with `git switch`, rewriting history with `git rebase`, running a code generator, or saving a file from an editor can truncate or replace a mapped file right underneath a live reader process. When the process touches a mapped page beyond the new end-of-file, the kernel delivers **`SIGBUS`** — an immediate, unrecoverable process crash. Adding file locks across cooperating processes helps only until a tool outside your lock protocol (which is every Git command and every editor) touches the directory, or until a killed reader leaves a stale lock behind.

`ax` sidesteps both `SIGBUS` crashes and lock contention with a two-part, zero-`mmap` storage engine inside `.aemacs-index/`:

### Streaming Content-Addressed Blobs (`.axb` / `AXB1`)

Every file read streams through a fixed **`64 KiB` heap buffer** (`IO_CHUNK_BYTES = 65,536`). On the first `8 KiB` window, `ax` sniffs for `NUL` bytes or invalid UTF-8 to skip binary files cleanly. In the same single pass, it computes dual cryptographic digests: **`BLAKE3-256`** and **`SHA-256`**.

Parsed file projections are cached as immutable `.axb` blobs in the `AXB1` format:

- **Domain-separated cache keys (`AXB_KEY_V1`)** hash together the file's `BLAKE3-256` digest and the active Tree-sitter grammar ABI epoch. Upgrading a grammar automatically invalidates stale projections without manual cache clearing.
- **Self-verifying wire framing:** each blob starts with a fixed 44-byte header (magic, format epoch, uncompressed length, and `BLAKE3-256` payload checksum), followed by a `postcard` payload compressed with **pure-safe `LZ4`** (`safe-encode`, `safe-decode`, `checked-decode`).
- **Hard decompression bounds:** reads reject any header claiming more than `64 MiB` uncompressed and verify the checksum after decompression before deserializing.

### Immutable Flat `u32` CSR Snapshots (`.axs` / `AXS1`)

Cross-file symbol graphs live in immutable Compressed Sparse Row snapshots (`.axs`, `AXS1` format): a fixed 64-byte Little-Endian header, flat node and edge arrays indexed by compact `u32` offsets, and a 32-byte trailer.

Rather than mutating an active graph database in place, a writer builds a fresh snapshot in a sibling temporary file, syncs it durably to disk, promotes it atomically, and flips the `HEAD` pointer with a single POSIX **`rename(2)`** swap. Garbage collection automatically keeps the two most recent generations on disk.

Because every `.axb` blob and `.axs` snapshot is write-once and immutable, concurrent readers require **zero locks** and **zero `mmap`**. A reader opening `HEAD` sees either the complete previous generation or the complete next generation — never a torn half-written graph — and loads flat CSR arrays directly into heap memory in **under 5 ms** on typical workspaces (with the full CLI end-to-end query path, including process boot and output formatting, completing in roughly 14 ms on `aemacs-index` itself).

---

## 3. Damping Utility Sinkholes & Protecting the Transformer Prefix Cache

Once you have a cross-file symbol graph, the natural next instinct is to run textbook PageRank and hand the top results to a human or language model. On a real codebase, textbook PageRank embarrasses itself within minutes.

Ubiquitous plumbing symbols — logging helpers, formatting traits, configuration wrappers, `Result` aliases, and error constructors — receive incoming edges from every corner of the repository. An undamped random walk pours probability mass straight into those **utility sinkholes**. The resulting map tells you that the project uses an error type and a logger while pushing the actual domain orchestrators off the bottom of the token budget.

`ax` reshapes graph ranking and prompt packing around four structural defenses:

### 1. Bidirectional Chiral Edge Weights

Relationships in software are asymmetric. Knowing that `checkout` calls `charge_card` is a far stronger signal of architectural intent than bouncing backward from a shared helper into one of fifty callers. `ax` stores **chiral** (direction-aware) weights for all six edge kinds:

- **`Calls`:** `1.00` forward, `0.45` backward.
- **`UsesType`:** `0.95` forward, `0.35` backward.
- **`Implements`:** `0.85` in both directions.
- **`Defines`:** `0.80` forward, `0.60` backward.
- **`Imports`:** `0.50` forward, `0.15` backward.
- **`ReferencesDoc`:** `0.35` in both directions.

### 2. Incoming-Degree and Cross-File Frequency Braking

To break utility sinkholes, `ax` applies **inverse-document-frequency (IDF) hub damping** with a `0.05` floor based on how many distinct files reference a symbol, tempering the pull of ubiquitous helpers without erasing them completely when they are genuinely relevant. Personalized PageRank runs with a `0.85` walk probability and `0.15` teleport back to active task seeds (up to 100 iterations, stopping early when total L1 drift falls below one part in a million), accelerated every 4 iterations with Aitken extrapolation.

Crucially, the solver runs single-threaded over the compact flat CSR arrays using **Neumaier compensated summation**. Parallel floating-point reductions can reorder additions between runs and silently flip near-tied symbols; compensated sequential summation guarantees bit-identical scores across machines and invocations.

### 3. Scale-Invariant Communities and Atomic Signature Closure

Classic modularity clustering suffers from a resolution limit: as a monorepo grows, small cohesive modules get swallowed into giant amorphous clusters. `ax` uses deterministic **Constant Potts Model (CPM) Leiden clustering** (fixed seed, up to 16 refinement passes, tunable `--gamma` from `0.02` to `0.15` with default `0.05`) so module boundaries stay sharp regardless of repository size.

When packing a fixed token budget, a lazy greedy **Modified CELF** packer applies a smoothed cost floor (`tokens + 12`) so tiny 1-token identifiers cannot crowd out real API contracts, plus diversity damping (`omega = 0.30`) that gently tapers marginal gain as more items come from the same file or community. Whenever a function signature is selected, **atomic signature-type closure** pulls along its referenced signature types so nothing dangles unexplained, and callables within 2 hops of focal seeds become eligible to expand from folded stubs to full bodies when budget allows. Excess spans fold into lossless single-line `[READ_RECIPE]` pointers anchored by line coordinates and `blake3_8` hashes for exact on-demand hydration.

### 4. Byte-Stable Two-Zone Prefix Layout

Modern transformer inference engines cache the key-value (KV) attention state of identical prompt prefixes. If a repository map mixes shifting task context into the top of its output, every turn invalidates the entire cached prefix and pays full prompt-processing latency again.

`ax map` partitions its output into two explicit zones:

- **`ZONE_A: STATIC_REPOSITORY_BACKBONE`** (30-40% of budget, defaulting to 35%): global high-centrality hubs chosen independently of ephemeral task seeds. Because it changes only when the underlying repository changes, its bytes stay strictly identical from turn to turn.
- **`ZONE_B: DYNAMIC_TASK_FOCUS`** (remaining budget): seed-biased frontier, causal neighbors, and upgraded bodies for the problem currently on the bench.

Keeping the static backbone pinned ahead of the dynamic frontier preserves **75-90% multi-turn LLM prefix-cache reuse**, slashing both time-to-first-token and per-turn token billing while giving every session a stable architectural anchor.

---

## 4. Zero-Shell Capability Confinement & Monorepo Shield-Splitting

Connecting autonomous coding agents directly to shell pipelines turns every repository into an accidental ambient-authority playground. String-concatenated paths fall victim to symlink swaps and `..` traversal races; naive edits touch `.git/hooks`; crashed batch scripts leave half-rewritten working trees; and deep monorepos blow past open file-descriptor limits. `ax` removes the shell entirely and replaces ad-hoc guardrails with OS-enforced invariants.

### Capability-Confined Handles, Write Barriers, and ACID Undo Journals

Instead of validating a path string and hoping a later syscall lands inside the workspace, `ax` opens the repository root once as a capability handle via `cap-std` and `rustix`. Every relative path passes strict structural `RelPath` validation (normalizing separators and rejecting absolute paths, parent `..` segments, and embedded `NUL` bytes before touching disk) and opens component-by-component with non-symlink `RESOLVE_BENEATH`-equivalent semantics. Any symlink pointing outside the root fails closed with exit code `3`.

A hard-coded **protected metadata write barrier** blocks every mutating tool from writing inside `.git/`, `.jj/`, `.hg/`, or `.aemacs-index/`. None of the five mutating endpoints provide file deletion.

Multi-step `batch_tools` transactions execute sequentially against an in-memory **`VirtualOverlay`** so later steps immediately observe earlier uncommitted edits (read-your-own-writes). Only after every guard passes does `ax` persist pre-images — original bytes, POSIX permission bits, and a `BLAKE3-256` frame checksum — into a binary **`AXJ1` undo journal** inside `.aemacs-index/tx/`. Each file writes to a sibling temporary file and swaps atomically via rename plus directory sync. If any step fails or the process dies mid-commit, `ax` restores every file to its exact prior state and exits with code `5`; interrupted journals are recovered automatically on the next startup.

### Constant-FD `WalkFrame` Traversal & Subtree Pruning

Early recursive directory walkers have a quiet monorepo cliff: keeping one open directory descriptor per stack frame scales descriptor usage with nesting depth, and running parallel workers multiplies that pressure until `ulimit -n` throws `EMFILE` (too many open files).

`ax` evolved its walker into an iterative heap worklist built around **`WalkFrame`**. On each iteration, the walker opens the target directory component-by-component with no-symlink enforcement, loads any directory-local ignore rules, reads immediate children, and **explicitly drops the directory handle before pushing child frames onto the worklist**. Outside the pinned workspace root handle, the traversal holds **`O(1)` open directory descriptors (at most 2 active directory handles during a component-step transition)**, regardless of monorepo depth.

Paired with that constant-FD loop is **`IncludePrefixPruner`**. When every configured `--include` glob begins with at least one literal directory segment (for example, `crates/aemacs-index/**/*.rs`), `ax` derives the exact set of reachable prefixes and **prunes disjoint directory subtrees before opening their descriptors at all**. If even one glob starts with a wildcard or root-level literal, pruning disables itself cleanly so valid matches can never be skipped. On large monorepos containing vast vendor, asset, or unrelated service trees, pruning eliminates thousands of wasted directory opens and stats before traversal even enters them.

### Zero-TOCTOU Multicall-Symlink `argv[0]` LSP Quarantine

When semantic slicing falls back to a headless language server, `ax` refuses to trust arbitrary repository configuration or hijackable binaries. By default, headless LSP runs in `untrusted` quarantine: build scripts, proc-macros, workspace plugins, and compiler query drivers are disabled in initialization options, and the child environment is scrubbed down to an explicit **11-key allowlist** (`PATH`, `HOME`, `USER`, `LANG`, `LC_ALL`, `TMPDIR`, `TEMP`, `SYSTEMROOT`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`, `CARGO_HOME`) with credential and secret variables stripped.

Resolving the language-server executable surfaced a subtle interaction between security and real-world developer toolchains. Both **`rustup`** (for `rust-analyzer`) and **`ghcup`** (for `haskell-language-server-wrapper`) install symlinks on `PATH` that point to a shared multicall proxy binary. To defeat time-of-check-to-time-of-use (TOCTOU) symlink swaps and repo-local binary hijacking, `ax` resolves the canonical target executable and verifies it sits strictly outside the repository root. Yet spawning that canonical proxy path with its target filename as `argv[0]` breaks multicall dispatch — the proxy no longer knows which tool it was supposed to impersonate.

`ax` resolves both requirements cleanly: it validates and spawns the canonical target binary strictly outside the workspace while preserving the trusted `PATH` entry's basename via Unix `cmd.arg0(...)`. Zero symlink race, zero repo-local execution, and full compatibility with `rustup` and `ghcup` shims.

### Clean Unix CLI `BrokenPipe` Ergonomics

Finally, a tool meant to be composed from the terminal must behave like a polite Unix citizen. Piping `ax skeleton` or `ax search` into `head`, `sed`, or a pager closes `stdout` early and sends **`EPIPE` (`BrokenPipe`)**. Printing a Rust panic trace on a closed pipe adds noise to otherwise healthy shell pipelines.

At the CLI presentation boundary, `ax` explicitly treats `BrokenPipe` on both write and flush as clean silent exit `0` termination for human text, `--json`, `--help`, and `--version`. Any *other* `stdout` I/O error still fails loudly with exit code `1` and a `stderr` diagnostic. Crucially, that relaxation stops strictly at the CLI boundary: `ax serve --mcp` treats a broken stdio pipe as a transport failure and remains fail-closed, keeping protocol integrity intact.
