<div align="center">

<img src="https://raw.githubusercontent.com/Kintsugi-Core/aemacs-index/main/assets/ax-logo.svg" alt="aemacs-index emblem" width="240" />

# `aemacs-index` (`ax`)

**Deterministic code intelligence, graph ranking, causal slicing, and atomic AST refactoring for humans and AI coding agents — in pure safe Rust.**

![Rust 1.101.0+ (2024)](https://img.shields.io/badge/Rust-1.101.0%2B%20(2024)-orange?style=flat-square&logo=rust)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue?style=flat-square)
![MCP stdio · FD 1-pure](https://img.shields.io/badge/MCP-stdio%20%C2%B7%20FD%201--pure-6f42c1?style=flat-square)
![Zero unsafe](https://img.shields.io/badge/unsafe__code-forbid-success?style=flat-square)

</div>

---

## Why `ax` Exists

Every time an AI coding agent falls back to shell-piped `grep` loops and full-file reads, three expensive things happen at once:

1. **Context windows drown in boilerplate.** Reading a single 800-line module to inspect three method signatures burns thousands of tokens on implementation details the task never touches.
2. **KV-prefix caches thrash on every turn.** Shuffling unranked snippets into the front of every prompt invalidates cached prefixes and multiplies latency and cost.
3. **Regex-and-shell edits silently corrupt code.** Fragile text substitutions spill across strings, comments, or sibling functions, and failed multi-file edits leave half-applied state behind.

`aemacs-index` (`ax`) replaces guesswork with a **deterministic, zero-shell, capability-confined 4-layer code-intelligence engine**. It ships as both a synchronous/`rayon` Rust library crate (`aemacs-index`) and a standalone CLI + Model Context Protocol (`MCP`) stdio server (`ax`) backed by 10 compiled Tree-sitter grammars: **Rust, Clojure, Python, Haskell, Go, TypeScript, TSX, JavaScript, C, and C++**.

Every tool contract is strictly typed, fail-closed (`#[serde(deny_unknown_fields)]`), and identical across the Rust API, the `ax` CLI, and `ax serve --mcp`.

---

## The 4-Layer Code-Intelligence Filter

Instead of dumping raw repository text into a prompt, `ax` narrows a codebase progressively — from safe disk traversal down to ranked signatures, causal call chains, and rollback-safe edits.

```mermaid
flowchart LR
    Repo["Confined Workspace (cap-std + rustix)"] --> L1["Layer 1: Syntax & Cache (Tree-sitter + AXB1)"]
    L1 --> L2["Layer 2: Symbol Graph & Ranking (AXS1 CSR + PPR + CPM-Leiden)"]
    L2 --> L3["Layer 3: Causal Slicing (Offline SCIP / Quarantined LSP)"]
    L3 --> L4["Layer 4: Budget Pack & Atomic Edits (Two-Zone + ReadRecipe + AXJ1)"]
    L4 --> Out["Compact Context or Journaled Multi-File Diff"]
```

- **Layer 1 — Confinement, Incremental Cache & Lossless Skeletons:** Walks files without following escaping symlinks, verifies dual `BLAKE3` / `SHA-256` digests, caches parsed projections in content-addressed `.aemacs-index/` `AXB1` blobs (safe `LZ4` + `postcard`, zero `mmap`), and folds function bodies into re-parseable signature stubs while keeping every public API signature, visibility modifier, and docstring intact.
- **Layer 2 — Cross-File Symbol Graph & Topological Ranking:** Links references across files in a deterministic 4-stage pipeline, stores the result as a flat compressed `CSR` snapshot (`AXS1`, zero `mmap`), groups cohesive subsystems with CPM-Leiden clustering, and ranks symbols with **Personalized PageRank** biased toward your active task seeds.
- **Layer 3 — Causal Program Slicing with Provenance:** Follows incoming callers, outgoing callees, and type dependencies around a focal symbol using zero-daemon offline `.scip` indexes or an explicitly opted-in, environment-scrubbed headless LSP backend. Every edge reports its provenance tier (`LspVerified`, `AstExtracted`, or `DocReferenced`), and missing semantic backends fail closed unless you explicitly allow syntactic fallback.
- **Layer 4 — Two-Zone Budget Packing, `ReadRecipe` Pointers & Atomic Mutations:** Packs high-value signatures inside a strict token budget split into a stable **Zone A** repository backbone (30–40%, default 35%) and a task-focused **Zone B** frontier so LLM KV-prefix caches stay warm. Excess code folds into single-line `[READ_RECIPE]` pointers for exact on-demand hydration, and all edits run through crash-atomic sibling temp files backed by `AXJ1` undo journals.

### Performance at a Glance

Measured live on `aemacs-index` indexing its own **50,133 lines of Rust** (`60` source files, single native binary, zero background daemons):

| Operation | Cold Cache | Warm `.aemacs-index/` | Structural Impact |
| :--- | :---: | :---: | :--- |
| `ax --version` CLI startup | **`1.35 ms`** | **`1.35 ms`** | Zero async-runtime boot overhead |
| `ax skeleton crates` (full workspace AST fold) | `55.0 ms` | **`38.4 ms`** | **~71% token reduction**, 100% signatures & docstrings preserved |
| `ax map --token-budget 4000` (CSR + PPR + Two-Zone) | `356.7 ms` | **`45.7 ms`** | **Byte-identical `ZONE_A`** prefix across changing task seeds |
| `ax graph --mode god-nodes --top-k 10` | — | **`14.4 ms`** | Lock-free `AXS1` flat CSR read (`0` `mmap`) |

Read the full engineering walkthrough in **[`architecture/ARCHITECTURE.md`](architecture/ARCHITECTURE.md)**.

---

## 60-Second Install & Quickstart

### Install from `crates.io`

Requires **Rust `1.101.0`+** (**2024 edition**):

```bash
# Install the standalone `ax` CLI & MCP stdio server binary
cargo install ax-cli --locked

# Or embed the synchronous/`rayon` core engine directly in a Rust crate
cargo add aemacs-index
```

### Build from Source

`Cargo.lock` is checked into the repository for deterministic `--locked` builds:

```bash
# Build the optimized release binary
cargo build --workspace --release --locked

# Optional: install `ax` from your local checkout onto PATH
cargo install --path crates/ax-cli --locked
```

If you use [`just`](https://github.com/casey/just), the repository also provides `just release`, `just install`, `just test`, `just check`, `just hygiene`, `just sbom`, and `just demo`.

### Everyday CLI Workflows

```bash
# 1. Inspect a module's signature skeleton without implementation noise
ax --repo . skeleton crates/aemacs-index/src/graph/ppr.rs

# 2. Generate a two-zone, PageRank-ordered repository map within 2,000 tokens
ax --repo . map --token-budget 2000

# 3. Focus the map on specific seed symbols or paths
ax --repo . map --token-budget 4000 --seed repo_map --seed crates/aemacs-index/src/pack/two_zone.rs=1.5

# 4. Find high-centrality architectural hubs ("god nodes")
ax --repo . graph --mode god-nodes --top-k 10

# 5. Slice callers and callees around a focal symbol (explicit AST fallback when no SCIP/LSP index exists)
ax --repo . slice estimate_tokens --direction both --max-depth 2 --allow-ast-fallback

# 6. Hydrate exact 1-based inclusive line ranges with BLAKE3 staleness verification
ax --repo . spans crates/aemacs-index/src/token.rs --lines 61:80

# 7. Emit machine-readable JSON on stdout and JSONL phase timings strictly on stderr
ax --repo . --json --timings search "ReadRecipe" --include "crates/**/*.rs"

# 8. Inspect an Org-mode or Markdown heading skeleton, extract a subtree, and mutate it safely
ax --repo . inspect-doc notes.org --outline
ax --repo . inspect-doc notes.org --heading "Roadmap" --heading "v0.2.0"
ax --repo . inject notes.org --format org --heading "Roadmap" --heading "v0.2.0" --action append_body --content "- Shipped dynamic MCP workspace routing"
```

Example `ax skeleton` header output (verified live on this repository):

```text
=== crates/aemacs-index/src/graph/ppr.rs [blake3_8=762c23b8 raw=20599 skel=5941 savings=0.71 errors=false] ===
```

*(Note: `raw` and `skel` are measured by `ax`'s built-in deterministic, table-free UTF-8 token estimator, and `blake3_8` anchors later span hydration and optimistic write guards.)*

---

## MCP Integration (`ax serve --mcp`)

`ax serve --mcp` exposes all 16 tools over **FD 1-pure stdio JSON-RPC 2.0**, supporting both newline-delimited JSON and `Content-Length` wire framing. It negotiates MCP protocol versions `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05` (with a `64 KiB` read buffer and a `32 MiB` frame cap).

### Global, Repository-Independent Registration (Recommended)

Register `ax` globally in your MCP client. `ax serve --mcp` dynamically resolves active repositories from MCP client workspace roots or an optional per-call `"repo"` parameter on any tool invocation, caching confined handles inside a bounded LRU `WorkspacePool`:

```json
{
  "mcpServers": {
    "aemacs-index": {
      "command": "ax",
      "args": [
        "serve",
        "--mcp"
      ]
    }
  }
}
```

### Multi-Workspace Directory Confinement (`--allow-root`)

To restrict dynamic MCP workspace resolution strictly beneath one or more approved parent directories (while still switching seamlessly across every repository inside them), pass repeatable `--allow-root` flags:

```json
{
  "mcpServers": {
    "aemacs-index": {
      "command": "ax",
      "args": [
        "serve",
        "--mcp",
        "--allow-root",
        "/path/to/your/projects"
      ]
    }
  }
}
```

*(Note: Replace `"ax"` with the full path to `target/release/ax` if you did not run `cargo install`. `ax serve --mcp` defaults `code_slice` to a transport-aware `2,300`-token budget so rendered slices stay `< 10 KiB` inline across MCP hosts; pass `--default-slice-budget <TOKENS>`—e.g. `--default-slice-budget 3500`—to override the server default. Passing `--repo /path/to/your/repository` also remains supported when pinning a server instance to a single workspace, and `--no-ignore` includes `.gitignore`d scratchpad directories during traversal and search.)*

### Agent System-Prompt Setup (`ax instructions`)

Registering `ax serve --mcp` gives an AI coding agent *access* to all 16 tools, but pretraining habits still bias LLMs toward spawning shell `grep`/`cat`/`sed` loops unless their system prompt defines a **Zero-Overlap Partition** between `ax` MCP tools and shell execution.

`ax instructions` (alias `ax prompt`) emits a ready-to-pipe Markdown rule block directly on `FD 1` (`stdout`) with zero workspace prerequisite, so you can append it to **any** agent ecosystem configuration file:

```bash
# Universal / OpenAI Codex / Cursor / Zed / Aider / Amp / Mistral Vibe:
ax instructions >> AGENTS.md

# Gemini CLI & Antigravity / Claude Code / GitHub Copilot:
ax instructions >> ~/.gemini/GEMINI.md
ax instructions >> ~/.claude/CLAUDE.md
ax instructions >> .github/copilot-instructions.md
```

Tailor the generated rule block to your workstation environment with three optional flags:

- `--server-name <NAME>` *(default: `aemacs-index`)* — matches the key you chose under `"mcpServers"` in your client config.
- `--shell-tools <standard|modern-rust>` *(default: `standard`)* — `standard` works out-of-the-box on any corporate or developer machine while recommending modern CLI tools when present; `modern-rust` strictly mandates all six modern Rust CLI companions (`fd`, `rg`, `bat`, `sd`, `ast-grep`, `srgn`) over legacy POSIX text utilities (`ls`, `grep`, `find`, `cat`, `head`, `tail`, `sed -i`, `awk`) for any remaining shell commands outside `ax`'s `--allow-root` boundaries.
- `--lsp-policy <fail-closed|allow-ast-fallback>` *(default: `fail-closed`)* — `fail-closed` prohibits silent syntactic degradation on LSP-supported languages; pass `allow-ast-fallback` on machines where headless language servers are not yet installed.

#### Recommended Companion Shell Tools

For paths strictly outside `ax`'s `--allow-root` confinement (such as `/tmp` runtime logs or build-pipeline pipes), pairing `ax instructions --shell-tools modern-rust` with these six modern Rust CLI tools provides fast, predictable, non-destructive shell behavior:

| Binary | Crate / Package | Role Outside `ax` `--allow-root` Confinement |
| :--- | :--- | :--- |
| `fd` | `fd-find` (`fd` in `pacman`/`brew`) | Fast `.gitignore`-aware file discovery (replaces `find`) |
| `rg` | `ripgrep` | SIMD-accelerated regex & literal content search (replaces `grep`) |
| `bat` | `bat` | Line-numbered, paging-free file & range output (replaces `cat`/`head`/`tail`) |
| `sd` | `sd` | Predictable fixed-string & regex text replacement (replaces `sed -i`) |
| `ast-grep` | `ast-grep` | Tree-sitter structural AST search & rewrite on unindexed files |
| `srgn` | `srgn` | Grammar-scoped regex replacement (comments, strings, imports) |

```bash
# Install via Cargo:
cargo install fd-find ripgrep bat sd ast-grep srgn --locked

# Or via system package managers (Arch/Manjaro / macOS Homebrew):
# pacman -S fd ripgrep bat sd ast-grep srgn
# brew install fd ripgrep bat sd ast-grep srgn
```

---

## Global Flags

All global flags are accepted before or after any subcommand:

| Flag | Default | Env Var | Purpose |
| :--- | :--- | :--- | :--- |
| `--repo <REPO>` | `.` | — | Target repository workspace root directory |
| `--json` | `false` | — | Emit structured JSON output on FD 1 (`stdout`) |
| `--timings` | `false` | — | Emit JSONL phase timing metrics strictly on FD 2 (`stderr`) |
| `--no-ignore` | `false` | — | Disable `.gitignore` filtering on traversal, search, skeleton, and rewrite commands |
| `--lsp-trust <MODE>` | `untrusted` | `AX_LSP_TRUST` | LSP workspace trust mode: `untrusted` (quarantined default) or `trusted` |
| `--sandboxed` | `false` | `AX_SANDBOXED` | Enable sandboxed execution policy (escalates headless LSP trust inside sandboxes) |

---

## CLI & MCP Tool Reference

Every capability is available both as an `ax` CLI subcommand and as a strongly typed `MCP` tool endpoint. All 11 read-only endpoints carry `read_only_hint = true`, `idempotent_hint = true`, and `destructive_hint = false`. All 5 mutating endpoints carry `destructive_hint = false` because file deletion is absent and writes are crash-atomically staged and journaled.

### Mapping, Graph & Causal Slicing (Read-Only)

| CLI Subcommand | MCP Tool Name | Key Flags & Defaults | Summary |
| :--- | :--- | :--- | :--- |
| `ax map` | `repo_map` | `--token-budget` (default `4000`), `--seed`, `--gamma` (`0.02..=0.15`), `--zone-a-ratio` (`0.30..=0.40`), `--frozen-snapshot` | Builds a budget-bounded two-zone repository map ranked by Personalized PageRank. |
| `ax graph` | `symbol_graph_query` | `--mode` (`shortest-path`, `neighbors`, `god-nodes`, `community`), `--from`, `--to`, `--max-hops` (default `8`), `--undirected`, `--symbol`, `--direction` (default `both`), `--depth` (`1..=6`, default `1`), `--edge-kind`, `--top-k` (default `20`), `--community-id`, `--target`, `--frozen-snapshot` | Queries shortest paths, neighborhoods, god nodes, and communities in the symbol graph. |
| `ax slice` | `code_slice` | `[SYMBOL]`, `--file-hint`, `--direction` (`incoming`, `outgoing`, `both`; default `both`), `--max-depth` (`1..=6`, default `2`), `--token-budget`, `--backend` (`auto`, `scip`, `headless-lsp`), `--allow-ast-fallback` | Computes a causal program slice around a focal symbol with provenance tracking. |

### Syntax, Inspection & Discovery (Read-Only)

| CLI Subcommand | MCP Tool Name | Key Flags & Defaults | Summary |
| :--- | :--- | :--- | :--- |
| `ax skeleton` | `repo_skeleton` | `[PATHS]...`, `--lang`, `--token-budget` | Extracts AST-level signature skeletons while folding implementation bodies. |
| `ax ast` | `parse_ast` | `[PATH]`, `--symbol-filter`, `--lines START:END`, `--include-cst-sexp` | Parses a source file into structured AST symbols, diagnostics, and optional CST S-expressions. |
| `ax spans` | `read_code_spans` | `[PATH]`, `--lines START:END`, `--expected-blake3`, `--recipe` | Hydrates exact 1-based inclusive line spans with `BLAKE3` and `SHA-256` staleness checks. |
| `ax list-files` | `list_files` | `[ROOT_SUBDIR]`, `--include`, `--exclude`, `--max-depth`, `--max-entries` | Lists confined workspace files matching include/exclude globs and depth bounds. |
| `ax read-many` | `read_many_files` | `[PATHS]...`, `--token-budget` (default `8192`), `--no-skeleton-fallback` | Batch-ingests multiple files within a strict token budget with optional skeleton fallback. |
| `ax search` | `grep_search` | `[PATTERN]`, `--regex`, `--case` (`sensitive`, `insensitive`, `smart`), `--include`, `--exclude`, `-C/--context`, `--max-matches` | Searches confined workspace files using literal or linear-time regular-expression patterns. |
| `ax verify` | `verify_hashes` | `[TARGETS]...` (`PATH`, `PATH:BLAKE3_8`, or `PATH:blake3=H,sha256=H`) | Verifies expected `BLAKE3` and `SHA-256` digests across workspace files; bare paths compute fresh dual `BLAKE3` and `SHA-256` digests. |
| `ax inspect-doc` | `inspect_doc` | `[PATH]`, `--format` (`org`, `markdown`, `odt`, `docx`, `pdf`), `--outline`, `--heading`, `--range START:END`, `--max-output-tokens`, `--max-decompressed-bytes` | Extracts structured Org-mode (`.org`) and Markdown (`.md`) heading outlines or targeted subtrees (symmetric with `ax inject`), plus bounded text sections from ODT, DOCX, and PDF documents. |

### Atomic Structural Mutations & Transactions (Mutating, Rollback-Safe)

| CLI Subcommand | MCP Tool Name | Key Flags & Defaults | Summary |
| :--- | :--- | :--- | :--- |
| `ax refactor` | `ast_refactor` | `--lang`, `--path`, `--rules-json`, `--dry-run`, `--max-lines-guard`, `--allow-syntax-errors` | Applies syntax-aware AST rewrite rules atomically with syntax and line-count guards. |
| `ax replace` | `scoped_replace` | `--path`, `--scope` (`comments`, `doc_comments`, `strings`, `imports`, `function:NAME`, `struct:NAME`, `lines:START:END`), `--search`, `--replacement`, `--regex`, `--dry-run`, `--expected-blake3`, `--max-lines-guard` | Replaces text or regex matches strictly inside targeted syntactic scopes. |
| `ax write` | `write_file` | `[PATH]`, `--content`, `--content-stdin`, `--mode` (`create_new`, `overwrite`, `append`; default `overwrite`), `--expected-blake3`, `--max-lines-guard`, `--dry-run` | Creates, overwrites, or appends a single confined file with optimistic hash guards. |
| `ax inject` | `inject_section` | `[PATH]`, `--placeholder`, `--allow-multiple`, `--format` (`org`, `markdown`), `--heading`, `--action` (`replace_body`, `append_body`, `prepend_body`), `--content`, `--expected-blake3`, `--max-lines-guard`, `--dry-run` | Injects content at explicit placeholders or Org/Markdown heading targets. |
| `ax batch` | `batch_tools` | `--steps-json`, `--dry-run` | Executes an ordered sequence of tool steps as one atomic rollback-safe transaction. |

### Server & Agent Setup Entrypoints

| CLI Subcommand | Key Flags | Summary |
| :--- | :--- | :--- |
| `ax serve` | `--mcp` (required), `--allow-root <DIR>` (repeatable), `--default-slice-budget <TOKENS>` | Runs the FD 1-pure Model Context Protocol (`MCP`) stdio JSON-RPC 2.0 server with dynamic multi-workspace routing (`WorkspacePool`, MCP roots, per-call `"repo"`, and optional `--allow-root` confinement). |
| `ax instructions` *(alias `ax prompt`)* | `--server-name <NAME>`, `--shell-tools <standard\|modern-rust>`, `--lsp-policy <fail-closed\|allow-ast-fallback>` | Emits a ready-to-pipe Zero-Overlap agent system-prompt block on `FD 1` (`stdout`) for `AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, Mistral, and custom agent hosts. |

Every tool subcommand also accepts `--input-json <JSON_OR_DASH>` to supply the exact schema-validated JSON payload (or `-` to read it from `stdin`). In `ax serve --mcp` mode, every tool schema also accepts an optional `"repo"` parameter for dynamic per-call workspace targeting.

---

## Security & Confinement Guarantees

`aemacs-index` is designed to sit directly in front of untrusted repositories and autonomous agents without expanding the blast radius:

- **Zero `unsafe` Rust:** The workspace enforces `unsafe_code = "deny"` and both `crates/aemacs-index/src/lib.rs` and `crates/ax-cli/src/main.rs` declare `#![forbid(unsafe_code)]`. All binary caching uses safe `LZ4` (`safe-encode`, `safe-decode`, `checked-decode`) with **zero `mmap`**, eliminating `SIGBUS` truncation hazards.
- **Capability-Scoped Filesystem (`cap-std` + `rustix`):** Paths are validated structurally before any syscall and opened component-by-component without following symlinks that escape the workspace root. Absolute paths, parent traversal (`..`), and `NUL` bytes are rejected fail-closed with exit code `3`.
- **Protected Metadata Write Barrier:** Writes targeting `.git/`, `.jj/`, `.hg/`, or `.aemacs-index/` are hard-blocked to prevent repository-hook or index-tampering attacks.
- **`FD 1` Protocol Purity:** In `ax serve --mcp` and `--json` modes, `stdout` (`FD 1`) carries strictly valid JSON / JSON-RPC frames. Warnings, JSONL timings (`--timings`), and a custom panic hook write exclusively to `stderr` (`FD 2`).
- **Trust-Quarantined Semantic Backends:** Offline `.scip` indexes require zero child processes and zero `mmap`. Headless LSP execution defaults to `untrusted` quarantine, passes only a scrubbed 11-key environment allowlist (`PATH`, `HOME`, `USER`, `LANG`, `LC_ALL`, `TMPDIR`, `TEMP`, `SYSTEMROOT`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`, `CARGO_HOME`), and escalates only when `--lsp-trust=trusted`, `AX_LSP_TRUST=trusted`, `--sandboxed`, or `AX_SANDBOXED=1` is explicitly set.
- **Bounded Parsers & Linear-Time Regex:** Regular expressions run with a `10 MiB` compiled automaton limit and reject backtracking features (lookaround and backreferences). Document inspection enforces a `32 MiB` default decompression cap, `2,048` ZIP entries, `512` XML nesting depth, `1,024` ODF space-run cap, `100,000` PDF objects, and `64` PDF recursion depth.
- **Deterministic Supply Chain (CycloneDX 1.7 SBOM):** `./scripts/generate_sbom.sh` generates reproducible CycloneDX v1.7 (`ECMA-424`) JSON SBOMs offline from `Cargo.lock`, validates all transitive licenses against the permissive allowlist in `deny.toml`, and regenerates `THIRD_PARTY_NOTICES.md`.

### Structured Exit Codes

| Exit Code | Error Code | Meaning |
| :--- | :--- | :--- |
| `0` | — | Success |
| `1` | `AX_ERR_INTERNAL` | Internal I/O or index error |
| `2` | `AX_ERR_SCHEMA_VALIDATION` | Schema or CLI usage error (JSON-RPC `-32602`) |
| `3` | `AX_ERR_CONFINEMENT` / `AX_ERR_PROTECTED_METADATA` | Workspace escape or protected metadata write blocked |
| `4` | `AX_ERR_PRECONDITION_FAILED` | Optimistic hash, syntax, or line-count guard failed |
| `5` | `AX_ERR_BATCH_ROLLED_BACK` | Atomic `batch_tools` transaction rolled back |
| `6` | `AX_ERR_NOT_FOUND` | Requested symbol, path, or target not found |
| `7` | `AX_ERR_SEMANTIC_UNAVAILABLE` | Required semantic backend (`SCIP`/`LSP`) unavailable |
| `8` | `AX_ERR_RESOURCE_OR_SECURITY_CAP` | Token, regex, frame, or archive safety cap exceeded |

---

## Documentation, Contributing & Governance

- **[`architecture/ARCHITECTURE.md`](architecture/ARCHITECTURE.md)** — Deep, accessible walkthrough of the 4-layer filtering, graph ranking, causal slicing, KV-prefix packing, and atomic rollback architecture.
- **[`architecture/CHRONICLE.md`](architecture/CHRONICLE.md)** — Prose-first engineering chronicle of the architectural trade-offs, lock-free storage design, and monorepo hardening evolution.
- **[`CONTRIBUTING.md`](CONTRIBUTING.md)** — Contributor guide covering core engineering invariants and step-by-step checklists for adding new Tree-sitter language grammars and headless LSP adapters.
- **[`SECURITY.md`](SECURITY.md)** — Supported versions, hardened confinement boundaries, and dual-channel coordinated vulnerability disclosure policy.
- **[`CHANGELOG.md`](CHANGELOG.md)** — Release history and `v0.2.1` upgrade notes.
- **[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)** — Deterministically generated license inventory of all 202 third-party crates.

---

## License

Dual-licensed under either of:

- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))
- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
