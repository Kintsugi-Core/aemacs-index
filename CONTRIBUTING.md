# Contributing to `aemacs-index` (`ax`)

Thank you for your interest in contributing to **`aemacs-index` (`ax`)**!

Whether you are opening a bug report, reproducing benchmarks on a new codebase, proposing an architectural refinement, or submitting a Pull Request for a new language grammar or LSP adapter, community contributions are warmly welcomed.

- **Bug Reports & Feature Discussions:** Open a GitHub Issue with your OS, Rust toolchain version (`rustc --version`), minimal reproduction steps, and relevant `--timings` or `--json` output.
- **Benchmark Reproductions:** Sharing cold-cache vs. warm `.aemacs-index/` measurements across diverse polyglot repositories helps validate token-savings ratios and Personalized PageRank latency at scale.
- **Security Vulnerabilities:** Please **never** report suspected security issues in public GitHub issues or Pull Requests. Follow our coordinated disclosure process in **[`SECURITY.md`](SECURITY.md)**.

---

## #1 High-Impact Community Contribution Focus: Expanding Language Coverage

`aemacs-index` currently ships with 10 `LanguageId` variants across 9 compiled Tree-sitter grammar families (**Rust, Clojure, Python, Haskell, Go, TypeScript, TSX, JavaScript, C, and C++**). Expanding first-class language coverage—both at Layer 1 (Tree-sitter syntax & signature skeletons) and Layer 3 (quarantined headless LSP causal slicing)—is the single highest-impact way to help the entire community.

Below are the complete architectural checklists for both tracks.

### Track 1: Adding a New Tree-sitter Language Grammar (`crates/aemacs-index/src/syntax/`)

Every compiled grammar in `aemacs-index` participates in deterministic `.axb` caching, cross-file symbol graph construction, AST-scoped edits, and lossless signature skeleton folding. Follow this 5-step checklist when adding a new language:

1. **Supply-Chain & License Registration (`Cargo.toml`, `deny.toml`, `scripts/generate_sbom.sh`)**
   - Select a maintained, pure-C/Rust `tree-sitter-*` crate compatible with the workspace `tree-sitter` (`0.27`) and `tree-sitter-language` (`0.1`) ABI that exposes a safe `LanguageFn` constant (requiring **zero `unsafe`** FFI glue in `aemacs-index`).
   - Confirm that the crate and any transitive dependencies use permissive SPDX licenses listed in `deny.toml` (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, etc.).
   - Pin the crate in `[workspace.dependencies]` in the root `Cargo.toml` and reference `{ workspace = true }` in `crates/aemacs-index/Cargo.toml`.
   - Run `./scripts/warm_and_audit_deps.sh` and `./scripts/generate_sbom.sh` so `Cargo.lock`, `THIRD_PARTY_NOTICES.md`, and the offline CycloneDX v1.7 SBOM stay deterministically synchronized.

2. **`LanguageId` Discriminant & Extension Routing (`crates/aemacs-index/src/types.rs`)**
   - Add the new variant with the next sequential `#[repr(u8)]` discriminant to `LanguageId`.
   - Update `LanguageId::discriminant_u8` and `LanguageId::from_extension` (ensuring the stack-allocated lowercase extension buffer in `from_extension` accommodates the longest file extension for the new language).
   - If CLI `--lang` enums mirror `LanguageId` in `crates/ax-cli/src/cli.rs`, add the matching CLI variant so `ax skeleton --lang <lang>` and `ax refactor --lang <lang>` stay 1:1 with the library contract.

3. **Thread-Local Grammar Registry & ABI Epoch (`crates/aemacs-index/src/syntax/registry.rs`)**
   - Append the new `LanguageId` variant to `ALL_LANGUAGES`. Because `LANGUAGE_SLOT_COUNT` derives from `ALL_LANGUAGES.len()`, the re-entrancy-safe `THREAD_PARSERS` pool scales automatically.
   - Wire `language_fn(lang)` to the grammar crate's `LanguageFn` constant.
   - `grammar_abi_epoch()` automatically hashes every `ALL_LANGUAGES` entry's discriminant, ABI version, and `node_kind_count()` via `BLAKE3`, guaranteeing that `.aemacs-index/` (`AXB1`) syntax caches invalidate deterministically whenever grammars change.

4. **AST Symbol, Import & Reference Extraction (`crates/aemacs-index/src/syntax/ast.rs`)**
   - Map the grammar's definition nodes onto `SymbolKind` (`Function`, `Method`, `Struct`, `Enum`, `Trait`, `Impl`, `TypeAlias`, `Constant`, `Module`, `Macro`, `Namespace`, `Class`, etc.), capturing 1-based inclusive `LineRange` spans, visibility modifiers, qualified parent scopes, and leading docstrings.
   - Extract import statements and identifier/call references so Layer-2 cross-file symbol graph construction (`crates/aemacs-index/src/graph/`) resolves cross-module edges accurately.
   - Where applicable, extend syntactic scope matching in `crates/aemacs-index/src/mutate/scoped.rs` (comments, doc comments, strings, imports, named functions/types) so `ax replace` (`scoped_replace`) enforces identical safety boundaries in the new language.

5. **Zero-Error Re-Parseable Skeleton Projection (`crates/aemacs-index/src/syntax/skeleton.rs`)**
   - Implement body-folding rules in `project_skeleton` that replace function/method implementation bodies with minimal syntactically valid stubs for the target language (for example, `{ /* ... */ }`, `: ...`, or language-appropriate placeholder bodies) while preserving 100% of public signatures, parameter/return types, attributes/decorators, and docstrings.
   - **Mandatory Re-Parseability Invariant:** Re-parsing `projected.skeleton` with `parse_tree(lang, &projected.skeleton)` **must produce zero Tree-sitter syntax errors** (`!tree.root_node().has_error()`) for every valid input file. Add unit fixtures and `proptest` suites covering nested declarations, generics, docstrings, and Unicode identifiers.

---

### Track 2: Adding a Headless LSP Server Adapter (`crates/aemacs-index/src/semantic/`)

Layer 3 (`code_slice` / `ax slice`) computes provenance-tagged causal call graphs and boundary type definitions without persistent background daemons, using either offline `.scip` indexes or trust-quarantined headless LSP sessions. To wire a headless LSP adapter for a language:

1. **Trusted Executable Resolution & Server Arguments (`crates/aemacs-index/src/semantic/lsp.rs`)**
   - Map the `LanguageId` in `canonical_lsp_server_name` to a bare executable basename (no path separators), in `lsp_language_id` to the standard LSP `textDocument/didOpen` identifier, and in `lsp_server_args` to the stdio transport flags required by that server (e.g., `["--stdio"]`, `["--lsp"]`, or `["serve"]`).
   - `resolve_trusted_lsp_executable` resolves the binary strictly from `filter_trusted_path_dirs`: canonical absolute `PATH` directories outside `<repo>` that are non-world-writable (`mode & 0o002 == 0`) and owned by `root` or the effective user ID. Repository-local binaries (`./node_modules/.bin/*`, `.venv/bin/*`, or symlinks into `<repo>`) are rejected in **both** `Untrusted` and `Trusted` modes.

2. **Quarantined Initialization & Workspace Root Markers (`crates/aemacs-index/src/semantic/lsp.rs`)**
   - Configure `lsp_initialization_options(lang, trust_mode)` so `LspTrustMode::Untrusted` (the default) disables arbitrary code execution vectors—such as build scripts, procedural macros, workspace plugins, automatic compiler-driver probing (`--query-driver=`), or external library execution—and enables full project analysis only under explicit `LspTrustMode::Trusted` (`--lsp-trust=trusted`, `AX_LSP_TRUST=trusted`, `--sandboxed`, or `AX_SANDBOXED=1`).
   - Verify that `LspSession::start` initializes cleanly with the canonicalized confined workspace `rootUri` and `workspaceFolders` when standard workspace root markers (such as `Cargo.toml`, `pyproject.toml`, `package.json`, `go.mod`, `compile_commands.json`, or the target ecosystem's manifest) sit inside `<repo>`, without escaping or mutating files outside workspace confinement.

3. **Scrubbed-Environment Causal Slicing & Deterministic Mock Server Tests**
   - Child LSP processes inherit only `SAFE_BASELINE_ENV_KEYS` (`PATH`, `HOME`, `USER`, `LANG`, `LC_ALL`, `TMPDIR`, `TEMP`, `SYSTEMROOT`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`, `CARGO_HOME`) filtered through `build_scrubbed_lsp_env` and `is_scrubbed_secret_env_key` (stripping `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*API_KEY*`, `*PRIVATE_KEY*`, `AWS_*`, `GITHUB_*`, `SSH_AUTH_SOCK`, and `GPG_AGENT_INFO`). If a language toolchain requires a safe, non-secret runtime home variable to locate its standard library, justify and test it carefully.
   - Do **not** make test suites depend on globally installed language servers or network access. Instead, write deterministic integration tests using lightweight mock stdio JSON-RPC server scripts placed inside temporary `0o755` directories on a test-scoped `PATH` (see the mock LSP tests in `crates/aemacs-index/src/semantic/lsp.rs` and `crates/aemacs-index/tests/security_adversarial.rs`), exercising `textDocument/documentSymbol`, `textDocument/prepareCallHierarchy`, `callHierarchy/incomingCalls`, `callHierarchy/outgoingCalls`, `textDocument/typeDefinition`, timeout bounds, and oversized-frame rejection.

---

## Core Engineering Invariants

To keep `aemacs-index` deterministic, embeddable, and safe against untrusted repositories, CI enforces the following workspace invariants on every Pull Request:

- **Rust 2024, `#![forbid(unsafe_code)]`, and Complete Rustdoc:**
  Both crates target **Rust 2024**. `crates/aemacs-index/src/lib.rs` and `crates/ax-cli/src/main.rs` declare `#![forbid(unsafe_code)]`, and `crates/aemacs-index/src/lib.rs` enforces `#![deny(missing_docs)]` (including `RUSTDOCFLAGS="-D warnings"`).
- **Total Error Handling & Strict Clippy (`all + pedantic + nursery`):**
  `.unwrap()`, `.expect()`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`, and raw numeric `as`-casts (`as_conversions`, `cast_possible_truncation`, `cast_lossless`, `cast_possible_wrap`, `cast_sign_loss`) are all denied at the workspace level (`Cargo.toml`). Propagate structured errors via `Result<T, AxError>` and perform numeric conversions via `From`, `TryFrom`, and checked/saturating arithmetic.
- **Zero `mmap` (`SIGBUS`-Proof Storage):**
  Never introduce `memmap2` or `mmap`-backed readers. Concurrent file truncation by an external editor or `git checkout` while a memory-mapped region is live triggers an uncatchable `SIGBUS` crash. All `.axb`, `.axs`, `.axj`, and `.scip` reads/writes use bounded buffers with safe `LZ4` (`safe-encode`, `safe-decode`, `checked-decode`) and `postcard`.
- **Zero Async Runtimes in `aemacs-index`:**
  The `aemacs-index` library crate must never depend on `tokio`, `async-std`, or `smol`. Keeping the core engine synchronous + `rayon`-parallel preserves ~1 ms `ax` CLI startup latency and allows any upstream Rust host (GUI editors, Tokio services, or WASI runners) to embed `aemacs-index` without runtime version conflicts.
- **Capability-Scoped Confinement & Deterministic Tie-Breaking:**
  All workspace paths must pass `RelPath` validation and `cap-std` directory-handle confinement (`crates/aemacs-index/src/fs/`), preserving the write barrier over `.git/`, `.jj/`, `.hg/`, and `.aemacs-index/`. Every graph, ranking, clustering, and search algorithm must use deterministic lexicographical tie-breaking (`BTreeMap`/`BTreeSet` or explicit composite sort keys) so outputs remain byte-identical across runs and platforms.
- **`FD 1` Stdout Purity & Fail-Closed Tool Contracts:**
  Never write ad-hoc logs or debug output to `stdout` (`FD 1`), which is reserved strictly for structured tool output and MCP JSON-RPC 2.0 wire frames (`stderr` / `FD 2` carries `--timings` and diagnostics). All tool input structs must carry `#[serde(deny_unknown_fields)]`.

---

## Local Pre-PR Verification

Run these commands from the repository root before opening a Pull Request to guarantee a green first CI pass:

```bash
# 1. Verify Rust formatting
cargo fmt --all -- --check

# 2. Run strict workspace Clippy lints (all + pedantic + nursery, warnings denied)
cargo clippy --workspace --all-targets --locked -- -D warnings

# 3. Execute all unit, integration, adversarial security, and doc tests
cargo test --workspace --all-targets --locked
cargo test --doc --workspace --locked

# 4. Verify zero missing or broken Rustdoc links/warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# 5. Run the fail-closed public repository hygiene check
./scripts/check_public_hygiene.py
```

If you have [`just`](https://github.com/casey/just) installed, `just check` and `just test` run the full lint, documentation, hygiene, and test gates automatically. If your PR adds or updates any Cargo dependency, also run `./scripts/warm_and_audit_deps.sh` and `./scripts/generate_sbom.sh`.

---

## License

By submitting a contribution to `aemacs-index`, you agree that your contribution will be dual-licensed under **`MIT OR Apache-2.0`** ([`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE)), without any additional terms or conditions.
