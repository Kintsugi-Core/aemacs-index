# Security Policy

`aemacs-index` (`ax`) is built to index, analyze, and refactor untrusted repositories directly in front of developers and autonomous AI coding agents. Security, capability confinement, and deterministic resource ceilings are foundational design requirements across every layer of the engine.

---

## Supported Versions

Security advisories, hardening patches, and dependency updates are provided for the latest minor release line:

| Version | Supported | Status & Recommendation |
| :--- | :---: | :--- |
| **`0.2.x`** | Yes | Active security fixes, confinement hardening, and supply-chain updates |
| **`< 0.2.0`** | No | Unsupported — please upgrade to **`0.2.0`** or newer |

---

## Coordinated Vulnerability Disclosure

> **Important:** Please **NEVER** open a public GitHub Issue, Discussion, or Pull Request to report a suspected security vulnerability. Public zero-day disclosure puts downstream users and autonomous agent hosts at risk before a fix and adversarial regression test can be released.

We offer two private reporting channels so security researchers can choose the workflow that best fits them:

1. **Primary Channel — GitHub Private Vulnerability Reporting:**
   Submit a confidential advisory directly through GitHub:
   **[https://github.com/Kintsugi-Core/aemacs-index/security/advisories/new](https://github.com/Kintsugi-Core/aemacs-index/security/advisories/new)**
2. **Direct Email Channel:**
   If you prefer direct email contact (or cannot use GitHub), send your report to **`smile13241324@gmail.com`** with the subject prefix:
   `[SECURITY] aemacs-index: <brief summary>`

### What to Include in Your Report

To help us reproduce and remediate the issue rapidly, please include:

- The affected `aemacs-index` / `ax` version (or Git commit SHA) and operating system.
- The entry surface involved (Rust library API, `ax` CLI subcommand, or `ax serve --mcp` JSON-RPC endpoint) and active flags (for example, `--allow-root`, `--lsp-trust`, or `--sandboxed`).
- Minimal, self-contained reproduction steps or a benign proof-of-concept fixture demonstrating the boundary bypass.
- Your assessment of the violated security guarantee and potential impact.

### Response & Remediation Targets

| Milestone | Target SLA |
| :--- | :--- |
| **Initial Acknowledgment** | Within **72 hours** of report receipt |
| **Triage & Reproduction Assessment** | Within **7 calendar days**, confirming scope, severity, and affected versions |
| **Remediation & Coordinated Release** | Within **14–30 calendar days** (expedited for critical confinement or RCE issues), shipped with an adversarial regression test and coordinated advisory credit (unless anonymity is requested) |

---

## Security Scope & Hardened Architecture Boundaries

The following classes of flaws represent direct violations of `aemacs-index`'s security guarantees and are **in scope** for vulnerability reports:

1. **Capability-Scoped Workspace Confinement Escapes (`cap-std` & `RelPath`):**
   - Any ability for a tool call or MCP request to read, stat, create, overwrite, or traverse files outside the confined workspace root—or outside configured `--allow-root` directory boundaries in dynamic multi-workspace `ax serve --mcp` mode—including via symlink races, hardlinks, `..` traversal, absolute/Windows UNC prefixes, or `NUL`-byte injection.
2. **Protected Metadata Write-Barrier Bypasses:**
   - Any mutating operation (`write_file`, `ast_refactor`, `scoped_replace`, `inject_section`, `batch_tools`, or cache maintenance) that allows arbitrary writes into protected VCS or engine metadata directories (`.git/`, `.jj/`, `.hg/`, or `.aemacs-index/`), such as `.git/hooks/` execution or index-cache poisoning.
3. **TOCTOU Precondition & Atomic Rollback Bypasses:**
   - Bypassing `expected_blake3` / `SHA-256` optimistic concurrency guards, `max_lines_guard`, or Tree-sitter syntax-error guards during file mutation, or leaving torn/un-rolled-back workspace files after a failed `batch_tools` (`AXJ1` undo-journaled) transaction.
4. **Untrusted Workspace LSP Binary Hijacking & Environment Secret Leakage:**
   - Executing a repository-local, relative-path, or world-writable language server executable (such as `./node_modules/.bin/*`, `.venv/bin/*`, `<repo>/rust-analyzer`, or a symlink resolving inside `<repo>`) during `code_slice` (`ax slice`).
   - Triggering arbitrary repository code execution (Cargo build scripts, procedural macros, TypeScript/Python workspace plugins, or `clangd --query-driver` execution) while operating in the default `LspTrustMode::Untrusted` quarantine mode.
   - Leaking scrubbed host environment secrets (`*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*API_KEY*`, `*PRIVATE_KEY*`, `AWS_*`, `GITHUB_*`, `SSH_AUTH_SOCK`, `GPG_AGENT_INFO`) into child LSP processes.
5. **Archive, PDF, Protobuf, Binary Cache & ReDoS Resource-Cap Bypasses:**
   - Bypassing bounded decompression, object-count, recursion-depth, or frame-size caps in ODT/DOCX/ZIP (`32 MiB` default decompression cap, `2,048` entries, `512` XML depth, `1,024` ODF space-run cap), PDF (`100,000` objects, `64` recursion depth), `.scip` Protobuf decoding, `.axb`/`.axs` `LZ4` cache decoding, MCP/LSP JSON-RPC wire framing (`32 MiB`), or linear-time `regex` evaluation (`10 MiB` DFA cap, zero backtracking) to induce panics, unbounded memory allocation, or algorithmic complexity denial-of-service.
6. **`FD 1` Stdout Protocol Framing Injection:**
   - Injecting unframed bytes, warnings, timings, or panic messages onto `stdout` (`FD 1`) during `--json` or `ax serve --mcp` execution in a manner that corrupts or spoofs JSON-RPC 2.0 wire frames.

### Out of Scope

- Code execution performed by an external system language server *after* the operator explicitly opts into `--lsp-trust=trusted` / `AX_LSP_TRUST=trusted` or `--sandboxed` / `AX_SANDBOXED=1` without wrapping `ax` in an OS/container sandbox.
- Attacks requiring pre-existing arbitrary code execution or root/administrator privileges on the host machine outside the untrusted repository workspace.
