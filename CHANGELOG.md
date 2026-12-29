# Changelog

All notable changes to **`aemacs-index` (`ax`)** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.0] - 2026-12-29

### Added

- **Dynamic Multi-Workspace MCP Server (`ax serve --mcp`):**
  - Register `ax serve --mcp` globally once per MCP client without hardcoding a static `--repo` argument at startup.
  - Added a bounded LRU `WorkspacePool` that dynamically resolves and caches confined `WorkspaceContext` handles across multiple active repositories.
  - Added an optional per-call `"repo"` parameter across MCP tool schemas alongside automatic MCP client workspace root resolution.
  - Added repeatable `--allow-root <DIR>` confinement boundaries on `ax serve --mcp` so dynamic workspace resolution can be restricted strictly beneath approved parent directories.
- **Structured Org-Mode & Markdown Inspection (`inspect_doc` / `ax inspect-doc`):**
  - Added first-class `.org` (Org-mode) and `.md` (Markdown) support to `inspect_doc`, symmetric with `inject_section` (`ax inject`).
  - Added heading-skeleton extraction (`--outline` / `outline_only`) to inspect document hierarchy, line ranges, and token footprints without reading full prose bodies.
  - Added targeted hierarchical subtree extraction (`--heading <SEGMENT>...` / `heading_path`) returning verified `BLAKE3` and `SHA-256` file digests for zero-TOCTOU read-modify-write round-trips with `inject_section`.
- **Official `crates.io` Packaging Metadata:**
  - Completed `crates.io` publication metadata (`readme`, `keywords`, `categories`, `documentation`, `homepage`, and clean package exclusions) for both `aemacs-index` (`cargo add aemacs-index`) and `ax-cli` (`cargo install ax-cli --locked`).
- **Open-Source Governance & Public Hygiene:**
  - Added [`CONTRIBUTING.md`](CONTRIBUTING.md) with engineering invariants and step-by-step architectural guides for contributing new Tree-sitter language grammars and headless LSP adapters.
  - Added [`SECURITY.md`](SECURITY.md) detailing supported versions, hardened security boundaries, and dual-channel coordinated vulnerability disclosure.
  - Added [`CHANGELOG.md`](CHANGELOG.md) and generic dual-plane open-source repository hygiene checks (`./scripts/check_public_hygiene.py`).

---

## [0.1.0] - 2026-12-23

### Added

- Initial public release of the deterministic 4-layer `aemacs-index` code-intelligence engine (`aemacs-index`) and standalone CLI / `FD 1`-pure Model Context Protocol stdio server (`ax`).
- **Layer 1 — Confinement, Cache & Tree-sitter Skeletons:** Capability-scoped filesystem traversal (`cap-std` + `rustix`), dual `BLAKE3` / `SHA-256` verification, zero-`mmap` `AXB1` (`LZ4` + `postcard`) syntax caching, and zero-error re-parseable signature skeletons across 10 compiled languages (**Rust, Clojure, Python, Haskell, Go, TypeScript, TSX, JavaScript, C, and C++**).
- **Layer 2 — Cross-File Symbol Graph & Topological Ranking:** Deterministic 4-stage cross-file symbol linking, flat `AXS1` CSR graph snapshots, CPM-Leiden community clustering, and Personalized PageRank (`repo_map` and `symbol_graph_query`).
- **Layer 3 — Causal Program Slicing:** Provenance-tagged incoming/outgoing call and boundary-type slicing (`code_slice`) powered by zero-daemon offline `.scip` indexes and environment-scrubbed, trust-quarantined headless LSP backends.
- **Layer 4 — KV-Prefix Budget Packing & Crash-Atomic Mutations:** Two-Zone token budget packing (`ZONE_A` backbone + `ZONE_B` task frontier), `[READ_RECIPE]` span pointers, bounded ODT/DOCX/PDF document extraction, and rollback-safe mutations (`ast_refactor`, `scoped_replace`, `write_file`, `inject_section`, and `batch_tools` backed by `AXJ1` undo journals).
- Reproducible offline CycloneDX v1.7 (`ECMA-424`) SBOM and third-party license notice generation (`./scripts/generate_sbom.sh`, `THIRD_PARTY_NOTICES.md`).

[0.2.0]: https://github.com/Kintsugi-Core/aemacs-index/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Kintsugi-Core/aemacs-index/releases/tag/v0.1.0
