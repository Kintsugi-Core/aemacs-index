#!/usr/bin/env bash
# Reproducible CycloneDX v1.7 JSON (ECMA-424) SBOM & Third-Party License Notice Generator
# for the aemacs-index workspace.
#
# Outputs:
#   - build/sbom/aemacs-index.cdx.json
#   - build/sbom/ax-cli.cdx.json
#   - build/sbom/sbom.cdx.json
#   - THIRD_PARTY_NOTICES.md

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
cd "${REPO_ROOT}"

export CARGO_HOME="${CARGO_HOME:-$PWD/.cargo-home}"
export CARGO_NET_OFFLINE=true

mkdir -p build/sbom

cleanup_crate_sboms() {
    rm -f \
        crates/aemacs-index/aemacs-index.cdx.json \
        crates/ax-cli/ax-cli.cdx.json
}
trap cleanup_crate_sboms EXIT

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required to normalize CycloneDX 1.7 SBOMs and generate THIRD_PARTY_NOTICES.md" >&2
    exit 1
fi

SBOM_GENERATOR="cargo-metadata-fallback"
if [[ "${AX_SBOM_FORCE_FALLBACK:-0}" != "1" ]] && command -v cargo-cyclonedx >/dev/null 2>&1; then
    cleanup_crate_sboms
    # NOTE: Do NOT pass --locked to cargo-cyclonedx 0.5.10 (rejected as an unknown flag).
    # Lockfile integrity is strictly verified via `cargo metadata --offline --locked` below.
    SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}" \
        CARGO_NET_OFFLINE=true \
        cargo cyclonedx --spec-version 1.7 --format json --all --target all --quiet

    for pair in \
        "crates/aemacs-index/aemacs-index.cdx.json:build/sbom/aemacs-index.cdx.json" \
        "crates/ax-cli/ax-cli.cdx.json:build/sbom/ax-cli.cdx.json"; do
        src="${pair%%:*}"
        dst="${pair#*:}"
        if [[ ! -f "${src}" ]]; then
            echo "ERROR: Expected cargo-cyclonedx output missing: ${src}" >&2
            exit 1
        fi
        mv -f "${src}" "${dst}"
    done
    SBOM_GENERATOR="cargo-cyclonedx"
fi

AX_REPO_ROOT="${REPO_ROOT}" \
AX_SBOM_GENERATOR="${SBOM_GENERATOR}" \
AX_SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-}" \
python3 - <<'PYEOF'
import datetime
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib
import uuid
from typing import Any

REQUIRED_TREE_SITTER_GRAMMARS = (
    "tree-sitter-rust",
    "tree-sitter-clojure-orchard",
    "tree-sitter-python",
    "tree-sitter-haskell",
    "tree-sitter-go",
    "tree-sitter-typescript",
    "tree-sitter-javascript",
    "tree-sitter-c",
    "tree-sitter-cpp",
)

CYCLONEDX_SCHEMA_1_7 = "http://cyclonedx.org/schema/bom-1.7.schema.json"


def fatal(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def parse_timestamp(epoch_raw: str) -> str:
    if not epoch_raw:
        return "1970-01-01T00:00:00Z"
    try:
        epoch_int = int(epoch_raw)
    except ValueError:
        fatal(f"Invalid SOURCE_DATE_EPOCH value: {epoch_raw!r}")
    return datetime.datetime.fromtimestamp(
        epoch_int, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")


def deterministic_serial_number(cargo_lock_sha256: str, scope: str) -> str:
    digest = bytearray(
        hashlib.sha256(f"aemacs-index:{scope}:{cargo_lock_sha256}".encode("utf-8")).digest()[:16]
    )
    # RFC 4122 version 5 & variant 10xx bit-masking for strict CycloneDX URN UUID compliance.
    digest[6] = (digest[6] & 0x0F) | 0x50
    digest[8] = (digest[8] & 0x3F) | 0x80
    return f"urn:uuid:{uuid.UUID(bytes=bytes(digest))}"


def load_allowed_licenses(deny_path: pathlib.Path) -> set[str]:
    if not deny_path.is_file():
        fatal(f"Missing license policy file: {deny_path}")
    data = tomllib.loads(deny_path.read_text(encoding="utf-8"))
    allowed = set(data.get("licenses", {}).get("allow", []))
    if not allowed:
        fatal(f"No [licenses].allow entries found in {deny_path}")
    return allowed


def tokenize_spdx(expr: str) -> list[str]:
    # Support standard SPDX operators (AND, OR, WITH, parentheses) and legacy Cargo '/' separator.
    spaced = expr.replace("(", " ( ").replace(")", " ) ").replace("/", " OR ")
    return [tok for tok in spaced.split() if tok]


class SpdxParser:
    """Deterministic recursive-descent SPDX boolean expression evaluator."""

    def __init__(self, tokens: list[str], allowlist: set[str]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.allowlist = allowlist

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        if not self.tokens:
            return False
        result = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"Unexpected trailing SPDX token: {self.tokens[self.pos]!r}")
        return result

    def parse_or(self) -> bool:
        val = self.parse_and()
        while self.peek() == "OR":
            self.consume()
            rhs = self.parse_and()
            val = val or rhs
        return val

    def parse_and(self) -> bool:
        val = self.parse_atom()
        while self.peek() == "AND":
            self.consume()
            rhs = self.parse_atom()
            val = val and rhs
        return val

    def parse_atom(self) -> bool:
        tok = self.peek()
        if tok is None:
            raise ValueError("Unexpected end of SPDX expression")
        if tok == "(":
            self.consume()
            val = self.parse_or()
            if self.peek() != ")":
                raise ValueError("Unclosed '(' in SPDX expression")
            self.consume()
            return val
        if tok in ("AND", "OR", "WITH", ")"):
            raise ValueError(f"Unexpected SPDX operator {tok!r}")
        lic = self.consume()
        if self.peek() == "WITH":
            self.consume()
            exc = self.peek()
            if exc is None or exc in ("AND", "OR", "WITH", "(", ")"):
                raise ValueError("Missing exception identifier after WITH")
            self.consume()
            lic = f"{lic} WITH {exc}"
        return lic in self.allowlist


def normalize_spdx_expression(raw: str) -> str:
    # Normalize deprecated Cargo '/' separator to canonical SPDX 'OR' for CycloneDX compliance.
    tokens = tokenize_spdx(raw)
    out = " ".join(tokens)
    out = out.replace("( ", "(").replace(" )", ")")
    return out


def is_license_allowed(expr: str | None, allowlist: set[str]) -> bool:
    if not expr or not expr.strip():
        return False
    tokens = tokenize_spdx(expr)
    try:
        return SpdxParser(tokens, allowlist).parse()
    except ValueError:
        return False


def build_path_replacements(repo_root: pathlib.Path) -> list[tuple[str, str]]:
    resolved = repo_root.resolve()
    posix_path = resolved.as_posix().rstrip("/")
    file_uri = resolved.as_uri().rstrip("/")
    candidates: list[tuple[str, str]] = [
        (f"path+{file_uri}", "path+file://."),
        (f"path+file://{posix_path}", "path+file://."),
        (file_uri, "file://."),
        (f"file://{posix_path}", "file://."),
        (posix_path, "."),
    ]
    # Deduplicate while preserving longest-first replacement order.
    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for old, new in sorted(candidates, key=lambda kv: len(kv[0]), reverse=True):
        if old and old not in seen:
            seen.add(old)
            unique.append((old, new))
    return unique


def sanitize_value(value: Any, replacements: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        updated = value
        for old, new in replacements:
            if old in updated:
                updated = updated.replace(old, new)
        return updated
    if isinstance(value, list):
        return [sanitize_value(item, replacements) for item in value]
    if isinstance(value, dict):
        return {k: sanitize_value(v, replacements) for k, v in value.items()}
    return value


def parse_author(author_str: str) -> dict[str, str]:
    match = re.match(r"^\s*(.*?)\s*<([^>]+)>\s*$", author_str)
    if match:
        entry: dict[str, str] = {}
        name = match.group(1).strip()
        email = match.group(2).strip()
        if name:
            entry["name"] = name
        if email:
            entry["email"] = email
        return entry
    return {"name": author_str.strip()}


def normalize_bom_ref(pkg_id: str, replacements: list[tuple[str, str]]) -> str:
    return sanitize_value(pkg_id, replacements)


def package_purl(pkg: dict[str, Any], repo_root: pathlib.Path) -> str:
    name = pkg["name"]
    version = pkg["version"]
    source = pkg.get("source")
    if source:
        return f"pkg:cargo/{name}@{version}"
    manifest = pathlib.Path(pkg["manifest_path"]).resolve().parent
    try:
        rel = manifest.relative_to(repo_root.resolve()).as_posix()
        rel_url = f"file://./{rel}" if rel and rel != "." else "file://."
    except ValueError:
        rel_url = "file://."
    return f"pkg:cargo/{name}@{version}?download_url={rel_url}"


def make_component(
    pkg: dict[str, Any],
    checksums: dict[tuple[str, str], str],
    replacements: list[tuple[str, str]],
    repo_root: pathlib.Path,
    comp_type: str = "library",
) -> dict[str, Any]:
    name = pkg["name"]
    version = pkg["version"]
    comp: dict[str, Any] = {
        "type": comp_type,
        "bom-ref": normalize_bom_ref(pkg["id"], replacements),
        "name": name,
        "version": version,
    }
    desc = pkg.get("description")
    if desc:
        comp["description"] = desc.strip()
    comp["scope"] = "required"
    checksum = checksums.get((name, version))
    if checksum:
        comp["hashes"] = [{"alg": "SHA-256", "content": checksum}]
    lic = pkg.get("license")
    if lic:
        comp["licenses"] = [{"expression": normalize_spdx_expression(lic)}]
    comp["purl"] = package_purl(pkg, repo_root)

    ext_refs: list[dict[str, str]] = []
    if pkg.get("documentation"):
        ext_refs.append({"type": "documentation", "url": pkg["documentation"]})
    if pkg.get("homepage"):
        ext_refs.append({"type": "website", "url": pkg["homepage"]})
    if pkg.get("repository"):
        ext_refs.append({"type": "vcs", "url": pkg["repository"]})
    if ext_refs:
        ext_refs.sort(key=lambda r: (r["type"], r["url"]))
        comp["externalReferences"] = ext_refs

    authors = [parse_author(a) for a in pkg.get("authors", []) if a.strip()]
    if authors:
        comp["authors"] = authors
    return comp


def synthesize_crate_sbom(
    root_pkg: dict[str, Any],
    pkg_by_id: dict[str, dict[str, Any]],
    resolve_map: dict[str, list[str]],
    checksums: dict[tuple[str, str], str],
    replacements: list[tuple[str, str]],
    repo_root: pathlib.Path,
    timestamp: str,
    serial_number: str,
) -> dict[str, Any]:
    # BFS over resolved dependency graph starting at root_pkg.
    visited: set[str] = set()
    queue: list[str] = [root_pkg["id"]]
    while queue:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)
        for dep_id in resolve_map.get(current, []):
            if dep_id not in visited:
                queue.append(dep_id)

    root_type = (
        "application"
        if any("bin" in t.get("kind", []) for t in root_pkg.get("targets", []))
        else "library"
    )
    root_comp = make_component(root_pkg, checksums, replacements, repo_root, comp_type=root_type)

    components = [
        make_component(pkg_by_id[pid], checksums, replacements, repo_root)
        for pid in visited
        if pid != root_pkg["id"] and pid in pkg_by_id
    ]
    components.sort(key=lambda c: (c["name"], c["version"], c["bom-ref"]))

    dependencies: list[dict[str, Any]] = []
    for pid in sorted(visited, key=lambda x: normalize_bom_ref(x, replacements)):
        dep_refs = sorted(
            normalize_bom_ref(d, replacements)
            for d in resolve_map.get(pid, [])
            if d in visited
        )
        dependencies.append(
            {
                "ref": normalize_bom_ref(pid, replacements),
                "dependsOn": dep_refs,
            }
        )

    return {
        "$schema": CYCLONEDX_SCHEMA_1_7,
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "aemacs-index-sbom-generator",
                        "version": root_pkg["version"],
                    }
                ]
            },
            "component": root_comp,
        },
        "components": components,
        "dependencies": dependencies,
    }


def normalize_existing_sbom(
    raw: dict[str, Any],
    checksums: dict[tuple[str, str], str],
    pkg_licenses: dict[tuple[str, str], str],
    replacements: list[tuple[str, str]],
    timestamp: str,
    serial_number: str,
) -> dict[str, Any]:
    doc = sanitize_value(raw, replacements)
    doc["$schema"] = CYCLONEDX_SCHEMA_1_7
    doc["bomFormat"] = "CycloneDX"
    doc["specVersion"] = "1.7"
    doc["serialNumber"] = serial_number
    doc["version"] = 1

    meta = doc.setdefault("metadata", {})
    meta["timestamp"] = timestamp
    if isinstance(meta.get("component"), dict):
        meta["component"].setdefault("bom-ref", "")
        if isinstance(meta["component"].get("externalReferences"), list):
            meta["component"]["externalReferences"].sort(
                key=lambda r: (r.get("type", ""), r.get("url", ""))
            )

    comps = doc.get("components", [])
    for comp in comps:
        key = (comp.get("name", ""), comp.get("version", ""))
        if not comp.get("purl") and key[0] and key[1]:
            comp["purl"] = f"pkg:cargo/{key[0]}@{key[1]}"
        if not comp.get("hashes") and key in checksums:
            comp["hashes"] = [{"alg": "SHA-256", "content": checksums[key]}]
        if not comp.get("licenses") and key in pkg_licenses:
            comp["licenses"] = [{"expression": normalize_spdx_expression(pkg_licenses[key])}]
        if isinstance(comp.get("externalReferences"), list):
            comp["externalReferences"].sort(
                key=lambda r: (r.get("type", ""), r.get("url", ""))
            )
    comps.sort(key=lambda c: (c.get("name", ""), c.get("version", ""), c.get("bom-ref", "")))
    doc["components"] = comps

    deps = doc.get("dependencies", [])
    for dep in deps:
        if isinstance(dep.get("dependsOn"), list):
            dep["dependsOn"] = sorted(set(dep["dependsOn"]))
    deps.sort(key=lambda d: d.get("ref", ""))
    doc["dependencies"] = deps

    # Canonical top-level key ordering for readability and determinism.
    ordered: dict[str, Any] = {}
    for key in ("$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "dependencies"):
        if key in doc:
            ordered[key] = doc[key]
    for key in sorted(doc.keys()):
        if key not in ordered:
            ordered[key] = doc[key]
    return ordered


def build_unified_workspace_sbom(
    metadata: dict[str, Any],
    pkg_by_id: dict[str, dict[str, Any]],
    resolve_map: dict[str, list[str]],
    checksums: dict[tuple[str, str], str],
    replacements: list[tuple[str, str]],
    repo_root: pathlib.Path,
    timestamp: str,
    serial_number: str,
) -> dict[str, Any]:
    workspace_member_ids = sorted(metadata["workspace_members"])
    root_version = pkg_by_id[workspace_member_ids[0]]["version"]
    root_bom_ref = f"path+file://.#aemacs-index-workspace@{root_version}"

    all_components: list[dict[str, Any]] = []
    for pkg in metadata["packages"]:
        comp_type = (
            "application"
            if pkg["id"] in workspace_member_ids
            and any("bin" in t.get("kind", []) for t in pkg.get("targets", []))
            else "library"
        )
        all_components.append(
            make_component(pkg, checksums, replacements, repo_root, comp_type=comp_type)
        )
    all_components.sort(key=lambda c: (c["name"], c["version"], c["bom-ref"]))

    dependencies: list[dict[str, Any]] = [
        {
            "ref": root_bom_ref,
            "dependsOn": sorted(
                normalize_bom_ref(ws_id, replacements) for ws_id in workspace_member_ids
            ),
        }
    ]
    for pid in sorted(pkg_by_id.keys(), key=lambda x: normalize_bom_ref(x, replacements)):
        dep_refs = sorted(
            normalize_bom_ref(d, replacements) for d in resolve_map.get(pid, [])
        )
        dependencies.append(
            {
                "ref": normalize_bom_ref(pid, replacements),
                "dependsOn": dep_refs,
            }
        )

    return {
        "$schema": CYCLONEDX_SCHEMA_1_7,
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "aemacs-index-sbom-generator",
                        "version": root_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_bom_ref,
                "name": "aemacs-index-workspace",
                "version": root_version,
                "description": (
                    "Deterministic 4-layer code-intelligence, graph-ranking (PPR/Leiden), "
                    "SCIP/LSP causal slicing, and structural AST refactoring engine."
                ),
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
                "purl": f"pkg:cargo/aemacs-index@{root_version}?download_url=file://.",
                "externalReferences": [
                    {
                        "type": "vcs",
                        "url": "https://github.com/kintsugi-core/aemacs-index",
                    }
                ],
            },
        },
        "components": all_components,
        "dependencies": dependencies,
    }


def write_json_deterministic(path: pathlib.Path, data: dict[str, Any], forbidden_paths: list[str]) -> None:
    serialized = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    for forbidden in forbidden_paths:
        if forbidden and forbidden in serialized:
            fatal(f"Host path leak ({forbidden!r}) detected in generated SBOM: {path}")
    path.write_text(serialized, encoding="utf-8", newline="\n")


def write_third_party_notices(
    path: pathlib.Path,
    third_party_pkgs: list[dict[str, Any]],
    cargo_lock_sha256: str,
) -> None:
    sorted_pkgs = sorted(third_party_pkgs, key=lambda p: (p["name"], p["version"]))
    lines = [
        "# Third-Party Notices",
        "",
        "This repository (`aemacs-index` / `ax`) is dual-licensed under `MIT OR Apache-2.0`.",
        "",
        "This file is deterministically generated by `scripts/generate_sbom.sh` from `Cargo.lock`",
        "and `cargo metadata --offline --locked`, and verified against the permissive license allowlist",
        "in `deny.toml`.",
        "",
        f"- **Third-party crates:** {len(sorted_pkgs)}",
        f"- **`Cargo.lock` SHA-256:** `{cargo_lock_sha256}`",
        "",
        "| Crate | Version | SPDX License | Repository |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for pkg in sorted_pkgs:
        name = pkg["name"]
        version = pkg["version"]
        lic = normalize_spdx_expression(pkg["license"])
        repo = (
            pkg.get("repository")
            or pkg.get("homepage")
            or f"https://crates.io/crates/{name}/{version}"
        )
        lines.append(f"| `{name}` | `{version}` | `{lic}` | {repo} |")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main() -> None:
    repo_root = pathlib.Path(os.environ["AX_REPO_ROOT"]).resolve()
    generator = os.environ["AX_SBOM_GENERATOR"]
    timestamp = parse_timestamp(os.environ.get("AX_SOURCE_DATE_EPOCH", ""))

    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        fatal("Cargo.lock not found")
    lock_bytes = lock_path.read_bytes()
    cargo_lock_sha256 = hashlib.sha256(lock_bytes).hexdigest()
    lock_data = tomllib.loads(lock_bytes.decode("utf-8"))

    checksums: dict[tuple[str, str], str] = {}
    for pkg in lock_data.get("package", []):
        if "checksum" in pkg:
            checksums[(pkg["name"], pkg["version"])] = pkg["checksum"]

    allowlist = load_allowed_licenses(repo_root / "deny.toml")

    meta_raw = subprocess.check_output(
        ["cargo", "metadata", "--offline", "--locked", "--format-version", "1"],
        cwd=repo_root,
    )
    metadata = json.loads(meta_raw.decode("utf-8"))

    pkg_by_id: dict[str, dict[str, Any]] = {p["id"]: p for p in metadata["packages"]}
    pkg_licenses: dict[tuple[str, str], str] = {}
    violations: list[str] = []
    for pkg in metadata["packages"]:
        lic = pkg.get("license")
        if lic:
            pkg_licenses[(pkg["name"], pkg["version"])] = lic
        if not is_license_allowed(lic, allowlist):
            violations.append(f"{pkg['name']}@{pkg['version']} (license={lic!r})")

    if violations:
        fatal(
            "Non-permissive or missing license detected outside deny.toml allowlist:\n  - "
            + "\n  - ".join(sorted(violations))
        )

    resolve_map: dict[str, list[str]] = {}
    for node in metadata.get("resolve", {}).get("nodes", []):
        resolve_map[node["id"]] = list(node.get("dependencies", []))

    replacements = build_path_replacements(repo_root)
    forbidden_paths = [repo_root.as_posix()]
    home_dir = os.environ.get("HOME", "").rstrip("/")
    if home_dir and home_dir != "/":
        forbidden_paths.append(home_dir)

    sbom_dir = repo_root / "build" / "sbom"
    sbom_dir.mkdir(parents=True, exist_ok=True)

    # 1. Per-crate CycloneDX 1.7 SBOMs (normalize cargo-cyclonedx outputs or synthesize fallback).
    workspace_pkgs = {
        pkg_by_id[ws_id]["name"]: pkg_by_id[ws_id]
        for ws_id in metadata["workspace_members"]
    }
    for crate_name in ("aemacs-index", "ax-cli"):
        if crate_name not in workspace_pkgs:
            fatal(f"Expected workspace member missing from cargo metadata: {crate_name}")
        target_path = sbom_dir / f"{crate_name}.cdx.json"
        serial = deterministic_serial_number(cargo_lock_sha256, crate_name)
        if generator == "cargo-cyclonedx" and target_path.is_file():
            raw_doc = json.loads(target_path.read_text(encoding="utf-8"))
            normalized = normalize_existing_sbom(
                raw_doc, checksums, pkg_licenses, replacements, timestamp, serial
            )
        else:
            normalized = synthesize_crate_sbom(
                workspace_pkgs[crate_name],
                pkg_by_id,
                resolve_map,
                checksums,
                replacements,
                repo_root,
                timestamp,
                serial,
            )
        write_json_deterministic(target_path, normalized, forbidden_paths)

    # 2. Unified workspace CycloneDX 1.7 SBOM covering all workspace & transitive packages.
    unified_serial = deterministic_serial_number(cargo_lock_sha256, "workspace")
    unified_sbom = build_unified_workspace_sbom(
        metadata,
        pkg_by_id,
        resolve_map,
        checksums,
        replacements,
        repo_root,
        timestamp,
        unified_serial,
    )

    present_names = {c["name"] for c in unified_sbom["components"]}
    missing_grammars = [g for g in REQUIRED_TREE_SITTER_GRAMMARS if g not in present_names]
    if missing_grammars:
        fatal(f"Missing required compiled Tree-sitter grammar crate(s) in SBOM: {missing_grammars}")

    if unified_sbom["bomFormat"] != "CycloneDX" or unified_sbom["specVersion"] != "1.7":
        fatal("Unified SBOM failed CycloneDX 1.7 invariant check")

    write_json_deterministic(sbom_dir / "sbom.cdx.json", unified_sbom, forbidden_paths)

    # 3. Deterministic THIRD_PARTY_NOTICES.md.
    ws_ids = set(metadata["workspace_members"])
    third_party_pkgs = [p for p in metadata["packages"] if p["id"] not in ws_ids]
    write_third_party_notices(
        repo_root / "THIRD_PARTY_NOTICES.md",
        third_party_pkgs,
        cargo_lock_sha256,
    )

    print(
        f"[generate_sbom] Generated CycloneDX 1.7 SBOMs via {generator} "
        f"({len(unified_sbom['components'])} total packages, {len(third_party_pkgs)} third-party notices, "
        f"timestamp={timestamp}, serial={unified_serial})."
    )


if __name__ == "__main__":
    main()
PYEOF
