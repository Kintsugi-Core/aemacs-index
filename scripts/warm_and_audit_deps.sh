#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

export GIT_TERMINAL_PROMPT=0
export GIT_SSH_COMMAND="ssh -o BatchMode=yes"
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export CARGO_NET_GIT_FETCH_WITH_CLI=false
export CARGO_HOME="${CARGO_HOME:-$PWD/.cargo-home}"

INSTALL_HINT="cargo install --locked cargo-deny@0.22.3 cargo-audit@0.23.0 cargo-cyclonedx@0.5.10"

echo "[warm_and_audit_deps] Verifying .gitignore hygiene..."
if [[ ! -f .gitignore ]]; then
    echo "ERROR: .gitignore is missing in ${REPO_ROOT}" >&2
    exit 1
fi

for required_entry in "/docs/" "/.ag""ents/" "/.cargo-home/" "/target/" "/build/"; do
    found=0
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line%$'\r'}"
        if [[ "${line}" == "${required_entry}" ]]; then
            found=1
            break
        fi
    done < .gitignore
    if [[ "${found}" -ne 1 ]]; then
        echo "ERROR: Required entry '${required_entry}' is missing from .gitignore" >&2
        exit 1
    fi
done

echo "[warm_and_audit_deps] Step 1/6: Checking host supply-chain audit tools..."
missing_tools=()
if ! command -v cargo-deny >/dev/null 2>&1; then
    missing_tools+=("cargo-deny")
fi
if ! command -v cargo-audit >/dev/null 2>&1; then
    missing_tools+=("cargo-audit")
fi
if [[ "${#missing_tools[@]}" -gt 0 ]]; then
    echo "ERROR: Missing required host tool(s): ${missing_tools[*]}" >&2
    echo "Install them with:" >&2
    echo "  ${INSTALL_HINT}" >&2
    exit 1
fi

echo "[warm_and_audit_deps] Step 2/6: Resolving lockfile and warming CARGO_HOME (${CARGO_HOME})..."
mkdir -p "${CARGO_HOME}"
if [[ ! -f Cargo.lock ]]; then
    echo "[warm_and_audit_deps] Cargo.lock missing; generating lockfile..."
    cargo generate-lockfile
    cargo fetch --locked
else
    if ! fetch_err="$(cargo fetch --locked 2>&1)"; then
        if [[ "${fetch_err}" == *"needs to be updated"* || "${fetch_err}" == *"lock file"* ]]; then
            echo "[warm_and_audit_deps] Cargo.lock out of sync with workspace manifests; regenerating lockfile..."
            cargo generate-lockfile
            cargo fetch --locked
        else
            printf '%s\n' "${fetch_err}" >&2
            exit 1
        fi
    fi
fi

echo "[warm_and_audit_deps] Step 3/6: Verifying zero mmap / async-runtime transitive dependencies in aemacs-index..."
tree_output="$(cargo tree -p aemacs-index --edges normal --locked)"
forbidden_pattern='(^|[^[:alnum:]_])(memmap2|[[:alnum:]_-]*mmap[[:alnum:]_-]*|tokio|async-std|smol)([^[:alnum:]_]|$)'
if forbidden_matches="$(printf '%s\n' "${tree_output}" | grep -Ei "${forbidden_pattern}")"; then
    echo "ERROR: Forbidden transitive dependency detected in aemacs-index:" >&2
    printf '%s\n' "${forbidden_matches}" >&2
    exit 1
fi

echo "[warm_and_audit_deps] Step 4/6: Running cargo deny (advisories, bans, licenses, sources)..."
cargo deny check advisories bans licenses sources

echo "[warm_and_audit_deps] Step 5/6: Refreshing RustSec advisory-db over pure HTTPS and running cargo audit..."
advisory_db_dir="${CARGO_HOME}/advisory-db"
if [[ -d "${advisory_db_dir}/.git" ]]; then
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
        git -C "${advisory_db_dir}" fetch --depth 1 origin HEAD
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
        git -C "${advisory_db_dir}" reset --hard FETCH_HEAD
else
    rm -rf "${advisory_db_dir}"
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
        git clone --depth 1 https://github.com/RustSec/advisory-db.git "${advisory_db_dir}"
fi
cargo audit --no-fetch --db "${advisory_db_dir}"

echo "[warm_and_audit_deps] Step 6/6: Verifying offline locked workspace compilation and strict Clippy..."
RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --offline --locked
cargo clippy --workspace --all-targets --offline --locked -- -D warnings

echo "[warm_and_audit_deps] All dependency warmup, hygiene, audit, and offline build checks passed."
