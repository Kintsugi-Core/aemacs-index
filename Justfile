# Justfile

default: build

build:
    cargo build --workspace --locked

release:
    cargo build --workspace --release --locked

install:
    cargo install --path crates/ax-cli --locked

run *args:
    cargo run --bin ax --locked -- {{args}}

run_release *args:
    cargo run --release --bin ax --locked -- {{args}}

serve repo=".":
    cargo run --release --bin ax --locked -- serve --mcp --repo {{repo}}

test:
    cargo test --workspace --all-targets --locked
    cargo test --doc --workspace --locked

check:
    cargo fmt --all -- --check
    RUSTFLAGS="-D warnings" cargo check --workspace --all-targets --locked
    cargo clippy --workspace --all-targets --locked -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
    ./scripts/check_public_hygiene.py --full-history

hygiene:
    ./scripts/check_public_hygiene.py --full-history

doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --open

audit:
    ./scripts/warm_and_audit_deps.sh

sbom:
    ./scripts/generate_sbom.sh

demo:
    cargo run --release --bin ax --locked -- --version
    cargo run --release --bin ax --locked -- --repo . skeleton crates/aemacs-index/src/token.rs
    cargo run --release --bin ax --locked -- --repo . map --token-budget 2000
    cargo run --release --bin ax --locked -- --repo . graph --mode god-nodes --top-k 10

fmt:
    cargo fmt --all

clean:
    cargo clean --workspace
