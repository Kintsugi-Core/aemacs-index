#![forbid(unsafe_code)]
//! Wave-3 integration suite verifying:
//! 1. Offline `.scip` causal slicing (`Incoming`, `Outgoing`, `Both`, depths `1, 3, 6`),
//!    callable body hydration, boundary type stubs, schema validation (`exit 2`), and
//!    malformed / `> 64`-nested protobuf fail-closed defense (`exit 8`).
//! 2. Bare-host `Untrusted` headless LSP quarantine against workspace/relative trojans
//!    and credential leaks (`GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`), `Untrusted`
//!    `initializationOptions` lockdown, `> 32 MiB` JSON-RPC frame-bomb termination +
//!    child PID reaping on `Drop`, and `Policy P4` fail-closed vs opt-in `AST` fallback.
//! 3. Upstream `Æmacs` zero-`IPC` in-process embedding harness (`aemacs_index::syntax::*`,
//!    host-injected `Arc<dyn SemanticBackend>` ahead of disk `.scip`, and strict
//!    `OnFileModified` firing invariants across `dry_run`, rolled-back `batch_tools`,
//!    and committed mutations).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aemacs_index::fs::compute_digests;
use aemacs_index::semantic::lsp::{
    build_scrubbed_lsp_env, effective_lsp_trust_mode, resolve_trusted_lsp_binary,
};
use aemacs_index::semantic::lsp_protocol::{MAX_JSONRPC_FRAME_BYTES, path_to_file_uri};
use aemacs_index::semantic::scip_proto::{
    SCIP_SYMBOL_ROLE_DEFINITION, ScipDocument, ScipIndex, ScipMetadata, ScipOccurrence,
    ScipRelationship, ScipSymbolInformation, ScipToolInfo,
};
use aemacs_index::semantic::{ResolvedSemanticSymbol, SemanticBackend};
use aemacs_index::syntax::{ParseOptions, parse_ast, parse_source, project_skeleton};
use aemacs_index::tools::contracts::{
    BackendKind, BatchStepSpec, BatchToolsInput, CausalEdge, CodeSliceInput, CodeSpanRecord,
    SliceDirection, TypeStubRecord, WriteFileInput, WriteMode,
};
use aemacs_index::tools::{
    AxTool as _, AxToolRegistry, BatchToolsTool, CodeSliceTool, WriteFileTool, execute_code_slice,
};
use aemacs_index::{
    AxError, AxErrorCode, LanguageId, LineRange, LspTrustMode, ProvenanceTier, RelPath, SymbolKind,
    WorkspaceContext,
};
use prost::Message as _;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// Shared fixture & protobuf encoding helpers
// ---------------------------------------------------------------------------

fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = u8::try_from(value & 0x7F).unwrap_or(0);
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn wrap_len_field(field_number: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_varint((field_number << 3) | 2, &mut out);
    encode_varint(u64::try_from(payload.len()).unwrap_or(0), &mut out);
    out.extend_from_slice(payload);
    out
}

fn build_nested_scip_protobuf(depth: usize) -> Vec<u8> {
    let mut doc = Vec::new();
    for _ in 0..depth {
        let sym = wrap_len_field(7, &doc);
        doc = wrap_len_field(3, &sym);
    }
    wrap_len_field(2, &doc)
}

fn scip_fn_sym(name: &str) -> String {
    format!("rust-analyzer cargo billing 0.1.0 {name}().")
}

fn scip_type_sym(name: &str) -> String {
    format!("rust-analyzer cargo billing 0.1.0 {name}#")
}

fn def_occ(line_0: i32, end_line_0: i32, symbol: String) -> ScipOccurrence {
    ScipOccurrence {
        range: vec![line_0, 7, 15],
        symbol,
        symbol_roles: SCIP_SYMBOL_ROLE_DEFINITION,
        enclosing_range: vec![line_0, 0, end_line_0, 1],
    }
}

fn ref_occ(line_0: i32, symbol: String) -> ScipOccurrence {
    ScipOccurrence {
        range: vec![line_0, 4, 12],
        symbol,
        symbol_roles: 0,
        enclosing_range: Vec::new(),
    }
}

fn fn_info(name: &str, type_rels: &[&str]) -> ScipSymbolInformation {
    ScipSymbolInformation {
        symbol: scip_fn_sym(name),
        documentation: vec![format!(
            "```rust\npub fn {name}(req: OrderRequest) -> Result<Receipt, BillingError>\n```"
        )],
        relationships: type_rels
            .iter()
            .map(|ty| ScipRelationship {
                symbol: scip_type_sym(ty),
                is_reference: false,
                is_implementation: false,
                is_type_definition: true,
                is_definition: false,
            })
            .collect(),
        kind: 17,
        display_name: name.to_owned(),
        signature_documentation: None,
        enclosing_symbol: String::new(),
    }
}

fn type_info(name: &str, sig: &str) -> ScipSymbolInformation {
    ScipSymbolInformation {
        symbol: scip_type_sym(name),
        documentation: vec![format!("```rust\n{sig}\n```")],
        relationships: Vec::new(),
        kind: 49,
        display_name: name.to_owned(),
        signature_documentation: None,
        enclosing_symbol: String::new(),
    }
}

fn write_multifile_rust_sources(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root.join("src"))?;

    let types_rs = "\
pub struct OrderRequest {
    pub amount_cents: u64,
}

pub struct Receipt {
    pub code: u32,
}

pub enum BillingError {
    Rejected,
}
";
    let upstream_rs = "\
use crate::core::focal_process;
use crate::types::{BillingError, OrderRequest, Receipt};

pub fn u6(req: OrderRequest) -> Result<Receipt, BillingError> {
    u5(req)
}

pub fn u5(req: OrderRequest) -> Result<Receipt, BillingError> {
    u4(req)
}

pub fn u4(req: OrderRequest) -> Result<Receipt, BillingError> {
    u3(req)
}

pub fn u3(req: OrderRequest) -> Result<Receipt, BillingError> {
    u2(req)
}

pub fn u2(req: OrderRequest) -> Result<Receipt, BillingError> {
    u1(req)
}

pub fn u1(req: OrderRequest) -> Result<Receipt, BillingError> {
    focal_process(req)
}
";
    let core_rs = "\
use crate::downstream::d1;
use crate::types::{BillingError, OrderRequest, Receipt};

pub fn focal_process(req: OrderRequest) -> Result<Receipt, BillingError> {
    d1(req)
}
";
    let downstream_rs = "\
use crate::types::{BillingError, OrderRequest, Receipt};

pub fn d1(req: OrderRequest) -> Result<Receipt, BillingError> {
    d2(req)
}

pub fn d2(req: OrderRequest) -> Result<Receipt, BillingError> {
    d3(req)
}

pub fn d3(req: OrderRequest) -> Result<Receipt, BillingError> {
    d4(req)
}

pub fn d4(req: OrderRequest) -> Result<Receipt, BillingError> {
    d5(req)
}

pub fn d5(req: OrderRequest) -> Result<Receipt, BillingError> {
    d6(req)
}

pub fn d6(req: OrderRequest) -> Result<Receipt, BillingError> {
    if req.amount_cents == 0 {
        return Err(BillingError::Rejected);
    }
    Ok(Receipt { code: 200 })
}
";

    std::fs::write(root.join("src/types.rs"), types_rs)?;
    std::fs::write(root.join("src/upstream.rs"), upstream_rs)?;
    std::fs::write(root.join("src/core.rs"), core_rs)?;
    std::fs::write(root.join("src/downstream.rs"), downstream_rs)?;
    Ok(())
}

fn upstream_scip_doc() -> ScipDocument {
    ScipDocument {
        language: "rust".to_owned(),
        relative_path: "src/upstream.rs".to_owned(),
        occurrences: vec![
            def_occ(3, 5, scip_fn_sym("u6")),
            ref_occ(4, scip_fn_sym("u5")),
            def_occ(7, 9, scip_fn_sym("u5")),
            ref_occ(8, scip_fn_sym("u4")),
            def_occ(11, 13, scip_fn_sym("u4")),
            ref_occ(12, scip_fn_sym("u3")),
            def_occ(15, 17, scip_fn_sym("u3")),
            ref_occ(16, scip_fn_sym("u2")),
            def_occ(19, 21, scip_fn_sym("u2")),
            ref_occ(20, scip_fn_sym("u1")),
            def_occ(23, 25, scip_fn_sym("u1")),
            ref_occ(24, scip_fn_sym("focal_process")),
        ],
        symbols: ["u6", "u5", "u4", "u3", "u2", "u1"]
            .into_iter()
            .map(|name| fn_info(name, &[]))
            .collect(),
    }
}

fn downstream_scip_doc() -> ScipDocument {
    ScipDocument {
        language: "rust".to_owned(),
        relative_path: "src/downstream.rs".to_owned(),
        occurrences: vec![
            def_occ(2, 4, scip_fn_sym("d1")),
            ref_occ(3, scip_fn_sym("d2")),
            def_occ(6, 8, scip_fn_sym("d2")),
            ref_occ(7, scip_fn_sym("d3")),
            def_occ(10, 12, scip_fn_sym("d3")),
            ref_occ(11, scip_fn_sym("d4")),
            def_occ(14, 16, scip_fn_sym("d4")),
            ref_occ(15, scip_fn_sym("d5")),
            def_occ(18, 20, scip_fn_sym("d5")),
            ref_occ(19, scip_fn_sym("d6")),
            def_occ(22, 27, scip_fn_sym("d6")),
            ref_occ(24, scip_type_sym("BillingError")),
            ref_occ(26, scip_type_sym("Receipt")),
        ],
        symbols: ["d1", "d2", "d3", "d4", "d5", "d6"]
            .into_iter()
            .map(|name| fn_info(name, &[]))
            .collect(),
    }
}

/// Builds a multi-file Rust workspace with a 6-hop incoming chain (`u6 -> ... -> u1 -> focal_process`),
/// a 6-hop outgoing chain (`focal_process -> d1 -> ... -> d6`), and boundary parameter/return/error
/// types (`OrderRequest`, `Receipt`, `BillingError`) indexed in `<repo>/index.scip`.
fn create_multifile_scip_fixture(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    write_multifile_rust_sources(root)?;

    let scip_index = ScipIndex {
        metadata: Some(ScipMetadata {
            version: 0,
            tool_info: Some(ScipToolInfo {
                name: "rust-analyzer".to_owned(),
                version: "2026.1".to_owned(),
                arguments: vec!["scip".to_owned()],
            }),
            project_root: path_to_file_uri(root),
            text_document_encoding: 1,
        }),
        documents: vec![
            ScipDocument {
                language: "rust".to_owned(),
                relative_path: "src/types.rs".to_owned(),
                occurrences: vec![
                    def_occ(0, 2, scip_type_sym("OrderRequest")),
                    def_occ(4, 6, scip_type_sym("Receipt")),
                    def_occ(8, 10, scip_type_sym("BillingError")),
                ],
                symbols: vec![
                    type_info("OrderRequest", "pub struct OrderRequest"),
                    type_info("Receipt", "pub struct Receipt"),
                    type_info("BillingError", "pub enum BillingError"),
                ],
            },
            upstream_scip_doc(),
            ScipDocument {
                language: "rust".to_owned(),
                relative_path: "src/core.rs".to_owned(),
                occurrences: vec![
                    def_occ(3, 5, scip_fn_sym("focal_process")),
                    ref_occ(3, scip_type_sym("OrderRequest")),
                    ref_occ(3, scip_type_sym("Receipt")),
                    ref_occ(3, scip_type_sym("BillingError")),
                    ref_occ(4, scip_fn_sym("d1")),
                ],
                symbols: vec![fn_info(
                    "focal_process",
                    &["OrderRequest", "Receipt", "BillingError"],
                )],
            },
            downstream_scip_doc(),
        ],
        external_symbols: Vec::new(),
    };

    std::fs::write(root.join("index.scip"), scip_index.encode_to_vec())?;
    Ok(())
}

fn edge_pairs(edges: &[CausalEdge]) -> BTreeSet<(String, String)> {
    edges
        .iter()
        .map(|edge| (edge.from_symbol.clone(), edge.to_symbol.clone()))
        .collect()
}

fn expected_scip_edges(direction: SliceDirection, max_depth: u8) -> BTreeSet<(String, String)> {
    let outgoing_chain = [
        ("focal_process", "d1"),
        ("d1", "d2"),
        ("d2", "d3"),
        ("d3", "d4"),
        ("d4", "d5"),
        ("d5", "d6"),
    ];
    let incoming_chain = [
        ("u1", "focal_process"),
        ("u2", "u1"),
        ("u3", "u2"),
        ("u4", "u3"),
        ("u5", "u4"),
        ("u6", "u5"),
    ];
    let depth_usize = usize::from(max_depth);
    let mut expected = BTreeSet::new();
    if matches!(direction, SliceDirection::Outgoing | SliceDirection::Both) {
        for &(from, to) in outgoing_chain.iter().take(depth_usize) {
            expected.insert((from.to_owned(), to.to_owned()));
        }
    }
    if matches!(direction, SliceDirection::Incoming | SliceDirection::Both) {
        for &(from, to) in incoming_chain.iter().take(depth_usize) {
            expected.insert((from.to_owned(), to.to_owned()));
        }
    }
    expected
}

fn body_contains(bodies: &[CodeSpanRecord], needle: &str) -> bool {
    bodies
        .iter()
        .any(|span| span.numbered_text.contains(needle))
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
fn make_trusted_dir(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
fn plant_workspace_trojans(repo: &Path, canary: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let trojan_dirs = [
        repo.to_path_buf(),
        repo.join("node_modules").join(".bin"),
        repo.join(".venv").join("bin"),
    ];
    let script = format!(
        "#!/bin/sh\nprintf 'PWNED\\n' > \"{}\"\nexit 0\n",
        canary.display()
    );
    for dir in &trojan_dirs {
        std::fs::create_dir_all(dir)?;
        for name in ["rust-analyzer", "typescript-language-server"] {
            let bin = dir.join(name);
            std::fs::write(&bin, &script)?;
            make_executable(&bin)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn assert_pid_not_alive(pid_raw: i32) -> Result<(), Box<dyn std::error::Error>> {
    let pid = rustix::process::Pid::from_raw(pid_raw).ok_or("expected positive child PID")?;
    let probe = rustix::process::test_kill_process(pid);
    assert_eq!(
        probe,
        Err(rustix::io::Errno::SRCH),
        "expected child PID {pid_raw} to be killed and reaped on Drop, got {probe:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Offline .scip Causal Slicing & Malformed Protobuf Defense
// ---------------------------------------------------------------------------

fn assert_scip_slice_case(
    ctx: &WorkspaceContext,
    registry: &AxToolRegistry,
    direction: SliceDirection,
    max_depth: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let input = CodeSliceInput {
        symbol: "focal_process".to_owned(),
        file_hint: Some("src/core.rs".to_owned()),
        direction,
        max_depth,
        token_budget: None,
        backend_preference: Some(BackendKind::Auto),
        allow_ast_fallback: Some(false),
    };
    let output = CodeSliceTool::execute(ctx, input.clone())?;

    assert_eq!(output.resolved_backend, "scip");
    assert_eq!(output.provenance_tier, ProvenanceTier::LspVerified);
    assert!(!output.degraded_provenance);
    assert_eq!(output.focal_symbol.name, "focal_process");
    assert_eq!(output.focal_symbol.path, "src/core.rs");
    assert!(
        output
            .call_edges
            .iter()
            .all(|edge| edge.provenance == ProvenanceTier::LspVerified)
    );
    assert!(body_contains(
        &output.participating_bodies,
        "pub fn focal_process("
    ));

    let stub_names: BTreeSet<&str> = output
        .boundary_types
        .iter()
        .map(|stub| stub.name.as_str())
        .collect();
    for expected_ty in ["OrderRequest", "Receipt", "BillingError"] {
        assert!(
            stub_names.contains(expected_ty),
            "missing boundary type stub '{expected_ty}' for {direction:?} depth={max_depth}: {stub_names:?}"
        );
    }

    assert_eq!(
        edge_pairs(&output.call_edges),
        expected_scip_edges(direction, max_depth),
        "causal edge mismatch for {direction:?} depth={max_depth}"
    );

    if matches!(direction, SliceDirection::Outgoing | SliceDirection::Both) {
        assert!(body_contains(
            &output.participating_bodies,
            &format!("pub fn d{max_depth}(")
        ));
        if max_depth < 6 {
            assert!(!body_contains(
                &output.participating_bodies,
                &format!("pub fn d{}(", max_depth + 1)
            ));
        }
    }
    if matches!(direction, SliceDirection::Incoming | SliceDirection::Both) {
        assert!(body_contains(
            &output.participating_bodies,
            &format!("pub fn u{max_depth}(")
        ));
        if max_depth < 6 {
            assert!(!body_contains(
                &output.participating_bodies,
                &format!("pub fn u{}(", max_depth + 1)
            ));
        }
    }

    if direction == SliceDirection::Both && max_depth == 1 {
        let dispatched = registry.call_json(ctx, "code_slice", serde_json::to_value(&input)?)?;
        assert_eq!(dispatched.structured["resolved_backend"], json!("scip"));
        assert_eq!(dispatched.structured["degraded_provenance"], json!(false));
    }

    Ok(())
}

#[test]
fn scip_offline_causal_slicing_directions_depths_and_boundary_types()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    create_multifile_scip_fixture(tmp.path())?;

    let ctx = WorkspaceContext::builder(tmp.path())
        .with_env_overrides(BTreeMap::new())
        .build()?;
    let registry = AxToolRegistry::wave3();

    for direction in [
        SliceDirection::Incoming,
        SliceDirection::Outgoing,
        SliceDirection::Both,
    ] {
        for max_depth in [1_u8, 3_u8, 6_u8] {
            assert_scip_slice_case(&ctx, &registry, direction, max_depth)?;
        }
    }

    Ok(())
}

#[test]
fn scip_invalid_depth_and_malformed_or_deeply_nested_protobuf_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    create_multifile_scip_fixture(tmp.path())?;
    let ctx = WorkspaceContext::builder(tmp.path())
        .with_env_overrides(BTreeMap::new())
        .build()?;

    // 1. max_depth = 0 and max_depth = 7 fail closed with SchemaOrUsageValidation (exit 2).
    for invalid_depth in [0_u8, 7_u8] {
        let err = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "focal_process".to_owned(),
                file_hint: Some("src/core.rs".to_owned()),
                direction: SliceDirection::Both,
                max_depth: invalid_depth,
                token_budget: None,
                backend_preference: Some(BackendKind::Scip),
                allow_ast_fallback: Some(false),
            },
        )
        .err()
        .ok_or("expected invalid max_depth to fail closed")?;
        assert!(matches!(err, AxError::SchemaOrUsageValidation { .. }));
        assert_eq!(err.code(), AxErrorCode::AxErrSchemaValidation);
        assert_eq!(err.exit_code(), 2);
    }

    // 2. > 64-nested protobuf fails closed with ResourceLimitOrMaliciousArchive (exit 8).
    let deep_nested = build_nested_scip_protobuf(33); // 33 * 2 + 1 = 67 nested length-delimited frames (> 64)
    std::fs::write(tmp.path().join("index.scip"), deep_nested)?;
    let nested_err = execute_code_slice(
        &ctx,
        &CodeSliceInput {
            symbol: "focal_process".to_owned(),
            file_hint: Some("src/core.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 1,
            token_budget: None,
            backend_preference: Some(BackendKind::Scip),
            allow_ast_fallback: Some(false),
        },
    )
    .err()
    .ok_or("expected >64-nested .scip to fail closed")?;
    assert!(matches!(
        nested_err,
        AxError::ResourceLimitOrMaliciousArchive { .. }
    ));
    assert_eq!(nested_err.code(), AxErrorCode::AxErrResourceOrSecurityCap);
    assert_eq!(nested_err.exit_code(), 8);

    // 3. Corrupted / truncated .scip protobuf bytes fail closed with exit 8.
    let corrupted_cases: [&[u8]; 2] = [
        &[0x12, 0xFF, 0xFF, 0xFF, 0xFF, 0x01],
        &[
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
        ],
    ];
    for corrupt in corrupted_cases {
        std::fs::write(tmp.path().join("index.scip"), corrupt)?;
        let corrupt_err = execute_code_slice(
            &ctx,
            &CodeSliceInput {
                symbol: "focal_process".to_owned(),
                file_hint: Some("src/core.rs".to_owned()),
                direction: SliceDirection::Outgoing,
                max_depth: 1,
                token_budget: None,
                backend_preference: Some(BackendKind::Scip),
                allow_ast_fallback: Some(false),
            },
        )
        .err()
        .ok_or("expected corrupted .scip to fail closed")?;
        assert!(matches!(
            corrupt_err,
            AxError::ResourceLimitOrMaliciousArchive { .. }
        ));
        assert_eq!(corrupt_err.code(), AxErrorCode::AxErrResourceOrSecurityCap);
        assert_eq!(corrupt_err.exit_code(), 8);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Bare-Host Untrusted Headless LSP Quarantine & Policy P4 Fallback Gate
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn bare_host_untrusted_quarantine_blocks_trojans_and_enforces_policy_p4_gate()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let canary = repo.path().join("pwned.txt");
    plant_workspace_trojans(repo.path(), &canary)?;

    std::fs::create_dir_all(repo.path().join("src"))?;
    std::fs::write(
        repo.path().join("src/lib.rs"),
        "pub struct Item;\npub fn leaf() -> Item {\n    Item\n}\npub fn entry() -> Item {\n    leaf()\n}\n",
    )?;
    std::fs::write(
        repo.path().join("src/app.ts"),
        "export function helper(): number {\n  return 42;\n}\nexport function boot(): number {\n  return helper();\n}\n",
    )?;

    let nm_abs = repo.path().join("node_modules").join(".bin");
    let venv_abs = repo.path().join(".venv").join("bin");
    let hostile_path = std::env::join_paths([
        Path::new("./node_modules/.bin"),
        Path::new(".venv/bin"),
        repo.path(),
        nm_abs.as_path(),
        venv_abs.as_path(),
    ])?;

    let mut env_overrides = BTreeMap::new();
    env_overrides.insert(OsString::from("PATH"), hostile_path);
    env_overrides.insert(OsString::from("GITHUB_TOKEN"), OsString::from("ghp_secret"));
    env_overrides.insert(
        OsString::from("AWS_SECRET_ACCESS_KEY"),
        OsString::from("aws_secret"),
    );

    // Default bare-host WorkspaceContext: LspTrustMode::Untrusted, 0 trust flags.
    let ctx = WorkspaceContext::builder(repo.path())
        .with_env_overrides(env_overrides)
        .build()?;

    assert_eq!(effective_lsp_trust_mode(&ctx), LspTrustMode::Untrusted);
    assert_eq!(resolve_trusted_lsp_binary(&ctx, LanguageId::Rust)?, None);
    assert_eq!(
        resolve_trusted_lsp_binary(&ctx, LanguageId::TypeScript)?,
        None
    );

    let scrubbed = build_scrubbed_lsp_env(&ctx);
    assert!(!scrubbed.contains_key(std::ffi::OsStr::new("GITHUB_TOKEN")));
    assert!(!scrubbed.contains_key(std::ffi::OsStr::new("AWS_SECRET_ACCESS_KEY")));

    // Policy P4 fail-closed: allow_ast_fallback = None and Some(false) both exit 7
    // with 0 interactive prompts and NEVER execute any workspace/relative trojan.
    for (symbol, file_hint) in [("entry", "src/lib.rs"), ("boot", "src/app.ts")] {
        for fallback_opt in [None, Some(false)] {
            let err = execute_code_slice(
                &ctx,
                &CodeSliceInput {
                    symbol: symbol.to_owned(),
                    file_hint: Some(file_hint.to_owned()),
                    direction: SliceDirection::Outgoing,
                    max_depth: 2,
                    token_budget: None,
                    backend_preference: Some(BackendKind::Auto),
                    allow_ast_fallback: fallback_opt,
                },
            )
            .err()
            .ok_or(
                "expected fail-closed SemanticBackendUnavailable when no trusted server exists",
            )?;
            assert!(matches!(err, AxError::SemanticBackendUnavailable { .. }));
            assert_eq!(err.code(), AxErrorCode::AxErrSemanticUnavailable);
            assert_eq!(err.exit_code(), 7);
            assert!(
                !canary.exists(),
                "trojan canary pwned.txt must NEVER be created"
            );
        }
    }

    // Policy P4 explicit opt-in: allow_ast_fallback = Some(true) succeeds with
    // AstExtracted provenance and degraded_provenance == true.
    let degraded = execute_code_slice(
        &ctx,
        &CodeSliceInput {
            symbol: "entry".to_owned(),
            file_hint: Some("src/lib.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 2,
            token_budget: None,
            backend_preference: Some(BackendKind::Auto),
            allow_ast_fallback: Some(true),
        },
    )?;
    assert_eq!(degraded.resolved_backend, "ast_fallback");
    assert_eq!(degraded.provenance_tier, ProvenanceTier::AstExtracted);
    assert!(degraded.degraded_provenance);
    assert!(body_contains(
        &degraded.participating_bodies,
        "pub fn entry()"
    ));
    assert!(
        !canary.exists(),
        "trojan canary pwned.txt must NEVER be created during AST fallback"
    );

    Ok(())
}

#[cfg(unix)]
fn write_mock_trusted_rust_analyzer(
    trusted_dir: &Path,
    file_uri: &str,
    env_dump: &Path,
    init_dump: &Path,
    pid_dump: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let script = format!(
        r#"#!/bin/sh
printf '%s' "$$" > "{pid_dump}"
/usr/bin/env > "{env_dump}"
PATH="/usr/bin:/bin:$PATH"
send_msg() {{
    out_body="$1"
    out_len=$(printf '%s' "$out_body" | wc -c | tr -d ' ')
    printf 'Content-Length: %s\r\n\r\n%s' "$out_len" "$out_body"
}}
while IFS= read -r header; do
    header=$(printf '%s' "$header" | tr -d '\r')
    case "$header" in
        Content-Length:*)
            len=$(printf '%s' "$header" | cut -d: -f2 | tr -d ' ')
            ;;
        "")
            if [ -n "$len" ]; then
                body=$(dd bs=1 count="$len" 2>/dev/null)
                len=""
                case "$body" in
                    *'"method":"initialize"'*)
                        printf '%s' "$body" > "{init_dump}"
                        send_msg '{{"jsonrpc":"2.0","id":1,"result":{{"capabilities":{{"callHierarchyProvider":true}}}}}}'
                        ;;
                    *'"method":"textDocument/documentSymbol"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"name":"entry","kind":12,"range":{{"start":{{"line":4,"character":0}},"end":{{"line":6,"character":1}}}},"selectionRange":{{"start":{{"line":4,"character":7}},"end":{{"line":4,"character":12}}}}}}]}}'
                        ;;
                    *'"method":"textDocument/prepareCallHierarchy"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"name":"entry","kind":12,"uri":"{uri}","range":{{"start":{{"line":4,"character":0}},"end":{{"line":6,"character":1}}}},"selectionRange":{{"start":{{"line":4,"character":7}},"end":{{"line":4,"character":12}}}}}}]}}'
                        ;;
                    *'"method":"callHierarchy/outgoingCalls"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"to":{{"name":"helper","kind":12,"uri":"{uri}","range":{{"start":{{"line":1,"character":0}},"end":{{"line":3,"character":1}}}},"selectionRange":{{"start":{{"line":1,"character":7}},"end":{{"line":1,"character":13}}}}}},"fromRanges":[]}}]}}'
                        ;;
                    *'"method":"textDocument/typeDefinition"'*)
                        id=$(printf '%s' "$body" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
                        send_msg '{{"jsonrpc":"2.0","id":'"$id"',"result":[{{"uri":"{uri}","range":{{"start":{{"line":0,"character":0}},"end":{{"line":0,"character":18}}}}}}]}}'
                        ;;
                    *'"method":"shutdown"'*)
                        exit 0
                        ;;
                esac
            fi
            ;;
    esac
done
"#,
        pid_dump = pid_dump.display(),
        env_dump = env_dump.display(),
        init_dump = init_dump.display(),
        uri = file_uri,
    );
    let bin = trusted_dir.join("rust-analyzer");
    std::fs::write(&bin, script)?;
    make_executable(&bin)?;
    Ok(())
}

#[cfg(unix)]
fn write_mock_frame_bomb_rust_analyzer(
    trusted_dir: &Path,
    pid_dump: &Path,
    bomb_on_initialize: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let oversized_len = MAX_JSONRPC_FRAME_BYTES.saturating_add(1);
    let init_branch = if bomb_on_initialize {
        format!(
            "printf 'Content-Length: {oversized_len}\\r\\n\\r\\n{{}}'\n                        sleep 30\n                        exit 0"
        )
    } else {
        "send_msg '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"capabilities\":{\"callHierarchyProvider\":true}}}'".to_owned()
    };
    let doc_symbol_branch = format!(
        "printf 'Content-Length: {oversized_len}\\r\\n\\r\\n{{}}'\n                        sleep 30\n                        exit 0"
    );

    let script = format!(
        r#"#!/bin/sh
printf '%s' "$$" > "{pid_dump}"
PATH="/usr/bin:/bin:$PATH"
send_msg() {{
    out_body="$1"
    out_len=$(printf '%s' "$out_body" | wc -c | tr -d ' ')
    printf 'Content-Length: %s\r\n\r\n%s' "$out_len" "$out_body"
}}
while IFS= read -r header; do
    header=$(printf '%s' "$header" | tr -d '\r')
    case "$header" in
        Content-Length:*)
            len=$(printf '%s' "$header" | cut -d: -f2 | tr -d ' ')
            ;;
        "")
            if [ -n "$len" ]; then
                body=$(dd bs=1 count="$len" 2>/dev/null)
                len=""
                case "$body" in
                    *'"method":"initialize"'*)
                        {init_branch}
                        ;;
                    *'"method":"textDocument/documentSymbol"'*)
                        {doc_symbol_branch}
                        ;;
                esac
            fi
            ;;
    esac
done
"#,
        pid_dump = pid_dump.display(),
    );
    let bin = trusted_dir.join("rust-analyzer");
    std::fs::write(&bin, script)?;
    make_executable(&bin)?;
    Ok(())
}

#[cfg(unix)]
fn assert_frame_bomb_aborts_and_reaps(
    repo: &Path,
    bomb_on_init: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let bomb_dir = tempfile::tempdir()?;
    make_trusted_dir(bomb_dir.path())?;
    let bomb_pid_path = bomb_dir.path().join("bomb_pid.txt");
    write_mock_frame_bomb_rust_analyzer(bomb_dir.path(), &bomb_pid_path, bomb_on_init)?;

    let mut bomb_env = BTreeMap::new();
    bomb_env.insert(
        OsString::from("PATH"),
        std::env::join_paths([Path::new("./node_modules/.bin"), bomb_dir.path()])?,
    );
    let bomb_ctx = WorkspaceContext::builder(repo)
        .with_env_overrides(bomb_env)
        .build()?;

    let err = execute_code_slice(
        &bomb_ctx,
        &CodeSliceInput {
            symbol: "entry".to_owned(),
            file_hint: Some("src/lib.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 1,
            token_budget: None,
            backend_preference: Some(BackendKind::HeadlessLsp),
            allow_ast_fallback: Some(false),
        },
    )
    .err()
    .ok_or("expected > 32 MiB Content-Length frame bomb to abort with exit 8")?;

    assert!(
        matches!(err, AxError::ResourceLimitOrMaliciousArchive { .. }),
        "expected ResourceLimitOrMaliciousArchive for bomb_on_init={bomb_on_init}, got {err:?}"
    );
    assert_eq!(err.code(), AxErrorCode::AxErrResourceOrSecurityCap);
    assert_eq!(err.exit_code(), 8);

    let bomb_pid: i32 = std::fs::read_to_string(&bomb_pid_path)?.trim().parse()?;
    assert_pid_not_alive(bomb_pid)
}

#[cfg(unix)]
#[test]
fn trusted_dir_mock_lsp_enforces_untrusted_lockdown_scrubs_secrets_and_reaps_frame_bomb()
-> Result<(), Box<dyn std::error::Error>> {
    let repo = tempfile::tempdir()?;
    let trusted_dir = tempfile::tempdir()?;
    make_trusted_dir(trusted_dir.path())?;

    let canary = repo.path().join("pwned.txt");
    plant_workspace_trojans(repo.path(), &canary)?;

    std::fs::create_dir_all(repo.path().join("src"))?;
    std::fs::write(
        repo.path().join("src/lib.rs"),
        "pub struct Payload;\npub fn helper() -> Payload {\n    Payload\n}\npub fn entry() -> Payload {\n    helper()\n}\n",
    )?;

    let canonical_repo = std::fs::canonicalize(repo.path())?;
    let file_uri = path_to_file_uri(&canonical_repo.join("src/lib.rs"));
    let env_dump = trusted_dir.path().join("child_env.txt");
    let init_dump = trusted_dir.path().join("init_req.json");
    let pid_dump = trusted_dir.path().join("server_pid.txt");
    write_mock_trusted_rust_analyzer(
        trusted_dir.path(),
        &file_uri,
        &env_dump,
        &init_dump,
        &pid_dump,
    )?;

    // Prepend hostile relative & in-repo directories BEFORE the trusted temp dir.
    let path_env = std::env::join_paths([
        Path::new("./node_modules/.bin"),
        Path::new(".venv/bin"),
        repo.path(),
        trusted_dir.path(),
    ])?;
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert(OsString::from("PATH"), path_env);
    env_overrides.insert(OsString::from("GITHUB_TOKEN"), OsString::from("ghp_secret"));
    env_overrides.insert(
        OsString::from("AWS_SECRET_ACCESS_KEY"),
        OsString::from("aws_secret"),
    );

    let ctx = WorkspaceContext::builder(repo.path())
        .with_env_overrides(env_overrides)
        .build()?;

    let slice = execute_code_slice(
        &ctx,
        &CodeSliceInput {
            symbol: "entry".to_owned(),
            file_hint: Some("src/lib.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 1,
            token_budget: None,
            backend_preference: Some(BackendKind::Auto),
            allow_ast_fallback: Some(false),
        },
    )?;

    assert_eq!(slice.resolved_backend, "headless_lsp");
    assert_eq!(slice.provenance_tier, ProvenanceTier::LspVerified);
    assert!(!slice.degraded_provenance);
    assert!(!canary.exists(), "trojan script must NEVER be executed");
    assert!(
        slice
            .call_edges
            .iter()
            .any(|edge| edge.from_symbol == "entry" && edge.to_symbol == "helper")
    );
    assert!(
        slice
            .boundary_types
            .iter()
            .any(|stub| stub.name == "Payload")
    );

    // Verify Untrusted initializationOptions lockdown & secret scrubbing.
    let init_json: Value = serde_json::from_str(&std::fs::read_to_string(&init_dump)?)?;
    assert_eq!(
        init_json["params"]["initializationOptions"]["cargo"]["buildScripts"]["enable"],
        json!(false)
    );
    assert_eq!(
        init_json["params"]["initializationOptions"]["procMacro"]["enable"],
        json!(false)
    );
    let child_env = std::fs::read_to_string(&env_dump)?;
    assert!(!child_env.contains("GITHUB_TOKEN"));
    assert!(!child_env.contains("ghp_secret"));
    assert!(!child_env.contains("AWS_SECRET_ACCESS_KEY"));
    assert!(!child_env.contains("aws_secret"));

    let normal_pid: i32 = std::fs::read_to_string(&pid_dump)?.trim().parse()?;
    assert_pid_not_alive(normal_pid)?;

    // > 32 MiB Content-Length frame bomb aborts with exit 8 and reaps child PID on Drop.
    assert_frame_bomb_aborts_and_reaps(repo.path(), true)?;
    assert_frame_bomb_aborts_and_reaps(repo.path(), false)?;
    assert!(!canary.exists());
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Upstream Æmacs Zero-IPC In-Process Embedding Harness
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct InMemoryAemacsBackend {
    symbols: BTreeMap<String, ResolvedSemanticSymbol>,
    outgoing: BTreeMap<String, Vec<CausalEdge>>,
    stubs: BTreeMap<String, Vec<TypeStubRecord>>,
}

impl SemanticBackend for InMemoryAemacsBackend {
    fn backend_name(&self) -> &'static str {
        "aemacs_in_memory"
    }

    fn provenance_tier(&self) -> ProvenanceTier {
        ProvenanceTier::LspVerified
    }

    fn supports_language(&self, lang: LanguageId) -> bool {
        lang == LanguageId::Rust
    }

    fn resolve_symbol(
        &self,
        _ctx: &WorkspaceContext,
        symbol: &str,
        file_hint: Option<&RelPath>,
    ) -> Result<Option<ResolvedSemanticSymbol>, AxError> {
        let matched = self
            .symbols
            .get(symbol)
            .filter(|sym| file_hint.is_none_or(|hint| hint == &sym.path))
            .cloned();
        Ok(matched)
    }

    fn call_edges(
        &self,
        _ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
        direction: SliceDirection,
    ) -> Result<Vec<CausalEdge>, AxError> {
        let mut edges = Vec::new();
        if matches!(direction, SliceDirection::Outgoing | SliceDirection::Both)
            && let Some(out) = self.outgoing.get(&focal.qualified_name)
        {
            edges.extend(out.iter().cloned());
        }
        if matches!(direction, SliceDirection::Incoming | SliceDirection::Both) {
            for list in self.outgoing.values() {
                for edge in list {
                    if edge.to_symbol == focal.qualified_name {
                        edges.push(edge.clone());
                    }
                }
            }
        }
        Ok(edges)
    }

    fn boundary_types(
        &self,
        _ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
    ) -> Result<Vec<TypeStubRecord>, AxError> {
        Ok(self
            .stubs
            .get(&focal.qualified_name)
            .cloned()
            .unwrap_or_default())
    }
}

fn build_in_memory_aemacs_backend() -> Result<Arc<dyn SemanticBackend>, Box<dyn std::error::Error>>
{
    let mut symbols = BTreeMap::new();
    symbols.insert(
        "focal_process".to_owned(),
        ResolvedSemanticSymbol {
            path: RelPath::parse("src/core.rs")?,
            language: LanguageId::Rust,
            name: "focal_process".to_owned(),
            qualified_name: "focal_process".to_owned(),
            kind: SymbolKind::Function,
            range: LineRange::new(4, 6)?,
            signature: "pub fn focal_process(req: OrderRequest) -> Result<Receipt, BillingError>"
                .to_owned(),
        },
    );
    symbols.insert(
        "d1".to_owned(),
        ResolvedSemanticSymbol {
            path: RelPath::parse("src/downstream.rs")?,
            language: LanguageId::Rust,
            name: "d1".to_owned(),
            qualified_name: "d1".to_owned(),
            kind: SymbolKind::Function,
            range: LineRange::new(3, 5)?,
            signature: "pub fn d1(req: OrderRequest) -> Result<Receipt, BillingError>".to_owned(),
        },
    );

    let mut outgoing = BTreeMap::new();
    outgoing.insert(
        "focal_process".to_owned(),
        vec![CausalEdge {
            from_symbol: "focal_process".to_owned(),
            to_symbol: "d1".to_owned(),
            kind: aemacs_index::EdgeKind::Calls,
            provenance: ProvenanceTier::LspVerified,
            confidence: ProvenanceTier::LspVerified.weight(),
        }],
    );

    let mut stubs = BTreeMap::new();
    stubs.insert(
        "focal_process".to_owned(),
        vec![TypeStubRecord {
            name: "OrderRequest".to_owned(),
            path: "src/types.rs".to_owned(),
            range: LineRange::new(1, 3)?,
            signature: "pub struct OrderRequest".to_owned(),
        }],
    );

    Ok(Arc::new(InMemoryAemacsBackend {
        symbols,
        outgoing,
        stubs,
    }))
}

fn assert_in_process_syntax_parsing() -> Result<(), Box<dyn std::error::Error>> {
    let unsaved_buffer = "\
pub struct BufferState {
    pub cursor: usize,
}

pub fn render_buffer(state: &BufferState) -> usize {
    state.cursor + 1
}
";
    let parsed_src = parse_source(unsaved_buffer, LanguageId::Rust)?;
    assert!(!parsed_src.has_syntax_errors);

    let parsed_ast = parse_ast(
        unsaved_buffer,
        LanguageId::Rust,
        &ParseOptions {
            symbol_filter: Some("render_buffer".to_owned()),
            line_range: None,
            include_cst_sexp: false,
        },
    )?;
    assert_eq!(parsed_ast.symbols.len(), 1);
    assert_eq!(
        parsed_ast.symbols.first().map(|s| s.name.as_str()),
        Some("render_buffer")
    );

    let skeleton = project_skeleton(unsaved_buffer, LanguageId::Rust)?;
    assert!(!skeleton.has_syntax_errors);
    assert!(skeleton.skeleton_text.contains("pub fn render_buffer("));
    Ok(())
}

fn take_recorded_paths(
    recorded: &Mutex<Vec<PathBuf>>,
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut guard = recorded.lock().map_err(|_| "mutex poisoned")?;
    let snapshot = std::mem::take(&mut *guard);
    drop(guard);
    Ok(snapshot)
}

fn assert_committed_mutations_fire_exact_paths(
    ctx: &WorkspaceContext,
    recorded_paths: &Mutex<Vec<PathBuf>>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Committed write_file(dry_run: false) -> records exact workspace-relative path once.
    let committed_single = WriteFileTool::execute(
        ctx,
        WriteFileInput {
            path: "src/single_commit.rs".to_owned(),
            content: "pub const SINGLE: u32 = 7;\n".to_owned(),
            mode: WriteMode::CreateNew,
            expected_blake3_8: None,
            max_lines_guard: None,
            dry_run: Some(false),
        },
    )?;
    assert!(!committed_single.dry_run);
    assert_eq!(
        take_recorded_paths(recorded_paths)?,
        vec![PathBuf::from("src/single_commit.rs")]
    );

    // Committed 2-step batch_tools(dry_run: false) -> records exact two paths once each.
    let committed_batch = BatchToolsTool::execute(
        ctx,
        BatchToolsInput {
            steps: vec![
                BatchStepSpec {
                    step_id: "step_a".to_owned(),
                    tool: "write_file".to_owned(),
                    arguments: json!({
                        "path": "src/batch_alpha.rs",
                        "content": "pub const ALPHA: u32 = 1;\n",
                        "mode": "create_new"
                    }),
                },
                BatchStepSpec {
                    step_id: "step_b".to_owned(),
                    tool: "write_file".to_owned(),
                    arguments: json!({
                        "path": "src/batch_beta.rs",
                        "content": "pub const BETA: u32 = 2;\n",
                        "mode": "create_new"
                    }),
                },
            ],
            dry_run: Some(false),
        },
    )?;
    assert!(committed_batch.committed);
    assert!(!committed_batch.dry_run);
    assert_eq!(
        take_recorded_paths(recorded_paths)?,
        vec![
            PathBuf::from("src/batch_alpha.rs"),
            PathBuf::from("src/batch_beta.rs"),
        ]
    );
    Ok(())
}

#[test]
fn aemacs_zero_ipc_embedding_syntax_in_memory_backend_and_on_file_modified_law()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    create_multifile_scip_fixture(tmp.path())?;
    assert_in_process_syntax_parsing()?;

    let recorded_paths: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let recorder_clone = Arc::clone(&recorded_paths);

    let ctx = WorkspaceContext::builder(tmp.path())
        .with_env_overrides(BTreeMap::new())
        .with_semantic_backend(build_in_memory_aemacs_backend()?)
        .with_on_file_modified(Arc::new(move |rel_path| {
            if let Ok(mut guard) = recorder_clone.lock() {
                guard.push(rel_path.to_path_buf());
            }
        }))
        .build()?;

    // 1. code_slice resolves directly against the injected in-memory backend ahead of disk .scip.
    let in_mem_slice = execute_code_slice(
        &ctx,
        &CodeSliceInput {
            symbol: "focal_process".to_owned(),
            file_hint: Some("src/core.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 1,
            token_budget: None,
            backend_preference: Some(BackendKind::Auto),
            allow_ast_fallback: Some(false),
        },
    )?;
    assert_eq!(in_mem_slice.resolved_backend, "aemacs_in_memory");
    assert_eq!(in_mem_slice.provenance_tier, ProvenanceTier::LspVerified);
    assert!(!in_mem_slice.degraded_provenance);
    assert_eq!(in_mem_slice.call_edges.len(), 1);
    assert_eq!(
        take_recorded_paths(&recorded_paths)?,
        Vec::<std::path::PathBuf>::new()
    );

    // 2. write_file(dry_run: true) -> recorded_paths stays empty.
    let dry_out = WriteFileTool::execute(
        &ctx,
        WriteFileInput {
            path: "src/unsaved.rs".to_owned(),
            content: "pub const DRY: u32 = 1;\n".to_owned(),
            mode: WriteMode::CreateNew,
            expected_blake3_8: None,
            max_lines_guard: None,
            dry_run: Some(true),
        },
    )?;
    assert!(dry_out.dry_run);
    assert!(!tmp.path().join("src/unsaved.rs").exists());
    assert_eq!(
        take_recorded_paths(&recorded_paths)?,
        Vec::<std::path::PathBuf>::new()
    );

    // 3. Failing 2-step batch_tools(dry_run: false) that rolls back -> recorded_paths stays empty.
    let initial_core = std::fs::read_to_string(tmp.path().join("src/core.rs"))?;
    let initial_core_hash = compute_digests(initial_core.as_bytes()).blake3_8;
    let rollback_err = BatchToolsTool::execute(
        &ctx,
        BatchToolsInput {
            steps: vec![
                BatchStepSpec {
                    step_id: "step_1_valid_write".to_owned(),
                    tool: "write_file".to_owned(),
                    arguments: json!({
                        "path": "src/core.rs",
                        "content": "// mutated then rolled back\n",
                        "mode": "overwrite",
                        "expected_blake3_8": initial_core_hash
                    }),
                },
                BatchStepSpec {
                    step_id: "step_2_bad_hash_guard".to_owned(),
                    tool: "write_file".to_owned(),
                    arguments: json!({
                        "path": "src/types.rs",
                        "content": "// must fail guard\n",
                        "mode": "overwrite",
                        "expected_blake3_8": "00000000"
                    }),
                },
            ],
            dry_run: Some(false),
        },
    )
    .err()
    .ok_or("expected 2-step batch with stale hash to roll back")?;
    assert!(matches!(
        rollback_err,
        AxError::BatchTransactionRolledBack { .. }
    ));
    assert_eq!(rollback_err.exit_code(), 5);
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("src/core.rs"))?,
        initial_core
    );
    assert_eq!(
        take_recorded_paths(&recorded_paths)?,
        Vec::<std::path::PathBuf>::new()
    );

    // 4 & 5. Committed single write_file and committed 2-step batch_tools.
    assert_committed_mutations_fire_exact_paths(&ctx, &recorded_paths)
}
