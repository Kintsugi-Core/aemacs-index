#![forbid(unsafe_code)]
//! Monorepo constant-FD traversal stress tests, Unix multicall symlink `argv[0]`
//! & `RUSTUP_TOOLCHAIN` verification, and 4-way `(BackendKind, allow_ast_fallback)`
//! LSP handshake failure matrix tests.

use std::fs;
use std::path::Path;

use aemacs_index::fs::ConfinedWorkspace;
use aemacs_index::search::{grep_search, list_files};
use aemacs_index::tools::contracts::{CaseMode, GrepSearchInput, ListFilesInput};

#[cfg(unix)]
use std::collections::BTreeMap;
#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
use aemacs_index::context::WorkspaceContext;
#[cfg(unix)]
use aemacs_index::semantic::lsp::{TrustedExecutable, resolve_trusted_lsp_executable};
#[cfg(unix)]
use aemacs_index::semantic::{HeadlessLspBackend, execute_code_slice, path_to_file_uri};
#[cfg(unix)]
use aemacs_index::tools::contracts::{BackendKind, CodeSliceInput, SliceDirection};
#[cfg(unix)]
use aemacs_index::types::{LanguageId, ProvenanceTier};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SIBLING_DIR_COUNT: usize = 1_160;
const MONOREPO_PROBE_NEEDLE: &str = "monorepo_constant_fd_probe_needle";

fn write_rel_file(root: &Path, rel: &str, contents: &str) -> TestResult {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, contents)?;
    Ok(())
}

fn assert_full_monorepo_walk_and_grep(
    workspace: &ConfinedWorkspace,
    expected_total_u32: u32,
) -> TestResult {
    let listed = list_files(
        workspace,
        &ListFilesInput {
            root_subdir: None,
            include_globs: None,
            exclude_globs: None,
            max_depth: None,
            max_entries: Some(5_000),
            respect_gitignore: Some(false),
        },
    )?;

    assert!(!listed.truncated);
    assert_eq!(listed.total_matched, expected_total_u32);
    assert_eq!(listed.entries.len(), SIBLING_DIR_COUNT + 1);
    assert!(
        listed
            .entries
            .iter()
            .all(|entry| !entry.path.starts_with(".cargo-home")),
        "default walk must exclude .cargo-home even with respect_gitignore=false"
    );
    assert!(
        listed
            .entries
            .iter()
            .any(|entry| entry.path == "docs/guide.md"),
        "docs/guide.md must be present"
    );
    assert!(
        listed.entries.windows(2).all(|pair| {
            pair.first()
                .zip(pair.get(1))
                .is_some_and(|(left, right)| left.path < right.path)
        }),
        "list_files entries must be strictly lexicographically ordered"
    );

    let grepped = grep_search(
        workspace,
        &GrepSearchInput {
            pattern: MONOREPO_PROBE_NEEDLE.to_owned(),
            is_regex: Some(false),
            case_mode: Some(CaseMode::Sensitive),
            include_globs: None,
            exclude_globs: None,
            context_lines: Some(0),
            max_matches: Some(5_000),
            respect_gitignore: Some(false),
        },
    )?;

    assert!(!grepped.truncated);
    assert_eq!(grepped.files_searched, expected_total_u32);
    assert_eq!(grepped.matches.len(), SIBLING_DIR_COUNT + 1);
    assert!(
        grepped
            .matches
            .iter()
            .all(|record| !record.path.starts_with(".cargo-home")),
        "default grep_search must exclude .cargo-home"
    );
    assert!(
        grepped.matches.windows(2).all(|pair| {
            pair.first()
                .zip(pair.get(1))
                .is_some_and(|(left, right)| left.path < right.path)
        }),
        "grep_search matches must be strictly lexicographically ordered"
    );
    Ok(())
}

fn assert_cargo_home_override_and_glob_pruning(
    workspace: &ConfinedWorkspace,
    expected_total_u32: u32,
) -> TestResult {
    // Explicit root_subdir targeting .cargo-home overrides the implicit cache skip cleanly.
    let cargo_home_only = list_files(
        workspace,
        &ListFilesInput {
            root_subdir: Some(".cargo-home".to_owned()),
            include_globs: None,
            exclude_globs: None,
            max_depth: None,
            max_entries: Some(5_000),
            respect_gitignore: Some(false),
        },
    )?;

    assert!(!cargo_home_only.truncated);
    assert_eq!(cargo_home_only.total_matched, 1);
    let cached_entry = cargo_home_only
        .entries
        .first()
        .ok_or("expected .cargo-home/registry/cached.rs entry")?;
    assert_eq!(cached_entry.path, ".cargo-home/registry/cached.rs");

    // Concrete-prefix include_globs = ["docs/**"] prunes all 1,160 sibling dirs.
    let docs_listed = list_files(
        workspace,
        &ListFilesInput {
            root_subdir: None,
            include_globs: Some(vec!["docs/**".to_owned()]),
            exclude_globs: None,
            max_depth: None,
            max_entries: Some(5_000),
            respect_gitignore: Some(false),
        },
    )?;
    assert_eq!(docs_listed.total_matched, 1);
    assert_eq!(docs_listed.entries.len(), 1);
    let doc_entry = docs_listed
        .entries
        .first()
        .ok_or("expected docs/guide.md in pruned list_files")?;
    assert_eq!(doc_entry.path, "docs/guide.md");

    let docs_grepped = grep_search(
        workspace,
        &GrepSearchInput {
            pattern: MONOREPO_PROBE_NEEDLE.to_owned(),
            is_regex: Some(false),
            case_mode: Some(CaseMode::Sensitive),
            include_globs: Some(vec!["docs/**".to_owned()]),
            exclude_globs: None,
            context_lines: Some(0),
            max_matches: Some(5_000),
            respect_gitignore: Some(false),
        },
    )?;
    assert_eq!(docs_grepped.files_searched, 1);
    assert_eq!(docs_grepped.matches.len(), 1);
    let doc_match = docs_grepped
        .matches
        .first()
        .ok_or("expected docs/guide.md in pruned grep_search")?;
    assert_eq!(doc_match.path, "docs/guide.md");

    // Mixed globs ["docs/**", "**/*.rs"] disable prefix-only pruning and return all 1,161 files.
    let mixed_globs = vec!["docs/**".to_owned(), "**/*.rs".to_owned()];
    let mixed_listed = list_files(
        workspace,
        &ListFilesInput {
            root_subdir: None,
            include_globs: Some(mixed_globs.clone()),
            exclude_globs: None,
            max_depth: None,
            max_entries: Some(5_000),
            respect_gitignore: Some(false),
        },
    )?;
    assert!(!mixed_listed.truncated);
    assert_eq!(mixed_listed.total_matched, expected_total_u32);
    assert_eq!(mixed_listed.entries.len(), SIBLING_DIR_COUNT + 1);

    let mixed_grepped = grep_search(
        workspace,
        &GrepSearchInput {
            pattern: MONOREPO_PROBE_NEEDLE.to_owned(),
            is_regex: Some(false),
            case_mode: Some(CaseMode::Sensitive),
            include_globs: Some(mixed_globs),
            exclude_globs: None,
            context_lines: Some(0),
            max_matches: Some(5_000),
            respect_gitignore: Some(false),
        },
    )?;
    assert!(!mixed_grepped.truncated);
    assert_eq!(mixed_grepped.files_searched, expected_total_u32);
    assert_eq!(mixed_grepped.matches.len(), SIBLING_DIR_COUNT + 1);
    Ok(())
}

#[test]
fn monorepo_1160_sibling_dirs_constant_fd_without_emfile_and_glob_pruning() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path();

    for idx in 0..SIBLING_DIR_COUNT {
        let rel = format!("sub_{idx:04}/mod.rs");
        let body = format!(
            "pub const TAG_{idx:04}: &str = \"{MONOREPO_PROBE_NEEDLE}\";\npub fn unit_{idx:04}() -> usize {{ {idx} }}\n"
        );
        write_rel_file(root, &rel, &body)?;
    }

    write_rel_file(
        root,
        ".cargo-home/registry/cached.rs",
        &format!("pub const CACHED: &str = \"{MONOREPO_PROBE_NEEDLE}\";\n"),
    )?;
    write_rel_file(
        root,
        "docs/guide.md",
        &format!("# Guide\n\nMarker: {MONOREPO_PROBE_NEEDLE}\n"),
    )?;

    let workspace = ConfinedWorkspace::open(root)?;
    let expected_total_u32 = u32::try_from(SIBLING_DIR_COUNT + 1)?;

    assert_full_monorepo_walk_and_grep(&workspace, expected_total_u32)?;
    assert_cargo_home_override_and_glob_pruning(&workspace, expected_total_u32)?;

    Ok(())
}

#[cfg(unix)]
fn make_trusted_dir(dir: &Path) -> TestResult {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
const FAKE_MULTICALL_TEMPLATE: &str = r#"
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process;

const TARGET_URI: &str = __TARGET_URI__;
const AUDIT_LOG: &str = __AUDIT_LOG__;

fn send_frame(out: &mut impl Write, body: &str) -> io::Result<()> {
    write!(out, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
    out.flush()
}

fn extract_numeric_id(body: &str) -> u64 {
    let Some(idx) = body.find("\"id\":") else {
        return 1;
    };
    let digits: String = body[idx + 5..]
        .trim_start()
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    digits.parse::<u64>().unwrap_or(1)
}

fn main() {
    let arg0 = env::args_os().next().unwrap_or_default();
    let basename = Path::new(&arg0)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let toolchain = env::var("RUSTUP_TOOLCHAIN").unwrap_or_default();
    let github_token = env::var("GITHUB_TOKEN").unwrap_or_default();

    let audit_record = format!(
        "argv0={basename}\nRUSTUP_TOOLCHAIN={toolchain}\nGITHUB_TOKEN={github_token}\n"
    );
    let _ = fs::write(AUDIT_LOG, audit_record);

    if basename != "rust-analyzer" {
        process::exit(99);
    }
    if toolchain != "stable" {
        process::exit(98);
    }
    if !github_token.is_empty() {
        process::exit(97);
    }

    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut out = stdout.lock();

    loop {
        let mut content_len: Option<usize> = None;
        loop {
            let mut line = String::new();
            let Ok(read_bytes) = reader.read_line(&mut line) else {
                return;
            };
            if read_bytes == 0 {
                return;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
                content_len = rest.trim().parse::<usize>().ok();
            }
        }

        let Some(len) = content_len else {
            continue;
        };
        let mut payload = vec![0_u8; len];
        if reader.read_exact(&mut payload).is_err() {
            return;
        }
        let body = String::from_utf8_lossy(&payload);
        let id = extract_numeric_id(&body);

        if body.contains("\"method\":\"initialize\"") {
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"capabilities\":{{\"callHierarchyProvider\":true}}}}}}"
            );
            let _ = send_frame(&mut out, &resp);
        } else if body.contains("\"method\":\"textDocument/documentSymbol\"") {
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[{{\"name\":\"entry\",\"kind\":12,\"range\":{{\"start\":{{\"line\":4,\"character\":0}},\"end\":{{\"line\":6,\"character\":1}}}},\"selectionRange\":{{\"start\":{{\"line\":4,\"character\":7}},\"end\":{{\"line\":4,\"character\":12}}}}}}]}}"
            );
            let _ = send_frame(&mut out, &resp);
        } else if body.contains("\"method\":\"textDocument/prepareCallHierarchy\"") {
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[{{\"name\":\"entry\",\"kind\":12,\"uri\":\"{TARGET_URI}\",\"range\":{{\"start\":{{\"line\":4,\"character\":0}},\"end\":{{\"line\":6,\"character\":1}}}},\"selectionRange\":{{\"start\":{{\"line\":4,\"character\":7}},\"end\":{{\"line\":4,\"character\":12}}}}}}]}}"
            );
            let _ = send_frame(&mut out, &resp);
        } else if body.contains("\"method\":\"callHierarchy/outgoingCalls\"") {
            let resp = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[{{\"to\":{{\"name\":\"helper\",\"kind\":12,\"uri\":\"{TARGET_URI}\",\"range\":{{\"start\":{{\"line\":1,\"character\":0}},\"end\":{{\"line\":3,\"character\":1}}}},\"selectionRange\":{{\"start\":{{\"line\":1,\"character\":7}},\"end\":{{\"line\":1,\"character\":13}}}}}},\"fromRanges\":[{{\"start\":{{\"line\":5,\"character\":4}},\"end\":{{\"line\":5,\"character\":10}}}}]}}]}}"
            );
            let _ = send_frame(&mut out, &resp);
        } else if body.contains("\"method\":\"shutdown\"") {
            let resp = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":null}}");
            let _ = send_frame(&mut out, &resp);
            return;
        } else if body.contains("\"id\":") {
            let resp = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":[]}}");
            let _ = send_frame(&mut out, &resp);
        }
    }
}
"#;

#[cfg(unix)]
fn compile_fake_multicall_binary(
    trusted_dir: &Path,
    file_uri: &str,
    audit_log_path: &Path,
) -> TestResult<std::path::PathBuf> {
    let source_path = trusted_dir.join("fake_multicall.rs");
    let binary_path = trusted_dir.join("fake-multicall");

    let source = FAKE_MULTICALL_TEMPLATE
        .replace("__TARGET_URI__", &format!("{file_uri:?}"))
        .replace(
            "__AUDIT_LOG__",
            &format!("{:?}", audit_log_path.to_string_lossy()),
        );
    fs::write(&source_path, source)?;

    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    let output = Command::new(rustc)
        .arg("--edition=2024")
        .arg("-O")
        .arg("-o")
        .arg(&binary_path)
        .arg(&source_path)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "failed to compile fake-multicall binary: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }

    fs::set_permissions(&binary_path, fs::Permissions::from_mode(0o755))?;
    Ok(binary_path)
}

#[cfg(unix)]
#[test]
fn unix_multicall_symlink_preserves_argv0_and_rustup_toolchain_and_scrubs_secrets() -> TestResult {
    let repo = tempfile::tempdir()?;
    let trusted_dir = tempfile::tempdir()?;
    make_trusted_dir(trusted_dir.path())?;

    write_rel_file(
        repo.path(),
        "src/lib.rs",
        "pub struct Payload;\npub fn helper() -> Payload {\n    Payload\n}\npub fn entry() -> Payload {\n    helper()\n}\n",
    )?;

    let canonical_repo = fs::canonicalize(repo.path())?;
    let file_uri = path_to_file_uri(&canonical_repo.join("src/lib.rs"));
    let audit_log_path = trusted_dir.path().join("multicall_audit.txt");
    let fake_multicall =
        compile_fake_multicall_binary(trusted_dir.path(), &file_uri, &audit_log_path)?;
    let canonical_fake_multicall = fs::canonicalize(&fake_multicall)?;

    let symlink_path = trusted_dir.path().join("rust-analyzer");
    symlink(&fake_multicall, &symlink_path)?;

    let mut env_overrides = BTreeMap::new();
    env_overrides.insert(
        OsString::from("PATH"),
        std::env::join_paths([trusted_dir.path()])?,
    );
    env_overrides.insert(OsString::from("RUSTUP_TOOLCHAIN"), OsString::from("stable"));
    env_overrides.insert(OsString::from("GITHUB_TOKEN"), OsString::from("ghp_secret"));

    let ctx = WorkspaceContext::builder(repo.path())
        .with_env_overrides(env_overrides)
        .build()?;

    // Verify canonicalized binary resolution outside <repo> while preserving invoked argv[0].
    let resolved = resolve_trusted_lsp_executable(&ctx, LanguageId::Rust)?
        .ok_or("expected trusted multicall symlink executable to resolve")?;
    assert_eq!(
        resolved,
        TrustedExecutable {
            canonical_binary: canonical_fake_multicall,
            invoked_name: OsString::from("rust-analyzer"),
        }
    );
    assert!(HeadlessLspBackend::is_available(&ctx, LanguageId::Rust));

    // Execute full causal slice via HeadlessLspBackend so initialize, documentSymbol,
    // prepareCallHierarchy, outgoingCalls, and Drop-triggered shutdown all execute.
    let slice = execute_code_slice(
        &ctx,
        &CodeSliceInput {
            symbol: "entry".to_owned(),
            file_hint: Some("src/lib.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 1,
            token_budget: None,
            backend_preference: Some(BackendKind::HeadlessLsp),
            allow_ast_fallback: Some(false),
        },
    )?;

    assert_eq!(slice.resolved_backend, "headless_lsp");
    assert_eq!(slice.provenance_tier, ProvenanceTier::LspVerified);
    assert!(!slice.degraded_provenance);
    assert_eq!(slice.focal_symbol.name, "entry");
    assert!(
        slice
            .call_edges
            .iter()
            .any(|edge| edge.from_symbol == "entry" && edge.to_symbol == "helper"),
        "expected call edge entry -> helper from multicall LSP server"
    );

    let audit = fs::read_to_string(&audit_log_path)?;
    assert!(
        audit.contains("argv0=rust-analyzer\n"),
        "expected multicall argv[0] basename to be rust-analyzer, got:\n{audit}"
    );
    assert!(
        audit.contains("RUSTUP_TOOLCHAIN=stable\n"),
        "expected RUSTUP_TOOLCHAIN=stable to be forwarded, got:\n{audit}"
    );
    assert!(
        audit.contains("GITHUB_TOKEN=\n"),
        "expected GITHUB_TOKEN to be scrubbed, got:\n{audit}"
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_four_way_backend_and_ast_fallback_matrix_on_lsp_handshake_failure() -> TestResult {
    let repo = tempfile::tempdir()?;
    let trusted_dir = tempfile::tempdir()?;
    make_trusted_dir(trusted_dir.path())?;

    write_rel_file(
        repo.path(),
        "src/lib.rs",
        "pub fn helper() -> u32 {\n    42\n}\n\npub fn entry() -> u32 {\n    helper()\n}\n",
    )?;

    let failing_server = trusted_dir.path().join("rust-analyzer");
    fs::write(&failing_server, "#!/bin/sh\nexit 1\n")?;
    fs::set_permissions(&failing_server, fs::Permissions::from_mode(0o755))?;

    let mut env_overrides = BTreeMap::new();
    env_overrides.insert(
        OsString::from("PATH"),
        std::env::join_paths([trusted_dir.path()])?,
    );

    let ctx = WorkspaceContext::builder(repo.path())
        .with_env_overrides(env_overrides)
        .build()?;

    assert!(
        HeadlessLspBackend::is_available(&ctx, LanguageId::Rust),
        "mock failing rust-analyzer must be detected so handshake failure path is exercised"
    );

    // 1. (Auto, allow_ast_fallback = Some(true)) -> degrades cleanly to ast_fallback.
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
    assert_eq!(degraded.focal_symbol.name, "entry");

    // 2. (Auto, allow_ast_fallback = Some(false)) -> fail-closed Err.
    let auto_no_fallback = execute_code_slice(
        &ctx,
        &CodeSliceInput {
            symbol: "entry".to_owned(),
            file_hint: Some("src/lib.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 2,
            token_budget: None,
            backend_preference: Some(BackendKind::Auto),
            allow_ast_fallback: Some(false),
        },
    );
    assert!(
        auto_no_fallback.is_err(),
        "(Auto, allow_ast_fallback=false) must fail closed on LSP handshake failure"
    );

    // 3. (HeadlessLsp, allow_ast_fallback = Some(false)) -> fail-closed Err.
    let lsp_no_fallback = execute_code_slice(
        &ctx,
        &CodeSliceInput {
            symbol: "entry".to_owned(),
            file_hint: Some("src/lib.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 2,
            token_budget: None,
            backend_preference: Some(BackendKind::HeadlessLsp),
            allow_ast_fallback: Some(false),
        },
    );
    assert!(
        lsp_no_fallback.is_err(),
        "(HeadlessLsp, allow_ast_fallback=false) must fail closed on LSP handshake failure"
    );

    // 4. (HeadlessLsp, allow_ast_fallback = Some(true)) -> fail-closed Err (explicit LSP never silently degrades).
    let lsp_with_fallback = execute_code_slice(
        &ctx,
        &CodeSliceInput {
            symbol: "entry".to_owned(),
            file_hint: Some("src/lib.rs".to_owned()),
            direction: SliceDirection::Outgoing,
            max_depth: 2,
            token_budget: None,
            backend_preference: Some(BackendKind::HeadlessLsp),
            allow_ast_fallback: Some(true),
        },
    );
    assert!(
        lsp_with_fallback.is_err(),
        "(HeadlessLsp, allow_ast_fallback=true) must still fail closed on LSP handshake failure"
    );

    Ok(())
}
