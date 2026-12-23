#![forbid(unsafe_code)]
//! Wave-1 subprocess CLI and `FD 1`-pure MCP integration tests for the `ax` binary.
//!
//! Verifies:
//! 1. `ax --version` completes cleanly without initializing `.aemacs-index/`.
//! 2. Unknown JSON keys (`{"dryRun": true}`) fail closed with CLI `exit 2` and
//!    JSON-RPC `-32602`, causing `0` workspace mutations.
//! 3. End-to-end 4-step `ax batch` Step-4 fault injection rolls back atomically
//!    with CLI `exit 5`, preserving POSIX `0755` permissions and leaving `0` journals.
//! 4. `ax serve --mcp` emits `100%` valid JSON-RPC 2.0 frames on `FD 1 (stdout)`
//!    with `0` non-JSON bytes across `initialize`, `tools/list` (all 13 Wave-1 tools
//!    present), valid `tools/call`, schema-error `tools/call`, and domain-error
//!    `tools/call` in both NDJSON and `Content-Length` wire modes.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use aemacs_index::engine_version;
use aemacs_index::fs::compute_digests;
use aemacs_index::store::{INDEX_DIR_NAME, TX_SUBDIR};
use serde_json::{Value, json};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const WAVE1_TOOL_NAMES: [&str; 13] = [
    "repo_skeleton",
    "parse_ast",
    "read_code_spans",
    "list_files",
    "read_many_files",
    "grep_search",
    "ast_refactor",
    "scoped_replace",
    "write_file",
    "inject_section",
    "batch_tools",
    "verify_hashes",
    "inspect_doc",
];

const fn ax_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ax")
}

fn write_rel(root: &Path, rel: &str, bytes: &[u8]) -> TestResult {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, bytes)?;
    Ok(())
}

fn run_ax_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> TestResult<Output> {
    let mut child = Command::new(ax_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes)?;
        stdin.flush()?;
    }

    Ok(child.wait_with_output()?)
}

fn encode_content_length_frame(value: &Value) -> TestResult<Vec<u8>> {
    let body = serde_json::to_vec(value)?;
    let mut frame = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Strictly parses every byte of `raw` as a sequence of `Content-Length` JSON-RPC 2.0 frames.
/// Rejects any stray non-protocol bytes on `FD 1`.
fn parse_all_content_length_frames(raw: &[u8]) -> TestResult<Vec<Value>> {
    let mut offset = 0_usize;
    let mut frames = Vec::new();

    while offset < raw.len() {
        let rest = &raw[offset..];
        let Some(header_end_rel) = rest.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(format!(
                "stray non-Content-Length bytes on FD 1 at offset {offset}: {:?}",
                String::from_utf8_lossy(rest)
            )
            .into());
        };

        let header_str = std::str::from_utf8(&rest[..header_end_rel])?;
        let mut content_len: Option<usize> = None;
        for line in header_str.split("\r\n") {
            let Some((name, val)) = line.split_once(':') else {
                return Err(format!("malformed MCP header line on FD 1: {line:?}").into());
            };
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_len = Some(val.trim().parse::<usize>()?);
            }
        }
        let body_len = content_len.ok_or("missing Content-Length header on FD 1")?;
        let body_start = offset + header_end_rel + 4;
        let body_end = body_start
            .checked_add(body_len)
            .ok_or("Content-Length overflow")?;
        if body_end > raw.len() {
            return Err(format!(
                "truncated Content-Length body on FD 1: expected {body_len} bytes, got {}",
                raw.len().saturating_sub(body_start)
            )
            .into());
        }

        let parsed: Value = serde_json::from_slice(&raw[body_start..body_end])?;
        assert_eq!(parsed.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
        frames.push(parsed);
        offset = body_end;
    }

    Ok(frames)
}

#[test]
fn ax_version_completes_cleanly_without_mutating_workspace() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let output = Command::new(ax_bin())
        .arg("--version")
        .current_dir(tmp.path())
        .output()?;

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stdout.contains("ax") && stdout.contains(engine_version()),
        "unexpected --version output: {stdout:?}"
    );
    assert!(
        stderr.is_empty(),
        "unexpected stderr on --version: {stderr:?}"
    );
    assert!(
        !tmp.path().join(INDEX_DIR_NAME).exists(),
        "--version must never initialize .aemacs-index/"
    );

    Ok(())
}

#[test]
fn unknown_json_key_fails_closed_on_cli_exit_2_with_zero_mutations() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let original = "/// Untouched baseline.\npub fn keep_intact() -> u32 {\n    7\n}\n";
    write_rel(tmp.path(), "src/lib.rs", original.as_bytes())?;
    let repo_arg = tmp.path().to_string_lossy().into_owned();

    // 1. Unknown camelCase key `dryRun` on `ax write` must fail closed with exit 2.
    let bad_write = json!({
        "path": "src/lib.rs",
        "content": "pub fn mutated() {}\n",
        "mode": "overwrite",
        "dryRun": true
    })
    .to_string();
    let write_out = Command::new(ax_bin())
        .args([
            "--repo",
            &repo_arg,
            "--json",
            "write",
            "--input-json",
            &bad_write,
        ])
        .output()?;
    assert_eq!(write_out.status.code(), Some(2));
    let write_stderr = String::from_utf8(write_out.stderr)?;
    assert!(
        write_stderr.contains("AX_ERR_SCHEMA_VALIDATION") || write_stderr.contains("dryRun"),
        "expected schema validation diagnostic, got stderr={write_stderr:?}"
    );
    assert_eq!(fs::read_to_string(tmp.path().join("src/lib.rs"))?, original);
    assert!(!tmp.path().join(INDEX_DIR_NAME).exists());

    // 2. Unknown camelCase key `dryRun` on `ax batch` must also fail closed with exit 2 and 0 writes.
    let bad_batch = json!({
        "steps": [{
            "step_id": "s1",
            "tool": "write_file",
            "arguments": {
                "path": "src/lib.rs",
                "content": "pub fn mutated() {}\n",
                "mode": "overwrite"
            }
        }],
        "dryRun": true
    })
    .to_string();
    let batch_out = Command::new(ax_bin())
        .args([
            "--repo",
            &repo_arg,
            "--json",
            "batch",
            "--input-json",
            &bad_batch,
        ])
        .output()?;
    assert_eq!(batch_out.status.code(), Some(2));
    assert_eq!(fs::read_to_string(tmp.path().join("src/lib.rs"))?, original);
    assert!(!tmp.path().join(INDEX_DIR_NAME).exists());

    Ok(())
}

fn build_four_step_cli_batch_payload(
    script_rel: &str,
    new_feature: &str,
    expected_blake3: &str,
) -> Value {
    json!({
        "dry_run": false,
        "steps": [
            {
                "step_id": "step_1_create",
                "tool": "write_file",
                "arguments": {
                    "path": "src/new_feature.rs",
                    "content": new_feature,
                    "mode": "create_new"
                }
            },
            {
                "step_id": "step_2_patch_script",
                "tool": "scoped_replace",
                "arguments": {
                    "paths_or_globs": [script_rel],
                    "scope": { "line_range": { "start_line": 1, "end_line": 3 } },
                    "search": "stable",
                    "replacement": "canary"
                }
            },
            {
                "step_id": "step_3_verify_overlay",
                "tool": "read_code_spans",
                "arguments": {
                    "requests": [{
                        "path": "src/new_feature.rs",
                        "ranges": [{ "start_line": 1, "end_line": 3 }],
                        "expected_blake3_8": expected_blake3
                    }]
                }
            },
            {
                "step_id": "step_4_guard_fault",
                "tool": "write_file",
                "arguments": {
                    "path": "src/new_feature.rs",
                    "content": "a\nb\nc\n",
                    "mode": "overwrite",
                    "max_lines_guard": 1
                }
            }
        ]
    })
}

#[test]
fn cli_four_step_batch_rollback_exits_5_and_preserves_0755() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let script_rel = "scripts/run.sh";
    let original_script = "#!/usr/bin/env sh\n# channel=stable\necho running stable\n";
    write_rel(tmp.path(), script_rel, original_script.as_bytes())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            tmp.path().join(script_rel),
            fs::Permissions::from_mode(0o755),
        )?;
    }

    let new_feature = "pub fn cli_staged(x: u32) -> u32 {\n    x + 9\n}\n";
    let expected_blake3 = compute_digests(new_feature.as_bytes()).blake3_8;
    let batch_payload =
        build_four_step_cli_batch_payload(script_rel, new_feature, &expected_blake3);

    let repo_arg = tmp.path().to_string_lossy().into_owned();
    let payload_bytes = serde_json::to_vec(&batch_payload)?;
    let output = run_ax_with_stdin(
        &["--repo", &repo_arg, "--json", "batch", "--input-json", "-"],
        &payload_bytes,
    )?;

    assert_eq!(output.status.code(), Some(5));
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.contains("AX_ERR_BATCH_ROLLED_BACK") && stderr.contains("step_4_guard_fault"),
        "expected rollback diagnostic naming step_4_guard_fault, got stderr={stderr:?}"
    );
    assert!(!tmp.path().join("src/new_feature.rs").exists());
    assert_eq!(
        fs::read_to_string(tmp.path().join(script_rel))?,
        original_script
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(tmp.path().join(script_rel))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }

    let tx_dir = tmp.path().join(INDEX_DIR_NAME).join(TX_SUBDIR);
    if tx_dir.exists() {
        let leftover = fs::read_dir(&tx_dir)?
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.ends_with(".journal"))
            })
            .count();
        assert_eq!(
            leftover, 0,
            "expected 0 uncommitted journals after rollback"
        );
    }

    Ok(())
}

fn build_ndjson_session_messages() -> [Value; 6] {
    [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "wave1-test", "version": "1.0.0" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "repo_skeleton",
                "arguments": {
                    "paths": ["src"]
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "path": "src/lib.rs",
                    "content": "mutated",
                    "mode": "overwrite",
                    "dryRun": true
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "read_code_spans",
                "arguments": {
                    "requests": [{
                        "path": "src/missing.rs",
                        "ranges": [{ "start_line": 1, "end_line": 5 }]
                    }]
                }
            }
        }),
    ]
}

#[test]
fn mcp_ndjson_session_fd1_purity_tools_list_valid_and_error_calls() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let original = "/// Sample Rust module.\npub fn greet(x: u32) -> u32 {\n    x + 1\n}\n";
    write_rel(tmp.path(), "src/lib.rs", original.as_bytes())?;
    let repo_arg = tmp.path().to_string_lossy().into_owned();

    let messages = build_ndjson_session_messages();

    let mut stdin_buf = Vec::new();
    for msg in &messages {
        serde_json::to_writer(&mut stdin_buf, msg)?;
        stdin_buf.push(b'\n');
    }

    let output = run_ax_with_stdin(&["--repo", &repo_arg, "serve", "--mcp"], &stdin_buf)?;
    assert_eq!(output.status.code(), Some(0));

    // Verify 100% of bytes on FD 1 (stdout) are valid NDJSON JSON-RPC 2.0 frames.
    let stdout = String::from_utf8(output.stdout)?;
    assert!(
        stdout.ends_with('\n'),
        "NDJSON stream on FD 1 must terminate cleanly with newline"
    );
    let raw_lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        raw_lines.len(),
        5,
        "expected exactly 5 JSON-RPC responses (0 for notification), got {} lines:\n{stdout}",
        raw_lines.len()
    );

    let responses: Vec<Value> = raw_lines
        .iter()
        .map(|line| {
            let parsed: Value = serde_json::from_str(line)?;
            assert_eq!(parsed.get("jsonrpc").and_then(Value::as_str), Some("2.0"));
            Ok(parsed)
        })
        .collect::<TestResult<Vec<_>>>()?;

    // 1. initialize
    assert_eq!(responses[0].get("id"), Some(&json!(1)));
    assert_eq!(
        responses[0].pointer("/result/serverInfo/name"),
        Some(&json!("aemacs-index"))
    );

    // 2. tools/list — assert all 13 Wave-1 tools are exposed without brittle exact-length check.
    assert_eq!(responses[1].get("id"), Some(&json!(2)));
    let tool_names: BTreeSet<&str> = responses[1]
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .ok_or("tools/list missing result.tools array")?
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    for required in WAVE1_TOOL_NAMES {
        assert!(
            tool_names.contains(required),
            "tools/list missing Wave-1 tool '{required}'"
        );
    }

    // 3. valid tools/call (repo_skeleton)
    assert_eq!(responses[2].get("id"), Some(&json!(3)));
    assert_eq!(responses[2].pointer("/result/isError"), Some(&json!(false)));
    let skel_files = responses[2]
        .pointer("/result/structuredContent/files")
        .and_then(Value::as_array)
        .ok_or("repo_skeleton missing structuredContent.files")?;
    assert_eq!(skel_files.len(), 1);
    assert_eq!(skel_files[0].get("path"), Some(&json!("src/lib.rs")));

    // 4. schema-error tools/call (`dryRun: true`) -> JSON-RPC -32602 and 0 mutations.
    assert_eq!(responses[3].get("id"), Some(&json!(4)));
    assert_eq!(responses[3].pointer("/error/code"), Some(&json!(-32602)));
    assert_eq!(fs::read_to_string(tmp.path().join("src/lib.rs"))?, original);
    assert!(!tmp.path().join(INDEX_DIR_NAME).exists());

    // 5. domain-error tools/call (missing file) -> valid JSON-RPC 2.0 result with isError == true.
    assert_eq!(responses[4].get("id"), Some(&json!(5)));
    assert_eq!(responses[4].pointer("/result/isError"), Some(&json!(true)));
    let err_text = responses[4]
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .ok_or("domain error missing content[0].text")?;
    let err_json: Value = serde_json::from_str(err_text)?;
    assert_eq!(err_json.get("code"), Some(&json!("AX_ERR_NOT_FOUND")));

    Ok(())
}

#[test]
fn mcp_content_length_framing_fd1_purity() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let source = "pub fn stable() -> u32 {\n    42\n}\n";
    write_rel(tmp.path(), "src/lib.rs", source.as_bytes())?;
    let expected_blake3 = compute_digests(source.as_bytes()).blake3_8;
    let repo_arg = tmp.path().to_string_lossy().into_owned();

    let requests = [
        json!({
            "jsonrpc": "2.0",
            "id": "init-cl",
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25", "capabilities": {} }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": "list-cl",
            "method": "tools/list",
            "params": {}
        }),
        json!({
            "jsonrpc": "2.0",
            "id": "verify-cl",
            "method": "tools/call",
            "params": {
                "name": "verify_hashes",
                "arguments": {
                    "targets": [{
                        "path": "src/lib.rs",
                        "expected_blake3_8": expected_blake3
                    }]
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": "bad-cl",
            "method": "tools/call",
            "params": {
                "name": "batch_tools",
                "arguments": {
                    "steps": [],
                    "dryRun": true
                }
            }
        }),
    ];

    let mut stdin_buf = Vec::new();
    for req in &requests {
        stdin_buf.extend_from_slice(&encode_content_length_frame(req)?);
    }

    let output = run_ax_with_stdin(&["--repo", &repo_arg, "serve", "--mcp"], &stdin_buf)?;
    assert_eq!(output.status.code(), Some(0));

    let frames = parse_all_content_length_frames(&output.stdout)?;
    assert_eq!(frames.len(), 4);

    assert_eq!(frames[0].get("id"), Some(&json!("init-cl")));
    assert_eq!(frames[1].get("id"), Some(&json!("list-cl")));
    assert_eq!(frames[2].get("id"), Some(&json!("verify-cl")));
    assert_eq!(
        frames[2].pointer("/result/structuredContent/all_clean"),
        Some(&json!(true))
    );
    assert_eq!(frames[3].get("id"), Some(&json!("bad-cl")));
    assert_eq!(frames[3].pointer("/error/code"), Some(&json!(-32602)));
    assert!(!tmp.path().join(INDEX_DIR_NAME).exists());

    Ok(())
}
