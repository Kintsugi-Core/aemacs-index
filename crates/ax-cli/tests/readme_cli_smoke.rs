#![forbid(unsafe_code)]
//! Continuous executable-README smoke tests for the `ax` CLI binary.
//!
//! Verifies:
//! 1. All 18 documented CLI interactions against a realistic temporary polyglot fixture workspace.
//! 2. Real Unix subprocess `BrokenPipe` handling on `ax map` when the downstream reader closes
//!    after consuming a single line (`exit 0`, empty `stderr`).
//! 3. Live repository public hygiene verification (and its Python unit test suite when present).

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

#[cfg(unix)]
use std::io::{BufRead as _, BufReader};
#[cfg(unix)]
use std::process::Stdio;

use aemacs_index::engine_version;
use aemacs_index::fs::compute_digests;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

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

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320_u32;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Builds a spec-compliant uncompressed (Stored) ZIP archive in pure safe Rust with zero
/// external archive-writer dependencies.
fn build_stored_zip(entries: &[(&str, &[u8])]) -> TestResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())?;
        let data_len = u32::try_from(data.len())?;
        let local_offset = u32::try_from(out.len())?;
        let crc = crc32_ieee(data);

        // Local file header (30 bytes + filename + stored payload).
        out.extend_from_slice(&0x0403_4B50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory file header (46 bytes + filename).
        central_dir.extend_from_slice(&0x0201_4B50_u32.to_le_bytes());
        central_dir.extend_from_slice(&20_u16.to_le_bytes());
        central_dir.extend_from_slice(&20_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&data_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u16.to_le_bytes());
        central_dir.extend_from_slice(&0_u32.to_le_bytes());
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())?;
    let cd_size = u32::try_from(central_dir.len())?;
    let entry_count = u16::try_from(entries.len())?;
    out.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes).
    out.extend_from_slice(&0x0605_4B50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());

    Ok(out)
}

fn build_minimal_odt_archive() -> TestResult<Vec<u8>> {
    let content_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
  xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text>
    <text:h text:outline-level="1">Architecture</text:h>
    <text:p>Deterministic bounded extraction smoke fixture.</text:p>
  </office:text></office:body>
</office:document-content>"#;

    build_stored_zip(&[
        ("mimetype", b"application/vnd.oasis.opendocument.text"),
        ("content.xml", content_xml),
    ])
}

fn build_smoke_workspace(root: &Path) -> TestResult {
    let lib_rs = concat!(
        "// old comment for scoped replace verification\n",
        "pub mod helper;\n\n",
        "pub struct Order {\n",
        "    pub amount: u64,\n",
        "}\n\n",
        "pub enum OrderError {\n",
        "    Empty,\n",
        "}\n\n",
        "pub fn validate(order: &Order) -> Result<u64, OrderError> {\n",
        "    if order.amount == 0 {\n",
        "        return Err(OrderError::Empty);\n",
        "    }\n",
        "    Ok(helper::compute_fee(order.amount))\n",
        "}\n\n",
        "pub fn settle(order: &Order) -> Result<u64, OrderError> {\n",
        "    let fee = validate(order)?;\n",
        "    Ok(order.amount + fee)\n",
        "}\n\n",
        "pub fn dispatch(order: &Order) -> Result<u64, OrderError> {\n",
        "    settle(order)\n",
        "}\n",
    );
    let helper_rs = concat!(
        "pub fn compute_fee(amount: u64) -> u64 {\n",
        "    amount / 10\n",
        "}\n",
    );
    let ignored_src_rs = "pub const IGNORED_NEEDLE: &str = \"ignored_smoke_token\";\n";
    let scratch_rs = "pub const SCRATCH_DATA: &str = \"scratch_ignored_entry\";\n";
    let gitignore = "scratch/\nsrc/ignored_note.rs\n";
    let notes_md = "# Notes\n\nInitial note entry.\n<!-- PLACEHOLDER -->\n";
    let odt_bytes = build_minimal_odt_archive()?;

    write_rel(root, ".gitignore", gitignore.as_bytes())?;
    write_rel(root, "src/lib.rs", lib_rs.as_bytes())?;
    write_rel(root, "src/helper.rs", helper_rs.as_bytes())?;
    write_rel(root, "src/ignored_note.rs", ignored_src_rs.as_bytes())?;
    write_rel(root, "scratch/temp.rs", scratch_rs.as_bytes())?;
    write_rel(root, "NOTES.md", notes_md.as_bytes())?;
    write_rel(root, "docs/spec.odt", &odt_bytes)?;
    Ok(())
}

fn run_ax_expect_ok(args: &[&str]) -> TestResult<String> {
    let output: Output = Command::new(ax_bin()).args(args).output()?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "ax {args:?} failed with status {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    Ok(stdout)
}

fn verify_discovery_and_read_commands(repo: &str, ws_root: &Path) -> TestResult {
    // 1. ax --version
    let version_out = run_ax_expect_ok(&["--version"])?;
    assert!(
        version_out.contains(engine_version()),
        "expected engine version in --version output, got: {version_out}"
    );

    // 2. ax --help
    let help_out = run_ax_expect_ok(&["--help"])?;
    assert!(help_out.contains("map"));
    assert!(help_out.contains("serve"));

    // 3. ax --repo <ws> map --token-budget 2000 (and with --seed)
    let map_out = run_ax_expect_ok(&["--repo", repo, "map", "--token-budget", "2000"])?;
    assert!(map_out.contains("src/lib.rs"));
    let seeded_map_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "map",
        "--token-budget",
        "2000",
        "--seed",
        "settle",
    ])?;
    assert!(seeded_map_out.contains("settle"));

    // 4. ax --repo <ws> skeleton src/lib.rs
    let skeleton_out = run_ax_expect_ok(&["--repo", repo, "skeleton", "src/lib.rs"])?;
    assert!(skeleton_out.contains("settle"));

    // 5. ax --repo <ws> graph --mode god-nodes --top-k 5
    let graph_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "graph",
        "--mode",
        "god-nodes",
        "--top-k",
        "5",
    ])?;
    assert_ne!(graph_out.trim(), "");

    // 6. ax --repo <ws> slice settle --direction both --max-depth 2 --allow-ast-fallback
    let slice_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "slice",
        "settle",
        "--direction",
        "both",
        "--max-depth",
        "2",
        "--allow-ast-fallback",
    ])?;
    assert!(slice_out.contains("settle"));

    // 7. ax --repo <ws> ast src/lib.rs
    let ast_out = run_ax_expect_ok(&["--repo", repo, "ast", "src/lib.rs"])?;
    assert!(ast_out.contains("Order"));
    assert!(ast_out.contains("settle"));

    // 8. ax --repo <ws> spans src/lib.rs --lines 1:10
    let spans_out = run_ax_expect_ok(&["--repo", repo, "spans", "src/lib.rs", "--lines", "1:10"])?;
    assert!(spans_out.contains("pub struct Order"));

    // 9. ax --repo <ws> list-files
    let list_out = run_ax_expect_ok(&["--repo", repo, "list-files"])?;
    assert!(list_out.contains("src/lib.rs"));
    assert!(!list_out.contains("scratch/temp.rs"));

    // 10. ax --repo <ws> read-many src/lib.rs --token-budget 2048
    let read_many_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "read-many",
        "src/lib.rs",
        "--token-budget",
        "2048",
    ])?;
    assert!(read_many_out.contains("pub fn settle"));

    // 11. ax --repo <ws> --no-ignore search "<pattern>" --include "src/**/*.rs"
    let search_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "--no-ignore",
        "search",
        "ignored_smoke_token",
        "--include",
        "src/**/*.rs",
    ])?;
    assert!(search_out.contains("src/ignored_note.rs"));

    // 12. ax --repo <ws> verify src/lib.rs (bare path -> exit 0) AND src/lib.rs:<blake3_8> (exit 0)
    let lib_bytes = fs::read(ws_root.join("src/lib.rs"))?;
    let digests = compute_digests(&lib_bytes);
    let verify_bare_out = run_ax_expect_ok(&["--repo", repo, "verify", "src/lib.rs"])?;
    assert!(verify_bare_out.contains(&digests.blake3_8));
    let pinned_spec = format!("src/lib.rs:{}", digests.blake3_8);
    let verify_pinned_out = run_ax_expect_ok(&["--repo", repo, "verify", &pinned_spec])?;
    assert!(verify_pinned_out.contains(&digests.blake3_8));

    // 13. ax --repo <ws> inspect-doc docs/spec.odt
    let doc_out = run_ax_expect_ok(&["--repo", repo, "inspect-doc", "docs/spec.odt"])?;
    assert!(doc_out.contains("Architecture"));
    assert!(doc_out.contains("Deterministic bounded extraction smoke fixture."));

    Ok(())
}

fn verify_mutation_dry_run_commands(repo: &str, ws_root: &Path) -> TestResult {
    // 14. ax --repo <ws> refactor --lang rust --path "src/**/*.rs" --rules-json '[...]' --dry-run
    let rules_json = r#"[{"id":"rename-fee","pattern":"(identifier) @id","pattern_mode":"tree_sitter_query","rewrite":"compute_total_fee","constraints":[{"kind":"regex","metavariable":"id","pattern":"^compute_fee$"}]}]"#;
    let refactor_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "refactor",
        "--lang",
        "rust",
        "--path",
        "src/**/*.rs",
        "--rules-json",
        rules_json,
        "--dry-run",
    ])?;
    assert!(refactor_out.contains("compute_total_fee"));

    // 15. ax --repo <ws> replace --path src/lib.rs --scope comments --search "old" --replacement "new" --dry-run
    let replace_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "replace",
        "--path",
        "src/lib.rs",
        "--scope",
        "comments",
        "--search",
        "old",
        "--replacement",
        "new",
        "--dry-run",
    ])?;
    assert!(replace_out.contains("new"));

    // 16. ax --repo <ws> write src/new.rs --content "pub fn x() {}\n" --mode create-new --dry-run
    let write_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "write",
        "src/new.rs",
        "--content",
        "pub fn x() {}\n",
        "--mode",
        "create-new",
        "--dry-run",
    ])?;
    assert!(write_out.contains("src/new.rs"));
    assert!(
        !ws_root.join("src/new.rs").exists(),
        "--dry-run must not write src/new.rs to disk"
    );

    // 17. ax --repo <ws> inject NOTES.md --format markdown --heading "Notes" --action append-body --content "Added" --dry-run
    let inject_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "inject",
        "NOTES.md",
        "--format",
        "markdown",
        "--heading",
        "Notes",
        "--action",
        "append-body",
        "--content",
        "Added",
        "--dry-run",
    ])?;
    assert!(inject_out.contains("Added"));

    // 18. ax --repo <ws> batch --steps-json '[...]' --dry-run
    let steps_json = r#"[{"step_id":"preview_create","tool":"write_file","arguments":{"path":"src/batch_preview.rs","content":"pub fn preview() {}\n","mode":"create_new"}}]"#;
    let batch_out = run_ax_expect_ok(&[
        "--repo",
        repo,
        "batch",
        "--steps-json",
        steps_json,
        "--dry-run",
    ])?;
    assert!(batch_out.contains("preview_create"));
    assert!(
        !ws_root.join("src/batch_preview.rs").exists(),
        "--dry-run batch must not write src/batch_preview.rs to disk"
    );

    Ok(())
}

#[test]
fn readme_18_cli_commands_smoke() -> TestResult {
    let ws = tempfile::tempdir()?;
    build_smoke_workspace(ws.path())?;
    let repo = ws.path().to_string_lossy().into_owned();

    verify_discovery_and_read_commands(&repo, ws.path())?;
    verify_mutation_dry_run_commands(&repo, ws.path())?;

    // Agent system-prompt setup (`ax instructions` & `ax prompt` alias, workspace-free).
    let instructions_md = run_ax_expect_ok(&["instructions"])?;
    assert!(instructions_md.contains("Mandatory `aemacs-index` (`ax`) MCP"));
    let prompt_alias_md = run_ax_expect_ok(&["prompt", "--shell-tools", "modern-rust"])?;
    assert!(prompt_alias_md.contains("legacy POSIX tools"));

    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_subprocess_broken_pipe_exits_zero_with_empty_stderr() -> TestResult {
    let ws = tempfile::tempdir()?;
    let mut lib_rs = String::new();
    for module_idx in 0..28_u32 {
        let _ = writeln!(lib_rs, "pub mod mod_{module_idx:02};");
        let mut mod_src = String::new();
        for fn_idx in 0..6_u32 {
            let _ = writeln!(
                mod_src,
                "pub fn compute_module_{module_idx:02}_step_{fn_idx:02}(input: u64) -> u64 {{ input + {} }}",
                module_idx * 10 + fn_idx
            );
        }
        write_rel(
            ws.path(),
            &format!("src/mod_{module_idx:02}.rs"),
            mod_src.as_bytes(),
        )?;
    }
    write_rel(ws.path(), "src/lib.rs", lib_rs.as_bytes())?;

    let repo = ws.path().to_string_lossy().into_owned();

    // Confirm the map output spans at least 60 lines before testing early pipe closure.
    let full_map = run_ax_expect_ok(&["--repo", &repo, "map", "--token-budget", "4000"])?;
    let line_count = full_map.lines().count();
    assert!(
        line_count >= 60,
        "expected >= 60 map output lines to exercise BrokenPipe cleanly, got {line_count}"
    );

    let mut child = Command::new(ax_bin())
        .args(["--repo", &repo, "map", "--token-budget", "4000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let child_stdout = child
        .stdout
        .take()
        .ok_or("expected piped stdout on child ax process")?;
    let mut reader = BufReader::new(child_stdout);
    let mut first_line = String::new();
    let read_bytes = reader.read_line(&mut first_line)?;
    assert!(read_bytes > 0, "expected at least one line from ax map");
    drop(reader);

    let output = child.wait_with_output()?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected ax map to exit 0 silently on BrokenPipe, got {:?} (stderr: {})",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stderr,
        b"",
        "expected empty stderr on BrokenPipe, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(())
}

fn command_available(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

#[test]
fn live_repository_public_hygiene_and_python_suite_pass() -> TestResult {
    if !command_available("python3") || !command_available("git") {
        return Ok(());
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let hygiene_script = repo_root.join("scripts/check_public_hygiene.py");
    assert!(
        hygiene_script.is_file(),
        "expected public hygiene auditor script at {}",
        hygiene_script.display()
    );

    let hygiene_out = Command::new("python3")
        .arg(&hygiene_script)
        .current_dir(&repo_root)
        .output()?;
    assert_eq!(
        hygiene_out.status.code(),
        Some(0),
        "check_public_hygiene.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&hygiene_out.stdout),
        String::from_utf8_lossy(&hygiene_out.stderr)
    );

    let python_test_suite = repo_root.join("scripts/test_check_public_hygiene.py");
    assert!(
        python_test_suite.is_file(),
        "expected public hygiene unit test suite at {}",
        python_test_suite.display()
    );
    let unittest_out = Command::new("python3")
        .args(["-m", "unittest", "scripts/test_check_public_hygiene.py"])
        .current_dir(&repo_root)
        .output()?;
    assert_eq!(
        unittest_out.status.code(),
        Some(0),
        "python3 -m unittest scripts/test_check_public_hygiene.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&unittest_out.stdout),
        String::from_utf8_lossy(&unittest_out.stderr)
    );

    Ok(())
}
