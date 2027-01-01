#![forbid(unsafe_code)]
// Binary crates enforce `unreachable_pub = "deny"`, which conflicts with
// `clippy::redundant_pub_crate` on internal submodules (`cli`, `mcp`).
#![allow(clippy::redundant_pub_crate)]
//! `ax` — Standalone `CLI` and `FD 1`-pure Model Context Protocol (`MCP`) server
//! for `aemacs-index`.

mod cli;
mod mcp;

use std::io;

use clap::Parser as _;

fn main() {
    let exit_code = match cli::Cli::try_parse() {
        Ok(parsed) => cli::run(parsed),
        Err(err) => {
            let stdout = io::stdout();
            let stderr = io::stderr();
            let mut out_lock = stdout.lock();
            let mut err_lock = stderr.lock();
            handle_clap_error(&err, &mut out_lock, &mut err_lock)
        }
    };
    std::process::exit(exit_code);
}

fn handle_clap_error<W1: io::Write, W2: io::Write>(
    err: &clap::Error,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    let rendered = err.render().to_string();
    if err.use_stderr() {
        let _ = stderr.write_all(rendered.as_bytes());
        let _ = stderr.flush();
        2
    } else {
        match cli::write_cli_stdout_pipe_safe(stdout, &rendered, false) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Write};
    use std::path::Path;

    use aemacs_index::fs::compute_digests;
    use aemacs_index::{AxError, AxToolRegistry, LspTrustMode, WorkspaceContext};
    use clap::Parser as _;
    use clap::error::ErrorKind;
    use serde_json::{Value, json};

    use crate::cli::{self, Cli, Commands};
    use crate::{handle_clap_error, mcp};

    struct CliRunOutput {
        exit_code: i32,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }

    fn run_cli(repo: &Path, args: &[&str]) -> Result<CliRunOutput, Box<dyn std::error::Error>> {
        let repo_str = repo.to_str().ok_or("non-utf8 tempdir path")?;
        let mut cmd_tokens = vec!["ax", "--repo", repo_str];
        cmd_tokens.extend_from_slice(args);
        let parsed = Cli::try_parse_from(cmd_tokens)?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit_code = cli::run_with_io(parsed, &mut stdout, &mut stderr);
        Ok(CliRunOutput {
            exit_code,
            stdout,
            stderr,
        })
    }

    #[test]
    fn version_and_help_parse_without_workspace_or_threads() {
        let ver_err = Cli::try_parse_from(["ax", "--version"]).err();
        assert_eq!(ver_err.map(|e| e.kind()), Some(ErrorKind::DisplayVersion));

        let help_err = Cli::try_parse_from(["ax", "--help"]).err();
        assert_eq!(help_err.map(|e| e.kind()), Some(ErrorKind::DisplayHelp));
    }

    #[test]
    fn cli_read_subcommands_no_ignore_timings_and_verify_exit_4()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::create_dir_all(root.join("docs"))?;
        std::fs::write(root.join(".gitignore"), "docs/\n")?;
        let lib_src = "// old comment\npub fn compute(x: u32) -> u32 {\n    x + 1\n}\n";
        std::fs::write(root.join("src/lib.rs"), lib_src)?;
        std::fs::write(root.join("docs/notes.md"), "# Notes\n\n<!-- SLOT -->\n")?;
        let lib_hash = compute_digests(lib_src.as_bytes()).blake3_8;

        // list-files respects .gitignore by default; --timings emits JSONL strictly on FD 2.
        let listed = run_cli(root, &["--json", "--timings", "list-files"])?;
        assert_eq!(listed.exit_code, 0);
        let listed_json: Value = serde_json::from_slice(&listed.stdout)?;
        let entries = listed_json["entries"]
            .as_array()
            .ok_or("expected entries array")?;
        assert!(!entries.iter().any(|e| e["path"] == json!("docs/notes.md")));

        let stderr_str = String::from_utf8(listed.stderr)?;
        let timing_lines: Vec<Value> = stderr_str
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        assert!(
            timing_lines
                .iter()
                .any(|t| t["phase"] == json!("context_open"))
        );
        assert!(
            timing_lines
                .iter()
                .any(|t| t["phase"] == json!("tool_execute"))
        );

        // --no-ignore includes .gitignored docs/notes.md
        let listed_all = run_cli(root, &["--json", "--no-ignore", "list-files"])?;
        assert_eq!(listed_all.exit_code, 0);
        let listed_all_json: Value = serde_json::from_slice(&listed_all.stdout)?;
        let all_entries = listed_all_json["entries"]
            .as_array()
            .ok_or("expected entries array")?;
        assert!(
            all_entries
                .iter()
                .any(|e| e["path"] == json!("docs/notes.md"))
        );

        // skeleton, ast, spans, read-many, search, inspect-doc (invalid extension -> exit 2)
        assert_eq!(
            run_cli(root, &["--json", "skeleton", "src/lib.rs"])?.exit_code,
            0
        );
        assert_eq!(
            run_cli(root, &["--json", "ast", "src/lib.rs"])?.exit_code,
            0
        );
        assert_eq!(
            run_cli(root, &["--json", "spans", "src/lib.rs", "--lines", "1:3"])?.exit_code,
            0
        );
        assert_eq!(
            run_cli(root, &["--json", "read-many", "src/lib.rs"])?.exit_code,
            0
        );
        assert_eq!(
            run_cli(root, &["--json", "search", "compute"])?.exit_code,
            0
        );
        assert_eq!(
            run_cli(root, &["--json", "inspect-doc", "src/lib.rs"])?.exit_code,
            2
        );

        // verify: clean -> exit 0; drifted -> exit 4!
        let clean_target = format!("src/lib.rs:{lib_hash}");
        assert_eq!(
            run_cli(root, &["--json", "verify", &clean_target])?.exit_code,
            0
        );

        let drifted = run_cli(root, &["--json", "verify", "src/lib.rs:00000000"])?;
        assert_eq!(drifted.exit_code, 4);
        let drift_json: Value = serde_json::from_slice(&drifted.stdout)?;
        assert_eq!(drift_json["all_clean"], json!(false));
        Ok(())
    }

    #[test]
    fn cli_mutations_unknown_key_exit_2_and_batch_work() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(
            root.join("src/lib.rs"),
            "// old note\npub fn alpha() -> u32 {\n    1\n}\n",
        )?;
        std::fs::write(root.join("README.md"), "# Doc\n\n<!-- SLOT -->\n")?;

        // Unknown JSON key dryRun -> exit 2 with 0 disk writes and diagnostics on FD 2
        let bad = run_cli(
            root,
            &[
                "write",
                "--input-json",
                r#"{"path":"src/ghost.rs","content":"fn g(){}","mode":"create_new","dryRun":true}"#,
            ],
        )?;
        assert_eq!(bad.exit_code, 2);
        assert_eq!(bad.stdout, b"");
        assert_ne!(bad.stderr, b"");
        assert!(!root.join("src/ghost.rs").exists());

        // write, replace, inject, refactor, batch
        assert_eq!(
            run_cli(
                root,
                &[
                    "--json",
                    "write",
                    "src/extra.rs",
                    "--content",
                    "pub fn extra() -> u32 { 2 }\n",
                    "--mode",
                    "create_new",
                ],
            )?
            .exit_code,
            0
        );

        assert_eq!(
            run_cli(
                root,
                &[
                    "--json",
                    "replace",
                    "--path",
                    "src/lib.rs",
                    "--scope",
                    "comments",
                    "--search",
                    "old",
                    "--replacement",
                    "new",
                ],
            )?
            .exit_code,
            0
        );
        assert!(std::fs::read_to_string(root.join("src/lib.rs"))?.contains("// new note"));

        assert_eq!(
            run_cli(
                root,
                &[
                    "--json",
                    "inject",
                    "README.md",
                    "--placeholder",
                    "<!-- SLOT -->",
                    "--content",
                    "Injected body",
                ],
            )?
            .exit_code,
            0
        );
        assert!(std::fs::read_to_string(root.join("README.md"))?.contains("Injected body"));
        Ok(())
    }

    #[test]
    fn cli_refactor_and_batch_work() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(
            root.join("src/lib.rs"),
            "pub fn alpha() -> u32 {\n    1\n}\n",
        )?;

        let rules_json = r#"[{"id":"rename-alpha","pattern":"(identifier) @id","pattern_mode":"tree_sitter_query","rewrite":"beta","constraints":[{"kind":"regex","metavariable":"id","pattern":"^alpha$"}]}]"#;
        let refac = run_cli(
            root,
            &[
                "--json",
                "refactor",
                "--lang",
                "rust",
                "--path",
                "src/lib.rs",
                "--rules-json",
                rules_json,
                "--dry-run",
            ],
        )?;
        assert_eq!(refac.exit_code, 0);
        let refac_json: Value = serde_json::from_slice(&refac.stdout)?;
        assert_eq!(refac_json["total_replacements"], json!(1));

        let batch_payload = serde_json::to_string(&json!({
            "dry_run": false,
            "steps": [
                {
                    "step_id": "b1",
                    "tool": "write_file",
                    "arguments": {
                        "path": "src/batch_out.rs",
                        "content": "pub const BATCH: u32 = 1;\n",
                        "mode": "create_new"
                    }
                }
            ]
        }))?;
        assert_eq!(
            run_cli(root, &["--json", "batch", "--input-json", &batch_payload])?.exit_code,
            0
        );
        assert!(root.join("src/batch_out.rs").exists());
        Ok(())
    }

    #[test]
    fn cli_serve_flags_and_mcp_end_to_end() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(root.join("src/main.rs"), "fn main() {}\n")?;

        let root_str = root.to_str().ok_or("non-utf8 tempdir path")?;
        let parsed = Cli::try_parse_from([
            "ax",
            "serve",
            "--mcp",
            "--default-slice-budget",
            "2300",
            "--repo",
            root_str,
            "--lsp-trust",
            "trusted",
            "--sandboxed",
        ])?;

        let Commands::Serve(serve_args) = parsed.command else {
            return Err("expected Serve subcommand".into());
        };
        assert!(serve_args.mcp);
        assert_eq!(serve_args.default_slice_budget, Some(2_300));
        assert_eq!(
            LspTrustMode::from(parsed.trust.lsp_trust),
            LspTrustMode::Trusted
        );
        assert!(parsed.trust.sandboxed);

        let ctx = WorkspaceContext::builder(
            parsed
                .repo
                .as_deref()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
        .with_lsp_trust(parsed.trust.lsp_trust.into())
        .with_sandboxed(parsed.trust.sandboxed)
        .build()?;
        let registry = AxToolRegistry::default();

        let wire_in = format!(
            "{}\n{}\n{}\n",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_files", "arguments": {}}}),
        );
        let mut wire_out = Vec::new();
        mcp::serve_mcp_io(
            &ctx,
            &registry,
            Cursor::new(wire_in.as_bytes()),
            &mut wire_out,
        )?;

        let out_str = String::from_utf8(wire_out)?;
        let frames: Vec<Value> = out_str
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(frames.len(), 3);
        assert_eq!(
            frames[1]["result"]["tools"].as_array().map(Vec::len),
            Some(16)
        );
        assert_eq!(frames[2]["result"]["isError"], json!(false));
        Ok(())
    }

    fn create_wave2_fixture() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(
            root.join("src/model.rs"),
            r"pub struct Account {
    pub id: u64,
}

pub fn load_account(id: u64) -> Account {
    Account { id }
}
",
        )?;
        std::fs::write(
            root.join("src/service.rs"),
            r"use crate::model::{Account, load_account};

pub fn process_account(id: u64) -> u64 {
    let acc = load_account(id);
    validate_account(&acc)
}

fn validate_account(acc: &Account) -> u64 {
    acc.id + 1
}
",
        )?;
        Ok(tmp)
    }

    #[test]
    fn cli_and_mcp_wave2_map_two_zone_and_json_parity() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_wave2_fixture()?;
        let root = tmp.path();

        let map_text = run_cli(root, &["map", "--token-budget", "2000"])?;
        assert_eq!(map_text.exit_code, 0);
        let rendered_text = String::from_utf8(map_text.stdout)?;
        assert!(rendered_text.starts_with("=== [ZONE_A: STATIC_REPOSITORY_BACKBONE] ===\n"));
        assert!(rendered_text.contains("=== [ZONE_B: DYNAMIC_TASK_FOCUS] ===\n"));

        let map_json_a = run_cli(
            root,
            &[
                "--json",
                "map",
                "--token-budget",
                "2000",
                "--seed",
                "process_account=2.0",
            ],
        )?;
        assert_eq!(map_json_a.exit_code, 0);
        let json_a: Value = serde_json::from_slice(&map_json_a.stdout)?;

        let map_json_b = run_cli(
            root,
            &[
                "--json",
                "map",
                "--token-budget",
                "2000",
                "--seed",
                "load_account=3.0",
            ],
        )?;
        assert_eq!(map_json_b.exit_code, 0);
        let json_b: Value = serde_json::from_slice(&map_json_b.stdout)?;

        assert_eq!(json_a["zone_a_text"], json_b["zone_a_text"]);
        assert_eq!(json_a["zone_a_blake3_8"], json_b["zone_a_blake3_8"]);
        assert!(
            json_a["snapshot_id"]
                .as_str()
                .is_some_and(|s| s.starts_with("gen_"))
        );

        let ctx = WorkspaceContext::open(root)?;
        let registry = AxToolRegistry::wave2();
        let wire_in = format!(
            "{}\n{}\n",
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "repo_map", "arguments": {"token_budget": 1500, "frozen_snapshot": true}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "symbol_graph_query", "arguments": {"query": {"mode": "god_nodes", "top_k": 3}, "frozen_snapshot": true}}}),
        );
        let mut wire_out = Vec::new();
        mcp::serve_mcp_io(
            &ctx,
            &registry,
            Cursor::new(wire_in.as_bytes()),
            &mut wire_out,
        )?;
        let frames: Vec<Value> = String::from_utf8(wire_out)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0]["result"]["isError"], json!(false));
        assert!(
            frames[0]["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|t| t.starts_with("=== [ZONE_A: STATIC_REPOSITORY_BACKBONE] ===\n"))
        );
        assert_eq!(frames[1]["result"]["isError"], json!(false));
        assert!(
            frames[1]["result"]["structuredContent"]["nodes"]
                .as_array()
                .is_some_and(|n| !n.is_empty())
        );

        Ok(())
    }

    #[test]
    fn cli_wave2_graph_four_modes_are_byte_identically_repeatable()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_wave2_fixture()?;
        let root = tmp.path();

        let sp_args = [
            "--json",
            "graph",
            "--mode",
            "shortest-path",
            "--from",
            "process_account",
            "--to",
            "Account",
        ];
        let sp1 = run_cli(root, &sp_args)?;
        let sp2 = run_cli(root, &sp_args)?;
        assert_eq!(sp1.exit_code, 0);
        assert_eq!(sp1.stdout, sp2.stdout);
        let sp_json: Value = serde_json::from_slice(&sp1.stdout)?;
        assert!(sp_json["nodes"].as_array().is_some_and(|a| a.len() >= 2));

        let nb_args = [
            "--json",
            "graph",
            "--mode",
            "neighbors",
            "--symbol",
            "process_account",
            "--direction",
            "outgoing",
            "--depth",
            "2",
        ];
        let nb1 = run_cli(root, &nb_args)?;
        let nb2 = run_cli(root, &nb_args)?;
        assert_eq!(nb1.exit_code, 0);
        assert_eq!(nb1.stdout, nb2.stdout);
        let nb_json: Value = serde_json::from_slice(&nb1.stdout)?;
        assert!(nb_json["nodes"].as_array().is_some_and(|a| !a.is_empty()));

        let gods_args = ["--json", "graph", "--mode", "god-nodes", "--top-k", "5"];
        let gods1 = run_cli(root, &gods_args)?;
        let gods2 = run_cli(root, &gods_args)?;
        assert_eq!(gods1.exit_code, 0);
        assert_eq!(gods1.stdout, gods2.stdout);
        let gods_json: Value = serde_json::from_slice(&gods1.stdout)?;
        assert!(gods_json["nodes"].as_array().is_some_and(|a| !a.is_empty()));
        assert!(gods_json["nodes"][0]["raw_in_deg"].is_u64());
        assert!(gods_json["nodes"][0]["raw_out_deg"].is_u64());

        let comm_by_sym = run_cli(
            root,
            &[
                "--json",
                "graph",
                "--mode",
                "community",
                "--target",
                "process_account",
            ],
        )?;
        assert_eq!(comm_by_sym.exit_code, 0);
        let comm_json: Value = serde_json::from_slice(&comm_by_sym.stdout)?;
        let cid_str = comm_json["communities"][0]["id"]
            .as_u64()
            .ok_or("expected numeric community id")?
            .to_string();
        let comm_by_id = run_cli(
            root,
            &[
                "--json",
                "graph",
                "--mode",
                "community",
                "--target",
                &cid_str,
            ],
        )?;
        assert_eq!(comm_by_id.exit_code, 0);
        assert_eq!(comm_by_sym.stdout, comm_by_id.stdout);

        Ok(())
    }

    #[test]
    fn cli_wave3_slice_validation_fallback_and_trust_flags()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_wave2_fixture()?;
        let root = tmp.path();
        let root_str = root.to_str().ok_or("non-utf8 tempdir path")?;

        // Global --lsp-trust and --sandboxed flags parse on `ax slice`.
        let parsed = Cli::try_parse_from([
            "ax",
            "--repo",
            root_str,
            "--lsp-trust=trusted",
            "--sandboxed",
            "slice",
            "process_account",
            "--direction",
            "outgoing",
            "--max-depth",
            "2",
            "--allow-ast-fallback",
        ])?;
        assert_eq!(
            LspTrustMode::from(parsed.trust.lsp_trust),
            LspTrustMode::Trusted
        );
        assert!(parsed.trust.sandboxed);

        // max_depth = 0 and 7 fail closed with exit 2.
        for bad_depth in ["0", "7"] {
            let bad = run_cli(
                root,
                &[
                    "--json",
                    "slice",
                    "process_account",
                    "--max-depth",
                    bad_depth,
                    "--allow-ast-fallback",
                ],
            )?;
            assert_eq!(bad.exit_code, 2);
            let err_json: Value = serde_json::from_slice(&bad.stderr)?;
            assert_eq!(err_json["code"], json!("AX_ERR_SCHEMA_VALIDATION"));
        }

        // Forced SCIP backend with no .scip file fails closed with exit 7 when allow_ast_fallback is false.
        let missing_backend = run_cli(
            root,
            &[
                "--json",
                "slice",
                "process_account",
                "--backend",
                "scip",
                "--max-depth",
                "2",
            ],
        )?;
        assert_eq!(missing_backend.exit_code, 7);
        let err_json: Value = serde_json::from_slice(&missing_backend.stderr)?;
        assert_eq!(err_json["code"], json!("AX_ERR_SEMANTIC_UNAVAILABLE"));

        // With --allow-ast-fallback, degraded AST_EXTRACTED slicing succeeds on CLI.
        let ok_cli = run_cli(
            root,
            &[
                "--json",
                "slice",
                "process_account",
                "--backend",
                "scip",
                "--direction",
                "outgoing",
                "--max-depth",
                "2",
                "--allow-ast-fallback",
            ],
        )?;
        assert_eq!(ok_cli.exit_code, 0);
        let slice_json: Value = serde_json::from_slice(&ok_cli.stdout)?;
        assert_eq!(slice_json["resolved_backend"], json!("ast_fallback"));
        assert_eq!(slice_json["provenance_tier"], json!("AST_EXTRACTED"));
        assert_eq!(slice_json["degraded_provenance"], json!(true));
        Ok(())
    }

    #[test]
    fn mcp_wave3_tools_list_exposes_16_and_executes_code_slice()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = create_wave2_fixture()?;
        let ctx = WorkspaceContext::open(tmp.path())?;
        let registry = AxToolRegistry::default();
        let wire_in = format!(
            "{}\n{}\n",
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "code_slice",
                    "arguments": {
                        "symbol": "process_account",
                        "direction": "outgoing",
                        "max_depth": 2,
                        "backend_preference": "scip",
                        "allow_ast_fallback": true
                    }
                }
            }),
        );
        let mut wire_out = Vec::new();
        mcp::serve_mcp_io(
            &ctx,
            &registry,
            Cursor::new(wire_in.as_bytes()),
            &mut wire_out,
        )?;
        let frames: Vec<Value> = String::from_utf8(wire_out)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(frames.len(), 2);
        assert_eq!(
            frames[0]["result"]["tools"].as_array().map(Vec::len),
            Some(16)
        );
        assert_eq!(frames[1]["result"]["isError"], json!(false));
        assert_eq!(
            frames[1]["result"]["structuredContent"]["degraded_provenance"],
            json!(true)
        );
        Ok(())
    }

    struct FailingWriter {
        kind: io::ErrorKind,
        fail_on_flush_only: bool,
    }

    impl FailingWriter {
        const fn on_write(kind: io::ErrorKind) -> Self {
            Self {
                kind,
                fail_on_flush_only: false,
            }
        }

        const fn on_flush(kind: io::ErrorKind) -> Self {
            Self {
                kind,
                fail_on_flush_only: true,
            }
        }
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_on_flush_only {
                Ok(buf.len())
            } else {
                Err(io::Error::new(self.kind, "simulated write error"))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.kind, "simulated flush error"))
        }
    }

    #[test]
    fn cli_verify_three_form_grammar_and_validation() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let manifest = "[package]\nname = \"sample\"\nversion = \"0.1.0\"\n";
        std::fs::write(root.join("Cargo.toml"), manifest)?;
        let expected_digests = compute_digests(manifest.as_bytes());

        // Help text documents all three target forms.
        let help_err = Cli::try_parse_from(["ax", "verify", "--help"])
            .err()
            .ok_or("expected clap help error")?;
        let help_text = help_err.render().to_string();
        assert!(help_text.contains("PATH"));
        assert!(help_text.contains("PATH:BLAKE3_8"));
        assert!(help_text.contains("PATH:blake3=H[,sha256=H]"));

        // Form 1: bare existing path -> exit 0, status NEW, fresh dual digests.
        let bare_ok = run_cli(root, &["--json", "verify", "Cargo.toml"])?;
        assert_eq!(bare_ok.exit_code, 0);
        assert_eq!(bare_ok.stderr, b"");
        let bare_json: Value = serde_json::from_slice(&bare_ok.stdout)?;
        assert_eq!(bare_json["all_clean"], json!(true));
        let results = bare_json["results"]
            .as_array()
            .ok_or("expected results array")?;
        let first = results.first().ok_or("expected one verify entry")?;
        assert_eq!(first["status"], json!("NEW"));
        assert_eq!(first["actual_blake3_8"], json!(expected_digests.blake3_8));
        assert_eq!(first["actual_sha256_8"], json!(expected_digests.sha256_8));

        // Form 1: bare missing path -> exit 4, status MISSING, all_clean false.
        let bare_missing = run_cli(root, &["--json", "verify", "missing.rs"])?;
        assert_eq!(bare_missing.exit_code, 4);
        let missing_json: Value = serde_json::from_slice(&bare_missing.stdout)?;
        assert_eq!(missing_json["all_clean"], json!(false));
        let missing_first = missing_json["results"]
            .as_array()
            .and_then(|arr| arr.first())
            .ok_or("expected missing verify entry")?;
        assert_eq!(missing_first["status"], json!("MISSING"));

        // Form 1: workspace escape fails closed with exit 3.
        let escaped = run_cli(root, &["--json", "verify", "../outside.rs"])?;
        assert_eq!(escaped.exit_code, 3);

        // Form 2 & Form 3: valid positional shorthand and keyed dual-digest form.
        let pos_target = format!("Cargo.toml: {} ", expected_digests.blake3_8);
        assert_eq!(
            run_cli(root, &["--json", "verify", &pos_target])?.exit_code,
            0
        );
        let keyed_target = format!(
            "Cargo.toml:blake3={},sha256={}",
            expected_digests.blake3_8, expected_digests.sha256_8
        );
        assert_eq!(
            run_cli(root, &["--json", "verify", &keyed_target])?.exit_code,
            0
        );

        // Malformed verify target tokens fail closed with exit 2.
        for bad_target in [
            "",
            "   ",
            "Cargo.toml:",
            "Cargo.toml:   ",
            ":abcd1234",
            " :abcd1234",
            "Cargo.toml:blake3=",
            "Cargo.toml:blake3=   ",
            "Cargo.toml:md5=1234",
            "Cargo.toml:blake3=abcd1234,",
            "Cargo.toml:,blake3=abcd1234",
            "Cargo.toml:blake3=abcd1234,foo",
        ] {
            let bad = run_cli(root, &["--json", "verify", bad_target])?;
            assert_eq!(
                bad.exit_code, 2,
                "expected exit 2 for target {bad_target:?}"
            );
            let err_json: Value = serde_json::from_slice(&bad.stderr)?;
            assert_eq!(err_json["code"], json!("AX_ERR_SCHEMA_VALIDATION"));
        }
        Ok(())
    }

    #[test]
    fn cli_broken_pipe_is_silent_and_preserves_exit_codes() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n")?;
        let repo_str = root.to_str().ok_or("non-utf8 tempdir path")?;

        // Text and --json modes exit 0 silently on BrokenPipe (both write and flush failure).
        for args in [
            vec!["ax", "--repo", repo_str, "list-files"],
            vec!["ax", "--repo", repo_str, "--json", "list-files"],
            vec!["ax", "--repo", repo_str, "verify", "Cargo.toml"],
            vec!["ax", "--repo", repo_str, "--json", "verify", "Cargo.toml"],
        ] {
            for mut broken_stdout in [
                FailingWriter::on_write(io::ErrorKind::BrokenPipe),
                FailingWriter::on_flush(io::ErrorKind::BrokenPipe),
            ] {
                let parsed = Cli::try_parse_from(&args)?;
                let mut stderr = Vec::new();
                let code = cli::run_with_io(parsed, &mut broken_stdout, &mut stderr);
                assert_eq!(code, 0, "expected silent exit 0 for {args:?}");
                assert!(stderr.is_empty(), "expected empty stderr for {args:?}");
            }
        }

        // Stale verify piped to closed reader preserves semantic exit 4 silently.
        for args in [
            vec!["ax", "--repo", repo_str, "verify", "Cargo.toml:00000000"],
            vec![
                "ax",
                "--repo",
                repo_str,
                "--json",
                "verify",
                "Cargo.toml:00000000",
            ],
            vec!["ax", "--repo", repo_str, "verify", "missing.rs"],
            vec!["ax", "--repo", repo_str, "--json", "verify", "missing.rs"],
        ] {
            let parsed = Cli::try_parse_from(&args)?;
            let mut broken_stdout = FailingWriter::on_write(io::ErrorKind::BrokenPipe);
            let mut stderr = Vec::new();
            let code = cli::run_with_io(parsed, &mut broken_stdout, &mut stderr);
            assert_eq!(code, 4, "expected semantic exit 4 for {args:?}");
            assert!(stderr.is_empty(), "expected empty stderr for {args:?}");
        }

        // Non-BrokenPipe stdout I/O errors fail closed with exit 1 and stderr diagnostics
        // in both human-text and --json modes.
        for kind in [
            io::ErrorKind::WriteZero,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Other,
        ] {
            let parsed_json =
                Cli::try_parse_from(["ax", "--repo", repo_str, "--json", "list-files"])?;
            let mut failing_stdout = FailingWriter::on_write(kind);
            let mut stderr = Vec::new();
            let code = cli::run_with_io(parsed_json, &mut failing_stdout, &mut stderr);
            assert_eq!(code, 1, "expected exit 1 for {kind:?} (--json)");
            let err_json: Value = serde_json::from_slice(&stderr)?;
            assert_eq!(err_json["code"], json!("AX_ERR_INTERNAL"));
        }
        let parsed_text = Cli::try_parse_from(["ax", "--repo", repo_str, "list-files"])?;
        let mut denied_text_stdout = FailingWriter::on_write(io::ErrorKind::PermissionDenied);
        let mut text_stderr = Vec::new();
        let text_code = cli::run_with_io(parsed_text, &mut denied_text_stdout, &mut text_stderr);
        assert_eq!(text_code, 1, "expected exit 1 for PermissionDenied (text)");
        assert_ne!(
            text_stderr, b"",
            "expected non-empty stderr for PermissionDenied (text)"
        );
        Ok(())
    }

    #[test]
    fn clap_help_version_broken_pipe_and_mcp_fail_closed_isolation()
    -> Result<(), Box<dyn std::error::Error>> {
        // --help and --version exit 0 silently on BrokenPipe, and exit 1 on other I/O errors.
        for flag in ["--help", "--version"] {
            let err = Cli::try_parse_from(["ax", flag])
                .err()
                .ok_or("expected clap display error")?;

            let mut broken_out = FailingWriter::on_write(io::ErrorKind::BrokenPipe);
            let mut stderr = Vec::new();
            assert_eq!(handle_clap_error(&err, &mut broken_out, &mut stderr), 0);
            assert_eq!(stderr, b"");

            let mut flush_broken_out = FailingWriter::on_flush(io::ErrorKind::BrokenPipe);
            let mut stderr_flush = Vec::new();
            assert_eq!(
                handle_clap_error(&err, &mut flush_broken_out, &mut stderr_flush),
                0
            );
            assert_eq!(stderr_flush, b"");

            let mut denied_out = FailingWriter::on_write(io::ErrorKind::PermissionDenied);
            let mut stderr_denied = Vec::new();
            assert_eq!(
                handle_clap_error(&err, &mut denied_out, &mut stderr_denied),
                1
            );
        }

        // Usage error writes to stderr and exits 2 even if stderr itself hits BrokenPipe.
        let usage_err = Cli::try_parse_from(["ax", "--definitely-not-a-flag"])
            .err()
            .ok_or("expected clap usage error")?;
        assert!(usage_err.use_stderr());
        let mut stdout = Vec::new();
        let mut broken_err = FailingWriter::on_write(io::ErrorKind::BrokenPipe);
        assert_eq!(
            handle_clap_error(&usage_err, &mut stdout, &mut broken_err),
            2
        );
        assert_eq!(stdout, b"");

        // MCP transport MUST remain fail-closed on BrokenPipe (CLI-only isolation).
        let tmp = tempfile::tempdir()?;
        let ctx = WorkspaceContext::open(tmp.path())?;
        let registry = AxToolRegistry::default();
        let ping = format!("{}\n", json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}));
        let mut broken_mcp_out = FailingWriter::on_write(io::ErrorKind::BrokenPipe);
        let mcp_res = mcp::serve_mcp_io(
            &ctx,
            &registry,
            Cursor::new(ping.as_bytes()),
            &mut broken_mcp_out,
        );
        assert!(matches!(
            mcp_res,
            Err(AxError::InternalIoOrIndexError { .. })
        ));
        Ok(())
    }

    #[test]
    fn cli_instructions_profiles_alias_json_validation_and_broken_pipe()
    -> Result<(), Box<dyn std::error::Error>> {
        // Must succeed even when `--repo` points to a nonexistent path (workspace-free command).
        let missing_dir = Path::new("/nonexistent/ax-instructions-workspace-free-test");
        let default_out = run_cli(missing_dir, &["instructions"])?;
        assert_eq!(default_out.exit_code, 0);
        assert_eq!(default_out.stderr, b"");
        let default_md = String::from_utf8(default_out.stdout)?;
        assert!(
            default_md.contains("Mandatory `aemacs-index` (`ax`) MCP & Shell Tooling Standard")
        );
        assert!(default_md.contains("both Git repositories and non-Git directories"));
        assert!(default_md.contains("Fail-Closed LSP Rule:"));
        assert!(default_md.contains("\n   Whenever `aemacs-index` is connected"));
        assert!(default_md.contains("\n   - **File discovery"));
        assert!(default_md.contains(
            "\n   - For any file inspection or text processing outside `aemacs-index`'s `--allow-root` confinement, prefer modern Rust CLI companions (`fd`, `rg`, `bat`, `sd`, `ast-grep`, `srgn`)"
        ));

        // `ax prompt` visible alias must be byte-identical to `ax instructions`.
        let alias_out = run_cli(missing_dir, &["prompt"])?;
        assert_eq!(alias_out.exit_code, 0);
        assert_eq!(alias_out.stdout.as_slice(), default_md.as_bytes());

        // Custom server name, `modern-rust` shell profile, and `allow-ast-fallback` LSP policy.
        let custom_out = run_cli(
            missing_dir,
            &[
                "instructions",
                "--server-name",
                "ax-enterprise",
                "--shell-tools",
                "modern-rust",
                "--lsp-policy",
                "allow-ast-fallback",
            ],
        )?;
        assert_eq!(custom_out.exit_code, 0);
        let custom_md = String::from_utf8(custom_out.stdout)?;
        assert!(custom_md.contains("Mandatory `ax-enterprise` (`ax`) MCP"));
        assert!(custom_md.contains("legacy POSIX tools"));
        assert!(custom_md.contains("Semantic-First Slicing Rule:"));

        // `--json` mode emits structured FD 1 JSON.
        let json_out = run_cli(
            missing_dir,
            &[
                "--json",
                "instructions",
                "--server-name",
                "ax",
                "--shell-tools",
                "modern-rust",
            ],
        )?;
        assert_eq!(json_out.exit_code, 0);
        let parsed: Value = serde_json::from_slice(&json_out.stdout)?;
        assert_eq!(parsed["server_name"], "ax");
        assert_eq!(parsed["shell_tools"], "modern-rust");
        assert_eq!(parsed["lsp_policy"], "fail-closed");
        assert!(
            parsed["markdown"]
                .as_str()
                .is_some_and(|s| s.contains("Mandatory `ax` (`ax`) MCP"))
        );

        // Invalid `--server-name` values (empty, whitespace, backticks) fail closed with exit 2.
        for bad_name in ["", "   ", "bad name", "bad`tick", "bad\"quote"] {
            let bad = run_cli(missing_dir, &["instructions", "--server-name", bad_name])?;
            assert_eq!(bad.exit_code, 2, "expected exit 2 for {bad_name:?}");
            assert_eq!(bad.stdout, b"");
        }

        // BrokenPipe on stdout exits 0 with empty stderr.
        let parsed_cli = Cli::try_parse_from(["ax", "instructions"])?;
        let mut broken_out = FailingWriter::on_write(io::ErrorKind::BrokenPipe);
        let mut stderr = Vec::new();
        assert_eq!(
            cli::run_with_io(parsed_cli, &mut broken_out, &mut stderr),
            0
        );
        assert_eq!(stderr, b"");

        Ok(())
    }
}
