#![forbid(unsafe_code)]
//! Deterministic `proptest` soundness proof suite for [`IncludePrefixPruner`]
//! against compiled [`globset::GlobSet`] matchers.
//!
//! Verifies that for any non-empty list of valid confined glob patterns and any
//! matched workspace-relative file path, every strict ancestor directory prefix
//! is preserved by [`IncludePrefixPruner::allows_dir`] (zero false negatives),
//! and verifies the deterministic activation/pruning boundary matrix.

use aemacs_index::search::walker::IncludePrefixPruner;
use globset::{Glob, GlobSet, GlobSetBuilder};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

const PROPTEST_CASES: u32 = 256;

const PATH_VOCAB: [&str; 9] = [
    "crates",
    "ax-cli",
    "src",
    "docs",
    "target",
    "vendor",
    "lib.rs",
    "guide.md",
    "Cargo.toml",
];

const DIR_VOCAB: [&str; 6] = ["crates", "ax-cli", "src", "docs", "target", "vendor"];

const FILE_VOCAB: [&str; 3] = ["lib.rs", "guide.md", "Cargo.toml"];

const STATIC_GLOB_POOL: [&str; 12] = [
    "docs/**",
    "crates/ax-cli/src/*.rs",
    "./scripts/*.py",
    "a/b/c.txt",
    "**/*.rs",
    "*.toml",
    "{crates,docs}/**",
    "**/lib.rs",
    "docs/",
    "Cargo.toml",
    "crates/{ax-cli,aemacs-index}/src/*.rs",
    "docs/**/guide.md",
];

fn deterministic_config(seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases: PROPTEST_CASES,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Compiles `patterns` into a [`GlobSet`] using the same leading `./`
/// normalization performed by the workspace walker.
fn compile_globset(patterns: &[String]) -> Result<GlobSet, globset::Error> {
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let normalized = raw.strip_prefix("./").unwrap_or(raw);
        builder.add(Glob::new(normalized)?);
    }
    builder.build()
}

/// Returns all strict ancestor directory prefixes of a `/`-separated relative file path.
///
/// For `"crates/ax-cli/src/lib.rs"`, returns
/// `["crates", "crates/ax-cli", "crates/ax-cli/src"]`.
fn strict_ancestor_dirs(rel_file: &str) -> Vec<String> {
    let mut ancestors = Vec::new();
    let mut current = String::new();
    let segments: Vec<&str> = rel_file.split('/').collect();
    if segments.len() <= 1 {
        return ancestors;
    }
    for segment in &segments[..segments.len() - 1] {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(segment);
        ancestors.push(current.clone());
    }
    ancestors
}

fn arb_rel_file() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(&PATH_VOCAB), 1..=5).prop_map(|segs| segs.join("/"))
}

fn arb_dir_prefix() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(&DIR_VOCAB), 1..=3).prop_map(|segs| segs.join("/"))
}

fn arb_glob_pattern() -> impl Strategy<Value = String> {
    let static_pat = prop::sample::select(&STATIC_GLOB_POOL).prop_map(str::to_owned);
    let prefix_doublestar = (arb_dir_prefix(), prop::bool::ANY).prop_map(|(prefix, dot_slash)| {
        format!("{}{prefix}/**", if dot_slash { "./" } else { "" })
    });
    let prefix_ext_glob = (
        arb_dir_prefix(),
        prop::sample::select(&["*.rs", "*.md", "*.toml", "**/*.rs", "*"]),
        prop::bool::ANY,
    )
        .prop_map(|(prefix, tail, dot_slash)| {
            format!("{}{prefix}/{tail}", if dot_slash { "./" } else { "" })
        });
    let literal_file = (
        arb_dir_prefix(),
        prop::sample::select(&FILE_VOCAB),
        prop::bool::ANY,
    )
        .prop_map(|(prefix, file, dot_slash)| {
            format!("{}{prefix}/{file}", if dot_slash { "./" } else { "" })
        });
    let partial_wildcard_dir = (
        prop::sample::select(&DIR_VOCAB),
        prop::sample::select(&["*/*.rs", "a?c/**", "[cd]*/**", "{src,docs}/**"]),
    )
        .prop_map(|(root, tail)| format!("{root}/{tail}"));
    let extra_wildcard_leading =
        prop::sample::select(&["*", "?", "[cd]*/**", "*/**", "./**/*.md"]).prop_map(str::to_owned);

    prop_oneof![
        2 => static_pat,
        3 => prefix_doublestar,
        3 => prefix_ext_glob,
        2 => literal_file,
        2 => partial_wildcard_dir,
        1 => extra_wildcard_leading,
    ]
}

fn arb_include_globs() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(arb_glob_pattern(), 1..=6)
}

/// Derives a concrete matching glob from `rel_file` so the soundness implication
/// is heavily exercised on positive matches rather than only vacuously.
fn arb_matching_glob_for_path() -> impl Strategy<Value = (String, String)> {
    arb_rel_file().prop_flat_map(|rel_file| {
        let segments: Vec<String> = rel_file.split('/').map(str::to_owned).collect();
        let variant_count = 4_u8;
        (
            Just(rel_file),
            Just(segments),
            0_u8..variant_count,
            prop::bool::ANY,
        )
            .prop_map(|(path, segs, variant, dot_slash)| {
                let prefix_slash = if dot_slash { "./" } else { "" };
                let glob = match variant {
                    0 => format!("{prefix_slash}{path}"),
                    1 if segs.len() >= 2 => {
                        let dir = segs[..segs.len() - 1].join("/");
                        format!("{prefix_slash}{dir}/**")
                    }
                    2 if segs.len() >= 2 => {
                        let first = &segs[0];
                        format!("{prefix_slash}{first}/**")
                    }
                    _ => format!("{prefix_slash}**/*"),
                };
                (path, glob)
            })
    })
}

fn check_pruner_soundness(include_globs: &[String], rel_file: &str) -> Result<(), TestCaseError> {
    let glob_set = compile_globset(include_globs)
        .map_err(|err| TestCaseError::fail(format!("failed to compile glob set: {err}")))?;
    if !glob_set.is_match(rel_file) {
        return Ok(());
    }

    let pruner = IncludePrefixPruner::from_globs(include_globs);
    prop_assert!(
        pruner.as_ref().is_none_or(|active| active.allows_dir("")),
        "pruner rejected workspace root for globs {include_globs:?}"
    );

    for ancestor in strict_ancestor_dirs(rel_file) {
        prop_assert!(
            pruner
                .as_ref()
                .is_none_or(|active| active.allows_dir(&ancestor)),
            "false-negative prune: globs={include_globs:?}, rel_file={rel_file:?}, pruned ancestor={ancestor:?}"
        );
    }
    Ok(())
}

#[test]
fn proptest_include_prefix_pruner_zero_false_negatives_random_matrix() {
    let mut runner = proptest::test_runner::TestRunner::new(deterministic_config(0xA107_0001));
    let result = runner.run(
        &(arb_include_globs(), arb_rel_file()),
        |(globs, rel_file)| check_pruner_soundness(&globs, &rel_file),
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn proptest_include_prefix_pruner_zero_false_negatives_matched_paths() {
    let mut runner = proptest::test_runner::TestRunner::new(deterministic_config(0xA107_0002));
    let strategy = (
        arb_matching_glob_for_path(),
        prop::collection::vec(arb_glob_pattern(), 0..=4),
        prop::bool::ANY,
    );
    let result = runner.run(&strategy, |((rel_file, matched_glob), mut extras, prepend)| {
        let mut globs = Vec::with_capacity(extras.len() + 1);
        if prepend {
            globs.push(matched_glob);
            globs.append(&mut extras);
        } else {
            globs.append(&mut extras);
            globs.push(matched_glob);
        }

        let glob_set = compile_globset(&globs)
            .map_err(|err| TestCaseError::fail(format!("failed to compile glob set: {err}")))?;
        prop_assert!(
            glob_set.is_match(&rel_file),
            "constructed matching glob must match target path: globs={globs:?}, path={rel_file:?}"
        );

        check_pruner_soundness(&globs, &rel_file)
    });
    assert_eq!(result, Ok(()));
}

#[test]
fn deterministic_activation_and_pruning_matrix() -> Result<(), Box<dyn std::error::Error>> {
    // Empty list disables pruning.
    assert_eq!(IncludePrefixPruner::from_globs(&[]), None);

    // Single concrete prefix allows root, prefix, and descendants; prunes disjoint siblings.
    let Some(docs_pruner) = IncludePrefixPruner::from_globs(&["docs/**".to_owned()]) else {
        return Err("expected Some(IncludePrefixPruner) for docs/**".into());
    };
    assert!(docs_pruner.allows_dir(""));
    assert!(docs_pruner.allows_dir("docs"));
    assert!(docs_pruner.allows_dir("docs/nested"));
    assert!(!docs_pruner.allows_dir("docs2"));
    assert!(!docs_pruner.allows_dir("crates"));
    assert!(!docs_pruner.allows_dir("target"));
    assert!(!docs_pruner.allows_dir(".cargo-home"));

    // Multiple concrete prefixes allow ancestors, exact matches, and descendants while pruning siblings.
    let Some(multi_pruner) = IncludePrefixPruner::from_globs(&[
        "crates/ax-cli/src/**".to_owned(),
        "docs/*.md".to_owned(),
    ]) else {
        return Err("expected Some(IncludePrefixPruner) for concrete multi-glob list".into());
    };
    assert!(multi_pruner.allows_dir("crates"));
    assert!(multi_pruner.allows_dir("crates/ax-cli"));
    assert!(multi_pruner.allows_dir("crates/ax-cli/src"));
    assert!(multi_pruner.allows_dir("crates/ax-cli/src/sub"));
    assert!(!multi_pruner.allows_dir("crates/aemacs-index"));
    assert!(multi_pruner.allows_dir("docs"));
    assert!(!multi_pruner.allows_dir("target"));

    // Leading `./` prefix and literal nested file paths preserve their concrete directory prefixes.
    let Some(script_pruner) =
        IncludePrefixPruner::from_globs(&["./scripts/*.py".to_owned(), "a/b/c.txt".to_owned()])
    else {
        return Err("expected Some(IncludePrefixPruner) for ./scripts/*.py and a/b/c.txt".into());
    };
    assert!(script_pruner.allows_dir("scripts"));
    assert!(script_pruner.allows_dir("a"));
    assert!(script_pruner.allows_dir("a/b"));
    assert!(!script_pruner.allows_dir("crates"));

    // Wildcard-leading globs, brace expansions at segment 0, and root literals deactivate pruning.
    assert_eq!(
        IncludePrefixPruner::from_globs(&["docs/**".to_owned(), "**/*.rs".to_owned()]),
        None
    );
    assert_eq!(
        IncludePrefixPruner::from_globs(&["{crates,docs}/**".to_owned()]),
        None
    );
    assert_eq!(
        IncludePrefixPruner::from_globs(&["*.toml".to_owned()]),
        None
    );
    let Some(root_only) = IncludePrefixPruner::from_globs(&["Cargo.toml".to_owned()]) else {
        return Err("expected root-only IncludePrefixPruner for Cargo.toml".into());
    };
    assert!(root_only.allows_dir(""));
    assert!(!root_only.allows_dir("crates"));
    assert!(!root_only.allows_dir("docs"));

    let Some(root_plus_docs) =
        IncludePrefixPruner::from_globs(&["Cargo.toml".to_owned(), "docs/**".to_owned()])
    else {
        return Err("expected IncludePrefixPruner for Cargo.toml + docs/**".into());
    };
    assert!(root_plus_docs.allows_dir(""));
    assert!(root_plus_docs.allows_dir("docs"));
    assert!(root_plus_docs.allows_dir("docs/arch"));
    assert!(!root_plus_docs.allows_dir("crates"));

    assert_eq!(IncludePrefixPruner::from_globs(&["docs/".to_owned()]), None);

    // Mid-path brace/double-star wildcards keep the concrete leading prefix active.
    let Some(mid_wildcard) = IncludePrefixPruner::from_globs(&[
        "crates/{ax-cli,aemacs-index}/src/*.rs".to_owned(),
        "docs/**/guide.md".to_owned(),
    ]) else {
        return Err("expected Some(IncludePrefixPruner) for mid-path wildcards".into());
    };
    assert!(mid_wildcard.allows_dir("crates"));
    assert!(mid_wildcard.allows_dir("crates/ax-cli"));
    assert!(mid_wildcard.allows_dir("docs"));
    assert!(mid_wildcard.allows_dir("docs/deep/nested"));
    assert!(!mid_wildcard.allows_dir("vendor"));

    Ok(())
}

#[cfg(unix)]
fn assert_explicit_unreadable_targets_fail_closed(ctx: &aemacs_index::context::WorkspaceContext) {
    use aemacs_index::tools::contracts::{GrepSearchInput, ListFilesInput};
    use aemacs_index::tools::{AxTool as _, GrepSearchTool, ListFilesTool};

    let explicit_subdir_res = ListFilesTool::execute(
        ctx,
        ListFilesInput {
            root_subdir: Some("sealed_mount".to_owned()),
            include_globs: None,
            exclude_globs: None,
            max_depth: None,
            max_entries: None,
            respect_gitignore: Some(true),
        },
    );
    assert!(
        explicit_subdir_res.is_err(),
        "explicitly requested unreadable root_subdir must fail closed"
    );

    let explicit_file_res = GrepSearchTool::execute(
        ctx,
        GrepSearchInput {
            pattern: "search_needle_alpha".to_owned(),
            is_regex: Some(false),
            case_mode: None,
            include_globs: Some(vec!["sealed_mount/hidden.rs".to_owned()]),
            exclude_globs: None,
            context_lines: None,
            max_matches: None,
            respect_gitignore: Some(true),
        },
    );
    assert!(
        explicit_file_res.is_err(),
        "explicitly requested unreadable file path must fail closed"
    );
}

#[cfg(unix)]
#[test]
fn unix_permission_denied_subdir_skipped_during_walk_and_grep_while_explicit_target_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    use aemacs_index::context::WorkspaceContext;
    use aemacs_index::tools::contracts::{GrepSearchInput, ListFilesInput};
    use aemacs_index::tools::{AxTool as _, GrepSearchTool, ListFilesTool};

    struct RestorePermissionsGuard {
        path: std::path::PathBuf,
    }

    impl Drop for RestorePermissionsGuard {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o700));
        }
    }

    if rustix::process::geteuid().is_root() {
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n")?;
    std::fs::write(
        root.join("src/lib.rs"),
        "pub fn search_needle_alpha() -> u32 {\n    42\n}\n",
    )?;

    let sealed_dir = root.join("sealed_mount");
    std::fs::create_dir_all(&sealed_dir)?;
    std::fs::write(
        sealed_dir.join("hidden.rs"),
        "pub fn search_needle_alpha() -> u32 {\n    99\n}\n",
    )?;
    std::fs::set_permissions(&sealed_dir, std::fs::Permissions::from_mode(0o000))?;
    let _restore_guard = RestorePermissionsGuard { path: sealed_dir };

    let ctx = WorkspaceContext::open(root)?;

    // 1. Workspace-wide `list_files` skips the `0o000` subdirectory cleanly.
    let listed = ListFilesTool::execute(
        &ctx,
        ListFilesInput {
            root_subdir: None,
            include_globs: None,
            exclude_globs: None,
            max_depth: None,
            max_entries: None,
            respect_gitignore: Some(true),
        },
    )?;
    let paths: Vec<&str> = listed.entries.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"Cargo.toml"));
    assert!(paths.contains(&"src/lib.rs"));
    assert!(!paths.iter().any(|p| p.starts_with("sealed_mount")));

    // 2. Workspace-wide `grep_search` AND root-literal `include_globs` succeed cleanly.
    let grepped = GrepSearchTool::execute(
        &ctx,
        GrepSearchInput {
            pattern: "search_needle_alpha".to_owned(),
            is_regex: Some(false),
            case_mode: None,
            include_globs: None,
            exclude_globs: None,
            context_lines: None,
            max_matches: None,
            respect_gitignore: Some(true),
        },
    )?;
    assert_eq!(grepped.matches.len(), 1);
    assert_eq!(grepped.matches[0].path, "src/lib.rs");

    let root_literal_grep = GrepSearchTool::execute(
        &ctx,
        GrepSearchInput {
            pattern: "demo".to_owned(),
            is_regex: Some(false),
            case_mode: None,
            include_globs: Some(vec!["Cargo.toml".to_owned()]),
            exclude_globs: None,
            context_lines: None,
            max_matches: None,
            respect_gitignore: Some(true),
        },
    )?;
    assert_eq!(root_literal_grep.matches.len(), 1);
    assert_eq!(root_literal_grep.matches[0].path, "Cargo.toml");

    // 3. Explicitly requesting the unreadable subdirectory or a file inside it MUST fail closed.
    assert_explicit_unreadable_targets_fail_closed(&ctx);
    Ok(())
}
