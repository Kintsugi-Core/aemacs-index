//! Token-budgeted multi-file ingestion engine (`read_many_files` `#7b`).
//!
//! Expands explicit paths and glob patterns in deterministic lexicographic `POSIX` [`crate::types::RelPath`]
//! order, strictly enforcing `total_tokens <= token_budget` (including `token_budget == 0`) with
//! optional `AST` skeleton fallback (`AxbCache` + `project_skeleton`) and canonical single-line
//! `[READ_RECIPE]` deferral.

use crate::error::AxError;
use crate::fs::{ConfinedWorkspace, ReadOutcome, VirtualOverlay, count_lines};
use crate::pack::recipe::ReadRecipe;
use crate::search::walker::{detect_language, resolve_paths_or_globs};
use crate::store::{AxbCache, compute_axb_key_with_epoch};
use crate::syntax::project_skeleton;
use crate::token::estimate_tokens;
use crate::tools::contracts::{IngestedFileRecord, ReadManyFilesInput, ReadManyFilesOutput};
use crate::types::{LanguageId, LineRange};

/// Default symbol tag embedded in whole-file `[READ_RECIPE]` deferral pointers.
const DEFERRED_FILE_SYMBOL: &str = "<file>";

/// Batch-ingests workspace files matching [`ReadManyFilesInput`] within a strict token budget.
///
/// # Errors
///
/// - Returns [`AxError::ConfinementViolation`] (`exit 3`) if any explicit path or glob pattern
///   escapes workspace confinement or targets a symbolic link.
/// - Returns [`AxError::TargetNotFound`] (`exit 6`) if an explicit non-wildcard path does not exist.
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if a glob pattern fails to compile.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) on OS I/O or parser failures.
pub fn read_many_files(
    workspace: &ConfinedWorkspace,
    input: &ReadManyFilesInput,
) -> Result<ReadManyFilesOutput, AxError> {
    read_many_files_with_context(workspace, None, None, input)
}

/// Batch-ingests workspace files with optional [`VirtualOverlay`] read-through visibility and
/// optional [`AxbCache`] acceleration for skeleton fallbacks.
///
/// # Errors
///
/// Returns the same error taxonomy as [`read_many_files`].
pub fn read_many_files_with_context(
    workspace: &ConfinedWorkspace,
    overlay: Option<&VirtualOverlay>,
    axb_cache: Option<&AxbCache<'_>>,
    input: &ReadManyFilesInput,
) -> Result<ReadManyFilesOutput, AxError> {
    let respect_gitignore = input.respect_gitignore.unwrap_or(true);
    let skeleton_fallback = input.skeleton_fallback.unwrap_or(true);

    let targets =
        resolve_paths_or_globs(workspace, overlay, &input.paths_or_globs, respect_gitignore)?;

    let mut ingested = Vec::new();
    let mut deferred_recipes = Vec::new();
    let mut total_tokens = 0_u32;

    for rel_path in targets {
        let outcome = match overlay {
            Some(ov) => ov.read_utf8(workspace, &rel_path)?,
            None => workspace.read_utf8(&rel_path)?,
        };

        let ReadOutcome::Utf8Text {
            content, blake3_8, ..
        } = outcome
        else {
            continue;
        };

        let full_tokens = estimate_tokens(&content);
        if let Some(next_total) = total_tokens.checked_add(full_tokens)
            && next_total <= input.token_budget
        {
            total_tokens = next_total;
            ingested.push(IngestedFileRecord {
                path: rel_path.as_str().to_owned(),
                blake3_8,
                tokens: full_tokens,
                skeletonized: false,
                content,
            });
            continue;
        }

        if skeleton_fallback && let Some(language) = detect_language(&rel_path) {
            let (skeleton_text, skeleton_tokens) = resolve_skeleton(&content, language, axb_cache)?;
            if let Some(next_total) = total_tokens.checked_add(skeleton_tokens)
                && next_total <= input.token_budget
            {
                total_tokens = next_total;
                ingested.push(IngestedFileRecord {
                    path: rel_path.as_str().to_owned(),
                    blake3_8,
                    tokens: skeleton_tokens,
                    skeletonized: true,
                    content: skeleton_text,
                });
                continue;
            }
        }

        let end_line = u32::try_from(count_lines(&content))
            .unwrap_or(u32::MAX)
            .max(1);
        let recipe = ReadRecipe::new(
            rel_path,
            LineRange::new(1, end_line)?,
            blake3_8,
            DEFERRED_FILE_SYMBOL,
        )?;
        deferred_recipes.push(recipe.format_line());
    }

    Ok(ReadManyFilesOutput {
        ingested,
        deferred_recipes,
        total_tokens,
    })
}

/// Resolves a file's skeleton text and token cost using [`AxbCache`] when warm, falling back
/// to pure in-memory [`project_skeleton`] without mutating disk on cache misses.
fn resolve_skeleton(
    content: &str,
    language: LanguageId,
    axb_cache: Option<&AxbCache<'_>>,
) -> Result<(String, u32), AxError> {
    if let Some(cache) = axb_cache {
        let key = compute_axb_key_with_epoch(cache.effective_epoch(), language, content.as_bytes());
        if let Some(payload) = cache.get(&key)? {
            return Ok((payload.skeleton_text, payload.skeleton_tokens));
        }
    }

    let projected = project_skeleton(content, language)?;
    Ok((projected.skeleton_text, projected.skeleton_tokens))
}

#[cfg(test)]
mod tests {
    use super::{read_many_files, read_many_files_with_context};
    use crate::fs::{ConfinedWorkspace, VirtualOverlay, compute_digests, count_lines};
    use crate::pack::recipe::ReadRecipe;
    use crate::store::{AxbPayload, IndexStore, compute_axb_key};
    use crate::syntax::project_skeleton;
    use crate::token::estimate_tokens;
    use crate::tools::contracts::ReadManyFilesInput;
    use crate::types::{LanguageId, RelPath};

    #[test]
    fn strict_token_budget_with_full_skeleton_fallback_and_recipe_deferral()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();

        let small_rs = "pub fn tiny() -> u32 { 1 }\n";
        let medium_rs = concat!(
            "/// Computes a weighted accumulator.\n",
            "pub fn heavy_compute(input: &[u32]) -> u32 {\n",
            "    let mut acc = 0_u32;\n",
            "    for &value in input {\n",
            "        let step = value.wrapping_mul(31).wrapping_add(7);\n",
            "        let folded = step ^ (step >> 3) ^ (step << 2);\n",
            "        acc = acc.wrapping_add(folded);\n",
            "    }\n",
            "    acc\n",
            "}\n",
        );
        let notes_txt = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu\n";

        std::fs::write(root.join("01_small.rs"), small_rs)?;
        std::fs::write(root.join("02_medium.rs"), medium_rs)?;
        std::fs::write(root.join("03_notes.txt"), notes_txt)?;

        let store = IndexStore::open(root)?;
        let projected_medium = project_skeleton(medium_rs, LanguageId::Rust)?;
        let key = compute_axb_key(LanguageId::Rust, medium_rs.as_bytes());
        let cache = store.axb_cache();
        let medium_digests = compute_digests(medium_rs.as_bytes());
        let medium_byte_len = u64::try_from(medium_rs.len()).unwrap_or(u64::MAX);
        let medium_line_count = u32::try_from(count_lines(medium_rs)).unwrap_or(u32::MAX);
        cache.put(
            &key,
            &AxbPayload::from_projected(
                projected_medium.clone(),
                &medium_digests,
                medium_byte_len,
                medium_line_count,
                cache.effective_epoch(),
            ),
        )?;

        let small_tokens = estimate_tokens(small_rs);
        let medium_full_tokens = estimate_tokens(medium_rs);
        let medium_skel_tokens = projected_medium.skeleton_tokens;
        assert!(medium_skel_tokens < medium_full_tokens);

        // Budget fits 01_small.rs Full + 02_medium.rs Skeleton, leaving 0 budget for 03_notes.txt.
        let budget = small_tokens.saturating_add(medium_skel_tokens);
        let out = read_many_files_with_context(
            store.workspace(),
            None,
            Some(&cache),
            &ReadManyFilesInput {
                paths_or_globs: vec!["*.rs".to_owned(), "*.txt".to_owned()],
                token_budget: budget,
                skeleton_fallback: Some(true),
                respect_gitignore: Some(true),
            },
        )?;

        assert!(out.total_tokens <= budget);
        assert_eq!(out.total_tokens, budget);
        assert_eq!(out.ingested.len(), 2);
        assert_eq!(out.ingested[0].path, "01_small.rs");
        assert!(!out.ingested[0].skeletonized);
        assert_eq!(out.ingested[0].content, small_rs);

        assert_eq!(out.ingested[1].path, "02_medium.rs");
        assert!(out.ingested[1].skeletonized);
        assert_eq!(out.ingested[1].content, projected_medium.skeleton_text);

        assert_eq!(out.deferred_recipes.len(), 1);
        let parsed_recipe = ReadRecipe::parse_line(&out.deferred_recipes[0])?;
        assert_eq!(parsed_recipe.path.as_str(), "03_notes.txt");
        assert_eq!(parsed_recipe.range.start_line, 1);
        assert_eq!(parsed_recipe.range.end_line, 1);

        // token_budget == 0 MUST defer all non-empty files with total_tokens == 0.
        let zero_out = read_many_files(
            store.workspace(),
            &ReadManyFilesInput {
                paths_or_globs: vec!["*.rs".to_owned(), "*.txt".to_owned()],
                token_budget: 0,
                skeleton_fallback: Some(true),
                respect_gitignore: Some(true),
            },
        )?;
        assert_eq!(zero_out.total_tokens, 0);
        assert_eq!(
            zero_out.ingested,
            Vec::<crate::tools::contracts::IngestedFileRecord>::new()
        );
        assert_eq!(zero_out.deferred_recipes.len(), 3);

        Ok(())
    }

    #[test]
    fn explicit_gitignored_path_and_overlay_consistency() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        std::fs::create_dir_all(root.join("docs"))?;
        std::fs::write(root.join(".gitignore"), "docs/\n")?;
        std::fs::write(root.join("docs/plan.org"), "* Plan\n")?;

        let ws = ConfinedWorkspace::open(root)?;
        let mut overlay = VirtualOverlay::new();
        let staged = overlay.stage_write(
            &ws,
            &RelPath::parse("docs/plan.org")?,
            "* Updated Plan\n".to_owned(),
            None,
            None,
        )?;

        // Explicit non-wildcard path bypasses .gitignore even when respect_gitignore defaults to true.
        let out = read_many_files_with_context(
            &ws,
            Some(&overlay),
            None,
            &ReadManyFilesInput {
                paths_or_globs: vec!["docs/plan.org".to_owned()],
                token_budget: 100,
                skeleton_fallback: Some(true),
                respect_gitignore: None,
            },
        )?;
        assert_eq!(out.ingested.len(), 1);
        assert_eq!(out.ingested[0].path, "docs/plan.org");
        assert_eq!(out.ingested[0].content, "* Updated Plan\n");
        assert_eq!(out.ingested[0].blake3_8, staged.blake3_8);
        Ok(())
    }
}
