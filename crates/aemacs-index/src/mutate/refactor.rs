//! Multi-rule structural CST search-and-rewrite engine (`ast_refactor`).
//!
//! Operates 100% in memory on `&str` buffers:
//! - Dispatches strictly on `rule.pattern_mode.unwrap_or(AstPatternMode::CodePattern)`
//!   (never sniffing `starts_with('(')`, preserving Clojure/ClojureScript S-expression
//!   code patterns).
//! - Supports `$NAME` single-node and `$$$NAME` variadic-sequence metavariable
//!   captures, Haskell `ConId`/`VarId` placeholder fallback, and automatic
//!   contextual grammar wrapping for expression/statement fragments.
//! - Rejects overlapping conflicting edits across rules (`exit 4`) and applies
//!   accepted edits in strictly descending `start_byte` order.
//! - Re-parses candidate output with `tree-sitter` and fails closed (`exit 4`)
//!   if `!allow_syntax_errors` and new `ERROR`/`MISSING` nodes were introduced.

use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use tree_sitter::{Node, Query, QueryCursor, StreamingIterator as _, Tree};

use crate::error::AxError;
use crate::mutate::scoped::compile_linear_regex;
use crate::syntax::{language, with_parser};
use crate::tools::contracts::{AstConstraint, AstPatternMode, AstRewriteRule};
use crate::types::LanguageId;

/// Upper bound on backtracking iterations per candidate node match to guarantee
/// bounded execution time even with multiple variadic metavariables.
const MAX_BACKTRACK_STEPS: usize = 4096;

/// Prefix for lowercase single-node metavariable placeholders.
const LOWER_SINGLE_PREFIX: &str = "__ax_meta_1_";
/// Prefix for lowercase variadic-sequence metavariable placeholders.
const LOWER_SEQ_PREFIX: &str = "__ax_meta_seq_";
/// Suffix for lowercase metavariable placeholders.
const LOWER_SUFFIX: &str = "__";

/// Prefix for uppercase (`ConId`) single-node metavariable placeholders (Haskell).
const UPPER_SINGLE_PREFIX: &str = "AxMeta1_";
/// Prefix for uppercase (`ConId`) variadic-sequence metavariable placeholders (Haskell).
const UPPER_SEQ_PREFIX: &str = "AxMetaSeq_";

/// A single metavariable capture recorded during CST or query matching.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CapturedBinding {
    text: String,
    kind: String,
    start_byte: usize,
    end_byte: usize,
}

/// Pre-compiled constraint evaluated against a match's metavariable bindings.
#[derive(Debug)]
enum CompiledConstraint {
    Regex {
        metavariable: String,
        regex: Regex,
    },
    NotRegex {
        metavariable: String,
        regex: Regex,
    },
    Kind {
        metavariable: String,
        node_kind: String,
    },
}

/// Planned replacement edit over a byte span in the original source buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PlannedEdit {
    start_byte: usize,
    end_byte: usize,
    replacement: String,
    rule_id: String,
}

/// Classification of a recognized metavariable placeholder inside a parsed pattern CST.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MetaPlaceholder {
    Single(String),
    Variadic(String),
}

/// Distinct metavariable encountered when scanning a `CodePattern`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MetaVarSpec {
    name: String,
    is_variadic: bool,
}

/// Compiled `CodePattern` holding its owned wrapped source, parsed Tree-sitter tree,
/// exact child-index path to the target pattern subtree, and placeholder lookup table.
struct CompiledCodePattern {
    wrapped_source: String,
    tree: Tree,
    root_child_path: Vec<usize>,
    placeholders: BTreeMap<String, MetaPlaceholder>,
}

/// Pure in-memory multi-rule structural CST refactoring engine powering `ast_refactor`.
///
/// Parses `source` once with `lang`'s `tree-sitter` grammar, evaluates every
/// [`AstRewriteRule`] strictly according to its explicit [`AstPatternMode`]
/// (defaulting to [`AstPatternMode::CodePattern`]), rejects overlapping edits
/// across rules (`exit 4`), applies edits in strictly descending `start_byte`
/// order, and verifies via post-rewrite `tree-sitter` re-parse that no new
/// syntax errors were introduced unless `allow_syntax_errors` is `true`.
///
/// Returns `(rewritten_source, replacements_applied)` on success.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if a rule pattern
///   is empty, a `TreeSitterQuery` fails to compile or defines no captures, a
///   `CodePattern` cannot be parsed cleanly in `lang`, or a constraint regex
///   has invalid syntax.
/// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if a
///   constraint regex uses unsupported non-linear features (lookaround or
///   backreferences) or exceeds the compiled automaton memory limit.
/// - Returns [`AxError::PreconditionOrGuardFailed`] (`exit 4`) if accepted
///   edits across rules overlap, or if `!allow_syntax_errors` and the rewritten
///   buffer introduces new `tree-sitter` `ERROR`/`MISSING` nodes.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if parser
///   initialization fails or replacement count overflows `u32`.
pub fn apply_ast_refactor_str(
    lang: LanguageId,
    source: &str,
    rules: &[AstRewriteRule],
    allow_syntax_errors: bool,
) -> Result<(String, u32), AxError> {
    let baseline_tree = parse_with_pooled_parser(lang, source)?;
    let pre_errors = count_syntax_errors(baseline_tree.root_node());

    if rules.is_empty() {
        return Ok((source.to_owned(), 0));
    }

    let mut all_edits: Vec<PlannedEdit> = Vec::new();
    for rule in rules {
        if rule.pattern.trim().is_empty() {
            return Err(AxError::SchemaOrUsageValidation {
                message: format!("ast_refactor rule '{}' has an empty pattern", rule.id),
            });
        }

        let compiled_constraints = compile_constraints(rule.constraints.as_deref())?;
        let mode = rule.pattern_mode.unwrap_or(AstPatternMode::CodePattern);

        let rule_edits = match mode {
            AstPatternMode::TreeSitterQuery => collect_query_rule_edits(
                lang,
                source,
                baseline_tree.root_node(),
                rule,
                &compiled_constraints,
            )?,
            AstPatternMode::CodePattern => collect_code_pattern_rule_edits(
                lang,
                source,
                baseline_tree.root_node(),
                rule,
                &compiled_constraints,
            )?,
        };

        all_edits.extend(rule_edits);
    }

    if all_edits.is_empty() {
        return Ok((source.to_owned(), 0));
    }

    // Sort ascending first to detect any overlapping conflicting edits across rules.
    all_edits.sort_by(|a, b| {
        a.start_byte
            .cmp(&b.start_byte)
            .then_with(|| a.end_byte.cmp(&b.end_byte))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    for window in all_edits.windows(2) {
        if let [prev, curr] = window
            && edits_overlap(prev, curr)
        {
            return Err(AxError::PreconditionOrGuardFailed {
                message: format!(
                    "conflicting overlapping ast_refactor edits between rules '{}' ({}..{}) and '{}' ({}..{})",
                    prev.rule_id,
                    prev.start_byte,
                    prev.end_byte,
                    curr.rule_id,
                    curr.start_byte,
                    curr.end_byte
                ),
            });
        }
    }

    // Apply all accepted edits in strictly descending `start_byte` order.
    let mut candidate = source.to_owned();
    for edit in all_edits.iter().rev() {
        if edit.start_byte > edit.end_byte
            || edit.end_byte > candidate.len()
            || !candidate.is_char_boundary(edit.start_byte)
            || !candidate.is_char_boundary(edit.end_byte)
        {
            return Err(AxError::InternalIoOrIndexError {
                message: format!(
                    "ast_refactor edit range {}..{} is not a valid UTF-8 boundary",
                    edit.start_byte, edit.end_byte
                ),
            });
        }
        candidate.replace_range(edit.start_byte..edit.end_byte, &edit.replacement);
    }

    // Post-rewrite Tree-sitter syntax integrity verification.
    let post_tree = parse_with_pooled_parser(lang, &candidate)?;
    let post_root = post_tree.root_node();
    let post_errors = count_syntax_errors(post_root);

    if !allow_syntax_errors
        && (post_errors > pre_errors || (pre_errors == 0 && post_root.has_error()))
    {
        return Err(AxError::PreconditionOrGuardFailed {
            message: format!(
                "ast_refactor rewrite introduced syntax errors in {lang:?} \
                 (baseline errors: {pre_errors}, post-rewrite errors: {post_errors})"
            ),
        });
    }

    let replacements =
        u32::try_from(all_edits.len()).map_err(|_| AxError::InternalIoOrIndexError {
            message: "ast_refactor replacement count overflowed u32".to_owned(),
        })?;

    Ok((candidate, replacements))
}

const fn edits_overlap(prev: &PlannedEdit, curr: &PlannedEdit) -> bool {
    let strictly_overlapping = curr.start_byte < prev.end_byte;
    let identical_zero_width = curr.start_byte == prev.start_byte && curr.end_byte == prev.end_byte;
    strictly_overlapping || identical_zero_width
}

fn parse_with_pooled_parser(lang: LanguageId, source: &str) -> Result<Tree, AxError> {
    let maybe_tree = with_parser(lang, |parser| parser.parse(source, None))?;
    maybe_tree.ok_or_else(|| AxError::InternalIoOrIndexError {
        message: format!("tree-sitter parser returned no tree for {lang:?}"),
    })
}

fn count_syntax_errors(root: Node<'_>) -> usize {
    if !root.has_error() {
        return 0;
    }

    let mut count = 0_usize;
    let mut cursor = root.walk();
    let mut descend = true;

    loop {
        let node = cursor.node();
        if descend {
            if node.is_error() || node.is_missing() {
                count = count.saturating_add(1);
                descend = false;
                continue;
            }
            if node.has_error() && cursor.goto_first_child() {
                continue;
            }
        }

        if cursor.goto_next_sibling() {
            descend = true;
            continue;
        }
        if cursor.goto_parent() {
            descend = false;
            continue;
        }
        break;
    }

    count
}

fn compile_constraints(
    constraints: Option<&[AstConstraint]>,
) -> Result<Vec<CompiledConstraint>, AxError> {
    let Some(list) = constraints else {
        return Ok(Vec::new());
    };

    let mut compiled = Vec::with_capacity(list.len());
    for constraint in list {
        match constraint {
            AstConstraint::Regex {
                metavariable,
                pattern,
            } => {
                let normalized = normalize_metavar_name(metavariable);
                let regex = compile_linear_regex(pattern)?;
                compiled.push(CompiledConstraint::Regex {
                    metavariable: normalized,
                    regex,
                });
            }
            AstConstraint::NotRegex {
                metavariable,
                pattern,
            } => {
                let normalized = normalize_metavar_name(metavariable);
                let regex = compile_linear_regex(pattern)?;
                compiled.push(CompiledConstraint::NotRegex {
                    metavariable: normalized,
                    regex,
                });
            }
            AstConstraint::Kind {
                metavariable,
                node_kind,
            } => {
                let normalized = normalize_metavar_name(metavariable);
                compiled.push(CompiledConstraint::Kind {
                    metavariable: normalized,
                    node_kind: node_kind.clone(),
                });
            }
        }
    }
    Ok(compiled)
}

fn normalize_metavar_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(stripped) = trimmed.strip_prefix("$$$") {
        return stripped.to_owned();
    }
    if let Some(stripped) = trimmed.strip_prefix('$') {
        return stripped.to_owned();
    }
    if let Some(stripped) = trimmed.strip_prefix('@') {
        return stripped.to_owned();
    }
    trimmed.to_owned()
}

fn constraints_satisfied(
    constraints: &[CompiledConstraint],
    bindings: &BTreeMap<String, CapturedBinding>,
) -> bool {
    constraints.iter().all(|constraint| match constraint {
        CompiledConstraint::Regex {
            metavariable,
            regex,
        } => bindings
            .get(metavariable)
            .is_some_and(|cap| regex.is_match(&cap.text)),
        CompiledConstraint::NotRegex {
            metavariable,
            regex,
        } => bindings
            .get(metavariable)
            .is_some_and(|cap| !regex.is_match(&cap.text)),
        CompiledConstraint::Kind {
            metavariable,
            node_kind,
        } => bindings
            .get(metavariable)
            .is_some_and(|cap| cap.kind == *node_kind),
    })
}

fn collect_query_rule_edits(
    lang: LanguageId,
    source: &str,
    root: Node<'_>,
    rule: &AstRewriteRule,
    constraints: &[CompiledConstraint],
) -> Result<Vec<PlannedEdit>, AxError> {
    let ts_lang = language(lang);
    let query =
        Query::new(&ts_lang, &rule.pattern).map_err(|err| AxError::SchemaOrUsageValidation {
            message: format!(
                "invalid TreeSitterQuery in rule '{}' for {lang:?}: {err}",
                rule.id
            ),
        })?;

    let capture_names = query.capture_names();
    if capture_names.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: format!(
                "TreeSitterQuery in rule '{}' must define at least one @capture",
                rule.id
            ),
        });
    }

    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, root, source.as_bytes());
    let mut edits: Vec<PlannedEdit> = Vec::new();
    let mut accepted_spans: Vec<(usize, usize)> = Vec::new();

    while let Some(qmatch) = matches.next() {
        let captures = qmatch.captures();
        if captures.is_empty() {
            continue;
        }

        let mut bindings: BTreeMap<String, CapturedBinding> = BTreeMap::new();
        let mut min_start = usize::MAX;
        let mut max_end = 0_usize;

        for capture in captures {
            let cap_idx = usize::try_from(capture.index).unwrap_or(usize::MAX);
            let Some(&cap_name) = capture_names.get(cap_idx) else {
                continue;
            };
            let node = capture.node;
            let start = node.start_byte();
            let end = node.end_byte();
            min_start = min_start.min(start);
            max_end = max_end.max(end);

            let text = source.get(start..end).unwrap_or_default().to_owned();
            bindings.insert(
                cap_name.to_owned(),
                CapturedBinding {
                    text,
                    kind: node.kind().to_owned(),
                    start_byte: start,
                    end_byte: end,
                },
            );
        }

        if !constraints_satisfied(constraints, &bindings) {
            continue;
        }

        let (target_start, target_end) = bindings
            .get("target")
            .or_else(|| bindings.get("match"))
            .map_or((min_start, max_end), |cap| (cap.start_byte, cap.end_byte));

        if target_start > target_end || target_end > source.len() {
            continue;
        }

        // Skip nested overlapping matches produced by the same rule.
        if accepted_spans
            .iter()
            .any(|&(s, e)| target_start < e && s < target_end)
        {
            continue;
        }

        let replacement = expand_rewrite(&rule.rewrite, &bindings, true);
        accepted_spans.push((target_start, target_end));
        edits.push(PlannedEdit {
            start_byte: target_start,
            end_byte: target_end,
            replacement,
            rule_id: rule.id.clone(),
        });
    }

    Ok(edits)
}

fn collect_code_pattern_rule_edits(
    lang: LanguageId,
    source: &str,
    root: Node<'_>,
    rule: &AstRewriteRule,
    constraints: &[CompiledConstraint],
) -> Result<Vec<PlannedEdit>, AxError> {
    let compiled = compile_code_pattern(lang, &rule.pattern, &rule.id)?;
    let Some(pat_root) = resolve_child_path(compiled.tree.root_node(), &compiled.root_child_path)
    else {
        return Err(AxError::InternalIoOrIndexError {
            message: format!(
                "failed to locate compiled pattern root node for rule '{}'",
                rule.id
            ),
        });
    };

    let ctx = MatchContext {
        pat_source: &compiled.wrapped_source,
        src_source: source,
        placeholders: &compiled.placeholders,
    };

    let mut edits = Vec::new();
    walk_and_match_rule(root, pat_root, &ctx, rule, constraints, &mut edits);
    Ok(edits)
}

struct MatchContext<'a> {
    pat_source: &'a str,
    src_source: &'a str,
    placeholders: &'a BTreeMap<String, MetaPlaceholder>,
}

fn walk_and_match_rule(
    root: Node<'_>,
    pat_root: Node<'_>,
    ctx: &MatchContext<'_>,
    rule: &AstRewriteRule,
    constraints: &[CompiledConstraint],
    edits: &mut Vec<PlannedEdit>,
) {
    let mut cursor = root.walk();
    let mut descend = true;

    loop {
        let node = cursor.node();
        if descend {
            let mut bindings = BTreeMap::new();
            let mut budget = MAX_BACKTRACK_STEPS;
            if match_node(pat_root, node, ctx, &mut bindings, &mut budget)
                && constraints_satisfied(constraints, &bindings)
            {
                let replacement = expand_rewrite(&rule.rewrite, &bindings, false);
                edits.push(PlannedEdit {
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    replacement,
                    rule_id: rule.id.clone(),
                });
                // Avoid overlapping nested matches within the same rule.
                descend = false;
                continue;
            }
            if cursor.goto_first_child() {
                continue;
            }
        }

        if cursor.goto_next_sibling() {
            descend = true;
            continue;
        }
        if cursor.goto_parent() {
            descend = false;
            continue;
        }
        break;
    }
}

fn compile_code_pattern(
    lang: LanguageId,
    pattern: &str,
    rule_id: &str,
) -> Result<CompiledCodePattern, AxError> {
    let vars = extract_metavars(pattern);
    let wrappers = contextual_wrappers(lang);

    // Build placeholder casing strategies:
    // 1. Default lowercase placeholders (`__ax_meta_1_<NAME>__` / `__ax_meta_seq_<NAME>__`).
    // 2. For Haskell (`ConId` vs `VarId`), retry all-uppercase (`AxMeta1_<NAME>` /
    //    `AxMetaSeq_<NAME>`) and, for small pattern arities, mixed combinations.
    let mut upper_masks: Vec<u32> = vec![0];
    if lang == LanguageId::Haskell && !vars.is_empty() {
        let count = vars.len();
        if let Some(all_upper) = (1_u32).checked_shl(u32::try_from(count).unwrap_or(32)) {
            let full_mask = all_upper.saturating_sub(1);
            upper_masks.push(full_mask);
            if count > 1 && count <= 5 {
                for mask in 1..full_mask {
                    upper_masks.push(mask);
                }
            }
        } else {
            upper_masks.push(u32::MAX);
        }
    }

    for &mask in &upper_masks {
        let (substituted, placeholders) = substitute_metavars(pattern, &vars, mask);
        let trimmed_sub = substituted.trim();
        if trimmed_sub.is_empty() {
            continue;
        }

        for &(prefix, suffix) in wrappers {
            let wrapped = format!("{prefix}{trimmed_sub}{suffix}");
            let target_start = prefix.len();
            let target_end = target_start.saturating_add(trimmed_sub.len());

            let Ok(tree) = parse_with_pooled_parser(lang, &wrapped) else {
                continue;
            };
            let root = tree.root_node();
            if root.has_error() {
                continue;
            }

            let extracted_path = extract_pattern_subtree_path(
                root,
                &wrapped,
                target_start,
                target_end,
                trimmed_sub,
                !prefix.is_empty(),
            );

            if let Some(root_child_path) = extracted_path {
                return Ok(CompiledCodePattern {
                    wrapped_source: wrapped,
                    tree,
                    root_child_path,
                    placeholders,
                });
            }
        }
    }

    Err(AxError::SchemaOrUsageValidation {
        message: format!(
            "failed to parse CodePattern in rule '{rule_id}' for {lang:?}: '{pattern}'"
        ),
    })
}

const fn contextual_wrappers(lang: LanguageId) -> &'static [(&'static str, &'static str)] {
    match lang {
        LanguageId::Rust => &[
            ("", ""),
            ("fn __ax_ctx() {\n", "\n}"),
            ("fn __ax_ctx() {\n", ";\n}"),
            ("type __ax_ctx = ", ";"),
        ],
        LanguageId::C | LanguageId::Cpp => &[
            ("", ""),
            ("void __ax_ctx() {\n", ";\n}"),
            ("void __ax_ctx() {\n", "\n}"),
        ],
        LanguageId::Go => &[
            ("", ""),
            ("func __ax_ctx() {\n", "\n}"),
            ("package __ax_pkg\nfunc __ax_ctx() {\n", "\n}"),
        ],
        LanguageId::Haskell => &[
            ("", ""),
            ("__ax_ctx = ", ""),
            ("data AxCtx = ", ""),
            ("__ax_ctx :: ", ""),
        ],
        LanguageId::Python => &[("", ""), ("def __ax_ctx():\n    ", "\n")],
        LanguageId::TypeScript | LanguageId::Tsx => &[
            ("", ""),
            ("function __ax_ctx() {\n", "\n}"),
            ("type __ax_ctx = ", ";"),
        ],
        LanguageId::JavaScript => &[("", ""), ("function __ax_ctx() {\n", "\n}")],
        LanguageId::Clojure => &[("", "")],
    }
}

fn extract_pattern_subtree_path(
    root: Node<'_>,
    wrapped: &str,
    target_start: usize,
    target_end: usize,
    trimmed_pattern: &str,
    used_wrapper: bool,
) -> Option<Vec<usize>> {
    let mut curr = root;
    let mut path = Vec::new();

    loop {
        let mut next_step: Option<(usize, Node<'_>)> = None;
        let mut cursor = curr.walk();
        for (idx, child) in curr.children(&mut cursor).enumerate() {
            if child.start_byte() <= target_start && child.end_byte() >= target_end {
                if next_step.is_none() || child.is_named() {
                    next_step = Some((idx, child));
                }
                if child.is_named() {
                    break;
                }
            }
        }
        if let Some((idx, child)) = next_step {
            path.push(idx);
            curr = child;
        } else {
            break;
        }
    }

    // Unwrap a single synthetic `expression_statement` when the pattern itself
    // is an expression without a trailing semicolon so expression patterns match
    // inside nested call arguments, assignments, and return expressions.
    if curr.kind() == "expression_statement"
        && !trimmed_pattern.ends_with(';')
        && curr.named_child_count() == 1
    {
        let mut cursor = curr.walk();
        let inner_step = curr.children(&mut cursor).enumerate().find(|(_, child)| {
            child.is_named() && child.start_byte() <= target_start && child.end_byte() >= target_end
        });
        if let Some((idx, inner)) = inner_step {
            path.push(idx);
            curr = inner;
        }
    }

    let span_text = wrapped.get(curr.start_byte()..curr.end_byte())?.trim();
    if span_text.is_empty() {
        return None;
    }

    // Reject wrapper contamination if the descent stalled above the synthetic context.
    if used_wrapper
        && (curr.start_byte() < target_start
            || span_text.contains("__ax_ctx")
            || span_text.contains("AxCtx")
            || span_text.contains("__ax_pkg"))
    {
        return None;
    }

    // Reject root container nodes that span multiple disjoint top-level constructs.
    if curr.id() == root.id() && root.named_child_count() != 1 {
        return None;
    }

    Some(path)
}

fn resolve_child_path<'a>(root: Node<'a>, path: &[usize]) -> Option<Node<'a>> {
    let mut curr = root;
    for &idx in path {
        let idx_u32 = u32::try_from(idx).ok()?;
        curr = curr.child(idx_u32)?;
    }
    Some(curr)
}

fn extract_metavars(pattern: &str) -> Vec<MetaVarSpec> {
    let mut seen: BTreeSet<MetaVarSpec> = BTreeSet::new();
    let mut ordered: Vec<MetaVarSpec> = Vec::new();
    let bytes = pattern.as_bytes();
    let mut idx = 0_usize;

    while idx < bytes.len() {
        if let Some((spec, next_idx)) = parse_metavar_at(pattern, idx) {
            if seen.insert(spec.clone()) {
                ordered.push(spec);
            }
            idx = next_idx;
        } else {
            idx = idx.saturating_add(1);
        }
    }

    ordered
}

fn substitute_metavars(
    pattern: &str,
    vars: &[MetaVarSpec],
    upper_mask: u32,
) -> (String, BTreeMap<String, MetaPlaceholder>) {
    let mut var_to_placeholder: BTreeMap<MetaVarSpec, String> = BTreeMap::new();
    let mut placeholder_lookup: BTreeMap<String, MetaPlaceholder> = BTreeMap::new();

    for (idx, spec) in vars.iter().enumerate() {
        let bit = u32::try_from(idx)
            .ok()
            .and_then(|shift| 1_u32.checked_shl(shift))
            .unwrap_or(0);
        let use_upper = (upper_mask & bit) != 0;

        let placeholder = match (spec.is_variadic, use_upper) {
            (false, false) => format!("{LOWER_SINGLE_PREFIX}{}{LOWER_SUFFIX}", spec.name),
            (true, false) => format!("{LOWER_SEQ_PREFIX}{}{LOWER_SUFFIX}", spec.name),
            (false, true) => format!("{UPPER_SINGLE_PREFIX}{}", spec.name),
            (true, true) => format!("{UPPER_SEQ_PREFIX}{}", spec.name),
        };

        let meta = if spec.is_variadic {
            MetaPlaceholder::Variadic(spec.name.clone())
        } else {
            MetaPlaceholder::Single(spec.name.clone())
        };

        var_to_placeholder.insert(spec.clone(), placeholder.clone());
        placeholder_lookup.insert(placeholder, meta);
    }

    let mut out = String::with_capacity(pattern.len().saturating_add(32));
    let mut idx = 0_usize;
    while idx < pattern.len() {
        if let Some((spec, next_idx)) = parse_metavar_at(pattern, idx)
            && let Some(placeholder) = var_to_placeholder.get(&spec)
        {
            out.push_str(placeholder);
            idx = next_idx;
            continue;
        }

        if let Some(ch) = pattern.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    (out, placeholder_lookup)
}

fn parse_metavar_at(input: &str, idx: usize) -> Option<(MetaVarSpec, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(idx) != Some(&b'$') {
        return None;
    }

    // Do not treat `$` embedded inside an identifier (e.g. `foo$BAR`) as a metavariable.
    if idx > 0
        && let Some(&prev) = bytes.get(idx.saturating_sub(1))
        && (prev.is_ascii_alphanumeric() || prev == b'_')
    {
        return None;
    }

    let (is_variadic, name_start) = if bytes.get(idx..idx.saturating_add(3)) == Some(b"$$$") {
        (true, idx.saturating_add(3))
    } else if bytes.get(idx..idx.saturating_add(2)) == Some(b"$$") {
        // Avoid misparsing `$$X` as a single metavariable.
        return None;
    } else {
        (false, idx.saturating_add(1))
    };

    let first = *bytes.get(name_start)?;
    if !(first.is_ascii_uppercase() || first == b'_') {
        return None;
    }

    let mut end = name_start.saturating_add(1);
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' {
            end = end.saturating_add(1);
        } else {
            break;
        }
    }

    // Reject if immediately followed by lowercase letter (e.g. `$FooBar` in JS/shell).
    if let Some(&next) = bytes.get(end)
        && next.is_ascii_lowercase()
    {
        return None;
    }

    let name = input.get(name_start..end)?.to_owned();
    Some((MetaVarSpec { name, is_variadic }, end))
}

fn classify_placeholder<'a>(
    node: Node<'_>,
    ctx: &'a MatchContext<'_>,
) -> Option<&'a MetaPlaceholder> {
    let text = ctx
        .pat_source
        .get(node.start_byte()..node.end_byte())?
        .trim();
    ctx.placeholders.get(text)
}

fn match_node(
    pat_node: Node<'_>,
    src_node: Node<'_>,
    ctx: &MatchContext<'_>,
    bindings: &mut BTreeMap<String, CapturedBinding>,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget = budget.saturating_sub(1);

    if let Some(MetaPlaceholder::Single(name)) = classify_placeholder(pat_node, ctx) {
        let src_text = ctx
            .src_source
            .get(src_node.start_byte()..src_node.end_byte())
            .unwrap_or_default();

        if name != "_" {
            if let Some(existing) = bindings.get(name) {
                return existing.text == src_text;
            }
            bindings.insert(
                name.clone(),
                CapturedBinding {
                    text: src_text.to_owned(),
                    kind: src_node.kind().to_owned(),
                    start_byte: src_node.start_byte(),
                    end_byte: src_node.end_byte(),
                },
            );
        }
        return true;
    }

    if pat_node.kind() != src_node.kind() {
        return false;
    }

    if pat_node.child_count() == 0 {
        let pat_text = ctx
            .pat_source
            .get(pat_node.start_byte()..pat_node.end_byte())
            .unwrap_or_default();
        let src_text = ctx
            .src_source
            .get(src_node.start_byte()..src_node.end_byte())
            .unwrap_or_default();
        return pat_text == src_text;
    }

    let mut pat_cursor = pat_node.walk();
    let pat_children: Vec<Node<'_>> = pat_node.children(&mut pat_cursor).collect();
    let mut src_cursor = src_node.walk();
    let src_children: Vec<Node<'_>> = src_node.children(&mut src_cursor).collect();

    let children_ctx = ChildSeq {
        pat: &pat_children,
        src: &src_children,
    };
    match_children(
        children_ctx,
        0,
        0,
        src_node.start_byte(),
        ctx,
        bindings,
        budget,
    )
}

#[derive(Clone, Copy)]
struct ChildSeq<'a> {
    pat: &'a [Node<'a>],
    src: &'a [Node<'a>],
}

fn bind_variadic_slice(
    name: &str,
    src_children: &[Node<'_>],
    si: usize,
    end: usize,
    anchor_byte: usize,
    ctx: &MatchContext<'_>,
    bindings: &mut BTreeMap<String, CapturedBinding>,
) -> bool {
    if name == "_" {
        return true;
    }

    let (text, kind, start_byte, end_byte) = if end == si {
        (
            String::new(),
            "sequence".to_owned(),
            anchor_byte,
            anchor_byte,
        )
    } else {
        let first_start = src_children.get(si).map_or(anchor_byte, Node::start_byte);
        let last_end = src_children
            .get(end.saturating_sub(1))
            .map_or(first_start, Node::end_byte);
        let slice = ctx
            .src_source
            .get(first_start..last_end)
            .unwrap_or_default()
            .to_owned();
        let kind = if end.saturating_sub(si) == 1 {
            src_children
                .get(si)
                .map_or_else(|| "sequence".to_owned(), |n| n.kind().to_owned())
        } else {
            "sequence".to_owned()
        };
        (slice, kind, first_start, last_end)
    };

    if let Some(existing) = bindings.get(name) {
        return existing.text == text;
    }

    bindings.insert(
        name.to_owned(),
        CapturedBinding {
            text,
            kind,
            start_byte,
            end_byte,
        },
    );
    true
}

fn match_children(
    seq: ChildSeq<'_>,
    pi: usize,
    mut si: usize,
    anchor_byte: usize,
    ctx: &MatchContext<'_>,
    bindings: &mut BTreeMap<String, CapturedBinding>,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }

    // Skip extra (comment) nodes at the tail of `seq.src`.
    if pi == seq.pat.len() {
        while let Some(sc) = seq.src.get(si) {
            if sc.is_extra() {
                si = si.saturating_add(1);
            } else {
                return false;
            }
        }
        return true;
    }

    let Some(&pat_child) = seq.pat.get(pi) else {
        return false;
    };

    if let Some(MetaPlaceholder::Variadic(name)) = classify_placeholder(pat_child, ctx) {
        let min_remaining_fixed = seq.pat.get(pi.saturating_add(1)..).map_or(0, |rest| {
            rest.iter()
                .filter(|&&n| {
                    !matches!(
                        classify_placeholder(n, ctx),
                        Some(MetaPlaceholder::Variadic(_))
                    )
                })
                .count()
        });

        let max_end = seq.src.len().saturating_sub(min_remaining_fixed);
        if si > max_end {
            return false;
        }

        for end in si..=max_end {
            if *budget == 0 {
                return false;
            }
            let saved = bindings.clone();
            if bind_variadic_slice(name, seq.src, si, end, anchor_byte, ctx, bindings)
                && match_children(
                    seq,
                    pi.saturating_add(1),
                    end,
                    anchor_byte,
                    ctx,
                    bindings,
                    budget,
                )
            {
                return true;
            }
            *bindings = saved;
        }
        return false;
    }

    // Skip `is_extra` nodes (e.g., inline comments) in source when pattern child is not extra.
    if !pat_child.is_extra() {
        while let Some(sc) = seq.src.get(si) {
            if sc.is_extra() {
                si = si.saturating_add(1);
            } else {
                break;
            }
        }
    }

    let Some(&src_child) = seq.src.get(si) else {
        return false;
    };

    let saved = bindings.clone();
    if match_node(pat_child, src_child, ctx, bindings, budget)
        && match_children(
            seq,
            pi.saturating_add(1),
            si.saturating_add(1),
            src_child.end_byte(),
            ctx,
            bindings,
            budget,
        )
    {
        return true;
    }

    *bindings = saved;
    false
}

fn expand_rewrite(
    template: &str,
    bindings: &BTreeMap<String, CapturedBinding>,
    allow_at_captures: bool,
) -> String {
    let mut out = String::with_capacity(template.len());
    let mut idx = 0_usize;

    while idx < template.len() {
        if let Some((spec, next_idx)) = parse_metavar_at(template, idx)
            && let Some(bound) = bindings.get(&spec.name)
        {
            out.push_str(&bound.text);
            idx = next_idx;
            continue;
        }

        if allow_at_captures
            && let Some((name, next_idx)) = parse_at_capture_at(template, idx)
            && let Some(bound) = bindings.get(&name)
        {
            out.push_str(&bound.text);
            idx = next_idx;
            continue;
        }

        if let Some(ch) = template.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }

    out
}

fn parse_at_capture_at(input: &str, idx: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(idx) != Some(&b'@') {
        return None;
    }
    let name_start = idx.saturating_add(1);
    let first = *bytes.get(name_start)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }

    let mut end = name_start.saturating_add(1);
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-' {
            end = end.saturating_add(1);
        } else {
            break;
        }
    }

    let name = input.get(name_start..end)?.to_owned();
    Some((name, end))
}

#[cfg(test)]
mod tests {
    use super::apply_ast_refactor_str;
    use crate::tools::contracts::{AstConstraint, AstPatternMode, AstRewriteRule};
    use crate::types::LanguageId;

    #[test]
    fn rust_multi_rule_code_pattern_rewrites_in_reverse_byte_order_and_honors_constraints()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = r"pub fn compute(a: Option<i32>, b: Option<i32>) -> i32 {
    let x = a.unwrap();
    let y = b.unwrap();
    legacy_log(x, y);
    x + y
}
";

        let rules = vec![
            AstRewriteRule {
                id: "no-unwrap".to_owned(),
                pattern: "$EXPR.unwrap()".to_owned(),
                pattern_mode: Some(AstPatternMode::CodePattern),
                rewrite: "$EXPR.unwrap_or_default()".to_owned(),
                constraints: Some(vec![AstConstraint::Regex {
                    metavariable: "EXPR".to_owned(),
                    pattern: "^[ab]$".to_owned(),
                }]),
            },
            AstRewriteRule {
                id: "rename-log".to_owned(),
                pattern: "legacy_log($$$ARGS)".to_owned(),
                pattern_mode: None, // Defaults to CodePattern
                rewrite: "structured_log($$$ARGS)".to_owned(),
                constraints: None,
            },
        ];

        let (out, count) = apply_ast_refactor_str(LanguageId::Rust, src, &rules, false)?;
        assert_eq!(count, 3);
        assert!(out.contains("let x = a.unwrap_or_default();"));
        assert!(out.contains("let y = b.unwrap_or_default();"));
        assert!(out.contains("structured_log(x, y);"));
        Ok(())
    }

    #[test]
    fn python_and_clojure_code_patterns_rewrite_cleanly_without_sniffing_parens()
    -> Result<(), Box<dyn std::error::Error>> {
        // Clojure starts with '(' — MUST stay in CodePattern mode!
        let clj = "\
(ns demo.core)

(defn greet [user]
  (println user)
  (str \"hi \" user))
";
        let clj_rule = vec![AstRewriteRule {
            id: "clj-defn".to_owned(),
            pattern: "(defn $FN [$X] $$$BODY)".to_owned(),
            pattern_mode: None, // Default CodePattern despite leading '('!
            rewrite: "(defn- $FN [$X] $$$BODY)".to_owned(),
            constraints: Some(vec![AstConstraint::NotRegex {
                metavariable: "FN".to_owned(),
                pattern: "^internal_".to_owned(),
            }]),
        }];

        let (clj_out, clj_count) =
            apply_ast_refactor_str(LanguageId::Clojure, clj, &clj_rule, false)?;
        assert_eq!(clj_count, 1);
        assert!(clj_out.contains("(defn- greet [user]"));
        assert!(clj_out.contains("(println user)"));
        assert!(clj_out.contains("(str \"hi \" user))"));

        // Python variadic args and expression rewrite
        let py = "\
def run(x, y):
    old_call(x, y, 42)
    return old_call(1)
";
        let py_rule = vec![AstRewriteRule {
            id: "py-call".to_owned(),
            pattern: "old_call($$$ARGS)".to_owned(),
            pattern_mode: Some(AstPatternMode::CodePattern),
            rewrite: "new_call($$$ARGS)".to_owned(),
            constraints: None,
        }];

        let (py_out, py_count) = apply_ast_refactor_str(LanguageId::Python, py, &py_rule, false)?;
        assert_eq!(py_count, 2);
        assert!(py_out.contains("new_call(x, y, 42)"));
        assert!(py_out.contains("return new_call(1)"));
        Ok(())
    }

    #[test]
    fn haskell_conid_varid_and_go_c_contextual_wrappers_work()
    -> Result<(), Box<dyn std::error::Error>> {
        // Haskell constructor (uppercase ConId) + variable (lowercase VarId)
        let hs = "\
module Demo where

wrap :: Int -> Maybe Int
wrap x = Just x
";
        let hs_rule = vec![AstRewriteRule {
            id: "hs-just".to_owned(),
            pattern: "Just $VAL".to_owned(),
            pattern_mode: Some(AstPatternMode::CodePattern),
            rewrite: "pure $VAL".to_owned(),
            constraints: None,
        }];
        let (hs_out, hs_count) = apply_ast_refactor_str(LanguageId::Haskell, hs, &hs_rule, false)?;
        assert_eq!(hs_count, 1);
        assert!(hs_out.contains("wrap x = pure x"));

        // Haskell uppercase ConId placeholder in data declaration
        let hs_data = "\
module Types where

data Box = MkBox Int
";
        let hs_con_rule = vec![AstRewriteRule {
            id: "hs-con".to_owned(),
            pattern: "data $TY = $CON Int".to_owned(),
            pattern_mode: Some(AstPatternMode::CodePattern),
            rewrite: "newtype $TY = $CON Int".to_owned(),
            constraints: None,
        }];
        let (hs_data_out, hs_data_count) =
            apply_ast_refactor_str(LanguageId::Haskell, hs_data, &hs_con_rule, false)?;
        assert_eq!(hs_data_count, 1);
        assert!(hs_data_out.contains("newtype Box = MkBox Int"));

        // Go contextual expression wrapper
        let go_src = "\
package main

func main() {
    oldPrint(\"hello\", 123)
}
";
        let go_rule = vec![AstRewriteRule {
            id: "go-call".to_owned(),
            pattern: "oldPrint($$$ARGS)".to_owned(),
            pattern_mode: Some(AstPatternMode::CodePattern),
            rewrite: "newPrint($$$ARGS)".to_owned(),
            constraints: None,
        }];
        let (go_out, go_count) = apply_ast_refactor_str(LanguageId::Go, go_src, &go_rule, false)?;
        assert_eq!(go_count, 1);
        assert!(go_out.contains("newPrint(\"hello\", 123)"));

        // C contextual expression wrapper
        let c_src = "\
int main(void) {
    legacy_fn(1, 2);
    return 0;
}
";
        let c_rule = vec![AstRewriteRule {
            id: "c-call".to_owned(),
            pattern: "legacy_fn($$$ARGS)".to_owned(),
            pattern_mode: Some(AstPatternMode::CodePattern),
            rewrite: "modern_fn($$$ARGS)".to_owned(),
            constraints: None,
        }];
        let (c_out, c_count) = apply_ast_refactor_str(LanguageId::C, c_src, &c_rule, false)?;
        assert_eq!(c_count, 1);
        assert!(c_out.contains("modern_fn(1, 2);"));

        Ok(())
    }

    #[test]
    fn malformed_rewrite_aborts_with_exit_4_unless_allow_syntax_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = "pub fn demo() -> i32 {\n    foo(1)\n}\n";
        let bad_rule = vec![AstRewriteRule {
            id: "broken-syntax".to_owned(),
            pattern: "foo($X)".to_owned(),
            pattern_mode: Some(AstPatternMode::CodePattern),
            rewrite: "bar($X +++ ???".to_owned(),
            constraints: None,
        }];

        let err = apply_ast_refactor_str(LanguageId::Rust, src, &bad_rule, false)
            .err()
            .ok_or("expected syntax error gate to abort with exit 4")?;
        assert_eq!(err.exit_code(), 4);

        // When allow_syntax_errors == true, candidate is returned.
        let (forced, count) = apply_ast_refactor_str(LanguageId::Rust, src, &bad_rule, true)?;
        assert_eq!(count, 1);
        assert!(forced.contains("bar(1 +++ ???"));
        Ok(())
    }

    #[test]
    fn overlapping_cross_rule_edits_fail_closed_with_exit_4()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = "pub fn demo() { outer(inner(1)); }\n";
        let rules = vec![
            AstRewriteRule {
                id: "rule-outer".to_owned(),
                pattern: "outer($X)".to_owned(),
                pattern_mode: Some(AstPatternMode::CodePattern),
                rewrite: "wrap($X)".to_owned(),
                constraints: None,
            },
            AstRewriteRule {
                id: "rule-inner".to_owned(),
                pattern: "inner($Y)".to_owned(),
                pattern_mode: Some(AstPatternMode::CodePattern),
                rewrite: "deep($Y)".to_owned(),
                constraints: None,
            },
        ];

        let err = apply_ast_refactor_str(LanguageId::Rust, src, &rules, false)
            .err()
            .ok_or("expected overlapping edits to fail closed")?;
        assert_eq!(err.exit_code(), 4);
        Ok(())
    }

    #[test]
    fn explicit_tree_sitter_query_mode_and_kind_constraint_work()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = "pub fn demo() {\n    let a = old_api(1);\n    let b = old_api(\"hi\");\n}\n";
        let rules_pure = vec![AstRewriteRule {
            id: "ts-query-pure".to_owned(),
            pattern: "(call_expression function: (identifier) @fn arguments: (arguments (_) @arg)) @target".to_owned(),
            pattern_mode: Some(AstPatternMode::TreeSitterQuery),
            rewrite: "new_api(@arg)".to_owned(),
            constraints: Some(vec![
                AstConstraint::Regex {
                    metavariable: "fn".to_owned(),
                    pattern: "^old_api$".to_owned(),
                },
                AstConstraint::Kind {
                    metavariable: "arg".to_owned(),
                    node_kind: "integer_literal".to_owned(),
                },
            ]),
        }];

        let (out, count) = apply_ast_refactor_str(LanguageId::Rust, src, &rules_pure, false)?;
        assert_eq!(count, 1);
        assert!(out.contains("let a = new_api(1);"));
        assert!(out.contains("let b = old_api(\"hi\");"));
        Ok(())
    }

    #[test]
    fn repeated_metavar_empty_variadic_utf8_and_lookaround_constraint()
    -> Result<(), Box<dyn std::error::Error>> {
        // Repeated $X enforces equality; empty $$$ARGS matches 0-arg calls; UTF-8 preserved.
        let src = r#"pub fn math(a: i32, b: i32) -> i32 {
    let label = "café 🦀";
    let _ = label;
    ping();
    let same = a + a;
    let diff = a + b;
    same + diff
}
"#;
        let rules = vec![
            AstRewriteRule {
                id: "double-same".to_owned(),
                pattern: "$X + $X".to_owned(),
                pattern_mode: Some(AstPatternMode::CodePattern),
                rewrite: "double($X)".to_owned(),
                constraints: None,
            },
            AstRewriteRule {
                id: "empty-args".to_owned(),
                pattern: "ping($$$ARGS)".to_owned(),
                pattern_mode: Some(AstPatternMode::CodePattern),
                rewrite: "pong($$$ARGS)".to_owned(),
                constraints: None,
            },
        ];

        let (out, count) = apply_ast_refactor_str(LanguageId::Rust, src, &rules, false)?;
        assert_eq!(count, 2);
        assert!(out.contains("let label = \"café 🦀\";"));
        assert!(out.contains("pong();"));
        assert!(out.contains("let same = double(a);"));
        assert!(out.contains("let diff = a + b;"));

        // Lookaround in constraint regex -> exit 8
        let bad_constraint = vec![AstRewriteRule {
            id: "bad-regex".to_owned(),
            pattern: "ping($$$ARGS)".to_owned(),
            pattern_mode: Some(AstPatternMode::CodePattern),
            rewrite: "pong($$$ARGS)".to_owned(),
            constraints: Some(vec![AstConstraint::Regex {
                metavariable: "ARGS".to_owned(),
                pattern: "(?=foo)".to_owned(),
            }]),
        }];
        let err = apply_ast_refactor_str(LanguageId::Rust, src, &bad_constraint, false)
            .err()
            .ok_or("expected lookaround constraint rejection")?;
        assert_eq!(err.exit_code(), 8);

        Ok(())
    }
}
