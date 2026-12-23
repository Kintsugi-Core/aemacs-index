//! Language-idiomatic, zero-error re-parseable skeleton projection across all
//! 10 supported [`LanguageId`] variants.
//!
//! Operates `100%` purely in memory (`&str -> Result<ProjectedFile, AxError>`)
//! with reverse byte-offset replacement and strict UTF-8 char-boundary checks.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tree_sitter::Node;

use crate::error::AxError;
use crate::syntax::ast::{
    AstSymbolNode, ParseOptions, RawReference, SyntaxDiagnostic, extract_from_tree,
    has_haskell_match_child, node_text, point_to_one_based, safe_slice,
};
use crate::syntax::registry::parse_tree;
use crate::token::estimate_tokens;
use crate::tools::contracts::FileSkeletonRecord;
use crate::types::LanguageId;

/// Complete in-memory Layer-1 projection of a single source file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectedFile {
    /// Language grammar used to parse and project the buffer.
    pub language: LanguageId,
    /// Lowercase 8-character `BLAKE3` prefix of the original source buffer.
    pub blake3_8: String,
    /// `true` when the original CST contained any `ERROR` or `MISSING` node.
    pub has_syntax_errors: bool,
    /// All collected 1-based CST syntax diagnostics.
    pub syntax_errors: Vec<SyntaxDiagnostic>,
    /// Extracted top-level symbol hierarchy.
    pub symbols: Vec<AstSymbolNode>,
    /// Deduplicated file-wide outgoing structural references.
    pub references: Vec<RawReference>,
    /// Estimated token count of the original source buffer.
    pub raw_tokens: u32,
    /// Estimated token count of [`Self::skeleton_text`].
    pub skeleton_tokens: u32,
    /// Compression savings ratio clamped to `0.0..=1.0`.
    pub savings_ratio: f64,
    /// Re-parseable skeleton text with callable bodies replaced by `L<start>-L<end>` stubs.
    pub skeleton_text: String,
}

impl ProjectedFile {
    /// Converts this projection into the MCP/CLI [`FileSkeletonRecord`] contract.
    #[must_use]
    pub fn to_file_skeleton_record(&self, path: String) -> FileSkeletonRecord {
        FileSkeletonRecord {
            path,
            language: self.language,
            blake3_8: self.blake3_8.clone(),
            raw_tokens: self.raw_tokens,
            skeleton_tokens: self.skeleton_tokens,
            savings_ratio: self.savings_ratio,
            has_syntax_errors: self.has_syntax_errors,
            skeleton_text: self.skeleton_text.clone(),
        }
    }
}

/// A single validated byte-range replacement for a callable implementation body.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BodyEdit {
    start_byte: usize,
    end_byte: usize,
    replacement: String,
}

/// Parses `source` in memory, extracts AST metadata and diagnostics, and
/// projects a language-idiomatic re-parseable skeleton.
///
/// For every syntactically clean input (`has_syntax_errors == false`) across all
/// 10 [`LanguageId`] variants, re-parsing [`ProjectedFile::skeleton_text`] with
/// [`crate::syntax::with_parser`] yields `0` `ERROR` and `0` `MISSING` nodes.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] only if the underlying
/// `tree-sitter` parser fails to initialize.
pub fn project_skeleton(source: &str, language: LanguageId) -> Result<ProjectedFile, AxError> {
    let tree = parse_tree(language, source)?;
    let parsed = extract_from_tree(source, language, &tree, &ParseOptions::default());

    let mut edits = Vec::new();
    let root = tree.root_node();
    match language {
        LanguageId::Rust => collect_brace_body_edits(source, root, &["function_item"], &mut edits),
        LanguageId::C | LanguageId::Cpp => {
            collect_brace_body_edits(source, root, &["function_definition"], &mut edits);
        }
        LanguageId::Go => collect_brace_body_edits(
            source,
            root,
            &["function_declaration", "method_declaration"],
            &mut edits,
        ),
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => {
            collect_js_ts_edits(source, root, &mut edits);
        }
        LanguageId::Clojure => collect_clojure_edits(source, root, &mut edits),
        LanguageId::Python => collect_python_edits(source, root, &mut edits),
        LanguageId::Haskell => collect_haskell_edits(source, root, &mut edits),
    }

    let skeleton_text = apply_reverse_edits(source, edits);
    let raw_tokens = estimate_tokens(source);
    let skeleton_tokens = estimate_tokens(&skeleton_text);
    let savings_ratio = if raw_tokens == 0 {
        0.0
    } else {
        (f64::from(raw_tokens.saturating_sub(skeleton_tokens)) / f64::from(raw_tokens))
            .clamp(0.0, 1.0)
    };

    Ok(ProjectedFile {
        language: parsed.language,
        blake3_8: parsed.blake3_8,
        has_syntax_errors: parsed.has_syntax_errors,
        syntax_errors: parsed.syntax_errors,
        symbols: parsed.symbols,
        references: parsed.references,
        raw_tokens,
        skeleton_tokens,
        savings_ratio,
        skeleton_text,
    })
}

fn line_span_stats(start_node: Node<'_>, end_node: Node<'_>) -> (u32, u32, u32) {
    let (start_line, _) = point_to_one_based(start_node.start_position());
    let (end_line, _) = point_to_one_based(end_node.end_position());
    let line_count = end_line.saturating_sub(start_line).saturating_add(1);
    (start_line, end_line, line_count)
}

fn brace_stub(start_node: Node<'_>, end_node: Node<'_>) -> String {
    let (start_line, end_line, line_count) = line_span_stats(start_node, end_node);
    format!("{{ /* body: L{start_line}-L{end_line} ({line_count} lines) */ }}")
}

/// Filters overlapping/nested edits (retaining only outermost valid spans) and
/// applies them to `source` in strict reverse byte-offset order.
fn apply_reverse_edits(source: &str, edits: Vec<BodyEdit>) -> String {
    let mut valid: Vec<BodyEdit> = edits
        .into_iter()
        .filter(|e| {
            e.start_byte <= e.end_byte
                && e.end_byte <= source.len()
                && source.is_char_boundary(e.start_byte)
                && source.is_char_boundary(e.end_byte)
        })
        .collect();

    if valid.is_empty() {
        return source.to_owned();
    }

    // Sort by start ascending, and for identical starts put the widest span first.
    valid.sort_by(|a, b| {
        a.start_byte
            .cmp(&b.start_byte)
            .then_with(|| b.end_byte.cmp(&a.end_byte))
    });

    let mut disjoint: Vec<BodyEdit> = Vec::with_capacity(valid.len());
    for edit in valid {
        let overlaps_prev = disjoint
            .last()
            .is_some_and(|prev| edit.start_byte < prev.end_byte);
        if !overlaps_prev {
            disjoint.push(edit);
        }
    }

    let mut projected = source.to_owned();
    for edit in disjoint.iter().rev() {
        if edit.start_byte <= edit.end_byte
            && edit.end_byte <= projected.len()
            && projected.is_char_boundary(edit.start_byte)
            && projected.is_char_boundary(edit.end_byte)
        {
            projected.replace_range(edit.start_byte..edit.end_byte, &edit.replacement);
        }
    }
    projected
}

// ============================================================================
// 1. Brace-Delimited Families: Rust, C, C++, Go
// ============================================================================

fn collect_brace_body_edits(
    source: &str,
    root: Node<'_>,
    callable_kinds: &[&str],
    edits: &mut Vec<BodyEdit>,
) {
    let mut cursor = root.walk();
    let mut descend = true;

    loop {
        let node = cursor.node();
        if descend {
            if callable_kinds.contains(&node.kind())
                && let Some(body) = node.child_by_field_name("body")
                && !body.has_error()
                && !body.is_missing()
                && safe_slice(source, body.start_byte(), body.end_byte()).is_some()
            {
                edits.push(BodyEdit {
                    start_byte: body.start_byte(),
                    end_byte: body.end_byte(),
                    replacement: brace_stub(body, body),
                });
                // Outermost body subsumes any nested functions inside it.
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

// ============================================================================
// 2. TypeScript / TSX / JavaScript / JSX
// ============================================================================

fn collect_js_ts_edits(source: &str, root: Node<'_>, edits: &mut Vec<BodyEdit>) {
    let mut cursor = root.walk();
    let mut descend = true;

    loop {
        let node = cursor.node();
        if descend {
            let is_direct_callable = matches!(
                node.kind(),
                "function_declaration" | "generator_function_declaration" | "method_definition"
            );
            let is_assigned_callable =
                matches!(node.kind(), "arrow_function" | "function_expression")
                    && node.parent().is_some_and(|p| {
                        matches!(
                            p.kind(),
                            "variable_declarator"
                                | "public_field_definition"
                                | "field_definition"
                                | "export_statement"
                        )
                    });

            if (is_direct_callable || is_assigned_callable)
                && let Some(body) = node.child_by_field_name("body")
                && !body.has_error()
                && !body.is_missing()
                && safe_slice(source, body.start_byte(), body.end_byte()).is_some()
            {
                edits.push(BodyEdit {
                    start_byte: body.start_byte(),
                    end_byte: body.end_byte(),
                    replacement: brace_stub(body, body),
                });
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

// ============================================================================
// 3. Clojure / ClojureScript
// ============================================================================

fn clj_values(node: Node<'_>) -> Vec<Node<'_>> {
    let mut vals = Vec::new();
    let mut cursor = node.walk();
    for ch in node.children_by_field_name("value", &mut cursor) {
        vals.push(ch);
    }
    vals
}

fn clj_symbol_head(source: &str, node: Node<'_>) -> Option<String> {
    if node.kind() != "sym_lit" {
        return None;
    }
    let ns = node
        .child_by_field_name("namespace")
        .map(|n| node_text(source, n).trim())
        .filter(|s| !s.is_empty());
    let name = node
        .child_by_field_name("name")
        .map_or_else(|| node_text(source, node), |n| node_text(source, n))
        .trim();
    if name.is_empty() {
        return None;
    }
    Some(ns.map_or_else(|| name.to_owned(), |p| format!("{p}/{name}")))
}

fn collect_clojure_edits(source: &str, root: Node<'_>, edits: &mut Vec<BodyEdit>) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        if child.kind() == "list_lit" && !child.has_error() && !child.is_missing() {
            collect_clojure_form_edits(source, child, edits);
        }
    }
}

fn collect_clojure_form_edits(source: &str, list_node: Node<'_>, edits: &mut Vec<BodyEdit>) {
    let vals = clj_values(list_node);
    let Some(head_node) = vals.first() else {
        return;
    };
    let Some(head) = clj_symbol_head(source, *head_node) else {
        return;
    };

    let params_start = match head.as_str() {
        "defn" | "defn-" | "defmacro" => {
            let mut idx = 2_usize;
            if vals.get(idx).is_some_and(|n| n.kind() == "str_lit") {
                idx = idx.saturating_add(1);
            }
            if vals.get(idx).is_some_and(|n| n.kind() == "map_lit") {
                idx = idx.saturating_add(1);
            }
            idx
        }
        "defmethod" => 3_usize,
        _ => return,
    };

    match vals.get(params_start) {
        Some(param_vec) if param_vec.kind() == "vec_lit" => {
            emit_clojure_body_slice_edit(source, &vals, params_start.saturating_add(1), edits);
        }
        Some(first_arity) if first_arity.kind() == "list_lit" => {
            for clause in vals.iter().skip(params_start) {
                if clause.kind() == "list_lit" && !clause.has_error() {
                    let cvals = clj_values(*clause);
                    if cvals.first().is_some_and(|n| n.kind() == "vec_lit") {
                        emit_clojure_body_slice_edit(source, &cvals, 1, edits);
                    }
                }
            }
        }
        _ => {}
    }
}

fn emit_clojure_body_slice_edit(
    source: &str,
    items: &[Node<'_>],
    mut body_start_idx: usize,
    edits: &mut Vec<BodyEdit>,
) {
    // Preserve optional Clojure pre/post condition map when followed by body expressions.
    if items.len() > body_start_idx.saturating_add(1)
        && items
            .get(body_start_idx)
            .is_some_and(|n| n.kind() == "map_lit")
    {
        body_start_idx = body_start_idx.saturating_add(1);
    }

    let Some(first_body) = items.get(body_start_idx) else {
        return;
    };
    let Some(last_body) = items.last() else {
        return;
    };
    if first_body.start_byte() > last_body.end_byte() {
        return;
    }
    if safe_slice(source, first_body.start_byte(), last_body.end_byte()).is_none() {
        return;
    }

    let (start_line, end_line, line_count) = line_span_stats(*first_body, *last_body);
    // Mandatory `\n` after `;;` comment so closing `)` is NEVER commented out.
    let replacement = format!(";; body: L{start_line}-L{end_line} ({line_count} lines)\n  nil");
    edits.push(BodyEdit {
        start_byte: first_body.start_byte(),
        end_byte: last_body.end_byte(),
        replacement,
    });
}

// ============================================================================
// 4. Python
// ============================================================================

fn collect_python_edits(source: &str, root: Node<'_>, edits: &mut Vec<BodyEdit>) {
    let mut cursor = root.walk();
    let mut descend = true;

    loop {
        let node = cursor.node();
        if descend {
            if node.kind() == "function_definition"
                && let Some(body) = node.child_by_field_name("body")
                && !body.has_error()
                && !body.is_missing()
            {
                if let Some(edit) = build_python_body_edit(source, body) {
                    edits.push(edit);
                }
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

fn is_python_docstring_stmt(node: Node<'_>) -> bool {
    node.kind() == "expression_statement"
        && node
            .named_child(0)
            .is_some_and(|expr| expr.kind() == "string")
}

fn line_start_byte(source: &str, byte_offset: usize) -> usize {
    let bytes = source.as_bytes();
    let mut idx = byte_offset.min(bytes.len());
    while idx > 0 {
        if bytes.get(idx.saturating_sub(1)) == Some(&b'\n') {
            break;
        }
        idx = idx.saturating_sub(1);
    }
    idx
}

fn consume_line_tail_with_newline(source: &str, byte_offset: usize) -> usize {
    let bytes = source.as_bytes();
    let mut idx = byte_offset.min(bytes.len());
    while let Some(&b) = bytes.get(idx) {
        idx = idx.saturating_add(1);
        if b == b'\n' {
            break;
        }
    }
    idx
}

fn build_python_body_edit(source: &str, body: Node<'_>) -> Option<BodyEdit> {
    let mut children = Vec::new();
    let mut cursor = body.walk();
    for ch in body.named_children(&mut cursor) {
        children.push(ch);
    }
    if children.is_empty() {
        return None;
    }

    // Preserve a leading docstring literal when present.
    let mut first_idx = 0_usize;
    let first_non_comment = children.iter().position(|n| n.kind() != "comment");
    if let Some(stmt_idx) = first_non_comment
        && let Some(stmt) = children.get(stmt_idx)
        && is_python_docstring_stmt(*stmt)
    {
        first_idx = stmt_idx.saturating_add(1);
    }

    let first_body = *children.get(first_idx)?;
    let last_body = *children.last()?;
    let (start_line, end_line, line_count) = line_span_stats(first_body, last_body);

    let line_start = line_start_byte(source, first_body.start_byte());
    let prefix = safe_slice(source, line_start, first_body.start_byte())?;
    let end_byte = consume_line_tail_with_newline(source, last_body.end_byte());

    if prefix.bytes().all(|b| b == b' ' || b == b'\t') {
        // Multi-line block: preserve exact indentation column of the body block.
        let replacement =
            format!("{prefix}...  # body: L{start_line}-L{end_line} ({line_count} lines)\n");
        Some(BodyEdit {
            start_byte: line_start,
            end_byte,
            replacement,
        })
    } else {
        // Single-line suite (`def f(x): return x + 1`).
        let replacement = format!("...  # body: L{start_line}-L{end_line} ({line_count} lines)\n");
        Some(BodyEdit {
            start_byte: first_body.start_byte(),
            end_byte,
            replacement,
        })
    }
}

// ============================================================================
// 5. Haskell
// ============================================================================

fn collect_haskell_edits(source: &str, root: Node<'_>, edits: &mut Vec<BodyEdit>) {
    let mut cursor = root.walk();
    let mut descend = true;

    loop {
        let node = cursor.node();
        if descend {
            let is_decl_container = node.parent().is_some_and(|p| {
                matches!(
                    p.kind(),
                    "declarations" | "class_declarations" | "instance_declarations"
                )
            });

            if is_decl_container
                && matches!(node.kind(), "function" | "bind")
                && !node.has_error()
                && !node.is_missing()
                && has_haskell_match_child(node)
                && node.child_by_field_name("arrow").is_none()
            {
                if let Some(edit) = build_haskell_equation_edit(source, node) {
                    edits.push(edit);
                }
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

fn build_haskell_equation_edit(source: &str, node: Node<'_>) -> Option<BodyEdit> {
    let mut cursor = node.walk();
    let first_match = node.children(&mut cursor).find(|c| c.kind() == "match")?;
    let start_byte = first_match.start_byte();
    let end_byte = consume_line_tail_with_newline(source, node.end_byte());
    safe_slice(source, start_byte, end_byte)?;

    let (start_line, end_line, line_count) = line_span_stats(first_match, node);
    let replacement =
        format!("= undefined -- body: L{start_line}-L{end_line} ({line_count} lines)\n");
    Some(BodyEdit {
        start_byte,
        end_byte,
        replacement,
    })
}
