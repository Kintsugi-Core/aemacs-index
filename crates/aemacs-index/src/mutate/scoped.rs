//! Syntactically scoped, quote-free literal and linear-time regex replacement
//! engine (`scoped_replace`).
//!
//! All transformations operate strictly in memory on `&str` buffers, mutating
//! *only* bytes inside resolved disjoint scope intervals while leaving every
//! other byte in the buffer 100% untouched.

use std::ops::Range;

use regex::{Regex, RegexBuilder};
use tree_sitter::Node;

use crate::error::AxError;
use crate::syntax::{AstSymbolNode, parse_source, parse_tree};
use crate::tools::contracts::SyntacticScope;
use crate::types::{LanguageId, LineRange, SymbolKind};

/// Maximum compiled NFA/DFA memory budget for linear-time regular expressions (10 MiB).
const REGEX_SIZE_LIMIT_BYTES: usize = 10 * 1024 * 1024;

/// Compiles a linear-time `regex::Regex` with bounded memory and explicit
/// rejection (`exit 8`) of non-linear features such as lookaround or
/// backreferences.
///
/// # Errors
///
/// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if the
///   pattern uses unsupported lookaround (`(?=...)`, `(?!...)`, `(?<=...)`,
///   `(?<!...)`), backreferences, or exceeds the compiled automaton size limit.
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) on any other
///   regular expression syntax error.
pub(crate) fn compile_linear_regex(pattern: &str) -> Result<Regex, AxError> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .dfa_size_limit(REGEX_SIZE_LIMIT_BYTES)
        .build()
        .map_err(|err| match err {
            regex::Error::CompiledTooBig(limit) => AxError::ResourceLimitOrMaliciousArchive {
                reason: format!("regex compiled size exceeded linear-time cap ({limit} bytes)"),
            },
            regex::Error::Syntax(msg) => {
                if is_unsupported_nonlinear_regex_msg(&msg) {
                    AxError::ResourceLimitOrMaliciousArchive {
                        reason: format!("unsupported non-linear regex feature rejected: {msg}"),
                    }
                } else {
                    AxError::SchemaOrUsageValidation {
                        message: format!("invalid regular expression '{pattern}': {msg}"),
                    }
                }
            }
            other => AxError::SchemaOrUsageValidation {
                message: format!("failed to compile regular expression '{pattern}': {other}"),
            },
        })
}

fn is_unsupported_nonlinear_regex_msg(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("look-around")
        || lower.contains("look-ahead")
        || lower.contains("look-behind")
        || lower.contains("backreference")
}

/// Pure in-memory syntactically scoped search-and-replace engine powering
/// `scoped_replace`.
///
/// Resolves disjoint UTF-8 byte intervals matching `scope` and executes literal
/// or linear-time regex replacement exclusively within those intervals. Bytes
/// outside the resolved intervals remain 100% byte-for-byte untouched.
///
/// Single quotes (e.g., Rust lifetimes `'a`), backslashes, and backticks are
/// handled directly in memory with zero shell escaping.
///
/// Returns `(updated_source, replacements_applied)` on success.
///
/// # Errors
///
/// - Returns [`AxError::SchemaOrUsageValidation`] (`exit 2`) if `search` is
///   empty, `LineRange` bounds are invalid, an AST-based scope is requested
///   with `lang == None`, a `Function`/`Struct` scope name is blank, or
///   `is_regex == true` with invalid regex syntax.
/// - Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if
///   `is_regex == true` and `search` uses unsupported lookaround/backreferences
///   or exceeds the compiled automaton size limit.
/// - Returns [`AxError::InternalIoOrIndexError`] (`exit 1`) if `tree-sitter`
///   parser initialization fails or replacement count overflows `u32`.
pub fn apply_scoped_replace_str(
    lang: Option<LanguageId>,
    source: &str,
    scope: &SyntacticScope,
    search: &str,
    replacement: &str,
    is_regex: bool,
) -> Result<(String, u32), AxError> {
    if search.is_empty() {
        return Err(AxError::SchemaOrUsageValidation {
            message: "scoped_replace search pattern must not be empty".to_owned(),
        });
    }

    let compiled_regex = if is_regex {
        Some(compile_linear_regex(search)?)
    } else {
        None
    };

    let intervals = resolve_scope_intervals(lang, source, scope)?;
    if intervals.is_empty() {
        return Ok((source.to_owned(), 0));
    }

    let mut out = String::with_capacity(source.len());
    let mut cursor = 0_usize;
    let mut total_replacements = 0_usize;

    for interval in intervals {
        let start = interval.start;
        let end = interval.end;

        let untouched =
            source
                .get(cursor..start)
                .ok_or_else(|| AxError::InternalIoOrIndexError {
                    message: format!("invalid untouched byte span {cursor}..{start}"),
                })?;
        out.push_str(untouched);

        let segment = source
            .get(start..end)
            .ok_or_else(|| AxError::InternalIoOrIndexError {
                message: format!("invalid scoped byte span {start}..{end}"),
            })?;

        if let Some(re) = &compiled_regex {
            let match_count = re.find_iter(segment).count();
            if match_count > 0 {
                let replaced = re.replace_all(segment, replacement);
                out.push_str(&replaced);
                total_replacements = total_replacements.saturating_add(match_count);
            } else {
                out.push_str(segment);
            }
        } else {
            let (replaced, count) = replace_literal_exact(segment, search, replacement);
            out.push_str(&replaced);
            total_replacements = total_replacements.saturating_add(count);
        }

        cursor = end;
    }

    let tail = source
        .get(cursor..)
        .ok_or_else(|| AxError::InternalIoOrIndexError {
            message: format!("invalid tail byte offset {cursor}"),
        })?;
    out.push_str(tail);

    let replacements_u32 =
        u32::try_from(total_replacements).map_err(|_| AxError::InternalIoOrIndexError {
            message: "scoped_replace match count overflowed u32".to_owned(),
        })?;

    Ok((out, replacements_u32))
}

fn replace_literal_exact(segment: &str, search: &str, replacement: &str) -> (String, usize) {
    let mut out = String::with_capacity(segment.len());
    let mut cursor = 0_usize;
    let mut count = 0_usize;

    for (start, matched) in segment.match_indices(search) {
        if let Some(prefix) = segment.get(cursor..start) {
            out.push_str(prefix);
        }
        out.push_str(replacement);
        cursor = start.saturating_add(matched.len());
        count = count.saturating_add(1);
    }

    if count == 0 {
        return (segment.to_owned(), 0);
    }

    if let Some(tail) = segment.get(cursor..) {
        out.push_str(tail);
    }
    (out, count)
}

fn resolve_scope_intervals(
    lang: Option<LanguageId>,
    source: &str,
    scope: &SyntacticScope,
) -> Result<Vec<Range<usize>>, AxError> {
    match scope {
        SyntacticScope::LineRange {
            start_line,
            end_line,
        } => {
            let validated = LineRange::new(*start_line, *end_line)?;
            Ok(line_range_interval(source, validated).into_iter().collect())
        }
        SyntacticScope::Comments
        | SyntacticScope::DocComments
        | SyntacticScope::Strings
        | SyntacticScope::Imports
        | SyntacticScope::Function { .. }
        | SyntacticScope::Struct { .. } => {
            let Some(language) = lang else {
                return Err(AxError::SchemaOrUsageValidation {
                    message: format!(
                        "syntactic scope {scope:?} requires a supported Tree-sitter language"
                    ),
                });
            };
            resolve_ast_scope_intervals(language, source, scope)
        }
    }
}

fn line_range_interval(source: &str, range: LineRange) -> Option<Range<usize>> {
    if source.is_empty() {
        return None;
    }

    let mut start_byte: Option<usize> = None;
    let mut end_byte: Option<usize> = None;
    let mut offset = 0_usize;

    for (idx, chunk) in source.split_inclusive('\n').enumerate() {
        let Ok(idx_u32) = u32::try_from(idx) else {
            break;
        };
        let line_no = idx_u32.saturating_add(1);
        let next_offset = offset.saturating_add(chunk.len());

        if line_no == range.start_line {
            start_byte = Some(offset);
        }
        if line_no >= range.start_line && line_no <= range.end_line {
            end_byte = Some(next_offset);
        }
        if line_no >= range.end_line {
            break;
        }
        offset = next_offset;
    }

    match (start_byte, end_byte) {
        (Some(start), Some(end)) if start <= end => Some(start..end),
        _ => None,
    }
}

fn resolve_ast_scope_intervals(
    lang: LanguageId,
    source: &str,
    scope: &SyntacticScope,
) -> Result<Vec<Range<usize>>, AxError> {
    match scope {
        SyntacticScope::Function { name } => {
            if name.trim().is_empty() {
                return Err(AxError::SchemaOrUsageValidation {
                    message: "function scope name must not be empty".to_owned(),
                });
            }
            let parsed = parse_source(source, lang)?;
            let mut spans = Vec::new();
            collect_matching_symbol_spans(
                &parsed.symbols,
                name,
                |kind| {
                    matches!(
                        kind,
                        SymbolKind::Function
                            | SymbolKind::Method
                            | SymbolKind::Macro
                            | SymbolKind::Defn
                            | SymbolKind::Defmacro
                    )
                },
                &mut spans,
            );
            Ok(normalize_disjoint_intervals(spans, source.len()))
        }
        SyntacticScope::Struct { name } => {
            if name.trim().is_empty() {
                return Err(AxError::SchemaOrUsageValidation {
                    message: "struct scope name must not be empty".to_owned(),
                });
            }
            let parsed = parse_source(source, lang)?;
            let mut spans = Vec::new();
            collect_matching_symbol_spans(
                &parsed.symbols,
                name,
                |kind| {
                    matches!(
                        kind,
                        SymbolKind::Struct
                            | SymbolKind::Class
                            | SymbolKind::Enum
                            | SymbolKind::Trait
                            | SymbolKind::TypeAlias
                    )
                },
                &mut spans,
            );
            Ok(normalize_disjoint_intervals(spans, source.len()))
        }
        SyntacticScope::Comments
        | SyntacticScope::DocComments
        | SyntacticScope::Strings
        | SyntacticScope::Imports => {
            let tree = parse_tree(lang, source)?;
            let mut spans = Vec::new();
            walk_cst_for_scope(lang, source, tree.root_node(), scope, &mut spans);
            Ok(normalize_disjoint_intervals(spans, source.len()))
        }
        SyntacticScope::LineRange { .. } => Ok(Vec::new()),
    }
}

fn collect_matching_symbol_spans(
    symbols: &[AstSymbolNode],
    target_name: &str,
    kind_matches: fn(SymbolKind) -> bool,
    out: &mut Vec<Range<usize>>,
) {
    let mut stack: Vec<&AstSymbolNode> = symbols.iter().rev().collect();
    while let Some(sym) = stack.pop() {
        if kind_matches(sym.kind) && (sym.name == target_name || sym.qualified_name == target_name)
        {
            out.push(sym.start_byte..sym.end_byte);
        }
        for child in sym.children.iter().rev() {
            stack.push(child);
        }
    }
}

fn walk_cst_for_scope(
    lang: LanguageId,
    source: &str,
    root: Node<'_>,
    scope: &SyntacticScope,
    out: &mut Vec<Range<usize>>,
) {
    let mut cursor = root.walk();
    let mut descend = true;

    loop {
        let node = cursor.node();
        if descend {
            if node_matches_scope(lang, source, node, scope) {
                out.push(node.start_byte()..node.end_byte());
                // Do not double-collect nested fragments inside an already-selected node.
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

fn node_matches_scope(
    lang: LanguageId,
    source: &str,
    node: Node<'_>,
    scope: &SyntacticScope,
) -> bool {
    match scope {
        SyntacticScope::Comments => is_comment_node(lang, node),
        SyntacticScope::DocComments => is_doc_comment_node(lang, source, node),
        SyntacticScope::Strings => is_string_literal_node(lang, node),
        SyntacticScope::Imports => is_import_node(lang, source, node),
        SyntacticScope::Function { .. }
        | SyntacticScope::Struct { .. }
        | SyntacticScope::LineRange { .. } => false,
    }
}

fn is_comment_node(lang: LanguageId, node: Node<'_>) -> bool {
    let kind = node.kind();
    match lang {
        LanguageId::Rust => matches!(kind, "line_comment" | "block_comment"),
        LanguageId::Haskell => matches!(kind, "comment" | "haddock"),
        LanguageId::Clojure
        | LanguageId::Python
        | LanguageId::Go
        | LanguageId::TypeScript
        | LanguageId::Tsx
        | LanguageId::JavaScript
        | LanguageId::C
        | LanguageId::Cpp => kind == "comment",
    }
}

fn is_doc_comment_node(lang: LanguageId, source: &str, node: Node<'_>) -> bool {
    let kind = node.kind();
    let text = node_slice(source, node);
    match lang {
        LanguageId::Rust => match kind {
            "line_comment" => {
                (text.starts_with("///") && !text.starts_with("////")) || text.starts_with("//!")
            }
            "block_comment" => {
                (text.starts_with("/**") && !text.starts_with("/***") && text != "/**/")
                    || text.starts_with("/*!")
            }
            _ => false,
        },
        LanguageId::TypeScript
        | LanguageId::Tsx
        | LanguageId::JavaScript
        | LanguageId::C
        | LanguageId::Cpp => {
            kind == "comment"
                && ((text.starts_with("/**") && !text.starts_with("/***") && text != "/**/")
                    || text.starts_with("/*!")
                    || (text.starts_with("///") && !text.starts_with("////"))
                    || text.starts_with("//!"))
        }
        LanguageId::Haskell => {
            kind == "haddock"
                || (kind == "comment"
                    && (text.starts_with("-- |")
                        || text.starts_with("-- ^")
                        || text.starts_with("{- |")
                        || text.starts_with("{- ^")))
        }
        LanguageId::Go => kind == "comment" && is_go_doc_comment(node),
        LanguageId::Python => is_python_docstring_node(node),
        LanguageId::Clojure => {
            (kind == "comment" && text.starts_with(";;;"))
                || is_clojure_docstring_node(source, node)
        }
    }
}

fn is_go_doc_comment(node: Node<'_>) -> bool {
    // In Go, doc comments are contiguous comment lines directly preceding a
    // package clause or top-level declaration.
    let mut current = node;
    while let Some(next) = current.next_sibling() {
        if next.kind() == "comment" {
            if next.start_position().row > current.end_position().row.saturating_add(1) {
                return false;
            }
            current = next;
            continue;
        }
        if next.start_position().row > current.end_position().row.saturating_add(1) {
            return false;
        }
        return matches!(
            next.kind(),
            "package_clause"
                | "function_declaration"
                | "method_declaration"
                | "type_declaration"
                | "const_declaration"
                | "var_declaration"
        );
    }
    false
}

fn is_python_docstring_node(node: Node<'_>) -> bool {
    if node.kind() != "expression_statement" {
        return false;
    }
    let Some(first_child) = node.named_child(0) else {
        return false;
    };
    if first_child.kind() != "string" || node.named_child_count() != 1 {
        return false;
    }

    let Some(parent) = node.parent() else {
        return false;
    };
    if !matches!(parent.kind(), "module" | "block") {
        return false;
    }

    // Must be the first non-comment named statement inside the module/block.
    let mut cursor = parent.walk();
    for sibling in parent.named_children(&mut cursor) {
        if sibling.kind() == "comment" {
            continue;
        }
        return sibling.id() == node.id();
    }
    false
}

fn is_clojure_docstring_node(source: &str, node: Node<'_>) -> bool {
    if node.kind() != "str_lit" {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "list_lit" {
        return false;
    }

    let mut values = Vec::new();
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        if child.kind() != "comment" {
            values.push(child);
        }
    }

    let Some(&head) = values.first() else {
        return false;
    };
    let head_text = node_slice(source, head).trim();
    match head_text {
        "defn" | "defn-" | "defmacro" | "defprotocol" | "defmulti" | "ns" => {
            values.get(2).is_some_and(|n| n.id() == node.id())
        }
        "def" => values.len() >= 4 && values.get(2).is_some_and(|n| n.id() == node.id()),
        _ => false,
    }
}

fn is_string_literal_node(lang: LanguageId, node: Node<'_>) -> bool {
    let kind = node.kind();
    match lang {
        LanguageId::Rust => matches!(
            kind,
            "string_literal"
                | "raw_string_literal"
                | "byte_string_literal"
                | "raw_byte_string_literal"
                | "c_string_literal"
                | "raw_c_string_literal"
        ),
        LanguageId::Clojure => kind == "str_lit",
        LanguageId::Python | LanguageId::Haskell => kind == "string",
        LanguageId::Go => matches!(kind, "interpreted_string_literal" | "raw_string_literal"),
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => {
            matches!(kind, "string" | "template_string")
        }
        LanguageId::C | LanguageId::Cpp => {
            matches!(
                kind,
                "string_literal" | "raw_string_literal" | "concatenated_string"
            )
        }
    }
}

fn is_import_node(lang: LanguageId, source: &str, node: Node<'_>) -> bool {
    let kind = node.kind();
    match lang {
        LanguageId::Rust => matches!(kind, "use_declaration" | "extern_crate_declaration"),
        LanguageId::Clojure => is_clojure_import_form(source, node),
        LanguageId::Python => matches!(
            kind,
            "import_statement" | "import_from_statement" | "future_import_statement"
        ),
        LanguageId::Haskell => kind == "import",
        LanguageId::Go => kind == "import_declaration",
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => {
            matches!(kind, "import_statement" | "import_alias")
        }
        LanguageId::C => kind == "preproc_include",
        LanguageId::Cpp => matches!(kind, "preproc_include" | "using_declaration"),
    }
}

fn is_clojure_import_form(source: &str, node: Node<'_>) -> bool {
    if node.kind() != "list_lit" {
        return false;
    }

    let mut cursor = node.walk();
    let first_value = node
        .named_children(&mut cursor)
        .find(|child| child.kind() != "comment");
    let Some(head) = first_value else {
        return false;
    };
    let head_text = node_slice(source, head).trim();

    if matches!(head_text, "require" | "use" | "import") {
        return true;
    }

    if matches!(
        head_text,
        ":require" | ":require-macros" | ":use" | ":import"
    ) {
        // Only treat keyword clauses inside an enclosing `(ns ...)` form as imports.
        if let Some(parent) = node.parent()
            && parent.kind() == "list_lit"
        {
            let mut pcur = parent.walk();
            if let Some(parent_head) = parent
                .named_children(&mut pcur)
                .find(|child| child.kind() != "comment")
            {
                return node_slice(source, parent_head).trim() == "ns";
            }
        }
    }

    false
}

fn node_slice<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    source
        .get(node.start_byte()..node.end_byte())
        .unwrap_or_default()
}

fn normalize_disjoint_intervals(
    mut spans: Vec<Range<usize>>,
    source_len: usize,
) -> Vec<Range<usize>> {
    spans.retain(|r| r.start < r.end && r.end <= source_len);
    if spans.is_empty() {
        return spans;
    }

    spans.sort_unstable_by_key(|r| (r.start, r.end));

    let mut merged: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = merged.last_mut()
            && span.start <= last.end
        {
            if span.end > last.end {
                last.end = span.end;
            }
            continue;
        }
        merged.push(span);
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::apply_scoped_replace_str;
    use crate::tools::contracts::SyntacticScope;
    use crate::types::LanguageId;

    const RUST_LIFETIME_FIXTURE: &str = r#"use crate::alpha::RefHolder; // import 'a comment

/// Doc comment referencing `'a` lifetime.
pub struct Carrier<'a> {
    pub data: &'a str,
}

// Plain comment mentioning 'a.
pub fn foo<'a>(input: &'a str) -> &'a str {
    let label = "literal 'a inside foo";
    let _ = label;
    input
}

pub fn bar<'a>(input: &'a str) -> &'a str {
    let label = "literal 'a inside bar";
    let _ = label;
    input
}
"#;

    #[test]
    fn scoped_replace_isolates_rust_lifetime_across_every_scope()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. DocComments only
        let (doc_out, doc_count) = apply_scoped_replace_str(
            Some(LanguageId::Rust),
            RUST_LIFETIME_FIXTURE,
            &SyntacticScope::DocComments,
            "'a",
            "'doc",
            false,
        )?;
        assert_eq!(doc_count, 1);
        assert!(doc_out.contains("/// Doc comment referencing `'doc` lifetime."));
        assert!(doc_out.contains("// Plain comment mentioning 'a."));
        assert!(doc_out.contains("pub fn foo<'a>(input: &'a str)"));

        // 2. Strings only
        let (str_out, str_count) = apply_scoped_replace_str(
            Some(LanguageId::Rust),
            RUST_LIFETIME_FIXTURE,
            &SyntacticScope::Strings,
            "'a",
            "'str",
            false,
        )?;
        assert_eq!(str_count, 2);
        assert!(str_out.contains("\"literal 'str inside foo\""));
        assert!(str_out.contains("\"literal 'str inside bar\""));
        assert!(str_out.contains("/// Doc comment referencing `'a` lifetime."));
        assert!(str_out.contains("pub fn foo<'a>(input: &'a str)"));

        // 3. Imports only
        let (imp_out, imp_count) = apply_scoped_replace_str(
            Some(LanguageId::Rust),
            RUST_LIFETIME_FIXTURE,
            &SyntacticScope::Imports,
            "alpha",
            "beta",
            false,
        )?;
        assert_eq!(imp_count, 1);
        assert!(imp_out.contains("use crate::beta::RefHolder;"));
        assert!(imp_out.contains("pub fn foo<'a>(input: &'a str)"));

        // 4. Function `foo` only (bar, Carrier, doc-comments untouched!)
        let (foo_out, foo_count) = apply_scoped_replace_str(
            Some(LanguageId::Rust),
            RUST_LIFETIME_FIXTURE,
            &SyntacticScope::Function {
                name: "foo".to_owned(),
            },
            "'a",
            "'ctx",
            false,
        )?;
        assert_eq!(foo_count, 4); // <'a>, &'a str, &'a str, "literal 'a inside foo"
        assert!(foo_out.contains("pub fn foo<'ctx>(input: &'ctx str) -> &'ctx str"));
        assert!(foo_out.contains("\"literal 'ctx inside foo\""));
        assert!(foo_out.contains("pub fn bar<'a>(input: &'a str) -> &'a str"));
        assert!(foo_out.contains("\"literal 'a inside bar\""));
        assert!(foo_out.contains("pub struct Carrier<'a>"));
        assert!(foo_out.contains("/// Doc comment referencing `'a` lifetime."));

        // 5. Struct `Carrier` only
        let (struct_out, struct_count) = apply_scoped_replace_str(
            Some(LanguageId::Rust),
            RUST_LIFETIME_FIXTURE,
            &SyntacticScope::Struct {
                name: "Carrier".to_owned(),
            },
            "'a",
            "'wire",
            false,
        )?;
        assert_eq!(struct_count, 2);
        assert!(struct_out.contains("pub struct Carrier<'wire>"));
        assert!(struct_out.contains("pub data: &'wire str,"));
        assert!(struct_out.contains("pub fn foo<'a>(input: &'a str)"));

        // 6. Comments (both doc + plain + trailing import comment)
        let (comment_out, comment_count) = apply_scoped_replace_str(
            Some(LanguageId::Rust),
            RUST_LIFETIME_FIXTURE,
            &SyntacticScope::Comments,
            "'a",
            "'c",
            false,
        )?;
        assert_eq!(comment_count, 3);
        assert!(comment_out.contains("// import 'c comment"));
        assert!(comment_out.contains("/// Doc comment referencing `'c` lifetime."));
        assert!(comment_out.contains("// Plain comment mentioning 'c."));
        assert!(comment_out.contains("pub fn foo<'a>"));

        Ok(())
    }

    #[test]
    fn line_range_works_without_language_and_rejects_invalid_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let plain = "one 'a\ntwo 'a\nthree 'a\nfour 'a\n";
        let (out, count) = apply_scoped_replace_str(
            None,
            plain,
            &SyntacticScope::LineRange {
                start_line: 2,
                end_line: 3,
            },
            "'a",
            "'b",
            false,
        )?;
        assert_eq!(count, 2);
        assert_eq!(out, "one 'a\ntwo 'b\nthree 'b\nfour 'a\n");

        // Unsupported language for AST scope -> exit 2
        let err = apply_scoped_replace_str(None, plain, &SyntacticScope::Comments, "a", "b", false)
            .err()
            .ok_or("expected missing language error")?;
        assert_eq!(err.exit_code(), 2);

        // Invalid line range -> exit 2
        let err = apply_scoped_replace_str(
            None,
            plain,
            &SyntacticScope::LineRange {
                start_line: 0,
                end_line: 2,
            },
            "a",
            "b",
            false,
        )
        .err()
        .ok_or("expected invalid line range error")?;
        assert_eq!(err.exit_code(), 2);

        Ok(())
    }

    #[test]
    fn regex_rejects_lookaround_with_exit_8_and_supports_linear_regex()
    -> Result<(), Box<dyn std::error::Error>> {
        let src = "// value=123 and value=456\nlet value = 999;\n";
        let (out, count) = apply_scoped_replace_str(
            Some(LanguageId::Rust),
            src,
            &SyntacticScope::Comments,
            r"value=(\d+)",
            "v:$1",
            true,
        )?;
        assert_eq!(count, 2);
        assert_eq!(out, "// v:123 and v:456\nlet value = 999;\n");

        let err = apply_scoped_replace_str(
            Some(LanguageId::Rust),
            src,
            &SyntacticScope::Comments,
            r"value(?==\d+)",
            "v",
            true,
        )
        .err()
        .ok_or("expected lookaround rejection")?;
        assert_eq!(err.exit_code(), 8);

        Ok(())
    }

    #[test]
    fn clojure_and_python_scopes_and_quote_free_backslashes_backticks()
    -> Result<(), Box<dyn std::error::Error>> {
        let clj = "\
(ns app.core
  (:require [old.ns :as o]))

(defn alpha \"Doc for `alpha` with \\\\ slash\" [x]
  (str \"'a `tick` \\\\ \" x))

(defn beta [x]
  (str \"'a untouchable\" x))
";
        let (imp_out, imp_count) = apply_scoped_replace_str(
            Some(LanguageId::Clojure),
            clj,
            &SyntacticScope::Imports,
            "old.ns",
            "new.ns",
            false,
        )?;
        assert_eq!(imp_count, 1);
        assert!(imp_out.contains("(:require [new.ns :as o])"));

        let (fn_out, fn_count) = apply_scoped_replace_str(
            Some(LanguageId::Clojure),
            clj,
            &SyntacticScope::Function {
                name: "alpha".to_owned(),
            },
            "'a `tick` \\\\",
            "'b `tock` \\\\",
            false,
        )?;
        assert_eq!(fn_count, 1);
        assert!(fn_out.contains("'b `tock` \\\\"));
        assert!(fn_out.contains("'a untouchable"));

        let py = "\
import old_mod

def worker():
    \"\"\"Doc 'a here.\"\"\"
    # Normal 'a comment
    return \"str 'a\"
";
        let (py_doc, py_doc_count) = apply_scoped_replace_str(
            Some(LanguageId::Python),
            py,
            &SyntacticScope::DocComments,
            "'a",
            "'py",
            false,
        )?;
        assert_eq!(py_doc_count, 1);
        assert!(py_doc.contains("\"\"\"Doc 'py here.\"\"\""));
        assert!(py_doc.contains("# Normal 'a comment"));
        assert!(py_doc.contains("return \"str 'a\""));

        Ok(())
    }
}
