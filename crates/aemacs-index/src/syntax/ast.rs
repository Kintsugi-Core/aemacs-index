//! Error-tolerant CST symbol, docstring, signature, and reference extraction
//! across all 10 supported [`LanguageId`] variants.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Point, Tree};

use crate::error::AxError;
use crate::syntax::registry::parse_tree;
use crate::tools::contracts;
use crate::types::{EdgeKind, LanguageId, LineRange, ProvenanceTier, SymbolKind};

/// 1-based syntax error or missing-token diagnostic extracted from a CST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SyntaxDiagnostic {
    /// 1-based inclusive starting line.
    pub start_line: u32,
    /// 1-based inclusive starting column (UTF-8 byte offset within the line).
    pub start_col: u32,
    /// 1-based inclusive ending line.
    pub end_line: u32,
    /// 1-based inclusive ending column (UTF-8 byte offset within the line).
    pub end_col: u32,
    /// Diagnostic kind (`"ERROR"` or `"MISSING <token>"`).
    pub kind: String,
}

impl SyntaxDiagnostic {
    /// Converts this rich CST diagnostic into the compact MCP/CLI contract form.
    #[must_use]
    pub fn to_contract(&self) -> contracts::SyntaxDiagnostic {
        contracts::SyntaxDiagnostic {
            line: self.start_line,
            column: self.start_col,
            message: format!(
                "{} (L{}:C{}-L{}:C{})",
                self.kind, self.start_line, self.start_col, self.end_line, self.end_col
            ),
        }
    }
}

/// Outgoing structural reference extracted from an AST symbol or file header.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub struct RawReference {
    /// Target identifier, type name, or imported module/namespace path.
    pub target_name: String,
    /// Directed structural edge category.
    pub kind: EdgeKind,
    /// Provenance confidence tier (`AstExtracted` or `DocReferenced`).
    pub tier: ProvenanceTier,
}

/// Structured AST symbol extracted from a single source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AstSymbolNode {
    /// Unqualified symbol identifier.
    pub name: String,
    /// Qualified symbol name within its enclosing namespace/type/container.
    pub qualified_name: String,
    /// Structural symbol category.
    pub kind: SymbolKind,
    /// Optional visibility modifier (e.g., `"pub"`, `"pub(crate)"`, `"private"`, `"export"`).
    pub visibility: Option<String>,
    /// Attached attributes, decorators, pragmas, or Clojure reader metadata.
    pub attributes: Vec<String>,
    /// Extracted doc-comment or docstring literal when present.
    pub docstring: Option<String>,
    /// Complete declaration signature without the implementation body.
    pub signature: String,
    /// 1-based starting line.
    pub start_line: u32,
    /// 1-based starting column.
    pub start_col: u32,
    /// 1-based ending line.
    pub end_line: u32,
    /// 1-based ending column.
    pub end_col: u32,
    /// 0-based UTF-8 starting byte offset in the source buffer.
    pub start_byte: usize,
    /// 0-based UTF-8 exclusive ending byte offset in the source buffer.
    pub end_byte: usize,
    /// Lowercase 8-character `BLAKE3` prefix of the exact symbol byte span.
    pub span_blake3_8: String,
    /// Optional raw `tree-sitter` S-expression when requested via [`ParseOptions`].
    pub cst_sexp: Option<String>,
    /// Outgoing structural references owned by this symbol.
    pub references: Vec<RawReference>,
    /// Nested child symbols (e.g., methods inside an `impl`, `class`, `trait`, or `defprotocol`).
    pub children: Vec<Self>,
}

impl AstSymbolNode {
    /// Returns the 1-based inclusive [`LineRange`] covering this symbol.
    #[must_use]
    pub const fn line_range(&self) -> LineRange {
        let start = if self.start_line == 0 {
            1
        } else {
            self.start_line
        };
        let end = if self.end_line < start {
            start
        } else {
            self.end_line
        };
        LineRange {
            start_line: start,
            end_line: end,
        }
    }

    /// Converts this rich syntax symbol node into the MCP/CLI `parse_ast` contract form.
    #[must_use]
    pub fn to_contract(&self) -> contracts::AstSymbolNode {
        contracts::AstSymbolNode {
            name: self.name.clone(),
            qualified_name: self.qualified_name.clone(),
            kind: self.kind,
            range: self.line_range(),
            signature: (!self.signature.is_empty()).then(|| self.signature.clone()),
            cst_sexp: self.cst_sexp.clone(),
            children: self.children.iter().map(Self::to_contract).collect(),
        }
    }
}

/// Optional filtering and verbosity controls for [`parse_ast`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseOptions {
    /// Optional ASCII case-insensitive substring filter over symbol names.
    pub symbol_filter: Option<String>,
    /// Optional 1-based inclusive line span filter.
    pub line_range: Option<LineRange>,
    /// Whether to populate [`AstSymbolNode::cst_sexp`].
    pub include_cst_sexp: bool,
}

/// Pure in-memory parsed representation of a single source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParsedFile {
    /// Language grammar used to parse the buffer.
    pub language: LanguageId,
    /// Lowercase 8-character `BLAKE3` prefix of the full source buffer.
    pub blake3_8: String,
    /// `true` when the CST contained any `ERROR` or `MISSING` node.
    pub has_syntax_errors: bool,
    /// All collected 1-based CST syntax diagnostics.
    pub syntax_errors: Vec<SyntaxDiagnostic>,
    /// Top-level extracted symbol hierarchy.
    pub symbols: Vec<AstSymbolNode>,
    /// Deduplicated file-wide outgoing structural references (imports, calls, types, impls).
    pub references: Vec<RawReference>,
}

impl ParsedFile {
    /// Converts this parsed file into a [`contracts::ParseAstOutput`] for a given path.
    #[must_use]
    pub fn to_parse_ast_output(&self, path: String) -> contracts::ParseAstOutput {
        contracts::ParseAstOutput {
            path,
            language: self.language,
            blake3_8: self.blake3_8.clone(),
            has_syntax_errors: self.has_syntax_errors,
            syntax_errors: self
                .syntax_errors
                .iter()
                .map(SyntaxDiagnostic::to_contract)
                .collect(),
            symbols: self
                .symbols
                .iter()
                .map(AstSymbolNode::to_contract)
                .collect(),
        }
    }
}

/// Parses `source` in memory using the `tree-sitter` grammar for `language` and
/// extracts symbols, docstrings, diagnostics, and outgoing references.
///
/// Broken syntax never causes panics or aborts: `ERROR`/`MISSING` nodes are
/// recorded in [`ParsedFile::syntax_errors`] with `has_syntax_errors = true`,
/// while all valid sibling subtrees continue to be extracted.
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] only if the underlying grammar
/// cannot be initialized by the `tree-sitter` runtime.
pub fn parse_ast(
    source: &str,
    language: LanguageId,
    options: &ParseOptions,
) -> Result<ParsedFile, AxError> {
    let tree = parse_tree(language, source)?;
    Ok(extract_from_tree(source, language, &tree, options))
}

/// Convenience wrapper around [`parse_ast`] with default [`ParseOptions`].
///
/// # Errors
///
/// Returns [`AxError::InternalIoOrIndexError`] if parser initialization fails.
pub fn parse_source(source: &str, language: LanguageId) -> Result<ParsedFile, AxError> {
    parse_ast(source, language, &ParseOptions::default())
}

/// Extracts a [`ParsedFile`] from an already-parsed [`tree_sitter::Tree`].
#[must_use]
pub(crate) fn extract_from_tree(
    source: &str,
    language: LanguageId,
    tree: &Tree,
    options: &ParseOptions,
) -> ParsedFile {
    let root = tree.root_node();
    let syntax_errors = collect_syntax_diagnostics(root);
    let has_syntax_errors = root.has_error() || !syntax_errors.is_empty();

    let mut ctx = ExtractCtx {
        source,
        include_cst_sexp: options.include_cst_sexp,
        file_refs: BTreeSet::new(),
    };

    let mut symbols = match language {
        LanguageId::Rust => extract_rust_children(&mut ctx, root, None),
        LanguageId::Clojure => extract_clojure_root(&ctx, root),
        LanguageId::Python => extract_python_block(&mut ctx, root, None),
        LanguageId::Haskell => extract_haskell_root(&mut ctx, root),
        LanguageId::Go => extract_go_root(&mut ctx, root),
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => {
            extract_js_ts_block(&mut ctx, root, None)
        }
        LanguageId::C | LanguageId::Cpp => extract_c_cpp_block(&mut ctx, root, None),
    };

    collect_symbol_refs_into(&symbols, &mut ctx.file_refs);

    if options.symbol_filter.is_some() || options.line_range.is_some() {
        symbols = filter_symbols(
            symbols,
            options.symbol_filter.as_deref(),
            options.line_range,
        );
    }

    ParsedFile {
        language,
        blake3_8: blake3_8_hex(source.as_bytes()),
        has_syntax_errors,
        syntax_errors,
        symbols,
        references: ctx.file_refs.into_iter().collect(),
    }
}

/// Shared immutable context and file-level reference accumulator.
struct ExtractCtx<'a> {
    source: &'a str,
    include_cst_sexp: bool,
    file_refs: BTreeSet<RawReference>,
}

/// Safely slices `source` only when `start <= end <= source.len()` and both
/// endpoints lie on valid UTF-8 character boundaries.
#[must_use]
pub(crate) fn safe_slice(source: &str, start: usize, end: usize) -> Option<&str> {
    if start <= end
        && end <= source.len()
        && source.is_char_boundary(start)
        && source.is_char_boundary(end)
    {
        source.get(start..end)
    } else {
        None
    }
}

/// Returns the UTF-8 source text covered by `node`, or `""` if bounds are invalid.
#[must_use]
pub(crate) fn node_text<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    safe_slice(source, node.start_byte(), node.end_byte()).unwrap_or("")
}

/// Converts a 0-based `tree_sitter::Point` into 1-based `(line, col)` coordinates.
#[must_use]
pub(crate) fn point_to_one_based(point: Point) -> (u32, u32) {
    let line = u32::try_from(point.row)
        .unwrap_or(u32::MAX)
        .saturating_add(1);
    let col = u32::try_from(point.column)
        .unwrap_or(u32::MAX)
        .saturating_add(1);
    (line, col)
}

/// Computes the lowercase 8-character `BLAKE3` hex prefix of `bytes`.
#[must_use]
pub(crate) fn blake3_8_hex(bytes: &[u8]) -> String {
    let hex = blake3::hash(bytes).to_hex();
    hex.as_str().get(..8).unwrap_or_default().to_owned()
}

/// Iteratively traverses the CST using a [`tree_sitter::TreeCursor`] to collect
/// all `ERROR` and `MISSING` nodes without recursion.
#[must_use]
pub(crate) fn collect_syntax_diagnostics(root: Node<'_>) -> Vec<SyntaxDiagnostic> {
    if !root.has_error() {
        return Vec::new();
    }

    let mut diagnostics = Vec::new();
    let mut cursor = root.walk();
    let mut descend = true;

    loop {
        let node = cursor.node();
        if descend {
            if node.is_error() || node.is_missing() {
                let (start_line, start_col) = point_to_one_based(node.start_position());
                let (end_line, end_col) = point_to_one_based(node.end_position());
                let kind = if node.is_missing() {
                    format!("MISSING {}", node.kind())
                } else {
                    "ERROR".to_owned()
                };
                diagnostics.push(SyntaxDiagnostic {
                    start_line,
                    start_col,
                    end_line,
                    end_col,
                    kind,
                });
                // Do not double-report raw error fragments inside an ERROR node.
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

    diagnostics
}

fn qualify_name(parent: Option<&str>, sep: &str, name: &str) -> String {
    parent.map_or_else(|| name.to_owned(), |p| format!("{p}{sep}{name}"))
}

const fn make_ref(target_name: String, kind: EdgeKind) -> RawReference {
    RawReference {
        target_name,
        kind,
        tier: ProvenanceTier::AstExtracted,
    }
}

fn is_primitive_type(ident: &str) -> bool {
    matches!(
        ident,
        "i8" | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "f32"
            | "f64"
            | "bool"
            | "char"
            | "str"
            | "self"
            | "Self"
            | "void"
            | "int"
            | "float"
            | "double"
            | "long"
            | "short"
            | "signed"
            | "unsigned"
            | "byte"
            | "rune"
            | "string"
            | "number"
            | "boolean"
            | "any"
            | "unknown"
            | "never"
            | "null"
            | "undefined"
            | "None"
            | "bytes"
            | "object"
            | "size_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "auto"
    )
}

struct SymbolSpec<'a> {
    node: Node<'a>,
    span_node: Node<'a>,
    name: String,
    qualified_name: String,
    kind: SymbolKind,
    visibility: Option<String>,
    attributes: Vec<String>,
    docstring: Option<String>,
    signature: String,
    references: BTreeSet<RawReference>,
    children: Vec<AstSymbolNode>,
}

fn build_symbol(ctx: &ExtractCtx<'_>, spec: SymbolSpec<'_>) -> AstSymbolNode {
    let (start_line, start_col) = point_to_one_based(spec.span_node.start_position());
    let (end_line, end_col) = point_to_one_based(spec.span_node.end_position());
    let start_byte = spec.span_node.start_byte();
    let end_byte = spec.span_node.end_byte();
    let span_text = safe_slice(ctx.source, start_byte, end_byte).unwrap_or("");
    let span_blake3_8 = blake3_8_hex(span_text.as_bytes());
    let cst_sexp = ctx.include_cst_sexp.then(|| spec.node.to_sexp());

    let mut refs = spec.references;
    for child in &spec.children {
        refs.insert(make_ref(child.qualified_name.clone(), EdgeKind::Defines));
    }

    AstSymbolNode {
        name: spec.name,
        qualified_name: spec.qualified_name,
        kind: spec.kind,
        visibility: spec.visibility,
        attributes: spec.attributes,
        docstring: spec.docstring,
        signature: spec.signature,
        start_line,
        start_col,
        end_line,
        end_col,
        start_byte,
        end_byte,
        span_blake3_8,
        cst_sexp,
        references: refs.into_iter().collect(),
        children: spec.children,
    }
}

fn signature_before_body(source: &str, node: Node<'_>, body: Option<Node<'_>>) -> String {
    let start = node.start_byte();
    let end = body.map_or_else(|| node.end_byte(), |b| b.start_byte());
    safe_slice(source, start, end)
        .unwrap_or("")
        .trim()
        .to_owned()
}

fn collect_symbol_refs_into(symbols: &[AstSymbolNode], out: &mut BTreeSet<RawReference>) {
    for sym in symbols {
        for r in &sym.references {
            out.insert(r.clone());
        }
        collect_symbol_refs_into(&sym.children, out);
    }
}

fn filter_symbols(
    symbols: Vec<AstSymbolNode>,
    symbol_filter: Option<&str>,
    line_range: Option<LineRange>,
) -> Vec<AstSymbolNode> {
    let needle = symbol_filter.map(str::to_ascii_lowercase);
    symbols
        .into_iter()
        .filter_map(|mut sym| {
            sym.children = filter_symbols(sym.children, symbol_filter, line_range);

            let name_match = needle.as_ref().is_none_or(|n| {
                sym.name.to_ascii_lowercase().contains(n)
                    || sym.qualified_name.to_ascii_lowercase().contains(n)
            });
            let range_match = line_range
                .is_none_or(|r| sym.start_line <= r.end_line && sym.end_line >= r.start_line);

            if (name_match && range_match) || !sym.children.is_empty() {
                Some(sym)
            } else {
                None
            }
        })
        .collect()
}

/// Iteratively collects all descendants matching any node kind in `kinds`,
/// recording their trimmed text as `RawReference` of `edge_kind`.
fn collect_descendant_refs(
    source: &str,
    root: Node<'_>,
    type_kinds: &[&str],
    call_kinds: &[&str],
    out: &mut BTreeSet<RawReference>,
) {
    let mut cursor = root.walk();
    let mut descend = true;
    let root_id = root.id();

    loop {
        let node = cursor.node();
        if descend {
            let kind = node.kind();
            if type_kinds.contains(&kind) {
                let text = node_text(source, node).trim();
                if !text.is_empty() && !is_primitive_type(text) {
                    out.insert(make_ref(text.to_owned(), EdgeKind::UsesType));
                }
            } else if call_kinds.contains(&kind)
                && let Some(callee) = extract_callee_name(source, node)
            {
                out.insert(make_ref(callee, EdgeKind::Calls));
            }
            if cursor.goto_first_child() {
                continue;
            }
        }
        if node.id() == root_id {
            break;
        }
        if cursor.goto_next_sibling() {
            descend = true;
            continue;
        }
        if cursor.goto_parent() {
            descend = false;
            if cursor.node().id() == root_id {
                break;
            }
            continue;
        }
        break;
    }
}

fn extract_callee_name(source: &str, call_node: Node<'_>) -> Option<String> {
    let target = call_node
        .child_by_field_name("function")
        .or_else(|| call_node.child_by_field_name("macro"))
        .or_else(|| call_node.named_child(0))?;
    let raw = node_text(source, target).trim();
    if raw.is_empty() {
        return None;
    }
    let last_segment = raw
        .rsplit(['.', ':', '>'])
        .find(|s| !s.is_empty())
        .unwrap_or(raw);
    let cleaned = last_segment
        .trim_end_matches('!')
        .split('<')
        .next()
        .unwrap_or(last_segment)
        .trim();
    (!cleaned.is_empty()).then(|| cleaned.to_owned())
}

fn strip_doc_comment_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("/**")
        .or_else(|| trimmed.strip_prefix("/*!"))
        .and_then(|s| s.strip_suffix("*/"))
    {
        return inner
            .lines()
            .map(|l| l.trim().trim_start_matches('*').trim())
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
    }
    if let Some(inner) = trimmed
        .strip_prefix("{-|")
        .and_then(|s| s.strip_suffix("-}"))
    {
        return inner.trim().to_owned();
    }
    for prefix in ["///", "//!", "-- |", "-- ^", "//", ";;", ";", "#"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.trim().to_owned();
        }
    }
    trimmed.to_owned()
}

fn unquote_string_literal(raw: &str) -> String {
    let trimmed = raw.trim();
    for delim in ["\"\"\"", "'''", "\""] {
        if let Some(inner) = trimmed
            .strip_prefix(delim)
            .and_then(|s| s.strip_suffix(delim))
        {
            return inner.trim().to_owned();
        }
    }
    trimmed.to_owned()
}

fn collect_preceding_comments(
    source: &str,
    node: Node<'_>,
    skip_kinds: &[&str],
    comment_kinds: &[&str],
    require_doc_prefix: bool,
) -> (Option<String>, Vec<String>) {
    let mut doc_lines = Vec::new();
    let mut attrs = Vec::new();
    let mut cur = node.prev_sibling();
    let mut expected_line = node.start_position().row;

    while let Some(prev) = cur {
        let kind = prev.kind();
        if skip_kinds.contains(&kind) {
            let text = node_text(source, prev).trim().to_owned();
            if !text.is_empty() {
                attrs.push(text);
            }
            expected_line = prev.start_position().row;
            cur = prev.prev_sibling();
            continue;
        }
        if comment_kinds.contains(&kind) {
            let prev_end_row = prev.end_position().row;
            if prev_end_row.saturating_add(1) < expected_line {
                break;
            }
            let raw = node_text(source, prev).trim();
            let is_doc = !require_doc_prefix
                || raw.starts_with("///")
                || raw.starts_with("//!")
                || raw.starts_with("/**")
                || raw.starts_with("/*!")
                || raw.starts_with("-- |")
                || raw.starts_with("{-|");
            if !is_doc {
                break;
            }
            doc_lines.push(strip_doc_comment_prefix(raw));
            expected_line = prev.start_position().row;
            cur = prev.prev_sibling();
            continue;
        }
        break;
    }

    attrs.reverse();
    doc_lines.reverse();
    let docstring = if doc_lines.is_empty() {
        None
    } else {
        Some(doc_lines.join("\n"))
    };
    (docstring, attrs)
}

// ============================================================================
// 1. Rust
// ============================================================================

const RUST_TYPE_KINDS: &[&str] = &["type_identifier", "scoped_type_identifier"];
const RUST_CALL_KINDS: &[&str] = &["call_expression", "macro_invocation"];

fn extract_rust_children(
    ctx: &mut ExtractCtx<'_>,
    container: Node<'_>,
    parent_qual: Option<&str>,
) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut cursor = container.walk();

    for child in container.children(&mut cursor) {
        match child.kind() {
            "use_declaration" => {
                let text = node_text(ctx.source, child)
                    .trim()
                    .trim_start_matches("pub")
                    .trim()
                    .trim_start_matches("use")
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !text.is_empty() {
                    ctx.file_refs
                        .insert(make_ref(text.to_owned(), EdgeKind::Imports));
                }
            }
            "function_item" | "function_signature_item" => {
                if let Some(sym) = extract_rust_fn(ctx, child, parent_qual) {
                    out.push(sym);
                }
            }
            "struct_item" | "enum_item" | "union_item" | "trait_item" | "type_item"
            | "const_item" | "static_item" | "mod_item" | "macro_definition" => {
                if let Some(sym) = extract_rust_named_item(ctx, child, parent_qual) {
                    out.push(sym);
                }
            }
            "impl_item" => {
                if let Some(sym) = extract_rust_impl(ctx, child, parent_qual) {
                    out.push(sym);
                }
            }
            "ERROR" => {
                out.extend(extract_rust_children(ctx, child, parent_qual));
            }
            _ => {}
        }
    }

    out
}

fn rust_visibility(source: &str, node: Node<'_>) -> Option<String> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            let text = node_text(source, child).trim();
            if !text.is_empty() {
                return Some(text.to_owned());
            }
        }
    }
    None
}

fn extract_rust_fn(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let kind = if parent_qual.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let qualified_name = qualify_name(parent_qual, "::", &name);
    let body = node.child_by_field_name("body");
    let signature = signature_before_body(ctx.source, node, body);
    let visibility = rust_visibility(ctx.source, node);
    let (docstring, attributes) = collect_preceding_comments(
        ctx.source,
        node,
        &["attribute_item"],
        &["line_comment", "block_comment"],
        true,
    );

    let mut references = BTreeSet::new();
    for field in ["parameters", "return_type", "type_parameters"] {
        if let Some(part) = node.child_by_field_name(field) {
            collect_descendant_refs(ctx.source, part, RUST_TYPE_KINDS, &[], &mut references);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "where_clause" {
            collect_descendant_refs(ctx.source, child, RUST_TYPE_KINDS, &[], &mut references);
        }
    }
    if let Some(body_node) = body {
        collect_descendant_refs(
            ctx.source,
            body_node,
            RUST_TYPE_KINDS,
            RUST_CALL_KINDS,
            &mut references,
        );
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name,
            qualified_name,
            kind,
            visibility,
            attributes,
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_rust_named_item(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let kind = match node.kind() {
        "struct_item" | "union_item" => SymbolKind::Struct,
        "enum_item" => SymbolKind::Enum,
        "trait_item" => SymbolKind::Trait,
        "type_item" => SymbolKind::TypeAlias,
        "const_item" | "static_item" => SymbolKind::Constant,
        "mod_item" => SymbolKind::Module,
        "macro_definition" => SymbolKind::Macro,
        _ => return None,
    };

    let qualified_name = qualify_name(parent_qual, "::", &name);
    let body = node.child_by_field_name("body");
    let signature = if matches!(
        kind,
        SymbolKind::Trait | SymbolKind::Module | SymbolKind::Macro
    ) {
        signature_before_body(ctx.source, node, body)
    } else {
        node_text(ctx.source, node).trim().to_owned()
    };

    let visibility = rust_visibility(ctx.source, node);
    let (docstring, attributes) = collect_preceding_comments(
        ctx.source,
        node,
        &["attribute_item"],
        &["line_comment", "block_comment"],
        true,
    );

    let mut references = BTreeSet::new();
    collect_descendant_refs(ctx.source, node, RUST_TYPE_KINDS, &[], &mut references);
    references.retain(|r| r.target_name != name);

    let children = body
        .filter(|b| b.kind() == "declaration_list")
        .map_or_default(|b| extract_rust_children(ctx, b, Some(&qualified_name)));

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name,
            qualified_name,
            kind,
            visibility,
            attributes,
            docstring,
            signature,
            references,
            children,
        },
    ))
}

fn extract_rust_impl(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    let type_node = node.child_by_field_name("type")?;
    let raw_type = node_text(ctx.source, type_node).trim();
    let short_type = raw_type
        .split('<')
        .next()
        .unwrap_or(raw_type)
        .rsplit("::")
        .next()
        .unwrap_or(raw_type)
        .trim()
        .to_owned();
    if short_type.is_empty() {
        return None;
    }

    let mut references = BTreeSet::new();
    let trait_name = node
        .child_by_field_name("trait")
        .map(|t| node_text(ctx.source, t).trim().to_owned())
        .filter(|s| !s.is_empty());

    if let Some(ref tr) = trait_name {
        references.insert(make_ref(tr.clone(), EdgeKind::Implements));
    }
    references.insert(make_ref(short_type.clone(), EdgeKind::UsesType));

    let body = node.child_by_field_name("body");
    let signature = signature_before_body(ctx.source, node, body);
    let qualified_target = qualify_name(parent_qual, "::", &short_type);
    let (docstring, attributes) = collect_preceding_comments(
        ctx.source,
        node,
        &["attribute_item"],
        &["line_comment", "block_comment"],
        true,
    );

    let children = body.map_or_default(|b| extract_rust_children(ctx, b, Some(&qualified_target)));

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name: short_type,
            qualified_name: qualified_target,
            kind: SymbolKind::Impl,
            visibility: None,
            attributes,
            docstring,
            signature,
            references,
            children,
        },
    ))
}

// ============================================================================
// 2. Clojure / ClojureScript (Tier-1 Fidelity)
// ============================================================================

const MALLI_SCHEMA_KEYWORDS: &[&str] = &[
    ":map",
    ":vector",
    ":tuple",
    ":enum",
    ":or",
    ":and",
    ":maybe",
    ":sequential",
    ":set",
    ":multi",
    ":re",
    ":fn",
    ":=",
    ":>",
    ":<",
    ":int",
    ":string",
    ":keyword",
    ":uuid",
    ":boolean",
    ":any",
    ":=>",
    ":function",
    ":schema",
    ":ref",
    ":merge",
];

fn clj_list_values(list_node: Node<'_>) -> Vec<Node<'_>> {
    let mut vals = Vec::new();
    let mut cursor = list_node.walk();
    for child in list_node.children_by_field_name("value", &mut cursor) {
        vals.push(child);
    }
    vals
}

fn clj_sym_parts(source: &str, sym_node: Node<'_>) -> (Option<String>, String, Vec<String>) {
    let ns = sym_node
        .child_by_field_name("namespace")
        .map(|n| node_text(source, n).trim().to_owned())
        .filter(|s| !s.is_empty());
    let name = sym_node
        .child_by_field_name("name")
        .map_or_else(|| node_text(source, sym_node), |n| node_text(source, n))
        .trim()
        .to_owned();

    let mut metas = Vec::new();
    let mut cursor = sym_node.walk();
    for m in sym_node.children_by_field_name("meta", &mut cursor) {
        let text = node_text(source, m).trim().to_owned();
        if !text.is_empty() {
            metas.push(text);
        }
    }
    (ns, name, metas)
}

fn clj_head_name(source: &str, head_node: Node<'_>) -> Option<String> {
    if head_node.kind() != "sym_lit" {
        return None;
    }
    let (ns, name, _) = clj_sym_parts(source, head_node);
    if name.is_empty() {
        return None;
    }
    Some(ns.map_or_else(|| name.clone(), |prefix| format!("{prefix}/{name}")))
}

fn clj_collect_meta_type_hints(metas: &[String], out: &mut BTreeSet<RawReference>) {
    for meta in metas {
        let trimmed = meta.trim_start_matches('^').trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with(':')
            && !trimmed.starts_with('{')
            && !is_primitive_type(trimmed)
        {
            out.insert(make_ref(trimmed.to_owned(), EdgeKind::UsesType));
        }
    }
}

fn clj_is_private_meta(metas: &[String], attr_map_text: Option<&str>) -> bool {
    let meta_private = metas
        .iter()
        .any(|m| m.contains(":private") && !m.contains(":private false"));
    let map_private =
        attr_map_text.is_some_and(|t| t.contains(":private") && !t.contains(":private false"));
    meta_private || map_private
}

fn clj_collect_calls(source: &str, root: Node<'_>, out: &mut BTreeSet<RawReference>) {
    let mut cursor = root.walk();
    let mut descend = true;
    let root_id = root.id();

    loop {
        let node = cursor.node();
        if descend {
            if node.kind() == "list_lit" {
                let vals = clj_list_values(node);
                if let Some(first) = vals.first()
                    && let Some(head) = clj_head_name(source, *first)
                    && !matches!(
                        head.as_str(),
                        "let"
                            | "fn"
                            | "if"
                            | "do"
                            | "when"
                            | "cond"
                            | "case"
                            | "loop"
                            | "recur"
                            | "try"
                            | "catch"
                            | "finally"
                            | "quote"
                            | "var"
                    )
                {
                    out.insert(make_ref(head, EdgeKind::Calls));
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
        }
        if node.id() == root_id {
            break;
        }
        if cursor.goto_next_sibling() {
            descend = true;
            continue;
        }
        if cursor.goto_parent() {
            descend = false;
            if cursor.node().id() == root_id {
                break;
            }
            continue;
        }
        break;
    }
}

fn clj_extract_ns_imports(source: &str, values: &[Node<'_>], out: &mut BTreeSet<RawReference>) {
    for clause in values.iter().skip(2) {
        if clause.kind() != "list_lit" {
            continue;
        }
        let items = clj_list_values(*clause);
        let Some(head) = items.first() else {
            continue;
        };
        let head_text = node_text(source, *head).trim();
        if !matches!(
            head_text,
            ":require" | ":require-macros" | ":use" | ":import"
        ) {
            continue;
        }
        for spec in items.iter().skip(1) {
            match spec.kind() {
                "sym_lit" => {
                    let text = node_text(source, *spec).trim();
                    if !text.is_empty() {
                        out.insert(make_ref(text.to_owned(), EdgeKind::Imports));
                    }
                }
                "vec_lit" | "list_lit" => {
                    let sub = clj_list_values(*spec);
                    if let Some(ns_node) = sub.first() {
                        let ns_name = node_text(source, *ns_node).trim();
                        if !ns_name.is_empty() {
                            out.insert(make_ref(ns_name.to_owned(), EdgeKind::Imports));
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn extract_clojure_root(ctx: &ExtractCtx<'_>, root: Node<'_>) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut current_ns: Option<String> = None;
    let mut cursor = root.walk();

    for child in root.children(&mut cursor) {
        if child.kind() == "list_lit" {
            if let Some(sym) = extract_clojure_form(ctx, child, current_ns.as_deref()) {
                if sym.kind == SymbolKind::Namespace {
                    current_ns = Some(sym.name.clone());
                }
                out.push(sym);
            }
        } else if child.kind() == "ERROR" {
            out.extend(extract_clojure_root(ctx, child));
        }
    }
    out
}

fn extract_clojure_form(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    current_ns: Option<&str>,
) -> Option<AstSymbolNode> {
    let vals = clj_list_values(list_node);
    let head_node = *vals.first()?;
    let head = clj_head_name(ctx.source, head_node)?;

    match head.as_str() {
        "ns" => extract_clj_ns(ctx, list_node, &vals),
        "defn" | "defn-" | "defmacro" => extract_clj_defn(ctx, list_node, &vals, &head, current_ns),
        "defprotocol" => extract_clj_defprotocol(ctx, list_node, &vals, current_ns),
        "defrecord" | "deftype" => extract_clj_defrecord(ctx, list_node, &vals, current_ns),
        "defmulti" => extract_clj_defmulti(ctx, list_node, &vals, current_ns),
        "defmethod" => extract_clj_defmethod(ctx, list_node, &vals, current_ns),
        "s/def" | "spec/def" | "clojure.spec.alpha/def" | "cljs.spec.alpha/def" => {
            extract_clj_spec_def(ctx, list_node, &vals, current_ns)
        }
        "def" | "defonce" => extract_clj_def(ctx, list_node, &vals, current_ns),
        _ => None,
    }
}

fn extract_clj_ns(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    vals: &[Node<'_>],
) -> Option<AstSymbolNode> {
    let name_node = *vals.get(1)?;
    let (_, name, metas) = clj_sym_parts(ctx.source, name_node);
    if name.is_empty() {
        return None;
    }

    let docstring = vals
        .get(2)
        .filter(|n| n.kind() == "str_lit")
        .map(|n| unquote_string_literal(node_text(ctx.source, *n)));

    let mut references = BTreeSet::new();
    clj_extract_ns_imports(ctx.source, vals, &mut references);
    let signature = node_text(ctx.source, list_node).trim().to_owned();

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: list_node,
            span_node: list_node,
            name: name.clone(),
            qualified_name: name,
            kind: SymbolKind::Namespace,
            visibility: Some("public".to_owned()),
            attributes: metas,
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_clj_defn(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    vals: &[Node<'_>],
    head: &str,
    current_ns: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = *vals.get(1)?;
    let (_, name, mut attributes) = clj_sym_parts(ctx.source, name_node);
    if name.is_empty() {
        return None;
    }

    let mut idx = 2_usize;
    let docstring = vals.get(idx).filter(|n| n.kind() == "str_lit").map(|n| {
        idx = idx.saturating_add(1);
        unquote_string_literal(node_text(ctx.source, *n))
    });

    let attr_map_text = vals.get(idx).filter(|n| n.kind() == "map_lit").map(|n| {
        idx = idx.saturating_add(1);
        let txt = node_text(ctx.source, *n).trim().to_owned();
        attributes.push(txt.clone());
        txt
    });

    let is_private = head == "defn-" || clj_is_private_meta(&attributes, attr_map_text.as_deref());
    let visibility = Some(if is_private { "private" } else { "public" }.to_owned());
    let kind = if head == "defmacro" {
        SymbolKind::Defmacro
    } else {
        SymbolKind::Defn
    };

    let mut references = BTreeSet::new();
    clj_collect_meta_type_hints(&attributes, &mut references);

    let signature = clj_build_callable_signature(ctx.source, list_node, vals, idx, &mut references);
    for body_node in vals.iter().skip(idx) {
        clj_collect_calls(ctx.source, *body_node, &mut references);
    }

    let qualified_name = qualify_name(current_ns, "/", &name);
    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: list_node,
            span_node: list_node,
            name,
            qualified_name,
            kind,
            visibility,
            attributes,
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn clj_build_callable_signature(
    source: &str,
    list_node: Node<'_>,
    vals: &[Node<'_>],
    params_idx: usize,
    references: &mut BTreeSet<RawReference>,
) -> String {
    match vals.get(params_idx) {
        Some(param_vec) if param_vec.kind() == "vec_lit" => {
            clj_collect_param_type_hints(source, *param_vec, references);
            let prefix = safe_slice(source, list_node.start_byte(), param_vec.end_byte())
                .unwrap_or("")
                .trim();
            format!("{prefix})")
        }
        Some(first_arity) if first_arity.kind() == "list_lit" => {
            let mut arity_sigs = Vec::new();
            for clause in vals.iter().skip(params_idx) {
                if clause.kind() == "list_lit" {
                    let clause_vals = clj_list_values(*clause);
                    if let Some(pvec) = clause_vals.first()
                        && pvec.kind() == "vec_lit"
                    {
                        clj_collect_param_type_hints(source, *pvec, references);
                        arity_sigs.push(node_text(source, *pvec).trim().to_owned());
                    }
                }
            }
            let head_prefix = safe_slice(source, list_node.start_byte(), first_arity.start_byte())
                .unwrap_or("")
                .trim();
            format!("{head_prefix} {})", arity_sigs.join(" "))
        }
        _ => node_text(source, list_node).trim().to_owned(),
    }
}

fn clj_collect_param_type_hints(
    source: &str,
    vec_node: Node<'_>,
    out: &mut BTreeSet<RawReference>,
) {
    let mut cursor = vec_node.walk();
    for child in vec_node.children_by_field_name("value", &mut cursor) {
        if child.kind() == "sym_lit" {
            let (_, _, metas) = clj_sym_parts(source, child);
            clj_collect_meta_type_hints(&metas, out);
        }
    }
}

fn extract_clj_defprotocol(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    vals: &[Node<'_>],
    current_ns: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = *vals.get(1)?;
    let (_, name, attributes) = clj_sym_parts(ctx.source, name_node);
    if name.is_empty() {
        return None;
    }

    let mut idx = 2_usize;
    let docstring = vals.get(idx).filter(|n| n.kind() == "str_lit").map(|n| {
        idx = idx.saturating_add(1);
        unquote_string_literal(node_text(ctx.source, *n))
    });

    let qualified_name = qualify_name(current_ns, "/", &name);
    let mut children = Vec::new();
    for item in vals.iter().skip(idx) {
        if item.kind() == "list_lit" {
            let mvals = clj_list_values(*item);
            if let Some(mname_node) = mvals.first()
                && mname_node.kind() == "sym_lit"
            {
                let (_, mname, mattrs) = clj_sym_parts(ctx.source, *mname_node);
                let mdoc = mvals
                    .last()
                    .filter(|n| n.kind() == "str_lit")
                    .map(|n| unquote_string_literal(node_text(ctx.source, *n)));
                children.push(build_symbol(
                    ctx,
                    SymbolSpec {
                        node: *item,
                        span_node: *item,
                        name: mname.clone(),
                        qualified_name: format!("{qualified_name}/{mname}"),
                        kind: SymbolKind::Method,
                        visibility: Some("public".to_owned()),
                        attributes: mattrs,
                        docstring: mdoc,
                        signature: node_text(ctx.source, *item).trim().to_owned(),
                        references: BTreeSet::new(),
                        children: Vec::new(),
                    },
                ));
            }
        }
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: list_node,
            span_node: list_node,
            name,
            qualified_name,
            kind: SymbolKind::Trait,
            visibility: Some("public".to_owned()),
            attributes,
            docstring,
            signature: node_text(ctx.source, list_node).trim().to_owned(),
            references: BTreeSet::new(),
            children,
        },
    ))
}

fn extract_clj_defrecord(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    vals: &[Node<'_>],
    current_ns: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = *vals.get(1)?;
    let (_, name, attributes) = clj_sym_parts(ctx.source, name_node);
    if name.is_empty() {
        return None;
    }

    let qualified_name = qualify_name(current_ns, "/", &name);
    let mut references = BTreeSet::new();
    if let Some(fields_vec) = vals.get(2)
        && fields_vec.kind() == "vec_lit"
    {
        clj_collect_param_type_hints(ctx.source, *fields_vec, &mut references);
    }

    let mut children = Vec::new();
    for item in vals.iter().skip(3) {
        if item.kind() == "sym_lit" {
            let proto = node_text(ctx.source, *item).trim();
            if !proto.is_empty() {
                references.insert(make_ref(proto.to_owned(), EdgeKind::Implements));
            }
        } else if item.kind() == "list_lit" {
            let mvals = clj_list_values(*item);
            if let Some(mname_node) = mvals.first()
                && mname_node.kind() == "sym_lit"
            {
                let (_, mname, mattrs) = clj_sym_parts(ctx.source, *mname_node);
                let mut mrefs = BTreeSet::new();
                for b in mvals.iter().skip(2) {
                    clj_collect_calls(ctx.source, *b, &mut mrefs);
                }
                let sig = clj_build_callable_signature(ctx.source, *item, &mvals, 1, &mut mrefs);
                children.push(build_symbol(
                    ctx,
                    SymbolSpec {
                        node: *item,
                        span_node: *item,
                        name: mname.clone(),
                        qualified_name: format!("{qualified_name}/{mname}"),
                        kind: SymbolKind::Method,
                        visibility: Some("public".to_owned()),
                        attributes: mattrs,
                        docstring: None,
                        signature: sig,
                        references: mrefs,
                        children: Vec::new(),
                    },
                ));
            }
        }
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: list_node,
            span_node: list_node,
            name,
            qualified_name,
            kind: SymbolKind::Struct,
            visibility: Some("public".to_owned()),
            attributes,
            docstring: None,
            signature: node_text(ctx.source, list_node).trim().to_owned(),
            references,
            children,
        },
    ))
}

fn extract_clj_defmulti(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    vals: &[Node<'_>],
    current_ns: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = *vals.get(1)?;
    let (_, name, attributes) = clj_sym_parts(ctx.source, name_node);
    if name.is_empty() {
        return None;
    }

    let docstring = vals
        .get(2)
        .filter(|n| n.kind() == "str_lit")
        .map(|n| unquote_string_literal(node_text(ctx.source, *n)));

    let visibility = Some(
        if clj_is_private_meta(&attributes, None) {
            "private"
        } else {
            "public"
        }
        .to_owned(),
    );

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: list_node,
            span_node: list_node,
            name: name.clone(),
            qualified_name: qualify_name(current_ns, "/", &name),
            kind: SymbolKind::Function,
            visibility,
            attributes,
            docstring,
            signature: node_text(ctx.source, list_node).trim().to_owned(),
            references: BTreeSet::new(),
            children: Vec::new(),
        },
    ))
}

fn extract_clj_defmethod(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    vals: &[Node<'_>],
    current_ns: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = *vals.get(1)?;
    let (_, multi_name, attributes) = clj_sym_parts(ctx.source, name_node);
    if multi_name.is_empty() {
        return None;
    }

    let dispatch = vals.get(2).map_or("", |n| node_text(ctx.source, *n).trim());
    let full_name = if dispatch.is_empty() {
        multi_name
    } else {
        format!("{multi_name} {dispatch}")
    };

    let mut references = BTreeSet::new();
    let signature = clj_build_callable_signature(ctx.source, list_node, vals, 3, &mut references);
    for body_node in vals.iter().skip(4) {
        clj_collect_calls(ctx.source, *body_node, &mut references);
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: list_node,
            span_node: list_node,
            name: full_name.clone(),
            qualified_name: qualify_name(current_ns, "/", &full_name),
            kind: SymbolKind::Method,
            visibility: Some("public".to_owned()),
            attributes,
            docstring: None,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_clj_spec_def(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    vals: &[Node<'_>],
    current_ns: Option<&str>,
) -> Option<AstSymbolNode> {
    let spec_key = *vals.get(1)?;
    let name = node_text(ctx.source, spec_key).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let mut references = BTreeSet::new();
    for v in vals.iter().skip(2) {
        clj_collect_calls(ctx.source, *v, &mut references);
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: list_node,
            span_node: list_node,
            name: name.clone(),
            qualified_name: qualify_name(current_ns, "/", &name),
            kind: SymbolKind::SpecSchema,
            visibility: Some("public".to_owned()),
            attributes: Vec::new(),
            docstring: None,
            signature: node_text(ctx.source, list_node).trim().to_owned(),
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_clj_def(
    ctx: &ExtractCtx<'_>,
    list_node: Node<'_>,
    vals: &[Node<'_>],
    current_ns: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = *vals.get(1)?;
    let (_, name, attributes) = clj_sym_parts(ctx.source, name_node);
    if name.is_empty() {
        return None;
    }

    let (docstring, value_node) = match (vals.get(2), vals.get(3)) {
        (Some(doc), Some(val)) if doc.kind() == "str_lit" => (
            Some(unquote_string_literal(node_text(ctx.source, *doc))),
            Some(*val),
        ),
        (Some(val), _) => (None, Some(*val)),
        _ => (None, None),
    };

    let is_malli = is_malli_schema_def(ctx.source, &name, value_node);
    let kind = if is_malli {
        SymbolKind::SpecSchema
    } else {
        SymbolKind::Constant
    };

    let visibility = Some(
        if clj_is_private_meta(&attributes, None) {
            "private"
        } else {
            "public"
        }
        .to_owned(),
    );
    let mut references = BTreeSet::new();
    clj_collect_meta_type_hints(&attributes, &mut references);

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: list_node,
            span_node: list_node,
            name: name.clone(),
            qualified_name: qualify_name(current_ns, "/", &name),
            kind,
            visibility,
            attributes,
            docstring,
            signature: node_text(ctx.source, list_node).trim().to_owned(),
            references,
            children: Vec::new(),
        },
    ))
}

fn is_malli_schema_def(source: &str, name: &str, value_node: Option<Node<'_>>) -> bool {
    if name.ends_with("Schema") || name.ends_with("-schema") {
        return true;
    }
    let Some(val) = value_node else {
        return false;
    };
    if val.kind() == "vec_lit" {
        let items = clj_list_values(val);
        if let Some(first) = items.first()
            && first.kind() == "kwd_lit"
        {
            let kw = node_text(source, *first).trim();
            return MALLI_SCHEMA_KEYWORDS.contains(&kw);
        }
    }
    if val.kind() == "list_lit" {
        let items = clj_list_values(val);
        if let Some(first) = items.first()
            && let Some(head) = clj_head_name(source, *first)
        {
            return matches!(
                head.as_str(),
                "m/schema" | "malli.core/schema" | "mu/merge" | "m/into-schema"
            );
        }
    }
    false
}

// ============================================================================
// 3. Python
// ============================================================================

const PY_CALL_KINDS: &[&str] = &["call"];

fn extract_python_block(
    ctx: &mut ExtractCtx<'_>,
    container: Node<'_>,
    parent_qual: Option<&str>,
) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut cursor = container.walk();

    for child in container.children(&mut cursor) {
        match child.kind() {
            "import_statement" | "import_from_statement" => {
                let text = node_text(ctx.source, child).trim();
                if !text.is_empty() {
                    ctx.file_refs
                        .insert(make_ref(text.to_owned(), EdgeKind::Imports));
                }
            }
            "decorated_definition" => {
                let mut attrs = Vec::new();
                let mut inner_cursor = child.walk();
                for sub in child.children(&mut inner_cursor) {
                    match sub.kind() {
                        "decorator" => {
                            let d = node_text(ctx.source, sub).trim().to_owned();
                            if !d.is_empty() {
                                attrs.push(d);
                            }
                        }
                        "function_definition" => {
                            if let Some(sym) =
                                extract_python_fn(ctx, sub, child, parent_qual, attrs.clone())
                            {
                                out.push(sym);
                            }
                        }
                        "class_definition" => {
                            if let Some(sym) =
                                extract_python_class(ctx, sub, child, parent_qual, attrs.clone())
                            {
                                out.push(sym);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "function_definition" => {
                if let Some(sym) = extract_python_fn(ctx, child, child, parent_qual, Vec::new()) {
                    out.push(sym);
                }
            }
            "class_definition" => {
                if let Some(sym) = extract_python_class(ctx, child, child, parent_qual, Vec::new())
                {
                    out.push(sym);
                }
            }
            "type_alias_statement" => {
                if let Some(sym) = extract_python_type_alias(ctx, child, parent_qual) {
                    out.push(sym);
                }
            }
            "ERROR" => {
                out.extend(extract_python_block(ctx, child, parent_qual));
            }
            _ => {}
        }
    }
    out
}

fn python_leading_docstring(source: &str, body: Node<'_>) -> Option<String> {
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if child.kind() == "comment" {
            continue;
        }
        if child.kind() == "expression_statement"
            && let Some(expr) = child.named_child(0)
            && expr.kind() == "string"
        {
            return Some(unquote_string_literal(node_text(source, expr)));
        }
        break;
    }
    None
}

fn collect_python_type_refs(source: &str, root: Node<'_>, out: &mut BTreeSet<RawReference>) {
    let mut cursor = root.walk();
    let mut descend = true;
    let root_id = root.id();

    loop {
        let node = cursor.node();
        if descend {
            if node.kind() == "type" {
                collect_descendant_refs(source, node, &["identifier"], &[], out);
                descend = false;
                continue;
            }
            if cursor.goto_first_child() {
                continue;
            }
        }
        if node.id() == root_id {
            break;
        }
        if cursor.goto_next_sibling() {
            descend = true;
            continue;
        }
        if cursor.goto_parent() {
            descend = false;
            if cursor.node().id() == root_id {
                break;
            }
            continue;
        }
        break;
    }
}

fn extract_python_fn(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
    attributes: Vec<String>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let body = node.child_by_field_name("body");
    let docstring = body.and_then(|b| python_leading_docstring(ctx.source, b));
    let signature = signature_before_body(ctx.source, node, body);
    let kind = if parent_qual.is_some() {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };
    let visibility = Some(
        if name.starts_with('_') && !name.starts_with("__") {
            "private"
        } else {
            "public"
        }
        .to_owned(),
    );

    let mut references = BTreeSet::new();
    for field in ["parameters", "return_type"] {
        if let Some(part) = node.child_by_field_name(field) {
            collect_python_type_refs(ctx.source, part, &mut references);
        }
    }
    if let Some(body_node) = body {
        collect_descendant_refs(ctx.source, body_node, &[], PY_CALL_KINDS, &mut references);
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node,
            name: name.clone(),
            qualified_name: qualify_name(parent_qual, ".", &name),
            kind,
            visibility,
            attributes,
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_python_class(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
    attributes: Vec<String>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let body = node.child_by_field_name("body");
    let docstring = body.and_then(|b| python_leading_docstring(ctx.source, b));
    let signature = signature_before_body(ctx.source, node, body);
    let qualified_name = qualify_name(parent_qual, ".", &name);
    let visibility = Some(
        if name.starts_with('_') {
            "private"
        } else {
            "public"
        }
        .to_owned(),
    );

    let mut references = BTreeSet::new();
    if let Some(supers) = node.child_by_field_name("superclasses") {
        let mut sc = supers.walk();
        for base in supers.named_children(&mut sc) {
            let btext = node_text(ctx.source, base).trim();
            if !btext.is_empty() {
                references.insert(make_ref(btext.to_owned(), EdgeKind::Implements));
            }
        }
    }

    let children = body.map_or_default(|b| extract_python_block(ctx, b, Some(&qualified_name)));

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node,
            name,
            qualified_name,
            kind: SymbolKind::Class,
            visibility,
            attributes,
            docstring,
            signature,
            references,
            children,
        },
    ))
}

fn extract_python_type_alias(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    let left = node.named_child(0)?;
    let name = node_text(ctx.source, left).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let mut references = BTreeSet::new();
    collect_python_type_refs(ctx.source, node, &mut references);
    references.retain(|r| r.target_name != name);

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name: name.clone(),
            qualified_name: qualify_name(parent_qual, ".", &name),
            kind: SymbolKind::TypeAlias,
            visibility: Some("public".to_owned()),
            attributes: Vec::new(),
            docstring: None,
            signature: node_text(ctx.source, node).trim().to_owned(),
            references,
            children: Vec::new(),
        },
    ))
}

// ============================================================================
// 4. Haskell
// ============================================================================

const HS_TYPE_KINDS: &[&str] = &["name", "qualified"];

fn extract_haskell_root(ctx: &mut ExtractCtx<'_>, root: Node<'_>) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut module_name: Option<String> = None;
    let mut cursor = root.walk();

    for child in root.children(&mut cursor) {
        match child.kind() {
            "header" => {
                if let Some(sym) = extract_haskell_header(ctx, child) {
                    module_name = Some(sym.name.clone());
                    out.push(sym);
                }
            }
            "imports" => {
                let mut ic = child.walk();
                for imp in child.children(&mut ic) {
                    if imp.kind() == "import"
                        && let Some(m) = imp.child_by_field_name("module")
                    {
                        let text = node_text(ctx.source, m).trim();
                        if !text.is_empty() {
                            ctx.file_refs
                                .insert(make_ref(text.to_owned(), EdgeKind::Imports));
                        }
                    }
                }
            }
            "declarations" | "ERROR" => {
                out.extend(extract_haskell_decls(ctx, child, module_name.as_deref()));
            }
            _ => {}
        }
    }
    out
}

fn extract_haskell_header(ctx: &ExtractCtx<'_>, header: Node<'_>) -> Option<AstSymbolNode> {
    let mod_node = header.child_by_field_name("module")?;
    let name = node_text(ctx.source, mod_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }
    let (docstring, _) =
        collect_preceding_comments(ctx.source, header, &[], &["comment", "haddock"], false);
    Some(build_symbol(
        ctx,
        SymbolSpec {
            node: header,
            span_node: header,
            name: name.clone(),
            qualified_name: name,
            kind: SymbolKind::Module,
            visibility: Some("public".to_owned()),
            attributes: Vec::new(),
            docstring,
            signature: node_text(ctx.source, header).trim().to_owned(),
            references: BTreeSet::new(),
            children: Vec::new(),
        },
    ))
}

fn extract_haskell_decls(
    ctx: &ExtractCtx<'_>,
    container: Node<'_>,
    parent_qual: Option<&str>,
) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut pending_sig: Option<(String, String, BTreeSet<RawReference>)> = None;
    let mut cursor = container.walk();

    for child in container.children(&mut cursor) {
        match child.kind() {
            "signature" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let sname = node_text(ctx.source, name_node).trim().to_owned();
                    let stext = node_text(ctx.source, child).trim().to_owned();
                    let mut srefs = BTreeSet::new();
                    if let Some(ty) = child.child_by_field_name("type") {
                        collect_descendant_refs(ctx.source, ty, HS_TYPE_KINDS, &[], &mut srefs);
                    }
                    pending_sig = Some((sname, stext, srefs));
                }
            }
            "function" | "bind" => {
                if has_haskell_match_child(child)
                    && child.child_by_field_name("arrow").is_none()
                    && let Some(sym) =
                        extract_haskell_fn_or_bind(ctx, child, parent_qual, &mut pending_sig)
                {
                    out.push(sym);
                }
            }
            "data_type" | "newtype" | "type_synonym" | "class" | "instance" => {
                pending_sig = None;
                if let Some(sym) = extract_haskell_type_decl(ctx, child, parent_qual) {
                    out.push(sym);
                }
            }
            "ERROR" => {
                pending_sig = None;
                out.extend(extract_haskell_decls(ctx, child, parent_qual));
            }
            _ => {}
        }
    }

    out
}

pub(crate) fn has_haskell_match_child(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|c| c.kind() == "match")
}

fn extract_haskell_fn_or_bind(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    parent_qual: Option<&str>,
    pending_sig: &mut Option<(String, String, BTreeSet<RawReference>)>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let mut references = BTreeSet::new();
    let matched_sig = pending_sig
        .as_ref()
        .is_some_and(|(sig_name, _, _)| sig_name == &name);

    let signature = if matched_sig && let Some((_, sig_text, sig_refs)) = pending_sig.take() {
        references.extend(sig_refs);
        sig_text
    } else {
        let first_match = {
            let mut c = node.walk();
            node.children(&mut c).find(|ch| ch.kind() == "match")
        };
        signature_before_body(ctx.source, node, first_match)
    };

    let (docstring, _) = collect_preceding_comments(
        ctx.source,
        node,
        &["signature"],
        &["comment", "haddock"],
        false,
    );

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name: name.clone(),
            qualified_name: qualify_name(parent_qual, ".", &name),
            kind: SymbolKind::Function,
            visibility: Some("public".to_owned()),
            attributes: Vec::new(),
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_haskell_type_decl(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    let kind = match node.kind() {
        "data_type" => SymbolKind::Enum,
        "newtype" => SymbolKind::Struct,
        "type_synonym" => SymbolKind::TypeAlias,
        "class" => SymbolKind::Trait,
        "instance" => SymbolKind::Impl,
        _ => return None,
    };

    let name_node = node
        .child_by_field_name("name")
        .or_else(|| node.named_child(0))?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let (docstring, _) =
        collect_preceding_comments(ctx.source, node, &[], &["comment", "haddock"], false);
    let mut references = BTreeSet::new();
    if kind == SymbolKind::Impl {
        references.insert(make_ref(name.clone(), EdgeKind::Implements));
    }
    collect_descendant_refs(ctx.source, node, HS_TYPE_KINDS, &[], &mut references);
    references.retain(|r| r.target_name != name);

    let qualified_name = qualify_name(parent_qual, ".", &name);
    let mut children = Vec::new();
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if matches!(ch.kind(), "class_declarations" | "instance_declarations") {
            children.extend(extract_haskell_decls(ctx, ch, Some(&qualified_name)));
        }
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name,
            qualified_name,
            kind,
            visibility: Some("public".to_owned()),
            attributes: Vec::new(),
            docstring,
            signature: node_text(ctx.source, node).trim().to_owned(),
            references,
            children,
        },
    ))
}

// ============================================================================
// 5. Go
// ============================================================================

const GO_TYPE_KINDS: &[&str] = &["type_identifier", "qualified_type"];
const GO_CALL_KINDS: &[&str] = &["call_expression"];

fn extract_go_root(ctx: &mut ExtractCtx<'_>, root: Node<'_>) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut pkg_name: Option<String> = None;
    let mut cursor = root.walk();

    for child in root.children(&mut cursor) {
        match child.kind() {
            "package_clause" => {
                if let Some(pkg) = child.named_child(0) {
                    let name = node_text(ctx.source, pkg).trim().to_owned();
                    if !name.is_empty() {
                        pkg_name = Some(name.clone());
                        out.push(build_symbol(
                            ctx,
                            SymbolSpec {
                                node: child,
                                span_node: child,
                                name: name.clone(),
                                qualified_name: name,
                                kind: SymbolKind::Module,
                                visibility: Some("public".to_owned()),
                                attributes: Vec::new(),
                                docstring: None,
                                signature: node_text(ctx.source, child).trim().to_owned(),
                                references: BTreeSet::new(),
                                children: Vec::new(),
                            },
                        ));
                    }
                }
            }
            "import_declaration" => {
                collect_go_imports(ctx.source, child, &mut ctx.file_refs);
            }
            "function_declaration" => {
                if let Some(sym) = extract_go_fn(ctx, child, pkg_name.as_deref()) {
                    out.push(sym);
                }
            }
            "method_declaration" => {
                if let Some(sym) = extract_go_method(ctx, child, pkg_name.as_deref()) {
                    out.push(sym);
                }
            }
            "type_declaration" => {
                out.extend(extract_go_type_decl(ctx, child, pkg_name.as_deref()));
            }
            "const_declaration" | "var_declaration" => {
                out.extend(extract_go_const_or_var(ctx, child, pkg_name.as_deref()));
            }
            "ERROR" => {
                out.extend(extract_go_root(ctx, child));
            }
            _ => {}
        }
    }
    out
}

fn go_visibility(name: &str) -> String {
    if name.chars().next().is_some_and(char::is_uppercase) {
        "public".to_owned()
    } else {
        "private".to_owned()
    }
}

fn collect_go_imports(source: &str, import_node: Node<'_>, out: &mut BTreeSet<RawReference>) {
    let mut cursor = import_node.walk();
    let mut descend = true;
    let root_id = import_node.id();

    loop {
        let node = cursor.node();
        if descend {
            if node.kind() == "import_spec"
                && let Some(path) = node.child_by_field_name("path")
            {
                let cleaned = unquote_string_literal(node_text(source, path));
                if !cleaned.is_empty() {
                    out.insert(make_ref(cleaned, EdgeKind::Imports));
                }
            }
            if cursor.goto_first_child() {
                continue;
            }
        }
        if node.id() == root_id {
            break;
        }
        if cursor.goto_next_sibling() {
            descend = true;
            continue;
        }
        if cursor.goto_parent() {
            descend = false;
            if cursor.node().id() == root_id {
                break;
            }
            continue;
        }
        break;
    }
}

fn extract_go_fn(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    pkg_name: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let body = node.child_by_field_name("body");
    let signature = signature_before_body(ctx.source, node, body);
    let (docstring, _) = collect_preceding_comments(ctx.source, node, &[], &["comment"], false);

    let mut references = BTreeSet::new();
    for field in ["parameters", "result", "type_parameters"] {
        if let Some(part) = node.child_by_field_name(field) {
            collect_descendant_refs(ctx.source, part, GO_TYPE_KINDS, &[], &mut references);
        }
    }
    if let Some(body_node) = body {
        collect_descendant_refs(
            ctx.source,
            body_node,
            GO_TYPE_KINDS,
            GO_CALL_KINDS,
            &mut references,
        );
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name: name.clone(),
            qualified_name: qualify_name(pkg_name, ".", &name),
            kind: SymbolKind::Function,
            visibility: Some(go_visibility(&name)),
            attributes: Vec::new(),
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_go_method(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    pkg_name: Option<&str>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let mut references = BTreeSet::new();
    let receiver_type = node.child_by_field_name("receiver").and_then(|rec| {
        collect_descendant_refs(ctx.source, rec, GO_TYPE_KINDS, &[], &mut references);
        let mut tc = BTreeSet::new();
        collect_descendant_refs(ctx.source, rec, &["type_identifier"], &[], &mut tc);
        tc.into_iter().next().map(|r| r.target_name)
    });

    let parent_qual = receiver_type
        .as_deref()
        .map(|rt| qualify_name(pkg_name, ".", rt))
        .or_else(|| pkg_name.map(ToOwned::to_owned));

    let body = node.child_by_field_name("body");
    let signature = signature_before_body(ctx.source, node, body);
    let (docstring, _) = collect_preceding_comments(ctx.source, node, &[], &["comment"], false);

    for field in ["parameters", "result"] {
        if let Some(part) = node.child_by_field_name(field) {
            collect_descendant_refs(ctx.source, part, GO_TYPE_KINDS, &[], &mut references);
        }
    }
    if let Some(body_node) = body {
        collect_descendant_refs(
            ctx.source,
            body_node,
            GO_TYPE_KINDS,
            GO_CALL_KINDS,
            &mut references,
        );
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name: name.clone(),
            qualified_name: qualify_name(parent_qual.as_deref(), ".", &name),
            kind: SymbolKind::Method,
            visibility: Some(go_visibility(&name)),
            attributes: Vec::new(),
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_go_type_decl(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    pkg_name: Option<&str>,
) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let (decl_doc, _) = collect_preceding_comments(ctx.source, node, &[], &["comment"], false);
    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        if child.kind() == "type_spec"
            && let Some(name_node) = child.child_by_field_name("name")
        {
            let name = node_text(ctx.source, name_node).trim().to_owned();
            if name.is_empty() {
                continue;
            }
            let type_node = child.child_by_field_name("type");
            let kind = match type_node.map(|t| t.kind()) {
                Some("struct_type") => SymbolKind::Struct,
                Some("interface_type") => SymbolKind::Trait,
                _ => SymbolKind::TypeAlias,
            };
            let mut references = BTreeSet::new();
            collect_descendant_refs(ctx.source, child, GO_TYPE_KINDS, &[], &mut references);
            references.retain(|r| r.target_name != name);

            out.push(build_symbol(
                ctx,
                SymbolSpec {
                    node: child,
                    span_node: node,
                    name: name.clone(),
                    qualified_name: qualify_name(pkg_name, ".", &name),
                    kind,
                    visibility: Some(go_visibility(&name)),
                    attributes: Vec::new(),
                    docstring: decl_doc.clone(),
                    signature: node_text(ctx.source, node).trim().to_owned(),
                    references,
                    children: Vec::new(),
                },
            ));
        }
    }
    out
}

fn extract_go_const_or_var(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    pkg_name: Option<&str>,
) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if matches!(child.kind(), "const_spec" | "var_spec")
            && let Some(name_node) = child.child_by_field_name("name")
        {
            let name = node_text(ctx.source, name_node).trim().to_owned();
            if name.is_empty() {
                continue;
            }
            out.push(build_symbol(
                ctx,
                SymbolSpec {
                    node: child,
                    span_node: child,
                    name: name.clone(),
                    qualified_name: qualify_name(pkg_name, ".", &name),
                    kind: SymbolKind::Constant,
                    visibility: Some(go_visibility(&name)),
                    attributes: Vec::new(),
                    docstring: None,
                    signature: node_text(ctx.source, child).trim().to_owned(),
                    references: BTreeSet::new(),
                    children: Vec::new(),
                },
            ));
        }
    }
    out
}

// ============================================================================
// 6 & 7. TypeScript / TSX / JavaScript / JSX
// ============================================================================

const JSTS_TYPE_KINDS: &[&str] = &["type_identifier", "nested_type_identifier"];
const JSTS_CALL_KINDS: &[&str] = &["call_expression", "new_expression"];

fn extract_js_ts_block(
    ctx: &mut ExtractCtx<'_>,
    container: Node<'_>,
    parent_qual: Option<&str>,
) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut cursor = container.walk();

    for child in container.children(&mut cursor) {
        match child.kind() {
            "import_statement" => {
                if let Some(src) = child.child_by_field_name("source") {
                    let cleaned = unquote_string_literal(node_text(ctx.source, src));
                    if !cleaned.is_empty() {
                        ctx.file_refs.insert(make_ref(cleaned, EdgeKind::Imports));
                    }
                }
            }
            "export_statement" => {
                if let Some(decl) = child.child_by_field_name("declaration") {
                    out.extend(extract_js_ts_decl(
                        ctx,
                        decl,
                        child,
                        parent_qual,
                        Some("export".to_owned()),
                    ));
                }
            }
            "ERROR" => {
                out.extend(extract_js_ts_block(ctx, child, parent_qual));
            }
            _ => {
                out.extend(extract_js_ts_decl(ctx, child, child, parent_qual, None));
            }
        }
    }
    out
}

fn extract_js_ts_decl(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
    export_vis: Option<String>,
) -> Vec<AstSymbolNode> {
    match node.kind() {
        "function_declaration" | "generator_function_declaration" | "function_signature" => {
            extract_js_ts_fn(
                ctx,
                node,
                span_node,
                parent_qual,
                export_vis,
                SymbolKind::Function,
            )
            .into_iter()
            .collect()
        }
        "method_definition" | "method_signature" => extract_js_ts_fn(
            ctx,
            node,
            span_node,
            parent_qual,
            export_vis,
            SymbolKind::Method,
        )
        .into_iter()
        .collect(),
        "class_declaration" | "abstract_class_declaration" => {
            extract_js_ts_class(ctx, node, span_node, parent_qual, export_vis)
                .into_iter()
                .collect()
        }
        "interface_declaration" | "type_alias_declaration" | "enum_declaration" => {
            extract_js_ts_type_decl(ctx, node, span_node, parent_qual, export_vis)
                .into_iter()
                .collect()
        }
        "lexical_declaration" | "variable_declaration" => {
            extract_js_ts_var_decl(ctx, node, span_node, parent_qual, export_vis.as_deref())
        }
        _ => Vec::new(),
    }
}

fn extract_js_ts_fn(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
    visibility: Option<String>,
    kind: SymbolKind,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let body = node.child_by_field_name("body");
    let signature = signature_before_body(ctx.source, span_node, body);
    let (docstring, attributes) =
        collect_preceding_comments(ctx.source, span_node, &["decorator"], &["comment"], false);

    let mut references = BTreeSet::new();
    for field in ["parameters", "return_type", "type_parameters"] {
        if let Some(part) = node.child_by_field_name(field) {
            collect_descendant_refs(ctx.source, part, JSTS_TYPE_KINDS, &[], &mut references);
        }
    }
    if let Some(body_node) = body {
        collect_descendant_refs(
            ctx.source,
            body_node,
            JSTS_TYPE_KINDS,
            JSTS_CALL_KINDS,
            &mut references,
        );
    }

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node,
            name: name.clone(),
            qualified_name: qualify_name(parent_qual, ".", &name),
            kind,
            visibility,
            attributes,
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_js_ts_class(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
    visibility: Option<String>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let body = node.child_by_field_name("body");
    let signature = signature_before_body(ctx.source, span_node, body);
    let (docstring, attributes) =
        collect_preceding_comments(ctx.source, span_node, &["decorator"], &["comment"], false);
    let qualified_name = qualify_name(parent_qual, ".", &name);

    let mut references = BTreeSet::new();
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.kind() == "class_heritage" {
            let mut hc = ch.walk();
            for clause in ch.children(&mut hc) {
                let mut cc = BTreeSet::new();
                collect_descendant_refs(
                    ctx.source,
                    clause,
                    &["identifier", "type_identifier"],
                    &[],
                    &mut cc,
                );
                for r in cc {
                    references.insert(make_ref(r.target_name, EdgeKind::Implements));
                }
            }
        }
    }

    let children = body.map_or_default(|b| extract_js_ts_block(ctx, b, Some(&qualified_name)));

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node,
            name,
            qualified_name,
            kind: SymbolKind::Class,
            visibility,
            attributes,
            docstring,
            signature,
            references,
            children,
        },
    ))
}

fn extract_js_ts_type_decl(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
    visibility: Option<String>,
) -> Option<AstSymbolNode> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let kind = match node.kind() {
        "interface_declaration" => SymbolKind::Trait,
        "type_alias_declaration" => SymbolKind::TypeAlias,
        "enum_declaration" => SymbolKind::Enum,
        _ => return None,
    };

    let (docstring, attributes) =
        collect_preceding_comments(ctx.source, span_node, &["decorator"], &["comment"], false);
    let mut references = BTreeSet::new();
    collect_descendant_refs(ctx.source, node, JSTS_TYPE_KINDS, &[], &mut references);
    references.retain(|r| r.target_name != name);

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node,
            name: name.clone(),
            qualified_name: qualify_name(parent_qual, ".", &name),
            kind,
            visibility,
            attributes,
            docstring,
            signature: node_text(ctx.source, span_node).trim().to_owned(),
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_js_ts_var_decl(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
    visibility: Option<&str>,
) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let (docstring, attributes) =
        collect_preceding_comments(ctx.source, span_node, &["decorator"], &["comment"], false);

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        if name_node.kind() != "identifier" {
            continue;
        }
        let name = node_text(ctx.source, name_node).trim().to_owned();
        if name.is_empty() {
            continue;
        }

        let value = child.child_by_field_name("value");
        let is_callable =
            value.is_some_and(|v| matches!(v.kind(), "arrow_function" | "function_expression"));
        let kind = if is_callable {
            SymbolKind::Function
        } else {
            SymbolKind::Constant
        };

        let mut references = BTreeSet::new();
        let body = value.and_then(|v| {
            if is_callable {
                v.child_by_field_name("body")
            } else {
                None
            }
        });
        if let Some(ty) = child.child_by_field_name("type") {
            collect_descendant_refs(ctx.source, ty, JSTS_TYPE_KINDS, &[], &mut references);
        }
        if let Some(val) = value {
            for field in ["parameters", "return_type", "type_parameters"] {
                if let Some(part) = val.child_by_field_name(field) {
                    collect_descendant_refs(
                        ctx.source,
                        part,
                        JSTS_TYPE_KINDS,
                        &[],
                        &mut references,
                    );
                }
            }
        }
        if let Some(body_node) = body {
            collect_descendant_refs(
                ctx.source,
                body_node,
                JSTS_TYPE_KINDS,
                JSTS_CALL_KINDS,
                &mut references,
            );
        }

        let signature = if is_callable {
            signature_before_body(ctx.source, span_node, body)
        } else {
            node_text(ctx.source, span_node).trim().to_owned()
        };

        out.push(build_symbol(
            ctx,
            SymbolSpec {
                node: child,
                span_node,
                name: name.clone(),
                qualified_name: qualify_name(parent_qual, ".", &name),
                kind,
                visibility: visibility.map(ToOwned::to_owned),
                attributes: attributes.clone(),
                docstring: docstring.clone(),
                signature,
                references,
                children: Vec::new(),
            },
        ));
    }

    out
}

// ============================================================================
// 8 & 9. C and C++
// ============================================================================

const C_TYPE_KINDS: &[&str] = &["type_identifier", "qualified_identifier"];
const C_CALL_KINDS: &[&str] = &["call_expression"];

fn extract_c_cpp_block(
    ctx: &mut ExtractCtx<'_>,
    container: Node<'_>,
    parent_qual: Option<&str>,
) -> Vec<AstSymbolNode> {
    let mut out = Vec::new();
    let mut cursor = container.walk();

    for child in container.children(&mut cursor) {
        match child.kind() {
            "preproc_include" => {
                if let Some(path) = child.child_by_field_name("path") {
                    let raw = node_text(ctx.source, path)
                        .trim()
                        .trim_matches(|c| c == '"' || c == '<' || c == '>');
                    if !raw.is_empty() {
                        ctx.file_refs
                            .insert(make_ref(raw.to_owned(), EdgeKind::Imports));
                    }
                }
            }
            "function_definition" => {
                if let Some(sym) = extract_c_cpp_fn(ctx, child, child, parent_qual) {
                    out.push(sym);
                }
            }
            "template_declaration" => {
                let mut tc = child.walk();
                for inner in child.children(&mut tc) {
                    match inner.kind() {
                        "function_definition" => {
                            if let Some(sym) = extract_c_cpp_fn(ctx, inner, child, parent_qual) {
                                out.push(sym);
                            }
                        }
                        "class_specifier" | "struct_specifier" => {
                            if let Some(sym) = extract_c_cpp_type(ctx, inner, child, parent_qual) {
                                out.push(sym);
                            }
                        }
                        "alias_declaration" => {
                            if let Some(sym) = extract_c_cpp_alias(ctx, inner, child, parent_qual) {
                                out.push(sym);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier" => {
                if let Some(sym) = extract_c_cpp_type(ctx, child, child, parent_qual) {
                    out.push(sym);
                }
            }
            "declaration" => {
                if let Some(sym) = extract_c_cpp_declaration(ctx, child, parent_qual) {
                    out.push(sym);
                }
            }
            "type_definition" | "alias_declaration" => {
                if let Some(sym) = extract_c_cpp_alias(ctx, child, child, parent_qual) {
                    out.push(sym);
                }
            }
            "namespace_definition" => {
                out.push(extract_cpp_namespace(ctx, child, parent_qual));
            }
            "preproc_def" | "preproc_function_def" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = node_text(ctx.source, name_node).trim().to_owned();
                    if !name.is_empty() {
                        out.push(build_symbol(
                            ctx,
                            SymbolSpec {
                                node: child,
                                span_node: child,
                                name: name.clone(),
                                qualified_name: qualify_name(parent_qual, "::", &name),
                                kind: SymbolKind::Macro,
                                visibility: Some("public".to_owned()),
                                attributes: Vec::new(),
                                docstring: None,
                                signature: node_text(ctx.source, child).trim().to_owned(),
                                references: BTreeSet::new(),
                                children: Vec::new(),
                            },
                        ));
                    }
                }
            }
            "ERROR" => {
                out.extend(extract_c_cpp_block(ctx, child, parent_qual));
            }
            _ => {}
        }
    }
    out
}

fn find_c_declarator_name(source: &str, node: Node<'_>) -> Option<String> {
    let mut cur = node;
    for _ in 0..16 {
        match cur.kind() {
            "identifier" | "field_identifier" | "type_identifier" | "destructor_name"
            | "operator_name" => {
                let text = node_text(source, cur).trim();
                return (!text.is_empty()).then(|| text.to_owned());
            }
            "qualified_identifier" => {
                let text = node_text(source, cur).trim();
                return (!text.is_empty()).then(|| text.to_owned());
            }
            _ => {
                cur = cur.child_by_field_name("declarator")?;
            }
        }
    }
    None
}

fn extract_c_cpp_fn(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    let decl = node.child_by_field_name("declarator")?;
    let raw_name = find_c_declarator_name(ctx.source, decl)?;
    let short_name = raw_name.rsplit("::").next().unwrap_or(&raw_name).to_owned();
    let qualified_name = if raw_name.contains("::") {
        qualify_name(parent_qual, "::", &raw_name)
    } else {
        qualify_name(parent_qual, "::", &short_name)
    };
    let kind = if parent_qual.is_some() || raw_name.contains("::") {
        SymbolKind::Method
    } else {
        SymbolKind::Function
    };

    let body = node.child_by_field_name("body");
    let signature = signature_before_body(ctx.source, span_node, body);
    let (docstring, _) =
        collect_preceding_comments(ctx.source, span_node, &[], &["comment"], false);

    let mut references = BTreeSet::new();
    if let Some(ty) = node.child_by_field_name("type") {
        collect_descendant_refs(ctx.source, ty, C_TYPE_KINDS, &[], &mut references);
    }
    collect_descendant_refs(ctx.source, decl, C_TYPE_KINDS, &[], &mut references);
    if let Some(body_node) = body {
        collect_descendant_refs(
            ctx.source,
            body_node,
            C_TYPE_KINDS,
            C_CALL_KINDS,
            &mut references,
        );
    }
    references.retain(|r| r.target_name != raw_name && r.target_name != short_name);

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node,
            name: short_name,
            qualified_name,
            kind,
            visibility: None,
            attributes: Vec::new(),
            docstring,
            signature,
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_c_cpp_type(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    let body = node.child_by_field_name("body")?;
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(ctx.source, name_node).trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let kind = match node.kind() {
        "struct_specifier" | "union_specifier" => SymbolKind::Struct,
        "enum_specifier" => SymbolKind::Enum,
        "class_specifier" => SymbolKind::Class,
        _ => return None,
    };

    let qualified_name = qualify_name(parent_qual, "::", &name);
    let (docstring, _) =
        collect_preceding_comments(ctx.source, span_node, &[], &["comment"], false);

    let mut references = BTreeSet::new();
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.kind() == "base_class_clause" {
            let mut bc = BTreeSet::new();
            collect_descendant_refs(ctx.source, ch, C_TYPE_KINDS, &[], &mut bc);
            for r in bc {
                references.insert(make_ref(r.target_name, EdgeKind::Implements));
            }
        }
    }
    collect_descendant_refs(ctx.source, body, C_TYPE_KINDS, &[], &mut references);
    references.retain(|r| r.target_name != name);

    let children = if body.kind() == "field_declaration_list" {
        extract_c_cpp_block(ctx, body, Some(&qualified_name))
    } else {
        Vec::new()
    };

    let signature = if children.is_empty() {
        node_text(ctx.source, span_node).trim().to_owned()
    } else {
        signature_before_body(ctx.source, span_node, Some(body))
    };

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node,
            name,
            qualified_name,
            kind,
            visibility: Some("public".to_owned()),
            attributes: Vec::new(),
            docstring,
            signature,
            references,
            children,
        },
    ))
}

fn extract_c_cpp_declaration(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    if let Some(ty) = node.child_by_field_name("type")
        && matches!(
            ty.kind(),
            "struct_specifier" | "union_specifier" | "enum_specifier" | "class_specifier"
        )
        && ty.child_by_field_name("body").is_some()
    {
        return extract_c_cpp_type(ctx, ty, node, parent_qual);
    }

    let decl = node.child_by_field_name("declarator")?;
    if !contains_node_kind(decl, "function_declarator") {
        return None;
    }

    let name = find_c_declarator_name(ctx.source, decl)?;
    let mut references = BTreeSet::new();
    if let Some(ty) = node.child_by_field_name("type") {
        collect_descendant_refs(ctx.source, ty, C_TYPE_KINDS, &[], &mut references);
    }
    collect_descendant_refs(ctx.source, decl, C_TYPE_KINDS, &[], &mut references);
    references.retain(|r| r.target_name != name);
    let (docstring, _) = collect_preceding_comments(ctx.source, node, &[], &["comment"], false);

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name: name.clone(),
            qualified_name: qualify_name(parent_qual, "::", &name),
            kind: SymbolKind::Function,
            visibility: None,
            attributes: Vec::new(),
            docstring,
            signature: node_text(ctx.source, node).trim().to_owned(),
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_c_cpp_alias(
    ctx: &ExtractCtx<'_>,
    node: Node<'_>,
    span_node: Node<'_>,
    parent_qual: Option<&str>,
) -> Option<AstSymbolNode> {
    let name = if let Some(n) = node.child_by_field_name("name") {
        node_text(ctx.source, n).trim().to_owned()
    } else {
        let d = node.child_by_field_name("declarator")?;
        find_c_declarator_name(ctx.source, d)?
    };
    if name.is_empty() {
        return None;
    }

    let mut references = BTreeSet::new();
    collect_descendant_refs(ctx.source, node, C_TYPE_KINDS, &[], &mut references);
    references.retain(|r| r.target_name != name);
    let (docstring, _) =
        collect_preceding_comments(ctx.source, span_node, &[], &["comment"], false);

    Some(build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node,
            name: name.clone(),
            qualified_name: qualify_name(parent_qual, "::", &name),
            kind: SymbolKind::TypeAlias,
            visibility: Some("public".to_owned()),
            attributes: Vec::new(),
            docstring,
            signature: node_text(ctx.source, span_node).trim().to_owned(),
            references,
            children: Vec::new(),
        },
    ))
}

fn extract_cpp_namespace(
    ctx: &mut ExtractCtx<'_>,
    node: Node<'_>,
    parent_qual: Option<&str>,
) -> AstSymbolNode {
    let name = node.child_by_field_name("name").map_or_else(
        || "<anonymous>".to_owned(),
        |n| node_text(ctx.source, n).trim().to_owned(),
    );
    let body = node.child_by_field_name("body");
    let qualified_name = qualify_name(parent_qual, "::", &name);
    let children = body.map_or_default(|b| extract_c_cpp_block(ctx, b, Some(&qualified_name)));

    build_symbol(
        ctx,
        SymbolSpec {
            node,
            span_node: node,
            name,
            qualified_name,
            kind: SymbolKind::Namespace,
            visibility: Some("public".to_owned()),
            attributes: Vec::new(),
            docstring: None,
            signature: signature_before_body(ctx.source, node, body),
            references: BTreeSet::new(),
            children,
        },
    )
}

fn contains_node_kind(root: Node<'_>, target_kind: &str) -> bool {
    let mut cursor = root.walk();
    let mut descend = true;
    let root_id = root.id();

    loop {
        let node = cursor.node();
        if descend {
            if node.kind() == target_kind {
                return true;
            }
            if cursor.goto_first_child() {
                continue;
            }
        }
        if node.id() == root_id {
            return false;
        }
        if cursor.goto_next_sibling() {
            descend = true;
            continue;
        }
        if cursor.goto_parent() {
            descend = false;
            if cursor.node().id() == root_id {
                return false;
            }
            continue;
        }
        return false;
    }
}
