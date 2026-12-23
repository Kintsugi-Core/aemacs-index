//! Zero-daemon, zero-`mmap` `ScipBackend` implementing [`SemanticBackend`].
//!
//! Reads precomputed `<repo>/index.scip` or `<repo>/.aemacs-index/index.scip`
//! through [`ConfinedWorkspace`](crate::fs::ConfinedWorkspace) in fixed `64 KiB`
//! heap chunks, validates protobuf wire bounds before decoding, and indexes
//! symbols, call edges, and boundary types in deterministic [`BTreeMap`]
//! structures tagged [`ProvenanceTier::LspVerified`].

use cap_std::time::SystemTime;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::context::WorkspaceContext;
use crate::error::AxError;
use crate::fs::IO_CHUNK_BYTES;
use crate::semantic::scip_proto::{
    SCIP_MAX_TOTAL_INDEX_BYTES, ScipDocument, ScipIndex, ScipSymbolInformation, decode_scip_index,
    is_scip_definition, scip_range_to_line_range,
};
use crate::semantic::{ResolvedSemanticSymbol, SemanticBackend};
use crate::syntax::{AstSymbolNode, parse_source};
use crate::tools::contracts::{CausalEdge, SliceDirection, TypeStubRecord};
use crate::types::{EdgeKind, LanguageId, LineRange, ProvenanceTier, RelPath, SymbolKind};

/// Candidate workspace-relative paths probed in priority order for offline `.scip` files.
pub const SCIP_INDEX_CANDIDATE_PATHS: [&str; 2] = ["index.scip", ".aemacs-index/index.scip"];

/// Zero-daemon [`SemanticBackend`] backed by offline Sourcegraph `.scip` indexes.
///
/// Never spawns child processes, never invokes an external `scip` CLI, and never uses
/// `mmap`. All disk reads stream through [`ConfinedWorkspace`](crate::fs::ConfinedWorkspace)
/// in `64 KiB` heap chunks bounded by [`SCIP_MAX_TOTAL_INDEX_BYTES`].
#[derive(Debug, Default)]
pub struct ScipBackend {
    preloaded: Option<Arc<ScipGraphIndex>>,
    cache: Mutex<Option<CachedScipIndex>>,
}

#[derive(Debug)]
struct CachedScipIndex {
    repo_root: PathBuf,
    source_path: String,
    file_len: u64,
    modified: Option<SystemTime>,
    index: Arc<ScipGraphIndex>,
}

#[derive(Debug, Clone)]
struct ScipDefinitionRecord {
    scip_symbol: String,
    path: RelPath,
    language: LanguageId,
    def_range: LineRange,
    name: String,
    qualified_name: String,
    kind: SymbolKind,
    signature: String,
}

#[derive(Debug, Clone)]
struct DefSpan {
    enclosing_range: LineRange,
    def_range: LineRange,
    scip_symbol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CallRelation {
    from_symbol: String,
    to_symbol: String,
    kind: EdgeKind,
}

#[derive(Debug)]
struct ScipGraphIndex {
    languages: BTreeSet<LanguageId>,
    definitions: BTreeMap<String, ScipDefinitionRecord>,
    by_qualified_name: BTreeMap<String, BTreeSet<String>>,
    by_short_name: BTreeMap<String, BTreeSet<String>>,
    outgoing_edges: BTreeMap<String, BTreeSet<CallRelation>>,
    incoming_edges: BTreeMap<String, BTreeSet<CallRelation>>,
    boundary_types: BTreeMap<String, BTreeSet<String>>,
    symbol_stubs: BTreeMap<String, ParsedStub>,
}

#[derive(Debug, Clone)]
struct ParsedStub {
    name: String,
    qualified_name: String,
    kind: SymbolKind,
    signature: String,
}

impl ScipBackend {
    /// Creates a lazy zero-daemon [`ScipBackend`] that reads `<repo>/index.scip` or
    /// `<repo>/.aemacs-index/index.scip` on demand through [`WorkspaceContext`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            preloaded: None,
            cache: Mutex::new(None),
        }
    }

    /// Constructs a [`ScipBackend`] directly from untrusted raw `.scip` protobuf bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AxError::ResourceLimitOrMaliciousArchive`] (`exit 8`) if wire-bounds
    /// validation or protobuf decoding fails.
    pub fn from_scip_bytes(bytes: &[u8]) -> Result<Self, AxError> {
        let index = decode_scip_index(bytes)?;
        Ok(Self::from_scip_index(&index))
    }

    /// Constructs a [`ScipBackend`] from an already-decoded [`ScipIndex`].
    #[must_use]
    pub fn from_scip_index(index: &ScipIndex) -> Self {
        Self {
            preloaded: Some(Arc::new(ScipGraphIndex::build(index))),
            cache: Mutex::new(None),
        }
    }

    /// Returns `true` if a confined `.scip` index file exists in `ctx` at one of
    /// [`SCIP_INDEX_CANDIDATE_PATHS`].
    #[must_use]
    pub fn has_index_in(ctx: &WorkspaceContext) -> bool {
        SCIP_INDEX_CANDIDATE_PATHS.iter().any(|candidate| {
            RelPath::parse(candidate)
                .ok()
                .and_then(|rel| ctx.workspace().open_read(&rel).ok())
                .and_then(|file| file.metadata().ok())
                .is_some_and(|meta| meta.is_file())
        })
    }

    fn load_index(&self, ctx: &WorkspaceContext) -> Result<Arc<ScipGraphIndex>, AxError> {
        if let Some(preloaded) = &self.preloaded {
            return Ok(Arc::clone(preloaded));
        }

        let (source_rel, mut file, meta) = open_first_scip_file(ctx)?;
        let file_len = meta.len();
        let modified = meta.modified().ok();
        let repo_root = ctx.repo_root().to_path_buf();

        if let Some(cached) = self.cached_if_fresh(&repo_root, &source_rel, file_len, modified) {
            return Ok(cached);
        }

        let raw_bytes = stream_read_bounded_scip(&mut file, &source_rel, file_len)?;
        let decoded = decode_scip_index(&raw_bytes)?;
        let built = Arc::new(ScipGraphIndex::build(&decoded));

        self.store_cache(CachedScipIndex {
            repo_root,
            source_path: source_rel.as_str().to_owned(),
            file_len,
            modified,
            index: Arc::clone(&built),
        });

        Ok(built)
    }

    fn cached_if_fresh(
        &self,
        repo_root: &std::path::Path,
        source_rel: &RelPath,
        file_len: u64,
        modified: Option<SystemTime>,
    ) -> Option<Arc<ScipGraphIndex>> {
        let guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().and_then(|cached| {
            if cached.repo_root == repo_root
                && cached.source_path == source_rel.as_str()
                && cached.file_len == file_len
                && cached.modified == modified
            {
                Some(Arc::clone(&cached.index))
            } else {
                None
            }
        })
    }

    fn store_cache(&self, entry: CachedScipIndex) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(entry);
    }
}

impl SemanticBackend for ScipBackend {
    fn backend_name(&self) -> &'static str {
        "scip"
    }

    fn provenance_tier(&self) -> ProvenanceTier {
        ProvenanceTier::LspVerified
    }

    fn supports_language(&self, lang: LanguageId) -> bool {
        if let Some(preloaded) = &self.preloaded {
            return preloaded.languages.contains(&lang);
        }
        let cached_langs = {
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .as_ref()
                .map(|entry| entry.index.languages.contains(&lang))
        };
        cached_langs.unwrap_or(true)
    }

    fn resolve_symbol(
        &self,
        ctx: &WorkspaceContext,
        symbol: &str,
        file_hint: Option<&RelPath>,
    ) -> Result<Option<ResolvedSemanticSymbol>, AxError> {
        let index = self.load_index(ctx)?;
        let Some(def) = index.find_definition(symbol, file_hint) else {
            return Ok(None);
        };
        Ok(Some(enrich_with_ast(ctx, def)))
    }

    fn call_edges(
        &self,
        ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
        direction: SliceDirection,
    ) -> Result<Vec<CausalEdge>, AxError> {
        let index = self.load_index(ctx)?;
        let Some(focal_sym) = index.find_symbol_key(focal) else {
            return Ok(Vec::new());
        };

        let mut relations: BTreeSet<CallRelation> = BTreeSet::new();
        if matches!(direction, SliceDirection::Outgoing | SliceDirection::Both)
            && let Some(outgoing) = index.outgoing_edges.get(focal_sym)
        {
            relations.extend(outgoing.iter().cloned());
        }
        if matches!(direction, SliceDirection::Incoming | SliceDirection::Both)
            && let Some(incoming) = index.incoming_edges.get(focal_sym)
        {
            relations.extend(incoming.iter().cloned());
        }

        let edges = relations
            .into_iter()
            .map(|rel| CausalEdge {
                from_symbol: index.display_qualified_name(&rel.from_symbol),
                to_symbol: index.display_qualified_name(&rel.to_symbol),
                kind: rel.kind,
                provenance: ProvenanceTier::LspVerified,
                confidence: ProvenanceTier::LspVerified.weight(),
            })
            .collect();

        Ok(edges)
    }

    fn boundary_types(
        &self,
        ctx: &WorkspaceContext,
        focal: &ResolvedSemanticSymbol,
    ) -> Result<Vec<TypeStubRecord>, AxError> {
        let index = self.load_index(ctx)?;
        let Some(focal_sym) = index.find_symbol_key(focal) else {
            return Ok(Vec::new());
        };
        let Some(type_syms) = index.boundary_types.get(focal_sym) else {
            return Ok(Vec::new());
        };

        let mut stubs: Vec<TypeStubRecord> = type_syms
            .iter()
            .map(|type_sym| build_type_stub(ctx, &index, type_sym))
            .collect();

        stubs.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.range.cmp(&b.range))
                .then_with(|| a.name.cmp(&b.name))
        });
        stubs.dedup();
        Ok(stubs)
    }
}

impl ScipGraphIndex {
    fn build(index: &ScipIndex) -> Self {
        let symbol_infos = collect_symbol_infos(index);
        let mut symbol_stubs: BTreeMap<String, ParsedStub> = symbol_infos
            .iter()
            .map(|(&sym_str, info)| {
                (
                    sym_str.to_owned(),
                    parse_scip_symbol_descriptor(sym_str, None, Some(info)),
                )
            })
            .collect();

        let mut builder = GraphIndexBuilder::new();
        builder.collect_definitions(index, &symbol_infos, &mut symbol_stubs);
        builder.collect_relationships(&symbol_infos, &symbol_stubs);
        builder.collect_occurrence_edges(index, &symbol_stubs);
        builder.finish(symbol_stubs)
    }

    fn find_definition(
        &self,
        query: &str,
        file_hint: Option<&RelPath>,
    ) -> Option<&ScipDefinitionRecord> {
        if let Some(exact) = self.definitions.get(query)
            && file_hint.is_none_or(|hint| hint == &exact.path)
        {
            return Some(exact);
        }

        let pick = |candidates: &BTreeSet<String>| -> Option<&ScipDefinitionRecord> {
            candidates
                .iter()
                .filter_map(|sym| self.definitions.get(sym))
                .find(|def| file_hint.is_none_or(|hint| hint == &def.path))
        };

        self.by_qualified_name
            .get(query)
            .and_then(pick)
            .or_else(|| self.by_short_name.get(query).and_then(pick))
    }

    fn find_symbol_key(&self, focal: &ResolvedSemanticSymbol) -> Option<&str> {
        if let Some(def) = self.find_definition(&focal.qualified_name, Some(&focal.path)) {
            return Some(def.scip_symbol.as_str());
        }
        let target_start_line = focal.range.start_line;
        self.definitions
            .values()
            .find(|def| {
                def.path == focal.path
                    && def.def_range.start_line == target_start_line
                    && def.name == focal.name
            })
            .map(|def| def.scip_symbol.as_str())
    }

    fn display_qualified_name(&self, scip_symbol: &str) -> String {
        if let Some(def) = self.definitions.get(scip_symbol) {
            return def.qualified_name.clone();
        }
        if let Some(stub) = self.symbol_stubs.get(scip_symbol) {
            return stub.qualified_name.clone();
        }
        parse_scip_symbol_descriptor(scip_symbol, None, None).qualified_name
    }
}

fn build_type_stub(
    ctx: &WorkspaceContext,
    index: &ScipGraphIndex,
    type_sym: &str,
) -> TypeStubRecord {
    index.definitions.get(type_sym).map_or_else(
        || {
            let (name, signature) = index.symbol_stubs.get(type_sym).map_or_else(
                || {
                    let parsed = parse_scip_symbol_descriptor(type_sym, None, None);
                    (parsed.name, parsed.signature)
                },
                |stub| (stub.name.clone(), stub.signature.clone()),
            );
            TypeStubRecord {
                name,
                path: String::new(),
                range: LineRange {
                    start_line: 1,
                    end_line: 1,
                },
                signature,
            }
        },
        |def| {
            let resolved = enrich_with_ast(ctx, def);
            TypeStubRecord {
                name: resolved.name,
                path: resolved.path.as_str().to_owned(),
                range: resolved.range,
                signature: resolved.signature,
            }
        },
    )
}

fn collect_symbol_infos(index: &ScipIndex) -> BTreeMap<&str, &ScipSymbolInformation> {
    let mut symbol_infos: BTreeMap<&str, &ScipSymbolInformation> = BTreeMap::new();
    for ext in &index.external_symbols {
        if !ext.symbol.is_empty() {
            symbol_infos.entry(ext.symbol.as_str()).or_insert(ext);
        }
    }
    for doc in &index.documents {
        for sym in &doc.symbols {
            if !sym.symbol.is_empty() {
                symbol_infos.entry(sym.symbol.as_str()).or_insert(sym);
            }
        }
    }
    symbol_infos
}

struct GraphIndexBuilder {
    languages: BTreeSet<LanguageId>,
    definitions: BTreeMap<String, ScipDefinitionRecord>,
    by_qualified_name: BTreeMap<String, BTreeSet<String>>,
    by_short_name: BTreeMap<String, BTreeSet<String>>,
    doc_defs: BTreeMap<RelPath, Vec<DefSpan>>,
    outgoing_edges: BTreeMap<String, BTreeSet<CallRelation>>,
    incoming_edges: BTreeMap<String, BTreeSet<CallRelation>>,
    boundary_types: BTreeMap<String, BTreeSet<String>>,
}

impl GraphIndexBuilder {
    const fn new() -> Self {
        Self {
            languages: BTreeSet::new(),
            definitions: BTreeMap::new(),
            by_qualified_name: BTreeMap::new(),
            by_short_name: BTreeMap::new(),
            doc_defs: BTreeMap::new(),
            outgoing_edges: BTreeMap::new(),
            incoming_edges: BTreeMap::new(),
            boundary_types: BTreeMap::new(),
        }
    }

    fn collect_definitions(
        &mut self,
        index: &ScipIndex,
        symbol_infos: &BTreeMap<&str, &ScipSymbolInformation>,
        symbol_stubs: &mut BTreeMap<String, ParsedStub>,
    ) {
        for doc in &index.documents {
            let Ok(rel_path) = RelPath::parse(&doc.relative_path) else {
                continue;
            };
            if rel_path.is_protected_metadata() {
                continue;
            }
            let Some(language) = resolve_document_language(doc, &rel_path) else {
                continue;
            };
            self.languages.insert(language);

            let spans = self.doc_defs.entry(rel_path.clone()).or_default();
            for occ in &doc.occurrences {
                if occ.symbol.is_empty() || !is_scip_definition(occ.symbol_roles) {
                    continue;
                }
                let Ok(def_range) = scip_range_to_line_range(&occ.range) else {
                    continue;
                };
                let enclosing_range = if occ.enclosing_range.is_empty() {
                    def_range
                } else {
                    scip_range_to_line_range(&occ.enclosing_range).unwrap_or(def_range)
                };

                let info = symbol_infos.get(occ.symbol.as_str()).copied();
                let stub = parse_scip_symbol_descriptor(&occ.symbol, Some(language), info);
                symbol_stubs
                    .entry(occ.symbol.clone())
                    .or_insert_with(|| stub.clone());

                let record = ScipDefinitionRecord {
                    scip_symbol: occ.symbol.clone(),
                    path: rel_path.clone(),
                    language,
                    def_range,
                    name: stub.name.clone(),
                    qualified_name: stub.qualified_name.clone(),
                    kind: stub.kind,
                    signature: stub.signature,
                };

                self.by_qualified_name
                    .entry(record.qualified_name.clone())
                    .or_default()
                    .insert(record.scip_symbol.clone());
                self.by_short_name
                    .entry(record.name.clone())
                    .or_default()
                    .insert(record.scip_symbol.clone());
                self.definitions
                    .entry(record.scip_symbol.clone())
                    .or_insert(record);

                spans.push(DefSpan {
                    enclosing_range,
                    def_range,
                    scip_symbol: occ.symbol.clone(),
                });
            }
        }

        for spans in self.doc_defs.values_mut() {
            spans.sort_by(|a, b| {
                a.enclosing_range
                    .cmp(&b.enclosing_range)
                    .then_with(|| a.scip_symbol.cmp(&b.scip_symbol))
            });
        }
    }

    fn collect_relationships(
        &mut self,
        symbol_infos: &BTreeMap<&str, &ScipSymbolInformation>,
        symbol_stubs: &BTreeMap<String, ParsedStub>,
    ) {
        for (&owner_sym, info) in symbol_infos {
            for rel in &info.relationships {
                if rel.symbol.is_empty() || rel.symbol == owner_sym {
                    continue;
                }
                if rel.is_type_definition {
                    self.boundary_types
                        .entry(owner_sym.to_owned())
                        .or_default()
                        .insert(rel.symbol.clone());
                } else if rel.is_implementation {
                    record_edge(
                        &mut self.outgoing_edges,
                        &mut self.incoming_edges,
                        owner_sym,
                        &rel.symbol,
                        EdgeKind::Implements,
                    );
                } else if rel.is_reference {
                    if is_type_symbol(&rel.symbol, &self.definitions, symbol_stubs) {
                        self.boundary_types
                            .entry(owner_sym.to_owned())
                            .or_default()
                            .insert(rel.symbol.clone());
                    } else {
                        record_edge(
                            &mut self.outgoing_edges,
                            &mut self.incoming_edges,
                            owner_sym,
                            &rel.symbol,
                            EdgeKind::Calls,
                        );
                    }
                }
            }

            if let Some(sig_doc) = &info.signature_documentation {
                for occ in &sig_doc.occurrences {
                    if occ.symbol.is_empty()
                        || occ.symbol == owner_sym
                        || is_scip_definition(occ.symbol_roles)
                    {
                        continue;
                    }
                    if is_type_symbol(&occ.symbol, &self.definitions, symbol_stubs) {
                        self.boundary_types
                            .entry(owner_sym.to_owned())
                            .or_default()
                            .insert(occ.symbol.clone());
                    }
                }
            }
        }
    }

    fn collect_occurrence_edges(
        &mut self,
        index: &ScipIndex,
        symbol_stubs: &BTreeMap<String, ParsedStub>,
    ) {
        for doc in &index.documents {
            let Ok(rel_path) = RelPath::parse(&doc.relative_path) else {
                continue;
            };
            let Some(spans) = self.doc_defs.get(&rel_path) else {
                continue;
            };
            for occ in &doc.occurrences {
                if occ.symbol.is_empty() || is_scip_definition(occ.symbol_roles) {
                    continue;
                }
                let Ok(occ_range) = scip_range_to_line_range(&occ.range) else {
                    continue;
                };
                let Some(enclosing) = find_enclosing_definition(spans, occ_range.start_line) else {
                    continue;
                };
                if enclosing.scip_symbol == occ.symbol {
                    continue;
                }
                if is_type_symbol(&occ.symbol, &self.definitions, symbol_stubs) {
                    self.boundary_types
                        .entry(enclosing.scip_symbol.clone())
                        .or_default()
                        .insert(occ.symbol.clone());
                } else if is_callable_symbol(&occ.symbol, &self.definitions, symbol_stubs) {
                    record_edge(
                        &mut self.outgoing_edges,
                        &mut self.incoming_edges,
                        &enclosing.scip_symbol,
                        &occ.symbol,
                        EdgeKind::Calls,
                    );
                }
            }
        }
    }

    fn finish(self, symbol_stubs: BTreeMap<String, ParsedStub>) -> ScipGraphIndex {
        ScipGraphIndex {
            languages: self.languages,
            definitions: self.definitions,
            by_qualified_name: self.by_qualified_name,
            by_short_name: self.by_short_name,
            outgoing_edges: self.outgoing_edges,
            incoming_edges: self.incoming_edges,
            boundary_types: self.boundary_types,
            symbol_stubs,
        }
    }
}

fn record_edge(
    outgoing: &mut BTreeMap<String, BTreeSet<CallRelation>>,
    incoming: &mut BTreeMap<String, BTreeSet<CallRelation>>,
    from_symbol: &str,
    to_symbol: &str,
    kind: EdgeKind,
) {
    let rel = CallRelation {
        from_symbol: from_symbol.to_owned(),
        to_symbol: to_symbol.to_owned(),
        kind,
    };
    outgoing
        .entry(from_symbol.to_owned())
        .or_default()
        .insert(rel.clone());
    incoming
        .entry(to_symbol.to_owned())
        .or_default()
        .insert(rel);
}

fn find_enclosing_definition(spans: &[DefSpan], line: u32) -> Option<&DefSpan> {
    spans
        .iter()
        .filter(|span| {
            span.enclosing_range.contains_line(line) || span.def_range.contains_line(line)
        })
        .min_by(|a, b| {
            a.enclosing_range
                .len_lines()
                .cmp(&b.enclosing_range.len_lines())
                .then_with(|| {
                    b.enclosing_range
                        .start_line
                        .cmp(&a.enclosing_range.start_line)
                })
                .then_with(|| a.scip_symbol.cmp(&b.scip_symbol))
        })
}

fn is_type_symbol(
    scip_symbol: &str,
    definitions: &BTreeMap<String, ScipDefinitionRecord>,
    stubs: &BTreeMap<String, ParsedStub>,
) -> bool {
    let kind = definitions
        .get(scip_symbol)
        .map(|d| d.kind)
        .or_else(|| stubs.get(scip_symbol).map(|s| s.kind))
        .unwrap_or_else(|| parse_scip_symbol_descriptor(scip_symbol, None, None).kind);
    matches!(
        kind,
        SymbolKind::Struct
            | SymbolKind::Enum
            | SymbolKind::Trait
            | SymbolKind::Class
            | SymbolKind::TypeAlias
            | SymbolKind::SpecSchema
    )
}

fn is_callable_symbol(
    scip_symbol: &str,
    definitions: &BTreeMap<String, ScipDefinitionRecord>,
    stubs: &BTreeMap<String, ParsedStub>,
) -> bool {
    let kind = definitions
        .get(scip_symbol)
        .map(|d| d.kind)
        .or_else(|| stubs.get(scip_symbol).map(|s| s.kind))
        .unwrap_or_else(|| parse_scip_symbol_descriptor(scip_symbol, None, None).kind);
    matches!(
        kind,
        SymbolKind::Function
            | SymbolKind::Method
            | SymbolKind::Defn
            | SymbolKind::Defmacro
            | SymbolKind::Macro
    )
}

fn open_first_scip_file(
    ctx: &WorkspaceContext,
) -> Result<(RelPath, cap_std::fs::File, cap_std::fs::Metadata), AxError> {
    for candidate in SCIP_INDEX_CANDIDATE_PATHS {
        let rel = RelPath::parse(candidate)?;
        match ctx.workspace().open_read(&rel) {
            Ok(file) => {
                let meta = file
                    .metadata()
                    .map_err(|err| AxError::InternalIoOrIndexError {
                        message: format!("failed to inspect '{}': {err}", rel.as_str()),
                    })?;
                if !meta.is_file() {
                    return Err(AxError::PreconditionOrGuardFailed {
                        message: format!(
                            "SCIP index path '{}' is not a regular file",
                            rel.as_str()
                        ),
                    });
                }
                return Ok((rel, file, meta));
            }
            Err(AxError::TargetNotFound { .. }) => {}
            Err(err) => return Err(err),
        }
    }

    Err(AxError::SemanticBackendUnavailable {
        language: "scip".to_owned(),
        guidance: "no offline index.scip or .aemacs-index/index.scip found in workspace".to_owned(),
    })
}

fn stream_read_bounded_scip(
    file: &mut cap_std::fs::File,
    rel_path: &RelPath,
    hinted_len: u64,
) -> Result<Vec<u8>, AxError> {
    if hinted_len > SCIP_MAX_TOTAL_INDEX_BYTES {
        return Err(AxError::ResourceLimitOrMaliciousArchive {
            reason: format!(
                "SCIP index '{}' size {hinted_len} bytes exceeds limit {SCIP_MAX_TOTAL_INDEX_BYTES} bytes",
                rel_path.as_str()
            ),
        });
    }

    let mut chunk = vec![0_u8; IO_CHUNK_BYTES];
    let mut bytes = Vec::new();
    let mut total: u64 = 0;

    loop {
        let read_len = file
            .read(&mut chunk)
            .map_err(|err| AxError::InternalIoOrIndexError {
                message: format!("failed reading SCIP index '{}': {err}", rel_path.as_str()),
            })?;
        if read_len == 0 {
            break;
        }
        let read_u64 =
            u64::try_from(read_len).map_err(|_| AxError::ResourceLimitOrMaliciousArchive {
                reason: "SCIP read chunk length exceeds u64".to_owned(),
            })?;
        total = total.checked_add(read_u64).ok_or_else(|| {
            AxError::ResourceLimitOrMaliciousArchive {
                reason: "SCIP cumulative read size overflowed u64".to_owned(),
            }
        })?;
        if total > SCIP_MAX_TOTAL_INDEX_BYTES {
            return Err(AxError::ResourceLimitOrMaliciousArchive {
                reason: format!(
                    "SCIP index '{}' exceeded limit {SCIP_MAX_TOTAL_INDEX_BYTES} bytes during streaming read",
                    rel_path.as_str()
                ),
            });
        }
        if let Some(slice) = chunk.get(..read_len) {
            bytes.extend_from_slice(slice);
        }
    }

    Ok(bytes)
}

fn resolve_document_language(doc: &ScipDocument, rel_path: &RelPath) -> Option<LanguageId> {
    let lang = doc.language.trim();
    if lang.eq_ignore_ascii_case("rust") {
        return Some(LanguageId::Rust);
    }
    if lang.eq_ignore_ascii_case("clojure")
        || lang.eq_ignore_ascii_case("clojurescript")
        || lang.eq_ignore_ascii_case("edn")
    {
        return Some(LanguageId::Clojure);
    }
    if lang.eq_ignore_ascii_case("python") {
        return Some(LanguageId::Python);
    }
    if lang.eq_ignore_ascii_case("haskell") {
        return Some(LanguageId::Haskell);
    }
    if lang.eq_ignore_ascii_case("go") || lang.eq_ignore_ascii_case("golang") {
        return Some(LanguageId::Go);
    }
    if lang.eq_ignore_ascii_case("typescript") {
        return Some(LanguageId::TypeScript);
    }
    if lang.eq_ignore_ascii_case("tsx") || lang.eq_ignore_ascii_case("typescriptreact") {
        return Some(LanguageId::Tsx);
    }
    if lang.eq_ignore_ascii_case("javascript")
        || lang.eq_ignore_ascii_case("javascriptreact")
        || lang.eq_ignore_ascii_case("jsx")
    {
        return Some(LanguageId::JavaScript);
    }
    if lang.eq_ignore_ascii_case("c") {
        return Some(LanguageId::C);
    }
    if lang.eq_ignore_ascii_case("cpp") || lang.eq_ignore_ascii_case("c++") {
        return Some(LanguageId::Cpp);
    }

    std::path::Path::new(rel_path.as_str())
        .extension()
        .and_then(|ext| ext.to_str())
        .and_then(LanguageId::from_extension)
}

fn enrich_with_ast(ctx: &WorkspaceContext, def: &ScipDefinitionRecord) -> ResolvedSemanticSymbol {
    let fallback = ResolvedSemanticSymbol {
        path: def.path.clone(),
        language: def.language,
        name: def.name.clone(),
        qualified_name: def.qualified_name.clone(),
        kind: def.kind,
        range: def.def_range,
        signature: def.signature.clone(),
    };

    let Ok(outcome) = ctx.workspace().read_utf8(&def.path) else {
        return fallback;
    };
    let crate::fs::ReadOutcome::Utf8Text { content, .. } = outcome else {
        return fallback;
    };
    let Ok(parsed) = parse_source(&content, def.language) else {
        return fallback;
    };

    let mut flat = Vec::new();
    flatten_ast_symbols(&parsed.symbols, &mut flat);

    let matched = flat
        .into_iter()
        .filter(|node| node.line_range().contains_line(def.def_range.start_line))
        .min_by(|a, b| {
            let a_name_mismatch = u8::from(a.name != def.name);
            let b_name_mismatch = u8::from(b.name != def.name);
            a_name_mismatch
                .cmp(&b_name_mismatch)
                .then_with(|| a.line_range().len_lines().cmp(&b.line_range().len_lines()))
        });

    let Some(node) = matched else {
        return fallback;
    };

    ResolvedSemanticSymbol {
        path: def.path.clone(),
        language: def.language,
        name: node.name.clone(),
        qualified_name: if node.qualified_name.is_empty() {
            def.qualified_name.clone()
        } else {
            node.qualified_name.clone()
        },
        kind: node.kind,
        range: node.line_range(),
        signature: if node.signature.is_empty() {
            def.signature.clone()
        } else {
            node.signature.clone()
        },
    }
}

fn flatten_ast_symbols<'a>(nodes: &'a [AstSymbolNode], out: &mut Vec<&'a AstSymbolNode>) {
    for node in nodes {
        out.push(node);
        flatten_ast_symbols(&node.children, out);
    }
}

fn parse_scip_symbol_descriptor(
    scip_symbol: &str,
    language: Option<LanguageId>,
    info: Option<&ScipSymbolInformation>,
) -> ParsedStub {
    let sep = match language {
        Some(LanguageId::Rust | LanguageId::Cpp) => "::",
        Some(LanguageId::Clojure) => "/",
        _ => ".",
    };

    let (parsed_name, parsed_qualified, parsed_kind) =
        scip_symbol.strip_prefix("local ").map_or_else(
            || parse_global_or_plain_symbol(scip_symbol, sep),
            |rest| {
                let name = format!("local_{rest}");
                (name.clone(), name, SymbolKind::Constant)
            },
        );

    let display_name = info
        .map(|i| i.display_name.trim())
        .filter(|s| !s.is_empty());
    let name = display_name.map_or(parsed_name, str::to_owned);
    let signature = info
        .and_then(extract_signature_from_info)
        .unwrap_or_else(|| parsed_qualified.clone());

    ParsedStub {
        name,
        qualified_name: parsed_qualified,
        kind: parsed_kind,
        signature,
    }
}

fn parse_global_or_plain_symbol(scip_symbol: &str, sep: &str) -> (String, String, SymbolKind) {
    extract_scip_descriptors(scip_symbol).map_or_else(
        || {
            let short = scip_symbol
                .rsplit([':', '.', '/'])
                .find(|part| !part.is_empty())
                .unwrap_or(scip_symbol)
                .to_owned();
            (short, scip_symbol.to_owned(), SymbolKind::Function)
        },
        |descriptors| {
            let segments = tokenize_scip_descriptors(descriptors);
            let name = segments
                .last()
                .map_or_else(|| scip_symbol.to_owned(), |s| s.name.clone());
            let qualified = if segments.is_empty() {
                scip_symbol.to_owned()
            } else {
                segments
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join(sep)
            };
            let kind = match segments.last().map(|s| s.suffix) {
                Some(DescriptorSuffix::Type) => SymbolKind::Struct,
                Some(DescriptorSuffix::Method) => {
                    if segments
                        .len()
                        .checked_sub(2)
                        .and_then(|idx| segments.get(idx))
                        .is_some_and(|prev| prev.suffix == DescriptorSuffix::Type)
                    {
                        SymbolKind::Method
                    } else {
                        SymbolKind::Function
                    }
                }
                Some(DescriptorSuffix::Namespace) => SymbolKind::Module,
                Some(DescriptorSuffix::Macro) => SymbolKind::Macro,
                Some(DescriptorSuffix::Term) => SymbolKind::Constant,
                None => SymbolKind::Function,
            };
            (name, qualified, kind)
        },
    )
}

fn extract_signature_from_info(info: &ScipSymbolInformation) -> Option<String> {
    for doc in &info.documentation {
        let trimmed = doc.trim();
        if let Some(inner) = trimmed.strip_prefix("```") {
            let body = inner
                .split_once('\n')
                .map_or(inner, |(_lang, rest)| rest)
                .trim_end_matches("```")
                .trim();
            if !body.is_empty() {
                return Some(body.to_owned());
            }
        } else if !trimmed.is_empty() {
            return Some(trimmed.lines().next().unwrap_or(trimmed).to_owned());
        }
    }
    let display = info.display_name.trim();
    (!display.is_empty()).then(|| display.to_owned())
}

/// Returns the descriptor portion of a global SCIP symbol after the 4 space-separated
/// header fields (`<scheme> <manager> <package> <version> <descriptors>`).
fn extract_scip_descriptors(symbol: &str) -> Option<&str> {
    let mut spaces = 0_u8;
    for (idx, ch) in symbol.char_indices() {
        if ch == ' ' {
            spaces = spaces.saturating_add(1);
            if spaces == 4 {
                let start = idx.checked_add(1)?;
                let rest = symbol.get(start..)?;
                return (!rest.is_empty()).then_some(rest);
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DescriptorSuffix {
    Namespace,
    Type,
    Method,
    Term,
    Macro,
}

#[derive(Debug, Clone)]
struct DescriptorSegment {
    name: String,
    suffix: DescriptorSuffix,
}

fn tokenize_scip_descriptors(input: &str) -> Vec<DescriptorSegment> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();
    let mut in_backticks = false;

    while let Some(ch) = chars.next() {
        if in_backticks {
            if ch == '`' {
                if chars.peek() == Some(&'`') {
                    let _ = chars.next();
                    current.push('`');
                } else {
                    in_backticks = false;
                }
            } else {
                current.push(ch);
            }
            continue;
        }

        match ch {
            '`' => in_backticks = true,
            '/' => push_segment(&mut segments, &mut current, DescriptorSuffix::Namespace),
            '#' => push_segment(&mut segments, &mut current, DescriptorSuffix::Type),
            '!' => push_segment(&mut segments, &mut current, DescriptorSuffix::Macro),
            '.' => push_segment(&mut segments, &mut current, DescriptorSuffix::Term),
            '(' => {
                for inner in chars.by_ref() {
                    if inner == ')' {
                        break;
                    }
                }
                if chars.peek() == Some(&'.') {
                    let _ = chars.next();
                }
                push_segment(&mut segments, &mut current, DescriptorSuffix::Method);
            }
            ':' => {
                if !current.is_empty() {
                    push_segment(&mut segments, &mut current, DescriptorSuffix::Term);
                }
            }
            _ => current.push(ch),
        }
    }

    segments
}

fn push_segment(out: &mut Vec<DescriptorSegment>, current: &mut String, suffix: DescriptorSuffix) {
    if !current.is_empty() {
        out.push(DescriptorSegment {
            name: core::mem::take(current),
            suffix,
        });
    }
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::{SCIP_INDEX_CANDIDATE_PATHS, ScipBackend};
    use crate::context::WorkspaceContext;
    use crate::error::AxError;
    use crate::semantic::SemanticBackend;
    use crate::semantic::scip_proto::{
        SCIP_SYMBOL_ROLE_DEFINITION, ScipDocument, ScipIndex, ScipMetadata, ScipOccurrence,
        ScipRelationship, ScipSymbolInformation, ScipToolInfo,
    };
    use crate::tools::contracts::SliceDirection;
    use crate::types::{EdgeKind, LanguageId, ProvenanceTier, RelPath, SymbolKind};

    fn occ(range: Vec<i32>, symbol: &str, roles: i32, enclosing: Vec<i32>) -> ScipOccurrence {
        ScipOccurrence {
            range,
            symbol: symbol.to_owned(),
            symbol_roles: roles,
            enclosing_range: enclosing,
        }
    }

    fn sym_info(
        symbol: &str,
        display_name: &str,
        doc: &str,
        relationships: Vec<ScipRelationship>,
    ) -> ScipSymbolInformation {
        ScipSymbolInformation {
            symbol: symbol.to_owned(),
            documentation: vec![doc.to_owned()],
            relationships,
            kind: 0,
            display_name: display_name.to_owned(),
            signature_documentation: None,
            enclosing_symbol: String::new(),
        }
    }

    fn rust_doc(
        path: &str,
        occurrences: Vec<ScipOccurrence>,
        symbols: Vec<ScipSymbolInformation>,
    ) -> ScipDocument {
        ScipDocument {
            language: "rust".to_owned(),
            relative_path: path.to_owned(),
            occurrences,
            symbols,
        }
    }

    fn synthetic_multi_file_index() -> ScipIndex {
        let sym_cfg = "rust-analyzer cargo demo 0.1.0 config/Config#";
        let sym_run = "rust-analyzer cargo demo 0.1.0 engine/run().";
        let sym_helper = "rust-analyzer cargo demo 0.1.0 math/scale().";
        let sym_caller = "rust-analyzer cargo demo 0.1.0 main/entry().";

        let type_rel = ScipRelationship {
            symbol: sym_cfg.to_owned(),
            is_reference: false,
            is_implementation: false,
            is_type_definition: true,
            is_definition: false,
        };

        ScipIndex {
            metadata: Some(ScipMetadata {
                version: 0,
                tool_info: Some(ScipToolInfo {
                    name: "rust-analyzer".to_owned(),
                    version: "2026.1".to_owned(),
                    arguments: Vec::new(),
                }),
                project_root: "file:///workspace".to_owned(),
                text_document_encoding: 1,
            }),
            documents: vec![
                rust_doc(
                    "src/config.rs",
                    vec![occ(
                        vec![0, 11, 17],
                        sym_cfg,
                        SCIP_SYMBOL_ROLE_DEFINITION,
                        vec![0, 0, 2, 1],
                    )],
                    vec![sym_info(
                        sym_cfg,
                        "Config",
                        "```rust\npub struct Config { pub factor: u32 }\n```",
                        Vec::new(),
                    )],
                ),
                rust_doc(
                    "src/math.rs",
                    vec![occ(
                        vec![0, 7, 12],
                        sym_helper,
                        SCIP_SYMBOL_ROLE_DEFINITION,
                        vec![0, 0, 2, 1],
                    )],
                    vec![sym_info(
                        sym_helper,
                        "scale",
                        "```rust\npub fn scale(v: u32) -> u32\n```",
                        Vec::new(),
                    )],
                ),
                rust_doc(
                    "src/engine.rs",
                    vec![
                        occ(
                            vec![0, 7, 10],
                            sym_run,
                            SCIP_SYMBOL_ROLE_DEFINITION,
                            vec![0, 0, 3, 1],
                        ),
                        occ(vec![0, 16, 22], sym_cfg, 0, Vec::new()),
                        occ(vec![1, 4, 9], sym_helper, 0, Vec::new()),
                    ],
                    vec![sym_info(
                        sym_run,
                        "run",
                        "```rust\npub fn run(cfg: &Config) -> u32\n```",
                        vec![type_rel],
                    )],
                ),
                rust_doc(
                    "src/main.rs",
                    vec![
                        occ(
                            vec![0, 7, 12],
                            sym_caller,
                            SCIP_SYMBOL_ROLE_DEFINITION,
                            vec![0, 0, 2, 1],
                        ),
                        occ(vec![1, 4, 7], sym_run, 0, Vec::new()),
                    ],
                    vec![sym_info(
                        sym_caller,
                        "entry",
                        "```rust\npub fn entry() -> u32\n```",
                        Vec::new(),
                    )],
                ),
            ],
            external_symbols: Vec::new(),
        }
    }

    #[test]
    fn resolves_incoming_outgoing_calls_and_boundary_types_from_repo_scip()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::create_dir_all(tmp.path().join("src"))?;
        std::fs::write(
            tmp.path().join("src/config.rs"),
            "pub struct Config { pub factor: u32 }\n",
        )?;
        std::fs::write(
            tmp.path().join("src/math.rs"),
            "pub fn scale(v: u32) -> u32 {\n    v * 2\n}\n",
        )?;
        std::fs::write(
            tmp.path().join("src/engine.rs"),
            "pub fn run(cfg: &Config) -> u32 {\n    scale(cfg.factor)\n}\n",
        )?;
        std::fs::write(
            tmp.path().join("src/main.rs"),
            "pub fn entry() -> u32 {\n    run(&Config { factor: 3 })\n}\n",
        )?;

        let encoded = synthetic_multi_file_index().encode_to_vec();
        let scip_dir = tmp.path().join(".aemacs-index");
        std::fs::create_dir_all(&scip_dir)?;
        std::fs::write(scip_dir.join("index.scip"), &encoded)?;

        let ctx = WorkspaceContext::open(tmp.path())?;
        assert!(ScipBackend::has_index_in(&ctx));
        assert_eq!(
            SCIP_INDEX_CANDIDATE_PATHS,
            ["index.scip", ".aemacs-index/index.scip"]
        );

        let backend = ScipBackend::new();
        assert_eq!(backend.backend_name(), "scip");
        assert_eq!(backend.provenance_tier(), ProvenanceTier::LspVerified);
        assert!(backend.supports_language(LanguageId::Rust));

        let hint = RelPath::parse("src/engine.rs")?;
        let focal = backend
            .resolve_symbol(&ctx, "run", Some(&hint))?
            .ok_or("expected run symbol to resolve")?;
        assert_eq!(focal.path, hint);
        assert_eq!(focal.kind, SymbolKind::Function);
        assert_eq!(focal.language, LanguageId::Rust);

        let incoming = backend.call_edges(&ctx, &focal, SliceDirection::Incoming)?;
        assert_eq!(incoming.len(), 1);
        let inc_edge = incoming.first().ok_or("missing incoming edge")?;
        assert_eq!(inc_edge.from_symbol, "main::entry");
        assert_eq!(inc_edge.to_symbol, "engine::run");
        assert_eq!(inc_edge.kind, EdgeKind::Calls);
        assert_eq!(inc_edge.provenance, ProvenanceTier::LspVerified);
        assert!((inc_edge.confidence - 1.0).abs() < f64::EPSILON);

        let outgoing = backend.call_edges(&ctx, &focal, SliceDirection::Outgoing)?;
        assert_eq!(outgoing.len(), 1);
        let out_edge = outgoing.first().ok_or("missing outgoing edge")?;
        assert_eq!(out_edge.from_symbol, "engine::run");
        assert_eq!(out_edge.to_symbol, "math::scale");
        assert_eq!(out_edge.provenance, ProvenanceTier::LspVerified);

        let both = backend.call_edges(&ctx, &focal, SliceDirection::Both)?;
        assert_eq!(both.len(), 2);

        let types = backend.boundary_types(&ctx, &focal)?;
        assert_eq!(types.len(), 1);
        let cfg_stub = types.first().ok_or("missing Config boundary type")?;
        assert_eq!(cfg_stub.name, "Config");
        assert_eq!(cfg_stub.path, "src/config.rs");
        assert!(cfg_stub.signature.contains("struct Config"));
        Ok(())
    }

    #[test]
    fn missing_and_malformed_scip_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let ctx = WorkspaceContext::open(tmp.path())?;
        assert!(!ScipBackend::has_index_in(&ctx));

        let backend = ScipBackend::new();
        let err = backend.resolve_symbol(&ctx, "anything", None);
        assert!(matches!(
            err,
            Err(AxError::SemanticBackendUnavailable { .. })
        ));
        if let Err(e) = err {
            assert_eq!(e.exit_code(), 7);
        }

        std::fs::write(tmp.path().join("index.scip"), [0x80_u8, 0x80, 0x80])?;
        let malformed_err = backend.resolve_symbol(&ctx, "anything", None);
        assert!(matches!(
            malformed_err,
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        if let Err(e) = malformed_err {
            assert_eq!(e.exit_code(), 8);
        }

        assert!(matches!(
            ScipBackend::from_scip_bytes(&[0x0B]),
            Err(AxError::ResourceLimitOrMaliciousArchive { .. })
        ));
        Ok(())
    }
}
