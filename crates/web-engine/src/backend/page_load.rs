//! Single-parse page-load carrier ([`PreparedDocument`]) and commit orchestration for
//! [`PureRustWebEngine`].
//!
//! Keeps HTML parsing (`html5ever`), CSS cascade, batched load-time script execution, Taffy
//! layout, and `SemanticGraph` extraction unified into a single-pass pipeline while keeping
//! `pure_rust.rs` strictly below the 1,000-line module cap.

use std::collections::BTreeMap;

use crate::adblock::ContentBlocker;
use crate::diagnostics::{
    CompatibilityAnalyzer, CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory,
};
use crate::dom::{DomDocument, DomNodeId, ScriptResource, apply_dom_mutations};
use crate::js::JsPageContext;
use crate::layout::{LayoutBoundsMap, compute_layout_with_scale};
use crate::net::{FetchCancellation, FetchedPageMetadata, HttpFetcher, redact_url_for_error};
use crate::semantic::{NodeIdRegistry, extract_semantic_graph_with_dom_map_unhashed};

use super::subresources::{
    FetchedSubresourceBundle, SubresourceBudget, fetch_subresources_for_resources_cancellable,
    filter_subresource_bundle_for_commit, validate_post_redirect_target,
};
use super::{
    EngineError, EngineNavigationPolicy, MutationJournal, PureRustWebEngine, push_diagnostic_dedup,
};

/// Pre-parsed remote HTML document, response metadata, and fetched subresource bundle produced
/// off the main thread so commit reuses the parsed [`DomDocument`] without re-running `html5ever`.
#[derive(Debug, Clone)]
pub struct PreparedDocument {
    /// Pre-parsed [`DomDocument`] with collected resources and uncomputed CSS styles.
    pub dom: DomDocument,
    /// HTTP response metadata and best-effort origin `robots.txt` text.
    pub page_metadata: FetchedPageMetadata,
    /// Bounded external stylesheets, scripts, and images fetched for this document.
    pub subresources: FetchedSubresourceBundle,
}

fn collect_ordered_load_scripts(
    dom: &DomDocument,
    external_scripts: &BTreeMap<DomNodeId, (String, String)>,
) -> Vec<(String, String)> {
    let mut ordered_scripts = Vec::new();
    for (idx, entry) in dom.resources.scripts.iter().enumerate() {
        match entry {
            ScriptResource::Inline { source, .. } => {
                if !source.trim().is_empty() {
                    ordered_scripts.push((format!("inline-script[{idx}]"), source.clone()));
                }
            }
            ScriptResource::External { node_id, .. } => {
                if let Some((_, source)) = external_scripts.get(node_id)
                    && !source.trim().is_empty()
                {
                    ordered_scripts.push((format!("external-script[{idx}]"), source.clone()));
                }
            }
        }
    }
    ordered_scripts
}

impl PureRustWebEngine {
    /// Executes the remote HTTP/HTTPS document fetch, single-pass `html5ever` parse, best-effort
    /// origin `robots.txt` lookup, and bounded concurrent subresource fetch stage off the main
    /// thread, returning a [`PreparedDocument`] ready for single-parse commit.
    pub fn fetch_prepared_document_cancellable(
        fetcher: &dyn HttpFetcher,
        navigation_policy: &EngineNavigationPolicy,
        content_blocker: Option<&dyn ContentBlocker>,
        url: &str,
        cancellation: &FetchCancellation,
        budget: SubresourceBudget,
    ) -> Result<PreparedDocument, EngineError> {
        let (html, page_metadata) = Self::fetch_remote_document_cancellable_inner(
            fetcher,
            navigation_policy,
            url,
            cancellation,
            None,
        )?;
        let dom = DomDocument::parse_html_uncomputed(&html);
        let subresources = fetch_subresources_for_resources_cancellable(
            fetcher,
            navigation_policy,
            content_blocker,
            &page_metadata.response.final_url,
            &dom.resources,
            cancellation,
            budget,
        )?;
        Ok(PreparedDocument {
            dom,
            page_metadata,
            subresources,
        })
    }

    /// Commits a pre-parsed [`PreparedDocument`] onto this engine on the main thread after
    /// validating post-redirect navigation policy, content-blocker rules, and commit-time
    /// defense-in-depth subresource filtering.
    pub fn commit_prepared_document(
        &mut self,
        requested_url: &str,
        prepared: PreparedDocument,
    ) -> Result<FetchedPageMetadata, EngineError> {
        let PreparedDocument {
            dom,
            page_metadata,
            subresources,
        } = prepared;
        let validated_final_url = validate_post_redirect_target(
            &self.navigation_policy,
            requested_url,
            &page_metadata.response.final_url,
        )?;
        if self.adblock_enabled && validated_final_url != requested_url {
            let decision =
                self.content_blocker
                    .check_request(&validated_final_url, &self.url, "document");
            if decision.blocked {
                return Err(EngineError::NavigationFailed {
                    url: redact_url_for_error(&validated_final_url),
                    reason: format!(
                        "redirect target blocked by content blocker ({})",
                        decision.matched_filter.unwrap_or_else(|| "rule".to_owned())
                    ),
                });
            }
        }
        let active_blocker = self
            .adblock_enabled
            .then_some(self.content_blocker.as_ref());
        let validated_subresources = filter_subresource_bundle_for_commit(
            subresources,
            &self.navigation_policy,
            active_blocker,
            &validated_final_url,
        );
        self.load_dom_with_subresources(
            &page_metadata.response.final_url,
            dom,
            validated_subresources,
        );
        self.last_page_metadata = Some(page_metadata.clone());
        Ok(page_metadata)
    }

    /// Executes the remote HTTP/HTTPS document fetch, best-effort origin `robots.txt` lookup,
    /// and bounded subresource fetch stage off the main thread without mutating engine DOM state.
    ///
    /// Compatibility wrapper; callers that can hold a pre-parsed [`DomDocument`] should prefer
    /// [`Self::fetch_prepared_document_cancellable`] to avoid parsing HTML twice.
    pub fn fetch_remote_document_with_subresources_cancellable(
        fetcher: &dyn HttpFetcher,
        navigation_policy: &EngineNavigationPolicy,
        content_blocker: Option<&dyn ContentBlocker>,
        url: &str,
        cancellation: &FetchCancellation,
        budget: SubresourceBudget,
    ) -> Result<(String, FetchedPageMetadata, FetchedSubresourceBundle), EngineError> {
        let (html, page_metadata) = Self::fetch_remote_document_cancellable_inner(
            fetcher,
            navigation_policy,
            url,
            cancellation,
            None,
        )?;
        let dom = DomDocument::parse_html_uncomputed(&html);
        let subresources = fetch_subresources_for_resources_cancellable(
            fetcher,
            navigation_policy,
            content_blocker,
            &page_metadata.response.final_url,
            &dom.resources,
            cancellation,
            budget,
        )?;
        Ok((html, page_metadata, subresources))
    }

    /// Commits a previously fetched HTML document, [`FetchedPageMetadata`], and
    /// [`FetchedSubresourceBundle`] onto this engine on the main thread after validating
    /// post-redirect navigation policy and content-blocker rules.
    ///
    /// Compatibility wrapper delegating to [`Self::commit_prepared_document`].
    pub fn commit_fetched_page_with_subresources(
        &mut self,
        requested_url: &str,
        html: &str,
        page_metadata: FetchedPageMetadata,
        subresources: FetchedSubresourceBundle,
    ) -> Result<FetchedPageMetadata, EngineError> {
        let dom = DomDocument::parse_html_uncomputed(html);
        self.commit_prepared_document(
            requested_url,
            PreparedDocument {
                dom,
                page_metadata,
                subresources,
            },
        )
    }

    /// Fetches `url` via the configured [`HttpFetcher`], parses HTML once, fetches deduplicated
    /// bounded subresources concurrently, runs batched load-time scripts before the first Taffy
    /// layout pass, and surfaces [`FetchedPageMetadata`].
    pub fn fetch_and_load_url(&mut self, url: &str) -> Result<FetchedPageMetadata, EngineError> {
        let validated_url = self.check_remote_document_url(url)?;
        let Some(fetcher) = self.http_fetcher.as_deref() else {
            return Err(EngineError::NavigationFailed {
                url: redact_url_for_error(&validated_url),
                reason: "no HttpFetcher configured on PureRustWebEngine".to_owned(),
            });
        };
        let cancellation = FetchCancellation::new();
        let (html, page_metadata) = Self::fetch_remote_document_cancellable_inner(
            fetcher,
            &self.navigation_policy,
            &validated_url,
            &cancellation,
            Some(&mut self.robots_txt_cache),
        )?;
        let dom = DomDocument::parse_html_uncomputed(&html);
        let active_blocker = self
            .adblock_enabled
            .then_some(self.content_blocker.as_ref());
        let subresources = fetch_subresources_for_resources_cancellable(
            fetcher,
            &self.navigation_policy,
            active_blocker,
            &page_metadata.response.final_url,
            &dom.resources,
            &cancellation,
            self.subresource_budget,
        )?;
        self.commit_prepared_document(
            &validated_url,
            PreparedDocument {
                dom,
                page_metadata,
                subresources,
            },
        )
    }

    pub(super) fn load_html_with_subresources(
        &mut self,
        url: &str,
        html: &str,
        subresources: FetchedSubresourceBundle,
    ) {
        let dom = DomDocument::parse_html_uncomputed(html);
        self.load_dom_with_subresources(url, dom, subresources);
    }

    pub(super) fn load_dom_with_subresources(
        &mut self,
        url: &str,
        mut dom: DomDocument,
        subresources: FetchedSubresourceBundle,
    ) {
        let same_url = self.url == url;
        self.url = url.to_owned();

        if !subresources.stylesheets.is_empty() {
            dom.apply_fetched_stylesheets_from_pairs(&subresources.stylesheets);
        }

        for (&node_id, asset) in &subresources.images {
            if let Some(dims) = asset.intrinsic_dimensions {
                dom.image_intrinsic_sizes.insert(node_id, dims);
            }
        }

        // Run CSS cascade once with all inline and external stylesheets attached.
        dom.compute_styles_with_media(&self.media_query_context);

        let mut diagnostics = CompatibilityAnalyzer::analyze_document(&dom);
        for (_, js) in subresources.scripts.values() {
            for diag in CompatibilityAnalyzer::analyze_script(js) {
                push_diagnostic_dedup(&mut diagnostics, diag);
            }
        }
        for diag in subresources.diagnostics {
            push_diagnostic_dedup(&mut diagnostics, diag);
        }

        self.fetched_images = subresources.images;
        self.scroll_x = 0.0;
        self.scroll_y = 0.0;
        self.viewport_zoom = 1.0;
        let _ = self.mutation_journal.drain();
        self.js_runtime.reset();
        self.diagnostics = diagnostics;

        // Run load-time inline and external scripts in one batched IPC call before the first
        // Taffy layout pass.
        let ordered_scripts = collect_ordered_load_scripts(&dom, &subresources.scripts);
        let mut pre_seeded_registry = false;

        if !ordered_scripts.is_empty() {
            let ctx = JsPageContext {
                url: self.url.clone(),
                title: dom.title().unwrap_or_default(),
            };
            let script_refs: Vec<&str> = ordered_scripts.iter().map(|(_, s)| s.as_str()).collect();
            let results = self.js_runtime.eval_batch_with_journal(
                &script_refs,
                &ctx,
                &mut self.mutation_journal,
            );

            for ((label, _), res) in ordered_scripts.iter().zip(results) {
                if let Err(err) = res {
                    let diag = CompatibilityDiagnostic {
                        category: WebFeatureCategory::LegacyWebApi,
                        severity: CompatibilitySeverity::Warning,
                        feature: label.clone(),
                        message: format!("Non-fatal script error ignored during page load: {err}"),
                    };
                    push_diagnostic_dedup(&mut self.diagnostics, diag);
                }
            }

            let pending = self.mutation_journal.drain();
            if !pending.is_empty() {
                // Build/reconcile NodeIdRegistry bindings without running Taffy layout so
                // `apply_dom_mutations` resolves semantic `NodeId` targets accurately.
                let empty_bounds = LayoutBoundsMap::new();
                let (pre_extracted, pre_dom_map) =
                    extract_semantic_graph_with_dom_map_unhashed(url, &dom, &empty_bounds);
                if same_url {
                    self.node_id_registry.clear_dom_bindings();
                    let _ = self
                        .node_id_registry
                        .reconcile_graph_with_dom_map_owned(pre_extracted, &pre_dom_map);
                } else {
                    self.node_id_registry =
                        NodeIdRegistry::from_graph_with_dom_map(&pre_extracted, &pre_dom_map);
                }
                pre_seeded_registry = true;

                let applied = apply_dom_mutations(&mut dom, &mut self.node_id_registry, &pending);
                if applied > 0 {
                    // Re-run CSS cascade only when scripts actually mutated the DOM.
                    dom.compute_styles_with_media(&self.media_query_context);
                }
            }
        }

        // Run Taffy layout and final SemanticGraph extraction once.
        let bounds = compute_layout_with_scale(&dom, self.viewport_metrics());
        let (mut extracted, dom_map) =
            extract_semantic_graph_with_dom_map_unhashed(url, &dom, &bounds);
        let graph = if pre_seeded_registry {
            self.node_id_registry
                .reconcile_graph_with_dom_map_owned(extracted, &dom_map)
        } else if same_url {
            self.node_id_registry.clear_dom_bindings();
            self.node_id_registry
                .reconcile_graph_with_dom_map_owned(extracted, &dom_map)
        } else {
            extracted.rebuild_hash_cache();
            self.node_id_registry = NodeIdRegistry::from_graph_with_dom_map(&extracted, &dom_map);
            extracted
        };

        self.dom = dom;
        self.dom_revision = self.dom_revision.wrapping_add(1);
        self.graph = graph;
    }
}
