//! Concurrent two-phase subresource fetcher and deterministic budget-enforcing assembler.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::adblock::ContentBlocker;
use crate::dom::{DocumentResources, DomNodeId, ScriptResource, StylesheetResource};
use crate::net::{
    FetchCancellation, HttpFetchError, HttpFetcher, HttpResponse, ParsedHttpUrl,
    redact_url_for_error,
};

use super::super::{EngineError, EngineNavigationPolicy};
use super::policy::{
    cancelled_navigation_error, has_non_network_scheme, record_subresource_diagnostic,
    validate_post_redirect_target, validate_subresource_url,
};
use super::{
    FetchedImageAsset, FetchedSubresourceBundle, MAX_CONCURRENT_SUBRESOURCE_WORKERS,
    SubresourceBudget, SubresourceKind, sniff_image_dimensions,
};

struct PendingSubresource {
    kind: SubresourceKind,
    node_id: DomNodeId,
    raw_url: String,
}

struct UniqueSubresourceTask {
    kind: SubresourceKind,
    validated_url: String,
    node_ids: Vec<DomNodeId>,
}

enum FetchedTaskOutcome {
    NotFetched,
    Cancelled,
    TransportOrStatusError,
    RedirectRejected(String),
    ItemOversized {
        post_redirect_url: String,
    },
    Ready {
        post_redirect_url: String,
        response: Box<HttpResponse>,
    },
}

fn fetch_single_subresource_task(
    fetcher: &dyn HttpFetcher,
    navigation_policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_final_url: &str,
    task: &UniqueSubresourceTask,
    cancellation: &FetchCancellation,
    budget: SubresourceBudget,
) -> FetchedTaskOutcome {
    if cancellation.is_cancelled() {
        return FetchedTaskOutcome::Cancelled;
    }

    let response = match fetcher.get_cancellable(&task.validated_url, cancellation) {
        Ok(resp) => resp,
        Err(HttpFetchError::Cancelled { .. }) => return FetchedTaskOutcome::Cancelled,
        Err(_) => {
            if cancellation.is_cancelled() {
                return FetchedTaskOutcome::Cancelled;
            }
            return FetchedTaskOutcome::TransportOrStatusError;
        }
    };
    if cancellation.is_cancelled() {
        return FetchedTaskOutcome::Cancelled;
    }

    // Validate post-redirect final URL against navigation policy, HTTPS downgrade, and adblock.
    let post_redirect_url = match validate_post_redirect_target(
        navigation_policy,
        &task.validated_url,
        &response.metadata.final_url,
    )
    .and_then(|final_u| {
        validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &final_u,
            task.kind,
        )
        .map_err(|reason| EngineError::NavigationFailed {
            url: redact_url_for_error(&final_u),
            reason,
        })
    }) {
        Ok(url) => url,
        Err(err) => return FetchedTaskOutcome::RedirectRejected(err.to_string()),
    };

    if !(200..300).contains(&response.metadata.status_code) {
        return FetchedTaskOutcome::TransportOrStatusError;
    }

    if response.body.len() > budget.max_resource_bytes {
        return FetchedTaskOutcome::ItemOversized { post_redirect_url };
    }

    FetchedTaskOutcome::Ready {
        post_redirect_url,
        response: Box::new(response),
    }
}

/// Fetches bounded external stylesheets, scripts, and images from an already-parsed
/// [`DocumentResources`] manifest against `document_final_url` off the main thread.
///
/// Deduplicates subresources by `(SubresourceKind, canonical_resolved_url)`, fetches unique
/// validated assets concurrently with a bounded 4-worker `std::thread::scope` pool, and enforces
/// `max_subresources`, `max_resource_bytes`, and `max_total_bytes` deterministically in original
/// document priority order (stylesheets, then scripts, then images).
pub(in crate::backend) fn fetch_subresources_for_resources_cancellable(
    fetcher: &dyn HttpFetcher,
    navigation_policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_final_url: &str,
    resources: &DocumentResources,
    cancellation: &FetchCancellation,
    budget: SubresourceBudget,
) -> Result<FetchedSubresourceBundle, EngineError> {
    let mut bundle = FetchedSubresourceBundle::default();
    if budget.max_subresources == 0 || budget.max_resource_bytes == 0 || budget.max_total_bytes == 0
    {
        return Ok(bundle);
    }

    if !resources.has_external_subresources() {
        return Ok(bundle);
    }

    let Ok(base_url) = ParsedHttpUrl::parse(document_final_url) else {
        return Ok(bundle);
    };

    // Queue external stylesheets first, then external scripts, then images, preserving document
    // order within each category.
    let mut pending = Vec::new();
    for sheet in &resources.stylesheets {
        if let StylesheetResource::External { node_id, href, .. } = sheet {
            pending.push(PendingSubresource {
                kind: SubresourceKind::Stylesheet,
                node_id: *node_id,
                raw_url: href.clone(),
            });
        }
    }
    for script in &resources.scripts {
        if let ScriptResource::External { node_id, src } = script {
            pending.push(PendingSubresource {
                kind: SubresourceKind::Script,
                node_id: *node_id,
                raw_url: src.clone(),
            });
        }
    }
    for img in &resources.images {
        pending.push(PendingSubresource {
            kind: SubresourceKind::Image,
            node_id: img.node_id,
            raw_url: img.src.clone(),
        });
    }

    // Validate and deduplicate pending subresources by `(SubresourceKind, canonical_resolved_url)`
    // before dispatching network requests so repeated URLs consume one fetch and one budget slot.
    let mut unique_tasks: Vec<UniqueSubresourceTask> = Vec::new();
    let mut dedup_index: HashMap<(SubresourceKind, String), usize> = HashMap::new();

    for item in pending {
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(document_final_url));
        }

        let trimmed = item.raw_url.trim();
        if trimmed.is_empty() || has_non_network_scheme(trimmed) {
            bundle.skipped_count = bundle.skipped_count.saturating_add(1);
            continue;
        }

        let resolved = match base_url.resolve_redirect(trimmed) {
            Ok(parsed) => parsed.canonical_url,
            Err(_) => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                continue;
            }
        };

        if let Some(&existing_idx) = dedup_index.get(&(item.kind, resolved.clone())) {
            unique_tasks[existing_idx].node_ids.push(item.node_id);
            continue;
        }

        let validated_url = match validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &resolved,
            item.kind,
        ) {
            Ok(url) => url,
            Err(reason) => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                record_subresource_diagnostic(
                    &mut bundle.diagnostics,
                    format!("subresource-blocked:{}", item.kind.adblock_request_type()),
                    format!(
                        "Subresource ({}) rejected before fetch: {reason}",
                        redact_url_for_error(&resolved)
                    ),
                );
                continue;
            }
        };

        if let Some(&existing_idx) = dedup_index.get(&(item.kind, validated_url.clone())) {
            unique_tasks[existing_idx].node_ids.push(item.node_id);
            continue;
        }

        let task_idx = unique_tasks.len();
        dedup_index.insert((item.kind, resolved), task_idx);
        dedup_index.insert((item.kind, validated_url.clone()), task_idx);
        unique_tasks.push(UniqueSubresourceTask {
            kind: item.kind,
            validated_url,
            node_ids: vec![item.node_id],
        });
    }

    if unique_tasks.is_empty() {
        return Ok(bundle);
    }

    // Fetch unique validated subresources concurrently using a bounded 4-worker `std::thread::scope`
    // pool reusing `HttpFetcher`'s keep-alive connection pool.
    let results: Vec<Mutex<FetchedTaskOutcome>> = (0..unique_tasks.len())
        .map(|_| Mutex::new(FetchedTaskOutcome::NotFetched))
        .collect();
    let next_idx = AtomicUsize::new(0);
    let accepted_ok_hint = AtomicUsize::new(0);
    let saw_cancelled = AtomicBool::new(false);

    let worker_count = unique_tasks.len().min(MAX_CONCURRENT_SUBRESOURCE_WORKERS);
    let run_worker = || {
        loop {
            if cancellation.is_cancelled() || saw_cancelled.load(Ordering::Acquire) {
                saw_cancelled.store(true, Ordering::Release);
                break;
            }
            if accepted_ok_hint.load(Ordering::Acquire) >= budget.max_subresources {
                break;
            }
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some(task) = unique_tasks.get(idx) else {
                break;
            };
            let outcome = fetch_single_subresource_task(
                fetcher,
                navigation_policy,
                content_blocker,
                document_final_url,
                task,
                cancellation,
                budget,
            );
            match &outcome {
                FetchedTaskOutcome::Cancelled => {
                    saw_cancelled.store(true, Ordering::Release);
                }
                FetchedTaskOutcome::Ready { response, .. }
                    if response.body.len() <= budget.max_total_bytes =>
                {
                    accepted_ok_hint.fetch_add(1, Ordering::AcqRel);
                }
                _ => {}
            }
            let mut slot = results[idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = outcome;
            if saw_cancelled.load(Ordering::Acquire) {
                break;
            }
        }
    };

    if worker_count <= 1 {
        run_worker();
    } else {
        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(run_worker);
            }
        });
    }

    if cancellation.is_cancelled() || saw_cancelled.load(Ordering::Acquire) {
        return Err(cancelled_navigation_error(document_final_url));
    }

    // Assemble results deterministically in original document priority order, enforcing
    // `max_subresources`, `max_resource_bytes`, and `max_total_bytes` once per unique asset.
    for (task, slot) in unique_tasks.into_iter().zip(results) {
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(document_final_url));
        }
        if bundle.fetched_count >= budget.max_subresources {
            bundle.skipped_count = bundle.skipped_count.saturating_add(1);
            record_subresource_diagnostic(
                &mut bundle.diagnostics,
                "subresource-budget-count",
                format!(
                    "Subresource count budget ({}) reached; remaining external assets skipped.",
                    budget.max_subresources
                ),
            );
            continue;
        }

        let mut outcome = {
            let mut guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(&mut *guard, FetchedTaskOutcome::NotFetched)
        };

        if matches!(outcome, FetchedTaskOutcome::NotFetched) {
            outcome = fetch_single_subresource_task(
                fetcher,
                navigation_policy,
                content_blocker,
                document_final_url,
                &task,
                cancellation,
                budget,
            );
        }

        match outcome {
            FetchedTaskOutcome::Cancelled => {
                return Err(cancelled_navigation_error(document_final_url));
            }
            FetchedTaskOutcome::NotFetched | FetchedTaskOutcome::TransportOrStatusError => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
            }
            FetchedTaskOutcome::RedirectRejected(err) => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                record_subresource_diagnostic(
                    &mut bundle.diagnostics,
                    format!(
                        "subresource-redirect-blocked:{}",
                        task.kind.adblock_request_type()
                    ),
                    format!("Subresource redirect rejected: {err}"),
                );
            }
            FetchedTaskOutcome::ItemOversized { post_redirect_url } => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                record_subresource_diagnostic(
                    &mut bundle.diagnostics,
                    "subresource-budget-item-bytes",
                    format!(
                        "Subresource ({}) exceeded per-resource byte cap of {} bytes.",
                        redact_url_for_error(&post_redirect_url),
                        budget.max_resource_bytes
                    ),
                );
            }
            FetchedTaskOutcome::Ready {
                post_redirect_url,
                response,
            } => {
                let body_len = response.body.len();
                let next_total = bundle.total_bytes_fetched.saturating_add(body_len);
                if next_total > budget.max_total_bytes {
                    bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                    record_subresource_diagnostic(
                        &mut bundle.diagnostics,
                        "subresource-budget-total-bytes",
                        format!(
                            "Aggregate subresource byte budget ({} bytes) exceeded; skipping {}.",
                            budget.max_total_bytes,
                            redact_url_for_error(&post_redirect_url)
                        ),
                    );
                    continue;
                }

                bundle.total_bytes_fetched = next_total;
                bundle.fetched_count = bundle.fetched_count.saturating_add(1);
                match task.kind {
                    SubresourceKind::Stylesheet => {
                        let css = response.decode_body_text();
                        for node_id in task.node_ids {
                            bundle
                                .stylesheets
                                .insert(node_id, (post_redirect_url.clone(), css.clone()));
                        }
                    }
                    SubresourceKind::Script => {
                        let js = response.decode_body_text();
                        for node_id in task.node_ids {
                            bundle
                                .scripts
                                .insert(node_id, (post_redirect_url.clone(), js.clone()));
                        }
                    }
                    SubresourceKind::Image => {
                        let intrinsic_dimensions = sniff_image_dimensions(&response.body);
                        let content_type = response.metadata.content_type;
                        let bytes = response.body;
                        for node_id in task.node_ids {
                            bundle.images.insert(
                                node_id,
                                FetchedImageAsset {
                                    node_id,
                                    url: post_redirect_url.clone(),
                                    content_type: content_type.clone(),
                                    bytes: bytes.clone(),
                                    intrinsic_dimensions,
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(bundle)
}
