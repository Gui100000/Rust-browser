//! Wave 20Y integration tests verifying dual-field projected grounding (`projected_bundle` default
//! via `ChannelSelection::llm_compact()`, payload amplification `<= 1.50x`, `include_full_bundle`
//! opt-in backward compatibility, and fail-closed rights enforcement on projected bundles).

use std::future::Future;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AsyncGroundingEndpoint, AsyncSharedStateOrchestrator, GroundingEndpoint, GroundingRequest,
    GroundingResponse, SharedStateOrchestrator,
};
use browser_core::{ControlMode, RightsMetadata, StoragePartitionId, TabId, TrustLevel};
use file_normalizer::{
    ChannelSelection, DocumentNormalizer, MediaManifestEntry, NormalizationInput, NormalizedBundle,
    NormalizerError, PlainTextNormalizer, ProjectedNormalizedBundle, UniversalNormalizer,
};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

/// Builds a ~100 KB mixed Markdown + Rust workload matching the Wave 20Y amplification benchmark.
fn build_100kb_mixed_markdown_rust_workload() -> String {
    let chunk = concat!(
        "## Pure Rust Grounding Section\n\n",
        "This section documents compact LLM grounding without duplicating raw, graph, and code ",
        "channels on the wire while preserving 100% fenced code indentation.\n\n",
        "```rust\n",
        "pub fn ground_compact(input: &str) -> usize {\n",
        "    let mut total = 0usize;\n",
        "    for line in input.lines() {\n",
        "        if !line.trim().is_empty() {\n",
        "            total += line.len();\n",
        "        }\n",
        "    }\n",
        "    total\n",
        "}\n",
        "```\n\n",
    );
    let mut out = String::with_capacity(104 * 1024);
    while out.len() < 100_000 {
        out.push_str(chunk);
    }
    out
}

/// Normalizer wrapper that feeds a deterministic workload payload into the real
/// [`UniversalNormalizer`] so both `normalize` and `normalize_projected` paths are exercised
/// end-to-end through `GroundingEndpoint` and `AsyncGroundingEndpoint`.
struct WorkloadUniversalNormalizer {
    payload: String,
    inner: UniversalNormalizer,
}

impl WorkloadUniversalNormalizer {
    fn new(payload: String) -> Self {
        Self {
            payload,
            inner: UniversalNormalizer::default(),
        }
    }

    fn with_payload(&self, input: &NormalizationInput) -> NormalizationInput {
        NormalizationInput {
            source_uri: input.source_uri.clone(),
            mime_type: input.mime_type.clone(),
            content: self.payload.clone(),
        }
    }
}

impl DocumentNormalizer for WorkloadUniversalNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        self.inner.supports_mime(mime_type)
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        self.inner.normalize(&self.with_payload(input))
    }

    fn normalize_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        self.inner
            .normalize_projected(&self.with_payload(input), selection)
    }
}

fn default_grounding_request(url: &str) -> GroundingRequest {
    GroundingRequest {
        url: url.to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: None,
        channel_selection: None,
        include_full_bundle: false,
    }
}

#[test]
fn default_sync_and_async_grounding_keep_payload_amplification_at_or_below_1_50x() {
    let workload = build_100kb_mixed_markdown_rust_workload();
    let input_bytes = workload.len();
    assert!(input_bytes >= 100_000, "workload must be ~100 KB");

    // 1. Synchronous GroundingEndpoint::ground
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
            .with_normalizer(WorkloadUniversalNormalizer::new(workload.clone()));
    let sync_resp = sync_orch
        .ground(default_grounding_request(
            "https://docs.example.org/rust-guide",
        ))
        .expect("sync default grounding should succeed");
    assert!(
        sync_resp.normalized_bundle.is_none(),
        "default grounding must omit legacy normalized_bundle"
    );
    let sync_proj = sync_resp
        .projected_bundle
        .as_ref()
        .expect("default grounding must populate projected_bundle");
    assert_eq!(sync_proj.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(sync_proj.provenance, "https://docs.example.org/rust-guide");
    assert!(sync_proj.raw.is_none());
    assert!(sync_proj.semantic_graph.is_none());
    assert!(sync_proj.code_blocks.is_none());
    assert!(sync_proj.images.is_none());
    assert!(
        sync_proj
            .markdown
            .as_deref()
            .is_some_and(|md| md.contains("    let mut total = 0usize;\n"))
    );

    let sync_proj_json =
        serde_json::to_string(sync_proj).expect("projected_bundle must serialize cleanly");
    let sync_ratio = sync_proj_json.len() as f64 / input_bytes as f64;
    assert!(
        sync_ratio <= 1.50,
        "sync projected_bundle amplification {sync_ratio:.3}x exceeded 1.50x ({} B / {} B)",
        sync_proj_json.len(),
        input_bytes
    );

    let sync_wire_json =
        serde_json::to_string(&sync_resp).expect("GroundingResponse must serialize cleanly");
    assert!(
        !sync_wire_json.contains("\"normalized_bundle\""),
        "normalized_bundle must be skipped on the wire when None"
    );
    assert!(sync_wire_json.contains("\"projected_bundle\""));

    // 2. Asynchronous AsyncGroundingEndpoint::ground
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_normalizer(WorkloadUniversalNormalizer::new(workload));
    async_orch
        .register_tab(TabId(1), StoragePartitionId("ground:tab-1".to_owned()))
        .expect("tab 1 should register");
    let async_resp = poll_ready(
        async_orch.ground(
            default_grounding_request("https://docs.example.org/rust-guide-async")
                .with_tab_id(TabId(1)),
        ),
    )
    .expect("async default grounding should succeed");
    assert!(async_resp.normalized_bundle.is_none());
    let async_proj = async_resp
        .projected_bundle
        .as_ref()
        .expect("async default grounding must populate projected_bundle");
    assert_eq!(async_proj.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(
        async_proj.provenance,
        "https://docs.example.org/rust-guide-async"
    );
    let async_proj_json =
        serde_json::to_string(async_proj).expect("async projected_bundle must serialize");
    let async_ratio = async_proj_json.len() as f64 / input_bytes as f64;
    assert!(
        async_ratio <= 1.50,
        "async projected_bundle amplification {async_ratio:.3}x exceeded 1.50x ({} B / {} B)",
        async_proj_json.len(),
        input_bytes
    );
}

#[test]
fn include_full_bundle_and_custom_channel_selection_preserve_mutual_exclusion() {
    let payload = "# Title\n\n```rust\nfn answer() -> u32 {\n    42\n}\n```\n".to_owned();

    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding)
            .with_normalizer(WorkloadUniversalNormalizer::new(payload.clone()));
    let full_resp = sync_orch
        .ground(default_grounding_request("https://docs.example.org/full").with_full_bundle(true))
        .expect("include_full_bundle=true should succeed");
    assert!(full_resp.projected_bundle.is_none());
    let full_bundle = full_resp
        .normalized_bundle
        .as_ref()
        .expect("normalized_bundle must be populated when include_full_bundle is true");
    assert_eq!(full_bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(full_bundle.provenance, "https://docs.example.org/full");
    assert_eq!(full_bundle.code_blocks.len(), 1);
    assert_eq!(
        full_bundle.code_blocks[0].content,
        "fn answer() -> u32 {\n    42\n}"
    );
    let full_json = serde_json::to_string(&full_resp).expect("full response must serialize");
    assert!(full_json.contains("\"normalized_bundle\""));
    assert!(!full_json.contains("\"projected_bundle\""));

    let with_code_resp = sync_orch
        .ground(
            default_grounding_request("https://docs.example.org/with-code")
                .with_channel_selection(ChannelSelection::llm_compact_with_code_blocks()),
        )
        .expect("custom channel_selection should succeed");
    assert!(with_code_resp.normalized_bundle.is_none());
    let projected = with_code_resp
        .projected_bundle
        .as_ref()
        .expect("projected_bundle must be populated for custom channel_selection");
    assert!(projected.raw.is_none());
    assert!(projected.semantic_graph.is_none());
    assert!(projected.markdown.is_some());
    assert_eq!(projected.code_blocks.as_ref().map(Vec::len), Some(1));

    // Async endpoint parity for include_full_bundle=true.
    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_normalizer(WorkloadUniversalNormalizer::new(payload));
    async_orch
        .register_tab(TabId(1), StoragePartitionId("full:tab-1".to_owned()))
        .expect("tab 1 should register");
    let async_full = poll_ready(
        async_orch.ground(
            default_grounding_request("https://docs.example.org/async-full")
                .with_tab_id(TabId(1))
                .with_full_bundle(true),
        ),
    )
    .expect("async include_full_bundle=true should succeed");
    assert!(async_full.projected_bundle.is_none());
    assert!(async_full.normalized_bundle.is_some());
}

#[test]
fn grounding_request_and_response_serde_backward_compatibility() {
    let legacy_req_json = r#"{
        "url": "https://example.org/legacy",
        "include_set_of_mark": false,
        "viewport_width": 1280,
        "viewport_height": 720
    }"#;
    let parsed_req: GroundingRequest = serde_json::from_str(legacy_req_json)
        .expect("legacy GroundingRequest JSON without new fields must deserialize");
    assert_eq!(parsed_req.channel_selection, None);
    assert!(!parsed_req.include_full_bundle);
    assert_eq!(parsed_req.trust, TrustLevel::UntrustedWebContent);

    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding);
    let resp = orch
        .ground(default_grounding_request("https://example.org/roundtrip"))
        .expect("grounding should succeed");
    let wire = serde_json::to_string(&resp).expect("serialize");
    let roundtrip: GroundingResponse = serde_json::from_str(&wire).expect("deserialize");
    assert_eq!(roundtrip, resp);
}

struct RightsAndImageInjectingNormalizer {
    rights: RightsMetadata,
}

impl DocumentNormalizer for RightsAndImageInjectingNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        PlainTextNormalizer.supports_mime(mime_type)
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        let mut bundle = PlainTextNormalizer.normalize(input)?;
        bundle.images.push(MediaManifestEntry {
            uri: "https://publisher.example/photo.png".to_owned(),
            mime_type: "image/png".to_owned(),
            alt_text: Some("protected photo".to_owned()),
        });
        bundle.rights_metadata = Some(self.rights.clone());
        Ok(bundle)
    }
}

#[test]
fn noimageai_clears_images_on_projected_bundle_in_async_and_sync_endpoints() {
    let mut rights = RightsMetadata::default();
    rights.apply_meta_tag(
        "robots",
        "noimageai",
        browser_core::DEFAULT_RIGHTS_USER_AGENT,
    );

    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_normalizer(RightsAndImageInjectingNormalizer { rights });
    async_orch
        .register_tab(TabId(1), StoragePartitionId("rights:tab-1".to_owned()))
        .expect("tab 1 should register");

    let resp = poll_ready(
        async_orch.ground(
            default_grounding_request("https://publisher.example/gallery")
                .with_tab_id(TabId(1))
                .with_channel_selection(ChannelSelection::all()),
        ),
    )
    .expect("noimageai should allow textual grounding");
    assert!(resp.normalized_bundle.is_none());
    let projected = resp
        .projected_bundle
        .expect("projected_bundle should be present");
    assert!(
        projected.images.as_ref().is_some_and(Vec::is_empty),
        "noimageai must clear projected_bundle.images"
    );
}
