use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ExecutionMode, TrustLevel, ViewportSize};
use media_describer::{
    BoxFuture, MediaDescriber, MediaDescription, MediaError, MediaKind, MediaMetadata, MediaPayload,
};

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("media describer future should resolve immediately"),
    }
}

fn make_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1280, 720, 1.0),
    )
}

fn sample_image_metadata(uri: &str, alt_text: Option<&str>) -> MediaMetadata {
    MediaMetadata {
        uri: uri.to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/png".to_owned(),
        width: Some(4),
        height: Some(4),
        duration_ms: None,
        alt_text: alt_text.map(str::to_owned),
    }
}

#[test]
fn default_metadata_fallback_handles_payloads_and_rejects_disallowed_uris() {
    let app = make_app();
    let metadata = sample_image_metadata("https://example.org/chart.png", Some("Quarterly Chart"));
    let rgb_payload = MediaPayload::rgb8(4, 4, vec![128; 4 * 4 * 3]).expect("valid 4x4 RGB8");

    let desc = block_on_ready(app.describe_media(&metadata)).expect("describe_media succeeds");
    assert_eq!(desc.summary, "Quarterly Chart");
    assert_eq!(desc.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(desc.provenance, "https://example.org/chart.png");

    let payload_desc =
        block_on_ready(app.describe_media_with_payload(&metadata, Some(&rgb_payload)))
            .expect("describe_media_with_payload succeeds");
    assert_eq!(payload_desc.summary, "Quarterly Chart");
    assert_eq!(payload_desc.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(payload_desc.provenance, "https://example.org/chart.png");

    for bad_uri in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://127.0.0.1/internal.png",
        "about:blank",
    ] {
        let bad_meta = sample_image_metadata(bad_uri, Some("Secret"));
        let err = block_on_ready(app.describe_media_with_payload(&bad_meta, Some(&rgb_payload)))
            .expect_err("disallowed URI must fail");
        assert!(
            matches!(err, MediaError::InvalidUri(_)),
            "expected MediaError::InvalidUri for {bad_uri}, got {err:?}"
        );
    }
}

#[test]
fn custom_arc_media_describer_injection_forwards_payload_bytes() {
    struct CapturingDescriber {
        tag: &'static str,
        seen_payload_bytes: Mutex<Vec<Option<Vec<u8>>>>,
    }

    impl CapturingDescriber {
        fn new(tag: &'static str) -> Self {
            Self {
                tag,
                seen_payload_bytes: Mutex::new(Vec::new()),
            }
        }
    }

    impl MediaDescriber for CapturingDescriber {
        fn describe<'a>(
            &'a self,
            metadata: &'a MediaMetadata,
        ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
            let summary = format!("{}:meta:{}", self.tag, metadata.uri);
            Box::pin(async move {
                Ok(MediaDescription {
                    summary,
                    ocr_text: None,
                    confidence: 0.95,
                    trust: TrustLevel::UntrustedWebContent,
                    provenance: metadata.uri.clone(),
                })
            })
        }

        fn describe_with_payload<'a>(
            &'a self,
            metadata: &'a MediaMetadata,
            payload: Option<&'a MediaPayload>,
        ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
            let bytes = payload.map(|p| p.bytes.clone());
            self.seen_payload_bytes
                .lock()
                .expect("lock")
                .push(bytes.clone());
            let summary = format!(
                "{}:payload:{}",
                self.tag,
                bytes.as_ref().map_or(0, Vec::len)
            );
            Box::pin(async move {
                Ok(MediaDescription {
                    summary,
                    ocr_text: Some(format!("tag={}", self.tag)),
                    confidence: 0.98,
                    trust: TrustLevel::UntrustedWebContent,
                    provenance: metadata.uri.clone(),
                })
            })
        }
    }

    let first = Arc::new(CapturingDescriber::new("first"));
    let second = Arc::new(CapturingDescriber::new("second"));
    let mut app = make_app().with_media_describer(Arc::clone(&first) as Arc<dyn MediaDescriber>);

    let metadata = sample_image_metadata("https://cdn.example.org/photo.png", None);
    let payload = MediaPayload::encoded(vec![1, 2, 3, 4, 5]).expect("valid encoded payload");

    let desc_first = block_on_ready(app.describe_media_with_payload(&metadata, Some(&payload)))
        .expect("custom describer succeeds");
    assert_eq!(desc_first.summary, "first:payload:5");
    assert_eq!(desc_first.ocr_text.as_deref(), Some("tag=first"));
    assert_eq!(desc_first.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(
        *first.seen_payload_bytes.lock().expect("lock"),
        vec![Some(vec![1, 2, 3, 4, 5])]
    );

    app.set_media_describer(Arc::clone(&second) as Arc<dyn MediaDescriber>);
    let desc_second = block_on_ready(app.describe_media_with_payload(&metadata, None))
        .expect("swapped describer succeeds");
    assert_eq!(desc_second.summary, "second:payload:0");
    assert_eq!(desc_second.ocr_text.as_deref(), Some("tag=second"));
    assert_eq!(*second.seen_payload_bytes.lock().expect("lock"), vec![None]);
}

#[cfg(feature = "ocr")]
#[test]
fn ocr_feature_helpers_wire_ocrs_describer_and_preserve_untrusted_boundaries() {
    use browser_app::OcrsMediaDescriber;

    let mut app = make_app()
        .with_default_ocrs_media_describer()
        .expect("default OcrsMediaDescriber initializes without weights on disk");

    let metadata = sample_image_metadata("https://example.org/scan.png", Some("Receipt Scan"));
    let rgb_payload = MediaPayload::rgb8(4, 4, vec![255; 4 * 4 * 3]).expect("valid 4x4 RGB8");

    // Metadata-only describe works and preserves untrusted provenance.
    let meta_desc =
        block_on_ready(app.describe_media(&metadata)).expect("ocrs metadata fallback succeeds");
    assert_eq!(meta_desc.summary, "Receipt Scan");
    assert_eq!(meta_desc.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(meta_desc.provenance, "https://example.org/scan.png");

    // Non-RGB8 encoded payload is rejected by OcrsMediaDescriber::extract_text_from_payload.
    let encoded = MediaPayload::encoded(vec![0x89, b'P', b'N', b'G']).expect("valid encoded");
    let invalid_err = block_on_ready(app.describe_media_with_payload(&metadata, Some(&encoded)))
        .expect_err("non-RGB8 payload must fail");
    assert!(
        matches!(invalid_err, MediaError::InvalidPayload(_)),
        "expected MediaError::InvalidPayload, got {invalid_err:?}"
    );

    // Disallowed URIs are rejected before payload bytes are inspected.
    let bad_meta = sample_image_metadata("file:///etc/hosts", Some("Local File"));
    let uri_err = block_on_ready(app.describe_media_with_payload(&bad_meta, Some(&rgb_payload)))
        .expect_err("disallowed URI must fail");
    assert!(
        matches!(uri_err, MediaError::InvalidUri(_)),
        "expected MediaError::InvalidUri, got {uri_err:?}"
    );

    // Runtime setter with explicit OcrsMediaDescriber::from_params works cleanly.
    let custom_ocrs = OcrsMediaDescriber::from_params(ocrs::OcrEngineParams::default())
        .expect("OcrsMediaDescriber::from_params succeeds");
    app.set_ocrs_media_describer(custom_ocrs);
    let after_set = block_on_ready(app.describe_media(&metadata))
        .expect("ocrs describe succeeds after set_ocrs_media_describer");
    assert_eq!(after_set.summary, "Receipt Scan");
    assert_eq!(after_set.trust, TrustLevel::UntrustedWebContent);
}

#[cfg(feature = "candle")]
#[test]
fn candle_feature_helpers_wire_captioning_seam_and_preserve_untrusted_boundaries() {
    use browser_app::CandleCaptioningSeam;

    let mut app = make_app().with_candle_captioning_seam();

    let metadata = sample_image_metadata("https://example.org/scene.png", Some("Mountain View"));
    let rgb_payload = MediaPayload::rgb8(4, 4, vec![64; 4 * 4 * 3]).expect("valid 4x4 RGB8");

    // Valid RGB8 payload prepares CPU tensor and returns untrusted metadata fallback description.
    let desc = block_on_ready(app.describe_media_with_payload(&metadata, Some(&rgb_payload)))
        .expect("candle captioning seam succeeds on valid RGB8 payload");
    assert_eq!(desc.summary, "Mountain View");
    assert_eq!(desc.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(desc.provenance, "https://example.org/scene.png");

    // Non-RGB8 encoded payload is rejected.
    let encoded = MediaPayload::encoded(vec![0xFF, 0xD8, 0xFF]).expect("valid encoded");
    let invalid_err = block_on_ready(app.describe_media_with_payload(&metadata, Some(&encoded)))
        .expect_err("non-RGB8 payload must fail");
    assert!(
        matches!(invalid_err, MediaError::InvalidPayload(_)),
        "expected MediaError::InvalidPayload, got {invalid_err:?}"
    );

    // Disallowed URIs are rejected before tensor preparation.
    let bad_meta = sample_image_metadata("javascript:alert(1)", Some("XSS"));
    let uri_err = block_on_ready(app.describe_media_with_payload(&bad_meta, Some(&rgb_payload)))
        .expect_err("disallowed URI must fail");
    assert!(
        matches!(uri_err, MediaError::InvalidUri(_)),
        "expected MediaError::InvalidUri, got {uri_err:?}"
    );

    // Runtime setters work cleanly.
    app.set_candle_media_describer(CandleCaptioningSeam::new_cpu());
    app.set_candle_captioning_seam();
    let after_set = block_on_ready(app.describe_media_with_payload(&metadata, Some(&rgb_payload)))
        .expect("candle seam succeeds after runtime setter");
    assert_eq!(after_set.summary, "Mountain View");
    assert_eq!(after_set.trust, TrustLevel::UntrustedWebContent);
}
