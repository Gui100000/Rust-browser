use std::future::Future;
use std::task::{Context, Poll, Waker};

use browser_core::TrustLevel;
use media_describer::{
    MAX_MEDIA_PAYLOAD_BYTES, MediaDescriber, MediaDescription, MediaError, MediaKind,
    MediaMetadata, MediaPayload, MediaPayloadFormat, MetadataFallbackDescriber,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    let poll = pinned.as_mut().poll(&mut cx);
    match poll {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("MetadataFallbackDescriber future must resolve immediately"),
    }
}

#[test]
fn trait_object_describes_all_modalities_and_enforces_uri_validation() {
    let describer: &dyn MediaDescriber = &MetadataFallbackDescriber;

    let image = MediaMetadata {
        uri: "https://cdn.example.org/diagram.png".to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/png".to_owned(),
        width: Some(1024),
        height: Some(768),
        duration_ms: None,
        alt_text: Some("Architecture diagram".to_owned()),
    };
    let image_desc = block_on_ready(describer.describe(&image)).expect("image described");
    assert_eq!(image_desc.summary, "Architecture diagram");
    assert_eq!(image_desc.ocr_text, None);
    assert!((image_desc.confidence - 0.9).abs() < f32::EPSILON);
    assert_eq!(image_desc.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(image_desc.provenance, "https://cdn.example.org/diagram.png");

    let video = MediaMetadata {
        uri: "https://cdn.example.org/demo.mp4".to_owned(),
        kind: MediaKind::Video,
        mime_type: "video/mp4".to_owned(),
        width: Some(1920),
        height: Some(1080),
        duration_ms: Some(30_000),
        alt_text: Some("   ".to_owned()),
    };
    let video_desc = block_on_ready(describer.describe(&video)).expect("video described");
    assert_eq!(video_desc.summary, "Video (1920x1080, video/mp4)");
    assert!((video_desc.confidence - 0.4).abs() < f32::EPSILON);

    let audio = MediaMetadata {
        uri: "https://cdn.example.org/briefing.ogg".to_owned(),
        kind: MediaKind::Audio,
        mime_type: String::new(),
        width: None,
        height: None,
        duration_ms: Some(5_000),
        alt_text: None,
    };
    let audio_desc = block_on_ready(describer.describe(&audio)).expect("audio described");
    assert_eq!(audio_desc.summary, "Audio (application/octet-stream)");

    let empty_uri = MediaMetadata {
        uri: " \t\r\n ".to_owned(),
        ..audio
    };
    assert_eq!(
        block_on_ready(describer.describe(&empty_uri)),
        Err(MediaError::EmptyUri)
    );
}

#[test]
fn metadata_and_description_implement_serde_and_equality_contracts() {
    fn assert_serde_bounds<
        T: serde::Serialize + serde::de::DeserializeOwned + Clone + PartialEq,
    >() {
    }
    assert_serde_bounds::<MediaKind>();
    assert_serde_bounds::<MediaMetadata>();
    assert_serde_bounds::<MediaDescription>();

    let metadata = MediaMetadata {
        uri: "https://example.org/photo.webp".to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/webp".to_owned(),
        width: Some(640),
        height: Some(480),
        duration_ms: None,
        alt_text: Some("Sample photo".to_owned()),
    };
    assert_eq!(metadata.clone(), metadata);

    let desc = block_on_ready(MetadataFallbackDescriber.describe(&metadata)).expect("describe");
    assert_eq!(desc.clone(), desc);
    assert_eq!(desc.summary, "Sample photo");
}

#[test]
fn fuzz_media_describer_never_panics_and_preserves_invariants() {
    let mut rng = SplitMix64::new(0x004d_4544_4941_4445);
    let describer = MetadataFallbackDescriber;

    let uris = [
        ("", false),
        ("   ", false),
        ("\t\n", false),
        ("https://example.org/a.png", true),
        ("http://example.org/b.webp", true),
        ("file:///etc/hosts", false),
        ("javascript:alert(1)", false),
        ("data:image/png;base64,AAAA", false),
        ("about:blank", false),
        ("🦀://unicode/path?x=1&y=2", false),
    ];
    let mimes = [
        "",
        "   ",
        "image/png",
        "image/webp",
        "video/mp4",
        "audio/mpeg",
        "application/octet-stream",
        "text/plain; charset=utf-8",
    ];
    let alts = [
        None,
        Some(""),
        Some("   \t\n  "),
        Some("Concise alt text"),
        Some("  padded alt text with 🦀 emoji  "),
    ];
    let kinds = [MediaKind::Image, MediaKind::Video, MediaKind::Audio];

    for _ in 0..500 {
        let (uri_str, expected_valid) = uris[rng.next_usize(uris.len())];
        let uri = uri_str.to_owned();
        let kind = kinds[rng.next_usize(kinds.len())];
        let mime_type = mimes[rng.next_usize(mimes.len())].to_owned();
        let width = match rng.next_usize(4) {
            0 => None,
            1 => Some(0),
            2 => Some((rng.next_u64() % 8192) as u32),
            _ => Some(u32::MAX),
        };
        let height = match rng.next_usize(4) {
            0 => None,
            1 => Some(0),
            2 => Some((rng.next_u64() % 8192) as u32),
            _ => Some(u32::MAX),
        };
        let duration_ms = if rng.next_u64().is_multiple_of(2) {
            Some(rng.next_u64())
        } else {
            None
        };
        let alt_text = alts[rng.next_usize(alts.len())].map(str::to_owned);

        let metadata = MediaMetadata {
            uri: uri.clone(),
            kind,
            mime_type,
            width,
            height,
            duration_ms,
            alt_text,
        };

        let result = block_on_ready(describer.describe(&metadata));
        if uri.trim().is_empty() {
            assert_eq!(result, Err(MediaError::EmptyUri));
        } else if !expected_valid {
            assert!(
                matches!(result, Err(MediaError::InvalidUri(_))),
                "expected InvalidUri for '{uri}', got {result:?}"
            );
        } else {
            let desc = result.expect("valid http/https URI should succeed");
            assert!(!desc.summary.is_empty());
            assert!(desc.confidence.is_finite());
            assert!((0.0..=1.0).contains(&desc.confidence));
            assert_eq!(desc.trust, TrustLevel::UntrustedWebContent);
            assert_eq!(desc.provenance, uri);
        }
    }
}

#[test]
fn media_payload_validation_and_default_describe_with_payload() {
    // Valid RGB8 and encoded payloads pass validation.
    let rgb = MediaPayload::rgb8(4, 3, vec![128; 4 * 3 * 3]).expect("valid RGB8 payload");
    assert_eq!(
        rgb.format,
        MediaPayloadFormat::Rgb8 {
            width: 4,
            height: 3
        }
    );
    let enc = MediaPayload::encoded(vec![0x89, b'P', b'N', b'G']).expect("valid encoded payload");
    assert_eq!(enc.format, MediaPayloadFormat::Encoded);

    // Empty, zero-dimension, mismatched-length, and oversized payloads fail closed.
    assert!(matches!(
        MediaPayload::encoded(Vec::new()),
        Err(MediaError::InvalidPayload(_))
    ));
    assert!(matches!(
        MediaPayload::rgb8(0, 4, Vec::new()),
        Err(MediaError::InvalidPayload(_))
    ));
    assert!(matches!(
        MediaPayload::rgb8(4, 4, vec![0; 10]),
        Err(MediaError::InvalidPayload(_))
    ));
    assert!(matches!(
        MediaPayload::encoded(vec![0; MAX_MEDIA_PAYLOAD_BYTES + 1]),
        Err(MediaError::PayloadTooLarge {
            size,
            max: MAX_MEDIA_PAYLOAD_BYTES
        }) if size == MAX_MEDIA_PAYLOAD_BYTES + 1
    ));

    // Default `describe_with_payload` delegates cleanly to `describe`.
    let metadata = MediaMetadata {
        uri: "https://cdn.example.org/banner.png".to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/png".to_owned(),
        width: Some(4),
        height: Some(3),
        duration_ms: None,
        alt_text: Some("Banner".to_owned()),
    };
    let desc =
        block_on_ready(MetadataFallbackDescriber.describe_with_payload(&metadata, Some(&rgb)))
            .expect("fallback describe_with_payload should succeed");
    assert_eq!(desc.summary, "Banner");
    assert_eq!(desc.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(desc.provenance, "https://cdn.example.org/banner.png");
}

#[cfg(feature = "ocr")]
#[test]
fn ocrs_media_describer_enforces_navigation_policy_taint_and_payload_validation() {
    use media_describer::OcrsMediaDescriber;

    let describer = OcrsMediaDescriber::from_params(ocrs::OcrEngineParams::default())
        .expect("default ocrs engine initializes");

    // 1. Disallowed URI fails closed before touching payload bytes.
    let bad_meta = MediaMetadata {
        uri: "file:///etc/passwd".to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/png".to_owned(),
        width: Some(4),
        height: Some(4),
        duration_ms: None,
        alt_text: None,
    };
    let rgb = MediaPayload::rgb8(4, 4, vec![255; 4 * 4 * 3]).expect("valid 4x4 rgb8");
    assert!(matches!(
        block_on_ready(describer.describe_with_payload(&bad_meta, Some(&rgb))),
        Err(MediaError::InvalidUri(_))
    ));

    // 2. Oversized or non-RGB8 payloads fail closed.
    let valid_meta = MediaMetadata {
        uri: "https://cdn.example.org/scan.png".to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/png".to_owned(),
        width: Some(4),
        height: Some(4),
        duration_ms: None,
        alt_text: Some("Scanned receipt".to_owned()),
    };
    let oversized = MediaPayload {
        bytes: vec![0; MAX_MEDIA_PAYLOAD_BYTES + 1],
        format: MediaPayloadFormat::Encoded,
    };
    assert!(matches!(
        block_on_ready(describer.describe_with_payload(&valid_meta, Some(&oversized))),
        Err(MediaError::PayloadTooLarge { .. })
    ));

    let encoded = MediaPayload::encoded(vec![0x89, b'P', b'N', b'G']).expect("encoded");
    assert!(matches!(
        block_on_ready(describer.describe_with_payload(&valid_meta, Some(&encoded))),
        Err(MediaError::InvalidPayload(_))
    ));

    // 3. Metadata-only call (`None` payload) preserves taint provenance and succeeds.
    let meta_only = block_on_ready(describer.describe_with_payload(&valid_meta, None))
        .expect("metadata-only ocrs call succeeds");
    assert_eq!(meta_only.summary, "Scanned receipt");
    assert_eq!(meta_only.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(meta_only.provenance, "https://cdn.example.org/scan.png");

    // 4. Valid RGB8 payload runs through `ocrs` (with default empty model params, returns OcrFailed
    //    or Ok(None) cleanly without panicking).
    let res = block_on_ready(describer.describe_with_payload(&valid_meta, Some(&rgb)));
    match res {
        Ok(desc) => {
            assert_eq!(desc.trust, TrustLevel::UntrustedWebContent);
            assert_eq!(desc.provenance, "https://cdn.example.org/scan.png");
        }
        Err(MediaError::OcrFailed(_)) => {}
        Err(other) => panic!("unexpected error from ocrs describer: {other:?}"),
    }
}

#[cfg(feature = "candle")]
#[test]
fn candle_captioning_seam_prepares_normalized_cpu_tensor_and_enforces_policy() {
    use media_describer::CandleCaptioningSeam;

    let seam = CandleCaptioningSeam::new_cpu();
    let payload = MediaPayload::rgb8(
        3,
        2,
        vec![
            0, 127, 255, 255, 0, 127, 0, 0, 0, 255, 255, 255, 64, 128, 192, 10, 20, 30,
        ],
    )
    .expect("valid 3x2 rgb8");
    let tensor = seam
        .prepare_rgb8_tensor(&payload)
        .expect("tensor preparation should succeed");
    assert_eq!(tensor.dims(), &[2, 3, 3]);

    let valid_meta = MediaMetadata {
        uri: "https://cdn.example.org/photo.jpg".to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/jpeg".to_owned(),
        width: Some(3),
        height: Some(2),
        duration_ms: None,
        alt_text: Some("Sample photo".to_owned()),
    };
    let meta_desc = block_on_ready(seam.describe(&valid_meta))
        .expect("candle seam metadata-only describe should succeed");
    assert_eq!(meta_desc.summary, "Sample photo");
    assert_eq!(meta_desc.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(meta_desc.provenance, "https://cdn.example.org/photo.jpg");

    let cap_err = block_on_ready(seam.describe_with_payload(&valid_meta, Some(&payload)))
        .expect_err("candle seam must fail closed on image payloads without a loaded model");
    assert!(matches!(cap_err, MediaError::CaptioningFailed(_)));

    let bad_meta = MediaMetadata {
        uri: "http://127.0.0.1/private.png".to_owned(),
        ..valid_meta
    };
    assert!(matches!(
        block_on_ready(seam.describe_with_payload(&bad_meta, Some(&payload))),
        Err(MediaError::InvalidUri(_))
    ));
}
