use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncMcpServerInterface, AsyncSharedStateOrchestrator, MCP_ERR_TAINT_DENIED,
    McpJsonRpcDispatcher, McpServerInterface, McpToolCall, McpToolOutcome, SharedStateOrchestrator,
    StdioMcpServer, StdioTransportConfig, decode_base64_bounded, encode_base64, mcp_tool_catalog,
};
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, DeviceFormFactor, StoragePartitionId,
    TabId, TrustLevel,
};
use file_normalizer::{
    BidirectionalFormatConverter, ConversionLimits, ConversionRequest, ConversionRoute,
    FileMetadataReport, FocalAnchor, FpsAdjustment, MAX_CONVERSION_INPUT_BYTES, MediaEditRequest,
    MediaFormat, MediaMetadata, MediaProperties, MetadataInspectionConfig, ResampleFilter,
    ResizeMode, ResizeSpec, ZoomAdjustment, encode_wav_pcm, sha256_hex,
};
use serde_json::{Value, json};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut pinned: Pin<Box<F>> = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected mock async future to resolve immediately"),
    }
}

fn build_quadrant_png(width: u32, height: u32) -> Vec<u8> {
    let mut rgba = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            let px = match (x < width / 2, y < height / 2) {
                (true, true) => [255, 0, 0, 255],
                (false, true) => [0, 255, 0, 255],
                (true, false) => [0, 0, 255, 255],
                (false, false) => [255, 255, 0, 255],
            };
            rgba.extend_from_slice(&px);
        }
    }
    let mut req = ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Png, rgba);
    req.metadata = MediaMetadata {
        width: Some(width),
        height: Some(height),
        ..MediaMetadata::default()
    };
    BidirectionalFormatConverter::new()
        .convert(&req)
        .expect("encode quadrant PNG")
        .output_bytes
}

fn build_pfs1_video(width: u32, height: u32, fps: u8, frame_count: u32) -> Vec<u8> {
    let frame_png = build_quadrant_png(width, height);
    let frame_duration_ms = 1000u64 / u64::from(fps.max(1));
    let mut out = Vec::new();
    // 24-byte PFS1 header
    out.extend_from_slice(b"PFS1");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&u16::from(fps).to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&frame_count.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    for idx in 0..frame_count {
        let timestamp_ms = u64::from(idx) * frame_duration_ms;
        // 48-byte per-frame header
        out.extend_from_slice(&timestamp_ms.to_le_bytes());
        out.extend_from_slice(&frame_duration_ms.to_le_bytes());
        out.extend_from_slice(&u64::from(idx + 1).to_le_bytes()); // semantic_root_hash
        out.extend_from_slice(&u64::from(idx + 100).to_le_bytes()); // pixel_hash
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // som_marker_count
        out.extend_from_slice(
            &u32::try_from(frame_png.len())
                .expect("png len fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(&frame_png);
    }
    out
}

fn make_sync_and_async_orchestrators(
    form_factor: DeviceFormFactor,
) -> (
    SharedStateOrchestrator<MockWebEngine>,
    AsyncSharedStateOrchestrator<AsyncMockWebEngineFactory>,
) {
    let sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_device_form_factor(form_factor);

    let async_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_device_form_factor(form_factor);
    async_orch
        .register_tab(TabId(1), StoragePartitionId("session:tab-1".to_owned()))
        .expect("register tab 1");

    (sync_orch, async_orch)
}

#[test]
fn base64_encode_decode_roundtrip() {
    for sample in [
        &b""[..],
        &b"f"[..],
        &b"fo"[..],
        &b"foo"[..],
        &b"foob"[..],
        &b"fooba"[..],
        &b"foobar"[..],
        &[0x00, 0xff, 0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a],
    ] {
        let encoded = encode_base64(sample);
        let decoded = decode_base64_bounded(&encoded, 1024).expect("valid base64 roundtrip");
        assert_eq!(decoded, sample);
    }
}

#[test]
fn screenshot_zoom_in_out_resize_and_universal_export_sync_async_parity() {
    let (mut sync_orch, async_orch) = make_sync_and_async_orchestrators(DeviceFormFactor::Desktop);

    let png_bytes = build_quadrant_png(16, 16);
    let png_b64 = encode_base64(&png_bytes);

    // 1. MCP v1 & v2: zoom in 2x onto top_left + resize 8x8 + export Png -> Ppm
    let call = McpToolCall::export_captured_media(
        json!({
            "payload_base64": png_b64,
            "source_format": "png",
            "target_format": "ppm",
            "zoom_factor": 2.0,
            "focal_anchor": "top_left",
            "target_width": 8,
            "target_height": 8,
            "resize_mode": "exact",
            "filter": "nearest",
            "source_label": "capture:desktop-tab"
        }),
        TrustLevel::ExternalToolOutput,
    );

    let sync_v1 = sync_orch
        .handle_tool_call(call.clone())
        .expect("sync v1 export_captured_media");
    let async_v1 = poll_ready(async_orch.handle_tool_call(call.clone()))
        .expect("async v1 export_captured_media");
    assert_eq!(sync_v1, async_v1);
    assert!(sync_v1.success);

    let p = &sync_v1.payload;
    assert_eq!(p["source_format"], json!("png"));
    assert_eq!(p["target_format"], json!("ppm"));
    assert_eq!(p["exported_format"], json!("ppm"));
    assert_eq!(p["mime_type"], json!("image/x-portable-pixmap"));
    assert_eq!(p["extension"], json!("ppm"));
    assert_eq!(p["original_width"], json!(16));
    assert_eq!(p["original_height"], json!(16));
    assert_eq!(p["final_width"], json!(8));
    assert_eq!(p["final_height"], json!(8));
    assert_eq!(p["trust"], json!("external_tool_output"));
    assert!(p["fallback_descriptor"].is_null());

    let out_b64 = p["output_base64"].as_str().expect("output_base64 string");
    let out_ppm = decode_base64_bounded(out_b64, MAX_CONVERSION_INPUT_BYTES).expect("decode ppm");
    assert!(out_ppm.starts_with(b"P6\n8 8\n255\n"));

    let report: FileMetadataReport =
        serde_json::from_value(p["metadata_report"].clone()).expect("valid FileMetadataReport");
    assert_eq!(report.detected_format, Some(MediaFormat::Ppm));
    assert_eq!(report.sha256_hex, sha256_hex(&out_ppm));
    assert_eq!(report.trust, TrustLevel::ExternalToolOutput);

    // 2. MCP v2: zoom out 0.5x with normalized focal_x/focal_y + fit_within resize
    let zoom_out_call = McpToolCall::edit_captured_media(
        json!({
            "payload_base64": encode_base64(&png_bytes),
            "zoom_factor": 0.5,
            "focal_x": 0.25,
            "focal_y": 0.75,
            "target_width": 12,
            "target_height": 10,
            "resize_mode": "fit_within",
            "filter": "bilinear"
        }),
        TrustLevel::UntrustedWebContent,
    );
    let sync_v2 = sync_orch
        .call_tool_v2(zoom_out_call.clone())
        .expect("sync v2 edit_captured_media");
    let async_v2 =
        poll_ready(async_orch.call_tool_v2(zoom_out_call)).expect("async v2 edit_captured_media");
    assert_eq!(sync_v2, async_v2);
    let McpToolOutcome::Complete(resp) = sync_v2 else {
        panic!("expected Complete outcome");
    };
    assert_eq!(resp.payload["final_width"], json!(10));
    assert_eq!(resp.payload["final_height"], json!(10));
    assert_eq!(resp.payload["trust"], json!("untrusted_web_content"));

    // 3. Typed orchestrator API parity (crop_rect + resize)
    let req = MediaEditRequest::new(MediaFormat::Png, MediaFormat::Ppm, png_bytes)
        .with_zoom(ZoomAdjustment::crop(0, 0, 8, 8))
        .with_resize(
            ResizeSpec::new(4, 4, ResizeMode::Cover).with_filter(ResampleFilter::NearestNeighbor),
        )
        .with_trust(TrustLevel::UserDirect);
    let sync_typed = sync_orch
        .edit_captured_media(req.clone(), ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("sync typed edit");
    let async_typed = async_orch
        .edit_captured_media(req, ActorIdentity::Human, TrustLevel::UserDirect)
        .expect("async typed edit");
    assert_eq!(sync_typed, async_typed);
    assert_eq!((sync_typed.final_width, sync_typed.final_height), (4, 4));
    assert_eq!(sync_typed.trust, TrustLevel::UserDirect);

    // Non-pausable AuditSink recorded all operations on both sync & async.
    assert!(sync_orch.audit_records().len() >= 3);
    assert!(async_orch.audit_records().len() >= 3);
}

#[test]
fn video_fps_retiming_pfs1_to_avi_png_sync_async_parity() {
    let (mut sync_orch, async_orch) = make_sync_and_async_orchestrators(DeviceFormFactor::Desktop);

    // 4 frames at 4 FPS (1.0s) -> retime to 8 FPS (8 frames) and export as AviPng
    let pfs1 = build_pfs1_video(8, 8, 4, 4);
    let call = McpToolCall::edit_captured_media(
        json!({
            "payload_base64": encode_base64(&pfs1),
            "source_format": "pfs1",
            "target_format": "avi_png",
            "target_fps": 8,
            "preserve_duration": true,
            "target_width": 6,
            "target_height": 6,
            "resize_mode": "exact",
            "filter": "nearest"
        }),
        TrustLevel::ExternalToolOutput,
    );

    let sync_resp = sync_orch
        .handle_tool_call(call.clone())
        .expect("sync video retime");
    let async_resp = poll_ready(async_orch.handle_tool_call(call)).expect("async video retime");
    assert_eq!(sync_resp, async_resp);

    let p = &sync_resp.payload;
    assert_eq!(p["source_format"], json!("png_frame_sequence"));
    assert_eq!(p["target_format"], json!("avi_png"));
    assert_eq!(p["mime_type"], json!("video/x-msvideo"));
    assert_eq!(p["extension"], json!("avi"));
    assert_eq!(p["original_fps"], json!(4));
    assert_eq!(p["final_fps"], json!(8));
    assert_eq!(p["original_frame_count"], json!(4));
    assert_eq!(p["final_frame_count"], json!(8));
    assert_eq!(p["final_width"], json!(6));
    assert_eq!(p["final_height"], json!(6));

    let avi_bytes = decode_base64_bounded(
        p["output_base64"].as_str().expect("avi output_base64"),
        MAX_CONVERSION_INPUT_BYTES,
    )
    .expect("decode avi");
    assert!(avi_bytes.starts_with(b"RIFF"));
    assert_eq!(&avi_bytes[8..12], b"AVI ");

    // Typed API check
    let req = MediaEditRequest::new(MediaFormat::PngFrameSequence, MediaFormat::AviPng, pfs1)
        .with_fps(FpsAdjustment::new(2))
        .with_trust(TrustLevel::ExternalToolOutput);
    let sync_typed = sync_orch
        .edit_captured_media(
            req.clone(),
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            },
            TrustLevel::ExternalToolOutput,
        )
        .expect("sync typed video retime");
    let async_typed = async_orch
        .edit_captured_media(
            req,
            ActorIdentity::AutonomousAgent {
                agent_id: "agent-1".to_owned(),
            },
            TrustLevel::ExternalToolOutput,
        )
        .expect("async typed video retime");
    assert_eq!(sync_typed, async_typed);
    assert_eq!(sync_typed.final_fps, Some(2));
    assert_eq!(sync_typed.final_frame_count, 2);
}

#[test]
fn device_form_factor_external_codec_mobile_fail_closed_vs_desktop_fallback() {
    let png_bytes = build_quadrant_png(8, 8);
    let call = McpToolCall::export_captured_media(
        json!({
            "payload_base64": encode_base64(&png_bytes),
            "source_format": "png",
            "target_format": "mp4"
        }),
        TrustLevel::UserDirect,
    );

    // Phone & Tablet MUST fail closed with AgentError::TaintDenied on both sync & async.
    for mobile_ff in [DeviceFormFactor::Phone, DeviceFormFactor::Tablet] {
        let (mut sync_orch, async_orch) = make_sync_and_async_orchestrators(mobile_ff);

        let sync_err = sync_orch
            .handle_tool_call(call.clone())
            .expect_err("mobile sync must deny external codec");
        let async_err = poll_ready(async_orch.handle_tool_call(call.clone()))
            .expect_err("mobile async must deny external codec");
        assert!(matches!(sync_err, AgentError::TaintDenied(_)));
        assert!(matches!(async_err, AgentError::TaintDenied(_)));

        // Typed API also fails closed even if caller constructs request with DeviceClass::Desktop!
        let spoofed_req = MediaEditRequest::new(
            MediaFormat::Png,
            MediaFormat::ExternalMedia("mp4".to_owned()),
            png_bytes.clone(),
        );
        assert!(matches!(
            sync_orch.edit_captured_media(
                spoofed_req.clone(),
                ActorIdentity::Human,
                TrustLevel::UserDirect
            ),
            Err(AgentError::TaintDenied(_))
        ));
        assert!(matches!(
            async_orch.edit_captured_media(
                spoofed_req,
                ActorIdentity::Human,
                TrustLevel::UserDirect
            ),
            Err(AgentError::TaintDenied(_))
        ));

        assert!(
            sync_orch
                .audit_records()
                .iter()
                .any(|r| matches!(r.outcome, AuditOutcome::Denied { .. }))
        );
        assert!(
            async_orch
                .audit_records()
                .iter()
                .any(|r| matches!(r.outcome, AuditOutcome::Denied { .. }))
        );
    }

    // Desktop returns structured shell-free RequiresDesktopConverterFallback descriptor.
    let (mut sync_desktop, async_desktop) =
        make_sync_and_async_orchestrators(DeviceFormFactor::Desktop);
    let sync_res = sync_desktop
        .handle_tool_call(call.clone())
        .expect("desktop fallback descriptor");
    let async_res =
        poll_ready(async_desktop.handle_tool_call(call)).expect("async desktop fallback");
    assert_eq!(sync_res, async_res);
    assert!(sync_res.payload["output_base64"].is_null());
    let fallback = sync_res.payload["fallback_descriptor"]
        .as_object()
        .expect("fallback_descriptor object");
    let argv = fallback["suggested_argv"]
        .as_array()
        .expect("suggested_argv array");
    assert!(!argv.is_empty());
    // Ensure shell-free tokenization (never invokes sh/bash/cmd)
    assert_ne!(argv[0], json!("sh"));
    assert_ne!(argv[0], json!("bash"));
    assert!(matches!(
        serde_json::from_value::<ConversionRoute>(sync_res.payload["route"].clone())
            .expect("route"),
        ConversionRoute::RequiresDesktopConverterFallback { .. }
    ));
}

#[test]
fn inspect_file_metadata_across_formats_spoofing_and_redaction_sync_async_parity() {
    let (mut sync_orch, async_orch) = make_sync_and_async_orchestrators(DeviceFormFactor::Desktop);

    // 1. PNG
    let png = build_quadrant_png(12, 10);
    let sync_png = sync_orch
        .inspect_file_metadata(
            &png,
            Some("shot.png"),
            Some("capture:tab-1"),
            ActorIdentity::Human,
            TrustLevel::UserDirect,
        )
        .expect("sync png metadata");
    let async_png = async_orch
        .inspect_file_metadata(
            &png,
            Some("shot.png"),
            Some("capture:tab-1"),
            ActorIdentity::Human,
            TrustLevel::UserDirect,
        )
        .expect("async png metadata");
    assert_eq!(sync_png, async_png);
    assert_eq!(sync_png.detected_format, Some(MediaFormat::Png));
    assert_eq!(sync_png.canonical_extension, "png");
    assert_eq!(sync_png.mime_type, "image/png");
    assert!(!sync_png.extension_mismatch);
    assert_eq!(sync_png.sha256_hex.len(), 64);
    assert!(matches!(sync_png.properties, MediaProperties::Image(_)));

    // 2. Spoofed extension: PNG bytes named "invoice.pdf" -> extension_mismatch == true
    let spoof_call = McpToolCall::inspect_file_metadata(
        json!({
            "payload_base64": encode_base64(&png),
            "file_name": "invoice.pdf",
            "source_label": "download:https://example.com/?token=sk-secret-1234567890"
        }),
        TrustLevel::UntrustedWebContent,
    );
    let sync_spoof = sync_orch
        .handle_tool_call(spoof_call.clone())
        .expect("sync spoof inspect");
    let async_spoof =
        poll_ready(async_orch.handle_tool_call(spoof_call)).expect("async spoof inspect");
    assert_eq!(sync_spoof, async_spoof);
    assert_eq!(sync_spoof.payload["detected_format"], json!("png"));
    assert_eq!(sync_spoof.payload["extension_mismatch"], json!(true));
    assert_eq!(sync_spoof.payload["trust"], json!("untrusted_web_content"));
    // Secret in source_label must be redacted in provenance and audit logs!
    let prov = sync_spoof.payload["provenance"].as_str().unwrap_or("");
    assert!(!prov.contains("sk-secret-1234567890"));

    // 3. AVI video
    let pfs1 = build_pfs1_video(8, 8, 5, 2);
    let avi = BidirectionalFormatConverter::new()
        .convert(&ConversionRequest::new(
            MediaFormat::PngFrameSequence,
            MediaFormat::AviPng,
            pfs1,
        ))
        .expect("convert pfs1 to avi")
        .output_bytes;
    let avi_report = sync_orch
        .inspect_file_metadata(
            &avi,
            Some("clip.avi"),
            None,
            ActorIdentity::Human,
            TrustLevel::ExternalToolOutput,
        )
        .expect("avi metadata");
    assert_eq!(avi_report.detected_format, Some(MediaFormat::AviPng));
    assert!(matches!(avi_report.properties, MediaProperties::Video(_)));

    // 4. WAV audio
    let pcm = vec![0u8; 400];
    let wav = encode_wav_pcm(16_000, 1, 16, &pcm, ConversionLimits::default()).expect("wav");
    let wav_report = async_orch
        .inspect_file_metadata(
            &wav,
            Some("tone.wav"),
            None,
            ActorIdentity::Human,
            TrustLevel::ExternalToolOutput,
        )
        .expect("wav metadata");
    assert_eq!(wav_report.detected_format, Some(MediaFormat::Wav));
    assert!(matches!(wav_report.properties, MediaProperties::Audio(_)));

    // 5. HTML with embedded metadata secret redaction & entry cap
    let html = "<!DOCTYPE html><html><head>\
        <title>Secret Demo</title>\
        <meta name=\"author\" content=\"Bearer sk-live-999999999999999999\">\
        <meta name=\"description\" content=\"safe description\">\
        </head><body>Hello</body></html>";
    let html_call = McpToolCall::inspect_file_metadata(
        json!({
            "text": html,
            "file_name": "page.html",
            "max_embedded_entries": 2
        }),
        TrustLevel::UntrustedWebContent,
    );
    let sync_html = sync_orch
        .handle_tool_call(html_call.clone())
        .expect("sync html inspect");
    let async_html =
        poll_ready(async_orch.handle_tool_call(html_call)).expect("async html inspect");
    assert_eq!(sync_html, async_html);
    let html_report: FileMetadataReport =
        serde_json::from_value(sync_html.payload.clone()).expect("deserialize html report");
    assert_eq!(html_report.detected_format, Some(MediaFormat::Html));
    assert!(matches!(
        html_report.properties,
        MediaProperties::Document(_)
    ));
    assert!(html_report.embedded_metadata.len() <= 2);
    for entry in &html_report.embedded_metadata {
        assert!(!entry.value.contains("sk-live-999999999999999999"));
    }

    // 6. JSON document
    let json_call = McpToolCall::inspect_file_metadata(
        json!({
            "text": "{\"items\":[1,2,3]}",
            "file_name": "data.json"
        }),
        TrustLevel::UserDirect,
    );
    let sync_json = sync_orch
        .handle_tool_call(json_call)
        .expect("sync json inspect");
    assert_eq!(sync_json.payload["detected_format"], json!("json"));
    assert_eq!(sync_json.payload["mime_type"], json!("application/json"));

    // Verify audit sink records never leak secrets and include McpToolCall entries
    let all_records: Vec<_> = sync_orch
        .audit_records()
        .into_iter()
        .chain(async_orch.audit_records())
        .collect();
    assert!(
        all_records
            .iter()
            .any(|r| r.event == AuditEventKind::McpToolCall)
    );
    for rec in &all_records {
        assert!(!rec.summary.contains("sk-secret-1234567890"));
        assert!(!rec.summary.contains("sk-live-999999999999999999"));
    }

    // Custom config parity
    let custom_cfg = MetadataInspectionConfig {
        max_embedded_entries: 1,
        ..MetadataInspectionConfig::default()
    };
    let custom_sync = sync_orch
        .inspect_file_metadata_with_config(
            html.as_bytes(),
            None,
            Some("page.html"),
            None,
            None,
            Some(custom_cfg),
            ActorIdentity::Human,
            TrustLevel::UntrustedWebContent,
        )
        .expect("custom config sync");
    let custom_async = async_orch
        .inspect_file_metadata_with_config(
            html.as_bytes(),
            None,
            Some("page.html"),
            None,
            None,
            Some(custom_cfg),
            ActorIdentity::Human,
            TrustLevel::UntrustedWebContent,
        )
        .expect("custom config async");
    assert_eq!(custom_sync, custom_async);
    assert_eq!(custom_sync.embedded_metadata.len(), 1);
}

#[test]
fn taint_monotonicity_and_anti_dos_bounds_enforced() {
    let (mut sync_orch, async_orch) = make_sync_and_async_orchestrators(DeviceFormFactor::Desktop);
    let png = build_quadrant_png(8, 8);

    // 1. MCP caller cannot escalate trust via `trust` argument
    let escalate_edit = McpToolCall::edit_captured_media(
        json!({
            "payload_base64": encode_base64(&png),
            "source_format": "png",
            "trust": "user_direct"
        }),
        TrustLevel::UntrustedWebContent,
    );
    assert!(matches!(
        sync_orch.handle_tool_call(escalate_edit.clone()),
        Err(AgentError::TaintDenied(_))
    ));
    assert!(matches!(
        poll_ready(async_orch.handle_tool_call(escalate_edit)),
        Err(AgentError::TaintDenied(_))
    ));

    let escalate_inspect = McpToolCall::inspect_file_metadata(
        json!({
            "text": "hello",
            "trust": "user_direct"
        }),
        TrustLevel::ExternalToolOutput,
    );
    assert!(matches!(
        sync_orch.handle_tool_call(escalate_inspect.clone()),
        Err(AgentError::TaintDenied(_))
    ));
    assert!(matches!(
        poll_ready(async_orch.handle_tool_call(escalate_inspect)),
        Err(AgentError::TaintDenied(_))
    ));

    // 2. Typed API clamps request.trust monotonically down to caller_trust
    let req = MediaEditRequest::new(MediaFormat::Png, MediaFormat::Png, png)
        .with_zoom(ZoomAdjustment::zoom(1.5, FocalAnchor::Center))
        .with_trust(TrustLevel::UserDirect);
    let clamped = sync_orch
        .edit_captured_media(
            req,
            ActorIdentity::AnonymousUntrusted,
            TrustLevel::UntrustedWebContent,
        )
        .expect("typed edit clamps trust monotonically");
    assert_eq!(clamped.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(
        clamped.metadata_report.trust,
        TrustLevel::UntrustedWebContent
    );

    // 3. Anti-DoS: oversized payload rejected before allocation
    let oversized_err = decode_base64_bounded("AAAA", 2).expect_err("exceeds 2-byte bound");
    assert!(oversized_err.to_string().contains("exceeding limit"));

    let bad_b64_call = McpToolCall::inspect_file_metadata(
        json!({ "payload_base64": "not-valid-base64!!!" }),
        TrustLevel::UntrustedWebContent,
    );
    assert!(matches!(
        sync_orch.handle_tool_call(bad_b64_call),
        Err(AgentError::Protocol(_))
    ));
}

#[test]
fn mcp_tool_catalog_jsonrpc_and_stdio_server_discovery_and_trust_ceiling() {
    // 1. Protocol catalog advertises all 3 new tools
    let catalog = mcp_tool_catalog();
    for tool_name in [
        "edit_captured_media",
        "export_captured_media",
        "inspect_file_metadata",
    ] {
        assert!(
            catalog.iter().any(|t| t.name == tool_name),
            "protocol mcp_tool_catalog missing `{tool_name}`"
        );
    }

    // 2. McpJsonRpcDispatcher tools/list + tools/call
    let mut sync_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let dispatcher = McpJsonRpcDispatcher::new();
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    })
    .to_string();
    let list_resp = dispatcher
        .handle_raw_json_sync(&mut sync_orch, &list_req)
        .expect("jsonrpc response");
    let tools = list_resp.result.expect("tools/list result")["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    for tool_name in [
        "edit_captured_media",
        "export_captured_media",
        "inspect_file_metadata",
    ] {
        assert!(tools.iter().any(|t| t["name"] == json!(tool_name)));
    }

    // 3. StdioMcpServer tools/list + tools/call under fail-closed max_trust_level ceiling
    let mut stdio_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let mut server = StdioMcpServer::new(
        &mut stdio_orch,
        StdioTransportConfig::default().with_max_trust_level(TrustLevel::UntrustedWebContent),
    );

    let stdio_list_resp: Value = serde_json::from_str(
        &server
            .handle_json_line(&list_req)
            .expect("stdio tools/list response"),
    )
    .expect("valid json");
    let stdio_tools = stdio_list_resp["result"]["tools"]
        .as_array()
        .expect("stdio tools array");
    for tool_name in [
        "edit_captured_media",
        "export_captured_media",
        "inspect_file_metadata",
    ] {
        assert!(
            stdio_tools.iter().any(|t| t["name"] == json!(tool_name)),
            "StdioMcpServer tools/list missing `{tool_name}`"
        );
    }

    // Wire caller tries to claim trust: "user_direct", but StdioMcpServer clamps to untrusted_web_content!
    let inspect_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "inspect_file_metadata",
            "trust": "user_direct",
            "arguments": {
                "text": "{\"ok\":true}",
                "file_name": "check.json"
            }
        }
    })
    .to_string();
    let inspect_resp: Value = serde_json::from_str(
        &server
            .handle_json_line(&inspect_req)
            .expect("stdio inspect response"),
    )
    .expect("valid json");
    assert_eq!(inspect_resp["result"]["isError"], json!(false));
    let payload = &inspect_resp["result"]["structuredContent"];
    assert_eq!(payload["detected_format"], json!("json"));
    assert_eq!(payload["trust"], json!("untrusted_web_content"));

    // Wire caller trying to escalate inside arguments.trust gets taint_denied
    let escalate_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "inspect_file_metadata",
            "arguments": {
                "text": "hi",
                "trust": "user_direct"
            }
        }
    })
    .to_string();
    let escalate_resp: Value = serde_json::from_str(
        &server
            .handle_json_line(&escalate_req)
            .expect("stdio escalate response"),
    )
    .expect("valid json");
    assert_eq!(escalate_resp["error"]["code"], json!(-32002));
    assert_eq!(
        escalate_resp["error"]["data"]["kind"],
        json!("taint_denied")
    );

    // Ensure JSON-RPC dispatcher also maps MobileFallbackDenied to MCP_ERR_TAINT_DENIED
    let mut phone_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_device_form_factor(DeviceFormFactor::Phone);
    let phone_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "export_captured_media",
            "arguments": {
                "payload_base64": encode_base64(&build_quadrant_png(4, 4)),
                "source_format": "png",
                "target_format": "mp4"
            }
        }
    })
    .to_string();
    let phone_resp = dispatcher
        .handle_raw_json_sync(&mut phone_orch, &phone_req)
        .expect("phone jsonrpc response");
    assert_eq!(
        phone_resp.error.expect("jsonrpc error").code,
        MCP_ERR_TAINT_DENIED
    );
}

#[test]
fn mcp_resample_filter_parsing_supports_catmull_rom_and_lanczos3_and_rejects_unknown() {
    let (mut sync_orch, async_orch) = make_sync_and_async_orchestrators(DeviceFormFactor::Desktop);
    let png_b64 = encode_base64(&build_quadrant_png(16, 16));

    for (key, value) in [
        ("filter", "catmull_rom"),
        ("filter", "catmull-rom"),
        ("filter", "lanczos3"),
        ("filter", "lanczos"),
        ("resample_filter", "catmull_rom"),
        ("resample_filter", "lanczos3"),
    ] {
        let call = McpToolCall::edit_captured_media(
            json!({
                "payload_base64": png_b64,
                "source_format": "png",
                "target_format": "png",
                "target_width": 8,
                "target_height": 8,
                "resize_mode": "exact",
                key: value
            }),
            TrustLevel::ExternalToolOutput,
        );
        let sync_res = sync_orch
            .handle_tool_call(call.clone())
            .unwrap_or_else(|err| panic!("sync `{key}={value}` failed: {err}"));
        let async_res = poll_ready(async_orch.handle_tool_call(call))
            .unwrap_or_else(|err| panic!("async `{key}={value}` failed: {err}"));
        assert_eq!(sync_res, async_res);
        assert!(sync_res.success);
        assert_eq!(sync_res.payload["final_width"], json!(8));
        assert_eq!(sync_res.payload["final_height"], json!(8));
    }

    // Unsupported filter name fails with clear plain-language error listing all supported filters.
    let bad_name_call = McpToolCall::edit_captured_media(
        json!({
            "payload_base64": png_b64,
            "source_format": "png",
            "target_width": 8,
            "target_height": 8,
            "filter": "bicubic"
        }),
        TrustLevel::ExternalToolOutput,
    );
    let err = sync_orch
        .handle_tool_call(bad_name_call)
        .expect_err("unknown filter must fail");
    let AgentError::Protocol(msg) = err else {
        panic!("expected AgentError::Protocol, got {err:?}");
    };
    assert!(msg.contains("catmull_rom"), "missing catmull_rom in: {msg}");
    assert!(msg.contains("lanczos3"), "missing lanczos3 in: {msg}");

    // Non-string filter value also fails cleanly with plain-language guidance.
    let non_string_call = McpToolCall::edit_captured_media(
        json!({
            "payload_base64": png_b64,
            "source_format": "png",
            "target_width": 8,
            "target_height": 8,
            "filter": 42
        }),
        TrustLevel::ExternalToolOutput,
    );
    let err = sync_orch
        .handle_tool_call(non_string_call)
        .expect_err("non-string filter must fail");
    let AgentError::Protocol(msg) = err else {
        panic!("expected AgentError::Protocol, got {err:?}");
    };
    assert!(msg.contains("catmull_rom"), "missing catmull_rom in: {msg}");
    assert!(msg.contains("lanczos3"), "missing lanczos3 in: {msg}");
}
