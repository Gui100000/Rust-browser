//! Integration tests for Pure-Rust, GPU-free viewport video recording.

use web_engine::{
    CaptureOutcome, MockWebEngine, PFS_MAGIC, PureRustWebEngine, RecordingError,
    VideoContainerFormat, VideoRecordingConfig, ViewportRecorder, WebEngineBackend,
};

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Parses and validates a standard RIFF/AVI `MPNG` container produced by [`ViewportRecorder`],
/// returning `(width, height, fps, extracted_frame_payloads)`.
fn parse_and_verify_avi_png(bytes: &[u8]) -> (u32, u32, u32, Vec<&[u8]>) {
    assert!(bytes.len() >= 12, "AVI too short for RIFF header");
    assert_eq!(&bytes[0..4], b"RIFF", "missing RIFF magic");
    let riff_size = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    assert_eq!(riff_size + 8, bytes.len(), "RIFF size mismatch");
    assert_eq!(&bytes[8..12], b"AVI ", "missing AVI form type");

    let mut pos = 12usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut fps = 0u32;
    let mut avih_frames = 0u32;
    let mut strh_frames = 0u32;
    let mut saw_hdrl = false;
    let mut saw_movi = false;
    let mut saw_idx1 = false;
    let mut movi_frames: Vec<(u32, &[u8])> = Vec::new();
    let mut idx_entries: Vec<(u32, u32, u32)> = Vec::new();

    while pos < bytes.len() {
        assert!(pos + 8 <= bytes.len(), "truncated top-level chunk");
        let fourcc = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start + size;
        assert!(payload_end <= bytes.len(), "truncated chunk payload");

        match fourcc {
            b"LIST" => {
                assert!(size >= 4, "LIST chunk missing list type");
                let list_type = &bytes[payload_start..payload_start + 4];
                match list_type {
                    b"hdrl" => {
                        saw_hdrl = true;
                        let mut hpos = payload_start + 4;
                        while hpos < payload_end {
                            let hcc = &bytes[hpos..hpos + 4];
                            let hsize =
                                u32::from_le_bytes(bytes[hpos + 4..hpos + 8].try_into().unwrap())
                                    as usize;
                            let hdata = &bytes[hpos + 8..hpos + 8 + hsize];
                            if hcc == b"avih" {
                                assert_eq!(hsize, 56);
                                let us_per_frame =
                                    u32::from_le_bytes(hdata[0..4].try_into().unwrap());
                                assert!(us_per_frame > 0);
                                avih_frames = u32::from_le_bytes(hdata[16..20].try_into().unwrap());
                                let streams = u32::from_le_bytes(hdata[24..28].try_into().unwrap());
                                assert_eq!(streams, 1, "expected 1 video stream");
                                width = u32::from_le_bytes(hdata[32..36].try_into().unwrap());
                                height = u32::from_le_bytes(hdata[36..40].try_into().unwrap());
                            } else if hcc == b"LIST" && &hdata[0..4] == b"strl" {
                                let mut spos = 4usize;
                                while spos < hdata.len() {
                                    let scc = &hdata[spos..spos + 4];
                                    let ssize = u32::from_le_bytes(
                                        hdata[spos + 4..spos + 8].try_into().unwrap(),
                                    ) as usize;
                                    let sdata = &hdata[spos + 8..spos + 8 + ssize];
                                    if scc == b"strh" {
                                        assert_eq!(ssize, 56);
                                        assert_eq!(&sdata[0..4], b"vids");
                                        assert_eq!(&sdata[4..8], b"MPNG");
                                        let scale =
                                            u32::from_le_bytes(sdata[20..24].try_into().unwrap());
                                        let rate =
                                            u32::from_le_bytes(sdata[24..28].try_into().unwrap());
                                        assert_eq!(scale, 1);
                                        fps = rate;
                                        strh_frames =
                                            u32::from_le_bytes(sdata[32..36].try_into().unwrap());
                                    } else if scc == b"strf" {
                                        assert_eq!(ssize, 40);
                                        assert_eq!(
                                            u32::from_le_bytes(sdata[0..4].try_into().unwrap()),
                                            40
                                        );
                                        assert_eq!(
                                            i32::from_le_bytes(sdata[4..8].try_into().unwrap())
                                                as u32,
                                            width
                                        );
                                        assert_eq!(
                                            i32::from_le_bytes(sdata[8..12].try_into().unwrap())
                                                as u32,
                                            height
                                        );
                                        assert_eq!(
                                            u16::from_le_bytes(sdata[14..16].try_into().unwrap()),
                                            32
                                        );
                                        assert_eq!(&sdata[16..20], b"MPNG");
                                    }
                                    spos += 8 + ssize + (ssize & 1);
                                }
                            }
                            hpos += 8 + hsize + (hsize & 1);
                        }
                    }
                    b"movi" => {
                        saw_movi = true;
                        let movi_start = payload_start;
                        let mut mpos = payload_start + 4;
                        while mpos < payload_end {
                            let mcc = &bytes[mpos..mpos + 4];
                            assert_eq!(mcc, b"00dc", "expected compressed video frame chunk 00dc");
                            let msize =
                                u32::from_le_bytes(bytes[mpos + 4..mpos + 8].try_into().unwrap())
                                    as usize;
                            let rel_offset = (mpos - movi_start) as u32;
                            let frame_slice = &bytes[mpos + 8..mpos + 8 + msize];
                            if msize > 0 {
                                assert!(
                                    frame_slice.starts_with(PNG_SIGNATURE),
                                    "non-empty 00dc frame must contain a valid PNG signature"
                                );
                            }
                            movi_frames.push((rel_offset, frame_slice));
                            mpos += 8 + msize + (msize & 1);
                        }
                    }
                    _ => {}
                }
            }
            b"idx1" => {
                saw_idx1 = true;
                assert_eq!(size % 16, 0, "idx1 size must be a multiple of 16");
                let mut ipos = payload_start;
                while ipos < payload_end {
                    assert_eq!(&bytes[ipos..ipos + 4], b"00dc");
                    let flags = u32::from_le_bytes(bytes[ipos + 4..ipos + 8].try_into().unwrap());
                    let offset = u32::from_le_bytes(bytes[ipos + 8..ipos + 12].try_into().unwrap());
                    let length =
                        u32::from_le_bytes(bytes[ipos + 12..ipos + 16].try_into().unwrap());
                    idx_entries.push((flags, offset, length));
                    ipos += 16;
                }
            }
            _ => {}
        }

        pos = payload_end + (size & 1);
    }

    assert!(saw_hdrl, "missing hdrl LIST");
    assert!(saw_movi, "missing movi LIST");
    assert!(saw_idx1, "missing idx1 chunk");
    assert_eq!(avih_frames as usize, movi_frames.len());
    assert_eq!(strh_frames as usize, movi_frames.len());
    assert_eq!(idx_entries.len(), movi_frames.len());
    for ((rel_offset, payload), (idx_flags, idx_offset, idx_len)) in
        movi_frames.iter().zip(idx_entries.iter())
    {
        assert_eq!(*rel_offset, *idx_offset, "idx1 offset mismatch");
        assert_eq!(payload.len() as u32, *idx_len, "idx1 length mismatch");
        if payload.is_empty() {
            assert_eq!(*idx_flags, 0, "zero-byte drop frame must have flags == 0");
        } else {
            assert_eq!(
                *idx_flags, 0x10,
                "keyframe PNG chunk must have AVIIF_KEYFRAME flag"
            );
        }
    }

    (
        width,
        height,
        fps,
        movi_frames.into_iter().map(|(_, p)| p).collect(),
    )
}

#[test]
fn multi_frame_capture_and_static_deduplication_with_avi_png() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(320, 180);
    engine.load_html(
        "https://example.org/wizard",
        r#"<html><body>
            <main style="width: 300px; height: 160px;">
                <h1>Step 1</h1>
                <button style="width: 120px; height: 36px;">Next</button>
            </main>
        </body></html>"#,
    );

    let config = VideoRecordingConfig::default()
        .with_fps(10)
        .with_set_of_mark(false)
        .with_deduplicate_unchanged_frames(true)
        .with_format(VideoContainerFormat::AviPng);

    assert!(!engine.is_recording_viewport());
    engine
        .start_viewport_recording(config)
        .expect("start recording");
    assert!(engine.is_recording_viewport());

    // Frame 0 at t=0ms (captured)
    let f0 = engine.capture_recording_frame(0).expect("capture t=0");
    assert!(matches!(
        f0,
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));

    // Static viewport at t=100ms and t=200ms -> deduplicated, extending frame 0 duration.
    let f1 = engine.capture_recording_frame(100).expect("capture t=100");
    assert_eq!(
        f1,
        CaptureOutcome::Deduplicated {
            frame_index: 0,
            extended_duration_ms: 200
        }
    );
    let f2 = engine.capture_recording_frame(200).expect("capture t=200");
    assert_eq!(
        f2,
        CaptureOutcome::Deduplicated {
            frame_index: 0,
            extended_duration_ms: 300
        }
    );

    // Mutate DOM to Step 2 -> new visual state at t=300ms (captured)
    engine.load_html(
        "https://example.org/wizard",
        r#"<html><body>
            <main style="width: 300px; height: 160px;">
                <h1>Step 2</h1>
                <button style="width: 180px; height: 48px;">Confirm</button>
                <a href="/done">Finish</a>
            </main>
        </body></html>"#,
    );
    let f3 = engine.capture_recording_frame(300).expect("capture t=300");
    assert!(matches!(
        f3,
        CaptureOutcome::Captured { frame_index: 1, .. }
    ));

    let recording = engine.stop_viewport_recording().expect("stop recording");
    assert!(!engine.is_recording_viewport());
    assert_eq!(recording.source_url, "https://example.org/wizard");
    assert_eq!(recording.width, 320);
    assert_eq!(recording.height, 180);
    assert_eq!(recording.fps, 10);
    assert_eq!(recording.frame_count, 2);
    assert_eq!(recording.deduplicated_frame_count, 2);
    assert_eq!(recording.total_duration_ms, 400);
    assert_eq!(recording.mime_type, "video/x-msvideo");
    assert_eq!(recording.frames[0].timestamp_ms, 0);
    assert_eq!(recording.frames[0].duration_ms, 300);
    assert_eq!(recording.frames[1].timestamp_ms, 300);
    assert_eq!(recording.frames[1].duration_ms, 100);
    assert_ne!(
        recording.frames[0].semantic_root_hash,
        recording.frames[1].semantic_root_hash
    );
    assert_ne!(
        recording.frames[0].pixel_hash,
        recording.frames[1].pixel_hash
    );

    let (w, h, fps, avi_frames) = parse_and_verify_avi_png(&recording.container_bytes);
    assert_eq!((w, h, fps), (320, 180, 10));
    assert_eq!(avi_frames.len(), 4);
    assert_eq!(avi_frames[0], recording.frames[0].payload.as_slice());
    assert!(avi_frames[1].is_empty());
    assert!(avi_frames[2].is_empty());
    assert_eq!(avi_frames[3], recording.frames[1].payload.as_slice());
}

#[test]
fn set_of_mark_recording_and_pfs1_container_format() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(240, 160);
    engine.load_html(
        "https://example.org/form",
        r#"<html><body>
            <button style="width: 100px; height: 32px;">Submit</button>
            <input type="text" style="width: 140px; height: 28px;" />
        </body></html>"#,
    );

    let mut som_recorder = ViewportRecorder::new();
    som_recorder
        .start(
            VideoRecordingConfig::default()
                .with_fps(15)
                .with_set_of_mark(true)
                .with_format(VideoContainerFormat::PngFrameSequence),
        )
        .expect("start som recorder");
    som_recorder
        .capture_frame(&mut engine, 0)
        .expect("capture som frame");
    let som_rec = som_recorder.stop().expect("stop som recorder");

    let mut plain_recorder = ViewportRecorder::new();
    plain_recorder
        .start(
            VideoRecordingConfig::default()
                .with_fps(15)
                .with_set_of_mark(false)
                .with_format(VideoContainerFormat::PngFrameSequence),
        )
        .expect("start plain recorder");
    plain_recorder
        .capture_frame(&mut engine, 0)
        .expect("capture plain frame");
    let plain_rec = plain_recorder.stop().expect("stop plain recorder");

    assert_eq!(som_rec.mime_type, "application/x-png-frame-sequence");
    assert!(som_rec.frames[0].som_marker_count >= 2);
    assert_eq!(plain_rec.frames[0].som_marker_count, 0);
    assert_ne!(som_rec.frames[0].pixel_hash, plain_rec.frames[0].pixel_hash);

    // Parse and verify PFS1 binary container header and frame record.
    let bytes = &som_rec.container_bytes;
    assert_eq!(&bytes[0..4], PFS_MAGIC);
    assert_eq!(u16::from_le_bytes(bytes[4..6].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(bytes[6..8].try_into().unwrap()), 15);
    assert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 240);
    assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 160);
    assert_eq!(u32::from_le_bytes(bytes[16..20].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 0);

    let payload_len = u32::from_le_bytes(bytes[68..72].try_into().unwrap()) as usize;
    assert_eq!(bytes.len(), 72 + payload_len);
    assert!(bytes[72..].starts_with(PNG_SIGNATURE));
}

#[test]
fn hard_frame_duration_and_byte_limits_are_strictly_enforced() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(64, 64);
    engine.load_html(
        "https://example.org/limits",
        r#"<html><body><button style="width: 40px; height: 20px;">A</button></body></html>"#,
    );

    // 1. max_frames enforcement when deduplication is disabled.
    let mut frame_cap_rec = ViewportRecorder::new();
    frame_cap_rec
        .start(
            VideoRecordingConfig::default()
                .with_max_frames(2)
                .with_deduplicate_unchanged_frames(false),
        )
        .expect("start");
    frame_cap_rec
        .capture_frame(&mut engine, 0)
        .expect("frame 0");
    frame_cap_rec
        .capture_frame(&mut engine, 100)
        .expect("frame 1");
    assert_eq!(
        frame_cap_rec.capture_frame(&mut engine, 200),
        Err(RecordingError::FrameLimitExceeded { max_frames: 2 })
    );
    // Session remains valid and stoppable after limit rejection.
    let rec = frame_cap_rec.stop().expect("stop after frame limit");
    assert_eq!(rec.frame_count, 2);

    // 2. max_duration_ms and non-monotonic timestamp enforcement.
    let mut dur_rec = ViewportRecorder::new();
    dur_rec
        .start(VideoRecordingConfig::default().with_max_duration_ms(500))
        .expect("start");
    dur_rec.capture_frame(&mut engine, 100).expect("t=100");
    assert_eq!(
        dur_rec.capture_frame(&mut engine, 50),
        Err(RecordingError::NonMonotonicTimestamp {
            elapsed_ms: 50,
            last_timestamp_ms: 100
        })
    );
    assert_eq!(
        dur_rec.capture_frame(&mut engine, 501),
        Err(RecordingError::DurationLimitExceeded {
            elapsed_ms: 501,
            max_duration_ms: 500
        })
    );
    let _ = dur_rec.stop().expect("stop after duration limit");

    // 3. max_bytes hard budget enforcement.
    let mut byte_rec = ViewportRecorder::new();
    byte_rec
        .start(VideoRecordingConfig::default().with_max_bytes(256))
        .expect("start");
    let err = byte_rec
        .capture_frame(&mut engine, 0)
        .expect_err("64x64 RGBA PNG plus AVI overhead exceeds 256-byte budget");
    assert!(matches!(
        err,
        RecordingError::ByteBudgetExceeded { max_bytes: 256, .. }
    ));
    assert_eq!(byte_rec.captured_frame_count(), 0);
    let _ = byte_rec.stop().expect("stop after byte budget rejection");

    // 4. Mid-recording viewport resize triggers DimensionMismatch cleanly without panicking.
    let mut dim_rec = ViewportRecorder::new();
    dim_rec
        .start(VideoRecordingConfig::default())
        .expect("start");
    dim_rec.capture_frame(&mut engine, 0).expect("64x64 frame");
    engine.set_viewport(128, 64);
    assert_eq!(
        dim_rec.capture_frame(&mut engine, 100),
        Err(RecordingError::DimensionMismatch {
            expected_width: 64,
            expected_height: 64,
            actual_width: 128,
            actual_height: 64
        })
    );
    let _ = dim_rec.stop().expect("stop after dimension mismatch");
}

#[test]
fn mock_web_engine_supports_default_record_viewport_frame_into() {
    let mut mock = MockWebEngine::new();
    mock.navigate("https://example.org/mock-video")
        .expect("navigate");

    let mut recorder = ViewportRecorder::new();
    recorder
        .start(VideoRecordingConfig::default().with_set_of_mark(true))
        .expect("start");

    let outcome = mock
        .record_viewport_frame_into(&mut recorder, 0)
        .expect("capture via default trait method");
    assert!(matches!(
        outcome,
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));

    let recording = recorder.stop().expect("stop");
    assert_eq!(recording.frame_count, 1);
    assert_eq!(recording.width, 1280);
    assert_eq!(recording.height, 720);
    assert_eq!(recording.frames[0].som_marker_count, 1);
}

#[test]
fn compressed_720p_png_fits_30_plus_unique_frames_inside_default_recording_budget() {
    use web_engine::{
        CpuSoftwareRenderer, DEFAULT_MAX_RECORDING_BYTES, LayoutViewport, ScreenshotRenderer,
    };

    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(1280, 720);
    engine.load_html(
        "https://example.org/dashboard",
        r#"<html><body>
            <header style="width: 1280px; height: 64px;"><nav><a href="/home">Home</a></nav></header>
            <main style="width: 1200px; height: 600px;">
                <h1>Dashboard</h1>
                <button style="width: 160px; height: 40px;">Action 0</button>
            </main>
        </body></html>"#,
    );

    let graph = engine.extract_semantic_graph();
    let som = engine.capture_set_of_mark(1280, 720);
    let rendered = CpuSoftwareRenderer::new()
        .render_png(
            &graph,
            Some(&som),
            LayoutViewport::from_dimensions(1280, 720),
        )
        .expect("720p render");
    assert!(
        rendered.png_bytes.len() < 512 * 1024,
        "720p PNG payload must shrink well below 512 KiB, got {} bytes",
        rendered.png_bytes.len()
    );

    let mut recorder = ViewportRecorder::new();
    recorder
        .start(
            VideoRecordingConfig::default()
                .with_max_frames(64)
                .with_max_bytes(DEFAULT_MAX_RECORDING_BYTES)
                .with_set_of_mark(true),
        )
        .expect("start 720p recording");

    for idx in 0..32u64 {
        let width_px = 140 + (idx % 16) * 12;
        engine.load_html(
            "https://example.org/dashboard",
            &format!(
                r#"<html><body>
                    <header style="width: 1280px; height: 64px;"><nav><a href="/step/{idx}">Step {idx}</a></nav></header>
                    <main style="width: 1200px; height: 600px;">
                        <h1>Dashboard Step {idx}</h1>
                        <button style="width: {width_px}px; height: 40px;">Action {idx}</button>
                    </main>
                </body></html>"#
            ),
        );
        let outcome = recorder
            .capture_frame(&mut engine, idx * 100)
            .expect("unique 720p frame must fit in DEFAULT_MAX_RECORDING_BYTES");
        assert!(matches!(outcome, CaptureOutcome::Captured { .. }));
    }

    let recording = recorder.stop().expect("stop 720p recording");
    assert_eq!(recording.frame_count, 32);
    assert!(recording.container_bytes.len() <= DEFAULT_MAX_RECORDING_BYTES);
}

#[test]
fn static_frames_deduplicate_before_rendering_in_capture_frame_and_granular_video() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use web_engine::{
        CaptureDeviceProfile, CompatibilityDiagnostic, EngineError, GranularVideoRequest,
        RenderedFrame, SemanticGraph, SetOfMarkOverlay, ViewportOrientation,
    };

    struct CountingEngine {
        inner: PureRustWebEngine,
        render_calls: AtomicUsize,
    }

    impl WebEngineBackend for CountingEngine {
        fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
            self.inner.navigate(url)
        }
        fn current_url(&self) -> &str {
            self.inner.current_url()
        }
        fn extract_semantic_graph(&self) -> SemanticGraph {
            self.inner.extract_semantic_graph()
        }
        fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
            self.inner.evaluate_script(script)
        }
        fn capture_set_of_mark(&self, w: u32, h: u32) -> SetOfMarkOverlay {
            self.inner.capture_set_of_mark(w, h)
        }
        fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
            self.inner.diagnostics()
        }
        fn viewport_dimensions(&self) -> (u32, u32) {
            self.inner.viewport_dimensions()
        }
        fn semantic_root_hash(&self) -> u64 {
            self.inner.semantic_root_hash()
        }
        fn render_viewport_png(&self, include_som: bool) -> Result<RenderedFrame, EngineError> {
            self.render_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.render_viewport_png(include_som)
        }
    }

    // 1. ViewportRecorder::capture_frame with 20 consecutive static frames invokes render only once.
    let mut inner = PureRustWebEngine::new();
    inner.set_viewport(640, 360);
    inner.load_html(
        "https://example.org/static",
        r#"<html><body><button style="width: 120px; height: 36px;">Idle</button></body></html>"#,
    );
    let mut counting = CountingEngine {
        inner,
        render_calls: AtomicUsize::new(0),
    };

    let mut recorder = ViewportRecorder::new();
    recorder
        .start(
            VideoRecordingConfig::default()
                .with_fps(10)
                .with_max_frames(5)
                .with_max_duration_ms(5_000)
                .with_deduplicate_unchanged_frames(true),
        )
        .expect("start");

    assert!(matches!(
        recorder.capture_frame(&mut counting, 0).expect("initial"),
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));
    for step in 1..=20u64 {
        let outcome = recorder
            .capture_frame(&mut counting, step * 100)
            .expect("static frame");
        assert!(matches!(
            outcome,
            CaptureOutcome::Deduplicated { frame_index: 0, .. }
        ));
    }
    assert_eq!(
        counting.render_calls.load(Ordering::SeqCst),
        1,
        "20 static frames must deduplicate before calling render_viewport_png"
    );

    // Verify error semantics remain intact on the pre-render fast path.
    assert_eq!(
        recorder.capture_frame(&mut counting, 1_900),
        Err(RecordingError::NonMonotonicTimestamp {
            elapsed_ms: 1_900,
            last_timestamp_ms: 2_000,
        })
    );
    assert_eq!(
        recorder.capture_frame(&mut counting, 5_001),
        Err(RecordingError::DurationLimitExceeded {
            elapsed_ms: 5_001,
            max_duration_ms: 5_000,
        })
    );
    counting.inner.set_viewport(320, 180);
    assert_eq!(
        recorder.capture_frame(&mut counting, 2_100),
        Err(RecordingError::DimensionMismatch {
            expected_width: 640,
            expected_height: 360,
            actual_width: 320,
            actual_height: 180,
        })
    );
    assert_eq!(
        counting.render_calls.load(Ordering::SeqCst),
        1,
        "error paths must reject before rendering"
    );

    let rec = recorder.stop().expect("stop");
    assert_eq!(rec.frame_count, 1);
    assert_eq!(rec.deduplicated_frame_count, 20);

    // 2. PureRustWebEngine::record_granular_video_frame at custom mobile geometry deduplicates
    //    20 consecutive static frames without re-running layout or rendering.
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(1280, 720);
    engine.load_html(
        "https://example.org/mobile",
        r#"<html><body><main style="width: 360px; height: 640px;"><button style="width: 140px; height: 44px;">Tap</button></main></body></html>"#,
    );
    let granular_req = GranularVideoRequest::for_device(CaptureDeviceProfile::Phone)
        .with_orientation(ViewportOrientation::Portrait)
        .with_fps(10)
        .with_deduplicate_unchanged_frames(true);
    engine
        .start_granular_video_recording(granular_req)
        .expect("start granular");

    assert!(matches!(
        engine.record_granular_video_frame(0).expect("granular 0"),
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));
    for step in 1..=20u64 {
        let outcome = engine
            .record_granular_video_frame(step * 100)
            .expect("granular static");
        assert!(matches!(
            outcome,
            CaptureOutcome::Deduplicated { frame_index: 0, .. }
        ));
    }
    // Mutating the DOM invalidates dom_revision and triggers a fresh frame capture.
    engine.load_html(
        "https://example.org/mobile",
        r#"<html><body><main style="width: 360px; height: 640px;"><button style="width: 200px; height: 44px;">Tapped!</button></main></body></html>"#,
    );
    assert!(matches!(
        engine
            .record_granular_video_frame(2_100)
            .expect("granular changed"),
        CaptureOutcome::Captured { frame_index: 1, .. }
    ));
    let granular_rec = engine
        .stop_granular_video_recording()
        .expect("stop granular");
    assert_eq!(granular_rec.frame_count, 2);
    assert_eq!(granular_rec.deduplicated_frame_count, 20);
}

#[test]
fn scrolled_and_zoomed_static_pages_record_distinct_frames_while_stationary_frames_deduplicate() {
    use web_engine::{CaptureDeviceProfile, GranularVideoRequest, ViewportOrientation};

    let tall_html = concat!(
        r#"<html><body><main style="width: 600px; height: 1200px;">"#,
        r#"<button style="width: 140px; height: 40px;">Top Action</button>"#,
        r#"<div style="width: 600px; height: 220px;">Spacer 1</div>"#,
        r#"<button style="width: 160px; height: 44px;">Middle Action</button>"#,
        r#"<div style="width: 600px; height: 420px;">Spacer 2</div>"#,
        r#"<button style="width: 180px; height: 44px;">Bottom Action</button>"#,
        r#"</main></body></html>"#,
    );

    // 1. PureRustWebEngine::capture_recording_frame
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(640, 360);
    engine.load_html("https://example.org/scroll-rec", tall_html);
    let initial_hash = engine.viewport_frame_hash();
    assert_eq!(initial_hash, engine.semantic_root_hash());

    engine
        .start_viewport_recording(
            VideoRecordingConfig::default()
                .with_fps(10)
                .with_max_frames(16)
                .with_max_duration_ms(10_000)
                .with_deduplicate_unchanged_frames(true),
        )
        .expect("start recording");

    assert!(matches!(
        engine.capture_recording_frame(0).expect("frame 0"),
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));
    // Stationary + -0.0 / non-finite scroll deltas must still deduplicate.
    assert!(matches!(
        engine.capture_recording_frame(100).expect("stationary 0"),
        CaptureOutcome::Deduplicated { frame_index: 0, .. }
    ));
    let _ = engine.scroll_by(-0.0, -0.0);
    let _ = engine.scroll_by(f32::NAN, f32::INFINITY);
    assert_eq!(engine.viewport_frame_hash(), initial_hash);
    assert!(matches!(
        engine
            .capture_recording_frame(200)
            .expect("normalized stationary"),
        CaptureOutcome::Deduplicated { frame_index: 0, .. }
    ));

    // Scrolling a static page must produce a new viewport_frame_hash and capture a new frame.
    let (_, sy) = engine.scroll_by(0.0, 220.0);
    assert!(sy > 0.0, "tall page must allow vertical scrolling");
    let scrolled_hash = engine.viewport_frame_hash();
    assert_ne!(scrolled_hash, initial_hash);
    assert!(matches!(
        engine.capture_recording_frame(300).expect("scrolled frame"),
        CaptureOutcome::Captured { frame_index: 1, .. }
    ));
    // Stationary at scrolled position deduplicates.
    assert!(matches!(
        engine
            .capture_recording_frame(400)
            .expect("stationary scrolled"),
        CaptureOutcome::Deduplicated { frame_index: 1, .. }
    ));

    // Zooming a static page must produce a new viewport_frame_hash and capture a new frame.
    let _ = engine.set_viewport_zoom(1.5);
    let zoomed_hash = engine.viewport_frame_hash();
    assert_ne!(zoomed_hash, scrolled_hash);
    assert!(matches!(
        engine.capture_recording_frame(500).expect("zoomed frame"),
        CaptureOutcome::Captured { frame_index: 2, .. }
    ));
    // Invalid zoom (NaN / negative) is ignored and keeps deduplicating.
    let _ = engine.set_viewport_zoom(f32::NAN);
    let _ = engine.set_viewport_zoom(-2.0);
    assert!(matches!(
        engine
            .capture_recording_frame(600)
            .expect("stationary zoomed"),
        CaptureOutcome::Deduplicated { frame_index: 2, .. }
    ));

    let rec = engine.stop_viewport_recording().expect("stop recording");
    assert_eq!(rec.frame_count, 3);
    assert_eq!(rec.deduplicated_frame_count, 4);
    assert_ne!(rec.frames[0].pixel_hash, rec.frames[1].pixel_hash);
    assert_ne!(rec.frames[1].pixel_hash, rec.frames[2].pixel_hash);
    assert_ne!(
        rec.frames[0].semantic_root_hash,
        rec.frames[1].semantic_root_hash
    );
    assert_ne!(
        rec.frames[1].semantic_root_hash,
        rec.frames[2].semantic_root_hash
    );

    // 2. ViewportRecorder::capture_frame directly
    let mut engine2 = PureRustWebEngine::new();
    engine2.set_viewport(640, 360);
    engine2.load_html("https://example.org/scroll-rec-2", tall_html);
    let mut recorder = ViewportRecorder::new();
    recorder
        .start(
            VideoRecordingConfig::default()
                .with_fps(10)
                .with_max_frames(16)
                .with_max_duration_ms(10_000)
                .with_deduplicate_unchanged_frames(true),
        )
        .expect("start recorder");

    assert!(matches!(
        recorder.capture_frame(&mut engine2, 0).expect("rec 0"),
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));
    assert!(matches!(
        recorder
            .capture_frame(&mut engine2, 100)
            .expect("rec dedup 0"),
        CaptureOutcome::Deduplicated { frame_index: 0, .. }
    ));
    let _ = engine2.scroll_by(0.0, 240.0);
    assert!(matches!(
        recorder
            .capture_frame(&mut engine2, 200)
            .expect("rec scroll"),
        CaptureOutcome::Captured { frame_index: 1, .. }
    ));
    assert!(matches!(
        recorder
            .capture_frame(&mut engine2, 300)
            .expect("rec dedup 1"),
        CaptureOutcome::Deduplicated { frame_index: 1, .. }
    ));
    let _ = engine2.set_viewport_zoom(1.75);
    assert!(matches!(
        recorder.capture_frame(&mut engine2, 400).expect("rec zoom"),
        CaptureOutcome::Captured { frame_index: 2, .. }
    ));
    let rec2 = recorder.stop().expect("stop recorder");
    assert_eq!(rec2.frame_count, 3);
    assert_eq!(rec2.deduplicated_frame_count, 2);
    assert_ne!(rec2.frames[0].pixel_hash, rec2.frames[1].pixel_hash);
    assert_ne!(rec2.frames[1].pixel_hash, rec2.frames[2].pixel_hash);

    // 3. PureRustWebEngine::record_granular_video_frame
    let mut engine3 = PureRustWebEngine::new();
    engine3.set_viewport(640, 360);
    engine3.load_html("https://example.org/scroll-granular", tall_html);
    let granular_req = GranularVideoRequest::for_device(CaptureDeviceProfile::Phone)
        .with_orientation(ViewportOrientation::Portrait)
        .with_fps(10)
        .with_deduplicate_unchanged_frames(true);
    engine3
        .start_granular_video_recording(granular_req)
        .expect("start granular");

    assert!(matches!(
        engine3.record_granular_video_frame(0).expect("g0"),
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));
    assert!(matches!(
        engine3.record_granular_video_frame(100).expect("g0 dedup"),
        CaptureOutcome::Deduplicated { frame_index: 0, .. }
    ));
    let _ = engine3.scroll_by(0.0, 200.0);
    assert!(matches!(
        engine3.record_granular_video_frame(200).expect("g1 scroll"),
        CaptureOutcome::Captured { frame_index: 1, .. }
    ));
    assert!(matches!(
        engine3.record_granular_video_frame(300).expect("g1 dedup"),
        CaptureOutcome::Deduplicated { frame_index: 1, .. }
    ));
    let _ = engine3.set_viewport_zoom(1.5);
    assert!(matches!(
        engine3.record_granular_video_frame(400).expect("g2 zoom"),
        CaptureOutcome::Captured { frame_index: 2, .. }
    ));
    assert!(matches!(
        engine3.record_granular_video_frame(500).expect("g2 dedup"),
        CaptureOutcome::Deduplicated { frame_index: 2, .. }
    ));
    let rec3 = engine3
        .stop_granular_video_recording()
        .expect("stop granular");
    assert_eq!(rec3.frame_count, 3);
    assert_eq!(rec3.deduplicated_frame_count, 3);
    assert_ne!(rec3.frames[0].pixel_hash, rec3.frames[1].pixel_hash);
    assert_ne!(rec3.frames[1].pixel_hash, rec3.frames[2].pixel_hash);
}
