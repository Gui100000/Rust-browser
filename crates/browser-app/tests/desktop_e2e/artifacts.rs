//! Real RGBA pixel analyzer, Pure-Rust PNG/PPM screenshot writer, zero-dep JSON geometry dumper,
//! and structured diagnostic report generator for the desktop E2E harness.

use std::collections::HashSet;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::desktop_e2e::overlap::{LayoutBox, OverlapFinding};

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Returns `true` when `STITCH_E2E_STRICT_BUGS` is set to `"1"` or `"true"`.
pub fn strict_bugs_enabled() -> bool {
    env::var("STITCH_E2E_STRICT_BUGS")
        .map(|val| {
            let trimmed = val.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

/// Returns the configured artifact directory when `STITCH_E2E_ARTIFACT_DIR` is set and non-empty.
pub fn artifact_dir() -> Option<PathBuf> {
    env::var_os("STITCH_E2E_ARTIFACT_DIR")
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
}

/// Summary pixel statistics computed over a rasterized RGBA8 framebuffer.
#[derive(Debug, Clone, PartialEq)]
pub struct FramePixelStats {
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
    /// Total number of RGBA pixels analyzed.
    pub total_pixels: usize,
    /// Pixels that differ from pure opaque white (`[255, 255, 255, 255]`).
    pub non_white_pixels: usize,
    /// Distinct quantized RGB color buckets (`r>>4, g>>4, b>>4`) observed in the frame.
    pub unique_color_buckets: usize,
    /// Minimum BT.601 luma observed (`0.0..=255.0`).
    pub luma_min: f64,
    /// Maximum BT.601 luma observed (`0.0..=255.0`).
    pub luma_max: f64,
    /// Population variance of BT.601 luma across all pixels.
    pub luma_variance: f64,
}

impl FramePixelStats {
    /// Returns `true` when the frame has genuine visual variance (not all-white, all-black,
    /// or single flat uniform color).
    pub fn has_rendered_content(&self) -> bool {
        self.total_pixels > 0
            && self.non_white_pixels > 0
            && self.unique_color_buckets >= 2
            && self.luma_variance > 0.5
    }
}

/// Analyzes a tightly packed RGBA8 framebuffer (`width * height * 4` bytes) for visual variance.
pub fn analyze_rgba_frame(width: u32, height: u32, rgba: &[u8]) -> FramePixelStats {
    let expected = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    assert_eq!(
        rgba.len(),
        expected,
        "RGBA buffer length must equal width * height * 4"
    );

    let total_pixels = (width as usize).saturating_mul(height as usize);
    if total_pixels == 0 {
        return FramePixelStats {
            width,
            height,
            total_pixels: 0,
            non_white_pixels: 0,
            unique_color_buckets: 0,
            luma_min: 0.0,
            luma_max: 0.0,
            luma_variance: 0.0,
        };
    }

    let mut non_white_pixels = 0usize;
    let mut buckets: HashSet<u16> = HashSet::new();
    let mut luma_min = f64::INFINITY;
    let mut luma_max = f64::NEG_INFINITY;
    let mut sum = 0.0_f64;
    let mut sum_sq = 0.0_f64;

    let (pixels, remainder) = rgba.as_chunks::<4>();
    debug_assert!(remainder.is_empty());
    for &[r, g, b, a] in pixels {
        if !(r == 255 && g == 255 && b == 255 && a == 255) {
            non_white_pixels += 1;
        }
        let bucket = (u16::from(r >> 4) << 8) | (u16::from(g >> 4) << 4) | u16::from(b >> 4);
        buckets.insert(bucket);

        let luma = 0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b);
        if luma < luma_min {
            luma_min = luma;
        }
        if luma > luma_max {
            luma_max = luma;
        }
        sum += luma;
        sum_sq += luma * luma;
    }

    let n = total_pixels as f64;
    let mean = sum / n;
    let luma_variance = (sum_sq / n - mean * mean).max(0.0);

    FramePixelStats {
        width,
        height,
        total_pixels,
        non_white_pixels,
        unique_color_buckets: buckets.len(),
        luma_min,
        luma_max,
        luma_variance,
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in bytes {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: [u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).expect("PNG chunk fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(&chunk_type);
    out.extend_from_slice(data);
    let checksum = crc32(&out[crc_start..]);
    out.extend_from_slice(&checksum.to_be_bytes());
}

/// Encodes tightly packed RGBA8 pixels into standard PNG bytes (color type 6, 8-bit depth)
/// using Pure-Rust `miniz_oxide` zlib compression and IEEE 802.3 CRC-32.
pub fn encode_rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let row_bytes = (width as usize).saturating_mul(4);
    assert_eq!(rgba.len(), row_bytes.saturating_mul(height as usize));

    let mut raw = Vec::with_capacity((row_bytes + 1).saturating_mul(height as usize));
    for y in 0..(height as usize) {
        raw.push(0); // Filter type 0 (None)
        let start = y * row_bytes;
        raw.extend_from_slice(&rgba[start..(start + row_bytes)]);
    }

    let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 3);
    let mut png = Vec::with_capacity(compressed.len() + 64);
    png.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    push_png_chunk(&mut png, *b"IHDR", &ihdr);
    push_png_chunk(&mut png, *b"IDAT", &compressed);
    push_png_chunk(&mut png, *b"IEND", &[]);
    png
}

/// Encodes tightly packed RGBA8 pixels into binary PPM (`P6`, 24-bit RGB) bytes.
pub fn encode_rgba_to_ppm(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let header = format!("P6\n{width} {height}\n255\n");
    let mut out = Vec::with_capacity(header.len() + (width as usize) * (height as usize) * 3);
    out.extend_from_slice(header.as_bytes());
    let (pixels, _) = rgba.as_chunks::<4>();
    for &[r, g, b, _] in pixels {
        out.extend_from_slice(&[r, g, b]);
    }
    out
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn fmt_rect_json(r: [f32; 4]) -> String {
    format!("[{:.2}, {:.2}, {:.2}, {:.2}]", r[0], r[1], r[2], r[3])
}

/// Serializes frame pixel stats, layout boxes, and overlap findings into deterministic JSON
/// without requiring `serde_json`.
pub fn format_geometry_dump_json(
    label: &str,
    url: &str,
    stats: &FramePixelStats,
    boxes: &[LayoutBox],
    overlaps: &[OverlapFinding],
) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"label\": {},", json_escape(label));
    let _ = writeln!(out, "  \"url\": {},", json_escape(url));
    let _ = writeln!(
        out,
        "  \"viewport\": {{ \"width\": {}, \"height\": {} }},",
        stats.width, stats.height
    );
    let _ = writeln!(
        out,
        "  \"pixel_stats\": {{ \"total_pixels\": {}, \"non_white_pixels\": {}, \"unique_color_buckets\": {}, \"luma_min\": {:.2}, \"luma_max\": {:.2}, \"luma_variance\": {:.2}, \"has_rendered_content\": {} }},",
        stats.total_pixels,
        stats.non_white_pixels,
        stats.unique_color_buckets,
        stats.luma_min,
        stats.luma_max,
        stats.luma_variance,
        stats.has_rendered_content()
    );

    out.push_str("  \"layout_boxes\": [\n");
    for (idx, item) in boxes.iter().enumerate() {
        let comma = if idx + 1 < boxes.len() { "," } else { "" };
        let parent_json = item
            .parent_id
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_escape);
        let _ = writeln!(
            out,
            "    {{ \"id\": {}, \"label\": {}, \"role\": {}, \"parent_id\": {}, \"interactive\": {}, \"rect\": {} }}{comma}",
            json_escape(&item.id),
            json_escape(&item.label),
            json_escape(&item.role),
            parent_json,
            item.is_interactive,
            fmt_rect_json(item.rect())
        );
    }
    out.push_str("  ],\n");

    out.push_str("  \"overlaps\": [\n");
    for (idx, item) in overlaps.iter().enumerate() {
        let comma = if idx + 1 < overlaps.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{ \"kind\": {}, \"a_id\": {}, \"a_label\": {}, \"b_id\": {}, \"b_label\": {}, \"a_rect\": {}, \"b_rect\": {}, \"intersection_rect\": {}, \"intersection_area\": {:.2}, \"overlap_ratio\": {:.4}, \"viewport\": [{}, {}] }}{comma}",
            json_escape(item.kind.as_str()),
            json_escape(&item.a_id),
            json_escape(&item.a_label),
            json_escape(&item.b_id),
            json_escape(&item.b_label),
            fmt_rect_json(item.a_rect),
            fmt_rect_json(item.b_rect),
            fmt_rect_json(item.intersection_rect),
            item.intersection_area,
            item.overlap_ratio,
            item.viewport_width,
            item.viewport_height
        );
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Writes `.png`, `.ppm`, and `.geometry.json` diagnostic artifacts into `dir` when enabled.
#[allow(clippy::too_many_arguments)]
pub fn write_frame_artifacts(
    dir: &Path,
    stem: &str,
    url: &str,
    width: u32,
    height: u32,
    rgba: &[u8],
    stats: &FramePixelStats,
    boxes: &[LayoutBox],
    overlaps: &[OverlapFinding],
) {
    fs::create_dir_all(dir).expect("create STITCH_E2E_ARTIFACT_DIR");

    let png_bytes = encode_rgba_to_png(width, height, rgba);
    assert!(
        png_bytes.starts_with(&PNG_SIGNATURE),
        "encoded PNG must start with valid PNG signature"
    );
    fs::write(dir.join(format!("{stem}.png")), &png_bytes).expect("write PNG artifact");

    let ppm_bytes = encode_rgba_to_ppm(width, height, rgba);
    fs::write(dir.join(format!("{stem}.ppm")), &ppm_bytes).expect("write PPM artifact");

    let json = format_geometry_dump_json(stem, url, stats, boxes, overlaps);
    fs::write(dir.join(format!("{stem}.geometry.json")), json)
        .expect("write geometry JSON artifact");
}

/// Outcome classification for a diagnostic E2E check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticStatus {
    /// Invariant passed.
    Pass,
    /// Reproduces a currently-known paused browser bug (non-fatal unless `STITCH_E2E_STRICT_BUGS=1`).
    KnownPausedBug,
    /// Unexpected regression failure.
    #[allow(dead_code)]
    Fail,
}

impl DiagnosticStatus {
    /// Stable string label for JSON and stderr reporting.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::KnownPausedBug => "known_paused_bug",
            Self::Fail => "fail",
        }
    }
}

/// Structured entry in the desktop E2E diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticFinding {
    /// Unique stable check ID.
    pub id: String,
    /// Functional subsystem category.
    pub category: String,
    /// Pass, KnownPausedBug, or Fail.
    pub status: DiagnosticStatus,
    /// Detailed explanation of observed behavior.
    pub detail: String,
    /// Optional viewport label (e.g., `"1280x800"`).
    pub viewport: Option<String>,
    /// Count of detected overlaps for layout/chrome checks.
    pub overlap_count: usize,
}

/// Collector for structured desktop E2E diagnostic findings.
#[derive(Debug, Default)]
pub struct DiagnosticReport {
    findings: Vec<DiagnosticFinding>,
}

impl DiagnosticReport {
    /// Creates an empty diagnostic report.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a passing invariant.
    pub fn record_pass(
        &mut self,
        id: impl Into<String>,
        category: impl Into<String>,
        detail: impl Into<String>,
        viewport: Option<String>,
    ) {
        self.findings.push(DiagnosticFinding {
            id: id.into(),
            category: category.into(),
            status: DiagnosticStatus::Pass,
            detail: detail.into(),
            viewport,
            overlap_count: 0,
        });
    }

    /// Records a currently-known paused browser bug.
    ///
    /// Prints a structured diagnostic line to stderr; when `STITCH_E2E_STRICT_BUGS=1` is set,
    /// immediately panics so strict bug verification fails cleanly.
    pub fn record_known_paused_bug(
        &mut self,
        id: impl Into<String>,
        category: impl Into<String>,
        detail: impl Into<String>,
        viewport: Option<String>,
        overlap_count: usize,
    ) {
        let id = id.into();
        let category = category.into();
        let detail = detail.into();
        eprintln!(
            "[STITCH_E2E][KNOWN_PAUSED_BUG] id={id} category={category} overlaps={overlap_count}: {detail}"
        );
        self.findings.push(DiagnosticFinding {
            id: id.clone(),
            category: category.clone(),
            status: DiagnosticStatus::KnownPausedBug,
            detail: detail.clone(),
            viewport,
            overlap_count,
        });
        if strict_bugs_enabled() {
            panic!(
                "STITCH_E2E_STRICT_BUGS=1 failed on known paused bug '{id}' ({category}): {detail}"
            );
        }
    }

    /// Returns all recorded diagnostic findings.
    #[allow(dead_code)]
    pub fn findings(&self) -> &[DiagnosticFinding] {
        &self.findings
    }

    /// Serializes this report to deterministic JSON and writes it to `STITCH_E2E_ARTIFACT_DIR`
    /// if configured.
    pub fn flush_if_artifact_dir_set(&self, filename: &str) {
        let Some(dir) = artifact_dir() else {
            return;
        };
        fs::create_dir_all(&dir).expect("create STITCH_E2E_ARTIFACT_DIR");
        let mut out = String::from("{\n  \"findings\": [\n");
        for (idx, item) in self.findings.iter().enumerate() {
            let comma = if idx + 1 < self.findings.len() {
                ","
            } else {
                ""
            };
            let vp = item
                .viewport
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_escape);
            let _ = writeln!(
                out,
                "    {{ \"id\": {}, \"category\": {}, \"status\": {}, \"viewport\": {}, \"overlap_count\": {}, \"detail\": {} }}{comma}",
                json_escape(&item.id),
                json_escape(&item.category),
                json_escape(item.status.as_str()),
                vp,
                item.overlap_count,
                json_escape(&item.detail)
            );
        }
        out.push_str("  ]\n}\n");
        fs::write(dir.join(filename), out).expect("write diagnostic report JSON");
    }
}
