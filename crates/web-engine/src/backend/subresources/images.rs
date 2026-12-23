//! Pure-Rust zero-dependency image header sniffer for extracting intrinsic dimensions.

/// Pure-Rust zero-dependency image header sniffer extracting `(width, height)` for PNG, GIF,
/// BMP, JPEG (SOF0/SOF2), and WebP (`VP8`/`VP8L`/`VP8X`) payloads.
#[must_use]
pub(crate) fn sniff_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG: 8-byte signature + IHDR chunk (width at 16..20, height at 20..24 big-endian).
    if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return (w > 0 && h > 0).then_some((w, h));
    }

    // GIF87a / GIF89a: width at 6..8, height at 8..10 little-endian.
    if bytes.len() >= 10 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        let w = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
        let h = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
        return (w > 0 && h > 0).then_some((w, h));
    }

    // BMP: "BM" + DIB header width at 18..22, height at 22..26 little-endian.
    if bytes.len() >= 26 && bytes.starts_with(b"BM") {
        let w = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]).unsigned_abs();
        let h = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]).unsigned_abs();
        return (w > 0 && h > 0).then_some((w, h));
    }

    // WebP: RIFF....WEBP
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        if &bytes[12..16] == b"VP8X" {
            let w = 1
                + (u32::from(bytes[24])
                    | (u32::from(bytes[25]) << 8)
                    | (u32::from(bytes[26]) << 16));
            let h = 1
                + (u32::from(bytes[27])
                    | (u32::from(bytes[28]) << 8)
                    | (u32::from(bytes[29]) << 16));
            return (w > 0 && h > 0).then_some((w, h));
        }
        if &bytes[12..16] == b"VP8 " && bytes[23..26] == [0x9D, 0x01, 0x2A] {
            let w = u32::from(u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF);
            let h = u32::from(u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF);
            return (w > 0 && h > 0).then_some((w, h));
        }
        if &bytes[12..16] == b"VP8L" && bytes[20] == 0x2F {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            return (w > 0 && h > 0).then_some((w, h));
        }
    }

    // JPEG: SOI (FF D8) followed by bounded marker scan for SOF0/SOF1/SOF2.
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut idx = 2usize;
        let max_scan = bytes.len().min(65_536);
        while idx + 4 <= max_scan {
            if bytes[idx] != 0xFF {
                idx += 1;
                continue;
            }
            while idx < max_scan && bytes[idx] == 0xFF {
                idx += 1;
            }
            if idx >= max_scan {
                break;
            }
            let marker = bytes[idx];
            idx += 1;
            if matches!(marker, 0xD9 | 0xDA) {
                break;
            }
            if idx + 2 > max_scan {
                break;
            }
            let seg_len = usize::from(u16::from_be_bytes([bytes[idx], bytes[idx + 1]]));
            if seg_len < 2 || idx + seg_len > max_scan {
                break;
            }
            if matches!(marker, 0xC0..=0xC2) && seg_len >= 7 {
                let h = u32::from(u16::from_be_bytes([bytes[idx + 3], bytes[idx + 4]]));
                let w = u32::from(u16::from_be_bytes([bytes[idx + 5], bytes[idx + 6]]));
                return (w > 0 && h > 0).then_some((w, h));
            }
            idx += seg_len;
        }
    }

    None
}
