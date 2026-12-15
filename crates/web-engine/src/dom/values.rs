//! Pure-Rust panic-free CSS visual value parsers (colors, lengths, font weights, opacity, and
//! border/background shorthands).

/// Minimum allowed computed CSS `font-size` in logical pixels.
pub(super) const MIN_FONT_SIZE_PX: f32 = 1.0;

/// Maximum allowed computed CSS `font-size` in logical pixels.
pub(super) const MAX_FONT_SIZE_PX: f32 = 256.0;

/// Maximum allowed computed CSS `border-width` in logical pixels.
pub(super) const MAX_BORDER_WIDTH_PX: f32 = 128.0;

/// Maximum allowed computed CSS `border-radius` in logical pixels.
pub(super) const MAX_BORDER_RADIUS_PX: f32 = 512.0;

/// Parses a CSS color value (`#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb()`, `rgba()`, or
/// common CSS named colors) into an `[r, g, b, a]` RGBA8 tuple without panicking.
#[must_use]
pub fn parse_css_color(value: &str) -> Option<[u8; 4]> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed.strip_prefix('#') {
        return parse_hex_color(hex);
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix("rgba(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return parse_rgb_functional(inner);
    }
    if let Some(inner) = lower.strip_prefix("rgb(").and_then(|s| s.strip_suffix(')')) {
        return parse_rgb_functional(inner);
    }
    parse_named_color(&lower)
}

fn parse_hex_color(hex: &str) -> Option<[u8; 4]> {
    let bytes = hex.as_bytes();
    match bytes.len() {
        3 => {
            let r = parse_hex_nibble(bytes[0])?;
            let g = parse_hex_nibble(bytes[1])?;
            let b = parse_hex_nibble(bytes[2])?;
            Some([r * 17, g * 17, b * 17, 255])
        }
        4 => {
            let r = parse_hex_nibble(bytes[0])?;
            let g = parse_hex_nibble(bytes[1])?;
            let b = parse_hex_nibble(bytes[2])?;
            let a = parse_hex_nibble(bytes[3])?;
            Some([r * 17, g * 17, b * 17, a * 17])
        }
        6 => {
            let r = parse_hex_byte(bytes[0], bytes[1])?;
            let g = parse_hex_byte(bytes[2], bytes[3])?;
            let b = parse_hex_byte(bytes[4], bytes[5])?;
            Some([r, g, b, 255])
        }
        8 => {
            let r = parse_hex_byte(bytes[0], bytes[1])?;
            let g = parse_hex_byte(bytes[2], bytes[3])?;
            let b = parse_hex_byte(bytes[4], bytes[5])?;
            let a = parse_hex_byte(bytes[6], bytes[7])?;
            Some([r, g, b, a])
        }
        _ => None,
    }
}

const fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const fn parse_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    match (parse_hex_nibble(hi), parse_hex_nibble(lo)) {
        (Some(h), Some(l)) => Some((h << 4) | l),
        _ => None,
    }
}

fn parse_rgb_functional(inner: &str) -> Option<[u8; 4]> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.contains(',') {
        // Legacy comma-separated syntax: `rgb(255, 0, 128)` or `rgba(255, 0, 128, 0.5)`.
        if trimmed.contains('/') {
            return None;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() != 3 && parts.len() != 4 {
            return None;
        }
        let r = parse_rgb_channel(parts[0])?;
        let g = parse_rgb_channel(parts[1])?;
        let b = parse_rgb_channel(parts[2])?;
        let a = if let Some(alpha_str) = parts.get(3) {
            parse_alpha_channel(alpha_str)?
        } else {
            255
        };
        return Some([r, g, b, a]);
    }

    // CSS Color 4 space-separated syntax: `rgb(255 0 128)` or `rgb(255 0 128 / 0.5)`.
    let (rgb_part, alpha_part) = match trimmed.split_once('/') {
        Some((lhs, rhs)) => {
            if rhs.contains('/') {
                return None;
            }
            (lhs.trim(), Some(rhs.trim()))
        }
        None => (trimmed, None),
    };
    let channels: Vec<&str> = rgb_part.split_ascii_whitespace().collect();
    if channels.len() != 3 {
        return None;
    }
    let r = parse_rgb_channel(channels[0])?;
    let g = parse_rgb_channel(channels[1])?;
    let b = parse_rgb_channel(channels[2])?;
    let a = match alpha_part {
        Some(alpha_str) => parse_alpha_channel(alpha_str)?,
        None => 255,
    };
    Some([r, g, b, a])
}

fn parse_rgb_channel(token: &str) -> Option<u8> {
    let t = token.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(pct) = t.strip_suffix('%') {
        let v = pct.trim().parse::<f32>().ok()?;
        if !v.is_finite() {
            return None;
        }
        let scaled = (v.clamp(0.0, 100.0) * 2.55).round().clamp(0.0, 255.0);
        return Some(scaled as u8);
    }
    let v = t.parse::<f32>().ok()?;
    if !v.is_finite() {
        return None;
    }
    Some(v.round().clamp(0.0, 255.0) as u8)
}

fn parse_alpha_channel(token: &str) -> Option<u8> {
    let alpha = parse_opacity(token)?;
    Some((alpha * 255.0).round().clamp(0.0, 255.0) as u8)
}

fn parse_named_color(lower: &str) -> Option<[u8; 4]> {
    let rgba = match lower {
        "transparent" => [0, 0, 0, 0],
        "black" => [0, 0, 0, 255],
        "white" => [255, 255, 255, 255],
        "red" => [255, 0, 0, 255],
        "green" => [0, 128, 0, 255],
        "blue" => [0, 0, 255, 255],
        "gray" | "grey" => [128, 128, 128, 255],
        "silver" => [192, 192, 192, 255],
        "maroon" => [128, 0, 0, 255],
        "olive" => [128, 128, 0, 255],
        "lime" => [0, 255, 0, 255],
        "aqua" | "cyan" => [0, 255, 255, 255],
        "teal" => [0, 128, 128, 255],
        "navy" => [0, 0, 128, 255],
        "fuchsia" | "magenta" => [255, 0, 255, 255],
        "purple" => [128, 0, 128, 255],
        "yellow" => [255, 255, 0, 255],
        "orange" => [255, 165, 0, 255],
        "pink" => [255, 192, 203, 255],
        "brown" => [165, 42, 42, 255],
        "gold" => [255, 215, 0, 255],
        "indigo" => [75, 0, 130, 255],
        "violet" => [238, 130, 238, 255],
        "coral" => [255, 127, 80, 255],
        "crimson" => [220, 20, 60, 255],
        "darkblue" => [0, 0, 139, 255],
        "darkgreen" => [0, 100, 0, 255],
        "darkred" => [139, 0, 0, 255],
        "darkgray" | "darkgrey" => [169, 169, 169, 255],
        "lightblue" => [173, 216, 230, 255],
        "lightgreen" => [144, 238, 144, 255],
        "lightgray" | "lightgrey" => [211, 211, 211, 255],
        "skyblue" => [135, 206, 235, 255],
        "slategray" | "slategrey" => [112, 128, 144, 255],
        "steelblue" => [70, 130, 180, 255],
        "tomato" => [255, 99, 71, 255],
        "turquoise" => [64, 224, 208, 255],
        "wheat" => [245, 222, 179, 255],
        "whitesmoke" => [245, 245, 245, 255],
        "rebeccapurple" => [102, 51, 153, 255],
        "beige" => [245, 245, 220, 255],
        "ivory" => [255, 255, 240, 255],
        "khaki" => [240, 230, 140, 255],
        "lavender" => [230, 230, 250, 255],
        "linen" => [250, 240, 230, 255],
        "mintcream" => [245, 255, 250, 255],
        "mistyrose" => [255, 228, 225, 255],
        "moccasin" => [255, 228, 181, 255],
        "oldlace" => [253, 245, 230, 255],
        "orangered" => [255, 69, 0, 255],
        "orchid" => [218, 112, 214, 255],
        "plum" => [221, 160, 221, 255],
        "salmon" => [250, 128, 114, 255],
        "sienna" => [160, 82, 45, 255],
        "snow" => [255, 250, 250, 255],
        "tan" => [210, 180, 140, 255],
        "thistle" => [216, 191, 216, 255],
        "yellowgreen" => [154, 205, 50, 255],
        _ => return None,
    };
    Some(rgba)
}

/// Parses a non-negative CSS length (`0`, `px`, `em`, or `rem`) into logical CSS pixels.
#[must_use]
pub fn parse_css_length_px(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
) -> Option<f32> {
    let trimmed = value.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "0" {
        return Some(0.0);
    }
    let px = if let Some(num) = trimmed.strip_suffix("rem") {
        let n = num.trim().parse::<f32>().ok()?;
        if !n.is_finite() || n < 0.0 {
            return None;
        }
        n * root_font_size_px
    } else if let Some(num) = trimmed.strip_suffix("em") {
        let n = num.trim().parse::<f32>().ok()?;
        if !n.is_finite() || n < 0.0 {
            return None;
        }
        n * parent_font_size_px
    } else {
        let num = trimmed.strip_suffix("px")?;
        let n = num.trim().parse::<f32>().ok()?;
        if !n.is_finite() || n < 0.0 {
            return None;
        }
        n
    };

    px.is_finite().then_some(px)
}

/// Parses a CSS `font-weight` value (`normal`, `bold`, `bolder`, `lighter`, or `100..=900`).
#[must_use]
pub fn parse_font_weight(value: &str, parent_weight: u16) -> Option<u16> {
    let trimmed = value.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "normal" => Some(400),
        "bold" => Some(700),
        "bolder" => Some(if parent_weight < 400 {
            400
        } else if parent_weight < 600 {
            700
        } else {
            900
        }),
        "lighter" => Some(if parent_weight > 700 {
            700
        } else if parent_weight > 500 {
            400
        } else {
            100
        }),
        _ => {
            let n = trimmed.parse::<f32>().ok()?;
            if !n.is_finite() || !(100.0..=900.0).contains(&n) {
                return None;
            }
            Some(n.round() as u16)
        }
    }
}

/// Parses a CSS `opacity` value (finite float or percentage) clamped to `0.0..=1.0`.
#[must_use]
pub fn parse_opacity(value: &str) -> Option<f32> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(pct) = trimmed.strip_suffix('%') {
        let v = pct.trim().parse::<f32>().ok()?;
        if !v.is_finite() {
            return None;
        }
        return Some((v / 100.0).clamp(0.0, 1.0));
    }
    let v = trimmed.parse::<f32>().ok()?;
    if !v.is_finite() {
        return None;
    }
    Some(v.clamp(0.0, 1.0))
}

/// Parses a CSS `border-width` keyword (`thin`, `medium`, `thick`, `none`) or length.
pub(super) fn parse_border_width_px(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
) -> Option<f32> {
    let first = split_css_value_tokens(value).into_iter().next()?;
    let lower = first.to_ascii_lowercase();
    let raw = match lower.as_str() {
        "thin" => 1.0,
        "medium" => 3.0,
        "thick" => 5.0,
        "none" | "hidden" => 0.0,
        _ => parse_css_length_px(first, parent_font_size_px, root_font_size_px)?,
    };
    Some(raw.clamp(0.0, MAX_BORDER_WIDTH_PX))
}

/// Parses a CSS `border` shorthand (e.g. `2px solid #ff0000`, `1px solid rgb(0, 0, 0)`, `none`)
/// returning `(border_width, border_color, is_none)`.
pub(super) fn parse_border_shorthand(
    value: &str,
    parent_font_size_px: f32,
    root_font_size_px: f32,
) -> (Option<f32>, Option<[u8; 4]>, bool) {
    let mut width = None;
    let mut color = None;
    let mut saw_none = false;

    for token in split_css_value_tokens(value) {
        let lower = token.to_ascii_lowercase();
        if matches!(lower.as_str(), "none" | "hidden") {
            saw_none = true;
            width = Some(0.0);
            continue;
        }
        if matches!(
            lower.as_str(),
            "solid" | "dashed" | "dotted" | "double" | "groove" | "ridge" | "inset" | "outset"
        ) {
            continue;
        }
        if width.is_none()
            && let Some(w) = parse_border_width_px(token, parent_font_size_px, root_font_size_px)
        {
            width = Some(w);
            continue;
        }
        if color.is_none()
            && let Some(c) = parse_css_color(token)
        {
            color = Some(c);
        }
    }

    (width, color, saw_none)
}

/// Extracts a solid CSS color from a `background` shorthand declaration (ignoring gradients/urls).
pub(super) fn parse_background_shorthand_color(value: &str) -> Option<[u8; 4]> {
    for token in split_css_value_tokens(value) {
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("linear-gradient(")
            || lower.starts_with("radial-gradient(")
            || lower.starts_with("conic-gradient(")
            || lower.starts_with("url(")
        {
            continue;
        }
        if let Some(color) = parse_css_color(token) {
            return Some(color);
        }
    }
    None
}

/// Splits a CSS property value into top-level whitespace-delimited tokens without breaking inside
/// parentheses (e.g., `rgb(255, 0, 128)` remains a single token).
pub(super) fn split_css_value_tokens(value: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let bytes = value.as_bytes();
    let mut start: Option<usize> = None;
    let mut paren_depth = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => {
                if start.is_none() {
                    start = Some(i);
                }
                paren_depth += 1;
            }
            b')' => {
                if start.is_none() {
                    start = Some(i);
                }
                paren_depth = paren_depth.saturating_sub(1);
            }
            b if b.is_ascii_whitespace() && paren_depth == 0 => {
                if let Some(s) = start.take() {
                    tokens.push(&value[s..i]);
                }
            }
            _ => {
                if start.is_none() {
                    start = Some(i);
                }
            }
        }
    }
    if let Some(s) = start {
        tokens.push(&value[s..]);
    }
    tokens
}
