use browser_core::TrustLevel;
use file_normalizer::{
    CropRect, FocalAnchor, FpsAdjustment, MAX_EDIT_FPS, MAX_ZOOM_IN_FACTOR, MIN_EDIT_FPS,
    MIN_ZOOM_OUT_FACTOR, MediaFormat, ResampleFilter, ResizeMode, ResizeSpec, ZoomAdjustment,
};
use serde_json::Value;

use crate::protocol::AgentError;

pub(super) fn parse_media_format_value(
    value: &Value,
    field_name: &str,
) -> Result<MediaFormat, AgentError> {
    if let Ok(parsed) = serde_json::from_value::<MediaFormat>(value.clone()) {
        return Ok(parsed);
    }
    if let Some(raw) = value.as_str() {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "avi_png" | "avi-png" => return Ok(MediaFormat::AviPng),
            "png_frame_sequence" | "png-frame-sequence" => {
                return Ok(MediaFormat::PngFrameSequence);
            }
            "raw_rgba" | "raw-rgba" => return Ok(MediaFormat::RawRgba),
            "plain_text" | "plain-text" => return Ok(MediaFormat::PlainText),
            "four_channel_bundle" | "four-channel-bundle" => {
                return Ok(MediaFormat::FourChannelBundle);
            }
            _ => {}
        }
        if let Some(fmt) = MediaFormat::from_extension(&normalized) {
            return Ok(fmt);
        }
    }
    Err(AgentError::Protocol(format!(
        "invalid `{field_name}` media format"
    )))
}

pub(super) fn parse_optional_monotonic_trust(
    arguments: &Value,
    caller_trust: TrustLevel,
    tool_name: &str,
) -> Result<TrustLevel, AgentError> {
    match arguments.get("trust") {
        None | Some(Value::Null) => Ok(caller_trust),
        Some(val) => {
            let requested = serde_json::from_value::<TrustLevel>(val.clone())
                .map_err(|err| AgentError::Protocol(format!("invalid `trust` value: {err}")))?;
            if requested > caller_trust {
                return Err(AgentError::TaintDenied(format!(
                    "{tool_name} requested trust {requested:?} exceeds caller trust {caller_trust:?}"
                )));
            }
            Ok(requested.min(caller_trust))
        }
    }
}

pub(super) fn parse_optional_u32(arguments: &Value, key: &str) -> Result<Option<u32>, AgentError> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => {
            let raw = val.as_u64().ok_or_else(|| {
                AgentError::Protocol(format!("`{key}` must be a non-negative integer"))
            })?;
            let parsed = u32::try_from(raw)
                .map_err(|_| AgentError::Protocol(format!("`{key}` exceeds u32 maximum")))?;
            Ok(Some(parsed))
        }
    }
}

fn parse_optional_f32(arguments: &Value, key: &str) -> Result<Option<f32>, AgentError> {
    match arguments.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => {
            let raw = val
                .as_f64()
                .ok_or_else(|| AgentError::Protocol(format!("`{key}` must be a finite number")))?;
            if !raw.is_finite() {
                return Err(AgentError::Protocol(format!(
                    "`{key}` must be a finite number"
                )));
            }
            #[allow(clippy::cast_possible_truncation)]
            Ok(Some(raw as f32))
        }
    }
}

pub(super) fn parse_resample_filter(arguments: &Value) -> Result<ResampleFilter, AgentError> {
    let raw = arguments
        .get("filter")
        .or_else(|| arguments.get("resample_filter"));
    match raw {
        None | Some(Value::Null) => Ok(ResampleFilter::Bilinear),
        Some(val) => {
            let s = val.as_str().ok_or_else(|| {
                AgentError::Protocol(
                    "`filter` must be a string (`nearest`, `nearest_neighbor`, `bilinear`, `catmull_rom`, or `lanczos3`)"
                        .to_owned(),
                )
            })?;
            match s.trim().to_ascii_lowercase().as_str() {
                "nearest" | "nearest_neighbor" | "nearest-neighbor" => {
                    Ok(ResampleFilter::NearestNeighbor)
                }
                "bilinear" => Ok(ResampleFilter::Bilinear),
                "catmull_rom" | "catmull-rom" => Ok(ResampleFilter::CatmullRom),
                "lanczos3" | "lanczos" => Ok(ResampleFilter::Lanczos3),
                other => Err(AgentError::Protocol(format!(
                    "unsupported resample filter `{other}`; expected `nearest`, `bilinear`, `catmull_rom`, or `lanczos3`"
                ))),
            }
        }
    }
}

fn parse_resize_mode(arguments: &Value) -> Result<ResizeMode, AgentError> {
    match arguments.get("resize_mode") {
        None | Some(Value::Null) => Ok(ResizeMode::Exact),
        Some(val) => {
            let s = val.as_str().ok_or_else(|| {
                AgentError::Protocol(
                    "`resize_mode` must be a string (`exact`, `fit_within`, or `cover`)".to_owned(),
                )
            })?;
            match s.trim().to_ascii_lowercase().as_str() {
                "exact" => Ok(ResizeMode::Exact),
                "fit_within" | "fit-within" => Ok(ResizeMode::FitWithin),
                "cover" => Ok(ResizeMode::Cover),
                other => Err(AgentError::Protocol(format!(
                    "unsupported resize_mode `{other}`; expected `exact`, `fit_within`, or `cover`"
                ))),
            }
        }
    }
}

fn parse_focal_anchor(arguments: &Value) -> Result<FocalAnchor, AgentError> {
    let focal_x = parse_optional_f32(arguments, "focal_x")?;
    let focal_y = parse_optional_f32(arguments, "focal_y")?;
    if focal_x.is_some() || focal_y.is_some() {
        return Ok(FocalAnchor::Normalized {
            x: focal_x.unwrap_or(0.5),
            y: focal_y.unwrap_or(0.5),
        });
    }
    let Some(raw) = arguments.get("focal_anchor") else {
        return Ok(FocalAnchor::Center);
    };
    if raw.is_null() {
        return Ok(FocalAnchor::Center);
    }
    if let Ok(structured) = serde_json::from_value::<FocalAnchor>(raw.clone()) {
        return Ok(structured);
    }
    let name = raw.as_str().ok_or_else(|| {
        AgentError::Protocol("`focal_anchor` must be a named anchor string or object".to_owned())
    })?;
    match name.trim().to_ascii_lowercase().as_str() {
        "center" => Ok(FocalAnchor::Center),
        "top_left" | "top-left" => Ok(FocalAnchor::TopLeft),
        "top_center" | "top-center" => Ok(FocalAnchor::TopCenter),
        "top_right" | "top-right" => Ok(FocalAnchor::TopRight),
        "center_left" | "center-left" => Ok(FocalAnchor::CenterLeft),
        "center_right" | "center-right" => Ok(FocalAnchor::CenterRight),
        "bottom_left" | "bottom-left" => Ok(FocalAnchor::BottomLeft),
        "bottom_center" | "bottom-center" => Ok(FocalAnchor::BottomCenter),
        "bottom_right" | "bottom-right" => Ok(FocalAnchor::BottomRight),
        other => Err(AgentError::Protocol(format!(
            "unsupported `focal_anchor` `{other}`"
        ))),
    }
}

pub(super) fn parse_zoom_adjustment(
    arguments: &Value,
) -> Result<Option<ZoomAdjustment>, AgentError> {
    if let Some(zoom_val) = arguments.get("zoom")
        && !zoom_val.is_null()
    {
        let parsed = serde_json::from_value::<ZoomAdjustment>(zoom_val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `zoom` object: {err}")))?;
        return Ok(Some(parsed));
    }

    let zoom_factor = parse_optional_f32(arguments, "zoom_factor")?;
    let crop_val = arguments.get("crop_rect").filter(|v| !v.is_null());

    if zoom_factor.is_some() && crop_val.is_some() {
        return Err(AgentError::Protocol(
            "specify either `zoom_factor` or `crop_rect`, not both".to_owned(),
        ));
    }

    if let Some(factor) = zoom_factor {
        if !(MIN_ZOOM_OUT_FACTOR..=MAX_ZOOM_IN_FACTOR).contains(&factor) {
            return Err(AgentError::Protocol(format!(
                "`zoom_factor` {factor} must be within {MIN_ZOOM_OUT_FACTOR}..={MAX_ZOOM_IN_FACTOR}"
            )));
        }
        let focal = parse_focal_anchor(arguments)?;
        let background_rgba = match arguments.get("background_rgba") {
            None | Some(Value::Null) => [0, 0, 0, 255],
            Some(val) => serde_json::from_value::<[u8; 4]>(val.clone()).map_err(|err| {
                AgentError::Protocol(format!("invalid `background_rgba` array: {err}"))
            })?,
        };
        return Ok(Some(ZoomAdjustment::zoom_with_background(
            factor,
            focal,
            background_rgba,
        )));
    }

    if let Some(crop) = crop_val {
        let rect = serde_json::from_value::<CropRect>(crop.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `crop_rect`: {err}")))?;
        return Ok(Some(ZoomAdjustment::Crop(rect)));
    }

    Ok(None)
}

pub(super) fn parse_resize_spec(
    arguments: &Value,
    default_filter: ResampleFilter,
) -> Result<Option<ResizeSpec>, AgentError> {
    if let Some(resize_val) = arguments.get("resize")
        && !resize_val.is_null()
    {
        let parsed = serde_json::from_value::<ResizeSpec>(resize_val.clone())
            .map_err(|err| AgentError::Protocol(format!("invalid `resize` object: {err}")))?;
        return Ok(Some(parsed));
    }

    let target_width = parse_optional_u32(arguments, "target_width")?;
    let target_height = parse_optional_u32(arguments, "target_height")?;
    match (target_width, target_height) {
        (None, None) => Ok(None),
        (Some(w), Some(h)) => {
            let mode = parse_resize_mode(arguments)?;
            Ok(Some(
                ResizeSpec::new(w, h, mode).with_filter(default_filter),
            ))
        }
        _ => Err(AgentError::Protocol(
            "both `target_width` and `target_height` must be provided together".to_owned(),
        )),
    }
}

pub(super) fn parse_fps_adjustment(arguments: &Value) -> Result<Option<FpsAdjustment>, AgentError> {
    if let Some(fps_val) = arguments.get("fps_adjustment")
        && !fps_val.is_null()
    {
        let parsed = serde_json::from_value::<FpsAdjustment>(fps_val.clone()).map_err(|err| {
            AgentError::Protocol(format!("invalid `fps_adjustment` object: {err}"))
        })?;
        return Ok(Some(parsed));
    }

    let Some(raw_fps) = arguments.get("target_fps").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let raw_u64 = raw_fps.as_u64().ok_or_else(|| {
        AgentError::Protocol(format!(
            "`target_fps` must be an integer within {MIN_EDIT_FPS}..={MAX_EDIT_FPS}"
        ))
    })?;
    let target_fps = u8::try_from(raw_u64).map_err(|_| {
        AgentError::Protocol(format!(
            "`target_fps` {raw_u64} must be within {MIN_EDIT_FPS}..={MAX_EDIT_FPS}"
        ))
    })?;
    if !(MIN_EDIT_FPS..=MAX_EDIT_FPS).contains(&target_fps) {
        return Err(AgentError::Protocol(format!(
            "`target_fps` {target_fps} must be within {MIN_EDIT_FPS}..={MAX_EDIT_FPS}"
        )));
    }
    let preserve_duration = match arguments.get("preserve_duration") {
        None | Some(Value::Null) => true,
        Some(val) => val.as_bool().ok_or_else(|| {
            AgentError::Protocol("`preserve_duration` must be a boolean".to_owned())
        })?,
    };
    Ok(Some(
        FpsAdjustment::new(target_fps).with_preserve_duration(preserve_duration),
    ))
}
