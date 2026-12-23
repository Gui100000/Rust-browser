use web_engine::{MAX_CAPTURE_DIMENSION, PixelCropRect};

use crate::protocol::AgentError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapturePageMode {
    Viewport,
    FullPage,
    Region,
    SetOfMark,
}

impl CapturePageMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Viewport => "viewport",
            Self::FullPage => "full_page",
            Self::Region => "region",
            Self::SetOfMark => "set_of_mark",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CapturePageRequest {
    pub mode: CapturePageMode,
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub region: Option<PixelCropRect>,
}

pub(crate) fn parse_capture_page_arguments(
    arguments: &serde_json::Value,
) -> Result<CapturePageRequest, AgentError> {
    let mode = match arguments.get("mode") {
        None | Some(serde_json::Value::Null) => CapturePageMode::Viewport,
        Some(value) => match value.as_str() {
            Some("viewport") => CapturePageMode::Viewport,
            Some("full_page") => CapturePageMode::FullPage,
            Some("region") => CapturePageMode::Region,
            Some("set_of_mark") => CapturePageMode::SetOfMark,
            _ => {
                return Err(AgentError::Protocol(
                    "capture_page `mode` must be one of `viewport`, `full_page`, `region`, or `set_of_mark`"
                        .to_owned(),
                ));
            }
        },
    };
    let viewport_width = parse_bounded_dimension(arguments, "viewport_width", 1280)?;
    let viewport_height = parse_bounded_dimension(arguments, "viewport_height", 720)?;
    let region = parse_capture_region(arguments, mode, viewport_width, viewport_height)?;
    Ok(CapturePageRequest {
        mode,
        viewport_width,
        viewport_height,
        region,
    })
}

fn parse_capture_region(
    arguments: &serde_json::Value,
    mode: CapturePageMode,
    viewport_width: u32,
    viewport_height: u32,
) -> Result<Option<PixelCropRect>, AgentError> {
    let raw_region = arguments.get("region");
    if mode != CapturePageMode::Region {
        if matches!(raw_region, Some(value) if !value.is_null()) {
            return Err(AgentError::Protocol(
                "capture_page `region` is only allowed when `mode` is `region`".to_owned(),
            ));
        }
        return Ok(None);
    }

    let obj = raw_region
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            AgentError::Protocol(
                "capture_page `mode: \"region\"` requires a `region` object with integer `x`, `y`, `width`, and `height`"
                    .to_owned(),
            )
        })?;

    let x = parse_region_coord(obj, "x")?;
    let y = parse_region_coord(obj, "y")?;
    let width = parse_region_extent(obj, "width")?;
    let height = parse_region_extent(obj, "height")?;
    let rect = PixelCropRect::new(x, y, width, height);
    let validated = rect
        .validate_within(viewport_width, viewport_height)
        .map_err(|err| AgentError::Protocol(format!("capture_page `region` is invalid: {err}")))?;
    Ok(Some(validated))
}

fn parse_region_coord(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u32, AgentError> {
    let value = obj.get(key).ok_or_else(|| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` is required and must be a non-negative integer"
        ))
    })?;
    let raw = value.as_u64().ok_or_else(|| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` must be a non-negative integer"
        ))
    })?;
    u32::try_from(raw).map_err(|_| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` exceeds supported bounds"
        ))
    })
}

fn parse_region_extent(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u32, AgentError> {
    let value = obj.get(key).ok_or_else(|| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` is required and must be a positive integer"
        ))
    })?;
    let raw = value.as_u64().ok_or_else(|| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` must be a positive integer"
        ))
    })?;
    if raw == 0 || raw > u64::from(MAX_CAPTURE_DIMENSION) {
        return Err(AgentError::Protocol(format!(
            "capture_page `region.{key}` must be between 1 and {MAX_CAPTURE_DIMENSION}"
        )));
    }
    u32::try_from(raw).map_err(|_| {
        AgentError::Protocol(format!(
            "capture_page `region.{key}` exceeds supported bounds"
        ))
    })
}

fn parse_bounded_dimension(
    arguments: &serde_json::Value,
    key: &str,
    default: u32,
) -> Result<u32, AgentError> {
    match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                AgentError::Protocol(format!("capture_page `{key}` must be a positive integer"))
            })?;
            if raw == 0 || raw > u64::from(MAX_CAPTURE_DIMENSION) {
                return Err(AgentError::Protocol(format!(
                    "capture_page `{key}` must be between 1 and {MAX_CAPTURE_DIMENSION}"
                )));
            }
            u32::try_from(raw).map_err(|_| {
                AgentError::Protocol(format!("capture_page `{key}` exceeds supported bounds"))
            })
        }
    }
}
