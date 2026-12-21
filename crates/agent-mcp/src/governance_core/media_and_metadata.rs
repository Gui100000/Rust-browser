use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, DeviceFormFactor, TabId, TrustLevel,
    redact_sensitive_text,
};
use file_normalizer::{
    ConversionError, ConversionRoute, CropRect, DeviceClass, FileMetadataInspector,
    FileMetadataReport, FocalAnchor, FpsAdjustment, MAX_CONVERSION_INPUT_BYTES, MAX_EDIT_FPS,
    MAX_ZOOM_IN_FACTOR, MIN_EDIT_FPS, MIN_ZOOM_OUT_FACTOR, MediaEditError, MediaEditRequest,
    MediaEditResult, MediaFormat, MediaMetadata, MetadataInspectionConfig, PostCaptureMediaEditor,
    ResampleFilter, ResizeMode, ResizeSpec, ZoomAdjustment,
};
use serde_json::{Value, json};

use crate::protocol::{AgentError, McpToolResponse};
use crate::wasi_runtime::{decode_base64_bounded, encode_base64};

use super::{GovernanceServices, record_mcp_action_log};

/// Executes a post-capture screenshot/video edit and universal format export through
/// [`PostCaptureMediaEditor`], enforcing monotonic [`TrustLevel`] taint preservation,
/// [`DeviceFormFactor`] -> [`DeviceClass`] fallback policy, bounded payload caps, and
/// redacted non-pausable [`browser_core::AuditSink`] + [`browser_core::BrowserActionLogStore`]
/// logging.
#[allow(clippy::too_many_arguments)]
pub(crate) fn edit_captured_media_inner(
    services: &GovernanceServices,
    device_form_factor: DeviceFormFactor,
    tab_id: Option<TabId>,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
    tool_name: &str,
    mut request: MediaEditRequest,
) -> Result<MediaEditResult, AgentError> {
    // Monotonic taint preservation: output trust can never exceed caller trust.
    let effective_trust = request.trust.min(caller_trust);
    request.trust = effective_trust;
    // Enforce active device form factor so mobile/tablet cannot spoof Desktop fallback.
    request.device_class = DeviceClass::from(device_form_factor);
    if request.provenance.trim().is_empty() {
        request.provenance = format!("mcp:{tool_name}");
    } else {
        request.provenance = redact_sensitive_text(&request.provenance);
    }

    let source_ext = request.source_format.extension().to_owned();
    let target_ext = request.target_format.extension().to_owned();
    let input_len = request.payload.len();

    let editor = PostCaptureMediaEditor::new();
    match editor.edit(&request) {
        Ok(result) => {
            let route_label = match &result.route {
                ConversionRoute::PureRustInProcess => "pure_rust_in_process",
                ConversionRoute::RequiresDesktopConverterFallback { .. } => {
                    "requires_desktop_converter_fallback"
                }
            };
            let summary = format!(
                "{tool_name} {source_ext}->{target_ext} ({}x{} -> {}x{}, frames={}->{}, in={}B, out={}B, route={route_label}, device={:?})",
                result.original_width,
                result.original_height,
                result.final_width,
                result.final_height,
                result.original_frame_count,
                result.final_frame_count,
                input_len,
                result.output_bytes.len(),
                device_form_factor,
            );
            services.record_audit(
                actor.clone(),
                effective_trust,
                correlation_id,
                tab_id,
                AuditEventKind::McpToolCall,
                AuditOutcome::Allowed,
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::AutonomousAgent,
                effective_trust,
                tab_id,
                tool_name,
                Some(&target_ext),
                summary,
                correlation_id,
                None,
            );
            Ok(result)
        }
        Err(err) => {
            let redacted_err = redact_sensitive_text(&err.to_string());
            let (agent_err, audit_outcome) = match err {
                MediaEditError::Conversion(ConversionError::MobileFallbackDenied { .. }) => (
                    AgentError::TaintDenied(redacted_err.clone()),
                    AuditOutcome::Denied {
                        reason: redacted_err.clone(),
                    },
                ),
                _ => (
                    AgentError::Protocol(redacted_err.clone()),
                    AuditOutcome::Error {
                        message: redacted_err.clone(),
                    },
                ),
            };
            let summary = format!(
                "{tool_name} {source_ext}->{target_ext} rejected on {:?} (in={}B): {redacted_err}",
                device_form_factor, input_len
            );
            services.record_audit(
                actor.clone(),
                effective_trust,
                correlation_id,
                tab_id,
                AuditEventKind::McpToolCall,
                audit_outcome,
                summary.clone(),
            );
            record_mcp_action_log(
                &services.action_log,
                actor,
                ControlMode::AutonomousAgent,
                effective_trust,
                tab_id,
                tool_name,
                Some(&target_ext),
                summary,
                correlation_id,
                Some(&agent_err),
            );
            Err(agent_err)
        }
    }
}

/// Inspects arbitrary file bytes with [`FileMetadataInspector`], enforcing bounded payload caps,
/// monotonic [`TrustLevel`] preservation, and redacted non-pausable [`browser_core::AuditSink`] +
/// [`browser_core::BrowserActionLogStore`] logging.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_file_metadata_inner(
    services: &GovernanceServices,
    tab_id: Option<TabId>,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
    bytes: &[u8],
    declared_format: Option<&MediaFormat>,
    file_name: Option<&str>,
    source_label: Option<&str>,
    media_hint: Option<&MediaMetadata>,
    config: Option<MetadataInspectionConfig>,
) -> Result<FileMetadataReport, AgentError> {
    let effective_config = config.unwrap_or_default().sanitized();
    if bytes.len() > MAX_CONVERSION_INPUT_BYTES {
        let msg = format!(
            "inspect_file_metadata payload ({} bytes) exceeds maximum allowed size ({MAX_CONVERSION_INPUT_BYTES} bytes)",
            bytes.len()
        );
        let err = AgentError::Protocol(msg.clone());
        services.record_audit(
            actor.clone(),
            caller_trust,
            correlation_id,
            tab_id,
            AuditEventKind::McpToolCall,
            AuditOutcome::Error {
                message: msg.clone(),
            },
            msg.clone(),
        );
        record_mcp_action_log(
            &services.action_log,
            actor,
            ControlMode::AutonomousAgent,
            caller_trust,
            tab_id,
            "inspect_file_metadata",
            None,
            msg,
            correlation_id,
            Some(&err),
        );
        return Err(err);
    }

    let safe_provenance = source_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(redact_sensitive_text)
        .unwrap_or_else(|| "mcp:inspect_file_metadata".to_owned());

    let inspector = FileMetadataInspector::with_config(effective_config);
    let report = inspector.inspect_with_format(
        bytes,
        declared_format,
        file_name,
        media_hint,
        caller_trust,
        safe_provenance,
    );

    let safe_file_name = file_name
        .map(redact_sensitive_text)
        .unwrap_or_else(|| "<unnamed>".to_owned());
    let short_sha = &report.sha256_hex[..16.min(report.sha256_hex.len())];
    let summary = format!(
        "inspect_file_metadata file=`{safe_file_name}` ext={} mime={} mismatch={} bytes={} sha256={short_sha} embedded={}",
        report.canonical_extension,
        report.mime_type,
        report.extension_mismatch,
        report.byte_size,
        report.embedded_metadata.len(),
    );
    services.record_audit(
        actor.clone(),
        caller_trust,
        correlation_id,
        tab_id,
        AuditEventKind::McpToolCall,
        AuditOutcome::Allowed,
        summary.clone(),
    );
    record_mcp_action_log(
        &services.action_log,
        actor,
        ControlMode::AutonomousAgent,
        caller_trust,
        tab_id,
        "inspect_file_metadata",
        Some(&report.canonical_extension),
        summary,
        correlation_id,
        None,
    );

    Ok(report)
}

fn parse_media_format_value(value: &Value, field_name: &str) -> Result<MediaFormat, AgentError> {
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

fn parse_optional_monotonic_trust(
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

fn parse_optional_u32(arguments: &Value, key: &str) -> Result<Option<u32>, AgentError> {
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

fn parse_resample_filter(arguments: &Value) -> Result<ResampleFilter, AgentError> {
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

fn parse_zoom_adjustment(arguments: &Value) -> Result<Option<ZoomAdjustment>, AgentError> {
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

fn parse_resize_spec(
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

fn parse_fps_adjustment(arguments: &Value) -> Result<Option<FpsAdjustment>, AgentError> {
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

/// Executes the MCP `edit_captured_media` and `export_captured_media` tools.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_edit_captured_media(
    services: &GovernanceServices,
    device_form_factor: DeviceFormFactor,
    tab_id: TabId,
    tool_name: &str,
    arguments: &Value,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    let effective_trust = parse_optional_monotonic_trust(arguments, caller_trust, tool_name)?;

    let b64 = arguments
        .get("payload_base64")
        .or_else(|| arguments.get("media_base64"))
        .or_else(|| arguments.get("data_base64"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AgentError::Protocol(format!(
                "{tool_name} requires base64 string argument `payload_base64`"
            ))
        })?;
    let payload = decode_base64_bounded(b64, MAX_CONVERSION_INPUT_BYTES)
        .map_err(|err| AgentError::Protocol(format!("invalid base64 `payload_base64`: {err}")))?;

    let file_name = arguments
        .get("file_name")
        .or_else(|| arguments.get("filename"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let source_format = match arguments.get("source_format").filter(|v| !v.is_null()) {
        Some(val) => parse_media_format_value(val, "source_format")?,
        None => MediaFormat::detect(&payload, file_name.as_deref()).ok_or_else(|| {
            AgentError::Protocol(format!(
                "{tool_name} requires `source_format` when media magic bytes are unrecognized"
            ))
        })?,
    };

    let target_format = match arguments.get("target_format").filter(|v| !v.is_null()) {
        Some(val) => parse_media_format_value(val, "target_format")?,
        None if tool_name == "export_captured_media" => {
            return Err(AgentError::Protocol(
                "export_captured_media requires `target_format`".to_owned(),
            ));
        }
        None => source_format.clone(),
    };

    let filter = parse_resample_filter(arguments)?;
    let zoom = parse_zoom_adjustment(arguments)?;
    let resize = parse_resize_spec(arguments, filter)?;
    let fps_adjustment = parse_fps_adjustment(arguments)?;

    let metadata = MediaMetadata {
        width: parse_optional_u32(arguments, "source_width")?
            .or(parse_optional_u32(arguments, "width")?),
        height: parse_optional_u32(arguments, "source_height")?
            .or(parse_optional_u32(arguments, "height")?),
        filename: file_name,
        ..MediaMetadata::default()
    };

    let provenance = arguments
        .get("source_label")
        .or_else(|| arguments.get("provenance"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("mcp:{tool_name}"));

    let mut request = MediaEditRequest::new(source_format, target_format, payload)
        .with_metadata(metadata)
        .with_resample_filter(filter)
        .with_trust(effective_trust)
        .with_provenance(provenance)
        .with_device_class(DeviceClass::from(device_form_factor));

    if let Some(z) = zoom {
        request = request.with_zoom(z);
    }
    if let Some(r) = resize {
        request = request.with_resize(r);
    }
    if let Some(f) = fps_adjustment {
        request = request.with_fps(f);
    }

    let result = edit_captured_media_inner(
        services,
        device_form_factor,
        Some(tab_id),
        actor,
        caller_trust,
        correlation_id,
        tool_name,
        request,
    )?;

    let (output_base64, fallback_descriptor) = match &result.route {
        ConversionRoute::PureRustInProcess => (Some(encode_base64(&result.output_bytes)), None),
        ConversionRoute::RequiresDesktopConverterFallback {
            suggested_argv,
            reason,
        } => (
            None,
            Some(json!({
                "suggested_argv": suggested_argv,
                "reason": reason,
            })),
        ),
    };

    let payload_json = json!({
        "tab_id": tab_id,
        "source_format": result.source_format,
        "target_format": result.target_format,
        "exported_format": result.target_format,
        "mime_type": result.target_format.mime_type(),
        "extension": result.target_format.extension(),
        "route": result.route,
        "original_width": result.original_width,
        "original_height": result.original_height,
        "final_width": result.final_width,
        "final_height": result.final_height,
        "original_fps": result.original_fps,
        "final_fps": result.final_fps,
        "original_frame_count": result.original_frame_count,
        "final_frame_count": result.final_frame_count,
        "output_byte_count": result.output_bytes.len(),
        "output_base64": output_base64,
        "fallback_descriptor": fallback_descriptor,
        "trust": result.trust,
        "provenance": result.provenance,
        "metadata_report": result.metadata_report,
    });

    Ok(McpToolResponse {
        success: true,
        payload: payload_json,
    })
}

/// Executes the MCP `inspect_file_metadata` tool.
pub(crate) fn execute_inspect_file_metadata(
    services: &GovernanceServices,
    tab_id: TabId,
    arguments: &Value,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
) -> Result<McpToolResponse, AgentError> {
    let effective_trust =
        parse_optional_monotonic_trust(arguments, caller_trust, "inspect_file_metadata")?;

    let bytes = if let Some(b64_val) = arguments
        .get("payload_base64")
        .or_else(|| arguments.get("data_base64"))
        .filter(|v| !v.is_null())
    {
        let encoded = b64_val.as_str().ok_or_else(|| {
            AgentError::Protocol("`payload_base64` must be a base64-encoded string".to_owned())
        })?;
        decode_base64_bounded(encoded, MAX_CONVERSION_INPUT_BYTES).map_err(|err| {
            AgentError::Protocol(format!("invalid base64 `payload_base64`: {err}"))
        })?
    } else if let Some(text_val) = arguments
        .get("text")
        .or_else(|| arguments.get("raw_text"))
        .filter(|v| !v.is_null())
    {
        let text = text_val
            .as_str()
            .ok_or_else(|| AgentError::Protocol("`text` must be a UTF-8 string".to_owned()))?;
        text.as_bytes().to_vec()
    } else {
        return Err(AgentError::Protocol(
            "inspect_file_metadata requires `payload_base64` or `text`".to_owned(),
        ));
    };

    let file_name = arguments
        .get("file_name")
        .or_else(|| arguments.get("filename"))
        .and_then(Value::as_str);
    let source_label = arguments
        .get("source_label")
        .or_else(|| arguments.get("provenance"))
        .and_then(Value::as_str);
    let declared_format = match arguments.get("declared_format").filter(|v| !v.is_null()) {
        Some(val) => Some(parse_media_format_value(val, "declared_format")?),
        None => None,
    };

    let width = parse_optional_u32(arguments, "width")?;
    let height = parse_optional_u32(arguments, "height")?;
    let media_hint = if width.is_some() || height.is_some() || file_name.is_some() {
        Some(MediaMetadata {
            width,
            height,
            filename: file_name.map(str::to_owned),
            ..MediaMetadata::default()
        })
    } else {
        None
    };

    let mut config = MetadataInspectionConfig::default();
    if let Some(raw_entries) = arguments
        .get("max_embedded_entries")
        .and_then(Value::as_u64)
    {
        config.max_embedded_entries = usize::try_from(raw_entries).unwrap_or(usize::MAX);
    }
    if let Some(raw_scan) = arguments
        .get("max_embedded_scan_bytes")
        .and_then(Value::as_u64)
    {
        config.max_embedded_scan_bytes = usize::try_from(raw_scan).unwrap_or(usize::MAX);
    }

    let report = inspect_file_metadata_inner(
        services,
        Some(tab_id),
        actor,
        effective_trust,
        correlation_id,
        &bytes,
        declared_format.as_ref(),
        file_name,
        source_label,
        media_hint.as_ref(),
        Some(config),
    )?;

    let mut report_value = serde_json::to_value(&report).map_err(|err| {
        AgentError::Protocol(format!("failed to serialize FileMetadataReport: {err}"))
    })?;
    if let Value::Object(ref mut map) = report_value {
        map.insert("tab_id".to_owned(), json!(tab_id));
    }

    Ok(McpToolResponse {
        success: true,
        payload: report_value,
    })
}
