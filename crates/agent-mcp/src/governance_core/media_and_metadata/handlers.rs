use browser_core::{ActorIdentity, DeviceFormFactor, TabId, TrustLevel};
use file_normalizer::{
    ConversionRoute, DeviceClass, MAX_CONVERSION_INPUT_BYTES, MediaEditRequest, MediaFormat,
    MediaMetadata, MetadataInspectionConfig,
};
use serde_json::{Value, json};

use crate::protocol::{AgentError, McpToolResponse};
use crate::wasi_runtime::{decode_base64_bounded, encode_base64};

use super::super::GovernanceServices;
use super::media_edit::edit_captured_media_inner;
use super::metadata_inspect::inspect_file_metadata_inner;
use super::parsers::{
    parse_fps_adjustment, parse_media_format_value, parse_optional_monotonic_trust,
    parse_optional_u32, parse_resample_filter, parse_resize_spec, parse_zoom_adjustment,
};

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
