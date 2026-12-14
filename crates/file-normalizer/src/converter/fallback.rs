use super::types::{
    ConversionError, ConversionRequest, ConversionResult, ConversionRoute, MAX_EXTERNAL_FORMAT_LEN,
    MediaFormat,
};

pub(super) fn handle_external_codec(
    request: &ConversionRequest,
    source: &MediaFormat,
    target: &MediaFormat,
) -> Result<ConversionResult, ConversionError> {
    // Validate external format identifiers to ensure no shell metacharacters or path traversal.
    if let MediaFormat::ExternalMedia(ext) = source {
        sanitize_external_format_name(ext)?;
    }
    if let MediaFormat::ExternalMedia(ext) = target {
        sanitize_external_format_name(ext)?;
    }

    if request.device_class.is_mobile_or_tablet() {
        return Err(ConversionError::MobileFallbackDenied {
            source_format: source.clone(),
            target_format: target.clone(),
            device_class: request.device_class,
            reason: "external desktop converter binaries are forbidden on mobile and tablet targets; fail-closed policy applied".to_owned(),
        });
    }

    let suggested_argv = build_safe_desktop_fallback_argv(source, target)?;
    let reason = format!(
        "format conversion {} -> {} requires an external desktop converter; route via DesktopOsTerminalRunner only after explicit human-in-the-loop (HITL) approval",
        source.extension(),
        target.extension()
    );

    Ok(ConversionResult {
        output_bytes: Vec::new(),
        source_format: source.clone(),
        target_format: target.clone(),
        route: ConversionRoute::RequiresDesktopConverterFallback {
            suggested_argv,
            reason,
        },
        metadata: request.metadata.clone(),
        input_byte_count: request.payload.len(),
        output_byte_count: 0,
        trust: request.trust,
        provenance: request.provenance.clone(),
    })
}

// ---------------------------------------------------------------------------
// External codec sanitization & safe desktop argv builder
// ---------------------------------------------------------------------------

pub(super) fn sanitize_external_format_name(raw: &str) -> Result<String, ConversionError> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_EXTERNAL_FORMAT_LEN {
        return Err(ConversionError::MalformedInput(format!(
            "invalid external format identifier length: {}",
            trimmed.len()
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ConversionError::MalformedInput(
            "external format identifier contains disallowed characters".to_owned(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(super) fn build_safe_desktop_fallback_argv(
    source: &MediaFormat,
    target: &MediaFormat,
) -> Result<Vec<String>, ConversionError> {
    let src_ext = sanitize_external_format_name(source.extension())?;
    let dst_ext = sanitize_external_format_name(target.extension())?;
    let input_placeholder = format!("<input.{src_ext}>");
    let output_placeholder = format!("<output.{dst_ext}>");

    let is_document = matches!(
        src_ext.as_str(),
        "pdf" | "docx" | "odt" | "rtf" | "epub" | "md" | "html" | "txt"
    ) && matches!(
        dst_ext.as_str(),
        "pdf" | "docx" | "odt" | "rtf" | "epub" | "md" | "html" | "txt"
    );

    if is_document {
        Ok(vec![
            "pandoc".to_owned(),
            "--sandbox".to_owned(),
            format!("--from={src_ext}"),
            format!("--to={dst_ext}"),
            format!("--output={output_placeholder}"),
            input_placeholder,
        ])
    } else if matches!(
        src_ext.as_str(),
        "webp" | "jpg" | "jpeg" | "gif" | "avif" | "tiff" | "png" | "ppm"
    ) && matches!(
        dst_ext.as_str(),
        "webp" | "jpg" | "jpeg" | "gif" | "avif" | "tiff" | "png" | "ppm"
    ) {
        Ok(vec![
            "magick".to_owned(),
            input_placeholder,
            output_placeholder,
        ])
    } else {
        Ok(vec![
            "ffmpeg".to_owned(),
            "-nostdin".to_owned(),
            "-hide_banner".to_owned(),
            "-y".to_owned(),
            "-i".to_owned(),
            input_placeholder,
            output_placeholder,
        ])
    }
}
