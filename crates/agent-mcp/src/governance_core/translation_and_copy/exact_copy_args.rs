//! Argument parsing and symlink-safe export-root confinement for `exact_copy_text`.

use std::path::{Component, Path, PathBuf};
use std::sync::PoisonError;

use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, TabId, TrustLevel};
use file_normalizer::exact_copy::{
    DEFAULT_EXPORT_PREVIEW_CHARS, ExactCopyExportConfig, ExactCopyScope,
    MAX_INLINE_AGENT_COPY_CHARS,
};

use crate::governance_core::GovernanceServices;
use crate::protocol::AgentError;

pub(super) fn parse_exact_copy_scope(
    arguments: &serde_json::Value,
) -> Result<ExactCopyScope, AgentError> {
    let Some(raw) = arguments.get("scope") else {
        return Ok(ExactCopyScope::Selection);
    };
    let scope_str = raw.as_str().ok_or_else(|| {
        AgentError::Protocol("exact_copy_text argument `scope` must be a string".to_owned())
    })?;
    match scope_str {
        "selection" => Ok(ExactCopyScope::Selection),
        "code_block" => Ok(ExactCopyScope::CodeBlock),
        "full_page_select_all" => Ok(ExactCopyScope::FullPageSelectAll),
        other => Err(AgentError::Protocol(format!(
            "unsupported exact_copy_text scope `{other}`; expected `selection`, `code_block`, or `full_page_select_all`"
        ))),
    }
}

pub(super) fn parse_exact_copy_config(
    arguments: &serde_json::Value,
) -> Result<ExactCopyExportConfig, AgentError> {
    let max_inline_chars = match arguments.get("max_inline_chars") {
        None => MAX_INLINE_AGENT_COPY_CHARS,
        Some(val) => {
            let parsed = val.as_u64().ok_or_else(|| {
                AgentError::Protocol(
                    "exact_copy_text argument `max_inline_chars` must be a positive integer"
                        .to_owned(),
                )
            })?;
            let as_usize = usize::try_from(parsed).unwrap_or(MAX_INLINE_AGENT_COPY_CHARS);
            if as_usize == 0 || as_usize > MAX_INLINE_AGENT_COPY_CHARS {
                return Err(AgentError::Protocol(format!(
                    "exact_copy_text `max_inline_chars` must be within 1..={MAX_INLINE_AGENT_COPY_CHARS}"
                )));
            }
            as_usize
        }
    };

    let preview_chars = match arguments.get("preview_chars") {
        None => DEFAULT_EXPORT_PREVIEW_CHARS,
        Some(val) => {
            let parsed = val.as_u64().ok_or_else(|| {
                AgentError::Protocol(
                    "exact_copy_text argument `preview_chars` must be a non-negative integer"
                        .to_owned(),
                )
            })?;
            usize::try_from(parsed)
                .unwrap_or(DEFAULT_EXPORT_PREVIEW_CHARS)
                .min(MAX_INLINE_AGENT_COPY_CHARS)
        }
    };

    let include_marked_artifact = match arguments.get("include_marked_artifact") {
        None => true,
        Some(val) => val.as_bool().ok_or_else(|| {
            AgentError::Protocol(
                "exact_copy_text argument `include_marked_artifact` must be a boolean".to_owned(),
            )
        })?,
    };

    let artifact_prefix = match arguments.get("artifact_prefix") {
        None => "exact_copy".to_owned(),
        Some(val) => val
            .as_str()
            .ok_or_else(|| {
                AgentError::Protocol(
                    "exact_copy_text argument `artifact_prefix` must be a string".to_owned(),
                )
            })?
            .to_owned(),
    };

    Ok(ExactCopyExportConfig {
        max_inline_chars,
        preview_chars,
        include_marked_artifact,
        artifact_prefix,
    })
}

pub(super) fn parse_include_marked_text(arguments: &serde_json::Value) -> Result<bool, AgentError> {
    match arguments.get("include_marked_text") {
        None => Ok(false),
        Some(val) => val.as_bool().ok_or_else(|| {
            AgentError::Protocol(
                "exact_copy_text argument `include_marked_text` must be a boolean".to_owned(),
            )
        }),
    }
}

pub(super) fn validate_and_confine_export_dir_override(
    services: &GovernanceServices,
    tab_id: TabId,
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    correlation_id: Option<&str>,
    val: &serde_json::Value,
) -> Result<PathBuf, AgentError> {
    let deny = |reason: String| -> AgentError {
        services.record_audit(
            actor.clone(),
            caller_trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: reason.clone(),
            },
            format!("denied exact_copy_text export_dir override: {reason}"),
        );
        AgentError::TaintDenied(reason)
    };

    if caller_trust < TrustLevel::UserDirect {
        return Err(deny(
            "only UserDirect callers may override exact_copy_text `export_dir`".to_owned(),
        ));
    }

    let raw_dir = val.as_str().ok_or_else(|| {
        AgentError::Protocol("exact_copy_text argument `export_dir` must be a string".to_owned())
    })?;
    if raw_dir.trim().is_empty() || raw_dir.contains('\0') {
        return Err(AgentError::Protocol(
            "exact_copy_text `export_dir` must be a non-empty valid path".to_owned(),
        ));
    }

    let override_path = Path::new(raw_dir);
    if override_path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(deny(
            "exact_copy_text `export_dir` override must not contain parent-directory traversal (`..`)"
                .to_owned(),
        ));
    }

    let Some(configured_root) = services
        .exact_copy_export_dir
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
    else {
        return Err(deny(
            "exact_copy_text `export_dir` override requires a configured export root".to_owned(),
        ));
    };

    let canonical_root = std::fs::canonicalize(&configured_root).map_err(|_| {
        deny(
            "exact_copy_text configured export root does not exist or cannot be canonicalized"
                .to_owned(),
        )
    })?;

    let candidate = if override_path.is_absolute() {
        override_path.to_path_buf()
    } else {
        canonical_root.join(override_path)
    };

    match std::fs::symlink_metadata(&candidate) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(deny(
                "exact_copy_text `export_dir` override must not point to a symlink".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(deny(
                "exact_copy_text `export_dir` override could not be inspected safely".to_owned(),
            ));
        }
    }

    let mut nearest_existing: Option<&Path> = None;
    for ancestor in candidate.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(deny(
                        "exact_copy_text `export_dir` override traverses a symlink".to_owned(),
                    ));
                }
                nearest_existing = Some(ancestor);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(deny(
                    "exact_copy_text `export_dir` override ancestor could not be inspected safely"
                        .to_owned(),
                ));
            }
        }
    }

    let Some(nearest_existing) = nearest_existing else {
        return Err(deny(
            "exact_copy_text `export_dir` override has no existing ancestor within the configured export root"
                .to_owned(),
        ));
    };

    let canonical_ancestor = std::fs::canonicalize(nearest_existing).map_err(|_| {
        deny("exact_copy_text `export_dir` override ancestor cannot be canonicalized".to_owned())
    })?;
    if !canonical_ancestor.starts_with(&canonical_root) {
        return Err(deny(
            "exact_copy_text `export_dir` override escapes the configured export root".to_owned(),
        ));
    }

    if let Some((base, rel)) = nearest_existing
        .strip_prefix(&configured_root)
        .ok()
        .map(|rel| (configured_root.as_path(), rel))
        .or_else(|| {
            nearest_existing
                .strip_prefix(&canonical_root)
                .ok()
                .map(|rel| (canonical_root.as_path(), rel))
        })
    {
        let mut cursor = base.to_path_buf();
        for comp in rel.components() {
            cursor.push(comp);
            if std::fs::symlink_metadata(&cursor).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(deny(
                    "exact_copy_text `export_dir` override traverses a symlink within the export root"
                        .to_owned(),
                ));
            }
        }
    }

    let remaining = candidate.strip_prefix(nearest_existing).map_err(|_| {
        deny(
            "exact_copy_text `export_dir` override could not be resolved within the export root"
                .to_owned(),
        )
    })?;
    if remaining
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(deny(
            "exact_copy_text `export_dir` override contains disallowed path components".to_owned(),
        ));
    }

    Ok(canonical_ancestor.join(remaining))
}
