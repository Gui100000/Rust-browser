use crate::error::CoreError;
use crate::taint::TrustLevel;

use super::manifest::{SkillAudienceProfile, SkillManifest};

/// Parses a `SKILL.md` UTF-8 string with [`TrustLevel::TrustedSystem`] provenance.
///
/// # Errors
/// Returns [`CoreError::SkillParseError`] if the YAML frontmatter delimiters are missing,
/// malformed, or omit required `name` or `description` fields.
pub fn parse_skill_markdown(input: &str) -> Result<SkillManifest, CoreError> {
    parse_skill_markdown_with_trust(input, TrustLevel::TrustedSystem)
}

/// Parses a `SKILL.md` UTF-8 string with an explicit [`TrustLevel`] provenance.
///
/// Supports scalar `key: value` pairs (unquoted, single-quoted, or double-quoted),
/// inline YAML arrays (`triggers: [a, b]`), and multi-line YAML block lists (`- item`).
///
/// # Errors
/// Returns [`CoreError::SkillParseError`] if frontmatter is missing, unclosed, malformed,
/// or missing required `name` / `description` fields.
pub fn parse_skill_markdown_with_trust(
    input: &str,
    trust: TrustLevel,
) -> Result<SkillManifest, CoreError> {
    let normalized = input
        .strip_prefix('\u{feff}')
        .unwrap_or(input)
        .replace("\r\n", "\n");

    let mut lines = normalized.lines();
    let Some(first_line) = lines.next() else {
        return Err(CoreError::SkillParseError(
            "empty SKILL.md input; missing opening `---` frontmatter delimiter".to_owned(),
        ));
    };

    if first_line.trim() != "---" {
        return Err(CoreError::SkillParseError(
            "SKILL.md must begin with YAML frontmatter delimiter `---`".to_owned(),
        ));
    }

    let mut frontmatter_lines = Vec::new();
    let mut closed = false;
    let mut body_lines = Vec::new();

    for line in lines {
        if !closed {
            if line.trim() == "---" {
                closed = true;
            } else {
                frontmatter_lines.push(line);
            }
        } else {
            body_lines.push(line);
        }
    }

    if !closed {
        return Err(CoreError::SkillParseError(
            "missing closing YAML frontmatter delimiter `---`".to_owned(),
        ));
    }

    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut audience: Option<SkillAudienceProfile> = None;
    let mut triggers: Vec<String> = Vec::new();
    let mut tags: Vec<String> = Vec::new();
    let mut active_list_key: Option<&str> = None;

    for (idx, raw_line) in frontmatter_lines.iter().enumerate() {
        let line_no = idx + 2;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("- ") {
            let item = parse_yaml_scalar(rest, line_no)?;
            if item.is_empty() {
                return Err(CoreError::SkillParseError(format!(
                    "frontmatter line {line_no}: list item must not be empty"
                )));
            }
            match active_list_key {
                Some("triggers") => triggers.push(item),
                Some("tags") => tags.push(item),
                Some(_) => {}
                None => {
                    return Err(CoreError::SkillParseError(format!(
                        "frontmatter line {line_no}: unexpected list item without parent key"
                    )));
                }
            }
            continue;
        }

        let Some((raw_key, raw_value)) = trimmed.split_once(':') else {
            return Err(CoreError::SkillParseError(format!(
                "frontmatter line {line_no}: expected `key: value` pair"
            )));
        };

        let key = raw_key.trim();
        if key.is_empty() {
            return Err(CoreError::SkillParseError(format!(
                "frontmatter line {line_no}: empty frontmatter key"
            )));
        }

        let value = raw_value.trim();
        active_list_key = None;

        match key {
            "name" => {
                if name.is_some() {
                    return Err(CoreError::SkillParseError(format!(
                        "frontmatter line {line_no}: duplicate `name` field"
                    )));
                }
                let parsed = parse_yaml_scalar(value, line_no)?;
                if parsed.is_empty() {
                    return Err(CoreError::SkillParseError(format!(
                        "frontmatter line {line_no}: `name` must not be empty"
                    )));
                }
                name = Some(parsed);
            }
            "description" => {
                if description.is_some() {
                    return Err(CoreError::SkillParseError(format!(
                        "frontmatter line {line_no}: duplicate `description` field"
                    )));
                }
                let parsed = parse_yaml_scalar(value, line_no)?;
                if parsed.is_empty() {
                    return Err(CoreError::SkillParseError(format!(
                        "frontmatter line {line_no}: `description` must not be empty"
                    )));
                }
                description = Some(parsed);
            }
            "audience" => {
                if audience.is_some() {
                    return Err(CoreError::SkillParseError(format!(
                        "frontmatter line {line_no}: duplicate `audience` field"
                    )));
                }
                let parsed = parse_yaml_scalar(value, line_no)?;
                if parsed.is_empty() {
                    return Err(CoreError::SkillParseError(format!(
                        "frontmatter line {line_no}: `audience` must not be empty"
                    )));
                }
                let profile = SkillAudienceProfile::parse(&parsed).ok_or_else(|| {
                    CoreError::SkillParseError(format!(
                        "frontmatter line {line_no}: invalid `audience` value `{parsed}`"
                    ))
                })?;
                audience = Some(profile);
            }
            "triggers" => {
                if value.is_empty() {
                    active_list_key = Some("triggers");
                } else {
                    triggers.extend(parse_yaml_inline_list(value, line_no)?);
                }
            }
            "tags" => {
                if value.is_empty() {
                    active_list_key = Some("tags");
                } else {
                    tags.extend(parse_yaml_inline_list(value, line_no)?);
                }
            }
            _ => {
                if value.is_empty() {
                    active_list_key = Some("_ignored");
                }
            }
        }
    }

    let name = name.ok_or_else(|| {
        CoreError::SkillParseError("frontmatter missing required `name` field".to_owned())
    })?;
    let description = description.ok_or_else(|| {
        CoreError::SkillParseError("frontmatter missing required `description` field".to_owned())
    })?;

    let body = body_lines.join("\n").trim().to_owned();

    Ok(SkillManifest {
        name,
        description,
        audience,
        triggers,
        tags,
        body,
        trust,
    })
}

fn parse_yaml_scalar(raw: &str, line_no: usize) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let Some(inner) = after_open.strip_suffix('"') else {
            return Err(CoreError::SkillParseError(format!(
                "frontmatter line {line_no}: unclosed double-quoted string"
            )));
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err(CoreError::SkillParseError(format!(
                            "frontmatter line {line_no}: trailing backslash in double-quoted string"
                        )));
                    }
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if let Some(after_open) = trimmed.strip_prefix('\'') {
        let Some(inner) = after_open.strip_suffix('\'') else {
            return Err(CoreError::SkillParseError(format!(
                "frontmatter line {line_no}: unclosed single-quoted string"
            )));
        };
        Ok(inner.replace("''", "'"))
    } else {
        Ok(trimmed.to_owned())
    }
}

fn parse_yaml_inline_list(raw: &str, line_no: usize) -> Result<Vec<String>, CoreError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(CoreError::SkillParseError(format!(
            "frontmatter line {line_no}: expected inline YAML list `[...]` or block list"
        )));
    };
    let inner = inner.trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote == Some('"') {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
            current.push(ch);
        } else if ch == ',' {
            let item = parse_yaml_scalar(&current, line_no)?;
            if !item.is_empty() {
                items.push(item);
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }

    if quote.is_some() {
        return Err(CoreError::SkillParseError(format!(
            "frontmatter line {line_no}: unclosed quote inside inline list"
        )));
    }

    let last = parse_yaml_scalar(&current, line_no)?;
    if !last.is_empty() {
        items.push(last);
    }

    Ok(items)
}
