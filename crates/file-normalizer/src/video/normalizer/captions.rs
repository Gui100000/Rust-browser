/// Extracts clean searchable plain text from WebVTT or SubRip (SRT) caption content,
/// stripping headers, cue identifiers, timestamps, comment/style blocks, and inline markup tags.
///
/// # Examples
///
/// ```
/// use file_normalizer::extract_caption_text;
///
/// let vtt = "WEBVTT\n\n00:00:01.000 --> 00:00:03.000\n<b>Hello</b> Pure-Rust browser!\n";
/// assert_eq!(extract_caption_text(vtt), "Hello Pure-Rust browser!");
/// ```
#[must_use]
pub fn extract_caption_text(raw: &str) -> String {
    let content = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let lines: Vec<&str> = content
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    let mut out_lines: Vec<String> = Vec::new();
    let mut i = 0usize;

    // Skip WebVTT file header (and any attached header metadata until first blank line).
    if let Some(first) = lines.first()
        && first.trim().starts_with("WEBVTT")
    {
        i = 1;
        while i < lines.len() && !lines[i].trim().is_empty() {
            i += 1;
        }
    }

    while i < lines.len() {
        let trimmed = lines[i].trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Skip WebVTT NOTE / STYLE / REGION blocks until next blank line.
        if trimmed == "NOTE"
            || trimmed.starts_with("NOTE ")
            || trimmed.starts_with("NOTE\t")
            || trimmed == "STYLE"
            || trimmed == "REGION"
        {
            i += 1;
            while i < lines.len() && !lines[i].trim().is_empty() {
                i += 1;
            }
            continue;
        }

        // Skip cue timestamp lines (both WebVTT `00:00:01.000 --> 00:00:04.000` and SRT `,`).
        if trimmed.contains("-->") {
            i += 1;
            continue;
        }

        // Skip cue identifier / SRT numeric index immediately preceding a timestamp line.
        if i + 1 < lines.len() && lines[i + 1].contains("-->") {
            i += 1;
            continue;
        }

        let cleaned = clean_caption_line(trimmed);
        if !cleaned.is_empty() {
            out_lines.push(cleaned);
        }
        i += 1;
    }

    out_lines.join("\n")
}

fn clean_caption_line(line: &str) -> String {
    // Strip inline `<...>` VTT/HTML tags and `{...}` ASS/SSA override tags.
    let mut stripped = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '<' {
            let mut found_close = false;
            let mut buf = String::new();
            for next in chars.by_ref() {
                if next == '>' {
                    found_close = true;
                    break;
                }
                buf.push(next);
            }
            if !found_close {
                stripped.push('<');
                stripped.push_str(&buf);
            }
        } else if ch == '{' && chars.peek() == Some(&'\\') {
            let mut found_close = false;
            let mut buf = String::new();
            for next in chars.by_ref() {
                if next == '}' {
                    found_close = true;
                    break;
                }
                buf.push(next);
            }
            if !found_close {
                stripped.push('{');
                stripped.push_str(&buf);
            }
        } else {
            stripped.push(ch);
        }
    }

    let decoded = stripped
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");

    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}
