use crate::error::CoreError;

/// Maximum permitted byte length of a sanitized download filename.
pub const MAX_DOWNLOAD_FILENAME_LEN: usize = 255;

/// Windows reserved device filenames rejected by [`sanitize_download_filename`].
const WINDOWS_RESERVED_FILENAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Returns `true` if `ch` is a Unicode bidirectional control character (Trojan Source / RLO
/// spoofing) or an invisible zero-width format character that must be stripped from download
/// filenames.
const fn is_bidi_or_zero_width(ch: char) -> bool {
    matches!(
        ch,
        // Unicode bidirectional control characters
        '\u{061C}' // ARABIC LETTER MARK
            | '\u{200E}' // LEFT-TO-RIGHT MARK
            | '\u{200F}' // RIGHT-TO-LEFT MARK
            | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
            | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
            // Zero-width and invisible format characters
            | '\u{00AD}' // SOFT HYPHEN
            | '\u{200B}'..='\u{200D}' // ZWSP, ZWNJ, ZWJ
            | '\u{2060}' // WORD JOINER
            | '\u{FEFF}' // ZERO WIDTH NO-BREAK SPACE / BOM
    )
}

/// Validates and sanitizes a candidate download filename, failing closed on path traversal,
/// separators, control characters, percent-encoded traversal, or Windows reserved names.
///
/// Unicode bidirectional control characters (e.g., `\u{202E}` RLO) and zero-width format
/// characters are stripped to prevent extension spoofing, and leading dots (`.`) are
/// stripped so downloads cannot create hidden dotfiles on Unix filesystems (falling back
/// safely to `"download"` if nothing remains after sanitization).
///
/// # Errors
///
/// Returns [`CoreError::ConfigError`] if the filename is empty, exceeds
/// [`MAX_DOWNLOAD_FILENAME_LEN`], contains path separators or traversal sequences, contains
/// control characters or colons, ends with a dot, or matches a Windows reserved device name.
///
/// # Examples
///
/// ```
/// use browser_core::sanitize_download_filename;
///
/// assert_eq!(
///     sanitize_download_filename("report-2026.pdf").expect("valid filename"),
///     "report-2026.pdf"
/// );
/// assert_eq!(
///     sanitize_download_filename("invoice_\u{202E}fdp.exe").expect("bidi stripped"),
///     "invoice_fdp.exe"
/// );
/// assert_eq!(
///     sanitize_download_filename(".bashrc").expect("leading dot stripped"),
///     "bashrc"
/// );
/// assert!(sanitize_download_filename("../etc/passwd").is_err());
/// assert!(sanitize_download_filename("nested/file.txt").is_err());
/// assert!(sanitize_download_filename("CON.txt").is_err());
/// ```
pub fn sanitize_download_filename(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ConfigError(
            "download filename must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_DOWNLOAD_FILENAME_LEN {
        return Err(CoreError::ConfigError(
            "download filename exceeds maximum permitted length".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':' | '\0'))
    {
        return Err(CoreError::ConfigError(
            "download filename contains forbidden path separator or control character".to_owned(),
        ));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") || trimmed.ends_with('.') {
        return Err(CoreError::ConfigError(
            "download filename contains forbidden path traversal or trailing dot".to_owned(),
        ));
    }

    let raw_lower = trimmed.to_ascii_lowercase();
    if raw_lower.contains("%2f") || raw_lower.contains("%5c") || raw_lower.contains("%2e%2e") {
        return Err(CoreError::ConfigError(
            "download filename contains percent-encoded path traversal".to_owned(),
        ));
    }

    // Strip Unicode bidirectional control and zero-width format characters, then re-validate
    // fail-closed so invisible characters cannot smuggle traversal sequences or trailing dots.
    let stripped: String = trimmed
        .chars()
        .filter(|&ch| !is_bidi_or_zero_width(ch))
        .collect();
    let stripped = stripped.trim();

    if stripped == "." || stripped == ".." || stripped.contains("..") || stripped.ends_with('.') {
        return Err(CoreError::ConfigError(
            "download filename contains forbidden path traversal or trailing dot".to_owned(),
        ));
    }

    let stripped_lower = stripped.to_ascii_lowercase();
    if stripped_lower.contains("%2f")
        || stripped_lower.contains("%5c")
        || stripped_lower.contains("%2e%2e")
    {
        return Err(CoreError::ConfigError(
            "download filename contains percent-encoded path traversal".to_owned(),
        ));
    }

    // Neutralize leading dots (and any interleaved leading whitespace) to prevent hidden dotfiles.
    let neutralized = stripped
        .trim_start_matches(|ch: char| ch == '.' || ch.is_whitespace())
        .trim_end();

    if neutralized.is_empty() {
        return Ok("download".to_owned());
    }

    let lower = neutralized.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or(&lower);
    if WINDOWS_RESERVED_FILENAMES.contains(&stem) {
        return Err(CoreError::ConfigError(
            "download filename uses a reserved device name".to_owned(),
        ));
    }

    Ok(neutralized.to_owned())
}
