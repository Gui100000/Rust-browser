//! Plain-language formatting helpers for desktop terminal approval prompts.

/// Formats a single already-redacted terminal argument for human-readable command previews.
fn format_preview_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\'' | '`'));
    if !needs_quotes {
        return arg.to_owned();
    }
    let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Formats a plain-language desktop terminal approval prompt from already-redacted arguments.
pub(crate) fn format_terminal_approval_prompt(
    program: &str,
    redacted_args: &[String],
    env_var_count: usize,
    command_digest_hex: &str,
) -> String {
    let command_preview = if redacted_args.is_empty() {
        program.to_owned()
    } else {
        let formatted_args: Vec<String> = redacted_args
            .iter()
            .map(|arg| format_preview_arg(arg))
            .collect();
        format!("{program} {}", formatted_args.join(" "))
    };
    let env_summary = if env_var_count == 1 {
        "1 environment variable".to_owned()
    } else {
        format!("{env_var_count} environment variables")
    };
    let short_digest: String = command_digest_hex.chars().take(12).collect();
    format!(
        "Approve desktop terminal command `{command_preview}` ({env_summary}, fingerprint {short_digest})?"
    )
}
