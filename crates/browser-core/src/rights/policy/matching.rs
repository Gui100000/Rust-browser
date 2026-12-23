pub(super) fn extract_product_token(user_agent: &str) -> &str {
    let trimmed = user_agent.trim();
    let end = trimmed
        .find(|c: char| c == '/' || c.is_whitespace())
        .unwrap_or(trimmed.len());
    &trimmed[..end]
}

pub(super) fn user_agent_matches_token(user_agent: &str, token: &str) -> bool {
    let candidate = token.trim().to_ascii_lowercase();
    if candidate == "*" {
        return true;
    }
    if candidate.is_empty() {
        return false;
    }
    let product = extract_product_token(user_agent).to_ascii_lowercase();
    product == candidate || product.starts_with(&candidate)
}

pub(super) fn parse_tdm_reservation_str(value: &str) -> Option<bool> {
    match value.trim() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Matches a request `path` against a `robots.txt` / `tdmrep.json` pattern supporting `*`
/// (zero or more of any character) and trailing `$` (end-of-path anchor).
#[must_use]
pub fn wildcard_path_matches(pattern: &str, path: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let (anchored_end, core_pattern) = match pattern.strip_suffix('$') {
        Some(stripped) => (true, stripped),
        None => (false, pattern),
    };

    let p_bytes = core_pattern.as_bytes();
    let s_bytes = path.as_bytes();
    let mut pi = 0usize;
    let mut si = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s_bytes.len() {
        if pi < p_bytes.len() && p_bytes[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_si = si;
        } else if pi < p_bytes.len() && p_bytes[pi] == s_bytes[si] {
            pi += 1;
            si += 1;
        } else if !anchored_end && pi == p_bytes.len() {
            // Prefix match succeeded before end of path.
            return true;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }

    while pi < p_bytes.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }

    pi == p_bytes.len()
}
