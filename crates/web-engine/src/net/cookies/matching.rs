use super::StoredCookie;

/// Strictly sorted, zero-dependency table of common multi-label public suffixes
/// (ccTLD second-level registries and shared hosting suffixes) that must never be accepted
/// as cookie `Domain` attributes.
pub(crate) const COMMON_MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.in",
    "ac.jp",
    "ac.nz",
    "ac.uk",
    "ac.za",
    "ad.jp",
    "amazonaws.com",
    "appspot.com",
    "asn.au",
    "azurewebsites.net",
    "blogspot.com",
    "cloudfront.net",
    "co.il",
    "co.in",
    "co.jp",
    "co.kr",
    "co.nz",
    "co.uk",
    "co.za",
    "com.ar",
    "com.au",
    "com.br",
    "com.cn",
    "com.es",
    "com.hk",
    "com.mx",
    "com.pl",
    "com.sg",
    "com.tr",
    "com.tw",
    "com.ua",
    "ed.jp",
    "edu.au",
    "edu.br",
    "edu.cn",
    "edu.hk",
    "edu.in",
    "edu.sg",
    "edu.tw",
    "firebaseapp.com",
    "fly.dev",
    "github.io",
    "gitlab.io",
    "go.jp",
    "go.kr",
    "gob.ar",
    "gob.es",
    "gob.mx",
    "gov.au",
    "gov.br",
    "gov.cn",
    "gov.hk",
    "gov.il",
    "gov.in",
    "gov.sg",
    "gov.tr",
    "gov.tw",
    "gov.ua",
    "gov.uk",
    "gov.za",
    "govt.nz",
    "gr.jp",
    "herokuapp.com",
    "id.au",
    "lg.jp",
    "ltd.uk",
    "me.uk",
    "ne.jp",
    "ne.kr",
    "net.au",
    "net.br",
    "net.cn",
    "net.hk",
    "net.in",
    "net.nz",
    "net.pl",
    "net.sg",
    "net.tw",
    "net.uk",
    "nhs.uk",
    "or.jp",
    "or.kr",
    "org.ar",
    "org.au",
    "org.br",
    "org.cn",
    "org.es",
    "org.hk",
    "org.il",
    "org.in",
    "org.mx",
    "org.nz",
    "org.pl",
    "org.sg",
    "org.tr",
    "org.tw",
    "org.ua",
    "org.uk",
    "org.za",
    "pages.dev",
    "plc.uk",
    "render.com",
    "s3.amazonaws.com",
    "sch.uk",
    "vercel.app",
    "web.app",
    "workers.dev",
];

pub(super) fn is_common_public_suffix(normalized_domain: &str) -> bool {
    let trimmed = normalized_domain.trim_end_matches('.');
    COMMON_MULTI_LABEL_PUBLIC_SUFFIXES
        .binary_search(&trimmed)
        .is_ok()
}

pub(super) fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

pub(super) fn is_valid_cookie_name(name: &str) -> bool {
    name.bytes().all(|b| {
        b > 0x20
            && b < 0x7f
            && !matches!(
                b,
                b'(' | b')'
                    | b'<'
                    | b'>'
                    | b'@'
                    | b','
                    | b';'
                    | b':'
                    | b'\\'
                    | b'"'
                    | b'/'
                    | b'['
                    | b']'
                    | b'?'
                    | b'='
                    | b'{'
                    | b'}'
            )
    })
}

pub(super) fn request_path_only(request_target: &str) -> &str {
    match request_target.find('?') {
        Some(idx) => &request_target[..idx],
        None => request_target,
    }
}

/// RFC 6265 §5.1.4 default-path algorithm.
pub(super) fn default_cookie_path(request_target: &str) -> String {
    let uri_path = request_path_only(request_target);
    if uri_path.is_empty() || !uri_path.starts_with('/') {
        return "/".to_owned();
    }
    match uri_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => uri_path[..idx].to_owned(),
    }
}

/// Derives the canonical lowercase registrable-domain bucket key for `normalized_host`.
///
/// Uses [`COMMON_MULTI_LABEL_PUBLIC_SUFFIXES`] (matching longer multi-label suffixes such as
/// `s3.amazonaws.com` before shorter ones such as `amazonaws.com`), while keeping IP literals,
/// trailing-dot hosts, single-label hosts, and exact public suffixes as exact keys.
pub(crate) fn registrable_domain_key(normalized_host: &str, is_ip: bool) -> &str {
    if normalized_host.is_empty()
        || is_ip
        || normalized_host.ends_with('.')
        || !normalized_host.contains('.')
    {
        return normalized_host;
    }

    if is_common_public_suffix(normalized_host) {
        return normalized_host;
    }

    // Iterate dot boundaries from left to right so longer multi-label suffixes
    // (e.g. `s3.amazonaws.com`) are matched before shorter suffixes (`amazonaws.com`).
    let mut prev_dot: Option<usize> = None;
    for (dot_idx, _) in normalized_host.match_indices('.') {
        let suffix = &normalized_host[dot_idx + 1..];
        if suffix.contains('.') && is_common_public_suffix(suffix) {
            return match prev_dot {
                Some(prev) => &normalized_host[prev + 1..],
                None => normalized_host,
            };
        }
        prev_dot = Some(dot_idx);
    }

    if let Some(last_dot) = normalized_host.rfind('.')
        && let Some(second_last_dot) = normalized_host[..last_dot].rfind('.')
    {
        return &normalized_host[second_last_dot + 1..];
    }

    normalized_host
}

/// Derives the schemeful same-site host key for `normalized_host`.
///
/// Returns `normalized_host` unchanged for empty hosts, IP literals, trailing-dot hosts,
/// single-label hosts, and exact public suffixes. For DNS domains with a registrable domain,
/// uses `psl::List` under `feature = "net"` and [`registrable_domain_key`] under minimal builds.
pub(crate) fn site_registrable_domain(normalized_host: &str, is_ip: bool) -> &str {
    if normalized_host.is_empty()
        || is_ip
        || normalized_host.ends_with('.')
        || !normalized_host.contains('.')
    {
        return normalized_host;
    }

    #[cfg(feature = "net")]
    {
        use psl::Psl;

        if let Some(domain) = psl::List.domain(normalized_host.as_bytes())
            && let Ok(domain_str) = std::str::from_utf8(domain.as_bytes())
        {
            return domain_str;
        }
        normalized_host
    }

    #[cfg(not(feature = "net"))]
    {
        registrable_domain_key(normalized_host, is_ip)
    }
}

/// Zero-allocation RFC 6265 §5.1.3 domain-matching on pre-normalized lowercase slices.
///
/// Assumes `cookie_domain_lower` was already normalized and validated at insertion time by
/// `parse_set_cookie` (so non-`host_only` cookies never have IP literals, trailing dots,
/// single-label domains, or public suffixes).
pub(super) fn domain_matches_normalized(
    request_host_lower: &str,
    request_host_is_ip: bool,
    cookie_domain_lower: &str,
    host_only: bool,
) -> bool {
    if request_host_lower == cookie_domain_lower {
        return true;
    }
    if host_only || request_host_is_ip {
        return false;
    }
    request_host_lower.len() > cookie_domain_lower.len()
        && request_host_lower.ends_with(cookie_domain_lower)
        && request_host_lower.as_bytes()[request_host_lower.len() - cookie_domain_lower.len() - 1]
            == b'.'
}

/// Returns `true` when two cookies' domain and path scopes overlap in either direction
/// so that a request could match both cookies (RFC 6265bis §5.7).
pub(super) fn scopes_overlap(
    existing: &StoredCookie,
    incoming: &StoredCookie,
    domain_is_ip: bool,
) -> bool {
    let domains_overlap = domain_matches_normalized(
        &existing.domain,
        domain_is_ip,
        &incoming.domain,
        incoming.host_only,
    ) || domain_matches_normalized(
        &incoming.domain,
        domain_is_ip,
        &existing.domain,
        existing.host_only,
    );
    let paths_overlap = path_matches(&existing.path, &incoming.path)
        || path_matches(&incoming.path, &existing.path);
    domains_overlap && paths_overlap
}

/// RFC 6265 §5.1.4 path-matching algorithm.
pub(super) fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if request_path.starts_with(cookie_path) {
        if cookie_path.ends_with('/') {
            return true;
        }
        if request_path.as_bytes().get(cookie_path.len()) == Some(&b'/') {
            return true;
        }
    }
    false
}

/// Minimal Pure-Rust IMF-fixdate / RFC 6265 `Expires` HTTP-date parser
/// (e.g. `Wed, 21 Oct 2026 07:28:00 GMT`).
#[cfg(not(feature = "net"))]
pub(super) fn parse_http_date_epoch_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    // Strip optional weekday prefix (`Wed, `).
    let rest = match trimmed.split_once(',') {
        Some((_, after)) => after.trim(),
        None => trimmed,
    };
    let tokens: Vec<&str> = rest
        .split(|c: char| c.is_ascii_whitespace() || c == '-')
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() < 4 {
        return None;
    }

    let day: u32 = tokens[0].parse().ok()?;
    let month: u32 = match tokens[1].to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let mut year: i64 = tokens[2].parse().ok()?;
    if (0..=69).contains(&year) {
        year += 2000;
    } else if (70..=99).contains(&year) {
        year += 1900;
    }

    let mut time_parts = tokens[3].split(':');
    let hour: u32 = time_parts.next()?.parse().ok()?;
    let minute: u32 = time_parts.next()?.parse().ok()?;
    let second: u32 = time_parts.next()?.parse().ok()?;

    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let secs = days
        .saturating_mul(86_400)
        .saturating_add(i64::from(hour) * 3_600)
        .saturating_add(i64::from(minute) * 60)
        .saturating_add(i64::from(second));
    Some(secs)
}

/// Converts a proleptic Gregorian calendar date to days since 1970-01-01 (Howard Hinnant algorithm).
#[cfg(not(feature = "net"))]
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
