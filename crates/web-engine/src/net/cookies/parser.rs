use std::net::IpAddr;

use super::super::url_util::{HttpScheme, ParsedHttpUrl};
#[cfg(not(feature = "net"))]
use super::matching::parse_http_date_epoch_secs;
use super::matching::{
    default_cookie_path, domain_matches_normalized, is_common_public_suffix, is_valid_cookie_name,
    starts_with_ignore_ascii_case,
};
use super::{CookiePartitionKey, SameSite, StoredCookie};

pub(super) fn parse_set_cookie(
    url: &ParsedHttpUrl,
    host_lower: &str,
    host_is_ip: bool,
    raw_header: &str,
    now_epoch_secs: i64,
    partition_key: CookiePartitionKey,
) -> Option<StoredCookie> {
    if raw_header
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return None;
    }

    #[cfg(feature = "net")]
    {
        parse_set_cookie_with_cookie_store(
            url,
            host_lower,
            host_is_ip,
            raw_header,
            now_epoch_secs,
            partition_key,
        )
    }

    #[cfg(not(feature = "net"))]
    {
        parse_set_cookie_minimal(
            url,
            host_lower,
            host_is_ip,
            raw_header,
            now_epoch_secs,
            partition_key,
        )
    }
}

#[cfg(feature = "net")]
fn has_partitioned_attr(raw_header: &str) -> bool {
    raw_header.split(';').skip(1).any(|part| {
        let trimmed = part.trim();
        let attr_name = trimmed.split_once('=').map_or(trimmed, |(k, _)| k.trim());
        attr_name.eq_ignore_ascii_case("partitioned")
    })
}

#[cfg(feature = "net")]
fn has_invalid_trailing_dot_domain_attr(raw_header: &str) -> bool {
    for part in raw_header.split(';').skip(1) {
        let trimmed = part.trim();
        let Some((attr_name, attr_val)) = trimmed.split_once('=') else {
            continue;
        };
        if attr_name.trim().eq_ignore_ascii_case("domain") {
            let val = attr_val.trim();
            if val.ends_with('.') {
                return true;
            }
        }
    }
    false
}

#[cfg(feature = "net")]
fn parse_set_cookie_with_cookie_store(
    url: &ParsedHttpUrl,
    host_lower: &str,
    host_is_ip: bool,
    raw_header: &str,
    now_epoch_secs: i64,
    partition_key: CookiePartitionKey,
) -> Option<StoredCookie> {
    use cookie_store::{Cookie as StoreCookie, CookieDomain, CookieExpiration, RawCookie};

    if has_invalid_trailing_dot_domain_attr(raw_header) {
        return None;
    }

    let raw_cookie = RawCookie::parse(raw_header).ok()?;
    let name = raw_cookie.name().trim();
    let value = raw_cookie.value().trim();
    if name.is_empty() || !is_valid_cookie_name(name) {
        return None;
    }

    let req_url = url::Url::parse(&url.canonical_url).ok()?;

    // Validate explicit Domain attribute strictly (trailing dot, single-label, IP literal,
    // full Public Suffix List via `psl`, and RFC 6265 domain-match against request host).
    let (domain, host_only) = if let Some(raw_dom) = raw_cookie.domain() {
        let trimmed_raw = raw_dom.trim();
        if trimmed_raw.is_empty() {
            (host_lower.to_owned(), true)
        } else {
            let normalized = trimmed_raw.trim_start_matches('.').to_ascii_lowercase();
            let trimmed = normalized.trim_end_matches('.');
            if normalized.ends_with('.')
                || trimmed.is_empty()
                || !trimmed.contains('.')
                || trimmed.parse::<IpAddr>().is_ok()
                || is_public_suffix_domain(trimmed)
            {
                return None;
            }
            if !domain_matches_normalized(host_lower, host_is_ip, trimmed, false) {
                return None;
            }
            (trimmed.to_owned(), false)
        }
    } else {
        (host_lower.to_owned(), true)
    };

    // Delegate RFC 6265 path, domain normalization, and IMF/RFC850/asctime Expires parsing to
    // `cookie_store 0.22.1`.
    let parsed_store_cookie = StoreCookie::try_from_raw_cookie(&raw_cookie, &req_url).ok()?;
    let effective_domain = match parsed_store_cookie.domain {
        CookieDomain::HostOnly(_) => domain,
        CookieDomain::Suffix(ref suffix) if !host_only => {
            if is_public_suffix_domain(suffix) {
                return None;
            }
            suffix.clone()
        }
        _ => domain,
    };

    let path = match raw_cookie.path() {
        Some(raw_path) if raw_path.starts_with('/') => raw_path.to_owned(),
        _ => default_cookie_path(&url.request_target),
    };

    let secure = raw_cookie.secure().unwrap_or(false);
    let http_only = raw_cookie.http_only().unwrap_or(false);
    let partitioned = has_partitioned_attr(raw_header);
    let same_site = match raw_cookie.same_site() {
        Some(ss) => match format!("{ss:?}").to_ascii_lowercase().as_str() {
            "strict" => SameSite::Strict,
            "none" => SameSite::None,
            _ => SameSite::Lax,
        },
        None => SameSite::Lax,
    };

    // RFC 6265bis: non-HTTPS origins cannot set `Secure` cookies.
    if secure && url.scheme != HttpScheme::Https {
        return None;
    }

    // RFC 6265bis: enforce `__Secure-` and `__Host-` cookie name prefix rules.
    if starts_with_ignore_ascii_case(name, "__secure-")
        && (!secure || url.scheme != HttpScheme::Https)
    {
        return None;
    }
    if starts_with_ignore_ascii_case(name, "__host-")
        && (!secure || url.scheme != HttpScheme::Https || !host_only || path != "/")
    {
        return None;
    }

    // RFC 6265bis: `SameSite=None` cookies MUST also specify `Secure`.
    if same_site == SameSite::None && !secure {
        return None;
    }

    // RFC 6265bis (CHIPS): `Partitioned` cookies MUST also specify `Secure` over HTTPS.
    if partitioned && (!secure || url.scheme != HttpScheme::Https) {
        return None;
    }

    // `Max-Age` takes precedence over `Expires` per RFC 6265 §5.3, anchored to `now_epoch_secs`
    // for deterministic evaluation.
    let expires_epoch_secs = if let Some(max_age) = raw_cookie.max_age() {
        let delta = max_age.whole_seconds();
        Some(if delta <= 0 {
            i64::MIN
        } else {
            now_epoch_secs.saturating_add(delta)
        })
    } else {
        match parsed_store_cookie.expires {
            CookieExpiration::AtUtc(dt) => Some(dt.unix_timestamp()),
            CookieExpiration::SessionEnd => None,
        }
    };

    Some(StoredCookie {
        name: name.to_owned(),
        value: value.to_owned(),
        domain: effective_domain,
        host_only,
        path,
        secure,
        http_only,
        same_site,
        expires_epoch_secs,
        partition_key,
        partitioned,
    })
}

#[cfg(feature = "net")]
fn is_public_suffix_domain(normalized_domain: &str) -> bool {
    use psl::Psl;

    let trimmed = normalized_domain.trim_end_matches('.');
    if is_common_public_suffix(trimmed) {
        return true;
    }
    psl::List
        .suffix(trimmed.as_bytes())
        .is_some_and(|suffix| suffix.is_known() && suffix.as_bytes() == trimmed.as_bytes())
}

#[cfg(not(feature = "net"))]
fn parse_set_cookie_minimal(
    url: &ParsedHttpUrl,
    host_lower: &str,
    host_is_ip: bool,
    raw_header: &str,
    now_epoch_secs: i64,
    partition_key: CookiePartitionKey,
) -> Option<StoredCookie> {
    let mut parts = raw_header.split(';');
    let name_value = parts.next()?.trim();
    let (raw_name, raw_value) = name_value.split_once('=')?;
    let name = raw_name.trim();
    let value = raw_value.trim();

    if name.is_empty() || !is_valid_cookie_name(name) {
        return None;
    }

    let mut domain = host_lower.to_owned();
    let mut host_only = true;
    let mut path = default_cookie_path(&url.request_target);
    let mut secure = false;
    let mut http_only = false;
    let mut partitioned = false;
    let mut same_site = SameSite::Lax;
    let mut max_age_secs: Option<i64> = None;
    let mut expires_secs: Option<i64> = None;

    for raw_attr in parts {
        let attr = raw_attr.trim();
        if attr.is_empty() {
            continue;
        }
        let (attr_name, attr_val) = match attr.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(v.trim())),
            None => (attr.to_ascii_lowercase(), None),
        };

        match attr_name.as_str() {
            "domain" => {
                if let Some(raw_dom) = attr_val {
                    if raw_dom.is_empty() {
                        continue;
                    }
                    let normalized = raw_dom.trim_start_matches('.').to_ascii_lowercase();
                    let trimmed = normalized.trim_end_matches('.');
                    // Reject trailing-dot domains (e.g. `com.`, `co.uk.`), single-label domains
                    // (e.g. `com`), IP literals, and common multi-label public suffixes
                    // (e.g. `co.uk`, `github.io`) as Domain attributes.
                    if normalized.ends_with('.')
                        || trimmed.is_empty()
                        || !trimmed.contains('.')
                        || trimmed.parse::<IpAddr>().is_ok()
                        || is_common_public_suffix(trimmed)
                    {
                        return None;
                    }
                    // Request host must domain-match the specified Domain attribute.
                    if !domain_matches_normalized(host_lower, host_is_ip, trimmed, false) {
                        return None;
                    }
                    domain = trimmed.to_owned();
                    host_only = false;
                }
            }
            "path" => {
                if let Some(raw_path) = attr_val
                    && raw_path.starts_with('/')
                {
                    path = raw_path.to_owned();
                }
            }
            "secure" => {
                secure = true;
            }
            "httponly" => {
                http_only = true;
            }
            "partitioned" => {
                partitioned = true;
            }
            "samesite" => {
                if let Some(val) = attr_val {
                    match val.to_ascii_lowercase().as_str() {
                        "strict" => same_site = SameSite::Strict,
                        "lax" => same_site = SameSite::Lax,
                        "none" => same_site = SameSite::None,
                        _ => {}
                    }
                }
            }
            "max-age" => {
                if let Some(val) = attr_val
                    && let Ok(delta) = val.parse::<i64>()
                {
                    max_age_secs = Some(if delta <= 0 {
                        i64::MIN
                    } else {
                        now_epoch_secs.saturating_add(delta)
                    });
                }
            }
            "expires" => {
                if let Some(val) = attr_val
                    && let Some(ts) = parse_http_date_epoch_secs(val)
                {
                    expires_secs = Some(ts);
                }
            }
            _ => {}
        }
    }

    // RFC 6265bis: non-HTTPS origins cannot set `Secure` cookies.
    if secure && url.scheme != HttpScheme::Https {
        return None;
    }

    // RFC 6265bis: enforce `__Secure-` and `__Host-` cookie name prefix rules.
    if starts_with_ignore_ascii_case(name, "__secure-")
        && (!secure || url.scheme != HttpScheme::Https)
    {
        return None;
    }
    if starts_with_ignore_ascii_case(name, "__host-")
        && (!secure || url.scheme != HttpScheme::Https || !host_only || path != "/")
    {
        return None;
    }

    // RFC 6265bis: `SameSite=None` cookies MUST also specify `Secure`.
    if same_site == SameSite::None && !secure {
        return None;
    }

    // RFC 6265bis (CHIPS): `Partitioned` cookies MUST also specify `Secure` over HTTPS.
    if partitioned && (!secure || url.scheme != HttpScheme::Https) {
        return None;
    }

    // `Max-Age` takes precedence over `Expires` per RFC 6265 §5.3.
    let expires_epoch_secs = max_age_secs.or(expires_secs);

    Some(StoredCookie {
        name: name.to_owned(),
        value: value.to_owned(),
        domain,
        host_only,
        path,
        secure,
        http_only,
        same_site,
        expires_epoch_secs,
        partition_key,
        partitioned,
    })
}
