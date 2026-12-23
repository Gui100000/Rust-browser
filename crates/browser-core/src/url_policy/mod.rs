//! Centralized Pure-Rust URL and SSRF navigation security policy.
//!
//! Enforces scheme allowlists, hostname/IP SSRF blocking (loopback, RFC1918, link-local/metadata,
//! CGNAT, ULA, IPv4-mapped IPv6, and non-canonical numeric IPv4 forms), optional canonicalized
//! `file://` root containment, and a resolved-IP validation hook for Phase 2+ network fetchers.

mod file_url;
mod ip_guard;
mod policy;

pub use self::policy::{NavigationPolicy, UrlPolicy, ValidatedUrl};

pub(crate) use self::file_url::{is_broad_filesystem_root, validate_allowed_file_root};
pub(crate) use self::ip_guard::{is_forbidden_ipv4, is_forbidden_ipv6};

#[cfg(test)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(test)]
use std::path::{Path, PathBuf};

#[cfg(test)]
use self::file_url::{
    format_canonical_file_url, parse_file_url_path, strip_windows_verbatim_prefix,
};
#[cfg(test)]
use crate::error::CoreError;

#[cfg(test)]
#[path = "../url_policy_tests.rs"]
mod tests;
