use std::net::{Ipv4Addr, Ipv6Addr};

/// Returns `true` if `normalized` (lowercase, trailing dot stripped) is a forbidden local/internal hostname.
pub(super) fn is_forbidden_hostname(normalized: &str) -> bool {
    normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "local"
        || normalized.ends_with(".local")
        || normalized == "internal"
        || normalized.ends_with(".internal")
        || normalized == "ip6-localhost"
        || normalized == "ip6-loopback"
}

/// Returns `true` if an IPv4 address targets loopback, private, link-local, or otherwise non-public space.
pub(crate) fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_this_network = octets[0] == 0;
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_reserved = octets[0] >= 240;

    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_this_network
        || is_cgnat
        || is_reserved
}

/// Returns `true` if an IPv6 address targets loopback, link-local, unique-local, multicast,
/// unspecified, a forbidden IPv4-embedding transition address (IPv4-mapped, IPv4-compatible,
/// RFC 6052 NAT64, RFC 8215 local-use NAT64, RFC 2765 SIIT, RFC 3056 6to4, RFC 4380 Teredo),
/// or a non-globally-routable special-purpose range (discard-only, documentation, benchmarking,
/// deprecated site-local).
pub(crate) fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    let first_segment = segments[0];
    let is_unique_local = (first_segment & 0xfe00) == 0xfc00;
    let is_link_local = (first_segment & 0xffc0) == 0xfe80;
    let is_site_local = (first_segment & 0xffc0) == 0xfec0;
    let is_discard_only = matches!(segments, [0x0100, 0, 0, 0, ..]);
    let is_teredo = first_segment == 0x2001 && segments[1] == 0x0000;
    let is_benchmarking = first_segment == 0x2001 && segments[1] == 0x0002 && segments[2] == 0x0000;
    let is_documentation = first_segment == 0x2001 && segments[1] == 0x0db8;
    let is_local_nat64 = matches!(segments, [0x0064, 0xff9b, 0x0001, ..]);

    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_forbidden_ipv4(v4);
    }

    // RFC 6052 well-known NAT64 (64:ff9b::/96): inspect embedded IPv4 in the last 32 bits.
    if let [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo] = segments {
        let v4 = Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
        return is_forbidden_ipv4(v4);
    }

    // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96): inspect embedded IPv4 in the last 32 bits.
    if let [0, 0, 0, 0, 0xffff, 0, hi, lo] = segments {
        let v4 = Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
        return is_forbidden_ipv4(v4);
    }

    // RFC 3056 6to4 (2002::/16): inspect embedded IPv4 in segments[1..=2].
    if first_segment == 0x2002 {
        let v4 = Ipv4Addr::from((u32::from(segments[1]) << 16) | u32::from(segments[2]));
        return is_forbidden_ipv4(v4);
    }

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_discard_only
        || is_teredo
        || is_benchmarking
        || is_documentation
        || is_local_nat64
}
