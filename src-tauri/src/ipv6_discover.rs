// Cross-platform helpers for IPv6 interface discovery (issue #36).
//
// The platform backends live in ipv6_discover_bsd.rs (macOS/BSD getifaddrs)
// and ipv6_discover_windows.rs (GetAdaptersAddresses); the Linux path reads
// /proc/net/if_inet6 in ipv6.rs. Everything that is pure data shaping —
// building a DiscoveredPrefix from an address/length, turning a subnet mask
// into a prefix length, and deduplicating results — lives here so it can be
// unit-tested on any host OS.
//
// Issues #80/#81: the sockaddr decode helpers below (per-dialect sa_family
// offset and the alignment-free field decoder) live here so their math is
// unit-tested on Linux even though only the macOS/BSD and Windows backends
// consume them.

use std::net::Ipv6Addr;

use crate::ipv6::DiscoveredPrefix;

// --- Cross-dialect sockaddr decoding helpers (issue #80) ------------------

/// Byte offset of the `sa_family` field within a POSIX `struct sockaddr`,
/// resolved per dialect (issue #80): Darwin and iOS lead with `sa_len`
/// (family at byte 1); every other supported dialect (Linux, NetBSD, OpenBSD,
/// FreeBSD, Windows) puts the family first at byte 0. Backends read the
/// family through [`family_at`] plus this constant instead of hard-coding
/// one dialect's struct ordering.
#[allow(dead_code)] // consumed by the BSD backend (issue #80)
pub(crate) const SA_FAMILY_OFFSET: usize = if cfg!(any(target_os = "macos", target_os = "ios")) {
    1
} else {
    0
};

/// Read the socket-family byte from raw sockaddr storage at the given
/// offset. Returns None when the buffer is too short to contain it, so a
/// truncated/corrupt entry decodes to "skip" instead of reading garbage.
#[allow(dead_code)] // consumed by the BSD backend (issue #80)
pub(crate) fn family_at(raw: &[u8], offset: usize) -> Option<u8> {
    raw.get(offset).copied()
}

/// Decode family + network-address bytes from a sockaddr_in6-style buffer
/// using pure slice indexing — no pointer casts, no unaligned references,
/// no undefined-behaviour class (issue #81). The leading eight bytes hold
/// len/family/port/flowinfo in dialect-dependent order, but the IPv6 address
/// sits at byte offset 8..24 (big-endian) in every dialect, and the family
/// lands at bytes 0..2 little-endian on Windows. Returns None when the buffer
/// is shorter than 24 bytes rather than reading past its end.
#[allow(dead_code)] // consumed by the Windows backend (issue #81)
pub(crate) fn decode_sockaddr_fields(buf: &[u8]) -> Option<(u16, [u8; 16])> {
    if buf.len() < 24 {
        return None;
    }
    let family = u16::from_le_bytes([buf[0], buf[1]]);
    // copy_from_slice is a memcpy-based read: alignment-independent by
    // construction, unlike dereferencing a misaligned &u16/&u32 reference.
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&buf[8..24]);
    Some((family, addr))
}

/// Build the normalized `DiscoveredPrefix` for one interface address.
/// Host bits are masked off, the sample range honours MAX_PREFIX_ADDRS and
/// duplicates are expected to be removed later via [`dedupe_by_interface`].
// Consumed by the platform backends (bsd/windows); unused on the host OS.
#[allow(dead_code)]
pub(crate) fn build_prefix(addr: Ipv6Addr, len: u8, iface: Option<String>) -> DiscoveredPrefix {
    let network = Ipv6Addr::from(crate::ipv6::mask_addr(u128::from(addr), len));
    let (first, last) = crate::ipv6::sample_range(network, len);
    DiscoveredPrefix {
        prefix: format!("{network}/{len}"),
        sample_first: first,
        sample_last: last,
        scope: crate::ipv6::classify_prefix(network).to_string(),
        interface: iface,
        total_addrs: 1u128
            // saturating_sub so lengths above 128 clamp to /128 semantics
            // instead of underflowing the subtraction (panics in debug
            // builds, issue #82).
            .checked_shl(128u32.saturating_sub(u32::from(len)).min(127))
            .unwrap_or(u128::MAX),
    }
}

/// Convert a 16-byte subnet mask into a prefix length. Returns None when the
/// mask is not contiguous (ones followed only by zeros), which BSD netmask
/// fields occasionally are for odd entries.
#[allow(dead_code)] // used by the BSD backend
pub(crate) fn prefix_len_from_mask(mask: &[u8; 16]) -> Option<u8> {
    let mut len = 0u16;
    let mut seen_zero = false;
    for byte in mask {
        for bit in (0..8).rev() {
            let on = (byte >> bit) & 1 == 1;
            if seen_zero {
                if on {
                    return None; // 0...01...1 is not a valid CIDR mask
                }
            } else if on {
                len += 1;
            } else {
                seen_zero = true;
            }
        }
    }
    Some(len as u8)
}

/// Deduplicate discovered prefixes by (normalized prefix text, interface),
/// keeping the first occurrence. Platform backends may legitimately observe
/// the same prefix on one adapter more than once (multiple unicast addresses).
#[allow(dead_code)] // used by the BSD/Windows backends
pub(crate) fn dedupe_by_interface(prefixes: Vec<DiscoveredPrefix>) -> Vec<DiscoveredPrefix> {
    use std::collections::BTreeMap;
    let mut unique: BTreeMap<(String, String), DiscoveredPrefix> = BTreeMap::new();
    for item in prefixes {
        let key = (
            item.prefix.clone(),
            item.interface.clone().unwrap_or_default(),
        );
        unique.entry(key).or_insert_with(|| item);
    }
    unique.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_prefix_normalizes_host_bits_and_caps_samples() {
        let p = build_prefix(
            "fd00:abcd:1234::9fee:feba:dcaf:e17".parse().unwrap(),
            64,
            Some("eth0".into()),
        );
        assert_eq!(p.prefix, "fd00:abcd:1234::/64");
        assert_eq!(p.scope, "ula");
        assert_eq!(p.sample_first, "fd00:abcd:1234::");
        assert_eq!(p.interface.as_deref(), Some("eth0"));
        // /64 has 2^64 addresses; the u128 shift must not overflow or wrap to 0.
        assert_eq!(p.total_addrs, 1u128 << 64);
    }

    #[test]
    fn build_prefix_link_local_and_global_scopes() {
        let ll = build_prefix("fe80::1".parse().unwrap(), 64, None);
        assert_eq!(ll.prefix, "fe80::/64");
        assert_eq!(ll.scope, "link-local");
        let g = build_prefix("2001:db8::abcd".parse().unwrap(), 64, Some("en0".into()));
        assert_eq!(g.prefix, "2001:db8::/64");
        assert_eq!(g.scope, "global");
    }

    #[test]
    fn mask_to_prefix_length_accepts_valid_masks() {
        let mut m64 = [0u8; 16];
        for b in m64.iter_mut().take(8) {
            *b = 0xff;
        }
        assert_eq!(prefix_len_from_mask(&m64), Some(64));
        let m128 = [0xffu8; 16];
        assert_eq!(prefix_len_from_mask(&m128), Some(128));
        let mut m32 = [0u8; 16];
        for b in m32.iter_mut().take(4) {
            *b = 0xff;
        }
        assert_eq!(prefix_len_from_mask(&m32), Some(32));
        assert_eq!(prefix_len_from_mask(&[0u8; 16]), Some(0));
    }

    #[test]
    fn mask_to_prefix_length_rejects_non_contiguous_masks() {
        let mut bad = [0u8; 16];
        bad[0] = 0xff;
        bad[8] = 0xff; // ones after a zero gap
        assert_eq!(prefix_len_from_mask(&bad), None);
    }

    #[test]
    fn dedupe_keeps_first_per_prefix_and_interface() {
        let a = build_prefix("fe80::1".parse().unwrap(), 64, Some("eth0".into()));
        let dup = build_prefix("fe80::2".parse().unwrap(), 64, Some("eth0".into())); // same /64, same iface
        let other = build_prefix("fe80::1".parse().unwrap(), 64, Some("wlan0".into()));
        let out = dedupe_by_interface(vec![a.clone(), dup, other.clone()]);
        assert_eq!(out.len(), 2);
        assert!(out.contains(&a) && out.contains(&other));
    }

    #[test]
    fn family_offset_follows_the_platform_dialect() {
        // Issue #80: Darwin/iOS lead with sa_len; family-first dialects
        // (incl. this Linux test host) put it at byte 0.
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        assert_eq!(SA_FAMILY_OFFSET, 1);
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        assert_eq!(SA_FAMILY_OFFSET, 0);
    }

    #[test]
    fn family_at_reads_the_byte_or_refuses_short_buffers() {
        let raw = [0u8, 0x1e, 0x02]; // e.g. family byte 30 at offset 1
        assert_eq!(family_at(&raw, 1), Some(0x1e));
        assert_eq!(family_at(&raw, 0), Some(0u8));
        assert_eq!(family_at(&[], 0), None);
        assert_eq!(family_at(&[0x01], 1), None); // offset past buffer end
    }

    #[test]
    fn decode_sockaddr_fields_copies_address_big_endian_without_pointers() {
        // Exercises the same decode path the Windows probe feed uses
        // (issue #81): hand-built sockaddr_in6 bytes, no unsafe involved.
        let mut buf = vec![0u8; 32];
        buf[0..2].copy_from_slice(&23u16.to_le_bytes()); // AF_INET6 on Windows
        buf[8] = 0xfe;
        buf[9] = 0x80;
        buf[23] = 0x42;
        let (family, addr) = decode_sockaddr_fields(&buf).unwrap();
        assert_eq!(family, 23);
        assert_eq!(Ipv6Addr::from(addr).to_string(), "fe80::42");
        // Too-short buffers are refused instead of reading past the end.
        assert!(decode_sockaddr_fields(&buf[..23]).is_none());
        assert!(decode_sockaddr_fields(&[]).is_none());
    }

    #[test]
    fn build_prefix_clamps_lengths_above_128_without_overflow() {
        // Issue #82: out-of-range lengths must clamp to /128 semantics and
        // never wrap or panic the address-count shift.
        let clamped = build_prefix("fd00::abcd".parse().unwrap(), 200, None);
        assert_eq!(clamped.total_addrs, 1);
        let full = build_prefix("fd00::abcd".parse().unwrap(), 128, None);
        assert_eq!(full.total_addrs, 1);
    }
}
