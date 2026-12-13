//! Certificate-pinned WebRTC Direct bootstrap seed parsing and SSRF IP validation (`34.3`).

use crate::error::{redact_oob_diagnostic, OobWasmError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[inline]
fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || extract_embedded_ipv4(v6).is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    if !v6.is_loopback() && !v6.is_unspecified() {
        if let Some(v4) = v6.to_ipv4() {
            return Some(v4);
        }
    }
    let segs = v6.segments();
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0]
        || segs[0..6] == [0, 0, 0, 0, 0, 0xffff]
        || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
    {
        return Some(Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32)));
    }
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return Some(Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32)));
    }
    None
}

fn extract_all_embedded_ipv4s(v6: Ipv6Addr) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if let Some(v4) = extract_embedded_ipv4(v6) {
        out.push(v4);
    }
    let segs = v6.segments();
    let octets = v6.octets();
    // RFC 6052 /48 NAT64 (`64:ff9b:1::/48`): IPv4 resides in bytes [6..8] + [9..11] OR [12..16].
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        out.push(Ipv4Addr::new(octets[6], octets[7], octets[9], octets[10]));
    }
    // 6to4 (`2002::/16`): IPv4 resides in segs[1..3].
    if segs[0] == 0x2002 {
        out.push(Ipv4Addr::from(((segs[1] as u32) << 16) | (segs[2] as u32)));
    }
    // Teredo (`2001:0000::/32`): server IPv4 in segs[2..4], XOR-inverted client IPv4 in segs[6..8].
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        out.push(Ipv4Addr::from(((segs[2] as u32) << 16) | (segs[3] as u32)));
        out.push(Ipv4Addr::from(
            (((!segs[6]) as u32) << 16) | ((!segs[7]) as u32),
        ));
    }
    out
}

fn validate_endpoint_ipv4(v4: Ipv4Addr) -> Result<(), OobWasmError> {
    if v4.octets()[0] == 0 {
        return Err(OobWasmError::invalid_endpoint(format!(
            "Forbidden: Unspecified IPv4 address ({v4}) is rejected"
        )));
    }
    if v4.is_link_local() {
        return Err(OobWasmError::invalid_endpoint(format!(
            "Forbidden: Cloud metadata service or link-local IP ({v4}) is rejected"
        )));
    }
    if v4 == Ipv4Addr::new(100, 100, 100, 200) {
        return Err(OobWasmError::invalid_endpoint(
            "Forbidden: Cloud metadata service IP (100.100.100.200) is rejected",
        ));
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Err(OobWasmError::invalid_endpoint(format!(
            "Forbidden: Multicast or broadcast IPv4 address ({v4}) is rejected"
        )));
    }
    Ok(())
}

fn validate_endpoint_ipv6(v6: Ipv6Addr) -> Result<(), OobWasmError> {
    if v6.is_unspecified() {
        return Err(OobWasmError::invalid_endpoint(
            "Forbidden: Unspecified IPv6 address (::) is rejected",
        ));
    }
    if v6.is_multicast() {
        return Err(OobWasmError::invalid_endpoint(format!(
            "Forbidden: Multicast IPv6 address ({v6}) is rejected"
        )));
    }
    let segs = v6.segments();
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err(OobWasmError::invalid_endpoint(format!(
            "Forbidden: Link-local IPv6 address ({v6}) is rejected"
        )));
    }
    if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
        return Err(OobWasmError::invalid_endpoint(format!(
            "Forbidden: Cloud metadata service IPv6 address ({v6}) is rejected"
        )));
    }
    if let Some(v4) = extract_embedded_ipv4(v6) {
        validate_endpoint_ipv4(v4)?;
    }
    Ok(())
}

/// Validates a WebRTC Direct seed host IP against unspecified, link-local / cloud metadata IMDS,
/// multicast, broadcast, and NAT64/embedded-IPv4 SSRF ranges (matching `rust/src/s3_utils.rs`).
pub fn validate_webrtc_seed_ip(ip: IpAddr) -> Result<(), OobWasmError> {
    match ip {
        IpAddr::V4(v4) => validate_endpoint_ipv4(v4),
        IpAddr::V6(v6) => validate_endpoint_ipv6(v6),
    }
}

/// Parses and validates optional custom certificate-pinned WebRTC Direct seed strings
/// (`/ip4|ip6/<ip>/udp/<port>/webrtc-direct/certhash/u<hash>/p2p/<peer-id>`), rejecting non-WebRTC
/// multiaddrs, zero UDP ports, SSRF IP ranges, and mixed loopback + remote seed lists (`34.3`).
pub fn parse_custom_webrtc_seeds(raw_seeds: &[String]) -> Result<Vec<String>, OobWasmError> {
    let mut out = Vec::new();
    let mut saw_loopback = false;
    let mut saw_remote = false;

    for raw in raw_seeds {
        for token in raw.split([',', '\n', ';']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed =
                ant_core::browser::parse_webrtc_direct_multiaddr(trimmed).map_err(|e| {
                    OobWasmError::invalid_endpoint(format!(
                        "Invalid custom Autonomi WebRTC Direct multiaddr '{}': {}",
                        redact_oob_diagnostic(trimmed),
                        redact_oob_diagnostic(&e.to_string())
                    ))
                })?;
            if parsed.port == 0 {
                return Err(OobWasmError::invalid_endpoint(
                    "Autonomi WebRTC Direct multiaddr UDP port cannot be 0",
                ));
            }
            let ip: IpAddr = parsed.host.parse().map_err(|_| {
                OobWasmError::invalid_endpoint(format!(
                    "Autonomi WebRTC Direct multiaddr must specify a concrete IPv4/IPv6 host: '{}'",
                    redact_oob_diagnostic(&parsed.host)
                ))
            })?;
            validate_webrtc_seed_ip(ip)?;
            if is_loopback_ip(ip) {
                saw_loopback = true;
            } else {
                saw_remote = true;
            }
            if saw_loopback && saw_remote {
                return Err(OobWasmError::invalid_endpoint(
                    "Cannot mix loopback and remote Autonomi WebRTC Direct bootstrap seeds in the same configuration",
                ));
            }
            if !out.contains(&parsed.multiaddr) {
                out.push(parsed.multiaddr);
            }
        }
    }
    Ok(out)
}

/// Resolves the effective certificate-pinned WebRTC Direct bootstrap seeds, falling back to
/// `ant_core::network_defaults::bundled_bootstrap_seeds()?.webrtc` when `raw_custom_seeds` yields
/// no entries (`34.3`).
pub fn resolve_effective_webrtc_seeds(
    raw_custom_seeds: &[String],
) -> Result<Vec<String>, OobWasmError> {
    let custom = parse_custom_webrtc_seeds(raw_custom_seeds)?;
    if !custom.is_empty() {
        return Ok(custom);
    }
    let bundled = ant_core::network_defaults::bundled_bootstrap_seeds()
        .map_err(|e| {
            OobWasmError::p2p_failed(format!(
                "Failed to load bundled Autonomi WebRTC Direct seeds: {e}"
            ))
        })?
        .webrtc;
    if bundled.is_empty() {
        return Err(OobWasmError::udp_blocked(
            "No bundled Autonomi WebRTC Direct bootstrap seeds are configured",
        ));
    }
    Ok(bundled)
}

/// Returns `true` iff `v4` is a globally routable public-unicast IPv4 address (`35.2`).
///
/// Strictly rejects `0.0.0.0/8` (unspecified), `10.0.0.0/8` (RFC 1918), `100.64.0.0/10` (CGNAT +
/// `100.100.100.200` IMDS), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local / IMDS),
/// `172.16.0.0/12` (RFC 1918), `192.0.0.0/24` (protocol), `192.168.0.0/16` (RFC 1918),
/// `198.18.0.0/15` (benchmarking), and `224.0.0.0/4` (multicast, reserved, broadcast).
#[inline]
pub fn is_public_unicast_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    if o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 224
    {
        return false;
    }
    true
}

/// Returns `true` iff `v6` is a globally routable public-unicast IPv6 address without any embedded
/// non-public IPv4 address (`35.2`).
///
/// Strictly rejects `::`, `::1`, `ff00::/8` (multicast), `fe80::/10` (link-local),
/// `fec0::/10` (site-local), `fc00::/7` (ULA including `fd00:ec2::/32`), `100::/64` (discard),
/// `64:ff9b:1::/48` (local-use NAT64), and any IPv4-mapped/compatible/translated, `64:ff9b::/96`
/// NAT64, `2002::/16` 6to4, or `2001::/32` Teredo embedding a non-public IPv4.
pub fn is_public_unicast_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    let segs = v6.segments();
    // Link-local `fe80::/10`, deprecated site-local `fec0::/10`, ULA `fc00::/7`.
    if (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] & 0xfe00) == 0xfc00
    {
        return false;
    }
    // Discard-only `100::/64`.
    if segs[0..4] == [0x0100, 0, 0, 0] {
        return false;
    }
    // RFC 8215 local-use NAT64 `64:ff9b:1::/48`.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    for embedded in extract_all_embedded_ipv4s(v6) {
        if !is_public_unicast_ipv4(embedded) {
            return false;
        }
    }
    true
}

/// Strictly validates that `ip` is a globally routable public-unicast address for non-devnet
/// share-link WebRTC peers (`35.2`).
pub fn validate_public_unicast_ip(ip: IpAddr) -> Result<(), OobWasmError> {
    let ok = match ip {
        IpAddr::V4(v4) => is_public_unicast_ipv4(v4),
        IpAddr::V6(v6) => is_public_unicast_ipv6(v6),
    };
    if !ok {
        return Err(OobWasmError::invalid_endpoint(format!(
            "Forbidden: Non-public or LAN/SSRF WebRTC peer IP ({ip}) is rejected in share mode"
        )));
    }
    Ok(())
}

/// Validates a WebRTC Direct multiaddr in strict non-devnet share mode (`validate_public_unicast_ip`
/// + non-zero UDP port + certificate-pinned `/webrtc-direct/certhash/.../p2p/...`) (`35.2`).
pub fn validate_share_webrtc_peer_multiaddr(multiaddr: &str) -> Result<String, OobWasmError> {
    let trimmed = multiaddr.trim();
    let parsed = ant_core::browser::parse_webrtc_direct_multiaddr(trimmed).map_err(|e| {
        OobWasmError::invalid_endpoint(format!(
            "Invalid Autonomi WebRTC Direct multiaddr '{}': {}",
            redact_oob_diagnostic(trimmed),
            redact_oob_diagnostic(&e.to_string())
        ))
    })?;
    if parsed.port == 0 {
        return Err(OobWasmError::invalid_endpoint(
            "Autonomi WebRTC Direct multiaddr UDP port cannot be 0",
        ));
    }
    let ip: IpAddr = parsed.host.parse().map_err(|_| {
        OobWasmError::invalid_endpoint(format!(
            "Autonomi WebRTC Direct multiaddr must use a concrete IPv4/IPv6 literal: '{}'",
            redact_oob_diagnostic(&parsed.host)
        ))
    })?;
    validate_public_unicast_ip(ip)?;
    Ok(parsed.multiaddr)
}

/// Parses and validates optional WebRTC Direct seeds in strict non-devnet share mode (`35.2`).
pub fn parse_share_webrtc_seeds(raw_seeds: &[String]) -> Result<Vec<String>, OobWasmError> {
    let mut out = Vec::new();
    for raw in raw_seeds {
        for token in raw.split([',', '\n', ';']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = validate_share_webrtc_peer_multiaddr(trimmed)?;
            if !out.contains(&normalized) {
                out.push(normalized);
            }
        }
    }
    Ok(out)
}

/// Resolves effective certificate-pinned WebRTC Direct seeds for non-devnet share mode, validating
/// **every** seed (custom or bundled) against `validate_public_unicast_ip` (`35.2`).
pub fn resolve_effective_share_webrtc_seeds(
    raw_custom_seeds: &[String],
) -> Result<Vec<String>, OobWasmError> {
    let custom = parse_share_webrtc_seeds(raw_custom_seeds)?;
    if !custom.is_empty() {
        return Ok(custom);
    }
    let bundled = ant_core::network_defaults::bundled_bootstrap_seeds()
        .map_err(|e| {
            OobWasmError::p2p_failed(format!(
                "Failed to load bundled Autonomi WebRTC Direct seeds: {e}"
            ))
        })?
        .webrtc;
    let filtered: Vec<String> = bundled
        .into_iter()
        .filter_map(|seed| validate_share_webrtc_peer_multiaddr(&seed).ok())
        .collect();
    if filtered.is_empty() {
        return Err(OobWasmError::udp_blocked(
            "No public-unicast Autonomi WebRTC Direct bootstrap seeds are configured",
        ));
    }
    Ok(filtered)
}

/// Inspects an SDP payload (`c=IN IP4|IP6 ...`, `a=candidate:...`) or standalone ICE candidate
/// attribute in non-devnet share mode, rejecting any mDNS `.local` hostname, non-IP host, or
/// private/LAN/SSRF IP via [`validate_public_unicast_ip`] (`35.2`).
pub fn validate_share_ice_or_sdp(sdp_or_candidate: &str) -> Result<(), OobWasmError> {
    let trimmed = sdp_or_candidate.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let check_host = |host_raw: &str| -> Result<(), OobWasmError> {
        let host = host_raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.is_empty() || host.to_ascii_lowercase().ends_with(".local") {
            return Err(OobWasmError::invalid_endpoint(
                "Forbidden: Non-IP or mDNS .local ICE address rejected in share mode",
            ));
        }
        let ip: IpAddr = host.parse().map_err(|_| {
            OobWasmError::invalid_endpoint(format!(
                "Forbidden: Non-IP ICE address '{}' rejected in share mode",
                redact_oob_diagnostic(host)
            ))
        })?;
        validate_public_unicast_ip(ip)
    };

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(conn_rest) = line.strip_prefix("c=IN ") {
            let mut parts = conn_rest.split_whitespace();
            let fam = parts.next().unwrap_or("");
            let addr_field = parts.next().unwrap_or("");
            if fam == "IP4" || fam == "IP6" {
                let host = addr_field.split('/').next().unwrap_or("");
                check_host(host)?;
            } else {
                return Err(OobWasmError::invalid_endpoint(
                    "Forbidden: Unsupported SDP connection address family in share mode",
                ));
            }
        } else if let Some(cand_body) = line
            .strip_prefix("a=candidate:")
            .or_else(|| line.strip_prefix("candidate:"))
        {
            let tokens: Vec<&str> = cand_body.split_whitespace().collect();
            // RFC 5245 candidate: <foundation> <component> <transport> <priority> <addr> <port> typ <type> ...
            if tokens.len() < 8 {
                return Err(OobWasmError::invalid_endpoint(
                    "Malformed WebRTC ICE candidate attribute in share mode",
                ));
            }
            check_host(tokens[4])?;
            let port: u16 = tokens[5].parse().map_err(|_| {
                OobWasmError::invalid_endpoint("Malformed ICE candidate port in share mode")
            })?;
            if port == 0 {
                return Err(OobWasmError::invalid_endpoint(
                    "ICE candidate port cannot be 0 in share mode",
                ));
            }
            let mut idx = 6usize;
            while idx + 1 < tokens.len() {
                if tokens[idx] == "raddr" {
                    let raddr = tokens[idx + 1];
                    if raddr != "0.0.0.0" && raddr != "::" {
                        check_host(raddr)?;
                    }
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
        }
    }
    Ok(())
}
