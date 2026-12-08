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
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32)));
    }
    None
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
