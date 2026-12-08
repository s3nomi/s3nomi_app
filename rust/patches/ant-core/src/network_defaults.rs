//! Release-bundled bootstrap multiaddresses and portable payment defaults.

use ant_protocol::{evm::Network, transport::MultiAddr};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::browser::{parse_webrtc_direct_multiaddr, BrowserPaymentNetwork};

const BOOTSTRAP: &str = include_str!("../resources/bootstrap_peers.toml");

/// Validated bootstrap addresses, separated by transport.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapSeeds {
    /// Native QUIC multiaddresses, including any supplied peer identity.
    pub quic: Vec<MultiAddr>,
    /// Complete certificate-pinned WebRTC Direct multiaddresses.
    pub webrtc: Vec<String>,
}

/// A configuration error detected before opening any network connection.
#[derive(Debug, thiserror::Error)]
#[error("invalid bootstrap configuration: {0}")]
pub struct NetworkDefaultsError(String);

/// Parse a QUIC multiaddress, accepting legacy socket addresses for migration.
pub fn parse_quic_seed(value: &str) -> Result<MultiAddr, NetworkDefaultsError> {
    let address = if let Ok(socket) = value.parse::<std::net::SocketAddr>() {
        MultiAddr::quic(socket)
    } else {
        value
            .parse::<MultiAddr>()
            .map_err(|e| NetworkDefaultsError(e.to_string()))?
    };
    if !address.is_quic() || address.socket_addr().is_none_or(|a| a.port() == 0) {
        return Err(NetworkDefaultsError(
            "expected a QUIC multiaddress with a nonzero port".into(),
        ));
    }
    Ok(address)
}

fn parse_simple_toml_arrays(text: &str) -> Result<(Vec<String>, Vec<String>), NetworkDefaultsError> {
    let mut quic_raw = Vec::new();
    let mut webrtc_raw = Vec::new();
    let mut current: Option<&str> = None;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let body = if let Some(key) = current {
            if line.starts_with(']') {
                current = None;
                continue;
            }
            let _ = key;
            line
        } else if let Some((lhs, rhs)) = line.split_once('=') {
            let key = lhs.trim();
            let target = match key {
                "quic" | "peers" => "quic",
                "webrtc" => "webrtc",
                other => {
                    return Err(NetworkDefaultsError(format!(
                        "unknown bootstrap field: {other}"
                    )))
                }
            };
            let rhs = rhs.trim();
            let Some(after_open) = rhs.strip_prefix('[') else {
                return Err(NetworkDefaultsError("expected `[` array literal".into()));
            };
            current = Some(target);
            after_open
        } else {
            return Err(NetworkDefaultsError("malformed bootstrap TOML line".into()));
        };

        let active_key = current.unwrap_or("");
        let (items_part, closed) = if let Some((before_close, _)) = body.split_once(']') {
            (before_close, true)
        } else {
            (body, false)
        };
        for item in items_part.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some(unquoted) = item.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                return Err(NetworkDefaultsError("expected quoted seed string".into()));
            };
            if active_key == "quic" {
                quic_raw.push(unquoted.to_string());
            } else if active_key == "webrtc" {
                webrtc_raw.push(unquoted.to_string());
            }
        }
        if closed {
            current = None;
        }
    }
    if current.is_some() {
        return Err(NetworkDefaultsError("unclosed array in bootstrap TOML".into()));
    }
    Ok((quic_raw, webrtc_raw))
}

/// Read both transport lists. Legacy `peers` is an alias for `quic`.
pub fn parse_bootstrap_seeds(text: &str) -> Result<BootstrapSeeds, NetworkDefaultsError> {
    let (input_quic, input_webrtc) = parse_simple_toml_arrays(text)?;
    let mut seen = HashSet::new();
    let mut quic = Vec::new();
    for value in input_quic {
        let address = parse_quic_seed(&value)?;
        if !seen.insert(address.to_string()) {
            return Err(NetworkDefaultsError("duplicate QUIC seed".into()));
        }
        quic.push(address);
    }
    let mut webrtc = Vec::new();
    for value in input_webrtc {
        let address = parse_webrtc_direct_multiaddr(&value)
            .map_err(|e| NetworkDefaultsError(e.to_string()))?
            .multiaddr;
        if !seen.insert(address.clone()) {
            return Err(NetworkDefaultsError("duplicate WebRTC seed".into()));
        }
        webrtc.push(address);
    }
    Ok(BootstrapSeeds { quic, webrtc })
}

/// The same resource shipped by native release archives.
pub fn bundled_bootstrap_seeds() -> Result<BootstrapSeeds, NetworkDefaultsError> {
    parse_bootstrap_seeds(BOOTSTRAP)
}

/// Browser-only projection of the trusted mainnet configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserNetworkDefaults {
    pub id: String,
    pub seeds: Vec<String>,
    pub payment: BrowserPaymentNetwork,
    pub rpc_url: String,
}

/// Return defaults without connecting, even before WebRTC seeds are published.
pub fn browser_mainnet_defaults() -> Result<BrowserNetworkDefaults, NetworkDefaultsError> {
    let network = Network::ArbitrumOne;
    Ok(BrowserNetworkDefaults {
        id: "mainnet".into(),
        seeds: bundled_bootstrap_seeds()?.webrtc,
        payment: BrowserPaymentNetwork {
            chain_id: 42161,
            payment_token_address: network.payment_token_address().to_string().to_lowercase(),
            payment_vault_address: network.payment_vault_address().to_string().to_lowercase(),
        },
        rpc_url: network.rpc_url().to_string(),
    })
}
