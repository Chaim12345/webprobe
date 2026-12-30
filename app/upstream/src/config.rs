//! The settings of an upstream proxy.

use serde::{Deserialize, Serialize};

use crate::ntlm::Version;

/// Which login a proxy gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProxyLogin {
    /// The strongest that the proxy asks for; none before it asks. Projects
    /// from before there was a choice read as this.
    #[default]
    Ask,
    Basic,
    Digest,
    Ntlm,
    NtlmV1,
}

impl ProxyLogin {
    pub const ALL: [ProxyLogin; 5] = [
        ProxyLogin::Ask,
        ProxyLogin::Basic,
        ProxyLogin::Digest,
        ProxyLogin::Ntlm,
        ProxyLogin::NtlmV1,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            ProxyLogin::Ask => "As the proxy asks",
            ProxyLogin::Basic => "Basic",
            ProxyLogin::Digest => "Digest",
            ProxyLogin::Ntlm => "NTLMv2",
            ProxyLogin::NtlmV1 => "NTLMv1",
        }
    }

    pub fn is_ask(&self) -> bool {
        *self == ProxyLogin::Ask
    }

    /// Whether NTLM may be used.
    pub fn takes_ntlm(self) -> bool {
        matches!(
            self,
            ProxyLogin::Ask | ProxyLogin::Ntlm | ProxyLogin::NtlmV1
        )
    }

    pub fn ntlm_version(self) -> Version {
        match self {
            ProxyLogin::NtlmV1 => Version::V1,
            _ => Version::V2,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UpstreamKind {
    #[default]
    None,
    Http,
    Socks5,
}

/// Equality and hash cover every field, as the `Debug` text does: the
/// connection pools key on the configuration itself (#1695), so two
/// configurations share a pool exactly when they would format the same.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UpstreamConfig {
    pub kind: UpstreamKind,
    pub host: String,
    pub port: String,
    pub username: String,
    pub password: String,
    /// Hosts that are reached without the proxy (Burp's "Hosts to bypass
    /// SOCKS proxying"), written as the destination of an upstream rule.
    /// Used for the global SOCKS proxy only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass: Vec<String>,
    /// How the password is shown to an HTTP proxy.
    #[serde(default, skip_serializing_if = "ProxyLogin::is_ask")]
    pub login: ProxyLogin,
}

/// `host:port`, an IPv6 address in brackets.
pub(crate) fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
