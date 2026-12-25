//! Akamai EdgeGrid (EG1-HMAC-SHA256), as Akamai's own client libraries
//! make it, in the Authorization header.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use webprobe_support::util;

use super::{Fresh, Head, Target, hmac_sha256};

/// EdgeGrid credentials, as an `.edgerc` file has them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EdgeGrid {
    pub client_token: String,
    pub client_secret: String,
    pub access_token: String,
    /// Request headers that are signed too, in this order; usually none.
    pub headers_to_sign: Vec<String>,
    /// Bytes of a POST body that go into its hash (`max-body`).
    pub max_body: usize,
}

impl Default for EdgeGrid {
    fn default() -> EdgeGrid {
        EdgeGrid {
            client_token: String::new(),
            client_secret: String::new(),
            access_token: String::new(),
            headers_to_sign: Vec::new(),
            max_body: 131_072,
        }
    }
}

impl EdgeGrid {
    pub(super) fn resolved_with(&self, r: &dyn Fn(&str) -> String) -> EdgeGrid {
        EdgeGrid {
            client_token: r(&self.client_token),
            client_secret: r(&self.client_secret),
            access_token: r(&self.access_token),
            headers_to_sign: self.headers_to_sign.iter().map(|h| r(h)).collect(),
            max_body: self.max_body,
        }
    }

    /// `raw` with an EdgeGrid Authorization header for this moment and
    /// nonce.
    pub fn sign(&self, raw: &[u8], to: Target<'_>, fresh: &Fresh) -> Vec<u8> {
        let mut head = Head::parse(raw);
        let now = fresh.now;
        let timestamp = format!(
            "{:04}{:02}{:02}T{:02}:{:02}:{:02}+0000",
            now.year(),
            u8::from(now.month()),
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );
        let auth = format!(
            "EG1-HMAC-SHA256 client_token={};access_token={};timestamp={timestamp};nonce={};",
            self.client_token, self.access_token, fresh.nonce
        );
        let key = util::b64_encode(&hmac_sha256(
            self.client_secret.as_bytes(),
            timestamp.as_bytes(),
        ));
        let (host, port) = head.authority(to);
        let default = if to.https { 443 } else { 80 };
        let host = if port == default {
            host
        } else {
            format!("{host}:{port}")
        };
        // Only a POST's body is hashed, and only its first `max_body` bytes.
        let content_hash = if head.method.eq_ignore_ascii_case("POST") && !head.body.is_empty() {
            let cut = head.body.len().min(self.max_body);
            util::b64_encode(&Sha256::digest(&head.body[..cut]))
        } else {
            String::new()
        };
        let headers: Vec<String> = (self.headers_to_sign.iter())
            .filter_map(|name| {
                let value = head.get(name)?;
                let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
                Some(format!("{}:{value}", name.trim().to_ascii_lowercase()))
            })
            .collect();
        let mut data = format!(
            "{}\t{}\t{host}\t",
            head.method.to_ascii_uppercase(),
            if to.https { "https" } else { "http" }
        )
        .into_bytes();
        data.extend_from_slice(&head.resource());
        data.extend_from_slice(
            format!("\t{}\t{content_hash}\t{auth}", headers.join("\t")).as_bytes(),
        );
        let signature = util::b64_encode(&hmac_sha256(key.as_bytes(), &data));
        head.set("Authorization", format!("{auth}signature={signature}"));
        head.into_bytes()
    }
}

/// Without the secrets.
impl std::fmt::Debug for EdgeGrid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        super::masked(
            f,
            "EdgeGrid",
            &[
                ("headers_to_sign", &self.headers_to_sign),
                ("max_body", &self.max_body),
            ],
            &[
                ("client_token", &self.client_token),
                ("client_secret", &self.client_secret),
                ("access_token", &self.access_token),
            ],
        )
    }
}
