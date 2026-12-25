//! Hawk (the scheme of the `hawk` library, version 1): a MAC over the
//! method, the resource, the server's address, a timestamp and a nonce,
//! and when asked a hash of the payload, in the Authorization header.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use webprobe_support::{jwt, util};

use super::{Fresh, Head, Target, hmac_sha256};

/// Hawk credentials and what goes into the header beside them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hawk {
    pub id: String,
    pub key: String,
    /// `sha256` or `sha1`.
    pub algorithm: String,
    /// Sign a hash of the body too ("payload validation").
    pub payload_hash: bool,
    /// Application data the server gets with the request; empty: none.
    pub ext: String,
    /// The application id and the delegated-by id (Oz); empty: none.
    pub app: String,
    pub dlg: String,
}

impl Default for Hawk {
    fn default() -> Hawk {
        Hawk {
            id: String::new(),
            key: String::new(),
            algorithm: "sha256".into(),
            payload_hash: true,
            ext: String::new(),
            app: String::new(),
            dlg: String::new(),
        }
    }
}

impl Hawk {
    pub(super) fn resolved_with(&self, r: &dyn Fn(&str) -> String) -> Hawk {
        Hawk {
            id: r(&self.id),
            key: r(&self.key),
            algorithm: r(&self.algorithm),
            payload_hash: self.payload_hash,
            ext: r(&self.ext),
            app: r(&self.app),
            dlg: r(&self.dlg),
        }
    }

    fn sha1(&self) -> bool {
        self.algorithm.eq_ignore_ascii_case("sha1")
    }

    fn digest(&self, data: &[u8]) -> Vec<u8> {
        if self.sha1() {
            sha1::Sha1::digest(data).to_vec()
        } else {
            Sha256::digest(data).to_vec()
        }
    }

    fn mac(&self, data: &[u8]) -> Vec<u8> {
        if self.sha1() {
            jwt::hmac_sha1(self.key.as_bytes(), data)
        } else {
            hmac_sha256(self.key.as_bytes(), data)
        }
    }

    /// `raw` with a Hawk Authorization header for this moment and nonce.
    pub fn sign(&self, raw: &[u8], to: Target<'_>, fresh: &Fresh) -> Vec<u8> {
        let mut head = Head::parse(raw);
        let ts = fresh.now.unix_timestamp().max(0).to_string();
        let (host, port) = head.authority(to);
        let hash = self.payload_hash.then(|| {
            let kind = head.get("content-type").unwrap_or_default();
            let kind = kind
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let mut text = format!("hawk.1.payload\n{kind}\n").into_bytes();
            text.extend_from_slice(&head.body);
            text.push(b'\n');
            util::b64_encode(&self.digest(&text))
        });
        let mut normalized = format!(
            "hawk.1.header\n{ts}\n{}\n{}\n",
            fresh.nonce,
            head.method.to_ascii_uppercase()
        )
        .into_bytes();
        // The resource as its bytes are, also where they are not text.
        normalized.extend_from_slice(&head.resource());
        normalized.extend_from_slice(
            format!(
                "\n{host}\n{port}\n{}\n{}\n",
                hash.as_deref().unwrap_or(""),
                self.ext.replace('\\', "\\\\").replace('\n', "\\n"),
            )
            .as_bytes(),
        );
        if !self.app.is_empty() {
            normalized.extend_from_slice(format!("{}\n{}\n", self.app, self.dlg).as_bytes());
        }
        let mac = util::b64_encode(&self.mac(&normalized));
        let quoted = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut value = format!(
            "Hawk id=\"{}\", ts=\"{ts}\", nonce=\"{}\"",
            quoted(&self.id),
            quoted(&fresh.nonce)
        );
        if let Some(hash) = &hash {
            value.push_str(&format!(", hash=\"{hash}\""));
        }
        if !self.ext.is_empty() {
            value.push_str(&format!(", ext=\"{}\"", quoted(&self.ext)));
        }
        value.push_str(&format!(", mac=\"{mac}\""));
        if !self.app.is_empty() {
            value.push_str(&format!(", app=\"{}\"", quoted(&self.app)));
            if !self.dlg.is_empty() {
                value.push_str(&format!(", dlg=\"{}\"", quoted(&self.dlg)));
            }
        }
        head.set("Authorization", value);
        head.into_bytes()
    }
}

/// Without the secrets.
impl std::fmt::Debug for Hawk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        super::masked(
            f,
            "Hawk",
            &[
                ("id", &self.id),
                ("algorithm", &self.algorithm),
                ("payload_hash", &self.payload_hash),
                ("ext", &self.ext),
                ("app", &self.app),
                ("dlg", &self.dlg),
            ],
            &[("key", &self.key)],
        )
    }
}
