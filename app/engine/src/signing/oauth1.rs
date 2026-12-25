//! OAuth 1.0a (RFC 5849): the signature over the method, the URL and the
//! request's parameters, in the Authorization header or the query.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use webprobe_support::{jwt, util};

use super::{Fresh, Head, SignError, Target, hmac_sha256, pairs, percent_decode, uri_encode};

/// The signature methods offered, by their `oauth_signature_method`.
pub const OAUTH1_METHODS: [&str; 4] = ["HMAC-SHA1", "HMAC-SHA256", "RSA-SHA256", "PLAINTEXT"];

/// OAuth 1.0a credentials and how the signature is made and sent.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuth1 {
    pub consumer_key: String,
    pub consumer_secret: String,
    /// The token and its secret; empty for a request without a token.
    pub token: String,
    pub token_secret: String,
    /// One of [`OAUTH1_METHODS`].
    pub signature_method: String,
    /// The PEM private key of an RSA method.
    pub private_key: String,
    /// Sent in the header, not signed; empty: none.
    pub realm: String,
    /// Send `oauth_version="1.0"`.
    pub version: bool,
    /// Send `oauth_body_hash` for a body that is not a form (the OAuth
    /// Request Body Hash extension).
    pub body_hash: bool,
    /// The parameters go into the query, not the Authorization header.
    pub in_query: bool,
    /// `oauth_callback` and `oauth_verifier`, for the requests that get a
    /// token; empty: none.
    pub callback: String,
    pub verifier: String,
}

impl Default for OAuth1 {
    fn default() -> OAuth1 {
        OAuth1 {
            consumer_key: String::new(),
            consumer_secret: String::new(),
            token: String::new(),
            token_secret: String::new(),
            signature_method: "HMAC-SHA1".into(),
            private_key: String::new(),
            realm: String::new(),
            version: true,
            body_hash: false,
            in_query: false,
            callback: String::new(),
            verifier: String::new(),
        }
    }
}

/// The parameters this scheme writes; one that the request already has is
/// taken out before signing.
const OWN: [&str; 10] = [
    "oauth_consumer_key",
    "oauth_token",
    "oauth_signature_method",
    "oauth_timestamp",
    "oauth_nonce",
    "oauth_version",
    "oauth_signature",
    "oauth_body_hash",
    "oauth_callback",
    "oauth_verifier",
];

/// `application/x-www-form-urlencoded` pairs, decoded.
fn form_pairs(text: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let decode = |s: &[u8]| {
        let spaced: Vec<u8> = s
            .iter()
            .map(|b| if *b == b'+' { b' ' } else { *b })
            .collect();
        percent_decode(&spaced)
    };
    pairs(text).map(|(n, v)| (decode(n), decode(v))).collect()
}

impl OAuth1 {
    pub(super) fn resolved_with(&self, r: &dyn Fn(&str) -> String) -> OAuth1 {
        OAuth1 {
            consumer_key: r(&self.consumer_key),
            consumer_secret: r(&self.consumer_secret),
            token: r(&self.token),
            token_secret: r(&self.token_secret),
            signature_method: r(&self.signature_method),
            private_key: r(&self.private_key),
            realm: r(&self.realm),
            version: self.version,
            body_hash: self.body_hash,
            in_query: self.in_query,
            callback: r(&self.callback),
            verifier: r(&self.verifier),
        }
    }

    /// The signature base string (RFC 5849, 3.4.1) of a request whose own
    /// OAuth parameters are `own`.
    fn base_string(&self, head: &Head, to: Target<'_>, own: &[(&str, String)]) -> String {
        let (path, query) = head.path_query();
        let (host, port) = head.authority(to);
        let default = if to.https { 443 } else { 80 };
        let mut uri = format!("{}://{host}", if to.https { "https" } else { "http" });
        if port != default {
            uri.push_str(&format!(":{port}"));
        }
        let mut uri = uri.into_bytes();
        uri.extend_from_slice(path);
        let mut pairs = form_pairs(query);
        let form = (head.get("content-type").unwrap_or_default())
            .to_ascii_lowercase()
            .starts_with("application/x-www-form-urlencoded");
        if form {
            pairs.extend(form_pairs(&head.body));
        }
        pairs.extend(
            own.iter()
                .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec())),
        );
        let mut encoded: Vec<(String, String)> = pairs
            .iter()
            .map(|(n, v)| (uri_encode(n, false), uri_encode(v, false)))
            .collect();
        encoded.sort();
        let joined: Vec<String> = encoded.iter().map(|(n, v)| format!("{n}={v}")).collect();
        format!(
            "{}&{}&{}",
            head.method.to_ascii_uppercase(),
            uri_encode(&uri, false),
            uri_encode(joined.join("&").as_bytes(), false)
        )
    }

    #[cfg(test)]
    pub(super) fn base_string_for_tests(
        &self,
        head: &Head,
        to: Target<'_>,
        own: &[(&str, String)],
    ) -> String {
        self.base_string(head, to, own)
    }

    /// `raw` with an OAuth 1.0a signature for this moment and nonce.
    pub fn sign(&self, raw: &[u8], to: Target<'_>, fresh: &Fresh) -> Result<Vec<u8>, SignError> {
        let mut head = Head::parse(raw);
        // What an earlier signature left in the query goes first. Only the
        // query is written again; the rest of the target stays.
        let (_, query) = head.path_query();
        let had = pairs(query).any(|(name, _)| OWN.iter().any(|own| own.as_bytes() == name));
        if had {
            let kept: Vec<&[u8]> = query
                .split(|b| *b == b'&')
                .filter(|p| {
                    let name = p.split(|b| *b == b'=').next().unwrap_or_default();
                    !p.is_empty() && !OWN.iter().any(|own| own.as_bytes() == name)
                })
                .collect();
            let kept = kept.join(&b'&');
            head.set_query(&kept);
        }

        let method = self.signature_method.to_ascii_uppercase();
        let mut own: Vec<(&str, String)> = vec![("oauth_consumer_key", self.consumer_key.clone())];
        if !self.token.is_empty() {
            own.push(("oauth_token", self.token.clone()));
        }
        own.push(("oauth_signature_method", method.clone()));
        own.push((
            "oauth_timestamp",
            fresh.now.unix_timestamp().max(0).to_string(),
        ));
        own.push(("oauth_nonce", fresh.nonce.clone()));
        if self.version {
            own.push(("oauth_version", "1.0".into()));
        }
        if !self.callback.is_empty() {
            own.push(("oauth_callback", self.callback.clone()));
        }
        if !self.verifier.is_empty() {
            own.push(("oauth_verifier", self.verifier.clone()));
        }
        let form = (head.get("content-type").unwrap_or_default())
            .to_ascii_lowercase()
            .starts_with("application/x-www-form-urlencoded");
        if self.body_hash && !form {
            let hash = if method.ends_with("SHA256") {
                Sha256::digest(&head.body).to_vec()
            } else {
                sha1::Sha1::digest(&head.body).to_vec()
            };
            own.push(("oauth_body_hash", util::b64_encode(&hash)));
        }
        let base = self.base_string(&head, to, &own);
        let key = format!(
            "{}&{}",
            uri_encode(self.consumer_secret.as_bytes(), false),
            uri_encode(self.token_secret.as_bytes(), false)
        );
        let signature = match method.as_str() {
            "HMAC-SHA1" => util::b64_encode(&jwt::hmac_sha1(key.as_bytes(), base.as_bytes())),
            "HMAC-SHA256" => util::b64_encode(&hmac_sha256(key.as_bytes(), base.as_bytes())),
            "PLAINTEXT" => key,
            "RSA-SHA256" => util::b64_encode(
                &jwt::sign_asymmetric("RS256", &self.private_key, base.as_bytes())
                    .map_err(|e| SignError(format!("OAuth 1.0a RSA-SHA256: {e}")))?,
            ),
            other => {
                return Err(SignError(format!(
                    "OAuth 1.0a: {other} is not a signature method this build has"
                )));
            }
        };
        own.push(("oauth_signature", signature));
        if self.in_query {
            let added: Vec<String> = own
                .iter()
                .map(|(n, v)| format!("{n}={}", uri_encode(v.as_bytes(), false)))
                .collect();
            let (_, query) = head.path_query();
            let mut query = query.to_vec();
            if !query.is_empty() {
                query.push(b'&');
            }
            query.extend_from_slice(added.join("&").as_bytes());
            head.set_query(&query);
            // A header from an earlier signature would be a second one.
            if (head.get("authorization").unwrap_or_default())
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("oauth ")
            {
                head.remove("authorization");
            }
        } else {
            let mut fields = Vec::new();
            if !self.realm.is_empty() {
                fields.push(format!("realm=\"{}\"", self.realm.replace('"', "%22")));
            }
            fields.extend(
                own.iter()
                    .map(|(n, v)| format!("{n}=\"{}\"", uri_encode(v.as_bytes(), false))),
            );
            head.set("Authorization", format!("OAuth {}", fields.join(", ")));
        }
        Ok(head.into_bytes())
    }
}

/// Without the secrets.
impl std::fmt::Debug for OAuth1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        super::masked(
            f,
            "OAuth1",
            &[
                ("consumer_key", &self.consumer_key),
                ("token", &self.token),
                ("signature_method", &self.signature_method),
                ("realm", &self.realm),
                ("version", &self.version),
                ("body_hash", &self.body_hash),
                ("in_query", &self.in_query),
                ("callback", &self.callback),
                ("verifier", &self.verifier),
            ],
            &[
                ("consumer_secret", &self.consumer_secret),
                ("token_secret", &self.token_secret),
                ("private_key", &self.private_key),
            ],
        )
    }
}
