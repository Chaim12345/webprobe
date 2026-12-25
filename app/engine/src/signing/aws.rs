//! AWS Signature Version 4, in the Authorization header.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use webprobe_support::util;

use super::{Head, hmac_sha256, pairs, percent_decode, sha256_hex, uri_encode};

/// AWS Signature Version 4 credentials.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AwsSigV4 {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: String,
    pub region: String,
    pub service: String,
}

impl AwsSigV4 {
    pub(super) fn resolved_with(&self, r: &dyn Fn(&str) -> String) -> AwsSigV4 {
        AwsSigV4 {
            access_key: r(&self.access_key),
            secret_key: r(&self.secret_key),
            session_token: r(&self.session_token),
            region: r(&self.region),
            service: r(&self.service),
        }
    }
}

fn canonical_query(query: &[u8]) -> String {
    let mut encoded: Vec<(String, String)> = pairs(query)
        .map(|(n, v)| {
            (
                uri_encode(&percent_decode(n), false),
                uri_encode(&percent_decode(v), false),
            )
        })
        .collect();
    encoded.sort();
    let joined: Vec<String> = encoded.iter().map(|(n, v)| format!("{n}={v}")).collect();
    joined.join("&")
}

/// `raw` signed with Signature Version 4 as of `now`. The path is signed as
/// written (encoded once more for every service but S3); dot segments are
/// not removed.
pub fn aws_sign(raw: &[u8], cfg: &AwsSigV4, now: OffsetDateTime) -> Vec<u8> {
    let date = format!(
        "{:04}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    let stamp = format!(
        "{date}T{:02}{:02}{:02}Z",
        now.hour(),
        now.minute(),
        now.second()
    );
    let s3 = cfg.service.eq_ignore_ascii_case("s3");
    let mut head = Head::parse(raw);
    head.remove("authorization");
    head.remove("x-amz-security-token");
    head.remove("x-amz-content-sha256");
    head.set("X-Amz-Date", stamp.clone());
    if !cfg.session_token.is_empty() {
        head.set("X-Amz-Security-Token", cfg.session_token.clone());
    }
    let payload = sha256_hex(&head.body);
    if s3 {
        head.set("X-Amz-Content-Sha256", payload.clone());
    }
    let (path, query) = head.path_query();
    let uri = if s3 {
        uri_encode(&percent_decode(path), true)
    } else {
        uri_encode(path, true)
    };
    let mut signed: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for (k, v) in &head.headers() {
        let name = k.to_ascii_lowercase();
        if name == "host" || name == "content-type" || name.starts_with("x-amz-") {
            let value = v.split_whitespace().collect::<Vec<_>>().join(" ");
            signed.entry(name).or_default().push(value);
        }
    }
    let canonical_headers: String = signed
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.join(",")))
        .collect();
    let names: Vec<&str> = signed.keys().map(String::as_str).collect();
    let names = names.join(";");
    let canonical = format!(
        "{}\n{uri}\n{}\n{canonical_headers}\n{names}\n{payload}",
        head.method,
        canonical_query(query)
    );
    let scope = format!("{date}/{}/{}/aws4_request", cfg.region, cfg.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let mut key = hmac_sha256(
        format!("AWS4{}", cfg.secret_key).as_bytes(),
        date.as_bytes(),
    );
    for part in [cfg.region.as_str(), cfg.service.as_str(), "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    let signature = util::hex_encode(&hmac_sha256(&key, to_sign.as_bytes()));
    head.set(
        "Authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
            cfg.access_key
        ),
    );
    head.into_bytes()
}

/// Without the secrets.
impl std::fmt::Debug for AwsSigV4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        super::masked(
            f,
            "AwsSigV4",
            &[("region", &self.region), ("service", &self.service)],
            &[
                ("access_key", &self.access_key),
                ("secret_key", &self.secret_key),
                ("session_token", &self.session_token),
            ],
        )
    }
}
