//! WS-Security UsernameToken (OASIS Web Services Security 1.0): a user name
//! and a password in the header of a SOAP message.

use quick_xml::Reader;
use quick_xml::events::Event;
use sha1::{Digest as _, Sha1};
use time::format_description::well_known::Rfc3339;
use webprobe_support::util;

use super::AuthError;
use crate::signing::{Fresh, Head, masked};

const NS: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-";
/// How long the message says it is good for.
const LIFETIME: time::Duration = time::Duration::minutes(5);

#[derive(Clone, Default, PartialEq, Eq)]
pub struct WsSecurity {
    pub username: String,
    pub password: String,
    /// Send a digest over the password, a nonce and the time instead of the
    /// password.
    pub digest: bool,
    /// Add a `Timestamp` with the time and the end of the message.
    pub timestamp: bool,
}

impl std::fmt::Debug for WsSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown: [(&str, &dyn std::fmt::Debug); 3] = [
            ("username", &self.username),
            ("digest", &self.digest),
            ("timestamp", &self.timestamp),
        ];
        masked(f, "WsSecurity", &shown, &[("password", &self.password)])
    }
}

/// Where the header goes in a SOAP message.
struct Spot {
    /// The bytes that are replaced: an older `Security` or an empty
    /// `Header`, or none.
    from: usize,
    to: usize,
    /// The name of a `Header` element to write around it.
    wrap: Option<String>,
}

/// None for what is not a SOAP message.
fn spot(body: &[u8]) -> Option<Spot> {
    let mut reader = Reader::from_reader(body);
    let mut envelope: Option<String> = None;
    let mut header: Option<usize> = None;
    let mut depth = 0usize;
    let mut old: Option<usize> = None;
    let at = |n: u64| usize::try_from(n).unwrap_or(usize::MAX).min(body.len());
    loop {
        let before = at(reader.buffer_position());
        let event = reader.read_event().ok()?;
        let after = at(reader.buffer_position());
        let (element, empty) = match &event {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(_) => {
                depth = depth.checked_sub(1)?;
                // The end of the header (depth 1) or of what was in it.
                if let Some(from) = old.filter(|_| depth == 2) {
                    return Some(Spot {
                        from,
                        to: after,
                        wrap: None,
                    });
                }
                if depth == 1
                    && let Some(at) = header
                {
                    return Some(Spot {
                        from: at,
                        to: at,
                        wrap: None,
                    });
                }
                continue;
            }
            Event::Eof => return None,
            _ => continue,
        };
        let local = element.local_name();
        match (depth, local.as_ref()) {
            (0, b"Envelope") if !empty => {
                let name = String::from_utf8(element.name().as_ref().to_vec()).ok()?;
                envelope = Some(name);
            }
            (0, _) => return None,
            (1, b"Header") => {
                if empty {
                    let name = String::from_utf8(element.name().as_ref().to_vec()).ok()?;
                    return Some(Spot {
                        from: before,
                        to: after,
                        wrap: Some(name),
                    });
                }
                header = Some(after);
            }
            // The body, and there was no header.
            (1, _) => {
                let name = envelope?;
                return Some(Spot {
                    from: before,
                    to: before,
                    wrap: Some(name.replace("Envelope", "Header")),
                });
            }
            (2, b"Security") if header.is_some() => {
                if empty {
                    return Some(Spot {
                        from: before,
                        to: after,
                        wrap: None,
                    });
                }
                old = Some(before);
            }
            _ => {}
        }
        if !empty {
            depth += 1;
        }
    }
}

impl WsSecurity {
    fn security(&self, fresh: &Fresh) -> String {
        let time = |t: time::OffsetDateTime| {
            let whole = t.replace_nanosecond(0).unwrap_or(t);
            whole.format(&Rfc3339).unwrap_or_default()
        };
        let created = time(fresh.now);
        let nonce = fresh.nonce.as_bytes();
        let text = |s: &str| quick_xml::escape::escape(s).into_owned();
        let (kind, password) = if self.digest {
            let mut sha = Sha1::new();
            sha.update(nonce);
            sha.update(created.as_bytes());
            sha.update(self.password.as_bytes());
            ("PasswordDigest", util::b64_encode(&sha.finalize()))
        } else {
            ("PasswordText", text(&self.password))
        };
        let timestamp = if self.timestamp {
            format!(
                "<wsu:Timestamp><wsu:Created>{created}</wsu:Created><wsu:Expires>{}</wsu:Expires></wsu:Timestamp>",
                time(fresh.now + LIFETIME)
            )
        } else {
            String::new()
        };
        format!(
            "<wsse:Security xmlns:wsse=\"{NS}wssecurity-secext-1.0.xsd\" xmlns:wsu=\"{NS}wssecurity-utility-1.0.xsd\">{timestamp}<wsse:UsernameToken><wsse:Username>{}</wsse:Username><wsse:Password Type=\"{NS}username-token-profile-1.0#{kind}\">{password}</wsse:Password><wsse:Nonce EncodingType=\"{NS}soap-message-security-1.0#Base64Binary\">{}</wsse:Nonce><wsu:Created>{created}</wsu:Created></wsse:UsernameToken></wsse:Security>",
            text(&self.username),
            util::b64_encode(nonce),
        )
    }

    /// `raw` with the token in its SOAP header, in the place of an older
    /// one; None when its body is not a SOAP message.
    pub(super) fn put(&self, raw: &[u8], fresh: &Fresh) -> Result<Option<Vec<u8>>, AuthError> {
        if self.username.is_empty() {
            return Err(AuthError::Missing("the user name"));
        }
        let head = Head::parse(raw);
        let Some(spot) = spot(&head.body) else {
            return Ok(None);
        };
        if head.get("Transfer-Encoding").is_some() {
            return Err(AuthError::Framing);
        }
        let mut new = self.security(fresh);
        if let Some(name) = &spot.wrap {
            new = format!("<{name}>{new}</{name}>");
        }
        let start = raw.len() - head.body.len();
        let mut out = raw[..start + spot.from].to_vec();
        out.extend_from_slice(new.as_bytes());
        out.extend_from_slice(&raw[start + spot.to..]);
        if head.get("Content-Length").is_some() {
            out = util::update_content_length(&out);
        }
        Ok(Some(out))
    }
}
