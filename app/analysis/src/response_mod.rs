//! Proxy response modification (Burp's Settings > Tools > Proxy >
//! "Response modification rules"): fixed rewrites of responses on their
//! way to the browser. The setting names are the keys of Burp's
//! `proxy.response_modification` project options; all are off by default,
//! as in Burp 2026.11.3's `ProjectDefaults.json`.
//!
//! What each option does follows Burp's documentation. The exact bytes
//! Burp writes were not measured, so the rewritten markup is WebProbe's
//! own (tracked in #1455).

use regex::bytes::{Captures, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseModification {
    pub convert_https_links_to_http: bool,
    pub enable_disabled_form_fields: bool,
    /// Only with `unhide_hidden_form_fields`: outline the unhidden fields.
    pub highlight_unhidden_fields: bool,
    pub remove_all_javascript: bool,
    pub remove_input_field_length_limits: bool,
    pub remove_javascript_form_validation: bool,
    pub remove_object_tags: bool,
    pub remove_secure_flag_from_cookies: bool,
    pub unhide_hidden_form_fields: bool,
}

fn re(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .build()
        .expect("static pattern")
}

/// An attribute value: quoted either way, or bare.
const VALUE: &str = r#"(?:"[^"]*"|'[^']*'|[^\s"'>]+)"#;

static INPUT_TAG: LazyLock<Regex> = LazyLock::new(|| re(r"<input\b[^>]*>"));
static FIELD_TAG: LazyLock<Regex> =
    LazyLock::new(|| re(r"<(?:input|select|textarea|button|option|optgroup|fieldset)\b[^>]*>"));
static LIMITED_TAG: LazyLock<Regex> = LazyLock::new(|| re(r"<(?:input|textarea)\b[^>]*>"));
static FORM_TAG: LazyLock<Regex> = LazyLock::new(|| re(r"<form\b[^>]*>"));
static ANY_TAG: LazyLock<Regex> = LazyLock::new(|| re(r"<[a-z][^>]*>"));
static TYPE_HIDDEN: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(\s)type\s*=\s*(?:"hidden"|'hidden'|hidden)"#));
static DISABLED: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"\sdisabled(?:\s*=\s*{VALUE})?")));
static MAXLENGTH: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"\smaxlength\s*=\s*{VALUE}")));
static ONSUBMIT: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"\sonsubmit\s*=\s*{VALUE}")));
static ON_HANDLER: LazyLock<Regex> = LazyLock::new(|| re(&format!(r"\son[a-z]+\s*=\s*{VALUE}")));
static SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| re(r"<script\b[^>]*>.*?</script\s*>|<script\b[^>]*/>"));
static OBJECT: LazyLock<Regex> = LazyLock::new(|| re(r"<object\b[^>]*>.*?</object\s*>"));
static SECURE_FLAG: LazyLock<Regex> = LazyLock::new(|| re(r";\s*secure\s*(;|$)"));

const HIGHLIGHT: &[u8] = b" style=\"border: 2px solid #e00; background: #ff9\"";

/// Rewrite attributes inside the tags `tag` matches.
fn in_tags(body: &[u8], tag: &Regex, edit: impl Fn(&[u8]) -> Option<Vec<u8>>) -> Vec<u8> {
    tag.replace_all(body, |c: &Captures| {
        edit(&c[0]).unwrap_or_else(|| c[0].to_vec())
    })
    .into_owned()
}

fn strip(attr: &'static LazyLock<Regex>) -> impl Fn(&[u8]) -> Option<Vec<u8>> {
    move |tag| {
        attr.is_match(tag)
            .then(|| attr.replace_all(tag, &b""[..]).into_owned())
    }
}

impl ResponseModification {
    pub fn any(&self) -> bool {
        *self
            != ResponseModification {
                // Has no effect on its own.
                highlight_unhidden_fields: self.highlight_unhidden_fields,
                ..Default::default()
            }
    }

    fn edits_body(&self) -> bool {
        self.convert_https_links_to_http
            || self.enable_disabled_form_fields
            || self.remove_all_javascript
            || self.remove_input_field_length_limits
            || self.remove_javascript_form_validation
            || self.remove_object_tags
            || self.unhide_hidden_form_fields
    }

    /// The response as the browser should get it. The body rewrites apply
    /// to HTML responses only; the cookie and Location rewrites to any.
    /// Content-Length follows an edited body.
    pub fn apply(&self, response: &[u8]) -> Vec<u8> {
        if !self.any() {
            return response.to_vec();
        }
        let Some(head_end) = response.windows(4).position(|w| w == b"\r\n\r\n") else {
            return response.to_vec();
        };
        let (head, body) = response.split_at(head_end + 4);
        let mut is_html = false;
        let mut new_head = Vec::with_capacity(head.len());
        for line in head[..head_end].split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let lower = line.to_ascii_lowercase();
            let mut out = line.to_vec();
            if lower.starts_with(b"content-type:") {
                is_html = lower.windows(4).any(|w| w == b"html");
            } else if self.remove_secure_flag_from_cookies && lower.starts_with(b"set-cookie:") {
                while SECURE_FLAG.is_match(&out) {
                    out = SECURE_FLAG.replace(&out, &b"$1"[..]).into_owned();
                }
                while out.last().is_some_and(|b| *b == b' ' || *b == b';') {
                    out.pop();
                }
            } else if self.convert_https_links_to_http
                && lower.starts_with(b"location:")
                && let Some(i) = lower.windows(8).position(|w| w == b"https://")
            {
                out.drain(i + 4..i + 5);
            }
            new_head.extend_from_slice(&out);
            new_head.extend_from_slice(b"\r\n");
        }
        new_head.extend_from_slice(b"\r\n");
        if !is_html || !self.edits_body() || body.is_empty() {
            new_head.extend_from_slice(body);
            return new_head;
        }
        let mut b = body.to_vec();
        if self.remove_all_javascript {
            b = SCRIPT.replace_all(&b, &b""[..]).into_owned();
            b = in_tags(&b, &ANY_TAG, strip(&ON_HANDLER));
        } else if self.remove_javascript_form_validation {
            b = in_tags(&b, &FORM_TAG, strip(&ONSUBMIT));
        }
        if self.remove_object_tags {
            b = OBJECT.replace_all(&b, &b""[..]).into_owned();
        }
        if self.unhide_hidden_form_fields {
            let highlight = self.highlight_unhidden_fields;
            b = in_tags(&b, &INPUT_TAG, |tag| {
                TYPE_HIDDEN.is_match(tag).then(|| {
                    let mut t = TYPE_HIDDEN
                        .replace(tag, &b"${1}type=\"text\""[..])
                        .into_owned();
                    if highlight {
                        // Before the closing `>` (or `/>`).
                        let at = if t.ends_with(b"/>") {
                            t.len() - 2
                        } else {
                            t.len() - 1
                        };
                        t.splice(at..at, HIGHLIGHT.iter().copied());
                    }
                    t
                })
            });
        }
        if self.enable_disabled_form_fields {
            b = in_tags(&b, &FIELD_TAG, strip(&DISABLED));
        }
        if self.remove_input_field_length_limits {
            b = in_tags(&b, &LIMITED_TAG, strip(&MAXLENGTH));
        }
        if self.convert_https_links_to_http {
            static HTTPS: LazyLock<Regex> = LazyLock::new(|| re(r"(http)s(://)"));
            b = HTTPS.replace_all(&b, &b"$1$2"[..]).into_owned();
        }
        if b == body {
            new_head.extend_from_slice(body);
            return new_head;
        }
        new_head.extend_from_slice(&b);
        webprobe_support::util::update_content_length(&new_head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: a=1; Secure; HttpOnly\r\nSet-Cookie: b=2; Path=/; secure\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn text(v: &[u8]) -> String {
        String::from_utf8_lossy(v).into_owned()
    }

    const PAGE: &str = r#"<form action="https://a.example/x" onsubmit="return check()"><input type="hidden" name="t" value="1"><input type=HIDDEN name=u /><input name="n" maxlength="5" disabled><select disabled="disabled"></select><a href="x" onclick="go()">x</a></form><script>var a = "<b>";</script><object data="x"><p>alt</p></object>"#;

    #[test]
    fn nothing_changes_with_every_option_off() {
        let r = html(PAGE);
        assert_eq!(ResponseModification::default().apply(&r), r);
        let only_highlight = ResponseModification {
            highlight_unhidden_fields: true,
            ..Default::default()
        };
        assert_eq!(only_highlight.apply(&r), r);
    }

    #[test]
    fn each_option_makes_its_own_edit() {
        let r = html(PAGE);
        let with = |m: ResponseModification| text(&m.apply(&r));
        let d = ResponseModification::default;

        let out = with(ResponseModification {
            unhide_hidden_form_fields: true,
            ..d()
        });
        assert!(
            out.contains(r#"<input type="text" name="t" value="1">"#),
            "{out}"
        );
        assert!(out.contains(r#"<input type="text" name=u />"#), "{out}");
        assert!(out.contains("maxlength") && out.contains("<script>"));

        let out = with(ResponseModification {
            unhide_hidden_form_fields: true,
            highlight_unhidden_fields: true,
            ..d()
        });
        assert!(
            out.contains(r#"value="1" style="border: 2px solid #e00; background: #ff9">"#),
            "{out}"
        );
        assert!(
            out.contains(r#"name=u  style="border: 2px solid #e00; background: #ff9"/>"#),
            "{out}"
        );

        let out = with(ResponseModification {
            enable_disabled_form_fields: true,
            ..d()
        });
        assert!(out.contains(r#"<input name="n" maxlength="5">"#), "{out}");
        assert!(out.contains("<select></select>"), "{out}");

        let out = with(ResponseModification {
            remove_input_field_length_limits: true,
            ..d()
        });
        assert!(out.contains(r#"<input name="n" disabled>"#), "{out}");

        let out = with(ResponseModification {
            remove_javascript_form_validation: true,
            ..d()
        });
        assert!(
            out.contains(r#"<form action="https://a.example/x">"#),
            "{out}"
        );
        assert!(out.contains("onclick") && out.contains("<script>"));

        let out = with(ResponseModification {
            remove_all_javascript: true,
            ..d()
        });
        assert!(
            !out.contains("script") && !out.contains("onclick") && !out.contains("onsubmit"),
            "{out}"
        );
        assert!(out.contains(r#"<a href="x">x</a>"#), "{out}");

        let out = with(ResponseModification {
            remove_object_tags: true,
            ..d()
        });
        assert!(!out.contains("object") && !out.contains("alt"), "{out}");

        let out = with(ResponseModification {
            convert_https_links_to_http: true,
            ..d()
        });
        assert!(out.contains(r#"action="http://a.example/x""#), "{out}");

        let out = with(ResponseModification {
            remove_secure_flag_from_cookies: true,
            ..d()
        });
        assert!(out.contains("Set-Cookie: a=1; HttpOnly\r\n"), "{out}");
        assert!(out.contains("Set-Cookie: b=2; Path=/\r\n"), "{out}");
    }

    #[test]
    fn content_length_follows_the_body_and_other_types_keep_theirs() {
        let m = ResponseModification {
            remove_all_javascript: true,
            convert_https_links_to_http: true,
            ..Default::default()
        };
        let out = text(&m.apply(&html(PAGE)));
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "{head}"
        );

        let js = b"HTTP/1.1 302 Found\r\nContent-Type: application/javascript\r\nLocation: https://a.example/\r\nContent-Length: 28\r\n\r\nvar u = 'https://a.example';".to_vec();
        let out = text(&m.apply(&js));
        assert!(out.contains("Location: http://a.example/\r\n"), "{out}");
        assert!(out.ends_with("var u = 'https://a.example';"), "{out}");
    }
}
