//! Proxy response modification (Burp's Settings > Tools > Proxy >
//! "Response modification rules"): fixed rewrites of responses on their
//! way to the browser. The setting names are the keys of Burp's
//! `proxy.response_modification` project options; all are off by default,
//! as in Burp 2026.11.3's `ProjectDefaults.json`.
//!
//! What each option does follows Burp's documentation and a session with Burp
//! 2026.11.3 on 2026-12-25 (#1455). The markup is WebProbe's own: Burp puts
//! spaces in the place of what it removes, and WebProbe removes it.

use regex::bytes::{Captures, Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseModification {
    pub convert_https_links_to_http: bool,
    pub enable_disabled_form_fields: bool,
    /// Only with `unhide_hidden_form_fields`: a frame around each unhidden
    /// field, with its name.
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

/// The rest of a tag after its name, up to the closing `>`: a `>` inside
/// a quoted attribute value does not end the tag.
const TAG_REST: &str = r#"(?:"[^"]*"|'[^']*'|[^>"'])*>"#;

fn tag(names: &str) -> Regex {
    re(&format!(r"<(?:{names})\b{TAG_REST}"))
}

static INPUT_TAG: LazyLock<Regex> = LazyLock::new(|| tag("input"));
static FIELD_TAG: LazyLock<Regex> =
    LazyLock::new(|| tag("input|select|textarea|button|option|optgroup|fieldset"));
static LIMITED_TAG: LazyLock<Regex> = LazyLock::new(|| tag("input|textarea"));
/// Where a page's scripts check what was typed.
static CHECKED_TAG: LazyLock<Regex> = LazyLock::new(|| tag("form|input"));
static ANY_TAG: LazyLock<Regex> = LazyLock::new(|| tag("[a-z][a-z0-9-]*"));
static SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| re(r"<script\b[^>]*>.*?</script\s*>|<script\b[^>]*/>"));
static OBJECT: LazyLock<Regex> = LazyLock::new(|| re(r"<object\b[^>]*>.*?</object\s*>"));
static SECURE_FLAG: LazyLock<Regex> = LazyLock::new(|| re(r";\s*secure\s*(;|$)"));
/// The attributes a browser takes only together with `Secure`: it refuses
/// the whole cookie when one of them is there without it.
static NEEDS_SECURE: LazyLock<Regex> =
    LazyLock::new(|| re(r#";\s*(?:samesite\s*=\s*"?none"?|partitioned)\s*(;|$)"#));
/// A cookie whose name promises `Secure`. A browser refuses it without.
static SECURE_NAME: LazyLock<Regex> = LazyLock::new(|| re(r"^set-cookie:\s*__(?:secure|host)-"));
static META_TAG: LazyLock<Regex> = LazyLock::new(|| tag("meta"));
static UPGRADE: LazyLock<Regex> = LazyLock::new(|| re(r"\bupgrade-insecure-requests\s*;?"));

/// The frame around an unhidden field, up to the field's name. A `span`, which
/// may be anywhere an input may: a `div` would end the paragraph it is in.
const HIGHLIGHT: &[u8] = b"<span style=\"display: inline-block; border: 2px solid #e00; background: #ff9; color: #000; padding: 2px 4px\">Hidden field ";

/// `field` in a frame that says it was hidden, and its name.
fn highlighted(field: &[u8]) -> Vec<u8> {
    let name = std::cell::RefCell::new(None);
    edit_attrs(field, |attr, value| {
        if attr == b"name" {
            name.borrow_mut().get_or_insert_with(|| value.to_vec());
        }
        Attr::Keep
    });
    let mut out = HIGHLIGHT.to_vec();
    // In the attribute the page may have a bare `<`; as text it would begin a
    // tag. Entities are as good here as there.
    for byte in name.into_inner().unwrap_or_default() {
        match byte {
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            byte => out.push(byte),
        }
    }
    out.push(b' ');
    out.extend_from_slice(field);
    out.extend_from_slice(b"</span>");
    out
}

/// What to do with one attribute of a tag.
enum Attr {
    Keep,
    Drop,
    Replace(&'static [u8]),
}

/// Walk the attributes of `tag` (one whole `<name ...>`), giving `edit`
/// each lower-cased name and its value without quotes. Attribute names
/// are matched as names only: text inside another attribute's value is
/// never touched. `None` when nothing changed.
fn edit_attrs(tag: &[u8], edit: impl Fn(&[u8], &[u8]) -> Attr) -> Option<Vec<u8>> {
    let is_ws = |b: u8| b.is_ascii_whitespace();
    let mut i = 1;
    while i < tag.len() && !is_ws(tag[i]) && tag[i] != b'>' && tag[i] != b'/' {
        i += 1;
    }
    let mut out = tag[..i].to_vec();
    let mut changed = false;
    while i < tag.len() {
        let ws_start = i;
        while i < tag.len() && is_ws(tag[i]) {
            i += 1;
        }
        if i >= tag.len() || tag[i] == b'>' || tag[i] == b'/' {
            // The end of the tag (or a stray slash): copy the rest as it is.
            if i < tag.len() && tag[i] == b'/' && tag.get(i + 1) != Some(&b'>') {
                out.extend_from_slice(&tag[ws_start..=i]);
                i += 1;
                continue;
            }
            out.extend_from_slice(&tag[ws_start..]);
            break;
        }
        let name_start = i;
        while i < tag.len() && !is_ws(tag[i]) && !matches!(tag[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        let name = tag[name_start..i].to_ascii_lowercase();
        let mut end = i;
        let mut value: &[u8] = b"";
        let mut k = i;
        while k < tag.len() && is_ws(tag[k]) {
            k += 1;
        }
        if k < tag.len() && tag[k] == b'=' {
            k += 1;
            while k < tag.len() && is_ws(tag[k]) {
                k += 1;
            }
            if k < tag.len() && (tag[k] == b'"' || tag[k] == b'\'') {
                let quote = tag[k];
                let v0 = k + 1;
                let mut v1 = v0;
                while v1 < tag.len() && tag[v1] != quote {
                    v1 += 1;
                }
                value = &tag[v0..v1];
                end = (v1 + 1).min(tag.len());
            } else {
                let v0 = k;
                while k < tag.len() && !is_ws(tag[k]) && tag[k] != b'>' {
                    k += 1;
                }
                // A bare value may end in the `/` of a self-closing tag.
                if k > v0 && tag[k - 1] == b'/' && tag.get(k) == Some(&b'>') {
                    k -= 1;
                }
                value = &tag[v0..k];
                end = k;
            }
        }
        if name.is_empty() {
            // Not an attribute (a lone `=`): keep the byte and move on.
            end = end.max(i + 1).min(tag.len());
            out.extend_from_slice(&tag[ws_start..end]);
            i = end;
            continue;
        }
        match edit(&name, value) {
            Attr::Keep => out.extend_from_slice(&tag[ws_start..end]),
            Attr::Drop => changed = true,
            Attr::Replace(with) => {
                changed = true;
                out.extend_from_slice(&tag[ws_start..name_start]);
                out.extend_from_slice(with);
            }
        }
        i = end;
    }
    changed.then_some(out)
}

/// Rewrite the tags `tag` matches.
fn in_tags(body: &[u8], tag: &Regex, edit: impl Fn(&[u8]) -> Option<Vec<u8>>) -> Vec<u8> {
    tag.replace_all(body, |c: &Captures| {
        edit(&c[0]).unwrap_or_else(|| c[0].to_vec())
    })
    .into_owned()
}

/// Drop the attributes `drop` names.
fn strip(drop: impl Fn(&[u8]) -> bool) -> impl Fn(&[u8]) -> Option<Vec<u8>> {
    move |tag| {
        edit_attrs(
            tag,
            |name, _| {
                if drop(name) { Attr::Drop } else { Attr::Keep }
            },
        )
    }
}

/// An event handler, such as `onblur`.
fn is_handler(name: &[u8]) -> bool {
    name.len() > 2 && name.starts_with(b"on")
}

/// A Set-Cookie line that a browser also takes over plain HTTP.
fn without_secure(line: &[u8]) -> Vec<u8> {
    let mut out = line.to_vec();
    if !SECURE_FLAG.is_match(&out) || SECURE_NAME.is_match(&out) {
        return out;
    }
    for flag in [&SECURE_FLAG, &NEEDS_SECURE] {
        while flag.is_match(&out) {
            out = flag.replace(&out, &b"$1"[..]).into_owned();
        }
    }
    while out.last().is_some_and(|b| *b == b' ' || *b == b';') {
        out.pop();
    }
    out
}

/// A Content-Security-Policy line without `upgrade-insecure-requests`, which
/// turns http links back into https ones. None when nothing is left of it.
fn without_upgrade(line: &[u8]) -> Option<Vec<u8>> {
    if !UPGRADE.is_match(line) {
        return Some(line.to_vec());
    }
    let colon = line.iter().position(|b| *b == b':')? + 1;
    let policies: Vec<Vec<u8>> = line[colon..]
        .split(|b| *b == b',')
        .map(|policy| {
            let keep = |d: &&[u8]| {
                !d.trim_ascii()
                    .eq_ignore_ascii_case(b"upgrade-insecure-requests")
            };
            let left: Vec<&[u8]> = policy.split(|b| *b == b';').filter(keep).collect();
            left.join(&b';')
        })
        .filter(|policy| !policy.trim_ascii().is_empty())
        .collect();
    if policies.is_empty() {
        return None;
    }
    Some([&line[..colon], &policies.join(&b',')].concat())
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
    /// to HTML responses only; the cookie, Location and Refresh rewrites to any.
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
                out = without_secure(line);
            } else if self.convert_https_links_to_http
                && lower.starts_with(b"strict-transport-security:")
            {
                // It would send the browser back to https for the whole site.
                continue;
            } else if self.convert_https_links_to_http
                && lower.starts_with(b"content-security-policy:")
            {
                match without_upgrade(line) {
                    Some(left) => out = left,
                    None => continue,
                }
            } else if self.convert_https_links_to_http
                && (lower.starts_with(b"location:") || lower.starts_with(b"refresh:"))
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
            b = in_tags(&b, &ANY_TAG, strip(is_handler));
        } else if self.remove_javascript_form_validation {
            b = in_tags(&b, &CHECKED_TAG, strip(is_handler));
        }
        if self.remove_object_tags {
            b = OBJECT.replace_all(&b, &b""[..]).into_owned();
        }
        if self.unhide_hidden_form_fields {
            let highlight = self.highlight_unhidden_fields;
            b = in_tags(&b, &INPUT_TAG, |tag| {
                let shown = edit_attrs(tag, |name, value| {
                    if name == b"type" && value.eq_ignore_ascii_case(b"hidden") {
                        Attr::Replace(b"type=\"text\"")
                    } else {
                        Attr::Keep
                    }
                })?;
                Some(if highlight {
                    highlighted(&shown)
                } else {
                    shown
                })
            });
        }
        if self.enable_disabled_form_fields {
            b = in_tags(&b, &FIELD_TAG, strip(|n| n == b"disabled"));
        }
        if self.remove_input_field_length_limits {
            b = in_tags(&b, &LIMITED_TAG, strip(|n| n == b"maxlength"));
        }
        if self.convert_https_links_to_http {
            static HTTPS: LazyLock<Regex> = LazyLock::new(|| re(r"(http)s(://)"));
            b = HTTPS.replace_all(&b, &b"$1$2"[..]).into_owned();
            b = in_tags(&b, &META_TAG, |tag| {
                let policy = tag
                    .to_ascii_lowercase()
                    .windows(23)
                    .any(|w| w == b"content-security-policy");
                (policy && UPGRADE.is_match(tag))
                    .then(|| UPGRADE.replace_all(tag, &b""[..]).into_owned())
            });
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
            out.contains(r#">Hidden field t <input type="text" name="t" value="1"></span>"#),
            "{out}"
        );
        assert!(
            out.contains(r#">Hidden field u <input type="text" name=u /></span>"#),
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
        // Forms and inputs, not the button beside them, as Burp 2026.11.3.
        let page = html(r#"<form onreset=a()><input onblur="b()" name=q><button onclick="c()">"#);
        let checks = ResponseModification {
            remove_javascript_form_validation: true,
            ..d()
        };
        let out = text(&checks.apply(&page));
        assert!(
            out.ends_with(r#"<form><input name=q><button onclick="c()">"#),
            "{out}"
        );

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

    /// The name goes from an attribute into the page's text, where a `<`
    /// would begin a tag.
    #[test]
    fn a_hidden_fields_name_is_shown_as_text() {
        let m = ResponseModification {
            unhide_hidden_form_fields: true,
            highlight_unhidden_fields: true,
            ..Default::default()
        };
        let shown = |field: &str| text(&m.apply(&html(field)));
        let out = shown(r#"<input type="hidden" name="<img src=x>&quot;" name="other">"#);
        assert!(
            out.contains(r#">Hidden field &lt;img src=x&gt;&quot; <input type="text""#),
            "{out}"
        );
        let out = shown(r#"<input type="hidden" value="1">"#);
        assert!(
            out.contains(r#">Hidden field  <input type="text""#),
            "{out}"
        );
        // A field that was not hidden gets no frame.
        assert!(!shown(r#"<input type="text" name="a">"#).contains("Hidden field"));
    }

    fn head_after(m: ResponseModification, headers: &str) -> String {
        let r = format!("HTTP/1.1 200 OK\r\n{headers}\r\n");
        let out = text(&m.apply(r.as_bytes()));
        out["HTTP/1.1 200 OK\r\n".len()..].to_string()
    }

    /// #1820: a browser refuses `SameSite=None` and `Partitioned` without
    /// `Secure`, and the `__Secure-` and `__Host-` names.
    #[test]
    fn a_cookie_without_its_secure_flag_is_one_the_browser_takes() {
        let m = ResponseModification {
            remove_secure_flag_from_cookies: true,
            ..Default::default()
        };
        for (cookie, want) in [
            ("a=1; SameSite=None; Secure", "a=1"),
            ("a=1; Secure; samesite = none; Path=/", "a=1; Path=/"),
            (
                "a=1; Path=/; Secure; HttpOnly; SameSite=None; Partitioned",
                "a=1; Path=/; HttpOnly",
            ),
            ("a=1; Secure; SameSite=Lax", "a=1; SameSite=Lax"),
            ("a=1; SameSite=None", "a=1; SameSite=None"),
            ("__Host-a=1; Path=/; Secure", "__Host-a=1; Path=/; Secure"),
            ("__Secure-a=1; Secure", "__Secure-a=1; Secure"),
        ] {
            assert_eq!(
                head_after(m, &format!("Set-Cookie: {cookie}\r\n")),
                format!("Set-Cookie: {want}\r\n\r\n")
            );
        }
    }

    /// #1820: with the links converted, nothing tells the browser to go back
    /// to https.
    #[test]
    fn converted_links_are_not_upgraded_again() {
        let m = ResponseModification {
            convert_https_links_to_http: true,
            ..Default::default()
        };
        for (headers, want) in [
            (
                "Strict-Transport-Security: max-age=1\r\nX: 1\r\n",
                "X: 1\r\n",
            ),
            (
                "Content-Security-Policy: upgrade-insecure-requests\r\nX: 1\r\n",
                "X: 1\r\n",
            ),
            (
                "content-security-policy: default-src 'self'; Upgrade-Insecure-Requests; img-src *\r\n",
                "content-security-policy: default-src 'self'; img-src *\r\n",
            ),
            (
                "Content-Security-Policy: upgrade-insecure-requests, img-src *\r\n",
                "Content-Security-Policy: img-src *\r\n",
            ),
            (
                "Content-Security-Policy: img-src https:\r\n",
                "Content-Security-Policy: img-src https:\r\n",
            ),
        ] {
            assert_eq!(head_after(m, headers), format!("{want}\r\n"));
            let off = ResponseModification {
                remove_object_tags: true,
                ..Default::default()
            };
            assert_eq!(head_after(off, headers), format!("{headers}\r\n"));
        }
        let page = r#"<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests; img-src *"><p>upgrade-insecure-requests</p>"#;
        let out = text(&m.apply(&html(page)));
        assert!(
            out.ends_with(r#"content=" img-src *"><p>upgrade-insecure-requests</p>"#),
            "{out}"
        );
    }

    /// Attribute names are matched as names: the same word inside another
    /// attribute's value, and a `>` inside a quoted value, are left alone.
    #[test]
    fn text_inside_attribute_values_is_not_an_attribute() {
        let page = r#"<input class="btn disabled" title="type=hidden maxlength=3 a>b" data-x='disabled' disabled maxlength = '9' onclick="x('>')"><input type='hidden' value="type=hidden"/><form data-onsubmit="keep" onsubmit=check()>"#;
        let all = ResponseModification {
            enable_disabled_form_fields: true,
            remove_input_field_length_limits: true,
            remove_javascript_form_validation: true,
            unhide_hidden_form_fields: true,
            ..Default::default()
        };
        let out = text(&all.apply(&html(page)));
        let body = out.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(
            body,
            r#"<input class="btn disabled" title="type=hidden maxlength=3 a>b" data-x='disabled'><input type="text" value="type=hidden"/><form data-onsubmit="keep">"#
        );
        let js = ResponseModification {
            remove_all_javascript: true,
            ..Default::default()
        };
        let out = text(&js.apply(&html(page)));
        assert!(out.contains(r#"maxlength = '9'><input"#), "{out}");
        assert!(out.contains(r#"<form data-onsubmit="keep">"#), "{out}");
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
        let refresh = b"HTTP/1.1 200 OK\r\nRefresh: 5; url=https://a.example/https\r\n\r\n";
        let out = text(&m.apply(refresh));
        assert!(
            out.contains("Refresh: 5; url=http://a.example/https\r\n"),
            "{out}"
        );
    }
}
