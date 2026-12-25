//! Clickbandit (#2148): a clickjacking proof of concept made by recording
//! clicks.
//!
//! The work is done by a script that the tester runs in the target page, in
//! their own browser: it records clicks, shows the page in a frame under a
//! decoy for review, and saves one HTML file. This module gives that script
//! with the chosen options put in, and says whether a response's headers let
//! another site frame the page at all. Nothing here sends a request.
//!
//! Written from PortSwigger's public documentation of what the tool does and
//! from how browsers treat frames. The script is WebProbe's own.

/// The sandbox permissions the frame can be given. `allow-top-navigation` is
/// not offered: leaving it out is what stops a frame-busting script.
pub const ALLOW_FLAGS: [&str; 5] = [
    "allow-forms",
    "allow-scripts",
    "allow-same-origin",
    "allow-popups",
    "allow-modals",
];

/// The permissions a sandboxed frame starts with: enough for most pages to
/// work as they do outside a frame.
pub const DEFAULT_ALLOW: [&str; 3] = ["allow-forms", "allow-scripts", "allow-same-origin"];

/// What the script starts with. Each can be changed again in the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Record a click without letting the page act on it.
    pub block_clicks: bool,
    /// Give the frame a `sandbox` attribute.
    pub sandbox: bool,
    /// The sandbox permissions; only those of [`ALLOW_FLAGS`] are used.
    pub allow: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            block_clicks: true,
            sandbox: false,
            allow: DEFAULT_ALLOW.iter().map(|f| f.to_string()).collect(),
        }
    }
}

const RECORDER: &str = include_str!("clickbandit/recorder.js");
const OPTIONS_MARK: &str = "__WEBPROBE_CLICKBANDIT_OPTIONS__";

/// The script to run in the target page, as one text without outside
/// resources.
pub fn script(options: &Options) -> String {
    let allow: Vec<&str> = ALLOW_FLAGS
        .iter()
        .copied()
        .filter(|flag| options.allow.iter().any(|a| a == flag))
        .collect();
    let json = serde_json::json!({
        "block": options.block_clicks,
        "sandbox": options.sandbox,
        "allow": allow,
    });
    RECORDER.replace(OPTIONS_MARK, &json.to_string())
}

/// Whether another site can frame a page, by its response headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Framing {
    /// No header stops any site from framing it.
    AnySite,
    /// A header stops other sites; the text names the header and its value.
    Refused(String),
}

impl Framing {
    /// One line for the user.
    pub fn text(&self) -> String {
        match self {
            Framing::AnySite => {
                "The response's headers let other sites frame this page.".to_string()
            }
            Framing::Refused(why) => format!(
                "Another site cannot frame this page ({why}). A proof of concept shows an empty frame in a browser that follows this."
            ),
        }
    }
}

/// The rule a browser follows: a `frame-ancestors` directive in a
/// `Content-Security-Policy` header decides alone, and without one
/// `X-Frame-Options` does. A policy in a `meta` tag or a report-only header
/// does not count, and `ALLOW-FROM` is not followed by today's browsers.
pub fn framing(headers: &[(String, String)]) -> Framing {
    let named = |name: &'static str| {
        headers
            .iter()
            .filter(move |(k, _)| k.trim().eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.split(','))
    };
    let mut reasons = Vec::new();
    let mut decided = false;
    for policy in named("content-security-policy") {
        for directive in policy.split(';') {
            let mut words = directive.split_whitespace();
            if !words
                .next()
                .is_some_and(|w| w.eq_ignore_ascii_case("frame-ancestors"))
            {
                continue;
            }
            decided = true;
            let sources: Vec<&str> = words.collect();
            let open = sources.iter().any(|s| {
                *s == "*" || s.eq_ignore_ascii_case("http:") || s.eq_ignore_ascii_case("https:")
            });
            if !open {
                let shown = if sources.is_empty() {
                    "'none'".to_string()
                } else {
                    sources.join(" ")
                };
                reasons.push(format!("Content-Security-Policy: frame-ancestors {shown}"));
            }
        }
    }
    if !decided {
        for value in named("x-frame-options") {
            let value = value.trim();
            if value.eq_ignore_ascii_case("deny") || value.eq_ignore_ascii_case("sameorigin") {
                reasons.push(format!("X-Frame-Options: {value}"));
            }
        }
    }
    if reasons.is_empty() {
        Framing::AnySite
    } else {
        Framing::Refused(reasons.join("; "))
    }
}

/// [`framing`] for a response as it came off the wire. None when the bytes
/// do not start with a status line.
pub fn framing_of_response(response: &[u8]) -> Option<Framing> {
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(response.len());
    let head = String::from_utf8_lossy(&response[..end]);
    let mut lines = head.split("\r\n");
    if !lines.next()?.starts_with("HTTP/") {
        return None;
    }
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some(framing(&headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(headers: &[(&str, &str)]) -> Framing {
        let owned: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        framing(&owned)
    }

    fn refused(headers: &[(&str, &str)]) -> String {
        match of(headers) {
            Framing::Refused(why) => why,
            Framing::AnySite => panic!("{headers:?} should stop framing"),
        }
    }

    #[test]
    fn a_page_without_the_headers_can_be_framed() {
        assert_eq!(of(&[("Content-Type", "text/html")]), Framing::AnySite);
        // A policy that says nothing about frames does not stop them.
        assert_eq!(
            of(&[("Content-Security-Policy", "default-src 'self'")]),
            Framing::AnySite
        );
    }

    #[test]
    fn x_frame_options_stops_other_sites() {
        assert_eq!(
            refused(&[("X-Frame-Options", "DENY")]),
            "X-Frame-Options: DENY"
        );
        assert_eq!(
            refused(&[("x-frame-options", " SameOrigin ")]),
            "X-Frame-Options: SameOrigin"
        );
        // Browsers do not follow ALLOW-FROM, nor a value they do not know.
        assert_eq!(
            of(&[("X-Frame-Options", "ALLOW-FROM https://a.example")]),
            Framing::AnySite
        );
        assert_eq!(of(&[("X-Frame-Options", "yes")]), Framing::AnySite);
    }

    #[test]
    fn frame_ancestors_stops_other_sites_unless_it_names_all() {
        assert_eq!(
            refused(&[("Content-Security-Policy", "frame-ancestors 'none'")]),
            "Content-Security-Policy: frame-ancestors 'none'"
        );
        assert!(
            refused(&[(
                "Content-Security-Policy",
                "default-src 'self'; Frame-Ancestors 'self' https://a.example"
            )])
            .ends_with("frame-ancestors 'self' https://a.example")
        );
        // No source at all is the same as 'none'.
        assert!(refused(&[("Content-Security-Policy", "frame-ancestors")]).ends_with("'none'"));
        for open in ["frame-ancestors *", "frame-ancestors https:"] {
            assert_eq!(
                of(&[("Content-Security-Policy", open)]),
                Framing::AnySite,
                "{open}"
            );
        }
    }

    #[test]
    fn frame_ancestors_decides_alone_when_both_are_sent() {
        assert_eq!(
            of(&[
                ("X-Frame-Options", "DENY"),
                ("Content-Security-Policy", "frame-ancestors *"),
            ]),
            Framing::AnySite
        );
        // Every policy must agree: one of two that refuses is enough.
        assert!(matches!(
            of(&[
                ("Content-Security-Policy", "frame-ancestors *"),
                ("Content-Security-Policy", "frame-ancestors 'self'"),
            ]),
            Framing::Refused(_)
        ));
    }

    #[test]
    fn a_report_only_policy_does_not_count() {
        assert_eq!(
            of(&[(
                "Content-Security-Policy-Report-Only",
                "frame-ancestors 'none'"
            )]),
            Framing::AnySite
        );
    }

    #[test]
    fn a_raw_response_is_read_up_to_its_body() {
        let raw = b"HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\n\r\nX-Frame-Options: no";
        assert_eq!(
            framing_of_response(raw),
            Some(Framing::Refused("X-Frame-Options: DENY".into()))
        );
        let body_only =
            b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nContent-Security-Policy: frame-ancestors 'none'";
        assert_eq!(framing_of_response(body_only), Some(Framing::AnySite));
        assert_eq!(framing_of_response(b"not a response"), None);
    }

    #[test]
    fn the_script_carries_the_chosen_options() {
        let text = script(&Options::default());
        assert!(!text.contains(OPTIONS_MARK));
        assert!(text.contains(
            r#"{"allow":["allow-forms","allow-scripts","allow-same-origin"],"block":true,"sandbox":false}"#
        ));
        let text = script(&Options {
            block_clicks: false,
            sandbox: true,
            // Not a permission this tool hands out: it would let the framed
            // page leave the frame.
            allow: vec!["allow-top-navigation".into(), "allow-forms".into()],
        });
        assert!(text.contains(r#"{"allow":["allow-forms"],"block":false,"sandbox":true}"#));
        assert!(!text.contains("allow-top-navigation"));
    }

    /// The saved page must work without anything fetched from elsewhere, so
    /// the script names no address at all.
    #[test]
    fn the_script_needs_no_outside_resource() {
        let text = script(&Options::default());
        for outside in [
            "http://", "https://", "//cdn", "import(", "@import", "src=\"",
        ] {
            assert!(!text.contains(outside), "{outside}");
        }
        // It can sit in a script element: the closing tag is never spelled out.
        assert!(!text.to_lowercase().contains("</script"));
    }
}
