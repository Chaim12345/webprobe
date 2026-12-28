//! An address the user gives the Locator: where to search, or what a
//! reference must lead to.

use webprobe_support::util::path_in_branch;

/// `https://shop.example/admin`, `shop.example:8443/admin`, `shop.example` or
/// `/admin`. What is left out may be anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    https: Option<bool>,
    /// Lower case, an IPv6 address without its brackets.
    host: Option<String>,
    /// `None`: the scheme's own port, or any when there is no scheme.
    port: Option<u16>,
    pub(super) path: String,
}

fn default_port(https: bool) -> u16 {
    if https { 443 } else { 80 }
}

fn bare(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

impl Address {
    /// Its port and whether it is TLS, when it names a scheme.
    pub(super) fn service(&self) -> Option<(u16, bool)> {
        let https = self.https?;
        Some((self.port.unwrap_or(default_port(https)), https))
    }

    /// `None` when `text` is not an address.
    pub fn parse(text: &str) -> Option<Address> {
        let text = text.trim();
        if text.is_empty() || text.contains(char::is_whitespace) {
            return None;
        }
        let lower = text.to_ascii_lowercase();
        let (https, rest) = if lower.starts_with("https://") {
            (Some(true), &text[8..])
        } else if lower.starts_with("http://") {
            (Some(false), &text[7..])
        } else if text.contains("://") && !text.starts_with('/') {
            return None;
        } else {
            (None, text)
        };
        let at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (service, path) = rest.split_at(at);
        let path = path.split('#').next().unwrap_or_default();
        let path = match path.starts_with('/') {
            true => path.to_string(),
            false => format!("/{path}"),
        };
        if service.is_empty() {
            // Only a path, which has no scheme.
            let only_path = https.is_none() && at == 0;
            return only_path.then_some(Address {
                https,
                host: None,
                port: None,
                path,
            });
        }
        // The colon after an IPv6 address's bracket, or the only one.
        let (host, port) = match service.rfind(':') {
            Some(colon)
                if service[..colon].ends_with(']') || !service[..colon].contains([':', '[']) =>
            {
                (&service[..colon], Some(service[colon + 1..].parse().ok()?))
            }
            _ => (service, None),
        };
        if bare(host).is_empty() || host.contains('@') {
            return None;
        }
        Some(Address {
            https,
            host: Some(bare(host).to_ascii_lowercase()),
            port,
            path,
        })
    }

    /// Whether an item of this service is on the address's origin. A port of
    /// 0 is one that was not recorded.
    pub(super) fn is_origin(&self, https: bool, host: &str, port: u16) -> bool {
        let port = if port == 0 { default_port(https) } else { port };
        let wanted = self.port.or(self.https.map(default_port));
        self.https.is_none_or(|wanted| wanted == https)
            && self
                .host
                .as_deref()
                .is_none_or(|wanted| wanted.eq_ignore_ascii_case(bare(host)))
            && wanted.is_none_or(|wanted| wanted == port)
    }

    /// Whether an item is at this address or below it.
    pub(super) fn covers(&self, https: bool, host: &str, port: u16, path: &str) -> bool {
        self.is_origin(https, host, port) && path_in_branch(path, &self.path)
    }

    /// Whether an issue found at `path` of `base` is at this address or below
    /// it.
    pub(super) fn covers_issue(&self, base: &Address, path: &str) -> bool {
        let (https, host) = (base.https != Some(false), base.host.as_deref());
        self.covers(
            https,
            host.unwrap_or_default(),
            base.port.unwrap_or(0),
            path,
        )
    }

    /// Whether anything on this host may be meant: for an item that has a
    /// host and no path.
    pub(super) fn covers_host(&self, host: &str) -> bool {
        // "host" or "host:port", as a WebSocket message names it.
        let name = match host.rsplit_once(':') {
            Some((name, port)) if port.parse::<u16>().is_ok() && !name.ends_with(':') => name,
            _ => host,
        };
        let same = |wanted: &str| {
            [name, host]
                .iter()
                .any(|h| wanted.eq_ignore_ascii_case(bare(h)))
        };
        self.path == "/" && self.host.as_deref().is_none_or(same)
    }

    /// The ways a page writes the whole address.
    pub(super) fn written(&self) -> Vec<String> {
        let Some(host) = &self.host else {
            return Vec::new();
        };
        let host = match host.contains(':') {
            true => format!("[{host}]"),
            false => host.clone(),
        };
        let port = self
            .port
            .filter(|port| self.https.map(default_port) != Some(*port))
            .map(|port| format!(":{port}"))
            .unwrap_or_default();
        let scheme = match self.https {
            Some(true) => "https:",
            Some(false) => "http:",
            // Behind any scheme, or none: `//host/path` is a link too.
            None => "",
        };
        vec![format!("{scheme}//{host}{port}{}", self.path)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_says_what_it_covers() {
        let covers = |text: &str, https, host, port, path| {
            let address = Address::parse(text).unwrap_or_else(|| panic!("{text}"));
            address.covers(https, host, port, path)
        };
        assert!(covers(
            "https://a.test/admin",
            true,
            "a.test",
            443,
            "/admin/x"
        ));
        assert!(covers(
            "https://a.test/admin",
            true,
            "A.test",
            0,
            "/admin?x=1"
        ));
        assert!(!covers(
            "https://a.test/admin",
            true,
            "a.test",
            443,
            "/admin2"
        ));
        assert!(!covers(
            "https://a.test/admin",
            false,
            "a.test",
            80,
            "/admin"
        ));
        assert!(!covers("https://a.test", true, "a.test", 8443, "/"));
        assert!(covers("a.test", true, "a.test", 8443, "/x"));
        assert!(covers("a.test:8443/", true, "a.test", 8443, "/x"));
        assert!(!covers("a.test:8443", true, "a.test", 443, "/x"));
        assert!(covers("/admin/", true, "any.test", 443, "/admin/x"));
        assert!(covers("http://[::1]:81/", false, "[::1]", 81, "/x"));
        assert!(covers("[::1]", false, "::1", 81, "/x"));
    }

    #[test]
    fn what_is_no_address_is_refused() {
        for text in [
            "",
            " ",
            "ftp://a.test/",
            "https://",
            "a.test:port",
            "two words",
            "u@a.test",
        ] {
            assert_eq!(Address::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn an_address_is_written_with_its_own_port_only() {
        let written = |text| Address::parse(text).unwrap().written();
        assert_eq!(written("http://a.test:80/x"), ["http://a.test/x"]);
        assert_eq!(written("http://a.test:81/x"), ["http://a.test:81/x"]);
        assert_eq!(written("a.test/x"), ["//a.test/x"]);
        assert!(written("/x").is_empty());
    }
}
