//! The page the proxy answers with when it does not pass a message on: an
//! extension dropped the request or the response. Burp 2026.7.1's page,
//! headers and escaping (qa/burp-captures-2026-12-09/montoya-proxy/), with
//! WebProbe's name where Burp's page names itself.

const HEAD: &str = "<html><head><title>WebProbe</title>\r\n<style type=\"text/css\">\r\nbody { background: #dedede; font-family: Arial, sans-serif; color: #404042; -webkit-font-smoothing: antialiased; }\r\n#container { padding: 0 15px; margin: 10px auto; background-color: #ffffff; }\r\na { word-wrap: break-word; }\r\na:link, a:visited { color: #e06228; text-decoration: none; }\r\na:hover, a:active { color: #404042; text-decoration: underline; }\r\nh1 { font-size: 1.6em; line-height: 1.2em; font-weight: normal; color: #404042; }\r\nh2 { font-size: 1.3em; line-height: 1.2em; padding: 0; margin: 0.8em 0 0.3em 0; font-weight: normal; color: #404042;}\r\n.title, .navbar { color: #ffffff; background: #e06228; padding: 10px 15px; margin: 0 -15px 10px -15px; overflow: hidden; }\r\n.title h1 { color: #ffffff; padding: 0; margin: 0; font-size: 1.8em; }\r\ndiv.navbar {position: absolute; top: 18px; right: 25px;}\r\ndiv.navbar ul {list-style-type: none; margin: 0; padding: 0;}\r\ndiv.navbar li {display: inline; margin-left: 20px;}\r\ndiv.navbar a {color: white; padding: 10px}\r\ndiv.navbar a:hover, div.navbar a:active {text-decoration: none; background: #404042;}\r\n</style>\r\n</head>\r\n<body>\r\n<div id=\"container\">\r\n<div class=\"title\"><h1>WebProbe</h1></div>\r\n<h1>Error</h1><p>";
const TAIL: &str = "</p>\r\n<p>&nbsp;</p>\r\n</div>\r\n</body>\r\n</html>\r\n";

/// Burp's escaping for the message: ASCII letters and digits as they are,
/// every other character as a decimal entity (`&#32;` for a space).
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else {
            out.push_str(&format!("&#{};", u32::from(c)));
        }
    }
    out
}

/// The whole response: Burp's headers (no length; the connection closes)
/// and, unless the request was HEAD, the page with `message`.
pub(crate) fn error_response(message: &str, with_body: bool) -> Vec<u8> {
    let mut out = b"HTTP/1.1 200 OK\r\nConnection: close\r\nCache-control: no-cache, no-store\r\nPragma: no-cache\r\nX-Frame-Options: DENY\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\n".to_vec();
    if with_body {
        out.extend_from_slice(HEAD.as_bytes());
        out.extend_from_slice(escape(message).as_bytes());
        out.extend_from_slice(TAIL.as_bytes());
    }
    out
}

/// What the client gets when an extension drops the request (Burp's words).
pub(crate) const REQUEST_DROPPED: &str = "Request was dropped by Burp extension.";
/// What the client gets for a request "Drop all out-of-scope requests"
/// dropped (Burp 2026.7.1, qa/burp-captures-2026-12-09/scope-drop/).
pub(crate) const NO_RESPONSE: &str = "No response received from remote server.";
/// What the client gets when an extension drops the response.
pub(crate) const RESPONSE_DROPPED: &str = "Response was dropped by Burp extension.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_is_escaped_as_burp_escapes_it() {
        assert_eq!(
            escape(REQUEST_DROPPED),
            "Request&#32;was&#32;dropped&#32;by&#32;Burp&#32;extension&#46;"
        );
        let page = String::from_utf8(error_response(RESPONSE_DROPPED, true)).unwrap();
        assert!(page.starts_with("HTTP/1.1 200 OK\r\nConnection: close\r\n"));
        assert!(page.contains("<h1>Error</h1><p>Response&#32;was"));
        assert!(page.ends_with("</html>\r\n"));
        assert!(
            !String::from_utf8(error_response(REQUEST_DROPPED, false))
                .unwrap()
                .contains("<html>")
        );
    }
}
