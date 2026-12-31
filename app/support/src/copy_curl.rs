//! "Copy as curl command (bash)": a command that sends the same request.
//!
//! The layout is Burp's. Where curl would change the request by itself, the
//! command says so: a header without a value, the headers curl adds, HEAD,
//! brackets in the address, and values curl would read as a file name.

use crate::util::parse_http;

/// `bytes` as the format of bash's printf, in single quotes.
fn printf_format(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 8);
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'%' => out.push_str("%%"),
            b'\'' => out.push_str("\\x27"),
            32..=126 => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

/// `bytes` as a bash word, `$'...'`.
fn word(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 8);
    out.push_str("$'");
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\'' => out.push_str("\\'"),
            b'\\' => out.push_str("\\\\"),
            32..=126 => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('\'');
    out
}

/// The value of one `-H`.
fn header(name: &str, value: &str) -> String {
    if name.starts_with('@') {
        // curl would read a file of that name; a file may hold any header.
        let line = format!("{name}: {value}");
        format!("@<(printf -- '{}\\n')", printf_format(line.as_bytes()))
    } else if value.is_empty() {
        // With a colon, curl leaves the header out.
        word(format!("{name};").as_bytes())
    } else {
        word(format!("{name}: {value}").as_bytes())
    }
}

/// The curl command for the request `req` to `url`, without the headers
/// named in `left_out`.
pub fn command(req: &[u8], url: &str, left_out: &[&str]) -> String {
    let parts = parse_http(req);
    let body = &req[parts.head_len.min(req.len())..];
    let mut out = String::from("curl --path-as-is ");
    if url.contains(['[', ']', '{', '}']) {
        out.push_str("-g ");
    }
    if parts.method == "HEAD" && body.is_empty() {
        // With -X, curl waits for the body that HEAD does not have.
        out.push_str("-I -s -k \\\n    ");
    } else {
        let method = word(parts.method.as_bytes());
        out.push_str(&format!("-i -s -k -X {method} \\\n    "));
    }
    let mut cookies: Vec<&str> = Vec::new();
    for (name, value) in &parts.headers {
        if left_out.iter().any(|h| name.eq_ignore_ascii_case(h)) {
            continue;
        }
        // Without a "=", curl reads cookies from a file of that name.
        if name.eq_ignore_ascii_case("Cookie") && value.contains('=') && !value.starts_with('@') {
            cookies.extend(value.split(';').map(str::trim).filter(|c| !c.is_empty()));
        } else {
            out.push_str(&format!("-H {} ", header(name, value)));
        }
    }
    // What curl adds to a request that does not have it.
    let mut added = vec!["User-Agent", "Accept"];
    if !body.is_empty() {
        added.push("Content-Type");
    }
    for name in added {
        if !(parts.headers.iter()).any(|(k, _)| k.eq_ignore_ascii_case(name)) {
            out.push_str(&format!("-H $'{name}:' "));
        }
    }
    if out.ends_with("' ") || out.ends_with(") ") {
        out.push_str("\\\n    ");
    }
    if !cookies.is_empty() {
        let cookies = word(cookies.join("; ").as_bytes());
        out.push_str(&format!("-b {cookies} \\\n    "));
    }
    if body.contains(&0) {
        // An argument ends at a NUL byte, so curl reads this body from printf.
        let body = printf_format(body);
        out.push_str(&format!("--data-binary @<(printf -- '{body}') \\\n    "));
    } else if !body.is_empty() {
        let flag = if body[0] == b'@' {
            "--data-raw"
        } else {
            "--data-binary"
        };
        out.push_str(&format!("{flag} {} \\\n    ", word(body)));
    }
    out.push_str(&word(url.as_bytes()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layout_is_burps() {
        let req = b"POST /a?b=1 HTTP/1.1\r\nHost: h.test\r\nUser-Agent: u\r\nAccept: */*\r\nContent-Type: application/json\r\nCookie: s=1; t=2\r\nX-Q: it's\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        assert_eq!(
            command(req, "https://h.test/a?b=1", &["content-length"]),
            "curl --path-as-is -i -s -k -X $'POST' \\\n    -H $'Host: h.test' -H $'User-Agent: u' -H $'Accept: */*' -H $'Content-Type: application/json' -H $'X-Q: it\\'s' \\\n    -b $'s=1; t=2' \\\n    --data-binary $'{\\\"a\\\":1}' \\\n    $'https://h.test/a?b=1'"
        );
    }

    #[test]
    fn a_body_that_curl_would_change_is_kept() {
        let raw = command(
            b"POST / HTTP/1.1\r\nHost: h\r\n\r\n@file\x01",
            "http://h/",
            &[],
        );
        assert!(raw.contains("--data-raw $'@file\\x01'"), "{raw}");
        // #1883: a NUL byte cannot be in an argument.
        let nul = command(
            b"POST / HTTP/1.1\r\nHost: h\r\n\r\n5%\x00'\\\xff",
            "http://h/",
            &[],
        );
        assert!(
            nul.contains(r"--data-binary @<(printf -- '5%%\x00\x27\\\xff') "),
            "{nul}"
        );
    }

    /// The commands run in bash, against a server that keeps what it got.
    #[cfg(unix)]
    #[test]
    fn curl_sends_the_request_it_was_made_from() {
        use std::io::{Read, Write};
        use std::process::{Command, Stdio};
        use std::time::Duration;
        let there = |program: &str| {
            (Command::new(program).arg("--version"))
                .stdout(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        if !there("bash") || !there("curl") {
            return;
        }
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        for (head, body) in [
            ("GET /a/../b?x[]=1&y={2} HTTP/1.1\r\nHost: h.test", &b""[..]),
            ("HEAD / HTTP/1.1\r\nHost: h.test\r\nAccept: */*", b""),
            ("GET / HTTP/1.1\r\nHost: h.test\r\nCookie: plain", b""),
            (
                "GET / HTTP/1.1\r\nHost: h.test\r\nX-Empty:\r\n@/etc/hostname: it's 5%\r\nCookie: a=1; b=2",
                b"",
            ),
            (
                "POST /j HTTP/1.1\r\nHost: h.test\r\nContent-Length: 7",
                b"{\"a\":1}",
            ),
            (
                "PUT /j HTTP/1.1\r\nHost: h.test\r\nUser-Agent: me\r\nContent-Length: 9",
                b"@\x01'\\%\r\n\xff!",
            ),
            (
                "POST /j HTTP/1.1\r\nHost: h.test\r\nContent-Length: 6",
                b"@\x00'\\%\n",
            ),
        ] {
            let request = [head.as_bytes(), b"\r\n\r\n", body].concat();
            let target = head.split(' ').nth(1).unwrap();
            let line = command(&request, &format!("http://{address}{target}"), &[]);
            let mut curl = (Command::new("bash").args(["-c", &line]))
                .env("NO_PROXY", "*")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let (mut client, _) = server.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut got = Vec::new();
            let mut part = [0u8; 4096];
            while !crate::util::find_sub(&got, b"\r\n\r\n")
                .is_some_and(|at| got.len() >= at + 4 + body.len())
            {
                let n = client.read(&mut part).unwrap();
                assert!(n > 0, "closed early: {line}");
                got.extend_from_slice(&part[..n]);
            }
            client
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
            drop(client);
            assert!(curl.wait().unwrap().success(), "{line}");
            let sorted = |raw: &[u8]| {
                let parts = parse_http(raw);
                let mut headers = parts.headers;
                headers.sort();
                (parts.first, headers, raw[parts.head_len..].to_vec())
            };
            assert_eq!(sorted(&got), sorted(&request), "{line}");
        }
    }
}
