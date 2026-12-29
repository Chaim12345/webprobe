//! Session cookies signed with a secret everybody can guess (WebProbe extra,
//! no Burp counterpart). Express (`express-session`, `cookie-parser`) signs a
//! cookie as `s:VALUE.SIGNATURE`, the signature being the Base64 of
//! HMAC-SHA256 over the value. The known secrets are tried on it here, which
//! sends nothing.

use super::passive_checks::{CheckDef, PassiveCtx, mk_check};
use super::*;
use webprobe_support::jwt;

pub const CH_SIGNED_COOKIE: CheckDef = CheckDef {
    id: "passive.signed-cookie-weak-secret",
    name: "Cookie signed with a weak secret",
    sev: "high",
    confidence: "Certain",
};

/// Secrets of the Express documentation and of tutorials, besides those tried
/// on JSON web tokens.
const EXPRESS_SECRETS: &[&str] = &[
    "keyboard cat",
    "keyboardcat",
    "session_cookie_secret_key_here",
    "session_secret",
    "session-secret",
    "sessionsecret",
    "cookie_secret",
    "cookie-secret",
    "cookiesecret",
    "your secret here",
    "your-secret-here",
    "some secret",
    "somesecret",
    "this is a secret",
    "thisisasecret",
    "shhhh",
    "shhhh, very secret",
    "ilovescotchscotchyscotchscotch",
    "anything",
    "cats",
    "SECRET",
];

/// The value and the signature of a cookie that Express signed.
fn signed(cookie: &str) -> Option<(String, Vec<u8>)> {
    let cookie = util::url_decode(&cookie.replace('+', "%2B"));
    let (value, signature) = cookie.strip_prefix("s:")?.rsplit_once('.')?;
    // 32 bytes without their padding.
    if value.is_empty() || signature.len() != 43 {
        return None;
    }
    let signature = util::b64_decode(&format!("{signature}=")).ok()?;
    (signature.len() == 32).then(|| (value.to_string(), signature))
}

/// The cookies of the exchange as (name, value), those the response sets
/// first.
fn cookies(cx: &PassiveCtx) -> Vec<(String, String)> {
    let of = |headers: &[(String, String)], name: &str| -> Vec<String> {
        (headers.iter())
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect()
    };
    let set = of(&cx.p.headers, "Set-Cookie");
    let sent = of(&cx.req.headers, "Cookie");
    (set.iter().filter_map(|c| c.split(';').next()))
        .chain(sent.iter().flat_map(|c| c.split(';')))
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect()
}

fn secret_of(value: &str, signature: &[u8], host: &str) -> Option<String> {
    let named = jwt::host_secrets(host);
    (EXPRESS_SECRETS.iter().copied())
        .chain(jwt::secrets().iter().map(String::as_str))
        .chain(named.iter().map(String::as_str))
        .find(|secret| {
            jwt::hmac_for("HS256", secret.as_bytes(), value.as_bytes())
                .is_some_and(|made| made == signature)
        })
        .map(str::to_string)
}

pub fn run(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    for (name, cookie) in cookies(cx) {
        let Some((value, signature)) = signed(&cookie) else {
            continue;
        };
        // An application gives out a new cookie with every answer to somebody
        // without one, all signed with the same secret.
        let key = format!("{}:{} {name}", cx.e.host, cx.e.port);
        if cx.state.is_some_and(|s| !s.try_signed_cookie(&key, &value)) {
            continue;
        }
        let Some(secret) = secret_of(&value, &signature, &cx.e.host) else {
            continue;
        };
        if let Some(state) = cx.state {
            state.signed_cookie_done(&key);
        }
        let mut issue = mk_check(
            CH_SIGNED_COOKIE,
            cx.e,
            format!(
                "The cookie <b>{}</b> is signed with a well-known secret, <b>{}</b>. Whoever knows it can sign a cookie with a value of their own choice, and the application will take it for one it gave out.",
                util::html_encode(&name),
                util::html_encode(&secret)
            ),
        );
        issue.ident = format!("signed cookie: {name}");
        v.push(issue);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_scan_state::passive_state::PassiveState;

    fn cookie(value: &str, secret: &str) -> String {
        let signature = jwt::hmac_for("HS256", secret.as_bytes(), value.as_bytes()).unwrap();
        let signature = util::b64_encode(&signature);
        util::encode_url_param(&format!("s:{value}.{}", signature.trim_end_matches('=')))
    }

    fn found(state: Option<&PassiveState>, req: &str, resp: &str) -> Vec<ScanIssue> {
        let e = HistEntry {
            method: "GET".into(),
            host: "goat.test".into(),
            port: 80,
            path: "/".into(),
            req_raw: format!("GET / HTTP/1.1\r\nHost: goat.test\r\n{req}\r\n")
                .into_bytes()
                .into(),
            ..Default::default()
        };
        let resp = format!("HTTP/1.1 200 OK\r\n{resp}\r\n");
        let cx = PassiveCtx::new(&e, resp.as_bytes(), state, &|_| true);
        let mut v = Vec::new();
        run(&cx, &mut v);
        v
    }

    #[test]
    fn a_cookie_that_node_signed_with_a_tutorial_secret_is_reported() {
        // NodeGoat's own secret; signed with the crypto module of Node.js.
        let set = "Set-Cookie: connect.sid=s%3AQm8nX2kPz7.LdrcXfLUFHqV4DNZpJuvbl7fktPp6ok0Fx1ucEcfYes; Path=/; HttpOnly\r\n";
        let v = found(None, "", set);
        assert_eq!(v.len(), 1);
        assert_eq!((&*v[0].name, v[0].sev), (CH_SIGNED_COOKIE.name, "high"));
        assert!(v[0].detail.contains("session_cookie_secret_key_here"));
        assert!((CHECKS.is_extra_work)(CH_SIGNED_COOKIE.id));
        assert!(!burp_visible(&v[0]));
    }

    #[test]
    fn secrets_of_the_token_list_and_of_the_host_are_tried_too() {
        for secret in ["keyboard cat", "secret", "goat-secret"] {
            let sent = format!("Cookie: a=b; sid={}\r\n", cookie("x.y", secret));
            assert_eq!(found(None, &sent, "").len(), 1, "{secret}");
        }
    }

    #[test]
    fn a_strong_secret_and_other_cookies_are_not_reported() {
        let strong = cookie("abc", "7f3Kq9ZtR2vLx8WmC4sJ1nBd6HgYpE0a");
        for value in [strong.as_str(), "s%3Aabc", "s%3Aabc.def", "abc.def", ""] {
            assert!(found(None, "", &format!("Set-Cookie: sid={value}\r\n")).is_empty());
        }
    }

    #[test]
    fn a_few_cookies_of_a_name_are_tried_and_a_finding_ends_it() {
        let state = PassiveState::default();
        let see = |value: &str, secret: &str| {
            let set = format!("Set-Cookie: sid={}\r\n", cookie(value, secret));
            found(Some(&state), "", &set).len()
        };
        assert_eq!(see("a", "7f3Kq9ZtR2vLx8WmC4sJ1nBd6HgYpE0a"), 0);
        assert_eq!(see("b", "keyboard cat"), 1);
        assert_eq!(see("c", "keyboard cat"), 0);
        state.clear();
        for value in ["a", "b", "c", "a"] {
            assert_eq!(see(value, "7f3Kq9ZtR2vLx8WmC4sJ1nBd6HgYpE0a"), 0);
        }
        assert_eq!(see("d", "keyboard cat"), 0);
    }
}
