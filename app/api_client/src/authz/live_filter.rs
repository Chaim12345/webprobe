//! Which proxied requests live replay takes (#1752): those an expression in
//! the Logger's language (`log_expr`) is true of. Without one, everything but
//! the scripts, style sheets, fonts and pictures a page loads: they fill the
//! queue and say nothing about access.

use std::sync::atomic::Ordering;

use webprobe_support::util;

use super::{AuthzError, refusal, slot};
use crate::log_expr::{Exchange, Expr};
use crate::net::{HistEntry, Shared};

/// File endings of what a page loads for its looks and its script.
const PAGE_PARTS: [&str; 18] = [
    "js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp",
    "woff", "woff2", "ttf", "otf", "eot",
];

/// Say which requests live replay takes; an empty text takes the rule away.
/// It counts for what the proxy sees from now on.
pub fn set_follow_if(shared: &Shared, text: &str) -> Result<(), AuthzError> {
    LiveFilter::parse(text)?;
    let slot = slot(shared);
    let mut held = slot.section.lock();
    if held.follow_if != text.trim() {
        std::sync::Arc::make_mut(&mut held).follow_if = text.trim().to_string();
        slot.revision.fetch_add(1, Ordering::SeqCst);
    }
    Ok(())
}

pub(super) struct LiveFilter(Option<Expr>);

impl LiveFilter {
    pub(super) fn parse(text: &str) -> Result<Self, AuthzError> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(LiveFilter(None));
        }
        let rule = Expr::parse(text).map_err(AuthzError::LiveFilter)?;
        Ok(LiveFilter(Some(rule)))
    }

    pub(super) fn takes(&self, e: &HistEntry) -> bool {
        let request = util::origin_form(&e.req_raw);
        let Some(rule) = &self.0 else {
            return !is_page_part(&super::request_target(&request).1);
        };
        let response = e.resp_raw.as_deref().map_or(&[][..], |r| r);
        let entry = refusal::logger_entry(e, "Proxy", &request, response);
        rule.matches(&Exchange::new(
            &entry,
            e.https,
            Some(&request),
            Some(response),
        ))
    }
}

/// Whether the path of `target` ends as a page's script, style or picture.
fn is_page_part(target: &str) -> bool {
    let path = target.split(['?', '#']).next().unwrap_or_default();
    let name = path.rsplit('/').next().unwrap_or_default();
    name.rsplit_once('.')
        .is_some_and(|(_, end)| PAGE_PARTS.iter().any(|p| p.eq_ignore_ascii_case(end)))
}

#[cfg(test)]
mod tests {
    use super::super::site_tests::{Site, proxied, shared_for};
    use super::super::{ProjectAuthz, current, follow};
    use super::*;

    /// The paths live replay tested, of these requests.
    fn followed(rule: &str, requests: &[(&str, &str)]) -> (Vec<String>, usize) {
        let site = Site::start();
        let shared = shared_for(&site);
        set_follow_if(&shared, rule).unwrap();
        follow::tests::armed(&shared);
        for (id, (method, path)) in (1..).zip(requests) {
            proxied(&shared, &site, method, path, id);
        }
        follow::tests::drain(&shared);
        let port = format!(":{}", site.port);
        let rows = current(&shared).rows.clone();
        let path = |url: &str| url.split_once(&port).unwrap().1.to_string();
        let taken = rows.iter().map(|r| path(&r.url)).collect();
        (taken, follow::status(&shared).filtered)
    }

    #[test]
    fn without_a_rule_the_parts_of_a_page_are_left_out() {
        let seen = [
            ("GET", "/public"),
            ("GET", "/static/app.JS?v=3"),
            ("GET", "/logo.png"),
            ("GET", "/me?next=/a.css"),
            ("GET", "/v1.5/me"),
        ];
        let (taken, left_out) = followed("", &seen);
        assert_eq!(taken, ["/public", "/me?next=/a.css", "/v1.5/me"]);
        assert_eq!(left_out, 2);
    }

    #[test]
    fn a_rule_alone_says_what_is_taken() {
        let seen = [("GET", "/public"), ("GET", "/me"), ("GET", "/me/logo.png")];
        let (taken, left_out) = followed("path matches /^\\/me/", &seen);
        assert_eq!(taken, ["/me", "/me/logo.png"]);
        assert_eq!(left_out, 1);
        // The answer the proxy got counts too.
        let (taken, _) = followed("response.body contains \"hours\"", &seen);
        assert_eq!(taken, ["/public"]);
    }

    #[test]
    fn a_rule_that_cannot_be_read_is_refused_and_the_old_one_stays() {
        let shared = Shared::in_memory();
        let rule = "method == \"GET\"";
        set_follow_if(&shared, &format!(" {rule} ")).unwrap();
        let why = set_follow_if(&shared, "method =").unwrap_err().to_string();
        assert!(
            why.starts_with("the live replay filter: at character"),
            "{why}"
        );
        assert_eq!(current(&shared).follow_if, rule);
        // It is saved, and is worth a save by itself.
        let text = serde_json::to_string(&*current(&shared)).unwrap();
        let back: ProjectAuthz = serde_json::from_str(&text).unwrap();
        assert_eq!(back.follow_if, rule);
        assert!(!back.is_empty());
    }
}
