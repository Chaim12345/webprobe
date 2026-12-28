//! The requests of a crawl that its browser does not report. Obscura follows
//! a redirect inside one request and tells only its end: a form sent to
//! `/address` that leads to `/note` is reported as the form's POST to
//! `/note`. The proxy the browser goes through (crawl_confine.rs) saw each
//! request, so what was left out is put back, and the last request gets the
//! method it was sent with.

use std::sync::Arc;

use super::SeenRequest;
use crate::crawl_confine::{Confine, Redirect};
use crate::crawled_pages::same_address;

/// Most redirects kept for a request the browser has not reported yet.
const MOST_WAITING: usize = 200;

/// What one crawl still has to put back.
pub(crate) struct Redirects {
    proxy: Arc<Confine>,
    /// The browser's reports before this one are done with.
    from: usize,
    waiting: Vec<Redirect>,
}

impl Redirects {
    pub(crate) fn new(proxy: Arc<Confine>) -> Redirects {
        Redirects {
            proxy,
            from: 0,
            waiting: Vec::new(),
        }
    }

    /// Put the requests the browser left out into `seen`.
    pub(crate) fn put_back(&mut self, seen: &mut Vec<SeenRequest>) {
        self.waiting.extend(self.proxy.take_redirects());
        self.waiting = put_back(seen, self.from, std::mem::take(&mut self.waiting));
        let old = self.waiting.len().saturating_sub(MOST_WAITING);
        seen.extend(self.waiting.drain(..old).map(alone));
        self.from = seen.len();
    }

    /// The end of the crawl: also those whose end was never reported.
    pub(crate) fn finish(mut self, seen: &mut Vec<SeenRequest>) {
        self.put_back(seen);
        seen.extend(self.waiting.into_iter().map(alone));
    }
}

/// A request whose end the browser did not tell.
fn alone(redirect: Redirect) -> SeenRequest {
    SeenRequest::unreported(redirect.sent, String::new())
}

/// Put `redirects` into the reports from number `from` on. Returns those that
/// lead to no request reported there.
fn put_back(
    seen: &mut Vec<SeenRequest>,
    from: usize,
    mut redirects: Vec<Redirect>,
) -> Vec<Redirect> {
    let mut left = Vec::new();
    while !redirects.is_empty() {
        let mut chain = vec![redirects.remove(0)];
        let (to, method) = loop {
            let last = &chain[chain.len() - 1];
            let next = redirects
                .iter()
                .position(|r| r.sent.method == last.method && same_address(&r.sent.url, &last.to));
            match next {
                Some(at) => chain.push(redirects.remove(at)),
                None => break (last.to.clone(), last.method.clone()),
            }
        };
        let sent = &chain[0].sent;
        let new = &seen[from.min(seen.len())..];
        let same_body = |r: &SeenRequest| r.body.as_deref().unwrap_or("") == sent.body;
        // A page load is told with the first method, a script's request with
        // the last one, and both with the first body.
        let end = (new.iter().enumerate())
            .filter(|(_, r)| !r.landed && same_address(&r.url, &to))
            .filter(|(_, r)| r.method == method || r.method == sent.method)
            .min_by_key(|(_, r)| (!same_body(r), r.method != sent.method))
            .map(|(at, _)| at);
        // The browser told of the redirect itself.
        let told = (new.iter().enumerate()).any(|(at, r)| {
            Some(at) != end
                && r.method == sent.method
                && same_address(&r.url, &sent.url)
                && same_body(r)
        });
        if told {
            continue;
        }
        let Some(end) = end.map(|at| at + from) else {
            left.extend(chain);
            continue;
        };
        let last = &mut seen[end];
        last.landed = true;
        if sent.method != method {
            last.method = method;
            last.body = None;
            // They were the first request's; the proxy has this one's.
            last.headers.clear();
        }
        let id = last.id.clone();
        let hops = chain
            .into_iter()
            .map(|r| SeenRequest::unreported(r.sent, id.clone()));
        seen.splice(end..end, hops);
    }
    left
}

#[cfg(test)]
mod tests;
