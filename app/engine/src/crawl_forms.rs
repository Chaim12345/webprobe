//! What the pages lead to that the browser's crawl did not open (#2206): those
//! an API definition named, those content discovery found, those the crawl
//! without a browser reached further on, and all of them when there is no
//! browser. Their forms are submitted
//! filled in, once with each submit button, and the links not followed yet join the crawl.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use webprobe_crawl::crawl::{further_buttons, signs_in};
use webprobe_crawl::page_forms::{PageForm, page_forms};
use webprobe_support::diagnostics::{Field, Level};
use webprobe_support::util;

use crate::crawl::{CrawlMemory, CrawlScope, crawl_linked, crawl_links, location_id, same_origin};
use crate::crawled_pages::Way;
use crate::net::{HistEntry, Shared};

/// The location of an item, as the run tells items apart.
pub(crate) fn location(e: &HistEntry) -> String {
    location_id(&e.method, e.https, &e.host, e.port, &e.path)
}

/// Whether the answer is a page: HTML, and no redirect.
fn is_page(e: &HistEntry) -> bool {
    !e.status.starts_with('3')
        && e.resp_raw.as_ref().is_some_and(|raw| {
            util::get_header(&util::parse_http(raw).headers, "Content-Type")
                .is_some_and(|kind| kind.to_ascii_lowercase().contains("html"))
        })
}

/// Go on from the \`items\` that the crawl of \`start\` brought, and add what is
/// found to them. Nobody followed the links of those from \`unfollowed\` on. A
/// page the browser \`opened\` had its forms submitted there, and what the run
/// has \`audited\` is not requested again. Returns the pages whose links were
/// followed.
pub(crate) fn follow_pages(
    shared: &Arc<Shared>,
    start: &str,
    items: &mut Vec<HistEntry>,
    unfollowed: usize,
    opened: &BTreeSet<String>,
    audited: &BTreeSet<String>,
    memory: &mut CrawlMemory,
) -> BTreeSet<String> {
    let origin = crate::net::origin_key(start);
    let limits = memory.limits(shared);
    let started = std::time::Instant::now();
    let scope = CrawlScope::of(shared, start);
    let mut have: BTreeSet<String> = items.iter().map(location).collect();
    let mut expanded = BTreeSet::new();
    let ends = |items: usize| {
        shared.scan.run().stop.load(Ordering::SeqCst)
            || limits.exhausted(started, items)
            || items >= limits.max_locations
    };
    let before = items.len();
    let mut submitted = 0u64;
    // The items to look at for forms, and those whose links wait.
    let mut pages: Vec<usize> = (0..items.len())
        .filter(|i| *i >= unfollowed || !opened.contains(&location(&items[*i])))
        .collect();
    let mut linking: Vec<usize> = (unfollowed..items.len()).collect();
    for _ in 0..limits.max_depth {
        let first_new = items.len();
        for i in std::mem::take(&mut pages) {
            let page = &items[i];
            if !limits.submit_forms
                || !is_page(page)
                || !same_origin(&url_of(page, &page.path), &origin)
            {
                continue;
            }
            let at = url_of(page, &page.path);
            let forms = (page.resp_raw.as_ref())
                .map(|resp| page_forms(&origin, &page.path, resp))
                .unwrap_or_default();
            for form in forms {
                if ends(items.len()) {
                    break;
                }
                let action = &form.spec.action;
                if !same_origin(action, &origin)
                    || !scope.follows(action)
                    || !limits.login_failures && signs_in(&form.spec)
                {
                    continue;
                }
                let Some((target, raw)) = form.request(&origin, &at) else {
                    continue;
                };
                let (https, host, port) = {
                    let e = &items[i];
                    (e.https, e.host.clone(), e.port)
                };
                let id = location_id(&form.spec.method, https, &host, port, &target);
                if audited.contains(&id) || !have.insert(id) {
                    continue;
                }
                let signed_out = starts_session(&form) && for_visitors(shared, &items[i], &form);
                let send = |raw: &[u8]| {
                    if signed_out {
                        crate::crawl::fetch_signed_out(shared, https, raw)
                    } else {
                        crate::crawl::fetch_operation(shared, https, raw)
                    }
                };
                let answer = send(&raw);
                if let Ok(answer) = answer {
                    // #2259: how far from the start its answer is.
                    let method = &form.spec.method;
                    crate::site_graph::reached(shared, &at, method, action, Way::Form);
                    let to = url_of(&answer, &answer.path);
                    crate::form_paths::led_to(shared, &items[i], &answer.method, &to);
                    submitted += 1;
                    items.push(answer);
                }
                for button in further_buttons(&form.spec) {
                    if ends(items.len()) {
                        break;
                    }
                    let Some((target, raw)) = form.request_with(&origin, &at, button) else {
                        continue;
                    };
                    have.insert(location_id(&form.spec.method, https, &host, port, &target));
                    if let Ok(answer) = send(&raw) {
                        let to = url_of(&answer, &answer.path);
                        crate::form_paths::led_to(shared, &items[i], &answer.method, &to);
                        submitted += 1;
                        items.push(answer);
                    }
                }
            }
        }
        linking.extend(first_new..items.len());
        let mut links = Vec::new();
        for i in std::mem::take(&mut linking) {
            let page = &items[i];
            let Some(resp) = &page.resp_raw else { continue };
            expanded.insert(location(page));
            let from = url_of(page, &page.path);
            let moved_on = page.status.starts_with('3');
            for link in crawl_links(&origin, &page.path, resp) {
                let id = location_id("GET", page.https, &page.host, page.port, &link);
                let new = !audited.contains(&id) && have.insert(id);
                // Where a form leads, or what only its answer shows.
                if page.method != "GET" && (new || moved_on) {
                    let to = url_of(page, &link);
                    crate::form_paths::led_to(shared, page, "GET", &to);
                }
                if new {
                    links.push((link, from.clone()));
                }
            }
        }
        if !links.is_empty() && !ends(items.len()) {
            let (found, followed) = crawl_linked(shared, start, Way::Link, &links, memory);
            expanded.extend(followed);
            have.extend(found.iter().map(location));
            items.extend(found);
        }
        if items.len() == first_new || ends(items.len()) {
            break;
        }
        pages = (first_new..items.len()).collect();
    }
    scope.report();
    if items.len() > before {
        shared.event(
            Level::Info,
            "crawl.unopened_pages.followed",
            "Went on from pages the browser did not open",
            &[
                Field::Count("forms_submitted", submitted),
                Field::Count("items", (items.len() - before) as u64),
            ],
        );
    }
    expanded
}

/// Whether a form may be one to log in or sign up with.
fn starts_session(form: &PageForm) -> bool {
    (form.spec.fields.iter()).any(|f| f.kind.eq_ignore_ascii_case("password"))
}

/// Whether a scan with a session finds `form` on `page` without it too. What
/// such a form logs in or signs up would take the place of that session, so it
/// is sent without; one to change a password is not for visitors.
fn for_visitors(shared: &Arc<Shared>, page: &HistEntry, form: &PageForm) -> bool {
    if !crate::crawl_login::has_session(shared) {
        return false;
    }
    let url = url_of(page, "");
    let raw = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
        page.path,
        url.split_once("://").map_or(url.as_str(), |(_, host)| host),
    );
    let names = |form: &PageForm| -> Vec<String> {
        form.spec.fields.iter().map(|f| f.name.clone()).collect()
    };
    crate::crawl::fetch_signed_out(shared, page.https, raw.as_bytes()).is_ok_and(|answer| {
        is_page(&answer)
            && (answer.resp_raw.as_ref()).is_some_and(|resp| {
                (page_forms(&url, &page.path, resp).iter())
                    .any(|f| f.spec.action == form.spec.action && names(f) == names(form))
            })
    })
}

pub(crate) fn url_of(e: &HistEntry, path: &str) -> String {
    let service = webprobe_support::ext::HttpService::new(&e.host, e.port, e.https);
    format!("{}{path}", service.origin())
}
