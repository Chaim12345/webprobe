//! The `crawled_pages` tool: what a crawl's browser loaded
//! ([`crate::crawled_pages`]). The list never has a DOM or a picture: they can
//! show a signed-in session's data, so a caller asks for one page's.

use std::sync::Arc;

use serde_json::{Value, json};
use webprobe_support::util;

use crate::crawled_pages::{self, CrawledPage};
use crate::net::Shared;

use super::model::ToolSpec;
use super::suite::{ToolReply, bounded};

pub const NAME: &str = "crawled_pages";

/// The most requests of a page in the list; one page's own answer has all.
const LISTED_REQUESTS: usize = 20;

pub fn spec() -> ToolSpec {
    ToolSpec::new(
        NAME,
        "The pages a crawl loaded, newest first: address, title, how the crawl got there and the requests the page made. With url, that one page with all its requests and the steps to it from the start URL; dom adds its DOM after its scripts ran, picture its picture (JPEG, base64). Both can show a signed-in session's data. Sends nothing.",
        json!({
            "type": "object",
            "properties": {
                "q": {"type": "string", "description": "list only pages whose address or title contains this (case-insensitive)"},
                "offset": {"type": "integer", "description": "pages to skip, default 0"},
                "limit": {"type": "integer", "description": "max pages, default 50, up to 500"},
                "url": {"type": "string", "description": "one page, by its url as the list has it"},
                "dom": {"type": "boolean", "description": "with url: its DOM (default false)"},
                "picture": {"type": "boolean", "description": "with url: its picture (default false)"},
                "max_bytes": {"type": "integer", "description": "bound for the DOM, default 262144"}
            }
        }),
    )
    .reads()
}

pub fn run(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let text = |name: &str| args.get(name).and_then(Value::as_str);
    let flag = |name: &str| args.get(name).and_then(Value::as_bool).unwrap_or(false);
    let number = |name: &str, default: u64| {
        let n = args.get(name).and_then(Value::as_u64).unwrap_or(default);
        usize::try_from(n).unwrap_or(usize::MAX)
    };
    let pages = crawled_pages::all(shared);
    if let Some(url) = text("url") {
        let page = (pages.iter().find(|p| p.url == url))
            .ok_or_else(|| format!("{NAME}: no crawled page has the url {url}"))?;
        let mut out = summary(page, usize::MAX);
        out["steps"] = crawled_pages::way_to(shared, page)
            .into_iter()
            .map(|(way, url)| json!({"way": way, "url": url}))
            .collect();
        if flag("dom") {
            let dom = (page.dom()).ok_or_else(|| missing(page, "DOM"))?;
            out["dom"] = bounded(dom.as_bytes(), number("max_bytes", 262_144));
            out["dom"]["cut_by_crawl"] = page.dom_cut.into();
        }
        if flag("picture") {
            let picture = (page.picture.as_ref()).ok_or_else(|| missing(page, "picture"))?;
            out["image_mime"] = "image/jpeg".into();
            out["image_base64"] = util::b64_encode(picture).into();
        }
        return Ok(out.to_string());
    }
    if flag("dom") || flag("picture") {
        return Err(format!("{NAME}: dom and picture need the url of one page").into());
    }
    let q = text("q").unwrap_or_default().to_lowercase();
    let has = |s: &str| s.to_lowercase().contains(&q);
    let found: Vec<_> = (pages.iter().rev())
        .filter(|p| q.is_empty() || has(&p.url) || has(&p.title))
        .collect();
    let rows: Vec<Value> = (found.iter())
        .skip(number("offset", 0))
        .take(number("limit", 50).min(500))
        .map(|page| summary(page, LISTED_REQUESTS))
        .collect();
    Ok(json!({"total": found.len(), "pages": rows}).to_string())
}

/// Why a page has no DOM or no picture.
fn missing(page: &CrawledPage, what: &str) -> String {
    let why = if page.bodies_dropped {
        "it went to keep the project within its limit"
    } else {
        "a crawl with Chromium keeps one"
    };
    format!("{NAME}: {} has no {what}: {why}", page.url)
}

/// A page without its DOM and picture, with up to `most` of its requests.
fn summary(page: &CrawledPage, most: usize) -> Value {
    json!({
        "url": page.url,
        "asked": page.asked,
        "title": page.title,
        "time": page.at,
        "way": page.way,
        "from": page.from,
        "requests": page.requests.iter().take(most).collect::<Vec<_>>(),
        "requests_total": page.requests.len() + page.more_requests,
        "has_dom": page.has_dom(),
        "has_picture": page.picture.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crawled_pages::{PageRequest, Way, keep};

    fn ask(shared: &Arc<Shared>, args: Value) -> Result<Value, String> {
        let text = run(shared, &args).map_err(|e| e.0)?;
        Ok(serde_json::from_str(&text).unwrap())
    }

    fn crawled() -> Arc<Shared> {
        let shared = Shared::in_memory();
        let mut home = CrawledPage::new("http://shop.test/", "Shop");
        home.way = Way::Start;
        let request = |n| PageRequest {
            method: "GET".into(),
            url: format!("http://shop.test/{n}.js"),
            status: "200".into(),
        };
        home.set_requests((0..30).map(request));
        keep(&shared, home);
        let mut account = CrawledPage::new("http://shop.test/account", "Your account");
        account.from = "http://shop.test/".into();
        account.set_dom("<p>Signed in as Kim</p>", false);
        account.set_picture(vec![0xff, 0xd8, 0xff]);
        keep(&shared, account);
        shared
    }

    #[test]
    fn the_list_has_neither_dom_nor_picture() {
        let shared = crawled();
        let all = ask(&shared, json!({})).unwrap();
        assert_eq!(all["total"], 2);
        assert_eq!(all["pages"][0]["title"], "Your account");
        assert_eq!(all["pages"][0]["has_dom"], true);
        assert!(!all.to_string().contains("Kim"));
        assert!(!all.to_string().contains("image_base64"));
        let home = &all["pages"][1];
        assert_eq!(home["requests"].as_array().unwrap().len(), LISTED_REQUESTS);
        assert_eq!(home["requests_total"], 30);
        let some = ask(&shared, json!({"q": "ACCOUNT"})).unwrap();
        assert_eq!(some["total"], 1);
        let rest = ask(&shared, json!({"offset": 1, "limit": 5})).unwrap();
        assert_eq!(rest["pages"][0]["url"], "http://shop.test/");
        for wanted in ["dom", "picture"] {
            assert!(ask(&shared, json!({wanted: true})).is_err());
        }
    }

    #[test]
    fn one_page_has_what_is_asked_for() {
        let shared = crawled();
        let url = "http://shop.test/account";
        let page = ask(&shared, json!({"url": url})).unwrap();
        assert_eq!(page["steps"][0]["way"], "start");
        assert_eq!(page["steps"][1]["url"], url);
        assert!(page.get("dom").is_none() && page.get("image_base64").is_none());
        let page = ask(&shared, json!({"url": url, "dom": true, "max_bytes": 9})).unwrap();
        assert_eq!(page["dom"]["text"], "<p>Signed");
        assert_eq!(page["dom"]["truncated"], true);
        assert!(page.get("image_base64").is_none());
        let page = ask(&shared, json!({"url": url, "picture": true})).unwrap();
        assert_eq!(page["image_base64"], util::b64_encode(&[0xff, 0xd8, 0xff]));
        let home = ask(&shared, json!({"url": "http://shop.test/"})).unwrap();
        assert_eq!(home["requests"].as_array().unwrap().len(), 30);
        let refused = ask(&shared, json!({"url": "http://shop.test/", "dom": true}));
        assert!(refused.unwrap_err().contains("Chromium"));
        assert!(ask(&shared, json!({"url": "http://other.test/"})).is_err());
    }
}
