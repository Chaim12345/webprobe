//! The Locator's kinds of search over a project, and its watch.

use super::watch::{self, Heads};
use super::*;
use std::sync::atomic::AtomicU64;

const HTML: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
const ORIGIN: &str = "http://app.local";

fn page(id: u64, path: &str, body: &str) -> HistEntry {
    HistEntry {
        id,
        method: "GET".into(),
        host: "app.local".into(),
        port: 80,
        path: path.into(),
        status: "200".into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: app.local\r\n\r\n")
            .into_bytes()
            .into(),
        resp_raw: Some(format!("{HTML}{body}").into_bytes().into()),
        ..Default::default()
    }
}

fn options(kind: SearchKind, text: &str) -> SearchOptions {
    SearchOptions {
        kind,
        ..SearchOptions::text(text)
    }
}

/// (URL, finding) of each hit.
fn found(shared: &Shared, opts: &SearchOptions) -> Vec<(String, String)> {
    let (hits, _) = search_all(shared, opts).unwrap();
    hits.into_iter().map(|h| (h.url, h.excerpt)).collect()
}

fn row(path: &str, text: &str) -> (String, String) {
    (format!("{ORIGIN}{path}"), text.into())
}

fn project(pages: &[(&str, &str)]) -> Arc<Shared> {
    let shared = Shared::in_memory();
    for (n, (path, body)) in pages.iter().enumerate() {
        shared.history.push(page(n as u64 + 1, path, body));
    }
    shared
}

fn references(pages: &[(&str, &str)], to: &str) -> Vec<(String, String)> {
    found(&project(pages), &options(SearchKind::References, to))
}

#[test]
fn comments_and_scripts_are_listed_with_and_without_a_term() {
    let shared = project(&[
        (
            "/p",
            "<!-- one --><!-- two --><script src=\"/a.js\"></script>",
        ),
        ("/p", "<!-- one --><p>loaded again</p>"),
        ("/q", "nothing"),
    ]);
    let comments = |text| found(&shared, &options(SearchKind::Comments, text));
    assert_eq!(
        comments(""),
        [row("/p", "<!-- one -->"), row("/p", "<!-- two -->")]
    );
    assert_eq!(comments("TWO"), [row("/p", "<!-- two -->")]);
    assert_eq!(
        found(&shared, &options(SearchKind::Scripts, "")),
        [row("/p", "<script src=\"/a.js\">")]
    );
}

#[test]
fn a_reference_is_found_in_every_answer_of_a_url() {
    // Only the second answer of /p has it.
    let found = references(
        &[("/p", "none"), ("/p", "<a href=\"/admin\">a</a>")],
        "/admin",
    );
    assert_eq!(found, [row("/p", "/admin")]);
}

#[test]
fn a_reference_names_the_address_and_not_one_like_it() {
    let pages = [
        ("/1", "<a href=\"/admin2\">x</a>"),
        (
            "/2",
            "see http://app.local/admin-old and http://app.local/admin.css",
        ),
        ("/3", "<script>go('/admin_x')</script>"),
        ("/4", "see http://app.local/admin."),
        ("/5", "<a href=\"/admin/users\">x</a>"),
        ("/6", "<script>go('/admin?tab=1')</script>"),
    ];
    let urls: Vec<String> = references(&pages, "http://app.local/admin")
        .into_iter()
        .map(|(url, _)| url)
        .collect();
    assert_eq!(urls, ["/4", "/5", "/6"].map(|p| format!("{ORIGIN}{p}")));
}

#[test]
fn references_resolve_relative_links() {
    let pages = [
        (
            "/",
            "<a href=\"admin/\">admin/</a><a href=\"login.php\">l</a>",
        ),
        ("/x", "<a href=\"../other\">o</a>"),
    ];
    assert_eq!(
        references(&pages, "http://app.local/admin/"),
        [row("/", "/admin/")]
    );
    assert_eq!(
        references(&pages, "http://app.local/").len(),
        2,
        "the whole host: both pages link inside it"
    );
}

#[test]
fn another_site_refers_to_an_address_by_its_whole_name_only() {
    let shared = project(&[("/index", "<a href=\"/admin/panel\">x</a>")]);
    let other = |id, body| HistEntry {
        host: "other.local".into(),
        ..page(id, "/", body)
    };
    shared
        .history
        .push(other(2, "see http://app.local/admin/panel now"));
    shared
        .history
        .push(other(3, "<a href=\"/admin/panel\">own</a>"));
    let to = |text| found(&shared, &options(SearchKind::References, text));
    let there = ("http://other.local/".to_string(), "//app.local/admin/panel");
    assert_eq!(
        to("app.local/admin/panel"),
        [
            row("/index", "/admin/panel"),
            (there.0.clone(), there.1.to_string())
        ]
    );
    assert_eq!(to("/admin/panel").len(), 2, "each site's own page");
    let no_address = search_all(&shared, &options(SearchKind::References, "two words"));
    assert_eq!(no_address.unwrap_err(), SearchError::NoAddress);
}

#[test]
fn a_parameter_is_found_by_name_or_value_as_sent_or_decoded() {
    let shared = project(&[("/p?token=a%2Fb&x=token", ""), ("/q?user=ann", "")]);
    let texts = |opts: &SearchOptions| -> Vec<String> {
        let (hits, _) = search_all(&shared, opts).unwrap();
        hits.into_iter().map(|h| h.excerpt).collect()
    };
    let mut opts = options(SearchKind::Parameters, "token");
    assert_eq!(texts(&opts), ["token=a%2Fb", "x=token"]);
    opts.in_values = false;
    assert_eq!(texts(&opts), ["token=a%2Fb"]);
    (opts.in_names, opts.in_values) = (false, true);
    assert_eq!(texts(&opts), ["x=token"]);
    for text in ["a/b", "a%2fb", "token=a/b"] {
        let opts = options(SearchKind::Parameters, text);
        assert_eq!(texts(&opts), ["token=a%2Fb"], "{text}");
    }
    assert_eq!(
        texts(&options(SearchKind::Parameters, "user=ann")),
        ["user=ann"]
    );
    (opts.in_names, opts.in_values) = (false, false);
    assert_eq!(
        search_all(&shared, &opts).unwrap_err(),
        SearchError::NoLocation
    );
}

#[test]
fn a_search_can_be_kept_below_an_address() {
    let shared = project(&[("/a/1", "needle"), ("/b/1", "needle <!-- c -->")]);
    let mut opts = SearchOptions::text("needle");
    opts.below = Address::parse("app.local/a");
    assert_eq!(found(&shared, &opts).len(), 1);
    opts.below = Address::parse("other.local");
    assert!(found(&shared, &opts).is_empty());
    let mut opts = options(SearchKind::Comments, "");
    opts.below = Address::parse("http://app.local/a/");
    assert!(found(&shared, &opts).is_empty());
}

#[test]
fn a_crawled_page_is_listed_once() {
    let shared = Shared::in_memory();
    let body = "<!-- here --> needle";
    // The crawl's request in the history, and its page in the site map.
    shared.history.push(HistEntry {
        source: HistSource::Crawler,
        ..page(1, "/both", body)
    });
    shared.crawl.items.push(page(2, "/both", body));
    shared.crawl.items.push(page(3, "/only", body));
    for opts in [
        SearchOptions::text("needle"),
        options(SearchKind::Comments, ""),
    ] {
        let (hits, _) = search_all(&shared, &opts).unwrap();
        let listed: Vec<_> = hits.iter().map(|h| (h.source, h.id)).collect();
        assert_eq!(
            listed,
            [(SearchSource::Proxy, 1), (SearchSource::SiteMap, 3)]
        );
        assert_eq!(hit_entry(&shared, &hits[1]).unwrap().path, "/only");
    }
}

#[test]
fn the_scanners_own_requests_have_no_parameters_of_the_site() {
    let shared = Shared::in_memory();
    shared.history.push(HistEntry {
        source: HistSource::Scanner,
        ..page(1, "/p?id=payload", "")
    });
    let mut opts = options(SearchKind::Parameters, "id");
    assert!(found(&shared, &opts).is_empty());
    opts.history_source = Some(HistSource::Scanner);
    assert_eq!(found(&shared, &opts).len(), 1);
    assert_eq!(found(&shared, &SearchOptions::text("payload")).len(), 1);
}

// -------------------------------------------------------------------- watch

/// A finished search, ready to be watched, and the ids it found.
fn kept(shared: &Arc<Shared>, opts: SearchOptions) -> (Kept, Vec<u64>) {
    let mut job = start(shared, opts).unwrap();
    job.wait().unwrap().unwrap();
    let ids = job.take_hits().iter().map(|h| h.id).collect();
    (job.take_kept().unwrap(), ids)
}

fn look(kept: &mut Kept, shared: &Shared) -> (Vec<u64>, Vec<SearchSource>) {
    let found = kept.look(shared, &ScopeRules::default(), &SearchProgress::default());
    (found.hits.iter().map(|h| h.id).collect(), found.emptied)
}

#[test]
fn a_watch_finds_only_what_is_new() {
    let shared = project(&[("/1", "needle"), ("/2", "hay")]);
    let (mut kept, first) = kept(&shared, SearchOptions::text("needle"));
    assert_eq!(first, [1]);
    assert_eq!(look(&mut kept, &shared), (vec![], vec![]));
    shared.history.push(page(3, "/3", "needle"));
    shared.history.push(page(4, "/4", "hay"));
    shared.crawl.items.push(page(5, "/5", "needle"));
    shared.ws.history.push(crate::net::WsEntry {
        id: 0,
        ts: 0,
        host: "app.local".into(),
        direction: "server -> client".into(),
        opcode: "text".into(),
        payload: b"needle".as_slice().into(),
        socket: 1,
    });
    let message = shared.ws.history.oldest().unwrap();
    assert_eq!(look(&mut kept, &shared).0, [3, 5, message]);
    assert!(look(&mut kept, &shared).0.is_empty());
}

/// Rows added while the first search reads are found by it or by the watch,
/// and not by both.
#[test]
fn nothing_falls_between_a_search_and_its_watch() {
    let shared = Shared::in_memory();
    let ids = AtomicU64::new(1);
    let add = || {
        let id = ids.fetch_add(1, Ordering::SeqCst);
        shared.history.push(page(id, &format!("/{id}"), "needle"));
    };
    (0..500).for_each(|_| add());
    let (mut kept, mut all) = std::thread::scope(|threads| {
        let adding = threads.spawn(|| (0..500).for_each(|_| add()));
        let result = kept(&shared, SearchOptions::text("needle"));
        adding.join().unwrap();
        result
    });
    all.extend(look(&mut kept, &shared).0);
    all.sort_unstable();
    assert_eq!(all, (1..=1_000).collect::<Vec<u64>>());
}

#[test]
fn deleted_rows_bring_nothing_back_and_hide_nothing() {
    let shared = project(&[("/1", "needle"), ("/2", "needle"), ("/3", "needle")]);
    let (mut kept, _) = kept(&shared, SearchOptions::text("needle"));
    shared.history.retain(|row| row.id != 1);
    assert_eq!(look(&mut kept, &shared), (vec![], vec![]));
    shared.history.retain(|row| row.id != 2);
    shared.history.push(page(4, "/4", "needle"));
    assert_eq!(look(&mut kept, &shared), (vec![4], vec![]));
}

/// A row has the number its exchange began with, and is added when it ends.
#[test]
fn an_answer_that_took_long_is_new_to_a_watch() {
    let shared = project(&[]);
    let rows = (2..=10_000).map(|id| HistEntry {
        id,
        ..Default::default()
    });
    shared.history.extend(rows);
    let (mut kept, _) = kept(&shared, SearchOptions::text("needle"));
    shared.history.push(page(1, "/slow", "needle"));
    assert_eq!(look(&mut kept, &shared).0, [1]);
    shared.history.retain(|row| row.id != 5_000);
    assert!(look(&mut kept, &shared).0.is_empty(), "listed once");
}

#[test]
fn a_deleted_row_does_not_hide_the_same_finding_in_another() {
    let shared = project(&[("/1", "<!-- c -->"), ("/2", "")]);
    let (mut kept, first) = kept(&shared, options(SearchKind::Comments, ""));
    assert_eq!(first, [1]);
    shared.history.retain(|row| row.id != 1);
    look(&mut kept, &shared);
    shared.history.push(page(3, "/1", "<!-- c -->"));
    assert_eq!(look(&mut kept, &shared), (vec![3], vec![]));
    // Row 4 was there already, and was left out for row 3.
    shared.history.push(page(4, "/1", "<!-- c -->"));
    assert!(look(&mut kept, &shared).0.is_empty());
    shared.history.retain(|row| row.id != 3);
    let both = vec![SearchSource::Proxy, SearchSource::SiteMap];
    assert_eq!(look(&mut kept, &shared), (vec![4], both));
    // Both in one look: the old row goes and a new one comes.
    shared.history.retain(|row| row.id != 4);
    shared.history.push(page(5, "/1", "<!-- c -->"));
    assert_eq!(look(&mut kept, &shared).0, [5]);
    assert!(look(&mut kept, &shared).0.is_empty());
}

#[test]
fn a_page_that_is_still_in_the_site_map_stays_when_the_history_is_cleared() {
    for (kind, text) in [(SearchKind::Text, "needle"), (SearchKind::Comments, "")] {
        let shared = project(&[("/1", "<!-- needle -->")]);
        shared.crawl.items.push(page(9, "/1", "<!-- needle -->"));
        let (mut kept, first) = kept(&shared, options(kind, text));
        assert_eq!(first, [1], "listed once");
        shared.history.clear();
        assert_eq!(look(&mut kept, &shared).0, [9]);
    }
}

/// "Clear history" gives the ids out again: a new row is not taken for the
/// old one.
#[test]
fn a_watch_goes_on_after_the_history_was_cleared() {
    let shared = project(&[("/1", "<!-- c -->"), ("/2", "")]);
    shared.crawl.items.push(page(9, "/crawled", "<!-- c -->"));
    let (mut kept, _) = kept(&shared, options(SearchKind::Comments, ""));
    shared.history.clear();
    assert_eq!(
        look(&mut kept, &shared),
        (vec![], vec![SearchSource::Proxy])
    );
    shared.history.push(page(1, "/1", "<!-- c -->"));
    assert_eq!(look(&mut kept, &shared), (vec![1], vec![]));
}

#[test]
fn a_watch_keeps_no_more_than_its_limit() {
    let shared = project(&[("/1", "needle"), ("/2", "needle")]);
    let opts = SearchOptions {
        max_hits: 3,
        ..SearchOptions::text("needle")
    };
    let (mut kept, _) = kept(&shared, opts);
    assert!(!kept.is_full());
    for id in 3..=5 {
        shared.history.push(page(id, &format!("/{id}"), "needle"));
    }
    assert_eq!(look(&mut kept, &shared).0, [3]);
    assert!(kept.is_full());
    shared.history.clear();
    look(&mut kept, &shared);
    assert!(!kept.is_full(), "there is room again");
}

#[test]
fn a_cancelled_search_is_not_finished_by_its_watch() {
    let shared = project(&[("/1", "needle"), ("/2", "needle")]);
    let query = Query::new(SearchOptions::text("needle")).unwrap();
    let (summary, mut kept) = run(
        &shared,
        query,
        &ScopeRules::default(),
        &SearchProgress::default(),
        &mut |_| false,
    );
    assert!(summary.cancelled);
    assert!(look(&mut kept, &shared).0.is_empty());
    shared.history.push(page(3, "/3", "needle"));
    assert_eq!(look(&mut kept, &shared).0, [3]);
}

#[test]
fn one_pass_looks_for_every_search_and_wakes_the_front_end() {
    let shared = project(&[]);
    let (one, _) = kept(&shared, SearchOptions::text("one"));
    let (two, _) = kept(&shared, SearchOptions::text("two"));
    let before = Heads::of(&shared);
    assert_eq!(before, Heads::of(&shared));
    shared.history.push(page(1, "/1", "one"));
    shared.history.push(page(2, "/2", "two"));
    assert_ne!(before, Heads::of(&shared));
    let (told, woken) = std::sync::mpsc::channel();
    let told = Mutex::new(told);
    shared.set_waker(Arc::new(move || {
        let _ = told.lock().send(());
    }));
    let pass = watch::pass(&shared, vec![(7, one), (8, two)]);
    woken
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("the front end is woken");
    let news = pass.take().unwrap();
    let found: Vec<_> = news.iter().map(|n| (n.of, n.hits[0].id)).collect();
    assert_eq!(found, [(7, 1), (8, 2)]);
}
