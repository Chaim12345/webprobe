//! The Locator tab: searches of what is in the project's items, side by side,
//! and those that are watched. Owned as one value of `App`. The searching
//! itself is the engine's (`webprobe_core::search`) and runs on a worker;
//! this holds what the tab shows of it.

use crate::*;
use webprobe_core::search::watch::{Heads, News, Pass};
use webprobe_core::search::{
    Address, Kept, SearchHit, SearchJob, SearchKind, SearchOptions, SearchSource, SearchSummary,
    SearchTools,
};

/// Results kept for the table of one search. A term as common as "HTTP"
/// matches every item; past this many the search stops and says so.
pub const MAX_RESULTS: usize = 50_000;
/// Searches side by side, and so the most that can be watched.
pub const MAX_SEARCHES: usize = 20;

/// One search: its term, options, results and the message selected.
pub struct SearchView {
    /// Tells it from the others for as long as the program runs.
    pub number: u64,
    pub query: String,
    /// The address to stay below, as typed; empty for the whole project.
    pub below: String,
    /// Everything but the term and the address.
    pub opts: SearchOptions,
    /// The search in flight, until its outcome has been taken.
    pub job: Option<SearchJob>,
    /// Hits in the order the search found them.
    pub results: Vec<SearchHit>,
    /// Row order of the table: indices into `results`, sorted when a column
    /// is, and the sort it was built for.
    pub order: Vec<usize>,
    pub order_key: (usize, bool, usize),
    /// How the last search ended; `None` before the first and while one
    /// runs.
    pub summary: Option<SearchSummary>,
    /// Items searched and to search, as last read from the job.
    pub progress: (usize, usize),
    /// How much of the project file was read, in percent, while it is.
    pub reading_file: Option<usize>,
    /// Why the search did not start (an invalid regular expression).
    pub error: Option<String>,
    /// The literal term of the search shown and whether it matched case:
    /// the panes highlight it in the selected message. `None` for a regex
    /// or negative search, which the panes' own search cannot show.
    pub term: Option<(String, bool)>,
    /// What the search shown looks for: `opts` may have been changed since.
    pub shown_kind: SearchKind,
    /// Whether it goes on with new items when it has ended.
    pub watch: bool,
    /// It is watched and its project was replaced: search the new one.
    again: bool,
    /// The ended search, to go on with; not while a look is under way.
    kept: Option<Kept>,
    /// Matches the watch found that were not looked at yet.
    pub fresh: usize,
    /// The selected hit (an index into `results`) and its message.
    pub sel: Option<usize>,
    pub sel_entry: Option<net::HistEntry>,
    pub table: table::TableState,
    pub req_pane: msgpane::PaneState,
    pub resp_pane: msgpane::PaneState,
    pub export: crate::search_export::ExportView,
}

impl Default for SearchView {
    fn default() -> Self {
        SearchView {
            number: 0,
            query: String::new(),
            below: String::new(),
            opts: SearchOptions {
                max_hits: MAX_RESULTS,
                ..Default::default()
            },
            job: None,
            results: Vec::new(),
            order: Vec::new(),
            order_key: (usize::MAX, false, 0),
            summary: None,
            progress: (0, 0),
            reading_file: None,
            error: None,
            term: None,
            shown_kind: SearchKind::Text,
            watch: false,
            again: false,
            kept: None,
            fresh: 0,
            sel: None,
            sel_entry: None,
            table: table::TableState::sorted(),
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
            export: Default::default(),
        }
    }
}

impl SearchView {
    pub fn is_running(&self) -> bool {
        self.job.is_some()
    }

    /// Whether nothing was typed or searched in it yet.
    fn is_blank(&self) -> bool {
        self.query.is_empty()
            && self.below.is_empty()
            && !self.is_running()
            && self.summary.is_none()
    }

    /// Whether a watch has found as many as it keeps.
    pub fn is_full(&self) -> bool {
        self.results.len() >= MAX_RESULTS
    }

    /// Its name among the others.
    pub fn title(&self) -> String {
        let what = match (self.query.is_empty(), self.below.is_empty()) {
            (false, _) => &self.query,
            (true, false) => &self.below,
            (true, true) => return self.opts.kind.label().to_string(),
        };
        let short: String = what.chars().take(24).collect();
        let cut = if short.len() < what.len() {
            "\u{2026}"
        } else {
            ""
        };
        format!("{}: {short}{cut}", self.opts.kind.label())
    }

    /// Drop the results and stop a running search (a project was opened:
    /// the hits point into the old history).
    pub fn clear_results(&mut self) {
        self.job = None;
        self.kept = None;
        self.again = false;
        self.fresh = 0;
        self.results.clear();
        self.order.clear();
        self.order_key = (usize::MAX, false, 0);
        self.summary = None;
        self.progress = (0, 0);
        self.reading_file = None;
        self.error = None;
        self.term = None;
        self.sel = None;
        self.sel_entry = None;
    }

    /// Start the search with the chosen options on a worker and return at
    /// once; [`Self::poll`] collects what it finds.
    pub fn start(&mut self, shared: &Arc<net::Shared>) {
        self.clear_results();
        let below = match self.below.trim() {
            "" => None,
            text => match Address::parse(text) {
                Some(address) => Some(address),
                None => {
                    self.error =
                        Some("Where: enter an address, such as https://host/path or host".into());
                    return;
                }
            },
        };
        let kind = self.opts.kind;
        let opts = SearchOptions {
            text: self.query.clone(),
            below,
            negative_match: self.opts.negative_match && kind == SearchKind::Text,
            ..self.opts.clone()
        };
        let term = (kind == SearchKind::Text && !opts.regex && !opts.negative_match)
            .then(|| (opts.text.clone(), opts.case_sensitive));
        match webprobe_core::search::start(shared, opts) {
            Ok(job) => {
                self.job = Some(job);
                self.term = term;
                self.shown_kind = kind;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Stop the running search; what it found stays.
    pub fn cancel(&mut self) {
        if let Some(job) = &self.job {
            job.cancel();
        }
    }

    /// Take what the worker has found since the last frame. Never blocks
    /// on the search.
    pub fn poll(&mut self) {
        let Some(job) = &self.job else { return };
        // The outcome is read before the hits: once it is set the worker
        // adds no more, so the hits taken after it are the last.
        let outcome = job.outcome();
        self.results.extend(job.take_hits());
        self.progress = (job.progress().searched(), job.progress().total());
        self.reading_file = job.progress().reading_file();
        if let Some(outcome) = outcome {
            match outcome {
                Ok(summary) => self.summary = Some(summary),
                Err(e) => self.error = Some(e.to_string()),
            }
            self.kept = job.take_kept();
            self.job = None;
        }
    }

    /// Take what the watch found. Returns how many matches are new to the
    /// user: not those of a project that was just opened.
    fn add_news(&mut self, news: News) -> usize {
        let replaced = !news.emptied.is_empty();
        let mut selected = None;
        if replaced {
            selected = self.sel.and_then(|at| self.results.get(at)).cloned();
            self.results
                .retain(|hit| !news.emptied.contains(&hit.source));
            self.order.clear();
            self.order_key = (usize::MAX, false, 0);
            self.sel = None;
        }
        let new = if replaced { 0 } else { news.hits.len() };
        self.results.extend(news.hits);
        if replaced {
            // A hit that is listed again stays selected.
            self.sel = selected.and_then(|hit| self.results.iter().position(|h| *h == hit));
            if self.sel.is_none() {
                self.sel_entry = None;
            }
        }
        self.kept = Some(news.kept);
        self.fresh += new;
        new
    }

    /// What the panes mark in the message of `hit`.
    fn marked(&self, hit: &SearchHit) -> Option<(String, bool)> {
        if self.shown_kind == SearchKind::Text {
            return self.term.clone();
        }
        // The finding itself, by its first line.
        let line = hit.excerpt.lines().next().unwrap_or_default();
        let line: String = line.chars().take(200).collect();
        (!line.is_empty()).then_some((line, true))
    }

    /// Select the hit at `at` and load its message for the panes.
    pub fn select(&mut self, shared: &net::Shared, at: usize) {
        let Some(hit) = self.results.get(at) else {
            return;
        };
        let marked = self.marked(hit);
        self.sel = Some(at);
        self.sel_entry = webprobe_core::search::hit_entry(shared, hit);
        if let Some((term, case_sensitive)) = marked {
            for pane in [&mut self.req_pane, &mut self.resp_pane] {
                pane.search = term.clone();
                pane.case_sensitive = case_sensitive;
                pane.cur = 0;
            }
        }
    }

    /// The results as text, one line each: URL, then what was found.
    pub fn as_text(&self) -> String {
        let line = |at: &usize| {
            let hit = self.results.get(*at)?;
            Some(format!("{}\t{}", hit.url, one_line(&hit.excerpt)))
        };
        let lines: Vec<String> = self.order.iter().filter_map(line).collect();
        lines.join("\n")
    }
}

/// A finding on one line.
pub fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The Locator's searches. It is used as the search in front
/// (`locator.query`, `locator.start()`); the rest is about all of them.
pub struct Locator {
    /// Never empty.
    pub searches: Vec<SearchView>,
    pub current: usize,
    /// The number the next search gets.
    next: u64,
    /// Where the lists ended when the watches last looked.
    looked: Option<Heads>,
    /// The look under way, and the searches it is for.
    pass: Option<(Pass, Vec<u64>)>,
    /// When matches were found that the user has not seen, in the clock of
    /// the frames.
    news_at: Option<f64>,
}

impl Default for Locator {
    fn default() -> Self {
        Locator {
            searches: vec![SearchView::default()],
            current: 0,
            next: 1,
            looked: None,
            pass: None,
            news_at: None,
        }
    }
}

impl std::ops::Deref for Locator {
    type Target = SearchView;
    fn deref(&self) -> &SearchView {
        &self.searches[self.current]
    }
}

impl std::ops::DerefMut for Locator {
    fn deref_mut(&mut self) -> &mut SearchView {
        &mut self.searches[self.current]
    }
}

/// How often the tab's name flashes, and how long each time.
const FLASHES: u32 = 4;
const FLASH_S: f64 = 0.35;

impl Locator {
    /// Go to an unused search, a new one if need be. False when there are as
    /// many as there can be and all are in use.
    pub fn open_blank(&mut self) -> bool {
        if self.is_blank() {
            return true;
        }
        if let Some(blank) = self.searches.iter().position(SearchView::is_blank) {
            self.current = blank;
            return true;
        }
        if self.searches.len() >= MAX_SEARCHES {
            return false;
        }
        self.searches.push(SearchView {
            number: self.next,
            ..Default::default()
        });
        self.next += 1;
        self.current = self.searches.len() - 1;
        true
    }

    /// Search for `query` below `below` in a search of its own.
    pub fn find(
        &mut self,
        shared: &Arc<net::Shared>,
        kind: SearchKind,
        query: String,
        below: String,
    ) {
        if !self.open_blank() {
            feedback::toast(
                feedback::Level::Warn,
                format!("The Locator has {MAX_SEARCHES} searches: close one first"),
            );
            return;
        }
        self.opts = SearchView::default().opts;
        self.opts.kind = kind;
        self.query = query;
        self.below = below;
        self.start(shared);
    }

    /// Close the search at `at`; the last one is emptied instead.
    pub fn close(&mut self, at: usize) {
        if at >= self.searches.len() {
            return;
        }
        self.searches.remove(at);
        if self.searches.is_empty() {
            self.searches.push(SearchView {
                number: self.next,
                ..Default::default()
            });
            self.next += 1;
        }
        if self.current > at || self.current == self.searches.len() {
            self.current -= 1;
        }
    }

    /// Watch the search in front, or stop watching it.
    pub fn set_watch(&mut self, on: bool) {
        self.watch = on;
        // It may have missed what others have looked at.
        self.looked = None;
    }

    /// Another project is opened: no result is of its items. What is watched
    /// is searched for again.
    pub fn project_changed(&mut self) {
        self.pass = None;
        self.looked = None;
        self.news_at = None;
        for search in &mut self.searches {
            let again = search.watch && (search.is_running() || search.summary.is_some());
            search.clear_results();
            search.again = again;
        }
    }

    /// Once a frame, whatever tab is shown: take what was found, and look
    /// for more when something was added. `in_front` says whether the tab is
    /// the one shown. It costs nothing while nothing is searched or watched.
    pub fn frame(&mut self, shared: &Arc<net::Shared>, in_front: bool, now: f64) {
        for search in &mut self.searches {
            search.poll();
        }
        if let Some(news) = self.pass.as_ref().and_then(|(pass, _)| pass.take()) {
            let asked = self.pass.take().map(|(_, asked)| asked);
            self.lost(&asked.unwrap_or_default(), &news);
            let mut new = 0;
            for news in news {
                // One that was closed or started again has no use for them.
                let of = |s: &&mut SearchView| s.number == news.of && !s.is_running();
                if let Some(search) = self.searches.iter_mut().find(of)
                    && search.kept.is_none()
                    && search.summary.is_some()
                {
                    new += search.add_news(news);
                }
            }
            if new > 0 {
                self.news_at.get_or_insert(now);
            }
        }
        if in_front {
            self.news_at = None;
            self.fresh = 0;
        }
        if self.pass.is_some() || !self.searches.iter().any(|s| s.watch) {
            return;
        }
        for search in self.searches.iter_mut().filter(|s| s.again) {
            search.start(shared);
        }
        let ready = |s: &SearchView| s.watch && s.kept.is_some();
        if !self.searches.iter().any(ready) {
            return;
        }
        let heads = Heads::of(shared);
        if self.looked == Some(heads) {
            return;
        }
        self.looked = Some(heads);
        let watched: Vec<(u64, Kept)> = (self.searches.iter_mut())
            .filter(|s| s.watch)
            .filter_map(|s| Some((s.number, s.kept.take()?)))
            .collect();
        let asked = watched.iter().map(|(number, _)| *number).collect();
        let pass = webprobe_core::search::watch::pass(shared, watched);
        self.pass = Some((pass, asked));
    }

    /// The searches that a look was `asked` for and that did not come back
    /// from it, because it failed: they say so and are watched no more.
    fn lost(&mut self, asked: &[u64], news: &[News]) {
        for search in &mut self.searches {
            let came_back = news.iter().any(|news| news.of == search.number);
            let gone = search.kept.is_none() && search.summary.is_some();
            if asked.contains(&search.number) && !came_back && gone {
                search.watch = false;
                search.error =
                    Some("The watch failed and has stopped: click Go to search again".into());
            }
        }
    }

    /// There are matches the user has not seen, since `now`.
    #[cfg(test)]
    pub fn tell(&mut self, now: f64) {
        self.news_at = Some(now);
    }

    /// Whether a watch has matches the user has not seen.
    pub fn has_news(&self) -> bool {
        self.news_at.is_some()
    }

    /// Whether the tab's name is lit by a flash at `now`, and in how many
    /// seconds that changes; `None` when the flashing is over.
    pub fn flash(&self, now: f64) -> Option<(bool, f64)> {
        let since = (now - self.news_at?).max(0.0);
        let step = (since / FLASH_S) as u32;
        (step < 2 * FLASHES).then(|| {
            let next = f64::from(step + 1) * FLASH_S - since;
            (step.is_multiple_of(2), next.max(0.01))
        })
    }
}

/// "Open in Locator": show the tab and search in it.
pub(crate) fn locate(app: &mut App, kind: SearchKind, query: String, below: String) {
    app.search.find(&app.shared, kind, query, below);
    app.tab = nav::Tab::Search;
}

/// The tools a kind of search looks in, all chosen.
pub fn tools_of(kind: SearchKind) -> SearchTools {
    let mut tools = SearchTools::none();
    for source in SearchSource::ALL {
        *tools.slot(source) = kind.looks_in(source);
    }
    tools
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engagement::{Tool, run_engagement_tool};
    use crate::nav::Tab;

    fn page(id: u64, path: &str, body: &str) -> net::HistEntry {
        net::HistEntry {
            id,
            method: "GET".into(),
            host: "app.local".into(),
            port: 80,
            path: path.into(),
            status: "200".into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: app.local\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: Some(
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}")
                    .into_bytes()
                    .into(),
            ),
            ..Default::default()
        }
    }

    /// Frames until no search and no look is under way. Each is begun by a
    /// frame, so one that begins nothing is the end.
    fn settle(locator: &mut Locator, shared: &Arc<net::Shared>, in_front: bool, now: f64) {
        let begun = std::time::Instant::now();
        loop {
            locator.frame(shared, in_front, now);
            if locator.pass.is_none() && !locator.searches.iter().any(SearchView::is_running) {
                return;
            }
            assert!(begun.elapsed().as_secs() < 20, "the search goes on");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn ids(search: &SearchView) -> Vec<u64> {
        search.results.iter().map(|hit| hit.id).collect()
    }

    fn watched(shared: &Arc<net::Shared>, term: &str) -> Locator {
        let mut locator = Locator::default();
        locator.find(shared, SearchKind::Text, term.into(), String::new());
        locator.set_watch(true);
        settle(&mut locator, shared, true, 0.0);
        locator
    }

    #[test]
    fn a_watch_adds_new_matches_and_says_so_until_the_tab_is_opened() {
        let shared = net::Shared::in_memory();
        shared.history.push(page(1, "/1", "needle"));
        let mut locator = watched(&shared, "needle");
        assert_eq!(ids(&locator), [1]);
        assert!(!locator.has_news(), "the first search is no news");

        shared.history.push(page(2, "/2", "hay"));
        settle(&mut locator, &shared, false, 9.0);
        assert!(!locator.has_news());
        shared.history.push(page(3, "/3", "needle"));
        settle(&mut locator, &shared, false, 10.0);
        assert_eq!(ids(&locator), [1, 3]);
        assert!(locator.has_news() && locator.fresh == 1);

        // A few flashes, then a mark that needs no more frames.
        let lit = |at| locator.flash(at).map(|(lit, _)| lit);
        assert_eq!(lit(10.0), Some(true));
        assert_eq!(lit(10.0 + 1.5 * FLASH_S), Some(false));
        assert_eq!(lit(10.0 + 2.0 * f64::from(FLASHES) * FLASH_S + 0.01), None);
        assert!(locator.has_news());
        settle(&mut locator, &shared, true, 20.0);
        assert!(!locator.has_news() && locator.fresh == 0);
    }

    #[test]
    fn an_idle_watch_starts_no_look() {
        let shared = net::Shared::in_memory();
        shared.history.push(page(1, "/1", "needle"));
        let mut locator = watched(&shared, "needle");
        for _ in 0..3 {
            locator.frame(&shared, false, 1.0);
            assert!(locator.pass.is_none());
        }
        shared.history.push(page(2, "/2", ""));
        locator.frame(&shared, false, 1.0);
        assert!(locator.pass.is_some());
        settle(&mut locator, &shared, false, 1.0);
        // Without a watch, new items are nobody's.
        locator.set_watch(false);
        shared.history.push(page(3, "/3", "needle"));
        locator.frame(&shared, false, 1.0);
        assert!(locator.pass.is_none());
        // Watched again, it takes in what it missed.
        locator.set_watch(true);
        settle(&mut locator, &shared, false, 1.0);
        assert_eq!(ids(&locator), [1, 3]);
    }

    #[test]
    fn clearing_the_history_empties_a_watch_and_it_goes_on() {
        let shared = net::Shared::in_memory();
        shared.history.push(page(1, "/1", "needle"));
        shared.crawl.items.push(page(2, "/crawled", "needle"));
        let mut locator = watched(&shared, "needle");
        locator.select(&shared, 0);
        shared.history.clear();
        settle(&mut locator, &shared, false, 1.0);
        assert_eq!(ids(&locator), [2], "the site map's items are still there");
        assert!(locator.sel_entry.is_none() && !locator.has_news());
        shared.history.push(page(1, "/new", "needle"));
        settle(&mut locator, &shared, false, 2.0);
        assert_eq!(ids(&locator), [2, 1]);
        assert!(locator.has_news());
    }

    /// Deleting an item whose finding another has too lists that one, in
    /// silence, and leaves the selection alone.
    #[test]
    fn a_deleted_item_makes_way_for_another_with_the_same_finding() {
        let shared = net::Shared::in_memory();
        for (id, path) in [(1, "/a"), (2, "/a"), (3, "/b")] {
            shared.history.push(page(id, path, "<!-- c -->"));
        }
        let mut locator = Locator::default();
        locator.find(&shared, SearchKind::Comments, String::new(), String::new());
        locator.set_watch(true);
        settle(&mut locator, &shared, true, 0.0);
        assert_eq!(ids(&locator), [1, 3]);
        locator.select(&shared, 1);
        shared.history.retain(|row| row.id != 1);
        settle(&mut locator, &shared, false, 1.0);
        assert_eq!(ids(&locator), [2, 3]);
        assert!(!locator.has_news());
        assert_eq!(locator.sel, Some(1));
        assert!(locator.sel_entry.is_some());
        shared.history.retain(|row| row.id != 3);
        shared.history.push(page(4, "/b", "<!-- c -->"));
        settle(&mut locator, &shared, false, 2.0);
        assert!(ids(&locator).contains(&4));
    }

    #[test]
    fn a_new_project_is_searched_for_what_is_watched_only() {
        let shared = net::Shared::in_memory();
        shared.history.push(page(1, "/1", "needle"));
        let mut locator = watched(&shared, "needle");
        locator.find(&shared, SearchKind::Text, "HTTP".into(), String::new());
        settle(&mut locator, &shared, true, 0.0);
        assert_eq!(locator.searches.len(), 2);
        assert!(!locator.results.is_empty());

        locator.project_changed();
        let project = vec![page(5, "/5", "needle"), page(6, "/6", "hay")];
        shared.history.replace_all(project);
        settle(&mut locator, &shared, false, 1.0);
        assert_eq!(ids(&locator.searches[0]), [5]);
        assert!(locator.searches[1].results.is_empty());
        assert!(!locator.has_news(), "an opened project is no news");
    }

    #[test]
    fn a_search_closed_or_restarted_during_a_look_gets_nothing_from_it() {
        let shared = net::Shared::in_memory();
        let mut locator = watched(&shared, "needle");
        shared.history.push(page(1, "/1", "needle"));
        locator.frame(&shared, false, 1.0);
        assert!(locator.pass.is_some());
        locator.start(&shared);
        settle(&mut locator, &shared, false, 1.0);
        assert_eq!(ids(&locator), [1], "once, by the search");
        shared.history.push(page(2, "/2", "needle"));
        locator.frame(&shared, false, 1.0);
        locator.close(0);
        settle(&mut locator, &shared, false, 1.0);
        assert!(locator.is_blank() && locator.searches.len() == 1);
    }

    #[test]
    fn a_look_that_fails_does_not_leave_a_search_saying_it_is_watched() {
        let shared = net::Shared::in_memory();
        let mut locator = watched(&shared, "needle");
        locator.lost(&[0], &[]);
        assert!(locator.watch && locator.error.is_none(), "it was not taken");
        locator.kept = None;
        locator.lost(&[0], &[]);
        assert!(!locator.watch && locator.error.is_some());
    }

    #[test]
    fn searches_stand_side_by_side_up_to_a_limit() {
        let shared = net::Shared::in_memory();
        let mut locator = Locator::default();
        for n in 0..MAX_SEARCHES + 3 {
            locator.find(
                &shared,
                SearchKind::Comments,
                format!("t{n}"),
                String::new(),
            );
        }
        assert_eq!(locator.searches.len(), MAX_SEARCHES);
        assert_eq!(locator.query, format!("t{}", MAX_SEARCHES - 1));
        locator.current = 3;
        locator.close(1);
        assert_eq!(locator.query, "t3", "the one in front stays in front");
        while !locator.is_blank() {
            locator.close(0);
        }
        assert_eq!(locator.searches.len(), 1);
    }

    /// The site map's "Find comments", "Find scripts" and "Find references"
    /// search the branch they were chosen on, in the Locator.
    #[test]
    fn the_site_maps_finders_open_the_locator() {
        let mut app = App::new(net::Shared::in_memory());
        let html = "<!-- c --><script src=\"/shop/a.js\"></script><a href=\"/shop/x\">x</a>";
        app.shared.history.push(page(1, "/shop/p", html));
        app.shared.history.push(page(2, "/other", html));
        let mut found = |tool| {
            app.tab = Tab::Target;
            run_engagement_tool(&mut app, tool, "http://app.local", "/shop/");
            assert!(app.tab == Tab::Search);
            let shared = app.shared.clone();
            settle(&mut app.search, &shared, true, 0.0);
            let texts = app.search.results.iter();
            texts
                .map(|hit| (hit.id, hit.excerpt.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(found(Tool::Comments), [(1, "<!-- c -->".into())]);
        assert_eq!(
            found(Tool::Scripts),
            [(1, "<script src=\"/shop/a.js\">".into())]
        );
        // Any page can refer to the branch.
        let ids: Vec<u64> = found(Tool::References).into_iter().map(|f| f.0).collect();
        assert_eq!(ids, [1, 2]);
        assert_eq!(app.search.searches.len(), 3);
        app.search.select(&app.shared.clone(), 0);
        assert!(app.search.sel_entry.is_some());
        assert!(app.eng.job.is_none(), "no site map tool is taken up by it");
    }
}
