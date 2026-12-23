//! The Search window: query, options, the running search and its results.
//! Owned as one value of `App`. The search itself is the engine's
//! (`webprobe_core::search`) and runs on a worker; this holds what the
//! window shows of it.

use crate::*;
use webprobe_core::search::{SearchHit, SearchJob, SearchOptions, SearchSummary};

/// Results kept for the table. A term as common as "HTTP" matches every
/// item; past this many the search stops and says so.
pub const MAX_RESULTS: usize = 50_000;

pub struct SearchView {
    /// Burp's Search window and Event log window.
    pub open: bool,
    pub query: String,
    /// Everything but the term (the term is `query`).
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
    /// The selected hit (an index into `results`) and its message.
    pub sel: Option<usize>,
    pub sel_entry: Option<net::HistEntry>,
    pub table: table::TableState,
    pub req_pane: msgpane::PaneState,
    pub resp_pane: msgpane::PaneState,
}

impl Default for SearchView {
    fn default() -> Self {
        SearchView {
            open: false,
            query: String::new(),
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
            sel: None,
            sel_entry: None,
            table: table::TableState::sorted(),
            req_pane: msgpane::PaneState::default(),
            resp_pane: msgpane::PaneState::default(),
        }
    }
}

impl SearchView {
    pub fn is_running(&self) -> bool {
        self.job.is_some()
    }

    /// Drop the results and stop a running search (a project was opened:
    /// the hits point into the old history).
    pub fn clear_results(&mut self) {
        self.job = None;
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

    /// Start a search for `query` with the chosen options on a worker and
    /// return at once; [`Self::poll`] collects what it finds.
    pub fn start(&mut self, shared: &Arc<net::Shared>) {
        self.clear_results();
        let opts = SearchOptions {
            text: self.query.clone(),
            ..self.opts.clone()
        };
        let term =
            (!opts.regex && !opts.negative_match).then(|| (opts.text.clone(), opts.case_sensitive));
        match webprobe_core::search::start(shared, opts) {
            Ok(job) => {
                self.job = Some(job);
                self.term = term;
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
            self.job = None;
        }
    }

    /// Select the hit at `at` and load its message for the panes.
    pub fn select(&mut self, shared: &net::Shared, at: usize) {
        let Some(hit) = self.results.get(at) else {
            return;
        };
        self.sel = Some(at);
        self.sel_entry = webprobe_core::search::hit_entry(shared, hit);
        if let Some((term, case_sensitive)) = &self.term {
            for pane in [&mut self.req_pane, &mut self.resp_pane] {
                pane.search = term.clone();
                pane.case_sensitive = *case_sensitive;
                pane.cur = 0;
            }
        }
    }
}
