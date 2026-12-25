//! A search that is kept: it goes on with the items added since it last
//! looked (the Locator's Watch).
//!
//! There is no thread and no timer. Whoever holds the searches asks
//! [`Heads::of`] where the lists end, which takes each list's lock once, and
//! starts one [`pass`] for all of them when that has changed.

use super::{Kept, Place, Run, SearchHit, SearchProgress, SearchSource, SearchSummary};
use crate::net::{ScopeRules, Shared};
use std::sync::Arc;
use webprobe_session::history::ProxyHistory;
use webprobe_support::sync::Mutex;

/// Where the watched lists end, to see that something was added.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heads {
    history: (usize, u64, u64),
    site_map: (usize, u64, u64),
    websockets: u64,
}

impl Heads {
    pub fn of(shared: &Shared) -> Heads {
        let head = |list: &ProxyHistory| {
            let (rows, newest) = list.stamp();
            (rows, newest, list.loads())
        };
        Heads {
            history: head(&shared.history),
            site_map: head(&shared.crawl.items),
            websockets: shared.ws.history.stamp(),
        }
    }
}

/// What one look found for one search.
pub struct News {
    /// The number the search was given to [`pass`] with.
    pub of: u64,
    /// The search, to look again with.
    pub kept: Kept,
    pub hits: Vec<SearchHit>,
    /// The tools whose items were replaced (a history that was cleared, a
    /// project that was opened): what was found in them before is gone.
    pub emptied: Vec<SearchSource>,
}

impl Kept {
    /// Whether it has as many hits as it may have, and looks no further.
    pub fn is_full(&self) -> bool {
        let most = self.query.opts.max_hits;
        most != 0 && self.seen.hits() >= most
    }

    /// Search what was added since the last time.
    pub fn look(&mut self, shared: &Shared, scope: &ScopeRules, stop: &SearchProgress) -> Look {
        let Kept {
            query,
            places,
            seen,
            stopped,
        } = self;
        let mut emptied = Vec::new();
        for (list, place, source) in [
            (&shared.history, &mut places.history, SearchSource::Proxy),
            (
                &shared.crawl.items,
                &mut places.site_map,
                SearchSource::SiteMap,
            ),
        ] {
            if list.loads() != place.loads {
                *place = Place::start(list);
                seen.forget(source);
                if query.looks_in(source) {
                    emptied.push(source);
                }
            }
        }
        let mut hits = Vec::new();
        let mut on_hit = |hit| {
            hits.push(hit);
            true
        };
        let mut run = Run {
            query,
            scope,
            progress: stop,
            on_hit: &mut on_hit,
            summary: SearchSummary::default(),
            seen,
        };
        // A search that was told to stop is not finished behind the user's
        // back: it goes on with what comes from now on. One that is full goes
        // past what it could not keep.
        let most = query.opts.max_hits;
        let full = most != 0 && run.seen.hits() >= most;
        let pass_over = std::mem::take(stopped) || full;
        if query.looks_in(SearchSource::Proxy) {
            run.added(
                &shared.history,
                SearchSource::Proxy,
                &mut places.history,
                pass_over,
            );
        }
        if query.looks_in(SearchSource::SiteMap) {
            let (items, place) = (&shared.crawl.items, &mut places.site_map);
            run.added(items, SearchSource::SiteMap, place, pass_over);
        }
        if query.looks_in(SearchSource::WebSockets) {
            let at = &mut places.websockets;
            let same = match pass_over {
                true => shared.ws.history.read_new(at, |_| None::<()>).is_some(),
                false => run.websockets(shared, at),
            };
            if !same {
                run.seen.forget(SearchSource::WebSockets);
                emptied.push(SearchSource::WebSockets);
                run.websockets(shared, at);
            }
        }
        Look { hits, emptied }
    }
}

/// What [`Kept::look`] found.
pub struct Look {
    pub hits: Vec<SearchHit>,
    pub emptied: Vec<SearchSource>,
}

impl Run<'_> {
    /// Search the rows added to `list` since `place`, or only go past them.
    fn added(&mut self, list: &ProxyHistory, source: SearchSource, place: &mut Place, past: bool) {
        let mut filed = super::Filed::default();
        // Whether rows from before `place` are read too.
        let mut again = false;
        loop {
            let recent = &mut place.recent;
            let read = list.read_new(&mut place.at, |row| {
                // What follows the place is new whatever its id is: an answer
                // that took long comes after many later ones. Only when rows
                // were removed, and all are read again, do the ids tell.
                let unknown = recent.add(row.id);
                if (unknown || !again) && !past && !self.stopped() {
                    self.exchange(row, source, &mut filed);
                }
                None::<()>
            });
            // Another list was loaded meanwhile: the next look begins it.
            if read.is_some() || list.loads() != place.loads {
                return;
            }
            again = true;
        }
    }
}

/// One look for several searches, on a worker. Dropping it stops the look.
pub struct Pass {
    progress: Arc<SearchProgress>,
    news: Arc<Mutex<Option<Vec<News>>>>,
    worker: std::thread::JoinHandle<()>,
}

/// Look for what is new for each of `searches`, and wake the front end
/// ([`Shared::wake`]) when done. Each comes with a number of the caller's,
/// which its news have.
pub fn pass(shared: &Arc<Shared>, searches: Vec<(u64, Kept)>) -> Pass {
    let progress = Arc::new(SearchProgress::default());
    let news = Arc::new(Mutex::new(None));
    let worker = {
        let (shared, progress, news) = (shared.clone(), progress.clone(), news.clone());
        webprobe_support::util::spawn_contained("search watch", move || {
            let scope = shared.scope.lock().clone();
            let found = (searches.into_iter())
                .map(|(of, mut kept)| {
                    let Look { hits, emptied } = kept.look(&shared, &scope, &progress);
                    News {
                        of,
                        kept,
                        hits,
                        emptied,
                    }
                })
                .collect();
            *news.lock() = Some(found);
            shared.wake();
        })
    };
    Pass {
        progress,
        news,
        worker,
    }
}

impl Pass {
    /// What was found, once the look is done; an empty list when it failed.
    pub fn take(&self) -> Option<Vec<News>> {
        // Asked first: a worker that has ended has left its news.
        let ended = self.worker.is_finished();
        let news = self.news.lock().take();
        news.or_else(|| ended.then(Vec::new))
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        self.progress.cancel();
    }
}
