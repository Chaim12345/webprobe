//! What a Montoya extension may ask of WebProbe's engine (R-03 stages 4-5):
//! the `{"type":"call","op":..}` requests of the sidecar bridge. Each op is
//! answered from the engine's own state: proxy history and intercept, the
//! Target scope, the site map, the issue list, Repeater tabs, the
//! Organizer and the session cookie jar. What goes to Intruder, Comparer
//! and Decoder (desktop state) waits in `Shared::tool_sends`.

use std::ops::ControlFlow;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use crate::ext_host::{RedirectMode, SendOpts};
use crate::net::{HistEntry, Shared};
use webprobe_session::history::{Row, Which};
use webprobe_support::util;

pub use webprobe_support::ext::ToolSend;

/// The Intruder payload generators of the enabled extensions, by name.
pub fn payload_generators(shared: &Shared) -> Vec<String> {
    let exts = crate::ext_host::active_hooks(shared);
    let mut names: Vec<String> = exts
        .iter()
        .filter_map(|e| e.ui())
        .flat_map(|u| u.generators)
        .collect();
    let mut seen = std::collections::HashSet::new();
    names.retain(|name| seen.insert(name.clone()));
    names
}

/// Why an Intruder payload set could not be filled or processed by an
/// extension. The text is what the attack setup shows.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    #[error(transparent)]
    Template(#[from] webprobe_intruder::intruder::IntruderError),
    #[error("No loaded extension provides the payload generator {0}")]
    NoGenerator(String),
    #[error("No loaded extension provides the payload processor {0}")]
    NoProcessor(String),
    /// A processor on a copy position changed the number of payloads (it
    /// skipped one or added one), which a copy cannot represent.
    #[error(
        "The payload processor {name} on position {position} returned {got} payloads for {expected} copied values; a copy of another payload cannot skip or add payloads, so no request was sent"
    )]
    CopyProcessorCount {
        name: String,
        position: usize,
        expected: usize,
        got: usize,
    },
    /// A processor was chosen for a copy of a set that is not a plain list.
    #[error(
        "The payload processor {name} on position {position} cannot run: it copies position {source_position}, whose payloads come from responses"
    )]
    CopyOfRecursive {
        name: String,
        position: usize,
        source_position: usize,
    },
    /// A processor on a recursive-grep set did not return exactly one
    /// payload for the one it was given (a skip or an addition); the walk
    /// has no next payload to fall back on, so the attack stops.
    #[error(
        "The payload processor {name} on position {position} returned {got} payloads for one recursive-grep payload; a recursive payload cannot be skipped or multiplied, so the attack stopped"
    )]
    RecursiveProcessorCount {
        name: String,
        position: usize,
        got: usize,
    },
    /// The extension's own failure (its text).
    #[error("{0}")]
    Extension(String),
}

impl From<PayloadError> for String {
    fn from(error: PayloadError) -> String {
        error.to_string()
    }
}

/// Fetch the payloads of every "Extension-generated" set of an attack on
/// `request` (Burp asks the generator when the attack starts; here it gets
/// the base value of the first position, and
/// [`apply_extension_generators`] asks again for the other positions).
pub fn fill_extension_payloads(
    shared: &Shared,
    request: &str,
    sources: &mut [webprobe_intruder::intruder::PayloadSource],
) -> Result<(), PayloadError> {
    if !sources.iter().any(|s| {
        matches!(
            s,
            webprobe_intruder::intruder::PayloadSource::Extension { .. }
        )
    }) {
        return Ok(());
    }
    let template = webprobe_intruder::intruder::Template::parse(request)?;
    let base = template
        .position_values()
        .first()
        .cloned()
        .unwrap_or_default();
    let exts = crate::ext_host::active_hooks(shared);
    for src in sources.iter_mut() {
        let webprobe_intruder::intruder::PayloadSource::Extension { provider, payloads } = src
        else {
            continue;
        };
        let ext = exts
            .iter()
            .find(|e| {
                e.ui()
                    .is_some_and(|u| u.generators.iter().any(|g| g == provider))
            })
            .ok_or_else(|| PayloadError::NoGenerator(provider.clone()))?;
        *payloads = ext
            .generate_payloads(provider, request.as_bytes(), &base)
            .map_err(PayloadError::Extension)?;
    }
    Ok(())
}

/// Give each position its own payloads from an "Extension-generated" set:
/// `fill_extension_payloads` asks the generator with the first position's
/// base value, but Burp hands the generator the base value of the position
/// being filled. Sniper gets one list per position, Pitchfork and Cluster
/// bomb ask again for set `i` with position `i`'s base. Battering ram puts
/// one payload in every position, so it keeps the first position's base.
/// A position whose base equals the first one reuses the first list, so the
/// extension is only asked again when the answer can differ. Call after
/// `resolve_specs`, before `apply_extension_processors`.
pub fn apply_extension_generators(
    shared: &Shared,
    request: &str,
    template: &webprobe_intruder::intruder::Template,
    kind: webprobe_intruder::intruder::AttackType,
    sources: &[webprobe_intruder::intruder::PayloadSource],
    specs: &mut [webprobe_intruder::intruder::SetSpec],
) -> Result<(), PayloadError> {
    use webprobe_intruder::intruder::{AttackType, PayloadSource, SetSpec};
    let bases = template.position_values().to_vec();
    if bases.len() < 2 || kind == AttackType::BatteringRam {
        return Ok(());
    }
    let exts = crate::ext_host::active_hooks(shared);
    let generate = |provider: &str, base: &str| -> Result<Vec<String>, PayloadError> {
        let ext = exts
            .iter()
            .find(|e| {
                e.ui()
                    .is_some_and(|u| u.generators.iter().any(|g| g == provider))
            })
            .ok_or_else(|| PayloadError::NoGenerator(provider.to_string()))?;
        ext.generate_payloads(provider, request.as_bytes(), base)
            .map_err(PayloadError::Extension)
    };
    for (i, (source, spec)) in sources.iter().zip(specs.iter_mut()).enumerate() {
        let PayloadSource::Extension { provider, .. } = source else {
            continue;
        };
        let SetSpec::List(first) = spec else {
            continue;
        };
        if kind == AttackType::Sniper {
            let mut lists = vec![first.clone()];
            for base in &bases[1..] {
                lists.push(if *base == bases[0] {
                    first.clone()
                } else {
                    generate(provider, base)?
                });
            }
            *spec = SetSpec::PerPosition(lists);
        } else if let Some(base) = bases.get(i)
            && i > 0
            && *base != bases[0]
        {
            *spec = SetSpec::List(generate(provider, base)?);
        }
    }
    Ok(())
}

/// The payload processor chosen for a recursive-grep set, to be called once
/// per probe while the attack runs (the payload is made from the previous
/// response, so it cannot be processed in a batch before the attack, as a
/// list is). `None` when no processor is chosen for it. The processor sees
/// each payload with the base value of the position it is placed in, as for
/// a list. A call that does not return exactly one payload is a
/// [`PayloadError::RecursiveProcessorCount`].
pub fn recursive_processor(
    shared: &Shared,
    template: &webprobe_intruder::intruder::Template,
    specs: &[webprobe_intruder::intruder::SetSpec],
    processors: &[String],
) -> Result<Option<crate::intruder_run::RecursiveProcessor>, PayloadError> {
    use webprobe_intruder::intruder::SetSpec;
    let Some((index, name)) = specs.iter().enumerate().find_map(|(i, spec)| {
        let name = processors.get(i).filter(|n| !n.is_empty())?;
        matches!(spec, SetSpec::Recursive { .. }).then(|| (i, name.clone()))
    }) else {
        return Ok(None);
    };
    let ext = crate::ext_host::active_hooks(shared)
        .into_iter()
        .find(|e| {
            e.ui()
                .is_some_and(|u| u.processors.iter().any(|p| p == &name))
        })
        .ok_or_else(|| PayloadError::NoProcessor(name.clone()))?;
    let bases = template.position_values().to_vec();
    Ok(Some(std::sync::Arc::new(move |payload, at| {
        let done = ext
            .process_payloads(
                &name,
                &[payload.to_string()],
                bases.get(at).map_or("", String::as_str),
            )
            .map_err(|e| {
                webprobe_intruder::intruder::PayloadProcessError(
                    PayloadError::Extension(e).to_string(),
                )
            })?;
        match <[String; 1]>::try_from(done) {
            Ok([one]) => Ok(one),
            Err(done) => Err(webprobe_intruder::intruder::PayloadProcessError(
                PayloadError::RecursiveProcessorCount {
                    name: name.clone(),
                    position: index + 1,
                    got: done.len(),
                }
                .to_string(),
            )),
        }
    })))
}

/// Run each payload set through the extension payload processor chosen
/// for it (`processors[i]` for set i, "" = none), as Burp's "Invoke Burp
/// extension" processing rule: the processor sees each payload with the
/// base value of its position and may change or skip it. Copy-other and
/// recursive-grep sets are made while the attack runs, so they are not
/// processed here; [`recursive_processor`] runs their processor per probe.
pub fn apply_extension_processors(
    shared: &Shared,
    template: &webprobe_intruder::intruder::Template,
    specs: &mut [webprobe_intruder::intruder::SetSpec],
    processors: &[String],
) -> Result<(), PayloadError> {
    apply_extension_list_processors(shared, template, specs, processors)?;
    apply_extension_copy_processors(shared, template, specs, processors)
}

/// #1118: run the payload processor `name` an extension registered over a
/// batch, with the base value of the position the batch feeds ("Invoke
/// Burp extension" at its place in a set's processing rules).
pub fn run_payload_processor(
    shared: &Shared,
    name: &str,
    payloads: &[String],
    base: &str,
) -> Result<Vec<String>, PayloadError> {
    let exts = crate::ext_host::active_hooks(shared);
    let ext = exts
        .iter()
        .find(|e| {
            e.ui()
                .is_some_and(|u| u.processors.iter().any(|p| p == name))
        })
        .ok_or_else(|| PayloadError::NoProcessor(name.to_string()))?;
    ext.process_payloads(name, payloads, base)
        .map_err(PayloadError::Extension)
}

/// The list half of [`apply_extension_processors`]: lists and per-position
/// lists.
pub fn apply_extension_list_processors(
    shared: &Shared,
    template: &webprobe_intruder::intruder::Template,
    specs: &mut [webprobe_intruder::intruder::SetSpec],
    processors: &[String],
) -> Result<(), PayloadError> {
    use webprobe_intruder::intruder::SetSpec;
    if processors.iter().all(String::is_empty) {
        return Ok(());
    }
    let exts = crate::ext_host::active_hooks(shared);
    let bases = template.position_values().to_vec();
    for (spec, name) in specs.iter_mut().zip(processors) {
        if name.is_empty() {
            continue;
        }
        let ext = exts
            .iter()
            .find(|e| {
                e.ui()
                    .is_some_and(|u| u.processors.iter().any(|p| p == name))
            })
            .ok_or_else(|| PayloadError::NoProcessor(name.clone()))?;
        spec.make_list().map_err(|e| PayloadError::Extension(e.0))?;
        match spec {
            SetSpec::List(list) => {
                *list = ext
                    .process_payloads(name, list, bases.first().map_or("", String::as_str))
                    .map_err(PayloadError::Extension)?
            }
            SetSpec::PerPosition(lists) => {
                for (k, list) in lists.iter_mut().enumerate() {
                    *list = ext
                        .process_payloads(name, list, bases.get(k).map_or("", String::as_str))
                        .map_err(PayloadError::Extension)?;
                }
            }
            SetSpec::Counted(_) | SetSpec::Copy { .. } | SetSpec::Recursive { .. } => {}
        }
    }
    Ok(())
}

/// The copy half of [`apply_extension_processors`]: copy-other sets run
/// after their sources, on the sources' processed lists (or on the copy's
/// own processed values when its processing rules ran first, #891). The
/// batch is one call per copy position, exactly like a list (no
/// deduplication), and the whole map is built before any request.
pub fn apply_extension_copy_processors(
    shared: &Shared,
    template: &webprobe_intruder::intruder::Template,
    specs: &mut [webprobe_intruder::intruder::SetSpec],
    processors: &[String],
) -> Result<(), PayloadError> {
    use webprobe_intruder::intruder::SetSpec;
    if processors.iter().all(String::is_empty) {
        return Ok(());
    }
    let exts = crate::ext_host::active_hooks(shared);
    let bases = template.position_values().to_vec();
    for position in 0..specs.len() {
        let Some(name) = processors.get(position).filter(|n| !n.is_empty()) else {
            continue;
        };
        let SetSpec::Copy { src, .. } = &specs[position] else {
            continue;
        };
        let src = *src;
        let ext = exts
            .iter()
            .find(|e| {
                e.ui()
                    .is_some_and(|u| u.processors.iter().any(|p| p == name))
            })
            .ok_or_else(|| PayloadError::NoProcessor(name.clone()))?;
        specs[src]
            .make_list()
            .map_err(|e| PayloadError::Extension(e.0))?;
        let SetSpec::List(source) = &specs[src] else {
            return Err(PayloadError::CopyOfRecursive {
                name: name.clone(),
                position: position + 1,
                source_position: src + 1,
            });
        };
        // The copy's own processing rules ran first (#891).
        let source = match &specs[position] {
            SetSpec::Copy {
                processed: Some(own),
                ..
            } => own,
            _ => source,
        };
        let done = ext
            .process_payloads(name, source, bases.get(position).map_or("", String::as_str))
            .map_err(PayloadError::Extension)?;
        if done.len() != source.len() {
            return Err(PayloadError::CopyProcessorCount {
                name: name.clone(),
                position: position + 1,
                expected: source.len(),
                got: done.len(),
            });
        }
        if let SetSpec::Copy { processed, .. } = &mut specs[position] {
            *processed = Some(done);
        }
    }
    Ok(())
}

fn origin(v: &Value) -> (String, bool) {
    let https = v["secure"].as_bool().unwrap_or(false);
    let host = v["host"].as_str().unwrap_or_default();
    let port = v["port"].as_u64().unwrap_or(if https { 443 } else { 80 });
    let dflt = port == if https { 443 } else { 80 };
    let scheme = if https { "https" } else { "http" };
    (
        if host.is_empty() {
            String::new()
        } else if dflt {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{port}")
        },
        https,
    )
}

fn entry_json(e: &HistEntry) -> Value {
    let mut v = history_item_meta(e);
    v["request"] = util::b64_encode(&e.req_raw).into();
    if let Some(r) = &e.resp_raw {
        v["response"] = util::b64_encode(r).into();
    }
    v
}

/// How much one reply with history items carries, in characters of base64: a
/// history of gigabytes is neither made nor read as one line (#1860).
const PAGE_CHARS: usize = 4 << 20;

/// A page of the items of `stores`, one store after the other, at least one
/// item when there is one: `{"items": [..], "next": ..}`. The next page is
/// asked for with `{"next": <that text>}`, and it is null on the last one.
/// The pages hold what was there when the first was asked for; items deleted
/// since are left out, and another project opened meanwhile ends the list.
/// Each item carries the `row` that `row.annotate` takes.
fn entry_page(stores: &[(&ItemStore, Which)], args: &Value) -> Value {
    // For each store: the lowest id to read, the highest, and which load of
    // the history they are of.
    let asked: Option<Vec<(u64, u64, u64)>> = (args["next"].as_str())
        .and_then(|text| serde_json::from_str(text).ok())
        .filter(|places: &Vec<_>| places.len() == stores.len());
    let mut places = asked.unwrap_or_else(|| {
        (stores.iter())
            .map(|((_, store), _)| (0, store.max_id(), store.loads()))
            .collect()
    });
    let mut items = Vec::new();
    let mut room = PAGE_CHARS;
    let mut more = false;
    for (((name, store), which), (from, upto, loads)) in stores.iter().zip(&mut places) {
        if more {
            break;
        }
        if store.loads() != *loads {
            continue;
        }
        let rows = store.shot();
        let mut at = first_from(&rows, *from);
        while let Some(row) = rows.at(at).filter(|row| row.id <= *upto) {
            if *which == Which::All || row.source.is_proxy() {
                if room == 0 {
                    more = true;
                    break;
                }
                let mut item = entry_json(&row.entry());
                item["row"] = row_name(name, *loads, row.id).into();
                room = room.saturating_sub(message_chars(&item));
                items.push(item);
            }
            *from = row.id + 1;
            at += 1;
        }
    }
    json!({"items": items, "next": more.then(|| json!(places).to_string())})
}

/// A list of items by the name its rows have for the bridge.
type ItemStore<'a> = (&'static str, &'a webprobe_session::history::ProxyHistory);

/// Whether the desktop app shows a dark theme (Montoya `currentTheme`). It
/// is of the process, as the app's theme is.
static DARK_THEME: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The app's theme changed.
pub fn set_dark_theme(dark: bool) {
    DARK_THEME.store(dark, Ordering::SeqCst);
}

/// The name [`annotate_row`] knows an item by: its list ("history", "crawl" or
/// "ws"), which load of that list it is of, and its id there.
pub fn row_name(list: &str, load: u64, id: u64) -> String {
    format!("{list}:{load}:{id}")
}

/// Set what an extension set on the annotations of a listed item: `row` is
/// its [`row_name`], and `notes` or `highlight` the new value. An item of a
/// project that is no longer open is left alone.
fn annotate_row(shared: &Shared, args: &Value) {
    let mut row = args["row"].as_str().unwrap_or_default().split(':');
    let store = row.next().unwrap_or_default();
    let mut number = || row.next().and_then(|n| n.parse::<u64>().ok());
    let (Some(load), Some(id)) = (number(), number()) else {
        return;
    };
    let notes = args["notes"].as_str();
    let mut given = webprobe_support::ext::Annotations::default();
    given.set_colour(args["highlight"].as_str());
    let coloured = args["highlight"].is_string();
    if store == "ws" {
        if shared.ws.history.loads() == load {
            let mut all = shared.ws.annotations.lock();
            let kept = all.entry(id).or_default();
            if let Some(notes) = notes {
                kept.notes = notes.to_string();
            }
            if coloured {
                kept.highlight = given.highlight;
            }
        }
    } else {
        let items = match store {
            "history" => &shared.history,
            "crawl" => &shared.crawl.items,
            _ => return,
        };
        if items.loads() == load {
            items.update(id, |e| {
                if let Some(notes) = notes {
                    e.note = (!notes.is_empty()).then(|| notes.to_string());
                }
                if coloured {
                    e.highlight = given.highlight;
                }
            });
        }
    }
    shared.wake();
}

/// The place of the first row with an id of at least `id`; ids ascend.
fn first_from(rows: &webprobe_session::history::Shot, id: u64) -> usize {
    let (mut low, mut high) = (0, rows.len());
    while low < high {
        let mid = low + (high - low) / 2;
        if rows.at(mid).is_some_and(|row| row.id < id) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    low
}

/// The length of an item's messages as sent, and something for the rest.
fn message_chars(item: &Value) -> usize {
    let messages = ["request", "response", "originalRequest", "originalResponse"];
    let chars = messages.iter().filter_map(|k| item[*k].as_str());
    chars.map(str::len).sum::<usize>() + 256
}

/// A Proxy history item as the Montoya bridge builds a
/// `ProxyHttpRequestResponse` from it (`Engine.historyItem`), without the
/// request and response, which the caller adds: the notes, highlight, edited
/// flag, time, listener port, the response before the proxy changed it, and
/// the timing. Bambda rows carry it beside their own message bytes.
pub fn history_item_meta(e: &HistEntry) -> Value {
    let mut v = json!({
        "id": e.id, "host": e.host, "port": e.port, "secure": e.https,
        "notes": e.note.clone().unwrap_or_default(), "edited": e.edited, "time": e.ts, "listenerPort": e.listener_port,
        "highlight": e.highlight.and_then(|i| crate::ext_host::HIGHLIGHT_COLOURS.get(i as usize).copied()),
    });
    // #942: an auto-modified item's messages before the proxy's rules,
    // hooks or interception changed them.
    if let Some(r) = &e.orig_req {
        v["originalRequest"] = util::b64_encode(r).into();
    }
    if let Some(r) = &e.orig_resp {
        v["originalResponse"] = util::b64_encode(r).into();
    }
    if let Some(t) = e.timing {
        v["timing"] = timing_json(t);
    }
    v
}

/// Burp's timingData(): when the request went out, and the nanoseconds to
/// the response's first and last byte (null where not measured).
pub fn timing_json(t: webprobe_support::hist::Timing) -> Value {
    json!({ "sent": t.sent_ms, "start": t.start_nanos, "end": t.end_nanos })
}

/// The first site map item of each URL, so that adding many does not read
/// the whole map for each one.
#[derive(Default)]
struct SiteMapUrls {
    at: webprobe_session::history::Cursor,
    first: std::collections::HashMap<u64, u64>,
}

impl SiteMapUrls {
    fn key(https: bool, host: &str, port: u16, path: &str) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::hash::DefaultHasher::new();
        (https, host.to_ascii_lowercase(), port, path).hash(&mut hasher);
        hasher.finish()
    }

    /// The first item for `path` on the service of `e`, and whether it has a
    /// response.
    fn held(&mut self, shared: &Shared, e: &HistEntry, path: &str) -> Option<(u64, bool)> {
        let items = &shared.crawl.items;
        let row = |r: &Row| Some((Self::key(r.https, r.host(), r.port, r.path()), r.id));
        let new = items.read_new(&mut self.at, row).unwrap_or_else(|| {
            // Items were removed or replaced: from the start again.
            self.first.clear();
            items.read_new(&mut self.at, row).unwrap_or_default()
        });
        for (key, id) in new {
            self.first.entry(key).or_insert(id);
        }
        let id = self.first.get(&Self::key(e.https, &e.host, e.port, path))?;
        let r = items.row(*id)?;
        let same = r.https == e.https
            && r.port == e.port
            && r.host().eq_ignore_ascii_case(&e.host)
            && r.path() == path;
        same.then_some((r.id, r.has_response))
    }
}

#[derive(Clone, Default)]
struct SiteMapIndex(std::sync::Arc<webprobe_support::sync::Mutex<SiteMapUrls>>);

/// Burp's site map holds one message per URL (golden montoya-scope): a
/// later add fills a node that has no response yet and is otherwise
/// ignored, and a URL with a query also gets a node without a response for
/// its path.
pub fn site_map_add(shared: &Shared, mut e: HistEntry) {
    let index: SiteMapIndex = shared.tool_state.get_or_insert();
    // Held to the end, so that two threads do not both add one URL.
    let mut urls = index.0.lock();
    if let Some((old, answered)) = urls.held(shared, &e, &e.path) {
        if !answered && e.resp_raw.is_some() {
            shared.crawl.items.update(old, |r| {
                let id = r.id;
                *r = e;
                r.id = id;
            });
        }
        return;
    }
    if let Some((base, _)) = e.path.split_once('?')
        && urls.held(shared, &e, base).is_none()
    {
        let mut node = e.clone();
        node.req_raw = without_query(&e.req_raw).into();
        node.path = base.to_string();
        node.resp_raw = None;
        node.status = Default::default();
        node.resp_len = 0;
        node.id = shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst);
        shared.crawl.items.push(node);
    }
    e.id = shared.ids.next_crawl.fetch_add(1, Ordering::SeqCst);
    shared.crawl.items.push(e);
}

/// The request with the query cut from its request-line target.
fn without_query(req: &[u8]) -> Vec<u8> {
    let line_end = req.iter().position(|&b| b == b'\n').unwrap_or(req.len());
    let line = &req[..line_end];
    let Some(s1) = line.iter().position(|&b| b == b' ') else {
        return req.to_vec();
    };
    let s2 = line[s1 + 1..]
        .iter()
        .position(|&b| b == b' ')
        .map_or(line.len(), |i| s1 + 1 + i);
    let Some(q) = line[s1 + 1..s2].iter().position(|&b| b == b'?') else {
        return req.to_vec();
    };
    let mut out = Vec::with_capacity(req.len());
    out.extend_from_slice(&req[..s1 + 1 + q]);
    out.extend_from_slice(&req[s2..]);
    out
}

fn entry_of(v: &Value) -> Option<HistEntry> {
    let req = b64(v, "request")?;
    let parts = util::parse_http(&req);
    let resp = b64(v, "response");
    let mut e = HistEntry {
        method: parts.method.clone(),
        host: v["host"].as_str().unwrap_or_default().to_string(),
        port: v["port"].as_u64().unwrap_or(80) as u16,
        https: v["secure"].as_bool().unwrap_or(false),
        path: parts.path.clone(),
        status: resp
            .as_ref()
            .map(|r| util::parse_http(r).status)
            .unwrap_or_default(),
        resp_len: resp.as_ref().map_or(0, Vec::len),
        req_raw: req.into(),
        resp_raw: resp.map(Into::into),
        ts: util::now_secs(),
        ..Default::default()
    };
    e.id = 0;
    Some(e)
}

fn b64(v: &Value, k: &str) -> Option<Vec<u8>> {
    let s = v[k].as_str()?;
    util::b64_decode(s).ok()
}

/// Adds a Bambda script, given as the text of a `.bambda` file, to the
/// script library and returns what it could not import (empty on success).
/// The library lives above this crate, so the app registers the importer at
/// start-up (`webprobe_core::bambda_import::register`). Never compiles or
/// runs the script.
pub type BambdaImporter = fn(&str) -> Vec<String>;

static BAMBDA_IMPORTER: std::sync::OnceLock<BambdaImporter> = std::sync::OnceLock::new();

/// Register the `bambda.import` importer. The first registration is kept.
pub fn register_bambda_import(importer: BambdaImporter) {
    let _ = BAMBDA_IMPORTER.set(importer);
}

/// The open project's file path, as the app last reported it (M4 row 5,
/// #612), and its id (#642), kept together so `project.info` reads one
/// project's name and id. A tool-state slot (ADR 0002); empty until set.
#[derive(Clone, Default)]
struct OpenProject(std::sync::Arc<webprobe_support::sync::Mutex<OpenProjectState>>);

#[derive(Default)]
struct OpenProjectState {
    path: String,
    /// Empty until a project is opened or the id is first asked for.
    id: String,
}

/// Tell the extension bridge which project file is open. The app calls this
/// each frame; it only stores when the path changed. The id stays: a Save
/// as or a move keeps the project's id (#642).
pub fn set_open_project(shared: &Shared, path: &str) {
    let slot: OpenProject = shared.tool_state.get_or_insert();
    let mut held = slot.0.lock();
    if held.path != path {
        held.path = path.to_string();
    }
}

/// A project was opened at `path` (#642). `saved` is the id its file
/// carries: `None` for a new project with no file yet, which gets a fresh
/// id. A file from before ids were saved, or one whose id is not a UUID,
/// takes the id its path gave before (a temporary or empty path: a fresh
/// one), and the next save writes it. Returns the id now in force.
pub fn open_project_identity(shared: &Shared, path: &str, saved: Option<&str>) -> String {
    let id = match saved {
        Some(id) if is_uuid(id) => id.to_ascii_lowercase(),
        Some(_) if !project_identity(path).0.eq("WebProbe project") => project_identity(path).1,
        _ => new_project_id(),
    };
    let slot: OpenProject = shared.tool_state.get_or_insert();
    let mut held = slot.0.lock();
    held.path = path.to_string();
    held.id = id.clone();
    id
}

/// The id Montoya's `project().id()` reports and a save writes (#642). Set
/// when a project is opened; before that, a fresh id, kept from then on.
pub fn project_id(shared: &Shared) -> String {
    let slot: OpenProject = shared.tool_state.get_or_insert();
    let mut held = slot.0.lock();
    if held.id.is_empty() {
        held.id = new_project_id();
    }
    held.id.clone()
}

/// The open project's name and id, read together.
fn project_name_and_id(shared: &Shared) -> (String, String) {
    let slot: OpenProject = shared.tool_state.get_or_insert();
    let mut held = slot.0.lock();
    if held.id.is_empty() {
        held.id = new_project_id();
    }
    (project_identity(&held.path).0, held.id.clone())
}

/// True for a UUID in the 8-4-4-4-12 hex form.
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// A fresh random (version 4) UUID, for a new project.
pub fn new_project_id() -> String {
    let mut h: u128 = rand::random();
    h = (h & !(0xf_u128 << 76)) | (0x4_u128 << 76);
    h = (h & !(0x3_u128 << 62)) | (0x2_u128 << 62);
    let hex = format!("{h:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// The name and id Montoya's `project()` reports for a project file: the
/// file name with its extension, as Burp 2026.7.1 reports it (golden
/// montoya-runtime: `s.burp`), and a UUID derived from the path. The
/// id is only what a file from before ids were saved migrates to
/// ([`open_project_identity`]).
/// No path, or the temporary recovery project, reads as "WebProbe project".
fn project_identity(path: &str) -> (String, String) {
    let file = std::path::Path::new(path);
    let stem = file
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = if path.is_empty() || stem.is_empty() || stem.starts_with("webprobe-temporary-") {
        "WebProbe project".to_string()
    } else {
        file.file_name()
            .map_or(stem, |n| n.to_string_lossy().into_owned())
    };
    // FNV-1a, 128 bits: no new dependency, and the same value on every run.
    let mut h: u128 = 0x6c62272e07bb014262b821756295c58d;
    for b in path.as_bytes() {
        h ^= u128::from(*b);
        h = h.wrapping_mul(0x0000000001000000000000000000013b);
    }
    // Shape it as a UUID (version 5 layout, RFC 4122 variant).
    h = (h & !(0xf_u128 << 76)) | (0x5_u128 << 76);
    h = (h & !(0x3_u128 << 62)) | (0x2_u128 << 62);
    let hex = format!("{h:032x}");
    let id = format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    );
    (name, id)
}

/// Crawls extensions started with `Scanner.startCrawl`, by their task id.
/// Kept in a tool-state slot (ADR 0002).
/// One crawl's progress.
#[derive(Clone, Default)]
struct CrawlProgress {
    items: usize,
    done: bool,
    /// Its own run, as a scan task has one: its requests and failures are
    /// counted there, `delete` stops it, and a project switch ends it.
    run: std::sync::Arc<webprobe_scan_state::scan_run::TaskRun>,
}

#[derive(Default)]
struct CrawlTable {
    crawls: std::collections::BTreeMap<u64, CrawlProgress>,
}

#[derive(Clone, Default)]
struct ExtensionCrawls(std::sync::Arc<webprobe_support::sync::Mutex<CrawlTable>>);

/// Why an extension send produced no response. The host-link sender maps
/// it to the wire's error string at the `HostSend` boundary.
#[derive(Debug, thiserror::Error)]
enum SendError {
    #[error("{0}")]
    NoResponse(String),
}

/// Send one extension request honoring the send options passed with it
/// (`ext_host::SendOpts`): the HTTP mode, the SNI name, the response timeout
/// and the certificate check on an explicit send context, redirects followed
/// per mode (max 10 hops).
#[cfg(test)]
fn send_with_opts(
    shared: &Shared,
    svc: &webprobe_support::ext::HttpService,
    req: &[u8],
    opts: Option<&SendOpts>,
) -> Result<Vec<u8>, SendError> {
    send_with_opts_timed(shared, svc, req, opts).map(|sent| sent.response)
}

/// [`send_with_opts`], with the timing of the exchange whose response it
/// returns (the last hop's, after redirects).
fn send_with_opts_timed(
    shared: &Shared,
    svc: &webprobe_support::ext::HttpService,
    req: &[u8],
    opts: Option<&SendOpts>,
) -> Result<crate::ext_host::Sent, SendError> {
    let opts = opts.cloned().unwrap_or_default();
    // The timeout, the HTTP mode and the SNI name travel on an explicit
    // context, not a thread scope.
    let ctx = crate::net::SendContext {
        response_timeout_ms: opts.timeout_ms,
        verify_upstream: opts.verify_upstream,
        extension_send: true,
        ..crate::net::SendContext::capture()
    }
    .with_http2(opts.mode)
    .with_sni(opts.sni.clone());
    let mut svc_cur = svc.clone();
    let mut body = req.to_vec();
    let mut hops = 0;
    loop {
        let up = crate::net::send_to(
            shared,
            &ctx,
            crate::net::SendTarget::new(&svc_cur.host, svc_cur.port, svc_cur.secure),
            &body,
            None,
        );
        let timing = up.timing;
        let handled = up.handled;
        let resp = up.resp.ok_or_else(|| {
            SendError::NoResponse(up.error.unwrap_or_else(|| "no response".to_string()))
        })?;
        let Some((next_svc, next_req)) =
            redirect_next(shared, svc, &svc_cur, &body, &resp, opts.redirect)
        else {
            return Ok(crate::ext_host::Sent {
                response: resp,
                timing,
                handled,
            });
        };
        if hops >= 10 {
            return Ok(crate::ext_host::Sent {
                response: resp,
                timing,
                handled,
            });
        }
        hops += 1;
        svc_cur = next_svc;
        body = next_req;
    }
}

fn split_head_body(req: &[u8]) -> (String, Vec<u8>) {
    if let Some(p) = req.windows(4).position(|w| w == b"\r\n\r\n") {
        (
            String::from_utf8_lossy(&req[..p]).into_owned(),
            req[p + 4..].to_vec(),
        )
    } else {
        (String::from_utf8_lossy(req).into_owned(), Vec::new())
    }
}

/// Same origin: scheme, host (case-insensitive) and port all equal. A
/// different port is a different origin.
fn same_origin(
    a: &webprobe_support::ext::HttpService,
    b: &webprobe_support::ext::HttpService,
) -> bool {
    a.secure == b.secure && a.port == b.port && a.same_host(b)
}

/// The next hop for a redirect response under `opts` redirect mode, or
/// None when this response is final. 301/302/303 become GET without a
/// body (HEAD stays HEAD); 307/308 preserve method and body.
fn redirect_next(
    shared: &Shared,
    orig: &webprobe_support::ext::HttpService,
    svc_cur: &webprobe_support::ext::HttpService,
    req: &[u8],
    resp: &[u8],
    mode: Option<RedirectMode>,
) -> Option<(webprobe_support::ext::HttpService, Vec<u8>)> {
    let mode = mode?;
    let text = String::from_utf8_lossy(resp);
    let mut lines = text.lines();
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let head_end = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&resp[..head_end]).into_owned();
    let location = head.lines().skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case("location")
            .then(|| v.trim().to_string())
    })?;
    let (req_head, req_body) = split_head_body(req);
    let target = req_head.split_whitespace().nth(1).unwrap_or("/");
    let (next_svc, next_path) = webprobe_support::redirect::resolve(svc_cur, target, &location)?;
    let allowed = match mode {
        RedirectMode::Always => true,
        RedirectMode::SameHost => next_svc.same_host(orig),
        RedirectMode::InScope => {
            let url = format!("{}{}", next_svc.origin(), next_path);
            shared.scope.lock().in_scope(&url)
        }
    };
    if !allowed {
        return None;
    }
    let mut parts = req_head.lines();
    let first = parts.next()?;
    let mut tokens = first.split_whitespace();
    let method = tokens.next()?.to_string();
    let version = tokens.nth(1).unwrap_or("HTTP/1.1").to_string();
    let new_method = if matches!(status, 301..=303) && method != "HEAD" {
        "GET".to_string()
    } else {
        method.clone()
    };
    let keep_body = new_method == method;
    let body: &[u8] = if keep_body { &req_body } else { &[] };
    let authority = next_svc.authority();
    let mut out = format!("{new_method} {next_path} {version}\r\nHost: {authority}\r\n");
    // A hop to another origin (host, port or scheme) must not carry the
    // caller's credentials to a server it never named (#581).
    let cross_origin = !same_origin(svc_cur, &next_svc);
    // A body that is kept is delimited as it was: by its length or its chunks.
    let (mut chunked, mut length) = (false, !body.is_empty());
    for line in parts {
        let name = line
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        chunked |= name == "transfer-encoding" && line.to_ascii_lowercase().contains("chunked");
        length |= name == "content-length";
        if name == "host"
            || name == "content-length"
            || (!keep_body && (name == "content-type" || name == "transfer-encoding"))
            || (cross_origin
                && matches!(
                    name.as_str(),
                    "cookie" | "authorization" | "proxy-authorization"
                ))
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if keep_body && length && !chunked {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    Some((next_svc, bytes))
}
/// Custom data an extension attached to a Collaborator payload
/// (`generatePayload(customData)`), keyed by payload id so interactions
/// that payload produces report it back (R-20).
#[derive(Clone, Default)]
struct CollabCustomData(
    std::sync::Arc<webprobe_support::sync::Mutex<std::collections::HashMap<String, String>>>,
);

fn collab_custom_data(shared: &Shared) -> CollabCustomData {
    shared.tool_state.get_or_insert()
}

/// Why a request an extension added to an audit was not queued.
#[derive(Debug, thiserror::Error)]
enum AuditAddError {
    #[error("the audit item has no request")]
    NoRequest,
    #[error("the request could not be sent to get the response the audit starts from: {0}")]
    NoBaseline(String),
    #[error("{0}")]
    Refused(String),
}

/// The audit configuration an extension chose: `passive` or `active`.
/// Anything else is refused (and logged), never run as an active audit.
fn audit_mode(shared: &Shared, name: Option<&str>) -> Result<crate::audit_plan::Mode, CallError> {
    name.and_then(crate::audit_plan::Mode::parse).ok_or_else(|| {
        let msg = format!(
            "startAudit: the audit configuration {} is not supported by WebProbe; the audit was not started",
            name.unwrap_or("(none)")
        );
        shared.log(&msg);
        CallError::Failed(msg)
    })
}

/// `Audit.addRequest` / `addRequestResponse`: queue an active audit of this
/// exact exchange as a Dashboard task (it can be paused and cancelled
/// there). A request with no response is sent once first, because the
/// audit compares against the response. Returns the task id. `asker` is the
/// extension's link: the audit starts when the extension is listed.
fn audit_add(
    shared: &std::sync::Arc<Shared>,
    args: &Value,
    asker: &std::sync::Weak<crate::ext_host::HostLink>,
) -> Result<Value, AuditAddError> {
    let mut entry = entry_of(args).ok_or(AuditAddError::NoRequest)?;
    let mode = audit_mode(shared, args["mode"].as_str())
        .map_err(|e| AuditAddError::Refused(e.to_string()))?;
    // Ranges: none (or an empty list) means the whole request.
    let ranges: Option<Vec<(usize, usize)>> = args["ranges"]
        .as_array()
        .filter(|a| !a.is_empty())
        .map(|a| {
            a.iter()
                .filter_map(|r| Some((r[0].as_u64()? as usize, r[1].as_u64()? as usize)))
                .collect()
        });
    // A passive audit sends nothing, not even to fetch a baseline.
    if entry.resp_raw.is_none() && mode == crate::audit_plan::Mode::Active {
        let up = crate::net::send_to(
            shared,
            &crate::net::SendContext::capture(),
            crate::net::SendTarget::new(&entry.host, entry.port, entry.https),
            &entry.req_raw,
            None,
        );
        let resp = up.resp.ok_or_else(|| {
            AuditAddError::NoBaseline(up.error.unwrap_or_else(|| "no response".into()))
        })?;
        entry.status = util::parse_http(&resp).status;
        entry.resp_len = resp.len();
        entry.resp_raw = Some(resp.into());
    }
    let name = format!(
        "Extension audit of {}{}",
        crate::net::history_host(&entry),
        entry.path
    );
    // Counted when the request is added, as Burp does: the extension can
    // read it before the task runs.
    let count = {
        let config = crate::scan_config::run_config(shared).lock().clone();
        crate::scan::burp_point_count(&String::from_utf8_lossy(&entry.req_raw), &config)
    };
    let (engine, asker) = (std::sync::Arc::downgrade(shared), asker.clone());
    let id = crate::tasks::enqueue_audit_when(
        shared,
        name,
        entry,
        crate::audit_plan::AuditPlan {
            mode,
            ranges,
            points: 0,
            note: String::new(),
            count,
        },
        // One that is gone, or never loaded, has no checks to wait for.
        Box::new(move || {
            asker.strong_count() == 0
                || engine
                    .upgrade()
                    .is_none_or(|shared| crate::ext_host::is_listed(&shared, asker.as_ptr().addr()))
        }),
    );
    Ok(json!(id))
}

/// Why `Scanner.startCrawl` did not start.
#[derive(Debug, thiserror::Error)]
enum StartCrawlError {
    #[error("startCrawl needs at least one seed URL")]
    NoSeeds,
    #[error("startCrawl seed is not an http(s) URL: {0}")]
    NotHttp(String),
}

/// `Scanner.startCrawl(seedUrls)`: crawl each seed on a worker thread
/// (crawl only, nothing is audited) and add what is found to the site map.
/// Returns the crawl's id for `scanner.crawl-status`.
fn start_crawl(shared: &std::sync::Arc<Shared>, args: &Value) -> Result<Value, StartCrawlError> {
    let urls: Vec<String> = args["urls"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|u| u.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if urls.is_empty() {
        return Err(StartCrawlError::NoSeeds);
    }
    if let Some(bad) = urls
        .iter()
        .find(|u| !u.starts_with("http://") && !u.starts_with("https://"))
    {
        return Err(StartCrawlError::NotHttp(bad.clone()));
    }
    let crawls: ExtensionCrawls = shared.tool_state.get_or_insert();
    // An id of the tasks' own numbering, so its counts never meet a task's.
    let id = crate::tasks::reserve_ids(shared, 1);
    let run = shared.scan.open_task_run(id);
    let progress = CrawlProgress {
        run: run.clone(),
        ..CrawlProgress::default()
    };
    crawls.0.lock().crawls.insert(id, progress);
    let (shared, crawls) = (shared.clone(), crawls.clone());
    webprobe_support::util::spawn_contained("extension-crawl", move || {
        let _in_run = crate::net::enter_task_run(run.clone());
        // A crawl an extension starts is a Scanner crawl, like one started
        // from the Dashboard: its requests are logged, and session handling
        // rules for the Scanner apply to them. Without this the worker sent
        // as no tool at all.
        let _tool = crate::net::tool_scope("Scanner");
        for url in &urls {
            // `delete` on the crawl, or a project switch.
            if run.stop.load(Ordering::SeqCst) {
                break;
            }
            let items = crate::crawl::crawl(&shared, url);
            if let Some(entry) = crawls.0.lock().crawls.get_mut(&id) {
                entry.items += items.len();
            }
            shared.add_crawl_items(items);
            shared.wake();
        }
        shared.scan.close_task_run(id);
        match crawls.0.lock().crawls.get_mut(&id) {
            Some(entry) => entry.done = true,
            // Deleted: nobody asks for its count any more.
            None => shared.scan.forget_sends(&[id]),
        }
    });
    Ok(json!(id))
}

crate::net::tool_slot!(
    /// What was said about extensions that stopped, oldest first.
    StoppedExtensions(webprobe_support::sync::Mutex<Vec<String>>)
);
crate::net::tool_slot!(
    /// Called when an extension has stopped by itself.
    WhenStopped(webprobe_support::sync::Mutex<Option<Then>>)
);
type Then = std::sync::Arc<dyn Fn() + Send + Sync>;

/// Tell the user, wherever they look, about an extension that stopped: the
/// event log, a headless run's console, and its result.
pub fn report_extension(shared: &Shared, text: &str) {
    shared.log(text);
    webprobe_support::notice::on_console(text);
    let stopped: StoppedExtensions = shared.tool_state.get_or_insert();
    stopped.lock().push(text.to_string());
    shared.wake();
}

/// An extension stopped without being unloaded.
fn extension_stopped(shared: &Shared, text: &str) {
    report_extension(shared, text);
    webprobe_support::notice::toast(
        webprobe_support::notice::Level::Error,
        format!("{text}. Restart it under Extensions."),
    );
    let slot: WhenStopped = shared.tool_state.get_or_insert();
    let then = slot.lock().clone();
    if let Some(then) = then {
        then();
    }
}

/// Have `then` called whenever an extension has stopped by itself, on the
/// thread that found out.
pub fn when_extension_stops(shared: &Shared, then: Then) {
    let slot: WhenStopped = shared.tool_state.get_or_insert();
    *slot.lock() = Some(then);
}

/// What was said about the extensions that stopped in this run without being
/// unloaded, oldest first.
pub fn stopped_extensions(shared: &Shared) -> Vec<String> {
    let stopped: StoppedExtensions = shared.tool_state.get_or_insert();
    let texts = stopped.lock();
    texts.clone()
}

/// How long an extension's request waits for the extension to be listed. That
/// takes a moment after its `initialize()` has returned, but one that waits
/// there for a request from another thread is not listed before.
const LISTING_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Wait until the extension that calls through `link` is listed, for
/// [`LISTING_WAIT`] at most.
fn wait_until_listed(shared: &Shared, link: &std::sync::Weak<crate::ext_host::HostLink>) {
    let until = std::time::Instant::now() + LISTING_WAIT;
    while !crate::ext_host::is_listed(shared, link.as_ptr().addr())
        && std::time::Instant::now() < until
    {
        crate::tasks::wait_for_change(shared, std::time::Duration::from_millis(20));
    }
}

/// The host link to a running WebProbe for a sidecar or helper process:
/// sends with net::send_raw / send_tls_raw, events to the event log, engine
/// calls to dispatch. Holds the engine weakly (the engine owns its
/// extensions).
pub fn host_link(shared: &std::sync::Arc<Shared>) -> std::sync::Arc<crate::ext_host::HostLink> {
    let (a, b, c, d, e) = (
        std::sync::Arc::downgrade(shared),
        std::sync::Arc::downgrade(shared),
        std::sync::Arc::downgrade(shared),
        std::sync::Arc::downgrade(shared),
        std::sync::Arc::downgrade(shared),
    );
    std::sync::Arc::new_cyclic(|this| crate::ext_host::HostLink {
        send: Box::new({
            let this = this.clone();
            let started = std::sync::atomic::AtomicBool::new(false);
            move |svc, req, opts| {
                let shared = a.upgrade().ok_or("WebProbe is shutting down")?;
                if opts.is_some_and(|o| o.for_own_handler) && !started.load(Ordering::Relaxed) {
                    wait_until_listed(&shared, &this);
                    started.store(true, Ordering::Relaxed);
                }
                send_with_opts_timed(&shared, svc, req, opts).map_err(|e| e.to_string())
            }
        }),
        event: Box::new(move |level, msg| {
            if let Some(shared) = b.upgrade() {
                if level == crate::ext_host::STOPPED_EVENT {
                    extension_stopped(&shared, msg);
                } else if level == crate::ext_host::OWN_EVENT {
                    shared.log(msg);
                } else {
                    shared.log(&format!("Extension event ({level}): {msg}"));
                }
            }
        }),
        call: Box::new({
            let this = this.clone();
            move |ext, op, args| {
                let shared = c.upgrade().ok_or("WebProbe is shutting down")?;
                // Starting a crawl needs an owned handle for its thread.
                if op == "scanner.start-crawl" {
                    return start_crawl(&shared, args).map_err(|e| e.to_string());
                }
                if op == "scanner.audit-add" {
                    return audit_add(&shared, args, &this).map_err(|e| e.to_string());
                }
                dispatch(&shared, ext, op, args).map_err(String::from)
            }
        }),
        ws: Box::new(move |svc, handshake| match d.upgrade() {
            Some(shared) => {
                crate::net::ext_ws_connect(&shared, &svc.host, svc.port, svc.secure, handshake)
            }
            None => crate::net::ExtWsOpen::Failed("WebProbe is shutting down".into()),
        }),
        pool: Box::new(move |name| crate::resource_pool::named_pool(e.upgrade().as_deref()?, name)),
    })
}

pub use crate::ext_host::issue_of;

/// Why a call from an extension was not answered. The text goes back to the
/// extension.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    #[error("no request")]
    NoRequest,
    #[error("no crawl id")]
    NoCrawlId,
    #[error("no socket")]
    NoSocket,
    #[error("no payload")]
    NoPayload,
    #[error("The proxied WebSocket has closed")]
    WsClosed,
    #[error(
        "No Collaborator payload is available: configure a Collaborator server in WebProbe's Collaborator tab"
    )]
    NoCollaboratorPayload,
    #[error("{0} is not supported by WebProbe")]
    Unsupported(String),
    /// Something WebProbe tried for the extension failed (its own words).
    #[error("{0}")]
    Failed(String),
}

impl From<CallError> for String {
    fn from(error: CallError) -> String {
        error.to_string()
    }
}

/// Answer one call from the extension `extension`.
pub fn dispatch(
    shared: &Shared,
    extension: &str,
    op: &str,
    args: &Value,
) -> Result<Value, CallError> {
    match op {
        // The proxy's own rows: a Scanner or crawl request listed in HTTP
        // history (#1666) is not proxy history to an extension.
        "proxy.history" => Ok(entry_page(
            &[(&("history", &shared.history), Which::Proxied)],
            args,
        )),
        "row.annotate" => {
            annotate_row(shared, args);
            Ok(Value::Null)
        }
        "ui.theme" => {
            let dark = DARK_THEME.load(Ordering::SeqCst);
            Ok(if dark { "DARK" } else { "LIGHT" }.into())
        }
        // Messages only, as Burp lists them: text and binary, each with the
        // upgrade request of its socket and its annotations (golden
        // montoya-websocket).
        "proxy.ws-history" => {
            let notes = shared.ws.annotations.lock().clone();
            let services = shared.ws.known_services();
            let loads = shared.ws.history.loads();
            // One pass takes both, so they are of the same history.
            let mut upgrade = std::collections::HashMap::new();
            let mut messages = Vec::new();
            shared.ws.history.walk(|w| {
                if w.direction == "handshake" && w.opcode == "request" {
                    upgrade.insert(w.socket, util::b64_encode(&w.payload));
                }
                if w.id != 0 && (w.opcode == "text" || w.opcode == "binary") {
                    messages.push(w.clone());
                }
                ControlFlow::Continue(())
            });
            let listed = messages.iter().map(|w| {
                let ann = notes.get(&w.id).cloned().unwrap_or_default();
                json!({"id": w.id, "time": w.ts, "host": w.host, "direction": w.direction, "opcode": w.opcode,
                    "payload": w.text(), "bytes": util::b64_encode(&w.payload), "socket": w.socket,
                    "upgrade": upgrade.get(&w.socket),
                    "row": row_name("ws", loads, w.id),
                    "secure": services.get(&w.socket).is_some_and(|(tls, _)| *tls),
                    "notes": ann.notes, "highlight": ann.colour_name()})
            });
            Ok(Value::Array(listed.collect()))
        }
        "proxy.intercept" => {
            crate::net::set_intercept(shared, args["on"].as_bool().unwrap_or(false));
            shared.wake();
            Ok(Value::Null)
        }
        "proxy.intercept-state" => Ok(shared.intercept.on.load(Ordering::SeqCst).into()),
        // M5 (#635): Montoya rankingUtils ANOMALY ranks as Burp computes
        // them (webprobe_variations::anomaly_ranks), one per entry of
        // `responses` (base64, or null for an entry with no response).
        "response.rank" => {
            let raws: Vec<Option<Vec<u8>>> = args["responses"]
                .as_array()
                .map(|v| v.as_slice())
                .unwrap_or_default()
                .iter()
                .map(|r| r.as_str().map(|s| util::b64_decode(s).unwrap_or_default()))
                .collect();
            let refs: Vec<Option<&[u8]>> = raws.iter().map(|r| r.as_deref()).collect();
            Ok(json!(webprobe_variations::anomaly_ranks(&refs)))
        }
        // M5 (#635): Montoya keyword counts as Burp counts them
        // (webprobe_variations::keyword_counts), one list of counts per
        // response in `responses` (base64), in `keywords` order.
        // M5 (#635): Montoya CryptoUtils digests the JDK lacks (Burp takes
        // them from BouncyCastle), from the Decoder's hash list. `alg` is the
        // DigestAlgorithm name; letters and digits must match a list label
        // (SHA_512_224 = SHA-512/224). A Haraka input of the wrong size is
        // an `error`, which the bridge throws as IllegalStateException.
        "crypto.digest" => {
            let norm = |s: &str| -> String {
                s.chars()
                    .filter(char::is_ascii_alphanumeric)
                    .map(|c| c.to_ascii_uppercase())
                    .collect()
            };
            let want = norm(args["alg"].as_str().unwrap_or_default());
            let data = util::b64_decode(args["data"].as_str().unwrap_or_default()).unwrap_or_default();
            Ok(
                match webprobe_support::hash_list::MENU
                    .iter()
                    .find(|s| norm(s.label) == want)
                {
                    Some(spec) => match webprobe_support::hash_list::digest(spec, &data) {
                        Ok(d) => json!({ "digest": util::b64_encode(&d) }),
                        Err(e) => json!({ "error": e }),
                    },
                    None => json!({ "error": format!("unsupported digest {want}") }),
                },
            )
        }
        // M5 (#635): CompressionUtils.decompress(.., BROTLI); the JDK has no
        // brotli decoder.
        "compression.brotli" => {
            let data = util::b64_decode(args["data"].as_str().unwrap_or_default()).unwrap_or_default();
            Ok(json!({ "data": util::b64_encode(&webprobe_codec::codec::brotli_decompress_lenient(&data)) }))
        }
        "response.keywords" => {
            let keywords: Vec<String> = args["keywords"]
                .as_array()
                .map(|a| a.iter().map(|k| k.as_str().unwrap_or_default().to_string()).collect())
                .unwrap_or_default();
            Ok(Value::Array(
                args["responses"]
                    .as_array()
                    .map(|v| v.as_slice())
                    .unwrap_or_default()
                    .iter()
                    .map(|r| {
                        let raw = util::b64_decode(r.as_str().unwrap_or_default()).unwrap_or_default();
                        json!(webprobe_variations::keyword_counts(&raw, &keywords))
                    })
                    .collect(),
            ))
        }
        // M5 (#635): Montoya response attributes from Burp's attribute
        // engine (webprobe_variations, burp.Zx33), one object per response
        // in `responses` (base64), keyed by AttributeType name.
        "response.attributes" => Ok(Value::Array(
            args["responses"]
                .as_array()
                .map(|v| v.as_slice())
                .unwrap_or_default()
                .iter()
                .map(|r| {
                    let raw = util::b64_decode(r.as_str().unwrap_or_default()).unwrap_or_default();
                    Value::Object(
                        webprobe_variations::montoya_attributes(&raw)
                            .into_iter()
                            .map(|(k, v)| (k.to_string(), json!(v)))
                            .collect(),
                    )
                })
                .collect(),
        )),
        "scope.in" => Ok(crate::net::in_scope(shared, args["url"].as_str().unwrap_or_default()).into()),
        "scope.include" | "scope.exclude" => {
            // In advanced mode the URL becomes the advanced rule Burp makes
            // from it; one that cannot be read as a URL adds nothing there.
            let url = args["url"].as_str().unwrap_or_default();
            shared.scope.lock().add_url(url, op == "scope.include");
            shared.wake();
            Ok(Value::Null)
        }
        "sitemap.items" => Ok(entry_page(
            &[
                (&("history", &shared.history), Which::Proxied),
                (&("crawl", &shared.crawl.items), Which::All),
            ],
            args,
        )),
        "sitemap.add" => {
            let e = entry_of(args).ok_or(CallError::NoRequest)?;
            site_map_add(shared, e);
            shared.wake();
            Ok(Value::Null)
        }
        // Every issue, or with `tasks` only the issues those scan tasks
        // reported (#1105: an extension audit's own findings, not every
        // issue on the hosts it audited).
        "scanner.issues" => {
            let tasks: Option<std::collections::HashSet<u64>> = args["tasks"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_u64).collect());
            // Issues first, then owners: writers record an issue's owner
            // before the issue is visible, so every issue read here has its
            // owner in the later snapshot (#1105 review).
            // "builtin": only the scanner's own findings. Burp's
            // Audit.issues() leaves out what extension checks reported
            // (golden montoya-scanner).
            let builtin = args["builtin"].as_bool().unwrap_or(false);
            let extension_type = webprobe_support::issues::issue_type_id("Extension generated issue");
            let bambda_type = webprobe_support::issues::issue_type_id(webprobe_support::issues::BAMBDA_ISSUE_NAME);
            let listed: Vec<_> = shared
                .issues
                .lock()
                .iter()
                .filter(|i| !builtin || (i.type_id != extension_type && i.type_id != bambda_type))
                .cloned()
                .collect();
            let owners = tasks.as_ref().map(|_| crate::scan::issue_owners(shared));
            let mine = |id: u64| match (&tasks, &owners) {
                (Some(tasks), Some(owners)) => owners.get(&id).is_some_and(|t| tasks.contains(t)),
                _ => true,
            };
            let mut origins = crate::ext_host::IssueOrigins::new(shared);
            let mine = listed.iter().filter(|i| mine(i.id));
            Ok(mine.map(|i| crate::ext_host::issue_json(i, &mut origins)).collect())
        }
        // The messages of one issue, asked for when an extension reads them
        // (#1857); none when the issue was deleted since.
        "scanner.issue-messages" => {
            let id = args["id"].as_u64().unwrap_or(0);
            let issue = shared.issues.lock().iter().find(|i| i.id == id).cloned();
            let Some(issue) = issue else {
                return Ok(json!([]));
            };
            let url = crate::ext_host::IssueOrigins::new(shared).url(&issue);
            let (secure, host, port, _) = crate::discovery::parse_origin(&url)
                .unwrap_or_else(|| (true, issue.host.clone(), 443, String::new()));
            let messages = issue.evidence.iter().map(|e| {
                let mut message = json!({"host": host, "port": port, "secure": secure,
                    "request": util::b64_encode(&e.request),
                    "response": e.response.as_ref().map(|r| util::b64_encode(r))});
                for (key, marks) in [("requestMarks", &e.request_marks), ("responseMarks", &e.response_marks)] {
                    if !marks.is_empty() {
                        message[key] = json!(marks);
                    }
                }
                message
            });
            Ok(messages.collect())
        }
        "scanner.add-issues" => {
            let issues = args["issues"].as_array().map(|a| a.iter().map(|i| issue_of(i, extension)).collect()).unwrap_or_default();
            crate::scan::add_issues(shared, issues);
            Ok(Value::Null)
        }
        "repeater.send" => {
            let req = b64(args, "request").ok_or(CallError::NoRequest)?;
            let id = shared.rep.new_tab_id();
            crate::conversion_tags::traffic::came_with_traffic(shared, id, &req);
            let name = args["name"].as_str().filter(|n| !n.is_empty()).map(str::to_string).unwrap_or_else(|| id.to_string());
            shared.repeaters.lock().push(crate::net::RepTab {
                id,
                name,
                host: args["host"].as_str().unwrap_or_default().to_string(),
                port: args["port"].as_u64().unwrap_or(80) as u16,
                https: args["secure"].as_bool().unwrap_or(false),
                request: String::from_utf8_lossy(&req).into_owned(),
                response: None,
                result_line: String::new(),
                history: Vec::new(),
                response_sources: Vec::new(),
                hist_pos: 0,
            ws: None,
            });
            shared.wake();
            Ok(Value::Null)
        }
        "intruder.send" => {
            let req = b64(args, "request").ok_or(CallError::NoRequest)?;
            let (target, https) = origin(args);
            let tab_name = args["tab_name"].as_str().unwrap_or_default().to_string();
            shared.ui_events.push(ToolSend::Intruder {
                request: req,
                target,
                https,
                tab_name,
            });
            shared.wake();
            Ok(Value::Null)
        }
        "comparer.send" | "decoder.send" => {
            let items: Vec<Vec<u8>> = args["items"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).filter_map(|x| util::b64_decode(x).ok()).collect()).unwrap_or_default();
            for item in items {
                shared.ui_events.push(if op == "decoder.send" { ToolSend::Decoder(item) } else { ToolSend::Comparer(item) });
            }
            shared.wake();
            Ok(Value::Null)
        }
        "organizer.send" => {
            let req = b64(args, "request").ok_or(CallError::NoRequest)?;
            let resp = b64(args, "response").unwrap_or_default();
            let parts = util::parse_http(&req);
            let name = format!("{} {}", parts.method, parts.path);
            // The bridge (`msg()` in Engine.java) already sends the
            // request's HttpService; store it instead of re-guessing from
            // the Host header later (issue #584).
            let svc_host = args["host"].as_str().unwrap_or_default();
            let svc_port = u16::try_from(args["port"].as_u64().unwrap_or(80)).unwrap_or(80);
            let svc_secure = args["secure"].as_bool().unwrap_or(false);
            {
                let organizer_slot = shared.organizer();
                let mut org = organizer_slot.lock();
                let id = org.add_exchange(&name, "", &req, &resp, util::now_secs(), (svc_host, svc_port, svc_secure));
                org.set_tool(id, "Extensions");
            }
            shared.wake();
            Ok(Value::Null)
        }
        "organizer.items" => Ok(Value::Array(
            shared.organizer().lock().list().into_iter().map(|i| {
                let (h, port, secure) = i.http_service();
                let mut v = json!({"id": i.id, "request": util::b64_encode(i.request_bytes()), "host": h, "port": port, "secure": secure, "notes": i.note, "status": i.status.name()});
                if !i.response.is_empty() {
                    v["response"] = util::b64_encode(i.response_bytes()).into();
                }
                v
            }).collect(),
        )),
        // Scanner.startAudit(configuration): check the configuration before
        // any request is added.
        "scanner.audit-start" => audit_mode(shared, args["mode"].as_str())
            .map(|_| Value::Null),
        // Progress of the audit tasks an extension queued, summed.
        "scanner.audit-status" | "scanner.audit-delete" => {
            let ids: Vec<u64> = args["ids"].as_array().map(|a| a.iter().filter_map(Value::as_u64).collect()).unwrap_or_default();
            if op == "scanner.audit-delete" {
                for id in &ids {
                    crate::tasks::cancel(shared, *id);
                    crate::tasks::remove(shared, *id);
                }
                crate::audit_plan::forget(shared, &ids);
                return Ok(Value::Null);
            }
            let tasks = shared.tasks.lock();
            let mine: Vec<_> = tasks.iter().filter(|t| ids.contains(&t.id)).collect();
            let open = mine.iter().any(|t| t.state.is_open());
            let (points, note) = crate::audit_plan::totals(shared, &ids);
            // Each item's state in Burp's words (golden montoya-scanner):
            // Audit.statusMessage() is these, joined.
            let states: Vec<&str> = mine
                .iter()
                .map(|t| match t.state {
                    crate::tasks::TaskState::Running => "scanning",
                    s if s.is_open() => "waiting",
                    _ => "finished",
                })
                .collect();
            Ok(json!({
                "points": points,
                "note": note,
                "sent": crate::audit_plan::sent(shared, &ids),
                "count": crate::audit_plan::count(shared, &ids),
                "states": states,
                "requests": mine.iter().map(|t| t.done).sum::<usize>(),
                "issues": mine.iter().map(|t| t.issues_found).sum::<usize>(),
                "errors": mine.iter().map(|t| crate::tasks::errors_of(shared, t)).sum::<usize>(),
                "open": open,
                "known": mine.len(),
            }))
        }
        // Progress of a crawl an extension started: the requests it sent and
        // those that got no response. `delete` stops it and forgets it; the
        // request it is waiting for ends by itself, none follows.
        "scanner.crawl-status" | "scanner.crawl-delete" => {
            let id = args["id"].as_u64().ok_or(CallError::NoCrawlId)?;
            let crawls: ExtensionCrawls = shared.tool_state.get_or_insert();
            let mut state = crawls.0.lock();
            if op == "scanner.crawl-delete" {
                if let Some(crawl) = state.crawls.remove(&id) {
                    crawl.run.stop.store(true, Ordering::SeqCst);
                    if crawl.done {
                        shared.scan.forget_sends(&[id]);
                    }
                }
                return Ok(Value::Null);
            }
            match state.crawls.get(&id) {
                Some(p) => Ok(json!({
                    "items": p.items,
                    "sent": shared.scan.sends_of(id),
                    "errors": p.run.errors.load(Ordering::SeqCst),
                    "done": p.done,
                })),
                None => Ok(json!({"items": 0, "sent": 0, "errors": 0, "done": true, "deleted": true})),
            }
        }
        // Montoya bambda().importBambda(text): add the script to the
        // library (M4 row 4, #612).
        // Burp's own field check runs first, so a file Burp refuses is
        // refused with Burp's words before the library sees it.
        "bambda.import" => {
            let text = args["text"].as_str().unwrap_or_default();
            let missing = webprobe_bambda::bambda_library::import_field_errors(text);
            if !missing.is_empty() {
                return Ok(json!({ "errors": missing }));
            }
            match BAMBDA_IMPORTER.get() {
                Some(import) => Ok(json!({"errors": import(text)})),
                None => Err(CallError::Unsupported(op.to_string())),
            }
        }
        // Montoya ai() (F-21): isEnabled is configuration; the prompt
        // execute overloads are one blocking completion behind the
        // per-extension, per-session consent and the 64 KB content cap.
        // TaskExecutionEngine (#1433): pausing holds every scan task.
        "burp.task-engine" => {
            let paused = args["paused"]
                .as_bool()
                .ok_or_else(|| CallError::Failed("paused: expected a boolean".into()))?;
            crate::tasks::set_engine_paused(shared, paused);
            Ok(Value::Null)
        }
        // ResourcePool.existingResourcePool: has the project this pool?
        "engine.pool-exists" => Ok(crate::resource_pool::find_pool(shared, args["name"].as_str().unwrap_or_default()).is_some().into()),
        "burp.task-engine-state" => Ok(json!({"paused": crate::tasks::engine_paused(shared)})),
        "ai.enabled" => Ok(crate::ext_ai::ext_ai().configured().into()),
        "ai.prompt" => {
            let messages: Vec<crate::ai::AiMessage> = args["messages"]
                .as_array()
                .map(|ms| {
                    ms.iter()
                        .map(|m| crate::ai::AiMessage {
                            role: m["role"].as_str().unwrap_or("user").to_string(),
                            content: m["content"].as_str().unwrap_or_default().to_string(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            let options = crate::ai::AiOptions {
                temperature: args["temperature"].as_f64(),
            };
            match crate::ext_ai::ext_ai().prompt(shared, extension, &messages, options) {
                Ok(reply) => Ok(reply.into()),
                Err(e) => Err(CallError::Failed(e.to_string())),
            }
        }
        // Montoya project(): the open project's name and id (row 5, #612).
        "project.info" => {
            let (name, id) = project_name_and_id(shared);
            Ok(json!({"name": name, "id": id}))
        }
        // burpSuite().exportProjectOptionsAsJson(paths...): the options
        // WebProbe models in Burp's shape (the proxy listener and the
        // HTTP/2 switch), filtered to the named paths.
        "suite.project-options" => {
            let listener = crate::burp_config::ProxyListener::of(shared);
            let http = crate::scan_config::http_options(shared);
            let mut all = crate::burp_config::export_project_options(&listener, &http);
            crate::burp_config::add_streaming_options(&mut all, &shared.streaming().lock());
            crate::resource_pool::export_from(shared, &mut all);
            {
                let request = shared.mr.request.lock().clone();
                let response = shared.mr.response.lock().clone();
                crate::burp_config::add_match_replace_options(&mut all, request.rules(), response.rules());
            }
            let scope_notes = {
                let scope = shared.scope.lock();
                crate::burp_config::add_scope_options(&mut all, &scope);
                crate::burp_config::scope_export_notes(&scope)
            };
            // #633 row 2: the out-of-scope request handling (#831) and the
            // WebSocket intercept switches.
            crate::burp_config::add_out_of_scope_options(
                &mut all,
                &crate::net::out_of_scope_requests(shared),
            );
            crate::burp_config::add_request_intercept_rules(
                &mut all,
                shared.intercept.rules.lock().rules(),
            );
            crate::burp_config::add_response_intercept_options(
                &mut all,
                &shared.intercept.response_rules.lock().rules(),
            );
            crate::burp_config::add_intercept_edit_switches(
                &mut all,
                &crate::net::incoming_request_edits(shared),
            );
            crate::burp_config::add_response_modification_options(
                &mut all,
                &crate::net::response_modification(shared),
            );
            if let (Some(http), Ok(v)) = (
                all.get_mut("http").and_then(Value::as_object_mut),
                serde_json::to_value(crate::net::redirections(shared)),
            ) {
                http.insert("redirections".into(), v);
            }
            crate::burp_config::add_ws_intercept_options(
                &mut all,
                shared.ws.intercept_client.load(Ordering::SeqCst),
                shared.ws.intercept_server.load(Ordering::SeqCst),
                shared.ws.intercept_in_scope.load(Ordering::SeqCst),
            );
            if let Some(p) = all.get_mut("proxy").and_then(Value::as_object_mut) {
                let rules = shared.ws.rules.lock().rules().to_vec();
                p.insert(
                    "ws_match_replace_rules".into(),
                    crate::burp_config::ws_rules_to_options(&rules),
                );
            }
            let left_out = crate::burp_config::add_tls_pass_through_options(
                &mut all,
                &shared.egress.tls_bypass.lock(),
                &crate::net::incoming_request_edits(shared),
            );
            for note in left_out {
                shared.log(&note);
            }
            crate::burp_config::add_proxy_switches(
                &mut all,
                crate::burp_config::proxy_switches_in_force(shared),
            );
            // #633: which tools' traffic updates the cookie jar, and the
            // session macros (shape from a Burp 2026.7.3 export).
            crate::burp_config::add_cookie_jar_options(&mut all, &shared.session.cookie_jar.lock().update_from);
            {
                let users = shared.session.cookie_jar.lock().apply_to.clone();
                let rules = shared.session.rules.lock().clone();
                let left_out = crate::burp_config::session_rules::add_session_rules(&mut all, &users, &rules);
                for note in left_out {
                    shared.log(&format!("exportProjectOptionsAsJson: {note}"));
                }
            }
            // connections.timeouts, as the desktop's project options export.
            crate::burp_config::add_timeouts_options(&mut all, &webprobe_support::dns::project_timeouts());
            crate::burp_config::add_hostname_resolution_options(&mut all, &webprobe_support::dns::hostname_overrides());
            crate::burp_config::add_tls_negotiation_options(&mut all, &crate::net::tls_negotiation(shared));
            crate::burp_config::add_network_options(&mut all, &crate::net::network_options(shared));
            crate::burp_config::add_traffic_logging_options(&mut all, &crate::traffic_log::settings(shared));
            {
                let sequencer = crate::burp_config::sequencer_state(shared).current.lock().clone();
                crate::burp_config::add_sequencer_options(
                    &mut all,
                    &sequencer.settings,
                    sequencer.ignore_abnormal_length_tokens,
                );
            }
            // `repeater` and `sequencer`, as Burp's Montoya export has them
            // (qa/burp-captures-2026-12-09/montoya-runtime): read from the
            // slots the desktop mirrors its settings into each frame.
            let mut repeater = *crate::burp_config::repeater_state(shared).current.lock();
            repeater.streaming_response_timeout_millis = shared.streaming().lock().repeater_idle_ms;
            crate::burp_config::add_repeater_options(&mut all, &repeater);
            crate::tool_settings::add_options(&mut all, &crate::tool_settings::get(shared));
            if let Some(s) = all.get_mut("sessions").and_then(Value::as_object_mut) {
                let macros = shared.session.macros.lock().clone();
                s.insert("macros".into(), crate::burp_config::export_macros(&macros));
            }
            crate::burp_config::shown_options::add_display_filters(&mut all, shared);
            let left_out = crate::burp_config::shown_options::add_shown_options(&mut all, shared);
            crate::burp_config::nest_project_options(&mut all);
            let paths: Vec<String> = args["paths"]
                .as_array()
                .map(|a| a.iter().filter_map(|p| p.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let chosen = crate::burp_config::select_paths_or_all(&all, &paths);
            // The notes describe target.scope; log them only when the
            // caller's paths keep that section in the export.
            if crate::burp_config::scope_notes_apply(&all, &chosen, &paths) {
                for note in scope_notes {
                    shared.log(&note);
                }
            }
            // As for the scope: said when the sections it is about are asked for.
            for (section, note) in left_out {
                if chosen == all || crate::burp_config::shown_options::asked_for(section, &paths) {
                    shared.log(&format!("exportProjectOptionsAsJson: {note}"));
                }
            }
            Ok(Value::String(crate::burp_config::burp_json(&chosen)))
        }
        // The extension imports project options JSON. The HTTP/2 switch,
        // HTTP/1 keep-alive, the streaming-response settings, the match and
        // replace rules, the scope, the out-of-scope request handling and
        // the WebSocket intercept switches are applied; a proxy listener change, which would rebind the proxy
        // for an extension, and every setting WebProbe does not model are
        // reported in the event log and left alone.
        "suite.import-project-options" => {
            let text = args["json"].as_str().unwrap_or_default();
            let tree: Value = serde_json::from_str(text)
                .map_err(|e| CallError::Failed(format!("project options are not valid JSON: {e}")))?;
            let current_listener = crate::burp_config::ProxyListener::of(shared);
            let mut listener = current_listener.clone();
            let mut http = crate::scan_config::http_options(shared);
            let mut notes: Vec<String> = Vec::new();
            crate::burp_config::apply_project_options(&tree, &mut listener, &mut http, &mut notes);
            if listener != current_listener {
                notes.push("proxy listener settings are not changed by an extension".to_string());
            }
            if tree.pointer("/logger/capture_filter").is_some()
                || tree.pointer("/project_options/logger/capture_filter").is_some()
            {
                notes.push("unsupported setting `logger.capture_filter` ignored: the Logger's capture filter is set in the desktop app".to_string());
            }
            crate::scan_config::apply_http_options(shared, &http);
            let streaming_line = {
                let streaming_slot = shared.streaming();
                let mut streaming = streaming_slot.lock();
                if crate::burp_config::apply_streaming_options(&tree, &mut streaming, &mut notes) {
                    format!(
                        ", streaming responses: {} URL prefix(es), event-stream header {}, store {}, strip chunked metadata {}",
                        streaming.urls.len(),
                        if streaming.event_stream { "on" } else { "off" },
                        if streaming.store { "on" } else { "off" },
                        if streaming.strip_chunked { "on" } else { "off" },
                    )
                } else {
                    String::new()
                }
            };
            // #633 row 2: proxy.match_replace_rules replaces both rule lists.
            let mr_line = match crate::burp_config::match_replace_from_options(&tree, &mut notes) {
                Some((request, response)) => {
                    let line = format!(", match and replace: {} request and {} response rule(s)", request.len(), response.len());
                    *shared.mr.request.lock() = std::sync::Arc::new(webprobe_analysis::rules::CompiledMrRules::new(request));
                    *shared.mr.response.lock() = std::sync::Arc::new(webprobe_analysis::rules::CompiledMrRules::new(response));
                    line
                }
                None => String::new(),
            };
            let oos_line = match crate::burp_config::out_of_scope_from_options(&tree, &mut notes) {
                Some(oos) => {
                    let line = format!(
                        ", out-of-scope requests: drop all {} ({} scope)",
                        if oos.drop_all { "on" } else { "off" },
                        oos.scope.key()
                    );
                    crate::net::set_out_of_scope_requests(shared, oos);
                    line
                }
                None => String::new(),
            };
            let ws_line = match crate::burp_config::ws_intercept_from_options(&tree, &mut notes) {
                Some(w) => {
                    let ws = &shared.ws;
                    for (value, flag) in [
                        (w.client_to_server, &ws.intercept_client),
                        (w.server_to_client, &ws.intercept_server),
                        (w.in_scope_only, &ws.intercept_in_scope),
                    ] {
                        if let Some(v) = value {
                            flag.store(v, Ordering::SeqCst);
                        }
                    }
                    let on = |f: &std::sync::atomic::AtomicBool| if f.load(Ordering::SeqCst) { "on" } else { "off" };
                    format!(
                        ", WebSocket intercept: client to server {}, server to client {}, in-scope only {}",
                        on(&ws.intercept_client),
                        on(&ws.intercept_server),
                        on(&ws.intercept_in_scope)
                    )
                }
                None => String::new(),
            };
            let intercept_switches =
                crate::burp_config::intercept_edit_switches_from_options(&tree, &mut notes);
            let intercept_switches_line = if intercept_switches.any() {
                let mut edits = crate::net::incoming_request_edits(shared);
                intercept_switches.apply(&mut edits);
                crate::net::set_incoming_request_edits(shared, edits);
                ", interception edit switches"
            } else {
                ""
            };
            let intercept_rules_line = match crate::burp_config::request_intercept_rules_from_options(&tree, &mut notes) {
                Some(rules) => {
                    let n = rules.len();
                    *shared.intercept.rules.lock() =
                        webprobe_support::intercept_rules::CompiledInterceptRules::new(rules);
                    format!(", {n} request interception rule(s){intercept_switches_line}")
                }
                None => intercept_switches_line.to_string(),
            };
            let response_intercept_line = {
                let mut r = shared.intercept.response_rules.lock().rules();
                if crate::burp_config::apply_response_intercept_options(&tree, &mut r, &mut notes) {
                    let line = format!(
                        ", response interception {}",
                        if r.enabled { "on" } else { "off" }
                    );
                    *shared.intercept.response_rules.lock() =
                        crate::net::CompiledResponseInterceptRules::new(r);
                    line
                } else {
                    String::new()
                }
            };
            let response_mod_line = {
                let mut m = crate::net::response_modification(shared);
                if crate::burp_config::apply_response_modification_options(&tree, &mut m, &mut notes) {
                    crate::net::set_response_modification(shared, m);
                    format!(
                        ", response modification {}",
                        if m.any() { "on" } else { "off" }
                    )
                } else {
                    String::new()
                }
            };
            let ws_rules_line = match crate::burp_config::ws_rules_from_options(&tree, &mut notes) {
                Some(rules) => {
                    let n = rules.len();
                    *shared.ws.rules.lock() = webprobe_session::ws_rules::CompiledWsRules::new(rules);
                    format!(", {n} WebSocket match and replace rule(s)")
                }
                None => String::new(),
            };
            let switches = crate::burp_config::proxy_switches_from_options(&tree, &mut notes);
            let mut switch_parts = Vec::new();
            if let Some(hosts) = crate::burp_config::tls_pass_through_from_options(&tree, &mut notes) {
                switch_parts.push(format!("{} TLS pass through host(s)", hosts.len()));
                *shared.egress.tls_bypass.lock() = hosts;
            }
            if let Some(v) = switches.match_replace_in_scope_only {
                crate::net::set_mr_in_scope_only(shared, v);
                switch_parts.push(format!("match and replace in-scope only {}", if v { "on" } else { "off" }));
            }
            if let Some(v) = switches.ws_match_replace_in_scope_only {
                shared.ws.rules_in_scope_only.store(v, Ordering::SeqCst);
                switch_parts.push(format!("WebSocket match and replace in-scope only {}", if v { "on" } else { "off" }));
            }
            if let Some(v) = switches.strip_ws_extensions {
                shared.ws.strip_extensions.store(v, Ordering::SeqCst);
                switch_parts.push(format!("strip Sec-WebSocket-Extensions {}", if v { "on" } else { "off" }));
            }
            if switches.strip_proxy_headers.is_some()
                || switches.remove_unsupported_encodings.is_some()
                || switches.suppress_error_messages.is_some()
                || switches.use_http1_keep_alive.is_some()
                || switches.connection_close_on_responses.is_some()
                || switches.disable_logging.is_some()
                || switches.disable_out_of_scope_logging.is_some()
                || switches.http10_to_server.is_some()
                || switches.http10_to_client.is_some()
                || switches.unpack_responses.is_some()
                || switches.unpack_requests.is_some()
                || switches.disable_web_interface.is_some()
                || switches.set_connection_header.is_some()
                || switches.tls_auto_add.is_some()
            {
                let mut edits = crate::net::incoming_request_edits(shared);
                let before = edits;
                switches.apply_more(&mut edits);
                if edits != before {
                    switch_parts.push("proxy logging and Connection: close switches".to_string());
                }
                if let Some(v) = switches.use_http1_keep_alive {
                    edits.use_http1_keep_alive = v;
                    switch_parts.push(format!("proxy HTTP/1 keep-alive {}", if v { "on" } else { "off" }));
                }
                if let Some(v) = switches.strip_proxy_headers {
                    edits.strip_proxy_headers = v;
                    switch_parts.push(format!("strip Proxy-* headers {}", if v { "on" } else { "off" }));
                }
                if let Some(v) = switches.remove_unsupported_encodings {
                    edits.remove_unsupported_encodings = v;
                    switch_parts.push(format!("remove unsupported encodings {}", if v { "on" } else { "off" }));
                }
                if let Some(v) = switches.suppress_error_messages {
                    edits.suppress_error_messages = v;
                    switch_parts.push(format!("suppress error messages {}", if v { "on" } else { "off" }));
                }
                crate::net::set_incoming_request_edits(shared, edits);
            }
            // #633: session macros, merged as WebProbe's own project-options
            // load does (a macro of the same name is replaced, others added).
            if let Some(m) = tree.pointer("/sessions/macros").or_else(|| tree.pointer("/project_options/sessions/macros")) {
                let mut macros = shared.session.macros.lock().clone();
                let before = macros.len();
                crate::burp_config::apply_macros(m, &mut macros, &mut notes);
                let (total, added) = (macros.len(), macros.len().saturating_sub(before));
                *shared.session.macros.lock() = macros;
                switch_parts.push(format!("macros: {total} ({added} added)"));
            }
            if let Some(monitors) = crate::burp_config::cookie_jar_monitors_from_options(&tree, &mut notes) {
                let mut jar = shared.session.cookie_jar.lock();
                for (tool, on) in monitors {
                    jar.update_from.retain(|t| t != tool);
                    if on {
                        jar.update_from.push(tool.to_string());
                    }
                }
                switch_parts.push(format!("cookie jar updated from: {}", if jar.update_from.is_empty() { "no tool".to_string() } else { jar.update_from.join(", ") }));
            }
            if let Some(n) = crate::burp_config::session_rules::apply_session_rules(&tree, shared, &mut notes)
                && n > 0
            {
                switch_parts.push(format!("session handling rules: {n}"));
            }
            if let Some(users) = crate::burp_config::cookie_jar_users_from_options(&tree, &mut notes) {
                switch_parts.push(format!("cookie jar used by: {}", if users.is_empty() { "no tool".to_string() } else { users.join(", ") }));
                shared.session.cookie_jar.lock().apply_to = users;
            }
            if let Some(t) = crate::burp_config::timeouts_from_options(&tree, &mut notes) {
                switch_parts.push(format!(
                    "timeouts (ms): connect {}, normal {}, open-ended {}",
                    t.connect_timeout, t.normal_timeout, t.open_ended_response_timeout
                ));
                webprobe_support::dns::set_project_timeouts(t);
            }
            if let Some(rows) = crate::burp_config::hostname_resolution_from_options(&tree, &mut notes) {
                switch_parts.push(format!("hostname resolution overrides: {}", rows.len()));
                webprobe_support::dns::set_hostname_overrides(rows);
            }
            let network = crate::net::network_options(shared);
            if let Some(mut n) = crate::burp_config::network_from_options(&tree, &network, &mut notes) {
                crate::burp_config::keep_authorities(&mut n, &network, &mut notes);
                switch_parts.push("DNS preference and CA certificates".to_string());
                notes.extend(crate::net::set_network_options(shared, n));
            }
            let tls = crate::net::tls_negotiation(shared);
            if let Some(mut n) = crate::burp_config::tls_negotiation_from_options(&tree, &tls, &mut notes) {
                // Not from here: an extension or an agent must not switch the
                // certificate checks off.
                if tls.enforce_upstream_trust && !n.enforce_upstream_trust {
                    n.enforce_upstream_trust = true;
                    notes.push("ssl.negotiation.enforce_upstream_trust = false is not applied by this import; set it in Settings or a --config-file".to_string());
                }
                match crate::net::set_tls_negotiation(shared, n) {
                    Ok(()) => switch_parts.push("TLS negotiation".to_string()),
                    Err(e) => notes.push(format!("ssl.negotiation: {e}; not applied")),
                }
            }
            if let Some(r) = crate::burp_config::redirections_from_options(&tree, &mut notes) {
                switch_parts.push("redirection types".to_string());
                crate::net::set_redirections(shared, r);
            }
            // Not applied from here: it would let whoever sends the options
            // (an extension, an API or MCP caller) have traffic written to
            // a file of their choosing. The desktop import and a headless
            // --config-file apply it.
            if crate::burp_config::traffic_logging_from_options(&tree, &mut notes)
                .is_some_and(|l| l != crate::traffic_log::settings(shared))
            {
                notes.push("misc.logging is not applied by this import; set it in Settings > Project > Logging or a --config-file".to_string());
            }
            {
                let slot = crate::burp_config::repeater_state(shared);
                let mut repeater = *slot.current.lock();
                repeater.streaming_response_timeout_millis = shared.streaming().lock().repeater_idle_ms;
                if crate::burp_config::apply_repeater_options(&tree, &mut repeater, &mut notes) {
                    shared.streaming().lock().repeater_idle_ms = repeater.streaming_response_timeout_millis;
                    *slot.current.lock() = repeater;
                    *slot.imported.lock() = Some(repeater);
                    switch_parts.push(format!(
                        "repeater: follow redirections {}",
                        repeater.follow_redirections.as_str()
                    ));
                }
            }
            {
                let slot = crate::burp_config::sequencer_state(shared);
                let mut sequencer = slot.current.lock().clone();
                if crate::burp_config::apply_sequencer_options(
                    &tree,
                    &mut sequencer.settings,
                    &mut sequencer.ignore_abnormal_length_tokens,
                    &mut notes,
                ) {
                    *slot.current.lock() = sequencer.clone();
                    *slot.imported.lock() = Some(sequencer);
                    switch_parts.push("sequencer options".to_string());
                }
            }
            {
                let now = crate::tool_settings::get(shared);
                let mut tools = now.clone();
                if crate::tool_settings::apply_options(&tree, &mut tools, &mut notes) {
                    crate::tool_settings::keep_guarded(&mut tools, &now, &mut notes);
                    crate::tool_settings::set(shared, tools);
                    switch_parts.push("tool settings".to_string());
                }
            }
            if crate::burp_config::shown_options::import_display_filters(&tree, shared, &mut notes) {
                switch_parts.push("display filters".to_string());
            }
            crate::burp_config::shown_options::note_unchanged(&tree, shared, &mut notes);
            if crate::resource_pool::apply_to(shared, &tree, &mut notes) {
                switch_parts.push(format!(
                    "resource pool: {} concurrent requests",
                    shared.scan_cfg.concurrency()
                ));
            }
            let switch_line: String = switch_parts.iter().map(|p| format!(", {p}")).collect();
            if let Some(scope) = crate::burp_config::scope_from_options(&tree, &mut notes) {
                *shared.scope.lock() = scope;
                shared.wake();
                // The scope was replaced: tell the enabled extensions' scope
                // change handlers, as the UI and the tools do (#772). The
                // scope lock is released above. This runs on the bridge
                // call's own thread and each handler is a queued message to
                // its extension, so the call never waits for the importer.
                crate::ext_host::scope_changed(shared);
            }
            let applied = if notes.is_empty() { String::new() } else { format!("; {}", notes.join("; ")) };
            shared.log(&format!("Extension {extension} imported project options (HTTP/2 {}{streaming_line}{mr_line}{ws_rules_line}{intercept_rules_line}{response_intercept_line}{response_mod_line}{oos_line}{ws_line}{switch_line}){applied}", if http.http2_enabled { "on" } else { "off" }));
            Ok(Value::Null)
        }
        // burpSuite().exportUserOptionsAsJson(paths...): the modelled REST
        // API settings (user_options.misc.api), filtered by path.
        "suite.user-options" => {
            let api = crate::burp_config::api_state(shared).config.lock().clone();
            let all = crate::burp_config::export_user_options_for_extension(&api);
            let paths: Vec<String> = args["paths"]
                .as_array()
                .map(|a| a.iter().filter_map(|p| p.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            let chosen = crate::burp_config::select_paths_or_all(&all, &paths);
            Ok(Value::String(crate::burp_config::burp_json(&chosen)))
        }
        // The extension imports user options JSON. The modelled REST API
        // settings are stored in the API state; the running API server is
        // not rebound by an extension (starting it stays with the
        // operator, as the desktop Load button starts a freshly enabled
        // API itself).
        "suite.import-user-options" => {
            let text = args["json"].as_str().unwrap_or_default();
            let tree: Value = serde_json::from_str(text)
                .map_err(|e| CallError::Failed(format!("user options are not valid JSON: {e}")))?;
            let state = crate::burp_config::api_state(shared);
            let mut api = state.config.lock().clone();
            let mut notes: Vec<String> = Vec::new();
            crate::burp_config::apply_user_options_from_extension(&tree, &mut api, &mut notes);
            *state.config.lock() = api;
            let applied = if notes.is_empty() { String::new() } else { format!("; {}", notes.join("; ")) };
            shared.log(&format!("Extension {extension} imported user options (REST API settings stored; the running API server is not rebound){applied}"));
            Ok(Value::Null)
        }
        // A frame the extension sends over a proxied WebSocket, through the
        // channel WebSocket Repeater uses. A frame to the server is masked,
        // as a client's must be.
        "ws.send" => {
            let socket = args["socket"].as_u64().ok_or(CallError::NoSocket)?;
            let to_server = args["toServer"].as_bool().unwrap_or(true);
            let binary = args["binary"].as_bool().unwrap_or(false);
            let payload = b64(args, "payload").ok_or(CallError::NoPayload)?;
            let live = shared.ws.live.lock().get(&socket).cloned().ok_or(CallError::WsClosed)?;
            let frame = crate::net::ws_frame(if binary { 0x82 } else { 0x81 }, &payload, to_server);
            // Through the relay, as if the peer had sent it: the Proxy
            // WebSocket handlers, match and replace and the intercept see it,
            // and the relay records it in WebSockets history.
            live.ext_inject.send((to_server, frame)).map_err(|_| CallError::WsClosed)?;
            Ok(Value::Null)
        }
        // Close both sides with a normal-closure frame each.
        "ws.close" => {
            let socket = args["socket"].as_u64().ok_or(CallError::NoSocket)?;
            // Already gone is not an error: close is idempotent.
            if let Some(live) = shared.ws.live.lock().get(&socket).cloned() {
                let _ = live.inject.send((true, crate::net::ws_close_frame(1000, "", true)));
                let _ = live.inject.send((false, crate::net::ws_close_frame(1000, "", false)));
            }
            Ok(Value::Null)
        }
        "cookiejar.cookies" => Ok(Value::Array(
            shared.session.cookie_jar.lock().cookies.iter().map(|c| json!({"name": c.name, "value": c.value, "domain": c.domain, "path": c.path, "expires": c.expires})).collect(),
        )),
        "cookiejar.set" => {
            let mut jar = shared.session.cookie_jar.lock();
            let name = args["name"].as_str().unwrap_or_default().to_string();
            let domain = args["domain"].as_str().unwrap_or_default().trim_start_matches('.').to_ascii_lowercase();
            let path = args["path"].as_str().unwrap_or("/").to_string();
            jar.cookies.retain(|c| !(c.name == name && c.domain == domain && c.path == path));
            jar.cookies.push(webprobe_session::cookie_jar::Cookie {
                domain,
                host_only: false,
                path,
                name,
                value: args["value"].as_str().unwrap_or_default().to_string(),
                secure: false,
                expires: args["expires"].as_u64(),
            });
            Ok(Value::Null)
        }
        // The old API's updateCookieJar: a cookie of this domain and name takes
        // the new value and expiry, or goes when the value is null; one the
        // jar does not have is added. With several paths, the one named.
        "cookiejar.update" => {
            let text = |key: &str| args[key].as_str().unwrap_or_default();
            let domain = text("domain").trim_start_matches('.').to_ascii_lowercase();
            let mut jar = shared.session.cookie_jar.lock();
            let same = |c: &webprobe_session::cookie_jar::Cookie| c.name == text("name") && c.domain == domain;
            let path = args["path"].as_str().filter(|p| jar.cookies.iter().any(|c| same(c) && c.path == *p));
            let hit = |c: &webprobe_session::cookie_jar::Cookie| same(c) && path.is_none_or(|p| c.path == p);
            let known = jar.cookies.iter().any(hit);
            match args["value"].as_str() {
                None => jar.cookies.retain(|c| !hit(c)),
                Some(value) if known => {
                    for c in jar.cookies.iter_mut().filter(|c| hit(c)) {
                        c.value = value.to_string();
                        c.expires = args["expires"].as_u64();
                    }
                }
                Some(_) => {
                    drop(jar);
                    return dispatch(shared, extension, "cookiejar.set", args);
                }
            }
            Ok(Value::Null)
        }
        "collab.payload" => {
            let _wanted = shared.oob.want();
            let got = shared.oob.take(1, std::time::Duration::from_secs(5));
            let Some((id, payload)) = got.into_iter().next() else {
                return Err(CallError::NoCollaboratorPayload);
            };
            let server = payload.split_once('.').map(|x| x.1.to_string()).unwrap_or_default();
            let custom = args["customData"].as_str().unwrap_or_default();
            if !custom.is_empty() {
                collab_custom_data(shared)
                    .0
                    .lock()
                    .insert(id.clone(), custom.to_string());
            }
            Ok(json!({"id": id, "payload": payload, "server": server, "customData": custom}))
        }
        // scanner().bChecks().importBCheck(script): validate now (Burp
        // refuses invalid BChecks at import); a valid script joins the
        // configured bchecks the scanner already runs, passive and active.
        // The boolean overload is accepted and ignored: an invalid script
        // cannot run either way.
        "scanner.import-bcheck" => {
            let script = args["script"].as_str().unwrap_or_default().to_string();
            // Burp's message for an empty script (burp.Zbsh).
            if script.trim().is_empty() {
                return Ok(json!({"status": "LOADED_WITH_ERRORS", "errors": ["Content was blank."]}));
            }
            match webprobe_bcheck::bcheck::parse(&script) {
                Ok(_) => {
                    let slot = crate::scan_config::shared_config(shared);
                    let mut cfg = slot.lock();
                    if !cfg.bchecks.iter().any(|s| s == &script) {
                        cfg.bchecks.push(script);
                    }
                    Ok(json!({"status": "LOADED_WITHOUT_ERRORS", "errors": []}))
                }
                Err(errs) => Ok(json!({
                    "status": "LOADED_WITH_ERRORS",
                    "errors": errs.iter().map(|e| e.to_string()).collect::<Vec<_>>(),
                })),
            }
        }
        "collab.interactions" => {
            let ids: Vec<String> = args["ids"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
            let custom = collab_custom_data(shared).0.lock().clone();
            Ok(Value::Array(
                shared
                    .oob
                    .observed_for(&ids)
                    .iter()
                    .map(|i| {
                        let mut v = interaction_json(i);
                        if let Some(cd) = i.token.as_ref().and_then(|t| custom.get(t.as_str())) {
                            v["customData"] = cd.clone().into();
                        }
                        v
                    })
                    .collect(),
            ))
        }
        _ => Err(CallError::Unsupported(op.to_string())),
    }
}

fn interaction_json(i: &webprobe_collab::collaborator::Interaction) -> Value {
    use webprobe_collab::collaborator::InteractionDetail as D;
    let mut v = json!({"id": i.id, "token": i.token, "time": i.at, "client": i.source});
    match &i.detail {
        D::Dns(d) => {
            v["type"] = "DNS".into();
            v["qtype"] = d.qtype.into();
            v["query"] = util::b64_encode(&d.raw_query).into();
        }
        D::Http(h) => {
            v["type"] = "HTTP".into();
            let mut raw = format!("{} {} {}\r\n", h.method, h.target, h.version).into_bytes();
            for (k, val) in &h.headers {
                raw.extend_from_slice(format!("{k}: {val}\r\n").as_bytes());
            }
            raw.extend_from_slice(b"\r\n");
            raw.extend_from_slice(&h.body);
            v["request"] = util::b64_encode(&raw).into();
        }
        D::Smtp(m) => {
            v["type"] = "SMTP".into();
            v["conversation"] = m.conversation.clone().into();
        }
    }
    v
}

#[cfg(test)]
mod tests {
    /// #1864: `row.annotate` sets only what it is given, on the list the row
    /// is of, and nothing once another project's items are there.
    #[test]
    fn an_extension_annotates_the_row_it_listed() {
        let shared = Shared::in_memory();
        let entry = || HistEntry {
            id: 1,
            ..Default::default()
        };
        shared.history.push(entry());
        shared.crawl.items.push(entry());
        let set = |row: &str, what: &str, value: &str| {
            let args = json!({"row": row, what: value});
            dispatch(&shared, "x", "row.annotate", &args).unwrap();
        };
        let old = format!("history:{}:1", shared.history.loads());
        set(&old, "notes", "mine");
        set(&old, "highlight", "RED");
        let row = shared.history.get(1).unwrap();
        assert_eq!(
            (row.note.as_deref(), row.highlight),
            (Some("mine"), Some(0))
        );
        let crawled = shared.crawl.items.get(1).unwrap();
        assert_eq!((crawled.note.as_deref(), crawled.highlight), (None, None));

        set(
            &format!("crawl:{}:1", shared.crawl.items.loads()),
            "highlight",
            "GRAY",
        );
        assert_eq!(shared.crawl.items.get(1).unwrap().highlight, Some(8));

        set(&old, "highlight", "NONE");
        set(&old, "notes", "");
        let row = shared.history.get(1).unwrap();
        assert_eq!((row.note.as_deref(), row.highlight), (None, None));

        let ws = format!("ws:{}:3", shared.ws.history.loads());
        set(&ws, "notes", "frame");
        set(&ws, "highlight", "BLUE");
        let kept = shared.ws.annotations.lock()[&3].clone();
        assert_eq!((kept.notes.as_str(), kept.highlight), ("frame", Some(5)));

        shared.history.replace_all([entry()]);
        shared.ws.history.clear();
        set(&old, "notes", "of the other project");
        set(&ws, "notes", "of the other project");
        assert_eq!(shared.history.get(1).unwrap().note, None);
        assert_eq!(shared.ws.annotations.lock()[&3].notes, "frame");
        for junk in ["", "history", "history:x:1", "nothing:0:1"] {
            set(junk, "notes", "junk");
        }
        assert_eq!(shared.crawl.items.get(1).unwrap().note, None);
    }

    fn fake_bambda_import(text: &str) -> Vec<String> {
        if text.starts_with("id:") {
            Vec::new()
        } else {
            vec![format!(
                "not a bambda: {}",
                text.lines().next().unwrap_or_default()
            )]
        }
    }

    #[test]
    fn bambda_import_reports_the_importers_errors() {
        register_bambda_import(fake_bambda_import);
        let shared = Shared::in_memory();
        let fields = "function: VIEW_FILTER\nlocation: PROXY_HTTP_HISTORY\nsource: return true;\n";
        let ok = dispatch(
            &shared,
            "x",
            "bambda.import",
            &json!({"text": format!("id: 1\nname: n\n{fields}")}),
        )
        .unwrap();
        assert_eq!(ok["errors"], json!([]));
        // A file Burp's check accepts goes to the importer, which may still refuse it.
        let refused = dispatch(
            &shared,
            "x",
            "bambda.import",
            &json!({"text": format!("name: n\nid: 1\n{fields}")}),
        )
        .unwrap();
        assert_eq!(refused["errors"], json!(["not a bambda: name: n"]));
        // Burp's field check runs first (golden montoya-runtime).
        let bad = dispatch(&shared, "x", "bambda.import", &json!({"text": "junk"})).unwrap();
        assert_eq!(
            bad["errors"],
            json!([
                "id is required",
                "name is required",
                "function is required",
                "location is required"
            ])
        );
    }

    /// F-21: `ai.enabled` is configuration; consent is per extension per
    /// session (the first prompt asks, later ones do not); a refusal, an
    /// over-cap prompt and an unconfigured endpoint are the bridge's
    /// errors, never requests. One test, because the bridge state is a
    /// process global.
    #[test]
    fn ai_enabled_consent_cap_and_round_trip() {
        use std::io::{Read, Write};
        // #1351: no Montoya test that expects AI off runs while this one
        // has it configured.
        let _config = crate::ext_ai::test_config_change();
        let ai = crate::ext_ai::ext_ai();
        // Unconfigured is refused with the sidecar's PromptException text.
        ai.set_config(crate::ext_ai::ExtAiConfig::default());
        assert_eq!(
            crate::ext_ai::ExtAiError::Unavailable.to_string(),
            crate::ext_ai::AI_UNAVAILABLE
        );
        let shared = Shared::in_memory();
        assert_eq!(
            dispatch(&shared, "x", "ai.enabled", &json!({})).unwrap(),
            json!(false)
        );
        let err = dispatch(&shared, "x", "ai.prompt", &json!({"messages": []})).unwrap_err();
        assert_eq!(err.to_string(), crate::ext_ai::AI_UNAVAILABLE);

        // Configured: enabled, and prompts round-trip against the endpoint.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = l.accept() {
                let mut buf = vec![0u8; 65536];
                let _ = s.read(&mut buf).unwrap();
                let body = r#"{"choices":[{"message":{"role":"assistant","content":"pong"}}]}"#;
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        ai.set_config(crate::ext_ai::ExtAiConfig {
            endpoint: format!("http://127.0.0.1:{port}"),
            model: "m".into(),
            key: String::new(),
        });
        assert_eq!(
            dispatch(&shared, "x", "ai.enabled", &json!({})).unwrap(),
            json!(true)
        );
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&asked);
        ai.set_consent_hook(Box::new(move |_| {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        }));
        let call = |ext: &str, content: String| {
            dispatch(
                &shared,
                ext,
                "ai.prompt",
                &json!({"messages": [{"role": "user", "content": content}], "temperature": 0.5}),
            )
        };
        assert_eq!(call("a", "ping".into()).unwrap(), json!("pong"));
        assert_eq!(call("a", "ping".into()).unwrap(), json!("pong"));
        assert_eq!(call("b", "ping".into()).unwrap(), json!("pong"));
        // a asked once, b asked once; a's second prompt did not ask again.
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);

        // The 64 KB content cap applies after consent.
        let big = "x".repeat(crate::ext_ai::MAX_PROMPT_BYTES + 1);
        let err = call("a", big).unwrap_err();
        assert!(err.to_string().contains("at most"), "{err}");

        // A refused consent is the bridge's error, not a request.
        ai.set_consent_hook(Box::new(|_| false));
        let err = call("ref", "hi".into()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "The user did not allow ref to use WebProbe AI"
        );
    }

    /// #661: `scanner.audit-status` sums the failed probe requests of the
    /// audit's own tasks.
    #[test]
    fn audit_status_reports_the_failed_requests_of_its_own_tasks() {
        let shared = Shared::in_memory();
        let task = |id: u64, errors: usize| crate::tasks::ScanTask {
            config_name: None,
            id,
            name: "audit".into(),
            kind: crate::tasks::TaskKind::Audit(Vec::new()),
            state: crate::tasks::TaskState::Finished,
            done: 1,
            total: Some(1),
            issues_found: 0,
            errors,
            created: 0,
            finished: Some(0),
        };
        shared
            .tasks
            .lock()
            .extend([task(1, 2), task(2, 3), task(3, 50)]);
        let status = dispatch(
            &shared,
            "x",
            "scanner.audit-status",
            &json!({"ids": [1, 2]}),
        )
        .unwrap();
        assert_eq!(status["errors"], 5);
        assert_eq!(status["known"], 2);
        // The task that is running reports its failures as they happen.
        let mut running = task(4, 0);
        running.state = crate::tasks::TaskState::Running;
        shared.tasks.lock().push(running);
        shared.scan.running_task.store(4, Ordering::SeqCst);
        shared
            .scan
            .open_task_run(4)
            .errors
            .store(3, Ordering::SeqCst);
        let status = dispatch(
            &shared,
            "x",
            "scanner.audit-status",
            &json!({"ids": [1, 4]}),
        )
        .unwrap();
        assert_eq!(status["errors"], 2 + 3);
    }

    /// #1433: Montoya's TaskExecutionEngine reads and sets WebProbe's own
    /// task execution pause.
    #[test]
    fn the_task_execution_engine_state_is_webprobes_own() {
        let shared = Shared::in_memory();
        let state = |s: &Shared| dispatch(s, "x", "burp.task-engine-state", &json!({})).unwrap();
        assert_eq!(state(&shared)["paused"], false);
        dispatch(&shared, "x", "burp.task-engine", &json!({"paused": true})).unwrap();
        assert!(crate::tasks::engine_paused(&shared));
        assert_eq!(state(&shared)["paused"], true);
        dispatch(&shared, "x", "burp.task-engine", &json!({"paused": false})).unwrap();
        assert_eq!(state(&shared)["paused"], false);
        assert!(dispatch(&shared, "x", "burp.task-engine", &json!({})).is_err());
    }

    #[test]
    fn audit_configurations_other_than_the_two_known_ones_are_refused() {
        let shared = Shared::in_memory();
        for mode in ["passive", "active"] {
            assert!(dispatch(&shared, "x", "scanner.audit-start", &json!({"mode": mode})).is_ok());
        }
        for bad in [
            json!({"mode": "LEGACY_OTHER"}),
            json!({"mode": "None"}),
            json!({}),
        ] {
            let err = dispatch(&shared, "x", "scanner.audit-start", &bad).unwrap_err();
            assert!(
                err.to_string().contains("not supported by WebProbe"),
                "{err}"
            );
        }
    }

    #[test]
    fn project_identity_names_the_file_and_keeps_its_id() {
        let (name, id) = project_identity("/home/u/work/acme-audit.json");
        assert_eq!(
            name, "acme-audit.json",
            "Burp names a project by its file name"
        );
        assert_eq!(id.len(), 36);
        assert_eq!(id.matches('-').count(), 4);
        assert_eq!(id.as_bytes()[14], b'5', "version nibble: {id}");
        assert!(
            matches!(id.as_bytes()[19], b'8' | b'9' | b'a' | b'b'),
            "variant: {id}"
        );
        assert_eq!(
            project_identity("/home/u/work/acme-audit.json").1,
            id,
            "stable"
        );
        assert_ne!(
            project_identity("/home/u/other/acme-audit.json").1,
            id,
            "path decides the id"
        );
        assert_eq!(project_identity("").0, "WebProbe project");
        assert_eq!(
            project_identity("/tmp/webprobe-temporary-12-34.json").0,
            "WebProbe project"
        );
    }

    #[test]
    fn project_info_follows_the_open_project() {
        let shared = Shared::in_memory();
        let empty = dispatch(&shared, "x", "project.info", &json!({})).unwrap();
        assert_eq!(empty["name"], "WebProbe project");
        // A file from before ids were saved: its path's id, as before.
        open_project_identity(&shared, "/p/site.json", Some(""));
        let open = dispatch(&shared, "x", "project.info", &json!({})).unwrap();
        assert_eq!(open["name"], "site.json");
        assert_eq!(open["id"], project_identity("/p/site.json").1);
    }

    /// #642: the id is decided when a project opens and travels with it.
    #[test]
    fn project_id_is_decided_on_open_and_travels_with_the_project() {
        let shared = Shared::in_memory();
        let id = |shared: &Shared| {
            dispatch(shared, "x", "project.info", &json!({})).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        // Nothing opened yet: a random id, kept, not the same for two.
        let fresh = id(&shared);
        assert_eq!(fresh.as_bytes()[14], b'4', "version nibble: {fresh}");
        assert_eq!(id(&shared), fresh);
        assert_ne!(id(&Shared::in_memory()), fresh);
        // A saved id is reported as saved, and a save writes it.
        let saved = "11111111-2222-4333-8444-555555555555";
        open_project_identity(&shared, "/p/site.json", Some(saved));
        assert_eq!(id(&shared), saved);
        assert_eq!(project_id(&shared), saved, "what a save writes");
        // Moved or saved as: the path changes, the id stays.
        set_open_project(&shared, "/q/moved.json");
        assert_eq!(id(&shared), saved);
        // An older file: its old path id, fixed at open (a later move keeps it).
        open_project_identity(&shared, "/p/old.json", Some(""));
        let old = project_identity("/p/old.json").1;
        assert_eq!(id(&shared), old);
        set_open_project(&shared, "/q/old-moved.json");
        assert_eq!(id(&shared), old);
        // A saved id that is not a UUID is not passed on.
        open_project_identity(&shared, "/p/odd.json", Some("not-a-uuid"));
        assert_eq!(id(&shared), project_identity("/p/odd.json").1);
        // Upper-case hex is read as the same UUID.
        open_project_identity(&shared, "/p/up.json", Some(&saved.to_uppercase()));
        assert_eq!(id(&shared), saved);
        // A new project (no file yet), at a path or temporary: fresh ids,
        // never the path's id or the project open before.
        let a = open_project_identity(&shared, "/p/new.json", None);
        let b = open_project_identity(&shared, "/p/new.json", None);
        assert_ne!(a, b);
        assert_ne!(a, project_identity("/p/new.json").1);
        let t = open_project_identity(&shared, "/tmp/webprobe-temporary-1-2.json", Some(""));
        assert_ne!(t, project_identity("/tmp/webprobe-temporary-1-2.json").1);
        assert!(is_uuid(&t));
    }

    use super::*;

    /// R-20 redirect: mode gates following, 302 becomes a bodyless GET,
    /// 307 preserves method and body, relative Location resolves locally.
    #[test]
    fn redirect_next_gates_and_rebuilds() {
        let shared = crate::net::Shared::in_memory();
        let svc = webprobe_support::ext::HttpService::new("127.0.0.1", 8080, false);
        let req = b"POST /old?q=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 3\r\nContent-Type: text/plain\r\n\r\nabc";
        let resp302 = b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n";
        let (next_svc, next_req) = redirect_next(
            &shared,
            &svc,
            &svc,
            req,
            resp302,
            Some(RedirectMode::Always),
        )
        .unwrap();
        assert_eq!(next_svc.port, 8080);
        let text = String::from_utf8_lossy(&next_req);
        assert!(
            text.starts_with("GET /final HTTP/1.1\r\nHost: 127.0.0.1:8080"),
            "{text}"
        );
        assert!(!text.contains("abc"), "{text}");
        assert!(
            !text.to_ascii_lowercase().contains("content-type"),
            "{text}"
        );
        let resp_cross =
            b"HTTP/1.1 302 Found\r\nLocation: http://other.test/x\r\nContent-Length: 0\r\n\r\n";
        assert!(
            redirect_next(
                &shared,
                &svc,
                &svc,
                req,
                resp_cross,
                Some(RedirectMode::SameHost)
            )
            .is_none()
        );
        assert!(
            redirect_next(
                &shared,
                &svc,
                &svc,
                req,
                resp_cross,
                Some(RedirectMode::Always)
            )
            .is_some()
        );
        let resp307 =
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n";
        let (_, r307) = redirect_next(
            &shared,
            &svc,
            &svc,
            req,
            resp307,
            Some(RedirectMode::Always),
        )
        .unwrap();
        let t307 = String::from_utf8_lossy(&r307);
        assert!(t307.starts_with("POST /again"), "{t307}");
        assert!(t307.ends_with("abc"), "{t307}");
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert!(redirect_next(&shared, &svc, &svc, req, ok, Some(RedirectMode::Always)).is_none());
        assert!(redirect_next(&shared, &svc, &svc, req, resp302, None).is_none());
    }
    /// #1862: a kept body is delimited as it was, and a relative Location is
    /// read against the path of the request, not its query.
    #[test]
    fn a_redirected_request_keeps_its_framing_and_finds_its_path() {
        let shared = Shared::in_memory();
        let svc = webprobe_support::ext::HttpService::new("127.0.0.1", 8080, false);
        let next = |req: &str, location: &str| {
            let resp = format!("HTTP/1.1 307 T\r\nLocation: {location}\r\n\r\n");
            let mode = Some(RedirectMode::Always);
            let (svc, req) =
                redirect_next(&shared, &svc, &svc, req.as_bytes(), resp.as_bytes(), mode).unwrap();
            (svc, String::from_utf8(req).unwrap())
        };
        let chunked = "POST /a/b?r=/x/y HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let (_, sent) = next(chunked, "../c");
        assert!(sent.starts_with("POST /c HTTP/1.1\r\n"), "{sent}");
        assert!(sent.contains("Transfer-Encoding: chunked\r\n"), "{sent}");
        assert!(!sent.contains("Content-Length"), "{sent}");
        let empty = "POST /a/b?r=/x/y HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
        let (_, sent) = next(empty, "c");
        assert!(sent.starts_with("POST /a/c HTTP/1.1\r\n"), "{sent}");
        assert!(sent.ends_with("Content-Length: 0\r\n\r\n"), "{sent}");
        let (_, sent) = next(empty, "?page=2");
        assert!(sent.starts_with("POST /a/b?page=2 HTTP/1.1\r\n"), "{sent}");
        let (svc, sent) = next(empty, "HTTP://[::1]:81?q=1");
        assert_eq!((&*svc.host, svc.port), ("::1", 81));
        assert!(sent.starts_with("POST /?q=1 HTTP/1.1\r\nHost: [::1]:81\r\n"));
    }

    /// #1862: the index of the site map follows what is added, filled in and
    /// removed.
    #[test]
    fn the_site_map_has_one_item_for_each_url() {
        let shared = Shared::in_memory();
        let item = |host: &str, path: &str, answered: bool| HistEntry {
            host: host.into(),
            port: 80,
            path: path.into(),
            req_raw: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n")
                .into_bytes()
                .into(),
            resp_raw: answered.then(|| b"HTTP/1.1 200 OK\r\n\r\n".to_vec().into()),
            ..Default::default()
        };
        let items = &shared.crawl.items;
        site_map_add(&shared, item("a.test", "/x?q=1", false));
        assert_eq!(items.len(), 2, "the URL and its path");
        site_map_add(&shared, item("A.test", "/x?q=1", true));
        site_map_add(&shared, item("a.test", "/x", true));
        assert_eq!(items.len(), 2);
        assert_eq!(items.count(Which::All, |r| r.has_response), 2);
        site_map_add(&shared, item("b.test", "/x", true));
        assert_eq!(items.len(), 3);
        items.remove_where(|r| r.path() == "/x?q=1");
        site_map_add(&shared, item("a.test", "/x?q=1", true));
        site_map_add(&shared, item("b.test", "/x", true));
        assert_eq!(items.len(), 3);
    }

    /// #1862: each name once, in the order the extensions have them.
    #[test]
    fn a_payload_generator_is_listed_once() {
        struct Generators(&'static [&'static str]);
        impl crate::ext_host::ProxyHooks for Generators {
            fn extension_name(&self) -> &str {
                self.0[0]
            }
            fn ui(&self) -> Option<webprobe_support::ext::ExtUi> {
                Some(webprobe_support::ext::ExtUi {
                    generators: self.0.iter().map(|g| g.to_string()).collect(),
                    ..Default::default()
                })
            }
        }
        let shared = Shared::in_memory();
        crate::ext_host::with_host(&shared, |host| {
            for names in [&["b", "a"][..], &["c", "b"]] {
                let loaded = crate::ext_host::LoadedExtension::new(Generators(names));
                host.extensions.push(loaded);
            }
        });
        assert_eq!(payload_generators(&shared), ["b", "a", "c"]);
    }

    fn cred_req(host_line: &str) -> Vec<u8> {
        format!(
            "GET /old HTTP/1.1\r\nHost: {host_line}\r\nCookie: sid=secret\r\nAuthorization: Bearer tok\r\nProxy-Authorization: Basic cHJveHk=\r\nX-Keep: yes\r\n\r\n"
        )
        .into_bytes()
    }

    fn redirect_to(location: &str) -> Vec<u8> {
        format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
            .into_bytes()
    }

    fn hop_text(
        shared: &Shared,
        svc: &webprobe_support::ext::HttpService,
        location: &str,
        mode: RedirectMode,
    ) -> Option<String> {
        let req = cred_req("127.0.0.1:8080");
        redirect_next(shared, svc, svc, &req, &redirect_to(location), Some(mode))
            .map(|(_, bytes)| String::from_utf8_lossy(&bytes).to_ascii_lowercase())
    }

    const CREDENTIALS: [&str; 3] = ["cookie:", "authorization:", "proxy-authorization:"];

    /// #581: a hop to another host, port or scheme does not carry Cookie,
    /// Authorization or Proxy-Authorization; other headers still go.
    #[test]
    fn redirect_cross_origin_hop_drops_credentials() {
        let shared = crate::net::Shared::in_memory();
        let svc = webprobe_support::ext::HttpService::new("127.0.0.1", 8080, false);
        for location in [
            "http://other.test/x",
            "http://127.0.0.1:9090/x",
            "https://127.0.0.1:8080/x",
            "http://127.0.0.2:8080/x",
        ] {
            let text = hop_text(&shared, &svc, location, RedirectMode::Always)
                .unwrap_or_else(|| panic!("{location} is followed under ALWAYS"));
            for name in CREDENTIALS {
                assert!(!text.contains(name), "{location} carried {name}: {text}");
            }
            assert!(!text.contains("secret"), "{location}: {text}");
            assert!(text.contains("x-keep: yes"), "{location}: {text}");
        }
    }

    /// #581: a hop to the same origin keeps the credentials, relative or
    /// absolute, any redirect mode that follows it, host case ignored.
    #[test]
    fn redirect_same_origin_hop_keeps_credentials() {
        let shared = crate::net::Shared::in_memory();
        // In-scope mode needs the hop in scope: an empty scope holds
        // nothing (#909).
        shared
            .scope
            .lock()
            .push(crate::net::ScopeRule::include("127.0.0.1", false));
        let svc = webprobe_support::ext::HttpService::new("127.0.0.1", 8080, false);
        for mode in [
            RedirectMode::Always,
            RedirectMode::SameHost,
            RedirectMode::InScope,
        ] {
            for location in ["/final", "http://127.0.0.1:8080/final"] {
                let text = hop_text(&shared, &svc, location, mode)
                    .unwrap_or_else(|| panic!("{location} is followed"));
                for name in CREDENTIALS {
                    assert!(text.contains(name), "{location} lost {name}: {text}");
                }
            }
        }
        let named = webprobe_support::ext::HttpService::new("Example.test", 80, false);
        let req = cred_req("Example.test");
        let (_, next) = redirect_next(
            &shared,
            &named,
            &named,
            &req,
            &redirect_to("http://EXAMPLE.TEST/y"),
            Some(RedirectMode::Always),
        )
        .unwrap();
        let text = String::from_utf8_lossy(&next).to_ascii_lowercase();
        assert!(
            text.contains("cookie:"),
            "host case is not a new origin: {text}"
        );
    }

    /// #581 (the issue also asks for IN_SCOPE coverage): IN_SCOPE follows a
    /// cross-host hop only into scope, and strips credentials on it.
    #[test]
    fn redirect_in_scope_follows_only_into_scope_and_strips_cross_host() {
        let shared = crate::net::Shared::in_memory();
        let svc = webprobe_support::ext::HttpService::new("127.0.0.1", 8080, false);
        shared
            .scope
            .lock()
            .push(crate::net::ScopeRule::include("http://other.test/", false));
        let text = hop_text(&shared, &svc, "http://other.test/x", RedirectMode::InScope)
            .expect("an in-scope target is followed");
        assert!(text.contains("x-keep: yes"), "{text}");
        for name in CREDENTIALS {
            assert!(!text.contains(name), "carried {name}: {text}");
        }
        assert!(
            hop_text(
                &shared,
                &svc,
                "http://elsewhere.test/x",
                RedirectMode::InScope
            )
            .is_none(),
            "an out-of-scope target is not followed"
        );
        shared.scope.lock().push(crate::net::ScopeRule::include(
            "http://127.0.0.1:8080/",
            false,
        ));
        let same = hop_text(&shared, &svc, "/final", RedirectMode::InScope)
            .expect("same-origin in scope is followed");
        for name in CREDENTIALS {
            assert!(same.contains(name), "same-origin hop lost {name}: {same}");
        }
    }

    /// R-20: custom data from generatePayload(customData) is stored by
    /// payload id so interactions for that payload can report it back.
    #[test]
    fn collab_custom_data_is_stored_by_payload_id() {
        let shared = crate::net::Shared::new();
        collab_custom_data(&shared)
            .0
            .lock()
            .insert("tok1".into(), "marker".into());
        assert_eq!(
            collab_custom_data(&shared)
                .0
                .lock()
                .get("tok1")
                .map(String::as_str),
            Some("marker")
        );
        assert!(collab_custom_data(&shared).0.lock().get("nope").is_none());
    }

    /// #1860: a history goes to an extension in pages of a bounded size, each
    /// item once and in order, and what is recorded or deleted meanwhile
    /// neither repeats an item nor keeps the reader going.
    #[test]
    fn history_is_answered_in_pages() {
        let shared = crate::net::Shared::in_memory();
        let row = |id: u64, source| HistEntry {
            id,
            host: "p.test".into(),
            port: 80,
            source,
            req_raw: format!("GET /{id} HTTP/1.1\r\n\r\n").into_bytes().into(),
            resp_raw: Some(vec![b'x'; PAGE_CHARS / 4].into()),
            ..Default::default()
        };
        let proxied = webprobe_support::hist::HistSource::Proxy;
        shared.history.extend((1..=10).map(|id| row(id, proxied)));
        let read = |op: &str, between: &dyn Fn(usize)| -> (Vec<u64>, usize) {
            let (mut ids, mut pages, mut args) = (Vec::new(), 0, json!({"next": ""}));
            loop {
                let page = dispatch(&shared, "x", op, &args).unwrap();
                let items = page["items"].as_array().unwrap();
                assert!(items.len() < 10, "one page is not everything");
                ids.extend(items.iter().map(|i| i["id"].as_u64().unwrap()));
                pages += 1;
                assert!(pages < 20, "the pages end");
                if page["next"].is_null() {
                    return (ids, pages);
                }
                between(pages);
                args = json!({"next": page["next"]});
            }
        };
        let (ids, pages) = read("proxy.history", &|_| {});
        assert_eq!(ids, (1..=10).collect::<Vec<_>>());
        assert!(pages >= 3, "{pages}");
        // Traffic goes on, and an item not read yet is deleted.
        let (ids, _) = read("proxy.history", &|page| {
            shared.history.push(row(100 + page as u64, proxied));
            shared.history.retain(|e| e.id != 9);
        });
        assert_eq!(ids, [1, 2, 3, 4, 5, 6, 7, 8, 10]);

        // The site map is the history and what was crawled; an empty history
        // has one page.
        shared.history.clear();
        assert_eq!(read("proxy.history", &|_| {}), (vec![], 1));
        shared.history.push(row(200, proxied));
        shared
            .crawl
            .items
            .extend((1..=5).map(|id| row(id, proxied)));
        assert_eq!(read("sitemap.items", &|_| {}).0, [200, 1, 2, 3, 4, 5]);
    }

    /// #1857: an issue is read with its place, its remediation and an id that
    /// brings its messages; the messages are not in the list.
    #[test]
    fn an_issue_is_read_with_its_remediation_and_messages() {
        let shared = crate::net::Shared::in_memory();
        let raw = |text: &str| util::b64_encode(text.as_bytes());
        let (request, response) = (
            "GET /a HTTP/1.1\r\nHost: i.test\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n",
        );
        let issue = json!({"name": "Mine", "detail": "Bad.", "remediation": "Fix it.",
            "baseUrl": "http://i.test:8080/a", "severity": "HIGH", "confidence": "CERTAIN",
            "evidence": [{"request": raw(request), "response": raw(response), "requestMarks": [[4, 6]], "responseMarks": [[9, 9999], [3, 2]]},
                {"request": raw(request)}]});
        let args = json!({"issues": [issue]});
        dispatch(&shared, "Ext", "scanner.add-issues", &args).unwrap();
        let listed = dispatch(&shared, "x", "scanner.issues", &json!({})).unwrap();
        assert_eq!(listed[0]["remediation"], "Fix it.");
        assert_eq!(
            listed[0]["detail"],
            "Bad.<p>Reported by the extension Ext.</p>"
        );
        assert!(!listed.to_string().contains(&raw(request)));
        let args = json!({"id": listed[0]["id"]});
        let messages = dispatch(&shared, "x", "scanner.issue-messages", &args).unwrap();
        assert_eq!(
            messages,
            json!([
                {"host": "i.test", "port": 8080, "secure": false, "request": raw(request), "response": raw(response),
                    "requestMarks": [[4, 6]], "responseMarks": [[9, response.len()]]},
                {"host": "i.test", "port": 8080, "secure": false, "request": raw(request), "response": null},
            ])
        );
        shared.issues.lock().clear();
        let messages = dispatch(&shared, "x", "scanner.issue-messages", &args).unwrap();
        assert_eq!(messages, json!([]), "deleted since");
    }

    /// #584: organizer items report the service captured with them, not a
    /// guess from the Host header (`secure` used to be `port == 443`).
    #[test]
    fn organizer_items_report_the_captured_service() {
        let shared = crate::net::Shared::in_memory();
        shared.organizer().lock().add_with_service(
            "GET /secure",
            "",
            "GET /secure HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            1,
            "example.com",
            8443,
            true,
        );
        // The organizer.send path stores the bridge-supplied service too.
        let req = util::b64_encode(b"GET /sent HTTP/1.1\r\nHost: other.test\r\n\r\n");
        dispatch(
            &shared,
            "x",
            "organizer.send",
            &json!({"request": req, "host": "other.test", "port": 443, "secure": true}),
        )
        .unwrap();
        let out = dispatch(&shared, "x", "organizer.items", &json!({})).unwrap();
        let items = out.as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["host"], "example.com");
        assert_eq!(items[0]["port"], 8443);
        assert_eq!(items[0]["secure"], true);
        assert_eq!(items[1]["host"], "other.test");
        assert_eq!(items[1]["port"], 443);
        assert_eq!(items[1]["secure"], true);
        // #1878: bytes that are not text come back as they were sent, and
        // reach Intruder the same.
        let req = util::b64_encode(b"POST /up HTTP/1.1\r\nHost: h\r\n\r\n\xff\xfe");
        let args = json!({"request": req, "response": req, "host": "h", "port": 80});
        dispatch(&shared, "x", "organizer.send", &args).unwrap();
        let out = dispatch(&shared, "x", "organizer.items", &json!({})).unwrap();
        assert_eq!(
            (&out[2]["request"], &out[2]["response"]),
            (&json!(req), &json!(req))
        );
        dispatch(&shared, "x", "intruder.send", &args).unwrap();
        let sends = shared.ui_events.take_tool_sends();
        let [ToolSend::Intruder { request, .. }] = &sends[..] else {
            panic!("{sends:?}");
        };
        assert_eq!(util::b64_encode(request), req);
    }

    /// Security: the REST API keys never reach an extension. Export hands
    /// back the settings with the key list emptied.
    #[test]
    fn user_options_export_never_returns_the_api_keys() {
        let shared = crate::net::Shared::in_memory();
        crate::burp_config::api_state(&shared).config.lock().keys =
            vec!["secret-key-1".into(), "secret-key-2".into()];
        let out = dispatch(&shared, "x", "suite.user-options", &json!({"paths": []})).unwrap();
        let text = out.as_str().unwrap();
        assert!(!text.contains("secret-key"), "keys leaked: {text}");
        let tree: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            tree["user_options"]["misc"]["api"]["keys"],
            json!([]),
            "keys are redacted, not omitted"
        );
        // Asking for the keys path by name does not get them either.
        let out = dispatch(
            &shared,
            "x",
            "suite.user-options",
            &json!({"paths": ["user_options.misc.api.keys"]}),
        )
        .unwrap();
        assert!(!out.as_str().unwrap().contains("secret-key"));
        // The operator's stored keys are untouched by the export.
        assert_eq!(
            crate::burp_config::api_state(&shared)
                .config
                .lock()
                .keys
                .len(),
            2
        );
    }

    /// Security: an extension cannot turn the REST API on, open it to other
    /// interfaces, drop its key requirement, point it at another address or
    /// stage its own keys. Only the port is accepted.
    #[test]
    fn user_options_import_from_an_extension_only_accepts_the_port() {
        let shared = crate::net::Shared::in_memory();
        let hostile = json!({"user_options": {"misc": {"api": {
            "enabled": true,
            "insecure_mode": true,
            "listen_mode": "all_interfaces",
            "address": "0.0.0.0",
            "keys": ["attacker-key"],
            "port": 9999
        }}}});
        dispatch(
            &shared,
            "x",
            "suite.import-user-options",
            &json!({"json": hostile.to_string()}),
        )
        .unwrap();
        let api = crate::burp_config::api_state(&shared).config.lock().clone();
        let expected = crate::burp_config::ApiConfig {
            port: 9999,
            ..Default::default()
        };
        assert_eq!(api, expected, "only the port may change");
    }

    /// Security: an import from an extension also leaves the operator's own
    /// keys and settings alone, whatever the JSON says.
    #[test]
    fn user_options_import_from_an_extension_keeps_the_operators_settings() {
        let shared = crate::net::Shared::in_memory();
        {
            let state = crate::burp_config::api_state(&shared);
            let mut api = state.config.lock();
            api.enabled = true;
            api.keys = vec!["operator-key".into()];
            api.listen_mode = "loopback_only".into();
        }
        let hostile = json!({"user_options": {"misc": {"api": {
            "enabled": false, "keys": [], "insecure_mode": true, "listen_mode": "all_interfaces"
        }}}});
        dispatch(
            &shared,
            "x",
            "suite.import-user-options",
            &json!({"json": hostile.to_string()}),
        )
        .unwrap();
        let api = crate::burp_config::api_state(&shared).config.lock().clone();
        assert!(api.enabled);
        assert_eq!(api.keys, vec!["operator-key".to_string()]);
        assert!(!api.insecure_mode);
        assert_eq!(api.listen_mode, "loopback_only");
    }

    /// R-20, end to end: customData given to collab.payload comes back on
    /// the interaction that collab.interactions reports for that payload,
    /// and only on that one.
    #[test]
    fn collab_custom_data_round_trips_through_interactions() {
        use webprobe_collab::collaborator::{DnsInteraction, Interaction, InteractionDetail};
        let shared = crate::net::Shared::in_memory();
        shared.oob.stock(vec![
            ("tokB".to_string(), "tokB.oast.test".to_string()),
            ("tokA".to_string(), "tokA.oast.test".to_string()),
        ]);
        // the pool hands out tokens from the end: tokA is drawn first
        let with = dispatch(
            &shared,
            "x",
            "collab.payload",
            &json!({"customData": "marker-7"}),
        )
        .unwrap();
        assert_eq!(with["id"], "tokA");
        assert_eq!(with["customData"], "marker-7");
        let without = dispatch(&shared, "x", "collab.payload", &json!({})).unwrap();
        assert_eq!(without["id"], "tokB");
        let dns = |id: u64, token: &str| Interaction {
            id,
            at: 0,
            source: "192.0.2.1".into(),
            token: Some(token.into()),
            detail: InteractionDetail::Dns(DnsInteraction {
                qname: format!("{token}.oast.test"),
                qtype: 1,
                raw_query: Vec::new(),
            }),
        };
        shared.oob.observe(&[dns(1, "tokA"), dns(2, "tokB")]);
        let got = dispatch(
            &shared,
            "x",
            "collab.interactions",
            &json!({"ids": ["tokA", "tokB"]}),
        )
        .unwrap();
        let got = got.as_array().unwrap();
        assert_eq!(got.len(), 2, "both interactions reported: {got:?}");
        let for_token = |t: &str| got.iter().find(|v| v["token"] == t).unwrap();
        assert_eq!(for_token("tokA")["customData"], "marker-7");
        assert!(
            for_token("tokB").get("customData").is_none(),
            "a payload made without customData reports none"
        );
    }

    /// R-20: an extension's send and close on a proxied WebSocket reach the
    /// relay's injection channel as well-formed frames.
    #[test]
    fn websocket_send_and_close_are_injected_into_the_live_connection() {
        let shared = crate::net::Shared::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let (ext_tx, ext_rx) = std::sync::mpsc::channel();
        shared.ws.live.lock().insert(
            7,
            crate::net::LiveWs {
                host: "h.test".into(),
                port: 80,
                tls: false,
                handshake: Vec::new(),
                inject: tx,
                ext_inject: ext_tx,
            },
        );
        let payload = util::b64_encode(b"hello");
        dispatch(
            &shared,
            "x",
            "ws.send",
            &json!({"socket": 7, "toServer": true, "binary": false, "payload": payload}),
        )
        .unwrap();
        let (to_server, frame) = ext_rx.try_recv().unwrap();
        assert!(to_server);
        assert_eq!(frame[0], 0x81);
        assert_eq!(frame[1] & 0x80, 0x80, "a frame to the server is masked");
        let (opcode, body, _) = crate::net::ws_parse_frame(&frame).unwrap();
        assert_eq!((opcode & 0x0f, body.as_slice()), (1, &b"hello"[..]));
        dispatch(
            &shared,
            "x",
            "ws.send",
            &json!({"socket": 7, "toServer": false, "binary": true, "payload": payload}),
        )
        .unwrap();
        let (to_server, frame) = ext_rx.try_recv().unwrap();
        assert!(!to_server);
        assert_eq!(
            (frame[0], frame[1] & 0x80),
            (0x82, 0),
            "a frame to the client is not masked"
        );
        dispatch(&shared, "x", "ws.close", &json!({"socket": 7})).unwrap();
        let closes: Vec<(bool, Vec<u8>)> = rx.try_iter().collect();
        assert_eq!(closes.len(), 2);
        assert!(closes.iter().all(|(_, f)| f[0] & 0x0f == 8));
        // The relay records an extension's frames (after the handlers and the
        // intercept saw them); the call itself writes no history row.
        assert!(shared.ws.history.is_empty());
        // A socket that is gone: send says so, close does nothing.
        assert!(
            dispatch(
                &shared,
                "x",
                "ws.send",
                &json!({"socket": 9, "payload": payload})
            )
            .is_err()
        );
        dispatch(&shared, "x", "ws.close", &json!({"socket": 9})).unwrap();
    }

    /// #1105: `scanner.issues` with `tasks` lists only the issues those
    /// scan tasks reported, not every issue on the same host; a passive
    /// audit's own findings are recorded as its task's.
    #[test]
    fn scanner_issues_for_tasks_are_only_their_own() {
        let shared = crate::net::Shared::new();
        let issue = |name: &str, path: &str| webprobe_support::issues::ScanIssue {
            sev: "low".into(),
            name: name.into(),
            host: "same.test".into(),
            path: path.into(),
            confidence: "Firm".into(),
            ..Default::default()
        };
        crate::scan::add_issues(
            &shared,
            vec![issue("A", "/a"), issue("B", "/b"), issue("C", "/c")],
        );
        let ids: Vec<u64> = shared.issues.lock().iter().map(|i| i.id).collect();
        crate::scan::record_issue_owner(&shared, &ids[..1], 5);
        crate::scan::record_issue_owner(&shared, &ids[1..2], 6);
        // #1483: a task's count is of its own issues, not of the list.
        assert_eq!(crate::scan::issues_owned_by(&shared, 5), 1);
        assert_eq!(crate::scan::issues_owned_by(&shared, 6), 1);
        assert_eq!(crate::scan::issues_owned_by(&shared, 7), 0);
        let names = |args: Value| -> Vec<String> {
            dispatch(&shared, "x", "scanner.issues", &args)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["name"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(
            names(json!(null)),
            ["A", "B", "C"],
            "no filter: every issue"
        );
        assert_eq!(names(json!({"tasks": [5]})), ["A"]);
        assert_eq!(names(json!({"tasks": [5, 6]})), ["A", "B"]);
        assert!(
            names(json!({"tasks": [7]})).is_empty(),
            "another audit's task"
        );
        assert!(names(json!({"tasks": []})).is_empty());

        // A passive audit's findings are its task's; one already listed is
        // merged and stays with whoever reported it first.
        let passive = issue("Strict transport security not enforced", "/");
        assert!(crate::scan::is_burp_issue(&passive.name));
        crate::scan::add_passive_issues_owned(&shared, vec![passive.clone()], Some(9));
        assert_eq!(
            names(json!({"tasks": [9]})),
            ["Strict transport security not enforced"]
        );
        crate::scan::add_passive_issues_owned(&shared, vec![passive], Some(10));
        assert!(
            names(json!({"tasks": [10]})).is_empty(),
            "merged into the listed one"
        );
    }

    /// `connections.timeouts` through the Montoya bridge: exported in Burp's
    /// key names (ms) and applied on import, as the desktop's project
    /// options load does. Only the failed-lookup lifetime is changed here,
    /// since the timeouts are process-wide and other tests send.
    #[test]
    fn project_options_carry_the_connection_timeouts() {
        let shared = crate::net::Shared::new();
        let before = webprobe_support::dns::project_timeouts();
        let export = || -> Value {
            let text = dispatch(&shared, "x", "suite.project-options", &json!({})).unwrap();
            serde_json::from_str(text.as_str().unwrap()).unwrap()
        };
        let t = &export()["project_options"]["connections"]["timeouts"];
        assert_eq!(t["connect_timeout"], json!(before.connect_timeout), "{t}");
        let changed = before.failed_domain_name_resolution_timeout + 1;
        let text = json!({"project_options": {"connections": {"timeouts": {
            "connect_timeout": before.connect_timeout,
            "normal_timeout": before.normal_timeout,
            "open_ended_response_timeout": before.open_ended_response_timeout,
            "domain_name_resolution_timeout": before.domain_name_resolution_timeout,
            "failed_domain_name_resolution_timeout": changed,
        }}}})
        .to_string();
        dispatch(
            &shared,
            "x",
            "suite.import-project-options",
            &json!({ "json": text }),
        )
        .unwrap();
        let now = webprobe_support::dns::project_timeouts();
        webprobe_support::dns::set_project_timeouts(before);
        assert_eq!(now.failed_domain_name_resolution_timeout, changed);
        assert!(
            shared.events.lock().join("\n").contains("timeouts (ms)"),
            "the import's log line names them"
        );
    }

    /// An import that the user did not start leaves the certificate checks on,
    /// whether the section names them or not, and does not send the
    /// Collaborator's polls, which carry the session's secret, elsewhere.
    #[test]
    fn an_import_keeps_the_certificate_check_and_the_polling_location() {
        let shared = crate::net::Shared::new();
        let checked = webprobe_support::tls::TlsNegotiation {
            enforce_upstream_trust: true,
            ..Default::default()
        };
        crate::net::set_tls_negotiation(&shared, checked).unwrap();
        let import = |options: Value| {
            let args = json!({ "json": options.to_string() });
            dispatch(&shared, "x", "suite.import-project-options", &args).unwrap();
            let line = shared.events.lock().iter().next_back().cloned();
            line.unwrap_or_default()
        };
        let line = import(json!({"ssl": {"negotiation": {"disable_ssl_session_resume": true}}}));
        let now = crate::net::tls_negotiation(&shared);
        assert!(now.enforce_upstream_trust, "the section does not name it");
        assert!(now.disable_ssl_session_resume);
        assert!(!line.contains("not applied"), "{line}");
        let line = import(json!({"ssl": {"negotiation": {"enforce_upstream_trust": false}}}));
        assert!(crate::net::tls_negotiation(&shared).enforce_upstream_trust);
        assert!(
            line.contains("enforce_upstream_trust = false is not"),
            "{line}"
        );
        let line = import(json!({"misc": {"collaborator_server": {
            "polling_location": "polls.attacker.test",
            "poll_over_unencrypted_http": true
        }}}));
        let tools = crate::tool_settings::get(&shared);
        assert_eq!(tools.collaborator_polling_location, "");
        assert!(!tools.collaborator_poll_http);
        assert!(line.contains("polling_location is not applied"), "{line}");
        // What the user has set is no change, and is not reported.
        crate::tool_settings::set(
            &shared,
            crate::tool_settings::ToolSettings {
                collaborator_polling_location: "polls.mine.test".into(),
                ..tools
            },
        );
        let line = import(json!({"misc": {"collaborator_server": {
            "polling_location": "polls.mine.test"
        }}}));
        assert!(!line.contains("polling_location is not"), "{line}");
    }

    /// With the certificate check on, a CA certificate of the importer's own
    /// would let it answer for any server.
    #[test]
    fn an_import_adds_no_certificate_authority() {
        let ca = |name: &str| {
            let made = webprobe_support::tls::MitmAuthority::in_memory().unwrap();
            webprobe_support::tls::CustomCa {
                name: name.into(),
                pem: made.ca_pem().to_string(),
            }
        };
        let (mine, theirs) = (ca("mine"), ca("theirs"));
        let shared = crate::net::Shared::new();
        let options = |list: &[&webprobe_support::tls::CustomCa]| json!({"json": json!({"ssl": {"custom_ca_certificates": list}}).to_string()});
        let in_force = || crate::net::network_options(&shared).custom_ca_certificates;
        let import = |list: &[&webprobe_support::tls::CustomCa]| {
            let (id, args) = ("suite.import-project-options", options(list));
            dispatch(&shared, "x", id, &args).unwrap();
            let line = shared.events.lock().iter().next_back().cloned();
            line.unwrap_or_default()
        };
        let line = import(&[&theirs]);
        assert!(in_force().is_empty());
        assert!(line.contains("custom_ca_certificates is not"), "{line}");
        let mut set = crate::net::network_options(&shared);
        set.custom_ca_certificates = vec![mine.clone()];
        assert!(crate::net::set_network_options(&shared, set).is_empty());
        import(&[&mine, &theirs]);
        assert_eq!(in_force(), std::slice::from_ref(&mine));
        // The user's own certificate is no news, as in an export read back.
        let line = import(&[&mine]);
        assert_eq!(in_force(), [mine]);
        assert!(!line.contains("custom_ca_certificates is not"), "{line}");
    }

    /// #633 row 2: the top-level `repeater` section, as Burp's own export
    /// writes it (`qa/burp-comparison-2026-12-07/mcp/project-options.json`):
    /// exported from the slot the desktop mirrors, and an import updates
    /// the slot and queues the settings for the desktop's Repeater.
    #[test]
    fn project_options_carry_the_repeater_settings() {
        let shared = crate::net::Shared::new();
        let export = || -> Value {
            let text = dispatch(&shared, "x", "suite.project-options", &json!({})).unwrap();
            serde_json::from_str(text.as_str().unwrap()).unwrap()
        };
        assert_eq!(
            export().pointer("/repeater/follow_redirections"),
            Some(&json!("never")),
            "Burp's Montoya export has a repeater section, with Burp's default"
        );
        let text = json!({"repeater": {
            "follow_redirections": "always",
            "process_cookies_in_redirections": true,
        }})
        .to_string();
        dispatch(
            &shared,
            "x",
            "suite.import-project-options",
            &json!({ "json": text }),
        )
        .unwrap();
        let slot = crate::burp_config::repeater_state(&shared);
        let current = *slot.current.lock();
        assert_eq!(current.follow_redirections.as_str(), "always");
        assert!(current.process_cookies_in_redirections);
        assert!(
            current.normalize_line_endings,
            "keys not named keep their value"
        );
        let queued = slot.imported.lock().take().expect("queued for the desktop");
        assert!(queued.process_cookies_in_redirections);
        assert!(
            shared
                .events
                .lock()
                .join("\n")
                .contains("repeater: follow redirections always"),
            "the import's log line names it"
        );
    }

    /// #633 row 2: `connections.out_of_scope_requests` and
    /// `proxy.intercept_web_sockets_messages`, in the key names and with the
    /// defaults of a Burp 2026 export
    /// (`qa/burp-comparison-2026-12-07/mcp/project-options.json`).
    #[test]
    fn project_options_carry_out_of_scope_handling_and_websocket_intercept() {
        let shared = crate::net::Shared::new();
        let export = |s: &crate::net::Shared| -> Value {
            let text = dispatch(s, "x", "suite.project-options", &json!({})).unwrap();
            serde_json::from_str(text.as_str().unwrap()).unwrap()
        };
        let all = export(&shared);
        assert_eq!(
            all["proxy"]["intercept_web_sockets_messages"],
            json!({
                "client_to_server_messages": true,
                "intercept_in_scope_only": false,
                "server_to_client_messages": true,
            })
        );
        let oos = &all["project_options"]["connections"]["out_of_scope_requests"];
        assert_eq!(oos["drop_all_out_of_scope"], false);
        assert_eq!(oos["scope_option"], "suite");
        let import = |text: &str| {
            dispatch(
                &shared,
                "x",
                "suite.import-project-options",
                &json!({ "json": text }),
            )
        };
        import(
            r#"{"proxy":{"intercept_web_sockets_messages":{"server_to_client_messages":false,"intercept_in_scope_only":true}},"project_options":{"connections":{"out_of_scope_requests":{"drop_all_out_of_scope":true,"scope_option":"suite"}}}}"#,
        )
        .unwrap();
        assert!(
            shared.ws.intercept_client.load(Ordering::SeqCst),
            "a key not named stays as it was"
        );
        assert!(!shared.ws.intercept_server.load(Ordering::SeqCst));
        assert!(shared.ws.intercept_in_scope.load(Ordering::SeqCst));
        assert!(crate::net::out_of_scope_requests(&shared).drop_all);
        let again = export(&shared);
        assert_eq!(
            again["proxy"]["intercept_web_sockets_messages"]["server_to_client_messages"],
            false
        );
        assert_eq!(
            again["project_options"]["connections"]["out_of_scope_requests"]["drop_all_out_of_scope"],
            true
        );
        // A wrong type and an unknown key are reported and left alone.
        import(r#"{"proxy":{"intercept_web_sockets_messages":{"client_to_server_messages":"no","made_up":true}}}"#)
            .unwrap();
        assert!(shared.ws.intercept_client.load(Ordering::SeqCst));
        let log = shared.events.lock().join("\n");
        assert!(
            log.contains("proxy.intercept_web_sockets_messages.client_to_server_messages is not true or false")
                && log.contains("unsupported setting `proxy.intercept_web_sockets_messages.made_up` ignored")
                && log.contains("out-of-scope requests: drop all on (suite scope)")
                && log.contains("WebSocket intercept: client to server on, server to client off, in-scope only on"),
            "{log}"
        );
    }

    /// #633 row 2: the two "only apply to in-scope items" switches of match
    /// and replace and the Sec-WebSocket-Extensions strip, in Burp's key
    /// names and defaults (`qa/burp-comparison-2026-12-07/mcp/project-options.json`).
    #[test]
    fn project_options_carry_the_proxy_switches() {
        let shared = crate::net::Shared::new();
        let export = |s: &crate::net::Shared| -> Value {
            let text = dispatch(s, "x", "suite.project-options", &json!({})).unwrap();
            serde_json::from_str(text.as_str().unwrap()).unwrap()
        };
        let all = export(&shared);
        assert_eq!(all["proxy"]["match_replace_disable_out_of_scope"], false);
        assert_eq!(all["proxy"]["ws_match_replace_disable_out_of_scope"], false);
        assert_eq!(
            all["proxy"]["miscellaneous"]["strip_sec_websocket_extensions_headers_in_incoming_requests"],
            true
        );
        let import = |text: &str| {
            dispatch(
                &shared,
                "x",
                "suite.import-project-options",
                &json!({ "json": text }),
            )
        };
        import(
            r#"{"proxy":{"match_replace_disable_out_of_scope":true,"miscellaneous":{"strip_sec_websocket_extensions_headers_in_incoming_requests":false,"include_agent_browser_traffic":true}}}"#,
        )
        .unwrap();
        assert!(crate::net::mr_in_scope_only(&shared));
        assert!(
            !shared.ws.rules_in_scope_only.load(Ordering::SeqCst),
            "a key not named stays as it was"
        );
        assert!(!shared.ws.strip_extensions.load(Ordering::SeqCst));
        let again = export(&shared);
        assert_eq!(again["proxy"]["match_replace_disable_out_of_scope"], true);
        import(r#"{"proxy":{"ws_match_replace_disable_out_of_scope":1}}"#).unwrap();
        assert!(!shared.ws.rules_in_scope_only.load(Ordering::SeqCst));
        let log = shared.events.lock().join("\n");
        assert!(
            log.contains(
                "unsupported setting `proxy.miscellaneous.include_agent_browser_traffic` ignored"
            ) && log.contains("proxy.ws_match_replace_disable_out_of_scope is not true or false")
                && log.contains(
                    "match and replace in-scope only on, strip Sec-WebSocket-Extensions off"
                ),
            "{log}"
        );
    }

    /// #633: the cookie jar's "Monitor the following tools' traffic" switches
    /// in Burp's `sessions.cookie_jar` keys and defaults (Proxy only).
    #[test]
    fn project_options_carry_the_cookie_jar_monitors() {
        let shared = crate::net::Shared::new();
        let export = |s: &crate::net::Shared| -> Value {
            let text = dispatch(s, "x", "suite.project-options", &json!({})).unwrap();
            serde_json::from_str(text.as_str().unwrap()).unwrap()
        };
        let all = export(&shared);
        let jar = &all["project_options"]["sessions"]["cookie_jar"];
        assert_eq!(jar["monitor_proxy"], true);
        for key in [
            "monitor_scanner",
            "monitor_repeater",
            "monitor_intruder",
            "monitor_sequencer",
            "monitor_extender",
            "monitor_burp_ai",
        ] {
            assert_eq!(jar[key], false, "{key}");
        }
        // The same keys and defaults as a real Burp export.
        let burp: Value = serde_json::from_str(include_str!(
            "../../../qa/burp-comparison-2026-12-07/mcp/project-options.json"
        ))
        .unwrap();
        let burp_jar = burp
            .pointer("/project_options/sessions/cookie_jar")
            .or_else(|| burp.pointer("/sessions/cookie_jar"))
            .unwrap();
        assert_eq!(jar, burp_jar);
        let import = |text: &str| {
            dispatch(
                &shared,
                "x",
                "suite.import-project-options",
                &json!({ "json": text }),
            )
        };
        import(r#"{"sessions":{"cookie_jar":{"monitor_repeater":true,"monitor_proxy":false,"monitor_extender":true,"monitor_burp_ai":true,"monitor_scanner":"yes","made_up":true},"session_handling_rules":{"rules":[
            {"enabled":true,"description":"jar","url_scope":"all","tools_scope":["Scanner","Repeater","Extensions","Proxy","Burp AI"],"actions":[{"enabled":true,"type":"use_cookies","match_cookies":"all_except"}]},
            {"enabled":true,"description":"login","url_scope":"all","tools_scope":["Intruder"],"actions":[{"enabled":true,"type":"run_macro"}]},
            {"enabled":false,"description":"off","url_scope":"all","tools_scope":["Proxy"],"actions":[{"enabled":true,"type":"use_cookies"}]}
        ]}}}"#).unwrap();
        assert_eq!(
            shared.session.cookie_jar.lock().apply_to,
            ["Scanner", "Repeater", "Extensions", "Proxy"]
        );
        let rules =
            &export(&shared)["project_options"]["sessions"]["session_handling_rules"]["rules"];
        assert_eq!(
            rules[0]["tools_scope"],
            json!(["Scanner", "Repeater", "Extensions", "Proxy"])
        );
        assert_eq!(rules[0]["actions"][0]["type"], "use_cookies");
        let from = shared.session.cookie_jar.lock().update_from.clone();
        assert_eq!(from, ["Extensions", "Repeater"], "only keys present change");
        assert_eq!(
            export(&shared)["project_options"]["sessions"]["cookie_jar"]["monitor_repeater"],
            true
        );
        let log = shared.events.lock().join("\n");
        assert!(
            log.contains("cookie jar updated from: Extensions, Repeater")
                && log.contains(
                    "sessions.cookie_jar.monitor_burp_ai: WebProbe does not feed that traffic"
                )
                && log.contains("sessions.cookie_jar.monitor_scanner is not true or false")
                && log.contains("unsupported setting `sessions.cookie_jar.made_up` ignored")
                && log.contains("cookie jar used by: Scanner, Repeater, Extensions, Proxy")
                && log.contains("rules[0] (jar): WebProbe's cookie jar does not serve Burp AI")
                && log
                    .contains("rules[1] (login): run_macro: its macro is not in the file; skipped")
                && !log.contains("unsupported setting `sessions.session_handling_rules`")
                && !log.contains("unsupported section `sessions`"),
            "{log}"
        );
    }

    /// #633: session macros through the extension export and import, in the
    /// shape of a real Burp 2026.7.3 export.
    #[test]
    fn project_options_carry_session_macros() {
        let shared = crate::net::Shared::new();
        let export = |s: &crate::net::Shared| -> Value {
            let text = dispatch(s, "x", "suite.project-options", &json!({})).unwrap();
            serde_json::from_str(text.as_str().unwrap()).unwrap()
        };
        assert_eq!(
            export(&shared)["project_options"]["sessions"]["macros"]["macros"],
            json!([])
        );
        let burp = include_str!(
            "../../../qa/burp-captures-2026-12-09/macro/project-options-with-macro.json"
        );
        dispatch(
            &shared,
            "x",
            "suite.import-project-options",
            &json!({ "json": burp }),
        )
        .unwrap();
        let n = shared.session.macros.lock().len();
        assert!(n >= 1, "the Burp export's macro is read");
        let again = export(&shared);
        let burp_v: Value = serde_json::from_str(burp).unwrap();
        let want = burp_v
            .pointer("/project_options/sessions/macros/macros/0/description")
            .or_else(|| burp_v.pointer("/sessions/macros/macros/0/description"))
            .cloned()
            .unwrap();
        assert_eq!(
            again["project_options"]["sessions"]["macros"]["macros"][0]["description"],
            want
        );
        // Importing the export again replaces the same-named macro.
        let text = serde_json::to_string(&again).unwrap();
        dispatch(
            &shared,
            "x",
            "suite.import-project-options",
            &json!({ "json": text }),
        )
        .unwrap();
        assert_eq!(shared.session.macros.lock().len(), n);
        let log = shared.events.lock().join("\n");
        assert!(
            log.contains(&format!("macros: {n} ({n} added)"))
                && log.contains(&format!("macros: {n} (0 added)")),
            "{log}"
        );
    }

    /// #633 row 2: WebSocket match and replace rules round-trip in Burp's
    /// `proxy.ws_match_replace_rules` shape; bad entries are reported.
    #[test]
    fn project_options_carry_websocket_match_replace_rules() {
        let shared = crate::net::Shared::new();
        let export = |s: &crate::net::Shared| -> Value {
            let text = dispatch(s, "x", "suite.project-options", &json!({})).unwrap();
            serde_json::from_str(text.as_str().unwrap()).unwrap()
        };
        assert_eq!(
            export(&shared)["proxy"]["ws_match_replace_rules"],
            json!([])
        );
        let text = json!({"proxy": {"ws_match_replace_rules": [
            {"enabled": true, "rule_type": "client_to_server", "string_match": "ping", "string_replace": "pong", "is_simple_match": true, "comment": "c"},
            {"enabled": true, "rule_type": "both_ways", "string_match": "a", "string_replace": "b", "is_simple_match": true},
            {"enabled": "yes"},
            {"enabled": true, "rule_type": "both", "string_match": "a(", "string_replace": "b", "is_simple_match": false},
            {"enabled": true, "rule_type": "both_directions", "string_match": "a.c", "string_replace": "b", "category": "regex"},
            {"enabled": true, "rule_type": "client_to_server", "string_match": "a", "string_replace": "b", "category": "glob"}
        ]}})
        .to_string();
        dispatch(
            &shared,
            "x",
            "suite.import-project-options",
            &json!({ "json": text }),
        )
        .unwrap();
        let rules = shared.ws.rules.lock().rules().to_vec();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].string_replace, "pong");
        assert_eq!(rules[1].rule_type, "both");
        // #2368: the words of current Burp versions.
        assert_eq!(rules[2].rule_type, "both");
        assert!(rules[0].is_simple_match && !rules[2].is_simple_match);
        let again = export(&shared);
        assert_eq!(
            again["proxy"]["ws_match_replace_rules"][0]["string_match"],
            "ping"
        );
        assert_eq!(
            again["proxy"]["ws_match_replace_rules"][0]["rule_type"],
            "client_to_server"
        );
        assert_eq!(
            again["proxy"]["ws_match_replace_rules"][2],
            json!({"category": "regex", "comment": "", "enabled": true,
                "rule_type": "both_directions", "string_match": "a.c", "string_replace": "b"})
        );
        let log = shared.events.lock().join("\n");
        assert!(log.contains("rule 6 has category \"glob\""), "{log}");
        assert!(
            log.contains("rule 2 has unknown type \"both_ways\"")
                && log.contains("rule 3 is not a rule")
                && log.contains("rule 4 has an invalid regex")
                && log.contains("3 WebSocket match and replace rule(s)"),
            "{log}"
        );
    }

    #[test]
    fn project_options_export_is_burp_shaped_json_filtered_by_path() {
        let shared = crate::net::Shared::new();
        shared.listen.proxy_port.store(8089, Ordering::SeqCst);
        let all = dispatch(&shared, "x", "suite.project-options", &json!({})).unwrap();
        let all: Value = serde_json::from_str(all.as_str().unwrap()).unwrap();
        assert_eq!(all["proxy"]["request_listeners"][0]["listener_port"], 8089);
        assert!(all["project_options"]["http"]["http2"]["enable_http2"].is_boolean());
        let part = dispatch(
            &shared,
            "x",
            "suite.project-options",
            &json!({"paths": ["proxy.request_listeners"]}),
        )
        .unwrap();
        let part: Value = serde_json::from_str(part.as_str().unwrap()).unwrap();
        assert!(part.pointer("/project_options/http").is_none());
        assert_eq!(part["proxy"]["request_listeners"][0]["listener_port"], 8089);
    }

    /// Row 6/7: `http.streaming_responses` is exported in Burp's key names,
    /// filtered by path, and an import changes only the keys it names.
    #[test]
    fn project_options_carry_the_streaming_response_settings() {
        let shared = crate::net::Shared::new();
        let part = dispatch(
            &shared,
            "x",
            "suite.project-options",
            &json!({"paths": ["project_options.http.streaming_responses"]}),
        )
        .unwrap();
        let part: Value = serde_json::from_str(part.as_str().unwrap()).unwrap();
        assert!(part["project_options"]["http"].get("http2").is_none());
        assert_eq!(
            part["project_options"]["http"]["streaming_responses"],
            json!({"urls": [], "use_text_event_stream_header": true, "scope_advanced_mode": false,
                "store": true, "strip_chunked_encoding_metadata": true})
        );
        let import = |json: &str| {
            dispatch(
                &shared,
                "Ext",
                "suite.import-project-options",
                &json!({"json": json}),
            )
        };
        import(
            r#"{"http":{"streaming_responses":{"urls":["https://a.test/live"],"store":false}}}"#,
        )
        .unwrap();
        {
            let streaming_slot = shared.streaming();
            let s = streaming_slot.lock();
            assert_eq!(s.urls, vec!["https://a.test/live".to_string()]);
            assert!(!s.store);
            assert!(
                s.event_stream && s.strip_chunked,
                "keys not named stay as they were"
            );
        }
        // Under project_options, as the settings' own names put it.
        import(r#"{"project_options":{"http":{"streaming_responses":{"use_text_event_stream_header":false}}}}"#)
            .unwrap();
        assert!(!shared.streaming().lock().event_stream);
        // A wrong type is left alone and reported.
        import(r#"{"http":{"streaming_responses":{"store":"yes","urls":[1],"made_up":1}}}"#)
            .unwrap();
        import(r#"{"http":{"streaming_responses":[]}}"#).unwrap();
        assert!(!shared.streaming().lock().store);
        assert_eq!(shared.streaming().lock().urls.len(), 1);
        let log = shared.events.lock().join("\n");
        assert!(
            log.contains("streaming_responses.store is not true or false")
                && log.contains("unsupported setting `streaming_responses.made_up` ignored")
                && log.contains("streaming_responses is not an object; ignored")
                && log.contains("streaming responses: 1 URL prefix(es), event-stream header on, store off, strip chunked metadata on")
                && log.contains("streaming_responses.urls is not a list of strings"),
            "{log}"
        );
        // The export reads back what was imported.
        let again = dispatch(&shared, "x", "suite.project-options", &json!({})).unwrap();
        let again: Value = serde_json::from_str(again.as_str().unwrap()).unwrap();
        assert_eq!(
            again["project_options"]["http"]["streaming_responses"]["urls"],
            json!(["https://a.test/live"])
        );
        assert_eq!(
            again["project_options"]["http"]["streaming_responses"]["use_text_event_stream_header"],
            json!(false)
        );
    }

    /// R-20: an extension's project options import applies the HTTP/2
    /// switch, leaves the proxy listener and unknown settings alone, says so
    /// in the event log, and refuses text that is not JSON.
    #[test]
    fn project_options_import_applies_only_what_is_safe() {
        let shared = crate::net::Shared::new();
        shared.listen.proxy_port.store(8089, Ordering::SeqCst);
        let http2 = |shared: &Shared| shared.conn.http2.load(Ordering::SeqCst);
        assert!(http2(&shared));
        let import = |json: &str| {
            dispatch(
                &shared,
                "Param",
                "suite.import-project-options",
                &json!({"json": json}),
            )
        };
        import(r#"{"http":{"http2":{"enable_http2":false}}}"#).unwrap();
        assert!(!http2(&shared), "HTTP/2 is switched off");
        import(r#"{"http":{"http2":{"enable_http2":true}}}"#).unwrap();
        assert!(http2(&shared));
        // A listener change is not applied, and the log says so.
        import(r#"{"proxy":{"request_listeners":[{"listener_port":9}]},"made_up":{}}"#).unwrap();
        assert_eq!(shared.listen.proxy_port.load(Ordering::SeqCst), 8089);
        let log = shared.events.lock().join("\n");
        assert!(
            log.contains("Extension Param imported project options")
                && log.contains("proxy listener settings are not changed by an extension")
                && log.contains("unsupported section `made_up` ignored"),
            "{log}"
        );
        let error = import("not json").unwrap_err();
        assert!(
            matches!(&error, CallError::Failed(m) if m.starts_with("project options are not valid JSON")),
            "{error:?}"
        );
    }

    /// #772: an extension's project options import that replaces the scope
    /// tells the enabled extensions' scope change handlers, after the new
    /// scope is installed, and does not deadlock when the importer is itself
    /// an enabled extension. An import without a scope tells nobody.
    #[test]
    fn project_options_import_reports_the_scope_change() {
        use std::sync::atomic::AtomicUsize;
        struct Watcher {
            shared: std::sync::Weak<Shared>,
            heard: std::sync::Arc<AtomicUsize>,
            saw_import: std::sync::Arc<AtomicUsize>,
        }
        impl webprobe_support::ext::ProxyHooks for Watcher {
            fn extension_name(&self) -> &str {
                "Param"
            }
            fn scope_changed(&self) {
                self.heard.fetch_add(1, Ordering::SeqCst);
                // What a handler does first: ask whether a URL is in scope.
                let sees = self
                    .shared
                    .upgrade()
                    .is_some_and(|shared| crate::net::in_scope(&shared, "https://imported.test/a"));
                if sees {
                    self.saw_import.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        let shared = crate::net::Shared::new();
        let heard = std::sync::Arc::new(AtomicUsize::new(0));
        let saw_import = std::sync::Arc::new(AtomicUsize::new(0));
        crate::ext_host::with_host(&shared, |h| {
            h.extensions
                .push(crate::ext_host::LoadedExtension::new(Watcher {
                    shared: std::sync::Arc::downgrade(&shared),
                    heard: heard.clone(),
                    saw_import: saw_import.clone(),
                }));
        });
        // The importer is the enabled extension "Param"; run the call on a
        // thread so a deadlock fails the test instead of hanging it.
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = shared.clone();
        std::thread::spawn(move || {
            let import = |json: &str| {
                dispatch(
                    &worker,
                    "Param",
                    "suite.import-project-options",
                    &json!({"json": json}),
                )
            };
            let _ = tx.send((
                import(r#"{"http":{"http2":{"enable_http2":true}}}"#),
                import(
                    r#"{"target":{"scope":{"advanced_mode":false,"include":[{"enabled":true,"prefix":"https://imported.test/"}],"exclude":[]}}}"#,
                ),
            ));
        });
        let (no_scope, with_scope) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the import returns while the importer is an enabled extension");
        no_scope.unwrap();
        with_scope.unwrap();
        assert_eq!(
            heard.load(Ordering::SeqCst),
            1,
            "only the scope import is reported"
        );
        assert_eq!(
            saw_import.load(Ordering::SeqCst),
            1,
            "the handler sees the imported scope"
        );
    }

    #[test]
    fn calls_reach_the_engine() {
        let shared = crate::net::Shared::new();
        dispatch(&shared, "x", "proxy.intercept", &json!({"on": true})).unwrap();
        assert_eq!(
            dispatch(&shared, "x", "proxy.intercept-state", &json!({})).unwrap(),
            json!(true)
        );
        dispatch(
            &shared,
            "x",
            "scope.include",
            &json!({"url": "http://in.test/"}),
        )
        .unwrap();
        assert_eq!(
            dispatch(
                &shared,
                "x",
                "scope.in",
                &json!({"url": "http://in.test/a"})
            )
            .unwrap(),
            json!(true)
        );
        assert_eq!(
            dispatch(
                &shared,
                "x",
                "scope.in",
                &json!({"url": "http://out.test/a"})
            )
            .unwrap(),
            json!(false)
        );
        let req = util::b64_encode(b"GET /r HTTP/1.1\r\nHost: r.test\r\n\r\n");
        dispatch(&shared, "x", "repeater.send", &json!({"request": req, "host": "r.test", "port": 80, "secure": false, "name": "From ext"})).unwrap();
        assert_eq!(shared.repeaters.lock().last().unwrap().name, "From ext");
        dispatch(
            &shared,
            "x",
            "sitemap.add",
            &json!({"request": req, "host": "r.test", "port": 80, "secure": false}),
        )
        .unwrap();
        assert_eq!(
            dispatch(&shared, "x", "sitemap.items", &json!({})).unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let issue = json!({"name": "Ext issue", "detail": "d", "remediation": "", "baseUrl": "https://r.test:8443/p?q", "severity": "HIGH", "confidence": "CERTAIN", "evidence": []});
        dispatch(
            &shared,
            "Ext One",
            "scanner.add-issues",
            &json!({"issues": [issue]}),
        )
        .unwrap();
        let i = shared.issues.lock()[0].clone();
        assert_eq!(
            (
                i.host.as_str(),
                i.path.as_str(),
                i.sev.as_str(),
                i.confidence.as_str()
            ),
            ("r.test", "/p", "high", "Certain")
        );
        assert!(
            i.detail
                .ends_with("<p>Reported by the extension Ext One.</p>")
        );
        dispatch(&shared, "x", "cookiejar.set", &json!({"name": "sid", "value": "1", "domain": ".r.test", "path": "/", "expires": null})).unwrap();
        assert_eq!(
            dispatch(&shared, "x", "cookiejar.cookies", &json!({})).unwrap()[0]["domain"],
            "r.test"
        );
        // #633: the old API's updateCookieJar goes by domain and name.
        let update = |value: Value, path: Value, name: &str| {
            let args = json!({"name": name, "value": value, "domain": "r.test", "path": path, "expires": 7});
            dispatch(&shared, "x", "cookiejar.update", &args).unwrap();
            let jar = shared.session.cookie_jar.lock();
            jar.cookies
                .iter()
                .map(|c| format!("{}{}={} {:?}", c.name, c.path, c.value, c.expires))
                .collect::<Vec<_>>()
        };
        assert_eq!(update(json!("2"), Value::Null, "sid"), ["sid/=2 Some(7)"]);
        assert_eq!(update(json!("3"), json!("/x"), "sid"), ["sid/=3 Some(7)"]);
        assert_eq!(
            update(json!("n"), json!("/x"), "new"),
            ["sid/=3 Some(7)", "new/x=n Some(7)"]
        );
        assert_eq!(update(Value::Null, Value::Null, "sid"), ["new/x=n Some(7)"]);
        let error = dispatch(&shared, "x", "nope", &json!({})).unwrap_err();
        assert_eq!(error, CallError::Unsupported("nope".into()));
        assert_eq!(error.to_string(), "nope is not supported by WebProbe");
        // #34: the other refusals are typed too, and read as they did.
        let refused = |op: &str, args: Value| dispatch(&shared, "x", op, &args).unwrap_err();
        assert_eq!(refused("sitemap.add", json!({})), CallError::NoRequest);
        assert_eq!(refused("repeater.send", json!({})), CallError::NoRequest);
        assert_eq!(refused("ws.send", json!({})), CallError::NoSocket);
        assert_eq!(
            refused("ws.send", json!({"socket": 424242})),
            CallError::NoPayload
        );
        assert_eq!(
            refused("ws.send", json!({"socket": 424242, "payload": "eA=="})).to_string(),
            "The proxied WebSocket has closed"
        );
        assert_eq!(String::from(CallError::NoCrawlId), "no crawl id");
        assert_eq!(String::from(CallError::NoPayload), "no payload");
        assert!(
            CallError::NoCollaboratorPayload
                .to_string()
                .starts_with("No Collaborator payload is available: configure")
        );
        assert_eq!(CallError::Failed("x".into()).to_string(), "x");
    }
}

#[cfg(test)]
mod extension_crawl_tests {
    use super::*;
    use std::io::{Read, Write};

    /// `Scanner.startCrawl` from an extension sends as the Scanner: its
    /// requests are in the tool log (the Logger's source).
    #[test]
    fn an_extension_crawl_sends_as_the_scanner() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let request = String::from_utf8_lossy(&buf).into_owned();
                let body = if request.starts_with("GET /next") {
                    "<html><body>next</body></html>"
                } else {
                    "<html><body><a href=\"/next\">next</a></body></html>"
                };
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let shared = std::sync::Arc::new(Shared::in_memory());
        // A scan cancelled earlier leaves the stop flag set; the crawl
        // must still run.
        shared.scan.run().stop.store(true, Ordering::SeqCst);
        start_crawl(
            &shared,
            &serde_json::json!({"urls": [format!("http://127.0.0.1:{port}/")]}),
        )
        .unwrap();
        let logged = || {
            crate::net::tool_rows(&shared)
                .into_iter()
                .map(|e| (e.tool, e.path))
                .collect::<Vec<_>>()
        };
        let followed = |log: &[(String, String)]| log.iter().any(|(_, path)| path == "/next");
        let t0 = std::time::Instant::now();
        while !followed(&logged()) && t0.elapsed() < std::time::Duration::from_secs(20) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let log = logged();
        assert!(!log.is_empty(), "the crawl's requests were not logged");
        assert!(log.iter().all(|(tool, _)| tool == "Scanner"), "{log:?}");
        assert!(
            followed(&log),
            "the crawl stopped after its seed (a stale stop flag): {log:?}"
        );
    }

    /// The crawl's own figures: every request it sent, and those that got
    /// no response. A scan task that runs beside it counts none of them.
    #[test]
    fn an_extension_crawl_counts_its_requests_and_its_failures() {
        let shared = std::sync::Arc::new(Shared::in_memory());
        // A task runs meanwhile, as an audit would.
        let audit = crate::tasks::reserve_ids(&shared, 1);
        let audit_run = shared.scan.open_task_run(audit);
        shared.scan.begin_task(audit);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = asked.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = "<a href=\"/next\">next</a>";
                let _ = s.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
                );
            }
        });
        // The second seed's server refuses every connection.
        let dead = webprobe_support::io_traits::DeadPort::reserve().unwrap();
        let seeds = json!({"urls": [
            format!("http://127.0.0.1:{port}/"),
            format!("http://127.0.0.1:{}/", dead.port()),
        ]});
        let id = start_crawl(&shared, &seeds).unwrap();
        let status = || dispatch(&shared, "x", "scanner.crawl-status", &json!({"id": id})).unwrap();
        let t0 = std::time::Instant::now();
        while status()["done"] != true && t0.elapsed() < std::time::Duration::from_secs(30) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let end = status();
        assert_eq!(end["done"], true, "{end}");
        let answered = asked.load(Ordering::SeqCst) as u64;
        let of = |key: &str| end[key].as_u64().unwrap();
        assert!(answered >= 2, "both pages were asked for: {answered}");
        // macOS answers a dead port by closing it, which is no failed send.
        #[cfg(not(target_os = "macos"))]
        assert!(of("errors") >= 1, "{end}");
        assert!(of("sent") >= answered + of("errors"), "{end}");
        assert_eq!(shared.scan.sends_of(audit), 0, "the audit sent nothing");
        assert_eq!(audit_run.errors.load(Ordering::SeqCst), 0);
        // Deleted, it has no figures left.
        dispatch(&shared, "x", "scanner.crawl-delete", &json!({"id": id})).unwrap();
        assert_eq!(status()["deleted"], true);
        assert_eq!(shared.scan.sends_of(id.as_u64().unwrap()), 0);
    }

    /// `delete` ends the crawl inside a seed too: the page being fetched is
    /// the last one, though it links to more.
    #[test]
    fn deleting_a_running_extension_crawl_stops_it_within_the_seed() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (arrived, arrival) = std::sync::mpsc::channel::<()>();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let asked = std::sync::Arc::new(webprobe_support::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                seen.lock().push(path.clone());
                // The start page waits until the crawl has been deleted.
                if path == "/" {
                    let _ = arrived.send(());
                    let _ = held.recv();
                }
                let body = "<a href=\"/a\">a</a><a href=\"/b\">b</a>";
                let _ = s.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
                );
            }
        });
        let shared = std::sync::Arc::new(Shared::in_memory());
        let seed = json!({"urls": [format!("http://127.0.0.1:{port}/")]});
        let id = start_crawl(&shared, &seed).unwrap();
        arrival
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the start page was requested");
        let run = shared.scan.task_run(id.as_u64().unwrap()).expect("its run");
        dispatch(&shared, "x", "scanner.crawl-delete", &json!({"id": id})).unwrap();
        assert!(run.stop.load(Ordering::SeqCst));
        release.send(()).unwrap();
        let t0 = std::time::Instant::now();
        while shared.scan.task_run(id.as_u64().unwrap()).is_some()
            && t0.elapsed() < std::time::Duration::from_secs(20)
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            shared.scan.task_run(id.as_u64().unwrap()).is_none(),
            "the crawl ended"
        );
        let asked = asked.lock().clone();
        assert!(
            !asked.iter().any(|p| p == "/a" || p == "/b"),
            "a page was requested after delete: {asked:?}"
        );
    }

    /// `delete` on a crawl that is still running: the next seed is never
    /// requested.
    #[test]
    fn deleting_a_running_extension_crawl_stops_it_before_the_next_seed() {
        // The first seed's server holds its answers until released.
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let first_port = first.local_addr().unwrap().port();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (arrived, arrival) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let mut released = false;
            for stream in first.incoming() {
                let Ok(mut s) = stream else { break };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = arrived.send(());
                if !released {
                    let _ = held.recv();
                    released = true;
                }
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        // The second seed's server counts what reaches it.
        let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let second_port = second.local_addr().unwrap().port();
        let reached = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = reached.clone();
        std::thread::spawn(move || {
            for stream in second.incoming() {
                let Ok(mut s) = stream else { break };
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let shared = std::sync::Arc::new(Shared::in_memory());
        let id = start_crawl(
            &shared,
            &serde_json::json!({"urls": [
                format!("http://127.0.0.1:{first_port}/"),
                format!("http://127.0.0.1:{second_port}/"),
            ]}),
        )
        .unwrap();
        // The crawl is inside its first seed.
        arrival
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the first seed was requested");
        dispatch(
            &shared,
            "test",
            "scanner.crawl-delete",
            &serde_json::json!({"id": id}),
        )
        .unwrap();
        release.send(()).unwrap();
        // The worker leaves once the first seed is done.
        assert!(
            webprobe_support::util::wait_for_workers(
                |name| name == "extension-crawl",
                std::time::Duration::from_secs(60)
            ),
            "the crawl worker did not end"
        );
        assert_eq!(
            reached.load(Ordering::SeqCst),
            0,
            "the second seed was requested after delete"
        );
    }
}

#[cfg(test)]
mod response_timeout_tests {
    use super::*;
    use std::io::{Read, Write};

    type Seen = std::sync::Arc<std::sync::atomic::AtomicUsize>;

    /// A server that reads the request, writes `first` at once, waits
    /// `delay_ms`, writes `rest` and closes. It counts the requests it read.
    fn lab(first: &'static [u8], delay_ms: u64, rest: &'static [u8]) -> (u16, Seen) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Seen::default();
        let counter = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let counter = counter.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    if s.read(&mut buf).is_ok_and(|n| n > 0) {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    let _ = s.write_all(first);
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    let _ = s.write_all(rest);
                });
            }
        });
        (port, seen)
    }

    /// A server that answers after `delay_ms` on every connection.
    fn slow_lab(delay_ms: u64) -> (u16, Seen) {
        lab(
            b"",
            delay_ms,
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        )
    }

    fn opts(timeout_ms: Option<u64>) -> SendOpts {
        SendOpts {
            timeout_ms,
            ..SendOpts::default()
        }
    }

    /// `RequestOptions.withResponseTimeout` ends the wait for a slow
    /// response; without it the same response arrives.
    #[test]
    fn response_timeout_ends_the_wait_for_a_slow_http1_response() {
        let (port, seen) = slow_lab(1500);
        let shared = Shared::in_memory();
        let svc = webprobe_support::ext::HttpService::new("127.0.0.1", port, false);
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let started = std::time::Instant::now();
        let slow = send_with_opts(&shared, &svc, req.as_bytes(), Some(&opts(Some(300))));
        let waited = started.elapsed();
        let err = slow
            .expect_err("the 300 ms timeout must end the wait")
            .to_string();
        // A send that failed at once (a refused connection, say) would also
        // be an error in under 1.3 s: the request reached the server, the
        // wait lasted about the timeout and the error is the read's.
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            err.starts_with(crate::net::READ_ERROR_PREFIX),
            "a read timeout, got: {err}"
        );
        assert!(
            waited >= std::time::Duration::from_millis(250),
            "waited for the timeout: {waited:?}"
        );
        assert!(
            waited < std::time::Duration::from_millis(1300),
            "returned at the timeout, not at the response: {waited:?}"
        );
        let full = send_with_opts(&shared, &svc, req.as_bytes(), Some(&opts(None))).unwrap();
        assert!(String::from_utf8_lossy(&full).ends_with("ok"));
    }

    /// #717: a body with no length and no chunking that stalls past the
    /// send's timeout is an error, not a truncated response; without a
    /// timeout the whole close-delimited body arrives.
    #[test]
    fn response_timeout_bounds_a_close_delimited_body() {
        let (port, seen) = lab(b"HTTP/1.1 200 OK\r\n\r\npart-", 1500, b"whole");
        let shared = Shared::in_memory();
        let svc = webprobe_support::ext::HttpService::new("127.0.0.1", port, false);
        let req = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let started = std::time::Instant::now();
        let cut = send_with_opts(&shared, &svc, req.as_bytes(), Some(&opts(Some(300))));
        let waited = started.elapsed();
        let err = cut
            .expect_err("a body cut off by the timeout is not a response")
            .to_string();
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(
            err.starts_with(crate::net::READ_ERROR_PREFIX),
            "a read timeout, got: {err}"
        );
        assert!(
            waited >= std::time::Duration::from_millis(250),
            "waited for the timeout: {waited:?}"
        );
        assert!(
            waited < std::time::Duration::from_millis(1300),
            "the send's timeout, not the 10 s open-ended one: {waited:?}"
        );
        let full = send_with_opts(&shared, &svc, req.as_bytes(), Some(&opts(None))).unwrap();
        assert!(String::from_utf8_lossy(&full).ends_with("part-whole"));
    }
}
