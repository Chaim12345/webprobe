//! One page reached through many folders (#2257). A single-page app asks for
//! a relative address under each of its routes, and its server answers every
//! address it does not know with the start page. Those requests carry
//! parameters, so each used to be attacked in full.
//!
//! The server is asked for a folder that cannot exist. When that gets the
//! same page, the folder means nothing, and only [`COPIES_ATTACKED`] of the
//! requests are attacked. The rest get the passive checks.

use std::collections::BTreeMap;

use super::engine::COPIES_ATTACKED;
use crate::net::HistEntry;
use webprobe_support::util;

/// What requests must share to be copies: the origin, the last part of the
/// path, the names of the parameters and the answer, byte for byte.
type Key = (bool, String, u16, String, Vec<String>, Vec<u8>);

fn body_of(raw: &[u8]) -> &[u8] {
    &raw[util::parse_http(raw).head_len.min(raw.len())..]
}

/// The answer's body as it reads, when it is a successful one long enough to
/// tell one page from another.
fn page(response: &[u8]) -> Option<Vec<u8>> {
    let response = webprobe_codec::codec::readable_response(response.to_vec());
    let ok = response.split(|b| *b == b' ').nth(1)?.starts_with(b"2");
    let body = body_of(&response);
    (ok && body.len() >= 256).then(|| body.to_vec())
}

fn key(e: &HistEntry) -> Option<Key> {
    if e.method != "GET" || !body_of(&e.req_raw).is_empty() {
        return None;
    }
    let (path, query) = e.path.split_once('?')?;
    let folder_end = path.strip_suffix('/').unwrap_or(path).rfind('/')?;
    let tail = &path[folder_end + 1..];
    if tail.is_empty() {
        return None;
    }
    let mut names: Vec<String> = query
        .split('&')
        .map(|p| p.split('=').next().unwrap_or_default().to_string())
        .collect();
    names.sort_unstable();
    let body = page(e.resp_raw.as_deref()?)?;
    Some((
        e.https,
        e.host.clone(),
        e.port,
        tail.to_string(),
        names,
        body,
    ))
}

/// `e`'s request for the same last part and query under `folder`.
fn moved(e: &HistEntry, tail: &str, folder: &str) -> Option<Vec<u8>> {
    let raw: &[u8] = &e.req_raw;
    let line = &raw[..raw.iter().position(|b| *b == b'\r')?];
    let mut parts = line.split(|b| *b == b' ');
    let (method, target) = (parts.next()?, parts.next()?);
    let query = &target[target.iter().position(|b| *b == b'?')?..];
    if target.first() != Some(&b'/') {
        return None;
    }
    let start = method.len() + 1;
    let mut out = raw[..start].to_vec();
    out.extend_from_slice(format!("/{folder}/{tail}").as_bytes());
    out.extend_from_slice(query);
    out.extend_from_slice(&raw[start + target.len()..]);
    Some(out)
}

/// What is known of one group of copies.
#[derive(Default)]
struct Known {
    attacked: usize,
    /// Whether the server gives the page under any folder, once it was asked.
    anywhere: Option<bool>,
}

/// The groups of the batches planned so far.
#[derive(Default)]
pub(super) struct Seen(BTreeMap<Key, Known>);

/// Mark as not attacked the copies beyond the first few of each page the
/// server gives under any folder, counted over all batches of `seen`. `fetch`
/// sends one request of an item.
pub(super) fn skip(
    planned: &mut [(HistEntry, bool)],
    seen: &mut Seen,
    folder: &str,
    mut fetch: impl FnMut(&HistEntry, Vec<u8>) -> Option<Vec<u8>>,
) {
    let mut groups: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
    for (i, (e, attacked)) in planned.iter().enumerate() {
        if *attacked && let Some(key) = key(e) {
            groups.entry(key).or_default().push(i);
        }
    }
    for (group, mut members) in groups {
        let (.., tail, _, body) = &group;
        let known = seen.0.entry(group.clone()).or_default();
        if known.attacked + members.len() <= COPIES_ATTACKED {
            known.attacked += members.len();
            continue;
        }
        // The shortest addresses are attacked.
        members.sort_by_key(|i| planned[*i].0.path.split('?').next().map_or(0, str::len));
        if known.anywhere.is_none() {
            let first = &planned[members[0]].0;
            known.anywhere = moved(first, tail, folder)
                .and_then(|raw| fetch(first, raw))
                .map(|response| page(&response).as_ref() == Some(body));
        }
        if known.anywhere != Some(true) {
            continue;
        }
        let room = COPIES_ATTACKED.saturating_sub(known.attacked);
        let room = room.min(members.len());
        known.attacked += room;
        for i in &members[room..] {
            planned[*i].1 = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(path: &str, body: &str) -> (HistEntry, bool) {
        let mut e = HistEntry {
            method: "GET".into(),
            path: path.into(),
            ..Default::default()
        };
        e.req_raw = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n")
            .into_bytes()
            .into();
        e.resp_raw = Some(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}")
                .into_bytes()
                .into(),
        );
        (e, true)
    }

    fn answer(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes()
    }

    fn attacked(planned: &[(HistEntry, bool)]) -> Vec<&str> {
        (planned.iter().filter(|(_, a)| *a))
            .map(|(e, _)| e.path.as_str())
            .collect()
    }

    #[test]
    fn copies_under_folders_that_mean_nothing_are_attacked_three_times() {
        let shell = "<app-root></app-root>".repeat(20);
        let mut planned: Vec<_> = ["/basket/io/?t=1", "/io/?t=2", "/a/io/?t=3", "/bb/io/?t=4"]
            .iter()
            .map(|p| item(p, &shell))
            .collect();
        // Another tail, other parameter names and another page are their own.
        planned.push(item("/a/other/?t=1", &shell));
        planned.push(item("/a/io/?user=1", &shell));
        planned.push(item("/c/io/?t=5", &"<p>a page of its own</p>".repeat(20)));
        let mut asked = Vec::new();
        skip(&mut planned, &mut Seen::default(), "nowhere", |_, raw| {
            asked.push(String::from_utf8(raw).unwrap());
            Some(answer(&shell))
        });
        assert_eq!(asked, ["GET /nowhere/io/?t=2 HTTP/1.1\r\nHost: a\r\n\r\n"]);
        assert_eq!(
            attacked(&planned),
            [
                "/io/?t=2",
                "/a/io/?t=3",
                "/bb/io/?t=4",
                "/a/other/?t=1",
                "/a/io/?user=1",
                "/c/io/?t=5"
            ]
        );
    }

    #[test]
    fn folders_that_matter_to_the_server_keep_every_copy_attacked() {
        // Four teams with the same empty search page: a folder that does not
        // exist is answered differently, so the folder is part of the address.
        let empty = "<p>no results</p>".repeat(20);
        let mut planned: Vec<_> = ["a", "b", "c", "d"]
            .iter()
            .map(|team| item(&format!("/{team}/search?q=1"), &empty))
            .collect();
        for reply in [None, Some(answer(&"<p>no such team</p>".repeat(20)))] {
            skip(&mut planned, &mut Seen::default(), "nowhere", |_, _| {
                reply.clone()
            });
            assert_eq!(attacked(&planned).len(), 4);
        }
    }

    /// Copies are counted over the batches of a scan, and the server is asked
    /// about its folders once.
    #[test]
    fn a_later_batch_adds_to_the_copies_of_an_earlier_one() {
        let body = "<p>start page</p>".repeat(30);
        let batch = |paths: &[&str]| -> Vec<(HistEntry, bool)> {
            paths.iter().map(|p| item(p, &body)).collect()
        };
        let (mut seen, mut asked) = (Seen::default(), 0);
        let mut plan = |paths: &[&str]| {
            let mut planned = batch(paths);
            skip(&mut planned, &mut seen, "nowhere", |_, _| {
                asked += 1;
                Some(answer(&body))
            });
            attacked(&planned).len()
        };
        assert_eq!(plan(&["/a/list?id=1", "/b/list?id=1"]), 2);
        assert_eq!(plan(&["/c/list?id=1", "/d/list?id=1"]), 1);
        assert_eq!(plan(&["/e/list?id=1"]), 0);
        assert_eq!(asked, 1);
    }
}
