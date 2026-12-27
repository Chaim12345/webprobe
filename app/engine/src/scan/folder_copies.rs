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

/// Mark as not attacked the copies beyond the first few of each page the
/// server gives under any folder. `fetch` sends one request of an item.
pub(super) fn skip(
    planned: &mut [(HistEntry, bool)],
    folder: &str,
    mut fetch: impl FnMut(&HistEntry, Vec<u8>) -> Option<Vec<u8>>,
) {
    let mut groups: BTreeMap<Key, Vec<usize>> = BTreeMap::new();
    for (i, (e, attacked)) in planned.iter().enumerate() {
        if *attacked && let Some(key) = key(e) {
            groups.entry(key).or_default().push(i);
        }
    }
    for ((.., tail, _, body), mut members) in groups {
        if members.len() <= COPIES_ATTACKED {
            continue;
        }
        // The shortest addresses are attacked.
        members.sort_by_key(|i| planned[*i].0.path.split('?').next().map_or(0, str::len));
        let first = &planned[members[0]].0;
        let anywhere = moved(first, &tail, folder)
            .and_then(|raw| fetch(first, raw))
            .and_then(|response| page(&response));
        if anywhere.as_ref() != Some(&body) {
            continue;
        }
        for i in &members[COPIES_ATTACKED..] {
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
        skip(&mut planned, "nowhere", |_, raw| {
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
            skip(&mut planned, "nowhere", |_, _| reply.clone());
            assert_eq!(attacked(&planned).len(), 4);
        }
    }
}
