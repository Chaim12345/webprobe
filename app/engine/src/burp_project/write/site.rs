//! The site map: a request and response under its host, folders and path, and
//! the hash indexes Burp finds them by.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use webprobe_support::hist::HistEntry;

use super::{
    BurpExportError, Context, ExportReport, MAX_MESSAGE, MAX_PAGE, Target, int, long, mime_code,
    origin_form, ptr, sent_time,
};

// Node variants.
const HOST: u8 = 1;
const FOLDER: u8 = 2;
const PATH: u8 = 3;
const PARAMS: u8 = 4;
/// Field 127 of a path node and of a query or body node.
const PATH_CONSTANT: i32 = 518_968_532;
const PARAMS_CONSTANT: i32 = 968_708_621;
// Kinds of a query or body node.
const QUERY: u8 = 1;
const BODY: u8 = 2;
const METHOD: u8 = 3;
// Bits of a node's flags. Above them: confidence << 2 and severity << 5 of
// the most serious issue at or below the node.
const SHOWN: u8 = 1;
const REQUESTED: u8 = 2;
/// The version of the hash functions below, which every index names.
pub(super) const HASH_VERSION: u16 = 3;
/// Folders above a path; more is no URL anyone browses.
const MAX_FOLDERS: usize = 100;
/// Buckets of one index; more is damage.
const MAX_BUCKETS: u64 = 1 << 26;
/// Characters of a query or body shown as a node's name.
const SHOWN_NAME: usize = 100;

/// Host, port and TLS.
type ServiceKey = (String, u16, bool);
/// Severity (1 information to 4 high, 7 false positive) and confidence.
pub(super) type Rank = (u8, u8);

/// The site map of the copy, with what was found in it so far.
pub(super) struct Site {
    /// The sets behind the maps of hosts, folders and paths, by variant.
    maps: [u64; 3],
    /// The set of all nodes; its values are their flags.
    all: u64,
    nodes: HashMap<(u8, ServiceKey, Vec<u8>), u64>,
    /// The query and body nodes of a path node.
    params: HashMap<u64, HashSet<(u8, i32)>>,
}

/// What a node holds of one exchange.
struct Stored<'a> {
    request: &'a [u8],
    response: &'a [u8],
    method: &'a str,
    title: &'a str,
    status: u16,
    time: i64,
}

fn bytes_hash(bytes: &[u8], from: i32) -> i32 {
    bytes.iter().fold(from, |h, b| {
        h.wrapping_mul(31).wrapping_add(i32::from(b.cast_signed()))
    })
}

fn text_hash(text: &str) -> i32 {
    text.encode_utf16()
        .fold(0i32, |h, u| h.wrapping_mul(31).wrapping_add(i32::from(u)))
}

fn mix(hash: i32, by: i32, next: i32) -> i32 {
    hash.wrapping_mul(by).wrapping_add(next)
}

fn service_hash((host, port, tls): &ServiceKey) -> i32 {
    let hash = mix(mix(3, 89, text_hash(host)), 89, i32::from(*port));
    mix(hash, 89, i32::from(*tls))
}

fn url_hash(service: &ServiceKey, path: &[u8]) -> i32 {
    let path = bytes_hash(&path.to_ascii_lowercase(), 0);
    mix(mix(3, 89, service_hash(service)), 89, path)
}

/// What an index stores for a hash code.
pub(super) fn spread(hash: i32) -> i32 {
    let mut h = hash.cast_unsigned();
    h ^= (h >> 20) ^ (h >> 12);
    (h ^ (h >> 7) ^ (h >> 4)).cast_signed()
}

/// The kind and hash of the node below the path for this request's query,
/// body or method, and its name; None when the path node holds the request.
fn params_of(request: &[u8], method: &str, path: &[u8]) -> Option<(u8, i32, String)> {
    let head = [&b"\r\n\r\n"[..], b"\n\n"]
        .iter()
        .filter_map(|end| {
            let at = request.windows(end.len()).position(|w| w == *end)?;
            Some(at + end.len())
        })
        .min()
        .unwrap_or(request.len());
    let body = &request[head..];
    let query = path
        .iter()
        .position(|b| *b == b'?')
        .map(|at| &path[at + 1..]);
    let query_hash = query.map_or(0, |q| bytes_hash(q, 1));
    let name = |bytes: &[u8]| latin1(&bytes[..bytes.len().min(SHOWN_NAME)]);
    let shown = name(query.unwrap_or_default());
    match (method, query) {
        _ if !body.is_empty() => {}
        ("GET", Some(_)) => return Some((QUERY, query_hash, shown)),
        ("GET", None) => return None,
        (_, None) => return Some((METHOD, text_hash(method), String::new())),
        (_, Some(_)) => {}
    }
    let hash = [query_hash, text_hash(method), bytes_hash(body, 0)]
        .into_iter()
        .fold(1, |h, part| mix(h, 31, part));
    let name = if body.is_empty() { shown } else { name(body) };
    Some((BODY, hash, name))
}

/// Burp makes text of URLs and bodies byte by byte.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}

/// Lower is more serious; Burp's order of severity and confidence.
fn seriousness((severity, confidence): Rank) -> u8 {
    match (severity, confidence) {
        (4, 3) => 1,
        (4, 2) => 2,
        (3, 3) => 3,
        (4, 1) => 4,
        (3, 2) => 5,
        (2, 3) => 6,
        (3, 1) => 7,
        (2, 2) => 8,
        (2, 1) => 9,
        (1, 3) => 10,
        (1, 2) => 11,
        (1, 1) => 12,
        (7, _) => 13,
        _ => u8::MAX,
    }
}

/// Whether the site map can take this path. Burp cuts session identifiers
/// out of a path that has a `;` before it hashes it, by a list this writer
/// does not know to be complete.
fn plain_path(path: &[u8]) -> bool {
    let path = path.split(|b| *b == b'?').next().unwrap_or_default();
    path.starts_with(b"/")
        && !path.iter().any(|b| matches!(b, b';' | b'#'))
        && path.iter().filter(|b| **b == b'/').count() <= MAX_FOLDERS
}

/// The path of a URL without its query.
pub(super) fn bare_path(path: &str) -> &str {
    match path.split('?').next() {
        Some("") | None => "/",
        Some(path) => path,
    }
}

impl Target<'_> {
    /// The site map, or None with the reason reported when the base has none
    /// this writer can extend.
    pub(super) fn site(
        &mut self,
        context: &Context,
        report: &mut ExportReport,
    ) -> Result<Option<Site>, BurpExportError> {
        let Some(site) = self.tool(context, 3)? else {
            report
                .notes
                .push("The base has no site map: nothing was added to one".to_string());
            return Ok(None);
        };
        let mut maps = [0; 3];
        for (field, set) in maps.iter_mut().enumerate() {
            let map = self.child(&site, field as u8)?;
            *set = self.pointer(&map, 0)?;
        }
        let all = self.pointer(&site, 3)?;
        for set in [maps[0], maps[1], maps[2], all] {
            let fields = self.record(set)?;
            let version = match fields.get(&4) {
                Some(at) => self.get(*at, 2)?,
                None => vec![0, 0],
            };
            if version != HASH_VERSION.to_be_bytes() {
                report.notes.push(
                    "The base's site map is indexed by hashes this version does not know: nothing was added to it"
                        .to_string(),
                );
                return Ok(None);
            }
        }
        Ok(Some(Site {
            maps,
            all,
            nodes: HashMap::new(),
            params: HashMap::new(),
        }))
    }

    /// Add the exchanges the site map does not have.
    pub(super) fn site_entries<'e>(
        &mut self,
        site: &mut Site,
        entries: impl Iterator<Item = Cow<'e, HistEntry>>,
        context: &mut Context,
        report: &mut ExportReport,
    ) -> Result<(), BurpExportError> {
        for entry in entries {
            if entry.host.is_empty() || entry.req_raw.is_empty() {
                continue;
            }
            let messages = [Some(&entry.req_raw), entry.resp_raw.as_ref()];
            if messages.iter().flatten().any(|m| m.len() > MAX_MESSAGE) {
                report.leave_out("site map entry with a message too large for Burp");
            } else if entry.resp_raw.is_none() {
                report.leave_out("site map entry for a request without a response");
            } else if !plain_path(entry.path.as_bytes()) {
                report.leave_out("site map entry whose path has a ';' or '#', or is no path");
            } else if self.site_entry(site, &entry, context)? {
                report.site_map += 1;
            }
        }
        Ok(())
    }

    /// One exchange under its host, folders and path; false when the site
    /// map has one for the same URL, method and body already.
    pub(super) fn site_entry(
        &mut self,
        site: &mut Site,
        entry: &HistEntry,
        context: &mut Context,
    ) -> Result<bool, BurpExportError> {
        let service = self.service(entry, context)?;
        let key = (entry.host.clone(), entry.port, entry.https);
        let request = origin_form(&entry.req_raw, entry);
        let stored = Stored {
            request: &request,
            response: entry.resp_raw.as_deref().unwrap_or_default(),
            method: &entry.method,
            title: &entry.title,
            status: entry.status.trim().parse().unwrap_or(0),
            time: sent_time(entry),
        };
        let full = entry.path.as_bytes();
        let path = bare_path(&entry.path).as_bytes();
        let Some((kind, hash, name)) = params_of(&request, &entry.method, full) else {
            let (node, added) =
                self.path_node(site, service, &key, path, Some(&stored), context)?;
            if added {
                self.flag(site, node, SHOWN | REQUESTED, None)?;
            }
            return Ok(added);
        };
        let (parent, _) = self.path_node(site, service, &key, path, None, context)?;
        let mut held = match site.params.remove(&parent) {
            Some(held) => held,
            None => self.params_nodes(parent)?,
        };
        let new = held.insert((kind, hash));
        site.params.insert(parent, held);
        if !new {
            return Ok(false);
        }
        let url = self.new_url(service, full)?;
        let mut fields = vec![(127, int(PARAMS_CONSTANT))];
        fields.extend(self.message_fields(Some(&stored), context)?);
        fields.extend([
            (35, int(hash)),
            (36, vec![kind]),
            (0, ptr(url)),
            (1, self.new_string(&name)?),
            (2, ptr(parent)),
            (3, ptr(0)),
        ]);
        let node = self.new_record(PARAMS, &fields)?;
        self.adopt(parent, node)?;
        // The path node's own index of such children. Burp makes it again
        // when it is null.
        let record = self.record(parent)?;
        if let Some(index) = record.get(&36) {
            self.put(*index, &ptr(0))?;
        }
        self.flag(site, node, SHOWN | REQUESTED, None)?;
        Ok(true)
    }

    /// The path node an issue is raised on: the site map's, or a new one
    /// holding `evidence`.
    pub(super) fn issue_node(
        &mut self,
        site: &mut Site,
        path: &str,
        evidence: &HistEntry,
        context: &mut Context,
    ) -> Result<u64, BurpExportError> {
        let key = (evidence.host.clone(), evidence.port, evidence.https);
        let path = bare_path(path).as_bytes();
        if let Some(node) = self.find(site, PATH, &key, path)? {
            return Ok(node);
        }
        if evidence.resp_raw.is_some() && bare_path(&evidence.path).as_bytes() == path {
            self.site_entry(site, evidence, context)?;
        }
        let service = self.service(evidence, context)?;
        Ok(self.path_node(site, service, &key, path, None, context)?.0)
    }

    /// The path node for `path` (no query), made when the site map has none.
    /// With `stored`, also whether the node took it: it does when it had no
    /// message.
    fn path_node(
        &mut self,
        site: &mut Site,
        service: u64,
        key: &ServiceKey,
        path: &[u8],
        stored: Option<&Stored<'_>>,
        context: &Context,
    ) -> Result<(u64, bool), BurpExportError> {
        if let Some(node) = self.find(site, PATH, key, path)? {
            let added = match stored {
                Some(stored) => self.fill(node, stored, context)?,
                None => false,
            };
            return Ok((node, added));
        }
        let parent = self.parent_node(site, service, key, path)?;
        let cut = path.iter().rposition(|b| *b == b'/').unwrap_or(0);
        // The last part, or the slash of a path that ends in one.
        let name = if path.len() - cut > 1 { cut + 1 } else { cut };
        let url = self.new_url(service, path)?;
        let issues = self.new_list(&[], 10)?;
        let issues = self.new_record(0, &[(0, ptr(issues))])?;
        let mut fields = vec![(127, int(PATH_CONSTANT))];
        fields.extend(self.message_fields(stored, context)?);
        fields.extend([
            (35, ptr(issues)),
            (36, ptr(0)),
            (0, ptr(url)),
            (1, self.new_string(&latin1(&path[name..]))?),
            (2, ptr(parent)),
            (3, ptr(0)),
        ]);
        let node = self.new_record(PATH, &fields)?;
        self.adopt(parent, node)?;
        self.index(site, PATH, key, path, url, node)?;
        self.flag(site, node, SHOWN, None)?;
        Ok((node, stored.is_some()))
    }

    /// The folder a path lies in, or its host.
    fn parent_node(
        &mut self,
        site: &mut Site,
        service: u64,
        key: &ServiceKey,
        path: &[u8],
    ) -> Result<u64, BurpExportError> {
        let mut parent = self.host_node(site, service, key)?;
        let cuts = path.iter().enumerate().filter(|(_, b)| **b == b'/');
        let mut from = 0;
        for (cut, _) in cuts.filter(|(at, _)| *at > 0) {
            let folder = &path[..cut];
            let name = &path[from + 1..cut];
            from = cut;
            if let Some(node) = self.find(site, FOLDER, key, folder)? {
                parent = node;
                continue;
            }
            let url = self.new_url(service, folder)?;
            let fields = [
                (0, ptr(url)),
                (1, self.new_string(&latin1(name))?),
                (2, ptr(parent)),
                (3, ptr(0)),
            ];
            let node = self.new_record(FOLDER, &fields)?;
            self.adopt(parent, node)?;
            self.index(site, FOLDER, key, folder, url, node)?;
            parent = node;
        }
        Ok(parent)
    }

    fn host_node(
        &mut self,
        site: &mut Site,
        service: u64,
        key: &ServiceKey,
    ) -> Result<u64, BurpExportError> {
        if let Some(node) = self.find(site, HOST, key, b"/")? {
            return Ok(node);
        }
        let (host, port, tls) = key;
        let shown = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let name = match (*tls, *port) {
            (true, 443) => format!("https://{shown}"),
            (false, 80) => format!("http://{shown}"),
            (true, port) => format!("https://{shown}:{port}"),
            (false, port) => format!("http://{shown}:{port}"),
        };
        let url = self.new_url(service, b"/")?;
        // Field 32 is the host's IP address, null until Burp looks it up.
        let fields = [
            (0, ptr(url)),
            (1, self.new_string(&name)?),
            (2, ptr(0)),
            (3, ptr(0)),
            (32, ptr(0)),
        ];
        let node = self.new_record(HOST, &fields)?;
        self.index(site, HOST, key, b"/", service, node)?;
        Ok(node)
    }

    /// The node of a variant for a path, by the site map's index.
    pub(super) fn find(
        &mut self,
        site: &mut Site,
        variant: u8,
        key: &ServiceKey,
        path: &[u8],
    ) -> Result<Option<u64>, BurpExportError> {
        let known = (variant, key.clone(), path.to_ascii_lowercase());
        if let Some(node) = site.nodes.get(&known) {
            return Ok(Some(*node));
        }
        let hash = spread(node_hash(variant, key, path));
        let set = site.maps[usize::from(variant - 1)];
        for (_, held, node) in self.bucket_of(set, hash)? {
            let same = if variant == HOST {
                self.service_key(held)? == *key
            } else {
                let (service, held) = self.url_key(held)?;
                service == *key && held.eq_ignore_ascii_case(path)
            };
            if same {
                site.nodes.insert(known, node);
                return Ok(Some(node));
            }
        }
        Ok(None)
    }

    /// Enter a new node into the map of its variant.
    fn index(
        &mut self,
        site: &mut Site,
        variant: u8,
        key: &ServiceKey,
        path: &[u8],
        by: u64,
        node: u64,
    ) -> Result<(), BurpExportError> {
        let hash = spread(node_hash(variant, key, path));
        let set = site.maps[usize::from(variant - 1)];
        self.set_put(set, hash, by, node)?;
        let known = (variant, key.clone(), path.to_ascii_lowercase());
        site.nodes.insert(known, node);
        Ok(())
    }

    fn service_key(&mut self, at: u64) -> Result<ServiceKey, BurpExportError> {
        let service = self.record(at)?;
        let host = self.pointer(&service, 0)?;
        let port = self.field(&service, 1)?;
        let tls = self.field(&service, 2)?;
        Ok((
            self.string(host)?,
            u16::try_from(self.i32(port)?).unwrap_or(0),
            self.u8(tls)? != 0,
        ))
    }

    fn url_key(&mut self, at: u64) -> Result<(ServiceKey, Vec<u8>), BurpExportError> {
        let url = self.record(at)?;
        let service = self.pointer(&url, 0)?;
        let path = self.pointer(&url, 1)?;
        let service = self.service_key(service)?;
        let len = self.array_len(path, 1)?;
        Ok((service, self.get(path + 8, len as usize)?))
    }

    /// Add `node` to the children of `parent`.
    fn adopt(&mut self, parent: u64, node: u64) -> Result<(), BurpExportError> {
        let parent = self.record(parent)?;
        let slot = self.field(&parent, 3)?;
        let mut children = self.u64(slot)?;
        if children == 0 {
            children = self.new_list(&[], 10)?;
            self.put(slot, &ptr(children))?;
        }
        self.plain_append(children, node)
    }

    /// The kinds and hashes of the query and body nodes of a path node.
    fn params_nodes(&mut self, path: u64) -> Result<HashSet<(u8, i32)>, BurpExportError> {
        let mut found = HashSet::new();
        let record = self.record(path)?;
        let children = self.pointer(&record, 3)?;
        if children == 0 {
            return Ok(found);
        }
        let (array, size) = self.plain(children)?;
        for index in 0..size {
            let at = self.slot(array, index)?;
            let at = self.resolve(at)?;
            if self.u8(at + 1)? != PARAMS {
                continue;
            }
            let child = self.record(at)?;
            let (hash, kind) = (self.field(&child, 35)?, self.field(&child, 36)?);
            found.insert((self.u8(kind)?, self.i32(hash)?));
        }
        Ok(found)
    }

    /// Fields 32 to 34 of a path, query or body node.
    fn message_fields(
        &mut self,
        stored: Option<&Stored<'_>>,
        context: &Context,
    ) -> Result<[(u8, Vec<u8>); 3], BurpExportError> {
        let links = self.new_list(&[], 10)?;
        let state = self.new_record(
            0,
            &[
                (0, vec![stored.map_or(0, |_| REQUEST_DONE)]),
                (1, vec![0; 2]),
                (2, ptr(0)),
                (3, ptr(links)),
                (4, vec![0; 2]),
                (5, vec![0]),
            ],
        )?;
        let (values, notes) = match stored {
            Some(stored) => (
                self.stored_values(stored)?,
                self.new_notes("", context.pool)?,
            ),
            None => (
                [8, 8, 4, 8, 8, 2, 2, 8, 4]
                    .iter()
                    .zip(0u8..)
                    .map(|(width, id)| (id, vec![0; *width]))
                    .collect(),
                ptr(0),
            ),
        };
        let message = self.new_record(0, &values)?;
        let marks = self.new_record(0, &[(1, vec![0]), (2, notes)])?;
        Ok([(32, ptr(state)), (33, ptr(message)), (34, ptr(marks))])
    }

    fn stored_values(
        &mut self,
        stored: &Stored<'_>,
    ) -> Result<Vec<(u8, Vec<u8>)>, BurpExportError> {
        let title = if stored.title.is_empty() {
            ptr(0)
        } else {
            self.new_text(stored.title)?
        };
        Ok(vec![
            (0, self.new_bytes(stored.request)?),
            (1, self.new_bytes(stored.response)?),
            (2, int(stored.response.len() as i32)),
            (3, long(stored.time)),
            (4, self.new_text(stored.method)?),
            (5, stored.status.to_be_bytes().to_vec()),
            (6, mime_code(Some(stored.response)).to_be_bytes().to_vec()),
            (7, title),
            (8, int(0)),
        ])
    }

    /// Put a message into the empty slots of a node Burp knows from a link
    /// only; false when it has a message.
    fn fill(
        &mut self,
        node: u64,
        stored: &Stored<'_>,
        context: &Context,
    ) -> Result<bool, BurpExportError> {
        let node = self.record(node)?;
        let message = self.child(&node, 33)?;
        if self.pointer(&message, 0)? != 0 {
            return Ok(false);
        }
        let state = self.child(&node, 32)?;
        let state = self.field(&state, 0)?;
        let marks = self.child(&node, 34)?;
        let mut slots = Vec::new();
        for (id, value) in self.stored_values(stored)? {
            slots.push((self.field(&message, id)?, value));
        }
        slots.push((state, vec![REQUEST_DONE]));
        let notes = self.field(&marks, 2)?;
        if self.u64(notes)? == 0 {
            slots.push((notes, self.new_notes("", context.pool)?));
        }
        for (at, value) in slots {
            self.live(at, value.len() as u64)?;
            self.put(at, &value)?;
        }
        Ok(true)
    }

    /// Set `bits` in a node's flags and raise its issue rank to `rank`, then
    /// carry the requested bit and the rank up. A node without flags is not
    /// shown, so every node on the way gets them.
    pub(super) fn flag(
        &mut self,
        site: &Site,
        node: u64,
        bits: u8,
        rank: Option<Rank>,
    ) -> Result<(), BurpExportError> {
        let (mut at, mut bits, mut first) = (node, bits, true);
        // The host and a query node besides the folders and the path; Burp
        // may hold deeper trees, and a damaged one can have a loop.
        for _ in 0..4 * MAX_FOLDERS {
            let hash = self.flags_hash(at)?;
            let slot = self.flags_slot(site.all, hash, at)?;
            let held = match slot {
                Some(slot) => self.u64(slot)?.to_be_bytes()[7],
                None => 0,
            };
            let mut flags = held | bits;
            if let Some(rank) = rank
                && seriousness(rank) < seriousness((flags >> 5, (flags >> 2) & 7))
            {
                flags = (flags & 3) | (rank.0 << 5) | (rank.1 << 2);
            }
            let value = i64::from(flags.cast_signed());
            match slot {
                Some(slot) => self.put(slot, &long(value))?,
                None => self.set_put(site.all, hash, at, value.cast_unsigned())?,
            }
            if !first && slot.is_some() && flags == held {
                break;
            }
            first = false;
            bits &= REQUESTED;
            let record = self.record(at)?;
            at = self.pointer(&record, 2)?;
            if at == 0 {
                break;
            }
        }
        Ok(())
    }

    /// The stored hash of a node in the set of all nodes.
    fn flags_hash(&mut self, node: u64) -> Result<i32, BurpExportError> {
        let at = self.resolve(node)?;
        let variant = self.u8(at + 1)?;
        let record = self.record(at)?;
        let url = self.pointer(&record, 0)?;
        let (service, path) = self.url_key(url)?;
        let mut hash = url_hash(&service, &path);
        if variant == PARAMS {
            let (params, kind) = (self.field(&record, 35)?, self.field(&record, 36)?);
            hash = mix(hash.wrapping_mul(89), 31, self.i32(params)?);
            hash = mix(hash, 31, i32::from(self.u8(kind)?.cast_signed()));
        }
        Ok(spread(hash))
    }

    fn flags_slot(
        &mut self,
        set: u64,
        hash: i32,
        node: u64,
    ) -> Result<Option<u64>, BurpExportError> {
        let (table, buckets) = self.set_table(set)?;
        let slot = self.bucket_slot(&table, bucket(hash, buckets))?;
        let at = self.u64(slot)?;
        if at == 0 {
            return Ok(None);
        }
        let record = self.record(at)?;
        let array = self.pointer(&record, 1)?;
        let entries = self.entries(at)?;
        let index = entries.iter().position(|(_, key, _)| *key == node);
        Ok(index.map(|i| array + 8 + 24 * i as u64 + 16))
    }

    // Hash sets: {0 load factor, 1 threshold, 2 size, 3 paged list of
    // buckets}, a bucket {0 count, 1 array of hash, key and value}.

    /// The paged list of buckets, and how many there are.
    fn set_table(&mut self, set: u64) -> Result<(Table, u64), BurpExportError> {
        let set = self.record(set)?;
        let list = self.child(&set, 3)?;
        let [size_at, width, start] = [0, 1, 3].map(|id| self.field(&list, id));
        let (size_at, width, start) = (size_at?, width?, start?);
        let table = Table {
            size_at,
            width: self.count(width)?,
            start: self.count(start)?,
            pages: self.pointer(&list, 2)?,
        };
        let buckets = self.count(size_at)?;
        if !buckets.is_power_of_two()
            || buckets > MAX_BUCKETS
            || !(1..=MAX_PAGE).contains(&table.width)
        {
            return Err(self.damaged("a hash index has an impossible size"));
        }
        Ok((table, buckets))
    }

    fn bucket_slot(&mut self, table: &Table, index: u64) -> Result<u64, BurpExportError> {
        let index = table.start + index;
        let (pages, held) = self.plain(table.pages)?;
        if index / table.width >= held {
            return Err(self.damaged("a hash index is longer than its pages"));
        }
        let page = self.slot(pages, index / table.width)?;
        self.slot(page, index % table.width)?;
        Ok(page + 8 + 8 * (index % table.width))
    }

    fn entries(&mut self, bucket: u64) -> Result<Vec<(i32, u64, u64)>, BurpExportError> {
        if bucket == 0 {
            return Ok(Vec::new());
        }
        let bucket = self.record(bucket)?;
        let count = self.field(&bucket, 0)?;
        let count = self.count(count)?;
        let array = self.pointer(&bucket, 1)?;
        if count > self.array_len(array, 24)? {
            return Err(self.damaged("a hash bucket is longer than its array"));
        }
        let bytes = self.get(array + 8, count as usize * 24)?;
        let word = |entry: &[u8; 24], at: usize| {
            u64::from_be_bytes(std::array::from_fn(|i| entry[at + i]))
        };
        Ok(bytes
            .as_chunks::<24>()
            .0
            .iter()
            .map(|e| (word(e, 0) as i32, word(e, 8), word(e, 16)))
            .collect())
    }

    /// The entries stored for `hash`.
    fn bucket_of(&mut self, set: u64, hash: i32) -> Result<Vec<(i32, u64, u64)>, BurpExportError> {
        let (table, buckets) = self.set_table(set)?;
        let slot = self.bucket_slot(&table, bucket(hash, buckets))?;
        let at = self.u64(slot)?;
        let mut entries = self.entries(at)?;
        entries.retain(|(h, _, _)| *h == hash);
        Ok(entries)
    }

    /// Add an entry whose key the set does not hold.
    pub(super) fn set_put(
        &mut self,
        set: u64,
        hash: i32,
        key: u64,
        value: u64,
    ) -> Result<(), BurpExportError> {
        let record = self.record(set)?;
        let [size_at, threshold] = [2, 1].map(|id| self.field(&record, id));
        let (size_at, threshold) = (size_at?, threshold?);
        let size = self.count(size_at)?;
        if size >= self.count(threshold)? {
            self.set_double(set, threshold)?;
        }
        let (table, buckets) = self.set_table(set)?;
        let slot = self.bucket_slot(&table, bucket(hash, buckets))?;
        self.bucket_append(slot, (hash, key, value))?;
        self.put_size(size_at, size + 1)
    }

    fn bucket_append(
        &mut self,
        slot: u64,
        (hash, key, value): (i32, u64, u64),
    ) -> Result<(), BurpExportError> {
        let mut entry = long(i64::from(hash));
        entry.extend(ptr(key));
        entry.extend(ptr(value));
        let at = self.u64(slot)?;
        if at == 0 {
            entry.resize(48, 0);
            let array = self.new_array(2, &entry)?;
            let bucket = self.new_record(0, &[(0, int(1)), (1, ptr(array))])?;
            return self.put(slot, &ptr(bucket));
        }
        let bucket = self.record(at)?;
        let count_at = self.field(&bucket, 0)?;
        let count = self.count(count_at)?;
        let array_at = self.field(&bucket, 1)?;
        let mut array = self.u64(array_at)?;
        if count >= self.array_len(array, 24)? {
            let mut old = self.get(array + 8, count as usize * 24)?;
            let room = (2 * count as usize).max(2);
            old.resize(room * 24, 0);
            array = self.new_array(room, &old)?;
            self.put(array_at, &ptr(array))?;
        }
        self.put(array + 8 + 24 * count, &entry)?;
        self.put_size(count_at, count + 1)
    }

    /// Twice as many buckets, as Burp makes when the size has reached the
    /// threshold; the entries whose bucket changes move.
    fn set_double(&mut self, set: u64, threshold: u64) -> Result<(), BurpExportError> {
        let (table, old) = self.set_table(set)?;
        let new = 2 * old;
        let needed = (table.start + new).div_ceil(table.width);
        while self.plain(table.pages)?.1 < needed {
            let page = self.new_pointers(&[], table.width)?;
            self.plain_append(table.pages, page)?;
        }
        for index in old..new {
            let slot = self.bucket_slot(&table, index)?;
            self.put(slot, &ptr(0))?;
        }
        for index in 0..old {
            let slot = self.bucket_slot(&table, index)?;
            let at = self.u64(slot)?;
            let (stay, move_on): (Vec<_>, Vec<_>) = self
                .entries(at)?
                .into_iter()
                .partition(|(hash, _, _)| bucket(*hash, new) == index);
            if move_on.is_empty() {
                continue;
            }
            let record = self.record(at)?;
            let array = self.pointer(&record, 1)?;
            let mut kept = Vec::with_capacity(24 * stay.len());
            for (hash, key, value) in &stay {
                kept.extend(long(i64::from(*hash)));
                kept.extend(ptr(*key));
                kept.extend(ptr(*value));
            }
            self.put(array + 8, &kept)?;
            let count_at = self.field(&record, 0)?;
            self.put_size(count_at, stay.len() as u64)?;
            for entry in move_on {
                let slot = self.bucket_slot(&table, bucket(entry.0, new))?;
                self.bucket_append(slot, entry)?;
            }
        }
        self.put_size(table.size_at, new)?;
        // The load factor is 0.75 in every map Burp makes.
        self.put_size(threshold, new / 4 * 3)
    }

    /// An empty hash set with numbers as keys.
    pub(super) fn new_number_map(&mut self) -> Result<u64, BurpExportError> {
        let page = self.new_pointers(&[], 512)?;
        let pages = self.new_list(&[page], 10)?;
        let table = self.new_record(
            0,
            &[(0, int(32)), (1, int(512)), (2, ptr(pages)), (3, int(0))],
        )?;
        self.new_record(
            0,
            &[
                (0, 0.75f32.to_be_bytes().to_vec()),
                (2, int(0)),
                (1, int(24)),
                (3, ptr(table)),
            ],
        )
    }
}

/// Field 0 of a node's state: it has been requested.
const REQUEST_DONE: u8 = 2;

/// The bucket list of a set.
struct Table {
    size_at: u64,
    width: u64,
    start: u64,
    pages: u64,
}

fn bucket(hash: i32, buckets: u64) -> u64 {
    u64::from(hash.cast_unsigned()) & (buckets - 1)
}

/// The hash code of a map's key: the service for a host, else the URL.
fn node_hash(variant: u8, key: &ServiceKey, path: &[u8]) -> i32 {
    if variant == HOST {
        service_hash(key)
    } else {
        url_hash(key, path)
    }
}
