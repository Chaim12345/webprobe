//! Burp project files as small as `docs/specs/BURP-PROJECT-FORMAT.md` allows,
//! and what a session exports into them, for the tests of this crate and of
//! the agent's tools (`test-support`).

use super::*;

/// Writes the smallest images the layout in
/// `docs/specs/BURP-PROJECT-FORMAT.md` allows.
pub struct Image(pub Vec<u8>);

impl Image {
    pub(super) fn new() -> Self {
        let mut bytes = vec![0u8; HEADER_LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        // The container format. Every real file has it; the writer checks it.
        bytes[4..8].copy_from_slice(&1i32.to_be_bytes());
        bytes[14..16].copy_from_slice(&231u16.to_be_bytes());
        bytes[48..56].copy_from_slice(&(i64::MAX as u64).to_be_bytes());
        Image(bytes)
    }

    pub fn put(&mut self, bytes: &[u8]) -> u64 {
        let at = self.0.len() as u64;
        self.0.extend_from_slice(bytes);
        at
    }

    pub fn array(&mut self, count: usize, data: &[u8]) -> u64 {
        let at = self.put(&((8 + data.len()) as i32).to_be_bytes());
        self.put(&(count as i32).to_be_bytes());
        self.put(data);
        at
    }

    pub fn bytes(&mut self, data: &[u8]) -> u64 {
        self.array(data.len(), data)
    }

    pub fn pointers(&mut self, items: &[u64]) -> u64 {
        let data: Vec<u8> = items.iter().flat_map(|p| p.to_be_bytes()).collect();
        self.array(items.len(), &data)
    }

    pub fn record_of(&mut self, variant: u8, fields: &[(u8, Vec<u8>)]) -> u64 {
        let mut head = vec![0, variant, 0, fields.len() as u8];
        let mut offset = 4 + 3 * fields.len();
        for (id, value) in fields {
            head.push(*id);
            head.extend_from_slice(&(offset as u16).to_be_bytes());
            offset += value.len();
        }
        for (_, value) in fields {
            head.extend_from_slice(value);
        }
        self.put(&head)
    }

    pub fn record(&mut self, fields: &[(u8, Vec<u8>)]) -> u64 {
        self.record_of(0, fields)
    }

    pub fn string(&mut self, text: &str) -> u64 {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let chars = self.array(units.len() / 2, &units);
        self.record(&[(0, ptr(chars)), (1, int(0))])
    }

    pub fn list(&mut self, items: &[u64]) -> u64 {
        let array = self.pointers(items);
        self.record(&[(0, int(items.len() as i32)), (1, ptr(array))])
    }

    pub fn paged(&mut self, items: &[u64]) -> u64 {
        let pages: Vec<u64> = items.chunks(2).map(|c| self.pointers(c)).collect();
        let pages = self.list(&pages);
        self.record(&[
            (0, int(items.len() as i32)),
            (1, int(2)),
            (2, ptr(pages)),
            (3, int(0)),
        ])
    }

    pub fn map(&mut self, values: &[u64]) -> u64 {
        let data: Vec<u8> = values
            .iter()
            .flat_map(|v| [0u64, 1, *v].into_iter().flat_map(u64::to_be_bytes))
            .collect();
        let entries = self.array(values.len(), &data);
        let bucket = self.record(&[(0, int(values.len() as i32)), (1, ptr(entries))]);
        let buckets = self.paged(&[bucket]);
        let set = self.record(&[(2, int(values.len() as i32)), (3, ptr(buckets))]);
        self.record(&[(0, ptr(set))])
    }

    /// An empty hash set of the site map, with four buckets.
    pub fn index(&mut self) -> u64 {
        let buckets = self.paged(&[0; 4]);
        self.record(&[
            (0, 0.75f32.to_be_bytes().to_vec()),
            (2, int(0)),
            (1, int(3)),
            (3, ptr(buckets)),
            (4, vec![0, 3]),
        ])
    }

    pub fn service(&mut self, host: &str) -> u64 {
        let host = self.string(host);
        self.record(&[(0, ptr(host)), (1, int(8443)), (2, vec![1])])
    }

    /// An editable string in one chunk.
    pub fn text(&mut self, text: &str) -> u64 {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let count = units.len() / 2;
        let chars = self.array(count, &units);
        let chunks = self.list(&[chars]);
        self.record(&[
            (0, int(count as i32)),
            (1, int(0)),
            (2, int(32)),
            (3, ptr(chunks)),
        ])
    }

    /// One chunk of a comment, in an array with room for 100 characters.
    pub fn chunk(&mut self, text: &str, next: u64) -> u64 {
        let mut units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let len = units.len() / 2;
        units.resize(200, 0);
        let chars = self.array(100, &units);
        self.record(&[(1, ptr(chars)), (2, int(len as i32)), (3, ptr(next))])
    }

    /// A comment as Burp stores it: the text at field 2, and at field 1 the
    /// empty text all records share.
    pub fn notes(&mut self, chunk: u64) -> u64 {
        let nothing = self.paged(&[]);
        let empty = self.record(&[(1, ptr(nothing))]);
        self.record(&[(1, ptr(empty)), (2, ptr(chunk))])
    }

    /// An issue an extension raised, with one piece of evidence.
    pub fn issue(&mut self, request: u64, texts: &[(u64, &str)]) -> u64 {
        let service = self.service("shop.test");
        let path = self.bytes(b"/a");
        let message = self.record(&[(2, ptr(request))]);
        let entry = self.record_of(1, &[(33, ptr(message))]);
        let evidence = self.list(&[entry]);
        let mut buckets = vec![0];
        for (key, text) in texts {
            let value = self.string(text);
            let data: Vec<u8> = [*key, *key, value]
                .into_iter()
                .flat_map(u64::to_be_bytes)
                .collect();
            let entries = self.array(1, &data);
            buckets.push(self.record(&[(0, int(1)), (1, ptr(entries))]));
        }
        let buckets = self.paged(&buckets);
        let set = self.record(&[
            (0, int(0)),
            (2, int(texts.len() as i32)),
            (1, int(24)),
            (3, ptr(buckets)),
        ]);
        self.record(&[
            (1, ptr(service)),
            (2, ptr(path)),
            (6, vec![3]),
            (7, vec![3]),
            (10, int(0)),
            (12, ptr(evidence)),
            (15, int(0x0800_0000)),
            (16, ptr(set)),
        ])
    }

    /// The site map with one path node that holds `issues`.
    pub fn site_with(&mut self, issues: &[u64]) -> u64 {
        let issues = self.list(issues);
        let holder = self.record(&[(0, ptr(issues))]);
        let node = self.record_of(3, &[(35, ptr(holder))]);
        let map = self.map(&[node]);
        self.record(&[(2, ptr(map))])
    }

    pub fn url(&mut self, host: &str, path: &str) -> u64 {
        let service = self.service(host);
        let path = self.bytes(path.as_bytes());
        self.record(&[(0, ptr(service)), (1, ptr(path))])
    }

    pub fn finish(mut self, root_fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let root = self.record(root_fields);
        self.0[64..72].copy_from_slice(&root.to_be_bytes());
        self.0
    }
}

pub fn ptr(at: u64) -> Vec<u8> {
    at.to_be_bytes().to_vec()
}

pub fn int(v: i32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn long(v: u64) -> Vec<u8> {
    ptr(v)
}

pub const OLD_REQUEST: &[u8] = b"GET /old HTTP/1.1\r\nHost: shop.test\r\n\r\n";

/// A project the writer accepts: one history item (and its filtered view) in
/// pages of two slots, and a service registry.
pub fn base_image() -> Vec<u8> {
    base_with(true, "")
}

/// [`base_image`], with or without its item, whose note is `comment`.
pub fn base_with(held: bool, comment: &str) -> Vec<u8> {
    let mut w = Image::new();
    let fields = base_fields(&mut w, held, comment);
    sealed(w, &fields)
}

/// An image whose next free address is its end.
pub fn sealed(w: Image, root: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut image = w.finish(root);
    let end = image.len() as u64;
    image[56..64].copy_from_slice(&end.to_be_bytes());
    image
}

/// [`base_image`] with a comment pool and every tool the writer adds to, all
/// but the history empty. The indexes of the site map have four buckets.
pub fn full_image() -> Vec<u8> {
    let mut w = Image::new();
    let chunks = w.paged(&[]);
    let pool = w.record(&[(1, ptr(chunks))]);
    let holder = w.record(&[(0, ptr(pool))]);
    w.0[40..48].copy_from_slice(&holder.to_be_bytes());
    let mut root = base_fields(&mut w, true, "");

    let tabs = w.list(&[]);
    let repeater = w.record(&[(0, int(0)), (1, ptr(tabs)), (2, int(1))]);
    let maps: Vec<u64> = (0..3)
        .map(|_| {
            let set = w.index();
            w.record(&[(0, ptr(set))])
        })
        .collect();
    let all = w.index();
    let site = w.record(&[
        (0, ptr(maps[0])),
        (1, ptr(maps[1])),
        (2, ptr(maps[2])),
        (3, ptr(all)),
    ]);
    let activity = w.paged(&[]);
    let tasks = w.record(&[(3, ptr(activity))]);
    let items = w.paged(&[]);
    let organizer = w.record(&[(2, ptr(items)), (3, int(0))]);
    root.extend([
        (2, ptr(repeater)),
        (3, ptr(site)),
        (7, ptr(tasks)),
        (13, ptr(organizer)),
    ]);
    sealed(w, &root)
}

/// The history and services of a base, as fields of the project record.
pub fn base_fields(w: &mut Image, held: bool, comment: &str) -> Vec<(u8, Vec<u8>)> {
    let host = w.string("shop.test");
    let service = w.record(&[
        (0, ptr(host)),
        (1, int(8443)),
        (2, vec![1]),
        (3, vec![0]),
        (4, vec![0; 8]),
        (5, ptr(0)),
        (6, int(0)),
    ]);
    let services = w.list(&[service]);
    let path = w.bytes(b"/old");
    let url = w.record(&[(0, ptr(service)), (1, ptr(path))]);
    let method = w.string("GET");
    let request = w.bytes(OLD_REQUEST);
    let chunk = if comment.is_empty() {
        0
    } else {
        w.chunk(comment, 0)
    };
    let notes = w.notes(chunk);
    let fields: Vec<(u8, Vec<u8>)> = write::ITEM_LAYOUT
        .iter()
        .map(|(id, width)| {
            let value = match id {
                0 => int(1),
                1 => ptr(method),
                2 => ptr(url),
                14 => int(8080),
                15 => ptr(request),
                27 => ptr(notes),
                _ => vec![0; *width],
            };
            (*id, value)
        })
        .collect();
    let item = w.record_of(1, &fields);
    let [history, view] = [(), ()].map(|()| {
        if !held {
            return w.paged(&[]);
        }
        let page = w.pointers(&[item, 0]);
        let pages = w.list(&[page]);
        w.record(&[(0, int(1)), (1, int(2)), (2, ptr(pages)), (3, int(0))])
    });
    let last = int(i32::from(held));
    let proxy = w.record(&[(0, ptr(history)), (1, ptr(view)), (4, last)]);
    vec![(1, ptr(proxy)), (5, ptr(services))]
}

/// A directory of its own, removed with its files.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(tag: &str, base: &[u8]) -> Self {
        let dir = std::env::temp_dir().join(format!("webprobe-burp-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("base.burp"), base).unwrap();
        Scratch(dir)
    }
    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn row(id: u64, host: &str, path: &str) -> HistEntry {
    HistEntry {
        id,
        ts: 1_798_000_000 + id,
        method: "GET".into(),
        host: host.into(),
        port: 8443,
        https: true,
        path: path.into(),
        status: "200".into(),
        req_raw: format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").into(),
        resp_raw: Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n\x00\xff".into()),
        ..Default::default()
    }
}

/// A base on disk and the session its import makes: history and origin.
pub fn imported(dir: &Scratch) -> (Vec<HistEntry>, ProjectBurpOrigin) {
    let (data, _) = into_project(read(&dir.file("base.burp")).unwrap());
    let history = data.history.iter().map(|h| h.to_entry()).collect();
    (history, data.burp_origin.unwrap())
}

pub fn tab(name: &str, request: &str, response: Option<&str>) -> ProjectRepeater {
    ProjectRepeater {
        name: name.into(),
        host: "shop.test".into(),
        port: 8443,
        https: true,
        request: request.into(),
        response: response.map(Into::into),
        result_line: String::new(),
        response_b64: None,
        request_body_b64: None,
        history: Vec::new(),
        sni: None,
        made_by: None,
        options: None,
        text_tags: Vec::new(),
        ws: None,
    }
}

pub fn organizer_item(request: &str) -> ProjectOrganizerItem {
    ProjectOrganizerItem {
        id: 1,
        timestamp: 1_798_000_000,
        title: String::new(),
        host: String::new(),
        path: String::new(),
        request: request.into(),
        response: Some("HTTP/1.1 404 Not Found\r\n\r\nnone".into()),
        request_b64: None,
        response_b64: None,
        comment: "look again".into(),
        collection: 0,
        status: "POSTPONED".into(),
        highlight: Some(4),
        service_host: "shop.test".into(),
        service_port: 8443,
        service_https: true,
        tool: "Repeater".into(),
    }
}
