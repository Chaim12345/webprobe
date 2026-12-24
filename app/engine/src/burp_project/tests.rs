use super::*;

/// Writes the smallest images the layout in
/// `docs/specs/BURP-PROJECT-FORMAT.md` allows.
struct Image(Vec<u8>);

impl Image {
    fn new() -> Self {
        let mut bytes = vec![0u8; HEADER_LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        // The container format. Every real file has it; the writer checks it.
        bytes[4..8].copy_from_slice(&1i32.to_be_bytes());
        bytes[14..16].copy_from_slice(&231u16.to_be_bytes());
        bytes[48..56].copy_from_slice(&(i64::MAX as u64).to_be_bytes());
        Image(bytes)
    }

    fn put(&mut self, bytes: &[u8]) -> u64 {
        let at = self.0.len() as u64;
        self.0.extend_from_slice(bytes);
        at
    }

    fn array(&mut self, count: usize, data: &[u8]) -> u64 {
        let at = self.put(&((8 + data.len()) as i32).to_be_bytes());
        self.put(&(count as i32).to_be_bytes());
        self.put(data);
        at
    }

    fn bytes(&mut self, data: &[u8]) -> u64 {
        self.array(data.len(), data)
    }

    fn pointers(&mut self, items: &[u64]) -> u64 {
        let data: Vec<u8> = items.iter().flat_map(|p| p.to_be_bytes()).collect();
        self.array(items.len(), &data)
    }

    fn record_of(&mut self, variant: u8, fields: &[(u8, Vec<u8>)]) -> u64 {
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

    fn record(&mut self, fields: &[(u8, Vec<u8>)]) -> u64 {
        self.record_of(0, fields)
    }

    fn string(&mut self, text: &str) -> u64 {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let chars = self.array(units.len() / 2, &units);
        self.record(&[(0, ptr(chars)), (1, int(0))])
    }

    fn list(&mut self, items: &[u64]) -> u64 {
        let array = self.pointers(items);
        self.record(&[(0, int(items.len() as i32)), (1, ptr(array))])
    }

    fn paged(&mut self, items: &[u64]) -> u64 {
        let pages: Vec<u64> = items.chunks(2).map(|c| self.pointers(c)).collect();
        let pages = self.list(&pages);
        self.record(&[
            (0, int(items.len() as i32)),
            (1, int(2)),
            (2, ptr(pages)),
            (3, int(0)),
        ])
    }

    fn map(&mut self, values: &[u64]) -> u64 {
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
    fn index(&mut self) -> u64 {
        let buckets = self.paged(&[0; 4]);
        self.record(&[
            (0, 0.75f32.to_be_bytes().to_vec()),
            (2, int(0)),
            (1, int(3)),
            (3, ptr(buckets)),
            (4, vec![0, 3]),
        ])
    }

    fn service(&mut self, host: &str) -> u64 {
        let host = self.string(host);
        self.record(&[(0, ptr(host)), (1, int(8443)), (2, vec![1])])
    }

    /// An editable string in one chunk.
    fn text(&mut self, text: &str) -> u64 {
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
    fn chunk(&mut self, text: &str, next: u64) -> u64 {
        let mut units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let len = units.len() / 2;
        units.resize(200, 0);
        let chars = self.array(100, &units);
        self.record(&[(1, ptr(chars)), (2, int(len as i32)), (3, ptr(next))])
    }

    /// A comment as Burp stores it: the text at field 2, and at field 1 the
    /// empty text all records share.
    fn notes(&mut self, chunk: u64) -> u64 {
        let nothing = self.paged(&[]);
        let empty = self.record(&[(1, ptr(nothing))]);
        self.record(&[(1, ptr(empty)), (2, ptr(chunk))])
    }

    /// An issue an extension raised, with one piece of evidence.
    fn issue(&mut self, request: u64, texts: &[(u64, &str)]) -> u64 {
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
    fn site_with(&mut self, issues: &[u64]) -> u64 {
        let issues = self.list(issues);
        let holder = self.record(&[(0, ptr(issues))]);
        let node = self.record_of(3, &[(35, ptr(holder))]);
        let map = self.map(&[node]);
        self.record(&[(2, ptr(map))])
    }

    fn url(&mut self, host: &str, path: &str) -> u64 {
        let service = self.service(host);
        let path = self.bytes(path.as_bytes());
        self.record(&[(0, ptr(service)), (1, ptr(path))])
    }

    fn finish(mut self, root_fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let root = self.record(root_fields);
        self.0[64..72].copy_from_slice(&root.to_be_bytes());
        self.0
    }
}

fn ptr(at: u64) -> Vec<u8> {
    at.to_be_bytes().to_vec()
}
fn int(v: i32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn long(v: u64) -> Vec<u8> {
    ptr(v)
}

/// The word at `at` of an image.
fn word_in(image: &[u8], at: usize) -> usize {
    u64::from_be_bytes(image[at..at + 8].try_into().unwrap()) as usize
}

/// Where field `id` of the record at `record` lies in an image.
fn field_in(image: &[u8], record: usize, id: u8) -> usize {
    (0..usize::from(image[record + 3]))
        .map(|i| &image[record + 4 + 3 * i..])
        .find(|entry| entry[0] == id)
        .map(|entry| record + usize::from(u16::from_be_bytes([entry[1], entry[2]])))
        .unwrap()
}

/// How often the report counts something that contains `what`.
fn skipped(burp: &BurpProject, what: &str) -> u64 {
    let found = burp.report.skipped.iter().filter(|(w, _)| w.contains(what));
    found.map(|(_, n)| n).sum()
}

fn parse(image: &[u8]) -> Result<BurpProject, BurpProjectError> {
    read_segments(&[image], Path::new("test.burp"))
}

const ORIGINAL: &[u8] = b"POST /a HTTP/1.1\r\nHost: h\r\n\r\n\x00\xff\r\n";
const EDITED: &[u8] = b"POST /a HTTP/1.1\nHost: h\n\nedited";
const RESPONSE: &[u8] = b"HTTP/1.1 201 Created\r\n\r\n\x80";

/// One history item behind a forward pointer, and one site-map node.
fn sample() -> Vec<u8> {
    let mut w = Image::new();
    let original = w.bytes(ORIGINAL);
    let edited = w.bytes(EDITED);
    let response = w.bytes(RESPONSE);
    let url = w.url("shop.test", "/a?x=1");
    let method = w.string("POST");
    let item = w.record(&[
        (0, int(1)),
        (1, ptr(method)),
        (2, ptr(url)),
        (6, 201u16.to_be_bytes().to_vec()),
        (11, 1_797_000_000_000u64.to_be_bytes().to_vec()),
        (13, vec![1]),
        (15, ptr(original)),
        (17, ptr(edited)),
        (18, ptr(response)),
        // A field a later Burp added: ignored.
        (99, int(7)),
    ]);
    // The record moved: a flagged stub points at it.
    let mut stub = vec![1u8];
    stub.extend_from_slice(&item.to_be_bytes());
    let stub = w.put(&stub);
    let history = w.paged(&[stub]);
    let proxy = w.record(&[(0, ptr(history))]);

    let request = w.bytes(b"GET /only HTTP/1.1\r\n\r\n");
    let stored = w.record(&[(0, ptr(request))]);
    let node_url = w.url("shop.test", "/only");
    let node = w.record_of(3, &[(0, ptr(node_url)), (33, ptr(stored))]);
    let map = w.map(&[node]);
    let site = w.record(&[(2, ptr(map))]);
    w.finish(&[(1, ptr(proxy)), (3, ptr(site))])
}

#[test]
fn a_built_image_reads_back_with_exact_bytes() {
    let burp = parse(&sample()).unwrap();
    assert_eq!(burp.history.len(), 1, "{:?}", burp.report);
    let item = &burp.history[0];
    assert_eq!(item.service.host, "shop.test");
    assert_eq!((item.service.port, item.service.https), (8443, true));
    assert_eq!(
        (item.method.as_str(), item.path.as_str()),
        ("POST", "/a?x=1")
    );
    assert_eq!((item.status, item.highlight), (201, Some(0)));
    assert_eq!(item.request.received.as_deref(), Some(ORIGINAL));
    assert_eq!(item.request.edited.as_deref(), Some(EDITED));
    assert_eq!(item.response.received.as_deref(), Some(RESPONSE));
    assert_eq!(burp.site_map.len(), 1);
    assert_eq!(&burp.site_map[0].request[..], b"GET /only HTTP/1.1\r\n\r\n");
    assert_eq!(burp.report.messages_read, 4);
}

#[test]
fn the_project_keeps_original_and_edited() {
    let (data, summary) = into_project(parse(&sample()).unwrap());
    assert_eq!(summary.history, 1);
    let row = &data.history[0];
    assert!(row.edited);
    assert_eq!(&row.request[..], EDITED);
    assert_eq!(row.original_request.as_deref(), Some(ORIGINAL));
    assert_eq!(row.response.as_deref(), Some(RESPONSE));
    assert_eq!(data.crawl_items.len(), 1);
    let merged = merge(data.clone(), data, &mut summary.clone());
    let ids: Vec<u64> = merged.history.iter().map(|h| h.id).collect();
    assert_eq!(ids, [1, 2]);
}

/// UG-13: Burp keeps a 100 head in front of the response. Here the stored
/// response is the final one, with the head beside it under the row's id.
#[test]
fn an_interim_head_in_front_of_an_imported_response_goes_beside_it() {
    const HEAD: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    let request: Body = b"POST /a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec().into();
    let whole: Body = [HEAD, RESPONSE].concat().into();
    let item = BurpHistoryItem {
        number: 1,
        status: 100,
        request: BurpVersions {
            received: Some(request.clone()),
            ..Default::default()
        },
        response: BurpVersions {
            received: Some(whole.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let site = BurpSiteEntry {
        request,
        response: Some(whole),
        comment: Some("kept".into()),
        ..Default::default()
    };
    let burp = BurpProject {
        history: vec![item],
        site_map: vec![site],
        ..Default::default()
    };
    let (data, mut summary) = into_project(burp);
    let row = &data.history[0];
    assert_eq!(row.response.as_deref(), Some(RESPONSE));
    assert_eq!(row.status, "201");
    assert_eq!(data.crawl_items[0].response.as_deref(), Some(RESPONSE));
    let kept = [ProjectInterim::new(row.id, HEAD)];
    assert_eq!(data.interim_responses, kept);
    // Added to a project with a row of its own, the head follows its item.
    let merged = merge(data.clone(), data, &mut summary);
    let ids: Vec<u64> = merged.interim_responses.iter().map(|i| i.id).collect();
    assert_eq!(ids, [1, 2]);
}

#[test]
fn what_is_not_a_project_is_an_error() {
    assert!(matches!(parse(b""), Err(BurpProjectError::NotBurp { .. })));
    let mut wrong = sample();
    wrong[0] = 0;
    assert!(matches!(
        parse(&wrong),
        Err(BurpProjectError::NotBurp { .. })
    ));
}

#[test]
fn a_truncated_file_is_an_error_or_a_partial_result() {
    let image = sample();
    for len in 0..image.len() {
        // Never a panic; whatever is returned came from inside the file.
        let _ = parse(&image[..len]).map(into_project);
    }
}

#[test]
fn every_damaged_byte_is_survived() {
    let image = sample();
    for at in 0..image.len() {
        for value in [0x00, 0x01, 0x7f, 0xff] {
            let mut bad = image.clone();
            bad[at] = value;
            let _ = parse(&bad).map(into_project);
        }
    }
}

#[test]
fn a_pointer_past_the_end_is_counted() {
    let mut w = Image::new();
    let history = w.paged(&[u64::MAX - 1, 1 << 40]);
    let proxy = w.record(&[(0, ptr(history))]);
    let burp = parse(&w.finish(&[(1, ptr(proxy))])).unwrap();
    assert!(burp.history.is_empty());
    assert!(
        burp.report
            .skipped
            .contains(&("unreadable history item".to_string(), 2)),
        "{:?}",
        burp.report
    );
}

#[test]
fn pointer_cycles_end() {
    let mut w = Image::new();
    // A forward pointer to itself, and a node that is its own child.
    let at = w.0.len() as u64;
    let mut stub = vec![1u8];
    stub.extend_from_slice(&at.to_be_bytes());
    w.put(&stub);
    let history = w.paged(&[at]);
    let proxy = w.record(&[(0, ptr(history))]);
    let array = w.pointers(&[0]);
    let children = w.record(&[(0, int(1)), (1, ptr(array))]);
    let node = w.record_of(3, &[(3, ptr(children))]);
    let slot = array as usize + 8;
    w.0[slot..slot + 8].copy_from_slice(&node.to_be_bytes());
    let map = w.map(&[node]);
    let site = w.record(&[(2, ptr(map))]);
    let burp = parse(&w.finish(&[(1, ptr(proxy)), (3, ptr(site))])).unwrap();
    assert!(burp.history.is_empty() && burp.site_map.is_empty());
    assert!(!burp.report.skipped.is_empty());
}

#[test]
fn an_absurd_count_is_refused() {
    let mut w = Image::new();
    let array = w.pointers(&[]);
    let list = w.record(&[
        (0, int(i32::MIN)), // 2^31
        (1, int(2)),
        (2, ptr(array)),
    ]);
    let huge = w.record(&[(0, int(i32::MAX)), (2, ptr(array))]);
    let proxy = w.record(&[(0, ptr(list)), (1, ptr(huge))]);
    let burp = parse(&w.finish(&[(1, ptr(proxy))])).unwrap();
    assert!(burp.history.is_empty());
    assert_eq!(burp.report.skipped, [("damaged list".to_string(), 2)]);
}

/// A list whose front was removed starts part way into its pages.
#[test]
fn a_paged_list_starts_at_its_offset() {
    let mut w = Image::new();
    let items: Vec<u64> = ["/gone", "/gone", "/gone", "/kept"]
        .iter()
        .map(|path| {
            let request = w.bytes(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes());
            w.record(&[(15, ptr(request))])
        })
        .collect();
    let pages: Vec<u64> = items.chunks(2).map(|c| w.pointers(c)).collect();
    let pages = w.list(&pages);
    let history = w.record(&[(0, int(1)), (1, int(2)), (2, ptr(pages)), (3, int(3))]);
    let proxy = w.record(&[(0, ptr(history))]);
    let burp = parse(&w.finish(&[(1, ptr(proxy))])).unwrap();
    assert_eq!(burp.history.len(), 1, "{:?}", burp.report);
    let request = burp.history[0].request.received.as_deref();
    assert_eq!(request, Some(&b"GET /kept HTTP/1.1\r\n\r\n"[..]));
}

#[test]
fn an_unknown_schema_is_reported() {
    let mut image = sample();
    image[14..16].copy_from_slice(&999u16.to_be_bytes());
    let burp = parse(&image).unwrap();
    assert_eq!(burp.report.schema_version, 999);
    assert_eq!(burp.history.len(), 1);
    assert!(burp.report.skipped[0].0.starts_with("unknown schema"));
}

/// Run by hand against a real project:
/// `WEBPROBE_BURP_PROJECT_FIXTURE=x.burp cargo test -p webprobe-engine
/// burp_project -- --ignored --nocapture`.
#[test]
#[ignore = "needs a real Burp project"]
fn a_real_project_is_read() {
    let path = std::env::var("WEBPROBE_BURP_PROJECT_FIXTURE").expect("the fixture path");
    let burp = read(Path::new(&path)).unwrap();
    println!("{:#?}", burp.report);
    for item in &burp.history {
        let request = item.request.sent().map(|r| first_line(r));
        println!("{} {} {:?}", item.number, item.service.host, request);
    }
    let (_, summary) = into_project(burp);
    println!("{}", summary.lines().join("\n"));
}

// Writing.

use webprobe_support::hist::HistEntry;

const OLD_REQUEST: &[u8] = b"GET /old HTTP/1.1\r\nHost: shop.test\r\n\r\n";

/// A project the writer accepts: one history item (and its filtered view) in
/// pages of two slots, and a service registry.
fn base_image() -> Vec<u8> {
    base_with(true, "")
}

/// [`base_image`], with or without its item, whose note is `comment`.
fn base_with(held: bool, comment: &str) -> Vec<u8> {
    let mut w = Image::new();
    let fields = base_fields(&mut w, held, comment);
    sealed(w, &fields)
}

/// An image whose next free address is its end.
fn sealed(w: Image, root: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut image = w.finish(root);
    let end = image.len() as u64;
    image[56..64].copy_from_slice(&end.to_be_bytes());
    image
}

/// [`base_image`] with a comment pool and every tool the writer adds to, all
/// but the history empty. The indexes of the site map have four buckets.
fn full_image() -> Vec<u8> {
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
fn base_fields(w: &mut Image, held: bool, comment: &str) -> Vec<(u8, Vec<u8>)> {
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
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str, base: &[u8]) -> Self {
        let dir = std::env::temp_dir().join(format!("webprobe-burp-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("base.burp"), base).unwrap();
        Scratch(dir)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn names(&self) -> Vec<String> {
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

fn row(id: u64, host: &str, path: &str) -> HistEntry {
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

#[test]
fn appended_items_read_back_byte_for_byte() {
    let base = base_image();
    let dir = Scratch::new("append", &base);
    let mut noted = row(7, "shop.test", "/new?a=1");
    noted.note = Some("a note longer than one thirty-two character chunk".into());
    noted.highlight = Some(2);
    noted.listener_port = 9999;
    let mut edited = row(8, "other.test", "/edited");
    edited.orig_req = Some(ORIGINAL.into());
    edited.orig_resp = Some(RESPONSE.into());
    let history = [noted.clone(), edited.clone()];

    let report = export(
        &history,
        None,
        Some(&dir.file("base.burp")),
        &dir.file("out.burp"),
    )
    .unwrap();
    assert_eq!(
        (report.items, report.first_number, report.last_number),
        (2, 2, 3)
    );
    assert_eq!(std::fs::read(dir.file("base.burp")).unwrap(), base);
    assert_eq!(dir.names(), ["base.burp", "out.burp"]);

    let burp = read(&dir.file("out.burp")).unwrap();
    assert_eq!(burp.history.len(), 3, "{:?}", burp.report);
    let first = &burp.history[1];
    assert_eq!(first.request.received.as_deref(), Some(&noted.req_raw[..]));
    assert_eq!(
        first.response.received.as_deref(),
        noted.resp_raw.as_deref()
    );
    assert_eq!(first.comment, noted.note);
    assert_eq!((first.highlight, first.listener_port), (Some(2), 9999));
    assert_eq!((first.service.port, first.service.https), (8443, true));
    assert_eq!(first.path, "/new?a=1");
    assert_eq!(first.time_ms, noted.ts * 1000);
    let second = &burp.history[2];
    assert_eq!(second.service.host, "other.test");
    assert_eq!(second.request.received.as_deref(), Some(ORIGINAL));
    assert_eq!(second.request.edited.as_deref(), Some(&edited.req_raw[..]));
    assert_eq!(second.response.received.as_deref(), Some(RESPONSE));
    assert_eq!(
        second.response.edited.as_deref(),
        edited.resp_raw.as_deref()
    );
}

#[test]
fn a_full_page_takes_a_new_one_and_the_file_grows() {
    let base = base_image();
    let dir = Scratch::new("pages", &base);
    let history: Vec<HistEntry> = (10..17)
        .map(|id| row(id, "shop.test", &format!("/p{id}")))
        .collect();
    let out = dir.file("out.burp");
    export(&history, None, Some(&dir.file("base.burp")), &out).unwrap();
    let burp = read(&out).unwrap();
    let paths: Vec<&str> = burp.history.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/old", "/p10", "/p11", "/p12", "/p13", "/p14", "/p15", "/p16"
        ]
    );
    let length = std::fs::metadata(&out).unwrap().len();
    let mut doubled = base.len() as u64;
    while doubled < length {
        doubled *= 2;
    }
    assert!(length > base.len() as u64 && doubled == length);
}

#[test]
fn refused_and_failed_exports_leave_nothing() {
    let base = base_image();
    let history = [row(2, "shop.test", "/x")];
    let dir = Scratch::new("refused", &base);
    let from = dir.file("base.burp");
    let out = dir.file("out.burp");
    let attempt = |image: &[u8]| {
        std::fs::write(&from, image).unwrap();
        let result = export(&history, None, Some(&from), &out);
        assert_eq!(std::fs::read(&from).unwrap(), image);
        assert_eq!(dir.names(), ["base.burp"]);
        result
    };

    let mut unknown = base.clone();
    unknown[14..16].copy_from_slice(&230u16.to_be_bytes());
    assert!(matches!(
        attempt(&unknown),
        Err(BurpExportError::Schema { version: 230, .. })
    ));
    let mut split = base.clone();
    split[48..56].copy_from_slice(&4096u64.to_be_bytes());
    assert!(matches!(
        attempt(&split),
        Err(BurpExportError::Split { .. })
    ));
    assert!(matches!(
        attempt(b"no"),
        Err(BurpExportError::NotBurp { .. })
    ));
    // Damage found after writing has begun: the registry points nowhere.
    let mut damaged = base.clone();
    let root = u64::from_be_bytes(damaged[64..72].try_into().unwrap()) as usize;
    let registry = root + 4 + 3 * 2 + 8;
    damaged[registry..registry + 8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(matches!(
        attempt(&damaged),
        Err(BurpExportError::Damaged { .. })
    ));

    // The imported file is gone: a new project would lack what it held.
    let origin = ProjectBurpOrigin {
        path: dir.file("gone.burp").display().to_string(),
        ..Default::default()
    };
    let result = export(&history, Some(&origin), None, &out);
    assert!(
        matches!(&result, Err(BurpExportError::NoBase { path, .. }) if path.ends_with("gone.burp")),
        "{result:?}"
    );
    assert_eq!(dir.names(), ["base.burp"]);
    std::fs::write(&out, b"mine").unwrap();
    std::fs::write(&from, &base).unwrap();
    assert!(matches!(
        export(&history, None, Some(&from), &out),
        Err(BurpExportError::OutExists { .. })
    ));
    assert_eq!(std::fs::read(&out).unwrap(), b"mine");
}

#[test]
fn the_origin_is_saved_and_picks_the_new_items() {
    let dir = Scratch::new("origin", &base_image());
    let base = dir.file("base.burp");
    let (data, _) = into_project(read(&base).unwrap());
    let origin = data.burp_origin.clone().unwrap();
    assert_eq!(origin.imported, [(1, 1)]);
    assert_eq!((origin.last_number, origin.next_free > 0), (1, true));
    let saved = dir.file("project.json");
    crate::project::save(&saved, &data).unwrap();
    assert_eq!(
        crate::project::load(&saved).unwrap().burp_origin,
        Some(origin.clone())
    );

    let mut history: Vec<HistEntry> = data.history.iter().map(|h| h.to_entry()).collect();
    history.push(row(2, "shop.test", "/mine"));
    let ids = |items: Vec<&HistEntry>| items.iter().map(|e| e.id).collect::<Vec<_>>();
    assert_eq!(ids(pending(&history, Some(&origin), None)), [2]);
    // Another base does not hold the imported rows.
    std::fs::write(dir.file("other.burp"), Image::new().finish(&[])).unwrap();
    assert_eq!(
        ids(pending(
            &history,
            Some(&origin),
            Some(&dir.file("other.burp"))
        )),
        [1, 2]
    );
    // An imported row's id given out again to a newer row.
    let reused = ProjectBurpOrigin {
        newest_time: 1,
        imported: vec![(1, 2)],
        ..origin
    };
    assert_eq!(ids(pending(&history, Some(&reused), None)), [1, 2]);
}

#[test]
fn a_changed_base_is_numbered_after_its_last_item() {
    let dir = Scratch::new("changed", &base_image());
    let base = dir.file("base.burp");
    let (data, _) = into_project(read(&base).unwrap());
    let origin = data.burp_origin.clone().unwrap();
    // Burp adds an item to the base after the import.
    let theirs = [row(50, "shop.test", "/theirs")];
    export(&theirs, None, Some(&base), &dir.file("later.burp")).unwrap();
    std::fs::rename(dir.file("later.burp"), &base).unwrap();

    let mut history: Vec<HistEntry> = data.history.iter().map(|h| h.to_entry()).collect();
    history.push(row(2, "shop.test", "/mine"));
    let report = export(&history, Some(&origin), None, &dir.file("out.burp")).unwrap();
    assert_eq!((report.items, report.first_number), (1, 3));
    assert!(
        report.notes.iter().any(|n| n.contains("changed since")),
        "{:?}",
        report.notes
    );
    let paths: Vec<String> = read(&dir.file("out.burp"))
        .unwrap()
        .history
        .into_iter()
        .map(|h| h.path)
        .collect();
    assert_eq!(paths, ["/old", "/theirs", "/mine"]);
}

/// The field ids of history item \`index\` of a written image.
fn item_fields(image: &[u8], index: usize) -> Vec<u8> {
    let u64_at = |at: usize| word_in(image, at);
    let field = |record: usize, id: u8| field_in(image, record, id);
    let proxy = u64_at(field(u64_at(64), 1));
    let history = u64_at(field(proxy, 0));
    let pages = u64_at(field(history, 2));
    let page = u64_at(u64_at(field(pages, 1)) + 8 + 8 * (index / 2));
    let item = u64_at(page + 8 + 8 * (index % 2));
    (0..usize::from(image[item + 3]))
        .map(|i| image[item + 4 + 3 * i])
        .collect()
}

/// \`scripts/burp-append-check.py\` is what was checked against Burp, so the
/// writer must produce its records. Times differ from run to run, so the two
/// are compared by layout and field by field, not byte by byte.
#[test]
fn the_writer_agrees_with_the_script() {
    let script = include_str!("../../../../scripts/burp-append-check.py");
    let table = script.split("ITEM = [").nth(1).unwrap();
    let table = table.split(']').next().unwrap();
    let numbers: Vec<usize> = table
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|n| n.parse().ok())
        .collect();
    let ours: Vec<usize> = write::ITEM_LAYOUT
        .iter()
        .flat_map(|(id, width)| [usize::from(*id), *width])
        .collect();
    assert_eq!(numbers, ours);
    assert!(
        WRITABLE_SCHEMAS
            .iter()
            // By line: the script is checked out with CRLF on Windows.
            .all(|v| script.lines().any(|line| line == format!("SCHEMA = {v}")))
    );

    let dir = Scratch::new("script", &base_image());
    let mut a = row(2, "127.0.0.1", "/webprobe-added-1");
    a.note = Some("from WebProbe".into());
    let mut b = row(3, "127.0.0.1", "/webprobe-added-2");
    b.method = "POST".into();
    b.status = "404".into();
    b.params = true;
    let out = dir.file("out.burp");
    export(&[a, b], None, Some(&dir.file("base.burp")), &out).unwrap();
    let image = std::fs::read(&out).unwrap();
    let plain: Vec<u8> = write::ITEM_LAYOUT.iter().map(|(id, _)| *id).collect();
    let mut commented = plain.clone();
    let before = commented.iter().position(|id| *id == 13).unwrap();
    commented.insert(before, 12);
    assert_eq!(item_fields(&image, 1), commented);
    assert_eq!(item_fields(&image, 2), plain);
    let burp = read(&out).unwrap();
    let got: Vec<(&str, &str, u16)> = burp
        .history
        .iter()
        .skip(1)
        .map(|h| (h.method.as_str(), h.path.as_str(), h.status))
        .collect();
    assert_eq!(
        got,
        [
            ("GET", "/webprobe-added-1", 200),
            ("POST", "/webprobe-added-2", 404)
        ]
    );
}

/// Run by hand: appends one item to a copy of a real project, which Burp
/// should then open. \`WEBPROBE_BURP_PROJECT_FIXTURE=x.burp
/// WEBPROBE_BURP_EXPORT_OUT=y.burp cargo test -p webprobe-engine
/// burp_project -- --ignored --nocapture\`.
#[test]
#[ignore = "needs a real Burp project"]
fn a_real_project_takes_a_new_item() {
    let base = std::env::var("WEBPROBE_BURP_PROJECT_FIXTURE").expect("the fixture path");
    let out = std::env::var("WEBPROBE_BURP_EXPORT_OUT").expect("the output path");
    let mut entry = row(1, "127.0.0.1", "/from-webprobe");
    entry.note = Some("from WebProbe".into());
    let report = export(&[entry], None, Some(Path::new(&base)), Path::new(&out)).unwrap();
    println!("{}", report.lines().join("\n"));
    let burp = read(Path::new(&out)).unwrap();
    assert_eq!(burp.history.last().unwrap().path, "/from-webprobe");
}

#[test]
fn an_absolute_form_request_is_written_in_origin_form() {
    let at = |https: bool, host: &str, port: u16, line: &str| {
        let mut e = row(2, host, "/");
        (e.https, e.port) = (https, port);
        let message = format!("{line}\r\nHost: {host}\r\n\r\nbody\r\n");
        let cut = write::origin_form(message.as_bytes(), &e);
        let cut = String::from_utf8(cut.into_owned()).unwrap();
        assert_eq!(
            cut.split_once("\r\n").unwrap().1,
            message.split_once("\r\n").unwrap().1
        );
        cut.split("\r\n").next().unwrap().to_string()
    };
    assert_eq!(
        at(
            false,
            "127.0.0.1",
            8018,
            "POST http://127.0.0.1:8018/a?v=1 HTTP/1.1"
        ),
        "POST /a?v=1 HTTP/1.1"
    );
    assert_eq!(
        at(true, "Shop.test", 443, "GET https://shop.TEST HTTP/1.1"),
        "GET / HTTP/1.1"
    );
    assert_eq!(
        at(false, "::1", 80, "GET http://[::1]?q HTTP/1.1"),
        "GET /?q HTTP/1.1"
    );
    // Another service, another scheme, or not absolute: untouched.
    for line in [
        "GET http://other.test/a HTTP/1.1",
        "GET http://shop.test:81/a HTTP/1.1",
        "GET https://shop.test/a HTTP/1.1",
        "GET /http://shop.test/ HTTP/1.1",
        "CONNECT shop.test:80 HTTP/1.1",
    ] {
        assert_eq!(at(false, "shop.test", 80, line), line);
    }

    let dir = Scratch::new("origin-form", &base_image());
    let mut entry = row(2, "shop.test", "/p");
    entry.req_raw = b"GET https://shop.test:8443/p HTTP/1.1\r\nHost: shop.test\r\n\r\n".into();
    let out = dir.file("out.burp");
    let report = export(&[entry], None, Some(&dir.file("base.burp")), &out).unwrap();
    assert!(
        report.left_out[0].0.starts_with("absolute-form"),
        "{report:?}"
    );
    let burp = read(&out).unwrap();
    assert_eq!(
        burp.history[1].request.received.as_deref(),
        Some(&b"GET /p HTTP/1.1\r\nHost: shop.test\r\n\r\n"[..])
    );
}

/// The proxy's \`--burp-project\` and the import tool's into=new.
#[test]
fn an_imported_project_starts_a_session_that_exports_only_what_is_new() {
    let dir = Scratch::new("session", &base_image());
    let (data, _) = into_project(read(&dir.file("base.burp")).unwrap());
    let shared = crate::net::Shared::in_memory();
    replace_session(&shared, &data);
    assert_eq!(shared.history.len(), 1);
    assert_eq!(origin(&shared), data.burp_origin);
    assert_eq!(pending_count(&shared, None), 0);
    let mut new = row(0, "shop.test", "/mine");
    new.id = shared
        .ids
        .next_id
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    shared.push_history(new);
    assert_eq!(pending_count(&shared, None), 1);
    let out = dir.file("out.burp");
    let report = export_session(&shared, None, &out).unwrap();
    assert_eq!((report.items, report.first_number), (1, 2));
}

// What a review found: each of these was wrong once.

/// A project with something of every kind that is imported.
fn everything() -> Vec<u8> {
    let mut w = Image::new();
    let url = w.url("shop.test", "/a?x=1");
    let request = w.bytes(b"GET /a?x=1 HTTP/1.1\r\nHost: shop.test\r\n\r\n");
    let response = w.bytes(RESPONSE);
    let chunk = w.chunk("seen", 0);
    let notes = w.notes(chunk);
    let (name, value) = (w.bytes(b":path"), w.bytes(b"/h2"));
    let pair = w.record(&[(1, ptr(name)), (2, ptr(value))]);
    let pairs = w.list(&[pair]);
    let plain = w.record(&[
        (0, int(1)),
        (2, ptr(url)),
        (11, long(1_797_000_000_000)),
        (13, vec![6]),
        (15, ptr(request)),
        (18, ptr(response)),
        (27, ptr(notes)),
        (28, long(0)),
        (29, long(3)),
    ]);
    let h2 = w.record(&[(0, int(2)), (2, ptr(url)), (21, ptr(pairs))]);
    let history = w.paged(&[plain, h2]);
    let message = w.record(&[
        (1, ptr(url)),
        (3, int(1)),
        (4, long(1_797_000_000_000)),
        (8, vec![1]),
        (9, ptr(request)),
        (14, int(1)),
    ]);
    let sockets = w.paged(&[message]);
    let proxy = w.record(&[(0, ptr(history)), (2, ptr(sockets))]);

    let name = w.text("login");
    let service = w.service("shop.test");
    let sent = w.record(&[(2, ptr(request)), (3, ptr(response))]);
    let sent = w.list(&[sent]);
    let tab = w.record(&[
        (0, ptr(name)),
        (2, ptr(sent)),
        (3, ptr(service)),
        (4, ptr(request)),
    ]);
    let tabs = w.list(&[tab]);
    let repeater = w.record(&[(1, ptr(tabs))]);

    let issue = w.issue(
        request,
        &[
            (ISSUE_NAME, "Demo issue"),
            (ISSUE_DETAIL, "<b>why</b><script>x</script>"),
            (ISSUE_REMEDIATION, "fix it"),
        ],
    );
    let site = w.site_with(&[issue]);

    let prefix = w.string("http://shop.test/");
    let rule = w.record(&[(0, vec![1]), (1, ptr(prefix)), (2, vec![0])]);
    let rules = w.list(&[rule]);
    let lists = w.record(&[(2, ptr(rules))]);
    let target = w.record(&[(27, ptr(lists))]);
    let settings = w.record(&[(7, ptr(target))]);

    let tool = w.text("Proxy");
    let item = w.record(&[
        (1, ptr(request)),
        (4, ptr(response)),
        (6, ptr(tool)),
        (7, ptr(notes)),
        (8, vec![1]),
        (10, ptr(url)),
        (13, long(1_797_000_000_000)),
        (14, vec![1]),
    ]);
    let items = w.paged(&[item]);
    let organizer = w.record(&[(2, ptr(items))]);
    w.finish(&[
        (1, ptr(proxy)),
        (2, ptr(repeater)),
        (3, ptr(site)),
        (4, ptr(settings)),
        (13, ptr(organizer)),
    ])
}

#[test]
fn every_kind_is_read_and_nothing_else_is_reported() {
    let burp = parse(&everything()).unwrap();
    let kinds: Vec<&str> = burp.report.skipped.iter().map(|(w, _)| &w[..]).collect();
    assert_eq!(
        kinds,
        ["HTTP/2 head rebuilt from its header list (no wire form is stored)"]
    );
    let item = &burp.history[0];
    assert_eq!(item.comment.as_deref(), Some("seen"));
    assert_eq!(item.highlight, Some(5));
    // 0 ms is what a local server takes, not "unknown".
    assert_eq!(
        (item.response_start_ms, item.response_end_ms),
        (Some(0), Some(3))
    );
    assert_eq!(burp.organizer[0].comment.as_deref(), Some("seen"));
    assert_eq!(burp.repeater[0].name, "login");
    assert_eq!((burp.websockets.len(), burp.scope.len()), (1, 1));

    let (data, summary) = into_project(burp);
    assert_eq!(summary.scope_rules, 1);
    let issue = &data.issues[0];
    assert_eq!(issue.name, "Demo issue");
    assert_eq!(issue.type_id, 0x0800_0000);
    assert_eq!(
        (issue.severity.as_str(), issue.confidence.as_str()),
        ("medium", "Certain")
    );
    assert!(issue.detail.starts_with("<b>why</b>"), "{}", issue.detail);
    assert!(issue.detail.contains("fix it") && !issue.detail.contains("<script"));
    assert_eq!(issue.evidence.len(), 1);
}

#[test]
fn a_comment_runs_over_its_chunks_and_a_loop_of_them_ends() {
    let mut w = Image::new();
    let request = w.bytes(OLD_REQUEST);
    let last = w.chunk("second look", 0);
    let first = w.chunk("needs a ", last);
    let good = w.notes(first);
    // An empty chunk that names itself as the next one.
    let looped = w.chunk("", 0);
    let next = field_in(&w.0, looped as usize, 3);
    w.0[next..next + 8].copy_from_slice(&looped.to_be_bytes());
    let looped = w.notes(looped);
    let items: Vec<u64> = [good, looped]
        .iter()
        .map(|notes| w.record(&[(15, ptr(request)), (27, ptr(*notes))]))
        .collect();
    let history = w.paged(&items);
    let proxy = w.record(&[(0, ptr(history))]);
    let burp = parse(&w.finish(&[(1, ptr(proxy))])).unwrap();
    assert_eq!(
        burp.history[0].comment.as_deref(),
        Some("needs a second look")
    );
    assert_eq!(burp.history[1].comment, None);
    assert_eq!(skipped(&burp, "unreadable text"), 1);
}

/// An empty page used to be dropped from the page list, which moved every
/// later page one place to the front.
#[test]
fn an_empty_page_keeps_its_place() {
    let mut w = Image::new();
    let request = w.bytes(OLD_REQUEST);
    let item = w.record(&[(15, ptr(request))]);
    let page = w.pointers(&[item, 0]);
    let pages = w.list(&[0, page]);
    let [from_page_two, from_page_one] = [(1, 2), (3, 0)].map(|(size, start)| {
        w.record(&[
            (0, int(size)),
            (1, int(2)),
            (2, ptr(pages)),
            (3, int(start)),
        ])
    });
    let mut image = w;
    let proxy = image.record(&[(0, ptr(from_page_two))]);
    let other = image.record(&[(0, ptr(from_page_one))]);
    let at = image.0.len();
    let bytes = image.finish(&[(1, ptr(proxy))]);
    let burp = parse(&bytes).unwrap();
    assert_eq!(burp.history.len(), 1, "{:?}", burp.report);
    assert_eq!(skipped(&burp, "damaged list"), 0);
    // The same pages from the start: the missing page is reported.
    let mut bytes = bytes;
    let field = field_in(&bytes, at, 1);
    bytes[field..field + 8].copy_from_slice(&other.to_be_bytes());
    let burp = parse(&bytes).unwrap();
    assert_eq!(burp.history.len(), 1, "{:?}", burp.report);
    assert_eq!(skipped(&burp, "damaged list"), 1);
}

#[test]
fn an_impossible_time_is_not_taken() {
    let mut w = Image::new();
    let request = w.bytes(OLD_REQUEST);
    let item = w.record(&[(11, long(i64::MAX as u64)), (15, ptr(request))]);
    let history = w.paged(&[item]);
    let proxy = w.record(&[(0, ptr(history))]);
    let burp = parse(&w.finish(&[(1, ptr(proxy))])).unwrap();
    assert_eq!(burp.history[0].time_ms, 0);
    assert_eq!(skipped(&burp, "year 9999"), 1);
}

/// Many records that name one large array: the work and the memory follow
/// the size of the file, not the number of records times the array.
#[test]
fn shared_arrays_are_not_multiplied() {
    // HTTP/2 messages that would each be rebuilt from the same bytes.
    let mut w = Image::new();
    let name = w.bytes(b"x");
    let value = w.bytes(&vec![b'a'; 1 << 16]);
    let pair = w.record(&[(1, ptr(name)), (2, ptr(value))]);
    let pairs = w.list(&[pair]);
    let items: Vec<u64> = (0..2000).map(|_| w.record(&[(21, ptr(pairs))])).collect();
    let history = w.paged(&items);
    let proxy = w.record(&[(0, ptr(history))]);
    let image = w.finish(&[(1, ptr(proxy))]);
    let burp = parse(&image).unwrap();
    assert!(burp.report.bytes_of_messages <= 2 * image.len() as u64);
    assert!(skipped(&burp, "copy limit") > 1000, "{:?}", burp.report);

    // Evidence without a line end, searched for a request line.
    let mut w = Image::new();
    let blob = w.bytes(&vec![b'a'; 1 << 16]);
    let message = w.record(&[(2, ptr(blob))]);
    let entry = w.record(&[(33, ptr(message))]);
    let evidence = w.list(&vec![entry; 1000]);
    let issue = w.record(&[(12, ptr(evidence))]);
    let site = w.site_with(&[issue]);
    let burp = parse(&w.finish(&[(3, ptr(site))])).unwrap();
    assert!(burp.issues[0].evidence.is_empty());
    assert_eq!(skipped(&burp, "stopped early"), 1);

    // One Repeater tab listed again and again.
    let mut w = Image::new();
    let request = w.bytes(OLD_REQUEST);
    let tab = w.record(&[(4, ptr(request))]);
    let tabs = w.list(&vec![tab; 20_000]);
    let repeater = w.record(&[(1, ptr(tabs))]);
    let image = w.finish(&[(2, ptr(repeater))]);
    let burp = parse(&image).unwrap();
    assert!(burp.repeater.len() as u64 <= image.len() as u64 / MIN_ITEM + 1024);
    assert_eq!(skipped(&burp, "stopped early"), 1);
}

/// A name or host is copied into every row made from its record.
#[test]
fn long_names_are_not_copied_into_every_row() {
    let mut w = Image::new();
    let name = w.text(&"n".repeat(50_000));
    let service = w.service(&"h".repeat(5000));
    let request = w.bytes(b"GET /\xff HTTP/1.1\r\n\r\n");
    let sent: Vec<u64> = (0..40).map(|_| w.record(&[(2, ptr(request))])).collect();
    let sent = w.list(&sent);
    let tab = w.record(&[
        (0, ptr(name)),
        (2, ptr(sent)),
        (3, ptr(service)),
        (4, ptr(request)),
    ]);
    let tabs = w.list(&[tab]);
    let repeater = w.record(&[(1, ptr(tabs))]);
    let burp = parse(&w.finish(&[(2, ptr(repeater))])).unwrap();
    assert_eq!(skipped(&burp, "host name too long"), 1);
    let (data, _) = into_project(burp);
    assert_eq!(data.repeaters[0].name.len(), 50_000);
    assert_eq!(data.history.len(), 41);
    for row in &data.history {
        assert!(row.host.is_empty() && row.note.as_ref().unwrap().len() < 200);
    }
}

/// An empty expression matches every host, so an include whose host cannot
/// be read must not be taken with an empty one.
#[test]
fn an_unreadable_include_does_not_widen_the_scope() {
    let scope = |copies: usize| {
        let mut w = Image::new();
        let rule = w.record(&[(0, vec![1]), (1, int(0)), (2, ptr(u64::MAX - 1))]);
        let rules = w.list(&vec![rule; copies]);
        let lists = w.record(&[(1, ptr(rules))]);
        let target = w.record(&[(27, ptr(lists)), (28, ptr(lists))]);
        let settings = w.record(&[(7, ptr(target))]);
        parse(&w.finish(&[(4, ptr(settings))])).unwrap()
    };
    let burp = scope(1);
    assert_eq!(burp.scope.len(), 1);
    assert!(matches!(
        burp.scope[0],
        BurpScopeRule::Advanced { include: false, .. }
    ));
    assert_eq!(skipped(&burp, "unreadable scope rule"), 1);
    // Cut off anywhere, a scope could be wider than the file's.
    let burp = scope(MAX_SCOPE_RULES + 1);
    assert!(burp.scope.is_empty());
    assert_eq!(skipped(&burp, "too many rules"), 1);
}

#[test]
fn a_site_map_comment_survives_a_history_row_with_the_same_bytes() {
    let entry = BurpSiteEntry {
        request: OLD_REQUEST.into(),
        comment: Some("mine".into()),
        ..Default::default()
    };
    let burp = BurpProject {
        history: vec![BurpHistoryItem {
            request: BurpVersions {
                received: Some(OLD_REQUEST.into()),
                ..Default::default()
            },
            ..Default::default()
        }],
        site_map: vec![
            entry.clone(),
            BurpSiteEntry {
                comment: None,
                ..entry
            },
        ],
        ..Default::default()
    };
    let (data, _) = into_project(burp);
    assert_eq!(data.crawl_items.len(), 1);
    assert_eq!(data.crawl_items[0].note.as_deref(), Some("mine"));
}

#[test]
fn merged_site_links_are_kept_once() {
    let link = |path: &str| ("http://h".to_string(), path.to_string());
    let mut current = ProjectData::new_project();
    current.site_links = vec![link("/a")];
    let mut imported = ProjectData::new_project();
    imported.site_links = vec![link("/b"), link("/a"), link("/b")];
    let merged = merge(current, imported, &mut ImportSummary::default());
    assert_eq!(merged.site_links, [link("/a"), link("/b")]);
}

#[test]
fn an_empty_history_takes_items() {
    let dir = Scratch::new("empty", &base_with(false, ""));
    let out = dir.file("out.burp");
    let history = [row(1, "shop.test", "/one"), row(2, "shop.test", "/two")];
    let report = export(&history, None, Some(&dir.file("base.burp")), &out).unwrap();
    assert_eq!((report.first_number, report.last_number), (1, 2));
    let burp = read(&out).unwrap();
    let paths: Vec<&str> = burp.history.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(paths, ["/one", "/two"]);
}

#[test]
fn the_first_items_comment_is_not_given_to_new_items() {
    let dir = Scratch::new("shared-text", &base_with(true, "theirs"));
    let out = dir.file("out.burp");
    let history = [row(2, "shop.test", "/new")];
    export(&history, None, Some(&dir.file("base.burp")), &out).unwrap();
    let burp = read(&out).unwrap();
    assert_eq!(burp.history[0].comment.as_deref(), Some("theirs"));
    assert_eq!(burp.history[1].comment, None);
}

/// The next-free address at the file's very end, odd or even.
#[test]
fn a_full_file_grows_from_its_end() {
    for extra in 0..2 {
        let mut base = base_image();
        base.resize(base.len() + extra, 0);
        let end = base.len() as u64;
        base[56..64].copy_from_slice(&end.to_be_bytes());
        let dir = Scratch::new(&format!("end-{extra}"), &base);
        let out = dir.file("out.burp");
        let entry = row(2, "shop.test", "/new");
        export(
            std::slice::from_ref(&entry),
            None,
            Some(&dir.file("base.burp")),
            &out,
        )
        .unwrap();
        let burp = read(&out).unwrap();
        assert_eq!(
            burp.history[1].request.received.as_deref(),
            Some(&entry.req_raw[..])
        );
        assert!(burp.source.next_free > end && burp.source.next_free <= burp.source.length);
    }
}

#[test]
fn a_file_grows_by_doubling_and_then_in_steps() {
    const KB: u64 = 1 << 10;
    const MB: u64 = 1 << 20;
    const GB: u64 = 1 << 30;
    for (length, end, grown) in [
        (32 * KB, 32 * KB, 32 * KB),
        (32 * KB, 32 * KB + 1, 64 * KB),
        (32 * KB, 200 * KB, 256 * KB),
        (128 * MB, 128 * MB + 1, 256 * MB),
        (4 * GB, 4 * GB + 1, 4 * GB + 128 * MB),
        (5 * GB, 5 * GB + 300 * MB, 5 * GB + 384 * MB),
    ] {
        assert_eq!(write::grown(length, end), Some(grown), "{length} to {end}");
    }
    let most = i64::MAX as u64;
    assert_eq!(write::grown(most, most + 1), None);
}

#[test]
fn a_damaged_base_is_refused_and_leaves_nothing() {
    let base = base_image();
    let root = word_in(&base, 64);
    let proxy = word_in(&base, field_in(&base, root, 1));
    let history = word_in(&base, field_in(&base, proxy, 0));
    let pages = word_in(&base, field_in(&base, history, 2));
    let array = field_in(&base, pages, 1);
    let first_page = word_in(&base, array) + 8;
    let services = word_in(&base, field_in(&base, root, 5));
    let (width, start) = (field_in(&base, history, 1), field_in(&base, history, 3));
    let far = u64::MAX.to_be_bytes();
    let wraps = (u64::MAX - 3).to_be_bytes();
    let inside_header = 40u64.to_be_bytes();
    let past_the_end = (base.len() as u64 + 1).to_be_bytes();
    let cases: [(usize, &[u8]); 12] = [
        (56, &10u64.to_be_bytes()),
        (56, &past_the_end),
        (array, &far),
        (array, &wraps),
        (array, &inside_header),
        (first_page, &far),
        (first_page, &wraps),
        (field_in(&base, services, 1), &wraps),
        (width, &int(0)),
        (width, &int(-1)),
        // Pages that do not exist would each be written.
        (start, &int(50)),
        (start, &int(i32::MAX)),
    ];
    for (at, bytes) in cases {
        let mut image = base.clone();
        image[at..at + bytes.len()].copy_from_slice(bytes);
        let dir = Scratch::new("damaged", &image);
        let from = dir.file("base.burp");
        let history = [row(2, "shop.test", "/x")];
        let result = export(&history, None, Some(&from), &dir.file("out.burp"));
        assert!(
            matches!(&result, Err(BurpExportError::Damaged { path, .. }) if *path == from),
            "{bytes:?} at {at}: {result:?}"
        );
        assert_eq!(std::fs::read(&from).unwrap(), image);
        assert_eq!(dir.names(), ["base.burp"]);
    }
}

/// Two exports to one name in the same second: the second must not remove
/// the file the first is writing.
#[test]
fn another_exports_temporary_file_is_left_alone() {
    let dir = Scratch::new("temporary", &base_image());
    let now = webprobe_support::util::now_secs();
    let pid = std::process::id();
    for second in now..now + 120 {
        let name = format!(".out.burp.{pid}-{second}.tmp");
        std::fs::write(dir.file(&name), b"theirs").unwrap();
    }
    let before = dir.names();
    let history = [row(2, "shop.test", "/x")];
    let result = export(
        &history,
        None,
        Some(&dir.file("base.burp")),
        &dir.file("out.burp"),
    );
    assert!(
        matches!(result, Err(BurpExportError::Io { .. })),
        "{result:?}"
    );
    assert_eq!(dir.names(), before);
}

/// Another project saved over the imported file does not hold its rows.
#[test]
fn a_replaced_base_gets_every_item() {
    let base = base_image();
    let dir = Scratch::new("replaced", &base);
    let from = dir.file("base.burp");
    let origin = ProjectBurpOrigin {
        path: from.display().to_string(),
        length: base.len() as u64 * 2,
        next_free: base.len() as u64 + 1,
        last_number: 9,
        newest_time: u64::MAX,
        imported: vec![(1, 9)],
        ..Default::default()
    };
    let history = [row(2, "shop.test", "/x")];
    assert_eq!(pending(&history, Some(&origin), None).len(), 1);
    let report = export(&history, Some(&origin), None, &dir.file("out.burp")).unwrap();
    assert_eq!(report.items, 1);
    assert!(report.notes[0].contains("replaced"), "{:?}", report.notes);
}

#[test]
fn extreme_times_and_other_tools_rows_are_written() {
    let dir = Scratch::new("extreme", &base_image());
    let mut entry = row(2, "shop.test", "/x");
    entry.ts = u64::MAX;
    entry.source = webprobe_support::hist::HistSource::Scanner;
    entry.timing = Some(Timing {
        sent_ms: i64::MAX as u64,
        start_nanos: Some(0),
        end_nanos: Some(u64::MAX),
    });
    let out = dir.file("out.burp");
    let report = export(&[entry], None, Some(&dir.file("base.burp")), &out).unwrap();
    assert!(
        report.left_out.iter().any(|(w, _)| w.contains("Scanner")),
        "{report:?}"
    );
    assert_eq!(read(&out).unwrap().history[1].response_start_ms, Some(0));
}

/// splitmix64, as in the core crate's fuzz tests: seeded, so a failure
/// reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Break an image where it hurts: addresses, counts and record tables.
fn mutate(rng: &mut Rng, image: &[u8]) -> Vec<u8> {
    let mut v = image.to_vec();
    for _ in 0..1 + rng.below(4) {
        let len = v.len() as u64;
        // The magic stays, or nothing after it is reached.
        let at = 4 + rng.below(v.len().saturating_sub(4));
        let new: Vec<u8> = match rng.below(8) {
            0 => vec![rng.next() as u8],
            1..=3 => {
                let any = rng.next() % (len + 1);
                let words = [
                    0,
                    1,
                    64,
                    HEADER_LEN as u64,
                    len.saturating_sub(1),
                    len,
                    i64::MAX as u64,
                    u64::MAX - 3,
                    u64::MAX,
                    any,
                    any,
                ];
                words[rng.below(words.len())].to_be_bytes().to_vec()
            }
            4..=5 => {
                let counts = [-1, 0, 1, 255, (len / 8) as i32, i32::MAX, i32::MIN];
                counts[rng.below(counts.len())].to_be_bytes().to_vec()
            }
            6 => {
                let from = rng.below(v.len());
                v[from..].iter().take(40).copied().collect()
            }
            _ => {
                if rng.below(4) == 0 {
                    v.truncate(at);
                }
                Vec::new()
            }
        };
        for (old, new) in v.iter_mut().skip(at).zip(new) {
            *old = new;
        }
    }
    v
}

/// The equivalent of the core crate's `parsers_survive_random_and_mutated_input`
/// for Burp projects: no panic, and no more copied than the file allows.
#[test]
fn the_reader_survives_random_and_mutated_images() {
    let mut rng = Rng(0x5eed_b0b0);
    let seeds = [sample(), base_image(), everything(), full_image()];
    for round in 0..4000 {
        let image = if round % 8 == 0 {
            let mut noise = Image::new().0;
            let more = rng.below(600);
            noise.extend((0..more).map(|_| rng.next() as u8));
            let root = rng.below(noise.len()) as u64;
            noise[64..72].copy_from_slice(&root.to_be_bytes());
            noise
        } else {
            let pick = rng.below(seeds.len());
            mutate(&mut rng, &seeds[pick])
        };
        if let Ok(burp) = parse(&image) {
            assert!(burp.report.bytes_of_messages <= 2 * image.len() as u64);
            let (data, summary) = into_project(burp);
            let _ = merge(data.clone(), data, &mut summary.clone());
            let _ = summary.lines();
        }
    }
}

/// An export onto a damaged base never panics, never changes the base, and
/// leaves no file behind when it fails.
#[test]
fn the_writer_survives_mutated_bases() {
    let mut rng = Rng(0x5eed_b0b1);
    let good = full_image();
    let dir = Scratch::new("fuzz", &good);
    let (from, out) = (dir.file("base.burp"), dir.file("out.burp"));
    // One of each kind, and a changed item of the base's own.
    let (mut history, origin) = imported(&dir);
    history[0].note = Some("changed".into());
    history.extend((2..7).map(|id| row(id, "new.test", &format!("/x/{id}?q={id}"))));
    let (tabs, issues) = (
        [tab("t", "GET / HTTP/1.1\r\n\r\n", None)],
        [issue("I", "/i", 0)],
    );
    let items = [organizer_item("GET /o HTTP/1.1\r\n\r\n")];
    let content = Content {
        history: &history,
        repeaters: &tabs,
        issues: &issues,
        organizer: &items,
        ..Default::default()
    };
    // The record is the good base's: its length stays when bytes change.
    let origin = Some(&origin);
    for _ in 0..400 {
        let image = mutate(&mut rng, &good);
        std::fs::write(&from, &image).unwrap();
        if export_content(&content, origin, Some(&from), &out).is_ok() {
            let _ = read(&out).map(into_project);
            std::fs::remove_file(&out).unwrap();
        }
        assert_eq!(std::fs::read(&from).unwrap(), image);
        assert_eq!(dir.names(), ["base.burp"]);
    }
}

// Changes to what the base holds, and exports onto an export.

/// A base on disk and the session its import makes: history and origin.
fn imported(dir: &Scratch) -> (Vec<HistEntry>, ProjectBurpOrigin) {
    let (data, _) = into_project(read(&dir.file("base.burp")).unwrap());
    let history = data.history.iter().map(|h| h.to_entry()).collect();
    (history, data.burp_origin.unwrap())
}

#[test]
fn a_changed_note_and_highlight_are_written_to_their_item() {
    let base = base_with(true, "theirs");
    let dir = Scratch::new("annotate", &base);
    let (mut history, origin) = imported(&dir);
    assert_eq!((origin.number_of(1), origin.marks.len()), (Some(1), 1));
    let long = "a comment of more than one hundred characters, ".repeat(5);
    for (step, note, highlight) in [
        (0, Some("mine".to_string()), Some(2)),
        (1, Some(long), None),
        (2, None, Some(8)),
        (3, Some("theirs".to_string()), None),
    ] {
        history[0].note = note.clone();
        history[0].highlight = highlight;
        let out = dir.file(&format!("out{step}.burp"));
        let report = export(&history, Some(&origin), None, &out).unwrap();
        // The last step is what the base already has.
        let expected = u64::from(step != 3);
        assert_eq!((report.items, report.annotated), (0, expected), "{step}");
        let burp = read(&out).unwrap();
        assert!(burp.report.skipped.is_empty(), "{:?}", burp.report);
        assert_eq!(burp.history.len(), 1);
        assert_eq!(burp.history[0].comment, note);
        assert_eq!(burp.history[0].highlight, highlight);
        assert_eq!(burp.history[0].path, "/old");
        assert_eq!(
            burp.history[0].request.received.as_deref(),
            Some(OLD_REQUEST)
        );
    }
    assert_eq!(std::fs::read(dir.file("base.burp")).unwrap(), base);
}

/// A record from before notes had their field is written again elsewhere,
/// and every pointer to it still finds it.
#[test]
fn a_record_without_the_field_moves() {
    let mut image = base_image();
    let proxy = word_in(&image, field_in(&image, word_in(&image, 64), 1));
    let history = word_in(&image, field_in(&image, proxy, 0));
    let pages = word_in(&image, field_in(&image, history, 2));
    let page = word_in(&image, field_in(&image, pages, 1));
    let item = word_in(&image, word_in(&image, page + 8) + 8);
    // Field 27 gets an id nothing knows, as if the record had none.
    let count = usize::from(image[item + 3]);
    let entry = (0..count)
        .map(|i| item + 4 + 3 * i)
        .find(|at| image[*at] == 27)
        .unwrap();
    image[entry] = 99;
    let dir = Scratch::new("moved", &image);
    let mut target = write::tests_target(&dir.file("base.burp"));
    let moved = target
        .grow_record_for_tests(item as u64, &[(27, ptr(0))])
        .unwrap();
    let written = std::fs::read(dir.file("base.burp")).unwrap();
    assert_eq!(written[item] & 1, 1);
    assert_eq!(word_in(&written, item + 1) as u64, moved);
    assert_eq!(field_in(&written, moved as usize, 27) - moved as usize, {
        // After the table (32 fields) and the values that were there.
        let widths: usize = write::ITEM_LAYOUT.iter().map(|(_, w)| w).sum();
        4 + 3 * 32 + widths
    });
    // Moved again, the first place points at the last one: Burp follows one
    // pointer only.
    let again = target
        .grow_record_for_tests(item as u64, &[(28, vec![0; 8])])
        .unwrap();
    let written = std::fs::read(dir.file("base.burp")).unwrap();
    assert_eq!(word_in(&written, item + 1) as u64, again);
    assert_eq!(written[moved as usize] & 1, 0);
}

#[test]
fn an_export_onto_an_export_adds_only_what_is_new() {
    let dir = Scratch::new("again", &base_image());
    let (mut history, origin) = imported(&dir);
    history.push(row(2, "shop.test", "/first"));
    let first = dir.file("first.burp");
    let report = export(&history, Some(&origin), None, &first).unwrap();
    assert_eq!((report.items, report.annotated), (1, 0));
    let origin = report.origin;
    assert_eq!(origin.copies.len(), 1);
    assert_eq!(origin.copies[0].imported, [(1, 2)]);
    assert_eq!(origin.copies[0].numbers, [(1, 2, 1)]);

    // Nothing is new for the written file, one row still is for the base.
    assert_eq!(pending(&history, Some(&origin), Some(&first)).len(), 0);
    assert_eq!(pending(&history, Some(&origin), None).len(), 1);
    history.push(row(3, "shop.test", "/second"));
    history[1].note = Some("later".into());
    let second = dir.file("second.burp");
    let report = export(&history, Some(&origin), Some(&first), &second).unwrap();
    assert_eq!((report.items, report.annotated), (1, 1));
    assert_eq!(report.origin.copies.len(), 2);
    let burp = read(&second).unwrap();
    let rows: Vec<(u32, &str, Option<&str>)> = burp
        .history
        .iter()
        .map(|h| (h.number, h.path.as_str(), h.comment.as_deref()))
        .collect();
    assert_eq!(
        rows,
        [
            (1, "/old", None),
            (2, "/first", Some("later")),
            (3, "/second", None)
        ]
    );
    // A project that was not imported remembers its exports too, and still
    // has no base of its own: without one named, everything is new.
    let report = export(
        &history[1..],
        None,
        Some(&dir.file("base.burp")),
        &dir.file("third.burp"),
    )
    .unwrap();
    let origin = report.origin;
    let onto =
        |base: Option<&Path>| export(&history[1..], Some(&origin), base, &dir.file("fourth.burp"));
    assert_eq!(onto(Some(&dir.file("third.burp"))).unwrap().items, 0);
    std::fs::remove_file(dir.file("fourth.burp")).unwrap();
    assert_eq!(pending(&history[1..], Some(&origin), None).len(), 2);
    assert_eq!(onto(None).unwrap().items, 2);
    assert_eq!(read(&dir.file("fourth.burp")).unwrap().history.len(), 2);
}

/// Burp puts the chunks of a deleted comment into the pool every comment
/// names: they are no part of the comments that are left.
#[test]
fn the_chunk_pool_is_not_a_comment() {
    let mut w = Image::new();
    let request = w.bytes(OLD_REQUEST);
    let [spare, own] = ["spare", "own"].map(|text| w.chunk(text, 0));
    let chunks = w.paged(&[spare]);
    let pool = w.record(&[(1, ptr(chunks))]);
    let items: Vec<u64> = [own, 0]
        .iter()
        .map(|chunk| {
            let notes = w.record(&[(1, ptr(pool)), (2, ptr(*chunk))]);
            w.record(&[(15, ptr(request)), (27, ptr(notes))])
        })
        .collect();
    let history = w.paged(&items);
    let proxy = w.record(&[(0, ptr(history))]);
    let burp = parse(&w.finish(&[(1, ptr(proxy))])).unwrap();
    assert_eq!(burp.history[0].comment.as_deref(), Some("own"));
    assert_eq!(burp.history[1].comment, None);
    assert!(burp.report.skipped.is_empty(), "{:?}", burp.report);
}

fn tab(name: &str, request: &str, response: Option<&str>) -> ProjectRepeater {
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
        ws: None,
    }
}

#[test]
fn repeater_tabs_read_back_and_are_written_once() {
    let dir = Scratch::new("repeater", &full_image());
    let (history, origin) = imported(&dir);
    assert_eq!(origin.tools, Some(BurpTools::default()));
    let plain = "GET /a?b=1 HTTP/1.1\r\nHost: shop.test\r\n\r\n";
    let post = "POST /b HTTP/1.1\r\nHost: shop.test\r\n\r\nx=1";
    let answer = "HTTP/1.1 201 Created\r\n\r\ndone";
    let mut edited = tab("edited", plain, Some(answer));
    edited.history = vec![ProjectRepeaterHistory {
        request: post.into(),
        response: Some(answer.into()),
        response_b64: None,
        status: "201".into(),
        request_body_b64: None,
    }];
    let mut binary = tab("binary", "POST /c HTTP/1.1\r\n\r\n\u{fffd}", None);
    binary.request_body_b64 = Some(webprobe_support::util::b64_encode(&[0xff]));
    let mut socket = tab("socket", plain, None);
    socket.ws = Some(crate::project::ProjectWsTab {
        host: "shop.test".into(),
        port: 8443,
        tls: true,
        handshake: plain.into(),
    });
    let mut tabs = vec![tab("sent", post, Some(answer)), edited, binary, socket];
    let run = |tabs: &[ProjectRepeater], origin: &ProjectBurpOrigin, base: &str, out: &str| {
        let content = Content {
            history: &history,
            repeaters: tabs,
            ..Default::default()
        };
        let (base, out) = (dir.file(base), dir.file(out));
        let left = pending_tools(&content, Some(origin), Some(&base));
        let report = export_content(&content, Some(origin), Some(&base), &out).unwrap();
        (left, report, read(&out).unwrap())
    };

    let (left, report, burp) = run(&tabs, &origin, "base.burp", "one.burp");
    // The WebSocket tab is not counted: it will not be written.
    assert_eq!((left, report.repeater_tabs, report.items), (3, 3, 0));
    let whats: Vec<&str> = report.left_out.iter().map(|(w, _)| &w[..]).collect();
    assert!(whats.iter().any(|w| w.contains("WebSocket")), "{whats:?}");
    assert!(
        whats.iter().any(|w| w.contains("edited after")),
        "{whats:?}"
    );
    assert!(burp.report.skipped.is_empty(), "{:?}", burp.report);
    let read_back: Vec<(&str, &[u8], usize)> = burp
        .repeater
        .iter()
        .map(|t| (t.name.as_str(), &t.request[..], t.history.len()))
        .collect();
    assert_eq!(
        read_back,
        [
            ("sent", post.as_bytes(), 1),
            ("edited", plain.as_bytes(), 0),
            ("binary", &b"POST /c HTTP/1.1\r\n\r\n\xff"[..], 0),
        ]
    );
    let sent = &burp.repeater[0].history[0];
    assert_eq!(&sent.request[..], post.as_bytes());
    assert_eq!(sent.response.as_deref(), Some(answer.as_bytes()));
    assert_eq!(burp.repeater[0].service.port, 8443);

    // The written file has them; two equal tabs are two tabs.
    tabs.truncate(3);
    tabs.push(tab("again", post, None));
    let (left, report, burp) = run(&tabs, &report.origin, "one.burp", "two.burp");
    assert_eq!((left, report.repeater_tabs), (1, 1));
    assert_eq!(burp.repeater.len(), 4);
    // Imported from there, none is new.
    let (data, _) = into_project(burp);
    let origin = data.burp_origin.unwrap();
    let (left, report, _) = run(&data.repeaters, &origin, "two.burp", "three.burp");
    assert_eq!((left, report.repeater_tabs), (0, 0));
}

/// The origin of a project saved before the other tools were recorded.
#[test]
fn an_older_origin_does_not_repeat_the_files_tabs() {
    let dir = Scratch::new("older", &full_image());
    let (history, mut origin) = imported(&dir);
    origin.tools = None;
    origin.numbers.clear();
    let tabs = [tab("maybe theirs", "GET / HTTP/1.1\r\n\r\n", None)];
    let content = Content {
        history: &history,
        repeaters: &tabs,
        ..Default::default()
    };
    assert_eq!(pending_tools(&content, Some(&origin), None), 0);
    let report = export_content(&content, Some(&origin), None, &dir.file("out.burp")).unwrap();
    assert_eq!((report.items, report.repeater_tabs), (0, 0));
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("import the file again"))
    );
    assert_eq!(report.origin.copies[0].tools, None);
}

// The site map.

/// Every index of an image's site map: each entry's key gives its hash, its
/// hash its bucket, and the size counts the entries. Returns the sizes and
/// the flags of the nodes by name.
fn checked_indexes(path: &Path) -> (Vec<usize>, HashMap<String, u8>) {
    let image = std::fs::read(path).unwrap();
    let int_at = |at: usize| i32::from_be_bytes(image[at..at + 4].try_into().unwrap());
    let field = |record: usize, id: u8| field_in(&image, record, id);
    let child = |record: usize, id: u8| word_in(&image, field(record, id));
    let units = |string: usize| {
        let chars = child(string, 0);
        let count = int_at(chars + 4) as usize;
        let units: Vec<u16> = (0..count)
            .map(|i| u16::from_be_bytes([image[chars + 8 + 2 * i], image[chars + 9 + 2 * i]]))
            .collect();
        String::from_utf16(&units).unwrap()
    };
    let mix = |h: i32, by: i32, next: i32| h.wrapping_mul(by).wrapping_add(next);
    let of_service = |at: usize| {
        let host = units(child(at, 0))
            .encode_utf16()
            .fold(0, |h, u| mix(h, 31, i32::from(u)));
        let port = int_at(field(at, 1));
        mix(
            mix(mix(3, 89, host), 89, port),
            89,
            i32::from(image[field(at, 2)]),
        )
    };
    let of_url = |at: usize| {
        let path = child(at, 1);
        let count = int_at(path + 4) as usize;
        let path = image[path + 8..path + 8 + count].iter().fold(0, |h, b| {
            mix(h, 31, i32::from(b.to_ascii_lowercase().cast_signed()))
        });
        mix(mix(3, 89, of_service(child(at, 0))), 89, path)
    };
    let of_node = |at: usize| {
        let url = of_url(child(at, 0));
        if image[at + 1] == 4 {
            let params = mix(url.wrapping_mul(89), 31, int_at(field(at, 35)));
            mix(params, 31, i32::from(image[field(at, 36)]))
        } else {
            url
        }
    };
    let spread = |h: i32| {
        let h = h as u32;
        let h = h ^ (h >> 20) ^ (h >> 12);
        (h ^ (h >> 7) ^ (h >> 4)) as i32
    };
    let site = child(word_in(&image, 64), 3);
    let (mut sizes, mut flags) = (Vec::new(), HashMap::new());
    for id in 0..4u8 {
        let set = match id {
            3 => child(site, 3),
            id => child(child(site, id), 0),
        };
        let table = child(set, 3);
        let buckets = int_at(field(table, 0)) as usize;
        let width = int_at(field(table, 1)) as usize;
        let pages = child(child(table, 2), 1) + 8;
        let mut count = 0;
        for index in 0..buckets {
            let page = word_in(&image, pages + 8 * (index / width));
            let bucket = word_in(&image, page + 8 + 8 * (index % width));
            if bucket == 0 {
                continue;
            }
            let entries = child(bucket, 1) + 8;
            for i in 0..int_at(field(bucket, 0)) as usize {
                let word = |n: usize| word_in(&image, entries + 24 * i + 8 * n);
                let (hash, key) = (word(0) as i32, word(1));
                let expected = match id {
                    0 => of_service(key),
                    3 => of_node(key),
                    _ => of_url(key),
                };
                assert_eq!(hash, spread(expected), "index {id}");
                assert_eq!(hash as u32 as usize & (buckets - 1), index, "index {id}");
                if id == 3 {
                    flags.insert(units(child(key, 1)), word(2) as u8);
                }
                count += 1;
            }
        }
        assert_eq!(int_at(field(set, 2)) as usize, count, "index {id}");
        sizes.push(count);
    }
    (sizes, flags)
}

#[test]
fn new_history_joins_the_site_map() {
    let dir = Scratch::new("site", &full_image());
    let out = dir.file("out.burp");
    let mut post = row(5, "shop.test", "/shop/cart");
    post.method = "POST".into();
    post.req_raw = b"POST /shop/cart HTTP/1.1\r\nHost: shop.test\r\n\r\nid=7".into();
    post.title = "Cart".into();
    let mut probe = row(9, "shop.test", "/probe");
    probe.source = webprobe_support::hist::HistSource::Scanner;
    let mut silent = row(6, "shop.test", "/silent");
    silent.resp_raw = None;
    let history = [
        row(2, "shop.test", "/shop/cart"),
        row(3, "shop.test", "/shop/cart?id=1"),
        // The same URL in other letters, and once more: Burp has one node.
        row(4, "shop.test", "/Shop/Cart?id=1"),
        post,
        silent,
        row(7, "shop.test", "/session;jsessionid=1"),
        row(8, "other.test", "/"),
        probe,
    ];
    let report = export(&history, None, Some(&dir.file("base.burp")), &out).unwrap();
    assert_eq!((report.items, report.site_map), (8, 4), "{report:?}");
    // The probe as history, the request without a response, the ';' path.
    let left: Vec<u64> = report.left_out.iter().map(|(_, n)| *n).collect();
    assert_eq!(left, [1, 1, 1], "{report:?}");
    let (sizes, flags) = checked_indexes(&out);
    // Two hosts, one folder, two paths, and those with a query and a body.
    assert_eq!(sizes, [2, 1, 2, 7]);
    assert_eq!(flags["cart"], 3);
    assert_eq!(flags["shop"], 2);
    assert_eq!(flags["https://shop.test:8443"], 2);

    let burp = read(&out).unwrap();
    assert!(burp.report.skipped.is_empty(), "{:?}", burp.report);
    let mut entries: Vec<(&str, &str, &str, usize)> = burp
        .site_map
        .iter()
        .map(|e| {
            let host = e.service.host.as_str();
            (host, e.method.as_str(), e.path.as_str(), e.request.len())
        })
        .collect();
    entries.sort_unstable();
    let length = |i: usize| history[i].req_raw.len();
    assert_eq!(
        entries,
        [
            ("other.test", "GET", "/", length(6)),
            ("shop.test", "GET", "/shop/cart", length(0)),
            ("shop.test", "GET", "/shop/cart?id=1", length(1)),
            ("shop.test", "POST", "/shop/cart", length(3)),
        ]
    );
    let stored = burp.site_map.iter().find(|e| e.method == "POST").unwrap();
    assert_eq!(stored.response.as_deref(), history[3].resp_raw.as_deref());
    // The title is no comment.
    assert_eq!((stored.status, stored.comment.as_deref()), (200, None));

    // The crawl's items: only what is not there yet.
    let crawl = [row(1, "shop.test", "/shop/cart"), row(2, "shop.test", "/x")];
    let content = Content {
        crawl: &crawl,
        ..Default::default()
    };
    let more = dir.file("more.burp");
    let report = export_content(&content, None, Some(&out), &more).unwrap();
    assert_eq!((report.items, report.site_map), (0, 1));
    assert_eq!(checked_indexes(&more).0, [2, 1, 3, 8]);
}

/// More nodes than the buckets take: the indexes double as Burp's do.
#[test]
fn the_site_map_indexes_grow() {
    let dir = Scratch::new("site-grows", &full_image());
    let out = dir.file("out.burp");
    let history: Vec<HistEntry> = (2..90)
        .map(|id| {
            let host = format!("host{}.test", id % 7);
            row(id, &host, &format!("/d{}/page{id}?n={id}", id % 11))
        })
        .collect();
    let report = export(&history, None, Some(&dir.file("base.burp")), &out).unwrap();
    assert_eq!(report.site_map, 88);
    let (sizes, _) = checked_indexes(&out);
    // Hosts, a folder for each host and directory, paths, and their queries.
    assert_eq!(sizes, [7, 77, 88, 7 + 77 + 88 + 88]);
    assert_eq!(read(&out).unwrap().site_map.len(), 88);
}

/// A node Burp made from a link has no message: it takes the first one.
#[test]
fn a_linked_path_takes_its_message() {
    let dir = Scratch::new("site-link", &full_image());
    let (one, two, three) = (
        dir.file("one.burp"),
        dir.file("two.burp"),
        dir.file("three.burp"),
    );
    let run = |id: u64, path: &str, base: &Path, out: &Path| {
        let history = [row(id, "shop.test", path)];
        export(&history, None, Some(base), out).unwrap().site_map
    };
    // The query's path node is made without a message.
    assert_eq!(run(2, "/a?q=1", &dir.file("base.burp"), &one), 1);
    assert_eq!(read(&one).unwrap().site_map.len(), 1);
    assert_eq!(run(3, "/a", &one, &two), 1);
    let sizes = checked_indexes(&two).0;
    assert_eq!(sizes, checked_indexes(&one).0);
    assert_eq!(read(&two).unwrap().site_map.len(), 2);
    assert_eq!(run(4, "/a", &two, &three), 0);
}

/// Hashes of another version cannot be extended: the rest is still written.
#[test]
fn an_index_of_another_version_is_left_alone() {
    let mut image = full_image();
    let site = word_in(&image, field_in(&image, word_in(&image, 64), 3));
    let all = word_in(&image, field_in(&image, site, 3));
    let version = field_in(&image, all, 4);
    image[version + 1] = 9;
    let dir = Scratch::new("site-version", &image);
    let out = dir.file("out.burp");
    let history = [row(2, "shop.test", "/x")];
    let report = export(&history, None, Some(&dir.file("base.burp")), &out).unwrap();
    assert_eq!((report.items, report.site_map), (1, 0));
    assert!(report.notes.iter().any(|n| n.contains("hashes")));
}

// Issues.

fn issue(name: &str, path: &str, type_id: u64) -> webprobe_support::issues::ScanIssue {
    let request = format!("GET {path} HTTP/1.1\r\nHost: shop.test\r\n\r\n");
    let evidence = webprobe_support::issues::ScanEvidence::new(
        request.as_bytes(),
        Some(&b"HTTP/1.1 200 OK\r\n\r\nproof"[..]),
    );
    webprobe_support::issues::ScanIssue {
        id: 1,
        sev: "high".into(),
        name: name.into(),
        host: "shop.test".into(),
        path: path.split('?').next().unwrap().into(),
        detail: webprobe_support::issues::untrusted_detail("<b>why</b>", "fix it"),
        confidence: "Certain".into(),
        ts: 1_798_000_000,
        type_id,
        evidence: vec![evidence],
        ..Default::default()
    }
}

#[test]
fn issues_read_back_and_are_written_once() {
    let dir = Scratch::new("issues", &full_image());
    let (history, origin) = imported(&dir);
    let mut minor = issue("SQL injection", "/a/b", 0x0010_0200);
    (minor.sev, minor.confidence) = ("low".into(), "Tentative".into());
    let mut wrong = issue("Named by WebProbe", "/c", 0);
    wrong.false_positive = true;
    let mut elsewhere = issue("Named by WebProbe", "/", 0);
    elsewhere.host = "never.seen".into();
    let mut placed = issue("Named by WebProbe", "/", 0);
    placed.host = "other.test".into();
    placed.base_url = Some("http://other.test:81/x".into());
    let issues = [
        issue("Named by WebProbe", "/a/b?q=1", 0),
        minor,
        wrong,
        elsewhere,
        placed,
    ];
    let content = Content {
        history: &history,
        issues: &issues,
        ..Default::default()
    };
    let out = dir.file("out.burp");
    let report = export_content(&content, Some(&origin), None, &out).unwrap();
    assert_eq!((report.items, report.issues), (0, 4), "{report:?}");
    assert_eq!(report.left_out.len(), 1, "{report:?}");

    let (_, flags) = checked_indexes(&out);
    // High and certain wins over low and tentative, up to the host.
    assert_eq!(flags["b"] & 0xfc, (4 << 5) | (3 << 2));
    assert_eq!(flags["a"], (4 << 5) | (3 << 2) | 2);
    assert_eq!(flags["https://shop.test:8443"], (4 << 5) | (3 << 2) | 2);
    assert_eq!(flags["c"] >> 5, 7);

    let burp = read(&out).unwrap();
    assert_eq!(burp.issues.len(), 4, "{:?}", burp.report);
    let find = |path: &str, type_index: u32| {
        burp.issues
            .iter()
            .find(|i| i.path == path && i.type_index == type_index)
            .unwrap()
    };
    let named = find("/a/b", 0x0800_0000);
    assert_eq!(named.name.as_deref(), Some("Named by WebProbe"));
    assert_eq!(named.detail.as_deref(), Some("<b>why</b>"));
    assert_eq!(named.remediation.as_deref(), Some("fix it"));
    assert_eq!((named.severity, named.confidence), (4, 3));
    assert_eq!(named.service.port, 8443);
    assert_eq!(named.evidence.len(), 1);
    let proof = &issues[0].evidence[0];
    assert_eq!(&named.evidence[0].request[..], &proof.request[..]);
    assert_eq!(
        named.evidence[0].response.as_deref(),
        proof.response.as_deref()
    );
    // One of Burp's types brings its own name.
    let known = find("/a/b", 0x0010_0200);
    assert_eq!((known.name.as_deref(), known.severity), (None, 2));
    assert_eq!(find("/c", 0x0800_0000).severity, -1);
    let other = find("/", 0x0800_0000);
    assert_eq!(other.service.host, "other.test");
    assert_eq!((other.service.port, other.service.https), (81, false));

    // The written file has them.
    let again = dir.file("again.burp");
    let report = export_content(&content, Some(&report.origin), Some(&out), &again).unwrap();
    assert_eq!((report.issues, report.left_out.len()), (0, 1));
    // So has a fresh import of it, whose issues carry the file's types.
    let (data, _) = into_project(burp);
    let origin = data.burp_origin.clone().unwrap();
    let back: Vec<_> = data.issues.iter().map(ProjectIssue::to_issue).collect();
    let content = Content {
        history: &history,
        issues: &back,
        ..Default::default()
    };
    assert_eq!(pending_tools(&content, Some(&origin), Some(&out)), 0);
    // Without the import's record the three on a known host would be new.
    assert_eq!(pending_tools(&content, None, Some(&out)), 3);
}

/// The Dashboard's list has a row for each issue, numbered from 0.
#[test]
fn an_issue_is_on_the_dashboard() {
    let dir = Scratch::new("activity", &full_image());
    let issues = ["One", "Two", "Three"].map(|name| issue(name, "/a", 0));
    let history = [row(2, "shop.test", "/a")];
    let content = Content {
        history: &history,
        issues: &issues,
        ..Default::default()
    };
    let (base, out) = (dir.file("base.burp"), dir.file("out.burp"));
    let report = export_content(&content, None, Some(&base), &out).unwrap();
    assert_eq!((report.items, report.issues), (1, 3));
    let image = std::fs::read(&out).unwrap();
    let child = |record: usize, id: u8| word_in(&image, field_in(&image, record, id));
    let list = child(child(word_in(&image, 64), 7), 3);
    let pages = child(child(list, 2), 1) + 8;
    for index in 0..3usize {
        let page = word_in(&image, pages + 8 * (index / 2));
        let activity = word_in(&image, page + 8 + 8 * (index % 2));
        let number = field_in(&image, activity, 0);
        assert_eq!(image[number..number + 4], int(index as i32)[..]);
        assert_eq!(image[field_in(&image, activity, 1)], 1);
        let issue = child(activity, 5);
        assert_eq!(image[field_in(&image, issue, 6)], 4);
    }
    assert_eq!(read(&out).unwrap().issues.len(), 3);
}

// The Organizer.

fn organizer_item(request: &str) -> ProjectOrganizerItem {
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

#[test]
fn organizer_items_read_back_and_are_written_once() {
    let dir = Scratch::new("organizer", &full_image());
    let (history, origin) = imported(&dir);
    let mut plain = organizer_item("POST /b HTTP/1.1\r\nHost: shop.test\r\n\r\n");
    (plain.response, plain.comment, plain.highlight) = (Some(String::new()), String::new(), None);
    plain.status = String::new();
    plain.collection = 3;
    let mut unknown = plain.clone();
    unknown.service_host.clear();
    let first = organizer_item("GET /a?x=1&y=2 HTTP/1.1\r\nHost: shop.test\r\n\r\n");
    let items = [first, plain, unknown];
    let run =
        |items: &[ProjectOrganizerItem], origin: &ProjectBurpOrigin, base: &str, out: &str| {
            let content = Content {
                history: &history,
                organizer: items,
                ..Default::default()
            };
            let (base, out) = (dir.file(base), dir.file(out));
            let report = export_content(&content, Some(origin), Some(&base), &out).unwrap();
            (report, read(&out).unwrap())
        };
    let (report, burp) = run(&items, &origin, "base.burp", "one.burp");
    assert_eq!((report.items, report.organizer), (0, 2), "{report:?}");
    // The collection, and the item with no service.
    assert_eq!(report.left_out.len(), 2, "{report:?}");
    assert!(burp.report.skipped.is_empty(), "{:?}", burp.report);
    let [one, two] = &burp.organizer[..] else {
        panic!("{:?}", burp.organizer);
    };
    assert_eq!(&one.request[..], items[0].request.as_bytes());
    assert_eq!(
        one.response.as_deref(),
        items[0].response.as_deref().map(str::as_bytes)
    );
    assert_eq!(
        (one.path.as_str(), one.tool.as_str()),
        ("/a?x=1&y=2", "Repeater")
    );
    assert_eq!(
        (one.comment.as_deref(), one.highlight),
        (Some("look again"), Some(4))
    );
    assert_eq!((one.status, one.time_ms), (3, 1_798_000_000_000));
    assert_eq!((one.service.port, one.service.https), (8443, true));
    assert_eq!(
        (two.response.is_none(), two.comment.is_none()),
        (true, true)
    );
    assert_eq!((two.status, two.highlight), (1, None));

    let (again, burp) = run(&items, &report.origin, "one.burp", "two.burp");
    assert_eq!((again.organizer, burp.organizer.len()), (0, 2));
    // Imported from there, only a new one is new.
    let (data, _) = into_project(burp);
    let mut items = data.organizer.clone();
    items.push(organizer_item("GET /c HTTP/1.1\r\n\r\n"));
    // #1878: one whose messages are not text goes out, and comes back, as its
    // bytes; it is not another item than the one with the same text.
    let request = b"POST /up HTTP/1.1\r\nHost: shop.test\r\n\r\n\xff\xfe";
    let response = b"HTTP/1.1 200 OK\r\n\r\n\x89PNG";
    let mut binary = organizer_item("");
    (binary.request, binary.request_b64) = encode_message(request);
    let (text, bytes) = encode_message(response);
    (binary.response, binary.response_b64) = (Some(text), bytes);
    items.push(binary);
    let origin = data.burp_origin.unwrap();
    let (report, burp) = run(&items, &origin, "two.burp", "three.burp");
    assert_eq!((report.organizer, burp.organizer.len()), (2, 4));
    let (data, _) = into_project(burp);
    let back = data.organizer.last().unwrap();
    assert_eq!(back.request_bytes(), request);
    assert_eq!(back.response_bytes().as_deref(), Some(&response[..]));
    assert_eq!(back.comment, "look again");
    assert_eq!(write::organizer_key(back), write::organizer_key(&items[3]));
}

/// What a session holds beside its history goes out with it.
#[test]
fn a_session_exports_its_tabs_issues_and_organizer() {
    let dir = Scratch::new("session-tools", &full_image());
    let (data, _) = into_project(read(&dir.file("base.burp")).unwrap());
    let shared = crate::net::Shared::in_memory();
    replace_session(&shared, &data);
    let mut new = row(0, "shop.test", "/mine");
    new.id = shared
        .ids
        .next_id
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    shared.push_history(new);
    shared.issues.lock().push(issue("Found", "/mine", 0));
    shared.organizer().lock().add_with_service(
        "GET /mine",
        "",
        "GET /mine HTTP/1.1\r\nHost: shop.test\r\n\r\n",
        "",
        0,
        "shop.test",
        8443,
        true,
    );
    let mut opened = data.clone();
    opened.repeaters = vec![tab("kept", "GET /kept HTTP/1.1\r\n\r\n", None)];
    session_tools::add(&shared, &opened.repeaters, &[]);
    let out = dir.file("out.burp");
    let report = export_opened(&shared, Some(&opened), None, &out).unwrap();
    let written = [
        report.items,
        report.repeater_tabs,
        report.site_map,
        report.issues,
        report.organizer,
    ];
    assert_eq!(written, [1; 5], "{report:?}");
    // The empty tab every session starts with is not one that was left out.
    assert!(report.left_out.is_empty(), "{report:?}");
    // The session remembers the file: onto it, nothing is new.
    assert_eq!(pending_count(&shared, Some(&out)), 0);
    let onto = export_opened(&shared, Some(&opened), Some(&out), &dir.file("more.burp"));
    let onto = onto.unwrap();
    assert_eq!((onto.items, onto.repeater_tabs, onto.issues), (0, 0, 0));
}

/// Call a tool on a session, as the REST API and a headless run do.
#[cfg(feature = "agent")]
fn call(shared: &std::sync::Arc<Shared>, name: &str, args: serde_json::Value) -> serde_json::Value {
    let reply = crate::agent::artex::catalog::call(shared, 1, "test", "goal", &[], name, args);
    assert_eq!(reply["ok"], true, "{reply}");
    serde_json::from_str(reply["content"].as_str().unwrap()).unwrap()
}

/// Imported tabs and items are the session's, an export does not write them
/// again, and what the session adds goes out once.
#[cfg(feature = "agent")]
#[test]
fn the_import_tool_brings_tabs_and_organizer_items() {
    use serde_json::json;
    let dir = Scratch::new("import-tool", &full_image());
    let (history, origin) = imported(&dir);
    let answer = "HTTP/1.1 200 OK\r\n\r\nyes";
    let content = Content {
        history: &history,
        repeaters: &[
            tab(
                "one",
                "GET /1 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
                Some(answer),
            ),
            tab(
                "two",
                "POST /2 HTTP/1.1\r\nHost: shop.test\r\n\r\nx=1",
                None,
            ),
        ],
        organizer: &[
            organizer_item("GET /o1 HTTP/1.1\r\nHost: shop.test\r\n\r\n"),
            organizer_item("GET /o2 HTTP/1.1\r\nHost: shop.test\r\n\r\n"),
        ],
        ..Default::default()
    };
    let file = dir.file("full.burp");
    export_content(&content, Some(&origin), None, &file).unwrap();
    let burp = read(&file).unwrap();
    assert_eq!((burp.repeater.len(), burp.organizer.len()), (2, 2));

    for into in ["new", "current"] {
        let shared = Shared::in_memory();
        // The session's own: kept by into=current, replaced by into=new.
        let own = json!({"name": "own", "host": "own.test", "port": 80, "request": "GET /own HTTP/1.1\r\n\r\n"});
        call(&shared, "repeater_create", own);
        let mut row = row(0, "own.test", "/own");
        row.id = shared
            .ids
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let row_id = row.id;
        shared.push_history(row);
        call(&shared, "organizer_add", json!({"id": row_id}));
        let own = usize::from(into == "current");

        let path = file.to_str().unwrap();
        let reply = call(
            &shared,
            "burp_project_import",
            json!({"path": path, "into": into}),
        );
        let counts = |key: &str| reply["summary"][key].as_u64();
        assert_eq!(
            (counts("repeater_tabs"), counts("organizer")),
            (Some(2), Some(2))
        );

        let tabs = session_tools::repeaters_of(&shared, true);
        let tabs = &tabs[own..];
        assert_eq!(tabs.len(), 2);
        for (tab, theirs) in tabs.iter().zip(&burp.repeater) {
            assert_eq!(tab.request.as_bytes(), &theirs.request[..]);
            assert_eq!(
                (tab.host.as_str(), tab.port, tab.https),
                ("shop.test", 8443, true)
            );
        }
        assert_eq!(tabs[0].name, "one");
        assert_eq!(tabs[0].response.as_deref(), Some(answer));
        let listed = call(&shared, "organizer_list", json!({}));
        assert_eq!(listed["items"].as_array().unwrap().len(), own + 2);
        let items = shared.organizer().lock().items.clone();
        for (item, theirs) in items[own..].iter().zip(&burp.organizer) {
            assert_eq!(item.request.to_string().as_bytes(), &theirs.request[..]);
            assert_eq!(item.note, "look again");
        }
        distinct(shared.repeaters.lock().iter().map(|t| t.id).collect());
        distinct(items.iter().map(|i| i.id).collect());

        // Only the session's own is new to the file.
        let out = dir.file(&format!("{into}-1.burp"));
        let report = export_session(&shared, None, &out).unwrap();
        assert_eq!(
            (report.repeater_tabs, report.organizer),
            (own as u64, own as u64),
            "{report:?}"
        );
        let more = json!({"host": "new.test", "port": 80, "request": "GET /new HTTP/1.1\r\n\r\n"});
        call(&shared, "repeater_create", more);
        let id = shared.history.snapshot()[0].id;
        call(&shared, "organizer_add", json!({"id": id}));
        distinct(shared.repeaters.lock().iter().map(|t| t.id).collect());
        let next = dir.file(&format!("{into}-2.burp"));
        let report = export_session(&shared, Some(&out), &next).unwrap();
        assert_eq!(
            (report.repeater_tabs, report.organizer),
            (1, 1),
            "{report:?}"
        );
        let burp = read(&next).unwrap();
        assert_eq!(
            (burp.repeater.len(), burp.organizer.len()),
            (3 + own, 3 + own)
        );
    }
}

fn distinct(mut ids: Vec<u64>) {
    let all = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), all);
}

// A project with no base.

/// The record at the end of a path of field ids from the root.
fn at_path(image: &[u8], path: &[u8]) -> usize {
    path.iter().fold(word_in(image, 64), |record, id| {
        word_in(image, field_in(image, record, *id))
    })
}

#[test]
fn a_new_project_is_empty_and_whole() {
    let dir = Scratch::new("new", b"");
    let out = dir.file("fresh.burp");
    let report = export_content(&Content::default(), None, None, &out).unwrap();
    assert_eq!((report.base.as_str(), report.items), ("", 0));
    assert!(report.left_out.is_empty(), "{report:?}");
    assert!(report.notes[0].starts_with("A new project"), "{report:?}");
    assert_eq!(dir.names(), ["base.burp", "fresh.burp"]);

    let image = std::fs::read(&out).unwrap();
    assert_eq!(
        image[4..16],
        [0, 0, 0, 1, 0x80, 0x52, 0x79, 0x74, 0, 231, 0, 231]
    );
    assert_ne!(image[16..20], [0; 4]);
    assert_eq!(image.len(), 128 << 10);
    assert_eq!(report.bytes_added as usize, word_in(&image, 56));
    let burp = read(&out).unwrap();
    assert_eq!(burp.report.schema_version, 231);
    assert!(burp.report.skipped.is_empty(), "{:?}", burp.report);
    assert!(burp.history.is_empty() && burp.site_map.is_empty() && burp.repeater.is_empty());
    assert!(burp.issues.is_empty() && burp.organizer.is_empty() && burp.websockets.is_empty());
    assert_eq!(checked_indexes(&out).0, [0; 4]);
    // What Burp's own check asks for, and what it opens without a test.
    for path in [
        &[1, 0][..],
        &[1, 1],
        &[1, 2],
        &[1, 3],
        &[2, 1],
        &[2, 4],
        &[2, 5, 0],
        &[3, 4],
        &[5],
        &[6],
        &[7, 1],
        &[7, 2],
        &[7, 3],
        &[7, 4],
        &[8],
        &[9],
        &[10, 0],
        &[10, 3],
        &[11, 1, 0],
        &[11, 2, 0],
        &[12, 1, 1],
        &[12, 1, 2],
        &[12, 2, 1, 0],
        &[12, 2, 2],
        &[12, 3],
        &[12, 4],
        &[12, 6],
        &[13, 1],
        &[13, 2],
        &[13, 4, 40],
        &[15],
        &[16, 0, 0],
        &[16, 3, 0],
    ] {
        assert_ne!(at_path(&image, path), 0, "{path:?}");
    }
    // Left to Burp: whose project it is, and the project options.
    let root = word_in(&image, 64);
    assert_eq!(image[root + 2], 7);
    for id in [0, 4] {
        assert_eq!(word_in(&image, field_in(&image, root, id)), 0);
    }
}

/// Every kind in one new project, and then only what is new onto it.
#[test]
fn a_new_project_takes_every_kind() {
    let dir = Scratch::new("new-all", b"");
    let mut noted = row(1, "shop.test", "/a?b=1");
    (noted.note, noted.highlight) = (Some("seen".into()), Some(3));
    let mut history = vec![noted, row(2, "shop.test", "/c")];
    let tabs = [tab("one", "GET /t HTTP/1.1\r\n\r\n", None)];
    let issues = [issue("Mine", "/c", 0)];
    let items = [organizer_item("GET /o HTTP/1.1\r\n\r\n")];
    let run = |history: &[HistEntry], origin: Option<&ProjectBurpOrigin>, base, out: &Path| {
        let content = Content {
            history,
            repeaters: &tabs,
            issues: &issues,
            organizer: &items,
            ..Default::default()
        };
        let report = export_content(&content, origin, base, out).unwrap();
        (report, read(out).unwrap())
    };
    let (first, second) = (dir.file("first.burp"), dir.file("second.burp"));
    let (report, burp) = run(&history, None, None, &first);
    let written = |r: &ExportReport| [r.items, r.site_map, r.repeater_tabs, r.issues, r.organizer];
    assert_eq!(written(&report), [2, 2, 1, 1, 1], "{report:?}");
    assert!(burp.report.skipped.is_empty(), "{:?}", burp.report);
    let rows: Vec<_> = burp
        .history
        .iter()
        .map(|h| {
            let request = h.request.received.as_deref().unwrap();
            (h.number, request, h.comment.as_deref(), h.highlight)
        })
        .collect();
    assert_eq!(
        rows,
        [
            (1, &history[0].req_raw[..], Some("seen"), Some(3)),
            (2, &history[1].req_raw[..], None, None),
        ]
    );
    assert_eq!(&burp.repeater[0].request[..], tabs[0].request.as_bytes());
    assert_eq!(burp.issues[0].name.as_deref(), Some("Mine"));
    assert_eq!(&burp.organizer[0].request[..], items[0].request.as_bytes());
    assert_eq!(burp.site_map.len(), 2);
    assert_eq!(checked_indexes(&first).0, [1, 0, 2, 4]);

    history.push(row(3, "other.test", "/d"));
    history[1].note = Some("later".into());
    let (report, burp) = run(&history, Some(&report.origin), Some(&first), &second);
    assert_eq!(written(&report), [1, 1, 0, 0, 0], "{report:?}");
    assert_eq!((report.annotated, report.first_number), (1, 3));
    assert_eq!(burp.history[1].comment.as_deref(), Some("later"));
}

/// Whatever a session holds, what the writer makes of it is read back whole.
#[test]
fn what_the_writer_makes_the_reader_accepts() {
    let mut rng = Rng(0x5eed_b0b2);
    let dir = Scratch::new("new-fuzz", b"");
    let words = ["a", "B", "%2e", "é", "漢", " ", ".", "", "x.php", "~"];
    let methods = ["GET", "POST", "PUT", "OPTIONS"];
    let texts = ["", "note", "<b>é漢</b>", "🦀 "];
    let mut base: Option<PathBuf> = None;
    let mut origin = None;
    let mut history = Vec::new();
    for round in 0..40 {
        for _ in 0..rng.below(12) {
            let mut path = String::new();
            for _ in 0..rng.below(5) {
                path.push('/');
                path.push_str(words[rng.below(words.len())]);
            }
            if path.is_empty() {
                path.push('/');
            }
            if rng.below(3) == 0 {
                path.push_str(&format!("?q={}", words[rng.below(words.len())]));
            }
            let host = format!("h{}.test", rng.below(6));
            let mut entry = row(history.len() as u64 + 1, &host, &path);
            entry.method = methods[rng.below(methods.len())].into();
            let mut request =
                format!("{} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n", entry.method).into_bytes();
            request.extend((0..rng.below(4) * 50).map(|_| rng.next() as u8));
            entry.req_raw = request.into();
            entry.title = texts[rng.below(texts.len())].into();
            let note = texts[rng.below(texts.len())].repeat(rng.below(80));
            entry.note = (!note.is_empty()).then_some(note);
            entry.highlight = [None, Some(rng.below(9) as u8)][rng.below(2)];
            if rng.below(5) == 0 {
                entry.resp_raw = None;
            }
            history.push(entry);
        }
        let issues: Vec<_> = history
            .iter()
            .filter(|e| e.id % 5 == 0)
            .map(|e| {
                let mut found = issue(texts[1], &e.path, [0, 0x0010_0200][rng.below(2)]);
                found.host.clone_from(&e.host);
                found
            })
            .collect();
        let content = Content {
            history: &history,
            issues: &issues,
            ..Default::default()
        };
        let out = dir.file(&format!("round{round}.burp"));
        let report = export_content(&content, origin.as_ref(), base.as_deref(), &out).unwrap();
        let burp = read(&out).unwrap();
        assert!(burp.report.skipped.is_empty(), "{:?}", burp.report);
        assert_eq!(burp.history.len(), history.len(), "{report:?}");
        for (ours, theirs) in history.iter().zip(&burp.history) {
            assert_eq!(theirs.request.received.as_deref(), Some(&ours.req_raw[..]));
            assert_eq!(
                theirs.response.received.as_deref(),
                ours.resp_raw.as_deref()
            );
            assert_eq!((&theirs.path, &theirs.comment), (&ours.path, &ours.note));
            assert_eq!(theirs.highlight, ours.highlight);
        }
        checked_indexes(&out);
        // Every other round starts from nothing again.
        (base, origin) = match round % 2 {
            0 => (Some(out), Some(report.origin)),
            _ => (None, None),
        };
    }
}
