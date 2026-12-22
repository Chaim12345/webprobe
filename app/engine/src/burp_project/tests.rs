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

    fn url(&mut self, host: &str, path: &str) -> u64 {
        let host = self.string(host);
        let service = self.record(&[(0, ptr(host)), (1, int(8443)), (2, vec![1])]);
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
    let mut w = Image::new();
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
    let empty_text = w.record(&[]);
    let notes = w.record(&[(1, ptr(empty_text)), (2, ptr(0))]);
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
        let page = w.pointers(&[item, 0]);
        let pages = w.list(&[page]);
        w.record(&[(0, int(1)), (1, int(2)), (2, ptr(pages)), (3, int(0))])
    });
    let proxy = w.record(&[(0, ptr(history)), (1, ptr(view)), (4, int(1))]);
    let mut image = w.finish(&[(1, ptr(proxy)), (5, ptr(services))]);
    let end = image.len() as u64;
    image[56..64].copy_from_slice(&end.to_be_bytes());
    image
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

    assert!(matches!(
        export(&history, None, None, &out),
        Err(BurpExportError::NoBase)
    ));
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
    let u64_at = |at: usize| u64::from_be_bytes(image[at..at + 8].try_into().unwrap()) as usize;
    let field = |record: usize, id: u8| {
        (0..usize::from(image[record + 3]))
            .find(|i| image[record + 4 + 3 * i] == id)
            .map(|i| {
                record
                    + usize::from(u16::from_be_bytes([
                        image[record + 5 + 3 * i],
                        image[record + 6 + 3 * i],
                    ]))
            })
            .unwrap()
    };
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
