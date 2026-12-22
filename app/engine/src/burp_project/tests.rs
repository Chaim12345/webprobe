use super::*;

/// Writes the smallest images the layout in
/// `docs/specs/BURP-PROJECT-FORMAT.md` allows.
struct Image(Vec<u8>);

impl Image {
    fn new() -> Self {
        let mut bytes = vec![0u8; HEADER_LEN];
        bytes[..4].copy_from_slice(&MAGIC);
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
