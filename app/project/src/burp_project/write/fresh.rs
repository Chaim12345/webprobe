//! A Burp project made from nothing: the records Burp needs to open a file,
//! with nothing in them. The layout is "A project with no base" in
//! `docs/specs/BURP-PROJECT-FORMAT.md`, and `scripts/burp-new-check.py`
//! writes the same; change the three together. Everything else is then added
//! as to a copy of a project Burp wrote.

use super::site::HASH_VERSION;
use super::{CONTAINER_FORMAT, HEADER_LEN, MAGIC, WRITABLE_SCHEMAS, grown, int, long, ptr};

/// The bytes after the container format in every project seen.
const SECOND_MAGIC: [u8; 4] = [0x80, 0x52, 0x79, 0x74];
/// The length Burp gives a new file.
const FIRST_LENGTH: u64 = 32 << 10;
/// Buckets of a new hash index, and page slots for each of them.
const BUCKETS: usize = 32;
const PAGE_FACTOR: usize = 16;
/// The room of a new plain list.
const LIST_ROOM: usize = 10;

type Field = (u8, Vec<u8>);

/// The file's bytes up to the next free address.
struct Image(Vec<u8>);

/// An empty project named `name`, in a file as long as Burp would make it.
pub(super) fn image(name: &str) -> Vec<u8> {
    let mut w = Image(vec![0; HEADER_LEN]);
    let schema = WRITABLE_SCHEMAS[WRITABLE_SCHEMAS.len() - 1].to_be_bytes();
    // A project id, never 0.
    let id = (rand::random::<u32>() >> 1).max(1);
    w.set(0, &MAGIC);
    w.set(4, &CONTAINER_FORMAT.to_be_bytes());
    w.set(8, &SECOND_MAGIC);
    w.set(12, &schema);
    w.set(14, &schema);
    w.set(16, &id.to_be_bytes());
    // One file, not split into segments.
    w.set(48, &i64::MAX.to_be_bytes());

    let unused = w.paged(10);
    let pool = w.record(&[(1, unused)]);
    let holder = w.record(&[(0, pool)]);
    w.set(40, &holder);
    let root = w.root(name);
    w.set(64, &root);

    let used = w.0.len() as u64;
    w.set(56, &used.to_be_bytes());
    let length = grown(FIRST_LENGTH, used).unwrap_or(used);
    w.0.resize(length as usize, 0);
    w.0
}

fn flag(value: bool) -> Vec<u8> {
    vec![u8::from(value)]
}

/// Lower-case letters and digits, as Burp's own identifiers.
fn random_text(length: usize) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..length)
        .map(|_| char::from(ALPHABET[usize::from(rand::random::<u8>()) % ALPHABET.len()]))
        .collect()
}

/// Every function that writes something returns its address as a field value.
impl Image {
    fn set(&mut self, at: usize, bytes: &[u8]) {
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn put(&mut self, bytes: &[u8]) -> Vec<u8> {
        if self.0.len() % 2 == 1 {
            self.0.push(0);
        }
        let at = self.0.len() as u64;
        self.0.extend_from_slice(bytes);
        ptr(at)
    }

    /// An array of `count` elements in `data`; one byte when there are none.
    fn array(&mut self, count: usize, data: &[u8]) -> Vec<u8> {
        let data: &[u8] = if data.is_empty() { &[0] } else { data };
        let mut bytes = int((8 + data.len()) as i32);
        bytes.extend(int(count as i32));
        bytes.extend_from_slice(data);
        self.put(&bytes)
    }

    fn record_of(&mut self, variant: u8, version: u8, fields: &[Field]) -> Vec<u8> {
        let mut bytes = vec![0, variant, version, fields.len() as u8];
        let mut offset = 4 + 3 * fields.len();
        for (id, value) in fields {
            bytes.push(*id);
            bytes.extend_from_slice(&(offset as u16).to_be_bytes());
            offset += value.len();
        }
        for (_, value) in fields {
            bytes.extend_from_slice(value);
        }
        self.put(&bytes)
    }

    fn record(&mut self, fields: &[Field]) -> Vec<u8> {
        self.record_of(0, 0, fields)
    }

    fn string(&mut self, text: &str) -> Vec<u8> {
        let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let chars = self.array(units.len() / 2, &units);
        self.record(&[(0, chars), (1, int(0))])
    }

    /// An editable string: arrays of 32 characters, one for an empty text.
    fn text(&mut self, text: &str) -> Vec<u8> {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        let length = units.len();
        let hash = units
            .iter()
            .fold(0i32, |h, u| h.wrapping_mul(31).wrapping_add(i32::from(*u)));
        units.resize(length.div_ceil(32).max(1) * 32, 0);
        let chunks: Vec<Vec<u8>> = units
            .chunks(32)
            .map(|part| {
                let data: Vec<u8> = part.iter().flat_map(|u| u.to_be_bytes()).collect();
                self.array(32, &data)
            })
            .collect();
        let chunks = self.list(&chunks, LIST_ROOM);
        self.record(&[
            (0, int(length as i32)),
            (1, int(hash)),
            (2, int(32)),
            (3, chunks),
        ])
    }

    /// A plain list of `items`, in an array of at least `room` slots.
    fn list(&mut self, items: &[Vec<u8>], room: usize) -> Vec<u8> {
        let room = room.max(items.len());
        let mut slots = items.concat();
        slots.resize(8 * room, 0);
        let array = self.array(room, &slots);
        self.record(&[(0, int(items.len() as i32)), (1, array)])
    }

    fn empty_list(&mut self) -> Vec<u8> {
        self.list(&[], LIST_ROOM)
    }

    /// An empty paged list: its first page comes with its first item.
    fn paged(&mut self, width: i32) -> Vec<u8> {
        let pages = self.empty_list();
        self.record(&[(0, int(0)), (1, int(width)), (2, pages), (3, int(0))])
    }

    /// An empty hash set, its fields in the order Burp's class has them.
    fn set_of(&mut self, order: &[u8]) -> Vec<u8> {
        let slots = PAGE_FACTOR * BUCKETS;
        let page = self.array(slots, &vec![0; 8 * slots]);
        let pages = self.list(&[page], LIST_ROOM);
        let table = self.record(&[
            (0, int(BUCKETS as i32)),
            (1, int(slots as i32)),
            (2, pages),
            (3, int(0)),
        ]);
        let fields: Vec<Field> = order
            .iter()
            .map(|id| {
                let value = match id {
                    0 => 0.75f32.to_be_bytes().to_vec(),
                    1 => int((BUCKETS / 4 * 3) as i32),
                    2 => int(0),
                    3 => table.clone(),
                    _ => HASH_VERSION.to_be_bytes().to_vec(),
                };
                (*id, value)
            })
            .collect();
        self.record(&fields)
    }

    /// A set whose keys are records, with a value for each.
    fn keyed_set(&mut self) -> Vec<u8> {
        self.set_of(&[0, 2, 1, 3, 4])
    }

    /// A set whose keys are numbers.
    fn number_set(&mut self) -> Vec<u8> {
        self.set_of(&[0, 2, 1, 3])
    }

    /// A set of records without values.
    fn member_set(&mut self) -> Vec<u8> {
        self.set_of(&[0, 1, 2, 3, 4])
    }

    fn map(&mut self) -> Vec<u8> {
        let set = self.keyed_set();
        self.record(&[(0, set)])
    }

    fn root(&mut self, name: &str) -> Vec<u8> {
        let proxy = self.proxy();
        let repeater = self.repeater();
        let site = self.site_map();
        let services = self.empty_list();
        let name = self.string(name);
        let tasks = self.tasks();
        let key = self.record(&[(0, ptr(0))]);
        let messages = self.paged(50);
        let collaborator = self.collaborator();
        let extensions = [self.map(), self.map()];
        let [data, more] = extensions;
        let extensions = self.record(&[(1, data), (2, more)]);
        let crawl = self.crawl();
        let organizer = self.organizer();
        let id = self.string(&random_text(20));
        let agents = [self.map(), self.map(), self.map(), self.map()];
        let mut agents: Vec<Field> = (0u8..).zip(agents).collect();
        agents.extend([(4, ptr(0)), (7, ptr(0))]);
        let agents = self.record(&agents);
        let fields = [
            // The installation the project belongs to: none yet.
            (0, ptr(0)),
            (1, proxy),
            (2, repeater),
            (3, site),
            // The project options: Burp makes its defaults when null.
            (4, ptr(0)),
            (5, services),
            (6, name),
            (7, tasks),
            (8, key),
            (9, messages),
            (10, collaborator),
            (11, extensions),
            (12, crawl),
            (13, organizer),
            (15, id),
            (16, agents),
        ];
        self.record_of(0, 7, &fields)
    }

    fn proxy(&mut self) -> Vec<u8> {
        let mut fields: Vec<Field> = (0..4).map(|id| (id, self.paged(200))).collect();
        fields.extend([(4, int(0)), (5, int(0))]);
        self.record(&fields)
    }

    fn repeater(&mut self) -> Vec<u8> {
        let tabs = self.empty_list();
        let groups = self.empty_list();
        let actions = self.empty_list();
        let actions = self.record(&[(0, actions), (1, int(0))]);
        let fields = [
            (0, int(0)),
            (1, tabs),
            (2, int(0)),
            (4, groups),
            (5, actions),
        ];
        self.record_of(0, 2, &fields)
    }

    fn site_map(&mut self) -> Vec<u8> {
        let mut fields: Vec<Field> = (0..3).map(|id| (id, self.map())).collect();
        fields.push((3, self.keyed_set()));
        fields.push((4, self.empty_list()));
        self.record_of(0, 2, &fields)
    }

    fn tasks(&mut self) -> Vec<u8> {
        let name = self.string("Default resource pool");
        // Ten requests at a time, no delay: what Burp's own pool has.
        let pool = self.record(&[
            (1, int(0)),
            (2, flag(true)),
            (3, name),
            (4, flag(true)),
            (5, int(10)),
            (6, flag(false)),
            (7, int(500)),
            (12, flag(true)),
            (13, flag(true)),
            (14, flag(false)),
            (15, flag(false)),
            (16, ptr(0)),
            (8, flag(false)),
            (9, flag(false)),
            (10, int(0)),
            (11, int(0)),
        ]);
        let tasks = self.empty_list();
        let pools = self.list(&[pool], LIST_ROOM);
        let activity = self.paged(200);
        let engine = self.record(&[(1, vec![2]), (2, int(3))]);
        self.record(&[
            (1, tasks),
            (2, pools),
            (3, activity),
            (4, engine),
            (5, flag(false)),
            (6, int(-1)),
            (7, int(-1)),
            (8, int(0)),
            (9, int(0)),
        ])
    }

    fn collaborator(&mut self) -> Vec<u8> {
        let key = self.record(&[(0, ptr(0))]);
        let tabs = self.empty_list();
        self.record(&[
            (0, key),
            (1, int(0)),
            (2, int(0)),
            (3, tabs),
            (4, flag(false)),
        ])
    }

    /// What the crawler shares between tasks.
    fn crawl(&mut self) -> Vec<u8> {
        let parts = [1, 2].map(|variant| {
            let set = self.number_set();
            self.record_of(variant, 0, &[(1, set)])
        });
        let parts = self.list(&parts, 2);
        let joined = self.member_set();
        let joined = self.record_of(3, 0, &[(1, parts), (2, joined)]);
        let counted = self.map();
        let last = self.record(&[(1, int(1))]);
        let counted = self.record_of(0, 1, &[(1, counted), (2, last)]);
        let sets = [self.number_set(), self.number_set(), self.number_set()];
        let [third, fourth, sixth] = sets;
        self.record(&[
            (1, joined),
            (2, counted),
            (3, third),
            (4, fourth),
            (5, ptr(0)),
            (6, sixth),
            (7, ptr(0)),
            (8, flag(true)),
        ])
    }

    fn organizer(&mut self) -> Vec<u8> {
        let key = self.string("DEFAULT");
        let name = self.string("default");
        let collection = self.record(&[
            (1, key),
            (2, name),
            (3, ptr(0)),
            (4, ptr(0)),
            (6, long(0)),
            (5, ptr(0)),
            (7, ptr(0)),
        ]);
        let mut page = collection;
        page.resize(80, 0);
        let page = self.array(10, &page);
        let pages = self.list(&[page], LIST_ROOM);
        let collections = self.record(&[(0, int(1)), (1, int(10)), (2, pages), (3, int(0))]);
        let items = self.paged(10);

        // The table's display filter: every type and status shown, and the
        // extension filters off with the texts Burp suggests for them.
        let mut filter: Vec<Field> = Vec::new();
        for id in (1..16).chain(23..38) {
            let value = match id {
                23 => self.text(""),
                28 => self.text("asp,aspx,jsp,php"),
                30 => self.text("js,gif,jpg,png,ico,css,woff,woff2,ttf,svg"),
                4..=15 | 33..=37 => flag(true),
                _ => flag(false),
            };
            filter.push((id, value));
        }
        filter.push((40, self.member_set()));
        let filter = self.record_of(0, 1, &filter);
        let fields = [(1, collections), (2, items), (3, int(0)), (4, filter)];
        self.record_of(0, 1, &fields)
    }
}
