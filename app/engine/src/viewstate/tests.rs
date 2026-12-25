use webprobe_support::util;

use super::*;

fn b64(parts: &[&[u8]]) -> String {
    util::b64_encode(&parts.concat())
}

/// Pair(Pair(text, null), null), as ASP.NET writes a small page's state.
fn small(text: &[u8]) -> Vec<u8> {
    [
        &[0xff, 0x01, 0x0f, 0x0f, 0x05, text.len() as u8][..],
        text,
        &[0x64, 0x64],
    ]
    .concat()
}

const KEY: &str = "000102030405060708090A0B0C0D0E0F10111213";
const GENERATOR: &str = "CA0B0334";

fn key(alg: MacAlg) -> MacKey {
    MacKey::from_hex(alg, KEY, GENERATOR, "").unwrap()
}

fn state(value: &str) -> ViewState {
    match read(value) {
        Reading::State(s) => *s,
        other => panic!("not read: {other:?}"),
    }
}

/// One of every token, so that reading and writing each is exercised.
fn every_token() -> Vec<u8> {
    let mut b = vec![0xff, 0x01];
    // An ArrayList of everything.
    let items: Vec<Vec<u8>> = vec![
        vec![1, 0x34, 0x12],                                               // Int16
        vec![2, 0xac, 0x02],                                               // Int32 300
        vec![3, 7],                                                        // Byte
        vec![4, 0xc3, 0xa9],                                               // Char é
        [&[5, 3][..], b"abc"].concat(),                                    // String
        [&[6][..], &0x0123_4567_89ab_cdefi64.to_le_bytes()].concat(),      // DateTime
        [&[7][..], &1.5f64.to_le_bytes()].concat(),                        // Double
        [&[8][..], &2.5f32.to_le_bytes()].concat(),                        // Single
        vec![9, 0x10, 0x20, 0x30, 0xff],                                   // Color
        vec![10, 35],                                                      // KnownColor
        [&[11, 41, 4][..], b"E, A", &[2]].concat(),                        // Enum of a new type, 2
        vec![12],                                                          // EmptyColor
        vec![15, 100, 101],                                                // Pair
        vec![16, 102, 103, 104],                                           // Triplet
        vec![20, 43, 2, 2, 101, 100], // Array of String (type 2)
        [&[21, 2, 1][..], b"x", &[0]].concat(), // String[]
        vec![22, 1, 102],             // ArrayList
        [&[23, 1, 5, 1][..], b"k", &[103]].concat(), // Hashtable
        vec![24, 1, 102, 104],        // HybridDictionary
        vec![25, 43, 4],              // Type: the Enum's
        [&[27][..], &12.5f64.to_le_bytes(), &1i32.to_le_bytes()].concat(), // Unit
        vec![28],                     // EmptyUnit
        [&[29, 0, 1][..], &[0xab; 16]].concat(), // EventValidationStore
        [&[30, 2][..], b"id"].concat(), // IndexedString, added
        vec![31, 0],                  // IndexedString 0
        [&[40, 42, 1][..], b"U", &[2], b"1x"].concat(), // Formatted, local type
        vec![50, 3, 0, 1, 2],         // BinaryFormatter
        vec![60, 43, 1, 9, 2, 0, 102, 8, 103], // SparseArray of Int32
    ];
    b.extend([22, items.len() as u8]);
    for item in items {
        b.extend(item);
    }
    b
}

#[test]
fn a_small_state_is_read_as_a_tree() {
    let s = state("/wEPDwUKLTEyMzQ1Njc4OWRk");
    assert_eq!(s.format, Format::Binary);
    assert_eq!(s.protection(), Protection::NoMac);
    assert_eq!(
        s.tree.nodes(),
        [
            Node::Pair,
            Node::Pair,
            Node::String("-123456789".into()),
            Node::Null,
            Node::Null
        ]
    );
    assert_eq!(
        outline(&s.tree),
        "(root) Pair (2)\n  0 first: Pair (2)\n    0.0 first: String \"-123456789\"\n    0.1 second: Null null\n  1 second: Null null\n"
    );
    assert!(s.writes_back_exactly());
    assert_eq!(s.value(&Seal::Keep).unwrap(), "/wEPDwUKLTEyMzQ1Njc4OWRk");
}

#[test]
fn every_token_reads_and_writes_back_the_same_bytes() {
    let bytes = every_token();
    let s = state(&util::b64_encode(&bytes));
    assert_eq!(s.encode().unwrap(), bytes);
    assert_eq!(s.tree.at(&[]), Some(&Node::ArrayList(28)));
    let item = |i: usize| s.tree.at(&[i]).unwrap();
    assert_eq!(item(3), &Node::Char('é'));
    assert_eq!(item(10).type_name().as_deref(), Some("E, A"));
    // Type 4 is the one the Enum named; 0 to 3 are the built-in ones.
    assert_eq!(item(19).type_name().as_deref(), Some("E, A"));
    assert_eq!(item(14).type_name().as_deref(), Some("System.String"));
    assert_eq!(item(24), &Node::Indexed(0, Some("id".into())));
    assert_eq!(
        item(27),
        &Node::Sparse {
            ty: TypeRef::Index(1, Some("System.Int32".into())),
            len: 9,
            at: vec![0, 8],
        }
    );
    assert_eq!(s.tree.at(&[27, 1]), Some(&Node::True));
    assert_eq!(s.tree.text_at(&[15, 0]).as_deref(), Some("x"));
    assert_eq!(
        s.tree.text_at(&[22, 0]).as_deref(),
        Some("abababababababababababababababab")
    );
    assert_eq!(s.tree.at(&[28]), None);
    assert_eq!(s.tree.at(&[0, 0]), None);
    // Every row has a path that leads back to its value.
    let all = s.tree.rows(&|_| false);
    for row in &all {
        assert!(
            s.tree.text_at(&row.path).is_some() || row.children > 0,
            "{row:?}"
        );
    }
    // A closed row hides what is below it and nothing else.
    let closed = s.tree.rows(&|p| p == [17] || p == [15]);
    assert_eq!(closed.len(), all.len() - 4);
    assert!(closed.iter().all(|r| !r.path.starts_with(&[17, 0])));
    assert_eq!(s.tree.rows(&|p| p.is_empty()).len(), 1);
    let (json, cut) = rows_json(&s.tree);
    assert!(json.as_array().is_some_and(|a| a.len() == all.len()) && !cut);
    let (some, cut) = s.tree.rows_up_to(5, &|_| false);
    assert!(some.len() == 5 && cut && some[..] == all[..5]);
}

#[test]
fn the_mac_is_told_from_the_bytes_after_the_data() {
    let body = small(b"-123456789");
    for (extra, want) in [
        (0, Protection::NoMac),
        (16, Protection::Mac(16)),
        (20, Protection::Mac(20)),
        (32, Protection::Mac(32)),
        (48, Protection::Mac(48)),
        (64, Protection::Mac(64)),
        (7, Protection::Unknown(7)),
    ] {
        let s = state(&b64(&[&body, &vec![0x5a; extra]]));
        assert_eq!(s.protection(), want, "{extra} bytes");
        assert_eq!(s.trailer.len(), extra);
    }
    assert!(Protection::NoMac.sentence().starts_with("Not protected"));
    assert!(Protection::Mac(20).sentence().contains("20 bytes (SHA1)"));
}

#[test]
fn the_scanner_and_this_reader_agree_on_what_has_no_mac() {
    // The passive check's reader answers for the same values.
    let body = small(b"-123456789");
    let plain = util::b64_encode(&body);
    assert!(scanner_reports(&plain));
    assert_eq!(state(&plain).protection(), Protection::NoMac);
    for n in [20, 32] {
        let with_mac = b64(&[&body, &vec![1; n]]);
        assert!(!scanner_reports(&with_mac));
        assert_eq!(state(&with_mac).protection(), Protection::Mac(n));
    }
    let everything = every_token();
    // Token 29 is one the scanner's reader does not know; without it the
    // two agree on the rest.
    let s = state(&util::b64_encode(&everything));
    assert_eq!(s.protection(), Protection::NoMac);
    let old = b"t<p<l<a;i<5>;\\;;>;o<t>>;b<QUJD>;>";
    assert!(scanner_reports(&util::b64_encode(old)));
    assert_eq!(
        state(&util::b64_encode(old)).protection(),
        Protection::NoMac
    );
}

#[test]
fn macs_match_an_independent_implementation() {
    // Expected values: Python's hmac and hashlib over the data and the
    // generator's four bytes, low byte first.
    let body = small(b"-123456789");
    for (alg, want) in [
        (MacAlg::Sha1, "e8c113e876f64e977cfd89db9a8a1c3ce1d26140"),
        (
            MacAlg::Sha256,
            "07356447fc793f20451dd5a4f107ac820baddf16b9e74cb5ed977fc2159482ba",
        ),
        (
            MacAlg::Sha384,
            "600f8ca73a298709a39db80013fa2f8c4e05e76d8cde9909d6de6dc28c4061be6db3b3a34e7aaa8a1bc631ab70690b08",
        ),
        (
            MacAlg::Sha512,
            "58240bac15c15201fa9272d2bce0d616786ed5c15d6bec776e0a52568bf46a537555d3b0c3fe8010a7411032014c8dc3a1d24591bf00095ff47b769ae66c746c",
        ),
        // MD5 of data, key and four zero bytes.
        (MacAlg::Md5, "dba2842f21da7392db0666a3f5665a32"),
    ] {
        assert_eq!(util::hex_encode(&key(alg).mac(&body)), want, "{alg:?}");
        assert_eq!(key(alg).mac(&body).len(), alg.mac_len());
    }
    let with_user = MacKey::from_hex(MacAlg::Sha1, KEY, GENERATOR, "user1").unwrap();
    assert_eq!(
        util::hex_encode(&with_user.mac(&body)),
        "f275820dc9a1cb6936eb0fd9d59ffd2f1d9c71ae"
    );
    let bare = MacKey::from_hex(MacAlg::Sha1, KEY, "", "").unwrap();
    assert_eq!(
        util::hex_encode(&bare.mac(&body)),
        "a2c98972bd06849d51ec25563810a40f26142726"
    );
    // A key longer than the hash's block.
    let long: Vec<u8> = (0..100).collect();
    let long = MacKey::from_hex(MacAlg::Sha1, &util::hex_encode(&long), GENERATOR, "").unwrap();
    assert_eq!(
        util::hex_encode(&long.mac(&body)),
        "2ba7b518268e21be51d5ce63386bd567fdbed93d"
    );
    assert!(MacKey::from_hex(MacAlg::Sha1, "not hex", "", "").is_err());
    assert!(MacKey::from_hex(MacAlg::Sha1, KEY, "xyz", "").is_err());
    assert!(!format!("{:?}", key(MacAlg::Sha1)).contains("249"));
    for (name, alg) in [
        ("sha1", MacAlg::Sha1),
        ("HMACSHA256", MacAlg::Sha256),
        ("sha-512", MacAlg::Sha512),
        ("hmacsha1", MacAlg::Sha1),
        ("MD5", MacAlg::Md5),
    ] {
        assert_eq!(MacAlg::by_name(name), Some(alg), "{name}");
    }
    assert_eq!(MacAlg::by_name("crc32"), None);
}

#[test]
fn a_value_is_edited_and_signed_again() {
    let signed = "/wEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8/YnbmoocPOHSYUA=";
    let mut s = state(signed);
    assert_eq!(s.protection(), Protection::Mac(20));
    assert!(s.verify(&key(MacAlg::Sha1)));
    assert_eq!(s.verify_any(&key(MacAlg::Sha256)), Some(MacAlg::Sha1));
    assert!(!s.verify(&MacKey::from_hex(MacAlg::Sha1, "00", GENERATOR, "").unwrap()));
    s.tree.set_at(&[0, 0], None, "role=admin").unwrap();
    // Python: the edited data and its HMAC-SHA1.
    assert_eq!(
        s.value(&Seal::Sign(key(MacAlg::Sha1))).unwrap(),
        "/wEPDwUKcm9sZT1hZG1pbmRkx5a2rteu9tsW6QMUkiyJBbcXF0Q="
    );
    assert_eq!(s.value(&Seal::Remove).unwrap(), "/wEPDwUKcm9sZT1hZG1pbmRk");
    // Keep leaves the old MAC, which no longer fits.
    let kept = state(&s.value(&Seal::Keep).unwrap());
    assert_eq!(kept.protection(), Protection::Mac(20));
    assert!(!kept.verify(&key(MacAlg::Sha1)));
}

#[test]
fn values_change_kind_only_when_asked() {
    let mut s = state(&util::b64_encode(&every_token()));
    let set = |s: &mut ViewState, i: usize, kind: Option<&str>, text: &str| {
        s.tree.set_at(&[i], kind, text)
    };
    set(&mut s, 0, None, "-2").unwrap();
    assert_eq!(s.tree.at(&[0]), Some(&Node::Int16(-2)));
    assert!(set(&mut s, 0, None, "70000").is_err());
    set(&mut s, 1, None, "0").unwrap();
    assert_eq!(s.tree.at(&[1]), Some(&Node::Zero), "0 has its own token");
    set(&mut s, 1, None, "12").unwrap();
    assert_eq!(s.tree.at(&[1]), Some(&Node::Int32(12)));
    set(&mut s, 4, None, "").unwrap();
    assert_eq!(s.tree.at(&[4]), Some(&Node::EmptyString));
    set(&mut s, 4, None, "x").unwrap();
    assert_eq!(s.tree.at(&[4]), Some(&Node::String("x".into())));
    set(&mut s, 8, None, "FF000000").unwrap();
    assert_eq!(s.tree.at(&[8]), Some(&Node::Color(0xff00_0000u32 as i32)));
    set(&mut s, 10, None, "9").unwrap();
    assert!(matches!(s.tree.at(&[10]), Some(Node::Enum(_, 9))));
    set(&mut s, 20, None, "3 2").unwrap();
    assert_eq!(s.tree.at(&[20]), Some(&Node::Unit(3.0, 2)));
    set(&mut s, 26, None, "c0ffee").unwrap();
    assert_eq!(
        s.tree.at(&[26]),
        Some(&Node::Binary(vec![0xc0, 0xff, 0xee]))
    );
    // Inside a pair, a hash table and a string array.
    s.tree.set_at(&[12, 0], Some("string"), "was null").unwrap();
    assert_eq!(s.tree.at(&[12, 0]), Some(&Node::String("was null".into())));
    s.tree.set_at(&[17, 1], Some("bool"), "false").unwrap();
    assert_eq!(s.tree.at(&[17, 1]), Some(&Node::False));
    s.tree.set_at(&[15, 0], None, "changed").unwrap();
    assert_eq!(s.tree.text_at(&[15, 0]).as_deref(), Some("changed"));
    // What cannot be done says why.
    for (path, kind, text) in [
        (&[12][..], None, "x"),       // a pair has no value
        (&[12], Some("string"), "x"), // and is not replaced
        (&[14, 1], None, "x"),        // a null needs a kind
        (&[99], None, "x"),           // no such value
        (&[15, 9], None, "x"),        // no such string
        (&[15, 0], Some("int"), "1"), // a string array holds strings
        (&[24], None, "x"),           // a string table reference
        (&[4], Some("matrix"), "x"),  // no such kind
        (&[2], None, "256"),          // not a byte
        (&[3], None, "ab"),           // not one character
        (&[23], None, ""),            // an indexed string is not empty
    ] {
        let err = s.tree.set_at(path, kind, text).unwrap_err();
        assert!(matches!(err, ViewStateError::Edit(_)), "{path:?}: {err:?}");
    }
    // The edited tree still reads back as itself.
    let again = state(&s.value(&Seal::Remove).unwrap());
    assert_eq!(again.encode().unwrap(), s.encode().unwrap());
    assert_eq!(parse_path("0.2.1").unwrap(), [0, 2, 1]);
    assert_eq!(parse_path("").unwrap(), [0usize; 0]);
    assert!(parse_path("0.x").is_err());
}

#[test]
fn the_text_format_of_asp_net_1_reads_and_writes_back() {
    for text in [
        &b"t<1234567890;;>"[..],
        b"t<p<l<a;i<5>;\\;;>;o<t>>;b<QUJD>;>",
        b"h<a;b;c;;>",
        b"t<@<x;;\\e;>;@0<a;;>;Foo<x\\;y>>",
        b"t<50<y>;i<-7>;o<f>>",
        b"p<\\e;l<>>",
    ] {
        let s = state(&util::b64_encode(text));
        assert_eq!(s.format, Format::Text);
        assert_eq!(
            String::from_utf8_lossy(&s.encode().unwrap()),
            String::from_utf8_lossy(text)
        );
        assert_eq!(s.protection(), Protection::NoMac);
    }
    let mut s = state(&b64(&[b"t<p<l<a;i<5>;\\;;>;o<t>>;b<QUJD>;>", &[9; 20]]));
    assert_eq!(s.protection(), Protection::Mac(20));
    assert_eq!(
        outline(&s.tree),
        "(root) Triplet (3)\n  0 first: Pair (2)\n    0.0 first: ArrayList (3)\n      0.0.0 String \"a\"\n      0.0.1 Int32 5\n      0.0.2 String \";\"\n    0.1 second: Boolean true\n  1 second: BinaryFormatter 414243\n  2 third: Null null\n"
    );
    s.tree.set_at(&[0, 0, 0], None, "a<b>;c").unwrap();
    s.tree.set_at(&[0, 0, 1], None, "0").unwrap();
    s.tree.set_at(&[2], Some("string"), "").unwrap();
    assert_eq!(
        s.encode().unwrap(),
        b"t<p<l<a\\<b\\>\\;c;i<0>;\\;;>;o<t>>;b<QUJD>;\\e>"
    );
    // A kind the old format cannot spell is refused when it is written.
    s.tree.set_at(&[2], Some("double"), "1.5").unwrap();
    assert!(matches!(s.encode(), Err(ViewStateError::Edit(_))));
}

#[test]
fn what_is_not_viewstate_says_what_it_is() {
    assert_eq!(read(""), Reading::Unreadable(ViewStateError::Empty));
    assert_eq!(read("a$b"), Reading::Unreadable(ViewStateError::NotBase64));
    // Random bytes: what an encrypted value looks like.
    let opaque = read(&util::b64_encode(&[
        0x8c, 0x11, 0xf0, 0x33, 0x9a, 0x40, 0x07, 0x5d,
    ]));
    assert_eq!(opaque, Reading::Opaque { bytes: 8 });
    assert!(
        opaque
            .sentence(true)
            .starts_with("Encrypted: the page sends")
    );
    assert!(opaque.sentence(false).starts_with("Probably encrypted"));
    for (bytes, want) in [
        (&[0xff, 0x01][..], ViewStateError::Truncated(2)),
        (
            &[0xff, 0x01, 0x0d],
            ViewStateError::UnknownToken { at: 2, token: 13 },
        ),
        (&[0xff, 0x01, 0x0f, 0x64], ViewStateError::Truncated(4)),
        (
            &[0xff, 0x01, 0x05, 0x0a, b'a'],
            ViewStateError::Truncated(5),
        ),
        (
            &[0xff, 0x01, 0x19, 0x2b, 0x04],
            ViewStateError::BadTypeRef(3),
        ),
        (
            &[0xff, 0x01, 0x16, 0xff, 0xff, 0xff, 0xff, 0x0f],
            ViewStateError::BadNumber(3),
        ),
        (
            &[0xff, 0x01, 0x02, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
            ViewStateError::BadNumber(3),
        ),
        (
            &[
                0xff, 0x01, 0x3c, 0x2b, 0x00, 0x03, 0x04, 0, 0x64, 1, 0x64, 2, 0x64, 2, 0x64,
            ],
            ViewStateError::BadNumber(5),
        ),
        (
            &[0xff, 0x01, 0x3c, 0x2b, 0x00, 0x03, 0x01, 0x03, 0x64],
            ViewStateError::BadNumber(7),
        ),
        (
            &[0xff, 0x01, 0x04, 0xff],
            ViewStateError::Syntax(3, "a Char is not UTF-8"),
        ),
    ] {
        match read_bytes(bytes) {
            Reading::Broken {
                format: Format::Binary,
                error,
            } => {
                assert_eq!(error, want, "{bytes:02x?}");
            }
            other => panic!("{bytes:02x?}: {other:?}"),
        }
    }
    for text in [
        &b"t<1;"[..],
        b"t<1;2>",
        b"i<x>",
        b"o<y>",
        b"t<<x>;;>",
        b"b<!>",
        b"l<a>",
    ] {
        assert!(
            matches!(
                read_bytes(text),
                Reading::Broken {
                    format: Format::Text,
                    ..
                }
            ),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    let broken = read_bytes(&[0xff, 0x01, 0x0d]);
    assert_eq!(
        broken.sentence(false),
        "Looks like ObjectStateFormatter (ASP.NET 2.0 and later) but does not read: byte 2: 13 is not a ViewState token."
    );
}

#[test]
fn hostile_values_neither_recurse_nor_allocate_without_limit() {
    // Nesting: read to the limit, refused past it, never a stack overflow.
    let nested = |n: usize| [&[0xff, 0x01][..], &vec![0x0f; n], &vec![0x64; n + 1]].concat();
    assert!(matches!(read_bytes(&nested(200)), Reading::State(_)));
    for n in [MAX_DEPTH + 1, 100_000, 4_000_000] {
        assert!(
            matches!(
                read_bytes(&nested(n)),
                Reading::Broken {
                    error: ViewStateError::TooDeep(_),
                    ..
                }
            ),
            "{n} levels"
        );
    }
    assert!(matches!(
        read_bytes(&b"p<".repeat(100_000)),
        Reading::Broken {
            error: ViewStateError::TooDeep(_),
            ..
        }
    ));
    assert!(matches!(
        read_bytes(&[&b"l<"[..], &b"l<".repeat(MAX_DEPTH + 5)].concat()),
        Reading::Broken {
            error: ViewStateError::TooDeep(_),
            ..
        }
    ));
    // Counts of two thousand million, with nothing behind them: refused
    // before anything is allocated for them.
    let huge = [0xff, 0xff, 0xff, 0xff, 0x07];
    for token in [
        &[0x05][..],                                       // string
        &[0x14, 0x2b, 0x00],                               // array
        &[0x15],                                           // string array
        &[0x16],                                           // list
        &[0x17],                                           // hash table
        &[0x18],                                           // hybrid dictionary
        &[0x1d, 0x00],                                     // event validation store
        &[0x1e],                                           // indexed string
        &[0x28, 0x2b, 0x00],                               // formatted
        &[0x29],                                           // a type name, where a value is due
        &[0x32],                                           // binary
        &[0x3c, 0x2b, 0x00, 0xff, 0xff, 0xff, 0xff, 0x07], // sparse array: items
    ] {
        let bytes = [&[0xff, 0x01][..], token, &huge].concat();
        assert!(
            matches!(read_bytes(&bytes), Reading::Broken { .. }),
            "{token:02x?}"
        );
    }
    // A sparse array may claim any length: only its items take room.
    let sparse = [
        0xff, 0x01, 0x3c, 0x2b, 0x00, 0xff, 0xff, 0xff, 0xff, 0x07, 0x01, 0x05, 0x64,
    ];
    assert!(matches!(
        read_bytes(&sparse).state().and_then(|s| s.tree.at(&[])),
        Some(Node::Sparse { len: i32::MAX, at, .. }) if at == &[5]
    ));
    // More values than the limit: one list of nulls.
    let mut many = vec![0xff, 0x01, 0x16];
    put_int(&mut many, (MAX_NODES + 1) as i32);
    many.resize(many.len() + MAX_NODES + 1, 0x64);
    assert!(matches!(
        read_bytes(&many),
        Reading::Broken {
            error: ViewStateError::TooManyNodes,
            ..
        }
    ));
    let mut many_text = b"l<".to_vec();
    many_text.resize(2 + MAX_NODES + 1, b';');
    many_text.push(b'>');
    assert!(matches!(
        read_bytes(&many_text),
        Reading::Broken {
            error: ViewStateError::TooManyNodes,
            ..
        }
    ));
    // Larger than the limit: refused before it is decoded.
    let big = "A".repeat((MAX_BYTES + 16) / 3 * 4);
    assert_eq!(read(&big), Reading::Unreadable(ViewStateError::TooLarge));
    assert_eq!(
        read_bytes(&vec![0; MAX_BYTES + 1]),
        Reading::Unreadable(ViewStateError::TooLarge)
    );
}

/// A small generator with a fixed seed: the same bytes on every run.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u32
    }
}

#[test]
fn random_and_damaged_values_never_panic_and_what_reads_writes_back() {
    let mut rng = Lcg(0x5eed);
    let seeds: [Vec<u8>; 4] = [
        every_token(),
        small(b"-123456789"),
        b"t<p<l<a;i<5>;\\;;>;o<t>>;b<QUJD>;@<x;;>;h<a;b;>>".to_vec(),
        [0xff, 0x01].to_vec(),
    ];
    let mut read_ok = 0;
    for round in 0..60_000 {
        let mut bytes = seeds[round % seeds.len()].clone();
        match rng.next() % 4 {
            0 => {
                // Change a few bytes.
                for _ in 0..=rng.next() % 4 {
                    if !bytes.is_empty() {
                        let at = rng.next() as usize % bytes.len();
                        bytes[at] = rng.next() as u8;
                    }
                }
            }
            1 => bytes.truncate(rng.next() as usize % (bytes.len() + 1)),
            2 => {
                // Random tokens after the header.
                bytes.truncate(2);
                for _ in 0..rng.next() % 40 {
                    bytes.push(rng.next() as u8);
                }
            }
            _ => {
                let at = rng.next() as usize % (bytes.len() + 1);
                bytes.insert(at, rng.next() as u8);
            }
        }
        if let Reading::State(s) = read_bytes(&bytes) {
            read_ok += 1;
            // What was read is written, and reads back as the same tree.
            let written = s.encode().expect("a tree that was read can be written");
            let again = read_bytes(&[&written[..], &s.trailer].concat());
            let again = again.state().expect("what was written reads back");
            assert_eq!(again.encode().unwrap(), written, "{bytes:02x?}");
            assert_eq!(again.trailer, s.trailer);
            let _ = outline(&s.tree);
            let _ = s.writes_back_exactly();
        }
        let _ = find(&bytes);
    }
    assert!(read_ok > 1_000, "only {read_ok} values read");
}

const PAGE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n<html><form method=\"post\" action=\"./a.aspx\">\r\n<input type=\"hidden\" name=\"__VIEWSTATE\" id=\"__VIEWSTATE\" value=\"/wEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8/YnbmoocPOHSYUA=\" />\r\n<input type=hidden name=__VIEWSTATEGENERATOR id='__VIEWSTATEGENERATOR' value='CA0B0334' />\r\n<input type=\"text\" name=\"q\" value=\"name=&quot;__VIEWSTATE&quot;\">\r\n<INPUT TYPE=\"hidden\" VALUE=\"/wEdAAI=\" NAME=\"__EVENTVALIDATION\" />\r\n</form></html>";

#[test]
fn fields_are_found_in_pages_and_written_back() {
    let found = find(PAGE.as_bytes());
    assert_eq!(found.generator.as_deref(), Some("CA0B0334"));
    assert!(!found.says_encrypted);
    let names: Vec<String> = found.fields.iter().map(Field::label).collect();
    assert_eq!(names, ["__VIEWSTATE (page)", "__EVENTVALIDATION (page)"]);
    assert_eq!(
        found.fields[0].value,
        "/wEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8/YnbmoocPOHSYUA="
    );
    assert_eq!(found.fields[1].value, "/wEdAAI=");
    let new = replace(PAGE.as_bytes(), &found.fields[0], "/wEPZGQ=").unwrap();
    let new = String::from_utf8(new).unwrap();
    assert!(new.contains("id=\"__VIEWSTATE\" value=\"/wEPZGQ=\" />"));
    // The Content-Length was not the body's length: it is left alone.
    assert!(new.contains("Content-Length: 0\r\n"));
    assert_eq!(find(new.as_bytes()).fields[0].value, "/wEPZGQ=");

    let encrypted = "HTTP/1.1 200 OK\r\n\r\n<input name=\"__VIEWSTATE\" value=\"jBHwM5pAB10=\"><input name=\"__VIEWSTATEENCRYPTED\" value=\"\"><input name=\"__VIEWSTATEFIELDCOUNT\" value=\"3\">";
    let found = find(encrypted.as_bytes());
    assert!(found.says_encrypted);
    assert_eq!(found.split.as_deref(), Some("3"));
    assert_eq!(read(&found.fields[0].value), Reading::Opaque { bytes: 8 });
    // A page with no fields, and a field with no value.
    assert!(
        find(b"HTTP/1.1 200 OK\r\n\r\n<input name=q>")
            .fields
            .is_empty()
    );
    let empty = find(b"HTTP/1.1 200 OK\r\n\r\n<input name=__VIEWSTATE>");
    assert_eq!(empty.fields[0].value, "");
    assert_eq!(empty.fields[0].span, None);
}

#[test]
fn fields_of_a_compressed_page_are_read_but_not_written() {
    use std::io::Write as _;
    let body = PAGE.split_once("\r\n\r\n").unwrap().1;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(body.as_bytes()).unwrap();
    let mut message = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
    message.extend(gz.finish().unwrap());
    let found = find(&message);
    assert_eq!(found.fields.len(), 2);
    assert_eq!(found.fields[0].span, None);
    assert_eq!(found.generator.as_deref(), Some("CA0B0334"));
    assert_eq!(replace(&message, &found.fields[0], "/wEPZGQ="), None);
}

#[test]
fn fields_are_found_in_requests_and_written_back() {
    let body = "__EVENTTARGET=&__VIEWSTATE=%2FwEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8%2FYnbmoocPOHSYUA%3D&__VIEWSTATEGENERATOR=CA0B0334&q=1";
    let request = format!(
        "POST /a.aspx?__VIEWSTATE=%2FwEPZGQ%3D&x=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let found = find(request.as_bytes());
    let names: Vec<String> = found.fields.iter().map(Field::label).collect();
    assert_eq!(names, ["__VIEWSTATE (URL query)", "__VIEWSTATE (body)"]);
    assert_eq!(found.fields[0].value, "/wEPZGQ=");
    assert_eq!(found.generator.as_deref(), Some("CA0B0334"));
    let mut s = state(&found.fields[1].value);
    s.tree.set_at(&[0, 0], None, "role=admin").unwrap();
    let value = s.value(&Seal::Sign(key(MacAlg::Sha1))).unwrap();
    let new = replace(request.as_bytes(), &found.fields[1], &value).unwrap();
    let new = String::from_utf8(new).unwrap();
    let new_body = "__EVENTTARGET=&__VIEWSTATE=%2FwEPDwUKcm9sZT1hZG1pbmRkx5a2rteu9tsW6QMUkiyJBbcXF0Q%3D&__VIEWSTATEGENERATOR=CA0B0334&q=1";
    assert!(new.ends_with(&format!(
        "Content-Length: {}\r\n\r\n{new_body}",
        new_body.len()
    )));
    // The query's value: the head changes, the length does not.
    let new = replace(request.as_bytes(), &found.fields[0], "/wEP+A==").unwrap();
    assert!(new.starts_with(b"POST /a.aspx?__VIEWSTATE=%2FwEP%2BA%3D%3D&x=1 HTTP/1.1\r\n"));
    assert!(String::from_utf8_lossy(&new).contains(&format!("Content-Length: {}\r\n", body.len())));
    // A span past the end of another message writes nothing.
    assert_eq!(
        replace(b"GET / HTTP/1.1\r\n\r\n", &found.fields[1], "x"),
        None
    );

    let multipart = "POST /a.aspx HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=\"xYz\"\r\n\r\n--xYz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"__VIEWSTATE\"\r\n\r\nfile\r\n--xYz\r\nContent-Disposition: form-data; name=\"__VIEWSTATE\"\r\n\r\n/wEPZGQ=\r\n--xYz\r\nContent-Disposition: form-data; name=\"__VIEWSTATEENCRYPTED\"\r\n\r\n\r\n--xYz--\r\n";
    let found = find(multipart.as_bytes());
    assert_eq!(found.fields.len(), 1);
    assert_eq!(found.fields[0].label(), "__VIEWSTATE (multipart body)");
    assert_eq!(found.fields[0].value, "/wEPZGQ=");
    assert!(found.says_encrypted);
    let new = replace(multipart.as_bytes(), &found.fields[0], "/wEP+A==").unwrap();
    assert!(
        String::from_utf8_lossy(&new).contains("name=\"__VIEWSTATE\"\r\n\r\n/wEP+A==\r\n--xYz\r\n")
    );
    // JSON and other bodies are not forms.
    let json = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n__VIEWSTATE=/wEPZGQ=";
    assert!(find(json.as_bytes()).fields.is_empty());
}

/// Run `f` on a thread with a stack much smaller than any thread WebProbe
/// reads messages on (those have 2 MiB or more).
fn on_a_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(64 << 10)
        .spawn(f)
        .unwrap()
        .join()
        .expect("the work fits a small stack");
}

#[test]
fn the_deepest_value_allowed_fits_a_small_stack() {
    on_a_small_stack(|| {
        // Pairs, lists and hash tables, each MAX_DEPTH deep.
        let deep = |open: &[u8], close: &[u8]| {
            let mut b = vec![0xff, 0x01];
            for _ in 0..MAX_DEPTH {
                b.extend_from_slice(open);
            }
            b.push(0x64);
            for _ in 0..MAX_DEPTH {
                b.extend_from_slice(close);
            }
            b
        };
        for bytes in [
            deep(&[0x0f], &[0x64]),
            deep(&[0x10], &[0x64, 0x64]),
            deep(&[0x16, 0x01], &[]),
            deep(&[0x17, 0x01], &[0x64]),
            deep(&[0x14, 0x2b, 0x00, 0x01], &[]),
            deep(&[0x3c, 0x2b, 0x00, 0x01, 0x01, 0x00], &[]),
        ] {
            let read = read_bytes(&bytes);
            let s = read.state().unwrap_or_else(|| panic!("{read:?}"));
            assert_eq!(s.encode().unwrap(), bytes);
            assert_eq!(s.tree.rows(&|_| false).len(), s.tree.len());
            let copy = s.clone();
            assert!(copy == *s);
            assert!(!format!("{copy:?}").is_empty());
            let mut copy = copy;
            let path = vec![0; MAX_DEPTH];
            copy.tree.set_at(&path, Some("string"), "deep").unwrap();
            assert_eq!(copy.tree.at(&path), Some(&Node::String("deep".into())));
        }
        for (open, close, times) in [
            (&b"p<"[..], &b";>"[..], MAX_DEPTH),
            (b"t<", b";;>", MAX_DEPTH),
            (b"l<", b";>", MAX_DEPTH),
            (b"h<k;", b";>", MAX_DEPTH),
            (b"l<@0<", b";>;>", MAX_DEPTH / 2),
        ] {
            let mut text = open.repeat(times);
            text.extend(b"x");
            text.extend(close.repeat(times));
            let read = read_bytes(&text);
            let s = read.state().unwrap_or_else(|| panic!("{read:?}"));
            assert_eq!(s.encode().unwrap(), text);
        }
    });
}
