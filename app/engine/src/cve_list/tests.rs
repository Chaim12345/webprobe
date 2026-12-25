use super::*;

/// Not a test of behaviour: reads the real list. Run with
/// `WEBPROBE_CVE_ZIP=.../2026-12-25_all_CVEs_at_midnight.zip.zip cargo test --release
/// -p webprobe-engine --lib the_real_cve_list -- --ignored --nocapture`.
#[test]
#[ignore = "needs the CVE List's archive, read by hand"]
fn the_real_cve_list() {
    let path = std::env::var("WEBPROBE_CVE_ZIP").expect("WEBPROBE_CVE_ZIP names the archive");
    let began = Instant::now();
    let job = Job::default();
    let Data::List(index) = from_source(&Source::File(path.into()), &job).unwrap() else {
        panic!("not the CVE List")
    };
    println!("read in {:.1?}: {}", began.elapsed(), index.summary());
    println!("{}", job.progress());
    println!("unreadable: {}", index.unreadable());
    #[cfg(target_os = "linux")]
    for line in std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
    {
        if line.starts_with("VmHWM") {
            println!("{line}");
        }
    }
    println!(
        "index of {} bytes",
        serde_json::to_vec(&index).unwrap().len()
    );
    for (tech, cves, missed) in index.products() {
        println!("{tech:<20} {cves:>4} CVEs, {missed} entries not understood");
    }
    // What the check costs a response.
    let row = "<div class=row><a href=\"/x?id=1\">row</a> lorem ipsum dolor sit amet</div>\n";
    for (what, body) in [
        ("a small page", row.to_string()),
        ("a page of 2 MB", row.repeat(29_000)),
    ] {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/html\r\n\r\n<html>{body}"
        );
        let wanted = |name: &str| products::product(name).is_some();
        crate::tech_detect::versions(resp.as_bytes(), wanted);
        let began = Instant::now();
        for _ in 0..100 {
            for shown in crate::tech_detect::versions(resp.as_bytes(), wanted) {
                std::hint::black_box(lookup(Some(&index), shown.name, Some(&shown.version)));
            }
        }
        println!("{what}: {:.1?} for one response", began.elapsed() / 100);
    }
    // Looked up by hand in the records and the projects' own advisories.
    for (tech, cve, affected, fixed) in [
        (
            "Jenkins",
            "CVE-2024-23897",
            &["2.441", "2.426.2"][..],
            &["2.442", "2.426.3"][..],
        ),
        (
            "Nginx",
            "CVE-2022-41742",
            &["1.22.0", "1.23.1"],
            &["1.22.1", "1.23.2"],
        ),
        ("Apache Tomcat", "CVE-2024-56337", &["9.0.97"], &["9.0.98"]),
        ("PHP", "CVE-2024-4577", &["8.1.28"], &["8.1.29"]),
        ("Jetty", "CVE-2017-7656", &["9.3.23"], &["9.3.24", "9.4.11"]),
        (
            "Apache HTTP Server",
            "CVE-2021-41773",
            &["2.4.49"],
            &["2.4.50", "2.4.48"],
        ),
        ("WordPress", "CVE-2022-21661", &["5.8.2"], &["5.8.3"]),
        ("Squid", "CVE-2023-46847", &["6.3"], &["6.4"]),
        ("Next.js", "CVE-2025-29927", &["14.2.24"], &["14.2.25"]),
    ] {
        for version in affected {
            let Lookup::Known(cves) = lookup(Some(&index), tech, Some(version)) else {
                panic!()
            };
            println!(
                "{tech} {version}: {} CVEs, {cve} {}",
                cves.len(),
                if cves.iter().any(|c| c == cve) {
                    "listed"
                } else {
                    "MISSING"
                }
            );
        }
        for version in fixed {
            let Lookup::Known(cves) = lookup(Some(&index), tech, Some(version)) else {
                panic!()
            };
            println!(
                "{tech} {version}: {} CVEs, {cve} {}",
                cves.len(),
                if cves.iter().any(|c| c == cve) {
                    "WRONGLY LISTED"
                } else {
                    "not listed"
                }
            );
        }
    }
    for (tech, version) in [
        ("Nginx", "1.31.8"),
        ("Apache HTTP Server", "2.4.70"),
        ("PHP", "8.5.9"),
        ("Apache Tomcat", "11.0.30"),
        ("Jenkins", "2.600"),
        ("WordPress", "7.2"),
        ("Next.js", "17.0.0"),
        ("Joomla", "7.0.0"),
        ("Jetty", "12.9.0"),
        ("Ghost", "7.0.0"),
        ("Squid", "8.0"),
        ("Nginx", "1.33.0"),
        ("Apache HTTP Server", "2.4.99"),
        ("PHP", "8.9.0"),
        ("Nginx", "1.4.0"),
        ("PHP", "5.3.0"),
    ] {
        println!(
            "newest {tech} {version}: {:?}",
            lookup(Some(&index), tech, Some(version))
        );
    }
}

fn version(text: &str) -> Version {
    Version::parse(text).unwrap_or_else(|| panic!("{text}"))
}

/// What one made-up record says of versions of `tech`, whose names are
/// `vendor` and `product`.
fn affects(vendor: &str, product: &str, rest: &str, shown: &str) -> Option<bool> {
    let json = format!(
        r#"{{"cveMetadata":{{"cveId":"CVE-2099-0001","state":"PUBLISHED"}},"containers":{{"cna":{{"affected":[{{"vendor":"{vendor}","product":"{product}",{rest}}}]}}}}}}"#
    );
    assert!(record::may_matter(json.as_bytes()), "{json}");
    let mut index = Index::empty();
    index.add(record::read(json.as_bytes()).unwrap()?);
    let tech = products::of(vendor, product).unwrap().tech;
    match lookup(Some(&index), tech, Some(shown)) {
        Lookup::Known(cves) => Some(!cves.is_empty()),
        other => panic!("{shown}: {other:?}"),
    }
}

/// Each row: the entry of a record, versions it affects, versions it does not.
fn check(vendor: &str, product: &str, rows: &[(&str, &[&str], &[&str])]) {
    for (rest, yes, no) in rows {
        for (versions, expected) in [(yes, true), (no, false)] {
            for v in *versions {
                let got = affects(vendor, product, rest, v).unwrap_or(false);
                assert_eq!(got, expected, "{product} {v} by {rest}");
            }
        }
    }
}

#[test]
fn ranges_follow_the_schema() {
    check(
        "F5",
        "NGINX Open Source",
        &[
            // lessThan: the end is not affected.
            (
                r#""versions":[{"version":"1.25.0","status":"affected","lessThan":"1.25.4","versionType":"semver"}]"#,
                &["1.25.0", "1.25.3"],
                &["1.24.9", "1.25.4", "1.25.10", "1.26.0"],
            ),
            // lessThanOrEqual: it is.
            (
                r#""versions":[{"version":"0","status":"affected","lessThanOrEqual":"1.9.10","versionType":"semver"}]"#,
                &["0.7.1", "1.9.9", "1.9.10"],
                &["1.9.11", "1.10.0"],
            ),
            // One version.
            (
                r#""versions":[{"version":"1.20.1","status":"affected"}]"#,
                &["1.20.1"],
                &["1.20.0", "1.20.2"],
            ),
            // A branch as the end is the end of the branch.
            (
                r#""versions":[{"version":"1.0.0","status":"affected","lessThan":"1.20.*","versionType":"semver"}]"#,
                &["1.19.3", "1.20.9"],
                &["1.21.0"],
            ),
            // The default is for what no entry is about.
            (
                r#""defaultStatus":"affected","versions":[{"version":"1.22.0","status":"unaffected","lessThan":"*","versionType":"semver"}]"#,
                &["1.21.9"],
                &["1.22.0", "1.30.0"],
            ),
            (
                r#""defaultStatus":"unaffected","versions":[{"version":"1.20.1","status":"affected"}]"#,
                &["1.20.1"],
                &["1.20.2"],
            ),
            (
                r#""defaultStatus":"unknown","versions":[{"version":"1.20.1","status":"affected"}]"#,
                &["1.20.1"],
                &["1.20.2"],
            ),
            // Missing, it is "unknown".
            (
                r#""versions":[{"version":"1.20.1","status":"unaffected"}]"#,
                &[],
                &["1.20.1", "1.20.2"],
            ),
            // A status that changes inside a range.
            (
                r#""versions":[{"version":"1.0.0","status":"affected","lessThan":"2.*","versionType":"semver","changes":[{"at":"1.5.2","status":"unaffected"},{"at":"1.6.0","status":"affected"},{"at":"1.6.3","status":"unaffected"}]}]"#,
                &["1.5.1", "1.6.0", "1.6.2"],
                &["1.5.2", "1.5.9", "1.6.3", "2.4.0"],
            ),
        ],
    );
}

#[test]
fn a_fix_in_the_versions_own_branch_counts() {
    check(
        "F5",
        "NGINX Open Source",
        &[
            (
                r#""versions":[{"version":"Mainline","status":"affected","lessThan":"1.23.2","versionType":"custom"},{"version":"Stable","status":"affected","lessThan":"1.22.1","versionType":"custom"}]"#,
                &["1.22.0", "1.23.1", "1.20.0"],
                &["1.22.1", "1.23.2"],
            ),
            (
                r#""versions":[{"version":"1.31.0","status":"affected","lessThan":"1.31.11","versionType":"custom"},{"version":"1.21.4","status":"affected","lessThan":"*","versionType":"custom"}]"#,
                &["1.31.10", "1.25.0"],
                &["1.31.11", "1.21.3", "1.32.0", "1.33.0", "2.0.0"],
            ),
            // No fix is named anywhere: every later version is affected.
            (
                r#""versions":[{"version":"1.21.4","status":"affected","lessThan":"*","versionType":"custom"}]"#,
                &["1.21.4", "1.33.0"],
                &["1.21.3"],
            ),
            // A second range that starts after a fix is affected all the same.
            (
                r#""versions":[{"version":"1.0.0","status":"affected","lessThan":"1.0.5","versionType":"semver"},{"version":"1.0.7","status":"affected","lessThan":"1.0.9","versionType":"semver"}]"#,
                &["1.0.4", "1.0.8"],
                &["1.0.5", "1.0.6", "1.0.9"],
            ),
        ],
    );
    // Two lines of releases, 2.318 and 2.303.x, each with its own end.
    check(
        "Jenkins project",
        "Jenkins",
        &[
            (
                r#""versions":[{"version":"unspecified","status":"affected","lessThanOrEqual":"2.318","versionType":"custom"},{"version":"unspecified","status":"affected","lessThanOrEqual":"2.303.2","versionType":"custom"}]"#,
                &["2.318", "2.303.2", "2.289.1"],
                &["2.319", "2.303.3"],
            ),
            (
                r#""defaultStatus":"affected","versions":[{"version":"2.442","status":"unaffected","lessThan":"*","versionType":"maven"},{"version":"2.426.3","status":"unaffected","lessThan":"2.426.*","versionType":"maven"}]"#,
                &["2.441", "2.426.2"],
                &["2.442", "2.426.3", "2.500"],
            ),
        ],
    );
}

/// A record whose author wrote "affected" by default beside affected ranges
/// alone does not say that every version is.
#[test]
fn a_default_that_contradicts_the_ranges_is_not_believed() {
    check(
        "PHP Group",
        "PHP",
        &[
            (
                r#""defaultStatus":"affected","versions":[{"version":"8.1.*","status":"affected","lessThan":"8.1.29","versionType":"semver"}]"#,
                &["8.1.28"],
                &["8.1.29", "7.4.33", "8.3.8"],
            ),
            // Without a range, it is what the record says.
            (r#""defaultStatus":"affected""#, &["8.1.28"], &[]),
            // One entry is not understood: the default may be about it.
            (
                r#""defaultStatus":"affected","versions":[{"version":"8.2.0","status":"unaffected"},{"version":"those with the patch","status":"unaffected"}]"#,
                &[],
                &["8.1.0", "8.2.0"],
            ),
        ],
    );
}

#[test]
fn ranges_in_words_are_read_and_others_left_alone() {
    let text = |t: &str| format!(r#""versions":[{{"version":"{t}","status":"affected"}}]"#);
    for (words, yes, no) in [
        (
            ">= 9.0.0, <= 9.4.51",
            &["9.0.0", "9.4.51"][..],
            &["8.9.9", "9.4.52"][..],
        ),
        (">= 10.0.0 < 10.0.14", &["10.0.13"], &["10.0.14"]),
        ("< 9.0.3", &["1.0.0", "9.0.2"], &["9.0.3"]),
        ("= 9.2.3", &["9.2.3"], &["9.2.4"]),
        ("9.2.0 to 9.2.23", &["9.2.0", "9.2.23"], &["9.2.24"]),
        ("9.2.0-9.2.23", &["9.2.23"], &["9.2.24"]),
        ("9.0.0.M1 to 9.0.0.M9", &[], &["9.0.0", "9.0.1"]),
        (
            "9.2.0-9.2.3 & 9.4.0-9.4.1",
            &["9.2.3", "9.4.1"],
            &["9.3.0", "9.4.2"],
        ),
        (
            "7.2.x below 7.2.29",
            &["7.2.0", "7.2.28"],
            &["7.1.9", "7.2.29"],
        ),
        ("9.4 9.4.40 to 9.4.53", &["9.4.41"], &["9.4.3"]),
        ("9.4 9.4.49", &["9.4.49"], &["9.4.48"]),
        ("9.4.x", &["9.4.0", "9.4.49"], &["9.5.0"]),
        ("versions prior to 6.0.3", &["6.0.2"], &["6.0.3"]),
        ("9.2.1 and earlier", &["9.2.1", "8.0.0"], &["9.2.2"]),
        ("Eclipse Jetty 9.2.1", &["9.2.1"], &["9.2.2"]),
        ("9.4.51.v20230217", &["9.4.51"], &["9.4.50"]),
        ("*", &["9.4.51"], &[]),
        // Not understood, so nothing is said.
        (
            "Fixed in 9.4.34 (Affected 9.4.33)",
            &[],
            &["9.4.33", "9.4.34"],
        ),
        ("some old versions", &[], &["9.4.33"]),
        ("@other/package >= 2.0.0, < 9.9.9", &[], &["9.4.33"]),
        (">= 9.0.0, >= 9.1.0", &[], &["9.4.33"]),
        ("99999999999999999999.0.0", &[], &["9.4.33"]),
    ] {
        check("eclipse", "jetty.project", &[(&text(words), yes, no)]);
    }
}

/// "9.3.0 to unspecified" and "unspecified to 9.3.24" are one range that an
/// old form of the records split.
#[test]
fn a_range_in_two_entries_is_put_together() {
    check(
        "The Eclipse Foundation",
        "Eclipse Jetty",
        &[
            (
                r#""versions":[{"version":"9.3.0","status":"affected","lessThan":"unspecified","versionType":"custom"},{"version":"unspecified","status":"affected","lessThan":"9.3.24","versionType":"custom"}]"#,
                &["9.3.0", "9.3.23"],
                &["9.2.9", "9.3.24", "10.0.0"],
            ),
            // The next entry begins anew, or says another thing: the first
            // is not understood, and the default with it.
            (
                r#""defaultStatus":"affected","versions":[{"version":"9.3.0","status":"unaffected","lessThan":"unspecified","versionType":"custom"},{"version":"9.4.0","status":"unaffected","lessThan":"9.4.9","versionType":"custom"}]"#,
                &[],
                &["9.3.1", "9.4.1", "10.0.0"],
            ),
            (
                r#""versions":[{"version":"9.3.0","status":"unaffected","lessThan":"unspecified","versionType":"custom"},{"version":"unspecified","status":"affected","lessThan":"9.3.24","versionType":"custom"}]"#,
                &["9.2.9", "9.3.1"],
                &["9.3.24"],
            ),
            // The end never comes.
            (
                r#""versions":[{"version":"9.3.0","status":"affected","lessThan":"unspecified","versionType":"custom"}]"#,
                &[],
                &["9.3.1", "12.0.0"],
            ),
        ],
    );
}

#[test]
fn a_record_is_about_its_vendors_product_only() {
    let read = |json: &str| record::read(json.as_bytes()).unwrap();
    let of = |vendor: &str, product: &str| {
        format!(
            r#"{{"cveMetadata":{{"cveId":"CVE-2099-0002","state":"PUBLISHED"}},"containers":{{"cna":{{"affected":[{{"vendor":{vendor},"product":{product},"packageName":"squid","versions":[{{"version":"*","status":"affected"}}]}}]}}}}}}"#
        )
    };
    let is = |vendor: &str, product: &str| read(&of(vendor, product)).is_some();
    assert!(is(r#""Vercel""#, r#""Next.js""#));
    assert!(!is(r#""Drupal""#, r#""Next.js""#), "a module of Drupal's");
    assert!(is(r#""php_group""#, r#""php""#), "an underscore is a space");
    assert!(!is(r#""Red Hat""#, r#""Enterprise Linux 9""#));
    assert!(is("null", "null"), "a package without a vendor");
    assert!(!is(r#""Red Hat""#, "null"), "a vendor's own package of it");
    let rejected = of(r#""Vercel""#, r#""Next.js""#).replace("PUBLISHED", "REJECTED");
    assert!(read(&rejected).is_none());
    assert!(!record::may_matter(
        of(r#""x""#, r#""y""#).replace("squid", "z").as_bytes()
    ));
    for broken in ["", "[]", "{", r#"{"cveMetadata":3}"#] {
        assert!(record::read(broken.as_bytes()).is_err(), "{broken}");
    }
}

/// What the author says goes before what others add; those are heard where
/// the author's versions cannot be read.
#[test]
fn the_records_author_speaks_first() {
    let record = |cna: &str| {
        let json = format!(
            r#"{{"cveMetadata":{{"cveId":"CVE-2099-0003","state":"PUBLISHED"}},"containers":{{"cna":{{"affected":[{{"vendor":"php","product":"php","versions":[{{"version":"{cna}","status":"affected"}}]}}]}},"adp":[{{"affected":[{{"vendor":"php","product":"php","versions":[{{"version":"0","lessThan":"8.0.9","status":"affected","versionType":"custom"}}]}}]}}]}}}}"#
        );
        let mut index = Index::empty();
        index.add(record::read(json.as_bytes()).unwrap().unwrap());
        lookup(Some(&index), "PHP", Some("8.0.8")) == Lookup::Known(vec!["CVE-2099-0003".into()])
    };
    assert!(!record("7.4.1"));
    assert!(record("see the advisory"));
}

#[test]
fn the_answers_are_kept_apart() {
    let mut index = Index::empty();
    let shown = |index: Option<&Index>, tech, version| lookup(index, tech, version);
    let known = Lookup::Known(Vec::new());
    assert_eq!(shown(None, "Nginx", Some("1.25.3")), Lookup::NoData);
    assert_eq!(shown(Some(&index), "Nginx", Some("1.25.3")), known);
    assert_eq!(
        shown(Some(&index), "Microsoft IIS", Some("10.0")),
        Lookup::NotLookedUp
    );
    assert_eq!(shown(None, "Cloudflare", None), Lookup::NotLookedUp);
    assert_eq!(shown(Some(&index), "Nginx", None), Lookup::NoVersion);
    for vague in ["1", "1.25", "1.25.3RC1", "1.25.*", "x", ""] {
        assert_eq!(
            shown(Some(&index), "Nginx", Some(vague)),
            Lookup::TooVague,
            "{vague}"
        );
    }
    // Two numbers are a whole version of these.
    assert_eq!(shown(Some(&index), "WordPress", Some("6.4")), known);
    assert_eq!(shown(Some(&index), "Jenkins", Some("2.441")), known);
    // An index from before the product was in the table.
    index.products.remove("Nginx");
    assert_eq!(
        shown(Some(&index), "Nginx", Some("1.25.3")),
        Lookup::NotLookedUp
    );
    let texts: std::collections::HashSet<String> = [
        known,
        Lookup::NoData,
        Lookup::NotLookedUp,
        Lookup::NoVersion,
        Lookup::TooVague,
    ]
    .iter()
    .map(|l| l.text(Some(&index)))
    .collect();
    assert_eq!(texts.len(), 5);
}

#[test]
fn versions_are_ordered_by_their_numbers() {
    let holds = |span: &str, v: &str| spans_of(span).unwrap().iter().any(|s| s.holds(&version(v)));
    assert!(holds("< 1.10.0", "1.9.9") && !holds("< 1.9.0", "1.10.0"));
    assert!(holds("= 2.4", "2.4.0"));
    // The release comes after its pre-releases.
    assert!(!holds("< 9.0.0-rc1", "9.0.0") && holds(">= 9.0.0-rc1", "9.0.0"));
    // Written and read again, as the index does.
    for text in ["1.2.3", "8.1.*", "9.0.0-pre"] {
        assert_eq!(String::from(version(text)), text);
    }
}

use version::spans_of;

// ------------------------------------------------------------- the archive

/// A zip of `files`; the sizes stand before each entry, or after it.
fn zip(files: &[(&str, Vec<u8>)], after: bool, pack: bool) -> Vec<u8> {
    use std::io::Write as _;
    let mut out = Vec::new();
    let mut list = Vec::new();
    for (name, bytes) in files {
        let mut crc = flate2::Crc::new();
        crc.update(bytes);
        let packed = if pack {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            e.write_all(bytes).unwrap();
            e.finish().unwrap()
        } else {
            bytes.clone()
        };
        let sizes: Vec<u8> = [crc.sum(), packed.len() as u32, bytes.len() as u32]
            .iter()
            .flat_map(|n| n.to_le_bytes())
            .collect();
        let mut head = vec![
            20,
            0,
            if after { 8 } else { 0 },
            0,
            if pack { 8 } else { 0 },
            0,
            0,
            0,
            0,
            0,
        ];
        head.extend(if after { vec![0; 12] } else { sizes.clone() });
        head.extend((name.len() as u16).to_le_bytes());
        head.extend([0, 0]);
        out.extend(b"PK\x03\x04");
        out.extend(&head);
        out.extend(name.as_bytes());
        out.extend(packed);
        if after {
            out.extend(b"PK\x07\x08");
            out.extend(sizes);
        }
        list.extend(b"PK\x01\x02");
        list.extend([0; 42]);
    }
    out.extend(list);
    out.extend(b"PK\x05\x06");
    out.extend([0; 18]);
    out
}

/// The CVE List as it is published, with two made-up records.
fn list() -> Vec<u8> {
    let record = |id: &str, product: &str, below: &str| {
        format!(
            r#"{{"cveMetadata":{{"cveId":"{id}","state":"PUBLISHED"}},"containers":{{"cna":{{"affected":[{{"vendor":"nginx","product":"{product}","versions":[{{"version":"0","lessThan":"{below}","status":"affected","versionType":"semver"}}]}}]}}}}}}"#
        )
        .into_bytes()
    };
    let inner = zip(
        &[
            ("cves/", Vec::new()),
            (
                "cves/delta.json",
                br#"{"fetchTime":"2099-01-02T00:00:12.5Z","new":[]}"#.to_vec(),
            ),
            (
                "cves/2099/0xxx/CVE-2099-0009.json",
                record("CVE-2099-0009", "nginx", "1.5.0"),
            ),
            (
                "cves/2099/0xxx/CVE-2099-0010.json",
                record("CVE-2099-0010", "nginx", "1.6.0"),
            ),
            (
                "cves/2099/0xxx/CVE-2099-0011.json",
                record("CVE-2099-0011", "other", "9.9.9"),
            ),
            (
                "cves/2099/0xxx/CVE-2099-0012.json",
                b"{\"product\":\"nginx\"".to_vec(),
            ),
        ],
        false,
        true,
    );
    zip(&[("cves.zip", inner)], true, true)
}

#[test]
fn the_published_archive_and_the_zip_in_it_are_read() {
    let job = Job::default();
    let outer = Index::build(&list()[..], &job).unwrap();
    assert_eq!(
        (outer.records(), outer.date()),
        (4, Some("2099-01-02T00:00:12.5Z"))
    );
    // The newest first.
    let cves = |v| lookup(Some(&outer), "Nginx", Some(v));
    let ids = |ids: &[&str]| Lookup::Known(ids.iter().map(|s| s.to_string()).collect());
    assert_eq!(cves("1.4.0"), ids(&["CVE-2099-0010", "CVE-2099-0009"]));
    assert_eq!(cves("1.5.0"), ids(&["CVE-2099-0010"]));
    assert_eq!(cves("1.6.0"), ids(&[]));
    assert!(job.progress().contains("4 records"), "{}", job.progress());

    // Unpacked once, and entries that are not compressed.
    let mut inner = Vec::new();
    archive::walk(&mut &list()[..], &mut |_, _| Ok(())).unwrap();
    let files = [("cves/CVE-2099-0009.json", br#"{"cveMetadata":{"cveId":"CVE-2099-0009"},"containers":{"cna":{"affected":[{"vendor":"nginx","product":"nginx","versions":[{"version":"1.5.0","status":"affected"}]}]}}}"#.to_vec())];
    inner.extend(zip(&files, false, false));
    let index = Index::build(&inner[..], &Job::default()).unwrap();
    assert_eq!((index.records(), index.date()), (1, None));
    assert_eq!(index.age_text(), "data of an unknown date");

    // The licence goes with the copy, also through the file.
    let dir = std::env::temp_dir().join(format!("wp-cve-{:08x}", rand::random::<u32>()));
    let path = dir.join("sub").join("index.json");
    write(&outer, &path).unwrap();
    assert_eq!(read::<Index>(&path).unwrap(), outer);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(COPYRIGHT) && text.contains("this license in any such copy"));
    std::fs::write(&path, text.replace("\"format\":1", "\"format\":7")).unwrap();
    assert!(matches!(read::<Index>(&path), Err(IndexError::Format)));
    std::fs::write(&path, &text[..text.len() / 2]).unwrap();
    assert!(matches!(read::<Index>(&path), Err(IndexError::Json(_))));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Wherever it is cut or damaged, a part of the list is not taken for all.
#[test]
fn a_damaged_or_cut_off_archive_gives_no_index() {
    let whole = list();
    let end = whole.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    for len in 0..end {
        let built = Index::build(&whole[..len], &Job::default());
        let Err(UpdateError::Archive(e)) = built else {
            panic!("cut at {len}: {built:?}")
        };
        assert!(matches!(e, ArchiveError::Damaged(_)), "cut at {len}: {e}");
    }
    let mut wrong = 0;
    for at in 0..end {
        let mut damaged = whole.clone();
        damaged[at] ^= 0x55;
        // A byte that says nothing (a time, a name) may change unseen; the
        // records may not.
        match Index::build(&damaged[..], &Job::default()) {
            Err(_) => wrong += 1,
            Ok(index) => assert_eq!(
                index.products,
                Index::build(&whole[..], &Job::default()).unwrap().products
            ),
        }
    }
    assert!(wrong * 10 > end * 8, "{wrong} of {end}");
    // Something else altogether.
    assert!(Index::build(&b"<html>not found</html>"[..], &Job::default()).is_err());
    let other = zip(&[("readme.txt", b"hello".to_vec())], false, true);
    let e = Index::build(&other[..], &Job::default()).unwrap_err();
    assert!(
        matches!(e, UpdateError::NotTheList { records: 0, .. }),
        "{e}"
    );
}

#[test]
fn a_stopped_update_ends_and_leaves_nothing() {
    // Before it begins, and while it reads.
    let job = Job::default();
    job.stop();
    assert!(matches!(
        Index::build(&list()[..], &job),
        Err(UpdateError::Stopped)
    ));
    struct StopsAfter<'a>(&'a [u8], &'a Job);
    impl Read for StopsAfter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.1.stop();
            let n = buf.len().min(16);
            self.0.read(&mut buf[..n])
        }
    }
    let job = Job::default();
    let list = list();
    let stopped = Index::build(StopsAfter(&list, &job), &job);
    assert!(matches!(stopped, Err(UpdateError::Stopped)), "{stopped:?}");
    // By the flag of whoever asked for it.
    let job = Job::default();
    let flag = AtomicBool::new(false);
    stopped_by(Some(&flag), &job, || {
        flag.store(true, Ordering::SeqCst);
        let began = Instant::now();
        while !job.is_stopped() && began.elapsed().as_secs() < 20 {
            std::thread::yield_now();
        }
    });
    assert!(job.is_stopped());
}

/// The download without a network: a stand-in for curl.
#[cfg(unix)]
#[test]
fn yesterdays_archive_is_taken_when_todays_is_not_there() {
    let dir = std::env::temp_dir().join(format!("wp-cve-dl-{:08x}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("list.zip");
    std::fs::write(&file, list()).unwrap();
    let shell = |script: String| {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", &script]);
        curl::Stream::of(cmd)
    };
    let missing =
        || shell("echo 'curl: (22) The requested URL returned error: 404' >&2; exit 22".into());
    let whole = || shell(format!("cat '{}'", file.display()));
    let job = Job::default();
    let index = downloaded(&job, |days| if days == 0 { missing() } else { whole() }).unwrap();
    assert_eq!(index.records(), 4);
    let e = downloaded(&Job::default(), |_| missing()).unwrap_err();
    assert!(e.to_string().contains("404"), "{e}");
    // Cut off by the network: what curl says, not "damaged".
    let cut = || {
        shell(format!(
            "head -c 300 '{}'; echo 'curl: (18) transfer closed' >&2; exit 18",
            file.display()
        ))
    };
    let e = downloaded(&Job::default(), |_| cut()).unwrap_err();
    assert!(e.to_string().contains("transfer closed"), "{e}");
    // One that stands still ends when it is stopped.
    let job = Job::default();
    let began = Instant::now();
    std::thread::scope(|s| {
        s.spawn(|| {
            while job.download.lock().is_none() && began.elapsed().as_secs() < 20 {
                std::thread::yield_now();
            }
            job.stop();
        });
        let e = downloaded(&job, |_| shell("printf PK; exec sleep 60".into())).unwrap_err();
        assert!(matches!(e, UpdateError::Stopped), "{e}");
    });
    assert!(began.elapsed().as_secs() < 30);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_address_has_the_day() {
    // 2026-12-25 00:00:05 UTC.
    let now = 1_798_156_805;
    assert!(
        address(now, 0).ends_with("/cve_2026-12-25_0000Z/2026-12-25_all_CVEs_at_midnight.zip.zip"),
        "{}",
        address(now, 0)
    );
    assert!(address(now, 1).contains("/cve_2026-12-24_0000Z/2026-12-24_all"));
}

/// Every product in the table, by what a site of it shows. The last three
/// show too little, or nothing: only `cve-list lookup` answers for them.
#[test]
fn a_site_of_each_product_can_be_looked_up() {
    let index = Index::empty();
    let shows = |tech: &str| match tech {
        "Nginx" => ("Server: nginx/1.25.3", ""),
        "Apache HTTP Server" => ("Server: Apache/2.4.58 (Unix)", ""),
        "OpenResty" => ("Server: openresty/1.25.3.1", ""),
        "Gunicorn" => ("Server: gunicorn/20.1.0", ""),
        "Jetty" => ("Server: Jetty(9.4.51.v20230217)", ""),
        "Apache Tomcat" => ("", "<h3>Apache Tomcat/9.0.97</h3>"),
        "Werkzeug" => ("Server: Werkzeug/3.0.1 Python/3.11.4", ""),
        "Squid" => ("Via: 1.1 proxy.test (squid/5.7)", ""),
        "PHP" => ("X-Powered-By: PHP/8.1.2-1ubuntu2.14", ""),
        "Next.js" => ("X-Powered-By: Next.js 9.3.0", ""),
        "Phusion Passenger" => ("X-Powered-By: Phusion Passenger(R) 6.0.18", ""),
        "WordPress" => ("", r#"<meta name="generator" content="WordPress 6.4.2" />"#),
        "Hugo" => ("", r#"<meta name="generator" content="Hugo 0.111.3">"#),
        "Gatsby" => ("", r#"<meta name="generator" content="Gatsby 5.12.4"/>"#),
        "Jenkins" => ("X-Jenkins: 2.441", ""),
        "Drupal" => ("X-Generator: Drupal 10 (https://www.drupal.org)", ""),
        "Ghost" => ("", r#"<meta name="generator" content="Ghost 5.82">"#),
        "Joomla" => (
            "",
            r#"<meta name="generator" content="Joomla! - Open Source Content Management">"#,
        ),
        other => panic!("what does a site of {other} show?"),
    };
    for p in PRODUCTS {
        let (header, body) = shows(p.tech);
        let resp = format!("HTTP/1.1 200 OK\r\nX-A: b\r\n{header}\r\n\r\n{body}");
        let found = crate::tech_detect::versions(resp.as_bytes(), |name| name == p.tech);
        let version = found.first().map(|s| s.version.as_str());
        let expected = match p.tech {
            "Drupal" | "Ghost" => Lookup::TooVague,
            "Joomla" => Lookup::NoVersion,
            _ => Lookup::Known(Vec::new()),
        };
        let got = lookup(Some(&index), p.tech, version);
        assert_eq!(got, expected, "{} {found:?}", p.tech);
        for (vendor, name) in p.names {
            assert_eq!(
                (products::plain(vendor), products::plain(name)),
                (vendor.to_string(), name.to_string())
            );
            assert_eq!(products::of(vendor, name).unwrap().tech, p.tech);
        }
    }
}

/// What the list cannot answer is said beside an empty answer.
#[test]
fn records_that_name_no_product_are_counted_and_said() {
    let none = br#"{"cveMetadata":{"cveId":"CVE-2099-0001","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}]}}}"#;
    let some = br#"{"cveMetadata":{"cveId":"CVE-2099-0002","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"nginx","product":"nginx","versions":[{"version":"1.5.0","status":"affected"}]}]}}}"#;
    let bad = br#"{"cveMetadata":{"cveId":"CVE-2099-0003"},"containers":{"cna":{"affected":[{"product":"nginx","versions":7}]}}}"#;
    let files = [
        ("CVE-2099-0001.json", none.to_vec()),
        ("CVE-2099-0002.json", some.to_vec()),
        ("CVE-2099-0003.json", bad.to_vec()),
    ];
    let index = Index::build(&zip(&files, false, true)[..], &Job::default()).unwrap();
    let counts = (index.records(), index.unnamed(), index.unreadable());
    assert_eq!(counts, (3, 1, 1));
    let empty = lookup(Some(&index), "Nginx", Some("1.6.0"));
    let said = empty.text(Some(&index));
    assert!(
        said.starts_with("No record of the CVE List names this version"),
        "{said}"
    );
    assert!(said.contains("1 of its 3 records"), "{said}");
    assert_eq!(empty.json(Some(&index))["records_without_a_product"], 1);
    assert!(
        index.summary().contains("1 could not be read"),
        "{}",
        index.summary()
    );
}

/// A crafted archive ends at the limit, whatever its entries say.
#[test]
fn an_archive_that_unpacks_to_too_much_is_refused() {
    let files = [("a", vec![0; 5_000]), ("b", vec![0; 5_000])];
    let whole = zip(&files, true, true);
    let read = |most| archive::walk_up_to(&mut &whole[..], &mut |_, _| Ok(()), most);
    assert!(read(10_001).is_ok());
    assert!(matches!(read(9_000), Err(ArchiveError::Form(_))));
    assert!(matches!(read(4_000), Err(ArchiveError::Form(_))));
}

/// CISA's list with made-up entries.
fn exploited_list(count: usize) -> Vec<u8> {
    let entry = |cve: &str, day: &str| serde_json::json!({"cveID": cve, "vendorProject": "F5", "product": "NGINX", "dateAdded": day, "knownRansomwareCampaignUse": "Unknown"});
    serde_json::to_vec_pretty(&serde_json::json!({
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2099.01.02",
        "dateReleased": "2099-01-02T17:48:01.4745Z",
        "count": count,
        "vulnerabilities": [
            entry("CVE-2098-0002", "2099-01-01"),
            entry("CVE-2098-0009", "<b>soon</b>"),
            entry("CVE-2098-<i>", "2099-01-01"),
        ],
    }))
    .unwrap()
}

#[test]
fn an_exploited_cve_is_marked_and_comes_first() {
    let mut index = Index::empty();
    let entry = record::read(br#"{"cveMetadata":{"cveId":"CVE-2098-0002","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"F5","product":"NGINX Open Source","versions":[{"version":"1.0.0","lessThan":"1.25.4","status":"affected","versionType":"semver"}]}]}}}"#);
    let mut found = entry.unwrap().unwrap();
    for id in ["CVE-2098-0002", "CVE-2099-0003", "CVE-2099-0001"] {
        found.id = id.into();
        index.add(record::Found {
            id: found.id.clone(),
            products: found.products.clone(),
            not_understood: Default::default(),
        });
    }
    let look = |index: &Index| lookup(Some(index), "Nginx", Some("1.25.3"));

    // Without the list nothing is said of it: null, not "none".
    let found = look(&index);
    let ids = |l: &Lookup| match l {
        Lookup::Known(ids) => ids.join(" "),
        _ => panic!("{l:?}"),
    };
    assert_eq!(ids(&found), "CVE-2099-0003 CVE-2099-0001 CVE-2098-0002");
    assert!(!found.text(Some(&index)).contains("CISA"));
    assert_eq!(
        found.json(Some(&index))["exploited"],
        serde_json::Value::Null
    );

    let list = Exploited::parse(&exploited_list(3)).unwrap();
    let index = index.with_exploited(Some(Arc::new(list)));
    let found = look(&index);
    assert_eq!(ids(&found), "CVE-2098-0002 CVE-2099-0003 CVE-2099-0001");
    let text = found.text(Some(&index));
    assert!(
        text.contains("CISA's list of exploited CVEs (data of 2099-01-02"),
        "{text}"
    );
    assert!(text.ends_with("): CVE-2098-0002"), "{text}");
    let json = found.json(Some(&index));
    assert_eq!(
        json["exploited"],
        serde_json::json!({"CVE-2098-0002": "2099-01-01"})
    );
    assert_eq!(json["exploited_list_date"], "2099-01-02T17:48:01.4745Z");
    // It is not kept in the index's own file.
    assert!(
        !serde_json::to_string(&index)
            .unwrap()
            .contains("2099-01-01")
    );
    // None of them on it.
    let none = Lookup::Known(vec!["CVE-2099-0001".into()]);
    assert!(none.text(Some(&index)).ends_with("): none"));
    assert_eq!(none.json(Some(&index))["exploited"], serde_json::json!({}));
}

#[test]
fn cisas_list_is_read_whole_or_not_at_all() {
    let list = Exploited::parse(&exploited_list(3)).unwrap();
    assert_eq!(list.count(), 2);
    assert_eq!(list.since("CVE-2098-0002"), Some("2099-01-01"));
    // Only a date is shown, and only the number of a CVE is taken.
    assert_eq!(list.since("CVE-2098-0009"), Some(""));
    assert!(list.summary().contains("1 entries could not be read"));
    let whole = exploited_list(3);
    let refused = |json: &[u8]| match Exploited::parse(json) {
        Err(UpdateError::NotExploited(why)) => why,
        other => panic!("{other:?}"),
    };
    assert!(refused(&exploited_list(4)).contains("3 entries and says 4"));
    refused(&whole[..whole.len() / 2]);
    refused(br#"{"count": 0, "vulnerabilities": []}"#);
    refused(b"{}");
    refused(b"");
}

/// One field and one command take either file: what is in it decides.
#[test]
fn a_file_is_known_by_what_is_in_it() {
    let dir = std::env::temp_dir().join(format!("wp-kev-{:08x}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("data");
    let from = |bytes: &[u8]| {
        std::fs::write(&file, bytes).unwrap();
        from_source(&Source::File(file.clone()), &Job::default())
    };
    assert!(matches!(from(&list()), Ok(Data::List(_))));
    let json = exploited_list(3);
    let marked = [b"\xEF\xBB\xBF\n".as_slice(), &json].concat();
    assert!(matches!(from(&json), Ok(Data::Exploited(_))));
    assert!(matches!(from(&marked), Ok(Data::Exploited(_))));
    assert!(matches!(from(b""), Err(UpdateError::Archive(_))));

    let list = Exploited::parse(&json).unwrap();
    write(&list, &file).unwrap();
    assert_eq!(read::<Exploited>(&file).unwrap(), list);
    // A file that changes is read again; one that is damaged says what it is.
    let mut held = Held::<Exploited>::NEW;
    assert!(held.look(&file) && !held.look(&file));
    assert_eq!(*held.answer().unwrap(), list);
    std::fs::remove_file(&file).unwrap();
    assert!(held.look(&file));
    assert!(matches!(held.answer(), Err(None)));
    std::fs::write(&file, "{").unwrap();
    assert!(held.look(&file));
    let problem = held.answer().unwrap_err().unwrap();
    assert!(
        problem.starts_with("CISA's list of exploited CVEs cannot be used"),
        "{problem}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_failed_download_of_cisas_list_says_why() {
    let shell = |script: &str| {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", script]);
        curl::Stream::of(cmd).unwrap()
    };
    let get = |script| downloaded_exploited(&Job::default(), shell(script));
    let e =
        get("echo 'curl: (22) The requested URL returned error: 403' >&2; exit 22").unwrap_err();
    assert!(e.to_string().contains("403"), "{e}");
    let e = get("echo '<html>'").unwrap_err();
    assert!(matches!(e, UpdateError::NotExploited(_)), "{e}");
    let job = Job::default();
    job.stop();
    let e = downloaded_exploited(&job, shell("exec sleep 60")).unwrap_err();
    assert!(matches!(e, UpdateError::Stopped), "{e}");
}
