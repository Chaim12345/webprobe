//! Software version with known vulnerabilities (#2090): a version that a
//! response names, looked up in the CVE List the user downloaded
//! (`webprobe_engine_base::cve_list`). One of WebProbe's own checks; without the
//! list it does nothing.

use super::passive_checks::PassiveCtx;
use super::*;
use webprobe_engine_base::cve_list::{self, Index, Lookup, products};
use webprobe_engine_base::tech_detect;

pub const CH_KNOWN_CVES: CheckDef = CheckDef {
    id: "passive.known-vulnerabilities",
    name: KNOWN_CVES,
    sev: "low",
    confidence: "Tentative",
};

/// The most CVEs an issue lists.
const LISTED: usize = 50;

/// Those that correct a fault and leave the version as it was.
const DISTRIBUTIONS: [&str; 12] = [
    "Debian",
    "Ubuntu",
    "Red Hat",
    "RHEL",
    "CentOS",
    "Rocky",
    "AlmaLinux",
    "Fedora",
    "SUSE",
    "Amazon Linux",
    "Oracle Linux",
    "Alpine",
];

pub fn run(cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    if let Ok(index) = cve_list::installed() {
        run_with(&index, cx, v);
    }
}

pub fn run_with(index: &Index, cx: &PassiveCtx, v: &mut Vec<ScanIssue>) {
    for shown in tech_detect::versions(cx.resp, |name| products::product(name).is_some()) {
        let (name, version) = (shown.name, shown.version.as_str());
        let Lookup::Known(cves) = cve_list::lookup(Some(index), name, Some(version)) else {
            continue;
        };
        if cves.is_empty() {
            continue;
        }
        let mut issue = mk_check(CH_KNOWN_CVES, cx.e, detail(index, &shown, &cves));
        // One for each product and version of a host (`ORIGIN_SCOPED`).
        issue.ident = format!("{name} {version}");
        v.push(issue);
    }
}

fn detail(index: &Index, shown: &tech_detect::Shown, cves: &[String]) -> String {
    let (listed, more) = cve_list::shorten(cves, LISTED);
    let list: String = listed
        .iter()
        .map(|id| {
            let since = index.exploited().and_then(|e| e.since(id));
            let mark = match since {
                Some("") => " (<b>exploited</b>)".to_string(),
                Some(day) => format!(" (<b>exploited</b>, on CISA's list since {day})"),
                None => String::new(),
            };
            format!("<li>{}{mark}</li>", util::html_encode(id))
        })
        .collect();
    let more = if more.is_empty() {
        more
    } else {
        format!("<p>{more}.</p>", more = more.trim_start())
    };
    let exploited = exploited_text(index, cves);
    let evidence = shown.evidence.to_lowercase();
    // "PHP/7.3.31-1~deb10u1" names one too.
    static BUILD: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(deb|\.el|ubuntu)\d").expect("distribution build")
    });
    let build = BUILD.captures(&evidence).map(|c| match &c[1] {
        "deb" => "Debian",
        ".el" => "Red Hat",
        _ => "Ubuntu",
    });
    let by_name = (DISTRIBUTIONS.iter()).find(|d| evidence.contains(&d.to_lowercase()));
    let named = by_name.copied().or(build);
    let patched = match named {
        Some(d) => format!(
            "The response names {d}, which corrects faults without changing the version shown: some or all of these may be fixed on this server."
        ),
        None => "A Linux distribution may have corrected some of these without changing the version shown.".to_string(),
    };
    format!(
        "The response names <b>{} {}</b>:<ul><li>{}</li></ul>{} name this version as affected:<ul>{list}</ul>{more}{exploited}<p>{patched} Whether a fault can be reached also depends on how the software is set up. Nothing was tested.</p><p>Source: {} ({}). {}. The terms of use are shown under Settings &gt; Tasks and by <code>webprobe-headless cve-list licence</code>.</p>",
        util::html_encode(shown.name),
        util::html_encode(&shown.version),
        util::html_encode(&shown.evidence),
        webprobe_support::util::plurals(format!("{} record(s) of the CVE List", cves.len())),
        cve_list::SOURCE,
        index.age_text(),
        cve_list::COPYRIGHT,
    )
}

/// What CISA's list says of them all, when the user has it.
fn exploited_text(index: &Index, cves: &[String]) -> String {
    let (Some(list), Some(among)) = (index.exploited(), index.exploited_among(cves)) else {
        return String::new();
    };
    let said = match among.len() {
        0 => "None of them is on CISA's list of CVEs known to be exploited, which does not mean that none is.".to_string(),
        1 => "One of them is on CISA's list of CVEs known to be exploited.".to_string(),
        n => format!("{n} of them are on CISA's list of CVEs known to be exploited."),
    };
    format!(
        "<p>{said} Source: {} ({}).</p>",
        cve_list::exploited::SOURCE,
        list.age_text()
    )
}

/// Why the check reports nothing, for the list of checks.
pub(super) fn check_note(id: &str) -> Option<String> {
    if id != CH_KNOWN_CVES.id {
        return None;
    }
    match cve_list::installed() {
        Ok(_) => None,
        Err(Some(problem)) => Some(problem),
        Err(None) => Some(
            "The CVE List is not downloaded, so no version is looked up. Get it under Settings > Tasks or with webprobe-headless cve-list update."
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::HistEntry;

    /// An index with made-up records, as its file has them.
    fn index() -> Index {
        let below = |version: &str| {
            serde_json::json!([{"default": "Unknown", "entries": [
                {"status": "Affected", "span": {"Range": {"from": null, "to": {"Below": version}}}}
            ]}])
        };
        let many: Vec<serde_json::Value> = (1..=60)
            .map(|n| serde_json::json!({"id": format!("CVE-2099-{n:04}"), "affected": below("8.1.0")}))
            .collect();
        serde_json::from_value(serde_json::json!({
            "format": 1, "source": "", "notice": "", "date": "2099-01-02T00:00:00Z", "records": 1,
            "products": {
                "Nginx": {"cves": [{"id": "CVE-2099-0001", "affected": below("1.25.4")}]},
                "PHP": {"cves": many},
            },
        }))
        .unwrap()
    }

    fn found(path: &str, headers: &str) -> Vec<ScanIssue> {
        found_with(&index(), path, headers)
    }

    fn found_with(index: &Index, path: &str, headers: &str) -> Vec<ScanIssue> {
        let e = HistEntry {
            host: "app.test".into(),
            port: 80,
            path: path.into(),
            req_raw: b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n".to_vec().into(),
            resp_raw: Some(
                format!("HTTP/1.1 200 OK\r\n{headers}\r\n<p>x</p>")
                    .into_bytes()
                    .into(),
            ),
            ..Default::default()
        };
        let resp = e.resp_raw.as_ref().unwrap();
        let cx = PassiveCtx::new(&e, resp, None, &|_| true);
        let mut v = Vec::new();
        run_with(index, &cx, &mut v);
        v
    }

    #[test]
    fn a_version_that_records_name_is_one_tentative_issue() {
        let v = found(
            "/a",
            "Server: nginx/1.25.3 (Ubuntu)\r\nX-Powered-By: PHP/8.0.1\r\n",
        );
        assert_eq!(v.len(), 2);
        let idents: Vec<&str> = v.iter().map(|i| i.ident.as_str()).collect();
        assert_eq!(idents, ["Nginx 1.25.3", "PHP 8.0.1"]);
        assert!(
            v.iter()
                .all(|i| i.confidence == "Tentative" && i.name == KNOWN_CVES)
        );
        for said in [
            "CVE-2099-0001",
            "1 record of",
            "nginx/1.25.3 (Ubuntu)",
            "names Ubuntu",
            "data of 2099-01-02",
            "Nothing was tested",
            cve_list::COPYRIGHT,
        ] {
            assert!(v[0].detail.contains(said), "{said} in {}", v[0].detail);
        }
        // A long list is cut and says so, the newest first.
        assert!(v[1].detail.contains("CVE-2099-0060") && v[1].detail.contains("and 10 more"));
        assert!(!v[1].detail.contains("CVE-2099-0010<") && !v[1].detail.contains("names Ubuntu"));
        // The same server at another address is the same issue.
        let other = found("/b", "Server: nginx/1.25.3 (Ubuntu)\r\n");
        assert_eq!(passive_merge_key(&v[0]), passive_merge_key(&other[0]));
    }

    /// With CISA's list, a CVE on it is marked and comes before the cut.
    #[test]
    fn an_exploited_cve_is_marked() {
        let list = br#"{"dateReleased": "2099-01-03T00:00:00Z", "count": 1, "vulnerabilities": [{"cveID": "CVE-2099-0002", "dateAdded": "2099-01-01"}]}"#;
        let list = cve_list::Exploited::parse(list).unwrap();
        let index = index().with_exploited(Some(std::sync::Arc::new(list)));
        let v = found_with(
            &index,
            "/",
            "Server: nginx/1.25.3\r\nX-Powered-By: PHP/8.0.1\r\n",
        );
        assert!(v[0].detail.contains("None of them is on CISA's list"));
        for said in [
            "<ul><li>CVE-2099-0002 (<b>exploited</b>, on CISA's list since 2099-01-01)</li>",
            "One of them is on CISA's list",
            "CC0 1.0 (data of 2099-01-03",
        ] {
            assert!(v[1].detail.contains(said), "{said} in {}", v[1].detail);
        }
        // Without it, nothing is said of it.
        let v = found("/", "Server: nginx/1.25.3\r\n");
        assert!(!v[0].detail.contains("CISA"));
    }

    #[test]
    fn a_distribution_is_known_by_its_builds_too() {
        for (banner, name) in [
            ("PHP/7.3.31-1~deb10u1", "Debian"),
            ("PHP/7.4.3-4ubuntu2.19", "Ubuntu"),
            ("PHP/7.4.33-1.el8", "Red Hat"),
        ] {
            let v = found("/", &format!("X-Powered-By: {banner}\r\n"));
            assert!(
                v[0].detail.contains(&format!("names {name}")),
                "{}",
                v[0].detail
            );
        }
        let v = found("/", "X-Powered-By: PHP/7.3.31\r\n");
        assert!(v[0].detail.contains("A Linux distribution may"));
    }

    #[test]
    fn a_fixed_a_vague_or_a_missing_version_is_no_issue() {
        for headers in [
            "Server: nginx/1.25.4\r\n",
            "Server: nginx/1.25\r\n",
            "Server: nginx\r\n",
            "Server: Microsoft-IIS/10.0\r\n",
            "X-Powered-By: PHP/8.0.0RC1\r\n",
            "",
        ] {
            assert_eq!(found("/", headers).len(), 0, "{headers}");
        }
    }

    /// WebProbe's own: hidden without the extra checks, and without the list
    /// it says why it finds nothing.
    #[test]
    fn it_is_an_extra_check_that_needs_the_list() {
        assert!((CHECKS.is_extra_work)(CH_KNOWN_CVES.id));
        assert!(!(CHECKS.is_extra_work)("passive.ssn-disclosed"));
        let v = found("/", "Server: nginx/1.25.3\r\n");
        assert!(!burp_visible(&v[0]));
        let note = (CHECKS.check_note)(CH_KNOWN_CVES.id).unwrap();
        assert!(note.contains("not downloaded"), "{note}");
    }
}
