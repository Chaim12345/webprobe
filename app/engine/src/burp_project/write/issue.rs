//! Scanner issues: on their path in the site map, and in the Dashboard's list
//! of issue activity.

use std::collections::HashMap;

use webprobe_support::hist::HistEntry;
use webprobe_support::issues::{KB_ISSUE_TYPES, ScanIssue, issue_type_id};

use super::site::{Site, bare_path, spread};
use super::{
    BurpExportError, Context, ExportReport, MAX_MESSAGE, Target, Traffic, digest, exchange, int,
    long, protocol, ptr, sent_time,
};

/// The type of an issue an extension raised, which has its own name. Burp's
/// types for its other generated issues follow it.
const EXTENSION_TYPE: u64 = 0x0800_0000;
// Keys of an issue's own texts.
const NAME: u64 = 0x0f;
const DETAIL: u64 = 0x26;
const REMEDIATION: u64 = 0x27;
/// How [`webprobe_support::issues::untrusted_detail`] joins the two texts.
const REMEDIATION_MARK: &str = "<p><b>Remediation:</b> ";
/// The Dashboard's code for "issue found".
const FOUND: u8 = 1;

/// Host, port and TLS of an issue.
pub(super) type Service = (String, u16, bool);

/// What makes two issues the same one.
pub(in crate::burp_project) fn issue_key(type_id: u64, name: &str, host: &str, path: &str) -> u64 {
    digest(&[
        b"issue",
        &type_id.to_be_bytes(),
        name.as_bytes(),
        host.as_bytes(),
        bare_path(path).as_bytes(),
    ])
}

/// The services seen in traffic where issues are: by host and path, and by
/// host alone. An issue names only its host and path.
pub(super) struct Seen<'a>(HashMap<&'a str, SeenHost<'a>>);

/// A host with an issue: the service it was last seen under, and the paths
/// with an issue, each with the one it was last seen under.
#[derive(Default)]
struct SeenHost<'a> {
    service: Option<(u16, bool)>,
    paths: HashMap<&'a str, Option<(u16, bool)>>,
}

impl<'a> Seen<'a> {
    /// Of the traffic only what is where one of `issues` is: a long history
    /// has more hosts and paths than that.
    pub(super) fn by(issues: &[&'a ScanIssue], traffic: [Traffic<'_>; 2]) -> Self {
        let mut hosts: HashMap<&'a str, SeenHost<'a>> = HashMap::new();
        for issue in issues {
            let host = hosts.entry(issue.host.as_str()).or_default();
            host.paths.insert(bare_path(&issue.path), None);
        }
        for list in traffic {
            list.each(|_, e| {
                if let Some(host) = hosts.get_mut(e.host()) {
                    host.service = Some((e.port(), e.https()));
                    if let Some(path) = host.paths.get_mut(bare_path(e.path())) {
                        *path = host.service;
                    }
                }
            });
        }
        Seen(hosts)
    }

    /// The service an issue goes under, or why it cannot be written.
    pub(super) fn place(&self, issue: &ScanIssue) -> Result<Service, &'static str> {
        let too_large = |m: &[u8]| m.len() > MAX_MESSAGE;
        if issue
            .evidence
            .iter()
            .any(|e| too_large(&e.request) || e.response.as_ref().is_some_and(|r| too_large(r)))
        {
            return Err("issue with a message too large for Burp");
        }
        if !bare_path(&issue.path).starts_with('/') || issue.path.contains([';', '#']) {
            return Err("issue whose path has a ';' or '#', or is no path");
        }
        self.service_of(issue)
            .ok_or("issue on a host whose port and protocol are not known")
    }

    fn service_of(&self, issue: &ScanIssue) -> Option<Service> {
        if let Some(found) = issue.base_url.as_deref().and_then(service_of_url) {
            return Some(found);
        }
        let host = self.0.get(issue.host.as_str())?;
        let path = host.paths.get(bare_path(&issue.path)).copied().flatten();
        let (port, https) = path.or(host.service)?;
        Some((issue.host.clone(), port, https))
    }
}

fn service_of_url(url: &str) -> Option<Service> {
    let (https, rest) = match url.strip_prefix("https://") {
        Some(rest) => (true, rest),
        None => (false, url.strip_prefix("http://")?),
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
        _ => (authority, if https { 443 } else { 80 }),
    };
    let host = host.trim_matches(['[', ']']);
    (!host.is_empty()).then(|| (host.to_string(), port, https))
}

/// An issue's detail and remediation, which WebProbe keeps as one text.
fn split_detail(detail: &str) -> (&str, Option<&str>) {
    detail
        .rsplit_once(REMEDIATION_MARK)
        .and_then(|(detail, rest)| Some((detail, Some(rest.strip_suffix("</p>")?))))
        .unwrap_or((detail, None))
}

impl Target<'_> {
    /// Append `issues`; the keys of those written.
    pub(super) fn issues(
        &mut self,
        issues: &[&ScanIssue],
        seen: &Seen<'_>,
        site: &mut Site,
        context: &mut Context,
        report: &mut ExportReport,
    ) -> Result<Vec<u64>, BurpExportError> {
        let mut written = Vec::new();
        for issue in issues {
            let service = match seen.place(issue) {
                Ok(service) => service,
                Err(why) => {
                    report.leave_out(why);
                    continue;
                }
            };
            self.issue(issue, &service, site, context)?;
            report.issues += 1;
            written.push(issue_key(
                issue.type_id,
                &issue.name,
                &issue.host,
                &issue.path,
            ));
        }
        Ok(written)
    }

    fn issue(
        &mut self,
        issue: &ScanIssue,
        (host, port, https): &Service,
        site: &mut Site,
        context: &mut Context,
    ) -> Result<(), BurpExportError> {
        let evidence: Vec<HistEntry> = issue
            .evidence
            .iter()
            .map(|e| {
                let mut found = exchange(
                    (host, *port, *https),
                    e.request.to_vec(),
                    e.response.as_ref().map(|r| r.to_vec()),
                );
                found.ts = issue.ts;
                found
            })
            .collect();
        let place = HistEntry {
            host: host.clone(),
            port: *port,
            https: *https,
            ..Default::default()
        };
        let service = self.service(&place, context)?;
        let mut shown = Vec::new();
        for entry in &evidence {
            shown.push(self.evidence(entry, service)?);
        }
        let shown = self.new_list(&shown, 1)?;

        // Burp's own types bring their name and background text; the detail
        // given with one is shown in place of the one Burp would make.
        let known = match issue.type_id {
            0 => issue_type_id(&issue.name),
            id => id,
        };
        let known = Some(known).filter(|id| {
            *id > 0 && *id < EXTENSION_TYPE && KB_ISSUE_TYPES.iter().any(|(_, t)| t == id)
        });
        let (detail, remediation) = split_detail(&issue.detail);
        let texts = self.new_number_map()?;
        for (key, text) in [
            (NAME, known.is_none().then_some(issue.name.as_str())),
            (DETAIL, Some(detail)),
            (REMEDIATION, remediation),
        ] {
            if let Some(text) = text.filter(|t| !t.is_empty()) {
                let at = self.new_string_at(text)?;
                self.set_put(texts, spread(key as i32), key, at)?;
            }
        }
        let severity: u8 = match issue.sev.as_str() {
            "high" => 4,
            "medium" => 3,
            "low" => 2,
            _ => 1,
        };
        let confidence: u8 = match issue.confidence.as_str() {
            "Certain" => 3,
            "Tentative" => 1,
            _ => 2,
        };
        let path = bare_path(&issue.path);
        let serial = (rand::random::<u64>() >> 1).cast_signed();
        let fields = [
            (0, long(serial)),
            (1, ptr(service)),
            (2, self.new_bytes(path.as_bytes())?),
            (3, self.new_string(path)?),
            (4, ptr(0)),
            (5, ptr(0)),
            (6, vec![severity]),
            (7, vec![confidence]),
            // What the user set: -1 is a false positive.
            (8, vec![if issue.false_positive { 0xff } else { 0 }]),
            (9, vec![0]),
            (10, int(0)),
            (11, vec![0]),
            (12, ptr(shown)),
            (13, ptr(0)),
            (14, ptr(0)),
            (15, int(known.unwrap_or(EXTENSION_TYPE) as i32)),
            (16, ptr(texts)),
            (17, vec![0]),
        ];
        let at = self.new_record(0, &fields)?;

        let first = evidence.first().unwrap_or(&place);
        let node = self.issue_node(site, path, first, context)?;
        let record = self.record(node)?;
        let holder = self.child(&record, 35)?;
        let list = self.pointer(&holder, 0)?;
        self.plain_append(list, at)?;
        let severity = if issue.false_positive { 7 } else { severity };
        self.flag(site, node, 0, Some((severity, confidence)))?;
        self.activity(issue, at, context)
    }

    /// One exchange as an issue's evidence.
    fn evidence(&mut self, entry: &HistEntry, service: u64) -> Result<u64, BurpExportError> {
        let url = self.new_url(service, entry.path.as_bytes())?;
        let response = entry.resp_raw.as_deref();
        let status: u16 = entry.status.parse().unwrap_or(0);
        let marks = [self.new_list(&[], 0)?, self.new_list(&[], 0)?];
        let fields = [
            (0, ptr(service)),
            (1, ptr(url)),
            (2, self.new_bytes(&entry.req_raw)?),
            (
                3,
                match response {
                    Some(response) => self.new_bytes(response)?,
                    None => ptr(0),
                },
            ),
            (4, ptr(marks[0])),
            (5, ptr(marks[1])),
            (6, status.to_be_bytes().to_vec()),
            (7, int(response.map_or(0, |r| r.len() as i32))),
            (8, long(sent_time(entry))),
            (9, vec![0]),
            (10, ptr(0)),
            (11, vec![protocol(&entry.req_raw)]),
            (12, ptr(0)),
            (13, vec![0]),
        ];
        let message = self.new_record(0, &fields)?;
        self.new_record(1, &[(32, ptr(0)), (33, ptr(message))])
    }

    /// The Dashboard's row for the issue. Burp numbers the rows from 0 and
    /// makes none itself for an issue it finds in the site map.
    fn activity(
        &mut self,
        issue: &ScanIssue,
        at: u64,
        context: &Context,
    ) -> Result<(), BurpExportError> {
        let Some(tasks) = self.tool(context, 7)? else {
            return Ok(());
        };
        let list = self.pointer(&tasks, 3)?;
        let number = self.paged_size(list)?;
        let time = i64::try_from(issue.ts.saturating_mul(1000)).unwrap_or(0);
        let row = self.new_record(
            0,
            &[
                (0, int(number as i32)),
                (1, vec![FOUND]),
                (2, long(time)),
                (3, vec![0]),
                (4, ptr(0)),
                (5, ptr(at)),
                // The task that found it: none.
                (6, int(-1)),
            ],
        )?;
        self.paged_append(list, row)
    }
}
