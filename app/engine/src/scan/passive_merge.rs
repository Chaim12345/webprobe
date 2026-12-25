use webprobe_support::diagnostics::Field;
// Split from scan.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// Issue types Burp keys by origin and identifier only, not by path
/// (their text class answers `Zpx3.ZT`: Zwvk, Zwur, Zwf2, Zwv5), and one of
/// WebProbe's own that is about the server.
pub const ORIGIN_SCOPED: [&str; 5] = [
    "Social security numbers disclosed",
    "Password returned in later response",
    "Database connection string disclosed",
    "Source code disclosure",
    KNOWN_CVES,
];
/// The issue of the check that looks versions up in the CVE List.
pub const KNOWN_CVES: &str = "Software version with known vulnerabilities (WebProbe)";

/// The identity under which passive issues merge (burp.Zufk.ZL with the
/// issue type's Zpx3): name, host, path (left out for the origin-scoped
/// types) and the pervasive identifier.
pub fn passive_merge_key(i: &ScanIssue) -> String {
    let path = if ORIGIN_SCOPED.contains(&i.name.as_str()) {
        ""
    } else {
        i.path.as_str()
    };
    format!("{}|{}|{}|{}", i.name, i.host, path, i.ident)
}

/// Whether an issue belongs on the default (Burp-shaped) issue list:
/// a Burp KB issue by name, a BCheck issue by its generated-issue type
/// (BChecks carry the check's own display name, not a KB name), or an
/// extension-reported issue.
/// The ident prefix of a WebProbe extra finding reported under a Burp
/// issue name (a wider rule than Burp's for the same issue): hidden unless
/// extra checks are on, like the issues Burp has no type for.
pub const EXTRA_IDENT: &str = "wp-extra|";

pub fn burp_visible(i: &ScanIssue) -> bool {
    (is_burp_issue(&i.name) && !i.ident.starts_with(EXTRA_IDENT))
        || i.type_id == webprobe_support::issues::issue_type_id("BCheck generated issue")
        || i.detail.contains("<p>Reported by the extension ")
}

pub fn add_passive_issues(shared: &Shared, issues: Vec<ScanIssue>) {
    add_passive_issues_owned(shared, issues, None);
}

/// [`add_passive_issues`] for a scan task's own passive checks (an
/// extension's passive audit): the issues it adds are recorded as that
/// task's (#1105), so `Audit.issues()` lists them. An issue merged into one
/// already listed was not new to this task and is not recorded.
pub fn add_passive_issues_owned(shared: &Shared, mut issues: Vec<ScanIssue>, owner: Option<u64>) {
    // #1482: a replaced project's scan reports nothing into the opened one.
    if shared.scan.fenced(owner) {
        return;
    }
    // WebProbe-only passive checks (no Burp KnowledgeBase entry) stay off
    // unless Settings > Scanner > "WebProbe extra checks" is on, so the
    // default issue list is the one Burp would produce.
    if !crate::scan_config::run_extra_checks(shared) {
        // Issues extensions report are theirs to name.
        issues.retain(burp_visible);
    }
    if issues.is_empty() {
        return;
    }
    let slot = shared.tool_state.get_or_insert::<ListedSlot>();
    let mut iss = shared.issues.lock();
    let mut listed = slot.lock();
    if listed.rev != Some(iss.rev()) {
        *listed = Listed::of(&iss);
    }
    let before = issues.len();
    let mut seen = std::collections::HashSet::new();
    issues.retain(|i| {
        let key = passive_merge_key(i);
        !listed.keys.contains(&key) && seen.insert(key)
    });
    let mut incoming = 0;
    let mut added = Vec::new();
    let mut logged = Vec::new();
    let mut folded = Vec::new();
    let mut grown = Vec::new();
    // scanner.audit_optimization.consolidate_passive_issues
    let consolidate = crate::scan_config::run_config(shared)
        .lock()
        .audit_optimization
        .consolidate_passive_issues;
    for mut issue in issues {
        let merged = if consolidate {
            match listed.groups.get(&Listed::group(&issue)) {
                Some(g) if g.pervasive => Pervasive::Kept,
                Some(g) if g.members + 1 >= PERVASIVE_AT => {
                    let merged = pervasive_merge(&mut iss, &issue);
                    // Once per group: from here on it is pervasive.
                    *listed = Listed::of(&iss);
                    merged
                }
                _ => Pervasive::No,
            }
        } else {
            Pervasive::No
        };
        match merged {
            Pervasive::No => {}
            Pervasive::Kept => continue,
            Pervasive::Folded { removed, into } => {
                folded.extend(removed);
                grown.push(*into);
                continue;
            }
        }
        issue.id = shared.ids.next_issue.fetch_add(1, Ordering::SeqCst);
        added.push(issue.id);
        listed.add(&issue);
        iss.push(issue.clone());
        logged.push(issue);
        incoming += 1;
    }
    listed.rev = Some(iss.rev());
    drop(listed);
    // Before the issues lock goes, so a reader that sees an added issue
    // finds its owner (lock order: issues, then owners).
    if let Some(task) = owner {
        crate::scan::record_issue_owner(shared, &added, task);
    }
    drop(iss);
    // #1324 item E: the Dashboard's Audit log records each new finding.
    // An issue merged into one already listed was not new and is not
    // recorded (Burp has no "consolidated" audit-log action).
    crate::scan::audit_log_note_found(shared, &logged, owner);
    crate::ext_host::issues_added(shared, &logged);
    // #1336 item 5: an issue becoming pervasive folds its other locations
    // into the first: Burp's "Issue deleted" for each folded one and
    // "Evidence added" for the one they went into.
    crate::scan::audit_log_note_deleted(shared, &folded);
    crate::scan::audit_log_note_evidence(shared, &grown);
    if incoming > 0 {
        shared.event(
            webprobe_support::diagnostics::Level::Info,
            "scan.issues.merged",
            "Scanner reported new issues",
            &[
                Field::Count("new", incoming as u64),
                Field::Count("consolidated", (before - incoming) as u64),
            ],
        );
    }
}

/// What the merge asks about the issues already listed, kept from one batch
/// to the next: a batch arrives with every audited response, and going
/// through the whole list for each held the issues lock for longer the more
/// issues there were. Good for one revision of the list; any other writer
/// (a removal, an active finding, a project load) makes the next batch
/// build it again.
#[derive(Default)]
struct Listed {
    rev: Option<u64>,
    /// [`passive_merge_key`] of every issue.
    keys: std::collections::HashSet<String>,
    /// By [`Listed::group`].
    groups: std::collections::HashMap<(String, String, String), Group>,
}

/// The listed issues of one type, host and pervasive identifier.
#[derive(Default)]
struct Group {
    members: usize,
    /// One of them already stands for multiple locations.
    pervasive: bool,
}

// Locked after the issues, never before.
crate::net::tool_slot!(ListedSlot(webprobe_support::sync::Mutex<Listed>));

impl Listed {
    fn of(iss: &[ScanIssue]) -> Listed {
        let mut out = Listed::default();
        iss.iter().for_each(|i| out.add(i));
        out
    }

    fn group(i: &ScanIssue) -> (String, String, String) {
        (i.name.clone(), i.host.clone(), i.ident.clone())
    }

    fn add(&mut self, i: &ScanIssue) {
        self.keys.insert(passive_merge_key(i));
        let group = self.groups.entry(Listed::group(i)).or_default();
        group.members += 1;
        group.pervasive |= i.detail.ends_with(MULTIPLE_LOCATIONS);
    }
}

/// Burp's sentence on a pervasive issue merged across locations
/// (burp.Zcro.ZZ for MERGE_SINGLE_IDENTIFIER).
pub const MULTIPLE_LOCATIONS: &str =
    "This issue was found in multiple locations under the reported path.";

/// Locations after which an issue becomes pervasive (burp.Zwgx.ZN7:
/// `ZND() >= 10`).
pub const PERVASIVE_AT: usize = 10;

/// burp.Zsgz.ZC: the common leading path segments of two paths ("/" when
/// either is "/" or the first segments differ).
pub fn common_path(a: &str, b: &str) -> String {
    if a == "/" || b == "/" {
        return "/".into();
    }
    // Java's split drops trailing empty strings.
    fn split(p: &str) -> Vec<&str> {
        let mut v: Vec<&str> = p.split('/').collect();
        while v.len() > 1 && v.last() == Some(&"") {
            v.pop();
        }
        v
    }
    let (x, y) = (split(a), split(b));
    let mut out = String::new();
    for i in 1..x.len().min(y.len()) {
        if x[i] != y[i] {
            return if out.is_empty() { "/".into() } else { out };
        }
        out.push('/');
        out.push_str(x[i]);
    }
    out
}

/// Burp's pervasive-issue handling (burp.Zeb6.Zb when an issue is raised,
/// burp.Zbv8 / Zrh8.ZG when the task's issues are merged): issues of one
/// type on one host with the same pervasive identifier (or none) form a
/// group whose path is the common prefix of their locations (Zs45.ZIL).
/// At the 10th location the group's issues become one issue at the group
/// path, its text ending in [`MULTIPLE_LOCATIONS`]; later locations add
/// nothing. Returns true when `new` was absorbed (not to be added).
pub fn pervasive_merge(iss: &mut Vec<ScanIssue>, new: &ScanIssue) -> Pervasive {
    let same = |i: &ScanIssue| i.name == new.name && i.host == new.host && i.ident == new.ident;
    if iss
        .iter()
        .any(|i| same(i) && i.detail.ends_with(MULTIPLE_LOCATIONS))
    {
        return Pervasive::Kept;
    }
    let members: Vec<usize> = (0..iss.len()).filter(|&k| same(&iss[k])).collect();
    if members.len() + 1 < PERVASIVE_AT {
        return Pervasive::No;
    }
    let first = members[0];
    let mut rep = iss[first].clone();
    for &k in &members[1..] {
        rep.path = common_path(&rep.path, &iss[k].path);
        for ev in &iss[k].evidence {
            if rep.evidence.len() < PERVASIVE_AT {
                rep.evidence.push(ev.clone());
            }
        }
    }
    rep.path = common_path(&rep.path, &new.path);
    rep.detail.push_str(MULTIPLE_LOCATIONS);
    let mut removed = Vec::with_capacity(members.len() - 1);
    for &k in members[1..].iter().rev() {
        removed.push(iss.remove(k));
    }
    removed.reverse();
    iss[first] = rep.clone();
    Pervasive::Folded {
        removed,
        into: Box::new(rep),
    }
}

/// What [`pervasive_merge`] did with a new issue.
pub enum Pervasive {
    /// Not pervasive (yet): the issue is listed on its own.
    No,
    /// Already pervasive: the issue is kept out, the listed one unchanged.
    Kept,
    /// The issue made its type pervasive: the other locations were removed
    /// and folded into the first (`into`, as it is now listed).
    Folded {
        removed: Vec<ScanIssue>,
        into: Box<ScanIssue>,
    },
}

#[cfg(test)]
mod pervasive_tests {
    use super::*;

    #[test]
    fn folding_into_a_pervasive_issue_is_logged_as_burp_logs_it() {
        let shared = Shared::new();
        let name = "Email addresses disclosed";
        assert!(is_burp_issue(name));
        let at = |path: String| ScanIssue {
            name: name.into(),
            host: "x.test".into(),
            path,
            ident: "a@x.test".into(),
            ..Default::default()
        };
        for k in 0..PERVASIVE_AT - 1 {
            add_passive_issues_owned(&shared, vec![at(format!("/d/p{k}"))], Some(5));
        }
        let rows = crate::scan::audit_log_rows(&shared);
        assert_eq!(rows.len(), PERVASIVE_AT - 1);
        assert!(rows.iter().all(|r| r.action.label() == "Issue found"));
        // The tenth location makes the issue pervasive.
        add_passive_issues_owned(&shared, vec![at("/d/last".into())], Some(5));
        let listed = shared.issues.lock().clone();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].detail.ends_with(MULTIPLE_LOCATIONS));
        assert_eq!(listed[0].path, "/d");
        let rows = crate::scan::audit_log_rows(&shared);
        let new: Vec<_> = rows[PERVASIVE_AT - 1..]
            .iter()
            .map(|r| (r.action.label(), r.path.as_str(), r.task))
            .collect();
        let mut want: Vec<(&str, String, Option<u64>)> = (1..PERVASIVE_AT - 1)
            .map(|k| ("Issue deleted", format!("/d/p{k}"), Some(5)))
            .collect();
        want.push(("Evidence added", "/d".into(), Some(5)));
        let want: Vec<_> = want.iter().map(|(a, p, t)| (*a, p.as_str(), *t)).collect();
        assert_eq!(new, want);
        // An eleventh location is kept out silently (Burp keeps the existing).
        add_passive_issues_owned(&shared, vec![at("/d/more".into())], Some(5));
        assert_eq!(crate::scan::audit_log_rows(&shared).len(), rows.len());
    }
}

#[cfg(test)]
mod consolidation_tests {
    use super::*;

    /// scanner.audit_optimization.consolidate_passive_issues off: every
    /// location stays its own issue.
    #[test]
    fn consolidation_off_keeps_every_location() {
        let shared = Shared::in_memory();
        crate::scan_config::shared_config(&shared)
            .lock()
            .audit_optimization
            .consolidate_passive_issues = false;
        for k in 0..PERVASIVE_AT + 2 {
            add_passive_issues(
                &shared,
                vec![ScanIssue {
                    name: "Email addresses disclosed".into(),
                    host: "x.test".into(),
                    path: format!("/d/p{k}"),
                    ident: "a@x.test".into(),
                    ..Default::default()
                }],
            );
        }
        let listed = shared.issues.lock().clone();
        assert_eq!(listed.len(), PERVASIVE_AT + 2);
        assert!(
            listed
                .iter()
                .all(|i| !i.detail.ends_with(MULTIPLE_LOCATIONS))
        );
    }
}

#[cfg(test)]
mod id_sequence_tests {
    use super::*;

    #[test]
    fn issue_ids_do_not_consume_history_numbers() {
        let shared = Shared::new();
        let issue = |host: &str| ScanIssue {
            name: "Source code disclosure".into(),
            host: host.into(),
            path: "/a".into(),
            ..Default::default()
        };
        add_passive_issues(&shared, vec![issue("one.test"), issue("two.test")]);
        let ids: Vec<u64> = shared.issues.lock().iter().map(|i| i.id).collect();
        assert_eq!(ids, vec![1, 2], "issues number from 1 on their own");
        // The next proxy history row is still #1: no gaps from findings.
        assert_eq!(shared.ids.next_id.load(Ordering::SeqCst), 1);
        // Held intercept items and WebSocket frames have their own sequences.
        assert_eq!(shared.intercept.next_id.load(Ordering::SeqCst), 1);
        assert_eq!(shared.ws.next_id.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod listed_tests {
    use super::*;

    /// The merge as a walk over the whole list per batch: what the kept
    /// index has to agree with.
    fn by_walking(iss: &mut Vec<ScanIssue>, next_id: &mut u64, mut batch: Vec<ScanIssue>) {
        let mut seen = std::collections::BTreeSet::new();
        batch.retain(|i| seen.insert(passive_merge_key(i)));
        let mut known: std::collections::BTreeSet<String> =
            iss.iter().map(passive_merge_key).collect();
        batch.retain(|i| known.insert(passive_merge_key(i)));
        for mut issue in batch {
            if matches!(pervasive_merge(iss, &issue), Pervasive::No) {
                issue.id = *next_id;
                *next_id += 1;
                iss.push(issue);
            }
        }
    }

    fn facts(iss: &[ScanIssue]) -> Vec<String> {
        iss.iter()
            .map(|i| {
                let ScanIssue {
                    id,
                    name,
                    host,
                    path,
                    ident,
                    detail,
                    false_positive,
                    ..
                } = i;
                format!("{id} {name} {host} {path} {ident} {detail} {false_positive}")
            })
            .collect()
    }

    #[test]
    fn the_kept_index_merges_as_a_walk_over_the_list_does() {
        let shared = Shared::in_memory();
        let (mut want, mut next_id) = (Vec::new(), 1);
        let mut seed = 7u64;
        let mut pick = |n: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        let mut folded = 0;
        for round in 0..400 {
            let batch: Vec<ScanIssue> = (0..pick(6))
                .map(|_| ScanIssue {
                    name: ["Email addresses disclosed", "Source code disclosure"][pick(2) as usize]
                        .into(),
                    host: format!("h{}.test", pick(3)),
                    path: format!("/d{}/p{}", pick(3), pick(12)),
                    ident: ["", "a@x.test", "b@x.test"][pick(3) as usize].into(),
                    evidence: Vec::new(),
                    ..Default::default()
                })
                .collect();
            by_walking(&mut want, &mut next_id, batch.clone());
            add_passive_issues(&shared, batch);
            // Other writers, between batches.
            match pick(40) {
                0 => {
                    let at = pick(want.len().max(1) as u64) as usize;
                    if at < want.len() {
                        want.remove(at);
                        shared.issues.lock().remove(at);
                    }
                }
                1 => {
                    want.iter_mut().for_each(|i| i.false_positive ^= true);
                    let mut iss = shared.issues.lock();
                    iss.iter_mut().for_each(|i| i.false_positive ^= true);
                }
                2 if round > 250 => {
                    want.clear();
                    shared.issues.lock().clear();
                }
                _ => {}
            }
            let got = shared.issues.lock().clone();
            assert_eq!(facts(&got), facts(&want), "round {round}");
            folded += want
                .iter()
                .filter(|i| i.detail.ends_with(MULTIPLE_LOCATIONS))
                .count();
        }
        assert!(
            folded > 0,
            "no group became pervasive: the data tests too little"
        );
    }

    /// A batch that adds nothing leaves the list's revision alone, so the
    /// UI's caches stay good and the index is not built again.
    #[test]
    fn a_batch_already_listed_changes_nothing() {
        let shared = Shared::in_memory();
        let issue = |n: usize| ScanIssue {
            name: "Email addresses disclosed".into(),
            host: "x.test".into(),
            path: format!("/p{n}"),
            ..Default::default()
        };
        (0..PERVASIVE_AT).for_each(|n| add_passive_issues(&shared, vec![issue(n)]));
        let rev = shared.issues.rev();
        // One listed already, one of a group that is pervasive.
        add_passive_issues(&shared, vec![issue(0), issue(99)]);
        assert_eq!(shared.issues.rev(), rev);
        let slot = shared.tool_state.get_or_insert::<ListedSlot>();
        assert_eq!(slot.lock().rev, Some(rev));
    }
}
