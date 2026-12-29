//! The user's own sign of a refusal: an expression over an answer, in the
//! Logger's language (`log_expr`). The built-in verdict knows a 401, a 403, a
//! redirect and a 404; an application that answers 200 with a page saying
//! "access denied" needs to be described.

use std::sync::atomic::Ordering;

use webprobe_support::logger::LogEntry;
use webprobe_support::util;

use super::{AuthzError, Identity, Verdict, message, slot};
use crate::log_expr::{Exchange, Expr};
use crate::net::{HistEntry, Shared};

/// What a cell says when the rule made the verdict.
const DECIDED: &str = "refused by the refusal rule";
const OWN_DECIDED: &str = "refused by the refusal rule of this identity";
/// What a cell says when the rule is true of the original answer as well.
const PROVES_NOTHING: &str =
    "the refusal rule is also true of the original answer, so it proves nothing here";
const OWN_PROVES_NOTHING: &str = "the refusal rule of this identity is also true of the original answer, so it proves nothing here";

/// Say what a refusal looks like; an empty text takes the rule away. It
/// counts for the runs started and the requests followed from now on.
pub fn set_refused_if(shared: &Shared, text: &str) -> Result<(), AuthzError> {
    RefusalRule::parse(text)?;
    let slot = slot(shared);
    let mut held = slot.section.lock();
    if held.refused_if != text.trim() {
        std::sync::Arc::make_mut(&mut held).refused_if = text.trim().to_string();
        // Not the identities' revision: their sessions stay signed in.
        slot.revision.fetch_add(1, Ordering::SeqCst);
    }
    Ok(())
}

/// An exchange with the host of `e` as a row of the Logger, which is what an
/// expression is asked of.
pub(super) fn logger_entry(e: &HistEntry, tool: &str, request: &[u8], response: &[u8]) -> LogEntry {
    let (method, target) = super::request_target(request);
    let headers = util::parse_http(response).headers;
    // As the Logger's rows have it: no charset, lower case.
    let kind = util::get_header(&headers, "Content-Type").unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default();
    LogEntry {
        tool: tool.into(),
        ts: util::now_secs(),
        method,
        host: e.host.clone(),
        port: e.port,
        https: e.https,
        path: target,
        status: message::status(response).to_string(),
        req_len: request.len(),
        resp_len: response.len(),
        mime: kind.trim().to_ascii_lowercase(),
        ..LogEntry::default()
    }
}

pub(super) struct RefusalRule {
    expr: Expr,
    /// It belongs to one identity.
    own: bool,
}

impl RefusalRule {
    pub(super) fn parse(text: &str) -> Result<Option<Self>, AuthzError> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let expr = Expr::parse(text)?;
        Ok(Some(RefusalRule { expr, own: false }))
    }

    /// The rule of one identity, used beside the matrix's.
    pub(super) fn of_identity(identity: &Identity) -> Result<Option<Self>, AuthzError> {
        let rule = Self::parse(&identity.refused_if);
        let rule = rule.map_err(|e| AuthzError::Identity(format!("{}: {e}", identity.name)))?;
        Ok(rule.map(|rule| RefusalRule { own: true, ..rule }))
    }

    fn is_true_of(&self, e: &HistEntry, request: &[u8], response: &[u8]) -> bool {
        let entry = logger_entry(e, "Authorization", request, response);
        let exchange = Exchange::new(&entry, e.https, Some(request), Some(response));
        self.expr.matches(&exchange)
    }

    /// The rule for the replays of `e`, whose original answer is `original`.
    pub(super) fn beside<'a>(
        &'a self,
        e: &'a HistEntry,
        request: &[u8],
        original: &[u8],
    ) -> Beside<'a> {
        Beside {
            rule: self,
            entry: e,
            on_original: self.is_true_of(e, request, original),
            comparable: (200..400).contains(&message::status(original)),
        }
    }
}

/// A rule next to one row's original answer.
pub(super) struct Beside<'a> {
    rule: &'a RefusalRule,
    entry: &'a HistEntry,
    on_original: bool,
    /// The original answer gave access, so a refusal means something.
    comparable: bool,
}

impl Beside<'_> {
    /// The verdict once the rule has been asked. It only turns an answer
    /// that looked granted or unclear into a refusal, and never when it is
    /// true of the original too: that would hide a bypass.
    pub(super) fn judge(
        &self,
        built_in: Verdict,
        request: &[u8],
        response: &[u8],
    ) -> (Verdict, &'static str) {
        if !self.comparable
            || !matches!(built_in, Verdict::Same | Verdict::Different)
            || !self.rule.is_true_of(self.entry, request, response)
        {
            (built_in, "")
        } else if self.on_original {
            let own = self.rule.own;
            (
                built_in,
                if own {
                    OWN_PROVES_NOTHING
                } else {
                    PROVES_NOTHING
                },
            )
        } else {
            let own = self.rule.own;
            (Verdict::Refused, if own { OWN_DECIDED } else { DECIDED })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::login_site_tests;
    use super::super::site_tests::{Site, proxied, shared_for};
    use super::super::*;
    use super::{DECIDED, OWN_DECIDED, OWN_PROVES_NOTHING, PROVES_NOTHING};

    /// The site answers `/soft` with 200 for everyone: the admin gets the
    /// accounts, the others a page that says no, `/long` the same inside a
    /// page so long that the answers are alike.
    const RULE: &str = "status == 200 AND response.body contains \"Access Denied\"";

    fn verdicts(shared: &Arc<Shared>, path: &str) -> (Vec<Verdict>, Vec<String>) {
        let site_port = shared.history.get(1).unwrap().port;
        let entry = site_tests::entry(site_port, "GET", path, 1);
        let done = run(shared, &[entry], RunOptions::default(), &|_| true, &|| {
            false
        })
        .unwrap();
        let rows = current(shared).rows.clone();
        let row = rows.iter().find(|r| r.id == done.rows[0]).unwrap();
        row.cells
            .iter()
            .map(|c| (c.verdict, c.note.clone()))
            .unzip()
    }

    fn started() -> (Site, Arc<Shared>) {
        let site = Site::start();
        let shared = shared_for(&site);
        proxied(&shared, &site, "GET", "/public", 1);
        (site, shared)
    }

    #[test]
    fn an_answer_the_rule_is_true_of_is_a_refusal_whatever_its_status_and_length() {
        use Verdict::{Different, Refused, Same};
        let (_site, shared) = started();
        assert_eq!(verdicts(&shared, "/soft").0, [Same, Different, Different]);
        assert_eq!(verdicts(&shared, "/long").0, [Same, Same, Same]);
        set_refused_if(&shared, RULE).unwrap();
        for path in ["/soft", "/long"] {
            let (found, notes) = verdicts(&shared, path);
            assert_eq!(found, [Same, Refused, Refused], "{path}");
            assert_eq!(notes, ["", DECIDED, DECIDED], "{path}");
        }
        // What the built-in verdict finds stays.
        assert_eq!(verdicts(&shared, "/public").0, [Same, Same, Same]);
        assert_eq!(verdicts(&shared, "/admin").0, [Same, Refused, Refused]);
        set_refused_if(&shared, " ").unwrap();
        assert_eq!(verdicts(&shared, "/soft").0, [Same, Different, Different]);
    }

    /// Else a rule as wide as `contains "hours"` would hide a bypass.
    #[test]
    fn a_rule_that_is_true_of_the_original_too_hides_no_bypass() {
        let (_site, shared) = started();
        set_refused_if(&shared, "response.body contains \"hours\"").unwrap();
        let (found, notes) = verdicts(&shared, "/public");
        assert_eq!(found, [Verdict::Same; 3]);
        assert_eq!(notes, [PROVES_NOTHING; 3]);
        // It does not displace what the built-in verdict had to say.
        set_refused_if(&shared, "status == 302").unwrap();
        let (found, notes) = verdicts(&shared, "/moved");
        assert_eq!(
            found,
            [Verdict::Same, Verdict::Different, Verdict::Different]
        );
        assert_eq!(notes[1], format!("redirects elsewhere; {PROVES_NOTHING}"));
    }

    #[test]
    fn the_rule_is_saved_and_a_project_without_one_still_opens() {
        let (_site, shared) = started();
        set_refused_if(&shared, RULE).unwrap();
        let text = serde_json::to_string(&*current(&shared)).unwrap();
        let back: ProjectAuthz = serde_json::from_str(&text).unwrap();
        assert_eq!(back.refused_if, RULE);
        let old: ProjectAuthz = serde_json::from_str("{\"identities\":[]}").unwrap();
        assert!(old.is_empty());
        let only_a_rule = ProjectAuthz {
            refused_if: RULE.into(),
            ..ProjectAuthz::default()
        };
        assert!(!only_a_rule.is_empty(), "it is worth saving");
    }

    #[test]
    fn a_rule_that_cannot_be_read_is_refused_and_the_old_one_stays() {
        let (_site, shared) = started();
        set_refused_if(&shared, RULE).unwrap();
        let why = set_refused_if(&shared, "status >").unwrap_err().to_string();
        assert!(why.starts_with("the refusal rule: at character"), "{why}");
        assert_eq!(current(&shared).refused_if, RULE);
    }

    /// The identities' sessions belong to the identities' revision.
    #[test]
    fn a_new_rule_signs_nobody_in_again() {
        let site = login_site_tests::Site::start();
        let shared = site.both();
        follow::tests::armed(&shared);
        shared.history.push(site.entry("GET", "/account", 1));
        follow::tests::drain(&shared);
        set_refused_if(&shared, "response.body contains \"account of bob\"").unwrap();
        shared.history.push(site.entry("GET", "/account", 2));
        follow::tests::drain(&shared);
        assert_eq!((site.logins("alice"), site.logins("bob")), (1, 1));
        let rows = current(&shared).rows.clone();
        assert_eq!(rows[0].cells[1].verdict, Verdict::Different);
        assert_eq!(rows[1].cells[1].verdict, Verdict::Refused);
    }

    /// Beside the matrix's rule, and for that identity alone.
    #[test]
    fn an_identity_can_have_a_rule_of_its_own() {
        use Verdict::{Different, Refused, Same};
        let (_site, shared) = started();
        let mut identities = current(&shared).identities.clone();
        identities[1].refused_if = RULE.into();
        set_identities(&shared, identities.clone()).unwrap();
        let (found, notes) = verdicts(&shared, "/soft");
        assert_eq!(found, [Same, Refused, Different]);
        assert_eq!(notes[1], OWN_DECIDED);
        let (found, notes) = verdicts(&shared, "/admin");
        assert_eq!(found, [Same, Refused, Refused]);
        assert_eq!(notes[1], "", "a 403 needs no rule");
        // Too wide a rule hides nothing here either.
        identities[1].refused_if = "status == 200".into();
        set_identities(&shared, identities.clone()).unwrap();
        let (found, notes) = verdicts(&shared, "/public");
        assert_eq!(found, [Same; 3]);
        assert_eq!(notes, ["", OWN_PROVES_NOTHING, ""]);
        identities[1].refused_if = "status ==".into();
        let why = set_identities(&shared, identities).unwrap_err().to_string();
        assert!(why.starts_with("user: the refusal rule: at"), "{why}");
    }
}
