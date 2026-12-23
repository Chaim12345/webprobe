//! Repeater tabs.

use super::{
    BurpExportError, Context, ExportReport, Target, digest, exchange, int, long, protocol, ptr,
    without_returns,
};
use crate::project::ProjectRepeater;

/// Field 127 of a tab: a constant of its class.
const TAB_CONSTANT: i32 = 367_242_080;
/// The version of the tab class in the writable schemas.
const TAB_VERSION: u8 = 2;
/// The request timeout Burp gives a new tab, in milliseconds.
const TIMEOUT: i32 = 600_000;

/// What makes two tabs the same one: where they send, and what. Line ends do
/// not count, as an editor can change them.
pub(in crate::burp_project) fn tab_key(tab: &ProjectRepeater) -> u64 {
    digest(&[
        b"tab",
        tab.host.as_bytes(),
        &tab.port.to_be_bytes(),
        &[u8::from(tab.https)],
        &without_returns(&tab.request),
    ])
}

/// The tab a session starts with: nothing in it, so nothing is left out.
fn is_blank(tab: &ProjectRepeater) -> bool {
    tab.ws.is_none() && tab.host.is_empty() && tab.request.is_empty()
}

/// Why a tab cannot be written.
fn refusal(tab: &ProjectRepeater) -> Option<&'static str> {
    if tab.ws.is_some() {
        Some("WebSocket Repeater tab")
    } else if tab.host.is_empty() || tab.request.is_empty() {
        Some("Repeater tab with no target or no request")
    } else {
        None
    }
}

pub(super) fn is_writable_tab(tab: &ProjectRepeater) -> bool {
    refusal(tab).is_none()
}

impl Target<'_> {
    /// Append `tabs`; the keys of those written.
    pub(super) fn repeaters(
        &mut self,
        tabs: &[&ProjectRepeater],
        context: &mut Context,
        report: &mut ExportReport,
    ) -> Result<Vec<u64>, BurpExportError> {
        let mut written = Vec::new();
        let tabs: Vec<_> = tabs.iter().filter(|tab| !is_blank(tab)).collect();
        if tabs.is_empty() {
            return Ok(written);
        }
        let Some(repeater) = self.tool(context, 2)? else {
            report.leave_out_many("Repeater tab: the base has no Repeater record", tabs.len());
            return Ok(written);
        };
        let list = self.pointer(&repeater, 1)?;
        for tab in tabs {
            if let Some(why) = refusal(tab) {
                report.leave_out(why);
            } else {
                let at = self.tab(tab, context, report)?;
                self.plain_append(list, at)?;
                report.repeater_tabs += 1;
                written.push(tab_key(tab));
            }
        }
        Ok(written)
    }

    fn tab(
        &mut self,
        tab: &ProjectRepeater,
        context: &mut Context,
        report: &mut ExportReport,
    ) -> Result<u64, BurpExportError> {
        let sent = exchange(
            (&tab.host, tab.port, tab.https),
            tab.request_bytes(),
            tab.response_bytes(),
        );
        let service = self.service(&sent, context)?;
        // Burp shows a tab's last history entry in place of its request, so
        // a response goes with it only when this request got it.
        let same = tab
            .history
            .last()
            .is_none_or(|h| without_returns(&h.request) == without_returns(&tab.request));
        let answered = sent.resp_raw.is_some() && same;
        if sent.resp_raw.is_some() && !same {
            report.leave_out("response of a Repeater tab whose request was edited after it");
        }
        if tab.history.len() > usize::from(answered) {
            report.leave_out("earlier sends of a Repeater tab");
        }

        let settings = self.new_record(
            0,
            &[
                (0, vec![1]),
                (1, vec![1]),
                (2, int(0)),
                (3, vec![0]),
                (4, vec![1]),
                (5, vec![0]),
                (6, vec![1]),
                (7, vec![1]),
                (8, vec![0]),
                (9, vec![0]),
                (10, ptr(0)),
                (11, int(TIMEOUT)),
            ],
        )?;
        let mut history = Vec::new();
        if answered && let Some(response) = &sent.resp_raw {
            let url = self.new_url(service, sent.path.as_bytes())?;
            let status: u16 = sent.status.parse().unwrap_or(0);
            let now = webprobe_support::util::now_secs().saturating_mul(1000);
            let fields = [
                (0, ptr(service)),
                (1, ptr(url)),
                (2, self.new_bytes(&sent.req_raw)?),
                (3, self.new_bytes(response)?),
                (4, long(i64::try_from(now).unwrap_or(0))),
                (5, long(0)),
                (6, int(response.len() as i32)),
                (7, status.to_be_bytes().to_vec()),
                (8, int(0)),
                (9, int(0)),
                (10, ptr(0)),
                (11, vec![protocol(&sent.req_raw)]),
                (12, ptr(0)),
                (13, ptr(0)),
                (14, ptr(0)),
                (15, long(0)),
            ];
            history.push(self.new_record(1, &fields)?);
        }
        let history = self.new_list(&history, 10)?;
        let actions = self.new_list(&[], 10)?;
        let actions = self.new_record(0, &[(0, ptr(actions))])?;
        let custom = self.new_record(0, &[(0, int(-1))])?;
        let id = random_uuid();
        let id = self.new_record(0, &[(0, id[..8].to_vec()), (1, id[8..].to_vec())])?;
        let fields = [
            (127, int(TAB_CONSTANT)),
            (0, self.new_text(&tab.name)?),
            // The history entry shown; -1 is the request below.
            (1, int(if answered { 0 } else { -1 })),
            (32, ptr(0)),
            (2, ptr(history)),
            (3, ptr(service)),
            (4, self.new_bytes(&sent.req_raw)?),
            (5, ptr(0)),
            (6, vec![protocol(&sent.req_raw)]),
            (7, ptr(settings)),
            (8, vec![0]),
            (9, self.new_notes("", context.pool)?),
            (10, ptr(actions)),
            (11, ptr(custom)),
            (33, ptr(id)),
        ];
        let at = self.new_record(0, &fields)?;
        self.put(at + 2, &[TAB_VERSION])?;
        Ok(at)
    }
}

/// A version 4 UUID.
fn random_uuid() -> [u8; 16] {
    let mut id: [u8; 16] = rand::random();
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    id
}
