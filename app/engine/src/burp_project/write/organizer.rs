//! Organizer items.

use super::{
    BurpExportError, Context, ExportReport, Target, digest, exchange, int, long, mime_code,
    protocol, ptr, without_returns,
};
use crate::project::ProjectOrganizerItem;

/// The version of the item class in the writable schemas.
const ITEM_VERSION: u8 = 4;
/// The key of the collection every project has.
const DEFAULT_COLLECTION: &str = "DEFAULT";

/// What makes two items the same one: where the request went, and its text.
pub(in crate::burp_project) fn organizer_key(item: &ProjectOrganizerItem) -> u64 {
    // The bytes of a message that is not text, else its text.
    let request = match &item.request_b64 {
        Some(bytes) => bytes.as_bytes().to_vec(),
        None => without_returns(&item.request),
    };
    digest(&[
        b"organizer",
        item.service_host.as_bytes(),
        &item.service_port.to_be_bytes(),
        &[u8::from(item.service_https)],
        &request,
    ])
}

pub(super) fn is_writable_item(item: &ProjectOrganizerItem) -> bool {
    !item.service_host.is_empty() && !item.request.is_empty()
}

/// Query and form parameters of a request.
fn parameters(path: &str, request: &[u8]) -> usize {
    let count = |text: &[u8]| {
        text.split(|b| *b == b'&')
            .filter(|part| !part.is_empty())
            .count()
    };
    let query = path.split_once('?').map_or("", |(_, query)| query);
    let parts = webprobe_support::util::parse_http(request);
    let form = parts.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("Content-Type")
            && value
                .to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
    });
    let body = if form {
        request.get(parts.head_len..).unwrap_or_default()
    } else {
        &[]
    };
    count(query.as_bytes()) + count(body)
}

impl Target<'_> {
    /// Append `items`; the keys of those written.
    pub(super) fn organizer(
        &mut self,
        items: &[&ProjectOrganizerItem],
        context: &mut Context,
        report: &mut ExportReport,
    ) -> Result<Vec<u64>, BurpExportError> {
        let mut written = Vec::new();
        if items.is_empty() {
            return Ok(written);
        }
        let Some(organizer) = self.tool(context, 13)? else {
            report.leave_out_many(
                "Organizer item: the base has no Organizer record",
                items.len(),
            );
            return Ok(written);
        };
        let list = self.pointer(&organizer, 2)?;
        let counter = self.field(&organizer, 3)?;
        for item in items {
            if !is_writable_item(item) {
                report.leave_out("Organizer item with no known service or no request");
                continue;
            }
            if item.collection != 0 {
                report.leave_out("collection of an Organizer item, written to Burp's default one");
            }
            let number = self
                .i32(counter)?
                .max(0)
                .checked_add(1)
                .ok_or_else(|| self.damaged("the Organizer item number is at its limit"))?;
            let at = self.organizer_item(item, number, context)?;
            self.paged_append(list, at)?;
            self.put(counter, &int(number))?;
            report.organizer += 1;
            written.push(organizer_key(item));
        }
        Ok(written)
    }

    fn organizer_item(
        &mut self,
        item: &ProjectOrganizerItem,
        number: i32,
        context: &mut Context,
    ) -> Result<u64, BurpExportError> {
        let response = item.response_bytes();
        let entry = exchange(
            (&item.service_host, item.service_port, item.service_https),
            item.request_bytes(),
            response.clone(),
        );
        let service = self.service(&entry, context)?;
        let url = self.new_url(service, entry.path.as_bytes())?;
        let status: u16 = entry.status.parse().unwrap_or(0);
        let tool = if item.tool.is_empty() {
            "Proxy"
        } else {
            &item.tool
        };
        let state: u8 = match item.status.as_str() {
            "IN_PROGRESS" => 2,
            "POSTPONED" => 3,
            "DONE" => 4,
            "IGNORED" => 5,
            _ => 1,
        };
        let time = i64::try_from(item.timestamp.saturating_mul(1000)).unwrap_or(0);
        let fields = [
            (1, self.new_bytes(&entry.req_raw)?),
            (2, ptr(0)),
            (3, vec![protocol(&entry.req_raw)]),
            (
                4,
                match &response {
                    Some(response) => self.new_bytes(response)?,
                    None => ptr(0),
                },
            ),
            (5, int(number)),
            (6, self.new_text(tool)?),
            (7, self.new_notes(&item.comment, context.pool)?),
            (8, vec![item.highlight.map_or(0, |h| h.min(8) + 1)]),
            (9, self.new_string(&entry.method)?),
            (10, ptr(url)),
            (11, int(parameters(&entry.path, &entry.req_raw) as i32)),
            (12, status.to_be_bytes().to_vec()),
            (13, long(time)),
            (14, vec![state]),
            (15, mime_code(response.as_deref()).to_be_bytes().to_vec()),
            (16, self.new_text(DEFAULT_COLLECTION)?),
            // Milliseconds to the response's start and end: not kept.
            (17, int(0)),
            (18, int(0)),
        ];
        let at = self.new_record(0, &fields)?;
        self.put(at + 2, &[ITEM_VERSION])?;
        Ok(at)
    }
}
