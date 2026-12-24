// What `ScanCtx` needs of the stored-input stage (scan_checks/stored_input.rs).

use super::*;

pub const STORED_INPUT_ID: &str = "active.input-returned-stored";
pub const STORED_INPUT_ISSUE: &str = "Input returned in response (stored)";
/// Redirects followed by the stored-input probe and the stored stage.
pub const STORED_MAX_REDIRECTS: usize = 5;

/// Redirects a check follows: [`STORED_MAX_REDIRECTS`], or none when the
/// scan configuration turns "Follow redirections where necessary" off.
pub fn max_redirects(shared: &Shared) -> usize {
    if crate::scan_config::run_config(shared)
        .lock()
        .audit_optimization
        .follow_redirections
    {
        STORED_MAX_REDIRECTS
    } else {
        0
    }
}

/// burp.Zwfa (INPUT_RETRIEVAL_STORED) with burp.Zmkj's evidence: the
/// injection exchange, then the retrieval exchange; information, certain.
pub fn stored_input_issue(
    pair: &webprobe_stored::stored::Pair,
    retrieval_req: &[u8],
    retrieval_resp: &[u8],
) -> ScanIssue {
    let mut i = mk(
        "info",
        STORED_INPUT_ISSUE,
        &pair.item.entry,
        format!(
            "The {} submitted to the URL {} is copied into the response for the URL {}.<br><br>WebProbe has captured the first observed location where this stored input is returned. There might be other locations within the application where the same input is returned. To identify all such locations, perform a full crawl of the application and then do a global search for the highlighted value.",
            pair.point.describe_bold(),
            util::html_encode(&pair.item.url()),
            util::html_encode(&pair.retrieval.url())
        ),
    );
    i.confidence = "Certain".into();
    let injection = ScanEvidence::new(&pair.injection.0, pair.injection.1.as_deref());
    i.with_evidence(vec![
        injection,
        ScanEvidence::new(retrieval_req, Some(retrieval_resp)),
    ])
}
