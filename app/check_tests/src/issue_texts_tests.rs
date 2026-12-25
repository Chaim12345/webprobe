// The test of webprobe-report's issue texts that reads the check catalogue.

use webprobe_core::scan::KB_ISSUE_TYPES;
use webprobe_report::report::KnowledgeBase;

/// Issues made without a check of the catalogue: parameter guessing,
/// script mining and the checks that tell several cases apart.
const OUTSIDE_THE_CATALOGUE: &[&str] = &[
    "Hidden parameter",
    "Hidden request header",
    "Hidden cookie",
    "Endpoints named in script",
    "Subdomains named in script",
    "Cloud storage and API addresses in script",
    "Secret in script",
    "Source map referenced by script",
];

/// #1776: no issue WebProbe can report is without a text.
#[test]
fn every_reportable_issue_has_a_background_a_remediation_and_references() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    let kb = KnowledgeBase::built_in();
    let catalogue = webprobe_core::scan::check_catalogue();
    let secondary = webprobe_core::scan::SECONDARY_ISSUES;
    let names = (KB_ISSUE_TYPES.iter().map(|(name, _)| *name))
        .chain(catalogue.iter().map(|(_, issue, _)| *issue))
        .chain(secondary.iter().map(|(_, issue)| *issue))
        .chain(OUTSIDE_THE_CATALOGUE.iter().copied());
    let mut missing = Vec::new();
    for name in names {
        let entry = kb.entries.get(&name.to_lowercase());
        // Who made these is all that can be said of them.
        let generic = name.ends_with("generated issue");
        if !entry.is_some_and(|e| {
            e.name == name
                && e.background.is_some()
                && e.remediation.is_some()
                && (generic || (e.references.is_some() && e.classifications.is_some()))
        }) {
            missing.push(name);
        }
    }
    assert!(
        missing.is_empty(),
        "no text in issue_texts.txt: {missing:#?}"
    );
}
