// The fixed record of a passive check.

use super::*;

/// How much of a response body the passive checks read that make copies of
/// the text (forms, links, comments, error messages). Burp also caps the
/// work it does per response; 256 KB keeps huge downloads cheap.
pub const MAX_BODY_SCAN: usize = 256 * 1024;

/// How much of a response body the passive checks read that go through its
/// bytes once and copy nothing, or little (#2053): private keys, database
/// connection strings and URIs, source code, card and social security
/// numbers, email and private IP addresses. As much as the script checks
/// read. What a body has after this is not looked at by any passive check.
pub const MAX_BYTE_SCAN: usize = 2 * 1024 * 1024;

/// Stable descriptor for one passive check: the report shows name + severity,
/// while `id` and `confidence` stay fixed for tests, exports and dedupe.
#[derive(Clone, Copy, Debug)]
pub struct CheckDef {
    pub id: &'static str,
    pub name: &'static str,
    pub sev: &'static str,
    /// Burp vocabulary: Certain | Firm | Tentative.
    pub confidence: &'static str,
}

impl CheckDef {
    /// The registry metadata record (AR-10): the same identity a passive
    /// check entry exposes plus its fixed severity and confidence.
    pub fn meta(&self) -> CheckMeta {
        CheckMeta {
            id: self.id,
            issue: self.name,
            severity: Severity::parse(self.sev),
            confidence: Confidence::parse(self.confidence),
        }
    }
}
