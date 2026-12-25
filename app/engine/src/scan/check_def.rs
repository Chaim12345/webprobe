// The fixed record of a passive check.

use super::*;

/// Largest response body slice inspected by any passive check. Burp also caps
/// the work it does per response; 256 KB keeps huge downloads cheap.
pub const MAX_BODY_SCAN: usize = 256 * 1024;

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
