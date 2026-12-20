//! webprobe-analysis: analysis logic extracted from webprobe-support and
//! webprobe-core (phase 1 crate split). Token/entropy analysis, search,
//! match/replace rules and the Burp audit checks as pure logic over
//! webprobe-support helpers; no dependency on webprobe-core or the UI.

pub mod analysis;
pub mod burp_checks;
pub mod response_mod;
pub mod rules;
