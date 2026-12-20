//! Proxy match and replace: the compiled request and response rule lists
//! (Proxy > Match and replace), one group on `Shared` (#1309 slice 3).

use std::sync::Arc;
use webprobe_analysis::rules::CompiledMrRules;
use webprobe_support::sync::Mutex;

#[derive(Default)]
pub struct MatchReplaceState {
    /// The request rules.
    pub request: Mutex<Arc<CompiledMrRules>>,
    /// The response rules.
    pub response: Mutex<Arc<CompiledMrRules>>,
}
