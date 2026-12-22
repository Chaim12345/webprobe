//! How often the window is redrawn when nothing asks for it (#1692).
//!
//! Events redraw at once: input, a notice, and the engine's wake-up call.
//! This is only the slow tick behind them, for what no event announces (the
//! memory gauge, the clock, the tail of a burst of traffic). Each redraw is
//! a full-window paint, which is costly without a GPU, so the tick is as
//! slow as what is on screen allows.

use std::time::Duration;

use crate::ui::Tab;

/// While a scan, an attack or a live capture runs: progress should move.
pub const WORKING: Duration = Duration::from_millis(200);
/// Traffic on a tab that does not show it, or a notice counting down.
pub const SLOW: Duration = Duration::from_millis(1000);
/// Nothing happening. The memory gauge reads every two seconds.
pub const IDLE: Duration = Duration::from_millis(2000);
/// Minimized or fully covered: nobody sees the frame. The frame still runs
/// the per-frame housekeeping (autosave, queued results), so it is rare,
/// not off.
pub const HIDDEN: Duration = Duration::from_secs(10);

pub struct Inputs {
    /// The window is minimized or fully covered.
    pub hidden: bool,
    /// A scan, an Intruder attack, a Repeater send or a live capture runs.
    pub working: bool,
    /// The proxy stored an exchange since the last frame.
    pub fresh_traffic: bool,
    /// The visible tab shows proxy traffic.
    pub traffic_view: bool,
    /// A notification is on screen and has to expire.
    pub notices: bool,
}

/// The tabs that list proxy traffic or figures derived from it.
pub fn shows_traffic(tab: Tab) -> bool {
    matches!(tab, Tab::Dashboard | Tab::Target | Tab::Proxy | Tab::Logger)
}

/// The delay until the next redraw that nothing else asks for.
pub fn after(i: Inputs) -> Duration {
    if i.hidden {
        HIDDEN
    } else if i.working || (i.fresh_traffic && i.traffic_view) {
        WORKING
    } else if i.fresh_traffic || i.notices {
        SLOW
    } else {
        IDLE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quiet() -> Inputs {
        Inputs {
            hidden: false,
            working: false,
            fresh_traffic: false,
            traffic_view: false,
            notices: false,
        }
    }

    #[test]
    fn an_idle_window_is_redrawn_rarely() {
        assert_eq!(after(quiet()), IDLE);
        assert!(IDLE > SLOW);
    }

    #[test]
    fn traffic_is_fast_only_on_a_tab_that_shows_it() {
        let seen = Inputs {
            fresh_traffic: true,
            traffic_view: true,
            ..quiet()
        };
        assert_eq!(after(seen), WORKING);
        let unseen = Inputs {
            fresh_traffic: true,
            ..quiet()
        };
        assert_eq!(after(unseen), SLOW);
        assert!(shows_traffic(Tab::Proxy) && shows_traffic(Tab::Logger));
        assert!(!shows_traffic(Tab::Decoder) && !shows_traffic(Tab::Repeater));
    }

    #[test]
    fn running_work_keeps_progress_moving_on_any_tab() {
        let i = Inputs {
            working: true,
            ..quiet()
        };
        assert_eq!(after(i), WORKING);
    }

    #[test]
    fn a_hidden_window_is_redrawn_least_whatever_else_happens() {
        let i = Inputs {
            hidden: true,
            working: true,
            fresh_traffic: true,
            traffic_view: true,
            notices: true,
        };
        assert_eq!(after(i), HIDDEN);
    }

    #[test]
    fn a_notice_on_screen_expires_on_time() {
        let i = Inputs {
            notices: true,
            ..quiet()
        };
        assert_eq!(after(i), SLOW);
    }
}
