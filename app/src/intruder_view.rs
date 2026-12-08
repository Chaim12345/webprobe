//! The Intruder tab: target, request, payload sets, attack options, results and panes.
//! Owned as one value of `App`.

use crate::*;

pub struct IntruderView {
    /// Intruder sub-tab (0 = Positions, 1 = Payloads).
    pub sub: usize,
    /// Intruder (Burp 2026 layout): target, Host update, editor pane, right
    /// dock (0 Payloads, 1 Resource pool, 2 Settings, 3 closed), selected
    /// payload set, add/load fields, results window.
    pub target: String,
    pub update_host: bool,
    pub pane: msgpane::PaneState,
    pub dock: usize,
    pub set_sel: usize,
    pub add: String,
    pub load_path: String,
    pub paste_pending: bool,
    pub results_open: bool,
    pub attack_no: usize,
    pub row_sel: Option<usize>,
    pub res_req_pane: msgpane::PaneState,
    pub res_resp_pane: msgpane::PaneState,
    /// Intruder attack settings, running attack and results-window state (C-05..C-07).
    pub x: intruder_ui::IntruderExtra,
    pub req: String,
    pub https: bool,
    pub payloads: String,
    /// Which of the four attack types (C-01).
    pub attack: intruder::AttackType,
    /// Raw payload text per position, one payload per line (C-03 UI side).
    pub sets: Vec<String>,
    /// Payload type per set (Burp's "Payload type" dropdown). For "Simple
    /// list" the text in `intr_sets` is the list; the others generate.
    pub sources: Vec<intruder::PayloadSource>,
    /// Per payload set: the extension payload processor its payloads go
    /// through (Montoya `registerPayloadProcessor`), "" for none.
    pub ext_proc: Vec<String>,
    /// Per payload set: its Payload processing rules, in order (#891).
    pub rules: Vec<Vec<intruder::ProcessingRule>>,
    /// Shared table state for the intruder result list.
    pub table: table::TableState,
}

impl Default for IntruderView {
    fn default() -> Self {
        IntruderView {
            sub: 0,
            target: String::new(),
            update_host: true,
            pane: msgpane::PaneState {
                view: 1,
                ..Default::default()
            },
            dock: 0,
            set_sel: 0,
            add: String::new(),
            load_path: String::new(),
            paste_pending: false,
            results_open: false,
            attack_no: 0,
            row_sel: None,
            res_req_pane: msgpane::PaneState::default(),
            res_resp_pane: msgpane::PaneState::default(),
            x: intruder_ui::IntruderExtra::default(),
            req: String::new(),
            https: false,
            payloads: "admin\n' OR 1=1--\ntest".to_string(),
            attack: intruder::AttackType::Sniper,
            sets: vec![String::new()],
            sources: Vec::new(),
            ext_proc: Vec::new(),
            rules: Vec::new(),
            table: table::TableState::sorted(),
        }
    }
}
