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
    /// The attack's number (#1253: counted across tabs, as Burp numbers
    /// its attacks) and its results window.
    pub attack_no: usize,
    pub win: intruder_ui::AttackWindow,
    /// Intruder attack settings, running attack and results-window state (C-05..C-07).
    pub x: intruder_ui::IntruderExtra,
    pub req: String,
    /// The tags that came into `req` with somebody else's text: they are
    /// text (`conversion_tags::traffic`).
    pub text_tags: webprobe_core::conversion_tags::traffic::Names,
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
    /// #663: the Intruder tabs. This view is the active tab's; the others
    /// are parked here.
    pub tabs: IntruderTabs,
}

/// #663: Burp's numbered Intruder tabs. Each tab owns a whole
/// [`IntruderView`] (request, positions, payloads, settings, attack). The
/// active tab's view is the one in `App::intr`; the others wait in
/// `parked`, and an attack in a parked tab keeps running.
#[derive(Default)]
pub struct IntruderTabs {
    /// Tab names, in order. Empty until a second tab exists: one tab "1".
    pub names: Vec<String>,
    /// Every tab's view but the active one's (None at `active`).
    pub parked: Vec<Option<Box<IntruderView>>>,
    pub active: usize,
    /// Number of the next tab Burp-style ("1", "2", ...).
    pub next_no: usize,
}

impl IntruderView {
    /// Put a request in the tab that the user did not write: its tags are
    /// text, whether Intruder's switch is on now or later.
    pub fn fill_from_traffic(&mut self, req: String) {
        self.text_tags = webprobe_core::conversion_tags::traffic::names_in_template(&req);
        self.req = req;
    }

    /// For a request just put in the tab: when its Host header names another
    /// place than the target, it is sent with that header (#1870).
    pub fn keep_other_host_header(&mut self) {
        use crate::{net, repeater_ops::Service, util};
        let default = if self.https { 443 } else { 80 };
        let authority = |text: &str| {
            let (host, port) = net::split_h_p(text, default);
            Service::new(&host, port, self.https)
                .authority()
                .to_ascii_lowercase()
        };
        let Some((_, target)) = self.target.split_once("://") else {
            return;
        };
        let sent = util::get_header(&util::parse_http(self.req.as_bytes()).headers, "Host");
        if sent.map(|sent| authority(&sent)) != Some(authority(target.trim_end_matches('/'))) {
            self.update_host = false;
        }
    }

    fn ensure_tabs(&mut self) {
        if self.tabs.names.is_empty() {
            self.tabs.names = vec!["1".into()];
            self.tabs.parked = vec![None];
            self.tabs.active = 0;
            self.tabs.next_no = 2;
        }
    }

    /// Tab names, in order (one tab "1" until another is opened).
    pub fn tab_names(&self) -> Vec<String> {
        if self.tabs.names.is_empty() {
            vec!["1".into()]
        } else {
            self.tabs.names.clone()
        }
    }

    pub fn active_tab(&self) -> usize {
        self.tabs.active
    }

    /// Show tab `to`; the current tab is parked as it is.
    pub fn switch_tab(&mut self, to: usize) {
        self.ensure_tabs();
        if to == self.tabs.active || to >= self.tabs.names.len() {
            return;
        }
        let mut tabs = std::mem::take(&mut self.tabs);
        let Some(next) = tabs.parked[to].take() else {
            self.tabs = tabs;
            return;
        };
        let current = std::mem::replace(self, *next);
        tabs.parked[tabs.active] = Some(Box::new(current));
        tabs.active = to;
        self.tabs = tabs;
    }

    /// Open a new, empty tab after the others and show it. `name` is the
    /// tab's title (Montoya `sendToIntruder(request, tabName)`); None
    /// numbers it. Returns its index.
    pub fn new_tab(&mut self, name: Option<String>) -> usize {
        let (from, collapsed) =
            crate::ui_prefs::with(|p| (p.tools.intruder_new_tab, p.tools.intruder_panel_collapsed));
        self.new_tab_from(name, from, collapsed)
    }

    /// [`new_tab`](Self::new_tab) with Settings > Intruder's "New tab
    /// configuration" and side panel choice given.
    pub fn new_tab_from(
        &mut self,
        name: Option<String>,
        from: crate::ui_prefs::NewIntruderTab,
        panel_collapsed: bool,
    ) -> usize {
        use crate::ui_prefs::NewIntruderTab;
        self.ensure_tabs();
        let source = match from {
            NewIntruderTab::Default => None,
            NewIntruderTab::CopyFirst => Some(0),
            NewIntruderTab::CopyLast => Some(self.tabs.names.len() - 1),
        };
        let copied = source.and_then(|at| {
            let view = if at == self.tabs.active {
                Some(&*self)
            } else {
                self.tabs.parked.get(at).and_then(|v| v.as_deref())
            };
            view.map(IntruderView::configuration)
        });
        let mut tabs = std::mem::take(&mut self.tabs);
        let name = name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| {
            let n = tabs.next_no.to_string();
            tabs.next_no += 1;
            n
        });
        let current = std::mem::take(self);
        tabs.parked[tabs.active] = Some(Box::new(current));
        tabs.names.push(name);
        tabs.parked.push(None);
        tabs.active = tabs.names.len() - 1;
        self.tabs = tabs;
        if let Some(config) = copied {
            self.take_configuration(config);
        }
        if panel_collapsed {
            self.dock = 3;
        }
        self.tabs.active
    }

    /// The tab's attack configuration: attack type, payloads and settings,
    /// without its request, target or results.
    fn configuration(&self) -> IntruderView {
        let mut out = IntruderView {
            attack: self.attack,
            sets: self.sets.clone(),
            sources: self.sources.clone(),
            ext_proc: self.ext_proc.clone(),
            rules: self.rules.clone(),
            update_host: self.update_host,
            ..IntruderView::default()
        };
        out.x.settings = self.x.settings.clone();
        out
    }

    fn take_configuration(&mut self, config: IntruderView) {
        self.attack = config.attack;
        self.sets = config.sets;
        self.sources = config.sources;
        self.ext_proc = config.ext_proc;
        self.rules = config.rules;
        self.update_host = config.update_host;
        self.x.settings = config.x.settings;
    }

    /// A tab Send to Intruder fills: the current one while it is still
    /// empty (no request, no attack), else a new one, as in Burp.
    pub fn tab_for_send(&mut self, name: Option<String>) {
        let fresh =
            self.req.trim().is_empty() && self.x.run.is_none() && self.x.preparing.is_none();
        if fresh && name.is_none() {
            return;
        }
        if fresh && self.tabs.names.len() <= 1 {
            // The only tab, still empty: name it.
            self.ensure_tabs();
            if let Some(n) = name.filter(|n| !n.trim().is_empty()) {
                let at = self.tabs.active;
                self.tabs.names[at] = n;
            }
            return;
        }
        self.new_tab(name);
    }

    pub fn rename_tab(&mut self, at: usize, name: &str) {
        self.ensure_tabs();
        if let Some(n) = self.tabs.names.get_mut(at)
            && !name.trim().is_empty()
        {
            *n = name.trim().to_string();
        }
    }

    /// Close tab `at` and stop its attack. The last tab is never removed:
    /// closing it leaves one empty tab, as in Burp.
    pub fn close_tab(&mut self, at: usize) {
        self.ensure_tabs();
        if at >= self.tabs.names.len() {
            return;
        }
        if self.tabs.names.len() == 1 {
            self.stop_attack();
            let next_no = self.tabs.next_no;
            *self = IntruderView::default();
            self.ensure_tabs();
            self.tabs.next_no = next_no;
            return;
        }
        if at == self.tabs.active {
            let to = if at + 1 < self.tabs.names.len() {
                at + 1
            } else {
                at - 1
            };
            self.switch_tab(to);
        }
        let mut tabs = std::mem::take(&mut self.tabs);
        if let Some(mut closed) = tabs.parked.remove(at) {
            closed.stop_attack();
        }
        tabs.names.remove(at);
        if tabs.active > at {
            tabs.active -= 1;
        }
        self.tabs = tabs;
    }

    /// Stop this view's attack (or the one being prepared).
    pub fn stop_attack(&mut self) {
        use std::sync::atomic::Ordering;
        if let Some((_, cancel)) = self.x.preparing.take() {
            cancel.store(true, Ordering::SeqCst);
        }
        if let Some(r) = &self.x.run {
            r.stop.store(true, Ordering::SeqCst);
            r.paused.store(false, Ordering::SeqCst);
        }
    }

    /// An attack runs in a parked tab.
    pub fn parked_running(&self) -> bool {
        self.tabs
            .parked
            .iter()
            .flatten()
            .any(|v| v.x.preparing.is_some() || v.x.run.as_ref().is_some_and(|r| r.is_running()))
    }

    /// The parked tabs' views with their positions (for a project save).
    pub fn parked_views(&self) -> impl Iterator<Item = (usize, &IntruderView)> {
        self.tabs
            .parked
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.as_deref().map(|v| (i, v)))
    }

    /// Replace every tab (a project open): `views` in order with their
    /// names, `active` shown. Running attacks in the old tabs stop.
    pub fn set_tabs(&mut self, mut views: Vec<(String, IntruderView)>, active: usize) {
        self.stop_attack();
        for v in self.tabs.parked.iter_mut().flatten() {
            v.stop_attack();
        }
        if views.is_empty() {
            views.push(("1".into(), IntruderView::default()));
        }
        let active = active.min(views.len() - 1);
        let next_no = views
            .iter()
            .filter_map(|(n, _)| n.parse::<usize>().ok())
            .max()
            .unwrap_or(0)
            .max(views.len())
            + 1;
        let mut tabs = IntruderTabs {
            names: Vec::new(),
            parked: Vec::new(),
            active,
            next_no,
        };
        let mut shown = None;
        for (i, (name, v)) in views.into_iter().enumerate() {
            tabs.names.push(name);
            if i == active {
                shown = Some(v);
                tabs.parked.push(None);
            } else {
                tabs.parked.push(Some(Box::new(v)));
            }
        }
        *self = shown.unwrap_or_default();
        self.tabs = tabs;
    }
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
            attack_no: 0,
            win: intruder_ui::AttackWindow::default(),
            x: intruder_ui::IntruderExtra::default(),
            req: String::new(),
            text_tags: Default::default(),
            https: false,
            payloads: "admin\n' OR 1=1--\ntest".to_string(),
            attack: intruder::AttackType::Sniper,
            sets: vec![String::new()],
            sources: Vec::new(),
            ext_proc: Vec::new(),
            rules: Vec::new(),
            tabs: IntruderTabs::default(),
        }
    }
}

#[cfg(test)]
mod new_tab_tests {
    use super::*;
    use crate::ui_prefs::NewIntruderTab;

    /// "New tab configuration": default, the first tab's or the last tab's.
    #[test]
    fn a_new_tab_takes_the_configuration_the_setting_names() {
        let mut view = IntruderView {
            attack: intruder::AttackType::Pitchfork,
            sets: vec!["first".into()],
            req: "GET / HTTP/1.1".into(),
            ..IntruderView::default()
        };
        view.new_tab_from(None, NewIntruderTab::Default, false);
        assert_eq!(view.attack, intruder::AttackType::Sniper);
        view.attack = intruder::AttackType::ClusterBomb;
        view.sets = vec!["last".into()];
        view.new_tab_from(None, NewIntruderTab::CopyFirst, false);
        assert_eq!(view.attack, intruder::AttackType::Pitchfork);
        assert_eq!(view.sets, ["first"]);
        assert!(view.req.is_empty(), "the request is not copied");
        view.switch_tab(1);
        view.new_tab_from(None, NewIntruderTab::CopyLast, true);
        assert_eq!(view.attack, intruder::AttackType::Pitchfork);
        assert_eq!(view.dock, 3);
    }
}
