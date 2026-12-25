use eframe::egui;

use super::*;
use crate::msgpane::{PaneState, editable_pane, message_pane};

const KEY: &str = "000102030405060708090A0B0C0D0E0F10111213";
/// Pair(Pair("-123456789", null), null) with its HMAC-SHA1.
const SIGNED: &str = "%2FwEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8%2FYnbmoocPOHSYUA%3D";
/// The same holding "role=admin", signed by Python's hmac.
const ADMIN: &str = "%2FwEPDwUKcm9sZT1hZG1pbmRkx5a2rteu9tsW6QMUkiyJBbcXF0Q%3D";

type Texts = Vec<(String, egui::Pos2)>;

fn frame(ctx: &egui::Context, events: Vec<egui::Event>, draw: &mut dyn FnMut(&mut Ui)) -> Texts {
    let screen = egui::Rect::from_min_size(egui::pos2(0.0, 0.0), egui::vec2(900.0, 1600.0));
    let raw = egui::RawInput {
        screen_rect: Some(screen),
        events,
        ..Default::default()
    };
    let out = ctx.run_ui(raw, |ui| {
        egui::CentralPanel::default().show(ui, |ui| draw(ui));
    });
    let texts = out
        .shapes
        .iter()
        .filter_map(|cs| match &cs.shape {
            egui::epaint::Shape::Text(t) => Some((
                t.galley.text().to_string(),
                egui::Rect::from_min_size(t.pos, t.galley.size()).center(),
            )),
            _ => None,
        })
        .collect();
    out.drop_without_applying_deltas();
    texts
}

fn click(ctx: &egui::Context, label: &str, draw: &mut dyn FnMut(&mut Ui)) -> Texts {
    let texts = frame(ctx, Vec::new(), draw);
    let at = texts
        .iter()
        .find(|(t, _)| t == label)
        .unwrap_or_else(|| panic!("{label:?} is not painted: {texts:?}"))
        .1;
    frame(ctx, vec![egui::Event::PointerMoved(at)], draw);
    for pressed in [true, false] {
        let press = egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(ctx, vec![press], draw);
    }
    frame(ctx, Vec::new(), draw)
}

fn painted(texts: &Texts, part: &str) -> bool {
    texts.iter().any(|(t, _)| t.contains(part))
}

fn post(value: &str) -> String {
    let body = format!("__VIEWSTATE={value}&__VIEWSTATEGENERATOR=CA0B0334&q=1");
    format!(
        "POST /a.aspx HTTP/1.1\r\nHost: h.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn the_tab_is_offered_only_for_a_message_that_holds_state() {
    let ctx = egui::Context::default();
    let mut st = PaneState {
        view: 1,
        ..Default::default()
    };
    let plain = b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec();
    let texts = frame(&ctx, Vec::new(), &mut |ui| {
        message_pane(ui, "vs", "Request", Some(&plain), &mut st, false, 1500.0);
    });
    assert!(!painted(&texts, "ViewState"), "{texts:?}");
    let with = post(SIGNED).into_bytes();
    let mut draw = |ui: &mut Ui| {
        message_pane(ui, "vs", "Request", Some(&with), &mut st, false, 1500.0);
    };
    let texts = click(&ctx, "ViewState", &mut draw);
    assert!(painted(&texts, "__VIEWSTATE (body)"), "{texts:?}");
    assert!(
        painted(&texts, "Protected by a MAC of 20 bytes (SHA1)"),
        "{texts:?}"
    );
    assert!(painted(&texts, "first: String \"-123456789\""), "{texts:?}");
    assert!(
        painted(&texts, "Build value"),
        "a read-only pane builds, it does not apply"
    );
    // A page: the hidden field of a response.
    let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<input type=\"hidden\" name=\"__VIEWSTATE\" value=\"/wEPDwUKLTEyMzQ1Njc4OWRk\" />".to_vec();
    let mut st = PaneState {
        view: 1,
        ..Default::default()
    };
    let mut draw = |ui: &mut Ui| {
        message_pane(
            ui,
            "vs-page",
            "Response",
            Some(&page),
            &mut st,
            true,
            1500.0,
        );
    };
    let texts = click(&ctx, "ViewState", &mut draw);
    assert!(painted(&texts, "__VIEWSTATE (page)"), "{texts:?}");
    assert!(
        painted(&texts, "Not protected: no MAC follows the data"),
        "{texts:?}"
    );
    assert!(painted(&texts, "The passive check"), "{texts:?}");
}

#[test]
fn a_branch_closes_and_opens_and_a_row_is_picked() {
    let ctx = egui::Context::default();
    let mut st = PaneState {
        view: VIEW,
        ..Default::default()
    };
    let with = post(SIGNED).into_bytes();
    let mut draw = |ui: &mut Ui| {
        message_pane(ui, "vs", "Request", Some(&with), &mut st, false, 1500.0);
    };
    let texts = click(&ctx, "first: String \"-123456789\"", &mut draw);
    assert!(painted(&texts, "Value at 0.0"), "{texts:?}");
    let draft = st.viewstate.draft.as_mut().unwrap();
    assert_eq!(draft.text, "-123456789");
    assert_eq!(draft.rows.len(), 5);
    draft.toggle(&[0]);
    assert_eq!(
        draft.rows.len(),
        3,
        "the inner pair's two values are hidden"
    );
    assert!(draft.is_closed(&[0]));
    draft.toggle(&[0]);
    assert_eq!(draft.rows.len(), 5);
}

#[test]
fn an_edited_value_is_signed_and_written_into_the_message() {
    let ctx = egui::Context::default();
    let mut st = PaneState {
        view: VIEW,
        ..Default::default()
    };
    let mut text = post(SIGNED);
    {
        let mut draw = |ui: &mut Ui| {
            editable_pane(ui, "vs", "Request", &mut text, &mut st, 1500.0);
        };
        // Nothing changed yet: applying leaves the message alone.
        let texts = click(&ctx, "Apply to message", &mut draw);
        assert!(painted(&texts, "unchanged"), "{texts:?}");
        click(&ctx, "first: String \"-123456789\"", &mut draw);
    }
    assert_eq!(text, post(SIGNED));
    // What typing in the value field and the key field leaves behind.
    assert_eq!(
        st.viewstate.form.generator, "CA0B0334",
        "taken from the message"
    );
    assert_eq!(
        st.viewstate.form.alg,
        MacAlg::Sha1,
        "taken from the MAC's length"
    );
    st.viewstate.draft.as_mut().unwrap().text = "role=admin".into();
    st.viewstate.form.key = KEY.into();
    let mut draw = |ui: &mut Ui| {
        editable_pane(ui, "vs", "Request", &mut text, &mut st, 1500.0);
    };
    let texts = click(&ctx, "Check the MAC", &mut draw);
    assert!(
        painted(&texts, "The MAC verifies with this key (SHA1)."),
        "{texts:?}"
    );
    let texts = click(&ctx, "Set value", &mut draw);
    assert!(painted(&texts, "first: String \"role=admin\""), "{texts:?}");
    click(&ctx, "Sign with the validation key", &mut draw);
    let texts = click(&ctx, "Apply to message", &mut draw);
    assert!(painted(&texts, "Written into the message."), "{texts:?}");
    assert_eq!(text, post(ADMIN), "value, MAC and Content-Length");
    // The tab now shows what was written, and its MAC verifies.
    let draft = st.viewstate.draft.as_ref().unwrap();
    assert!(!draft.edited);
    let key = st.viewstate.form.mac_key().unwrap();
    assert!(draft.reading.state().unwrap().verify(&key));
}

#[test]
fn the_mac_can_be_kept_or_removed_and_a_wrong_key_says_so() {
    let field = |value: &str| Field {
        name: "__VIEWSTATE".into(),
        place: "body",
        span: None,
        coding: vs::Coding::Plain,
        value: value.into(),
    };
    let signed = "/wEPDwUKLTEyMzQ1Njc4OWRk6MET6Hb2Tpd8/YnbmoocPOHSYUA=";
    let mut draft = Draft::of(&field(signed));
    let mut form = Form::default();
    assert_eq!(
        draft.build(&form).unwrap(),
        signed,
        "nothing changed, MAC kept"
    );
    draft.pick(&[0, 0]);
    draft.text = "role=admin".into();
    draft.set_picked();
    assert!(draft.edited);
    form.how = How::Remove;
    assert_eq!(draft.build(&form).unwrap(), "/wEPDwUKcm9sZT1hZG1pbmRk");
    form.how = How::Sign;
    assert!(draft.build(&form).unwrap_err().contains("validation key"));
    form.key = KEY.into();
    form.generator = "CA0B0334".into();
    assert_eq!(
        draft.build(&form).unwrap(),
        "/wEPDwUKcm9sZT1hZG1pbmRkx5a2rteu9tsW6QMUkiyJBbcXF0Q="
    );
    // A kind the value cannot take leaves the tree as it was.
    draft.pick(&[1]);
    draft.text = "x".into();
    draft.set_picked();
    assert!(draft.note.contains("a null has no value"), "{}", draft.note);
    draft.kind = KINDS.iter().position(|k| *k == "bool").unwrap();
    draft.text = "true".into();
    draft.set_picked();
    assert_eq!(draft.rows[4].value.as_deref(), Some("true"));
    draft.revert();
    assert_eq!(draft.build(&Form::default()).unwrap(), signed);
    // The form's Debug never shows the key.
    let pane = Pane {
        form: Box::new(form),
        ..Default::default()
    };
    assert!(!format!("{pane:?}").contains("00010203"));
}

#[test]
fn an_encrypted_value_is_described_and_offers_no_tree() {
    let ctx = egui::Context::default();
    let mut st = PaneState {
        view: VIEW,
        ..Default::default()
    };
    let mut text = post("jBHwM5pAB10%3D&__VIEWSTATEENCRYPTED=");
    let mut draw = |ui: &mut Ui| {
        editable_pane(ui, "vs", "Request", &mut text, &mut st, 1500.0);
    };
    let texts = frame(&ctx, Vec::new(), &mut draw);
    let texts = if painted(&texts, "Encrypted") {
        texts
    } else {
        frame(&ctx, Vec::new(), &mut draw)
    };
    assert!(
        painted(&texts, "Encrypted: the page sends __VIEWSTATEENCRYPTED"),
        "{texts:?}"
    );
    assert!(!painted(&texts, "Apply to message"), "{texts:?}");
}

#[test]
fn a_large_state_is_laid_out_closed_and_only_where_it_shows() {
    // An ArrayList of 60,000 strings: more rows than are laid out at once.
    let mut bytes = vec![0xff, 0x01, 0x16, 0xe0, 0xd4, 0x03];
    for _ in 0..60_000 {
        bytes.extend([0x05, 0x01, b'a']);
    }
    let field = Field {
        name: "__VIEWSTATE".into(),
        place: "body",
        span: None,
        coding: vs::Coding::Plain,
        value: webprobe_core::util::b64_encode(&bytes),
    };
    let mut draft = Draft::of(&field);
    assert!(draft.starts_closed);
    assert_eq!(draft.rows.len(), 1 + 60_000.min(ROWS_MAX - 1));
    assert!(draft.rows_cut);
    draft.toggle(&[]);
    assert_eq!(draft.rows.len(), 1, "the root closes");
    assert!(!draft.rows_cut);
}
