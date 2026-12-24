// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::*;
use webprobe_core::byte_text;

pub(crate) fn decoder(app: &mut App, ui: &mut Ui) {
    use crate::decoder_ops::Op;
    // Burp's Decoder (live 52685): a stack of stages; each is a text area
    // with Text/Hex, Decode as / Encode as / Hash and Smart decode on the
    // right. Applying an operation replaces every stage below with its result.
    let stages = 1 + app.decoder.chain.len();
    let mut apply: Option<(usize, Op)> = None;
    let mut clear: Option<usize> = None;
    // #1674: a stage was typed in this frame.
    let mut edited = false;
    egui::ScrollArea::vertical().id_salt("decoder_stages").auto_shrink([false, false]).show(ui, |ui| {
        for k in 0..stages {
            ui.horizontal_top(|ui| {
                let w = (ui.available_width() - 230.0).max(200.0);
                let hex = if k == 0 { app.decoder.hex } else { app.decoder.chain[k - 1].1 };
                egui::Frame::NONE.stroke(egui::Stroke::new(1.0, theme::line())).fill(theme::surface()).show(ui, |ui| {
                    ui.set_width(w);
                    let bytes: &mut Vec<u8> = if k == 0 { &mut app.decoder.input } else { &mut app.decoder.chain[k - 1].0 };
                    // #958: the stage is bytes. Text shows them as UTF-8, and
                    // a byte that is not text as a character of its own, so
                    // an edit leaves it as it is (#1878); Hex edits the bytes
                    // as hex pairs.
                    if hex {
                        let buf = app.decoder.hex_edit.entry(k).or_insert_with(|| hex_pairs(bytes));
                        if ui.add(egui::TextEdit::multiline(buf).font(egui::TextStyle::Monospace).desired_rows(6).desired_width(w - 8.0).frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(4, 2)))).changed()
                        {
                            edited = true;
                            if let Some(parsed) = parse_hex_pairs(buf) {
                                *bytes = parsed;
                            }
                        }
                    } else {
                        app.decoder.hex_edit.remove(&k);
                        let mut text = byte_text::from_wire(bytes);
                        if ui.add(egui::TextEdit::multiline(&mut text).font(egui::TextStyle::Monospace).desired_rows(6).desired_width(w - 8.0).frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(4, 2)))).changed() {
                            edited = true;
                            *bytes = byte_text::to_bytes(&text).into_owned();
                        }
                    }
                });
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.set_width(210.0);
                    ui.horizontal(|ui| {
                        let mut h = hex;
                        if ui.radio(!h, "Text").clicked() { h = false; }
                        if ui.radio(h, "Hex").clicked() { h = true; }
                        if k == 0 { app.decoder.hex = h; } else { app.decoder.chain[k - 1].1 = h; }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let _ = ui.add(egui::Button::new(RichText::new(theme::icon::QUESTION).size(15.0)).frame(false)).on_hover_text("Transform the data with the menus below; each result opens a new panel underneath.");
                        });
                    });
                    for (label, ops) in [
                        ("Decode as ...", vec![Op::UrlDecode, Op::HtmlDecode, Op::Base64Decode, Op::AsciiHexDecode, Op::HexDecode, Op::OctalDecode, Op::BinaryDecode, Op::GzipDecode]),
                        ("Encode as ...", vec![Op::UrlEncode, Op::HtmlEncode, Op::Base64Encode, Op::AsciiHexEncode, Op::HexEncode, Op::OctalEncode, Op::BinaryEncode, Op::GzipEncode]),
                        ("Hash ...", crate::decoder_ops::hash_menu_ops()),
                    ] {
                        egui::ComboBox::from_id_salt((label, k)).width(200.0).selected_text(label).show_ui(ui, |ui| {
                            for op in ops {
                                if ui.selectable_label(false, op_label(op)).clicked() {
                                    apply = Some((k, op));
                                }
                            }
                        });
                    }
                    if ui.add_sized([200.0, 22.0], egui::Button::new(RichText::new("Smart decode").strong())).clicked() {
                        apply = Some((k, Op::SmartDecode));
                    }
                    if ui.add_sized([200.0, 22.0], egui::Button::new("Clear")).on_hover_text(if k == 0 { "Clear the input and every stage below it" } else { "Remove this stage and the ones below it" }).clicked() {
                        clear = Some(k);
                    }
                });
            });
            ui.add_space(8.0);
        }
        if !app.decoder.error.is_empty() {
            ui.label(RichText::new(&app.decoder.error).size(12.5).color(theme::issue_colour("high")));
        }
    });
    if edited {
        input_edited(&mut app.decoder);
    }
    if let Some(k) = clear {
        clear_stage(&mut app.decoder, k);
    } else if let Some((k, op)) = apply {
        push_stage(&mut app.decoder, k, op);
    }
}

/// A stage's text was edited: the message of the last failed transform was
/// about what the stage held before, so it goes (#1674).
pub(crate) fn input_edited(state: &mut crate::tool_state::DecoderState) {
    state.error.clear();
}

/// Drop a decoder stage. Stage 0 clears the input and the whole chain.
pub(crate) fn clear_stage(state: &mut crate::tool_state::DecoderState, stage: usize) {
    state.hex_edit.clear();
    if stage == 0 {
        state.input.clear();
        state.chain.clear();
        state.output.clear();
    } else {
        state.chain.truncate(stage.saturating_sub(1));
        state.output = state
            .chain
            .last()
            .map(|(bytes, _)| bytes.clone())
            .unwrap_or_else(|| state.input.clone());
    }
    state.error.clear();
}

/// #958: a stage's bytes as the Hex view's editable text: lowercase pairs,
/// 16 to a line.
pub(crate) fn hex_pairs(bytes: &[u8]) -> String {
    bytes
        .chunks(16)
        .map(|line| {
            line.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The bytes a Hex view text holds, when it is whole hex pairs (spaces and
/// line breaks between them are ignored); None while it is not.
pub(crate) fn parse_hex_pairs(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

/// Apply one transform under stage `k`. A failure stays in `error` and leaves
/// the chain as it was.
pub(crate) fn push_stage(
    state: &mut crate::tool_state::DecoderState,
    stage: usize,
    op: crate::decoder_ops::Op,
) {
    let src = if stage == 0 {
        state.input.clone()
    } else {
        state
            .chain
            .get(stage - 1)
            .map(|(bytes, _)| bytes.clone())
            .unwrap_or_default()
    };
    match crate::decoder_ops::apply_bytes(op, &src) {
        Ok(out) => {
            state.error.clear();
            state.hex_edit.retain(|k, _| *k <= stage);
            state.chain.truncate(stage);
            state.chain.push((out.clone(), false));
            state.output = out;
        }
        Err(e) => state.error = e.to_string(),
    }
}

pub(crate) fn op_label(op: crate::decoder_ops::Op) -> &'static str {
    use crate::decoder_ops::Op::*;
    match op {
        UrlEncode => "URL encode",
        UrlDecode => "URL decode",
        HtmlEncode => "HTML encode",
        HtmlDecode => "HTML decode",
        Base64Encode => "Base64 encode",
        Base64Decode => "Base64 decode",
        AsciiHexEncode => "ASCII hex encode",
        AsciiHexDecode => "ASCII hex decode",
        HexEncode => "Hex encode",
        HexDecode => "Hex decode",
        OctalEncode => "Octal encode",
        OctalDecode => "Octal decode",
        BinaryEncode => "Binary encode",
        BinaryDecode => "Binary decode",
        GzipEncode => "GZIP -> Base64",
        GzipDecode => "Base64 GZIP -> UTF-8",
        Rot13 => "ROT13",
        Md5 => "MD5",
        Sha1 => "SHA-1",
        Sha256 => "SHA-256",
        Sha512 => "SHA-512",
        Hash(spec) => spec.label,
        SmartDecode => "Smart decode",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_removes_the_chain_and_a_failed_decode_does_not_become_a_stage() {
        let mut state = crate::tool_state::DecoderState {
            input: b"hello".to_vec(),
            chain: vec![(b"aGVsbG8=".to_vec(), false)],
            output: b"aGVsbG8=".to_vec(),
            ..Default::default()
        };
        clear_stage(&mut state, 1);
        assert!(state.chain.is_empty());
        assert_eq!(state.output, b"hello");
        push_stage(&mut state, 0, crate::decoder_ops::Op::Base64Decode);
        assert!(state.chain.is_empty(), "hello is not base64");
        assert!(!state.error.is_empty());
        assert_eq!(state.input, b"hello");
        // #1674: the message was about the old input; an edit removes it.
        input_edited(&mut state);
        assert!(state.error.is_empty());
    }

    /// #958 acceptance: Base64 "oA==" decodes to the byte a0 (shown as
    /// "a0" in the Hex view) and encodes back to "oA=="; Hex edits bytes.
    #[test]
    fn a_lone_high_byte_survives_the_chain() {
        let mut state = crate::tool_state::DecoderState {
            input: b"oA==".to_vec(),
            ..Default::default()
        };
        push_stage(&mut state, 0, crate::decoder_ops::Op::Base64Decode);
        assert_eq!(state.chain[0].0, [0xa0]);
        assert_eq!(hex_pairs(&state.chain[0].0), "a0");
        push_stage(&mut state, 1, crate::decoder_ops::Op::Base64Encode);
        assert_eq!(state.chain[1].0, b"oA==");
        assert_eq!(parse_hex_pairs("a0 ff\n41"), Some(vec![0xa0, 0xff, 0x41]));
        assert_eq!(parse_hex_pairs("a0 f"), None, "half a pair waits");
        assert_eq!(parse_hex_pairs("zz"), None);
    }

    /// #958: the lone byte survives a project save and load (through the
    /// file format), and an older file without bytes loads its text.
    #[test]
    fn decoder_bytes_survive_a_project_round_trip() {
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        app.decoder.input = b"oA==".to_vec();
        push_stage(&mut app.decoder, 0, crate::decoder_ops::Op::Base64Decode);
        let data = crate::project_io::project_snapshot(&mut app);
        let json = serde_json::to_string(&data).unwrap();
        let mut data: webprobe_core::project::ProjectData = serde_json::from_str(&json).unwrap();
        let mut other = crate::App::new(webprobe_core::net::Shared::in_memory());
        crate::project_io::apply_project(&mut other, &data, true);
        assert_eq!(other.decoder.input, b"oA==");
        assert_eq!(other.decoder.chain[0].0, [0xa0]);
        assert_eq!(other.decoder.output, [0xa0]);
        // An older file: text only.
        data.decoder.steps[0].output_b64 = None;
        data.decoder.steps[0].output = "plain".into();
        let mut old = crate::App::new(webprobe_core::net::Shared::in_memory());
        crate::project_io::apply_project(&mut old, &data, true);
        assert_eq!(old.decoder.chain[0].0, b"plain");
    }
}
