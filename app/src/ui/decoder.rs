// Split from ui.rs (L5, issue #35). Item bodies unchanged; visibility
// promoted to pub(crate) where siblings across the split need access.

use super::decoder_part::{Part, Shown, on_part, part_after_edit};
use super::*;
use crate::saved_items_ui::Act;
use webprobe_core::arg_ops::BUILT_IN;
use webprobe_core::byte_text;
use webprobe_core::decoder_ops::DecodeError;
use webprobe_core::jwt_keys::{JwtKeyError, JwtKeyStore};
use webprobe_core::saved_items::{Kind, Recipe, RecipeStep};
use webprobe_core::steps::Step;

pub(crate) fn decoder(app: &mut App, ui: &mut Ui) {
    use crate::decoder_ops::Op;
    // Burp's Decoder (live 52685): a stack of stages; each is a text area
    // with Text/Hex, Decode as / Encode as / Hash and Smart decode on the
    // right. Applying an operation replaces every stage below with its result.
    let mut apply: Option<(usize, Step)> = None;
    let mut filled: Option<(usize, Step)> = None;
    let mut smart: Option<usize> = None;
    let mut clear: Option<usize> = None;
    // #1674: a stage was typed in this frame: which, and what it held.
    let mut edited: Option<(usize, Vec<u8>)> = None;
    input_from_elsewhere(&mut app.decoder);
    // An operation can take its key from the key store by name.
    app.decoder.keys = Some(webprobe_core::jwt_keys::store(&app.shared));
    egui::ScrollArea::vertical().id_salt("decoder_stages").auto_shrink([false, false]).show(ui, |ui| {
        ui.collapsing("Recipes", |ui| recipes(&mut app.decoder, ui))
            .header_response
            .on_hover_text("The operations below, saved to run on another input");
        for k in 0..app.decoder.chain.len() + 1 {
            if k > 0 && let Some(step) = &app.decoder.chain[k - 1].step {
                let part = if app.decoder.chain[k - 1].part.is_some() { ", of the selection" } else { "" };
                ui.label(RichText::new(format!("{k}. {}{part}", step_heading(step))).strong());
            }
            ui.horizontal_top(|ui| {
                let w = (ui.available_width() - 230.0).max(200.0);
                let hex = if k == 0 { app.decoder.hex } else { app.decoder.chain[k - 1].hex };
                let applied = app.decoder.chain.get(k).and_then(|s| Some((s.part?, part_colour(s.step.as_ref()))));
                egui::Frame::NONE.stroke(egui::Stroke::new(1.0, theme::line())).fill(theme::surface()).show(ui, |ui| {
                    ui.set_width(w);
                    let bytes: &mut Vec<u8> = if k == 0 { &mut app.decoder.input } else { &mut app.decoder.chain[k - 1].bytes };
                    // #958: the stage is bytes. Text shows them as UTF-8, and
                    // a byte that is not text as a character of its own, so
                    // an edit leaves it as it is (#1878); Hex edits the bytes
                    // as hex pairs.
                    if hex {
                        let edit = hex_edit(&mut app.decoder.hex_edit, k, bytes);
                        if stage_text(ui, k, &mut edit.text, true, &mut app.decoder.selected, applied, w)
                            && let Some(parsed) = parse_hex_pairs(&edit.text)
                        {
                            edit.of.clone_from(&parsed);
                            edited = Some((k, std::mem::replace(bytes, parsed)));
                        }
                    } else {
                        app.decoder.hex_edit.remove(&k);
                        let mut text = byte_text::from_wire(bytes);
                        if stage_text(ui, k, &mut text, false, &mut app.decoder.selected, applied, w) {
                            let typed = byte_text::to_bytes(&text).into_owned();
                            edited = Some((k, std::mem::replace(bytes, typed)));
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
                        if k == 0 { app.decoder.hex = h; } else { app.decoder.chain[k - 1].hex = h; }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let _ = ui.add(egui::Button::new(RichText::new(theme::icon::QUESTION).size(15.0)).frame(false)).on_hover_text("Transform the data, or the part you select, with the menus below; each result opens a new panel underneath, and follows when you edit the data.");
                        });
                    });
                    if let Some(step) = find_operation(&mut app.decoder.find, ui) {
                        if step.args.is_empty() {
                            apply = Some((k, step));
                        } else {
                            app.decoder.pending.clear();
                            app.decoder.form = Some((k, step));
                        }
                    }
                    for (label, ops) in [
                        ("Decode as ...", vec![Op::UrlDecode, Op::HtmlDecode, Op::Base64Decode, Op::AsciiHexDecode, Op::HexDecode, Op::OctalDecode, Op::BinaryDecode, Op::GzipDecode]),
                        ("Encode as ...", vec![Op::UrlEncode, Op::HtmlEncode, Op::Base64Encode, Op::AsciiHexEncode, Op::HexEncode, Op::OctalEncode, Op::BinaryEncode, Op::GzipEncode]),
                        ("Hash ...", crate::decoder_ops::hash_menu_ops()),
                    ] {
                        egui::ComboBox::from_id_salt((label, k)).width(200.0).selected_text(label).show_ui(ui, |ui| {
                            for op in ops {
                                if ui.selectable_label(false, op_label(op)).clicked() {
                                    apply = Some((k, Step::plain(crate::decoder_ops::op_name(op))));
                                }
                            }
                        });
                    }
                    egui::ComboBox::from_id_salt(("Transform ...", k)).width(200.0).selected_text("Transform ...").show_ui(ui, |ui| {
                        for op in BUILT_IN {
                            if ui.selectable_label(false, op.label).on_hover_text(op.about).clicked() {
                                let step = Step { op: op.name.into(), args: vec![String::new(); op.max] };
                                if op.max == 0 {
                                    apply = Some((k, step));
                                } else {
                                    app.decoder.pending.clear();
                                    app.decoder.form = Some((k, step));
                                }
                            }
                        }
                    });
                    if ui.add_sized([200.0, 22.0], egui::Button::new(RichText::new("Smart decode").strong())).on_hover_text("Undo every encoding that is recognised, one panel for each").clicked() {
                        smart = Some(k);
                    }
                    if ui.add_sized([200.0, 22.0], egui::Button::new("Clear")).on_hover_text(if k == 0 { "Clear the input and every stage below it" } else { "Remove this stage and the ones below it" }).clicked() {
                        clear = Some(k);
                    }
                    // Below the buttons, so that none of them moves when the
                    // form opens or closes.
                    if let Some(step) = arguments_form(&mut app.decoder.form, app.decoder.keys.as_ref(), &app.decoder.error, k, ui) {
                        filled = Some((k, step));
                    }
                });
            });
            ui.add_space(8.0);
        }
        // With a form open the message is in the form, where the user looks.
        let in_form = app.decoder.form.as_ref().is_some_and(|(stage, _)| *stage <= app.decoder.chain.len());
        if !app.decoder.error.is_empty() && !in_form {
            ui.label(RichText::new(&app.decoder.error).size(12.5).color(theme::issue_colour("high")));
        }
    });
    if let Some((k, old)) = edited {
        stage_edited(&mut app.decoder, k, &old);
    }
    if let Some(k) = clear {
        clear_stage(&mut app.decoder, k);
    } else if let Some(k) = smart {
        // Another operation was chosen: the form, and its message, go.
        app.decoder.form = None;
        smart_decode(&mut app.decoder, k);
    } else if let Some((k, step)) = filled {
        push_filled(&mut app.decoder, k, step);
    } else if let Some((k, step)) = apply {
        app.decoder.form = None;
        app.decoder.pending.clear();
        let part = selection(&app.decoder, k);
        push_part(&mut app.decoder, k, step, part);
    }
}

/// Every operation: its name in the menus, what it does, and its step, with an
/// empty text for each argument.
fn operations() -> impl Iterator<Item = (&'static str, String, Step)> {
    use crate::decoder_ops::{OP_NAMES, hash_menu_ops, op_name};
    let plain = OP_NAMES.iter().map(|(_, op)| *op).chain(hash_menu_ops());
    let plain = plain.map(|op| {
        let name = op_name(op);
        (op_label(op), name.clone(), Step::plain(name))
    });
    let asking = BUILT_IN.iter().map(|op| {
        let step = Step {
            op: op.name.into(),
            args: vec![String::new(); op.max],
        };
        (op.label, format!("{} {}", op.name, op.about), step)
    });
    plain.chain(asking)
}

/// The operations that have every word of `text` in their name or in what they
/// do; those whose name begins with it first, then those with it in the name.
fn matching_operations(text: &str) -> Vec<(&'static str, String, Step)> {
    let text = text.trim().to_lowercase();
    let mut seen = std::collections::HashSet::new();
    let mut found: Vec<_> = operations()
        .filter(|(label, about, _)| {
            let all = format!("{label} {about}").to_lowercase();
            text.split_whitespace().all(|word| all.contains(word)) && seen.insert(*label)
        })
        .collect();
    found.sort_by_key(|(label, ..)| {
        let label = label.to_lowercase();
        (!label.starts_with(&text), !label.contains(&text))
    });
    found
}

/// A button that opens a search over all operations; the one that was chosen.
/// Enter takes the first.
fn find_operation(text: &mut String, ui: &mut Ui) -> Option<Step> {
    let button = ui.add_sized([200.0, 22.0], egui::Button::new("Find an operation ..."));
    if button.clicked() {
        text.clear();
    }
    let mut chosen = None;
    egui::Popup::menu(&button)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            let field = ui.add(
                egui::TextEdit::singleline(text)
                    .hint_text("Name, or what it does")
                    .desired_width(280.0),
            );
            if button.clicked() {
                field.request_focus();
            }
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let found = matching_operations(text);
            if found.is_empty() {
                ui.label("No operation has these words.");
            }
            egui::ScrollArea::vertical()
                .max_height(320.0)
                .show(ui, |ui| {
                    ui.set_width(280.0);
                    for (n, (label, about, step)) in found.into_iter().enumerate() {
                        let row = ui.selectable_label(false, label).on_hover_text(about);
                        if row.clicked() || enter && n == 0 && !text.trim().is_empty() {
                            chosen = Some(step);
                        }
                    }
                });
            if chosen.is_some() {
                ui.close();
            }
        });
    chosen
}

/// The editor of a stage. The text that an operation was applied to is
/// coloured, and the selection stays visible while a menu is used. Whether
/// the text was edited.
fn stage_text(
    ui: &mut Ui,
    k: usize,
    text: &mut String,
    hex: bool,
    selected: &mut Option<(usize, Part)>,
    applied: Option<(Part, egui::Color32)>,
    width: f32,
) -> bool {
    let id = ui.make_persistent_id(("decoder stage", k));
    let mut marks: Vec<_> = applied.into_iter().collect();
    // The editor itself paints the selection while it has the focus.
    if let Some((stage, part)) = *selected
        && stage == k
        && applied.is_none_or(|(done, _)| done != part)
        && !ui.memory(|m| m.has_focus(id))
    {
        marks.push((part, ui.visuals().selection.bg_fill));
    }
    let mut layouter = |ui: &Ui, text: &dyn egui::TextBuffer, wrap: f32| {
        let text = text.as_str();
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let mut job = Shown { text, hex }.job(font, ui.visuals().text_color(), &marks);
        job.wrap.max_width = wrap;
        ui.fonts_mut(|f| f.layout_job(job))
    };
    let out = egui::TextEdit::multiline(text)
        .id(id)
        .font(egui::TextStyle::Monospace)
        .layouter(&mut layouter)
        .desired_rows(6)
        .desired_width(width - 8.0)
        .frame(egui::Frame::NONE.inner_margin(egui::Margin::symmetric(4, 2)))
        .show(ui);
    if let Some(range) = out.cursor_range.filter(|_| out.response.has_focus()) {
        let range = range.as_sorted_char_range();
        let part = Shown { text, hex }.part_of(range.start.into()..range.end.into());
        if part.is_some() || selected.is_some_and(|(stage, _)| stage == k) {
            *selected = part.map(|part| (k, part));
        }
    }
    out.response.changed()
}

/// The colour of the text that `step` was applied to.
fn part_colour(step: Option<&Step>) -> egui::Color32 {
    use crate::decoder_ops::Op;
    let op = step.map(|s| crate::decoder_ops::parse_op(&s.op));
    let colour = match op {
        Some(Some(op)) if op_label(op).ends_with("encode") || op == Op::GzipEncode => theme::warn(),
        Some(Some(op)) if op_label(op).ends_with("decode") || op == Op::GzipDecode => theme::good(),
        _ => theme::accent(),
    };
    colour.gamma_multiply(0.4)
}

/// The selected bytes of stage `k`, when some and not all of it are.
fn selection(state: &crate::tool_state::DecoderState, k: usize) -> Option<Part> {
    let (_, part) = state.selected.filter(|(stage, _)| *stage == k)?;
    let len = stage_bytes(state, k).len();
    (part.1 <= len && part != (0, len)).then_some(part)
}

/// Another tool sent the input: the stages of the last one are not of it.
fn input_from_elsewhere(state: &mut crate::tool_state::DecoderState) {
    if state.input != state.made_from {
        state.chain.clear();
        state.hex_edit.clear();
        state.pending.clear();
        state.error.clear();
        state.form = None;
        state.selected = None;
        state.made_from.clone_from(&state.input);
    }
}

/// Stage `k`, which held `old`, was edited: run the operations below it again.
/// One that fails keeps its place, empty, until the text is one it can read.
fn stage_edited(state: &mut crate::tool_state::DecoderState, k: usize, old: &[u8]) {
    input_edited(state);
    if k == 0 {
        state.made_from.clone_from(&state.input);
    }
    let keys = state.keys.clone();
    let mut old = old.to_vec();
    for i in k..state.chain.len() {
        let new = stage_bytes(state, i);
        let stage = &mut state.chain[i];
        let Some(step) = stage.step.clone() else {
            // An older project does not say what made it.
            state.chain.truncate(i);
            break;
        };
        if let Some(part) = stage.part {
            let Some(part) = part_after_edit(&old, &new, part) else {
                state.chain.truncate(i);
                break;
            };
            stage.part = Some(part);
        }
        let label = step_label(&step).to_string();
        let ran = if arguments_missing(&step) {
            Err(DecodeError(
                "apply it again, its fields were not saved".into(),
            ))
        } else {
            on_part(&new, stage.part, |b| {
                step.run_with(b, &|name| stored_key(keys.as_ref(), name))
            })
        };
        let made = match ran {
            Ok((made, _)) => made,
            Err(e) => {
                if state.error.is_empty() {
                    state.error = format!("{label}: {e}");
                }
                Vec::new()
            }
        };
        old = std::mem::replace(&mut stage.bytes, made);
    }
    if let Some(last) = state.chain.last() {
        state.output.clone_from(&last.bytes);
    }
}

/// Whether `step` comes from a project, which has no arguments, and takes some.
fn arguments_missing(step: &Step) -> bool {
    webprobe_core::arg_ops::find(&step.op).is_some_and(|i| step.args.len() < BUILT_IN[i].max)
}

/// The saved recipes: run one on the input, or save the operations shown.
fn recipes(state: &mut crate::tool_state::DecoderState, ui: &mut Ui) {
    match state.saved.show(ui, Kind::Recipe, 0, false) {
        Some(Act::Use(name)) => match state.saved.library().load::<Recipe>(Kind::Recipe, &name) {
            Ok(recipe) => {
                state.saved.status.clear();
                run_recipe(state, 0, recipe.steps);
            }
            Err(e) => state.saved.status = e.to_string(),
        },
        Some(Act::Save { name, .. }) => match recipe_of(state) {
            Ok(recipe) => {
                let keys = recipe.steps.iter().any(|s| s.ask);
                let left_out = keys.then(|| "its keys".to_string());
                let result = state.saved.library().save(Kind::Recipe, &name, recipe);
                state.saved.saved(&name, left_out.as_slice(), result);
            }
            Err(why) => state.saved.status = why,
        },
        None => {}
    }
}

/// The operations of the stages, in order.
fn recipe_of(state: &crate::tool_state::DecoderState) -> Result<Recipe, String> {
    if state.chain.is_empty() {
        return Err("Apply an operation first: a recipe is the operations shown here".into());
    }
    if state.chain.iter().any(|s| s.part.is_some()) {
        return Err(
            "An operation here is of a selection only, and a recipe runs on all of its input"
                .into(),
        );
    }
    let steps: Option<Vec<&Step>> = state.chain.iter().map(|s| s.step.as_ref()).collect();
    let steps = steps.ok_or("A stage from an older project does not say its operation")?;
    Recipe::of(steps).map_err(|e| e.to_string())
}

/// Run a recipe on stage `stage`. It stops at an operation that fails, and
/// waits at one whose key was not saved until the user fills it in.
pub(crate) fn run_recipe(
    state: &mut crate::tool_state::DecoderState,
    mut stage: usize,
    steps: Vec<RecipeStep>,
) {
    state.form = None;
    state.pending.clear();
    state.error.clear();
    // It runs on all of the stage, also after its form was filled in.
    state.selected = None;
    let mut steps = steps.into_iter();
    while let Some(next) = steps.next() {
        let mut step = Step {
            op: next.op,
            args: next.args,
        };
        // A stored key that is gone, or is no secret, is asked for like a
        // key that was not saved. Its name stays in the field.
        let no_key = (step.key_name()).and_then(|name| stored_key(state.keys.as_ref(), name).err());
        if next.ask || no_key.is_some() {
            if let Some(i) = webprobe_core::arg_ops::find(&step.op) {
                step.args.resize(BUILT_IN[i].max, String::new());
            }
            let label = step_label(&step);
            state.error = match no_key {
                Some(why) => {
                    format!("{label}: {why}. Then apply it; the recipe goes on from there")
                }
                None => {
                    format!("{label}: fill in the key and apply it; the recipe goes on from there")
                }
            };
            // What an earlier run left below would look like its result.
            state.chain.truncate(stage);
            state.form = Some((stage, step));
            state.pending = steps.collect();
            return;
        }
        push_stage(state, stage, step);
        if !state.error.is_empty() {
            return;
        }
        stage += 1;
    }
}

/// Apply the operation whose arguments were filled in, and what is left of
/// the recipe that asked for them.
fn push_filled(state: &mut crate::tool_state::DecoderState, stage: usize, step: Step) {
    let part = selection(state, stage);
    push_part(state, stage, step, part);
    if state.error.is_empty() && !state.pending.is_empty() {
        let rest = std::mem::take(&mut state.pending);
        run_recipe(state, stage + 1, rest);
    }
}

/// The fields for the arguments of the operation chosen under stage `k`.
/// Gives the step when the user applies it; the form stays for another try.
fn arguments_form(
    form: &mut Option<(usize, Step)>,
    keys: Option<&JwtKeyStore>,
    message: &str,
    k: usize,
    ui: &mut Ui,
) -> Option<Step> {
    let (stage, step) = form.as_mut()?;
    if *stage != k {
        return None;
    }
    let op = &BUILT_IN[webprobe_core::arg_ops::find(&step.op)?];
    let mut run = false;
    let mut close = false;
    ui.group(|ui| {
        ui.set_width(186.0);
        ui.label(RichText::new(op.label).strong())
            .on_hover_text(op.about);
        for (i, (name, value)) in op.params.iter().zip(&mut step.args).enumerate() {
            let title = match *name {
                // "Optional" would be wrong: the usual mode, CBC, needs one.
                "Initialization vector" => "Initialization vector (CBC, GCM)".to_string(),
                name if i < op.min => name.to_string(),
                name => format!("{name}, optional"),
            };
            let label = ui.label(title);
            ui.add(egui::TextEdit::singleline(value).desired_width(176.0))
                .labelled_by(label.id)
                .on_hover_text(match *name {
                    "Mode" => "AES/CBC/PKCS5Padding when empty; also ECB, GCM or NoPadding",
                    "Algorithm" => "HS256, HS384, HS512 or none",
                    "Key" | "Secret" => {
                        "Text, or hex:… or base64:… for bytes: not saved in the project. Or key: and the name of a secret of the JWT key store: only the name is saved."
                    }
                    "Initialization vector" | "Additional data (GCM)" => {
                        "Text, or hex:… or base64:… for bytes. Not saved in the project."
                    }
                    _ => op.about,
                });
            if op.key_param() == Some(i) {
                stored_key_choice(keys, k, value, ui);
            }
        }
        ui.horizontal(|ui| {
            run = ui.button("Apply").clicked();
            close = ui.button("Close").clicked();
        });
        // Why the last try failed, or what a recipe waits for.
        if !message.is_empty() {
            ui.label(
                RichText::new(message)
                    .size(12.5)
                    .color(theme::issue_colour("high")),
            );
        }
    });
    let made = run.then(|| step.clone());
    if close {
        // What waits for it goes with it: `run_recipe` and the menu clear
        // `pending` before the next form.
        *form = None;
    }
    made
}

/// Under the field of a key: the secrets of the key store to choose from.
fn stored_key_choice(keys: Option<&JwtKeyStore>, k: usize, value: &mut String, ui: &mut Ui) {
    let Some(store) = keys else { return };
    let all = store.all();
    let mut names: Vec<&str> = Vec::new();
    for (_, key) in all.iter() {
        if key.is_secret() && !names.contains(&key.name.as_str()) {
            names.push(&key.name);
        }
    }
    if !names.is_empty() {
        egui::ComboBox::from_id_salt(("stored key", k))
            .width(176.0)
            .selected_text("Stored key ...")
            .show_ui(ui, |ui| {
                for name in names {
                    if ui.selectable_label(false, name).clicked() {
                        *value = format!("{}{name}", webprobe_core::arg_ops::KEY_PREFIX);
                    }
                }
            })
            .response
            .on_hover_text(
                "Use a secret of the JWT key store by its name. The name is saved, the key is not.",
            );
    }
}

/// The bytes of the secret called `name` in the key store, or why there are
/// none, in words for the user.
fn stored_key(keys: Option<&JwtKeyStore>, name: &str) -> Result<Vec<u8>, DecodeError> {
    let Some(store) = keys else {
        return Err(DecodeError(format!(
            "the key \"{name}\" cannot be looked up: no key store is open"
        )));
    };
    store.all().secret_named(name).map_err(|e| match e {
        JwtKeyError::NoKeyNamed(_) => DecodeError(format!(
            "{e}. Add it under Keys in the JSON Web Token view of a message, or write the key itself"
        )),
        e => DecodeError(e.to_string()),
    })
}

/// A stage's text was edited: the message of the last failed transform was
/// about what the stage held before, so it goes (#1674).
pub(crate) fn input_edited(state: &mut crate::tool_state::DecoderState) {
    state.error.clear();
}

/// Drop a decoder stage. Stage 0 clears the input and the whole chain.
pub(crate) fn clear_stage(state: &mut crate::tool_state::DecoderState, stage: usize) {
    state.hex_edit.clear();
    state.form = None;
    state.selected = None;
    if stage == 0 {
        state.input.clear();
        state.chain.clear();
        state.output.clear();
    } else {
        state.chain.truncate(stage.saturating_sub(1));
        state.output = state
            .chain
            .last()
            .map(|s| s.bytes.clone())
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

/// The Hex view's text of stage `k`, which holds `bytes`: the one that is being
/// edited, or a new one when the bytes are not those it was for.
fn hex_edit<'a>(
    all: &'a mut std::collections::HashMap<usize, crate::tool_state::HexEdit>,
    k: usize,
    bytes: &[u8],
) -> &'a mut crate::tool_state::HexEdit {
    let edit = all.entry(k).or_default();
    if edit.of != bytes || (edit.text.is_empty() && !bytes.is_empty()) {
        edit.text = hex_pairs(bytes);
        edit.of = bytes.to_vec();
    }
    edit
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

fn stage_bytes(state: &crate::tool_state::DecoderState, stage: usize) -> Vec<u8> {
    match stage {
        0 => state.input.clone(),
        _ => state
            .chain
            .get(stage - 1)
            .map(|s| s.bytes.clone())
            .unwrap_or_default(),
    }
}

/// Apply one transform under stage `k`. A failure stays in `error` and leaves
/// the chain as it was.
pub(crate) fn push_stage(state: &mut crate::tool_state::DecoderState, stage: usize, step: Step) {
    push_part(state, stage, step, None);
}

/// [`push_stage`] on a part of the stage. Gives where its result is in the new
/// one.
fn push_part(
    state: &mut crate::tool_state::DecoderState,
    stage: usize,
    step: Step,
    part: Option<Part>,
) -> Option<Part> {
    let keys = state.keys.clone();
    let ran = on_part(&stage_bytes(state, stage), part, |bytes| {
        step.run_with(bytes, &|name| stored_key(keys.as_ref(), name))
    });
    match ran {
        Ok((out, made)) => {
            state.error.clear();
            if stage == 0 {
                state.made_from.clone_from(&state.input);
            }
            state.hex_edit.retain(|k, _| *k <= stage);
            state.chain.truncate(stage);
            state.output = out.clone();
            state.chain.push(crate::tool_state::DecoderStage {
                bytes: out,
                hex: false,
                step: Some(step),
                part,
            });
            Some(made)
        }
        Err(e) => {
            state.error = e.to_string();
            None
        }
    }
}

/// Undo every encoding Smart decode sees in stage `k`, or in what is selected
/// of it, one stage for each.
pub(crate) fn smart_decode(state: &mut crate::tool_state::DecoderState, stage: usize) {
    let mut bytes = stage_bytes(state, stage);
    let mut part = selection(state, stage);
    if let Some((from, to)) = part {
        bytes = bytes[from..to].to_vec();
    }
    let layers = crate::decoder_ops::smart_layers(&bytes);
    if layers.is_empty() {
        state.error = if bytes.is_empty() {
            "nothing to decode".into()
        } else {
            "no decoder layer recognised".into()
        };
    }
    for (i, (op, _)) in layers.into_iter().enumerate() {
        let step = Step::plain(crate::decoder_ops::op_name(op));
        let made = push_part(state, stage + i, step, part);
        // The next layer is in what this one gave.
        part = part.and(made);
    }
}

/// What stands above a stage: the operation, and the stored key it used.
fn step_heading(step: &Step) -> String {
    match step.key_name() {
        Some(name) => format!("{}, key \"{name}\"", step_label(step)),
        None => step_label(step).to_string(),
    }
}

/// What a step is called in the Decoder's menus.
fn step_label(step: &Step) -> &str {
    if let Some(op) = crate::decoder_ops::parse_op(&step.op) {
        return op_label(op);
    }
    webprobe_core::arg_ops::find(&step.op).map_or(step.op.as_str(), |i| BUILT_IN[i].label)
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
            chain: vec![crate::tool_state::DecoderStage {
                bytes: b"aGVsbG8=".to_vec(),
                ..Default::default()
            }],
            output: b"aGVsbG8=".to_vec(),
            ..Default::default()
        };
        clear_stage(&mut state, 1);
        assert!(state.chain.is_empty());
        assert_eq!(state.output, b"hello");
        push_stage(&mut state, 0, Step::plain("base64-decode"));
        assert!(state.chain.is_empty(), "hello is not base64");
        assert!(!state.error.is_empty());
        assert_eq!(state.input, b"hello");
        // #1674: the message was about the old input; an edit removes it.
        input_edited(&mut state);
        assert!(state.error.is_empty());
    }

    /// #2424: by name, by what it does, and by the name in a tag.
    #[test]
    fn an_operation_is_found_by_its_words() {
        let first = |text: &str| matching_operations(text).first().map(|(label, ..)| *label);
        assert_eq!(first("base64 d"), Some("Base64 decode"));
        assert_eq!(first("SHA-384"), Some("SHA-384"));
        assert_eq!(first("json white"), Some("JSON: remove white space"));
        assert_eq!(first("html-decode"), Some("HTML decode"));
        assert!(first("no such thing").is_none());
        let all = matching_operations("");
        assert!(all.len() > 100, "{}", all.len());
        for (label, _, step) in &all {
            let known = webprobe_core::arg_ops::find(&step.op).is_some()
                || crate::decoder_ops::parse_op(&step.op).is_some();
            assert!(known, "{label}: {}", step.op);
        }
    }

    #[test]
    fn a_recipe_runs_on_another_input_and_asks_for_its_key() {
        const KEY: &str = "0123456789abcdef";
        let mut state = crate::tool_state::DecoderState {
            input: b"first".to_vec(),
            ..Default::default()
        };
        assert!(recipe_of(&state).is_err());
        let sign = Step {
            op: "hmac-md5".into(),
            args: vec![KEY.into(), String::new()],
        };
        push_stage(&mut state, 0, Step::plain("base64-encode"));
        push_stage(&mut state, 1, sign.clone());
        push_stage(&mut state, 2, Step::plain("uppercase"));
        let recipe = recipe_of(&state).unwrap();

        state.input = b"second".to_vec();
        run_recipe(&mut state, 0, recipe.steps);
        assert_eq!(state.chain.len(), 1, "it waits for the key");
        assert_eq!(state.chain[0].bytes, b"c2Vjb25k");
        assert_eq!(state.pending.len(), 1);
        let (stage, mut step) = state.form.clone().unwrap();
        assert_eq!((stage, step.args.len()), (1, 2));
        assert!(step.args[0].is_empty());
        step.args[0] = KEY.into();
        push_filled(&mut state, stage, step);
        assert_eq!(state.chain.len(), 3);
        assert!(state.pending.is_empty() && state.form.is_none());
        let expected = sign.run(b"c2Vjb25k").unwrap().to_ascii_uppercase();
        assert_eq!(state.output, expected);

        // An operation that fails ends it, and the ones before it stay.
        let steps = [Step::plain("uppercase"), Step::plain("base64-decode")];
        state.input = b"no base64!".to_vec();
        run_recipe(&mut state, 0, Recipe::of(&steps).unwrap().steps);
        assert_eq!(state.chain.len(), 1);
        assert!(!state.error.is_empty());
    }

    /// #958 acceptance: Base64 "oA==" decodes to the byte a0 (shown as
    /// "a0" in the Hex view) and encodes back to "oA=="; Hex edits bytes.
    #[test]
    fn a_lone_high_byte_survives_the_chain() {
        let mut state = crate::tool_state::DecoderState {
            input: b"oA==".to_vec(),
            ..Default::default()
        };
        push_stage(&mut state, 0, Step::plain("base64-decode"));
        assert_eq!(state.chain[0].bytes, [0xa0]);
        assert_eq!(hex_pairs(&state.chain[0].bytes), "a0");
        push_stage(&mut state, 1, Step::plain("base64-encode"));
        assert_eq!(state.chain[1].bytes, b"oA==");
        assert_eq!(parse_hex_pairs("a0 ff\n41"), Some(vec![0xa0, 0xff, 0x41]));
        assert_eq!(parse_hex_pairs("a0 f"), None, "half a pair waits");
        assert_eq!(parse_hex_pairs("zz"), None);
    }

    /// #2156: bytes that another tool sends while the Hex view is open are
    /// shown; a pair that is half typed is left alone.
    #[test]
    fn the_hex_view_follows_bytes_that_come_from_elsewhere() {
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        let ctx = egui::Context::default();
        let shown = |app: &mut crate::App| {
            let out = ctx.run_ui(Default::default(), |ui| decoder(app, ui));
            out.drop_without_applying_deltas();
            app.decoder.hex_edit[&0].text.clone()
        };
        app.decoder.hex = true;
        app.decoder.input = b"old".to_vec();
        assert_eq!(shown(&mut app), "6f 6c 64");
        app.decoder.input = b"new".to_vec();
        assert_eq!(shown(&mut app), "6e 65 77");
        app.decoder.hex_edit.get_mut(&0).unwrap().text = "6e 65 7".into();
        assert_eq!(shown(&mut app), "6e 65 7");
        app.decoder.input.clear();
        assert_eq!(shown(&mut app), "");
    }

    /// An operation on the selection leaves the rest as it is, and Smart decode
    /// goes on inside it.
    #[test]
    fn an_operation_is_applied_to_the_selection() {
        let mut state = crate::tool_state::DecoderState {
            input: b"id=dXNlcj1hJTIwYg==;x=%41".to_vec(),
            selected: Some((0, (3, 19))),
            ..Default::default()
        };
        smart_decode(&mut state, 0);
        let text = |state: &crate::tool_state::DecoderState| {
            let texts = state.chain.iter().map(|s| s.bytes.clone());
            texts
                .map(|b| String::from_utf8(b).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(text(&state), ["id=user=a%20b;x=%41", "id=user=a b;x=%41"]);
        assert!(recipe_of(&state).is_err(), "it would run on all of it");
        // The selection is of the first stage, so this is all of the second.
        let part = selection(&state, 1);
        push_part(&mut state, 1, Step::plain("uppercase"), part);
        assert_eq!(text(&state)[1], "ID=USER=A%20B;X=%41");
        // All selected is no part.
        state.selected = Some((0, (0, state.input.len())));
        assert_eq!(selection(&state, 0), None);
    }

    /// The stages below an edit follow it: they were what the old text gave.
    #[test]
    fn the_stages_below_follow_an_edit() {
        let mut state = crate::tool_state::DecoderState {
            input: b"id=QUJD;".to_vec(),
            ..Default::default()
        };
        push_part(&mut state, 0, Step::plain("base64-decode"), Some((3, 7)));
        push_stage(&mut state, 1, Step::plain("url-encode"));
        push_stage(&mut state, 2, Step::plain("uppercase"));
        let url = |s: &str| s.bytes().map(|b| format!("%{b:02X}")).collect::<String>();
        let edit = |state: &mut crate::tool_state::DecoderState, new: &str| {
            let old = std::mem::replace(&mut state.input, new.into());
            stage_edited(state, 0, &old);
            String::from_utf8(state.output.clone()).unwrap()
        };
        assert_eq!(edit(&mut state, "uid=QUJD;"), url("uid=ABC;"));
        // Half a Base64 group: the stages wait for the rest of it.
        assert_eq!(edit(&mut state, "uid=QUJDR;"), "");
        assert!(
            state.error.starts_with("Base64 decode: "),
            "{}",
            state.error
        );
        assert_eq!(state.chain.len(), 3);
        assert_eq!(edit(&mut state, "uid=QUJDREVG;"), url("uid=ABCDEF;"));
        assert_eq!(state.error, "");
        // The part is gone, and what was made of it.
        edit(&mut state, "ui;");
        assert!(state.chain.is_empty());
    }

    /// A stage of a saved project whose fields were not saved is not made with
    /// empty ones.
    #[test]
    fn an_operation_without_its_saved_fields_is_not_run_again() {
        let mut state = crate::tool_state::DecoderState {
            input: b"text".to_vec(),
            ..Default::default()
        };
        let step = Step {
            op: "hmac-sha256".into(),
            args: vec!["decoder-test-key".into(), String::new()],
        };
        push_stage(&mut state, 0, step);
        let saved = state.chain[0].step.as_ref().unwrap().saved_op();
        state.chain[0].step = Some(Step::from_saved_op(&saved));
        state.input = b"text2".to_vec();
        stage_edited(&mut state, 0, b"text");
        assert!(state.output.is_empty());
        assert!(state.error.contains("apply it again"), "{}", state.error);
    }

    /// What another tool sends here is not shown above the results of what was
    /// here before.
    #[test]
    fn data_from_another_tool_starts_anew() {
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        let ctx = egui::Context::default();
        app.decoder.input = b"QUJD".to_vec();
        push_stage(&mut app.decoder, 0, Step::plain("base64-decode"));
        let show = |app: &mut crate::App| {
            ctx.run_ui(Default::default(), |ui| decoder(app, ui))
                .drop_without_applying_deltas();
        };
        show(&mut app);
        assert_eq!(app.decoder.chain.len(), 1);
        app.decoder.input = b"other".to_vec();
        show(&mut app);
        assert!(app.decoder.chain.is_empty());
    }

    /// #2095: Smart decode shows every layer as a stage of its own.
    #[test]
    fn smart_decode_adds_a_stage_for_each_layer() {
        let mut state = crate::tool_state::DecoderState {
            // URL encoding of the Base64 of "user=admin".
            input: b"dXNlcj1hZG1pbg%3D%3D".to_vec(),
            ..Default::default()
        };
        smart_decode(&mut state, 0);
        let made: Vec<&str> = state
            .chain
            .iter()
            .filter_map(|s| s.step.as_ref())
            .map(step_label)
            .collect();
        assert_eq!(made, ["URL decode", "Base64 decode"]);
        assert_eq!(state.output, b"user=admin");
        smart_decode(&mut state, 2);
        assert_eq!(state.chain.len(), 2, "plain text has no layer");
        assert!(!state.error.is_empty());
    }

    /// Smart decode reads gzip in Base64: the gzip bytes are a stage of their
    /// own, kept as bytes though they are not text.
    #[test]
    fn smart_decode_shows_gzip_as_a_stage_of_its_own() {
        let b64 =
            crate::decoder_ops::apply(crate::decoder_ops::Op::GzipEncode, "user=admin").unwrap();
        let mut state = crate::tool_state::DecoderState {
            input: b64.into_bytes(),
            ..Default::default()
        };
        smart_decode(&mut state, 0);
        let made: Vec<&str> = state
            .chain
            .iter()
            .filter_map(|s| s.step.as_ref())
            .map(step_label)
            .collect();
        assert_eq!(made, ["Base64 decode", "Base64 GZIP -> UTF-8"]);
        assert!(state.chain[0].bytes.starts_with(&[0x1f, 0x8b, 0x08]));
        assert!(
            String::from_utf8(state.chain[0].bytes.clone()).is_err(),
            "the gzip bytes are kept as they are"
        );
        assert_eq!(state.output, b"user=admin");
    }

    /// #2095: a project keeps what made a stage, without the key.
    #[test]
    fn a_key_is_not_saved_in_the_project() {
        const KEY: &str = "decoder-test-key";
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        app.decoder.input = b"text".to_vec();
        let step = Step {
            op: "hmac-sha256".into(),
            args: vec![KEY.into(), String::new()],
        };
        push_stage(&mut app.decoder, 0, step);
        assert_eq!(app.decoder.output.len(), 64);
        let data = crate::project_io::project_snapshot(&mut app);
        assert!(!serde_json::to_string(&data.decoder).unwrap().contains(KEY));
        let mut other = crate::App::new(webprobe_core::net::Shared::in_memory());
        crate::project_io::apply_project(&mut other, &data, true);
        let step = other.decoder.chain[0].step.as_ref().unwrap();
        assert_eq!(step_label(step), "HMAC-SHA-256");
        assert!(step.args.is_empty());
    }

    /// #2095: a key can be given by its name in the key store. The name is in
    /// the project and in a recipe, the key in neither.
    #[test]
    fn a_stored_key_is_used_by_its_name_and_only_the_name_is_saved() {
        /// Made up for this test; no real key.
        const STORED_SECRET: &str = "decoder-fixture-secret";
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        let store = webprobe_core::jwt_keys::store(&app.shared);
        let id = store.add("signing", STORED_SECRET, true, false).unwrap();
        app.decoder.keys = Some(store.clone());
        app.decoder.input = b"first".to_vec();
        let step = |key: &str| Step {
            op: "hmac-sha256".into(),
            args: vec![key.into(), String::new()],
        };
        push_stage(&mut app.decoder, 0, step("key:signing"));
        assert_eq!(app.decoder.error, "");
        assert_eq!(
            app.decoder.output,
            step(STORED_SECRET).run(b"first").unwrap()
        );
        let made = app.decoder.chain[0].step.as_ref().unwrap();
        assert_eq!(step_heading(made), "HMAC-SHA-256, key \"signing\"");

        // The project: the name, not the key.
        let mut data = crate::project_io::project_snapshot(&mut app);
        data.jwt_keys = Default::default();
        let json = serde_json::to_string(&data.decoder).unwrap();
        assert!(json.contains("key:signing") && !json.contains(STORED_SECRET));
        let mut other = crate::App::new(webprobe_core::net::Shared::in_memory());
        crate::project_io::apply_project(&mut other, &data, true);
        let back = other.decoder.chain[0].step.as_ref().unwrap();
        assert_eq!(back.key_name(), Some("signing"));

        // The recipe: the same, and it runs without asking.
        let recipe = recipe_of(&app.decoder).unwrap();
        assert!(
            !serde_json::to_string(&recipe)
                .unwrap()
                .contains(STORED_SECRET)
        );
        app.decoder.input = b"second".to_vec();
        run_recipe(&mut app.decoder, 0, recipe.steps.clone());
        assert!(app.decoder.form.is_none() && app.decoder.error.is_empty());
        assert_eq!(
            app.decoder.output,
            step(STORED_SECRET).run(b"second").unwrap()
        );

        // Where the name is not in the key store, the recipe says so and
        // waits for a key.
        assert!(store.remove(&id).unwrap());
        run_recipe(&mut app.decoder, 0, recipe.steps);
        assert!(app.decoder.chain.is_empty());
        assert!(app.decoder.error.contains("no key \"signing\""));
        let (stage, mut ask) = app.decoder.form.clone().unwrap();
        assert_eq!(ask.args[0], "key:signing");
        push_stage(&mut app.decoder, 0, ask.clone());
        assert!(
            app.decoder.chain.is_empty(),
            "a name without a key runs nothing"
        );
        ask.args[0] = STORED_SECRET.into();
        push_filled(&mut app.decoder, stage, ask);
        assert_eq!(
            app.decoder.output,
            step(STORED_SECRET).run(b"second").unwrap()
        );
    }

    /// What the page said about one project is not shown in the next one.
    #[test]
    fn a_project_change_takes_the_messages_and_the_waiting_recipe_along() {
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        app.decoder.input = b"no base64!".to_vec();
        push_stage(&mut app.decoder, 0, Step::plain("base64-decode"));
        assert!(!app.decoder.error.is_empty());
        app.decoder.pending = Recipe::of([&Step::plain("md5")]).unwrap().steps;
        app.decoder.saved.status = "Saved \"one\".".into();
        app.shell.saved_actions.status = "The rule has the action \"one\".".into();
        let mut empty = crate::App::new(webprobe_core::net::Shared::in_memory());
        let data = crate::project_io::project_snapshot(&mut empty);
        crate::project_io::apply_project(&mut app, &data, true);
        assert_eq!(app.decoder.error, "");
        assert!(app.decoder.pending.is_empty());
        assert_eq!(app.decoder.saved.status, "");
        assert_eq!(app.shell.saved_actions.status, "");
    }

    /// #958: the lone byte survives a project save and load (through the
    /// file format), and an older file without bytes loads its text.
    #[test]
    fn decoder_bytes_survive_a_project_round_trip() {
        let mut app = crate::App::new(webprobe_core::net::Shared::in_memory());
        app.decoder.input = b"oA==".to_vec();
        push_stage(&mut app.decoder, 0, Step::plain("base64-decode"));
        let data = crate::project_io::project_snapshot(&mut app);
        let json = serde_json::to_string(&data).unwrap();
        let mut data: webprobe_core::project::ProjectData = serde_json::from_str(&json).unwrap();
        let mut other = crate::App::new(webprobe_core::net::Shared::in_memory());
        crate::project_io::apply_project(&mut other, &data, true);
        assert_eq!(other.decoder.input, b"oA==");
        assert_eq!(other.decoder.chain[0].bytes, [0xa0]);
        assert_eq!(other.decoder.output, [0xa0]);
        // An older file: text only.
        data.decoder.steps[0].output_b64 = None;
        data.decoder.steps[0].output = "plain".into();
        let mut old = crate::App::new(webprobe_core::net::Shared::in_memory());
        crate::project_io::apply_project(&mut old, &data, true);
        assert_eq!(old.decoder.chain[0].bytes, b"plain");
    }
}
