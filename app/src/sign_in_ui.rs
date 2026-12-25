//! "Prompt for credentials on platform authentication failure": a server
//! answered 401, and the user is asked for a username and password for it.

use webprobe_core::net::platform_auth::{self, Credential, SignIn};

use crate::App;
use crate::dialog::WindowExt as _;

/// What the user has typed for one server.
#[derive(Clone)]
struct Draft {
    server: SignIn,
    credential: Credential,
}

impl Draft {
    fn new(server: SignIn) -> Draft {
        let credential = Credential {
            destination_host: server.host.clone(),
            auth_type: server.auth_type.into(),
            username: server.username.clone(),
            ..Credential::default()
        };
        Draft { server, credential }
    }
}

/// Ask about the first server that waits, if there is one.
pub fn window(app: &mut App, ctx: &egui::Context) {
    let id = egui::Id::unique("sign_in_draft");
    let Some(server) = platform_auth::asked(&app.shared) else {
        // A password is not kept longer than the window.
        ctx.data_mut(|d| d.remove::<Draft>(id));
        return;
    };
    let mut draft = ctx
        .data(|d| d.get_temp::<Draft>(id))
        .filter(|d| d.server == server)
        .unwrap_or_else(|| Draft::new(server));
    let (mut open, mut save, mut later) = (true, false, false);
    crate::dialog::window("Sign in to a server")
        .resizable(false)
        .default_pos(crate::theme::window_pos(ctx))
        .show_dialog(ctx, &mut open, |ui| {
            ui.set_max_width(440.0);
            let Draft { server, credential } = &mut draft;
            ui.label(if server.username.is_empty() {
                "This server asks for a username and password:"
            } else {
                "This server did not accept the username and password in the settings:"
            });
            let scheme = if server.tls { "https" } else { "http" };
            ui.monospace(format!("{scheme}://{}:{}", server.host, server.port));
            if server.auth_type == "basic" && !server.tls {
                ui.label("The password is sent unencrypted.");
            }
            ui.add_space(4.0);
            egui::Grid::new("sign_in").num_columns(2).show(ui, |ui| {
                let mut row = |name: &str, text: &mut String, hidden: bool| {
                    let label = ui.label(name);
                    ui.add(
                        egui::TextEdit::singleline(text)
                            .password(hidden)
                            .desired_width(240.0),
                    )
                    .labelled_by(label.id);
                    ui.end_row();
                };
                row("Username", &mut credential.username, false);
                row("Password", &mut credential.password, true);
                if server.auth_type.starts_with("NTLM") {
                    row("Domain", &mut credential.domain, false);
                }
            });
            ui.add_space(4.0);
            ui.label("It is added to Settings > Network > Connections, and saved in the project file. The next request to the server uses it.");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let named = !credential.username.is_empty();
                save = ui.add_enabled(named, egui::Button::new("Save")).clicked();
                later = ui.button("Not now").clicked();
            });
        });
    if save {
        platform_auth::sign_in(&app.shared, draft.credential);
        ctx.data_mut(|d| d.remove::<Draft>(id));
    } else if later || !open {
        platform_auth::decline(&app.shared, &draft.server);
        ctx.data_mut(|d| d.remove::<Draft>(id));
    } else {
        ctx.data_mut(|d| d.insert_temp(id, draft));
    }
}
