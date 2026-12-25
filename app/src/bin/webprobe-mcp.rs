//! MCP (Model Context Protocol) stdio server for WebProbe's tool catalog.
//! The implementation lives in `webprobe_core::mcp_server`, so the headless
//! binary's `mcp` subcommand and this binary serve the same tools.

fn main() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    webprobe_core::cve_list::use_installed();
    webprobe_core::register_runtime();
    // The user's JWT keys: one file for the desktop app and these programs.
    webprobe_core::jwt_keys::use_user_file(webprobe_core::jwt_keys::default_user_file());
    // What the user allows a connected agent (#2105).
    webprobe_core::agent_access::use_user_file(webprobe_core::agent_access::default_user_file());
    webprobe_report::agent_tools::register();
    // extension_load starts code from a path its caller names: off unless
    // the operator who wrote the MCP client's launch line turns it on.
    if std::env::args().any(|a| a == "--allow-extension-load") {
        webprobe_core::agent_tools::allow_extension_load(true);
    }
    if std::env::args().any(|a| a == "--allow-unsigned-bapps") {
        webprobe_core::bapp_file::allow_unsigned(true);
    }
    let shared = webprobe_core::net::Shared::in_memory();
    if let Err(e) = webprobe_core::mcp_server::serve_stdio(&shared) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
