//! MCP (Model Context Protocol) stdio server for WebProbe's tool catalog.
//! The implementation lives in `webprobe_core::mcp_server`, so the headless
//! binary's `mcp` subcommand and this binary serve the same tools.

fn main() {
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    webprobe_core::register_runtime();
    webprobe_report::agent_tools::register();
    // extension_load starts code from a path its caller names: off unless
    // the operator who wrote the MCP client's launch line turns it on.
    if std::env::args().any(|a| a == "--allow-extension-load") {
        webprobe_core::agent_tools::allow_extension_load(true);
    }
    let shared = webprobe_core::net::Shared::in_memory();
    if let Err(e) = webprobe_core::mcp_server::serve_stdio(&shared) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
