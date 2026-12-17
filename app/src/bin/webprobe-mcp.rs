//! MCP (Model Context Protocol) stdio server for WebProbe's tool catalog.
//! The implementation lives in `webprobe_core::mcp_server`, so the headless
//! binary's `mcp` subcommand and this binary serve the same tools.

fn main() {
    webprobe_core::register_runtime();
    webprobe_report::agent_tools::register();
    let shared = webprobe_core::net::Shared::in_memory();
    if let Err(e) = webprobe_core::mcp_server::serve_stdio(&shared) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
