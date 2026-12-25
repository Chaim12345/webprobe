//! The `render_response` tool: a picture of a recorded page
//! (`render_page`), for a client that can look at one.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::net::Shared;
use crate::render_page::worker::Pages;
use crate::render_page::{MAX_SIDE, Page};

use super::model::ToolSpec;
use super::suite::ToolReply;

pub const NAME: &str = "render_response";

/// How much of a page is shown when the call does not say.
const HEIGHT: u32 = 2000;

pub fn spec() -> ToolSpec {
    ToolSpec::new(
        NAME,
        "A picture (PNG, base64) of one proxy history item's response, drawn by a browser from the project alone. Sends nothing: what the page loads is answered from the history where it was recorded and left out otherwise. HTML and SVG only; needs Chromium. Scripts are off by default, and refused where the browser has no sandbox.",
        json!({
            "type": "object",
            "properties": {
                "id": {"type": "integer", "description": "history id"},
                "scripts": {"type": "boolean", "description": "run the page's scripts, still without a network or storage (default false)"},
                "width": {"type": "integer", "description": "page width in pixels, 320 to 1920 (default 1280)"},
                "max_height": {"type": "integer", "description": "cut the picture at this height, up to 8192 (default 2000)"}
            },
            "required": ["id"]
        }),
    )
    .reads()
}

pub fn run(shared: &Arc<Shared>, args: &Value) -> ToolReply {
    let number = |name: &str, default: u32, least: u32, most: u32| {
        args.get(name).and_then(Value::as_u64).map_or(default, |n| {
            u32::try_from(n).unwrap_or(most).clamp(least, most)
        })
    };
    let id = args
        .get("id")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{NAME} needs an id"))?;
    let row = shared
        .history
        .entry(id)
        .ok_or_else(|| format!("history id {id} does not exist"))?;
    let mut page =
        Page::recorded(shared, &row).ok_or_else(|| format!("history id {id} has no response"))?;
    page.scripts = args
        .get("scripts")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    page.width = number("width", page.width, 320, 1920);
    page.max_side = number("max_height", HEIGHT, 1, MAX_SIDE);
    let (url, scripts) = (page.url.clone(), page.scripts);
    let drawn = Pages::of(shared)
        .draw(page)
        .map_err(|e| format!("no picture: {e}"))?;
    let picture = &drawn.picture;
    Ok(json!({
        "id": id,
        "url": url,
        "scripts": scripts,
        "width": picture.width,
        "height": picture.height,
        "cut": picture.cut,
        "recorded_files": picture.recorded,
        "image_mime": "image/png",
        "image_base64": webprobe_support::util::b64_encode(&picture.png),
    })
    .to_string())
}
