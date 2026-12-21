//! S-04: static JavaScript analysis, stages S0 and S1 of the port planned
//! in `docs/specs/R-13-static-js-analysis.research.md`.
//!
//! * **S0, script extraction** ([`script_units`]): which code of a response
//!   is analysed, by Burp's rules (research §1.2). A script response is one
//!   unit; an HTML response gives its inline `<script>` blocks, then its
//!   `on*` attributes and `javascript:` URLs.
//! * **S1, parse and scopes** ([`Program::build`]): each unit is parsed on
//!   its own, so one that does not parse is skipped and the rest continue;
//!   the ones that parse are joined into a single program, so a global set
//!   in one script and read in another is one flow; symbols are resolved.
//!
//! The parser is `oxc` (pinned to the last release that builds on this
//! workspace's minimum Rust). It accepts modern JavaScript, which Burp's
//! own ES5-era grammar does not: code Burp drops is analysed here.
//!
//! An external script (`<script src>`) is a unit of its page when the
//! caller has its body ([`script_units_with`], [`external::ScriptStore`]),
//! in document order with the inline blocks, so a value set in one file
//! and used in another is one flow.

pub mod external;
pub mod marks;
mod order;
pub mod report;
pub mod tables;
pub mod taint;

use html5gum::{DefaultEmitter, Token, Tokenizer};
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;

/// One piece of script taken from a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    pub text: String,
    /// Where the unit lies in the response, as byte offsets into the whole
    /// response (head included), for highlighting evidence.
    pub start: usize,
    pub end: usize,
    /// From an `on*` attribute or a `javascript:` URL. The span is the
    /// whole attribute (`onload="init()"`), and the text was
    /// entity-decoded, so offsets inside it do not map one to one.
    pub attribute: bool,
    /// The absolute URL of the external script this unit is the body of;
    /// `start..end` is then the whole `src` attribute of its tag.
    pub external: Option<String>,
    /// Its top-level statements run when the page is read, in document
    /// order with the other such units: an inline `<script>` or an
    /// external one that is not `defer`, `async` or a module. An event
    /// handler attribute runs later, at any time.
    pub in_order: bool,
}

const JAVASCRIPT_URL: &str = "javascript:";

/// Byte-order marks Burp skips at the start of a script (research §1.2).
const BOMS: &[&[u8]] = &[
    &[0xEF, 0xBB, 0xBF],
    &[0x00, 0x00, 0xFE, 0xFF],
    &[0xFF, 0xFE, 0x00, 0x00],
    &[0xFE, 0xFF],
    &[0xFF, 0xFE],
];

/// The scripts of `response` (a whole HTTP response), in the order Burp
/// analyses them: script-tag units first, attribute units after. Empty for
/// an attachment and for anything that is neither a script nor HTML.
pub fn script_units(response: &[u8]) -> Vec<Unit> {
    script_units_with(response, &mut |_| None)
}

/// The text of `response` when it is a script (not an attachment), as the
/// one unit [`script_units`] makes of it.
pub fn script_text(response: &[u8]) -> Option<String> {
    script_text_parsed(response, &webprobe_support::util::parse_http(response))
}

/// [`script_text`] for a response already parsed (`parts` is
/// `util::parse_http(response)`; #1695).
pub fn script_text_parsed(
    response: &[u8],
    parts: &webprobe_support::util::HttpParts,
) -> Option<String> {
    let body = &response[parts.head_len.min(response.len())..];
    let content_type =
        webprobe_support::util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    if webprobe_support::mime::burp_mime(&content_type, body) != "script" {
        return None;
    }
    script_units_parsed(response, parts, &mut |_| None)
        .pop()
        .map(|unit| unit.text)
}

/// `src` of a `<script>` on the page at `page_url`, as an absolute http(s)
/// URL without a fragment.
pub fn resolve(page_url: &str, src: &str) -> Option<String> {
    let mut url = url::Url::parse(page_url).ok()?.join(src.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_fragment(None);
    Some(url.into())
}

/// [`script_units`], with the external scripts of an HTML response. For
/// each `<script src>` in document order, `external` is given the `src`
/// as written and returns the script's absolute URL and text, or `None`
/// to leave it out (Burp: the fetched body, when its cache holds one).
pub fn script_units_with(
    response: &[u8],
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
) -> Vec<Unit> {
    script_units_parsed(
        response,
        &webprobe_support::util::parse_http(response),
        external,
    )
}

/// [`script_units_with`] for a response already parsed (`parts` is
/// `util::parse_http(response)`; #1695).
pub fn script_units_parsed(
    response: &[u8],
    parts: &webprobe_support::util::HttpParts,
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
) -> Vec<Unit> {
    let body_at = parts.head_len.min(response.len());
    let body = &response[body_at..];
    let header =
        |name: &str| webprobe_support::util::get_header(&parts.headers, name).unwrap_or_default();
    if header("Content-Disposition")
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("attachment")
    {
        return Vec::new();
    }
    match webprobe_support::mime::burp_mime(&header("Content-Type"), body) {
        "script" => {
            let skip = BOMS
                .iter()
                .find(|bom| body.starts_with(bom))
                .map_or(0, |bom| bom.len());
            vec![Unit {
                text: String::from_utf8_lossy(&body[skip..]).into_owned(),
                start: body_at + skip,
                end: response.len(),
                attribute: false,
                external: None,
                in_order: true,
            }]
        }
        "HTML" => html_units(body, body_at, external),
        _ => Vec::new(),
    }
}

/// The `src` of every `<script>` tag of an HTML `response`, in document
/// order, each once. These are the external scripts Burp fetches when
/// "request missing dependencies" is on (research §1.2).
pub fn script_sources(response: &[u8]) -> Vec<String> {
    let parts = webprobe_support::util::parse_http(response);
    let body = &response[parts.head_len.min(response.len())..];
    let content_type =
        webprobe_support::util::get_header(&parts.headers, "Content-Type").unwrap_or_default();
    if webprobe_support::mime::burp_mime(&content_type, body) != "HTML" {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for token in Tokenizer::new(body).flatten() {
        if let Token::StartTag(tag) = token
            && tag.name.as_slice() == b"script"
            && let Some(src) = tag.attributes.get(b"src".as_slice())
        {
            let src = String::from_utf8_lossy(&src.value).trim().to_string();
            if !src.is_empty() && !out.contains(&src) {
                out.push(src);
            }
        }
    }
    out
}

fn html_units(
    body: &[u8],
    body_at: usize,
    external: &mut dyn FnMut(&str) -> Option<(String, String)>,
) -> Vec<Unit> {
    let mut emitter = DefaultEmitter::<usize>::new_with_span();
    // Without this the content of <script> is tokenized as markup.
    emitter.naively_switch_states(true);
    let (mut blocks, mut attributes) = (Vec::new(), Vec::new());
    // Inside an inline <script> whose text is JavaScript by Burp's test.
    let mut in_script = false;
    // Whether that script runs in document order (not a module).
    let mut block_in_order = true;
    for token in Tokenizer::new_with_emitter(body, emitter).flatten() {
        match token {
            Token::StartTag(tag) => {
                let attr = |name: &str| {
                    tag.attributes
                        .get(name.as_bytes())
                        .map(|v| String::from_utf8_lossy(&v.value).into_owned())
                };
                if tag.name.as_slice() == b"script" {
                    // Burp looks at `language` only, not at `type`.
                    let javascript = attr("language")
                        .is_none_or(|language| language.eq_ignore_ascii_case("javascript"));
                    in_script = attr("src").is_none() && javascript && !tag.self_closing;
                    let module =
                        attr("type").is_some_and(|t| t.trim().eq_ignore_ascii_case("module"));
                    let late = |name: &str| tag.attributes.contains_key(name.as_bytes());
                    block_in_order = !module;
                    if let Some(src) = tag.attributes.get(b"src".as_slice())
                        && let Some((url, text)) = external(&String::from_utf8_lossy(&src.value))
                    {
                        blocks.push(Unit {
                            text,
                            start: body_at + src.span.start,
                            end: body_at + src.span.end,
                            attribute: false,
                            external: Some(url),
                            in_order: !module && !late("defer") && !late("async"),
                        });
                    }
                    continue;
                }
                in_script = false;
                for (name, value) in &tag.attributes {
                    let name = String::from_utf8_lossy(name);
                    let text = String::from_utf8_lossy(&value.value);
                    let code = if name.starts_with("on") {
                        Some(text.as_ref())
                    } else if text
                        .get(..JAVASCRIPT_URL.len())
                        .is_some_and(|p| p.eq_ignore_ascii_case(JAVASCRIPT_URL))
                    {
                        Some(&text[JAVASCRIPT_URL.len()..])
                    } else {
                        None
                    };
                    if let Some(code) = code {
                        attributes.push(Unit {
                            text: code.to_string(),
                            start: body_at + value.span.start,
                            end: body_at + value.span.end,
                            attribute: true,
                            external: None,
                            in_order: false,
                        });
                    }
                }
            }
            Token::String(text) if in_script => {
                blocks.push(Unit {
                    text: String::from_utf8_lossy(&text.value).into_owned(),
                    start: body_at + text.span.start,
                    end: body_at + text.span.end,
                    attribute: false,
                    external: None,
                    in_order: block_in_order,
                });
            }
            Token::EndTag(_) => in_script = false,
            _ => {}
        }
    }
    blocks.extend(attributes);
    blocks
}

/// Why a unit could not be parsed (the first error the parser gave).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    /// Index into the units given to [`Program::build`].
    pub unit: usize,
    pub error: String,
}

/// The units of one response as a single program.
#[derive(Clone, Debug, Default)]
pub struct Program {
    /// The parsed units' text, joined. Offsets from the parser are into this.
    pub source: String,
    /// For each unit in `source`: (offset in `source`, index of the unit).
    spans: Vec<(usize, usize)>,
    /// The parts of `source` that are units whose top level has no place
    /// in document order ([`Unit::in_order`] false).
    pub unordered: Vec<(usize, usize)>,
    /// Units left out because they did not parse.
    pub skipped: Vec<Skipped>,
    /// Bindings the program declares (variables, functions, parameters).
    pub symbols: Vec<String>,
    /// Names read or written that nothing in the program declares: the
    /// globals of the page (`location`, `document`, `eval`, ...).
    pub globals: Vec<String>,
}

/// Between two units: ends a statement the first one left open, on a line
/// of its own so a trailing `//` comment cannot swallow the next unit.
const SEPARATOR: &str = "\n;\n";

fn first_error(source: &str) -> Option<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::cjs()).parse();
    if parsed.panicked || parsed.diagnostics.has_errors() {
        return Some(
            parsed
                .diagnostics
                .iter()
                .next()
                .map_or_else(|| "the parser gave up".to_string(), |d| d.to_string()),
        );
    }
    None
}

/// When an analysis must stop. Burp's only budget for the static analysis
/// is wall-clock time per item (`max_static_time_per_item`, research §1
/// point 9): the clock starts before parsing, the search looks at it at
/// its first step and every [`Deadline::EVERY`] steps after, and what was
/// found before it ran out is kept.
#[derive(Clone, Copy, Debug)]
pub struct Deadline(Option<std::time::Instant>);

impl Deadline {
    /// Steps of the search between two looks at the clock (Burp's 600).
    pub const EVERY: usize = 600;

    /// No limit.
    pub fn none() -> Self {
        Deadline(None)
    }

    /// `budget` from now; none when that is past what the clock can hold.
    pub fn after(budget: std::time::Duration) -> Self {
        Deadline(std::time::Instant::now().checked_add(budget))
    }

    pub fn passed(self) -> bool {
        self.0.is_some_and(|at| std::time::Instant::now() >= at)
    }
}

impl Program {
    /// Parse `units`, leave out the ones that fail, and join the rest.
    pub fn build(units: &[Unit]) -> Self {
        let mut program = Program::default();
        for (index, unit) in units.iter().enumerate() {
            match first_error(&unit.text) {
                Some(error) => program.skipped.push(Skipped { unit: index, error }),
                None => {
                    if !program.source.is_empty() {
                        program.source.push_str(SEPARATOR);
                    }
                    program.spans.push((program.source.len(), index));
                    if !unit.in_order {
                        let at = program.source.len();
                        program.unordered.push((at, at + unit.text.len()));
                    }
                    program.source.push_str(&unit.text);
                }
            }
        }
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, &program.source, SourceType::cjs()).parse();
        let semantic = SemanticBuilder::new().build(&parsed.program).semantic;
        let scoping = semantic.scoping();
        program.symbols = scoping.symbol_names().map(str::to_string).collect();
        let mut globals: Vec<String> = scoping
            .root_unresolved_references()
            .keys()
            .map(|name| name.to_string())
            .collect();
        globals.sort();
        program.globals = globals;
        program
    }

    /// The unit an offset in [`Program::source`] belongs to, and the offset
    /// inside that unit's text. `None` in a separator.
    pub fn locate(&self, offset: usize, units: &[Unit]) -> Option<(usize, usize)> {
        let at = self.spans.partition_point(|(start, _)| *start <= offset);
        let (start, unit) = *self.spans.get(at.checked_sub(1)?)?;
        let inside = offset - start;
        (inside <= units.get(unit)?.text.len()).then_some((unit, inside))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(content_type: &str, extra: &str, body: &[u8]) -> Vec<u8> {
        let mut raw =
            format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n{extra}\r\n").into_bytes();
        raw.extend_from_slice(body);
        raw
    }

    fn texts(units: &[Unit]) -> Vec<&str> {
        units.iter().map(|u| u.text.as_str()).collect()
    }

    #[test]
    fn a_script_response_is_one_unit_after_its_byte_order_mark() {
        let raw = response("application/javascript", "", b"\xEF\xBB\xBFvar a = 1;");
        let units = script_units(&raw);
        assert_eq!(texts(&units), ["var a = 1;"]);
        assert_eq!(&raw[units[0].start..units[0].end], b"var a = 1;");
        assert!(!units[0].attribute);
        // An attachment is not analysed.
        let attachment = response(
            "application/javascript",
            "Content-Disposition: attachment; filename=a.js\r\n",
            b"var a = 1;",
        );
        assert!(script_units(&attachment).is_empty());
        // Nor is anything that is neither script nor HTML.
        assert!(script_units(&response("application/json", "", b"{\"a\":1}")).is_empty());
    }

    #[test]
    fn html_gives_inline_scripts_then_handlers_and_javascript_urls() {
        let html = br#"<html><body onload="init()">
<script>var first = location.hash;</script>
<script src="/app.js"></script>
<script language="VBScript">MsgBox "no"</script>
<script language="JavaScript">var second = 2;</script>
<script type="application/json">{"not": "filtered by type"}</script>
<a href="JavaScript:go(&quot;x&quot;)" title="on fire" onclick="track(1)">x</a>
<p>var not = "script";</p>
</body></html>"#;
        let raw = response("text/html", "", html);
        let units = script_units(&raw);
        assert_eq!(
            texts(&units),
            [
                "var first = location.hash;",
                "var second = 2;",
                // Burp does not look at `type`: this block is handed over.
                "{\"not\": \"filtered by type\"}",
                "init()",
                // Entity-decoded, without the `javascript:` prefix.
                "go(\"x\")",
                "track(1)",
            ]
        );
        assert_eq!(
            units.iter().map(|u| u.attribute).collect::<Vec<_>>(),
            [false, false, false, true, true, true]
        );
        // Offsets point at the text in the response.
        assert_eq!(
            &raw[units[0].start..units[0].end],
            b"var first = location.hash;"
        );
        // An attribute unit's span is the whole attribute.
        assert_eq!(&raw[units[3].start..units[3].end], b"onload=\"init()\"");
        assert_eq!(
            &raw[units[4].start..units[4].end],
            b"href=\"JavaScript:go(&quot;x&quot;)\"".as_slice()
        );
    }

    #[test]
    fn units_that_do_not_parse_are_skipped_and_the_rest_are_one_program() {
        let units = script_units(&response(
            "text/html",
            "",
            br#"<script>var token = location.hash; // set here</script>
<script>this is not ( javascript</script>
<script>function show(el) { el.innerHTML = token; }</script>
<script type="application/json">{"a": 1, "b": 2}</script>
<div onclick="show(document.body)"></div>"#,
        ));
        assert_eq!(units.len(), 5);
        let program = Program::build(&units);
        // The broken block and the JSON block are left out, with a reason.
        assert_eq!(
            program.skipped.iter().map(|s| s.unit).collect::<Vec<_>>(),
            [1, 3]
        );
        assert!(!program.skipped[0].error.is_empty());
        // A trailing line comment does not swallow the next unit.
        assert!(program.source.contains("// set here\n;\nfunction show"));
        // One program: `token` is declared once and `show` resolves to the
        // function, across script blocks and the attribute.
        assert_eq!(program.symbols, ["token", "show", "el"]);
        assert_eq!(program.globals, ["document", "location"]);
        // Offsets map back to their unit.
        let at = program.source.find("innerHTML").unwrap();
        let (unit, inside) = program.locate(at, &units).unwrap();
        assert_eq!(unit, 2);
        assert_eq!(&units[2].text[inside..inside + 9], "innerHTML");
        let handler = program.source.find("show(document.body)").unwrap();
        assert_eq!(program.locate(handler, &units), Some((4, 0)));
        assert_eq!(program.locate(0, &units), Some((0, 0)));
    }

    #[test]
    fn script_sources_lists_each_external_script_of_an_html_page_once() {
        let raw = response(
            "text/html",
            "",
            br#"<script src="/a.js"></script><script>var inline = 1;</script>
<SCRIPT SRC='https://cdn.test/b.js'></SCRIPT><script src=" /a.js "></script><img src="/x.png">"#,
        );
        assert_eq!(script_sources(&raw), ["/a.js", "https://cdn.test/b.js"]);
        assert!(script_sources(&response("application/javascript", "", b"var a;")).is_empty());
    }

    #[test]
    fn modern_syntax_is_parsed() {
        let units = vec![Unit {
            text: "const f = async (a, ...rest) => { const {x = 1} = a; return `${x}` ?? rest?.[0]; }; class K { #p = 1 }".into(),
            start: 0,
            end: 0,
            attribute: false,
            external: None,
            in_order: true,
        }];
        let program = Program::build(&units);
        assert!(program.skipped.is_empty(), "{:?}", program.skipped);
        assert!(program.symbols.contains(&"f".to_string()));
    }

    #[test]
    fn nothing_panics_on_random_responses() {
        bolero::check!().for_each(|bytes: &[u8]| {
            let mut raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_vec();
            raw.extend_from_slice(bytes);
            let units = script_units(&raw);
            let program = Program::build(&units);
            for unit in &units {
                assert!(unit.start <= unit.end && unit.end <= raw.len());
            }
            let _ = program.locate(program.source.len(), &units);
            let script = [
                b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\n\r\n",
                bytes,
            ]
            .concat();
            let _ = Program::build(&script_units(&script));
        });
    }

    #[test]
    fn an_external_script_is_a_unit_in_document_order() {
        let raw = response(
            "text/html",
            "",
            b"<script>var a = 1;</script><script src=\"/js/lib.js?v=2#x\"></script>\
              <script src=missing.js></script><script>var b = 2;</script><a onclick=\"go()\">x</a>",
        );
        let mut asked: Vec<String> = Vec::new();
        let units = script_units_with(&raw, &mut |src| {
            asked.push(src.to_string());
            let url = resolve("http://shop.test/a/page?id=1", src)?;
            url.ends_with("lib.js?v=2")
                .then(|| (url, "var lib = 3;".to_string()))
        });
        assert_eq!(asked, ["/js/lib.js?v=2#x", "missing.js"]);
        assert_eq!(
            texts(&units),
            ["var a = 1;", "var lib = 3;", "var b = 2;", "go()"]
        );
        assert_eq!(
            units[1].external.as_deref(),
            Some("http://shop.test/js/lib.js?v=2")
        );
        assert_eq!(
            &raw[units[1].start..units[1].end],
            b"src=\"/js/lib.js?v=2#x\"",
            "the whole attribute, as for an on* attribute"
        );
        assert!(units[0].external.is_none() && units[3].external.is_none());
        // Without bodies the result is what script_units gives.
        assert_eq!(
            texts(&script_units(&raw)),
            ["var a = 1;", "var b = 2;", "go()"]
        );
    }

    #[test]
    fn units_know_whether_they_run_in_document_order() {
        let raw = response(
            "text/html",
            "",
            b"<script>var a;</script><script type=module>var m;</script>\
              <script src=a.js></script><script src=b.js defer></script>\
              <script src=c.js async></script><script src=d.js type=\"module\"></script>\
              <a onclick=\"go()\">x</a>",
        );
        let units = script_units_with(&raw, &mut |src| {
            Some((
                format!("http://shop.test/{src}"),
                format!("var {};", &src[..1]),
            ))
        });
        let order: Vec<(&str, bool)> = units
            .iter()
            .map(|u| (u.text.as_str(), u.in_order))
            .collect();
        assert_eq!(
            order,
            [
                ("var a;", true),
                ("var m;", false),
                ("var a;", true),
                ("var b;", false),
                ("var c;", false),
                ("var d;", false),
                ("go()", false),
            ]
        );
        let program = Program::build(&units);
        let unordered: Vec<&str> = program
            .unordered
            .iter()
            .map(|(start, end)| &program.source[*start..*end])
            .collect();
        assert_eq!(unordered, ["var m;", "var b;", "var c;", "var d;", "go()"]);
    }

    #[test]
    fn script_urls_resolve_against_the_page() {
        let page = "https://shop.test:443/a/b/page.html?q=1";
        let r = |src: &str| resolve(page, src);
        assert_eq!(r("x.js").as_deref(), Some("https://shop.test/a/b/x.js"));
        assert_eq!(r("../x.js").as_deref(), Some("https://shop.test/a/x.js"));
        assert_eq!(r("/x.js#frag").as_deref(), Some("https://shop.test/x.js"));
        assert_eq!(
            r("//cdn.test/x.js").as_deref(),
            Some("https://cdn.test/x.js")
        );
        assert_eq!(
            r(" http://cdn.test:8080/x.js ").as_deref(),
            Some("http://cdn.test:8080/x.js")
        );
        // The page itself, in the same form (default port dropped).
        assert_eq!(
            r("").as_deref(),
            Some("https://shop.test/a/b/page.html?q=1")
        );
        assert_eq!(r("data:text/javascript,1"), None);
        assert_eq!(resolve("not a url", "x.js"), None);
        // A script response's text is what the store keeps.
        let script = response("application/javascript", "", b"\xEF\xBB\xBFvar a;");
        assert_eq!(script_text(&script).as_deref(), Some("var a;"));
        assert_eq!(script_text(&response("text/html", "", b"<p>x</p>")), None);
    }
}
