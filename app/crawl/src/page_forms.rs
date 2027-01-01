//! The forms of an HTML page and the requests they send, read without a
//! browser: for pages the browser's crawl does not open (#2206).

use std::collections::BTreeMap;

use crate::crawl::{FormField, FormSpec, form_plan, upload_for};
use webprobe_support::util;

/// A form and how it encodes what it sends.
#[derive(Clone, Debug)]
pub struct PageForm {
    pub spec: FormSpec,
    encoding: Encoding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    Url,
    Multipart,
    Text,
}

/// One start or end tag.
struct Tag {
    /// In lower case; an end tag's begins with a slash.
    name: String,
    attributes: Vec<(String, String)>,
    /// Where the text after the tag begins.
    end: usize,
}

impl Tag {
    fn get(&self, name: &str) -> Option<&str> {
        (self.attributes.iter())
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Longer attribute values are taken as they are written.
const DECODED: usize = 16 * 1024;

fn decoded(value: &str) -> String {
    if value.len() > DECODED {
        return value.to_string();
    }
    util::html_decode(value)
}

/// The tag that begins with the `<` at `at`; None when it is text.
fn tag_at(html: &str, at: usize) -> Option<Tag> {
    let b = html.as_bytes();
    let mut i = at + 1;
    if b.get(i) == Some(&b'/') {
        i += 1;
    }
    if !b.get(i)?.is_ascii_alphabetic() {
        return None;
    }
    let ends_name = |c: u8| c.is_ascii_whitespace() || c == b'>' || c == b'/';
    while i < b.len() && !ends_name(b[i]) {
        i += 1;
    }
    let name = html[at + 1..i].to_ascii_lowercase();
    let mut attributes = Vec::new();
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() || b[i] == b'>' {
            break;
        }
        let start = i;
        // An attribute's name may begin with any character, = included.
        i += 1;
        while i < b.len() && !ends_name(b[i]) && b[i] != b'=' {
            i += 1;
        }
        let attribute = html.get(start..i).unwrap_or_default().to_ascii_lowercase();
        let mut after = i;
        while after < b.len() && b[after].is_ascii_whitespace() {
            after += 1;
        }
        let mut value = "";
        if b.get(after) == Some(&b'=') {
            i = after + 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            let quote = b.get(i).copied().filter(|c| matches!(c, b'"' | b'\''));
            let from = i + usize::from(quote.is_some());
            i = from;
            while i < b.len()
                && match quote {
                    Some(q) => b[i] != q,
                    None => !b[i].is_ascii_whitespace() && b[i] != b'>',
                }
            {
                i += 1;
            }
            value = &html[from.min(i)..i];
            i += usize::from(quote.is_some());
        }
        attributes.push((attribute, decoded(value)));
    }
    Some(Tag {
        name,
        attributes,
        end: (i + 1).min(b.len()),
    })
}

/// Where the end tag of `name` begins, from `from` on.
fn end_tag(html: &str, from: usize, name: &str) -> usize {
    let b = html.as_bytes();
    let is_end = |i: usize| {
        b[i..].starts_with(b"</")
            && (b.get(i + 2..i + 2 + name.len()))
                .is_some_and(|n| n.eq_ignore_ascii_case(name.as_bytes()))
    };
    (from..b.len()).find(|i| is_end(*i)).unwrap_or(b.len())
}

/// The forms of a page. What stands in comments, scripts and templates is no
/// form of it.
fn forms(html: &str) -> Vec<PageForm> {
    let mut out: Vec<PageForm> = Vec::new();
    // Forms by their id, for controls that name theirs.
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut elsewhere: Vec<(String, FormField)> = Vec::new();
    let mut open: Option<usize> = None;
    // The select element that is open, and whether an option of it is chosen.
    let mut select: Option<(FormField, Option<String>, bool)> = None;
    let mut i = 0;
    while let Some(at) = html[i..].find('<').map(|o| i + o) {
        if html[at..].starts_with("<!--") {
            i = html[at + 4..]
                .find("-->")
                .map_or(html.len(), |e| at + 4 + e + 3);
            continue;
        }
        let Some(tag) = tag_at(html, at) else {
            i = at + 1;
            continue;
        };
        i = tag.end;
        let mut control = None;
        match tag.name.as_str() {
            "script" | "style" | "template" | "title" | "xmp" => {
                i = end_tag(html, i, &tag.name);
            }
            // A form within a form is ignored, as in a browser.
            "form" if open.is_none() => {
                let encoding = match tag.get("enctype").map(str::to_ascii_lowercase).as_deref() {
                    Some("multipart/form-data") => Encoding::Multipart,
                    Some("text/plain") => Encoding::Text,
                    _ => Encoding::Url,
                };
                if let Some(id) = tag.get("id") {
                    ids.entry(id.to_string()).or_insert(out.len());
                }
                open = Some(out.len());
                out.push(PageForm {
                    spec: FormSpec {
                        index: out.len(),
                        action: tag.get("action").unwrap_or_default().trim().to_string(),
                        method: tag
                            .get("method")
                            .map_or("GET".into(), |m| m.trim().to_ascii_uppercase()),
                        fields: Vec::new(),
                        buttons: Vec::new(),
                    },
                    encoding,
                });
            }
            "/form" => open = None,
            "input" | "button" | "textarea" => {
                let kind = match (tag.name.as_str(), tag.get("type")) {
                    ("textarea", _) => "textarea".into(),
                    (_, Some(t)) if !t.trim().is_empty() => t.trim().to_ascii_lowercase(),
                    ("button", _) => "submit".into(),
                    _ => "text".to_string(),
                };
                let mut value = tag.get("value").unwrap_or_default().to_string();
                if tag.name == "textarea" {
                    let end = end_tag(html, i, "textarea");
                    let text = &html[i..end];
                    value = decoded(text.strip_prefix('\n').unwrap_or(text));
                    i = end;
                }
                control = Some(FormField {
                    name: tag.get("name").unwrap_or_default().to_string(),
                    kind,
                    value,
                    // A button's own words, to tell what it does.
                    opts: if tag.name == "button" {
                        let text = &html[i..end_tag(html, i, "button")];
                        vec![text.chars().take(200).collect()]
                    } else {
                        Vec::new()
                    },
                    min: tag.get("min").unwrap_or_default().to_string(),
                    max: tag.get("max").unwrap_or_default().to_string(),
                    minlength: tag.get("minlength").unwrap_or_default().to_string(),
                    maxlength: tag.get("maxlength").unwrap_or_default().to_string(),
                    accept: tag.get("accept").unwrap_or_default().to_string(),
                    checked: tag.get("checked").is_some(),
                    picked: None,
                });
            }
            "select" => {
                let field = FormField {
                    name: tag.get("name").unwrap_or_default().to_string(),
                    kind: "select".into(),
                    value: String::new(),
                    picked: tag.get("multiple").map(|_| Vec::new()),
                    ..Default::default()
                };
                let off = tag.get("disabled").is_some();
                select = Some((field, tag.get("form").map(str::to_string), off));
            }
            "option" => {
                if let Some((field, ..)) = &mut select {
                    let text = || {
                        let end = html[i..].find('<').map_or(html.len(), |e| i + e);
                        decoded(html[i..end].trim())
                    };
                    let value = tag.get("value").map_or_else(text, str::to_string);
                    if let Some(picked) = &mut field.picked
                        && tag.get("selected").is_some()
                    {
                        picked.push(value.clone());
                    }
                    // The first option is chosen unless another says so.
                    if tag.get("selected").is_some() || field.opts.is_empty() {
                        field.value = value.clone();
                    }
                    field.opts.push(value);
                }
            }
            "/select" => {
                if let Some((field, form, off)) = select.take()
                    && !off
                {
                    place(field, form.as_deref(), open, &mut out, &mut elsewhere);
                }
            }
            _ => {}
        }
        if let Some(field) = control
            && tag.get("disabled").is_none()
        {
            place(field, tag.get("form"), open, &mut out, &mut elsewhere);
        }
    }
    for (id, field) in elsewhere {
        if let Some(form) = ids.get(&id) {
            add(&mut out[*form].spec, field);
        }
    }
    out
}

/// Give a control to the form it belongs to: the one it names, or the open one.
fn place(
    field: FormField,
    names: Option<&str>,
    open: Option<usize>,
    out: &mut [PageForm],
    elsewhere: &mut Vec<(String, FormField)>,
) {
    if field.name.is_empty() {
        return;
    }
    match (names, open) {
        (Some(id), _) => elsewhere.push((id.to_string(), field)),
        (None, Some(form)) => add(&mut out[form].spec, field),
        (None, None) => {}
    }
}

fn add(spec: &mut FormSpec, field: FormField) {
    if field.kind == "submit" {
        let text = field.opts.first().map_or("", String::as_str);
        spec.buttons
            .push(format!("{} {} {text}", field.name, field.value));
    }
    spec.fields.push(field);
}

/// The forms of the page at `req_path` of `origin`, with the action made
/// absolute. None of an answer that is not HTML.
pub fn page_forms(origin: &str, req_path: &str, resp: &[u8]) -> Vec<PageForm> {
    let p = util::parse_http(resp);
    let kind = util::get_header(&p.headers, "Content-Type").unwrap_or_default();
    if !kind.to_ascii_lowercase().contains("html") {
        return Vec::new();
    }
    let html = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]);
    let Some((page, base)) = crate::crawl::page_and_base(origin, req_path, resp) else {
        return Vec::new();
    };
    let mut out = forms(&html);
    out.retain_mut(|form| {
        // Without an action a form goes to its page, whatever the base is.
        let action = if form.spec.action.is_empty() {
            Some(page.clone())
        } else {
            base.join(&form.spec.action).ok()
        };
        let Some(mut action) = action.filter(|a| matches!(a.scheme(), "http" | "https")) else {
            return false;
        };
        action.set_fragment(None);
        form.spec.action = action.to_string();
        // "dialog" sends nothing; an unknown method is GET.
        match form.spec.method.as_str() {
            "DIALOG" => return false,
            "POST" => {}
            _ => form.spec.method = "GET".into(),
        }
        true
    });
    out
}

impl PageForm {
    /// What the form sends, submitted with its submit button number `button`:
    /// filled in as the browser's crawl fills it, or as the page left it.
    fn entries(&self, origin: &str, button: usize, fill: bool) -> Vec<(&FormField, String)> {
        let plan = form_plan(&self.spec, fill, origin);
        let mut submits = 0;
        let mut out = Vec::new();
        for (i, field) in self.spec.fields.iter().enumerate() {
            if let (false, Some(picked)) = (fill, &field.picked) {
                out.extend(picked.iter().map(|value| (field, value.clone())));
                continue;
            }
            let filled = plan.iter().find(|(at, ..)| *at == i);
            let value = match field.kind.as_str() {
                "reset" | "button" | "image" => continue,
                "submit" => {
                    submits += 1;
                    if submits != button + 1 {
                        continue;
                    }
                    field.value.clone()
                }
                "checkbox" | "radio" => match (filled, field.value.as_str()) {
                    (None, _) if fill || !field.checked => continue,
                    (_, "") => "on".to_string(),
                    (_, value) => value.to_string(),
                },
                "select" if field.opts.is_empty() => continue,
                // A form that does not carry files sends the name alone.
                "file" if fill => upload_for(&field.accept).name,
                "file" => String::new(),
                _ => filled.map_or_else(|| field.value.clone(), |(_, value, _)| value.clone()),
            };
            out.push((field, value));
        }
        out
    }

    /// The request the form sends from the page at `page` (its URL), as a raw
    /// request, with the path and query it goes to.
    pub fn request(&self, origin: &str, page: &str) -> Option<(String, Vec<u8>)> {
        self.request_with(origin, page, 0)
    }

    /// The same, sent with submit button number `button`.
    pub fn request_with(
        &self,
        origin: &str,
        page: &str,
        button: usize,
    ) -> Option<(String, Vec<u8>)> {
        self.build(origin, page, button, true)
    }

    /// The request a user would send who changes nothing in the form.
    pub fn request_as_page(&self, origin: &str, page: &str) -> Option<(String, Vec<u8>)> {
        self.build(origin, page, 0, false)
    }

    fn build(
        &self,
        origin: &str,
        page: &str,
        button: usize,
        fill: bool,
    ) -> Option<(String, Vec<u8>)> {
        let mut action = url::Url::parse(&self.spec.action).ok()?;
        let entries = self.entries(origin, button, fill);
        let encoded = || {
            let mut out = url::form_urlencoded::Serializer::new(String::new());
            for (field, value) in &entries {
                out.append_pair(&field.name, value);
            }
            out.finish()
        };
        let post = self.spec.method == "POST";
        if !post {
            action.set_query(Some(&encoded()));
        }
        let target = match action.query() {
            Some(query) => format!("{}?{query}", action.path()),
            None => action.path().to_string(),
        };
        let mut raw = format!(
            "{} {target} HTTP/1.1\r\nHost: {}\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\nReferer: {}\r\n",
            self.spec.method,
            &action[url::Position::BeforeHost..url::Position::AfterPort],
            header_value(page),
        );
        if post {
            let (kind, body) = match self.encoding {
                Encoding::Url => (
                    "application/x-www-form-urlencoded".into(),
                    encoded().into_bytes(),
                ),
                Encoding::Text => (
                    "text/plain".into(),
                    (entries.iter())
                        .map(|(field, value)| format!("{}={value}\r\n", field.name))
                        .collect::<String>()
                        .into_bytes(),
                ),
                Encoding::Multipart => {
                    let boundary = format!("----WebProbeForm{:016x}", rand::random::<u64>());
                    (
                        format!("multipart/form-data; boundary={boundary}"),
                        multipart(&boundary, &entries, fill),
                    )
                }
            };
            raw += &format!(
                "Origin: {origin}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut raw = raw.into_bytes();
            raw.extend(body);
            return Some((target, raw));
        }
        raw += "Connection: close\r\n\r\n";
        Some((target, raw.into_bytes()))
    }
}

/// A URL in a header: no control characters, and no spaces.
fn header_value(url: &str) -> String {
    url.chars()
        .filter(|c| !c.is_control() && *c != ' ')
        .collect()
}

fn multipart(boundary: &str, entries: &[(&FormField, String)], fill: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (field, value) in entries {
        // As browsers escape a name.
        let name = (field.name.replace('"', "%22").replace('\r', "%0D")).replace('\n', "%0A");
        out.extend(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"").into_bytes(),
        );
        if field.kind == "file" && !fill {
            // What a browser sends when no file was chosen.
            out.extend(b"; filename=\"\"\r\nContent-Type: application/octet-stream\r\n\r\n\r\n");
        } else if field.kind == "file" {
            let file = upload_for(&field.accept);
            out.extend(
                format!(
                    "; filename=\"{}\"\r\nContent-Type: {}\r\n\r\n",
                    file.name, file.kind
                )
                .into_bytes(),
            );
            out.extend(file.bytes);
            out.extend(b"\r\n");
        } else {
            out.extend(format!("\r\n\r\n{value}\r\n").into_bytes());
        }
    }
    out.extend(format!("--{boundary}--\r\n").into_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "http://shop.test";

    fn sent(path: &str, html: &str) -> Vec<String> {
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{html}");
        page_forms(ORIGIN, path, resp.as_bytes())
            .iter()
            .filter_map(|f| f.request(ORIGIN, "http://shop.test/page"))
            .map(|(_, raw)| String::from_utf8(raw).unwrap())
            .collect()
    }

    #[test]
    fn a_form_sends_what_a_browser_would() {
        let html = r#"<FORM METHOD=post action="../save?x=1&amp;y=2">
            <input type=hidden name=token value="a&amp;b"><input name=email>
            <input type=checkbox name=ok><input type=checkbox name=off disabled>
            <select name=size><option value="">choose<option>Large</select>
            <textarea name=note>
one &lt; two</textarea>
            <input type=button name=no value=1><button name=go value=save>Save</button>
            <button name=go value=delete>Delete</button></form>"#;
        let sent = sent("/a/b/page", html);
        assert_eq!(sent.len(), 1);
        let (head, body) = sent[0].split_once("\r\n\r\n").unwrap();
        assert!(
            head.starts_with("POST /a/save?x=1&y=2 HTTP/1.1\r\nHost: shop.test\r\n"),
            "{head}"
        );
        assert!(
            head.contains(&format!("\r\nContent-Length: {}\r\n", body.len())),
            "{head}"
        );
        let email = body
            .split("email=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();
        assert!(email.ends_with("%40example.com"), "{body}");
        assert_eq!(
            body.replace(email, "E"),
            "token=a%26b&email=E&ok=on&size=Large&note=one+%3C+two&go=save"
        );
    }

    #[test]
    fn a_get_form_replaces_the_query_and_a_form_without_an_action_goes_to_its_page() {
        let html = "<base href=/other/><form action='find?old=1'><input type=hidden name=q value=é></form>\
                    <form method=post></form>";
        let sent = sent("/a?b=c", html);
        assert!(
            sent[0].starts_with("GET /other/find?q=%C3%A9 HTTP/1.1\r\n"),
            "{sent:?}"
        );
        assert!(sent[1].starts_with("POST /a?b=c HTTP/1.1\r\n"), "{sent:?}");
    }

    #[test]
    fn a_form_as_the_page_left_it_has_nothing_filled_in() {
        let html = r#"<form method=post action=/save><input type=hidden name=id value=7>
            <input name=email><input type=checkbox name=news checked>
            <input type=checkbox name=terms><input type=radio name=c value=1>
            <input type=radio name=c value=2 checked><input type=file name=f>
            <select name=s><option>A<option selected>B</select>
            <select name=m multiple><option selected>1<option>2<option selected>3</select>
            <select name=none multiple><option>1</select></form>"#;
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{html}");
        let form = page_forms(ORIGIN, "/", resp.as_bytes()).remove(0);
        let (target, raw) = form.request_as_page(ORIGIN, "http://shop.test/").unwrap();
        assert_eq!(target, "/save");
        let raw = String::from_utf8(raw).unwrap();
        let (_, body) = raw.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, "id=7&email=&news=on&c=2&f=&s=B&m=1&m=3");
    }

    #[test]
    fn files_go_as_parts() {
        let html = "<form method=post enctype=multipart/form-data action=/up>\
                    <input type=file name=doc><input type=hidden name=k value=v></form>";
        let sent = sent("/", html);
        assert!(
            sent[0].contains(
                "name=\"doc\"; filename=\"upload.gif\"\r\nContent-Type: image/gif\r\n\r\nGIF89a"
            ),
            "{sent:?}"
        );
        assert!(sent[0].contains("name=\"k\"\r\n\r\nv\r\n--"), "{sent:?}");
        assert!(sent[0].ends_with("--\r\n"), "{sent:?}");
    }

    #[test]
    fn a_control_can_name_its_form() {
        let html = "<input form=f name=a type=hidden value=1><form id=f action=/x></form>\
                    <input name=stray><input form=g name=b>";
        assert!(sent("/", html)[0].starts_with("GET /x?a=1 HTTP"));
    }

    #[test]
    fn text_that_only_looks_like_a_form_is_none() {
        let html = "<!-- <form action=/a></form> --><script>x='<form action=/b></form>'</script>\
                    <template><form action=/c></form></template><p title='<form action=/d>'>1 < 2</p>\
                    <form method=dialog action=/e></form><form action='javascript:x()'></form>\
                    <form action=/f><form action=/g></form>";
        let sent = sent("/", html);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert!(sent[0].starts_with("GET /f? HTTP"), "{sent:?}");
        let json = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\"<form></form>\"";
        assert!(page_forms(ORIGIN, "/", json).is_empty());
    }

    #[test]
    fn broken_pages_are_read_to_their_end() {
        for html in [
            "<form",
            "<form a",
            "<form a=",
            "<form a='",
            "<form><select name=a><option",
            "<!--",
            "<",
            "</",
            "<é",
            "<form é=ü name",
            "<textarea name=x>\u{1F600}",
        ] {
            forms(html);
        }
        let started = std::time::Instant::now();
        forms(&"<form action=a><input name=n>&".repeat(100_000));
        forms(&"<".repeat(1_000_000));
        forms(&"<script></script>".repeat(100_000));
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
    }
}
