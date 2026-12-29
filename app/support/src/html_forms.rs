//! The forms of an HTML page, read without a DOM: the passive checks and
//! the crawl's Application login (#1154) share this reader. Moved from the
//! engine's passive checks unchanged.

/// One form of an HTML page: method, action, its named fields in document
/// order (burp.Zem.ZA4: input, select, textarea and button elements) with
/// the `value` attribute of each (burp.Zshi.ZFl; `None` when absent) and,
/// among them, the password fields and whether one is a file input.
pub struct Form {
    pub method_get: bool,
    pub method_post: bool,
    pub action: String,
    pub fields: Vec<String>,
    pub values: Vec<Option<String>>,
    pub passwords: Vec<String>,
    pub file_upload: bool,
}

/// The title of an HTML page, at most 120 characters of it.
pub fn title_of(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]);
    let low = text.to_ascii_lowercase();
    let i = low.find("<title")?;
    let start = i + low[i..].find('>')? + 1;
    let end = start + low[start..].find("</title")?;
    let t: String = text[start..end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!t.is_empty()).then(|| t.chars().take(120).collect())
}

/// The form-field element a lowercase tag opens, if any.
fn field_tag(rest: &str) -> bool {
    ["input", "select", "textarea", "button"]
        .into_iter()
        .any(|t| {
            rest.strip_prefix(t).is_some_and(|after| {
                after
                    .chars()
                    .next()
                    .is_none_or(|c| c.is_ascii_whitespace() || c == '>' || c == '/')
            })
        })
}

/// The value of attribute `name` in a lowercase start tag `low_tag`, read
/// from the same span of the original-case `tag`.
pub fn attr(low_tag: &str, tag: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = low_tag[from..].find(name) {
        let at = from + i;
        let before_ok = at == 0 || low_tag.as_bytes()[at - 1].is_ascii_whitespace();
        let rest_low = low_tag[at + name.len()..].trim_start();
        if before_ok && rest_low.starts_with('=') {
            let start = low_tag.len() - rest_low.len() + 1;
            let rest = tag[start..].trim_start();
            let q = rest.chars().next()?;
            return Some(if q == '"' || q == '\'' {
                rest[1..]
                    .find(q)
                    .map(|e| rest[1..1 + e].to_string())
                    .unwrap_or_else(|| rest[1..].to_string())
            } else {
                rest.split(|c: char| c.is_whitespace() || c == '>')
                    .next()
                    .unwrap_or("")
                    .to_string()
            });
        }
        from = at + name.len();
    }
    None
}

/// The forms of a page (burp.Zem): a form runs to its `</form>` (or the
/// next form); its inputs of type password with a name are its password
/// fields (burp.Zxro.Zt: Zbmj.PASSWORD with a name). No method means GET.
pub fn forms(text: &str, low: &str) -> Vec<Form> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(off) = low[i..].find("<form") {
        let start = i + off;
        let tag_end = low[start..]
            .find('>')
            .map(|e| start + e + 1)
            .unwrap_or(low.len());
        let next_form = low[tag_end..]
            .find("<form")
            .map(|e| tag_end + e)
            .unwrap_or(low.len());
        let end = low[tag_end..next_form]
            .find("</form")
            .map_or(next_form, |e| tag_end + e);
        let (low_tag, tag) = (&low[start..tag_end], &text[start..tag_end]);
        let method = attr(low_tag, tag, "method");
        let method_get = method
            .as_deref()
            .is_none_or(|m| m.trim().eq_ignore_ascii_case("get"));
        let method_post = method
            .as_deref()
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("post"));
        let action = attr(low_tag, tag, "action").unwrap_or_default();
        let (mut fields, mut values, mut passwords, mut file_upload) =
            (Vec::new(), Vec::new(), Vec::new(), false);
        let (body_low, body) = (&low[tag_end..end], &text[tag_end..end]);
        let mut j = 0;
        while let Some(o) = body_low[j..].find('<') {
            let s = j + o;
            if !field_tag(&body_low[s + 1..]) {
                j = s + 1;
                continue;
            }
            let e = body_low[s..]
                .find('>')
                .map(|x| s + x + 1)
                .unwrap_or(body_low.len());
            let (lt, t) = (&body_low[s..e], &body[s..e]);
            if let Some(n) = attr(lt, t, "name") {
                let kind = attr(lt, t, "type")
                    .filter(|_| lt.starts_with("<input"))
                    .map(|ty| ty.trim().to_ascii_lowercase());
                match kind.as_deref() {
                    Some("password") => passwords.push(n.clone()),
                    Some("file") => file_upload = true,
                    _ => {}
                }
                fields.push(n);
                values.push(attr(lt, t, "value"));
            }
            j = e;
        }
        out.push(Form {
            method_get,
            method_post,
            action,
            fields,
            values,
            passwords,
            file_upload,
        });
        i = end.max(tag_end);
    }
    out
}

/// The absolute URL a form `action` (or any relative reference) on the
/// page at `base` points to.
pub fn resolve_action(base: &str, action: &str) -> String {
    let a = action.trim();
    if a.is_empty() {
        return base.to_string();
    }
    if a.starts_with('#') {
        return base.split('#').next().unwrap_or(base).to_string();
    }
    if a.starts_with('?') {
        return format!("{}{a}", base.split(['?', '#']).next().unwrap_or(base));
    }
    if crate::util::is_absolute_url(a) {
        return a.to_string();
    }
    let (origin, path) = match base
        .split_once("://")
        .and_then(|(s, r)| r.find('/').map(|i| (format!("{s}://{}", &r[..i]), &r[i..])))
    {
        Some((o, p)) => (o, p.to_string()),
        None => (base.to_string(), "/".to_string()),
    };
    if let Some(rest) = a.strip_prefix("//") {
        let scheme = base.split("://").next().unwrap_or("http");
        return format!("{scheme}://{rest}");
    }
    if a.starts_with('/') {
        return format!("{origin}{a}");
    }
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let dir = &path[..path.rfind('/').map(|i| i + 1).unwrap_or(0)];
    format!("{origin}{}{a}", if dir.is_empty() { "/" } else { dir })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_open_forms_are_read_once() {
        // At this size reading the rest of the page for each form's end takes
        // minutes, reading it once well under a second.
        let page = "<form action=a><input name=n>".repeat(200_000);
        let started = std::time::Instant::now();
        let found = forms(&page, &page);
        assert_eq!(found.len(), 200_000);
        assert_eq!(found[0].fields, ["n"]);
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        let two = "<form><input name=a></form><input name=out><form><input name=b>";
        let names: Vec<_> = forms(two, two).into_iter().map(|f| f.fields).collect();
        assert_eq!(names, [["a"], ["b"]]);
    }
}
