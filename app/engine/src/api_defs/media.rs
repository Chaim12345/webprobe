//! What an OpenAPI or Swagger document's schemas and media types become:
//! example values, and request bodies in the content type it names.

use serde_json::{Map, Value, json};

use super::{deref, enc, scalar};

pub(crate) fn media_type(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

pub(crate) fn is_json(content_type: &str) -> bool {
    let media = media_type(content_type);
    media == "application/json" || media.ends_with("+json") || media == "*/*"
}

/// The first of a parameter's or media type's `examples`.
pub(crate) fn first_example(doc: &Value, holder: &Value) -> Option<Value> {
    holder
        .get("examples")?
        .as_object()?
        .values()
        .find_map(|e| deref(doc, e).get("value").cloned())
}

/// A schema's properties, `allOf` branches included.
pub(crate) fn properties<'a>(
    doc: &'a Value,
    schema: &'a Value,
    depth: usize,
) -> Vec<(&'a String, &'a Value)> {
    let schema = deref(doc, schema);
    let mut out: Vec<(&String, &Value)> = schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|p| p.iter().collect())
        .unwrap_or_default();
    if depth < 6 {
        for branch in schema
            .get("allOf")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            out.extend(properties(doc, branch, depth + 1));
        }
    }
    out
}

pub(crate) fn is_binary(doc: &Value, schema: &Value) -> bool {
    let schema = deref(doc, schema);
    let is = |key: &str, value: &str| schema.get(key).and_then(Value::as_str) == Some(value);
    is("format", "binary")
        || is("type", "file")
        || is("contentMediaType", "application/octet-stream")
}

/// Values one example may hold, all levels together. Real schemas stay far
/// below it; one whose types refer to each other in every field would not
/// end in a lifetime.
const MAX_VALUES: usize = 2000;
/// Levels of one example.
const MAX_DEPTH: usize = 12;

/// An example value for a schema: its example or default, else one by type.
pub(crate) fn example(doc: &Value, schema: &Value) -> Value {
    let mut examples = Examples {
        doc,
        open: Vec::new(),
        left: MAX_VALUES,
    };
    examples.of(schema).unwrap_or(Value::Null)
}

struct Examples<'a> {
    doc: &'a Value,
    /// The schemas this value is inside of: one that comes up again would
    /// go on for ever.
    open: Vec<&'a Value>,
    left: usize,
}

impl<'a> Examples<'a> {
    /// `None` for a value to leave out.
    fn of(&mut self, schema: &'a Value) -> Option<Value> {
        let s = deref(self.doc, schema);
        if self.left == 0
            || self.open.len() >= MAX_DEPTH
            || self.open.iter().any(|open| std::ptr::eq(*open, s))
        {
            return None;
        }
        self.left -= 1;
        let given = s
            .get("example")
            .or_else(|| s.get("examples").and_then(|e| e.get(0)))
            .or_else(|| s.get("default"))
            .or_else(|| s.get("const"))
            .or_else(|| s.get("enum").and_then(|e| e.get(0)));
        if let Some(given) = given {
            return Some(given.clone());
        }
        self.open.push(s);
        let value = self.by_type(s);
        self.open.pop();
        value
    }

    fn by_type(&mut self, s: &'a Value) -> Option<Value> {
        // Every `allOf` branch, and the first of `oneOf` and `anyOf` that
        // is not `null`.
        let list = |key: &str| s.get(key).and_then(Value::as_array);
        let mut branches: Vec<&'a Value> = list("allOf").into_iter().flatten().collect();
        for key in ["oneOf", "anyOf"] {
            branches.extend(
                list(key)
                    .into_iter()
                    .flatten()
                    .find(|b| b.get("type").and_then(Value::as_str) != Some("null")),
            );
        }
        let mut fields = None::<Map<String, Value>>;
        let mut other = None;
        for branch in branches {
            match self.of(branch) {
                Some(Value::Object(m)) => fields.get_or_insert_default().extend(m),
                value => other = other.or(value),
            }
        }
        if let Some(own) = s.get("properties").and_then(Value::as_object) {
            let fields = fields.get_or_insert_default();
            for (name, schema) in own {
                if let Some(value) = self.of(schema) {
                    fields.insert(name.clone(), value);
                }
            }
        }
        if let Some(fields) = fields {
            return Some(Value::Object(fields));
        }
        if other.is_some() {
            return other;
        }
        Some(match type_of(s) {
            "object" => json!({}),
            "array" => match s.get("items") {
                Some(items) => self.of(items).map_or(json!([]), |item| json!([item])),
                None => json!(["string"]),
            },
            "integer" => json!(1),
            "number" => json!(1.5),
            "boolean" => json!(true),
            _ => match s.get("format").and_then(Value::as_str) {
                Some("date") => json!("2026-01-01"),
                Some("date-time") => json!("2026-01-01T00:00:00Z"),
                Some("email") => json!("user@example.com"),
                Some("uuid") => json!("00000000-0000-4000-8000-000000000000"),
                _ => json!("string"),
            },
        })
    }
}

/// A schema's type. OpenAPI 3.1 may give a list, `null` among them.
fn type_of(s: &Value) -> &str {
    match s.get("type") {
        Some(Value::Array(types)) => types
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null"),
        other => other.and_then(Value::as_str),
    }
    .unwrap_or("string")
}

pub(super) const URLENCODED: &str = "application/x-www-form-urlencoded";
const MULTIPART: &str = "multipart/form-data";
const BOUNDARY: &str = "----WebProbeFormBoundary7MA4YWxk";

/// The body for a `content` map in the type a tester would pick, with its
/// Content-Type. What could not be made is told in `notes`.
pub(super) fn body(
    doc: &Value,
    content: &Map<String, Value>,
    notes: &mut Vec<String>,
) -> Option<(String, String)> {
    let pick = |wanted: &dyn Fn(&str) -> bool| content.iter().find(|(ct, _)| wanted(ct));
    let (ct, media) = pick(&|ct| media_type(ct) == "application/json")
        .or_else(|| pick(&is_json))
        .or_else(|| pick(&|ct| media_type(ct) == URLENCODED))
        .or_else(|| pick(&|ct| media_type(ct) == MULTIPART))
        .or_else(|| pick(&|ct| media_type(ct).ends_with("xml")))
        .or_else(|| pick(&|ct| media_type(ct) == "text/plain"))
        .or_else(|| content.iter().next())?;
    let schema = media.get("schema").unwrap_or(&Value::Null);
    let given = media
        .get("example")
        .cloned()
        .or_else(|| first_example(doc, media));
    Some(typed_body(doc, ct, schema, given, notes))
}

/// `schema` as a body of content type `ct`, which stays as the definition
/// names it. A range (`*/*`) becomes a type of its own.
pub(super) fn typed_body(
    doc: &Value,
    ct: &str,
    schema: &Value,
    given: Option<Value>,
    notes: &mut Vec<String>,
) -> (String, String) {
    let ct = match media_type(ct).as_str() {
        "*/*" | "application/*" => "application/json",
        "text/*" => "text/plain",
        _ => ct,
    };
    let media = media_type(ct);
    let value = given.unwrap_or_else(|| example(doc, schema));
    if is_json(ct) {
        return (ct.to_string(), value.to_string());
    }
    // An example written as text is the body itself.
    if let Value::String(text) = value {
        return (ct.to_string(), text);
    }
    if media == URLENCODED {
        let pairs = value.as_object().into_iter().flatten();
        let pairs: Vec<String> = pairs
            .map(|(k, v)| format!("{}={}", enc(k), enc(&scalar(v))))
            .collect();
        return (ct.to_string(), pairs.join("&"));
    }
    if media == MULTIPART {
        let known = properties(doc, schema, 0);
        let parts = value.as_object().into_iter().flatten().map(|(name, v)| {
            let file = known.iter().any(|(k, p)| {
                let p = deref(doc, p);
                *k == name
                    && (is_binary(doc, p) || p.get("items").is_some_and(|i| is_binary(doc, i)))
            });
            (name.as_str(), v.clone(), file)
        });
        return multipart(parts);
    }
    if media.ends_with("xml") {
        return (ct.to_string(), xml_document(doc, schema, &value));
    }
    if value.is_object() || value.is_array() {
        notes.push(format!(
            "the import can't write a {ct} body, so it is sent empty"
        ));
        return (ct.to_string(), String::new());
    }
    (ct.to_string(), scalar(&value))
}

/// A multipart form of (name, value, whether it is a file).
pub(super) fn multipart<'a>(
    parts: impl Iterator<Item = (&'a str, Value, bool)>,
) -> (String, String) {
    let mut body = String::new();
    for (name, value, file) in parts {
        let name = name.replace('"', "%22").replace(['\r', '\n'], " ");
        body.push_str(&format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\""
        ));
        if file {
            body.push_str("; filename=\"file.txt\"\r\nContent-Type: application/octet-stream");
        } else if value.is_object() || value.is_array() {
            body.push_str("\r\nContent-Type: application/json");
        }
        let text = if file && !value.is_string() {
            "file".to_string()
        } else {
            scalar(&value)
        };
        body.push_str(&format!("\r\n\r\n{text}\r\n"));
    }
    body.push_str(&format!("--{BOUNDARY}--\r\n"));
    (format!("{MULTIPART}; boundary={BOUNDARY}"), body)
}

/// `value` as an XML document, with the names the schema's `xml` objects give.
fn xml_document(doc: &Value, schema: &Value, value: &Value) -> String {
    let from_ref = schema
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.rsplit('/').next())
        .unwrap_or("root");
    let mut out = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_string();
    xml_element(doc, schema, from_ref, value, &mut out);
    out
}

fn xml_element(doc: &Value, schema: &Value, name: &str, value: &Value, out: &mut String) {
    let s = deref(doc, schema);
    let xml = |s: &Value, key: &str| s.get("xml").and_then(|x| x.get(key)).cloned();
    let xml_text = |s: &Value, key: &str| {
        xml(s, key)
            .as_ref()
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let named = |s: &Value, name: &str| {
        let own = xml_text(s, "name").unwrap_or_else(|| name.to_string());
        xml_text(s, "prefix").map_or(own.clone(), |p| format!("{p}:{own}"))
    };
    if let Value::Array(items) = value {
        let item = s.get("items").unwrap_or(&Value::Null);
        let wrapper = (xml(s, "wrapped") == Some(Value::Bool(true))).then(|| named(s, name));
        if let Some(w) = &wrapper {
            out.push_str(&format!("<{w}>"));
        }
        for v in items {
            xml_element(doc, item, name, v, out);
        }
        if let Some(w) = &wrapper {
            out.push_str(&format!("</{w}>"));
        }
        return;
    }
    let tag = named(s, name);
    out.push('<');
    out.push_str(&tag);
    if let Some(ns) = xml_text(s, "namespace") {
        let prefix = xml_text(s, "prefix").map_or(String::new(), |p| format!(":{p}"));
        out.push_str(&format!(" xmlns{prefix}=\"{}\"", xml_escape(&ns)));
    }
    let Value::Object(fields) = value else {
        out.push_str(&format!(">{}</{tag}>", xml_escape(&scalar(value))));
        return;
    };
    let known = properties(doc, s, 0);
    let schema_of = |field: &str| {
        let found = known.iter().find(|(k, _)| k.as_str() == field);
        found.map_or(&Value::Null, |(_, p)| *p)
    };
    let is_attribute =
        |field: &str| xml(deref(doc, schema_of(field)), "attribute") == Some(Value::Bool(true));
    for (field, v) in fields.iter().filter(|(f, _)| is_attribute(f)) {
        let name = named(deref(doc, schema_of(field)), field);
        out.push_str(&format!(" {name}=\"{}\"", xml_escape(&scalar(v))));
    }
    out.push('>');
    for (field, v) in fields.iter().filter(|(f, _)| !is_attribute(f)) {
        xml_element(doc, schema_of(field), field, v, out);
    }
    out.push_str(&format!("</{tag}>"));
}

fn xml_escape(text: &str) -> String {
    quick_xml::escape::escape(text).into_owned()
}
