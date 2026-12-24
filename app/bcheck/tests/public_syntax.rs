//! What the public BChecks are written with: both language versions, line
//! breaks inside conditions and lists, and Java regexes with one backslash.

use webprobe_bcheck::bcheck::exec::{Context, Exchange, RequestData, ResponseData};
use webprobe_bcheck::bcheck::exec::{eval_condition, resolve_value};
use webprobe_bcheck::bcheck::{Condition, Definition, Stmt, parse};

fn check(language: &str, body: &str) -> String {
    format!("metadata:\n    language: {language}\n    name: \"sample\"\n{body}")
}

/// A passive check that reports when `condition` holds.
fn passive(condition: &str) -> Definition {
    let src = check(
        "v2-beta",
        &format!(
            "given response then\n    if {condition} then\n        report issue:\n            severity: info\n            confidence: firm\n    end if\n"
        ),
    );
    parse(&src).unwrap_or_else(|e| panic!("{condition}: {e:?}"))
}

fn condition(def: &Definition) -> &Condition {
    match &def.body[0] {
        Stmt::If { arms } => arms[0].0.as_ref().unwrap(),
        other => panic!("expected if, got {other:?}"),
    }
}

fn context(body: &str) -> Context {
    Context::new(Exchange {
        request: RequestData {
            method: "GET".into(),
            url: "http://lab.local/a/b".into(),
            http_version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: String::new(),
        },
        response: ResponseData {
            status_code: 200,
            http_version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: body.into(),
        },
    })
}

fn holds(cond: &str, body: &str) -> bool {
    eval_condition(&mut context(body), condition(&passive(cond))).unwrap()
}

/// What the variable `v = <value>` holds.
fn defined(value: &str) -> String {
    let src = check(
        "v2-beta",
        &format!(
            "define:\n    v = {value}\ngiven response then\n    report issue:\n        severity: info\n        confidence: firm\n"
        ),
    );
    let def = parse(&src).unwrap_or_else(|e| panic!("{value}: {e:?}"));
    resolve_value(&mut context(""), &def.define[0].values[0]).unwrap()
}

#[test]
fn both_language_versions_load() {
    let body = "given response then\n    report issue:\n        severity: info\n        confidence: firm\n";
    for language in ["v1-beta", "v2-beta"] {
        let def = parse(&check(language, body)).unwrap();
        assert_eq!(def.metadata.language, language);
    }
    let errs = parse(&check("v3-beta", body)).unwrap_err();
    assert!(errs[0].message.contains("got `v3-beta`"), "{errs:?}");
}

#[test]
fn a_condition_goes_on_over_line_breaks() {
    let cond = "{latest.response.body} matches \"one\" or\n        (\"two\" in {latest.response.body}\n        and not(\n            {latest.response.status_code}\n            is \"404\"\n        ))\n   ";
    assert!(holds(cond, "one"));
    assert!(holds(cond, "two"));
    assert!(!holds(cond, "three"));
}

#[test]
fn a_list_goes_on_over_line_breaks() {
    let src = "metadata:\n    language: v2-beta\n    name:\n        \"sample\"\n    tags: \"a\",\n        \"b\"\n        , \"c\"\nrun for each:\n    word =\n        \"x\",\n        \"y\"\ngiven request then\n    send request called probe:\n        headers:\n            \"A\":\n                \"1\"\n            , \"B\": \"2\"\n        body:\n            {word}\n    report issue:\n        severity: info\n        confidence: firm\n";
    let def = parse(src).unwrap();
    assert_eq!(def.metadata.tags, ["a", "b", "c"]);
    assert_eq!(def.run_for_each[0].values.len(), 2);
    let Stmt::SendRequest { mods, raw, .. } = &def.body[0] else {
        panic!("expected a request, got {:?}", def.body[0]);
    };
    assert!(raw.is_none());
    assert_eq!(mods.len(), 2);
}

#[test]
fn a_long_condition_loads() {
    let cond = (0..60)
        .map(|n| format!("\"w{n}!\" in {{latest.response.body}}"))
        .collect::<Vec<_>>()
        .join(" or ");
    assert!(holds(&cond, "w59!"));
    assert!(!holds(&cond, "w60!"));
}

#[test]
fn a_regex_keeps_its_backslashes() {
    for (pattern, hit, miss) in [
        (r"line \d+", "line 12", "line ddd"),
        (r"^a\.b$", "a.b", "axb"),
        (r"^type:\s+x$", "type:  x", "type:ssx"),
        (r"^text\/html$", "text/html", r"text\/html"),
        (r#"^\"k\":\{$"#, r#""k":{"#, "k:"),
        (r"^c:\\d$", r"c:\d", "c:5"),
    ] {
        let cond = format!("{{latest.response.body}} matches \"{pattern}\"");
        assert!(holds(&cond, hit), "{pattern} on {hit}");
        assert!(!holds(&cond, miss), "{pattern} on {miss}");
    }
    // An interpolatable pattern keeps them too, around its holes.
    let cond = r"{latest.response.body} matches `^\d\s{latest.response.status_code}\.$`";
    assert!(holds(cond, "7 200."));
    assert!(!holds(cond, "d 200."));
}

#[test]
fn regex_replace_reads_its_pattern_and_replacement_as_java_does() {
    let replace = |args: &str| defined(&format!("{{regex_replace({args})}}"));
    assert_eq!(replace(r#""id=42;", "\d+", "7""#), "id=7;");
    assert_eq!(replace(r#""ddd 42", `\d+`, "7""#), "ddd 7");
    assert_eq!(
        replace(r#""Bearer abc", "^(Bearer )\w+$", "$1xyz""#),
        "Bearer xyz"
    );
    assert_eq!(replace(r#""5 EUR", "(\d) EUR", "\$$1""#), "$5");
}

#[test]
fn escapes_in_a_string_that_is_not_a_regex() {
    // Literal: only a quote, a brace and the backslash itself are escaped.
    assert_eq!(defined(r#""{\"q\":\"\n a\s\"}""#), r#"{"q":"\n a\s"}"#);
    assert_eq!(defined(r#""\{x\} c:\\d \u0041""#), r"{x} c:\d \u0041");
    // Interpolatable: the special characters as well.
    assert_eq!(
        defined(r"`\{\s\t\r\n\b\f\u0041{latest.response.status_code}\}`"),
        "{ \t\r\n\u{8}\u{c}\\u0041200}"
    );
}

#[test]
fn a_regex_that_cannot_run_is_refused_when_the_check_is_loaded() {
    for (pattern, reason) in [
        ("a(?!b)", "look-around"),
        ("a++", "possessive"),
        ("(a", "unclosed group"),
    ] {
        let src = check(
            "v2-beta",
            &format!(
                "given response then\n    if {{latest.response.body}} matches \"{pattern}\" then\n        report issue:\n            severity: info\n            confidence: firm\n    end if\n"
            ),
        );
        let errs = parse(&src).unwrap_err();
        assert_eq!(errs[0].line, 5, "{errs:?}");
        assert!(errs[0].message.contains(reason), "{errs:?}");

        let src = check(
            "v2-beta",
            &format!(
                "define:\n    v = {{regex_replace(\"x\", \"{pattern}\", \"y\")}}\ngiven response then\n    report issue:\n        severity: info\n        confidence: firm\n"
            ),
        );
        let errs = parse(&src).unwrap_err();
        assert_eq!(errs[0].line, 5, "{errs:?}");
        assert!(errs[0].message.contains(reason), "{errs:?}");
    }
}

/// Run by hand against a checkout of https://github.com/PortSwigger/BChecks:
/// `WEBPROBE_BCHECKS_DIR=... cargo test -p webprobe-bcheck --test
/// public_syntax -- --ignored --nocapture` prints what is refused.
#[test]
#[ignore = "needs a checkout of the public BChecks"]
fn the_public_bchecks_load() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "bcheck") {
                out.push(path);
            }
        }
    }
    let root = std::env::var("WEBPROBE_BCHECKS_DIR").expect("the checkout's path");
    let mut files = Vec::new();
    walk(std::path::Path::new(&root), &mut files);
    files.sort();
    assert!(!files.is_empty(), "no .bcheck file under {root}");
    let mut refused = Vec::new();
    for file in &files {
        let src = String::from_utf8_lossy(&std::fs::read(file).unwrap()).into_owned();
        for e in parse(&src).err().iter().flatten() {
            println!("refused: {}: {e}", file.display());
            refused.push(e.message.clone());
        }
    }
    println!("{} of {} load", files.len() - refused.len(), files.len());
    // A regex the engine has no way to run, or text outside a string.
    refused.retain(|m| !m.contains("not supported") && !m.contains("unexpected character"));
    assert!(refused.is_empty(), "{refused:?}");
}
