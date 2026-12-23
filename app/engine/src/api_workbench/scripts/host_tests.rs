use super::host::Host;
use super::*;
use serde_json::{Value, json};

fn host(response: Option<&[u8]>) -> Host {
    Host::new(ScriptInput {
        request: b"POST /x HTTP/1.1\r\nHost: api.test\r\n\r\nhi".to_vec(),
        response: response.map(Into::into),
        ..ScriptInput::default()
    })
}

fn call(h: &mut Host, op: &str, args: &[&str]) -> Result<Value, ScriptErr> {
    let args: Vec<Value> = args.iter().map(|a| Value::from(*a)).collect();
    h.call(op, &args)
}

#[test]
fn a_script_reads_what_it_wrote_and_each_step_is_written_down() {
    let mut h = host(None);
    call(&mut h, "var.set", &["a", "1"]).unwrap();
    assert_eq!(call(&mut h, "var.get", &["a"]).unwrap(), "1");
    assert_eq!(
        call(&mut h, "var.resolve", &["{{a}}{{b}}"]).unwrap(),
        "1{{b}}"
    );
    call(&mut h, "header.set", &["X-A", "2"]).unwrap();
    let request = call(&mut h, "request", &[]).unwrap();
    assert_eq!(
        request["headers"],
        json!([["Host", "api.test"], ["X-A", "2"]])
    );
    assert_eq!(request["body"], "hi");
    call(&mut h, "var.unset", &["a"]).unwrap();
    assert_eq!(call(&mut h, "var.get", &["a"]).unwrap(), Value::Null);
    assert_eq!(h.finish(None).effects.len(), 3);
}

#[test]
fn the_response_is_only_there_after_the_request_and_the_request_only_changes_before() {
    let mut before = host(None);
    assert!(call(&mut before, "response", &[]).is_err());
    let mut after = host(Some(b"HTTP/1.1 404 Not Found\r\nX: 1\r\n\r\nno"));
    let got = call(&mut after, "response", &[]).unwrap();
    assert_eq!(
        got,
        json!({"code": 404, "status": "Not Found", "headers": [["X", "1"]], "size": 2, "time": null})
    );
    assert_eq!(call(&mut after, "response.body", &[]).unwrap(), "no");
    assert!(call(&mut after, "header.set", &["X-A", "2"]).is_err());
}

#[test]
fn a_test_that_does_not_end_has_failed() {
    let mut h = host(None);
    let first = call(&mut h, "test.start", &["first"]).unwrap();
    call(&mut h, "test.start", &["second"]).unwrap();
    h.call("test.end", &[first, json!("passed")]).unwrap();
    let tests = h.finish(None).tests;
    assert_eq!(tests[0], ("first".into(), TestOutcome::Passed));
    assert!(matches!(tests[1].1, TestOutcome::Failed(_)));
}

#[test]
fn what_a_script_can_leave_behind_is_limited() {
    let mut h = host(None);
    let big = "x".repeat(1 << 20);
    let kept = (0..40)
        .filter(|_| call(&mut h, "var.set", &["a", &big]).is_ok())
        .count();
    assert!((10..=16).contains(&kept), "{kept}");

    // One short text can name a long variable many times.
    let mut h = host(None);
    call(&mut h, "var.set", &["a", &big]).unwrap();
    assert!(call(&mut h, "var.resolve", &[&"{{a}}".repeat(1000)]).is_err());

    let mut h = host(None);
    for _ in 0..2000 {
        call(&mut h, "console", &["line"]).unwrap();
    }
    let console = h.finish(None).console;
    assert_eq!(console.len(), 1001);
    assert!(console[1000].contains("left out"), "{}", console[1000]);
}

/// The digests of "abc" are the examples of FIPS 180 and RFC 1321, the HMAC
/// is test case 2 of RFC 4231.
#[test]
fn hashes_and_encodings() {
    let mut h = host(None);
    let abc = call(&mut h, "bytes.from", &["abc", "utf8"]).unwrap();
    assert_eq!(abc, "616263");
    for (algorithm, start) in [
        ("md5", "900150983cd24fb0"),
        ("sha1", "a9993e364706816a"),
        ("sha256", "ba7816bf8f01cfea"),
        ("sha384", "cb00753f45a35e8b"),
        ("sha512", "ddaf35a193617aba"),
    ] {
        let got = call(&mut h, "hash", &[algorithm, "616263"]).unwrap();
        assert!(
            got.as_str().unwrap().starts_with(start),
            "{algorithm}: {got}"
        );
    }
    let key = call(&mut h, "bytes.from", &["Jefe", "utf8"]).unwrap();
    let data = call(
        &mut h,
        "bytes.from",
        &["what do ya want for nothing?", "utf8"],
    )
    .unwrap();
    let mac = h.call("hmac", &[json!("sha256"), key, data]).unwrap();
    assert!(
        mac.as_str().unwrap().starts_with("5bdcc146bf60754e"),
        "{mac}"
    );

    assert_eq!(
        call(&mut h, "bytes.to", &["fbff", "base64"]).unwrap(),
        "+/8="
    );
    assert_eq!(
        call(&mut h, "bytes.to", &["fbff", "base64url"]).unwrap(),
        "-_8"
    );
    assert_eq!(
        call(&mut h, "bytes.from", &["-_8", "base64url"]).unwrap(),
        "fbff"
    );
    assert_eq!(call(&mut h, "bytes.to", &["e9", "latin1"]).unwrap(), "é");
    assert!(call(&mut h, "bytes.from", &["€", "latin1"]).is_err());
    assert!(call(&mut h, "hash", &["crc", "00"]).is_err());
}

#[test]
fn a_script_can_skip_its_request_only_before_it_is_sent() {
    let mut before = host(None);
    call(&mut before, "skip", &[]).unwrap();
    call(&mut before, "next", &["b"]).unwrap();
    let out = before.finish(None);
    assert!(out.skip);
    assert_eq!(out.next, Some(Next::Request("b".into())));

    let mut after = host(Some(b"HTTP/1.1 200 OK\r\n\r\n"));
    assert!(call(&mut after, "skip", &[]).is_err());
    after.call("next", &[Value::Null]).unwrap();
    assert_eq!(after.finish(None).next, Some(Next::End));
}

#[test]
fn an_answer_crosses_as_json() {
    let mut h = host(None);
    assert_eq!(h.call_json("var.get", r#"["none"]"#), r#"{"ok":null}"#);
    let refused = h.call_json("nope", "[]");
    assert!(refused.starts_with(r#"{"err":"#), "{refused}");
    assert!(h.call_json("var.get", "not JSON").starts_with(r#"{"err":"#));
}
