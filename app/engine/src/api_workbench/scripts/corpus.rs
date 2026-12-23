//! Typical collection scripts and what each does: the variables, headers,
//! tests and notes it leaves, one line each.
//!
//! `was` is what the first interpreter did. The JavaScript engine must do
//! the same, unless `now` says otherwise and why.

use super::*;

struct Case {
    name: &'static str,
    /// Runs before the request is sent, rather than after the response.
    before: bool,
    script: &'static str,
    was: &'static [&'static str],
    /// What the engine does instead, and why that is right.
    now: Option<(&'static [&'static str], &'static str)>,
}

pub(super) const REQUEST: &[u8] =
    b"POST /x?q=1 HTTP/1.1\r\nHost: api.test\r\nX-Old: 1\r\nContent-Length: 2\r\n\r\nhi";
pub(super) const RESPONSE: &[u8] = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nX-Id: a7\r\n\r\n\
{\"id\":1,\"name\":\"bob\",\"tags\":[\"a\",\"b\"],\"nested\":{\"k\":\"v\"},\"none\":null,\"big\":12345678901234567890}";

/// What a script did, one line for each thing.
pub(super) fn lines(out: ScriptOutcome) -> Vec<String> {
    let effects = out.effects.into_iter().map(|e| match e {
        Effect::SetVar { name, value } => format!("{name} = {value}"),
        Effect::UnsetVar { name } => format!("unset {name}"),
        Effect::SetHeader { name, value } => format!("header {name}: {value}"),
        Effect::RemoveHeader { name } => format!("drop header {name}"),
    });
    let tests = out.tests.into_iter().map(|(name, outcome)| match outcome {
        TestOutcome::Passed => format!("PASS {name}"),
        TestOutcome::Failed(why) => format!("FAIL {name}: {why}"),
        TestOutcome::NotRun(why) => format!("NOT RUN {name}: {why}"),
    });
    effects
        .chain(tests)
        .chain(out.notes.into_iter().map(|n| format!("note: {n}")))
        .chain(out.ended.map(|why| format!("ended: {why}")))
        .collect()
}

fn run(engine: &dyn ScriptEngine, case: &Case) -> Vec<String> {
    let mut vars = Vars::default();
    vars.set("user", "bob");
    let input = ScriptInput {
        vars,
        request: REQUEST.to_vec(),
        response: (!case.before).then(|| RESPONSE.into()),
        rules: ScriptRules::within(Duration::from_secs(30)),
    };
    lines(engine.run(case.script, input, &mut NoSending))
}

#[test]
fn the_interpreter_leaves_what_is_recorded_for_each_script() {
    for case in CASES {
        assert_eq!(run(&legacy::Legacy, case), case.was, "{}", case.name);
    }
}

#[test]
fn the_engine_does_the_same_except_where_the_table_says_why_not() {
    for case in CASES {
        let want = case.now.map_or(case.was, |(now, _)| now);
        assert_eq!(run(&quickjs::QuickJs, case), want, "{}", case.name);
        if let Some((now, why)) = case.now {
            assert_ne!(now, case.was, "{}: not a difference", case.name);
            assert!(!why.is_empty(), "{}", case.name);
        }
    }
}

const CASES: &[Case] = &[
    Case {
        name: "a login hands its token on",
        before: false,
        script: r#"const data = pm.response.json();
pm.environment.set("token", data.name);"#,
        was: &["token = bob"],
        now: None,
    },
    Case {
        name: "each way to set and unset a variable",
        before: true,
        script: r#"pm.environment.set("a", 1); pm.globals.set("b", true); pm.collectionVariables.set("c", "x")
pm.variables.set("d", {k: [1, 2]}); postman.setEnvironmentVariable("e", 2.5)
pm.environment.unset("a"); postman.clearGlobalVariable("b");"#,
        was: &[
            "a = 1",
            "b = true",
            "c = x",
            r#"d = {"k":[1,2]}"#,
            "e = 2.5",
            "unset a",
            "unset b",
        ],
        now: None,
    },
    Case {
        name: "reading variables",
        before: true,
        script: r#"pm.variables.set("m", pm.environment.get("user") + "-" + pm.variables.replaceIn("{{user}}/{{nope}}"));
pm.variables.set("has", pm.environment.has("nope"));
pm.variables.set("old", postman.getGlobalVariable("user"));"#,
        was: &["m = bob-bob/{{nope}}", "has = false", "old = bob"],
        now: None,
    },
    Case {
        name: "editing headers",
        before: true,
        script: r#"pm.request.headers.add({key: "X-A", value: "1"});
pm.request.headers.upsert({key: "x-old", value: "2"});
pm.request.headers.add("X-B: 3");
pm.request.addHeader("X-C", "4");
pm.request.headers.remove("X-Old");
pm.variables.set("seen", pm.request.headers.get("x-a"));"#,
        was: &[
            "header X-A: 1",
            "header x-old: 2",
            "header X-B: 3",
            "header X-C: 4",
            "drop header X-Old",
            "seen = 1",
        ],
        now: None,
    },
    Case {
        name: "the parts of a request",
        before: true,
        script: r#"pm.variables.set("r", pm.request.method + " " + pm.request.url + " " + pm.request.body);"#,
        was: &["r = POST /x?q=1 hi"],
        now: None,
    },
    Case {
        name: "the parts of a response",
        before: false,
        script: r#"pm.variables.set("s", pm.response.code + " " + pm.response.status);
pm.variables.set("h", pm.response.headers.get("x-id"));
pm.variables.set("hh", pm.response.headers.has("nope"));
pm.variables.set("size", pm.response.responseSize);
pm.variables.set("t", pm.response.text().length);"#,
        was: &[
            "s = 201 Created",
            "h = a7",
            "hh = false",
            "size = 96",
            "t = 96",
        ],
        now: None,
    },
    Case {
        name: "the old response names",
        before: false,
        script: r#"pm.variables.set("n", responseBody.length);
pm.variables.set("code", responseCode.code);
pm.variables.set("who", JSON.parse(responseBody).name);"#,
        was: &["n = 96", "code = 201", "who = bob"],
        now: None,
    },
    Case {
        name: "text functions",
        before: true,
        script: r#"pm.variables.set("b", btoa("k:" + pm.environment.get("user")));
pm.variables.set("a", atob("aGk="));
pm.variables.set("e", encodeURIComponent("a b&c/d=é"));
pm.variables.set("d", decodeURIComponent("a%20b"));"#,
        was: &[
            "b = azpib2I=",
            "a = hi",
            "e = a%20b%26c%2Fd%3D%C3%A9",
            "d = a b",
        ],
        now: None,
    },
    Case {
        name: "sums, comparisons and choices",
        before: true,
        script: r#"pm.variables.set("x", 2 + 3); pm.variables.set("y", 7 - 2 - 1); pm.variables.set("z", "n" + 1 + 2)
pm.variables.set("and", 1 === 1 && "yes"); pm.variables.set("or", "" || "dflt")
pm.variables.set("t", 1 == "1" ? "same" : "other"); pm.variables.set("u", 1 !== "1")"#,
        was: &[
            "x = 5",
            "y = 4",
            "z = n12",
            "and = yes",
            "or = dflt",
            "t = same",
            "u = true",
        ],
        now: None,
    },
    Case {
        name: "template strings",
        before: true,
        script: r#"const who = pm.environment.get("user");
pm.variables.set("m", `hi ${who} ${1 + 1}`);"#,
        was: &["m = hi bob 2"],
        now: None,
    },
    Case {
        name: "string methods",
        before: true,
        script: r#"pm.variables.set("a", "  A,b ".trim().toLowerCase());
pm.variables.set("b", "a,b".split(",").length);
pm.variables.set("c", "aXbX".replace("X", "-"));
pm.variables.set("d", "abc".includes("b"));
pm.variables.set("e", [1, 2].includes(2));
pm.variables.set("f", "ab".toUpperCase());"#,
        was: &[
            "a = a,b", "b = 2", "c = a-bX", "d = true", "e = true", "f = AB",
        ],
        now: None,
    },
    Case {
        name: "fields and indexes",
        before: false,
        script: r#"const d = pm.response.json();
pm.variables.set("i", d.tags[1] + d["name"] + d.nested.k);"#,
        was: &["i = bbobv"],
        now: None,
    },
    Case {
        name: "a variable given a new value",
        before: true,
        script: r#"let a = 1;
a = a + 1;
pm.variables.set("a", a);"#,
        was: &["a = 2"],
        now: None,
    },
    Case {
        name: "numbers",
        before: true,
        script: r#"pm.variables.set("a", Math.floor(2.7)); pm.variables.set("b", Math.ceil(2.1)); pm.variables.set("c", Math.round(2.5))
pm.variables.set("d", Number("12.5")); pm.variables.set("e", parseInt("42")); pm.variables.set("f", String(7))"#,
        was: &["a = 2", "b = 3", "c = 3", "d = 12.5", "e = 42", "f = 7"],
        now: None,
    },
    Case {
        name: "comments",
        before: true,
        script: r#"// first
/* a; b */ pm.variables.set("a", "x//y"); // last"#,
        was: &["a = x//y"],
        now: None,
    },
    Case {
        name: "assertions on the response that hold",
        before: false,
        script: r#"pm.test("status", function () { pm.response.to.have.status(201); pm.response.to.have.status("Created"); });
pm.test("kind", () => {
  pm.response.to.be.ok; pm.response.to.be.success; pm.response.to.be.json
  pm.response.to.not.be.notFound; pm.response.to.not.be.error
});
pm.test("header", () => { pm.response.to.have.header("x-id"); pm.response.to.have.header("X-Id", "a7"); });
pm.test("body", () => { pm.response.to.have.jsonBody("nested.k", "v"); pm.response.to.have.jsonBody("tags.1", "b"); pm.response.to.have.jsonBody(); });"#,
        was: &["PASS status", "PASS kind", "PASS header", "PASS body"],
        now: None,
    },
    Case {
        name: "assertions on values that hold",
        before: false,
        script: r#"const d = pm.response.json();
pm.test("equal", () => { pm.expect(d.id).to.equal(1); pm.expect(d.tags).to.eql(["a", "b"]); pm.expect([1]).to.equal([1]); });
pm.test("include", () => { pm.expect("abc").to.include("b"); pm.expect(d.tags).to.contain("a"); pm.expect({id: 1, n: 2}).to.include({id: 1}); });
pm.test("order", () => { pm.expect(5).to.be.above(4).and.below(6); pm.expect(5).to.be.at.least(5); pm.expect(5).to.be.at.most(5); });
pm.test("shape", () => { pm.expect(d).to.have.property("name", "bob"); pm.expect(d.tags).to.have.lengthOf(2); pm.expect("ab").to.have.length(2); pm.expect(2).to.be.oneOf([1, 2]); });
pm.test("type", () => { pm.expect(d.name).to.be.a("string"); pm.expect(d).to.be.an("object"); pm.expect(d.tags).to.be.an("array"); pm.expect(1).to.be.a("number"); });
pm.test("flags", () => { pm.expect(true).to.be.true; pm.expect(false).to.be.false; pm.expect(1).to.be.ok; pm.expect("").to.be.empty; pm.expect([]).to.be.empty; });
pm.test("absent", () => { pm.expect(d.none).to.be.null; pm.expect(d.missing).to.be.undefined; pm.expect(d.missing).to.not.exist; pm.expect(d.name).to.exist; });
pm.test("match", () => { pm.expect(d.name).to.match("^b.b$"); });"#,
        was: &[
            "PASS equal",
            "PASS include",
            "PASS order",
            "PASS shape",
            "PASS type",
            "PASS flags",
            "PASS absent",
            "PASS match",
        ],
        now: None,
    },
    Case {
        name: "the messages of assertions that fail",
        before: false,
        script: r#"pm.test("equal", () => { pm.expect(pm.response.code).to.equal(200); });
pm.test("include", () => { pm.expect("abc").to.include("z"); });
pm.test("above", () => { pm.expect(1).to.be.above(5); });
pm.test("property", () => { pm.expect({a: 1}).to.have.property("b"); });
pm.test("type", () => { pm.expect(1).to.be.a("string"); });
pm.test("length", () => { pm.expect([1]).to.have.lengthOf(2); });
pm.test("oneOf", () => { pm.expect(3).to.be.oneOf([1, 2]); });
pm.test("true", () => { pm.expect(false).to.be.true; });
pm.test("status", () => { pm.response.to.have.status(404); });
pm.test("header", () => { pm.response.to.have.header("Nope"); });
pm.test("kind", () => { pm.response.to.be.notFound; });"#,
        was: &[
            "FAIL equal: AssertionError: expected 201 to equal 200",
            r#"FAIL include: AssertionError: expected "abc" to include "z""#,
            "FAIL above: AssertionError: expected 1 to be above 5",
            r#"FAIL property: AssertionError: expected {"a":1} to have property b"#,
            "FAIL type: AssertionError: expected 1 to be a string",
            "FAIL length: AssertionError: expected [1] to have length 2",
            "FAIL oneOf: AssertionError: expected 3 to be one of [1,2]",
            "FAIL true: AssertionError: expected false to be true",
            "FAIL status: AssertionError: expected the response (201) to have status 404",
            r#"FAIL header: AssertionError: expected the response (201) to have header "Nope""#,
            "FAIL kind: AssertionError: expected the response (201) to be status 404",
        ],
        now: None,
    },
    Case {
        name: "a failed test does not end the script",
        before: false,
        script: r#"pm.test("no", () => { pm.expect(1).to.equal(2); });
pm.variables.set("after", 1);"#,
        was: &[
            "after = 1",
            "FAIL no: AssertionError: expected 1 to equal 2",
        ],
        now: None,
    },
    Case {
        name: "the hint of the scan panel, before",
        before: true,
        script: r#"pm.variables.set("ts", 5);
pm.request.headers.add({key: "X-Sig", value: btoa(pm.environment.get("user"))});"#,
        was: &["ts = 5", "header X-Sig: Ym9i"],
        now: None,
    },
    Case {
        name: "the hint of the scan panel, after",
        before: false,
        script: r#"// a login answering with a token:
const data = pm.response.json();
pm.environment.set("token", data.access_token);"#,
        was: &["token = "],
        now: None,
    },
    Case {
        name: "a negated assertion that fails",
        before: false,
        script: r#"pm.test("not", () => { pm.expect(1).to.not.equal(1); });"#,
        was: &["FAIL not: AssertionError: expected not 1 to equal 1"],
        now: Some((
            &["FAIL not: AssertionError: expected 1 not to equal 1"],
            "the message is easier to read",
        )),
    },
    Case {
        name: "a failed assertion outside a test",
        before: false,
        script: r#"pm.expect(pm.response.code).to.equal(200);
pm.variables.set("after", 1);"#,
        was: &[
            "after = 1",
            "FAIL pm.expect(pm.response.code).to.equal(200): AssertionError: expected 201 to equal 200",
        ],
        now: Some((
            &[
                "FAIL pm.expect(pm.response.code).to.equal(200): AssertionError: expected 201 to equal 200",
                "note: line 1: the script ended at this failed assertion",
            ],
            "an error nothing catches ends a script",
        )),
    },
    Case {
        name: "an unknown name",
        before: false,
        script: r#"missing.call();
pm.variables.set("after", 1);"#,
        was: &[
            "after = 1",
            "note: skipped `missing.call()`: missing is not defined",
        ],
        now: Some((
            &["ended: line 1: ReferenceError: missing is not defined"],
            "an error nothing catches ends a script",
        )),
    },
    Case {
        name: "an unknown name in a test",
        before: false,
        script: r#"pm.test("p", () => { missing.call(); });"#,
        was: &["NOT RUN p: missing is not defined"],
        now: Some((
            &["FAIL p: ReferenceError: missing is not defined"],
            "an error in a test fails it, as in Postman",
        )),
    },
    Case {
        name: "an edit after the request was sent",
        before: false,
        script: r#"pm.request.headers.add({key: "X-A", value: "1"});"#,
        was: &[
            r#"note: skipped `pm.request.headers.add({key: "X-A", value: "1"})`: the request can only be changed before it is sent"#,
        ],
        now: Some((
            &[
                "ended: line 1: Error: the request can only be changed before it is sent",
            ],
            "an error nothing catches ends a script",
        )),
    },
    Case {
        name: "times before plus",
        before: true,
        script: r#"pm.variables.set("m", 1 + 2 * 3);"#,
        was: &["m = 9"],
        now: Some((&["m = 7"], "JavaScript multiplies first")),
    },
    Case {
        name: "the branch not taken",
        before: false,
        script: r#"pm.response.code === 201 ? pm.variables.set("a", 1) : pm.variables.set("b", 1);"#,
        was: &["a = 1", "b = 1"],
        now: Some((&["a = 1"], "JavaScript runs one branch")),
    },
    Case {
        name: "a missing variable in a text",
        before: true,
        script: r#"pm.variables.set("m", "x" + pm.environment.get("nope"));"#,
        was: &["m = x"],
        now: Some((&["m = xundefined"], "JavaScript writes undefined out")),
    },
    Case {
        name: "a null in a text",
        before: false,
        script: r#"pm.variables.set("m", "x" + pm.response.json().none);"#,
        was: &["m = x"],
        now: Some((&["m = xnull"], "JavaScript writes null out")),
    },
    Case {
        name: "a missing field is not null",
        before: false,
        script: r#"pm.test("n", () => { pm.expect(pm.response.json().missing).to.be.null; });"#,
        was: &["PASS n"],
        now: Some((
            &["FAIL n: AssertionError: expected undefined to be null"],
            "undefined and null are two values",
        )),
    },
    Case {
        name: "a null is not empty",
        before: true,
        script: r#"pm.test("n", () => { pm.expect(null).to.be.empty; });"#,
        was: &["PASS n"],
        now: Some((
            &["FAIL n: AssertionError: expected null to be empty"],
            "a body without the list must not pass",
        )),
    },
    Case {
        name: "an integer above 2^53",
        before: false,
        script: r#"pm.variables.set("m", pm.response.json().big);"#,
        was: &["m = 12345678901234567890"],
        now: Some((
            &["m = 12345678901234567000"],
            "JavaScript numbers are doubles, in Postman too",
        )),
    },
    Case {
        name: "the order of keys",
        before: true,
        script: r#"pm.variables.set("m", JSON.stringify({b: 1, a: 2}));"#,
        was: &[r#"m = {"a":2,"b":1}"#],
        now: Some((
            &[r#"m = {"b":1,"a":2}"#],
            "JavaScript keeps the order they were written in",
        )),
    },
    Case {
        name: "encodeURIComponent on @ and $",
        before: true,
        script: r#"pm.variables.set("m", encodeURIComponent("a@b$c"));"#,
        was: &["m = a@b$c"],
        now: Some((&["m = a%40b%24c"], "JavaScript escapes them")),
    },
    Case {
        name: "btoa on a letter outside ASCII",
        before: true,
        script: r#"pm.variables.set("m", btoa("é"));"#,
        was: &["m = w6k="],
        now: Some((
            &["m = 6Q=="],
            "btoa works on Latin-1; pm.crypto.encode works on UTF-8",
        )),
    },
    Case {
        name: "parseInt on a number with a unit",
        before: true,
        script: r#"pm.variables.set("m", parseInt("12px"));"#,
        was: &["m = "],
        now: Some((&["m = 12"], "JavaScript reads the leading digits")),
    },
    Case {
        name: "the old tests object",
        before: false,
        script: r#"tests["ok"] = pm.response.code === 201;"#,
        was: &[r#"NOT RUN tests["ok"] = pm.response.code === 201: not understood"#],
        now: Some((&["PASS ok"], "it runs now")),
    },
    Case {
        name: "if",
        before: false,
        script: r#"if (pm.response.code === 201) { pm.variables.set("a", 1); }"#,
        was: &[
            r#"note: skipped `if (pm.response.code === 201) { pm.variables.set("a", 1); }`: if() is not defined"#,
        ],
        now: Some((&["a = 1"], "it runs now")),
    },
    Case {
        name: "an assertion that is not offered",
        before: false,
        script: r#"pm.test("odd", () => { pm.response.to.have.jsonSchema({}); });"#,
        was: &["NOT RUN odd: the assertion pm.response.to.jsonSchema() is not supported"],
        now: Some((
            &["NOT RUN odd: the assertion .jsonSchema is not supported"],
            "the wording",
        )),
    },
    Case {
        name: "an assertion on a property found",
        before: true,
        script: r#"pm.test("p", () => { pm.expect({id: 1}).to.have.property("id").that.equals(1); });"#,
        was: &[r#"FAIL p: AssertionError: expected {"id":1} to equal 1"#],
        now: Some((
            &["PASS p"],
            "what follows is about the property, as in Postman",
        )),
    },
    Case {
        name: "a chain over two lines",
        before: true,
        script: "pm.expect(1)
  .to.equal(1);",
        was: &["note: skipped `.to.equal(1)`: unexpected P('.')"],
        now: Some((&[], "it runs now")),
    },
];
