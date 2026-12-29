use super::*;

fn file(name: &str, text: &str) -> SourceFile {
    SourceFile {
        name: name.into(),
        text: Some(text.into()),
    }
}

fn paths(o: &Originals) -> Vec<&str> {
    o.files().map(|(p, _)| p).collect()
}

fn response(kind: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n\r\n{body}").into_bytes()
}

#[test]
fn the_files_of_a_map_are_read_with_their_root_and_sections() {
    let one = r#"{"version":3,"sourceRoot":"src/","sources":["a.ts",null,"b.ts"],"sourcesContent":["A",null]}"#;
    assert_eq!(
        files(one).unwrap(),
        [
            file("src/a.ts", "A"),
            SourceFile {
                name: "src/b.ts".into(),
                text: None
            }
        ]
    );
    // Behind the line that guards JSON, and in sections.
    let sections = format!(")]}}'\n{{\"version\":3,\"sections\":[{{\"map\":{one}}},{{\"url\":\"x\"}}]}}");
    assert_eq!(files(&sections).unwrap().len(), 2);
    for other in ["<html>", "{}", "[1]", r#"{"sources":[]}"#, r#"{"sources":["#, ")]}'"] {
        assert_eq!(files(other), None, "{other}");
    }
}

#[test]
fn the_last_comment_names_the_map_and_the_header_does_without_one() {
    let headers = [("SourceMap".to_string(), "h.map".to_string())];
    let script = "//# sourceMappingURL=old.map\n/*# sourceMappingURL=new.map */";
    assert_eq!(reference(script, &headers).as_deref(), Some("new.map"));
    assert_eq!(reference("run()", &headers).as_deref(), Some("h.map"));
    assert_eq!(reference("run()", &[]), None);
}

/// The names come from the site: none may lead out of the folder, or name
/// something else than a file on Windows.
#[test]
fn a_name_never_leads_out_of_the_folder() {
    for (name, path) in [
        ("webpack://app/./src/a.ts?1f2e", "app/src/a.ts"),
        ("webpack:///src/a.ts", "src/a.ts"),
        ("../../../etc/passwd", "etc/passwd"),
        ("/etc/passwd", "etc/passwd"),
        ("..\\..\\windows\\x.dll", "windows/x.dll"),
        ("C:\\x\\a.js", "C_/x/a.js"),
        ("a/.. /b.js", "a/b.js"),
        ("a/...", "a"),
        ("dir/nul.js", "dir/_nul.js"),
        ("x\0y\n.js", "x_y_.js"),
        ("", "source"),
        ("webpack://", "source"),
    ] {
        assert_eq!(parts_of(name).join("/"), path, "{name:?}");
    }
    assert!(parts_of(&"é".repeat(500))[0].len() <= MAX_PART);
    assert_eq!(parts_of(&"a/".repeat(500)).len(), MAX_DEPTH);
}

#[test]
fn files_of_one_name_are_all_kept() {
    let mut o = Originals::default();
    o.add(vec![
        file("a.vue?1", "one"),
        file("a.vue?2", "two"),
        // The same file from another bundle is no second one.
        file("a.vue?3", "two"),
        file("a.vue", "one"),
        file("A.vue", "three"),
        // A file and a folder of one name, both ways round.
        file("lib", "file"),
        file("lib/x/y.js", "below"),
        file("dir/z.js", "z"),
        file("dir", "file"),
        SourceFile {
            name: "bare.js".into(),
            text: None,
        },
    ]);
    assert_eq!(
        paths(&o),
        [
            "A~3.vue",
            "a.vue",
            "a~2.vue",
            "dir/z.js",
            "dir~2",
            "lib",
            "lib~1/x/y.js"
        ]
    );
    assert_eq!((o.len(), o.without_text), (7, 1));
}

#[test]
fn the_files_are_written_into_an_empty_folder_only() {
    let folder = std::env::temp_dir().join(format!("wp-source-map-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let mut o = Originals::default();
    o.add(vec![
        file("../outside.js", "o"),
        file("lib", "f"),
        file("lib/a.js", "a"),
    ]);
    o.write_to(&folder).unwrap();
    for (path, text) in o.files() {
        assert_eq!(std::fs::read_to_string(folder.join(path)).unwrap(), text);
    }
    assert!(folder.join("outside.js").is_file());
    assert!(o.write_to(&folder).is_err(), "nothing is replaced");
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn a_response_gives_its_files_or_the_address_of_its_map() {
    let map = r#"{"version":3,"sources":["a.ts"],"sourcesContent":["A"]}"#;
    let url = "https://h.test/js/app.js";
    let mut o = Originals::default();
    let script = response("text/javascript", "run();\n//# sourceMappingURL=app.js.map");
    assert_eq!(
        o.add_response(&script, url).as_deref(),
        Some("https://h.test/js/app.js.map")
    );
    assert!(o.is_empty());
    // A page or an error in place of the map is none.
    o.add_response(&response("text/html", "<html>"), "https://h.test/js/app.js.map");
    let gone = String::from_utf8(response("application/json", map)).unwrap();
    let gone = gone.replace("200 OK", "404 Not Found");
    o.add_response(gone.as_bytes(), "https://h.test/js/app.js.map");
    assert!(o.is_empty());
    o.add_response(&response("application/octet-stream", map), "https://h.test/js/app.js.map?v=1");
    assert_eq!(paths(&o), ["a.ts"]);

    // A map inside the script.
    let data = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        map.replace("a.ts", "b.ts"),
    );
    let body = format!("run();\n//# sourceMappingURL=data:application/json;base64,{data}");
    assert_eq!(o.add_response(&response("text/javascript", &body), url), None);
    assert_eq!(paths(&o), ["a.ts", "b.ts"]);
}
