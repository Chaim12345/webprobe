// The test of `burp_project::tests` that goes through the tools.

use super::image_tests::*;
use super::*;
use crate::net::Shared;

/// Call a tool on a session, as the REST API and a headless run do.
fn call(shared: &std::sync::Arc<Shared>, name: &str, args: serde_json::Value) -> serde_json::Value {
    let reply = crate::agent::artex::catalog::call(shared, 1, "test", "goal", &[], name, args);
    assert_eq!(reply["ok"], true, "{reply}");
    serde_json::from_str(reply["content"].as_str().unwrap()).unwrap()
}

/// Imported tabs and items are the session's, an export does not write them
/// again, and what the session adds goes out once.
#[test]
fn the_import_tool_brings_tabs_and_organizer_items() {
    use serde_json::json;
    let dir = Scratch::new("import-tool", &full_image());
    let (history, origin) = imported(&dir);
    let answer = "HTTP/1.1 200 OK\r\n\r\nyes";
    let content = Content {
        history: &history,
        repeaters: &[
            tab(
                "one",
                "GET /1 HTTP/1.1\r\nHost: shop.test\r\n\r\n",
                Some(answer),
            ),
            tab(
                "two",
                "POST /2 HTTP/1.1\r\nHost: shop.test\r\n\r\nx=1",
                None,
            ),
        ],
        organizer: &[
            organizer_item("GET /o1 HTTP/1.1\r\nHost: shop.test\r\n\r\n"),
            organizer_item("GET /o2 HTTP/1.1\r\nHost: shop.test\r\n\r\n"),
        ],
        ..Default::default()
    };
    let file = dir.file("full.burp");
    export_content(&content, Some(&origin), None, &file).unwrap();
    let burp = read(&file).unwrap();
    assert_eq!((burp.repeater.len(), burp.organizer.len()), (2, 2));

    for into in ["new", "current"] {
        let shared = Shared::in_memory();
        // The session's own: kept by into=current, replaced by into=new.
        let own = json!({"name": "own", "host": "own.test", "port": 80, "request": "GET /own HTTP/1.1\r\n\r\n"});
        call(&shared, "repeater_create", own);
        let mut row = row(0, "own.test", "/own");
        row.id = shared
            .ids
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let row_id = row.id;
        shared.push_history(row);
        call(&shared, "organizer_add", json!({"id": row_id}));
        let own = usize::from(into == "current");

        let path = file.to_str().unwrap();
        let reply = call(
            &shared,
            "burp_project_import",
            json!({"path": path, "into": into}),
        );
        let counts = |key: &str| reply["summary"][key].as_u64();
        assert_eq!(
            (counts("repeater_tabs"), counts("organizer")),
            (Some(2), Some(2))
        );

        // #2356: an imported item has the number it has in Burp beside its own.
        let rows = call(&shared, "history_rows", json!({}))["rows"].clone();
        let newest = &rows[0];
        let number = burp.history.iter().map(|item| item.number).max().unwrap();
        assert_eq!(newest["burp_number"], json!(number), "{into}: {rows}");
        let id = json!({"id": newest["id"]});
        assert_eq!(newest["id"] == newest["burp_number"], into == "new");
        assert_eq!(
            call(&shared, "history_read", id)["burp_number"],
            json!(number)
        );
        if into == "current" {
            assert_eq!(
                rows.as_array().unwrap().last().unwrap().get("burp_number"),
                None
            );
        }

        let tabs = crate::project::repeaters_of(&shared, true);
        let tabs = &tabs[own..];
        assert_eq!(tabs.len(), 2);
        for (tab, theirs) in tabs.iter().zip(&burp.repeater) {
            assert_eq!(tab.request.as_bytes(), &theirs.request[..]);
            assert_eq!(
                (tab.host.as_str(), tab.port, tab.https),
                ("shop.test", 8443, true)
            );
        }
        assert_eq!(tabs[0].name, "one");
        assert_eq!(tabs[0].response.as_deref(), Some(answer));
        let listed = call(&shared, "organizer_list", json!({}));
        assert_eq!(listed["items"].as_array().unwrap().len(), own + 2);
        let items = shared.organizer().lock().items.clone();
        for (item, theirs) in items[own..].iter().zip(&burp.organizer) {
            assert_eq!(item.request.to_string().as_bytes(), &theirs.request[..]);
            assert_eq!(item.note, "look again");
        }
        distinct(shared.repeaters.lock().iter().map(|t| t.id).collect());
        distinct(items.iter().map(|i| i.id).collect());

        // Only the session's own is new to the file.
        let out = dir.file(&format!("{into}-1.burp"));
        let report = export_session(&shared, None, &out).unwrap();
        assert_eq!(
            (report.repeater_tabs, report.organizer),
            (own as u64, own as u64),
            "{report:?}"
        );
        let more = json!({"host": "new.test", "port": 80, "request": "GET /new HTTP/1.1\r\n\r\n"});
        call(&shared, "repeater_create", more);
        let id = shared.history.snapshot()[0].id;
        call(&shared, "organizer_add", json!({"id": id}));
        distinct(shared.repeaters.lock().iter().map(|t| t.id).collect());
        let next = dir.file(&format!("{into}-2.burp"));
        let report = export_session(&shared, Some(&out), &next).unwrap();
        assert_eq!(
            (report.repeater_tabs, report.organizer),
            (1, 1),
            "{report:?}"
        );
        let burp = read(&next).unwrap();
        assert_eq!(
            (burp.repeater.len(), burp.organizer.len()),
            (3 + own, 3 + own)
        );
    }
}

fn distinct(mut ids: Vec<u64>) {
    let all = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), all);
}
