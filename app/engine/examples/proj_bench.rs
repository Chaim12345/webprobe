use std::time::Instant;
use webprobe_engine::project::{self, ProjectData, ProjectHistory};
use webprobe_support::body::{Body, spill};
fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20000);
    let dir = std::env::args().nth(2).unwrap();
    let mut d = ProjectData::default();
    let body: String = (0..6000)
        .map(|i| char::from(b'a' + (i % 23) as u8))
        .collect();
    for i in 0..n {
        let req: Body =
            format!("GET /p/{i}?q=1 HTTP/1.1\r\nHost: a.example\r\nCookie: s=abcdef\r\n\r\n")
                .into_bytes()
                .into();
        let resp: Body = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6000\r\n\r\n{body}"
        )
        .into_bytes()
        .into();
        d.history.push(ProjectHistory {
            id: i as u64 + 1,
            timestamp: 1,
            method: "GET".into(),
            host: "a.example".into(),
            port: 80,
            https: false,
            path: format!("/p/{i}?q=1"),
            status: "200".into(),
            request: spill(&req),
            response: Some(spill(&resp)),
            note: None,
            highlight: None,
            item_uuid: None,
            edited: false,
            ip: String::new(),
            listener_port: 8080,
            original_request: None,
            original_response: None,
            timing: None,
            source: Default::default(),
        });
    }
    for name in ["bench.wp", "bench.wpdb"] {
        let p = std::path::Path::new(&dir).join(name);
        let _ = std::fs::remove_file(&p);
        let t = Instant::now();
        project::save(&p, &d).unwrap();
        let first = t.elapsed();
        let mut d2 = d.clone();
        for i in 0..100u64 {
            let mut e = d.history[i as usize].clone();
            e.id = 10_000_000 + i;
            e.path = format!("/new/{i}");
            d2.history.push(e);
        }
        d2.history[5].note = Some("x".into());
        let t = Instant::now();
        project::save(&p, &d2).unwrap();
        let again = t.elapsed();
        let t = Instant::now();
        let back = project::load(&p).unwrap();
        let l = t.elapsed();
        println!(
            "n={n} {name}: stored={} first_save={first:?} save_after_100_new={again:?} load={l:?} loaded={} file={}MB",
            d.history[0].request.is_stored(),
            back.history.len(),
            std::fs::metadata(&p).unwrap().len() / 1_000_000
        );
    }
}
