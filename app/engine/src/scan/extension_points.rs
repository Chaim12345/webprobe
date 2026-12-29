// The insertion points extensions provide (#633): a Montoya
// AuditInsertionPointProvider or an old API's IScannerInsertionPointProvider
// names places in a request that WebProbe's builder cannot see, such as a
// value inside an encoding of the application's own. WebProbe's checks attack
// them after the points it finds itself.

use std::sync::Arc;

use webprobe_support::ext::{HttpService, ProxyHooks, ScanMessage};
use webprobe_support::insertion::{BuildsPoint, ExtensionPoint};

use super::insertion::allowed;
use super::{InsertionPoint, IpKind};
use crate::net::{HistEntry, Shared};
use crate::scan_config::ScanConfig;

/// The points one extension gave for one request. The extension keeps them
/// until the last of these is dropped.
struct PointSet {
    extension: Arc<dyn ProxyHooks>,
    set: u64,
}

impl Drop for PointSet {
    fn drop(&mut self) {
        self.extension.drop_points(self.set);
    }
}

struct Place {
    set: Arc<PointSet>,
    index: usize,
}

impl BuildsPoint for Place {
    fn build(&self, payload: &[u8]) -> Option<Vec<u8>> {
        (self.set.extension).build_point(self.set.set, self.index, payload)
    }
}

/// The points the running extensions provide for `req`, at most as many as
/// the configuration allows a request. The same names are left alone as at
/// WebProbe's own points.
pub fn extension_points(
    shared: &Shared,
    entry: &HistEntry,
    req: &str,
    config: &ScanConfig,
) -> Vec<InsertionPoint> {
    points_of(crate::ext_host::active_hooks(shared), entry, req, config)
}

fn points_of(
    extensions: Vec<Arc<dyn ProxyHooks>>,
    entry: &HistEntry,
    req: &str,
    config: &ScanConfig,
) -> Vec<InsertionPoint> {
    let mut out = Vec::new();
    for extension in extensions {
        if extension.ui().is_none_or(|u| u.point_providers == 0) {
            continue;
        }
        let Some((set, points)) = extension.provide_points(&ScanMessage {
            request: req.as_bytes().to_vec(),
            response: entry.resp_raw.as_ref().map(|r| r.to_vec()),
            service: HttpService::new(&entry.host, entry.port, entry.https),
            points: Vec::new(),
        }) else {
            continue;
        };
        let set = Arc::new(PointSet { extension, set });
        out.extend(points.into_iter().enumerate().map(|(index, p)| {
            let place = Place {
                set: set.clone(),
                index,
            };
            InsertionPoint::new(
                IpKind::Extension(ExtensionPoint(Arc::new(place))),
                p.name,
                p.base,
            )
        }));
    }
    out.retain(|p| allowed(p, config));
    out.truncate(config.max_points);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{inject_payload, inject_payload_bytes};
    use webprobe_support::ext::{ExtUi, ScanPoint};
    use webprobe_support::sync::Mutex;

    /// An extension whose points write the payload in hexadecimal.
    #[derive(Default)]
    struct Hex {
        providers: usize,
        dropped: Mutex<Vec<u64>>,
    }

    impl ProxyHooks for Hex {
        fn extension_name(&self) -> &str {
            "Hex"
        }
        fn ui(&self) -> Option<ExtUi> {
            Some(ExtUi {
                point_providers: self.providers,
                ..Default::default()
            })
        }
        fn provide_points(&self, msg: &ScanMessage) -> Option<(u64, Vec<ScanPoint>)> {
            assert!(msg.request.starts_with(b"GET /?h=31 "));
            assert_eq!(
                msg.response.as_deref(),
                Some(&b"HTTP/1.1 200 OK\r\n\r\n"[..])
            );
            let point = |name: &str| ScanPoint::new(name, "1", "");
            Some((7, vec![point("h"), point("gone"), point("jsessionid")]))
        }
        fn build_point(&self, set: u64, point: usize, payload: &[u8]) -> Option<Vec<u8>> {
            let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
            (set == 7 && point == 0)
                .then(|| format!("GET /?h={hex} HTTP/1.1\r\nHost: h.test\r\n\r\n").into_bytes())
        }
        fn drop_points(&self, set: u64) {
            self.dropped.lock().push(set);
        }
    }

    const REQ: &str = "GET /?h=31 HTTP/1.1\r\nHost: h.test\r\n\r\n";

    fn entry() -> HistEntry {
        HistEntry {
            host: "h.test".into(),
            port: 80,
            req_raw: REQ.as_bytes().to_vec().into(),
            resp_raw: Some(b"HTTP/1.1 200 OK\r\n\r\n".to_vec().into()),
            ..Default::default()
        }
    }

    /// The extension writes the request, with its own encoding, and is told
    /// once when the last of its points is gone.
    #[test]
    fn a_payload_at_an_extensions_point_is_written_by_the_extension() {
        let hex = Arc::new(Hex {
            providers: 1,
            ..Default::default()
        });
        let config = ScanConfig::default();
        let points = points_of(vec![hex.clone()], &entry(), REQ, &config);
        let names: Vec<_> = points.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["h", "gone", "jsessionid"]);
        assert_eq!(
            points[0].describe_short(false),
            "h insertion point of an extension"
        );
        assert_eq!(
            points[0].kind.point_type().montoya_type(),
            "EXTENSION_PROVIDED"
        );
        let built = "GET /?h=273c HTTP/1.1\r\nHost: h.test\r\n\r\n";
        assert_eq!(inject_payload(REQ, &points[0], "'<"), built);
        assert_eq!(
            inject_payload_bytes(REQ, &points[0], b"'<"),
            built.as_bytes()
        );
        // One the extension cannot build leaves the request as it was.
        assert_eq!(inject_payload(REQ, &points[1], "x"), REQ);
        assert_eq!(points[0].kind, points[0].clone().kind);
        assert_ne!(points[0].kind, points[1].kind);
        let last = points[2].clone();
        drop(points);
        assert!(hex.dropped.lock().is_empty());
        drop(last);
        assert_eq!(*hex.dropped.lock(), [7]);
    }

    /// The configuration's limit holds, and an extension without a provider
    /// is not asked.
    #[test]
    fn extension_points_keep_the_configured_limit() {
        let config = ScanConfig {
            max_points: 1,
            ..Default::default()
        };
        let with = |providers: usize| -> usize {
            let hex = Arc::new(Hex {
                providers,
                ..Default::default()
            });
            points_of(vec![hex], &entry(), REQ, &config).len()
        };
        assert_eq!((with(1), with(0)), (1, 0));
    }
}
