// The insertion points extensions provide (#633): a Montoya
// AuditInsertionPointProvider or an old API's IScannerInsertionPointProvider
// names places in a request that WebProbe's builder cannot see, such as a
// value inside an encoding of the application's own. WebProbe's checks attack
// them after the points it finds itself.

use std::sync::{Arc, Weak};

use webprobe_support::ext::{HttpService, ProxyHooks, ScanMessage};
use webprobe_support::insertion::{BinaryBuilds, BuildsPoint, ExtensionPoint};

use super::insertion::allowed;
use super::{InsertionPoint, IpKind};
use crate::net::{HistEntry, Shared};
use crate::scan_config::ScanConfig;

/// The points one extension gave for one request. The extension keeps them
/// until the last of these is dropped. A finished task keeps its points with
/// its stored inputs, which must not keep an extension that was removed.
struct PointSet {
    extension: Weak<dyn ProxyHooks>,
    set: u64,
}

impl Drop for PointSet {
    fn drop(&mut self) {
        if let Some(extension) = self.extension.upgrade() {
            extension.drop_points(self.set);
        }
    }
}

struct Place {
    set: Arc<PointSet>,
    index: usize,
}

impl BuildsPoint for Place {
    fn build(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let extension = self.set.extension.upgrade()?;
        extension.build_point(self.set.set, self.index, payload)
    }

    fn is_from(&self, extension: &Arc<dyn ProxyHooks>) -> bool {
        std::ptr::addr_eq(self.set.extension.as_ptr(), Arc::as_ptr(extension))
    }
}

/// The points the running extensions provide for the request of `entry`, at most as many as
/// the configuration allows a request. The same names are left alone as at
/// WebProbe's own points. A point whose request the extension cannot build
/// with the point's own value is left out.
pub fn extension_points(
    shared: &Shared,
    entry: &HistEntry,
    config: &ScanConfig,
) -> Vec<InsertionPoint> {
    let (points, left_out) = points_of(&crate::ext_host::active_hooks(shared), entry, config);
    for p in left_out {
        shared.log(&format!(
            "Scanner: the insertion point {} of an extension is left out: the extension built no request for it",
            p.name
        ));
    }
    points
}

/// Where the scan finds the bytes of the requests at `points` that are not
/// text.
pub fn binary_builds(points: &[InsertionPoint]) -> Vec<Arc<BinaryBuilds>> {
    (points.iter())
        .filter_map(|p| match &p.kind {
            IpKind::Extension(own) => Some(own.1.clone()),
            _ => None,
        })
        .collect()
}

fn points_of(
    extensions: &[Arc<dyn ProxyHooks>],
    entry: &HistEntry,
    config: &ScanConfig,
) -> (Vec<InsertionPoint>, Vec<InsertionPoint>) {
    let mut out = Vec::new();
    for extension in extensions {
        if extension.ui().is_none_or(|u| u.point_providers == 0) {
            continue;
        }
        let Some((set, points)) = extension.provide_points(&ScanMessage {
            request: entry.req_raw.to_vec(),
            response: entry.resp_raw.as_ref().map(|r| r.to_vec()),
            service: HttpService::new(&entry.host, entry.port, entry.https),
            points: Vec::new(),
        }) else {
            continue;
        };
        let set = Arc::new(PointSet {
            extension: Arc::downgrade(extension),
            set,
        });
        out.extend(points.into_iter().enumerate().map(|(index, p)| {
            let place = Place {
                set: set.clone(),
                index,
            };
            InsertionPoint::new(
                IpKind::Extension(ExtensionPoint::new(Arc::new(place))),
                p.name,
                p.base,
            )
            // Points of one name are told apart, as repeated parameters are.
            .at_occurrence(index)
        }));
    }
    out.retain(|p| allowed(p, config));
    out.truncate(config.max_points);
    out.into_iter().partition(|p| match &p.kind {
        IpKind::Extension(point) => {
            (point.0.build(p.value.as_bytes())).is_some_and(|built| !built.is_empty())
        }
        _ => true,
    })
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
            assert_eq!(msg.request, REQ.as_bytes());
            assert_eq!(
                msg.response.as_deref(),
                Some(&b"HTTP/1.1 200 OK\r\n\r\n"[..])
            );
            let point = |name: &str| ScanPoint::new(name, "1", "");
            Some((7, vec![point("h"), point("gone"), point("h"), point("raw")]))
        }
        fn build_point(&self, set: u64, point: usize, payload: &[u8]) -> Option<Vec<u8>> {
            let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
            let request = format!("GET /?h={hex} HTTP/1.1\r\nHost: h.test\r\n\r\n").into_bytes();
            match point {
                0 | 2 if set == 7 && payload != b"no" => Some(request),
                3 => Some([request.as_slice(), b"\xac\xed"].concat()),
                _ => None,
            }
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
        let shown: Arc<dyn ProxyHooks> = hex.clone();
        let (points, left_out) = points_of(std::slice::from_ref(&shown), &entry(), &config);
        let names = |of: &[InsertionPoint]| -> Vec<(String, usize)> {
            (of.iter())
                .map(|p| (p.name.clone(), p.occurrence))
                .collect()
        };
        assert_eq!(
            names(&points),
            [("h".into(), 0), ("h".into(), 2), ("raw".into(), 3)]
        );
        assert_eq!(names(&left_out), [("gone".into(), 1)]);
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
        // One the extension cannot build is no request, not the original.
        assert_eq!(inject_payload(REQ, &points[0], "no"), "");
        assert_eq!(inject_payload_bytes(REQ, &points[0], b"no"), b"");
        let IpKind::Extension(place) = &points[0].kind else {
            panic!("{:?}", points[0].kind);
        };
        let other: Arc<dyn ProxyHooks> = Arc::new(Hex::default());
        assert!(place.0.is_from(&shown) && !place.0.is_from(&other));
        // Its bytes are found, though the payload is not in them as written.
        assert_eq!(
            crate::scan::audit_ranges::span_of(REQ, &points[0]),
            Some((8, 10))
        );
        assert_eq!(points[0].kind, points[0].clone().kind);
        assert_ne!(points[0].kind, points[1].kind);
        // Of a request that is not text the checks have the text, and the
        // scan finds its bytes; the other points know nothing of it.
        let text = inject_payload(REQ, &points[2], "'<");
        assert!(text.ends_with("\u{fffd}\u{fffd}"), "{text:?}");
        let raw: Vec<_> = (binary_builds(&points).iter())
            .map(|kept| kept.raw_of(text.as_bytes()))
            .collect();
        let sent = [built.as_bytes(), b"\xac\xed"].concat();
        assert_eq!(raw, [None, None, Some(sent)]);
        let last = points[1].clone();
        drop((points, left_out));
        assert!(hex.dropped.lock().is_empty());
        drop(last);
        assert_eq!(*hex.dropped.lock(), [7]);
        // A point that is still held does not keep the extension.
        let held = points_of(std::slice::from_ref(&shown), &entry(), &config).0;
        let gone = Arc::downgrade(&hex);
        drop((hex, shown));
        assert!(gone.upgrade().is_none());
        assert_eq!(inject_payload(REQ, &held[0], "x"), "");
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
            let hex: Arc<dyn ProxyHooks> = Arc::new(Hex {
                providers,
                ..Default::default()
            });
            points_of(&[hex], &entry(), &config).0.len()
        };
        assert_eq!((with(1), with(0)), (1, 0));
    }
}
