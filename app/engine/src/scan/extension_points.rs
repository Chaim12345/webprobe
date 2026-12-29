// The insertion points extensions provide (#633): a Montoya
// AuditInsertionPointProvider or an old API's IScannerInsertionPointProvider
// names places in a request that WebProbe's builder cannot see, such as a
// value inside an encoding of the application's own. WebProbe's checks attack
// them after the points it finds itself.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Weak};

use webprobe_support::cancel::CancelToken;
use webprobe_support::ext::{HttpService, ProxyHooks, ScanMessage};
use webprobe_support::insertion::{BuildsPoint, ExtensionPoint};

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
    /// The stop flag of the scan that asked for them.
    stop: Arc<CancelToken>,
}

/// So many requests in a row that an extension did not build, or not in time,
/// end the payloads at that point: each may take the whole wait for a handler.
const MAX_FAILED_BUILDS: u32 = 5;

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
    name: String,
    /// Builds that failed since the last that did not.
    failed: AtomicU32,
}

impl BuildsPoint for Place {
    fn build(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let stopped = || self.set.stop.is_cancelled();
        if stopped() || self.failed.load(Ordering::SeqCst) >= MAX_FAILED_BUILDS {
            return None;
        }
        let extension = self.set.extension.upgrade()?;
        let built = extension
            .build_point(self.set.set, self.index, payload, &stopped)
            .filter(|request| !request.is_empty());
        if built.is_some() {
            self.failed.store(0, Ordering::SeqCst);
        } else if !stopped() && self.failed.fetch_add(1, Ordering::SeqCst) + 1 == MAX_FAILED_BUILDS
        {
            extension.point_given_up(&self.name, MAX_FAILED_BUILDS);
        }
        built
    }

    fn is_from(&self, extension: &Arc<dyn ProxyHooks>) -> bool {
        std::ptr::addr_eq(self.set.extension.as_ptr(), Arc::as_ptr(extension))
    }
}

/// The points the running extensions provide for the request of `entry`, at most as many as
/// the configuration allows a request. The same names are left alone as at
/// WebProbe's own points. A point whose request the extension cannot build
/// with the point's own value, or builds as something other than text, which
/// the checks work on, is left out.
pub fn extension_points(
    shared: &Shared,
    entry: &HistEntry,
    config: &ScanConfig,
) -> Vec<InsertionPoint> {
    let stop = shared.scan.run().stop.clone();
    let hooks = crate::ext_host::active_hooks(shared);
    let (points, left_out) = points_of(&hooks, entry, config, &stop);
    if stop.is_cancelled() {
        // Those left out were not asked for.
        return points;
    }
    for p in left_out {
        shared.log(&format!(
            "Scanner: the insertion point {} of an extension is left out: the extension built no request for it, or one that is not text",
            p.name
        ));
    }
    points
}

fn points_of(
    extensions: &[Arc<dyn ProxyHooks>],
    entry: &HistEntry,
    config: &ScanConfig,
    stop: &Arc<CancelToken>,
) -> (Vec<InsertionPoint>, Vec<InsertionPoint>) {
    let mut out = Vec::new();
    for extension in extensions {
        if stop.is_cancelled() {
            break;
        }
        if extension.ui().is_none_or(|u| u.point_providers == 0) {
            continue;
        }
        let message = ScanMessage {
            request: entry.req_raw.to_vec(),
            response: entry.resp_raw.as_ref().map(|r| r.to_vec()),
            service: HttpService::new(&entry.host, entry.port, entry.https),
            points: Vec::new(),
        };
        let Some((set, points)) = extension.provide_points(&message, &|| stop.is_cancelled())
        else {
            continue;
        };
        let set = Arc::new(PointSet {
            extension: Arc::downgrade(extension),
            set,
            stop: Arc::clone(stop),
        });
        out.extend(points.into_iter().enumerate().map(|(index, p)| {
            let place = Place {
                set: set.clone(),
                index,
                name: p.name.clone(),
                failed: AtomicU32::new(0),
            };
            InsertionPoint::new(
                IpKind::Extension(ExtensionPoint(Arc::new(place))),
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
        IpKind::Extension(point) => (point.0.build(p.value.as_bytes()))
            .is_some_and(|built| !built.is_empty() && std::str::from_utf8(&built).is_ok()),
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
        /// The payloads it was asked for, and the points no longer asked for.
        asked: AtomicU32,
        given_up: Mutex<Vec<(String, u32)>>,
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
        fn provide_points(
            &self,
            msg: &ScanMessage,
            _: &dyn Fn() -> bool,
        ) -> Option<(u64, Vec<ScanPoint>)> {
            assert_eq!(msg.request, REQ.as_bytes());
            assert_eq!(
                msg.response.as_deref(),
                Some(&b"HTTP/1.1 200 OK\r\n\r\n"[..])
            );
            let point = |name: &str| ScanPoint::new(name, "1", "");
            Some((7, vec![point("h"), point("gone"), point("h"), point("raw")]))
        }
        fn build_point(
            &self,
            set: u64,
            point: usize,
            payload: &[u8],
            _: &dyn Fn() -> bool,
        ) -> Option<Vec<u8>> {
            self.asked.fetch_add(1, Ordering::SeqCst);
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
        fn point_given_up(&self, name: &str, failures: u32) {
            self.given_up.lock().push((name.into(), failures));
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
        let (points, left_out) = points_of(
            std::slice::from_ref(&shown),
            &entry(),
            &config,
            &Arc::default(),
        );
        let names = |of: &[InsertionPoint]| -> Vec<(String, usize)> {
            (of.iter())
                .map(|p| (p.name.clone(), p.occurrence))
                .collect()
        };
        assert_eq!(names(&points), [("h".into(), 0), ("h".into(), 2)]);
        assert_eq!(names(&left_out), [("gone".into(), 1), ("raw".into(), 3)]);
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
        let last = points[1].clone();
        drop((points, left_out));
        assert!(hex.dropped.lock().is_empty());
        drop(last);
        assert_eq!(*hex.dropped.lock(), [7]);
        // A point that is still held does not keep the extension.
        let held = points_of(
            std::slice::from_ref(&shown),
            &entry(),
            &config,
            &Arc::default(),
        )
        .0;
        let gone = Arc::downgrade(&hex);
        drop((hex, shown));
        assert!(gone.upgrade().is_none());
        assert_eq!(inject_payload(REQ, &held[0], "x"), "");
    }

    /// A point whose extension keeps failing is not asked for ever, one that
    /// builds again in between is, and a stopped scan asks for nothing.
    #[test]
    fn a_point_that_keeps_failing_is_given_up_and_a_stop_ends_the_asking() {
        let hex = Arc::new(Hex {
            providers: 1,
            ..Default::default()
        });
        let shown: Arc<dyn ProxyHooks> = hex.clone();
        let stop: Arc<CancelToken> = Arc::default();
        let config = ScanConfig::default();
        let extensions = std::slice::from_ref(&shown);
        let (points, _) = points_of(extensions, &entry(), &config, &stop);
        let asked = || hex.asked.swap(0, Ordering::SeqCst);
        asked();
        let build = |point: usize, payload: &str| inject_payload(REQ, &points[point], payload);
        for _ in 0..3 {
            for _ in 1..MAX_FAILED_BUILDS {
                assert_eq!(build(0, "no"), "");
            }
            assert_ne!(build(0, "yes"), "");
        }
        assert_eq!(asked(), 3 * MAX_FAILED_BUILDS);
        assert!(hex.given_up.lock().is_empty());
        for _ in 0..20 {
            assert_eq!(build(0, "no"), "");
        }
        assert_eq!(asked(), MAX_FAILED_BUILDS);
        assert_eq!(build(0, "yes"), "", "given up");
        assert_eq!(*hex.given_up.lock(), [("h".into(), MAX_FAILED_BUILDS)]);
        assert_ne!(build(1, "yes"), "", "the other point goes on");
        asked();
        stop.cancel();
        assert_eq!(build(1, "yes"), "");
        assert!(points_of(extensions, &entry(), &config, &stop).0.is_empty());
        assert_eq!(asked(), 0);
    }

    /// What a check sends when the extension built no request: nothing, on
    /// the paths beside the scan's own `exchange` too.
    #[test]
    fn a_request_that_was_not_built_is_not_sent_for_a_stored_pair_or_a_bcheck() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let hex: Arc<dyn ProxyHooks> = Arc::new(Hex {
            providers: 1,
            ..Default::default()
        });
        let (points, _) = points_of(
            std::slice::from_ref(&hex),
            &entry(),
            &ScanConfig::default(),
            &Arc::default(),
        );
        let item = webprobe_stored::stored::Item {
            entry: entry(),
            req: REQ.into(),
            host: "127.0.0.1".into(),
            port,
            https: false,
        };
        let pair = webprobe_stored::stored::Pair {
            item: item.clone(),
            point: points[0].clone(),
            retrieval: item,
            injection: (Vec::new(), None),
            influence: false,
        };
        let cx = crate::scan::PairCtx::new(Shared::in_memory(), pair);
        let request = inject_payload(REQ, &points[0], "no");
        assert!(cx.send_following(&cx.pair.item, &request).is_empty());
        assert!(listener.accept().is_err(), "no connection was opened");
        let place = crate::scan::bcheck_checks::to_bcheck_ip(&points[0], REQ, false, "h.test")
            .place
            .expect("the extension places it");
        assert!((place.0)("no").is_none());
        let built = (place.0)("yes").expect("a request");
        assert!(built.url.ends_with("/?h=796573"), "{}", built.url);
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
            points_of(&[hex], &entry(), &config, &Arc::default())
                .0
                .len()
        };
        assert_eq!((with(1), with(0)), (1, 0));
    }
}
