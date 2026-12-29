//! What a proxy listener has beside its address, in the key names of Burp's
//! `proxy.request_listeners`: where it redirects requests to, and what it shows
//! a client that starts TLS (#2157). The names and values are those of an
//! export of Burp 2026.11.3 with each of them set.

use serde_json::{Map, Value, json};
use webprobe_support::tls::ListenerProtocol;

use super::{config_password, get_bool, get_str, get_usize};
use crate::net::{CertificateMode, ListenerTls, Redirect, Shared};

/// The keys of a listener that are read, here or in `listener_entry`.
const KNOWN: &[&str] = &[
    "certificate_file",
    "certificate_mode",
    "certificate_password",
    "certificate_specific_host",
    "custom_tls_protocols",
    "enable_http2",
    "force_use_ssl",
    "listen_mode",
    super::LISTEN_ADDRESS,
    "listener_port",
    "redirect_to_host",
    "redirect_to_port",
    "running",
    INVISIBLE,
    "use_custom_tls_protocols",
];

/// "Support invisible proxying". Every listener here serves a client that knows
/// of no proxy, over plain HTTP and over TLS: there is nothing to switch on.
const INVISIBLE: &str = "support_invisible_proxying";

/// The protocols Burp writes for a listener that does not choose its own.
const BURPS_PROTOCOLS: [&str; 4] = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

/// The redirect and the TLS settings of the listener on `port`.
#[derive(Clone, Default)]
pub struct ListenerExtras {
    pub port: u16,
    pub redirect: Option<Redirect>,
    pub tls: ListenerTls,
    /// Opens the certificate file once. Never shown, compared or written.
    password: String,
}

impl PartialEq for ListenerExtras {
    fn eq(&self, other: &Self) -> bool {
        (self.port, &self.redirect, &self.tls) == (other.port, &other.redirect, &other.tls)
    }
}

impl std::fmt::Debug for ListenerExtras {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerExtras")
            .field("port", &self.port)
            .field("redirect", &self.redirect)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl ListenerExtras {
    /// Nothing but the port: a listener as it is without any setting.
    pub(super) fn is_usual(&self) -> bool {
        self.redirect.is_none() && self.tls == ListenerTls::default()
    }

    /// Read one entry. What cannot be used is named in `notes`.
    pub(super) fn read(entry: &Map<String, Value>, port: u16, notes: &mut Vec<String>) -> Self {
        let mut note = |what: String| notes.push(format!("the listener on port {port}: {what}"));
        let text = |key: &str| {
            get_str(entry, key)
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
        };
        let to_port = get_usize(entry, "redirect_to_port").filter(|p| *p > 0);
        let force_tls = get_bool(entry, "force_use_ssl") == Some(true);
        let redirect = match (text("redirect_to_host"), to_port.map(u16::try_from)) {
            (_, Some(Err(_))) => {
                note("`redirect_to_port` is no port; the redirect is not applied".into());
                None
            }
            (None, None) => {
                if force_tls {
                    note("`force_use_ssl` is applied with a redirect only".into());
                }
                None
            }
            // Either can be set alone (#2365).
            (host, port) => Some(Redirect {
                host,
                port: port.and_then(Result::ok),
                force_tls,
            }),
        };
        let mut password = String::new();
        let certificate = match entry.get("certificate_mode").and_then(Value::as_str) {
            None | Some("per_host") => CertificateMode::PerHost,
            Some("self_signed") => CertificateMode::SelfSigned,
            Some("fixed_host") => match text("certificate_specific_host") {
                Some(host) => CertificateMode::FixedHost { host },
                None => {
                    note("`certificate_specific_host` is missing; it shows a certificate for each host".into());
                    CertificateMode::PerHost
                }
            },
            Some("custom") => match text("certificate_file") {
                Some(file) => {
                    let raw = get_str(entry, "certificate_password").unwrap_or_default();
                    password = config_password(&raw, "listener certificate", &mut Vec::new());
                    CertificateMode::Custom { file }
                }
                None => {
                    note(
                        "`certificate_file` is missing; it shows a certificate for each host"
                            .into(),
                    );
                    CertificateMode::PerHost
                }
            },
            Some(other) => {
                note(format!(
                    "unknown certificate_mode `{other}`; it shows a certificate for each host"
                ));
                CertificateMode::PerHost
            }
        };
        let mut protocols = Vec::new();
        if get_bool(entry, "use_custom_tls_protocols") == Some(true) {
            let listed = entry.get("custom_tls_protocols").and_then(Value::as_array);
            let names: Vec<&str> = listed
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let (known, old): (Vec<&str>, Vec<&str>) =
                (names.into_iter()).partition(|n| ListenerProtocol::from_name(n).is_some());
            protocols = (known.into_iter())
                .filter_map(ListenerProtocol::from_name)
                .collect();
            if !old.is_empty() {
                note(format!(
                    "it cannot offer {}, only TLSv1.2 and TLSv1.3",
                    old.join(", ")
                ));
            }
            if protocols.is_empty() {
                note("none of its `custom_tls_protocols` can be offered; it offers TLSv1.2 and TLSv1.3".into());
            }
            protocols.sort();
            protocols.dedup();
            if protocols == ListenerProtocol::ALL {
                // The usual set is kept as no list.
                protocols.clear();
            }
        } else if let Some(listed) = entry.get("custom_tls_protocols").and_then(Value::as_array)
            && !listed.is_empty()
            && !listed
                .iter()
                .all(|name| BURPS_PROTOCOLS.iter().any(|p| name == p))
        {
            note(
                "its `custom_tls_protocols` are not kept, because the file does not use them"
                    .into(),
            );
        }
        for key in entry.keys().filter(|key| !KNOWN.contains(&key.as_str())) {
            note(format!("`{key}` is not applied"));
        }
        ListenerExtras {
            port,
            redirect,
            tls: ListenerTls {
                certificate,
                protocols,
            },
            password,
        }
    }

    /// Add the settings to an exported listener. A password is not known here
    /// any more, so none is written.
    pub(super) fn write(&self, entry: &mut Value) {
        let mode = match &self.tls.certificate {
            CertificateMode::PerHost => "per_host",
            CertificateMode::SelfSigned => "self_signed",
            CertificateMode::FixedHost { host } => {
                entry["certificate_specific_host"] = json!(host);
                "fixed_host"
            }
            CertificateMode::Custom { file } => {
                entry["certificate_file"] = json!(file);
                "custom"
            }
        };
        entry["certificate_mode"] = json!(mode);
        if !self.tls.protocols.is_empty() {
            let names: Vec<&str> = self.tls.protocols.iter().map(|p| p.name()).collect();
            entry["use_custom_tls_protocols"] = json!(true);
            entry["custom_tls_protocols"] = json!(names);
        }
        if let Some(to) = &self.redirect {
            if let Some(host) = &to.host {
                entry["redirect_to_host"] = json!(host);
            }
            if let Some(port) = to.port {
                entry["redirect_to_port"] = json!(port);
            }
            entry["force_use_ssl"] = json!(to.force_tls);
        }
    }
}

/// The settings in force of every listener port that has any, by port.
pub(super) fn in_force(shared: &Shared) -> Vec<ListenerExtras> {
    let mut all: Vec<ListenerExtras> = crate::net::listeners_tls(shared)
        .into_iter()
        .map(|(port, tls)| ListenerExtras {
            port,
            tls,
            ..Default::default()
        })
        .collect();
    for (port, to) in shared.listen.redirects.lock().iter() {
        let redirect = Some(to.clone());
        match all.iter_mut().find(|e| e.port == *port) {
            Some(entry) => entry.redirect = redirect,
            None => all.push(ListenerExtras {
                port: *port,
                redirect,
                ..Default::default()
            }),
        }
    }
    all.sort_by_key(|e| e.port);
    all
}

/// Put `wanted` in force, and nothing for any other port. A listener whose TLS
/// settings stay as they are keeps the certificate it has open.
pub(super) fn apply(shared: &Shared, wanted: &[ListenerExtras]) {
    let now = in_force(shared);
    *shared.listen.redirects.lock() = (wanted.iter())
        .filter_map(|e| Some((e.port, e.redirect.clone()?)))
        .collect();
    for gone in (now.iter()).filter(|n| wanted.iter().all(|w| w.port != n.port)) {
        crate::net::move_listener_tls(shared, gone.port, None);
    }
    for entry in wanted {
        let same = now
            .iter()
            .any(|n| n.port == entry.port && n.tls == entry.tls);
        let waits = crate::net::listener_certificate_waits(shared, entry.port);
        if same && !(waits && !entry.password.is_empty()) {
            continue;
        }
        let tls = entry.tls.clone();
        if let Err(e) = crate::net::import_listener_tls(shared, entry.port, tls, &entry.password) {
            shared.log(&format!(
                "TLS to the listener on port {} fails until its certificate is set under Settings > Proxy. {e}",
                entry.port
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{HttpOptions, ProxyListener, apply_project_options, export_project_options};
    use super::*;

    /// The password of a certificate file that does not exist; no real one.
    const FIXTURE_PASSWORD: &str = "extras-fixture-password";

    fn read(listeners: Value) -> (ProxyListener, Vec<String>) {
        let mut listener = ProxyListener::default();
        let mut notes = Vec::new();
        apply_project_options(
            &json!({"proxy": {"request_listeners": listeners}}),
            &mut listener,
            &mut HttpOptions::default(),
            &mut notes,
        );
        (listener, notes)
    }

    /// Entries as Burp 2026.11.3 exports them, one for each setting.
    fn burps() -> Value {
        json!([
            {"listener_port": 9001, "listen_mode": "loopback_only", "running": true,
             "certificate_mode": "self_signed", "use_custom_tls_protocols": true,
             "custom_tls_protocols": ["TLSv1.3"]},
            {"listener_port": 9002, "listen_mode": "loopback_only", "running": false,
             "certificate_mode": "fixed_host", "certificate_specific_host": "app.test",
             "custom_tls_protocols": ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"],
             "use_custom_tls_protocols": false},
            {"listener_port": 9003, "listen_mode": "loopback_only", "running": false,
             "certificate_mode": "custom", "certificate_file": "/no/such/file.p12",
             "certificate_password": FIXTURE_PASSWORD, "redirect_to_host": "to.test",
             "redirect_to_port": 8443, "force_use_ssl": true},
            {"listener_port": 9004, "listen_mode": "loopback_only", "running": false,
             "certificate_mode": "per_host"},
        ])
    }

    #[test]
    fn the_redirect_and_the_tls_settings_of_a_listener_are_read_and_written() {
        let (listener, notes) = read(burps());
        assert!(notes.is_empty(), "{notes:?}");
        let [first, second, third] = listener.extras.as_slice() else {
            panic!("{:?}", listener.extras);
        };
        assert_eq!((first.port, second.port, third.port), (9001, 9002, 9003));
        assert_eq!(first.tls.certificate, CertificateMode::SelfSigned);
        assert_eq!(first.tls.protocols, [ListenerProtocol::Tls13]);
        let host = "app.test".to_string();
        assert_eq!(second.tls.certificate, CertificateMode::FixedHost { host });
        assert!(second.tls.protocols.is_empty());
        let to = third.redirect.as_ref().unwrap();
        assert_eq!(to.to_string(), "https://to.test:8443");
        assert_eq!(third.password, FIXTURE_PASSWORD);
        assert!(!format!("{listener:?}").contains(FIXTURE_PASSWORD));

        let written = export_project_options(&listener, &HttpOptions::default());
        assert!(!written.to_string().contains(FIXTURE_PASSWORD));
        let (again, notes) = read(written["proxy"]["request_listeners"].clone());
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(again.extras, listener.extras);
    }

    #[test]
    fn a_redirect_may_have_only_a_host_or_only_a_port() {
        for (key, value, shown) in [
            (
                "redirect_to_host",
                json!("to.test"),
                "to.test, on the port asked for",
            ),
            (
                "redirect_to_port",
                json!(8443),
                "port 8443 of the host asked for",
            ),
        ] {
            let mut entry = json!({"listener_port": 9001, "listen_mode": "loopback_only"});
            entry[key] = value.clone();
            let (listener, notes) = read(json!([entry]));
            assert!(notes.is_empty(), "{notes:?}");
            let to = listener.extras[0].redirect.as_ref().unwrap();
            assert_eq!(to.to_string(), shown);
            let written = export_project_options(&listener, &HttpOptions::default());
            let entry = &written["proxy"]["request_listeners"][0];
            assert_eq!(entry[key], value);
            let (again, _) = read(json!([entry]));
            assert_eq!(again.extras, listener.extras);
        }
    }

    #[test]
    fn what_a_listener_cannot_have_is_named() {
        let of = |more: Value| {
            let mut entry = json!({"listener_port": 9001, "listen_mode": "loopback_only"});
            for (key, value) in more.as_object().unwrap() {
                entry[key] = value.clone();
            }
            let (listener, notes) = read(json!([entry]));
            (listener.extras, notes)
        };
        for (entry, named) in [
            (
                json!({"redirect_to_host": "to.test", "redirect_to_port": 70000}),
                "redirect_to_port",
            ),
            (json!({"force_use_ssl": true}), "force_use_ssl"),
            (
                json!({"certificate_mode": "fixed_host"}),
                "certificate_specific_host",
            ),
            (json!({"certificate_mode": "custom"}), "certificate_file"),
            (json!({"certificate_mode": "sideways"}), "sideways"),
            (json!({"made_up": 1}), "made_up"),
            (
                json!({"use_custom_tls_protocols": false, "custom_tls_protocols": ["made_up"]}),
                "custom_tls_protocols",
            ),
            (
                json!({"use_custom_tls_protocols": true, "custom_tls_protocols": ["TLSv1.1", "TLSv1.2", "TLSv1.3"]}),
                "TLSv1.1",
            ),
        ] {
            let (extras, notes) = of(entry);
            assert!(extras.is_empty(), "{named}: {extras:?}");
            assert_eq!(notes.len(), 1, "{named}: {notes:?}");
            assert!(notes[0].contains(named), "{notes:?}");
        }
    }

    /// What a file sets is in force, and what it does not name is gone. A
    /// certificate file that does not open is kept, and TLS waits for it.
    #[test]
    fn the_settings_of_a_file_replace_those_in_force() {
        let shared = Shared::in_memory();
        let old = ("old.test".to_string(), 80).into();
        shared.listen.redirects.lock().insert(9009, old);
        let (listener, _) = read(burps());
        apply(&shared, &listener.extras);
        assert_eq!(in_force(&shared), listener.extras);
        assert!(crate::net::listener_certificate_waits(&shared, 9003));
        assert!(!crate::net::listener_certificate_waits(&shared, 9001));
        apply(&shared, &[]);
        assert!(in_force(&shared).is_empty());
    }
}
