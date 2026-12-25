//! What a proxy listener shows a client that starts TLS: which certificate,
//! and which TLS protocols (#2157). Kept for each listener port, as its
//! redirect is. A listener without an entry shows a certificate for each
//! host, signed by WebProbe's authority, and offers TLS 1.2 and 1.3.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use webprobe_support::tls::{ListenerCertificate, ListenerProtocol};

use super::*;

/// The largest certificate file read.
const CERTIFICATE_FILE_MAX: u64 = 1 << 20;

/// How a listener's certificate is chosen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CertificateMode {
    /// One for each host, signed by WebProbe's authority.
    #[default]
    PerHost,
    /// One that no authority signed.
    SelfSigned,
    /// One for this host name, signed by WebProbe's authority.
    FixedHost { host: String },
    /// The certificate and key of a PKCS#12 file. Its password is not kept
    /// here or anywhere else.
    Custom { file: String },
}

/// The TLS settings of one listener.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerTls {
    #[serde(default)]
    pub certificate: CertificateMode,
    /// The protocols offered, in order; empty for the usual ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<ListenerProtocol>,
}

/// Why the TLS settings of a listener were not taken.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ListenerTlsError {
    #[error("Give the host name the certificate is for")]
    NoHost,
    #[error("\"{0}\" cannot be the host name of a certificate")]
    BadHost(String),
    #[error("Give the full path of the certificate file")]
    NoFile,
    #[error("The certificate file could not be read: it is missing, not a file, or over 1 MiB")]
    Unreadable,
    #[error("The certificate file could not be opened: the password is wrong or it is not PKCS#12")]
    NotOpened,
    #[error("The certificate cannot be used: {0}")]
    Unusable(String),
    #[error(
        "The certificate file of the listener on port {0} is not open: give its password under Settings > Proxy"
    )]
    Waits(u16),
}

/// A listener's settings and, once its file was opened, what it shows.
struct InForce {
    settings: ListenerTls,
    /// None for a certificate file that still waits for its password.
    certificate: Option<ListenerCertificate>,
}

tool_slot!(
    /// The TLS settings of the listeners that have any, by port.
    ListenerTlsSettings(Mutex<HashMap<u16, InForce>>)
);

fn slot(shared: &Shared) -> ListenerTlsSettings {
    shared.tool_state.get_or_insert()
}

/// The TLS settings of the listener on `port`.
pub fn listener_tls(shared: &Shared, port: u16) -> ListenerTls {
    let held = slot(shared);
    let held = held.lock();
    held.get(&port)
        .map(|l| l.settings.clone())
        .unwrap_or_default()
}

/// Every listener that has TLS settings of its own, by port.
pub fn listeners_tls(shared: &Shared) -> Vec<(u16, ListenerTls)> {
    let held = slot(shared);
    let mut all: Vec<(u16, ListenerTls)> = (held.lock().iter())
        .map(|(port, l)| (*port, l.settings.clone()))
        .collect();
    all.sort_by_key(|(port, _)| *port);
    all
}

/// Whether the listener on `port` has a certificate file that was not
/// opened yet: TLS to it fails until its password is given.
pub fn listener_certificate_waits(shared: &Shared, port: u16) -> bool {
    let held = slot(shared);
    let held = held.lock();
    held.get(&port).is_some_and(|l| l.certificate.is_none())
}

/// The certificate and key of a PKCS#12 file.
fn open_file(file: &str, password: &str) -> Result<ListenerCertificate, ListenerTlsError> {
    use std::io::Read;
    let path = std::path::Path::new(file);
    if file.trim().is_empty() || !path.is_absolute() {
        return Err(ListenerTlsError::NoFile);
    }
    // A regular file only: a FIFO or a device could block for ever.
    let usable = std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.len() <= CERTIFICATE_FILE_MAX);
    if !usable {
        return Err(ListenerTlsError::Unreadable);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(CERTIFICATE_FILE_MAX + 1).read_to_end(&mut bytes))
        .map_err(|_| ListenerTlsError::Unreadable)?;
    // Without the library's message, which could quote the file.
    let (cert_pem, key_pem) = webprobe_support::tls::pkcs12_to_pem(&bytes, password)
        .map_err(|_| ListenerTlsError::NotOpened)?;
    let identity = webprobe_support::tls::client_identity(&cert_pem, &key_pem)
        .map_err(ListenerTlsError::Unusable)?;
    Ok(ListenerCertificate::Custom(Arc::new(identity)))
}

/// What the settings show, checked by building a TLS configuration once.
fn certificate_of(
    shared: &Shared,
    settings: &ListenerTls,
    password: &str,
) -> Result<ListenerCertificate, ListenerTlsError> {
    let certificate = match &settings.certificate {
        CertificateMode::PerHost => ListenerCertificate::PerHost,
        CertificateMode::SelfSigned => ListenerCertificate::SelfSigned,
        CertificateMode::FixedHost { host } if host.trim().is_empty() => {
            return Err(ListenerTlsError::NoHost);
        }
        CertificateMode::FixedHost { host } => ListenerCertificate::FixedHost(host.clone()),
        CertificateMode::Custom { file } => open_file(file, password)?,
    };
    let tried =
        (shared.mitm).listener_config_with("localhost", false, &certificate, &settings.protocols);
    match (tried, &settings.certificate) {
        (Ok(_), _) => Ok(certificate),
        (Err(_), CertificateMode::FixedHost { host }) => {
            Err(ListenerTlsError::BadHost(host.clone()))
        }
        (Err(e), _) => Err(ListenerTlsError::Unusable(e.to_string())),
    }
}

/// The settings as they are kept: a host name without spaces round it, and
/// each protocol once, the older first.
fn tidy(mut settings: ListenerTls) -> ListenerTls {
    if let CertificateMode::FixedHost { host } = &mut settings.certificate {
        *host = host.trim().to_string();
    }
    settings.protocols.sort();
    settings.protocols.dedup();
    settings
}

/// Give the listener on `port` these TLS settings. `password` opens the
/// certificate file of [`CertificateMode::Custom`] and is not kept. New
/// connections use the settings at once; open ones stay as they are.
pub fn set_listener_tls(
    shared: &Shared,
    port: u16,
    settings: ListenerTls,
    password: &str,
) -> Result<(), ListenerTlsError> {
    let settings = tidy(settings);
    let certificate = certificate_of(shared, &settings, password)?;
    let held = slot(shared);
    if settings == ListenerTls::default() {
        held.lock().remove(&port);
    } else {
        let certificate = Some(certificate);
        held.lock().insert(
            port,
            InForce {
                settings,
                certificate,
            },
        );
    }
    Ok(())
}

/// [`set_listener_tls`] for the settings of a settings file. They are kept
/// when the certificate cannot be used as well: TLS to that listener then
/// fails, as after [`restore_listeners_tls`], and the error says why.
pub fn import_listener_tls(
    shared: &Shared,
    port: u16,
    settings: ListenerTls,
    password: &str,
) -> Result<(), ListenerTlsError> {
    let settings = tidy(settings);
    let Err(why) = set_listener_tls(shared, port, settings.clone(), password) else {
        return Ok(());
    };
    slot(shared).lock().insert(
        port,
        InForce {
            settings,
            certificate: None,
        },
    );
    Err(why)
}

/// Put the settings of a project or a settings file in force, where no
/// password is at hand. A certificate file that opens without one is used.
/// Any other one waits: TLS to that listener fails, and says why, until
/// [`set_listener_tls`] is given the password. It never falls back to
/// another certificate, which the client would take for the chosen one.
/// Returns the ports whose file waits.
pub fn restore_listeners_tls(shared: &Shared, all: Vec<(u16, ListenerTls)>) -> Vec<u16> {
    let mut waiting = Vec::new();
    let mut next = HashMap::new();
    for (port, settings) in all {
        let settings = tidy(settings);
        if settings == ListenerTls::default() {
            continue;
        }
        let certificate = certificate_of(shared, &settings, "").ok();
        if certificate.is_none() {
            waiting.push(port);
        }
        next.insert(
            port,
            InForce {
                settings,
                certificate,
            },
        );
    }
    *slot(shared).lock() = next;
    waiting
}

/// A listener left port `was`, for port `now` or for good: its TLS settings
/// go with it.
pub fn move_listener_tls(shared: &Shared, was: u16, now: Option<u16>) {
    let held = slot(shared);
    let mut held = held.lock();
    if let (Some(entry), Some(now)) = (held.remove(&was), now) {
        held.insert(now, entry);
    }
}

/// The TLS configuration for a client of the listener on `port` that asks
/// for `host`.
pub(crate) fn listener_tls_config(
    shared: &Shared,
    port: u16,
    host: &str,
    http2: bool,
) -> Result<Arc<rustls::ServerConfig>, ListenerTlsError> {
    let held = slot(shared);
    let found = held
        .lock()
        .get(&port)
        .map(|l| (l.certificate.clone(), l.settings.protocols.clone()));
    let (certificate, protocols) = match found {
        None => (ListenerCertificate::PerHost, Vec::new()),
        Some((None, _)) => return Err(ListenerTlsError::Waits(port)),
        Some((Some(certificate), protocols)) => (certificate, protocols),
    };
    (shared.mitm)
        .listener_config_with(host, http2, &certificate, &protocols)
        .map_err(|e| ListenerTlsError::Unusable(e.to_string()))
}
