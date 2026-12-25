//! Settings taken out of a project that this computer did not save
//! (the `trust` module of the project files). They have no switch of their own, so the
//! project keeps them here, out of force, until the user puts them back or
//! deletes them: a save does not lose them (#1999).

use super::{ProjectClientCertificate, ProjectData, has_private_key};
use serde::{Deserialize, Serialize};
use webprobe_analysis::response_mod::ResponseModification;
use webprobe_support::tls::CustomCa;
use webprobe_upstream::upstream::{UpstreamConfig, UpstreamKind};

/// What is held back. Nothing in the program acts on it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeldBack {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<UpstreamConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<(u16, String, u16)>,
    /// The listener ports of those redirects that force TLS to the server.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redirects_over_tls: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub listener_tls: Vec<(u16, crate::net::ListenerTls)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_modification: Option<ResponseModification>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub client_certificates: Vec<ProjectClientCertificate>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub embed_client_keys: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub custom_ca_certificates: Vec<CustomCa>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collaborator_server: Option<String>,
    /// Polling that server over plain HTTP.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub collaborator_poll_http: bool,
    /// Where the server is asked instead.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub collaborator_polling_location: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub browser_without_sandbox: bool,
}

/// Whether `data` uses a Collaborator server that is not a public default, or
/// has one asked at another place: the requests carry the session's secret.
pub fn private_collaborator(data: &ProjectData) -> bool {
    let server = data.collaborator.server.as_deref().unwrap_or("").trim();
    let elsewhere = &data.tool_settings.collaborator_polling_location;
    !elsewhere.trim().is_empty()
        || !server.is_empty() && !webprobe_collab::interactsh::DEFAULT_SERVERS.contains(&server)
}

impl HeldBack {
    /// Take these settings out of `data`, which has the defaults after it.
    fn take(data: &mut ProjectData) -> Self {
        let private = private_collaborator(data);
        let proxy = &mut data.proxy;
        let upstream = std::mem::take(&mut data.upstream);
        let modification = std::mem::take(&mut proxy.response_modification);
        let settings = &mut data.tool_settings;
        Self {
            upstream: (upstream.kind != UpstreamKind::None).then_some(upstream),
            redirects: std::mem::take(&mut proxy.redirects),
            redirects_over_tls: std::mem::take(&mut proxy.redirects_over_tls),
            listener_tls: std::mem::take(&mut proxy.listener_tls),
            response_modification: (modification != Default::default()).then_some(modification),
            client_certificates: std::mem::take(&mut proxy.client_certificates),
            embed_client_keys: std::mem::take(&mut proxy.embed_client_keys),
            custom_ca_certificates: (data.network.as_mut())
                .map(|network| std::mem::take(&mut network.custom_ca_certificates))
                .unwrap_or_default(),
            collaborator_poll_http: private && std::mem::take(&mut settings.collaborator_poll_http),
            collaborator_polling_location: std::mem::take(
                &mut settings.collaborator_polling_location,
            ),
            collaborator_server: (private.then(|| data.collaborator.server.take())).flatten(),
            browser_without_sandbox: std::mem::take(&mut settings.browser_without_sandbox),
        }
    }

    /// Add what `other` has and this does not.
    fn add(&mut self, other: Self) {
        self.upstream = self.upstream.take().or(other.upstream);
        for redirect in other.redirects {
            if !self.redirects.iter().any(|(port, ..)| *port == redirect.0) {
                if other.redirects_over_tls.contains(&redirect.0) {
                    self.redirects_over_tls.push(redirect.0);
                }
                self.redirects.push(redirect);
            }
        }
        for tls in other.listener_tls {
            if !self.listener_tls.iter().any(|(port, _)| *port == tls.0) {
                self.listener_tls.push(tls);
            }
        }
        self.response_modification = self.response_modification.or(other.response_modification);
        add_missing(&mut self.client_certificates, other.client_certificates);
        self.embed_client_keys |= other.embed_client_keys;
        add_missing(
            &mut self.custom_ca_certificates,
            other.custom_ca_certificates,
        );
        if self.collaborator_server.is_none() && self.collaborator_polling_location.is_empty() {
            self.collaborator_server = other.collaborator_server;
            self.collaborator_poll_http = other.collaborator_poll_http;
            self.collaborator_polling_location = other.collaborator_polling_location;
        }
        self.browser_without_sandbox |= other.browser_without_sandbox;
    }

    /// Put these settings in force in `data`. What the user has set there
    /// since stays: it wins over a held setting of the same kind.
    pub fn put_back(self, data: &mut ProjectData) {
        let mut now = Self::take(data);
        now.add(self);
        data.upstream = now.upstream.unwrap_or_default();
        let proxy = &mut data.proxy;
        proxy.redirects = now.redirects;
        proxy.redirects_over_tls = now.redirects_over_tls;
        proxy.listener_tls = now.listener_tls;
        proxy.response_modification = now.response_modification.unwrap_or_default();
        proxy.client_certificates = now.client_certificates;
        proxy.embed_client_keys = now.embed_client_keys;
        if !now.custom_ca_certificates.is_empty() {
            let network = data.network.get_or_insert_with(Default::default);
            network.custom_ca_certificates = now.custom_ca_certificates;
        }
        let elsewhere = now.collaborator_polling_location;
        if now.collaborator_server.is_some() || !elsewhere.is_empty() {
            if now.collaborator_server.is_some() {
                data.collaborator.server = now.collaborator_server;
            }
            data.tool_settings.collaborator_poll_http = now.collaborator_poll_http;
            data.tool_settings.collaborator_polling_location = elsewhere;
        }
        data.tool_settings.browser_without_sandbox = now.browser_without_sandbox;
    }

    pub(super) fn holds_client_keys(&self) -> bool {
        (self.client_certificates.iter())
            .any(|c| !c.key_pem.is_empty() || has_private_key(&c.certificate_pem))
    }
}

fn add_missing<T: PartialEq>(list: &mut Vec<T>, more: Vec<T>) {
    for item in more {
        if !list.contains(&item) {
            list.push(item);
        }
    }
}

/// Move these settings of `data` to what it holds back, beside what it held
/// back before.
pub fn hold(data: &mut ProjectData) {
    let mut held = HeldBack::take(data);
    if let Some(before) = data.held_back.take() {
        held.add(*before);
    }
    data.held_back = (held != HeldBack::default()).then(|| Box::new(held));
}
