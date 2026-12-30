use super::*;
use webprobe_session::history::{Cursor, ProxyHistory};

// ---------------------------------------------------------------- point checks

/// SCANNER_ACTIVE_CHECKS_EXTERNAL_INTERACTION: the Collaborator payload
/// replaces the value, and the id is registered so
/// `scan::match_oob_interactions` raises "External service interaction
/// (DNS)" / "(HTTP)" when the Collaborator logs an interaction for it. Runs
/// only when the scan has Collaborator ids.
pub struct ExternalInteraction;

impl PointCheck for ExternalInteraction {
    fn id(&self) -> &'static str {
        "active.external-interaction"
    }
    fn issue(&self) -> &'static str {
        "External service interaction (DNS)"
    }
    /// burp.Zxfo.Zh (a Collaborator URL in the value: External service interaction / Out-of-band resource load): not on URL path folders nor the User-Agent header; then Zibp.ZU: not on parameter names, nor on a value `true` / `false` (any case) or holding U+0002. Server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::PathFolder(_) | IpKind::ParamName(_) => false,
            IpKind::Header => {
                !ip.name.eq_ignore_ascii_case("user-agent") && zibp_zu_value_ok(&ip.decoded_value())
            }
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => zibp_zu_value_ok(&ip.decoded_value()),
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        let (idx, ip) = (pt.idx, pt.ip);
        let value = ip.decoded_value();
        // burp.Zxfo.doCheck: one request per burp.Zbxl.Zu variant, each with
        // a Collaborator id of its own.
        for (k, variant) in ext_variants(ip, cx.settings.speed).into_iter().enumerate() {
            let Some((_, token, domain)) =
                oob_slot(&cx.oob, idx, &ip.name, &ext_slot(k), &mut st.oob_used)
            else {
                continue;
            };
            if cx.stopped() {
                return;
            }
            let shown = webprobe_url_payloads::url_payloads::payload(&value, variant, domain);
            let new_req = inject_written(&cx.req, ip, &shown);
            let resp = cx.send(new_req.as_bytes());
            let issue = mk(
                "medium",
                &format!("Out-of-band payload embedded via parameter {}", ip.name),
                &cx.entry,
                format!("Collaborator token {token} replaced the value; confirmed when an interaction is observed."),
            )
            .with_evidence(vec![ScanEvidence::new(new_req.as_bytes(), resp.as_deref())]);
            // burp.Zez7.Ze (URL payload) wording for the issue the interaction raises.
            let point = ip.describe_short(true);
            let delivery =
                webprobe_collab::oob::delivery_sentence("The payload", &shown, &point, ".");
            cx.shared
                .oob
                .register_delivered(token.clone(), None, issue, delivery);
            // burp.Zxfo.lambda$doCheck$0: the response itself may carry what the
            // Collaborator served for this id (Ze2n.Zt): the server fetched the
            // URL and returned its content in-band.
            if let Some(r) = resp.as_deref()
                && fetched_in_band(r, token, |host| {
                    let shown = webprobe_url_payloads::url_payloads::payload(&value, variant, host);
                    cx.send(inject_written(&cx.req, ip, &shown).as_bytes())
                })
            {
                cx.report(vec![oob_resource_load_issue(
                    &cx.entry,
                    &webprobe_collab::oob::delivery_sentence("The payload", &shown, &point, ""),
                    &new_req,
                    r,
                )]);
            }
            cx.progress();
            cx.pace(50);
        }
    }
}

/// burp.Zbxl.Zu's URL payload variants for the point (burp.Zxfo: the
/// audit thoroughness, Thorough when the base value looks like a URL,
/// Zibp.ZN). Slot allocation and the check both use this, so they agree.
pub fn ext_variants(
    ip: &InsertionPoint,
    speed: ScanSpeed,
) -> Vec<webprobe_url_payloads::url_payloads::UrlVariant> {
    let value = ip.decoded_value();
    let thorough =
        speed == ScanSpeed::Thorough || webprobe_url_payloads::url_payloads::looks_like_url(&value);
    webprobe_url_payloads::url_payloads::variants(&value, thorough)
}

/// The Collaborator slot of variant `k`: "ext" for the first (also keyed
/// by parameter name in older callers), "ext1".. for the rest.
pub fn ext_slot(k: usize) -> String {
    if k == 0 {
        "ext".to_string()
    } else {
        format!("ext{k}")
    }
}

/// Burp's active JWT check (burp.Zu4y over Zs_2 / Zi8s / Zs83, registered
/// for five issues at Zcug.java:210-216): on an insertion point whose value
/// is a JWT, first make sure the application checks the token at all (a
/// control token with a blanked payload must answer differently from the
/// original, Zu4y.Zx), then try each attack: a corrupted signature, the
/// "none" algorithm, a self-signed key in "jwk". An attack is reported when,
/// over the accuracy's rounds, its responses (and the original's, sent
/// alternately) stay on the original's side of the original-vs-control
/// difference (Zs_2.Zk with Zsnr.Zt). "jku" and "x5u" pointing at a
/// Collaborator URL are reported when the server fetches them. With
/// WebProbe's own checks on, two more: an ECDSA signature of zeros
/// (CVE-2022-21449) on a token signed with ES256, ES384 or ES512, and a
/// token signed with WebProbe's key that carries its certificate in "x5c".
pub struct JwtAttacks;

impl PointCheck for JwtAttacks {
    fn id(&self) -> &'static str {
        "active.jwt"
    }
    fn issue(&self) -> &'static str {
        "JWT signature not verified"
    }
    /// Zu4y.Zh: any insertion point whose value parses as a JWT.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::ParamName(_) | IpKind::PathFolder(_) => false,
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => {
                let v = ip.decoded_value();
                let v = v.trim();
                webprobe_support::jwt::Jwt::parse(v.strip_prefix("Bearer ").unwrap_or(v)).is_some()
            }
        }
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        let value = ip.decoded_value();
        let bearer = value.trim().starts_with("Bearer ");
        let Some(token) = webprobe_support::jwt::Jwt::parse(
            value.trim().strip_prefix("Bearer ").unwrap_or(value.trim()),
        ) else {
            cx.progress();
            return;
        };
        if cx.stopped() || cx.baseline.raw.is_empty() {
            cx.progress();
            return;
        }
        let rec = Recorder::default();
        let send = |t: &str| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let v = if bearer {
                format!("Bearer {t}")
            } else {
                t.to_string()
            };
            rec.send(cx, t, inject_payload(&cx.req, ip, &v).as_bytes())
        };
        let base = webprobe_variations::fingerprint(&cx.baseline.raw);
        // Zu4y.Zx: the control token must be told apart from the original.
        let control = webprobe_support::jwt::control_token(&token);
        let Some(control_resp) = send(&control) else {
            cx.progress();
            return;
        };
        let control_fp = webprobe_variations::fingerprint(&control_resp);
        if !webprobe_variations::Comparator::new(&base, &control_fp).distinguishable() {
            cx.progress();
            return;
        }
        // A page that is the same without any token shows nothing about how
        // one is checked, also where the server answers some tokens with an
        // error (Juice Shop does on every page, when it meets one signed
        // with HS256).
        let bare = inject_payload(&cx.req, ip, "");
        let (bare, _) = super::graphql::strip_auth_headers(bare.as_bytes());
        if let Some(public) = rec.send(cx, "no token", &bare)
            && !webprobe_variations::Comparator::new(
                &base,
                &webprobe_variations::fingerprint(&public),
            )
            .distinguishable()
        {
            cx.progress();
            return;
        }
        let rounds = cx.settings.accuracy.rounds();
        let accepted = |attack: &str| -> bool {
            let mut c = webprobe_variations::Comparator::new(&base, &control_fp);
            // The forged token must also get the original's response: a
            // rejection that merely differs from the control's rejection
            // (an "unsupported algorithm" 401 beside a "signature
            // mismatch" 401) is not acceptance.
            let mut like_original: Option<webprobe_variations::Comparator> = None;
            for _ in 0..rounds {
                let Some(a) = send(attack) else { return false };
                let a_fp = webprobe_variations::fingerprint(&a);
                c.add_a(&a_fp);
                if !c.distinguishable() {
                    return false;
                }
                let Some(o) = send(&token.raw) else {
                    return false;
                };
                let o_fp = webprobe_variations::fingerprint(&o);
                c.add_a(&o_fp);
                if !c.distinguishable() {
                    return false;
                }
                let lo = match like_original.as_mut() {
                    Some(lo) => {
                        lo.add_b(&a_fp);
                        lo
                    }
                    None => {
                        like_original.insert(webprobe_variations::Comparator::new(&base, &a_fp))
                    }
                };
                lo.add_a(&o_fp);
                if lo.distinguishable() {
                    return false;
                }
            }
            true
        };
        let place = ip.describe_short(true);
        // Zwfx.Zf detail texts; Zmir.ZL: High, Tentative (Zs_2.java:48).
        let extra = crate::scan_config::run_extra_checks(&cx.shared);
        let attacks: Vec<(&str, Vec<String>, String)> = vec![
            (
                "JWT signature not verified",
                vec![webprobe_support::jwt::corrupt_signature(&token)],
                format!(
                    "The signature of the JWT within the {place} does not appear to be verified correctly by the application."
                ),
            ),
            (
                "JWT none algorithm supported",
                webprobe_support::jwt::none_variants(&token),
                format!(
                    "The JWT within the {place} appears to be trusted by the application even when using the \"none\" algorithm with an empty signature."
                ),
            ),
            (
                "JWT self-signed JWK header supported",
                webprobe_support::jwt::jwk_variant(&token)
                    .into_iter()
                    .collect(),
                format!(
                    "The JWT within the {place} appears to use an arbitrary key embedded in the \"jwk\" header to validate the token."
                ),
            ),
        ];
        let enabled = |name: &str| {
            cx.runs(name)
                && crate::scan_config::run_config(&cx.shared)
                    .lock()
                    .check_enabled(&jwt_issue_id(name))
        };
        // On an ECDSA token the corrupted signature of the first attack is
        // R = S = 0, which a verifier with CVE-2022-21449 accepts although
        // it does check signatures. So zeros are followed by a signature
        // that is wrong and not zero: accepted too, the signature is not
        // verified; refused, it is the zero signature alone. `Some` holds
        // what the first attack found, so it is not sent a second time.
        let mut first_attack: Option<Option<String>> = None;
        let zero = extra
            .then(|| webprobe_support::jwt::zero_signature(&token))
            .flatten();
        if let Some(zero) = zero.filter(|_| enabled(NOT_VERIFIED) || enabled(JWT_ZERO_SIGNATURE)) {
            first_attack = Some(None);
            let wrong = webprobe_support::jwt::wrong_ecdsa_signature(&token).unwrap_or_default();
            if accepted(&zero) {
                if accepted(&wrong) {
                    first_attack = Some(Some(wrong));
                } else if enabled(JWT_ZERO_SIGNATURE) && !cx.stopped() {
                    cx.report(vec![
                        mk_point(
                            JWT_ZERO_SIGNATURE,
                            "high",
                            "Firm",
                            &cx.entry,
                            ip,
                            format!("The JWT within the {place} is signed with {}, and the application accepts it with a signature of zeros (R = S = 0) in place of the real one, while it refuses another wrong signature of the same length. A verifier that does not refuse zero takes such a signature for any token, so anyone can forge tokens without a key. This is CVE-2022-21449, known from Java 15 to 18.", util::html_encode(&token.alg())),
                        )
                        .with_evidence(evidence([
                            rec.last(&zero),
                            rec.last(&token.raw),
                            rec.last(&wrong),
                        ])),
                    ]);
                }
            }
        }
        let mut reported: Vec<&str> = Vec::new();
        for (name, variants, detail) in attacks {
            if !enabled(name) {
                continue;
            }
            let found = match (&first_attack, name == NOT_VERIFIED) {
                (Some(found), true) => found.clone(),
                _ => variants.iter().find(|v| accepted(v)).cloned(),
            };
            if let Some(v) = &found {
                reported.push(name);
                cx.report(vec![
                    mk_point(name, "high", "Tentative", &cx.entry, ip, detail).with_evidence(
                        evidence([rec.last(v), rec.last(&token.raw), rec.last(&control)]),
                    ),
                ]);
            }
        }
        // Further forgeries a verifier can fall for, each enough to show the
        // signature is not checked: no signature at all, HS256 under a random
        // key, a "kid" that walks to /dev/null (an empty key) or injects SQL
        // that selects a key, and a token of dots only.
        use webprobe_support::jwt as jw;
        let random_hs = jw::hs256_with(&token, &[], None, rnd_letters(32).as_bytes());
        let random_hs_accepted = accepted(&random_hs);
        if enabled("JWT signature not verified")
            && !reported.contains(&"JWT signature not verified")
        {
            let sql_key = rnd_letters(12).to_ascii_lowercase();
            let mut forged: Vec<(String, &str)> = vec![
                (jw::without_signature(&token), "with its signature removed"),
                (random_hs.clone(), "re-signed with HS256 under a random key"),
                ("..".to_string(), "consisting only of separators (\"..\")"),
            ];
            if extra {
                forged.push((
                    jw::hs256_with(&token, &[], None, b""),
                    "re-signed with HS256 under an empty key",
                ));
            }
            if token.header.contains_key("kid") {
                forged.push((
                    jw::hs256_with(
                        &token,
                        &[("kid", "../../../../../../../../dev/null".into())],
                        None,
                        b"",
                    ),
                    "with a \"kid\" header naming /dev/null and signed with an empty key",
                ));
                forged.push((
                    jw::hs256_with(
                        &token,
                        &[("kid", format!("x' UNION SELECT '{sql_key}'-- -").into())],
                        None,
                        sql_key.as_bytes(),
                    ),
                    "with a \"kid\" header that injects SQL selecting a chosen key, and signed with that key",
                ));
            }
            for (v, how) in &forged {
                let ok = if *v == random_hs {
                    random_hs_accepted
                } else {
                    accepted(v)
                };
                if ok {
                    reported.push("JWT signature not verified");
                    cx.report(vec![
                        mk_point(
                            "JWT signature not verified",
                            "high",
                            "Tentative",
                            &cx.entry,
                            ip,
                            format!("The signature of the JWT within the {place} does not appear to be verified correctly by the application. A token {how} was accepted."),
                        )
                        .with_evidence(evidence([
                            rec.last(v),
                            rec.last(&token.raw),
                            rec.last(&control),
                        ])),
                    ]);
                    break;
                }
            }
        }
        // A key taken from the token's own "x5c" certificate. An application
        // that checks no signature accepts this token as well, which says
        // nothing about certificates, so it is tried only when the forgeries
        // above were refused.
        if extra
            && enabled(JWT_X5C)
            && !random_hs_accepted
            && !reported.contains(&NOT_VERIFIED)
            && let Some(v) = jw::x5c_variant(&token).filter(|v| accepted(v))
        {
            cx.report(vec![
                mk_point(
                    JWT_X5C,
                    "high",
                    "Firm",
                    &cx.entry,
                    ip,
                    format!("The JWT within the {place} is accepted when it is signed with the key of a self-signed certificate that the token itself carries in its \"x5c\" header. The application takes the key from that certificate without checking who issued it, so anyone can sign tokens. A token signed with HS256 under a random key was refused."),
                )
                .with_evidence(evidence([
                    rec.last(&v),
                    rec.last(&token.raw),
                    rec.last(&random_hs),
                ])),
            ]);
        }
        // Algorithm confusion: an RS/PS/ES token re-signed with HS256 using
        // the server's public key as the HMAC secret. Only meaningful when an
        // HS256 token under a random key is refused.
        if extra
            && !random_hs_accepted
            && enabled(JWT_CONFUSION)
            && !token.alg().to_ascii_uppercase().starts_with("HS")
            && !token.alg().eq_ignore_ascii_case("none")
        {
            let keys = jwt_public_keys(cx, &token);
            'keys: for (n, e) in &keys {
                for (i, secret) in jw::confusion_secrets(n, e).iter().enumerate() {
                    let v = jw::hs256_with(&token, &[], None, secret);
                    if accepted(&v) {
                        let form = [
                            "PEM text",
                            "PEM text without its final newline",
                            "DER (SubjectPublicKeyInfo)",
                        ][i];
                        cx.report(vec![
                            mk_point(
                                JWT_CONFUSION,
                                "high",
                                "Firm",
                                &cx.entry,
                                ip,
                                format!("The JWT within the {place} is signed with {}, but the application also accepts it re-signed with HS256 using the server's RSA public key, as {form}, as the HMAC secret. Anyone who has the public key can forge tokens. A token re-signed with HS256 under a random key was refused.", util::html_encode(&token.alg())),
                            )
                            .with_evidence(evidence([
                                rec.last(&v),
                                rec.last(&token.raw),
                                rec.last(&random_hs),
                            ])),
                        ]);
                        break 'keys;
                    }
                }
            }
        }
        // A command in "kid", which is read before any signature is checked.
        if extra {
            jwt_kid::probe(cx, st, pt, &crate::scan::timing::Schedule::OS_PING);
        }
        // Expired tokens: the original's own "exp" is past and the server
        // still serves it as a success while it refuses the control; or a
        // token re-signed (under a cracked weak secret) with a past "exp" is
        // accepted like the original.
        if extra && enabled(JWT_EXPIRED) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            let ok_status = |r: &[u8]| (200..400).contains(&status_body(r).0);
            let control_refused = !ok_status(&control_resp);
            if token.exp().is_some_and(|exp| exp < now - 60)
                && ok_status(&cx.baseline.raw)
                && control_refused
            {
                cx.report(vec![
                    mk_point(
                        JWT_EXPIRED,
                        "medium",
                        "Firm",
                        &cx.entry,
                        ip,
                        format!("The JWT within the {place} expired {} seconds ago (its \"exp\" claim is {}), but the application still accepted it. A token with a corrupted payload was refused.", now - token.exp().unwrap_or(now), token.exp().unwrap_or(0)),
                    )
                    .with_evidence(
                        std::iter::once(ScanEvidence::new(
                            cx.req.as_bytes(),
                            Some(&cx.baseline.raw),
                        ))
                        .chain(rec.last(&control))
                        .collect(),
                    ),
                ]);
            } else if control_refused
                && ok_status(&cx.baseline.raw)
                && let Some(secret) = jw::weak_secret(
                    &token,
                    jw::secrets()
                        .iter()
                        .chain(&jw::host_secrets(&cx.host))
                        .map(String::as_str),
                )
                && let Some(mut claims) = token.claims()
            {
                claims.insert("exp".into(), (now - 3600).into());
                let key: &[u8] = if secret.is_empty() {
                    &[0]
                } else {
                    secret.as_bytes()
                };
                let v = if token.alg() == "HS256" {
                    Some(jw::hs256_with(&token, &[], Some(&claims), key))
                } else {
                    None
                };
                if let Some(v) = v.filter(|v| accepted(v)) {
                    cx.report(vec![
                        mk_point(
                            JWT_EXPIRED,
                            "medium",
                            "Firm",
                            &cx.entry,
                            ip,
                            format!("The JWT within the {place} is signed with a well-known HMAC secret. Re-signed with an \"exp\" claim an hour in the past, it was still accepted, so the application does not check token expiry."),
                        )
                        .with_evidence(evidence([rec.last(&v), rec.last(&token.raw), rec.last(&control)])),
                    ]);
                }
            }
        }
        // Zs83: jku / x5u at a Collaborator URL; Zmir.Zl: High, Certain,
        // raised when the interaction arrives.
        for (header, name, what) in [
            ("jku", "JWT arbitrary jku header supported", "a public key"),
            (
                "x5u",
                "JWT arbitrary x5u header supported",
                "a public key certificate",
            ),
        ] {
            if cx.stopped()
                || !cx.runs(name)
                || !crate::scan_config::run_config(&cx.shared)
                    .lock()
                    .check_enabled(&jwt_issue_id(name))
            {
                continue;
            }
            let Some((_, oob_token, domain)) =
                oob_slot(&cx.oob, pt.idx, &ip.name, header, &mut st.oob_used)
            else {
                continue;
            };
            let attack = webprobe_support::jwt::header_url_variant(
                &token,
                header,
                &format!("https://{domain}/"),
            );
            let v = if bearer {
                format!("Bearer {attack}")
            } else {
                attack.clone()
            };
            let new_req = inject_payload(&cx.req, ip, &v);
            let resp = cx.send(new_req.as_bytes());
            let mut issue = mk_point(
                name,
                "high",
                "Certain",
                &cx.entry,
                ip,
                format!("The application appears to trust the \"{header}\" header of the JWT found in the {place}. It fetched {what} from an arbitrary URL provided in this header and attempted to use it to verify the signature."),
            )
            .with_evidence(vec![ScanEvidence::new(new_req.as_bytes(), resp.as_deref())]);
            issue.name = name.into();
            let delivery = webprobe_collab::oob::delivery_sentence("The JWT", domain, &place, ".");
            cx.shared
                .oob
                .register_delivered(oob_token.clone(), Some("HTTP"), issue, delivery);
        }
        cx.progress();
    }
}

/// WebProbe's own JWT issues (Burp has none by these names).
pub const JWT_CONFUSION: &str = "JWT algorithm confusion";
pub const JWT_EXPIRED: &str = "JWT expired token accepted";
pub const JWT_ZERO_SIGNATURE: &str = "JWT ECDSA zero signature accepted";
pub const JWT_X5C: &str = "JWT self-signed x5c header supported";
const NOT_VERIFIED: &str = "JWT signature not verified";

/// RSA public keys: modulus and exponent of each.
type RsaKeys = Vec<(Vec<u8>, Vec<u8>)>;

/// Most responses of a host read for keys at once: its newest ones.
const KEY_RESPONSES: usize = 5000;

/// Most `Set-Cookie` lines with a JWT that are kept for one host.
const TOKEN_COOKIES: usize = 200;

/// An answer that gave a cookie a JWT.
#[derive(Clone)]
pub(super) struct TokenCookie {
    /// The value of its `Set-Cookie` header.
    pub line: String,
    pub request: Vec<u8>,
    /// The answer without its body.
    pub response_head: Vec<u8>,
}

/// The keys and the cookies with a JWT found in one host's traffic, and how
/// far it has been read.
#[derive(Default)]
struct SeenTokens {
    history: Cursor,
    crawl: Cursor,
    /// The last one found is last.
    keys: RsaKeys,
    /// The last one found is last.
    cookies: Vec<TokenCookie>,
}

impl SeenTokens {
    /// Read what the host answered since the last call.
    fn catch_up(&mut self, cx: &ScanCtx) {
        // Proxied rows, and the crawl's own items; not the scan's requests
        // that are listed in the history (#1666).
        for (store, at) in [
            (&cx.shared.history, &mut self.history),
            (&cx.shared.crawl.items, &mut self.crawl),
        ] {
            let ids = ids_after(store, at, &cx.entry.host, cx.entry.port);
            for id in &ids[ids.len().saturating_sub(KEY_RESPONSES)..] {
                let Some(row) = store.entry(*id) else {
                    continue;
                };
                let Some(resp) = row.resp_raw.clone() else {
                    continue;
                };
                note_cookies(&mut self.cookies, &row.req_raw, &resp);
                for key in keys_in_body(status_body(&resp).1) {
                    if !self.keys.contains(&key) {
                        self.keys.push(key);
                    }
                }
            }
        }
    }
}

/// Keep the cookies that an answer gives a JWT.
fn note_cookies(cookies: &mut Vec<TokenCookie>, request: &[u8], resp: &[u8]) {
    let answer = util::parse_http(resp);
    for (name, line) in &answer.headers {
        if !name.eq_ignore_ascii_case("Set-Cookie") || find_jwt(line).is_none() {
            continue;
        }
        // A cookie that is set again with every answer is kept once.
        cookies.retain(|c| c.line != *line);
        if cookies.len() >= TOKEN_COOKIES {
            cookies.remove(0);
        }
        cookies.push(TokenCookie {
            line: line.clone(),
            request: request.to_vec(),
            response_head: resp[..answer.head_len.min(resp.len())].to_vec(),
        });
    }
}

/// The answered rows of a host that came after `at`. All of them when older
/// rows were removed: what was found in those stays known.
pub(super) fn ids_after(store: &ProxyHistory, at: &mut Cursor, host: &str, port: u16) -> Vec<u64> {
    let mut read = || {
        store.read_new(at, |row| {
            let its = row.source.is_proxy() && row.port == port && row.host() == host;
            (its && row.has_response).then_some(row.id)
        })
    };
    read().or_else(read).unwrap_or_default()
}

crate::net::tool_slot!(
    /// [`SeenTokens`] by host and port: every token of a host asks for them.
    TokensByHost(webprobe_support::sync::Mutex<
        std::collections::HashMap<
            (String, u16),
            std::sync::Arc<webprobe_support::sync::Mutex<SeenTokens>>,
        >,
    >)
);

/// What the scanned host's traffic says so far.
fn with_seen_tokens<T>(cx: &ScanCtx, read: impl FnOnce(&SeenTokens) -> T) -> T {
    let by_host: TokensByHost = cx.shared.tool_state.get_or_insert();
    let seen = (by_host.lock())
        .entry((cx.entry.host.clone(), cx.entry.port))
        .or_default()
        .clone();
    let mut seen = seen.lock();
    seen.catch_up(cx);
    read(&seen)
}

/// The answer in the host's traffic that set the cookie `name` to `token`.
/// When none did, the last one that gave the cookie a JWT: a login makes a
/// new token each time, and sets it the same way.
pub(super) fn token_cookie_set_earlier(
    cx: &ScanCtx,
    name: &str,
    token: &str,
) -> Option<TokenCookie> {
    with_seen_tokens(cx, |seen| {
        let mut named = seen.cookies.iter().rev().filter_map(|c| {
            let (n, rest) = c.line.split_once('=')?;
            let value = rest.split(';').next().unwrap_or("").trim();
            (n.trim() == name).then_some((c, value == token))
        });
        let newest = named.next()?;
        let exact = std::iter::once(newest).chain(named).find(|(_, same)| *same);
        Some(exact.unwrap_or(newest).0.clone())
    })
}

/// The keys of a JWK Set, or of tokens with a "jwk" header, in a body.
fn keys_in_body(body: &[u8]) -> RsaKeys {
    use webprobe_support::jwt as jw;
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        out.extend(jw::rsa_keys_in(&v));
    }
    let text = String::from_utf8_lossy(body);
    for w in text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))) {
        if let Some(t) = jw::Jwt::parse(w)
            && let Some(j) = t.header.get("jwk")
        {
            out.extend(jw::rsa_keys_in(j));
        }
    }
    out
}

/// RSA public keys the server may verify `token` with: the token's own
/// "jwk" header, JWK Sets at the usual paths on the host (fetched once per
/// host), and JWK Sets or tokens with a "jwk" header in the host's history.
fn jwt_public_keys(cx: &ScanCtx, token: &webprobe_support::jwt::Jwt) -> RsaKeys {
    use webprobe_support::jwt as jw;
    let mut keys = RsaKeys::new();
    let mut add = |k: RsaKeys| {
        for k in k {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
    };
    if let Some(j) = token.header.get("jwk") {
        add(jw::rsa_keys_in(j));
    }
    let (scheme, _) = origin_of(cx);
    let origin = format!("{scheme}://{}:{}", cx.host, cx.port);
    static FETCHED: std::sync::OnceLock<
        webprobe_support::sync::Mutex<std::collections::HashMap<String, RsaKeys>>,
    > = std::sync::OnceLock::new();
    let fetched = FETCHED.get_or_init(Default::default);
    let cached = fetched.lock().get(&origin).cloned();
    let host_keys = match cached {
        Some(k) => k,
        None => {
            let (mut k, mut complete) = (Vec::new(), true);
            for path in JWK_SET_PATHS {
                if cx.stopped() {
                    complete = false;
                    break;
                }
                let resp = burp_send(cx, &host_request(cx, "GET", path, &[], b""));
                complete &= resp.as_ref().is_some_and(|r| status_body(r).0 != 0);
                if let Some(resp) = resp
                    && status_body(&resp).0 == 200
                {
                    k.extend(jw::rsa_keys_in(
                        &serde_json::from_slice(status_body(&resp).1).unwrap_or_default(),
                    ));
                }
            }
            // A stop or a request without an answer says nothing about the
            // host's keys: the next token asks again (#1837).
            if complete {
                fetched.lock().insert(origin, k.clone());
            }
            k
        }
    };
    add(host_keys);
    add(with_seen_tokens(cx, |seen| {
        seen.keys.iter().rev().cloned().collect()
    }));
    keys.truncate(8);
    keys
}

/// Each JWT issue can be switched off on its own in the scan configuration.
pub fn jwt_issue_id(name: &str) -> String {
    format!("active.jwt.{}", name.to_ascii_lowercase().replace(' ', "-"))
}

pub fn rnd_letters(n: usize) -> String {
    use rand::Rng;
    let mut g = rand::thread_rng();
    (0..n)
        .map(|_| (b'a' + g.gen_range(0..26)) as char)
        .collect()
}

/// A request to `path` on the scanned host with `method`, the base
/// request's headers (no body, no cookies of framing), plus `extra`
/// headers and `body`.
pub fn host_request(
    cx: &ScanCtx,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let parts = util::parse_http(cx.req.as_bytes());
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    for (k, v) in &parts.headers {
        if matches!(
            k.to_ascii_lowercase().as_str(),
            "content-length" | "content-type" | "transfer-encoding"
        ) {
            continue;
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "PUT" || method == "POST" {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    let mut v = out.into_bytes();
    v.extend_from_slice(body);
    v
}

/// The response's status code and body.
pub fn status_body(resp: &[u8]) -> (u16, &[u8]) {
    let p = util::parse_http(resp);
    let st = p
        .status
        .split_whitespace()
        .next()
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (st, &resp[p.head_len.min(resp.len())..])
}

/// Expression Language injection, burp.Zbhh (selected by Znq for
/// EXPRESSION_LANGUAGE_ENGINE_INJECTION inside Zi6p): the value is
/// followed by `${"z<a>z".toString().replace("<a>", "<b>")}` between two
/// random delimiters; reported when the response holds the evaluated
/// `<d1>z<b>z<d2>` (Ziqe.ZT). Zelb: High, Certain; detail burp.Zwfo.
pub struct ExpressionLanguageInjection;

impl PointCheck for ExpressionLanguageInjection {
    fn id(&self) -> &'static str {
        "active.expression-language-injection"
    }
    fn issue(&self) -> &'static str {
        "Expression Language injection"
    }
    /// burp.Zi6p.Zh: every kind, server-side.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        let ip = pt.ip;
        let (d1, d2) = (rnd_letters(6), rnd_letters(6));
        let (mut a, mut b) = (rnd_letters(5), rnd_letters(5));
        while a == b {
            a = rnd_letters(5);
            b = rnd_letters(5);
        }
        let (payload, expected) = el_probe(&d1, &d2, &a, &b);
        let full = format!("{}{payload}", ip.value);
        let new_req = inject_payload(&cx.req, ip, &full);
        if let Some(resp) = cx.send(new_req.as_bytes()) {
            let (_, body) = status_body(&resp);
            if find_sub(body, expected.as_bytes()) {
                let detail = format!(
                    "The {} appears to be vulnerable to Expression Language injection attacks. <br><br>The payload <b>{}</b> was submitted in the {}. This payload contains an Expression Language statement.<br><br>The server response contained the string <b>{}</b>. This indicates that the injected statement was executed.",
                    ip.describe_short(true),
                    util::html_encode(&payload),
                    ip.describe_short(false),
                    util::html_encode(&expected)
                );
                cx.report(vec![
                    mk_point(
                        "Expression Language injection",
                        "high",
                        "Certain",
                        &cx.entry,
                        ip,
                        detail,
                    )
                    .with_evidence(vec![ScanEvidence::new(new_req.as_bytes(), Some(&resp))]),
                ]);
            }
        }
        cx.progress();
    }
}

/// burp.Zbhh: the payload and the string its evaluation produces.
pub fn el_probe(d1: &str, d2: &str, a: &str, b: &str) -> (String, String) {
    (
        format!("{d1}${{\"z{a}z\".toString().replace(\"{a}\", \"{b}\")}}{d2}"),
        format!("{d1}z{b}z{d2}"),
    )
}

/// The boolean pairs of the XPath check. `after_sql`: the boolean SQL test
/// ran on this point and found nothing. Its `' and '1'='1` and `1 or 2=2`
/// are XPath too, so only a value between double quotes is left to test.
pub fn xpath_boolean_pairs(value: &str, after_sql: bool) -> Vec<(String, String)> {
    let mut pairs = vec![(
        format!("{value}\" and true() and \"x\"=\"x"),
        format!("{value}\" and false() and \"x\"=\"y"),
    )];
    if !after_sql {
        pairs.splice(
            0..0,
            [
                (
                    format!("{value} and true()"),
                    format!("{value} and false()"),
                ),
                (
                    format!("{value}' and true() and 'x'='x"),
                    format!("{value}' and false() and 'x'='y"),
                ),
            ],
        );
    }
    pairs
}

/// The pairs that follow a condition the boolean SQL test found: `true()`
/// is a condition in XPath and an error in SQL. The base value may select
/// something (`and` hides it) or nothing (`or` shows it).
pub fn xpath_follow_up_pairs(value: &str) -> Vec<(String, String)> {
    let numeric = !value.is_empty() && value.chars().all(|c| c.is_ascii_digit());
    let pair = |form: &dyn Fn(&str) -> String| (form("true()"), form("false()"));
    let mut pairs = vec![
        pair(&|c| format!("{value}' and {c} and 'x'='x")),
        pair(&|c| format!("{value}' or {c} or 'x'='y")),
    ];
    if numeric {
        pairs.push(pair(&|c| format!("{value} and {c}")));
        pairs.push(pair(&|c| format!("{value} or {c}")));
    }
    pairs
}

pub fn strip_reflection(response: &[u8], payload: &str) -> Vec<u8> {
    fn strip(response: &[u8], needle: &[u8]) -> Vec<u8> {
        if needle.is_empty() {
            return response.to_vec();
        }
        let mut out = Vec::with_capacity(response.len());
        let mut rest = response;
        while let Some(index) = rest.windows(needle.len()).position(|w| w == needle) {
            out.extend_from_slice(&rest[..index]);
            rest = &rest[index + needle.len()..];
        }
        out.extend_from_slice(rest);
        out
    }
    let forms = webprobe_engine_base::reflection::echoed_forms(payload);
    let stripped = forms
        .iter()
        .fold(response.to_vec(), |acc, form| strip(&acc, form.as_bytes()));
    // An echo can mix encodings (a 404 page that HTML-escapes quotes as
    // `&#039;` but leaves the URL's `%20`): decode the common entities and
    // percent escapes, then strip the plain payload again.
    let decoded = decode_echo(&stripped);
    let stripped = if decoded == stripped {
        stripped
    } else {
        [payload.to_string(), payload.replace(' ', "+")]
            .iter()
            .fold(decoded, |acc, form| strip(&acc, form.as_bytes()))
    };
    let parts = util::parse_http(&stripped);
    // An entity tag is a hash of the body the server sent, echo included:
    // once the echo is gone it describes a body that is no longer there,
    // and two answers that differ only in the name they echo would still
    // differ in it.
    let echoed = stripped.len() != response.len();
    let has_etag = util::get_header(&parts.headers, "ETag").is_some();
    if util::get_header(&parts.headers, "Content-Length").is_none() && !(echoed && has_etag) {
        return stripped;
    }
    let body = &stripped[parts.head_len.min(stripped.len())..];
    let mut out = format!("{}\r\n", parts.first).into_bytes();
    for (name, value) in &parts.headers {
        if echoed && name.eq_ignore_ascii_case("ETag") {
            continue;
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            out.extend_from_slice(format!("{name}: {}\r\n", body.len()).as_bytes());
        } else {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// `bytes` with percent escapes and the HTML entities an escaper writes for
/// quotes, ampersands and angle brackets decoded (decimal or hex, any
/// number of leading zeros). For comparing echoes only.
fn decode_echo(bytes: &[u8]) -> Vec<u8> {
    fn hex(b: u8) -> Option<u8> {
        (b as char).to_digit(16).map(|d| d as u8)
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        if b == b'&'
            && let Some(len) = bytes[i..].iter().take(12).position(|&c| c == b';')
        {
            let ent = String::from_utf8_lossy(&bytes[i + 1..i + len]).to_ascii_lowercase();
            let ch = match ent.as_str() {
                "apos" => Some(b'\''),
                "quot" => Some(b'"'),
                "amp" => Some(b'&'),
                "lt" => Some(b'<'),
                "gt" => Some(b'>'),
                e if e.starts_with("#x") => u8::from_str_radix(&e[2..], 16).ok(),
                e if e.starts_with('#') => e[1..].parse::<u8>().ok(),
                _ => None,
            };
            if let Some(c) = ch.filter(u8::is_ascii) {
                out.push(c);
                i += len + 1;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

pub fn xpath_boolean_detection(
    baseline: Option<&[u8]>,
    accuracy: webprobe_variations::Accuracy,
    value: &str,
    pairs: &[(String, String)],
    send: impl Fn(&str) -> Option<Vec<u8>>,
) -> Option<(String, String, Vec<webprobe_variations::Attr>)> {
    let clean_baseline = baseline.map(|b| strip_reflection(b, value));
    for (positive, negative) in pairs {
        let mut positive_send =
            || send(positive).map(|response| strip_reflection(&response, positive));
        let mut negative_send =
            || send(negative).map(|response| strip_reflection(&response, negative));
        if let Some(attributes) = webprobe_variations::differential(
            clean_baseline.as_deref(),
            accuracy,
            &mut positive_send,
            &mut negative_send,
        ) {
            // Each condition worded another way must answer like the first
            // on every attribute that told true from false. An endpoint that
            // hashes its input answers any two values differently, and one
            // that stores what it is sent knows only the values it has seen.
            let reworded = |response: Option<Vec<u8>>, other: String| {
                let first = webprobe_variations::fingerprint(&response?);
                let second = strip_reflection(&send(&other)?, &other);
                let second = webprobe_variations::fingerprint(&second);
                Some(attributes.iter().all(|k| first.get(k) == second.get(k)))
            };
            let truth = positive.replacen("true()", "not(false())", 1);
            let lie = negative.replacen("false()", "not(true())", 1);
            if reworded(positive_send(), truth) == Some(true)
                && reworded(negative_send(), lie) == Some(true)
            {
                return Some((positive.clone(), negative.clone(), attributes));
            }
        }
    }
    None
}

pub fn find_sub(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| w == needle)
}

/// XPath error signatures of burp.Ze2s (decoded strings), with the API
/// each suggests (Zwvf.ZK: 1 ASP.NET, 2 Java). The grouping by API is
/// WebProbe's reading of the vendor names; Burp's index tables are stripped.
/// The last ones are WebProbe's own (#1837): 3 PHP, 4 libxml2 as other
/// languages report it (lxml, Nokogiri).
pub const XPATH_ERRORS: [(&str, u8); 20] = [
    ("System.Xml.XPath", 1),
    ("MS.Internal.Xml.XPath", 1),
    ("has an invalid token", 1),
    ("This is an unclosed string", 1),
    ("A location path was expected", 1),
    ("javax.xml.xpath.XPathExpressionException", 2),
    ("com.sun.org.apache.xpath.internal.compiler.XPathParser", 2),
    ("javax.xml.transform.TransformerException", 2),
    ("misquoted literal", 2),
    ("Extra illegal tokens", 2),
    ("Expression must evaluate to a node-set", 2),
    ("SimpleXMLElement::xpath()", 3),
    ("DOMXPath::query()", 3),
    ("DOMXPath::evaluate()", 3),
    ("XPathEvalError", 4),
    ("XPathSyntaxError", 4),
    ("Nokogiri::XML::XPath::SyntaxError", 4),
    ("xmlXPathEval", 4),
    ("xmlXPathCompiledEval", 4),
    ("xmlXPathCompOpEval", 4),
];

/// What a command shell says of a quote that is never closed: dash and
/// BusyBox, bash, zsh and csh, PowerShell.
const SHELL_QUOTE_ERRORS: [&str; 5] = [
    "syntax error: unterminated quoted string",
    "unexpected eof while looking for matching",
    "unmatched '",
    "unmatched \"",
    "the string is missing the terminator",
];

/// Whether `body` has a shell's message about an open quote that the
/// baseline does not have.
pub fn shell_quote_error_in(body: &[u8], baseline: &[u8]) -> bool {
    let (body, baseline) = (body.to_ascii_lowercase(), baseline.to_ascii_lowercase());
    SHELL_QUOTE_ERRORS.iter().any(|error| {
        let has = |text: &[u8]| util::find_sub(text, error.as_bytes()).is_some();
        has(&body) && !has(&baseline)
    })
}

/// The first XPath error signature in `body` the baseline does not have.
pub fn xpath_error_in(body: &[u8], baseline: &[u8]) -> Option<(&'static str, u8)> {
    XPATH_ERRORS
        .iter()
        .copied()
        .find(|(sig, _)| find_sub(body, sig.as_bytes()) && !find_sub(baseline, sig.as_bytes()))
}

/// XPath injection, error-based half of burp.Zppj / Zxp6 (shared engine
/// Zg_c with SQL injection): a quote appended to the value, then a double
/// quote; reported when an XPath error message appears that the base
/// response lacks. Zs76.Zs: High, Firm; detail burp.Zwvf. The boolean half
/// uses true()/false() pairs with the response-variation engine; for a value
/// between single quotes and for a number it follows the boolean SQL test,
/// whose conditions XPath evaluates as well.
pub struct XPathInjection;

impl XPathInjection {
    /// The boolean half with `pairs`: the issue when one of them is
    /// evaluated. `baseline`: a response that the true side has to match.
    pub fn boolean_issue(
        cx: &ScanCtx,
        ip: &InsertionPoint,
        baseline: Option<&[u8]>,
        pairs: &[(String, String)],
        confidence: &str,
    ) -> Option<webprobe_support::issues::ScanIssue> {
        let rec = Recorder::default();
        let send = |payload: &str| {
            if cx.stopped() {
                return None;
            }
            let req = inject_payload(&cx.req, ip, payload);
            rec.send(cx, payload, req.as_bytes())
        };
        let (positive, negative, attributes) =
            xpath_boolean_detection(baseline, cx.settings.accuracy, &ip.value, pairs, send)?;
        let detail = format!(
            "True condition {positive:?} and false condition {negative:?} produced consistently different responses (attributes: {attributes:?})."
        );
        Some(
            mk_point("XPath injection", "high", confidence, &cx.entry, ip, detail)
                .with_evidence(evidence([rec.last(&positive), rec.last(&negative)])),
        )
    }
}

impl PointCheck for XPathInjection {
    fn id(&self) -> &'static str {
        "active.xpath-injection"
    }
    fn issue(&self) -> &'static str {
        "XPath injection"
    }
    /// burp.Zg_c: as the SQL injection checks.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        SqlErrorInjection.applies_to(ip)
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() || cx.baseline.raw.is_empty() || pt.xpath_reported {
            cx.progress();
            return;
        }
        let ip = pt.ip;
        let (_, base_body) = status_body(&cx.baseline.raw);
        let mut reported = false;
        for quote in ["'", "\""] {
            if cx.stopped() {
                break;
            }
            let payload = format!("{}{quote}", ip.value);
            let new_req = inject_payload(&cx.req, ip, &payload);
            let Some(resp) = cx.send(new_req.as_bytes()) else {
                continue;
            };
            let (_, body) = status_body(&resp);
            if let Some((_, api)) = xpath_error_in(body, base_body) {
                let mut detail = format!(
                    "The {} appears to be vulnerable to XPath injection attacks. The payload <b>{}</b> was submitted in the {}, and an XPath error message was returned. You should review the contents of the error message, and the application's handling of other input, to confirm whether a vulnerability is present.",
                    ip.describe_short(true),
                    util::html_encode(quote),
                    ip.describe_short(false)
                );
                detail.push_str(match api {
                    1 => "<br><br>The application appears to be using the ASP.NET XPath APIs.",
                    2 => "<br><br>The application appears to be using the Java XPath APIs.",
                    3 => "<br><br>The application appears to be using the PHP XPath APIs.",
                    _ => "<br><br>The application appears to be using the libxml2 XPath APIs.",
                });
                cx.report(vec![
                    mk_point("XPath injection", "high", "Firm", &cx.entry, ip, detail)
                        .with_evidence(vec![ScanEvidence::new(new_req.as_bytes(), Some(&resp))]),
                ]);
                reported = true;
                break;
            }
        }
        // The boolean test tells "the condition was evaluated" from two
        // different responses. On a point already shown to take SQL or
        // shell input that difference has another cause, so it is not run:
        // one issue per point names the injection that was proven.
        if !reported && !cx.stopped() && !pt.sqli_reported && !pt.cmd_reported {
            let sql = SqlBooleanInjection;
            let after_sql = cx.runs_check(sql.id(), sql.issue())
                && crate::scan_config::run_config(&cx.shared)
                    .lock()
                    .check_enabled(sql.id());
            let pairs = xpath_boolean_pairs(&ip.value, after_sql);
            cx.report(
                Self::boolean_issue(cx, ip, Some(&cx.baseline.raw), &pairs, "Tentative")
                    .into_iter()
                    .collect(),
            );
        }
        cx.progress();
    }
}

/// HTTP PUT method is enabled, burp.Zu8k (APH_HttpPutEnabled, per host):
/// PUT a file with a marker; a non-2xx answer ends the check; then GET it
/// and report when the marker comes back (Zu8k.java:42-88; Zxhh builds the
/// issue). The file is `/<10 random a-z0-9>.txt` at the site root and the
/// marker 10 random characters, both made once per process (Zu8k's static
/// fields ZN and Zt, read from the loaded class of build 51467). With
/// "WebProbe extra checks" on, the audited request's directory is tried
/// too, which is not Burp's behaviour. Severity
/// / confidence from the KB typical values (not established from Zxhh).
pub struct HttpPutEnabled;

impl RequestCheck for HttpPutEnabled {
    fn id(&self) -> &'static str {
        "active.http-put-enabled"
    }
    fn issue(&self) -> &'static str {
        "HTTP PUT method is enabled"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        let (scheme, _) = origin_of(cx);
        if cx.stopped()
            || !cx.runs(self.issue())
            || !cx
                .state()
                .openapi_hosts
                .lock()
                .insert(format!("put|{scheme}://{}:{}", cx.host, cx.port))
        {
            return;
        }
        static FILE: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
        let (name, marker) = FILE
            .get_or_init(|| {
                (
                    format!("{}.txt", active_checks::rnd_id(10)),
                    active_checks::rnd_id(10),
                )
            })
            .clone();
        // Burp's place is the site root. With "WebProbe extra checks" on,
        // the directory of the audited request is tried after it: a server
        // may accept PUT in an upload directory only.
        let mut dirs = vec!["/".to_string()];
        if crate::scan_config::run_extra_checks(&cx.shared) {
            let p = cx.entry.path.split('?').next().unwrap_or("/");
            let dir = &p[..p.rfind('/').map(|i| i + 1).unwrap_or(1).min(p.len())];
            if !dir.is_empty() && dir != "/" {
                dirs.push(dir.to_string());
            }
        }
        for dir in dirs {
            if cx.stopped() {
                return;
            }
            let path = format!("{dir}{name}");
            let put = host_request(
                cx,
                "PUT",
                &path,
                &[("Content-Type", "text/plain")],
                marker.as_bytes(),
            );
            // No answer here says nothing about the next directory.
            let Some(r1) = burp_send(cx, &put) else {
                continue;
            };
            if !(200..300).contains(&status_body(&r1).0) {
                continue;
            }
            let get = host_request(cx, "GET", &path, &[], b"");
            let Some(r2) = burp_send(cx, &get) else {
                continue;
            };
            if !find_sub(status_body(&r2).1, marker.as_bytes()) {
                continue;
            }
            let mut e = cx.entry.clone();
            e.path = path.clone();
            let i = mk(
                "high",
                "HTTP PUT method is enabled",
                &e,
                format!(
                    "The server allowed a file to be created with PUT: the file {} was uploaded and its contents were then retrieved.",
                    util::html_encode(&path)
                ),
            );
            let mut i = i.with_evidence(vec![
                ScanEvidence::new(&put, Some(&r1)),
                ScanEvidence::new(&get, Some(&r2)),
            ]);
            i.confidence = "Certain".into();
            cx.report(vec![i]);
            return;
        }
    }
}

/// burp.Zh7b.ZA: the paths probed for a JWK Set, in Burp's order.
pub const JWK_SET_PATHS: [&str; 8] = [
    "/oauth2/v1/keys",
    "/jwks.json",
    "/.well-known/jwks.json",
    "/.well-known/jwks_uri",
    "/.well-known/openid-configuration/jwks",
    "/openid/connect/jwks.json",
    "/oauth/discovery/keys",
    "/id/keys",
];

/// JSON Web Key Set disclosed, burp.Zh7b (per host, not at the fast audit
/// speed): GET each of [`JWK_SET_PATHS`]; a body that is a JWK Set is
/// reported at that path (burp.Zbfr). Factory burp.Zmir.ZJ: Certain, and
/// High when the set holds private key material, else Information. Text
/// burp.Zwf3.
pub struct JwkSetDisclosed;

impl RequestCheck for JwkSetDisclosed {
    fn id(&self) -> &'static str {
        "active.jwk-set-disclosed"
    }
    fn issue(&self) -> &'static str {
        "Json Web Key Set disclosed"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        let (scheme, _) = origin_of(cx);
        if cx.stopped()
            || !cx.runs(self.issue())
            || matches!(cx.settings.speed, ScanSpeed::Fast)
            || !cx
                .state()
                .openapi_hosts
                .lock()
                .insert(format!("jwks|{scheme}://{}:{}", cx.host, cx.port))
        {
            return;
        }
        for path in JWK_SET_PATHS {
            if cx.stopped() {
                return;
            }
            let req = host_request(cx, "GET", path, &[], b"");
            let Some(resp) = burp_send(cx, &req) else {
                continue;
            };
            let Some(private) = jwk_set_private_material(status_body(&resp).1) else {
                continue;
            };
            let (sev, detail) = if private.is_empty() {
                (
                    "info",
                    "The application publicly exposes a JSON Web Key (JWK) Set. Although no private keys have been found in the JWK set, exposed public key components can also be useful for attackers.",
                )
            } else {
                (
                    "high",
                    "The application publicly exposes a JSON Web Key (JWK) Set that contains private keys. These could be used by an attacker to generate arbitrary valid JWTs.",
                )
            };
            let mut e = cx.entry.clone();
            e.path = path.into();
            let mut i = mk(sev, self.issue(), &e, detail)
                .with_evidence(vec![ScanEvidence::new(&req, Some(&resp))]);
            i.confidence = "Certain".into();
            cx.report(vec![i]);
        }
    }
}

/// Hidden HTTP 2, burp.Zpfw.Zw (APH_HiddenHttp2, per host): on an HTTPS
/// target only (Zp42.ZLX), the base request is sent again with
/// Zwk0.FORCE_HTTP2_NON_POOLED: ALPN offers only `h2`, and the request
/// goes out over HTTP/2 on a fresh connection whatever ALPN selected. A
/// response with a non-zero status raises the issue (Zpfw.Zd) at the base
/// request. An I/O failure ends the check without an issue. Factory
/// burp.Zhhg.Zf: Information, Certain, no detail map; text burp.Zwfq.
///
/// Burp skips a host that an ordinary connection negotiated `h2` with by
/// ALPN within the DNS resolution timeout (burp.Zhx5.ZS, recorded by
/// burp.Zpf9.Zq). WebProbe keeps no such record: the probe's own handshake
/// stands in for it, and a host whose ALPN selected `h2` is not reported.
/// Burp also returns, logging Zm8i.H2_DISABLED, when the project option
/// project_options.http.http2.enable_http2 is off (Zps6.ZUp). WebProbe
/// reads it for the running task (`scan_config::run_http2`); the same
/// switch keeps `h2` out of ordinary sends' ALPN (`net::EffectiveTlsPolicy`).
/// After reporting, Zpfw.Zd marks the host in the scan task (Zggr.Z_o),
/// which only the request smuggling check reads (burp.Zg3d.Zn, to pick its
/// HTTP/2 techniques); WebProbe has no such check, so nothing is marked.
pub struct HiddenHttp2;

impl RequestCheck for HiddenHttp2 {
    fn id(&self) -> &'static str {
        "active.hidden-http2"
    }
    fn issue(&self) -> &'static str {
        "Hidden HTTP 2"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        if cx.stopped()
            || !cx.runs(self.issue())
            || !cx.http2_enabled
            || !cx.entry.https
            || !cx
                .state()
                .openapi_hosts
                .lock()
                .insert(format!("hidden-h2|https://{}:{}", cx.host, cx.port))
        {
            return;
        }
        let resp = {
            // Explicit context: the forced choice is the probe's own, not a
            // thread scope another send on this thread could inherit.
            let mut ctx = crate::net::SendContext::capture();
            ctx.http2 = Some(crate::net::Http2Choice {
                want_h2: Some(true),
                strip_connection: true,
                force_h2: true,
                force_h3: false,
                reuse: Default::default(),
            });
            let up = cx.exchange_with(cx.req.as_bytes(), &ctx);
            cx.progress();
            (up.protocol == crate::net::HTTP2_WITHOUT_ALPN)
                .then_some(up.resp)
                .flatten()
        };
        let Some(resp) = resp else {
            return;
        };
        if status_body(&resp).0 == 0 {
            return;
        }
        let mut i = mk(
            "info",
            self.issue(),
            &cx.entry,
            "The server did not list <b>h2</b> in the ALPN field during the TLS handshake. However, when a HTTP/2 request was sent over the TLS connection, a HTTP/2 response was received. This indicates that the server does support HTTP/2, despite not advertising it.",
        )
        .with_evidence(vec![ScanEvidence::new(cx.req.as_bytes(), Some(&resp))]);
        i.confidence = "Certain".into();
        cx.report(vec![i]);
    }
}

/// ASP.NET tracing enabled, burp.Ze3_ (per host): GET /trace.axd; a 200
/// whose HTML has `<span class="tracecontent">` (Zsqx.Zh). Zr17.Zv case 1:
/// High, Certain; detail burp.Zwjg ("application" level).
pub struct AspNetTracing;

impl RequestCheck for AspNetTracing {
    fn id(&self) -> &'static str {
        "active.aspnet-tracing"
    }
    fn issue(&self) -> &'static str {
        "ASP.NET tracing enabled"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        let (scheme, _) = origin_of(cx);
        if cx.stopped()
            || !cx.runs(self.issue())
            || !cx
                .state()
                .openapi_hosts
                .lock()
                .insert(format!("trace.axd|{scheme}://{}:{}", cx.host, cx.port))
        {
            return;
        }
        let req = host_request(cx, "GET", "/trace.axd", &[], b"");
        let Some(resp) = burp_send(cx, &req) else {
            return;
        };
        let (st, body) = status_body(&resp);
        if st == 200 && has_tracecontent_span(body) {
            let mut e = cx.entry.clone();
            e.path = "/trace.axd".into();
            let mut i = mk(
                "high",
                "ASP.NET tracing enabled",
                &e,
                "ASP.NET tracing appears to be enabled at the application level.",
            )
            .with_evidence(vec![ScanEvidence::new(&req, Some(&resp))]);
            i.confidence = "Certain".into();
            cx.report(vec![i]);
        }
    }
}

/// A `span` element whose class is exactly `tracecontent` (Zsqx).
pub fn has_tracecontent_span(body: &[u8]) -> bool {
    let low = String::from_utf8_lossy(body).to_ascii_lowercase();
    let mut at = 0;
    while let Some(i) = low[at..].find("<span").map(|i| at + i) {
        let end = low[i..].find('>').map(|e| i + e).unwrap_or(low.len());
        let tag = &low[i..end];
        if let Some(c) = tag.find("class=") {
            let v = tag[c + 6..].trim_start_matches(['"', '\'']);
            let v = v.split(['"', '\'', ' ', '>']).next().unwrap_or("");
            if v == "tracecontent" {
                return true;
            }
        }
        at = end.max(i + 1);
    }
    false
}

/// ASP.NET debugging enabled, burp.Zihl (per host): `DEBUG /Default.aspx`
/// with `Command: start-debug`; a 401 holding "Debug access denied to
/// '/Default.aspx'." (Zuv4 case 2: Information, Firm) or a 500 holding
/// "DebugSessionID corrupted or not provided." (case 1: Medium, Firm).
/// Detail burp.Zwjd.
pub struct AspNetDebugging;

impl RequestCheck for AspNetDebugging {
    fn id(&self) -> &'static str {
        "active.aspnet-debugging"
    }
    fn issue(&self) -> &'static str {
        "ASP.NET debugging enabled"
    }
    fn scope(&self) -> Scope {
        Scope::Host
    }
    fn run(&self, cx: &ScanCtx) {
        let (scheme, _) = origin_of(cx);
        if cx.stopped()
            || !cx.runs(self.issue())
            || !cx
                .state()
                .openapi_hosts
                .lock()
                .insert(format!("aspdebug|{scheme}://{}:{}", cx.host, cx.port))
        {
            return;
        }
        let req = host_request(
            cx,
            "DEBUG",
            "/Default.aspx",
            &[("Command", "start-debug")],
            b"",
        );
        let Some(resp) = burp_send(cx, &req) else {
            return;
        };
        let (st, body) = status_body(&resp);
        let verdict = match st {
            500 if find_sub(body, b"DebugSessionID corrupted or not provided.") => Some((
                "medium",
                "The user context used to scan the application appears to be permitted to perform debugging, so this is potentially an important issue.",
            )),
            401 if find_sub(body, b"Debug access denied to '/Default.aspx'.") => Some((
                "info",
                "The user context used to scan the application does not appear to be permitted to perform debugging, so this is not an immediately exploitable issue. However, if you were able to obtain or guess appropriate platform-level credentials, you may be able to perform debugging.",
            )),
            _ => None,
        };
        if let Some((sev, more)) = verdict {
            let mut e = cx.entry.clone();
            e.path = "/Default.aspx".into();
            let mut i = mk(
                sev,
                "ASP.NET debugging enabled",
                &e,
                format!("ASP.NET debugging is enabled on the server. {more}"),
            )
            .with_evidence(vec![ScanEvidence::new(&req, Some(&resp))]);
            i.confidence = "Firm".into();
            cx.report(vec![i]);
        }
    }
}

// ---------------------------------------------------------------- suspicious input transformation

/// burp.Zc1o (URL / body parameters, cookies, parameter names) and, with
/// `slash` false, burp.Zpap (URL path folder and filename; it leaves `/`
/// alone): the bytes of `s` (ISO-8859-1, wider characters as UTF-8) with
/// space " # % & + , / : ; < = > ? \ ^ { | }, the backquote and every byte outside
/// 0x20..0x7e percent-encoded in lower-case hex (net.portswigger.Zsh.ZY).
/// The "leave as is" sets (Zc1o.Zr, Zpap.ZC) are runtime configuration,
/// assumed empty as in [`encode_url_param`].
fn burp_url_encode(s: &str, slash: bool) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    let mut push = |b: u8| {
        let special = matches!(
            b,
            b' ' | b'"'
                | b'#'
                | b'%'
                | b'&'
                | b'+'
                | b','
                | b':'
                | b';'
                | b'<'
                | b'='
                | b'>'
                | b'?'
                | b'\\'
                | b'^'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
        ) || (slash && b == b'/');
        if special || !(0x20..0x7f).contains(&b) {
            out.push_str(&format!("%{b:02x}"));
        } else {
            out.push(b as char);
        }
    };
    for c in s.chars() {
        if (c as u32) <= 0xff {
            push(c as u32 as u8);
        } else {
            let mut buf = [0u8; 4];
            for &b in c.encode_utf8(&mut buf).as_bytes() {
                push(b);
            }
        }
    }
    out
}

/// The request for one payload of the suspicious input transformation
/// check, the payload in place of the value or after it (`append`), as
/// Burp's point encoder for the kind writes it (burp.Zfw9.Zr): burp.Zc1o
/// for query and body parameters, cookies and URL / body parameter names,
/// burp.Zpap for path segments, so `%41` arrives as `%2541` and the raw
/// bytes [0xc1][0x81] as `%c1%81`; a header value as written (burp.Zex2).
/// The other kinds go through [`inject_payload`], which builds the request
/// as a UTF-8 string: a payload with bytes above 0x7f cannot be placed there
/// byte for byte, so None (that probe is not sent for those kinds).
pub fn transformation_request(
    req: &str,
    ip: &InsertionPoint,
    payload: &str,
    append: bool,
) -> Option<String> {
    use crate::scan::insertion::NameSite;
    if ip.parent.is_none() {
        let url = |base: &str, slash: bool| {
            let p = burp_url_encode(payload, slash);
            if append { format!("{base}{p}") } else { p }
        };
        match &ip.kind {
            // The value goes as the request wrote it, already encoded.
            IpKind::Query | IpKind::Cookie | IpKind::Body => {
                return Some(inject(req, ip, &url(ip.raw_value(), true)));
            }
            IpKind::ParamName(NameSite::Url | NameSite::Body | NameSite::PhpPathInfo) => {
                return Some(inject(req, ip, &url("", true)));
            }
            IpKind::PathFolder(_) | IpKind::PathFilename(_) => {
                return Some(inject(req, ip, &url(&ip.value, false)));
            }
            // [`inject`] URL-decodes a header value: a '%' is sent as "%25".
            IpKind::Header => {
                let v = if append {
                    format!("{}{payload}", ip.value)
                } else {
                    payload.to_string()
                };
                return v
                    .is_ascii()
                    .then(|| inject(req, ip, &v.replace('%', "%25")));
            }
            IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(NameSite::Multipart)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => {}
        }
    }
    let v = if append {
        format!("{}{payload}", ip.value)
    } else {
        payload.to_string()
    };
    v.is_ascii().then(|| inject_payload(req, ip, &v))
}

/// burp.Zm3o.ZK: the payload is also appended to the value when the value
/// is not empty and the point is not a parameter name.
pub fn transformation_appends(ip: &InsertionPoint) -> bool {
    !ip.value.is_empty() && !matches!(ip.kind, IpKind::ParamName(_))
}

/// Suspicious input transformation (reflected), burp.Zeo6 in the audit
/// stage (burp.Zcug registers it for SUSPICIOUS_INPUT_TRANSFORMATION_
/// REFLECTED) with burp.Zppb's issue: the probes of
/// [`run_input_transformation_check`] against the point, one issue per
/// variant found, information, firm (burp.Zwvh.Zm: `new Zrh(type, variant,
/// 0, .., (byte) 2, (byte) 1, ..)`), the probe's exchange as evidence.
/// Burp shares the plain reflection probe with Input returned in response
/// (reflected) (burp.Zw7s); this check sends its own.
pub struct SuspiciousInputTransformation;

impl PointCheck for SuspiciousInputTransformation {
    fn id(&self) -> &'static str {
        "active.suspicious-input-transformation"
    }
    fn issue(&self) -> &'static str {
        "Suspicious input transformation (reflected)"
    }
    /// burp.Zeo6.Zh is only `Zgx0.Zn` (not on the server-side skip list):
    /// every kind.
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        match &ip.kind {
            IpKind::Query
            | IpKind::Body
            | IpKind::Json(_)
            | IpKind::GraphqlArg { .. }
            | IpKind::Multipart { .. }
            | IpKind::MultipartFilename { .. }
            | IpKind::Cookie
            | IpKind::Header
            | IpKind::PathFolder(_)
            | IpKind::PathFilename(_)
            | IpKind::EntireBody
            | IpKind::XmlParam { .. }
            | IpKind::XmlTag { .. }
            | IpKind::XmlAttr { .. }
            | IpKind::ParamName(_)
            | IpKind::Base64 { .. }
            | IpKind::Extension(_) => true,
        }
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        if cx.stopped() {
            return;
        }
        let ip = pt.ip;
        let log: std::cell::RefCell<Vec<(String, ScanEvidence)>> =
            std::cell::RefCell::new(Vec::new());
        let send = |payload: &str, append: bool| -> Option<Vec<u8>> {
            if cx.stopped() {
                return None;
            }
            let req = transformation_request(&cx.req, ip, payload, append)?;
            let resp = cx.send(req.as_bytes());
            log.borrow_mut().push((
                payload.to_string(),
                ScanEvidence::new(req.as_bytes(), resp.as_deref()),
            ));
            resp
        };
        let hits = run_input_transformation_check(
            transformation_appends(ip),
            webprobe_support::util::rnd_id,
            send,
        );
        let log = log.into_inner();
        let issues: Vec<ScanIssue> = hits
            .into_iter()
            .map(|h| {
                let mut i = mk(
                    "info",
                    self.issue(),
                    &cx.entry,
                    transformation_detail(
                        h.variant,
                        &ip.describe_bold(),
                        &ip.describe_short(false),
                        None,
                        &h.payload,
                        &h.reflection,
                    ),
                );
                i.confidence = "Firm".into();
                let ev = log.iter().rev().find(|(p, _)| *p == h.payload);
                i.with_evidence(ev.map(|(_, e)| e.clone()).into_iter().collect())
            })
            .collect();
        cx.report(issues);
        cx.progress();
    }
}

/// S-04: the reflected variant of the static JavaScript analysis (research
/// §3, burp "buildConfirmDirectDomReflectionsStage"). A unique value is
/// submitted at the insertion point; when it comes back inside the page's
/// JavaScript as a string, the scripts of that response are analysed with
/// that string as the only source. A flow from it to a sink is the
/// family's "(reflected DOM-based)" issue. Nothing is executed. Runs only
/// with "Use static JavaScript analysis" on.
pub struct StaticJsReflected;

impl PointCheck for StaticJsReflected {
    fn id(&self) -> &'static str {
        "active.static-js-reflected"
    }
    fn issue(&self) -> &'static str {
        "Cross-site scripting (reflected DOM-based)"
    }
    fn applies_to(&self, _ip: &InsertionPoint) -> bool {
        true
    }
    fn server_side(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let (on, budget) = {
            let slot = crate::scan_config::run_config(&cx.shared);
            let config = slot.lock();
            (config.static_js, config.static_js_budget())
        };
        if !on || budget.is_zero() || cx.stopped() {
            return;
        }
        let ip = pt.ip;
        // Letters and digits only: it survives every encoding unchanged and
        // reads the same as a JavaScript string body.
        let payload = format!("wp{}", util::rnd_id(12));
        let rec = Recorder::default();
        let request = inject_payload(&cx.req, ip, &payload);
        let Some(response) = rec.send(cx, &payload, request.as_bytes()) else {
            return;
        };
        cx.progress();
        if util::find_sub(&response, payload.as_bytes()).is_none() {
            return;
        }
        // With the page's external scripts the scan has seen: the value
        // is often handed to a function of a script file.
        let page_url = webprobe_scan_state::passive_state::url_of(&cx.entry).unwrap_or_default();
        let found = webprobe_js_static::js_static::report::analyse_reflected_page(
            &response,
            &payload,
            &mut cx.shared.passive().scripts_of(&page_url),
            budget,
        );
        let issues: Vec<ScanIssue> = found
            .into_iter()
            .map(|f| {
                let mut issue = mk_point(&f.name, f.sev, f.confidence, &cx.entry, ip, f.detail)
                    .with_evidence(evidence([rec.last(&payload)]));
                issue.ident = f.ident;
                issue
            })
            .collect();
        if !issues.is_empty() {
            cx.report(issues);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// #1837: every token point asks for the host's keys, so a response is
    /// read for them once.
    #[test]
    fn the_history_is_read_for_keys_once() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, |_, _, _| {
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
        });
        let shared = crate::net::Shared::in_memory();
        let cx = super::super::timing_gate_tests::ctx(&shared, port);
        let jwks = |n: &str| {
            let body = format!(r#"{{"keys":[{{"kty":"RSA","n":"{n}","e":"AQAB"}}]}}"#);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            Some((head + &body).into_bytes().into())
        };
        let row = |id, n| crate::net::HistEntry {
            id,
            resp_raw: jwks(n),
            ..cx.entry.clone()
        };
        let parts = ["eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiJhIn0", "c2lnbmF0dXJl"];
        let token = webprobe_support::jwt::Jwt::parse(&parts.join(".")).unwrap();
        let keys = || jwt_public_keys(&cx, &token);

        shared.history.push(row(1, "aaaa"));
        shared.history.push(crate::net::HistEntry {
            host: "other.test".into(),
            ..row(2, "bbbb")
        });
        let first = keys();
        assert_eq!(first.len(), 1);
        // One already read is not read again; a new one is, and comes first.
        shared.history.update(1, |e| e.resp_raw = jwks("cccc"));
        assert_eq!(keys(), first);
        shared.history.push(row(3, "dddd"));
        let both = keys();
        assert_eq!((both.len(), &both[1..]), (2, &first[..]));
        // Older rows went: what they said stays known.
        shared.history.clear();
        assert_eq!(keys(), both);
    }

    /// #1837: a stop, or a request without an answer, is not remembered as
    /// "this host has no keys".
    #[test]
    fn keys_that_could_not_be_fetched_are_asked_for_again() {
        let up = Arc::new(AtomicBool::new(false));
        let serving = up.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = super::super::tests::lab_serve(listener, move |_, path, _| {
            if !serving.load(Ordering::SeqCst) {
                return String::new();
            }
            let (status, body) = if path == "/.well-known/jwks.json" {
                (
                    "200 OK",
                    r#"{"keys":[{"kty":"RSA","n":"abcd","e":"AQAB"}]}"#,
                )
            } else {
                ("404 Not Found", "")
            };
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let shared = crate::net::Shared::in_memory();
        let cx = super::super::timing_gate_tests::ctx(&shared, port);
        // Put together here: a whole token in the source reads as a leaked one.
        let parts = ["eyJhbGciOiJSUzI1NiJ9", "eyJzdWIiOiJhIn0", "c2lnbmF0dXJl"];
        let token = webprobe_support::jwt::Jwt::parse(&parts.join(".")).unwrap();
        // The host gives no answer, then the scan is stopped.
        assert!(jwt_public_keys(&cx, &token).is_empty());
        up.store(true, Ordering::SeqCst);
        shared.scan.run().stop.store(true, Ordering::SeqCst);
        assert!(jwt_public_keys(&cx, &token).is_empty());
        shared.scan.run().stop.store(false, Ordering::SeqCst);
        assert_eq!(jwt_public_keys(&cx, &token).len(), 1);
        // Once known they are kept.
        up.store(false, Ordering::SeqCst);
        assert_eq!(jwt_public_keys(&cx, &token).len(), 1);
    }

    #[test]
    fn a_shells_complaint_about_an_open_quote_is_known() {
        for error in [
            "sh: 1: Syntax error: Unterminated quoted string",
            "bash: -c: line 1: unexpected EOF while looking for matching `''",
            "zsh:1: unmatched '",
            "The string is missing the terminator: '.",
        ] {
            assert!(shell_quote_error_in(error.as_bytes(), b"ok"), "{error}");
            assert!(!shell_quote_error_in(error.as_bytes(), error.as_bytes()));
        }
        let sql = b"unterminated quoted string at or near \"'\"";
        assert!(!shell_quote_error_in(sql, b"ok"), "PostgreSQL's message");
    }

    #[test]
    fn xpath_errors_of_php_and_libxml2_are_known() {
        for (error, api) in [
            (
                "Warning: SimpleXMLElement::xpath(): Invalid predicate in",
                3,
            ),
            (
                "Warning: DOMXPath::query(): Invalid expression in /srv/a.php",
                3,
            ),
            ("lxml.etree.XPathEvalError: Invalid predicate", 4),
            ("xmlXPathCompOpEval: parameter error", 4),
        ] {
            let found = xpath_error_in(error.as_bytes(), b"<p>ok</p>").map(|(_, api)| api);
            assert_eq!(found, Some(api), "{error}");
            assert!(xpath_error_in(error.as_bytes(), error.as_bytes()).is_none());
        }
    }
}
