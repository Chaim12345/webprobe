use super::*;

// ---------------------------------------------------------------- interface

/// An active check that runs once per insertion point.
pub trait PointCheck: Sync {
    /// Stable identifier (exports, tests, future per-check settings).
    /// Check metadata: no runtime reader yet, only the registry tests.
    fn id(&self) -> &'static str;
    /// The issue it reports: Burp's KnowledgeBase name where the check is a
    /// Burp port, otherwise WebProbe's own wording (some WebProbe issues add
    /// the parameter name to it).
    fn issue(&self) -> &'static str;
    /// The registration record every check kind exposes (AR-10 / F14).
    /// Active checks pick severity and confidence per finding, so the record
    /// carries the identity only.
    fn meta(&self) -> CheckMeta {
        CheckMeta::identified(self.id(), self.issue())
    }
    /// The insertion-point kinds it applies to: the point-type rules of the
    /// Burp check's applicability test (`Zuit.Zh`). Every implementation
    /// matches every kind explicitly, so a new kind needs a decision.
    fn applies_to(&self, ip: &InsertionPoint) -> bool;
    /// Whether the check is a server-side injection check, which Burp skips
    /// on the skip_server_side_injection_for_parameters list (its `Zh`
    /// calls `Zgx0.Zr`; [`InsertionPoint::skips_server_side`]).
    fn server_side(&self) -> bool;
    /// Audit one insertion point. Reports through `cx.report`.
    fn run(&self, cx: &ScanCtx, st: &mut ScanState, pt: &mut PointRun);
}

/// How often a request-level check runs. Check metadata: the once-per-host
/// bookkeeping itself stays inside those checks (`ScanDedup::openapi_hosts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Once per audited request.
    Request,
    /// Once per host (and scan run, see `ScanDedup`).
    Host,
}

/// An active check that runs once per request (or per host), after the
/// insertion-point checks.
pub trait RequestCheck: Sync {
    /// As [`PointCheck::id`].
    fn id(&self) -> &'static str;
    /// As [`PointCheck::issue`].
    fn issue(&self) -> &'static str;
    /// As [`PointCheck::meta`].
    fn meta(&self) -> CheckMeta {
        CheckMeta::identified(self.id(), self.issue())
    }
    fn scope(&self) -> Scope;
    /// Checks in the same group share one stop gate: the group runs when the
    /// scan was not stopped as its first member was reached, and every member
    /// then runs (a member may still look at the stop flag itself). Checks
    /// without a group test the stop flag in `run`.
    fn group(&self) -> Option<&'static str> {
        None
    }
    /// May read already-proven cached DOM outcomes after stop; must not
    /// initialize probes or send requests in that mode.
    fn consumes_cached_dom_after_stop(&self) -> bool {
        false
    }
    /// Runs on its own thread from the start of the audit, beside every
    /// other phase, instead of in the request phase ([`run_beside_checks`]).
    /// For a check that waits a long time on its own connection, as Burp's
    /// client-side desync pause pass does while the rest of its audit goes on.
    fn beside(&self) -> bool {
        false
    }
    fn run(&self, cx: &ScanCtx);
}

/// Insertion-point checks, in run order.
pub static POINT_CHECKS: &[&dyn PointCheck] = &[
    &LightProbes,
    &ExternalInteraction,
    &OsCommandInjection,
    &OsCommandTimeInjection,
    &PathTraversal,
    &LinkManipulation,
    &CssInjectionReflected,
    &HppReflected,
    &FormActionHijacking,
    &FilePathManipulation,
    &SsiInjection,
    &TemplateInjection,
    &ReflectedXss,
    &ClientTemplateInjection,
    &PhpCodeInjection,
    &InputReflected,
    &SuspiciousInputTransformation,
    &HeaderInjection,
    &OpenRedirect,
    &SqlErrorInjection,
    &SqlBooleanInjection,
    &SqlTimeInjection,
    &CodeInjectionTime,
    &ServerSideJsInjection,
    &XmlInjectionOob,
    &XmlInjectionError,
    &LdapInjection,
    &SmtpHeaderInjection,
    &StoredEcho,
    &JwtAttacks,
    &ExpressionLanguageInjection,
    &XPathInjection,
    // S-04: last, so no existing check changes its place in the order.
    &StaticJsReflected,
    // WebProbe extra (no Burp issue type): after every Burp check.
    &WeakCryptoOfInput,
    &NoSqlInjection,
    &DeserializationProbe,
    &ServerSideParameterPollution,
    &LlmPromptInjection,
    &CodeEvalEcho,
    &JsonMarkupXss,
    &SsrfInBand,
];

/// Request-level and host-level checks, in run order.
pub static REQUEST_CHECKS: &[&dyn RequestCheck] = &[
    &DomXss,
    &DomJsInjection,
    &DomOpenRedirection,
    &DomCookieManipulation,
    &DomDataManipulation,
    &DomLinkManipulation,
    &DomWebSocketPoisoning,
    &DomDos,
    &DomAjaxHeader,
    &DomStorageManipulation,
    &DomWebMessage,
    &DomJsonInjection,
    &DomLocalFilePath,
    &DomXpathInjection,
    &DomDocumentDomain,
    &DomPrototypePollution,
    &Cors,
    &PathRelativeStyleSheet,
    &TraceEnabled,
    &RobotsTxt,
    &React2Shell,
    &TlsCertificate,
    &OpenApiDefinition,
    &CrossDomainPolicy {
        kind: webprobe_analysis::burp_checks::CrossDomainKind::Flash,
    },
    &CrossDomainPolicy {
        kind: webprobe_analysis::burp_checks::CrossDomainKind::Silverlight,
    },
    &CollaboratorEverywhere,
    &ServerTrace,
    &ServerOptions,
    &HeaderManipulation,
    &XxeFileRead,
    &XmlEntityExpansion,
    &CsrfTokenNotEnforced,
    &HttpPutEnabled,
    &AspNetTracing,
    &AspNetDebugging,
    &HiddenHttp2,
    &RequestSmugglingTimeout,
    &JwkSetDisclosed,
    &GraphqlIntrospection,
    &GraphqlSuggestions,
    &GraphqlContentType,
    &SpoofableClientIp,
    &BrokenAccessControl,
    &HeaderDependent { user_agent: false },
    &HeaderDependent { user_agent: true },
    &BackupFile,
    &GraphqlEndpointDiscovered,
    &cache::WebCachePoisoning,
    &cache::UnkeyedInputPoisoning,
    &cache::WebCacheDeception,
    // #1419: last, so no existing check changes its place in the order.
    &ClientSideDesync,
    // #1318: a WebProbe extra (Burp has no gRPC insertion points).
    &GrpcSqlInjection,
    // WebProbe extra (no Burp issue type).
    &HostHeaderInjection,
    &SpoofedIpAccessBypass,
    &UsernameEnumeration,
    &JwtHandling,
    &ClientIpHeaderShown,
    &OAuthAuthorization,
    &PasswordResetRequest,
    &PasswordResetFlow,
    &SessionManagement,
    &InsecureDirectObjectReference,
    &ForgedClientState,
    &ServerSidePrototypePollution,
    &RaceCondition,
    &GraphqlBatching,
    &GraphqlDepth,
    &GraphqlDebug,
    &CrossSiteWebSocketHijacking,
    &AuthAttemptsNotRateLimited,
    &MassAssignment,
    &UploadedFile,
    &DeprecatedTlsProtocol,
    &ApiAuthNotEnforced,
    &OldApiVersion,
    // WebProbe extra: client-side template injection via the fragment
    // (rides the shared DOM probe; no request of its own). Last, so no
    // existing check changes its place in the order.
    &DomTemplateInjection,
    // WebProbe extra: probes for named server vulnerabilities, appended
    // for the same reason.
    &Shellshock,
    &Log4Shell,
    &StrutsContentType,
];

/// Whether `check` audits `ip` under `config`: the point type suits it,
/// it is switched on, and a server-side check leaves the points on Burp's
/// skip_server_side_injection_for_parameters list alone.
pub fn check_applies(
    check: &dyn PointCheck,
    ip: &InsertionPoint,
    config: &crate::scan_config::ScanConfig,
) -> bool {
    check.applies_to(ip)
        && config.check_enabled(check.id())
        && !(check.server_side() && config.skips_server_side(ip))
}
