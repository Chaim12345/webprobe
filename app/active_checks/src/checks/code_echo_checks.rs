//! Code injection by an evaluated product (WebProbe extra technique for
//! Burp's issue types, run only with "WebProbe extra checks" on).
//!
//! Burp's code injection checks wait for a sleep, which a target that
//! evaluates the value but has no sleep, or caps it, never shows. Here
//! the value is followed by one product of two random numbers written in
//! each language's own way of splicing an expression into a string:
//!
//! - PHP: `'.(A*B).'` (string concatenation);
//! - Perl: `" . print A*B . "`;
//! - Python: `'+str(A*B)+'`;
//! - Ruby: `#{A*B}` (string interpolation);
//! - server-side JavaScript: `${A*B}` (template literal) and `"+(A*B)+"`.
//!
//! A hit needs the product in the answer, absent from the original answer,
//! twice with fresh numbers. `${...}` and `#{...}` are also Expression
//! Language: a target that evaluates both, but not `{{...}}` (a template
//! engine's form), is reported as Expression Language injection, and each
//! of the two alone names its language.

use super::*;

/// (issue, payload templates with `A` and `B` for the two numbers).
const LANGUAGES: &[(&str, &[&str])] = &[
    ("PHP code injection", &["'.(A*B).'", "\".(A*B).\""]),
    // No `;`: a raw semicolon splits or drops a query pair on many stacks.
    ("Perl code injection", &["\" . print A*B . \""]),
    ("Python code injection", &["'+str(A*B)+'"]),
    ("Ruby code injection", &["#{A*B}"]),
    (
        "Server-side JavaScript code injection",
        &["${A*B}", "\"+(A*B)+\""],
    ),
];

/// Two random factors and their product, which neither factor's digits
/// spell by themselves.
fn factors() -> (u64, u64, String) {
    use rand::Rng;
    let mut g = rand::thread_rng();
    let a = g.gen_range(10_000..99_999u64);
    let b = g.gen_range(10_000..99_999u64);
    (a, b, (a * b).to_string())
}

pub struct CodeEvalEcho;

impl PointCheck for CodeEvalEcho {
    fn id(&self) -> &'static str {
        "active.code-eval-echo"
    }
    fn issue(&self) -> &'static str {
        "PHP code injection"
    }
    fn applies_to(&self, ip: &InsertionPoint) -> bool {
        matches!(
            ip.kind,
            IpKind::Query | IpKind::Body | IpKind::Json(_) | IpKind::Cookie | IpKind::Header
        )
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &ScanCtx, _st: &mut ScanState, pt: &mut PointRun) {
        let ip = pt.ip;
        if cx.stopped() || !crate::scan_config::run_extra_checks(&cx.shared) {
            return;
        }
        let rec = Recorder::default();
        // The payload's product shows in the answer, twice with fresh
        // numbers; the key of the first exchange.
        let evaluates = |template: &str| -> Option<String> {
            let mut first = None;
            for _ in 0..2 {
                if cx.stopped() {
                    return None;
                }
                let (a, b, product) = factors();
                if cx.baseline.body.contains(&product) {
                    return None;
                }
                let payload = format!(
                    "{}{}",
                    ip.value,
                    template
                        .replace('A', &a.to_string())
                        .replace('B', &b.to_string())
                );
                let req = inject_payload(&cx.req, ip, &payload);
                let resp = rec.send(cx, &payload, req.as_bytes())?;
                let p = util::parse_http(&resp);
                let body = String::from_utf8_lossy(&resp[p.head_len.min(resp.len())..]);
                if !body.contains(&product) {
                    return None;
                }
                first.get_or_insert(payload);
            }
            first
        };
        let mut found: Vec<(&str, String)> = Vec::new();
        for (issue, templates) in LANGUAGES {
            if !cx.runs(issue) {
                continue;
            }
            if let Some(key) = templates.iter().find_map(|t| evaluates(t)) {
                found.push((issue, key));
            }
        }
        // Both interpolation forms evaluated: Expression Language, not one
        // of these two languages.
        let ruby = found.iter().any(|(i, _)| *i == "Ruby code injection");
        let node_interp = found
            .iter()
            .any(|(i, k)| *i == "Server-side JavaScript code injection" && k.contains("${"));
        if ruby && node_interp {
            let el = found
                .iter()
                .find(|(i, k)| *i == "Server-side JavaScript code injection" && k.contains("${"))
                .map(|(_, k)| k.clone());
            found.retain(|(i, k)| {
                *i != "Ruby code injection"
                    && !(*i == "Server-side JavaScript code injection" && k.contains("${"))
            });
            // A template engine evaluates `{{...}}` too; Java EL does not.
            if let Some(key) = el
                && cx.runs("Expression Language injection")
                && evaluates("{{A*B}}").is_none()
            {
                found.push(("Expression Language injection", key));
            }
        }
        for (issue, key) in found {
            let detail = format!(
                "The {} appears to be evaluated as code: the value <b>{}</b> splices a product of two random numbers into a string the way this language does, and the answer held the product, twice with different numbers. The original answer did not.",
                ip.describe_short(false),
                util::html_encode(&key)
            );
            cx.report(vec![
                mk_point(issue, "high", "Firm", &cx.entry, ip, detail)
                    .with_evidence(evidence([rec.last(&key)])),
            ]);
        }
        cx.progress();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn templates_carry_both_factors() {
        for (_, templates) in super::LANGUAGES {
            for t in *templates {
                assert!(t.contains('A') && t.contains('B'), "{t}");
            }
        }
        let (a, b, p) = super::factors();
        assert_eq!(p, (a * b).to_string());
    }
}
