//! WebProbe's own: a template expression that is stored in one request and
//! evaluated on the page that another request asks for.

use super::*;

/// The two factors and what an engine prints for their product.
struct Sum {
    a: u32,
    b: u32,
}

impl Sum {
    fn new() -> Self {
        use rand::Rng;
        let mut g = rand::thread_rng();
        // Ten or more digits do not turn up on a page by chance, and are few
        // enough for every engine to count exactly.
        Sum {
            a: g.gen_range(100_000..1_000_000),
            b: g.gen_range(100_000..1_000_000),
        }
    }

    fn product(&self) -> String {
        (u64::from(self.a) * u64::from(self.b)).to_string()
    }

    /// Whether `body` shows the product, with any mark between the thousands.
    fn is_in(&self, body: &str) -> bool {
        let product = self.product();
        if body.contains(&product) {
            return true;
        }
        let first = product.len() % 3;
        let mut groups: Vec<&str> = Vec::new();
        if first > 0 {
            groups.push(&product[..first]);
        }
        groups.extend(
            (first..product.len())
                .step_by(3)
                .map(|i| &product[i..i + 3]),
        );
        [",", ".", " ", "\u{a0}", "\u{202f}", "'", "&nbsp;"]
            .iter()
            .any(|mark| body.contains(&groups.join(mark)))
    }
}

/// How the engines mark an expression, around the calculation.
const MARKS: [(&str, &str); 7] = [
    ("{{", "}}"),
    ("${", "}"),
    ("#{", "}"),
    ("<%= ", " %>"),
    ("%{", "}"),
    ("{", "}"),
    ("@(", ")"),
];

/// Server-side template injection through a stored value. The expression is
/// the whole value: an application that looks for one at the start, or takes
/// the text between fixed positions, evaluates nothing when letters stand
/// before it. Reported when two products of random numbers are on the page.
pub struct TemplateInjectionStored;

impl StoredCheck for TemplateInjectionStored {
    fn id(&self) -> &'static str {
        "active.server-side-template-injection-stored"
    }
    fn issue(&self) -> &'static str {
        "Server-side template injection"
    }
    fn applies_to(&self, _ip: &InsertionPoint) -> bool {
        true
    }
    fn server_side(&self) -> bool {
        true
    }
    fn run(&self, cx: &PairCtx) {
        let pair = &cx.pair;
        let ip = &pair.point;
        // A form that leads on to the page with its value: that page comes
        // with the answer to the request that stores it.
        let leads_there = pair.retrieval.req == pair.item.req;
        if !crate::scan_config::run_extra_checks(&cx.shared)
            || !(leads_there || cx.retrieval_is_safe())
        {
            return;
        }
        let show = |payload: &str| -> Option<(String, Vec<ScanEvidence>)> {
            if cx.stopped() {
                return None;
            }
            let injected = inject_payload(&pair.item.req, ip, payload);
            let mut chain = cx.send_following(&pair.item, &injected);
            let (req, mut resp) = chain.pop()?;
            let mut exchanges = vec![cx.record_exchange(req.as_bytes(), resp.as_deref())?];
            if leads_there {
                // Without a redirect the value is only reflected.
                let (req, resp) = chain.first()?;
                exchanges.insert(0, cx.record_exchange(req.as_bytes(), resp.as_deref())?);
            } else {
                if cx.stopped() {
                    return None;
                }
                let (req, shown) = cx
                    .send_following(&pair.retrieval, &pair.retrieval.req)
                    .into_iter()
                    .next()?;
                exchanges.push(cx.record_exchange(req.as_bytes(), shown.as_deref())?);
                resp = shown;
            }
            let page = resp?;
            let head = util::parse_http(&page).head_len.min(page.len());
            let body = String::from_utf8_lossy(&page[head..]).into_owned();
            Some((body, exchanges))
        };
        for (open, close) in MARKS {
            let sums = [Sum::new(), Sum::new()];
            let payload = |s: &Sum| format!("{open}{}*{}{close}", s.a, s.b);
            let mut evidence: Vec<ScanEvidence> = Vec::new();
            let evaluated = sums.iter().all(|s| {
                show(&payload(s)).is_some_and(|(body, exchanges)| {
                    evidence.extend(exchanges);
                    s.is_in(&body)
                })
            });
            if evaluated {
                cx.report(vec![
                    mk_point(
                        self.issue(),
                        "high",
                        "Firm",
                        &pair.item.entry,
                        ip,
                        format!(
                            "The expression {:?}, submitted in the {} in a previous request, was stored and evaluated by the server: the response to the later request {:?} ({}) shows {}. A second expression with other numbers was evaluated too.",
                            payload(&sums[0]),
                            ip.describe_short(false),
                            pair.retrieval.req.lines().next().unwrap_or(""),
                            pair.retrieval.url(),
                            sums[0].product(),
                        ),
                    )
                    .with_evidence(evidence),
                ]);
                break;
            }
        }
        cx.progress();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_product_is_found_with_or_without_marks_between_the_thousands() {
        let s = Sum {
            a: 123_456,
            b: 654_321,
        };
        assert_eq!(s.product(), "80779853376");
        assert!(s.is_in("<b>80779853376</b>"));
        assert!(s.is_in("80,779,853,376"));
        assert!(s.is_in("80\u{a0}779\u{a0}853\u{a0}376"));
        assert!(!s.is_in("123456*654321"));
    }
}
