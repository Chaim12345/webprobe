// Split from scan.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

pub const SSI_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// burp.Zcub.Zy: Caesar shift of the first `len` alphabet chars of `s` by
/// `shift` over the 36-char alphabet.
pub fn ssi_shift(s: &str, shift: usize, len: usize) -> String {
    s.chars()
        .filter_map(|c| SSI_ALPHABET.iter().position(|&a| a == c as u8))
        .take(len)
        .map(|i| SSI_ALPHABET[(i + shift) % SSI_ALPHABET.len()] as char)
        .collect()
}

/// burp.Zxvd.Zu: the SSI echo-based payload. id1/value1 shift by 14/13,
/// id2/value2 by 16/15 (burp.Zcub.Zs). Returns (payload, expected echo).
pub fn ssi_payload(token: &str) -> (String, String) {
    let (id1, v1) = (ssi_shift(token, 14, 10), ssi_shift(token, 13, 10));
    let (id2, v2) = (ssi_shift(token, 16, 10), ssi_shift(token, 15, 10));
    let payload = format!(
        "<!--#set var=\"{id1}\" value=\"{v1}\"--><!--#set var=\"{id2}\" value=\"{v2}\"--><!--#echo var=\"{id1}\"--><!--#echo var=\"{id2}\"-->"
    );
    (payload, format!("{v1}{v2}"))
}

pub struct SsiHit {
    pub payload: String,
}

/// burp.Zexx echo-based SSI: a server that processes SSI emits value1value2
/// as bare text, which the reflected payload never shows contiguously. So a
/// page that also shows the value as it was sent, in its search field say,
/// is judged as any other (#1830).
pub fn run_ssi_check<F: FnMut(&str) -> Option<String>>(value: &str, mut send: F) -> Option<SsiHit> {
    let token: String = {
        use rand::Rng;
        let mut g = rand::thread_rng();
        (0..10)
            .map(|_| SSI_ALPHABET[g.gen_range(0..26)] as char)
            .collect()
    };
    let (payload, expected) = ssi_payload(&token);
    let body = send(&format!("{value}{payload}"))?;
    body.contains(&expected).then_some(SsiHit { payload })
}

/// A template-injection probe ported from one burp.Znq echo-based detector:
/// `make` builds `<prefix>EXPR<suffix>`, `expected` is the string a vulnerable
/// engine renders between the same prefix and suffix. The literal payload is
/// never equal to `expected` (comment-split or arithmetic), so a plain echo
/// does not match. burp.Ziog(payload, expected).
pub struct SstiProbe {
    pub engine: &'static str,
    pub payload: String,
    pub expected: Vec<String>,
}

/// What may stand between the thousands of a number an engine prints:
/// FreeMarker writes 56,088 by default, other locales write it in their way.
const THOUSANDS: [&str; 10] = [
    "", ",", ".", " ", "\u{a0}", "\u{202f}", "'", "\u{2019}", "&nbsp;", "&#39;",
];

/// The products between `prefix` and `suffix` as an engine may print them.
/// Each product has five or six digits, so one separator at most.
fn printed(prefix: &str, products: &[u32], suffix: &str) -> Vec<String> {
    THOUSANDS
        .iter()
        .map(|sep| {
            let numbers: String = products
                .iter()
                .map(|n| format!("{}{sep}{:03}", n / 1000, n % 1000))
                .collect();
            format!("{prefix}{numbers}{suffix}")
        })
        .collect()
}

/// WebProbe's probe for the engine Burp's list has no form for: Razor.
pub fn ssti_extra_probes(prefix: &str, suffix: &str) -> Vec<SstiProbe> {
    use rand::Rng;
    let mut g = rand::thread_rng();
    let (a, b): (u32, u32) = (g.gen_range(100..1000), g.gen_range(100..1000));
    vec![SstiProbe {
        engine: "Razor @()",
        payload: format!("{prefix}@({a}*{b}){suffix}"),
        expected: printed(prefix, &[a * b], suffix),
    }]
}

/// One request that tells whether the probes, one request each, can show
/// anything at a point: the arithmetic forms together after marker letters.
/// A template prints the text around an expression with its result, so a
/// page that shows neither the marker nor the product will not show the
/// result of a single probe. An engine that stops at a form of another
/// language answers with an error, which is a reason to go on.
pub struct SstiGate {
    pub payload: String,
    shown: Vec<String>,
}

impl SstiGate {
    pub fn new() -> Self {
        use rand::Rng;
        let mut g = rand::thread_rng();
        let marker: String = (0..8)
            .map(|_| (b'a' + g.gen_range(0..26)) as char)
            .collect();
        let (a, b): (u32, u32) = (g.gen_range(100..1000), g.gen_range(100..1000));
        let m = format!("{a}*{b}");
        let mut shown = printed("", &[a * b], "");
        shown.push(marker.clone());
        SstiGate {
            payload: format!("{marker}${{{m}}}{{{{{m}}}}}#{{{m}}}%{{{m}}}[[{m}]]<%= {m} %>@({m})"),
            shown,
        }
    }

    /// Whether the probes are worth sending after this answer.
    pub fn opens(&self, base_status: u16, status: u16, body: &str) -> bool {
        status != base_status || self.shown.iter().any(|s| body.contains(s))
    }
}

impl Default for SstiGate {
    fn default() -> Self {
        Self::new()
    }
}

/// burp.Znq echo-based detectors (Zsl3, Zhuy, Zieh, Zgok, Zpk0, Zbrp, Ziyq,
/// Zxpo arithmetic; Zp1w, Zpjg, Zi1a identity). Random prefix/suffix and
/// factors per Zg_o.ZP/Zu, so a literal reflection cannot collide.
pub fn ssti_probes(prefix: &str, suffix: &str) -> Vec<SstiProbe> {
    use rand::Rng;
    let mut g = rand::thread_rng();
    let n = |g: &mut rand::rngs::ThreadRng| g.gen_range(100..1000u32);
    let (a, b, c, d) = (n(&mut g), n(&mut g), n(&mut g), n(&mut g));
    let p = |engine: &'static str, payload: String, expected: Vec<String>| SstiProbe {
        engine,
        payload,
        expected,
    };
    vec![
        p(
            "Freemarker/EL ${}",
            format!("{prefix}${{{a}*{b}}}{suffix}"),
            printed(prefix, &[a * b], suffix),
        ),
        p(
            "Jinja/Twig {{}}",
            format!("{prefix}{{{{{a}*{b}}}}}{suffix}"),
            printed(prefix, &[a * b], suffix),
        ),
        p(
            "Spring/Thymeleaf #{}",
            format!("{prefix}#{{{a}*{b}}}{suffix}"),
            printed(prefix, &[a * b], suffix),
        ),
        p(
            "Struts/OGNL %{}",
            format!("{prefix}%{{{a}*{b}}}{suffix}"),
            printed(prefix, &[a * b], suffix),
        ),
        p(
            "Angular/other [[]]",
            format!("{prefix}[[{a}*{b}]]{suffix}"),
            printed(prefix, &[a * b], suffix),
        ),
        p(
            "Smarty {}",
            format!("{prefix}{{{a}*{b}}}{{*commentedout*}}{{{c}*{d}}}{suffix}"),
            printed(prefix, &[a * b, c * d], suffix),
        ),
        p(
            "Twig {{*'*'}}",
            format!("{prefix}{{{{{a}*'{b}'}}}}{{#commentedout#}}{{{{{c}*{d}}}}}{suffix}"),
            [
                printed(prefix, &[c * d], suffix),
                printed(prefix, &[a * b, c * d], suffix),
            ]
            .concat(),
        ),
        p(
            "ERB/EJS/JSP <%= %>",
            format!("{prefix}<%= {a}*{b} %>{suffix}"),
            printed(prefix, &[a * b], suffix),
        ),
        // Velocity needs a statement to do arithmetic.
        p(
            "Velocity #set",
            format!("#set($wp={a}*{b}){prefix}${{wp}}{suffix}"),
            printed(prefix, &[a * b], suffix),
        ),
        // Django has a filter for sums and no arithmetic.
        p(
            "Django {{|add}}",
            format!("{prefix}{{{{{a}|add:{b}}}}}{suffix}"),
            vec![format!("{prefix}{}{suffix}", a + b)],
        ),
        // Thymeleaf evaluates what is between double underscores first,
        // also where it does not evaluate the expression itself.
        p(
            "Thymeleaf __${}__",
            format!("{prefix}__${{{a}*{b}}}__{suffix}"),
            printed(prefix, &[a * b], suffix),
        ),
        p(
            "EL ${''.class}",
            format!("{prefix}${{''.class}}{suffix}"),
            vec![format!("{prefix}class java.lang.String{suffix}")],
        ),
        p(
            "EL ${os.arch}",
            format!("{prefix}${{os.arch}}{suffix}"),
            vec![
                format!("{prefix}amd64{suffix}"),
                format!("{prefix}x86_64{suffix}"),
            ],
        ),
        p(
            "EL ${file.separator}",
            format!("{prefix}${{file.separator}}{suffix}"),
            vec![format!("{prefix}/{suffix}"), format!("{prefix}\\{suffix}")],
        ),
    ]
}

pub struct SstiHit {
    pub engine: &'static str,
    pub payload: String,
}

/// burp.Zi6p echo-based template/code injection: for each detector, send
/// `<prefix>EXPR<suffix>` and report when the rendered `expected` appears in
/// the response. The payload never contains it, so an echo is no match, and a
/// page that shows the value both ways is reported (#1830). With `extra`,
/// [`ssti_extra_probes`] too.
pub fn run_ssti_check<F: FnMut(&str) -> Option<String>>(
    value: &str,
    extra: bool,
    mut send: F,
) -> Option<SstiHit> {
    use rand::Rng;
    let mut g = rand::thread_rng();
    let rnd = |g: &mut rand::rngs::ThreadRng| {
        (0..5)
            .map(|_| (b'a' + g.gen_range(0..26)) as char)
            .collect::<String>()
    };
    let (prefix, suffix) = (rnd(&mut g), rnd(&mut g));
    let mut probes = ssti_probes(&prefix, &suffix);
    if extra {
        probes.extend(ssti_extra_probes(&prefix, &suffix));
    }
    for probe in probes {
        let Some(body) = send(&format!("{value}{}", probe.payload)) else {
            continue;
        };
        if probe.expected.iter().any(|e| body.contains(e)) {
            return Some(SstiHit {
                engine: probe.engine,
                payload: probe.payload,
            });
        }
    }
    None
}

/// Which processor a conditional or comment probe showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncludeKind {
    /// Server-side includes: an `#if expr` picked the branch its condition
    /// chose, true and then false.
    SsiConditional,
    /// Edge-side includes: a `<!--esi ...-->` comment was unwrapped.
    EsiComment,
}

/// WebProbe's probes for processors the echo payload does not reach. `rnd`
/// returns fresh lowercase tokens. Each needs the literal payload to be
/// gone from the answer, so a plain reflection never matches.
pub fn run_include_probes<F: FnMut(&str) -> Option<String>>(
    value: &str,
    rnd: &mut dyn FnMut() -> String,
    mut send: F,
) -> Option<(IncludeKind, Vec<String>)> {
    // SSI conditional: the true condition shows only its branch, the false
    // one only the other.
    let (a, b, yes, no) = (rnd(), rnd(), rnd(), rnd());
    let cond = |l: &str, r: &str| {
        format!("<!--#if expr=\"'{l}' = '{r}'\" -->{yes}<!--#else-->{no}<!--#endif-->")
    };
    let p_true = cond(&a, &a);
    let body = send(&format!("{value}{p_true}"))?;
    if body.contains(&yes) && !body.contains(&no) && !body.contains("#if expr") {
        let p_false = cond(&a, &b);
        let body = send(&format!("{value}{p_false}"))?;
        if body.contains(&no) && !body.contains(&yes) && !body.contains("#if expr") {
            return Some((IncludeKind::SsiConditional, vec![p_true, p_false]));
        }
    }
    // ESI comment: an ESI processor unwraps `<!--esi X-->` to X, so the
    // three tokens come back joined; a filter that drops comments loses X.
    let (t1, t2, t3) = (rnd(), rnd(), rnd());
    let p = format!("{t1}<!--esi{t2}-->{t3}");
    let body = send(&format!("{value}{p}"))?;
    if body.contains(&format!("{t1}{t2}{t3}")) && !body.contains("<!--esi") {
        // Once more with fresh tokens.
        let (u1, u2, u3) = (rnd(), rnd(), rnd());
        let q = format!("{u1}<!--esi{u2}-->{u3}");
        let body = send(&format!("{value}{q}"))?;
        if body.contains(&format!("{u1}{u2}{u3}")) && !body.contains("<!--esi") {
            return Some((IncludeKind::EsiComment, vec![p, q]));
        }
    }
    None
}

#[cfg(test)]
mod include_probe_tests {
    use super::*;

    fn tokens() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("tok{n}x")
        }
    }

    /// The BurpSy-style fixtures: an `#if expr` evaluator, an ESI comment
    /// unwrapper, a comment stripper and a plain reflection.
    fn ssi(v: &str) -> String {
        let re = regex::Regex::new(
            r#"(?s)<!--#if expr="([^"]*)" -->(.*?)<!--#else-->(.*?)<!--#endif-->"#,
        )
        .unwrap();
        re.replace_all(v, |c: &regex::Captures| {
            let (l, r) = c[1].split_once('=').unwrap();
            if l.trim() == r.trim() {
                c[2].to_string()
            } else {
                c[3].to_string()
            }
        })
        .into_owned()
    }
    fn esi(v: &str) -> String {
        regex::Regex::new(r"(?s)<!--esi(.*?)-->")
            .unwrap()
            .replace_all(v, "$1")
            .into_owned()
    }
    fn strip(v: &str) -> String {
        regex::Regex::new(r"(?s)<!--.*?-->")
            .unwrap()
            .replace_all(v, "")
            .into_owned()
    }

    #[test]
    fn each_processor_is_told_apart_from_reflection() {
        let run = |f: fn(&str) -> String| {
            run_include_probes("seed", &mut tokens(), |p| Some(f(p))).map(|h| h.0)
        };
        assert_eq!(run(ssi), Some(IncludeKind::SsiConditional));
        assert_eq!(run(esi), Some(IncludeKind::EsiComment));
        assert_eq!(run(strip), None);
        assert_eq!(run(|v| v.to_string()), None);
        assert_eq!(run(webprobe_support::util::html_encode), None);
    }
}

#[cfg(test)]
mod ssti_tests {
    use super::*;

    /// What an engine that evaluates `open` A*B `close` makes of `text`,
    /// with `print` for its number format.
    fn render(text: &str, open: &str, close: &str, print: fn(u32) -> String) -> String {
        let re = regex::Regex::new(&format!(
            r"{}(\d+)\*(\d+){}",
            regex::escape(open),
            regex::escape(close)
        ))
        .unwrap();
        re.replace_all(text, |c: &regex::Captures| {
            print(c[1].parse::<u32>().unwrap() * c[2].parse::<u32>().unwrap())
        })
        .into_owned()
    }

    fn found(extra: bool, page: impl Fn(&str) -> String) -> Option<&'static str> {
        run_ssti_check("q", extra, |p| Some(page(p))).map(|hit| hit.engine)
    }

    /// #1830: a search page shows the value in its field as it was sent and
    /// in its heading as the template made it.
    #[test]
    fn a_page_that_echoes_and_evaluates_is_reported() {
        let page = |p: &str| {
            let heading = render(p, "{{", "}}", |n| n.to_string());
            format!("<input value=\"{p}\"><h1>Results for {heading}</h1>")
        };
        assert_eq!(found(false, page), Some("Jinja/Twig {{}}"));
        assert_eq!(found(true, |p| format!("<input value=\"{p}\">{p}")), None);
        // The same for server-side includes.
        let includes = |p: &str| {
            let values: Vec<&str> = p
                .split("value=\"")
                .skip(1)
                .filter_map(|v| v.split('"').next())
                .collect();
            Some(format!("<input value='{p}'>{}", values.concat()))
        };
        assert!(run_ssi_check("q", includes).is_some());
    }

    #[test]
    fn a_number_printed_with_a_thousands_separator_is_read() {
        for (open, close) in [("${", "}"), ("{{", "}}")] {
            let comma = |n: u32| format!("{},{:03}", n / 1000, n % 1000);
            let narrow = |n: u32| format!("{}\u{202f}{:03}", n / 1000, n % 1000);
            assert!(found(false, |p| render(p, open, close, comma)).is_some());
            assert!(found(false, |p| render(p, open, close, narrow)).is_some());
        }
    }

    #[test]
    fn each_language_is_found_by_its_own_form() {
        let erb = |p: &str| render(p, "<%= ", " %>", |n| n.to_string());
        assert_eq!(found(false, erb), Some("ERB/EJS/JSP <%= %>"));
        // Only when asked for.
        let razor = |p: &str| render(p, "@(", ")", |n| n.to_string());
        assert_eq!(found(true, razor), Some("Razor @()"));
        assert_eq!(found(false, razor), None);
        let django = |p: &str| {
            regex::Regex::new(r"\{\{(\d+)\|add:(\d+)\}\}")
                .unwrap()
                .replace_all(p, |c: &regex::Captures| {
                    (c[1].parse::<u32>().unwrap() + c[2].parse::<u32>().unwrap()).to_string()
                })
                .into_owned()
        };
        assert_eq!(found(false, django), Some("Django {{|add}}"));
        let thymeleaf = |p: &str| render(p, "__${", "}__", |n| n.to_string());
        assert_eq!(found(false, thymeleaf), Some("Thymeleaf __${}__"));
        let velocity = |p: &str| {
            let set = render(p, "#set($wp=", ")", |n| format!("={n}="));
            let Some((_, rest)) = set.split_once('=') else {
                return set;
            };
            let Some((n, _)) = rest.split_once('=') else {
                return set;
            };
            set.replace(&format!("={n}="), "").replace("${wp}", n)
        };
        assert_eq!(found(false, velocity), Some("Velocity #set"));
    }

    /// The probes follow only where an answer could show their result.
    #[test]
    fn the_gate_opens_where_a_result_can_show() {
        let gate = SstiGate::new();
        let opens = |status: u16, body: String| gate.opens(200, status, &body);
        assert!(opens(200, format!("Hello {}", gate.payload)));
        assert!(opens(
            200,
            render(&gate.payload, "{{", "}}", |n| n.to_string())
        ));
        // Only the results are shown, one language at a time.
        let result = render(&gate.payload, "${", "}", |n| format!("<{n}>"));
        let result = &result[result.find('<').unwrap()..=result.find('>').unwrap()];
        assert!(opens(200, result.to_string()));
        assert!(opens(500, "template error".into()));
        assert!(!opens(200, "Hello".into()));
    }
}
