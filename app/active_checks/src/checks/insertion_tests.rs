// The tests of the engine's insertion points that ask the checks themselves
// which points they take.

use super::*;
use crate::checks;
use crate::checks as ck;
use base64::Engine as _;
use webprobe_support::insertion::PointType;
use crate::scan_config::ScanConfig;

fn b64(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

#[test]
fn an_authorization_header_with_a_jwt_is_an_insertion_point() {
    // A token built here (not a real or demo-target token).
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let jwt = format!(
        "{}.{}.{}",
        b64(r#"{"alg":"HS256","typ":"JWT"}"#),
        b64(r#"{"sub":"test-user"}"#),
        b64("not-a-real-signature-0123456789")
    );
    let req =
        format!("GET /jw/none HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer {jwt}\r\n\r\n");
    let pts = insertion_points(&req);
    let p = pts
        .iter()
        .find(|p| p.name == "Authorization")
        .expect("JWT Authorization header point");
    assert_eq!(p.kind.point_type(), PointType::Header);
    assert!({
        use checks::PointCheck as _;
        checks::JwtAttacks.applies_to(p)
    });
    let r = inject_payload(&req, p, "Bearer x.y.z");
    assert!(r.contains("Authorization: Bearer x.y.z\r\n"), "{r}");
    // Basic credentials are not a point.
    let basic = "GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Basic YTpi\r\n\r\n";
    assert!(
        !insertion_points(basic)
            .iter()
            .any(|p| p.name == "Authorization")
    );
}

#[test]
fn server_side_skip_list_gates_server_side_checks_only() {
    let sid = b64("user=1&r=2");
    let req = format!(
        "GET /p HTTP/1.1\r\nHost: h\r\nCookie: PHPSESSID=abc123; JSESSIONID=x9; theme={sid}\r\n\r\n"
    );
    let pts = insertion_points(&req);
    let cfg = ScanConfig::default();
    let php = pts.iter().find(|p| p.name == "PHPSESSID").unwrap();
    assert!(
        php.skips_server_side(),
        "cookie PHPSESSID, matched ignoring case as Burp's `is` rules do"
    );
    // burp.Zi6p (XSS and template injection), Zppj, Zx8l, Zp3a, Zxfo,
    // Zwkf, Zp7s, Zexx, Zgcg are server-side: none runs on PHPSESSID.
    for check in [
        &ck::ReflectedXss as &dyn ck::PointCheck,
        &ck::TemplateInjection,
        &ck::SqlErrorInjection,
        &ck::SqlBooleanInjection,
        &ck::OsCommandInjection,
        &ck::PathTraversal,
        &ck::FilePathManipulation,
        &ck::ExternalInteraction,
        &ck::LdapInjection,
        &ck::XmlInjectionError,
        &ck::SsiInjection,
        &ck::SmtpHeaderInjection,
    ] {
        assert!(
            !check_applies(check, php, &cfg),
            "{} runs on PHPSESSID",
            check.id()
        );
    }
    // Stored XSS (stage A4, the same Zi6p.Zh) is server-side too.
    {
        use ck::StoredCheck;
        assert!(ck::StoredXss.server_side());
    }
    // The checks with no Zgx0.Zr test still run (Zr02, Zb_5, Zuag, Zwi, Zrmh).
    for check in [
        &ck::InputReflected as &dyn ck::PointCheck,
        &ck::LinkManipulation,
        &ck::OpenRedirect,
        &ck::HeaderInjection,
        &ck::ClientTemplateInjection,
    ] {
        assert!(
            check_applies(check, php, &cfg),
            "{} skipped on PHPSESSID",
            check.id()
        );
    }
    // `jsessionid` is an any_parameter rule; an ordinary cookie is not listed.
    assert!(
        pts.iter()
            .find(|p| p.name == "JSESSIONID")
            .unwrap()
            .skips_server_side()
    );
    let theme = pts
        .iter()
        .find(|p| p.name == "theme" && p.parent.is_none())
        .unwrap();
    assert!(!theme.skips_server_side() && check_applies(&ck::SqlErrorInjection, theme, &cfg));
    // Only the point itself is matched (Ziqf.Zr): a Base64 value under a
    // listed cookie is a BASE64 point, which the cookie rule does not cover.
    let req = format!("GET /p HTTP/1.1\r\nHost: h\r\nCookie: PHPSESSID={sid}\r\n\r\n");
    let pts = insertion_points(&req);
    let nested = pts
        .iter()
        .find(|p| p.kind == IpKind::Base64 { url: false })
        .unwrap();
    assert!(!nested.skips_server_side());
    assert!(check_applies(&ck::SqlErrorInjection, nested, &cfg));
    // Body rules cover form parameters, not JSON ones.
    let form = "POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n__VIEWSTATE=x";
    assert!(
        insertion_points(form)
            .iter()
            .find(|p| p.name == "__VIEWSTATE")
            .unwrap()
            .skips_server_side()
    );
    let json = "POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{\"__viewstate\":\"x\"}";
    assert!(
        !insertion_points(json)
            .iter()
            .find(|p| p.name == "__viewstate")
            .unwrap()
            .skips_server_side()
    );
}

#[test]
fn point_types_decide_per_check() {
    let cfg = ScanConfig::default();
    let name = InsertionPoint::new(IpKind::ParamName(NameSite::Url), "", "1");
    let body = InsertionPoint::new(IpKind::EntireBody, "", "{}");
    // burp.Zx8l / Zibp.ZU / Zibp.ZZ / Zp7s refuse parameter names.
    for check in [
        &ck::OsCommandInjection as &dyn ck::PointCheck,
        &ck::ExternalInteraction,
        &ck::PathTraversal,
        &ck::FilePathManipulation,
        &ck::XmlInjectionError,
        &ck::XmlInjectionOob,
    ] {
        assert!(!check_applies(check, &name, &cfg), "{}", check.id());
        assert!(check_applies(check, &body, &cfg), "{}", check.id());
    }
    // Checks without a type rule take every kind.
    for check in [
        &ck::ReflectedXss as &dyn ck::PointCheck,
        &ck::SqlErrorInjection,
        &ck::SsiInjection,
        &ck::InputReflected,
    ] {
        assert!(
            check_applies(check, &name, &cfg) && check_applies(check, &body, &cfg),
            "{}",
            check.id()
        );
    }
    // PHP code injection stays on file-upload parts.
    assert!(!check_applies(&ck::PhpCodeInjection, &body, &cfg));
}

/// #1303: "Audit coverage - maximum" empties both ignored lists and
/// raises the cap to 999; a configuration's own rules replace Burp's.
#[test]
fn a_configuration_replaces_the_ignored_lists_and_the_cap() {
    let params: String = (0..40).map(|i| format!("p{i}=v&")).collect();
    let req =
        format!("GET /a?{params} HTTP/1.1\r\nHost: h\r\nCookie: _ga=1; PHPSESSID=abc\r\n\r\n");
    let default = ScanConfig::default();
    let pts = audit_points(&req, &default);
    assert_eq!(pts.len(), MAX_INSERTION_POINTS);
    let tree = serde_json::json!({"scanner": {
        "ignored_insertion_points": {
            "skip_all_tests_for_parameters": [],
            "skip_server_side_injection_for_parameters": []
        },
        "misc_insertion_point_options": {"max_insertion_points_per_base_request": 999}
    }});
    let max = crate::scan_library::tree_to_config(&tree, &default).config;
    let pts = audit_points(&req, &max);
    assert!(pts.len() > 40, "{}", pts.len());
    let cookie = |pts: &[InsertionPoint], n: &str| {
        pts.iter()
            .find(|p| p.name == n && p.kind.point_type() == PointType::Cookie)
            .cloned()
    };
    assert!(
        cookie(&pts, "_ga").is_some(),
        "the emptied skip-all list keeps _ga"
    );
    let sid = cookie(&pts, "PHPSESSID").expect("session cookie point");
    assert!(default.skips_server_side(&sid));
    assert!(!max.skips_server_side(&sid));
    assert!(check_applies(&ck::SqlErrorInjection, &sid, &max));
    assert!(!check_applies(&ck::SqlErrorInjection, &sid, &default));
    // A rule of the configuration's own: skip every check on p3's value.
    let own = serde_json::json!({"scanner": {"ignored_insertion_points": {
        "skip_all_tests_for_parameters": [{"enabled": true, "parameter": "url_parameter",
            "item": "name", "match_type": "matches_regex", "expression": "^p3$"}]
    }}});
    let c = crate::scan_library::tree_to_config(&own, &max).config;
    let pts = audit_points(&req, &c);
    assert!(!pts.iter().any(|p| p.name == "p3"));
    assert!(
        pts.iter().any(|p| p.name == "_ga"),
        "the built-in skip-all list was replaced"
    );
    // Kept in the project and in the Burp tree.
    let mut saved = crate::scan_config::ProjectScanner::default();
    c.save_into(&mut saved);
    let back = ScanConfig::from_saved(&saved);
    assert_eq!(back.skip_all, c.skip_all);
    assert_eq!(back.skip_server_side, c.skip_server_side);
    assert_eq!(back.max_points, 999);
    let tree = crate::scan_config::config_to_tree(&c, 1, 1);
    assert_eq!(
        crate::scan_library::tree_to_config(&tree, &default).config,
        c
    );
    assert!(
        ScanConfig::from_saved(&Default::default())
            .skip_all
            .is_none()
    );
}
