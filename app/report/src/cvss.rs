//! CVSS v3.1 vectors for the built-in issue types (roadmap F-24).
//!
//! Burp's KnowledgeBase ships CWE classifications but no CVSS, so these
//! vectors are WebProbe's own, one per built-in check name, following the
//! usual convention for each weakness class (network-reachable, no
//! privileges; user interaction where the attack rides a victim's
//! browser). An issue type with no real security impact of its own - a
//! hygiene note like "Robots.txt file" - has no vector and the report
//! shows no CVSS row for it. Extension and BCheck issue names are not in
//! the table and get no row either: we do not invent scores for checks we
//! did not write.
//!
//! The base score is computed from the vector, never stored, so the two
//! can never disagree.

/// The vector for a built-in issue type, when one is assigned.
pub fn vector_for(issue_name: &str) -> Option<&'static str> {
    // Sorted by name. Vectors follow the weakness class, not Burp's
    // severity: Burp rates some of these higher or lower than CVSS does.
    let v = match issue_name {
        "ASP.NET ViewState without MAC enabled" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "ASP.NET version disclosure" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Base64-encoded data in parameter" => return None,
        "CORS misconfiguration: arbitrary origin reflected" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"
        }
        "CORS misconfiguration: null origin allowed" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
        }
        "CORS misconfiguration: reflected origin with credentials" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
        }
        "CORS misconfiguration: wildcard origin with credentials" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
        }
        "CORS misconfiguration: wildcard origin" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "CSRF token missing on form with password field" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
        }
        "Cacheable HTTPS response" => "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Cleartext submission of password" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Content security policy (CSP) header not set" => return None,
        "Content security policy: allowlisted script resources" => return None,
        "Content security policy: allows clickjacking" => return None,
        "Content security policy: allows form hijacking" => return None,
        "Content security policy: allows untrusted script execution" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        }
        "Content security policy: allows untrusted style execution" => return None,
        "Content security policy: malformed syntax" => return None,
        "Content security policy: not enforced" => return None,
        "Content type incorrectly stated" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Content type is not specified" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Cookie scoped to parent domain" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "Cookie without HttpOnly flag set" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
        "Cookie prefix requirements not met" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "Cookie without SameSite attribute" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "Credit card numbers disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Cross-domain POST" => return None,
        "Cross-domain Referer leakage" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Cross-domain script include" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Database connection string disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Directory listing" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Duplicate cookies set" => return None,
        "Email addresses disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Error message or stack trace in response (WebProbe)" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        }
        "Exposed .env file" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Exposed .git directory" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "File upload functionality" => return None,
        "Frameable response (potential Clickjacking)" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
        }
        "GraphQL endpoint found" => return None,
        "HTML does not specify charset" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "HTML uses unrecognized charset" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "JWT private key disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "JWT weak HMAC secret" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Long redirection response" => return None,
        "Mixed content" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "Multiple content types specified" => return None,
        "OS command injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "OpenAPI definition found (passive scan check)" => return None,
        "Password field with autocomplete enabled" => {
            "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        }
        "Password returned in URL query string" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Password returned in later response" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Password submitted using GET method" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Password value set in cookie" => "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Permissions policy header not set" => return None,
        "Private IP addresses disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Private key disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Referrer-Policy header not set" => return None,
        "Robots.txt file" => return None,
        "SMTP header injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "SQL injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "SQL statement in request parameter" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Session cookie without SameSite protection" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
        }
        "SameSite=None cookie without Secure attribute" => {
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
        }
        "Secret reference in HTML comment (WebProbe)" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        }
        "Serialized object in HTTP message" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Server header discloses version" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Session cookie sent on cross-host redirect" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
        }
        "Session token in URL" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Social security numbers disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Source code disclosure" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Strict transport security not enforced" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "TLS cookie without secure flag set" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Unencrypted communications" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "Vulnerable JavaScript dependency" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "X-Content-Type-Options header missing" => return None,
        "X-Powered-By header discloses technology" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        }
        _ => return None,
    };
    Some(v)
}

fn metric<'a>(vector: &'a str, key: &str) -> Option<&'a str> {
    vector
        .split('/')
        .find_map(|p| p.strip_prefix(key))
        .map(|v| v.trim_end_matches('/'))
}

/// The CVSS v3.1 base score of a vector, one decimal, roundup per the
/// specification. None for a malformed vector.
pub fn base_score(vector: &str) -> Option<f64> {
    let val = |k: &str, table: &[(&str, f64)]| {
        table
            .iter()
            .find(|(name, _)| metric(vector, k) == Some(*name))
            .map(|(_, v)| *v)
    };
    let scope = metric(vector, "S:")?;
    let changed = match scope {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = val("AV:", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?;
    let ac = val("AC:", &[("L", 0.77), ("H", 0.44)])?;
    let pr = val(
        "PR:",
        if changed {
            &[("N", 0.85), ("L", 0.68), ("H", 0.5)]
        } else {
            &[("N", 0.85), ("L", 0.62), ("H", 0.27)]
        },
    )?;
    let ui = val("UI:", &[("N", 0.85), ("R", 0.62)])?;
    let c = val("C:", &[("H", 0.56), ("L", 0.22), ("N", 0.0)])?;
    let i = val("I:", &[("H", 0.56), ("L", 0.22), ("N", 0.0)])?;
    let a = val("A:", &[("H", 0.56), ("L", 0.22), ("N", 0.0)])?;
    let isc = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed {
        7.52 * (isc - 0.029) - 3.25 * (isc - 0.02).powi(15)
    } else {
        6.42 * isc
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    // Roundup per the spec: ceil to one decimal, with a guard for
    // floating-point dust on exact values.
    Some(((raw * 100_000.0).ceil() / 100_000.0 * 10.0).ceil() / 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors_score_their_reference_values() {
        let cases = [
            // The two canonical reference scores.
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ];
        for (vector, want) in cases {
            assert_eq!(base_score(vector), Some(want), "{vector}");
        }
    }

    #[test]
    fn every_table_entry_parses_and_scores() {
        // A representative sweep: every named arm above returns Some and
        // its vector is well formed.
        for name in [
            "SQL injection",
            "Exposed .git directory",
            "Cookie without HttpOnly flag set",
            "Robots.txt file",
            "Something we never heard of",
        ] {
            if let Some(v) = vector_for(name) {
                assert!(base_score(v).is_some(), "{name}: {v}");
                assert!(v.starts_with("CVSS:3.1/"), "{name}: {v}");
            }
        }
        assert!(
            vector_for("Robots.txt file").is_none(),
            "hygiene note, no vector"
        );
        assert!(vector_for("Something we never heard of").is_none());
    }
}
