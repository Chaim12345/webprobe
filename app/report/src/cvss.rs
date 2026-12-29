//! CVSS v3.1 vectors for the built-in issue types (roadmap F-24).
//!
//! Burp's KnowledgeBase ships CWE classifications but no CVSS, so these
//! vectors are WebProbe's own, one per built-in check name, following the
//! usual convention for each weakness class (network-reachable, no
//! privileges; user interaction where the attack rides a victim's
//! browser). An issue type with no real security impact of its own - a
//! hygiene note like "Robots.txt file" - has no vector and the report
//! shows no CVSS row for it. The names of extension and BCheck issues are not in
//! the table and get no row either: we do not invent scores for checks we
//! did not write.
//!
//! The base score is computed from the vector, never stored, so the two
//! can never disagree.

/// The vector for a built-in issue type, when one is assigned.
pub fn vector_for(issue_name: &str) -> Option<&'static str> {
    listed(issue_name).filter(|v| *v != NONE)
}

/// No vector on purpose: the type has no impact of its own (a missing
/// hardening header, a fact about the site, a place worth testing), or the
/// impact is known only to whoever wrote the check.
const NONE: &str = "";

// The vectors many types share, by what an attacker gets. The reason to
// differ from Burp's severity: that one also weighs how likely the case is.
/// Runs code or commands on the server, or reads and changes all its data.
const TAKE_OVER: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
/// Acts as any user: forged tokens, guessed sessions.
const ANY_USER: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";
/// The same, but the attacker must be on the network path or needs luck.
const ANY_USER_HARD: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N";
/// Acts as a user who follows the attacker's link.
const VICTIM: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N";
const VICTIM_HARD: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N";
/// Reads what a user who follows the attacker's link can read.
const VICTIM_READ: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N";
const VICTIM_READ_HARD: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N";
/// Runs script in a victim's page.
const SCRIPT: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";
/// The same, but only where the page has what the attack builds on.
const SCRIPT_HARD: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N";
/// Sends a victim to another site, or loads one into the page.
const LURE: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N";
/// Changes a little of what a victim's page does.
const NUDGE: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N";
/// Reads much, a little, or reads and changes a little.
const READ: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
const LEAK: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";
const SOME: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N";
const SOME_HARD: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N";
const LEAK_HARD: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N";
/// Takes some of the server's capacity.
const LOAD: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L";

/// The table: [`NONE`] for a type that has no vector on purpose, and no value
/// for a name it does not know.
fn listed(issue_name: &str) -> Option<&'static str> {
    // The three forms of a DOM-based type differ in where the data comes
    // from, not in what it does.
    let dom = issue_name
        .replace("(reflected DOM-based)", "(DOM-based)")
        .replace("(stored DOM-based)", "(DOM-based)");
    let v = match dom.as_str() {
        "ASP.NET ViewState without MAC enabled" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "ASP.NET version disclosure" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Base64-encoded data in parameter" => NONE,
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
        "Content security policy (CSP) header not set" => NONE,
        "Content security policy: allowlisted script resources" => NONE,
        "Content security policy: allows clickjacking" => NONE,
        "Content security policy: allows form hijacking" => NONE,
        "Content security policy: allows untrusted script execution" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        }
        "Content security policy: allows untrusted style execution" => NONE,
        "Content security policy: malformed syntax" => NONE,
        "Content security policy: not enforced" => NONE,
        "Content type incorrectly stated" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Content type is not specified" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Cookie scoped to parent domain" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "Cookie without HttpOnly flag set" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
        "Cookie prefix requirements not met" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "Cookie without SameSite attribute" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "Credit card numbers disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Cross-domain POST" => NONE,
        "Cross-domain Referer leakage" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Cross-domain script include" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Database connection string disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Directory listing" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Duplicate cookies set" => NONE,
        "Email addresses disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Error message or stack trace in response (WebProbe)" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        }
        "Application metrics exposed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        // Reads what the signed-in visitor can, where their cookies are sent.
        "JSONP callback accepted" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Exposed .env file" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Exposed .git directory" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "File upload functionality" => NONE,
        "Frameable response (potential Clickjacking)" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
        }
        "GraphQL endpoint found" => NONE,
        "HTML does not specify charset" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "HTML uses unrecognized charset" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "JWT private key disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "JWT weak HMAC secret" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Long redirection response" => NONE,
        "Mixed content" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "Multiple content types specified" => NONE,
        "OS command injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "OpenAPI definition found (passive scan check)" => NONE,
        "Password field with autocomplete enabled" => {
            "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        }
        "Password returned in URL query string" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Password returned in later response" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Password submitted using GET method" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Password value set in cookie" => "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Permissions policy header not set" => NONE,
        "Private IP addresses disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Private key disclosed" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Referrer-Policy header not set" => NONE,
        "Robots.txt file" => NONE,
        "SMTP header injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "SQL injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        // Seen in the traffic, not proven: a query the server runs as it is sent
        // has an issue of its own when a check confirms it.
        "SQL statement in request parameter" => NONE,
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
        "X-Content-Type-Options header missing" => NONE,
        "X-Powered-By header discloses technology" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        }

        // Injection on the server.
        "SQL injection (second order)"
        | "Shellshock command injection"
        | "Struts Content-Type header remote code execution"
        | "React Server Components remote code execution (React2Shell)"
        | "PHP code injection"
        | "Perl code injection"
        | "Python code injection"
        | "Ruby code injection"
        | "Server-side JavaScript code injection"
        | "Unidentified code injection"
        | "Expression Language injection"
        | "Server-side template injection"
        | "SSI injection"
        | "Insecure deserialization" => TAKE_OVER,
        "Log4Shell remote code execution" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "NoSQL injection" => ANY_USER,
        "LDAP injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "XPath injection" | "File path traversal" | "File path manipulation" => READ,
        "XML injection"
        | "Server-side parameter pollution (REST path)"
        | "Server-side parameter pollution (query string)"
        | "Server-side parameter pollution (structured data)"
        | "LLM prompt injection" => SOME,
        "XML external entity injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
        "Regular expression denial of service" | "XML entity expansion" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "Server-side prototype pollution" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "HTTP PUT method is enabled" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "HTTP request smuggling" => ANY_USER_HARD,
        "ASP.NET debugging enabled" => LEAK,
        "ASP.NET tracing enabled" => READ,
        "HTTP TRACE method is enabled"
        | "Active probe: TRACE method enabled (cross-site tracing)" => {
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
        }

        // The server sends requests for the attacker. A DNS lookup or a mail
        // alone shows that it can be made to, not what it reaches.
        "Server-side request forgery (in-band)" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "External service interaction (HTTP)" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N",
        "Out-of-band resource load (HTTP)" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
        "External service interaction (DNS)" | "External service interaction (SMTP)" => NONE,

        // Access control. These were found with an account, except where the
        // name says that none is needed.
        "Broken access control" | "Insecure direct object reference" => {
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
        }
        "Privilege escalation via forged client-side state" => {
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
        }
        "Mass assignment" => "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "Race condition (single-packet)" => "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "API authentication not enforced" => READ,
        "Access control bypass via spoofed client IP header" => SOME,
        "Spoofable client IP address" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "Older API version still served" => LEAK,

        // In a victim's browser.
        "Cross-site scripting (reflected)"
        | "Cross-site scripting (stored)"
        | "Cross-site scripting (DOM-based)"
        | "Active probe: value of parameter appears stored"
        | "Active probe: DOM-based cross-site scripting (reflected)"
        | "JavaScript injection (DOM-based)"
        | "Client-side template injection"
        | "HTTP response header injection" => SCRIPT,
        "Client-side prototype pollution"
        | "Document domain manipulation (DOM-based)"
        | "Path-relative style sheet import" => SCRIPT_HARD,
        "Client-side SQL injection (DOM-based)"
        | "WebSocket URL poisoning (DOM-based)"
        | "Host header injection"
        | "OAuth state parameter missing" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "Client-side XPath injection (DOM-based)"
        | "Local file path manipulation (DOM-based)"
        | "Flash cross-domain policy"
        | "Silverlight cross-domain policy" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "CSS injection (reflected)" | "CSS injection (stored)" => {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N"
        }
        "Open redirection (DOM-based)"
        | "Open redirection (reflected)"
        | "Open redirection (stored)" => LURE,
        "Ajax request header manipulation (DOM-based)"
        | "Client-side JSON injection (DOM-based)"
        | "Cookie manipulation (DOM-based)"
        | "DOM data manipulation (DOM-based)"
        | "HTML5 web message manipulation (DOM-based)"
        | "Link manipulation (DOM-based)"
        | "Link manipulation (reflected)"
        | "Link manipulation (stored)"
        | "Client-side HTTP parameter pollution (reflected)"
        | "Client-side HTTP parameter pollution (stored)"
        | "GraphQL content type not validated" => NUDGE,
        "HTML5 storage manipulation (DOM-based)"
        | "Active probe: attacker-set header value reflected (header manipulation)" => {
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"
        }
        "Denial of service (DOM-based)" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L",
        "Form action hijacking (reflected)"
        | "Form action hijacking (stored)"
        | "Cross-origin resource sharing: arbitrary origin trusted"
        | "Web cache deception" => VICTIM_READ,
        "Cross-origin resource sharing: all subdomains trusted"
        | "Cross-origin resource sharing: unencrypted origin trusted"
        | "OAuth PKCE absent or downgraded"
        | "OAuth implicit flow" => VICTIM_READ_HARD,
        "Cross-site request forgery" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        "Cross-site WebSocket hijacking"
        | "Password reset poisoning"
        | "OAuth redirect_uri validation bypass" => VICTIM,
        "Client-side desync" | "Session fixation" | "Password reset token leaked via Referer" => {
            VICTIM_HARD
        }
        "Web cache poisoning" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:L/A:N",

        // Accounts, sessions and tokens.
        "JWT signature not verified"
        | "JWT none algorithm supported"
        | "JWT signature truncated at null byte"
        | "JWT arbitrary jku header supported"
        | "JWT arbitrary x5u header supported"
        | "JWT self-signed JWK header supported"
        | "Predictable session token"
        | "Predictable password reset token"
        | "Password reset token disclosed in response" => ANY_USER,
        "Password reset token with insufficient entropy"
        | "Password reset link over unencrypted HTTP" => ANY_USER_HARD,
        "Password reset token without expiry"
        | "Reusable password reset token"
        | "Session not invalidated after logout"
        | "TLS certificate"
        | "Block cipher in ECB mode applied to input" => SOME_HARD,
        "JWT credential insufficiently protected" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Authentication attempts not rate limited" => SOME,
        "Password reset requests not rate limited"
        | "GraphQL query batching enabled"
        | "GraphQL query depth not limited" => LOAD,
        "Deprecated TLS protocol version supported" | "Weak hash algorithm applied to input" => {
            LEAK_HARD
        }
        // Whoever reads the stored passwords has the database already.
        "Password stored in plaintext" => "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
        "Password hash with insufficient computational effort" => {
            "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N"
        }

        // What the site gives away.
        "Secret in script" => READ,
        "Username enumeration"
        | "GraphQL introspection enabled"
        | "GraphQL suggestions enabled"
        | "GraphQL debug information disclosed"
        | "Sensitive fields in API response"
        | "Backup file"
        | "Source map referenced by script" => LEAK,

        // Behaviour and content worth a look. A flaw that comes of it is an
        // issue of its own.
        "Active probe: permissive HTTP methods advertised via OPTIONS"
        | "Hidden HTTP 2"
        | "Input returned in response (reflected)"
        | "Input returned in response (stored)"
        | "Suspicious input transformation (reflected)"
        | "Suspicious input transformation (stored)"
        | "Cross-origin resource sharing"
        | "Browser cross-site scripting filter disabled"
        | "Request URL override"
        | "Referer-dependent response"
        | "User agent-dependent response"
        | "GraphQL endpoint discovered"
        | "OpenAPI definition found (active scan check)"
        | "Hidden parameter"
        | "Hidden request header"
        | "Hidden cookie"
        | "Endpoints named in script"
        | "Subdomains named in script"
        // One name for every CVE: each has a score of its own.
        | "Software version with known vulnerabilities (WebProbe)"
        | "Cloud storage and API addresses in script"
        | "npm packages named in script" => NONE,
        // Keys for checking signatures are public.
        "Json Web Key Set disclosed" => NONE,
        // Only whoever wrote the check or the issue knows its impact.
        "Extension generated issue"
        | "BCheck generated issue"
        | "Bambda generated issue"
        | "Manually generated issue" => NONE,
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

    /// #1815: every type WebProbe can report is in the table, with a vector
    /// that scores or without one on purpose.
    #[test]
    fn every_issue_type_is_listed_and_every_vector_scores() {
        let kb = crate::report::KnowledgeBase::built_in();
        assert!(kb.entries.len() > 200, "{}", kb.entries.len());
        let missing: Vec<&str> = (kb.entries.values())
            .map(|e| e.name.as_str())
            .filter(|name| listed(name).is_none())
            .collect();
        assert!(missing.is_empty(), "not in the table: {missing:#?}");
        for e in kb.entries.values() {
            let vector = vector_for(&e.name);
            if let Some(v) = vector {
                let score = base_score(v).expect(v);
                assert!(v.starts_with("CVSS:3.1/") && score > 0.0, "{}: {v}", e.name);
            }
            // Burp's severity weighs more than CVSS does, but a High that has
            // no score would look like an oversight in a report.
            if e.typical_severity.as_deref() == Some("High") {
                assert!(vector.is_some(), "{} is High and has no vector", e.name);
            }
        }
    }

    #[test]
    fn a_name_the_table_does_not_know_has_no_vector() {
        assert!(listed("Robots.txt file").is_some() && vector_for("Robots.txt file").is_none());
        assert!(listed("Something we never heard of").is_none());
        for form in ["DOM-based", "reflected DOM-based", "stored DOM-based"] {
            let v = vector_for(&format!("Cross-site scripting ({form})"));
            assert_eq!(v.and_then(base_score), Some(6.1), "{form}");
        }
    }
}
