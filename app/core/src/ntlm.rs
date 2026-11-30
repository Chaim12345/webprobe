//! NTLM (NTLMv2) for an authenticating HTTP proxy, as corporate proxies
//! ask for with `Proxy-Authenticate: NTLM`. The messages come from the
//! `ntlmclient` crate; this module is the two header values of the
//! handshake.
//!
//! NTLM authenticates a connection, not a request: the negotiate message,
//! the proxy's challenge and the authenticate message must all travel on
//! the same TCP connection.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ntlmclient::{Credentials, Flags, Message, NegotiateMessage};

/// Why the handshake could not continue.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NtlmError {
    #[error("the proxy's NTLM challenge is not valid base64")]
    ChallengeEncoding,
    #[error("the proxy's NTLM challenge could not be read: {0}")]
    Challenge(String),
    #[error("the proxy answered the NTLM negotiation with the wrong message")]
    NotAChallenge,
    #[error("the NTLM message could not be built: {0}")]
    Build(String),
}

/// The name sent as the client workstation. It carries no secret and
/// proxies do not check it.
const WORKSTATION: &str = "WEBPROBE";

/// `DOMAIN\user` or `user@domain` as (domain, user); a bare name has no
/// domain.
pub fn split_user(username: &str) -> (String, String) {
    if let Some((domain, user)) = username.split_once('\\') {
        (domain.to_string(), user.to_string())
    } else if let Some((user, domain)) = username.split_once('@') {
        (domain.to_string(), user.to_string())
    } else {
        (String::new(), username.to_string())
    }
}

/// True when a `Proxy-Authenticate` (or `WWW-Authenticate`) value offers
/// NTLM.
pub fn offered(header_value: &str) -> bool {
    header_value.split(',').any(|scheme| {
        scheme
            .trim()
            .split(' ')
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("NTLM"))
    })
}

/// The first header value: `NTLM <negotiate message>`.
pub fn negotiate_header() -> Result<String, NtlmError> {
    let message = Message::Negotiate(NegotiateMessage {
        flags: Flags::NEGOTIATE_UNICODE
            | Flags::REQUEST_TARGET
            | Flags::NEGOTIATE_NTLM
            | Flags::NEGOTIATE_WORKSTATION_SUPPLIED,
        supplied_domain: String::new(),
        supplied_workstation: WORKSTATION.to_string(),
        os_version: Default::default(),
    });
    let bytes = message
        .to_bytes()
        .map_err(|e| NtlmError::Build(format!("{e:?}")))?;
    Ok(format!("NTLM {}", STANDARD.encode(bytes)))
}

/// The base64 challenge in a `Proxy-Authenticate: NTLM <challenge>` value.
pub fn challenge_of(header_value: &str) -> Option<&str> {
    let (scheme, rest) = header_value.trim().split_once(' ')?;
    (scheme.eq_ignore_ascii_case("NTLM") && !rest.trim().is_empty()).then(|| rest.trim())
}

/// The second header value, `NTLM <authenticate message>`, answering the
/// proxy's base64 `challenge` with an NTLMv2 response.
pub fn authenticate_header(
    challenge: &str,
    username: &str,
    password: &str,
) -> Result<String, NtlmError> {
    let bytes = STANDARD
        .decode(challenge.trim())
        .map_err(|_| NtlmError::ChallengeEncoding)?;
    let challenge = match Message::try_from(bytes.as_slice()) {
        Ok(Message::Challenge(c)) => c,
        Ok(_) => return Err(NtlmError::NotAChallenge),
        Err(e) => return Err(NtlmError::Challenge(format!("{e:?}"))),
    };
    let target_info: Vec<u8> = challenge
        .target_information
        .iter()
        .flat_map(|entry| entry.to_bytes())
        .collect();
    let (domain, user) = split_user(username);
    let creds = Credentials {
        username: user,
        password: password.to_string(),
        domain,
    };
    let response = ntlmclient::respond_challenge_ntlm_v2(
        challenge.challenge,
        &target_info,
        ntlmclient::get_ntlm_time(),
        &creds,
    );
    let message = response.to_message(
        &creds,
        WORKSTATION,
        Flags::NEGOTIATE_UNICODE | Flags::NEGOTIATE_NTLM,
    );
    let bytes = message
        .to_bytes()
        .map_err(|e| NtlmError::Build(format!("{e:?}")))?;
    Ok(format!("NTLM {}", STANDARD.encode(bytes)))
}

#[cfg(test)]
pub(crate) mod testing {
    //! The proxy's side of the handshake, for tests: a challenge to send
    //! and the check a server makes on the client's answer.
    use super::*;
    use hmac::{Hmac, Mac};
    use md5::Md5;

    pub const SERVER_CHALLENGE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    /// `NTLM <challenge message>` as a proxy sends it.
    pub fn challenge_header() -> String {
        let message = Message::Challenge(ntlmclient::ChallengeMessage {
            target_name: "CORP".into(),
            flags: Flags::NEGOTIATE_UNICODE | Flags::NEGOTIATE_NTLM | Flags::NEGOTIATE_TARGET_INFO,
            challenge: SERVER_CHALLENGE,
            context: (0, 0),
            target_information: vec![ntlmclient::TargetInfoEntry::from_string(
                ntlmclient::TargetInfoType::NtDomain,
                "CORP",
            )],
            os_version: Default::default(),
        });
        format!("NTLM {}", STANDARD.encode(message.to_bytes().unwrap()))
    }

    /// True when `header` is an authenticate message that proves knowledge
    /// of `password` for `username` (NTLMv2: the first 16 bytes of the
    /// response are HMAC-MD5 over the server challenge and the rest).
    pub fn accepts(header: &str, username: &str, password: &str) -> bool {
        let Some(b64) = challenge_of(header) else {
            return false;
        };
        let Ok(bytes) = STANDARD.decode(b64) else {
            return false;
        };
        let Ok(Message::Authenticate(auth)) = Message::try_from(bytes.as_slice()) else {
            return false;
        };
        let (domain, user) = split_user(username);
        if auth.user_name != user || auth.domain_name != domain || auth.ntlm_response.len() < 16 {
            return false;
        }
        let key = ntlmclient::ntlm_v2_password_func(&Credentials {
            username: user,
            password: password.to_string(),
            domain,
        });
        let (proof, blob) = auth.ntlm_response.split_at(16);
        let mut mac = <Hmac<Md5> as Mac>::new_from_slice(&key).unwrap();
        mac.update(&SERVER_CHALLENGE);
        mac.update(blob);
        mac.verify_slice(proof).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_names_split_into_domain_and_user() {
        assert_eq!(split_user("CORP\\alice"), ("CORP".into(), "alice".into()));
        assert_eq!(
            split_user("alice@corp.test"),
            ("corp.test".into(), "alice".into())
        );
        assert_eq!(split_user("alice"), (String::new(), "alice".into()));
    }

    #[test]
    fn scheme_detection_reads_single_and_listed_values() {
        assert!(offered("NTLM"));
        assert!(offered("ntlm TlRMTVNTUAAC"));
        assert!(offered("Negotiate, NTLM, Basic realm=\"x\""));
        assert!(!offered("Basic realm=\"NTLM\""));
        assert_eq!(challenge_of("NTLM abc=="), Some("abc=="));
        assert_eq!(challenge_of("NTLM"), None);
        assert_eq!(challenge_of("Basic abc"), None);
    }

    #[test]
    fn negotiate_is_a_type_1_message() {
        let header = negotiate_header().unwrap();
        let bytes = STANDARD
            .decode(header.strip_prefix("NTLM ").unwrap())
            .unwrap();
        assert!(bytes.starts_with(b"NTLMSSP\0\x01\0\0\0"));
    }

    #[test]
    fn the_answer_to_a_challenge_proves_the_password() {
        let challenge = testing::challenge_header();
        let answer =
            authenticate_header(challenge_of(&challenge).unwrap(), "CORP\\alice", "s3cret")
                .unwrap();
        assert!(testing::accepts(&answer, "CORP\\alice", "s3cret"));
        assert!(!testing::accepts(&answer, "CORP\\alice", "wrong"));
        assert!(!testing::accepts(&answer, "CORP\\bob", "s3cret"));
    }

    #[test]
    fn a_bad_challenge_is_an_error_not_a_panic() {
        assert_eq!(
            authenticate_header("***", "u", "p"),
            Err(NtlmError::ChallengeEncoding)
        );
        assert!(matches!(
            authenticate_header("AAAA", "u", "p"),
            Err(NtlmError::Challenge(_))
        ));
        // A negotiate message where a challenge is expected.
        let negotiate = negotiate_header().unwrap();
        assert_eq!(
            authenticate_header(challenge_of(&negotiate).unwrap(), "u", "p"),
            Err(NtlmError::NotAChallenge)
        );
        bolero::check!().for_each(|bytes: &[u8]| {
            let _ = authenticate_header(&STANDARD.encode(bytes), "u", "p");
        });
    }
}
