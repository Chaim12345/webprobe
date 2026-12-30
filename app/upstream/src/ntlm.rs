//! NTLM for an authenticating HTTP proxy, as corporate proxies ask for with
//! `Proxy-Authenticate: NTLM`, and for a destination server
//! (`WWW-Authenticate: NTLM`, #1772). The messages come from the
//! `ntlmclient` crate; this module is the two header values of the
//! handshake.
//!
//! NTLM authenticates a connection, not a request: the negotiate message,
//! the peer's challenge and the authenticate message must all travel on
//! the same TCP connection.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ntlmclient::{Credentials, Flags, Message, NegotiateMessage};

/// Why the handshake could not continue.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NtlmError {
    #[error("the NTLM challenge is not valid base64")]
    ChallengeEncoding,
    #[error("the NTLM challenge could not be read: {0}")]
    Challenge(String),
    #[error("the NTLM negotiation was answered with the wrong message")]
    NotAChallenge,
    #[error("the NTLM message could not be built: {0}")]
    Build(String),
}

/// The name sent as the client workstation. It carries no secret and
/// proxies do not check it.
const WORKSTATION: &str = "WEBPROBE";

/// Which NTLM response a login sends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    /// NTLMv1, for servers that take nothing newer. The LM response, which
    /// gives the password away, is never sent.
    V1,
    #[default]
    V2,
}

/// Who logs in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Login {
    pub domain: String,
    pub username: String,
    pub password: String,
    /// The client's own host name; `WEBPROBE` when empty.
    pub workstation: String,
    pub version: Version,
}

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
/// proxy's base64 `challenge`.
pub fn authenticate_header(
    challenge: &str,
    username: &str,
    password: &str,
    version: Version,
) -> Result<String, NtlmError> {
    let (domain, username) = split_user(username);
    let password = password.to_string();
    answer(
        challenge,
        &Login {
            domain,
            username,
            password,
            version,
            ..Login::default()
        },
    )
}

/// The NTLMv1 response (MS-NLMP 3.3.1): the server's challenge encrypted
/// with DES under three keys cut from the password's hash. Written here
/// because `ntlmclient` 0.2 gives DES a key of the wrong length and panics.
fn v1_response(password: &str, challenge: [u8; 8]) -> [u8; 24] {
    use des::cipher::{BlockEncrypt, KeyInit};
    let mut hash = [0u8; 21];
    hash[..16].copy_from_slice(&ntlmclient::ntlm_v1_password_func(password));
    let mut out = [0u8; 24];
    let keys = hash.as_chunks::<7>().0.iter();
    for (key, block) in keys.zip(out.as_chunks_mut::<8>().0) {
        // 56 bits, seven to a byte; DES ignores each byte's lowest bit.
        let bits = key.iter().fold(0u64, |all, b| (all << 8) | u64::from(*b));
        let mut spread = [0u8; 8];
        for (i, byte) in spread.iter_mut().enumerate() {
            *byte = ((bits >> (49 - 7 * i)) as u8 & 0x7f) << 1;
        }
        *block = challenge;
        des::Des::new(&spread.into()).encrypt_block(block.into());
    }
    out
}

/// `NTLM <authenticate message>` answering a base64 `challenge` as `login`.
pub fn answer(challenge: &str, login: &Login) -> Result<String, NtlmError> {
    let bytes = STANDARD
        .decode(challenge.trim())
        .map_err(|_| NtlmError::ChallengeEncoding)?;
    let challenge = match Message::try_from(bytes.as_slice()) {
        Ok(Message::Challenge(c)) => c,
        Ok(_) => return Err(NtlmError::NotAChallenge),
        Err(e) => return Err(NtlmError::Challenge(format!("{e:?}"))),
    };
    let creds = Credentials {
        username: login.username.clone(),
        password: login.password.clone(),
        domain: login.domain.clone(),
    };
    let response = match login.version {
        Version::V1 => {
            let response = v1_response(&login.password, challenge.challenge).to_vec();
            ntlmclient::ChallengeResponse {
                lm_response: response.clone(),
                ntlm_response: response,
                session_key: Vec::new(),
            }
        }
        Version::V2 => {
            let target_info: Vec<u8> = challenge
                .target_information
                .iter()
                .flat_map(|entry| entry.to_bytes())
                .collect();
            ntlmclient::respond_challenge_ntlm_v2(
                challenge.challenge,
                &target_info,
                ntlmclient::get_ntlm_time(),
                &creds,
            )
        }
    };
    let workstation = match login.workstation.trim() {
        "" => WORKSTATION,
        name => name,
    };
    let message = response.to_message(
        &creds,
        workstation,
        Flags::NEGOTIATE_UNICODE | Flags::NEGOTIATE_NTLM,
    );
    let bytes = message
        .to_bytes()
        .map_err(|e| NtlmError::Build(format!("{e:?}")))?;
    Ok(format!("NTLM {}", STANDARD.encode(bytes)))
}

#[cfg(any(test, feature = "test-peer"))]
pub mod testing {
    //! The peer's side of the handshake, for tests: a challenge to send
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

    /// True when `header` is the NTLMv1 answer of `username` with
    /// `password`, and carries no LM response of its own.
    pub fn accepts_v1(header: &str, username: &str, password: &str) -> bool {
        let bytes = challenge_of(header).and_then(|b64| STANDARD.decode(b64).ok());
        let Some(Ok(Message::Authenticate(auth))) = bytes.map(|b| Message::try_from(b.as_slice()))
        else {
            return false;
        };
        let (domain, user) = split_user(username);
        auth.user_name == user
            && auth.domain_name == domain
            && auth.ntlm_response == v1_response(password, SERVER_CHALLENGE)
            && auth.lm_response == auth.ntlm_response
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
        let answer = authenticate_header(
            challenge_of(&challenge).unwrap(),
            "CORP\\alice",
            "s3cret",
            Version::V2,
        )
        .unwrap();
        assert!(testing::accepts(&answer, "CORP\\alice", "s3cret"));
        assert!(!testing::accepts(&answer, "CORP\\alice", "wrong"));
        assert!(!testing::accepts(&answer, "CORP\\bob", "s3cret"));
    }

    /// The example of MS-NLMP 4.2.2.2.1.
    #[test]
    fn the_v1_response_is_the_specifications() {
        let challenge = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let hex: String = v1_response("Password", challenge)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, "67c43011f30298a2ad35ece64f16331c44bdbed927841f94");
    }

    #[test]
    fn a_v1_login_answers_with_v1_and_no_lm_response() {
        let login = Login {
            domain: "CORP".into(),
            username: "alice".into(),
            password: "s3cret".into(),
            version: Version::V1,
            ..Login::default()
        };
        let header = answer(challenge_of(&testing::challenge_header()).unwrap(), &login).unwrap();
        assert!(testing::accepts_v1(&header, "CORP\\alice", "s3cret"));
        assert!(!testing::accepts_v1(&header, "CORP\\alice", "wrong"));
        assert!(!testing::accepts(&header, "CORP\\alice", "s3cret"));
    }

    #[test]
    fn a_bad_challenge_is_an_error_not_a_panic() {
        assert_eq!(
            authenticate_header("***", "u", "p", Version::V2),
            Err(NtlmError::ChallengeEncoding)
        );
        assert!(matches!(
            authenticate_header("AAAA", "u", "p", Version::V2),
            Err(NtlmError::Challenge(_))
        ));
        // A negotiate message where a challenge is expected.
        let negotiate = negotiate_header().unwrap();
        assert_eq!(
            authenticate_header(challenge_of(&negotiate).unwrap(), "u", "p", Version::V2),
            Err(NtlmError::NotAChallenge)
        );
        bolero::check!().for_each(|bytes: &[u8]| {
            let _ = authenticate_header(&STANDARD.encode(bytes), "u", "p", Version::V2);
        });
    }
}
