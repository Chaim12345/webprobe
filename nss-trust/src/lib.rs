//! Add a CA certificate to a Mozilla NSS cert9.db as trusted, in pure Rust,
//! without shelling out to the external `certutil` binary.
//!
//! Links against system libnss3 (`nss` pkg-config / `-lnss3 -lnspr4`).
//! Reproduces: `certutil -A -d sql:<db> -n <nick> -t "C,," -i <ca.pem>`
//! plus creating a fresh empty NSS db (`certutil -N --empty-password`).

use std::ffi::{c_char, c_int, c_uint, c_void, CString};

/// `CERTCertTrust` (see nss/certt.h).
#[repr(C)]
#[derive(Default)]
pub struct CertTrust {
    ssl_flags: c_uint,
    email_flags: c_uint,
    object_signing_flags: c_uint,
}

/// NSS `SECStatus`. `SECSuccess == 0`.
type SecStatus = c_int;
const SEC_SUCCESS: c_int = 0;

#[link(name = "nss3")]
#[link(name = "nspr4")]
#[link(name = "smime3")]
#[link(name = "ssl3")]
extern "C" {
    fn NSS_InitReadWrite(configdir: *const c_char) -> SecStatus;
    fn NSS_Shutdown() -> SecStatus;
    fn PK11_GetInternalKeySlot() -> *mut c_void;
    fn PK11_InitPin(slot: *mut c_void, ssopw: *const c_char, userpw: *const c_char) -> SecStatus;
    fn PK11_FreeSlot(slot: *mut c_void);
    fn CERT_GetDefaultCertDB() -> *mut c_void;
    fn CERT_DecodeCertFromPackage(certbuf: *mut c_char, certlen: c_int) -> *mut c_void;
    #[link_name = "__CERT_AddTempCertToPerm"]
    fn CERT_AddTempCertToPerm(
        cert: *mut c_void,
        nickname: *mut c_char,
        trust: *mut CertTrust,
    ) -> SecStatus;
    fn CERT_DecodeTrustString(trust: *mut CertTrust, trusts: *const c_char) -> SecStatus;
    fn CERT_DestroyCertificate(cert: *mut c_void);
}

/// Add `cert_pem` (PEM-encoded X.509) to the NSS db at `db`, marking it a
/// trusted CA for SSL. `db` may be `sql:<dir>` or a bare `<dir>`; the directory
/// is created and initialized (`certutil -N` equivalent). `nickname` is the
/// cert nickname. `trust` is an NSS trust string, e.g. `"C,,"`.
pub fn add_ca_to_nss(db: &str, cert_pem: &[u8], nickname: &str, trust: &str) -> Result<(), String> {
    // Resolve a sql: URL to a directory we can create.
    let dir = db.strip_prefix("sql:").unwrap_or(db);
    std::fs::create_dir_all(dir).map_err(|e| format!("create db dir {dir}: {e}"))?;
    let db_arg = if db.starts_with("sql:") {
        db.to_string()
    } else {
        format!("sql:{db}")
    };

    let c_db = CString::new(db_arg.clone()).map_err(|e| e.to_string())?;
    let c_nick = CString::new(nickname).map_err(|e| e.to_string())?;
    let c_trust = CString::new(trust).map_err(|e| e.to_string())?;

    // `CERT_DecodeCertFromPackage` reads a mutable buffer; copy PEM, no trailing NUL.
    let mut buf: Vec<u8> = cert_pem.to_vec();

    unsafe {
        if NSS_InitReadWrite(c_db.as_ptr()) != SEC_SUCCESS {
            return Err(format!("NSS_InitReadWrite failed for {db_arg}"));
        }
        // Ensure shutdown on all paths after init.
        let result = (|| {
            // `CERT_GetDefaultCertDB` sanity check.
            let _ = CERT_GetDefaultCertDB();

            // `certutil -N --empty-password` equivalent: init the internal slot
            // with an empty SO/user PIN so the db accepts permanent certs.
            let slot = PK11_GetInternalKeySlot();
            if !slot.is_null() {
                let empty = CString::new("").unwrap();
                let _ = PK11_InitPin(slot, empty.as_ptr(), empty.as_ptr());
                PK11_FreeSlot(slot);
            }

            let cert =
                CERT_DecodeCertFromPackage(buf.as_mut_ptr() as *mut c_char, buf.len() as c_int);
            if cert.is_null() {
                return Err("CERT_DecodeCertFromPackage failed (not a PEM/DER cert?)".to_string());
            }

            let mut trust_struct = CertTrust::default();
            let tr = CERT_DecodeTrustString(&mut trust_struct, c_trust.as_ptr());
            if tr != SEC_SUCCESS {
                CERT_DestroyCertificate(cert);
                return Err(format!("CERT_DecodeTrustString failed for '{trust}'"));
            }

            let st =
                CERT_AddTempCertToPerm(cert, c_nick.as_ptr() as *mut c_char, &mut trust_struct);
            CERT_DestroyCertificate(cert);
            if st != SEC_SUCCESS {
                return Err("CERT_AddTempCertToPerm failed".to_string());
            }
            Ok(())
        })();

        let _ = NSS_Shutdown();
        result
    }
}
