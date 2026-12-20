//! F-25 sample guest (design 6.8): one passive check, "Wasm sample: Server
//! header disclosure". Reads the response through the `webprobe.v1`
//! exchange imports and reports an issue when a `Server` header is present.
//!
//! `no_std`, no allocator: the guest ABI is four `extern "C"` imports and
//! two exports (`register`, `check`), all over the default linear memory
//! the cdylib exports.

#![no_std]

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[link(wasm_import_module = "webprobe.v1")]
extern "C" {
    fn register_passive_check(name_ptr: i32, name_len: i32, severity: i32, confidence: i32)
        -> i32;
    fn issue(check_id: i32, detail_ptr: i32, detail_len: i32, severity: i32, confidence: i32);
    fn exchange_len(which: i32) -> i32;
    fn exchange_read(which: i32, offset: i32, ptr: i32, len: i32) -> i32;
}

const NAME: &[u8] = b"Wasm sample: Server header disclosure";
const DETAIL: &[u8] = b"the response discloses its Server header";
// Severity 0 = info, confidence 2 = certain (host.rs severity_name /
// confidence_name).
const SEVERITY: i32 = 0;
const CONFIDENCE: i32 = 2;
// Matches at a line start only: CR LF "Server:". A response head always
// uses CRLF, so the needle never fires on a body mention mid-line.
const NEEDLE: &[u8] = b"\r\nServer:";

const CHUNK: usize = 4096;
// Longest span the scan can miss if it ends exactly at a chunk edge.
const OVERLAP: usize = NEEDLE.len() - 1;

static mut BUF: [u8; CHUNK] = [0; CHUNK];

/// The host calls this once at load; every check the guest wants is
/// registered here. The returned id is what `check` receives.
#[no_mangle]
pub extern "C" fn register() {
    unsafe {
        register_passive_check(
            NAME.as_ptr() as i32,
            NAME.len() as i32,
            SEVERITY,
            CONFIDENCE,
        );
    }
}

/// One passive invocation: `which = 1` is the response. Scans in CHUNK
/// windows with OVERLAP so a header on a window edge is still found.
#[no_mangle]
pub extern "C" fn check(check_id: i32) {
    let total = unsafe { exchange_len(1) };
    if total < 0 {
        return;
    }
    let mut offset = 0i32;
    while offset < total {
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
        let want = (total - offset).min(CHUNK as i32);
        let got = unsafe { exchange_read(1, offset, buf.as_mut_ptr() as i32, want) };
        if got <= 0 {
            return;
        }
        let window = &buf[..got as usize];
        if contains(window, NEEDLE) {
            unsafe {
                issue(
                    check_id,
                    DETAIL.as_ptr() as i32,
                    DETAIL.len() as i32,
                    SEVERITY,
                    CONFIDENCE,
                );
            }
            return;
        }
        // Step back so a needle split across this window's end is re-read.
        let next = offset + got - OVERLAP as i32;
        offset = if next > offset { next } else { offset + got };
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
