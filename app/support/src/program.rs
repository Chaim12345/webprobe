//! Starting other programs, and the console a program has on Windows (#2017).
//!
//! The desktop app is built for the Windows subsystem: Windows opens no
//! console window beside it. That has two sides:
//!
//! - It has no console for the programs it starts either, so Windows would
//!   open a new window for each `java`, `curl` or `taskkill`. Every program is
//!   therefore started with [`command`], which asks for none
//!   (`scripts/arch-gate.py` counts the places that do not).
//! - Its text (`--version`, a mistake on the command line) would go nowhere.
//!   [`use_parents_console`] borrows the console of the terminal it was
//!   started from, and [`leave_console`] gives it back before the window
//!   opens: a process that stays attached ends with the terminal, and with a
//!   Ctrl+C typed there for something else.
//!
//! `webprobe-headless` and `webprobe-mcp` are console programs and call
//! neither. What they start shares their console, as before.
//!
//! On other systems all of this does nothing.

use std::ffi::OsStr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether this process is a program with a window and no console of its own.
static WINDOWED: AtomicBool = AtomicBool::new(false);

/// A [`Command`] for `program` that opens no console window.
///
/// Do not set creation flags on it: they replace the ones set here.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut cmd = Command::new(program);
    if WINDOWED.load(Ordering::SeqCst) {
        without_console(&mut cmd);
    }
    cmd
}

#[cfg(windows)]
fn without_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn without_console(_: &mut Command) {}

/// For the first line of a program with a window: from now on what it starts
/// gets no console window, and what it prints shows in the terminal it was
/// started from, if there is one. Output that is redirected to a file or a
/// pipe goes there, as for any program.
pub fn use_parents_console() {
    WINDOWED.store(true, Ordering::SeqCst);
    #[cfg(windows)]
    console::attach();
}

/// Give the console of [`use_parents_console`] back. Redirected output is
/// left as it is.
pub fn leave_console() {
    #[cfg(windows)]
    console::leave();
}

#[cfg(windows)]
mod console {
    use std::os::windows::io::IntoRawHandle;
    use std::sync::Mutex;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_UNKNOWN, GetFileType};
    use windows_sys::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, FreeConsole, GetStdHandle, STD_ERROR_HANDLE,
        STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
    };

    /// The standard handles that lead to the borrowed console; `None` while
    /// there is none. A handle is kept as a number: the pointer is not `Send`.
    static BORROWED: Mutex<Option<Vec<(STD_HANDLE, usize)>>> = Mutex::new(None);

    /// What the process was given as `which`, if it can be used.
    fn given(which: STD_HANDLE) -> Option<HANDLE> {
        // SAFETY: both take any value; a handle that is none is an error result.
        unsafe {
            let handle = GetStdHandle(which);
            let usable = !handle.is_null()
                && handle != INVALID_HANDLE_VALUE
                && GetFileType(handle) != FILE_TYPE_UNKNOWN;
            usable.then_some(handle)
        }
    }

    pub(super) fn attach() {
        let mut borrowed = BORROWED.lock().unwrap_or_else(|e| e.into_inner());
        if borrowed.is_some() {
            return;
        }
        // Looked at first: attaching replaces all three, a file or a pipe
        // that output was redirected to included.
        let before = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
            .map(|which| (which, given(which)));
        // SAFETY: no pointers; it fails when the parent has no console.
        if unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } == 0 {
            return;
        }
        let mut set = Vec::new();
        for (which, given) in before {
            let handle = given.unwrap_or_else(|| {
                let opened = (which != STD_INPUT_HANDLE)
                    .then(|| {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open("CONOUT$")
                    })
                    .and_then(Result::ok);
                let handle: HANDLE =
                    opened.map_or(std::ptr::null_mut(), IntoRawHandle::into_raw_handle);
                set.push((which, handle as usize));
                handle
            });
            // SAFETY: the handle the process was given, one this process owns
            // until `leave`, or none.
            unsafe { SetStdHandle(which, handle) };
        }
        *borrowed = Some(set);
    }

    pub(super) fn leave() {
        let Some(set) = (BORROWED.lock().unwrap_or_else(|e| e.into_inner())).take() else {
            return;
        };
        for (which, handle) in set {
            // First the standard handle, then the handle: Windows gives the
            // number of a closed one to the next file that is opened, and a
            // later print would go into that.
            // SAFETY: `attach` opened it, and nothing else closes it.
            unsafe {
                SetStdHandle(which, std::ptr::null_mut());
                if handle != 0 {
                    CloseHandle(handle as HANDLE);
                }
            }
        }
        // SAFETY: no arguments; this process attached itself.
        unsafe { FreeConsole() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Set for the copy of this test binary that the test below starts.
    #[cfg(windows)]
    const CHILD: &str = "WEBPROBE_TEST_CONSOLE_CHILD";

    /// #2017: a program started by the desktop app has no console window.
    /// Seen from inside such a program, which is this test once more.
    #[cfg(windows)]
    #[test]
    fn a_program_the_app_starts_has_no_console_window() {
        use windows_sys::Win32::System::Console::GetConsoleWindow;
        if std::env::var_os(CHILD).is_some() {
            // SAFETY: no arguments.
            let window = !unsafe { GetConsoleWindow() }.is_null();
            println!("console window: {window}");
            return;
        }
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        without_console(&mut cmd);
        let out = cmd
            .args(["--exact", "--nocapture"])
            .arg("program::tests::a_program_the_app_starts_has_no_console_window")
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains("console window: false"), "{said}");
    }

    /// A console program, and any program elsewhere, starts others as before.
    #[test]
    fn a_command_is_the_program_that_was_named() {
        let cmd = command("some-program");
        assert_eq!(cmd.get_program(), "some-program");
        assert_eq!(cmd.get_args().count(), 0);
        assert!(!WINDOWED.load(Ordering::SeqCst), "nobody asked for it here");
    }
}
