// Copyright (c) 2026, NOFire AI
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Raw mode and its restore on Windows: the console input mode, the C
//! runtime's signal handlers and a vectored exception handler.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use windows_sys::Win32::Foundation::{
    EXCEPTION_ACCESS_VIOLATION, EXCEPTION_ARRAY_BOUNDS_EXCEEDED, EXCEPTION_DATATYPE_MISALIGNMENT,
    EXCEPTION_FLT_DIVIDE_BY_ZERO, EXCEPTION_FLT_INVALID_OPERATION, EXCEPTION_ILLEGAL_INSTRUCTION,
    EXCEPTION_INT_DIVIDE_BY_ZERO, EXCEPTION_IN_PAGE_ERROR, EXCEPTION_PRIV_INSTRUCTION,
    EXCEPTION_STACK_OVERFLOW, NTSTATUS, STATUS_HEAP_CORRUPTION,
};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_ECHO_INPUT,
    ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, STD_INPUT_HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
};

/// Stdin in raw mode for the guest console, restored on drop: the console
/// input mode on Windows.
pub(crate) struct RawTerm {
    /// The mode the console input had before, restored on drop.
    orig: CONSOLE_MODE,
}

impl RawTerm {
    /// Puts the console input in raw mode, or returns `None` when stdin is not
    /// a console or its mode cannot be changed.
    ///
    /// Raw mode clears `ENABLE_LINE_INPUT`, `ENABLE_ECHO_INPUT` and
    /// `ENABLE_PROCESSED_INPUT` and sets `ENABLE_VIRTUAL_TERMINAL_INPUT`. The
    /// mode is published in [`SAVED_MODE`] before it is set.
    pub(crate) fn enable() -> Option<RawTerm> {
        // SAFETY: the calls only read or write the console mode through the
        // handle `GetStdHandle` returns. Each result is checked.
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            let mut orig: CONSOLE_MODE = 0;
            if handle.is_null() || GetConsoleMode(handle, &mut orig) == 0 {
                return None;
            }
            let raw = (orig & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            SAVED_MODE.store(orig, Ordering::SeqCst);
            SAVED_SET.store(true, Ordering::SeqCst);
            if SetConsoleMode(handle, raw) == 0 {
                SAVED_SET.store(false, Ordering::SeqCst);
                return None;
            }
            Some(RawTerm { orig })
        }
    }

    /// Restores the console mode a [`RawTerm`] in effect replaced, if any.
    ///
    /// Any thread can call it, the console control handler's included.
    pub(crate) fn restore_saved() {
        if SAVED_SET.load(Ordering::SeqCst) {
            set_mode(SAVED_MODE.load(Ordering::SeqCst));
        }
    }
}

/// Sets the console input mode, ignoring a failure, since the callers are
/// restoring a mode on the way out.
fn set_mode(mode: CONSOLE_MODE) {
    // SAFETY: the call only writes the console mode through the handle
    // `GetStdHandle` returns.
    unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        if !handle.is_null() {
            SetConsoleMode(handle, mode);
        }
    }
}

impl Drop for RawTerm {
    fn drop(&mut self) {
        set_mode(self.orig);
        SAVED_SET.store(false, Ordering::SeqCst);
    }
}

/// The console mode stdin had before raw mode, valid while [`SAVED_SET`] is.
static SAVED_MODE: AtomicU32 = AtomicU32::new(0);

/// Whether a [`RawTerm`] is in effect and [`SAVED_MODE`] holds its mode.
static SAVED_SET: AtomicBool = AtomicBool::new(false);

/// Returns the signals [`restore_on_fatal_signals`] restores the terminal on:
/// the ones the C runtime raises on Windows.
#[must_use]
pub fn fatal_signals() -> Vec<libc::c_int> {
    vec![libc::SIGABRT, libc::SIGFPE, libc::SIGILL, libc::SIGSEGV]
}

/// Makes each of [`fatal_signals`] restore the console mode before it ends
/// the process, and a vectored exception handler do the same for the hardware
/// faults the C runtime does not turn into a signal.
///
/// Each signal handler, installed with the C runtime's `signal`, restores the
/// mode and raises the signal again with `SIG_DFL`. The vectored handler
/// (`restore_console_handler`) is installed once, first in line, and
/// restores the mode when `restores_console_for` says the code is a fault;
/// it always lets the search continue, so the process ends as it would have.
/// It leaves out 0xE06D7363, the C++ throw code a Rust panic unwinds through
/// on MSVC, and the debugger's codes, which are not the end of the process.
/// A fault `WinHvEmulation.dll` handles itself would restore the mode early,
/// at the cost of raw input for the rest of the run. `TerminateProcess` from
/// outside cannot be caught, so a kill from outside still leaves the console
/// raw. Compile-checked only; not run on Windows.
///
/// # Errors
///
/// Errors if a handler cannot be installed.
pub fn restore_on_fatal_signals() -> io::Result<()> {
    for signal in fatal_signals() {
        // SAFETY: `handler` takes the signal number and makes only the calls
        // the C runtime allows in a signal handler.
        let previous = unsafe { libc::signal(signal, handler as *const () as libc::sighandler_t) };
        if previous == libc::SIG_ERR as libc::sighandler_t {
            return Err(io::Error::last_os_error());
        }
    }
    static VECTORED: std::sync::Once = std::sync::Once::new();
    let mut result = Ok(());
    VECTORED.call_once(|| {
        // SAFETY: the handler is an `extern "system"` function that lives for
        // the whole process and makes only console calls.
        let handle = unsafe { AddVectoredExceptionHandler(1, Some(restore_console_handler)) };
        if handle.is_null() {
            result = Err(io::Error::last_os_error());
        }
    });
    result
}

/// The vectored exception handler: restores the console mode for a fault and
/// returns `EXCEPTION_CONTINUE_SEARCH` on every path, so the exception goes on
/// to the handlers behind it.
///
/// Follows OpenVMM's `support/trycopy/src/lib.rs` (706-745) for the shape.
unsafe extern "system" fn restore_console_handler(pointers: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: Windows passes a valid `EXCEPTION_POINTERS` with a valid record;
    // both are checked for null all the same.
    let record = unsafe {
        match pointers.as_ref().and_then(|p| p.ExceptionRecord.as_ref()) {
            Some(record) => record,
            None => return EXCEPTION_CONTINUE_SEARCH,
        }
    };
    let code = record.ExceptionCode as u32;
    if restores_console_for(code) {
        RawTerm::restore_saved();
        let params = (record.NumberParameters as usize).min(record.ExceptionInformation.len());
        report_fault(
            code,
            record.ExceptionAddress as usize,
            &record.ExceptionInformation[..params],
        );
    }
    EXCEPTION_CONTINUE_SEARCH
}

/// Writes one line about a fault to stderr: the code, the faulting address,
/// where the image is loaded, the offset of the address in it and the
/// exception's parameters. For an access violation those are the kind of
/// access (0 a read, 1 a write, 8 an execute) and the address it touched.
///
/// The offset is what a symbolizer takes with the binary and its PDB. The
/// line is built in a buffer on the stack and written with `WriteFile`, since
/// the handler may run on a thread whose heap or stderr lock is not usable.
fn report_fault(code: u32, address: usize, params: &[usize]) {
    use std::fmt::Write;

    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    use windows_sys::Win32::System::Console::STD_ERROR_HANDLE;
    extern "C" {
        /// The first byte of the loaded image, which the linker defines.
        static __ImageBase: u8;
    }
    // Only the address of the linker's symbol is taken, never its value.
    let base = std::ptr::addr_of!(__ImageBase) as usize;
    let mut line = FaultLine::new();
    // A `FaultLine` never fails a write; it drops what does not fit.
    let _ = write!(
        line,
        "[hvi] fatal exception {code:#x} at {address:#x}, image base {base:#x}, offset {:#x}",
        address.wrapping_sub(base)
    );
    for param in params.iter().take(4) {
        let _ = write!(line, ", param {param:#x}");
    }
    let _ = line.write_str("\r\n");
    let mut written = 0u32;
    // SAFETY: the buffer is live for the call and `len` bytes of it are
    // initialized; a failed write is ignored, there is nowhere to report it.
    unsafe {
        let handle = GetStdHandle(STD_ERROR_HANDLE);
        WriteFile(
            handle,
            line.buf.as_ptr(),
            line.len as u32,
            &mut written,
            std::ptr::null_mut(),
        );
    }
}

/// A line of text built without the heap, for [`report_fault`]. Text that
/// does not fit is dropped.
struct FaultLine {
    /// The bytes of the line.
    buf: [u8; 240],
    /// How many of them are set.
    len: usize,
}

impl FaultLine {
    /// Returns an empty line.
    fn new() -> Self {
        Self {
            buf: [0; 240],
            len: 0,
        }
    }
}

impl std::fmt::Write for FaultLine {
    /// Appends `text`, or as much of it as fits.
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        let n = text.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&text.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Restores the console mode and raises `signal` again with its default
/// action.
extern "C" fn handler(signal: libc::c_int) {
    RawTerm::restore_saved();
    // SAFETY: resetting the action and raising are what the C runtime
    // expects of a handler that passes the signal on.
    unsafe {
        libc::signal(signal, libc::SIG_DFL as libc::sighandler_t);
        libc::raise(signal);
    }
}

/// Returns whether a structured exception with `code` is a fault that may end
/// the process, so a vectored handler should restore the console mode first.
///
/// The codes are the hardware faults: an access violation, an in-page error,
/// an illegal or privileged instruction, an integer or floating-point divide
/// by zero, an invalid floating-point operation, a stack overflow, an array
/// bounds or alignment fault, and heap corruption. A C++ throw (0xE06D7363),
/// which a Rust panic unwinds through on MSVC, is not one. Neither are the
/// debugger's codes: a breakpoint, a single step, a guard page and
/// `DBG_PRINTEXCEPTION_C`.
pub(crate) fn restores_console_for(code: u32) -> bool {
    const FAULTS: [NTSTATUS; 11] = [
        EXCEPTION_ACCESS_VIOLATION,
        EXCEPTION_IN_PAGE_ERROR,
        EXCEPTION_ILLEGAL_INSTRUCTION,
        EXCEPTION_PRIV_INSTRUCTION,
        EXCEPTION_INT_DIVIDE_BY_ZERO,
        EXCEPTION_STACK_OVERFLOW,
        EXCEPTION_ARRAY_BOUNDS_EXCEEDED,
        EXCEPTION_DATATYPE_MISALIGNMENT,
        EXCEPTION_FLT_DIVIDE_BY_ZERO,
        EXCEPTION_FLT_INVALID_OPERATION,
        STATUS_HEAP_CORRUPTION,
    ];
    FAULTS.contains(&(code as NTSTATUS))
}

/// Returns what a wait for `stdin` waits on: its handle, which is signaled
/// while the console holds an input record.
pub(crate) fn stdin_waitable(stdin: &std::io::Stdin) -> crate::teardown::Waitable<'_> {
    use std::os::windows::io::AsHandle;
    stdin.as_handle()
}

/// Reads one byte of stdin with `ReadFile` on the raw handle, with no
/// buffering.
///
/// The wait for stdin also returns for console events that are not keys, such
/// as focus or mouse events, and the read then blocks until a key. The stop's
/// kick, `CancelSynchronousIo`, ends it with `ERROR_OPERATION_ABORTED`.
pub(crate) fn read_byte() -> super::Input {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_OPERATION_ABORTED;
    use windows_sys::Win32::Storage::FileSystem::ReadFile;

    let mut byte = 0u8;
    let mut read = 0u32;
    // SAFETY: reads at most one byte into `byte` from the stdin handle, which
    // the process keeps open; `read` and `byte` outlive the call.
    let ok = unsafe {
        ReadFile(
            std::io::stdin().as_raw_handle(),
            &mut byte,
            1,
            &mut read,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32)
        {
            super::Input::Kicked
        } else {
            super::Input::End
        };
    }
    if read == 0 {
        return super::Input::End;
    }
    super::Input::Byte(byte)
}

#[cfg(test)]
mod fault_line_tests {
    use std::fmt::Write;

    use super::FaultLine;

    #[test]
    fn a_fault_line_drops_what_does_not_fit() {
        let mut line = FaultLine::new();
        for _ in 0..40 {
            write!(line, "0123456789").unwrap();
        }
        assert_eq!(line.len, line.buf.len());
        write!(line, "{:#x}", 1).unwrap();
        assert_eq!(line.len, line.buf.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{
        DBG_PRINTEXCEPTION_C, EXCEPTION_BREAKPOINT, EXCEPTION_GUARD_PAGE, EXCEPTION_SINGLE_STEP,
    };

    #[test]
    fn restores_console_for_faults_only() {
        for code in [
            EXCEPTION_ACCESS_VIOLATION,
            EXCEPTION_IN_PAGE_ERROR,
            EXCEPTION_ILLEGAL_INSTRUCTION,
            EXCEPTION_PRIV_INSTRUCTION,
            EXCEPTION_INT_DIVIDE_BY_ZERO,
            EXCEPTION_STACK_OVERFLOW,
            EXCEPTION_ARRAY_BOUNDS_EXCEEDED,
            EXCEPTION_DATATYPE_MISALIGNMENT,
            EXCEPTION_FLT_DIVIDE_BY_ZERO,
            EXCEPTION_FLT_INVALID_OPERATION,
            STATUS_HEAP_CORRUPTION,
        ] {
            assert!(restores_console_for(code as u32), "{code:#x} is a fault");
        }
        for code in [
            // The C++ throw code a Rust panic unwinds through on MSVC.
            0xE06D_7363,
            EXCEPTION_BREAKPOINT as u32,
            EXCEPTION_SINGLE_STEP as u32,
            EXCEPTION_GUARD_PAGE as u32,
            DBG_PRINTEXCEPTION_C as u32,
            0,
        ] {
            assert!(!restores_console_for(code), "{code:#x} is not a fault");
        }
    }

    /// The second call finds the handler installed and does nothing.
    #[test]
    fn the_vectored_handler_installs_once() {
        restore_on_fatal_signals().unwrap();
        restore_on_fatal_signals().unwrap();
    }
}
