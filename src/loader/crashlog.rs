//! Fault diagnostics for `pinecone run`.
//!
//! The image we map executes game code that, until the shims are done, will
//! fault somewhere. When it does, the process normally dies silently — worse,
//! the image's CRT startup installs its own top-level exception filter, so a
//! `SetUnhandledExceptionFilter` installed by Pinecone gets replaced before
//! the first interesting fault.
//!
//! A *vectored* exception handler (VEH) runs before any UEF, on every thread,
//! and the guest has no reason to remove it — so this registers one that
//! prints the exception code and faulting address (once) for access
//! violations, giving every run a breadcrumb:
//!
//!   - a tiny/NULL address  -> a call or jump through an unpatched IAT slot;
//!   - an address inside the mapped image -> compute `addr - base` for the RVA
//!     and look it up in the manifest;
//!   - an address in a host/bundled DLL   -> the callee itself choked.
//!
//! The handler never claims the exception (`EXCEPTION_CONTINUE_SEARCH`); it
//! only observes.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

use super::win32;

static PRINTED: AtomicBool = AtomicBool::new(false);

/// `PEXCEPTION_POINTERS` (x64, winnt.h):
///   +0  `PEXCEPTION_RECORD ExceptionRecord`
///   +8  `PCONTEXT ContextRecord`
///
/// `PEXCEPTION_RECORD`:
///   +0  `ULONG ExceptionCode`
///   +4  `ULONG ExceptionFlags`
///   +8  `struct _EXCEPTION_RECORD *ExceptionRecord`
///   +16 `ULONG_PTR ExceptionAddress`
unsafe extern "system" fn observe(pointers: *mut c_void) -> i32 {
    if pointers.is_null() {
        return win32::EXCEPTION_CONTINUE_SEARCH;
    }
    let rec = std::ptr::read_unaligned(pointers as *const *const u8);
    if rec.is_null() {
        return win32::EXCEPTION_CONTINUE_SEARCH;
    }
    let code = std::ptr::read_unaligned(rec as *const u32);
    if code == win32::EXCEPTION_ACCESS_VIOLATION
        && !PRINTED.swap(true, Ordering::Relaxed)
    {
        let address = std::ptr::read_unaligned(rec.add(16) as *const *const u8) as usize;
        // NumberParameters at +24, Information[] at +32: for an AV,
        // [0] = 0 read / 1 write / 8 execute (DEP), [1] = target address.
        let nparams = std::ptr::read_unaligned(rec.add(24) as *const u32) as usize;
        let info0 = std::ptr::read_unaligned(rec.add(32) as *const u64);
        let info1 = if nparams > 1 {
            std::ptr::read_unaligned(rec.add(40) as *const u64)
        } else {
            0
        };
        let kind = match info0 {
            0 => "read",
            1 => "write",
            8 => "execute",
            _ => "unknown-mode",
        };
        eprintln!(
            "pinecone: access violation: instruction {address:#x} tried to {kind} {:#x}",
            info1
        );
    }
    win32::EXCEPTION_CONTINUE_SEARCH
}

/// Install the diagnostic VEH. Call before invoking the entry point.
pub fn install() {
    unsafe {
        win32::AddVectoredExceptionHandler(0, Some(observe));
    }
}