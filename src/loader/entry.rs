//! Entry-point invocation for a mapped image.
//!
//! "The correct subsystem entry" (the retail-shape question settled earlier):
//! retail Scarlett titles — observed on Minecraft Preview 1.18.3064.0 — declare
//! `IMAGE_SUBSYSTEM_WINDOWS_GUI` (2) and are entered like conventional Windows
//! executables. The OS loader calls their entry with no arguments; the CRT's
//! startup routine locates the process environment through the PEB/TEB, which
//! are already valid here because we run inside a real Windows process. That
//! is *not* the UEFI `(ImageHandle, SystemTable)` shape an `EFI_APPLICATION`
//! (10) image would need — those are rejected explicitly.
//!
//! A conventional CRT entry never returns (it ends in `ExitProcess`). If the
//! entry *does* return, the return value is surfaced to the caller as an exit
//! code; whether it means anything is up to the image.

use super::map::MappedImage;
use super::pe::{self, PeResult, subsystem};

/// Invoke the mapped image's entry point on the current thread.
///
/// # Safety
/// The image must be mapped, relocated, its imports resolved, and TLS attached
/// ([`crate::loader::tls::TlsState::attach`]) — the CRT startup reads TLS and
/// calls imported functions immediately. This executes game code.
pub unsafe fn call_entry(mapped: &MappedImage) -> PeResult<i32> {
    match mapped.subsystem() {
        subsystem::WINDOWS | subsystem::WINDOWS_CUI => {}
        subsystem::EFI_APPLICATION => {
            return Err(pe::PeError::NotScarlett(
                "EFI_APPLICATION subsystem entry would need (ImageHandle, SystemTable); \
                 retail titles use IMAGE_SUBSYSTEM_WINDOWS_GUI (2)"
                    .into(),
            ));
        }
        other => {
            return Err(pe::PeError::NotScarlett(format!(
                "cannot invoke entry of subsystem {} ({other})",
                subsystem::name(other)
            )));
        }
    }

    // x64 conventional entry: no arguments, `extern "system"` (Microsoft x64).
    // The declared return value is whatever the CRT leaves in EAX if it ever
    // returns at all — conventional entries end in ExitProcess instead.
    let entry: extern "system" fn() -> i32 = std::mem::transmute(mapped.entry_point());
    let code = entry(); // normally never returns — CRT ends in ExitProcess
    Ok(code)
}