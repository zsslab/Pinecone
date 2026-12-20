//! TLS runtime for a manually mapped image.
//!
//! The Windows loader normally sets up TLS as part of mapping a module: it
//! allocates a TLS index, copies the image's TLS template into per-thread
//! storage, writes the index into the image's `AddressOfIndex` cell, and calls
//! every TLS callback. A manual mapper owes the image all of that, or its CRT
//! startup (and anything using `__tls_array`) walks straight into garbage.
//!
//! [`TlsState::attach`] does exactly that for the *current* thread:
//!
//! 1. `TlsAlloc` a slot; on failure, bail.
//! 2. Allocate storage of `template + zero-fill` bytes (aligned per the
//!    directory's `Characteristics`), copy the template out of the mapped
//!    image, zero the fill.
//! 3. Write the index into the mapped `AddressOfIndex` cell (x64: 8-byte cell).
//! 4. `TlsSetValue` so the CRT can find the data for this thread.
//! 5. Call each TLS callback with reason [`DLL_THREAD_ATTACH`], passing the
//!    image base as `DllHandle`.
//!
//! Callback reason values follow `winnt.h` (TLS callback documentation):
//! 0 = DLL_THREAD_DETACH, 1 = DLL_THREAD_ATTACH, 2 = DLL_PROCESS_DETACH,
//! 3 = DLL_PROCESS_ATTACH. A real loader calls callbacks with
//! DLL_PROCESS_ATTACH once per process plus DLL_THREAD_ATTACH per thread;
//! injection-style manual mappers — which is what this is — attach the
//! mapping thread itself, so DLL_THREAD_ATTACH is the reason used here.
//!
//! Limitation: threads the mapped image creates later will not get TLS storage
//! or callbacks unless something re-runs [`TlsState::attach_for_thread`]. That
//! hooks into thread creation and lands with the entry/execution stage.

use std::ffi::c_void;

use super::map::MappedImage;
use super::pe::{self, PeResult};
use super::win32;

pub const DLL_THREAD_DETACH: u32 = 0;
pub const DLL_THREAD_ATTACH: u32 = 1;
pub const DLL_PROCESS_DETACH: u32 = 2;
pub const DLL_PROCESS_ATTACH: u32 = 3;

/// `void CALLBACK TlsCallbackA(PVOID DllHandle, DWORD Reason, PVOID Reserved)`
type TlsCallback = unsafe extern "system" fn(*mut c_void, u32, *mut c_void);

/// Per-process TLS state created by [`TlsState::attach`].
///
/// Holds the TLS index, the storage allocated for the attaching thread, and
/// enough context to call the image's callbacks on [`TlsState::detach`].
pub struct TlsState {
    index: u32,
    data: *mut c_void,
    size: usize,
}

// SAFETY: the storage is process-lifetime memory owned by this struct; the
// pointer is not shared with the OS beyond TlsSetValue.
unsafe impl Send for TlsState {}
unsafe impl Sync for TlsState {}

impl TlsState {
    /// Set up TLS for a mapped image on the current thread. Returns `Ok(None)`
    /// when the image has no TLS directory.
    ///
    /// # Safety
    /// The mapped image must be fully mapped (relocations applied, imports
    /// resolved). Calling the image's TLS callbacks executes game code.
    pub unsafe fn attach(mapped: &MappedImage) -> PeResult<Option<TlsState>> {
        let Some(tls) = mapped.image.tls.as_ref() else {
            return Ok(None);
        };
        attach_for(mapped, tls)
    }

    /// Run the image's TLS callbacks for a thread that just started (used when
    /// hooking thread creation later; the storage itself is per-`TlsState`).
    ///
    /// # Safety
    /// Same as [`TlsState::attach`]: executes game code.
    pub unsafe fn call_thread_attach(mapped: &MappedImage) -> PeResult<()> {
        let Some(tls) = mapped.image.tls.as_ref() else {
            return Ok(());
        };
        call_callbacks(mapped, tls, DLL_THREAD_ATTACH)
    }

    /// The TLS index allocated for this state.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The storage bound to this thread (template + zero-fill).
    pub fn data(&self) -> *mut c_void {
        self.data
    }

    /// Call the image's TLS callbacks with [`DLL_THREAD_DETACH`], release the
    /// TLS slot and free the storage. Safe to call more than once.
    ///
    /// # Safety
    /// Executes game code (the callbacks' detach path).
    pub unsafe fn detach(&mut self, mapped: &MappedImage) {
        if let Some(tls) = mapped.image.tls.as_ref() {
            let _ = call_callbacks(mapped, tls, DLL_THREAD_DETACH);
        }
        if self.index != win32::TLS_OUT_OF_INDEXES {
            win32::TlsFree(self.index);
            self.index = win32::TLS_OUT_OF_INDEXES;
        }
        if !self.data.is_null() {
            win32::VirtualFree(self.data, 0, win32::MEM_RELEASE);
            self.data = std::ptr::null_mut();
            self.size = 0;
        }
    }
}

impl Drop for TlsState {
    fn drop(&mut self) {
        // Free resources but do NOT run callbacks here: Drop can fire at any
        // point (including unwinding), and calling game code from a destructor
        // is a good way to turn one crash into two. Call `detach` explicitly.
        if self.index != win32::TLS_OUT_OF_INDEXES {
            unsafe {
                win32::TlsFree(self.index);
            }
            self.index = win32::TLS_OUT_OF_INDEXES;
        }
        if !self.data.is_null() {
            unsafe {
                win32::VirtualFree(self.data, 0, win32::MEM_RELEASE);
            }
            self.data = std::ptr::null_mut();
        }
    }
}

unsafe fn attach_for(
    mapped: &MappedImage,
    tls: &pe::TlsDirectory,
) -> PeResult<Option<TlsState>> {
    // 1. TLS index.
    let index = win32::TlsAlloc();
    if index == win32::TLS_OUT_OF_INDEXES {
        return Err(pe::win32_err("TlsAlloc"));
    }

    // 2. Storage: template + zero-fill, aligned.
    let template = (tls.end_of_raw_data - tls.start_of_raw_data) as usize;
    let align = tls_alignment(tls.characteristics);
    let total = (template + tls.size_of_zero_fill as usize)
        .next_multiple_of(align)
        .max(align);
    let data = win32::VirtualAlloc(
        std::ptr::null_mut(),
        total,
        win32::MEM_RESERVE | win32::MEM_COMMIT,
        win32::PAGE_READWRITE,
    );
    if data.is_null() {
        win32::TlsFree(index);
        return Err(pe::win32_err("VirtualAlloc (TLS storage)"));
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            mapped.base.add(tls.start_of_raw_data as usize),
            data as *mut u8,
            template,
        );
        std::ptr::write_bytes((data as *mut u8).add(template), 0, total - template);
    }

    // 3. Index cell in the mapped image (x64 cell is 8 bytes).
    if tls.address_of_index != 0 {
        unsafe {
            *mapped.rva_mut::<u64>(tls.address_of_index as u32) = index as u64;
        }
    }

    // 4. Bind to this thread.
    if win32::TlsSetValue(index, data) == 0 {
        win32::VirtualFree(data, 0, win32::MEM_RELEASE);
        win32::TlsFree(index);
        return Err(pe::win32_err("TlsSetValue"));
    }

    // 5. Callbacks.
    call_callbacks(mapped, tls, DLL_THREAD_ATTACH)?;

    Ok(Some(TlsState { index, data, size: total }))
}

unsafe fn call_callbacks(
    mapped: &MappedImage,
    tls: &pe::TlsDirectory,
    reason: u32,
) -> PeResult<()> {
    for &rva in &tls.callbacks {
        let cb: TlsCallback = std::mem::transmute(mapped.base.add(rva as usize));
        cb(mapped.base.cast(), reason, std::ptr::null_mut());
    }
    Ok(())
}

/// TLS storage alignment from `IMAGE_TLS_DIRECTORY.Characteristics`. The low
/// bits hold a power-of-two exponent; images that leave it 0 still expect at
/// least pointer alignment on x64.
fn tls_alignment(characteristics: u32) -> usize {
    if characteristics == 0 {
        8
    } else {
        (1usize << (characteristics & 0x3F)).max(8)
    }
}