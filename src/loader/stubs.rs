//! Runtime stubs for unimplemented imports.
//!
//! When import resolution cannot fill an IAT slot (missing DLL, missing
//! function), the slot stays NULL and the game faults the moment it calls
//! through it — a hard AV at the first GDK call, with no clue which import
//! caused it. Wine-style, we instead generate one tiny logging trampoline per
//! unimplemented thunk in a private RWX region and patch the IAT slot to it:
//!
//! ```text
//! stub:  mov rax, <"dll!func" string>
//!        mov rdx, rax        ; arg2: name
//!        mov ecx, <index>    ; arg1: stub index
//!        mov rax, <log fn>
//!        sub rsp, 8          ; realign: the caller's `call` left rsp 8-mod-16,
//!        call rax            ; and the callee expects it 16-aligned at the call
//!        add rsp, 8
//!        xor eax, eax        ; return 0 (NULL / false / 0)
//!        ret
//! ```
//!
//! The log function prints `dll!func` once per stub index (repeat calls are
//! silent) so a run produces a readable list of everything the game tried to
//! call, and execution continues instead of dying at the first wall. Returning
//! 0 is a placeholder, not an emulation: the real shims (`crate::shims`)
//! replace these stubs one DLL at a time.

use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::Mutex;

use super::imports::ImportReport;
use super::map::MappedImage;
use super::pe::{self, PeResult};
use super::win32;

/// Stub indices already announced; dedupes the per-function log line.
static SEEN: Mutex<Option<HashSet<u32>>> = Mutex::new(None);

/// Reads a NUL-terminated string from game-addressable memory, bounded.
unsafe fn bounded_cstr(p: *const u8) -> String {
    if p.is_null() {
        return "<null>".to_owned();
    }
    let mut len = 0;
    while len < 512 && *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf8_lossy(std::slice::from_raw_parts(p, len)).into_owned()
}

/// The logging trampoline target: prints `name` the first time stub `index`
/// is called by the game, then stays silent for that stub.
unsafe extern "system" fn log_unimplemented(index: u32, name: *const u8) {
    let fresh = SEEN
        .lock()
        .map(|mut g| g.get_or_insert_with(HashSet::new).insert(index))
        .unwrap_or(true); // poisoned lock: log anyway, once-per-run is a nicety
    if fresh {
        let name = bounded_cstr(name);
        eprintln!("pinecone: unimplemented import {name} (stub #{index}) - returning 0");
    }
}

/// One generated stub and the IAT slot it was patched into.
#[derive(Debug, Clone, Copy)]
struct StubEntry {
    index: u32,
    stub: u64,
    iat_rva: u32,
}

/// A block of generated stubs plus their name strings.
///
/// Freed on drop; the mapped image's IAT slots pointing into it must not be
/// called afterwards (in `run`, the table outlives the entry point).
pub struct StubTable {
    region: *mut u8,
    size: usize,
    stubs: Vec<StubEntry>,
}

// Raw pointer inside; the table is only touched from the thread that built it.
unsafe impl Send for StubTable {}
unsafe impl Sync for StubTable {}

impl StubTable {
    /// Generate a stub for every unimplemented thunk in `report` and patch the
    /// mapped IAT. Returns `None` when everything resolved.
    pub fn install(report: &ImportReport, mapped: &MappedImage) -> PeResult<Option<StubTable>> {
        let pending: Vec<&super::imports::ThunkRecord> = report
            .thunks
            .iter()
            .filter(|t| !t.status.implemented())
            .collect();
        if pending.is_empty() {
            return Ok(None);
        }
        // Layout: [stubs: 64 B each][strings][slack]. 64 B per stub keeps the
        // 41-byte trampoline 16-byte aligned and leaves room for a real shim
        // to grow into (jmp rel32 + padding fits).
        let names: Vec<Vec<u8>> = pending
            .iter()
            .map(|t| format!("{}!{}\0", t.dll, t.name).into_bytes())
            .collect();
        let str_total: usize = names.iter().map(|n| n.len()).sum();
        let size = pending.len() * 64 + str_total + 64;
        let region = unsafe {
            win32::VirtualAlloc(
                std::ptr::null_mut(),
                size,
                win32::MEM_COMMIT | win32::MEM_RESERVE,
                win32::PAGE_EXECUTE_READWRITE,
            ) as *mut u8
        };
        if region.is_null() {
            return Err(pe::win32_err("VirtualAlloc failed for stub region"));
        }
        let base = region as usize;
        let log_fn = log_unimplemented as *const () as usize;
        let mut code = base;
        let mut text = base + pending.len() * 64;
        let mut stubs = Vec::with_capacity(pending.len());
        for (i, t) in pending.iter().enumerate() {
            let name_ptr = text as u64;
            unsafe {
                std::ptr::copy_nonoverlapping(names[i].as_ptr(), text as *mut u8, names[i].len());
                text += names[i].len();

                let w = code as *mut u8;
                // mov rax, imm64 (name)      48 B8 <8>
                *w = 0x48;
                *w.add(1) = 0xB8;
                std::ptr::copy_nonoverlapping(
                    &name_ptr as *const u64 as *const u8,
                    w.add(2),
                    8,
                );
                // mov rdx, rax               48 89 C2
                *w.add(10) = 0x48;
                *w.add(11) = 0x89;
                *w.add(12) = 0xC2;
                // mov ecx, imm32 (index)     B9 <4>
                *w.add(13) = 0xB9;
                (w.add(14) as *mut u32).write_unaligned(i as u32);
                // mov rax, imm64 (log fn)    48 B8 <8>
                *w.add(18) = 0x48;
                *w.add(19) = 0xB8;
                (w.add(20) as *mut u64).write_unaligned(log_fn as u64);
                // sub rsp, 8                 48 83 EC 08  — the game called us
                // with rsp 8-mod-16 (its `call` pushed the return address);
                // the log function is ordinary Rust and expects a 16-aligned
                // rsp at our internal calls, or its aligned stack spills fault.
                *w.add(28) = 0x48;
                *w.add(29) = 0x83;
                *w.add(30) = 0xEC;
                *w.add(31) = 0x08;
                // call rax                   FF D0
                *w.add(32) = 0xFF;
                *w.add(33) = 0xD0;
                // add rsp, 8                 48 83 C4 08
                *w.add(34) = 0x48;
                *w.add(35) = 0x83;
                *w.add(36) = 0xC4;
                *w.add(37) = 0x08;
                // xor eax, eax               31 C0
                *w.add(38) = 0x31;
                *w.add(39) = 0xC0;
                // ret                        C3
                *w.add(40) = 0xC3;
            }
            stubs.push(StubEntry {
                index: i as u32,
                stub: code as u64,
                iat_rva: t.iat_rva,
            });
            code += 64;
        }
        // Patch the IAT slots. A slot outside the mapped image cannot be
        // patched; the stub still exists (and counts), it just has nowhere to
        // be pointed — the manifest lists it as unimplemented either way.
        for e in &stubs {
            if e.iat_rva as usize + 8 <= mapped.size {
                let iat = mapped.base as usize + e.iat_rva as usize;
                unsafe { (iat as *mut u64).write_unaligned(e.stub) };
            }
        }
        Ok(Some(StubTable {
            region,
            size,
            stubs,
        }))
    }

    /// Number of stubs generated (and IAT slots patched, when in bounds).
    pub fn count(&self) -> usize {
        self.stubs.len()
    }
}

impl Drop for StubTable {
    fn drop(&mut self) {
        if !self.region.is_null() {
            unsafe {
                win32::VirtualFree(self.region as *mut c_void, 0, win32::MEM_RELEASE);
            }
            self.region = std::ptr::null_mut();
        }
    }
}