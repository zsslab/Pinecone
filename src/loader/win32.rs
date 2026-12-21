//! Shared Win32 FFI declarations for the loader (kernel32).
//!
//! Everything the loader needs from the OS in one place: memory (mapping the
//! image, TLS storage), module loading (import resolution, including the
//! search-flag variants that keep the current directory out of the lookup
//! path), and TLS slot management.

use std::ffi::c_void;

pub const MEM_COMMIT: u32 = 0x0000_1000;
pub const MEM_RESERVE: u32 = 0x0000_2000;
pub const MEM_RELEASE: u32 = 0x0000_8000;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_READWRITE: u32 = 0x04;

/// `LoadLibraryExA` search flags: the loading module's own directory plus
/// directories added with `AddDllDirectory`. Deliberately excludes the current
/// directory — a game folder must never satisfy a system import by name.
pub const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0000_0200;
pub const LOAD_LIBRARY_SEARCH_USER_DIRS: u32 = 0x0000_0400;

/// Value `TlsAlloc` returns on failure.
pub const TLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;

/// `SetUnhandledExceptionFilter` return values.
pub const EXCEPTION_EXECUTE_HANDLER: i32 = 1;
pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

/// Exception codes worth reporting in the crash log.
pub const EXCEPTION_ACCESS_VIOLATION: u32 = 0xC000_0005;

#[link(name = "kernel32")]
extern "system" {
    /// `AddVectoredExceptionHandler`: runs before any top-level filter, on
    /// every thread; `FirstHandler = 0` appends to the chain.
    pub fn AddVectoredExceptionHandler(
        first_handler: u32,
        handler: Option<unsafe extern "system" fn(*mut c_void) -> i32>,
    ) -> *mut c_void;
    pub fn VirtualAlloc(
        lp_address: *mut c_void,
        dw_size: usize,
        fl_alloc_type: u32,
        fl_protect: u32,
    ) -> *mut c_void;
    pub fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
    pub fn LoadLibraryA(lp_lib_file_name: *const i8) -> *mut c_void;
    pub fn LoadLibraryExA(
        lp_lib_file_name: *const i8,
        h_file: *mut c_void,
        dw_flags: u32,
    ) -> *mut c_void;
    pub fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const i8) -> *mut c_void;
    pub fn TlsAlloc() -> u32;
    pub fn TlsSetValue(dw_tls_index: u32, lp_tls_value: *mut c_void) -> i32;
    pub fn TlsFree(dw_tls_index: u32) -> i32;
}