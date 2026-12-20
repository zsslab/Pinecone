//! Mapping a parsed [`PeImage`] into the process: `VirtualAlloc`, section
//! copy, base relocations, TLS template exposure. Entry invocation lives in
//! [`crate::loader::entry`], TLS runtime in [`crate::loader::tls`].

use std::ffi::c_void;

use super::pe::{self, PeImage, PeResult};
use super::win32;

/// Summary info carried alongside a mapped image (the full parse tree borrows
/// the file, the mapped image owns the allocation).
#[derive(Debug, Clone)]
pub struct PeImageRef {
    pub entry_rva: u32,
    pub subsystem: u16,
    pub tls: Option<pe::TlsDirectory>,
}

/// A PE image mapped into this process with relocations applied.
pub struct MappedImage {
    pub base: *mut u8,
    pub actual_base: u64,
    pub preferred_base: u64,
    pub at_preferred_base: bool,
    pub size: usize,
    /// Number of DIR64/HIGHLOW fixups applied.
    pub reloc_applied: usize,
    pub image: PeImageRef,
}

// SAFETY: the pointer is only used single-threaded through this API for now.
unsafe impl Send for MappedImage {}
unsafe impl Sync for MappedImage {}

impl MappedImage {
    /// Resolve an RVA against the actual base.
    #[inline]
    pub fn rva<T>(&self, rva: u32) -> *const T {
        unsafe { (self.base as *const u8).add(rva as usize).cast::<T>() }
    }

    /// Resolve an RVA against the actual base for writing.
    #[inline]
    pub fn rva_mut<T>(&self, rva: u32) -> *mut T {
        unsafe { (self.base as *mut u8).add(rva as usize).cast::<T>() }
    }

    /// Absolute address of the entry point.
    #[inline]
    pub fn entry_point(&self) -> *const c_void {
        unsafe { (self.base as *const u8).add(self.image.entry_rva as usize).cast() }
    }

    /// The declared subsystem (see [`pe::subsystem`] for names).
    #[inline]
    pub fn subsystem(&self) -> u16 {
        self.image.subsystem
    }

    /// TLS callback RVAs, if the image has a TLS directory.
    pub fn tls_callbacks(&self) -> &[u32] {
        match &self.image.tls {
            Some(t) => &t.callbacks,
            None => &[],
        }
    }

    /// Release the mapping.
    pub fn unmap(mut self) {
        if !self.base.is_null() {
            unsafe {
                win32::VirtualFree(self.base.cast(), 0, win32::MEM_RELEASE);
            }
        }
        self.base = std::ptr::null_mut();
    }
}

impl Drop for MappedImage {
    fn drop(&mut self) {
        if !self.base.is_null() {
            unsafe {
                win32::VirtualFree(self.base.cast(), 0, win32::MEM_RELEASE);
            }
        }
    }
}

impl<'a> PeImage<'a> {
    /// Map the image into this process and apply relocations.
    pub fn map(&self) -> PeResult<MappedImage> {
        let size = (self.optional_header.size_of_image as usize)
            .next_multiple_of(0x1000)
            .max(0x1000);

        // Prefer the image's own base (keeps delta = 0 and the IAT sane); fall back
        // to any base and let relocations do the work.
        let preferred = self.optional_header.image_base as *mut c_void;
        let mut base = unsafe {
            win32::VirtualAlloc(
                if preferred as usize != 0 { preferred } else { std::ptr::null_mut() },
                size,
                win32::MEM_RESERVE | win32::MEM_COMMIT,
                win32::PAGE_EXECUTE_READWRITE,
            )
        };
        let at_preferred = !base.is_null();
        if base.is_null() {
            base = unsafe {
                win32::VirtualAlloc(
                    std::ptr::null_mut(),
                    size,
                    win32::MEM_RESERVE | win32::MEM_COMMIT,
                    win32::PAGE_EXECUTE_READWRITE,
                )
            };
        }
        if base.is_null() {
            return Err(pe::win32_err("VirtualAlloc"));
        }
        let base_addr = base as usize;
        let actual_base = base_addr as u64;

        // Copy headers.
        let head = self.optional_header.size_of_headers as usize;
        unsafe {
            std::ptr::copy_nonoverlapping(self.bytes.as_ptr(), base as *mut u8, head.min(self.bytes.len()));
        }

        // Copy sections (raw data; virtual size may exceed raw size -> zero tail).
        for s in &self.sections {
            if s.virtual_address == 0 || s.virtual_size == 0 {
                continue;
            }
            if s.pointer_to_raw_data as usize >= self.bytes.len() {
                continue; // raw data past EOF; treat as all-zero (BSS-like)
            }
            let dst = unsafe { base.add(s.virtual_address as usize) };
            let raw_len =
                (s.size_of_raw_data as usize).min(self.bytes.len() - s.pointer_to_raw_data as usize);
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.bytes[s.pointer_to_raw_data as usize..].as_ptr(),
                    dst as *mut u8,
                    raw_len,
                );
                // Zero-fill the gap between raw data end and virtual size (BSS).
                if (s.virtual_size as usize) > raw_len {
                    std::ptr::write_bytes(
                        dst.add(raw_len),
                        0,
                        s.virtual_size as usize - raw_len,
                    );
                }
            }
        }

        // Base relocations.
        let delta = actual_base as isize - self.optional_header.image_base as isize;
        let mut reloc_applied = 0usize;
        if delta != 0 {
            for block in &self.relocations {
                if block.page_rva as usize + 0x1000 > size {
                    continue; // block outside the image; skip defensively
                }
                let page = unsafe { base.add(block.page_rva as usize) } as *mut u64;
                for &(rtype, off) in &block.entries {
                    let cell = unsafe { page.add(off as usize / 8) } as *mut u64;
                    match rtype {
                        pe::reloc_type::ABSOLUTE => {}
                        pe::reloc_type::DIR64 => unsafe {
                            *cell = (*cell as i64).wrapping_add(delta as i64) as u64;
                            reloc_applied += 1;
                        },
                        pe::reloc_type::HIGHLOW => unsafe {
                            // Add the delta (truncated to 32 bits, signed) to the low half.
                            let p32 = cell as *mut u32;
                            *p32 = (*p32 as i32).wrapping_add(delta as i32) as u32;
                            reloc_applied += 1;
                        },
                        other => {
                            // Unsupported type on x64; leave untouched and count it.
                            let _ = other;
                        }
                    }
                }
            }
        }

        Ok(MappedImage {
            base: base as *mut u8,
            actual_base,
            preferred_base: self.optional_header.image_base,
            at_preferred_base: at_preferred,
            size,
            reloc_applied,
            image: PeImageRef {
                entry_rva: self.optional_header.address_of_entry_point,
                subsystem: self.optional_header.subsystem,
                tls: self.tls.clone(),
            },
        })
    }
}