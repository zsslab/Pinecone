//! PE parsing: validate an image and index its sections, data directories,
//! base relocations, TLS directory and import table. Pure parsing — no memory
//! is touched here; see [`crate::loader::map`] for mapping and relocations.

use std::fmt;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum PeError {
    /// The bytes are not a PE image we can work with.
    Malformed(&'static str),
    /// A structure was truncated / pointed outside the file.
    Truncated(String),
    /// Parsed fine but is not a Scarlett-shaped image (wrong machine, wrong
    /// subsystem, ...). Carries the reason.
    NotScarlett(String),
    /// A Win32 call failed.
    Win32(&'static str, std::io::Error),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::Malformed(m) => write!(f, "malformed PE: {m}"),
            PeError::Truncated(m) => write!(f, "truncated PE: {m}"),
            PeError::NotScarlett(m) => write!(f, "not a Scarlett image: {m}"),
            PeError::Win32(what, e) => write!(f, "{what} failed: {e}"),
        }
    }
}

impl std::error::Error for PeError {}

pub type PeResult<T> = Result<T, PeError>;

/// Wrap the last Win32 error for a named call.
pub(crate) fn win32_err(what: &'static str) -> PeError {
    PeError::Win32(what, std::io::Error::last_os_error())
}

// ---------------------------------------------------------------------------
// PE constants (winnt.h)
// ---------------------------------------------------------------------------

pub const MACHINE_AMD64: u16 = 0x8664;
pub const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x20B;

/// `Subsystem` field values (subset that matters here).
pub mod subsystem {
    pub const NATIVE: u16 = 1;
    pub const WINDOWS: u16 = 2;
    pub const WINDOWS_CUI: u16 = 3;
    pub const POSIX_CUI: u16 = 7;
    pub const WINDOWS_CE: u16 = 9;
    pub const EFI_APPLICATION: u16 = 10;
    pub const EFI_BOOT_SERVICE_DRIVER: u16 = 11;
    pub const EFI_RUNTIME_DRIVER: u16 = 12;
    pub const XBOX: u16 = 13;

    pub fn name(value: u16) -> &'static str {
        match value {
            NATIVE => "IMAGE_SUBSYSTEM_NATIVE",
            WINDOWS => "IMAGE_SUBSYSTEM_WINDOWS_GUI",
            WINDOWS_CUI => "IMAGE_SUBSYSTEM_WINDOWS_CUI",
            POSIX_CUI => "IMAGE_SUBSYSTEM_POSIX_CUI",
            WINDOWS_CE => "IMAGE_SUBSYSTEM_WINDOWS_CE",
            EFI_APPLICATION => "IMAGE_SUBSYSTEM_EFI_APPLICATION",
            EFI_BOOT_SERVICE_DRIVER => "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER",
            EFI_RUNTIME_DRIVER => "IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER",
            XBOX => "IMAGE_SUBSYSTEM_XBOX",
            other => {
                // Give the compiler a reason not to warn about unreachable arms.
                let _ = other;
                "IMAGE_SUBSYSTEM_UNKNOWN"
            }
        }
    }
}

/// Data directory indices.
pub mod dir {
    pub const EXPORT: usize = 0;
    pub const IMPORT: usize = 1;
    pub const RESOURCE: usize = 2;
    pub const EXCEPTION: usize = 3;
    pub const SECURITY: usize = 4;
    pub const BASE_RELOCATION: usize = 5;
    pub const DEBUG: usize = 6;
    pub const ARCHITECTURE: usize = 7;
    pub const GLOBAL_PTR: usize = 8;
    pub const TLS: usize = 9;
    pub const LOAD_CONFIG: usize = 10;
    pub const BOUND_IMPORT: usize = 11;
    pub const IAT: usize = 12;
    pub const DELAY_IMPORT: usize = 13;
    pub const COM_DESCRIPTOR: usize = 14;
    pub const RESERVED: usize = 15;
}

/// `IMAGE_REL_BASED_*` relocation types (x64 uses HIGHLOW/DIR64).
pub mod reloc_type {
    pub const ABSOLUTE: u8 = 0;
    pub const HIGH: u8 = 1;
    pub const LOW: u8 = 2;
    pub const HIGHLOW: u8 = 3;
    pub const DIR64: u8 = 10;
}

/// `DllCharacteristics` bits we care about.
pub mod dll_chars {
    pub const DYNAMIC_BASE: u16 = 0x0020;
    pub const FORCE_INTEGRITY: u16 = 0x0040;
    pub const NX_COMPAT: u16 = 0x0100;
    pub const NO_SEH: u16 = 0x0200;
    pub const GUARD_CF: u16 = 0x4000;
    pub const TERMINAL_SERVER_AWARE: u16 = 0x8000;
}

/// `Characteristics` bits of a section header we care about.
pub mod sec_chars {
    pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
    pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
    pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
    pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
    pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
    pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
}

// ---------------------------------------------------------------------------
// Structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct FileHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct OptionalHeader64 {
    pub magic: u16,
    pub address_of_entry_point: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub number_of_rva_and_sizes: u32,
    pub data_directories: [DataDirectory; 16],
}

#[derive(Debug, Clone)]
pub struct SectionHeader {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

/// One `.reloc` block: a page-aligned RVA and its fixup entries.
#[derive(Debug, Clone)]
pub struct RelocBlock {
    pub page_rva: u32,
    pub entries: Vec<(u8 /* type */, u16 /* offset within page */)> ,
}

/// Parsed `IMAGE_TLS_DIRECTORY64` plus the callback RVA list.
///
/// All pointer fields are normalized to RVAs relative to the image base — the
/// raw directory stores absolute virtual addresses (preferred base + RVA),
/// which [`parse_tls`] subtracts back off.
#[derive(Debug, Clone, Default)]
pub struct TlsDirectory {
    /// RVA of the template the loader copies into each thread's TLS area.
    pub start_of_raw_data: u64,
    /// End of the raw template (start..end is the initialized part).
    pub end_of_raw_data: u64,
    /// RVA of the per-module TLS index cell (in `.tls$ZZZ`-style data).
    pub address_of_index: u64,
    /// RVA of the zero-terminated array of TLS callback RVAs.
    pub address_of_callbacks: u64,
    /// Extra zero-filled bytes the loader must add to the template.
    pub size_of_zero_fill: u32,
    /// `IMAGE_TLS_DIRECTORY.Characteristics` (alignment requirements, usually 0).
    pub characteristics: u32,
    /// Callback RVAs (resolved from `address_of_callbacks` at parse time).
    pub callbacks: Vec<u32>,
}

/// One imported DLL and its thunk table locations. Function resolution happens
/// later, via [`crate::loader::imports::resolve_imports`].
#[derive(Debug, Clone)]
pub struct ImportModule {
    pub name: String,
    /// Number of import address table entries for this DLL.
    pub thunk_count: usize,
    /// RVA of the Name/Function table (INT) — where import *names* live.
    pub original_first_thunk: u32,
    /// RVA of the Import Address Table (IAT) — where resolved addresses get written.
    pub first_thunk: u32,
    /// True when found via the delay-import directory.
    pub delay: bool,
}

/// A fully parsed, un-mapped image. Borrows the original file bytes.
#[derive(Debug)]
pub struct PeImage<'a> {
    pub file_header: FileHeader,
    pub optional_header: OptionalHeader64,
    pub sections: Vec<SectionHeader>,
    pub relocations: Vec<RelocBlock>,
    pub tls: Option<TlsDirectory>,
    pub imports: Vec<ImportModule>,
    /// Raw file bytes (kept so `map` can copy sections out of them).
    pub bytes: &'a [u8],
}

// ---------------------------------------------------------------------------
// Little-endian readers
// ---------------------------------------------------------------------------

pub(crate) fn u16_at(b: &[u8], off: usize) -> PeResult<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| PeError::Truncated(format!("u16 at 0x{off:x}")))
}

pub(crate) fn u32_at(b: &[u8], off: usize) -> PeResult<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| PeError::Truncated(format!("u32 at 0x{off:x}")))
}

pub(crate) fn u64_at(b: &[u8], off: usize) -> PeResult<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or_else(|| PeError::Truncated(format!("u64 at 0x{off:x}")))
}

fn section_name(raw: &[u8; 8]) -> String {
    let end = raw.iter().position(|&c| c == 0).unwrap_or(8);
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

impl<'a> PeImage<'a> {
    /// Parse a PE image from raw file bytes. Validates it is a PE32+ AMD64 image;
    /// subsystem/generation checks are the caller's job (see [`Self::check_scarlett`]).
    pub fn parse(bytes: &'a [u8]) -> PeResult<PeImage<'a>> {
        if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
            return Err(PeError::Malformed("missing MZ signature"));
        }
        let lfanew = u32_at(bytes, 0x3C)? as usize;
        if lfanew + 4 > bytes.len() || &bytes[lfanew..lfanew + 4] != b"PE\0\0" {
            return Err(PeError::Malformed("missing PE signature at e_lfanew"));
        }
        let nt = lfanew + 4; // start of IMAGE_NT_HEADERS (signature already checked)
        let mut file_header = FileHeader {
            machine: u16_at(bytes, nt)?,
            number_of_sections: u16_at(bytes, nt + 2)?,
            size_of_optional_header: 0,
            characteristics: u16_at(bytes, nt + 18)?,
        };
        file_header.size_of_optional_header = u16_at(bytes, nt + 16)?;
        if file_header.machine != MACHINE_AMD64 {
            return Err(PeError::NotScarlett(format!(
                "machine 0x{:04x} is not AMD64",
                file_header.machine
            )));
        }

        let oh = nt + 20; // IMAGE_OPTIONAL_HEADER64
        let magic = u16_at(bytes, oh)?;
        if magic != OPTIONAL_MAGIC_PE32_PLUS {
            return Err(PeError::NotScarlett(format!(
                "optional header magic 0x{magic:x} is not PE32+ (0x20b)"
            )));
        }
        let number_of_rva_and_sizes = u32_at(bytes, oh + 108)?;
        let mut data_directories = [DataDirectory {
            virtual_address: 0,
            size: 0,
        }; 16];
        let dir_count = number_of_rva_and_sizes.min(16) as usize;
        for i in 0..dir_count {
            let off = oh + 112 + i * 8;
            data_directories[i] = DataDirectory {
                virtual_address: u32_at(bytes, off)?,
                size: u32_at(bytes, off + 4)?,
            };
        }
        let optional_header = OptionalHeader64 {
            magic,
            address_of_entry_point: u32_at(bytes, oh + 16)?,
            image_base: u64_at(bytes, oh + 24)?,
            section_alignment: u32_at(bytes, oh + 32)?,
            file_alignment: u32_at(bytes, oh + 36)?,
            size_of_image: u32_at(bytes, oh + 56)?,
            size_of_headers: u32_at(bytes, oh + 60)?,
            subsystem: u16_at(bytes, oh + 68)?,
            dll_characteristics: u16_at(bytes, oh + 70)?,
            number_of_rva_and_sizes,
            data_directories,
        };

        // Section table.
        let sec_table = oh + file_header.size_of_optional_header as usize;
        let mut sections = Vec::with_capacity(file_header.number_of_sections as usize);
        for i in 0..file_header.number_of_sections as usize {
            let off = sec_table + i * 40;
            let mut raw_name = [0u8; 8];
            raw_name.copy_from_slice(
                bytes
                    .get(off..off + 8)
                    .ok_or_else(|| PeError::Truncated(format!("section {i} name")))?,
            );
            sections.push(SectionHeader {
                name: section_name(&raw_name),
                virtual_size: u32_at(bytes, off + 8)?,
                virtual_address: u32_at(bytes, off + 12)?,
                size_of_raw_data: u32_at(bytes, off + 16)?,
                pointer_to_raw_data: u32_at(bytes, off + 20)?,
                characteristics: u32_at(bytes, off + 36)?,
            });
        }

        let img = PeImage {
            file_header,
            optional_header,
            sections,
            relocations: Vec::new(),
            tls: None,
            imports: Vec::new(),
            bytes,
        };

        // Optional directories — bad/absent ones are tolerated (recorded, not fatal).
        let mut out = img;
        if out.data_directory(dir::BASE_RELOCATION).size > 0 {
            out.relocations = parse_relocs(out.bytes, out.data_directory(dir::BASE_RELOCATION))?;
        }
        if out.data_directory(dir::TLS).size > 0 {
            out.tls = Some(parse_tls(
                out.bytes,
                out.data_directory(dir::TLS),
                out.optional_header.image_base,
            )?);
        }
        if out.data_directory(dir::IMPORT).size > 0 {
            out.imports = parse_imports(out.bytes, out.data_directory(dir::IMPORT))?;
        }
        Ok(out)
    }

    /// Sanity checks for "is this a retail Scarlett game executable".
    /// Returns warnings rather than errors where a title could plausibly vary.
    pub fn check_scarlett(&self) -> Vec<String> {
        let mut w = Vec::new();
        // Observed on retail Minecraft Preview 1.18.3064.0: subsystem WINDOWS_GUI (2)
        // with 0x1000 section alignment — not the EFI/64K shape one might expect
        // from a UEFI-born platform. Accept both plausible values, flag the rest.
        match self.optional_header.subsystem {
            subsystem::WINDOWS | subsystem::EFI_APPLICATION => {}
            other => w.push(format!(
                "subsystem {} ({other}) is unusual for a Scarlett title — retail \
                 builds observed as IMAGE_SUBSYSTEM_WINDOWS_GUI (2)",
                subsystem::name(other)
            )),
        }
        if self.optional_header.dll_characteristics & dll_chars::DYNAMIC_BASE == 0 {
            w.push("image is not DYNAMIC_BASE (ASLR)".into());
        }
        if self.relocations.is_empty() && self.optional_header.data_directories[dir::BASE_RELOCATION].size > 0 {
            w.push("base relocation directory present but no blocks parsed".into());
        }
        w
    }

    pub fn data_directory(&self, i: usize) -> DataDirectory {
        self.optional_header.data_directories[i]
    }

    /// Translate an RVA to a file offset, if it lives inside a section's raw data.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let start = s.virtual_address;
            let len = s.virtual_size.max(s.size_of_raw_data);
            if rva >= start && (rva - start) < len {
                let delta = (rva - start) as usize;
                return Some(s.pointer_to_raw_data as usize + delta);
            }
        }
        None
    }

    /// Read a NUL-terminated string at an RVA (used for import DLL names).
    pub fn read_rva_string(&self, rva: u32) -> PeResult<String> {
        let off = self
            .rva_to_offset(rva)
            .ok_or_else(|| PeError::Truncated(format!("string RVA {rva:#x} outside sections")))?;
        let rest = &self.bytes[off..];
        let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
        Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
    }
}

// ---------------------------------------------------------------------------
// Directory parsers
// ---------------------------------------------------------------------------

fn parse_relocs(bytes: &[u8], dd: DataDirectory) -> PeResult<Vec<RelocBlock>> {
    // Data directories carry RVAs — translate to a file offset first.
    let start = rva_to_offset_or_err(bytes, dd.virtual_address as usize)?;
    let end = start + dd.size as usize;
    if end > bytes.len() {
        return Err(PeError::Truncated("base relocation block past EOF".into()));
    }
    let mut blocks = Vec::new();
    let mut p = start;
    while p + 8 <= end {
        let page_rva = u32_at(bytes, p)?;
        let block_size = u32_at(bytes, p + 4)? as usize;
        if block_size < 8 || p + block_size > end {
            break;
        }
        let mut entries = Vec::new();
        let mut q = p + 8;
        while q + 2 <= p + block_size {
            let word = u16_at(bytes, q)?;
            let rtype = (word >> 12) as u8;
            let roff = word & 0x0FFF;
            if rtype != reloc_type::ABSOLUTE {
                entries.push((rtype, roff));
            }
            q += 2;
        }
        blocks.push(RelocBlock { page_rva, entries });
        p += block_size;
    }
    Ok(blocks)
}

fn parse_tls(bytes: &[u8], dd: DataDirectory, image_base: u64) -> PeResult<TlsDirectory> {
    // NOTE: every pointer field of IMAGE_TLS_DIRECTORY64 (and every callback-array
    // entry) is an ABSOLUTE virtual address (preferred image base + RVA), not an
    // RVA. Subtract the base so the rest of the code can treat them uniformly.
    let dir_off = rva_to_offset_or_err(bytes, dd.virtual_address as usize)?;
    let mut tls = TlsDirectory {
        start_of_raw_data: u64_at(bytes, dir_off)?.wrapping_sub(image_base),
        end_of_raw_data: u64_at(bytes, dir_off + 8)?.wrapping_sub(image_base),
        address_of_index: u64_at(bytes, dir_off + 16)?.wrapping_sub(image_base),
        address_of_callbacks: u64_at(bytes, dir_off + 24)?.wrapping_sub(image_base),
        size_of_zero_fill: u32_at(bytes, dir_off + 32)?,
        characteristics: 0,
        callbacks: Vec::new(),
    };
    tls.characteristics = u32_at(bytes, dir_off + 36)?;
    // Callback array: zero-terminated absolute addresses.
    if tls.address_of_callbacks != 0 {
        let cb_off = rva_to_offset_or_err(bytes, tls.address_of_callbacks as usize)?;
        let mut p = cb_off;
        while p + 8 <= bytes.len() {
            let va = u64_at(bytes, p)?;
            if va == 0 {
                break;
            }
            tls.callbacks.push(va.wrapping_sub(image_base) as u32);
            p += 8;
        }
    }
    Ok(tls)
}

fn parse_imports(bytes: &[u8], dd: DataDirectory) -> PeResult<Vec<ImportModule>> {
    let mut out = Vec::new();
    let mut rva = dd.virtual_address;
    let end = dd.virtual_address + dd.size;
    while rva + 20 <= end {
        let off = rva_to_offset_or_err(bytes, rva as usize)?;
        let first_thunk = u32_at(bytes, off + 16)?;
        let name_rva = u32_at(bytes, off + 12)?;
        if name_rva == 0 && first_thunk == 0 {
            break; // terminating null descriptor
        }
        let name = if name_rva != 0 {
            read_rva(bytes, name_rva).unwrap_or_else(|_| format!("<invalid@{name_rva:#x}>"))
        } else {
            format!("<delay-name-rva=0>")
        };
        // Count thunks (64-bit: 8 bytes each, terminated by a null entry).
        let mut count = 0usize;
        if first_thunk != 0 {
            if let Ok(t_off) = rva_to_offset_or_err(bytes, first_thunk as usize) {
                let mut p = t_off;
                while p + 8 <= bytes.len() {
                    if u64_at(bytes, p)? == 0 {
                        break;
                    }
                    count += 1;
                    p += 8;
                    if count > 65535 {
                        break;
                    }
                }
            }
        }
        out.push(ImportModule {
            name,
            thunk_count: count,
            original_first_thunk: u32_at(bytes, off)?,
            first_thunk,
            delay: false,
        });
        rva += 20;
    }
    Ok(out)
}

/// RVA -> file offset using a minimal section table scan (works before headers
/// are turned into a `PeImage`, and inside directory parsers).
pub(crate) fn rva_to_offset_or_err(bytes: &[u8], rva: usize) -> PeResult<usize> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err(PeError::Malformed("missing MZ"));
    }
    let lfanew = u32_at(bytes, 0x3C)? as usize;
    if lfanew + 24 > bytes.len() {
        return Err(PeError::Truncated("NT headers".into()));
    }
    let num_sec = u16_at(bytes, lfanew + 6)? as usize;
    let size_opt = u16_at(bytes, lfanew + 20)? as usize;
    let table = lfanew + 24 + size_opt;
    for i in 0..num_sec {
        let off = table + i * 40;
        let vsize = u32_at(bytes, off + 8)? as usize;
        let va = u32_at(bytes, off + 12)? as usize;
        let raw = u32_at(bytes, off + 16)? as usize;
        let ptr = u32_at(bytes, off + 20)? as usize;
        let len = vsize.max(raw);
        if rva >= va && rva - va < len {
            return Ok(ptr + (rva - va));
        }
    }
    Err(PeError::Truncated(format!("RVA {rva:#x} not in any section")))
}

fn read_rva(bytes: &[u8], rva: u32) -> PeResult<String> {
    let off = rva_to_offset_or_err(bytes, rva as usize)?;
    let rest = &bytes[off..];
    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
}

