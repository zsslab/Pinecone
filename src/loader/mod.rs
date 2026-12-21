//! Manual PE loader pipeline for Scarlett (Xbox Series X|S) executables.
//!
//! Xbox titles ship as PE32+ AMD64 images inside `.msixvc` packages. The Windows
//! user-mode loader will not start them the way it starts native exes (their
//! imports point at console system DLLs that do not exist on Windows), so
//! Pinecone maps them manually, stage by stage:
//!
//! 1. [`pe`] — [`PeImage::parse`]: validate the image (MZ, PE signature, PE32+,
//!    AMD64) and index its sections, data directories, base relocations, TLS
//!    directory and import table. Pure parsing, no memory is touched.
//! 2. [`map`] — [`PeImage::map`]: [`VirtualAlloc`] the image (at its preferred
//!    base when free, anywhere otherwise), copy headers and sections, apply base
//!    relocations for whatever base was chosen.
//! 3. [`imports`] — resolve imports against the host process and the game's own
//!    folder (with recursive pre-loading of bundled console DLLs). Every thunk,
//!    resolved or not, is recorded in the report for the stages below.
//! 4. [`manifest`] — serialize the import surface as machine-readable JSON
//!    (per-thunk status + unimplemented bitmap); [`stubs`] — patch every
//!    unresolved IAT slot to a logging trampoline that returns 0, so a missing
//!    import logs instead of faulting the game at first call.
//! 5. [`tls`] — [`tls::TlsState::attach`]: TLS index, per-thread storage, index
//!    cell, and TLS callback execution (`DLL_THREAD_ATTACH`).
//! 6. [`entry`] — [`entry::call_entry`]: invoke the entry point with conventional
//!    CRT semantics (retail titles are `IMAGE_SUBSYSTEM_WINDOWS_GUI`, not UEFI).
//!
//! Subsystem semantics (why "the correct subsystem entry" matters): retail GDK
//! executables observed in the wild (Minecraft Preview 1.18.3064.0) declare
//! `IMAGE_SUBSYSTEM_WINDOWS_GUI` (2) and are entered like conventional Windows
//! executables — CRT startup expecting a working PEB/TEB and process parameter
//! block — rather than UEFI-style `(ImageHandle, SystemTable)` entries.
//!
//! Layout reference: Microsoft's "PE Format" docs (winnt.h structures) —
//! `IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS64`, `IMAGE_SECTION_HEADER`,
//! `IMAGE_BASE_RELOCATION`, `IMAGE_TLS_DIRECTORY64`, `IMAGE_IMPORT_DESCRIPTOR`.

// The loader is a work in progress: many parsed fields and schema constants are
// not consumed by the CLI yet (shims, thread-creation TLS hooking land in later
// stages). Keep them documented rather than deleting.
#![allow(dead_code)]

pub mod crashlog;
pub mod entry;
pub mod imports;
pub mod manifest;
pub mod map;
pub mod pe;
pub mod stubs;
pub mod tls;
pub mod win32;

pub use map::MappedImage;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use pe::{MACHINE_AMD64, OPTIONAL_MAGIC_PE32_PLUS, dll_chars, reloc_type, sec_chars, subsystem};

    /// Build a minimal but fully valid PE32+ image in memory:
    /// one `.text` section containing a DIR64 fixup target, a `ret` entry stub,
    /// a TLS-callback stub that records its reason, one `.reloc` section with
    /// two blocks, and a TLS directory with one callback.
    ///
    /// Layout (file alignment 0x200, section alignment 0x10000 — the 64 KiB
    /// console norm):
    ///   header+sections at file offset 0, SizeOfHeaders = 0x400
    ///   .text  VA 0x10000, raw 0x400, raw size 0x400, VirtualSize 0x3000
    ///          (BSS tail so the callback has somewhere to write its reason;
    ///           entry stub `mov eax,42; ret` at RVA 0x10140, TLS callback
    ///           `mov [rcx+0x2000],edx; ret` at RVA 0x10200)
    ///   .reloc VA 0x20000, raw 0x800, 0x200 bytes
    ///   .tls   VA 0x30000, raw 0xA00, 0x200 bytes (TLS dir + callback array + template)
    fn build_test_pe() -> Vec<u8> {
        let sec_align: u32 = 0x10000;
        let file_align: u32 = 0x200;
        let size_of_headers: u32 = 0x400;
        let mut img = vec![0u8; 0xC00];

        // DOS header
        img[0] = b'M';
        img[1] = b'Z';
        img[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew

        // NT headers at 0x40
        let nt = 0x40;
        img[nt..nt + 4].copy_from_slice(b"PE\0\0");
        img[nt + 4..nt + 6].copy_from_slice(&MACHINE_AMD64.to_le_bytes()); // Machine
        img[nt + 6..nt + 8].copy_from_slice(&3u16.to_le_bytes()); // NumberOfSections
        // NOTE: in this builder `nt` is the position of the "PE\0\0" signature; the
        // 20-byte FILE header starts at nt+4, so its fields land at nt+4 and above:
        // SizeOfOptionalHeader = nt+20, Characteristics = nt+22, and the optional
        // header itself starts at nt+24. (The parser's `nt` is *after* the signature,
        // hence its different offsets.)
        // PE32+ optional header minimal size = 112 + 16*8 = 240.
        img[nt + 20..nt + 22].copy_from_slice(&240u16.to_le_bytes());
        img[nt + 22..nt + 24].copy_from_slice(&0x22u16.to_le_bytes()); // EXECUTABLE_IMAGE | LINE_NUMS_STRIPPED

        let oh = nt + 24; // IMAGE_OPTIONAL_HEADER64
        img[oh..oh + 2].copy_from_slice(&OPTIONAL_MAGIC_PE32_PLUS.to_le_bytes());
        img[oh + 16..oh + 20].copy_from_slice(&0x10140u32.to_le_bytes()); // AddressOfEntryPoint -> .text+0x140
        img[oh + 24..oh + 32].copy_from_slice(&0x140_000_000u64.to_le_bytes()); // ImageBase
        img[oh + 32..oh + 36].copy_from_slice(&sec_align.to_le_bytes());
        img[oh + 36..oh + 40].copy_from_slice(&file_align.to_le_bytes());
        img[oh + 56..oh + 60].copy_from_slice(&0x40000u32.to_le_bytes()); // SizeOfImage
        img[oh + 60..oh + 64].copy_from_slice(&size_of_headers.to_le_bytes());
        // Retail shape: WINDOWS_GUI (2), like Minecraft Preview 1.18.3064.0.
        img[oh + 68..oh + 70].copy_from_slice(&subsystem::WINDOWS.to_le_bytes());
        img[oh + 70..oh + 72].copy_from_slice(&dll_chars::DYNAMIC_BASE.to_le_bytes());
        img[oh + 108..oh + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        let dd = oh + 112;
        // Import dir: empty (size 0) — leave zeros.
        // Base relocation dir (index 5)
        img[dd + 5 * 8..dd + 5 * 8 + 4].copy_from_slice(&0x20000u32.to_le_bytes());
        img[dd + 5 * 8 + 4..dd + 5 * 8 + 8].copy_from_slice(&0x200u32.to_le_bytes());
        // TLS dir (index 9) -> .tls section start
        img[dd + 9 * 8..dd + 9 * 8 + 4].copy_from_slice(&0x30000u32.to_le_bytes());
        img[dd + 9 * 8 + 4..dd + 9 * 8 + 8].copy_from_slice(&0x28u32.to_le_bytes());

        // Section headers at oh+240.
        let st = oh + 240;
        // .text
        let s0 = st;
        img[s0..s0 + 5].copy_from_slice(b".text");
        img[s0 + 8..s0 + 12].copy_from_slice(&0x3000u32.to_le_bytes()); // VirtualSize (BSS tail)
        img[s0 + 12..s0 + 16].copy_from_slice(&0x10000u32.to_le_bytes()); // VA
        img[s0 + 16..s0 + 20].copy_from_slice(&0x400u32.to_le_bytes()); // RawSize
        img[s0 + 20..s0 + 24].copy_from_slice(&0x400u32.to_le_bytes()); // RawPtr
        img[s0 + 36..s0 + 40].copy_from_slice(&(sec_chars::IMAGE_SCN_CNT_CODE | sec_chars::IMAGE_SCN_MEM_EXECUTE | sec_chars::IMAGE_SCN_MEM_READ).to_le_bytes());
        // .reloc
        let s1 = st + 40;
        img[s1..s1 + 6].copy_from_slice(b".reloc");
        img[s1 + 8..s1 + 12].copy_from_slice(&0x200u32.to_le_bytes());
        img[s1 + 12..s1 + 16].copy_from_slice(&0x20000u32.to_le_bytes());
        img[s1 + 16..s1 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        img[s1 + 20..s1 + 24].copy_from_slice(&0x800u32.to_le_bytes());
        img[s1 + 36..s1 + 40].copy_from_slice(&(sec_chars::IMAGE_SCN_CNT_INITIALIZED_DATA | sec_chars::IMAGE_SCN_MEM_DISCARDABLE | sec_chars::IMAGE_SCN_MEM_READ).to_le_bytes());
        // .tls
        let s2 = st + 80;
        img[s2..s2 + 4].copy_from_slice(b".tls");
        img[s2 + 8..s2 + 12].copy_from_slice(&0x200u32.to_le_bytes());
        img[s2 + 12..s2 + 16].copy_from_slice(&0x30000u32.to_le_bytes());
        img[s2 + 16..s2 + 20].copy_from_slice(&0x200u32.to_le_bytes());
        img[s2 + 20..s2 + 24].copy_from_slice(&0xA00u32.to_le_bytes());
        img[s2 + 36..s2 + 40].copy_from_slice(&(sec_chars::IMAGE_SCN_CNT_INITIALIZED_DATA | sec_chars::IMAGE_SCN_MEM_READ | sec_chars::IMAGE_SCN_MEM_WRITE).to_le_bytes());

        // .text content:
        // - a qword at RVA 0x10100 that holds the preferred-base address of
        //   itself (0x140000100) — the thing relocations must fix up.
        let text_raw = 0x400;
        img[text_raw + 0x100..text_raw + 0x108]
            .copy_from_slice(&0x140_000_100u64.to_le_bytes());
        // - entry stub at RVA 0x10140: `mov eax, 42; ret`.
        img[text_raw + 0x140..text_raw + 0x146]
            .copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);
        // - TLS callback at RVA 0x10200: `mov [rcx+0x12200], edx; ret`
        //   (records the reason into the BSS tail at RVA 0x12200).
        img[text_raw + 0x200..text_raw + 0x207]
            .copy_from_slice(&[0x89, 0x91, 0x00, 0x22, 0x01, 0x00, 0xC3]);

        // .reloc content: two blocks.
        // Block 1: page 0x10000, one DIR64 entry at offset 0x100.
        let r = 0x800;
        img[r..r + 4].copy_from_slice(&0x10000u32.to_le_bytes());
        img[r + 4..r + 8].copy_from_slice(&10u32.to_le_bytes()); // block size: hdr + 1 entry
        img[r + 8..r + 10].copy_from_slice(&((reloc_type::DIR64 as u16) << 12 | 0x100).to_le_bytes());
        // Block 2: page 0x20000 with an ABSOLUTE entry only (must be skipped).
        let r2 = r + 10;
        img[r2..r2 + 4].copy_from_slice(&0x20000u32.to_le_bytes());
        img[r2 + 4..r2 + 8].copy_from_slice(&10u32.to_le_bytes());
        img[r2 + 8..r2 + 10].copy_from_slice(&((reloc_type::ABSOLUTE as u16) << 12 | 0x010).to_le_bytes());
        // Terminator: zero block size ends the walk.

        // .tls content at 0xA00: IMAGE_TLS_DIRECTORY64 (48 bytes) + callback array + template.
        // Directory at RVA 0x30000 (file 0xA00). IMPORTANT: like retail images, all
        // pointer fields here are ABSOLUTE addresses (preferred base 0x140000000 +
        // RVA); the parser subtracts the base back off.
        let base = 0x140_000_000u64;
        let t = 0xA00;
        img[t..t + 8].copy_from_slice(&(base + 0x30100).to_le_bytes()); // StartAddressOfRawData
        img[t + 8..t + 16].copy_from_slice(&(base + 0x30120).to_le_bytes()); // EndAddressOfRawData
        img[t + 16..t + 24].copy_from_slice(&(base + 0x30200).to_le_bytes()); // AddressOfIndex
        img[t + 24..t + 32].copy_from_slice(&(base + 0x30140).to_le_bytes()); // AddressOfCallBacks
        img[t + 32..t + 36].copy_from_slice(&0x40u32.to_le_bytes()); // SizeOfZeroFill
        img[t + 36..t + 40].copy_from_slice(&0u32.to_le_bytes()); // Characteristics
        // Callback array at RVA 0x30140 (file 0xB40): one callback at base+0x10200, then 0.
        let cb = 0xB40;
        img[cb..cb + 8].copy_from_slice(&(base + 0x10200).to_le_bytes());
        img[cb + 8..cb + 16].copy_from_slice(&0u64.to_le_bytes());
        // Template at RVA 0x30100 (file 0xB00): some bytes.
        img[0xB00..0xB04].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let _ = sec_align;
        img
    }

    #[test]
    fn parses_synthetic_scarlett_pe() {
        let bytes = build_test_pe();
        let img = pe::PeImage::parse(&bytes).expect("parse");
        assert_eq!(img.file_header.machine, MACHINE_AMD64);
        assert_eq!(img.sections.len(), 3);
        assert_eq!(img.sections[0].name, ".text");
        assert_eq!(img.optional_header.subsystem, subsystem::WINDOWS);
        assert_eq!(subsystem::name(subsystem::WINDOWS), "IMAGE_SUBSYSTEM_WINDOWS_GUI");
        assert_eq!(img.relocations.len(), 2);
        assert_eq!(img.relocations[0].entries, vec![(reloc_type::DIR64, 0x100)]);
        let tls = img.tls.as_ref().expect("tls");
        assert_eq!(tls.size_of_zero_fill, 0x40);
        assert_eq!(tls.callbacks, vec![0x10200]);
        assert!(img.imports.is_empty());
        assert!(img.check_scarlett().is_empty(), "warnings: {:?}", img.check_scarlett());
    }

    #[test]
    fn maps_and_applies_relocations() {
        let bytes = build_test_pe();
        let img = pe::PeImage::parse(&bytes).expect("parse");
        let mapped = img.map().expect("map");
        // Whatever base we got, the DIR64 fixup must have been applied: the qword
        // at RVA 0x10100 originally held preferred_base + 0x100 and must now hold
        // actual_base + 0x100. (The test binary itself usually sits at the default
        // 0x140000000, so the preferred base is taken and delta is 0 — the cell is
        // then already correct. Either way the invariant must hold.)
        let cell = mapped.rva::<u64>(0x10100);
        assert_eq!(unsafe { *cell }, mapped.actual_base + 0x100);
        assert!(mapped.reloc_applied <= 1);
        assert_eq!(mapped.subsystem(), subsystem::WINDOWS);
        assert_eq!(mapped.tls_callbacks(), &[0x10200]);
        // Entry point RVA resolves inside the mapping.
        let ep = mapped.entry_point() as usize;
        assert!(ep >= mapped.base as usize && ep < mapped.base as usize + mapped.size);
        mapped.unmap();
    }

    #[test]
    fn rejects_non_pe() {
        assert!(matches!(
            pe::PeImage::parse(b"not a pe image at all................"),
            Err(pe::PeError::Malformed(_))
        ));
    }

    #[test]
    fn tls_attach_runs_callback_and_writes_index() {
        let bytes = build_test_pe();
        let img = pe::PeImage::parse(&bytes).expect("parse");
        let mapped = img.map().expect("map");
        let tls_dir = img.tls.as_ref().expect("tls").clone();

        // SAFETY: the callback stub is `mov [rcx+0x12200], edx; ret` — it records
        // the reason and returns. No game code involved.
        let mut state = unsafe { tls::TlsState::attach(&mapped) }
            .expect("attach")
            .expect("tls state");
        assert_ne!(state.index(), win32::TLS_OUT_OF_INDEXES);
        // The callback ran with DLL_THREAD_ATTACH (1), writing to RVA 0x12200.
        assert_eq!(unsafe { *mapped.rva::<u32>(0x12200) }, tls::DLL_THREAD_ATTACH);
        // The image's AddressOfIndex cell holds the allocated index.
        assert_eq!(
            unsafe { *mapped.rva::<u64>(tls_dir.address_of_index as u32) } as u32,
            state.index()
        );
        // Template was copied into the per-thread storage. The template's first
        // four file bytes are DE AD BE EF; as a little-endian u32 that reads
        // back as 0xEFBEADDE.
        assert_eq!(
            unsafe { *(state.data() as *const u32) },
            u32::from_le_bytes([0xDE, 0xAD, 0xBE, 0xEF])
        );

        // SAFETY: detach runs the callback again (reason 0) and frees everything.
        unsafe {
            state.detach(&mapped);
        }
        assert_eq!(unsafe { *mapped.rva::<u32>(0x12200) }, tls::DLL_THREAD_DETACH);
        mapped.unmap();
    }

    #[test]
    fn entry_stub_returns_its_value() {
        let bytes = build_test_pe();
        let img = pe::PeImage::parse(&bytes).expect("parse");
        let mapped = img.map().expect("map");
        // SAFETY: the entry stub is `mov eax, 42; ret`.
        let code = unsafe { entry::call_entry(&mapped) }.expect("call_entry");
        assert_eq!(code, 42);
        mapped.unmap();
    }

    #[test]
    fn stub_table_patches_iat_and_returns_zero() {
        use super::imports::{ImportReport, ThunkRecord, ThunkStatus};
        use super::stubs::StubTable;

        let bytes = build_test_pe();
        let img = pe::PeImage::parse(&bytes).expect("parse");
        let mapped = img.map().expect("map");
        let mut report = ImportReport::default();
        report.modules_missing.push("test.dll".to_owned());
        report.thunks.push(ThunkRecord {
            dll: "test.dll".to_owned(),
            name: "TestFunc".to_owned(),
            iat_rva: 0x2000, // inside .text's virtual range; unused by the stub
            status: ThunkStatus::DllMissing,
        });

        let table = StubTable::install(&report, &mapped)
            .expect("install")
            .expect("a stub for the one unimplemented thunk");
        assert_eq!(table.count(), 1);
        // The IAT slot now points at the generated trampoline, not NULL.
        let slot = unsafe { *((mapped.base as usize + 0x2000) as *const u64) };
        assert_ne!(slot, 0);
        // SAFETY: the slot holds the generated stub: log, `xor eax,eax`, `ret`.
        // It takes no meaningful arguments and must return 0. (The stub also
        // realigns rsp around its internal call — a misaligned rsp faults
        // inside the Rust log function.) Calling the transmuted pointer is
        // itself a safe fn-pointer call.
        let f: extern "system" fn() -> i64 = unsafe { std::mem::transmute(slot) };
        assert_eq!(f(), 0);
        drop(table); // frees the stub region
        mapped.unmap();
    }

    #[test]
    fn manifest_bitmap_and_json() {
        use super::imports::{ImportReport, ThunkRecord, ThunkStatus};
        use super::manifest;

        let bytes = build_test_pe();
        let img = pe::PeImage::parse(&bytes).expect("parse");
        let mapped = img.map().expect("map");
        let rec = |dll: &str, name: &str, rva: u32, status: ThunkStatus| ThunkRecord {
            dll: dll.to_owned(),
            name: name.to_owned(),
            iat_rva: rva,
            status,
        };
        let mut report = ImportReport::default();
        report.modules_loaded.push("a.dll".to_owned());
        report.modules_missing.push("b.dll".to_owned());
        report.thunks.push(rec("a.dll", "Good", 0x2000, ThunkStatus::Implemented));
        report.thunks.push(rec("a.dll", "Bad", 0x2008, ThunkStatus::FunctionMissing));
        report.thunks.push(rec("b.dll", "Gone1", 0x2010, ThunkStatus::DllMissing));
        report.thunks.push(rec("b.dll", "Gone2", 0x2018, ThunkStatus::DllMissing));

        // Bits 1, 2, 3 set (thunk 0 implemented), LSB first: 0b0000_1110.
        assert_eq!(manifest::build_bitmap(&report), vec![0x0E]);

        let json = manifest::build_json(std::path::Path::new("test.exe"), &mapped, &report);
        assert!(json.starts_with('{'));
        assert!(json.contains("\"hex\": \"0e\""), "bitmap hex missing");
        assert!(json.contains("\"thunks\": 4"));
        assert!(json.contains("\"implemented\": 1"));
        assert!(json.contains("\"unimplemented\": 3"));
        assert!(json.contains("\"status\": \"host\""));
        assert!(json.contains("\"status\": \"missing\""));
        assert!(json.contains("\"iatRva\": \"0x2008\""));
        assert!(json.contains("\"name\": \"Gone2\""));

        // The human table lists exactly the unimplemented thunks, grouped.
        let table = manifest::unimplemented_table(&report);
        assert!(table.contains("Unimplemented imports (3):"));
        assert!(table.contains("  a.dll:"));
        assert!(table.contains("Bad"));
        assert!(table.contains("Gone2"));
        assert!(table.contains("function missing"));
        assert!(table.contains("dll missing"));
        assert!(!table.contains("Good"), "implemented thunk must not be listed");
        mapped.unmap();
    }
}