//! Import resolution: bind a mapped image's imports against the host process
//! and the game's own folder, and patch the mapped IAT.
//!
//! Windows-native DLLs (KERNEL32, CRT api-sets, MSVCP140, ...) resolve via
//! plain `LoadLibraryA`/`GetProcAddress` — api-set names redirect to the real
//! system DLLs on Windows 10/11. GDK-only DLLs (`d3d12_xs`, `xmem`, ...) are
//! reported as missing until shims exist (`crate::shims`).

use super::map::MappedImage;
use super::pe::{self, PeImage, PeResult};
use super::win32;

const IMAGE_ORDINAL_FLAG64: u64 = 1u64 << 63;

/// Outcome of resolving a mapped image's imports against the host process.
#[derive(Debug, Default)]
pub struct ImportReport {
    /// DLLs the host process could provide (loaded or already present).
    pub modules_loaded: Vec<String>,
    /// DLLs loaded from the game's own folder (bundled console builds).
    pub modules_bundled: Vec<String>,
    /// DLLs neither the host nor the bundle could provide (need shims).
    pub modules_missing: Vec<String>,
    /// Individual functions whose addresses were written into the mapped IAT.
    pub functions_resolved: usize,
    /// Individual functions that could not be resolved: (dll, name or `#ordinal`).
    pub functions_missing: Vec<(String, String)>,
}

impl<'a> PeImage<'a> {
    /// Resolve imports against the host process and patch the mapped IAT.
    ///
    /// Side effect: every DLL that loads stays loaded in the host process for the
    /// lifetime of the process (they back the IAT pointers).
    ///
    /// `fallback_dir` (typically the game's own folder) is tried with a full path
    /// when the host cannot provide a DLL — titles bundle console builds of things
    /// like fmod/XCurl/xmem beside the exe, and some load fine on Windows.
    ///
    /// Bundled DLLs loaded by full path are then followed recursively: the Windows
    /// loader resolves *their* imports by plain name (which fails for console-only
    /// dependencies like `xmem.dll`), so each bundled image's imports are parsed
    /// and missing ones are pre-loaded from `fallback_dir` the same way, depth
    /// first. Already-loaded modules are skipped via a case-insensitive path set.
    pub fn resolve_imports(
        &self,
        mapped: &MappedImage,
        fallback_dir: Option<&std::path::Path>,
    ) -> PeResult<ImportReport> {
        let mut report = ImportReport::default();
        let mut loaded_paths: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for module in &self.imports {
            let name_c = std::ffi::CString::new(module.name.as_str())
                .map_err(|_| pe::PeError::Malformed("import name contains a NUL"))?;
            let mut hmod = unsafe { win32::LoadLibraryA(name_c.as_ptr()) };
            let mut from_bundle = false;
            if hmod.is_null() {
                if let Some(dir) = fallback_dir {
                    let full = dir.join(&module.name);
                    let key = full.to_string_lossy().to_lowercase();
                    if !loaded_paths.contains(&key) {
                        if let Ok(pc) =
                            std::ffi::CString::new(full.to_string_lossy().as_ref())
                        {
                            hmod = unsafe { win32::LoadLibraryA(pc.as_ptr()) };
                            from_bundle = !hmod.is_null();
                            if from_bundle {
                                loaded_paths.insert(key);
                                // Recurse into the bundled DLL's own imports:
                                // the loader will not find its console-only
                                // dependencies by name, so pre-load them.
                                if let Some(dir) = fallback_dir {
                                    load_bundled_deps(&full, dir, &mut loaded_paths);
                                }
                            }
                        }
                    } else {
                        // Known bundled module; LoadLibraryA will just return
                        // the existing handle.
                        hmod = unsafe { win32::LoadLibraryA(name_c.as_ptr()) };
                        from_bundle = !hmod.is_null();
                    }
                }
            }
            if hmod.is_null() {
                report.modules_missing.push(module.name.clone());
                continue;
            }
            if from_bundle {
                report.modules_bundled.push(module.name.clone());
            } else {
                report.modules_loaded.push(module.name.clone());
            }
            if module.original_first_thunk == 0 {
                continue; // name table missing; nothing to walk
            }
            let int_off =
                pe::rva_to_offset_or_err(self.bytes, module.original_first_thunk as usize)?;
            let mut p = int_off;
            loop {
                let entry = match pe::u64_at(self.bytes, p) {
                    Ok(v) => v,
                    Err(_) => break, // walked past the table
                };
                if entry == 0 {
                    break;
                }
                let (proc, label) = if entry & IMAGE_ORDINAL_FLAG64 != 0 {
                    let ordinal = (entry & 0xFFFF) as usize;
                    (
                        // MAKEINTRESOURCEA: ordinal in the low word.
                        unsafe { win32::GetProcAddress(hmod, ordinal as *const i8) },
                        format!("#{ordinal}"),
                    )
                } else {
                    let hint_off = match pe::rva_to_offset_or_err(self.bytes, entry as usize) {
                        Ok(o) => o + 2, // skip the Hint field
                        Err(_) => {
                            p += 8;
                            continue;
                        }
                    };
                    let rest = &self.bytes[hint_off..];
                    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
                    let fname = String::from_utf8_lossy(&rest[..end]).into_owned();
                    let label = fname.clone();
                    // CString: GetProcAddress needs a NUL-terminated name; a Rust
                    // String's buffer is not guaranteed to be.
                    let fname_c = std::ffi::CString::new(fname).ok();
                    let proc = match &fname_c {
                        Some(c) => unsafe { win32::GetProcAddress(hmod, c.as_ptr()) },
                        None => std::ptr::null_mut(),
                    };
                    (proc, label)
                };
                if !proc.is_null() {
                    let iat = mapped.base as usize + module.first_thunk as usize;
                    if iat + 8 <= mapped.base as usize + mapped.size {
                        unsafe { *(iat as *mut u64) = proc as u64 };
                        report.functions_resolved += 1;
                    }
                } else {
                    report
                        .functions_missing
                        .push((module.name.clone(), label));
                }
                p += 8;
            }
        }
        Ok(report)
    }
}

/// Recursively pre-load a bundled DLL's imports from `dir`.
///
/// When Windows loads a DLL by full path, it resolves the DLL's *own* imports by
/// plain name, starting with the API set / system defaults — console-only
/// dependencies (`xmem.dll`, `xbthunk.dll`, ...) are nowhere to be found, so the
/// load fails. We parse the bundled file's import table instead, and for every
/// import the host cannot provide by name, load `<dir>\<name>` by full path
/// (depth first, guarded against cycles via `loaded_paths`). Only dependencies
/// that fail the host lookup get a bundled attempt — the console builds of things
/// like `msvcrt` are ancient and buggy; the host's are always preferred.
///
/// The host lookup here uses `LoadLibraryExA` with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR
/// | LOAD_LIBRARY_SEARCH_USER_DIRS`: plain `LoadLibraryA` searches the *current
/// directory*, which must never contribute game-folder DLLs to system imports.
/// The EXE/DLL's own directory is searched first by the loader for full-path
/// loads, which covers sibling console DLLs; everything else in this folder is
/// only reached through this function.
///
/// With `PINECONE_VERBOSE=1` the walk is traced to stderr.
fn load_bundled_deps(
    path: &std::path::Path,
    dir: &std::path::Path,
    loaded_paths: &mut std::collections::HashSet<String>,
) {
    let verbose = std::env::var_os("PINECONE_VERBOSE").is_some();
    if !verbose {
        load_bundled_deps_inner(path, dir, loaded_paths, false);
        return;
    }
    eprintln!(
        "[deps] {} (recursing)",
        path.display()
    );
    load_bundled_deps_inner(path, dir, loaded_paths, true);
    eprintln!(
        "[deps] {} (done)",
        path.display()
    );
}

fn load_bundled_deps_inner(
    path: &std::path::Path,
    dir: &std::path::Path,
    loaded_paths: &mut std::collections::HashSet<String>,
    verbose: bool,
) {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            if verbose {
                eprintln!("[deps]   read failed: {e}");
            }
            return; // unreadable: let the original load failure stand
        }
    };
    let img = match PeImage::parse(&bytes) {
        Ok(i) => i,
        Err(e) => {
            if verbose {
                eprintln!("[deps]   parse failed: {e}");
            }
            return; // not a PE we parse: skip silently
        }
    };
    if verbose {
        eprintln!("[deps]   parsed: {} import module(s)", img.imports.len());
    }
    for module in &img.imports {
        let name_c = match std::ffi::CString::new(module.name.as_str()) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let flags = win32::LOAD_LIBRARY_SEARCH_APPLICATION_DIR | win32::LOAD_LIBRARY_SEARCH_USER_DIRS;
        let host_ok = !unsafe {
            win32::LoadLibraryExA(name_c.as_ptr(), std::ptr::null_mut(), flags)
        }
        .is_null();
        if verbose {
            eprintln!(
                "[deps]   {} -> {}",
                module.name,
                if host_ok { "host" } else { "BUNDLE" }
            );
        }
        if !host_ok {
            // Host cannot provide it by name — try the bundle.
            let full = dir.join(&module.name);
            let key = full.to_string_lossy().to_lowercase();
            if loaded_paths.contains(&key) {
                continue;
            }
            if let Ok(pc) = std::ffi::CString::new(full.to_string_lossy().as_ref()) {
                if !unsafe { win32::LoadLibraryA(pc.as_ptr()) }.is_null() {
                    loaded_paths.insert(key);
                    load_bundled_deps(&full, dir, loaded_paths);
                }
            }
        }
    }
}

