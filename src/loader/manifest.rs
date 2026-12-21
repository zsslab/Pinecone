//! Machine-readable import manifest.
//!
//! After import resolution, the full thunk surface (every import in the image,
//! resolved or not) is serialized as JSON: one entry per import thunk with its
//! IAT RVA and whether it is implemented, plus a compact bitmap of the
//! unimplemented ones (one bit per thunk, LSB first, bit set = unimplemented).
//! The bitmap is the fast path for tooling ("which slots need shims?"); the
//! per-thunk list is the detail. Both are derived from `ImportReport::thunks`
//! in import-table order, so bit `i` always corresponds to `thunks[i]`.
//!
//! JSON is built by hand (the crate deliberately has no serde): every numeric
//! hex value is a quoted string so the output parses with strict JSON parsers.

use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use super::imports::ImportReport;
use super::map::MappedImage;

/// One module's group of thunks, for the manifest's `modules` array.
struct ModuleGroup<'a> {
    name: &'a str,
    status: &'static str, // "host" | "bundled" | "missing"
    thunks: Vec<&'a super::imports::ThunkRecord>,
}

/// Groups `report.thunks` into consecutive per-DLL runs.
///
/// Resolution pushes thunks module by module in import-table order, so a
/// module's records are always contiguous; a module whose thunk table could
/// not be walked at all simply contributes no records (and no group).
fn group_thunks<'a>(report: &'a ImportReport) -> Vec<ModuleGroup<'a>> {
    let host: HashSet<&str> = report.modules_loaded.iter().map(String::as_str).collect();
    let bundled: HashSet<&str> = report.modules_bundled.iter().map(String::as_str).collect();
    let mut groups: Vec<ModuleGroup<'a>> = Vec::new();
    for t in &report.thunks {
        let status = if host.contains(t.dll.as_str()) {
            "host"
        } else if bundled.contains(t.dll.as_str()) {
            "bundled"
        } else {
            "missing"
        };
        match groups.last_mut() {
            Some(g) if g.name == t.dll.as_str() => g.thunks.push(t),
            _ => groups.push(ModuleGroup {
                name: &t.dll,
                status,
                thunks: vec![t],
            }),
        }
    }
    groups
}

/// Builds the unimplemented bitmap: one bit per thunk, LSB first, bit set =
/// unimplemented. Length is `(thunks + 7) / 8`.
pub fn build_bitmap(report: &ImportReport) -> Vec<u8> {
    let mut bits = vec![0u8; report.thunks.len().div_ceil(8)];
    for (i, t) in report.thunks.iter().enumerate() {
        if !t.status.implemented() {
            bits[i / 8] |= 1u8 << (i % 8);
        }
    }
    bits
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xF) as u32, 16).unwrap());
    }
    s
}

/// JSON-escapes `s` and wraps it in quotes.
fn jstr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn subsystem_name(value: u16) -> &'static str {
    match value {
        0 => "UNKNOWN",
        1 => "NATIVE",
        2 => "WINDOWS_GUI",
        3 => "WINDOWS_CUI",
        7 => "WINDOWS_CE",
        9 => "XBOX",
        10 => "EFI_APPLICATION",
        11 => "EFI_BOOT_SERVICE_DRIVER",
        _ => "OTHER",
    }
}

/// Builds the full manifest JSON for a mapped image and its import report.
pub fn build_json(
    image_path: &Path,
    mapped: &MappedImage,
    report: &ImportReport,
) -> String {
    let bitmap = build_bitmap(report);
    let implemented = report.thunks.iter().filter(|t| t.status.implemented()).count();
    let unimplemented = report.thunks.len() - implemented;
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut out = String::with_capacity(64 * 1024);
    out.push_str("{\n");
    out.push_str(&format!("  \"image\": {},\n", jstr(&image_path.to_string_lossy())));
    out.push_str(&format!(
        "  \"actualBase\": \"{:#x}\",\n  \"preferredBase\": \"{:#x}\",\n",
        mapped.actual_base, mapped.preferred_base
    ));
    out.push_str(&format!(
        "  \"atPreferredBase\": {},\n",
        mapped.at_preferred_base
    ));
    out.push_str(&format!(
        "  \"subsystem\": {{ \"value\": {}, \"name\": \"{}\" }},\n",
        mapped.subsystem(),
        subsystem_name(mapped.subsystem())
    ));
    out.push_str(&format!("  \"generatedAt\": {epoch},\n"));
    out.push_str("  \"summary\": {\n");
    out.push_str(&format!(
        "    \"dlls\": {},\n    \"dllsHost\": {},\n    \"dllsBundled\": {},\n    \"dllsMissing\": {},\n",
        report.modules_loaded.len()
            + report.modules_bundled.len()
            + report.modules_missing.len(),
        report.modules_loaded.len(),
        report.modules_bundled.len(),
        report.modules_missing.len()
    ));
    out.push_str(&format!(
        "    \"thunks\": {},\n    \"implemented\": {implemented},\n    \"unimplemented\": {unimplemented}\n  }},\n",
        report.thunks.len()
    ));
    out.push_str("  \"bitmap\": {\n");
    out.push_str(&format!(
        "    \"thunks\": {},\n    \"bytes\": {},\n    \"encoding\": \"lsb-first, bit set = unimplemented\",\n    \"hex\": \"{}\"\n  }},\n",
        report.thunks.len(),
        bitmap.len(),
        hex(&bitmap)
    ));
    out.push_str("  \"modules\": [\n");
    let groups = group_thunks(report);
    for (gi, g) in groups.iter().enumerate() {
        out.push_str(&format!(
            "    {{ \"name\": {}, \"status\": \"{}\", \"thunkCount\": {}, \"thunks\": [\n",
            jstr(g.name),
            g.status,
            g.thunks.len()
        ));
        for (ti, t) in g.thunks.iter().enumerate() {
            out.push_str(&format!(
                "      {{ \"name\": {}, \"iatRva\": \"{:#x}\", \"implemented\": {} }}{}\n",
                jstr(&t.name),
                t.iat_rva,
                t.status.implemented(),
                if ti + 1 < g.thunks.len() { "," } else { "" }
            ));
        }
        out.push_str(&format!(
            "    ] }}{}\n",
            if gi + 1 < groups.len() { "," } else { "" }
        ));
    }
    out.push_str("  ]\n}\n");
    out
}

/// The full human-readable table of unimplemented imports: every thunk that
/// will not call through to a real function, grouped by DLL, in import-table
/// order, with its IAT slot and why it is unimplemented.
pub fn unimplemented_table(report: &ImportReport) -> String {
    use std::fmt::Write;
    let total = report.thunks.iter().filter(|t| !t.status.implemented()).count();
    let mut out = String::with_capacity(total * 80 + 64);
    let _ = writeln!(out, "Unimplemented imports ({total}):");
    let mut current: Option<&str> = None;
    for t in &report.thunks {
        if t.status.implemented() {
            continue;
        }
        if current != Some(t.dll.as_str()) {
            let _ = writeln!(out, "  {}:", t.dll);
            current = Some(&t.dll);
        }
        let why = match t.status {
            super::imports::ThunkStatus::DllMissing => "dll missing",
            super::imports::ThunkStatus::FunctionMissing => "function missing",
            super::imports::ThunkStatus::Implemented => "implemented",
        };
        let _ = writeln!(
            out,
            "    {:<52} IAT {:#010x}  ({why})",
            t.name, t.iat_rva
        );
    }
    out
}

/// Writes the manifest JSON to `out` (or stdout when `None`) and the raw
/// bitmap to `bitmap_out` when given.
pub fn write(
    json: &str,
    bitmap: &[u8],
    out: Option<&Path>,
    bitmap_out: Option<&Path>,
) -> Result<(), String> {
    match out {
        Some(p) => std::fs::write(p, json).map_err(|e| format!("{}: {e}", p.display()))?,
        None => {
            use std::io::Write;
            std::io::stdout()
                .write_all(json.as_bytes())
                .map_err(|e| format!("stdout: {e}"))?;
        }
    }
    if let Some(p) = bitmap_out {
        std::fs::write(p, bitmap).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(())
}