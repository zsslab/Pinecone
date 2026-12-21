//! Pinecone — compatibility layer for decrypted Xbox Series X|S titles on Windows.
//!
//! CLI entry point. Current subcommands:
//!
//!   pinecone inspect-config <path> [--json]
//!   pinecone map <exe> [--json] [--resolve]
//!   pinecone manifest <exe> [--out <path>] [--bitmap <path>]
//!   pinecone run <exe>
//!
//! `<path>` is either a `MicrosoftGame.config` file or a title folder to search
//! (case-insensitively for `MicrosoftGame.config` / `MicrosoftGameConfig.mgc`).
//! `<exe>` is a Scarlett PE executable: `map` parses, relocates and (with
//! `--resolve`) resolves imports without running anything; `run` additionally
//! attaches TLS (running the image's TLS callbacks) and invokes the entry point.

mod gameconfig;
mod loader;
mod shims;
mod subsystems;

use std::process::ExitCode;

use gameconfig::GameConfig;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    match args.first().map(String::as_str) {
        Some("inspect-config") => inspect_config(&args[1..]),
        Some("map") => map_exe(&args[1..]),
        Some("manifest") => manifest_exe(&args[1..]),
        Some("run") => run_exe(&args[1..]),
        Some("help") | None => {
            println!(
                "pinecone — Xbox Series X|S compatibility layer\n\n\
                 usage:\n  \
                 pinecone inspect-config <path> [--json]\n  \
                 pinecone map <exe> [--json] [--resolve]\n  \
                 pinecone manifest <exe> [--out <path>] [--bitmap <path>]\n  \
                 pinecone run <exe>\n\
                 \n  \
                 inspect-config: parse a title's MicrosoftGame.config and print its\n  \
                 identity (title id, store id, versions).\n  \
                 \n  \
                 map: manually map a Scarlett PE — validate, allocate, copy sections,\n  \
                 apply base relocations, report TLS and imports. Does not run the\n  \
                 entry point. With --resolve, also resolve imports against the host\n  \
                 process (loads DLLs; GDK-only DLLs will be reported missing).\n  \
                 \n  \
                 manifest: map + resolve imports (loads DLLs), then emit the\n  \
                 machine-readable import manifest: JSON with per-thunk status and\n  \
                 an unimplemented bitmap (goes to stdout unless --out <path>);\n  \
                 --bitmap <path> also writes the raw bitmap bytes.\n  \
                 \n  \
                 run: map, resolve imports, stub every unresolved import (prints\n  \
                 the full unimplemented-import table, logs on first call, returns\n  \
                 0 — no fault at the GDK wall), attach TLS (running the image's\n  \
                 TLS callbacks with DLL_THREAD_ATTACH), then invoke the entry\n  \
                 point with conventional CRT semantics. Executes game code —\n  \
                 expect stalls until the console shims (xbthunk/xpal/XCRDAPI)\n  \
                 exist. Exit code: 1 when the run had stubbed imports, the\n  \
                 exception code if the game faults, 0 only on a clean run."
            );
            Ok(ExitCode::SUCCESS)
        }
        Some(other) => Err(format!(
            "unknown command '{other}' (try: pinecone help)"
        )),
    }
}

fn inspect_config(args: &[String]) -> Result<ExitCode, String> {
    let json = args.iter().any(|a| a == "--json");
    let path = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or("inspect-config: missing <path>")?;

    let file = locate_config(std::path::Path::new(path))?;
    let text = read_manifest(&file)?;
    let cfg = GameConfig::parse(&text)
        .map_err(|e| format!("{}: {e}", file.display()))?;

    if json {
        print_json(&cfg, &file);
    } else {
        print_human(&cfg, &file);
    }
    Ok(ExitCode::SUCCESS)
}

fn map_exe(args: &[String]) -> Result<ExitCode, String> {
    let json = args.iter().any(|a| a == "--json");
    let resolve = args.iter().any(|a| a == "--resolve");
    let path = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or("map: missing <exe>")?;

    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let img = loader::pe::PeImage::parse(&bytes).map_err(|e| format!("{path}: {e}"))?;
    let warnings = img.check_scarlett();
    let mapped = img.map().map_err(|e| format!("mapping failed: {e}"))?;

    if json {
        print_map_json(path, &img, &mapped, &warnings);
    } else {
        print_map_human(path, &img, &mapped, &warnings);
    }

    if resolve {
        let game_dir = std::path::Path::new(path).parent();
        let report = img
            .resolve_imports(&mapped, game_dir)
            .map_err(|e| format!("import resolution: {e}"))?;
        if json {
            let miss: Vec<String> = report
                .functions_missing
                .iter()
                .take(50)
                .map(|(d, f)| format!("\"{}!{}\"", json_escape(d), json_escape(f)))
                .collect();
            println!(
                "{{\"modulesLoaded\":{},\"modulesBundled\":[{}],\"modulesMissing\":[{}],\"functionsResolved\":{},\"functionsMissing\":[{}]}}",
                report.modules_loaded.len(),
                report
                    .modules_bundled
                    .iter()
                    .map(|d| format!("\"{}\"", json_escape(d)))
                    .collect::<Vec<_>>()
                    .join(","),
                report
                    .modules_missing
                    .iter()
                    .map(|d| format!("\"{}\"", json_escape(d)))
                    .collect::<Vec<_>>()
                    .join(","),
                report.functions_resolved,
                miss.join(",")
            );
        } else {
            println!();
            println!("Import resolution (host process + game folder)");
            println!(
                "  DLLs:           {}/{} from host, {} from the game's folder",
                report.modules_loaded.len(),
                img.imports.len(),
                report.modules_bundled.len()
            );
            if !report.modules_bundled.is_empty() {
                println!("  Bundled:          {}", report.modules_bundled.join(", "));
            }
            println!(
                "  Functions:      {} resolved, {} missing",
                report.functions_resolved,
                report.functions_missing.len()
            );
            if !report.modules_missing.is_empty() {
                println!(
                    "  Missing DLLs:        {}",
                    report.modules_missing.join(", ")
                );
            }
            if !report.functions_missing.is_empty() {
                println!("  Missing functions (first 15):");
                for (d, f) in report.functions_missing.iter().take(15) {
                    println!("    - {d}!{f}");
                }
            }
        }
    }
    // `mapped` drops here -> VirtualFree. The entry point is never called.
    Ok(ExitCode::SUCCESS)
}

/// Value of `--flag <value>` in `args`, if present.
fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

/// `pinecone manifest <exe> [--out <path>] [--bitmap <path>]` — map the image,
/// resolve its imports (this loads DLLs), and emit the machine-readable import
/// manifest: JSON with per-thunk status plus an unimplemented bitmap.
///
/// The JSON goes to stdout unless `--out` names a file; `--bitmap` additionally
/// writes the raw bitmap bytes (one bit per thunk, LSB first, set =
/// unimplemented). Nothing is executed — this is a reporting command, but it
/// does load the DLLs it can find, like `map --resolve`.
fn manifest_exe(args: &[String]) -> Result<ExitCode, String> {
    let path = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or("manifest: missing <exe>")?;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a.starts_with("--") {
            match a.as_str() {
                "--out" | "--bitmap" => {
                    it.next()
                        .ok_or_else(|| format!("manifest: {a} needs a path"))?;
                }
                other => return Err(format!("manifest: unknown option '{other}'")),
            }
        }
    }

    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let img = loader::pe::PeImage::parse(&bytes).map_err(|e| format!("{path}: {e}"))?;
    for w in img.check_scarlett() {
        eprintln!("warning: {w}");
    }
    let mapped = img.map().map_err(|e| format!("mapping failed: {e}"))?;
    let game_dir = std::path::Path::new(path).parent();
    let report = img
        .resolve_imports(&mapped, game_dir)
        .map_err(|e| format!("import resolution: {e}"))?;

    let json = loader::manifest::build_json(std::path::Path::new(path), &mapped, &report);
    let bitmap = loader::manifest::build_bitmap(&report);
    loader::manifest::write(
        &json,
        &bitmap,
        flag_value(args, "--out").map(std::path::Path::new),
        flag_value(args, "--bitmap").map(std::path::Path::new),
    )?;
    // Every unimplemented thunk is exactly one entry of functions_missing.
    let implemented = report.functions_resolved;
    eprintln!(
        "manifest: {} thunk(s), {} implemented, {} unimplemented (bitmap: {} byte(s))",
        report.thunks.len(),
        implemented,
        report.thunks.len() - implemented,
        bitmap.len()
    );
    // `mapped` drops here; the manifest is a report, nothing was executed.
    Ok(ExitCode::SUCCESS)
}

/// `pinecone run <exe>` — the full pipeline: map, resolve imports, stub the
/// unresolved ones, attach TLS (TLS callbacks run with DLL_THREAD_ATTACH),
/// invoke the entry point.
///
/// This executes game code. Unresolved imports (unbundled console DLLs — the
/// xmem chain) are patched to logging stubs that return 0, so a missing import
/// announces itself instead of faulting; the game will still stall or die later
/// where a stub's return value is not good enough, until real shims exist.
fn run_exe(args: &[String]) -> Result<ExitCode, String> {
    let path = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or("run: missing <exe>")?;

    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let img = loader::pe::PeImage::parse(&bytes).map_err(|e| format!("{path}: {e}"))?;
    for w in img.check_scarlett() {
        println!("warning: {w}");
    }
    let mapped = img.map().map_err(|e| format!("mapping failed: {e}"))?;
    println!(
        "Mapped {path} at {:#x} ({} relocs applied, subsystem {})",
        mapped.actual_base,
        mapped.reloc_applied,
        loader::pe::subsystem::name(mapped.subsystem())
    );

    let game_dir = std::path::Path::new(path).parent();
    let report = img
        .resolve_imports(&mapped, game_dir)
        .map_err(|e| format!("import resolution: {e}"))?;
    println!(
        "Imports:        {}/{} DLLs ({} bundled), {}/{} functions resolved",
        report.modules_loaded.len() + report.modules_bundled.len(),
        img.imports.len(),
        report.modules_bundled.len(),
        report.functions_resolved,
        report.functions_resolved + report.functions_missing.len()
    );
    if !report.modules_missing.is_empty() {
        println!(
            "Missing DLLs:   {} — calls through them are stubbed",
            report.modules_missing.join(", ")
        );
    }

    // Stub every unresolved IAT slot: a missing import logs once and returns 0
    // instead of faulting the game at the first call. The table must outlive
    // the entry point (the game may call through the IAT at any time).
    let stubs = loader::stubs::StubTable::install(&report, &mapped)
        .map_err(|e| format!("stub install: {e}"))?;
    if let Some(t) = &stubs {
        println!(
            "Stubs:          {} unimplemented import(s) — logged on first call, return 0",
            t.count()
        );
        // The full table, up front: everything the run will answer with a stub
        // is listed before any game code executes (stdout is line-buffered, so
        // the table survives even if the game faults moments later).
        print!("{}", loader::manifest::unimplemented_table(&report));
        use std::io::Write;
        let _ = std::io::stdout().flush();
    }

    // Diagnose faults instead of dying silently: print the exception code and
    // faulting address before the process goes down.
    loader::crashlog::install();

    // SAFETY: from here on we execute game code.
    let tls = unsafe {
        loader::tls::TlsState::attach(&mapped)
            .map_err(|e| format!("TLS attach: {e}"))?
    };
    match &tls {
        Some(state) => println!(
            "TLS:            index {}, {} callback(s) ran (DLL_THREAD_ATTACH)",
            state.index(),
            mapped.tls_callbacks().len()
        ),
        None => println!("TLS:            none"),
    }

    println!(
        "Entry:          invoking RVA {:#x}",
        img.optional_header.address_of_entry_point
    );
    let code = unsafe {
        loader::entry::call_entry(&mapped).map_err(|e| format!("entry invocation: {e}"))?
    };
    // A conventional CRT entry never returns (it ends in ExitProcess); reaching
    // here means the image's entry simply returned.
    println!("Entry point returned {code}");
    // SAFETY: detach runs the callbacks' DLL_THREAD_DETACH path, then frees.
    if let Some(mut state) = tls {
        unsafe { state.detach(&mapped) };
    }
    // Phase-1 contract: a run that had to stub imports did not succeed, even
    // if the entry point returned cleanly. (If the game faults instead, the
    // process dies with the exception code — also non-zero — after the VEH
    // breadcrumb.)
    if stubs.is_some() {
        eprintln!(
            "pinecone: run incomplete — {} unimplemented import(s) stubbed (table above)",
            report.thunks.len() - report.functions_resolved
        );
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::SUCCESS)
}

fn print_map_human(path: &str, img: &loader::pe::PeImage, mapped: &loader::MappedImage, warnings: &[String]) {
    println!("Mapped {path}");
    println!("  Machine:         AMD64");
    println!(
        "  Subsystem:       {} ({})",
        loader::pe::subsystem::name(mapped.subsystem()),
        mapped.subsystem()
    );
    println!(
        "  Entry point:     RVA {:#x}",
        img.optional_header.address_of_entry_point
    );
    println!(
        "  Image base:      preferred {:#x} -> actual {:#x}{}",
        mapped.preferred_base,
        mapped.actual_base,
        if mapped.at_preferred_base {
            " (at preferred base)"
        } else {
            " (relocated)"
        }
    );
    println!("  Image size:      {:#x} bytes", mapped.size);
    let names: Vec<&str> = img.sections.iter().map(|s| s.name.as_str()).collect();
    println!(
        "  Sections:        {} ({})",
        img.sections.len(),
        names.join(" ")
    );
    println!(
        "  Relocations:     {} block(s), {} fixup(s) applied",
        img.relocations.len(),
        mapped.reloc_applied
    );
    match &img.tls {
        Some(t) => {
            let cbs: Vec<String> = t.callbacks.iter().map(|c| format!("{c:#x}")).collect();
            println!(
                "  TLS:             template {:#x}..{:#x}, zero-fill {:#x} bytes, {} callback(s){}",
                t.start_of_raw_data,
                t.end_of_raw_data,
                t.size_of_zero_fill,
                t.callbacks.len(),
                if cbs.is_empty() {
                    String::new()
                } else {
                    format!(": {}", cbs.join(", "))
                }
            );
        }
        None => println!("  TLS:             none"),
    }
    let thunks: usize = img.imports.iter().map(|i| i.thunk_count).sum();
    println!(
        "  Imports:         {} DLL(s), {} thunk(s) — unresolved (shims come later)",
        img.imports.len(),
        thunks
    );
    for imp in &img.imports {
        println!("    - {}: {} thunk(s)", imp.name, imp.thunk_count);
    }
    if !warnings.is_empty() {
        println!();
        println!("Warnings");
        for w in warnings {
            println!("  - {w}");
        }
    }
    println!();
    println!("Unmapped (entry point not called).");
}

fn print_map_json(
    path: &str,
    img: &loader::pe::PeImage,
    mapped: &loader::MappedImage,
    warnings: &[String],
) {
    let import_items: Vec<String> = img
        .imports
        .iter()
        .map(|i| {
            format!(
                "{{\"name\":\"{}\",\"thunkCount\":{}}}",
                json_escape(&i.name),
                i.thunk_count
            )
        })
        .collect();
    let tls_json = match &img.tls {
        Some(t) => {
            let cbs: Vec<String> = t.callbacks.iter().map(|c| format!("\"{c:#x}\"")).collect();
            format!(
                concat!(
                    "{{\"templateStart\":\"{:#x}\",\"templateEnd\":\"{:#x}\",",
                    "\"zeroFill\":\"{:#x}\",\"callbacks\":[{}]}}",
                ),
                t.start_of_raw_data,
                t.end_of_raw_data,
                t.size_of_zero_fill,
                cbs.join(",")
            )
        }
        None => "null".to_string(),
    };
    let warn_items: Vec<String> = warnings
        .iter()
        .map(|w| format!("\"{}\"", json_escape(w)))
        .collect();
    println!(
        concat!(
            "{{\n  \"path\": \"{}\",\n  \"machine\": \"AMD64\",\n",
            "  \"subsystem\": {{\"value\": {}, \"name\": \"{}\"}},\n",
            "  \"entryPointRva\": \"{:#x}\",\n",
            "  \"imageBasePreferred\": \"{:#x}\",\n  \"imageBaseActual\": \"{:#x}\",\n",
            "  \"atPreferredBase\": {},\n  \"sizeOfImage\": \"{:#x}\",\n",
            "  \"sections\": [{}],\n",
            "  \"relocBlocks\": {},\n  \"relocsApplied\": {},\n",
            "  \"tls\": {},\n  \"imports\": [{}],\n  \"warnings\": [{}]\n}}",
        ),
        json_escape(path),
        mapped.subsystem(),
        loader::pe::subsystem::name(mapped.subsystem()),
        img.optional_header.address_of_entry_point,
        mapped.preferred_base,
        mapped.actual_base,
        mapped.at_preferred_base,
        mapped.size,
        img.sections
            .iter()
            .map(|s| format!("\"{}\"", json_escape(&s.name)))
            .collect::<Vec<_>>()
            .join(","),
        img.relocations.len(),
        mapped.reloc_applied,
        tls_json,
        import_items.join(","),
        warn_items.join(","),
    );
}

/// Resolve a path to an actual MicrosoftGame.config file.
fn locate_config(path: &std::path::Path) -> Result<std::path::PathBuf, String> {
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    if path.is_dir() {
        for name in ["MicrosoftGame.config", "MicrosoftGame.Config", "MicrosoftGameConfig.mgc"]
        {
            let candidate = path.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        // Last resort: case-insensitive scan of the directory.
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name == "microsoftgame.config" || name == "microsoftgameconfig.mgc" {
                    return Ok(entry.path());
                }
            }
        }
        return Err(format!(
            "no MicrosoftGame.config found in {}",
            path.display()
        ));
    }
    Err(format!("path does not exist: {}", path.display()))
}

/// Read the manifest, tolerating a UTF-16LE BOM (some tooling emits those).
fn read_manifest(path: &std::path::Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    String::from_utf8(bytes).map_err(|e| format!("{}: not valid UTF-8: {e}", path.display()))
}

fn print_human(cfg: &GameConfig, file: &std::path::Path) {
    let dash = "—";
    let opt = |o: &Option<String>| o.as_deref().unwrap_or(dash).to_string();

    println!("MicrosoftGame.config — {}", file.display());
    println!(
        "Root: <{}>{}",
        cfg.root_element,
        match cfg.config_version {
            Some(v) => format!(" configVersion={v}"),
            None => " (no configVersion)".to_string(),
        }
    );
    println!();

    println!("Identity");
    println!("  Name:             {}", cfg.name);
    println!("  Publisher:        {}", cfg.publisher);
    if let Some(cn) = cfg.publisher_cn() {
        println!("  Publisher (CN):   {cn}");
    }
    println!(
        "  Version:          {}{}",
        cfg.version,
        if cfg.version_explicit { "" } else { "  (default)" }
    );
    println!("  ResourceId:       {}", opt(&cfg.resource_id));
    println!("  Architecture:     {}", cfg.architecture);
    println!();

    println!("Xbox Live / store identity");
    println!("  TitleId:          {}", opt(&cfg.title_id));
    println!("  MSAAppId:         {}", opt(&cfg.msa_app_id));
    println!("  StoreId:          {}", opt(&cfg.store_id));
    println!();

    println!("Console");
    println!("  Generation:       {}", cfg.generation());
    println!(
        "  Game OS:          {}",
        cfg.game_os_version
            .map(|v| v.to_string())
            .unwrap_or_else(|| dash.to_string())
    );
    if let Some(exe) = cfg.primary_executable() {
        println!(
            "  Executable:       {}{}",
            exe.name,
            exe.id
                .as_ref()
                .map(|i| format!("  (Id={i})"))
                .unwrap_or_default()
        );
    }
    if !cfg.executables.is_empty() && cfg.executables.len() > 1 {
        println!(
            "  All executables:  {}",
            cfg.executables
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let vm = &cfg.virtual_machine;
    if vm.series_x.is_some() || vm.series_s.is_some() || vm.xbox_one_x.is_some() {
        println!(
            "  Title memory:     Series X={}, Series S={}, Xbox One X={}",
            vm.series_x.as_deref().unwrap_or(dash),
            vm.series_s.as_deref().unwrap_or(dash),
            vm.xbox_one_x.as_deref().unwrap_or(dash),
        );
    }
    if let Some(smt) = vm.smt_enabled {
        println!("  SMT enabled:      {smt}");
    }
    if let Some(xl) = cfg.requires_xbox_live {
        println!("  RequiresXboxLive: {xl}");
    }
    if let Some(aum) = cfg.advanced_user_model {
        println!("  AdvancedUserModel: {aum}");
    }
    if let Some(mb) = cfg.persistent_local_storage_mb {
        println!("  Local storage:    {mb} MB");
    }
    if let Some(d) = &cfg.display_name {
        println!("  Display name:     {d}");
    }
    if let Some(cio) = &cfg.content_id_override {
        println!("  ContentId override (dev only): {cio}");
    }

    if !cfg.warnings.is_empty() {
        println!();
        println!("Warnings");
        for w in &cfg.warnings {
            println!("  - {w}");
        }
    }
}

fn print_json(cfg: &GameConfig, file: &std::path::Path) {
    let s = |o: &Option<String>| match o {
        Some(v) => format!("\"{}\"", json_escape(v)),
        None => "null".to_string(),
    };
    let vm = &cfg.virtual_machine;
    let exes: Vec<String> = cfg
        .executables
        .iter()
        .map(|e| {
            format!(
                "{{\"name\":\"{}\",\"targetDeviceFamily\":{},\"id\":{},\"isDevOnly\":{}}}",
                json_escape(&e.name),
                s(&e.target_device_family),
                s(&e.id),
                e.is_dev_only
            )
        })
        .collect();
    println!(
        concat!(
            "{{\n  \"path\": \"{}\",\n  \"rootElement\": \"{}\",\n  \"configVersion\": {},\n",
            "  \"titleId\": {},\n  \"msaAppId\": {},\n  \"storeId\": {},\n",
            "  \"package\": {{\n    \"name\": \"{}\",\n    \"publisher\": \"{}\",\n",
            "    \"publisherCn\": {},\n    \"version\": \"{}\",\n    \"versionExplicit\": {},\n",
            "    \"resourceId\": {},\n    \"architecture\": \"{}\"\n  }},\n",
            "  \"generation\": \"{}\",\n  \"deviceFamilies\": [{}],\n",
            "  \"gameOsVersion\": {},\n  \"executables\": [{}],\n",
            "  \"displayName\": {},\n  \"publisherDisplayName\": {},\n",
            "  \"requiresXboxLive\": {},\n  \"advancedUserModel\": {},\n  \"persistentLocalStorageMb\": {},\n",
            "  \"virtualMachine\": {{\n    \"seriesXMemory\": {},\n    \"seriesSMemory\": {},\n",
            "    \"xboxOneXMemory\": {},\n    \"smtEnabled\": {},\n    \"requiresEraShim\": {},\n",
            "    \"xboxCompatibility\": {}\n  }},\n",
            "  \"contentIdOverride\": {},\n  \"ekbidOverride\": {},\n",
            "  \"warnings\": [{}]\n}}"
        ),
        json_escape(&file.display().to_string()),
        json_escape(&cfg.root_element),
        match cfg.config_version {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        },
        s(&cfg.title_id),
        s(&cfg.msa_app_id),
        s(&cfg.store_id),
        json_escape(&cfg.name),
        json_escape(&cfg.publisher),
        s(&cfg.publisher_cn().map(str::to_string)),
        cfg.version.to_string(),
        cfg.version_explicit,
        s(&cfg.resource_id),
        cfg.architecture,
        cfg.generation().to_string(),
        cfg.device_families()
            .iter()
            .map(|f| format!("\"{f}\""))
            .collect::<Vec<_>>()
            .join(","),
        match cfg.game_os_version {
            Some(v) => format!("\"{v}\""),
            None => "null".to_string(),
        },
        exes.join(","),
        s(&cfg.display_name),
        s(&cfg.publisher_display_name),
        match cfg.requires_xbox_live {
            Some(b) => b.to_string(),
            None => "null".to_string(),
        },
        match cfg.advanced_user_model {
            Some(b) => b.to_string(),
            None => "null".to_string(),
        },
        match cfg.persistent_local_storage_mb {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        },
        s(&vm.series_x),
        s(&vm.series_s),
        s(&vm.xbox_one_x),
        match vm.smt_enabled {
            Some(b) => b.to_string(),
            None => "null".to_string(),
        },
        match vm.requires_era_shim {
            Some(b) => b.to_string(),
            None => "null".to_string(),
        },
        s(&vm.xbox_compatibility),
        s(&cfg.content_id_override),
        s(&cfg.ekbid_override),
        cfg.warnings
            .iter()
            .map(|w| format!("\"{}\"", json_escape(w)))
            .collect::<Vec<_>>()
            .join(",")
    );
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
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
    out
}
