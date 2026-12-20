//! Console-only DLL shims.
//!
//! Dependency analysis of retail titles (Minecraft Preview 1.18.3064.0) showed
//! that bundled console DLLs bottom out on a small set of DLLs that are *not*
//! shipped beside the exe and exist only on the console:
//!
//! ```text
//! xmem.dll -> xbthunk.dll (7 exports used), xpal.dll (4), XCRDAPI.dll (1)
//! ```
//!
//! Everything else in the chain (`d3d12_xs`, `fmod`, `AcpHal`, `xapu`,
//! `cohtml.Scarlett`, `v8*`, `RenoirCore.Scarlett`, `XCurl`) is bundled with the
//! title and loads on Windows once its `xmem` edge is cut. These three shims are
//! therefore the entire compatibility surface for this title.
//!
//! A shim here is a small Windows DLL-equivalent registered in front of the
//! loader's import resolution: when `resolve_imports` cannot find `xbthunk.dll`
//! on the host or in the bundle, the matching shim module provides the
//! functions (implemented against Windows equivalents where they exist, or
//! stubbed with honest failures where they do not).
//!
//! Status: surface mapped, nothing implemented yet.

pub mod xcrdapi;
pub mod xpal;
pub mod xbthunk;

/// Every shim module, for registry-style iteration once resolution hooks in.
#[allow(dead_code)]
pub const SHIMS: &[&str] = &["xbthunk.dll", "xpal.dll", "XCRDAPI.dll"];