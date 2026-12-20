//! Console memory management domain.
//!
//! `xmem.dll` is the console allocator every other bundled console DLL leans
//! on (d3d12_xs, AcpHal, xapu). It cannot load on Windows because it imports
//! `xbthunk.dll`, `xpal.dll` and `XCRDAPI.dll` — console-only. Two ways out,
//! in order of preference:
//!
//! 1. Shim the three console DLLs ([`crate::shims`]) so the *bundled* xmem
//!    loads and keeps its exact allocation semantics.
//! 2. Replace `xmem.dll` entirely with a Windows-native allocator shim that
//!    exports the same surface the titles use.
//!
//! Status: unimplemented; the shim surface is mapped (see [`crate::shims`]).