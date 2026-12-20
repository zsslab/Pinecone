//! `XCRDAPI.dll` shim — console resource/data API.
//!
//! `xmem.dll` imports exactly 1 function from it. With a single entry point
//! this is the cheapest shim in the set; it may even be resolvable by
//! redirecting to a no-op or a Windows file/API equivalent.
//!
//! Status: unimplemented.