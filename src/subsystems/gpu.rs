//! Graphics translation domain.
//!
//! Retail titles bundle `d3d12_xs.dll` — the GDK Direct3D12 layer. Its import
//! surface is tiny (msvcrt, api-sets, ntdll, and 3 functions from `xmem.dll`),
//! so it is essentially host D3D12 plus an allocator hook: once [`crate::memory`]
//! provides `xmem`, the bundled layer has a chance to load as-is. Anything that
//! still misbehaves (console-specific queue/comment streams, DRED, capture)
//! gets handled here.
//!
//! Status: unimplemented.