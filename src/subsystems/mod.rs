//! Translation subsystems — one module per domain of console→Windows work.
//!
//! The loader (`crate::loader`) gets an image into the process; everything a
//! game then *does* belongs to a domain module here:
//!
//! - [`audio`]  — console audio stack → Windows audio (title bundles `fmod.dll`
//!   plus the `AcpHal`/`xapu` audio HAL).
//! - [`gpu`]    — graphics (title bundles `d3d12_xs.dll`; the GDK D3D12 layer
//!   needs memory allocation from `xmem` — see [`memory`]).
//! - [`video`]  — video playback / media frameworks.
//! - [`input`]  — controller and system input (GDK GameInput etc.).
//! - [`memory`] — console memory management (`xmem.dll` and the three shims in
//!   [`crate::shims`] — the true compatibility surface for retail titles).
//!
//! There is deliberately no `cpu` module: Scarlett is x64 like the host, so no
//! instruction translation is needed — the "CPU" side of the translation *is*
//! the loader plus the shims. If an ARM64-title or emulation day comes, that is
//! where a `cpu` module would live.
//!
//! Status: structure only; domain work lands as the game's calls reach them.