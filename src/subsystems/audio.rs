//! Audio translation domain.
//!
//! Retail titles bundle the console build of `fmod.dll` (plus `AcpHal.dll` and
//! `xapu.dll`, the Xbox audio HAL). The bundled fmod imports resolve on Windows
//! once its `xmem` edge (audio buffer allocation) is cut via [`crate::shims`];
//! output then goes through whatever fmod's Windows backend picks (wasapi/directsound).
//!
//! Status: unimplemented.