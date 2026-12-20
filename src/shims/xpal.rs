//! `xpal.dll` shim — Xbox Platform Abstraction Layer.
//!
//! Console platform services (title storage paths, telemetry hooks, system
//! info). `xmem.dll` imports 4 functions from it. Windows equivalents exist for
//! most platform services (known folders, environment, performance counters);
//! console-only behavior gets a best-effort Windows mapping or a documented
//! failure.
//!
//! Status: unimplemented.