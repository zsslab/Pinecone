//! `xbthunk.dll` shim — Xenon hypervisor-call thunk library.
//!
//! On the console this DLL brokers calls into the Xenon hypervisor (memory
//! protection domains, context operations). `xmem.dll` imports 7 functions
//! from it. On Windows most of what a thunked hypervisor call does has a native
//! equivalent (VirtualAlloc/VirtualProtect family, thread context APIs); the
//! shim translates rather than emulates where possible.
//!
//! Status: unimplemented. The exact export list is extracted from `xmem.dll`'s
//! import table when this module grows teeth.