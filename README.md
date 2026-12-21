<div align="center">

<img src="/readme_assets/pinecone logo.png" width="250">

# Pinecone

</div>

Rust-written compability layer that runs decrypted Xbox Series X/S titles on Windows 10/11, without changing the files.

### Progress

| Game | Version / TitleID | Progress |
| :---: | :---: | :---: |
| Minecraft Preview | `beta-1.18.3064.0` / `639AA8DD` | (loads the game) |

### Minecraft Preview — current status (qwen-35-a35)
The process maps, resolves imports, runs the image's TLS
callbacks, reaches the entry point, prints the full unimplemented-import table, and
exits non-zero.

- Manual PE mapping at the preferred base (`0x140000000`), base relocations applied.
- Imports: 54/58 DLLs load (53 from the host, XCurl bundled from the game folder),
  **596/687 import thunks resolved**.
- The 91 unimplemented thunks (Cohtml.Scarlett, fmod, d3d12_xs, xmem) are stubbed with
  logging trampolines — each logs `dll!func` once on first call and returns 0 instead
  of faulting. `pinecone manifest <exe>` emits the machine-readable manifest (JSON +
  unimplemented bitmap).
- TLS: 2 GDK callbacks execute (`DLL_THREAD_ATTACH`) without faulting.
- Entry point invoked with conventional CRT semantics; the run then faults inside the
  game's own code (NULL interface deref at image RVA `0xCEF798`, via an internal call
  chain) — logged by a vectored exception handler, process exits non-zero.

---

# NOTICE

> This project was made **fully** with Artificial Intelligence. (qwen-35b-a35)

As the above thing states, this project was made with AI, a.k.a. qwen-35-a35.
It was made as a PoC (proof-of-concept) to test if the latest Qwen model (which is on the same ranking as Claude Opus 4.5) is capable of making a complex compability layer (for Xbox Series X/S GDK games in this scenario).