# Small deterministic AES-SIV implementation for NodeJS using Rust/WASM

## System Overview

Implementation of deterministic authenticated encryption using the AES-SIV algorithm as described in this memo: <https://www.rfc-editor.org/rfc/rfc5297.html>

The repository builds the Rust library crate `aes_siv_wasm` (`[Cargo.toml:lib]`, package `aes-siv` v1.0.0, `publish = false`) into a Node.js-targeted WebAssembly package using `wasm-pack` (`[justfile:build]`: `wasm-pack build --target nodejs --scope skunkteam --weak-refs`). Release builds optimize for size and performance with `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, and `strip = true` (`[Cargo.toml:profile.release]`).

## Subdirectories & System Boundaries

- `src`: [./src/README.md](./src/README.md) - Core Rust/WASM `aes_siv_wasm` library exposing `Cipher` (`new`, `encrypt`, `decrypt`) over `aes_siv::siv::Aes128Siv` and optional `set_panic_hook`.

## Global Invariants

- `[src/lib.rs:Algorithm]` / `[src/lib.rs:Cipher]`: Fixed to `aes_siv::siv::Aes128Siv` (AES-CMAC-SIV with a 128-bit underlying key), requiring a 256-bit key in `Cipher::new`.
- `[src/lib.rs:Cipher::new]`, `[src/lib.rs:Cipher::encrypt]`, `[src/lib.rs:Cipher::decrypt]`: Cryptographic and validation failures never return underlying Rust error details; they are mapped to `JsError` messages `"invalid key length"`, `"error while encrypting"`, and `"error while decrypting"`, and `aad` is always passed as a single-element array `[aad]`.
- `[src/lib.rs:Cipher]` / `[justfile:build]`: JavaScript consumers should call the `wasm-bindgen`-generated `free` method before discarding a `Cipher` instance to avoid leaking WASM memory (Node.js builds also enable `--weak-refs` in `[justfile:build]` as fallback cleanup).
- `[Cargo.toml:dependencies]`: External `aes-siv` (`0.7.0`) is compiled with `default-features = false` and `features = ["alloc"]`, `wasm-bindgen` (`0.2.100`) enforces `features = ["strict-macro"]`, and `console_error_panic_hook` (`0.1.7`) is optional and disabled by default.

## Global Side Effects

- `[src/lib.rs:set_panic_hook]`: Only when optional feature `[Cargo.toml:console_error_panic_hook]` is enabled, WASM module initialization installs a global Rust panic hook once via `console_error_panic_hook::set_once()` to log panics through `console.error`.
- `[src/lib.rs:Cipher::encrypt]` / `[src/lib.rs:Cipher::decrypt]`: Mutate the owned `buffer: Vec<u8>` in place using `&mut self` before returning the resulting buffer.
- `[justfile:clean]` / `[justfile:build]`: Build commands delete and regenerate the gitignored `pkg/` output directory.

## System Verification

- Run: `wasm-pack test --release --node` (or `just test` per `[justfile:test]`)

## License

Licensed under either of

- Apache License, Version 2.0, ([LICENSE_APACHE](./LICENSE_APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE_MIT](./LICENSE_MIT) or http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
