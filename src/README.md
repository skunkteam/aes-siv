# `aes_siv_wasm` (`src`)

## Overview

Core Rust library source for the `aes-siv` package (`[Cargo.toml:package]` v2.0.0, Rust Edition `2024`, MSRV `rust-version = "1.89"`, `publish = false`; `[Cargo.toml:lib]` target `aes_siv_wasm` with `crate-type = ["cdylib", "rlib"]`). It wraps the upstream `aes-siv` crate (`0.8.0`) via `wasm-bindgen` (`0.2.130`) to expose a minimal deterministic AES-128-SIV (RFC 5297) authenticated encryption interface to the JavaScript facade (`js/index.js`).

Release builds (`[Cargo.toml:profile.release]`) set `opt-level = 3`, `lto = "fat"`, and `codegen-units = 1`, intentionally leaving both `panic` and `strip` unset (`wasm32-unknown-unknown` defaults to `panic = "abort"` at the target level so `wasm-pack build` and `wasm-pack test --release --node` share a single release compilation cache, and leaving `strip` unset preserves `target_features` for `wasm-opt`). `[package.metadata.wasm-pack.profile.release]` sets `wasm-opt = ["-O3", "-g"]` to preserve the WASM `name` custom section for readable function names in stack traces.

## Interface

- `[src/lib.rs:Cipher]`: `#[wasm_bindgen] pub struct Cipher(Algorithm)` — WebAssembly-exported cipher wrapper holding a single private field of private type alias `[src/lib.rs:Algorithm]` (`aes_siv::siv::Aes128Siv`).
- `[src/lib.rs:Cipher::new]`: `#[wasm_bindgen(constructor)] pub fn new(key: Vec<u8>) -> Result<Cipher, JsError>` — Exported constructor taking ownership of the temporary WASM key buffer, wrapping it immediately in `zeroize::Zeroizing::new(key)`, and initializing `Cipher` from the 32-byte (256-bit) `K1 || K2` slice via `Algorithm::new_from_slice(&key)`.
- `[src/lib.rs:Cipher::encrypt]`: `pub fn encrypt(&mut self, aad: &[u8], mut buffer: Vec<u8>) -> Result<Vec<u8>, JsError>` — Exported encryption method (`buffer` is exported with `js_name = "plaintext"`). Fallibly reserves exact tag headroom via `buffer.try_reserve_exact(aes_siv::siv::IV_SIZE)` before calling `self.0.encrypt_in_place([aad], &mut buffer)`.
- `[src/lib.rs:Cipher::decrypt]`: `pub fn decrypt(&mut self, aad: &[u8], mut buffer: Vec<u8>) -> Result<Vec<u8>, JsError>` — Exported decryption method (`buffer` is exported with `js_name = "ciphertext"`). Calls `self.0.decrypt_in_place([aad], &mut buffer)` to verify authenticity against `[aad]` and decrypt in place.
- `[src/lib.rs:set_panic_hook]`: `#[cfg(feature = "console_error_panic_hook")] #[wasm_bindgen(start, skip_typescript)] pub fn set_panic_hook()` — Optional WASM start function excluded from TypeScript declarations; compiled only when optional dependency/feature `[Cargo.toml:console_error_panic_hook]` is enabled.
- `[Cargo.toml:dependencies]`:
  - `wasm-bindgen = { version = "0.2.130", features = ["strict-macro"] }`
  - `aes-siv = { version = "0.8.0", default-features = false, features = ["alloc", "zeroize"] }`
  - `aes = { version = "0.9", default-features = false, features = ["zeroize"] }`
  - `cmac = { version = "0.8", default-features = false, features = ["zeroize"] }`
  - `zeroize = { version = "1", default-features = false, features = ["alloc"] }`
  - `console_error_panic_hook = { version = "0.1.7", optional = true }`

## Invariants

- `[src/lib.rs:Algorithm]` / `[src/lib.rs:Cipher]`: Fixed to `aes_siv::siv::Aes128Siv` (AES-CMAC-SIV with a 128-bit underlying cipher), requiring a 32-byte (256-bit) `K1 || K2` key in `Cipher::new`.
- `[src/lib.rs]` compile-time zeroization assertion: Because `aes-siv 0.8.0` does not forward its `zeroize` feature to `aes` or `cmac`, `[Cargo.toml:dependencies]` enables `zeroize` directly on `aes` and `cmac`, and an unconditional `const _: ()` assertion in `src/lib.rs` (not gated by `#[cfg(test)]`) enforces on every build:
  - exact type identity between `Algorithm` and `aes_siv::siv::Siv<aes::Aes128, cmac::Cmac<aes::Aes128>>`;
  - `zeroize::ZeroizeOnDrop` on `aes::Aes128`, `cmac::block_api::CmacCore<aes::Aes128>`, `cmac::digest::block_api::Buffer<cmac::block_api::CmacCore<aes::Aes128>>`, and `Algorithm` (in locked `cmac 0.8.0` / `digest 0.11.3`, outer `cmac::Cmac<C>` omits `ZeroizeOnDrop` while both of its fields implement `Drop` and `ZeroizeOnDrop`).
- `[src/lib.rs:Cipher::new]`: Wraps `key: Vec<u8>` in `zeroize::Zeroizing` before calling `Algorithm::new_from_slice(&key)` and maps any error (`Err(_)`) to `Err(JsError::new("invalid key length"))`, wiping the temporary WASM key copy on both `Ok` and `Err` without mutating caller JS buffers.
- `[src/lib.rs:Cipher::encrypt]`: Calls `buffer.try_reserve_exact(aes_siv::siv::IV_SIZE)` immediately before `self.0.encrypt_in_place([aad], &mut buffer)` and maps reservation or encryption failure to `Err(JsError::new("error while encrypting"))`. On WASM OOM during tag reservation, returning `Err` drops `&mut self`'s `WasmRefCell` borrow guard cleanly instead of aborting and poisoning the `Cipher` instance; on the normal path for payloads `> 16` bytes, exact reservation avoids 2x `Vec` over-allocation and return-time shrink reallocation.
- `[src/lib.rs:Cipher::decrypt]`: Always wraps `aad` in a single-element array `[aad]` when calling `self.0.decrypt_in_place([aad], &mut buffer)` and maps any error (`Err(_)`) to `Err(JsError::new("error while decrypting"))`.
- `[src/lib.rs:Cipher]`: Dropping `Cipher` (triggered explicitly by `free()` / `[Symbol.dispose]()` in `js/index.js`, or via `wasm-bindgen`'s `--weak-refs` `FinalizationRegistry` fallback) releases WASM heap memory and runs `ZeroizeOnDrop` on `Cipher`'s heap fields. On `wasm32-unknown-unknown`, shadow-stack copies (such as `Cipher::new`'s by-value `Result<Cipher, JsError>` return slot and upstream `aes`/`cmac` locals) remain in linear memory until overwritten.

## Side Effects

- `[src/lib.rs:set_panic_hook]`: When optional feature `[Cargo.toml:console_error_panic_hook]` is enabled, executes automatically during WASM module initialization (`#[wasm_bindgen(start, skip_typescript)]`) and calls `console_error_panic_hook::set_once()`, setting the global Rust panic hook once to log panics via `console.error`.
- `[src/lib.rs:Cipher::new]`: Zeroizes the owned temporary WASM `Vec<u8>` key buffer on drop via `zeroize::Zeroizing`.
- `[src/lib.rs:Cipher::encrypt]`: Takes `&mut self`, reserves exact `IV_SIZE` (16-byte) capacity via `try_reserve_exact`, and mutates the owned `buffer: Vec<u8>` in place via `self.0.encrypt_in_place([aad], &mut buffer)` before returning `Ok(buffer)`.
- `[src/lib.rs:Cipher::decrypt]`: Takes `&mut self` and mutates the owned `buffer: Vec<u8>` in place via `self.0.decrypt_in_place([aad], &mut buffer)` before returning `Ok(buffer)`.

## Verification

- Formatting and lints (host and `wasm32`, exercising the compile-time `ZeroizeOnDrop` assertion and optional `console_error_panic_hook` feature): `just lint`
- Rust host tests (including exact-capacity `Cipher::encrypt` checks in `tests/node.rs`) and release WASM tests: `just test-rust` (`cargo test` and `wasm-pack test --release --node`)
- Full repository verification gate: `just check`
