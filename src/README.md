# `aes_siv_wasm` (`src`)

## Overview

Core Rust library source for the `aes-siv` package (`[Cargo.toml:lib]`, library target `aes_siv_wasm` with `crate-type = ["cdylib", "rlib"]`). It wraps the external `aes-siv` crate (`0.8.0`) via `wasm-bindgen` (`0.2.130`) to expose a minimal deterministic AES-CMAC-SIV authenticated encryption interface to JavaScript/WebAssembly.

## Interface

- `[src/lib.rs:Cipher]`: `#[wasm_bindgen] pub struct Cipher(Algorithm)` — WebAssembly-exported cipher wrapper holding a single private field of private type alias `[src/lib.rs:Algorithm]` (`aes_siv::siv::Aes128Siv`).
- `[src/lib.rs:Cipher::new]`: `#[wasm_bindgen(constructor)] pub fn new(key: &[u8]) -> Result<Cipher, JsError>` — Exported JavaScript constructor that initializes `Cipher` from a 256-bit key slice via `Algorithm::new_from_slice(key)`.
- `[src/lib.rs:Cipher::encrypt]`: `pub fn encrypt(&mut self, aad: &[u8], mut buffer: Vec<u8>) -> Result<Vec<u8>, JsError>` — Exported encryption method (`buffer` is exported with `js_name = "plaintext"`). Encrypts plaintext while authenticating `aad` (associated data).
- `[src/lib.rs:Cipher::decrypt]`: `pub fn decrypt(&mut self, aad: &[u8], mut buffer: Vec<u8>) -> Result<Vec<u8>, JsError>` — Exported decryption method (`buffer` is exported with `js_name = "ciphertext"`). Decrypts ciphertext and verifies authenticity against `aad`.
- `[src/lib.rs:set_panic_hook]`: `#[cfg(feature = "console_error_panic_hook")] #[wasm_bindgen(start, skip_typescript)] pub fn set_panic_hook()` — Optional WASM start function excluded from generated TypeScript declarations; compiled only when optional dependency/feature `[Cargo.toml:console_error_panic_hook]` is enabled.
- `[Cargo.toml:lib]` / `[Cargo.toml:dependencies]`: Exports library target `aes_siv_wasm` (`cdylib`, `rlib`); depends on `wasm-bindgen` `0.2.130` (`features = ["strict-macro"]`), `aes-siv` `0.8.0` (`default-features = false`, `features = ["alloc", "zeroize"]`), and optional `console_error_panic_hook` `0.1.7`.

## Invariants

- `[src/lib.rs:Algorithm]` / `[src/lib.rs:Cipher]`: The algorithm is fixed to `aes_siv::siv::Aes128Siv` (AES-CMAC-SIV with a 128-bit underlying key), which requires callers to pass a 256-bit key to `Cipher::new`.
- `[src/lib.rs:Cipher::new]`: Delegates key validation to `Algorithm::new_from_slice(key)` and maps any error (`Err(_)`) to `Err(JsError::new("invalid key length"))`.
- `[src/lib.rs:Cipher::encrypt]`: Always wraps `aad` in a single-element array `[aad]` when calling `self.0.encrypt_in_place([aad], &mut buffer)` and maps any error (`Err(_)`) to `Err(JsError::new("error while encrypting"))`.
- `[src/lib.rs:Cipher::decrypt]`: Always wraps `aad` in a single-element array `[aad]` when calling `self.0.decrypt_in_place([aad], &mut buffer)` and maps any error (`Err(_)`) to `Err(JsError::new("error while decrypting"))`.
- `[src/lib.rs:Cipher]`: JavaScript callers must call the `wasm-bindgen`-generated `free` method before discarding a `Cipher` instance to avoid leaking WASM memory.
- `[Cargo.toml:dependencies]`: External `aes-siv` is configured with `default-features = false` and `features = ["alloc", "zeroize"]`; `wasm-bindgen` enforces `features = ["strict-macro"]`.

## Side Effects

- `[src/lib.rs:set_panic_hook]`: When optional feature `[Cargo.toml:console_error_panic_hook]` is enabled, executes automatically during WASM module initialization (`#[wasm_bindgen(start, skip_typescript)]`) and calls `console_error_panic_hook::set_once()`, setting the global Rust panic hook once to log panics via `console.error`.
- `[src/lib.rs:Cipher::encrypt]`: Takes `&mut self` and mutates the owned `buffer: Vec<u8>` in place via `self.0.encrypt_in_place([aad], &mut buffer)` before returning `Ok(buffer)`.
- `[src/lib.rs:Cipher::decrypt]`: Takes `&mut self` and mutates the owned `buffer: Vec<u8>` in place via `self.0.decrypt_in_place([aad], &mut buffer)` before returning `Ok(buffer)`.

## Verification

- Run: `wasm-pack test --release --node` (or `just test` per `[justfile:test]`)
