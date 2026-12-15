# `@skunkteam/aes-siv`

Deterministic AES-128-SIV ([RFC 5297](https://www.rfc-editor.org/rfc/rfc5297.html)) authenticated encryption for Node.js (`>= 22`) backed by Rust and WebAssembly.

## Installation

```sh
npm install @skunkteam/aes-siv
```

Requires Node.js 22 or newer. The package ships a static CommonJS entry point with bundled TypeScript declarations, supporting both ESM named `import` and CommonJS `require()`.

## Quick Start

`Cipher` implements AES-128-SIV (128-bit security level), requiring a **32-byte (256-bit) key** laid out as `K1 || K2` (a 16-byte AES-128-CMAC key `K1` concatenated with a 16-byte AES-128-CTR key `K2`). `encrypt()` derives a synthetic IV (SIV) deterministically with no separate nonce parameter: identical `(key, aad, plaintext)` inputs always produce identical `16-byte SIV tag || ciphertext` bytes, revealing plaintext equality under the same key and AAD. Include a unique nonce in `aad` when randomized, nonce-misuse-resistant encryption is required.

### ESM / TypeScript

```ts
import { getRandomValues } from 'node:crypto';
import { Cipher } from '@skunkteam/aes-siv';

const key = getRandomValues(new Uint8Array(32)); // 32 bytes: K1 (16B) || K2 (16B)
const aad = new TextEncoder().encode('service/resource');
const plaintext = new TextEncoder().encode('document-id-123');

const cipher = new Cipher(key);
key.fill(0); // Optional: wipe the caller's JS key buffer once Cipher is constructed

try {
  const ciphertext = cipher.encrypt(aad, plaintext);
  const decrypted = cipher.decrypt(aad, ciphertext);
  console.log(new TextDecoder().decode(decrypted)); // "document-id-123"
} finally {
  cipher.free();
}
```

### Explicit Resource Management (`using`)

`Cipher` implements `[Symbol.dispose]()`. Both `free()` and `[Symbol.dispose]()` are idempotent: calling `free()` more than once or combining `using` with an early `cipher.free()` is a no-op. The `using` keyword requires TypeScript compilation (`typescript >= 5.2` downleveling to a pre-ESNext target with `@types/node` or `lib: ["ESNext.Disposable"]`) or Node.js 24+; on plain Node.js 22, call `cipher.free()` or `cipher[Symbol.dispose]()` in `try`/`finally`.

```ts
import { getRandomValues } from 'node:crypto';
import { Cipher } from '@skunkteam/aes-siv';

const key = getRandomValues(new Uint8Array(32));
const aad = new TextEncoder().encode('service/resource');
const plaintext = new TextEncoder().encode('document-id-123');

{
  using cipher = new Cipher(key);
  key.fill(0);
  const ciphertext = cipher.encrypt(aad, plaintext);
  const decrypted = cipher.decrypt(aad, ciphertext);
  console.log(new TextDecoder().decode(decrypted)); // "document-id-123"
} // cipher[Symbol.dispose]() runs automatically here
```

### CommonJS

```js
const { randomBytes } = require('node:crypto');
const { Cipher } = require('@skunkteam/aes-siv');

const key = randomBytes(32); // Node.js Buffer (Uint8Array subclass) is accepted
const aad = Buffer.from('service/resource', 'utf8');
const plaintext = Buffer.from('document-id-123', 'utf8');

const cipher = new Cipher(key);
key.fill(0);
try {
  const ciphertext = cipher.encrypt(aad, plaintext);
  const decrypted = cipher.decrypt(aad, ciphertext);
  console.log(
    Buffer.from(decrypted.buffer, decrypted.byteOffset, decrypted.byteLength).toString('utf8'),
  );
} finally {
  cipher.free();
}
```

## API

- `new Cipher(key: Uint8Array)`
  Creates an AES-128-SIV cipher instance from a 32-byte (`K1 || K2`) key. Accepts `Uint8Array`, pooled Node.js `Buffer` views (`byteOffset > 0`), fixed-size `SharedArrayBuffer`-backed `Uint8Array` views, and cross-realm `Uint8Array` instances (such as Jest `node:vm`). Input buffers are never mutated.
- `cipher.encrypt(aad: Uint8Array, plaintext: Uint8Array): Uint8Array`
  Authenticates `aad` as a single associated-data element (`[aad]`) and deterministically encrypts `plaintext`. Returns a new `Uint8Array` containing `16-byte SIV tag || ciphertext`. Does not mutate `aad` or `plaintext`.
- `cipher.decrypt(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array`
  Verifies the 16-byte SIV tag against `[aad]` and decrypts `ciphertext`. Returns a new `Uint8Array` containing the plaintext. Does not mutate `aad` or `ciphertext`.
- `cipher.free(): void` / `cipher[Symbol.dispose](): void`
  Releases the underlying WASM `Cipher` allocation. Both methods are idempotent. Discarded unfreed instances remain eligible for `wasm-bindgen`'s `FinalizationRegistry` fallback on garbage collection, though explicit disposal is recommended for deterministic cleanup.

## Error Contract

Precedences 1–5 run synchronously in JavaScript before allocating WASM linear memory. Error messages never include raw keys, plaintexts, ciphertexts, AAD bytes, or user-controlled `Symbol.toStringTag` values.

| Precedence | Condition | Error Class | Message | `Cipher` / Instance State |
| --- | --- | --- | --- | --- |
| 1 | `encrypt()` or `decrypt()` called after `free()` / `[Symbol.dispose]()` | `Error` | `Cipher instance has been freed` | Disposed (safe) |
| 2 | Non-`Uint8Array` argument (`string`, `{}`, `ArrayBuffer`, `SharedArrayBuffer`, `DataView`, other TypedArrays, `number[]`, `null`, `undefined`, spoofed `Symbol.toStringTag`) | `TypeError` | `Cipher.<method>: expected "<param>" to be a Uint8Array, received <typeTag>` (`<typeTag>` is `'null'` or `typeof value`) | Unchanged |
| 3 | Non-fixed backing buffer (checked in order: `detached`, `resizable`, `growable`) | `TypeError` | `Cipher.<method>: "<param>" is backed by a <detached ArrayBuffer \| resizable ArrayBuffer \| growable SharedArrayBuffer>` | Unchanged |
| 4 | Input `byteLength > 0x7fff_ffff` (`> 0x7fff_ffef` for `encrypt()`'s `plaintext`) | `RangeError` | `Cipher.<method>: "<param>" exceeds maximum byte length` | Unchanged |
| 5 | `new Cipher(key)` with `key.byteLength !== 32` | `Error` | `invalid key length` | Not created |
| 6 | Pre-Rust WASM allocator OOM inside `wasm.__wbindgen_malloc` (valid `< 2 GiB` buffer exceeding remaining linear memory) | `WebAssembly.RuntimeError` | V8 `unreachable` trap with Rust function names from the preserved WASM `name` section | **Fatal — degraded singleton `WebAssembly.Instance`; restart worker/process** |
| 7 | `encrypt()` tag-reservation OOM (`Vec::try_reserve_exact(16)`) or upstream encryption error | `Error` | `error while encrypting` | Healthy (usable) |
| 7 | `decrypt()` `< 16`-byte ciphertext, invalid tag, modified body, wrong AAD, or wrong key | `Error` | `error while decrypting` | Healthy (usable) |

After Precedence 1 (use-after-free), Precedences 2–4 are checked left-to-right per parameter (`aad` before `plaintext` or `ciphertext`). `<method>` is `constructor`, `encrypt`, or `decrypt`.

## Memory, Payload Sizing, and Zeroization

- **Monotonic WASM linear memory and payload sizing:** WebAssembly linear memory grows monotonically and is never returned to the OS for the lifetime of the Node.js process or worker. Avoid passing unbounded multi-hundred-MiB payloads into `encrypt()` or `decrypt()`. While invalid key lengths and inputs exceeding `0x7fff_ffff` bytes (`0x7fff_ffef` bytes for `encrypt()`'s `plaintext`) are rejected in JavaScript before entering WASM, a valid buffer that exceeds remaining WASM linear memory traps inside `__wbindgen_malloc` with `WebAssembly.RuntimeError`. Because a WASM trap skips Rust epilogues and leaks an LLVM `$__stack_pointer` shadow-stack frame, treat any `WebAssembly.RuntimeError` as fatal and restart the worker or process.
- **Zeroization coverage and boundaries:**
  - Dropping a `Cipher` via `free()` / `[Symbol.dispose]()` performs best-effort zeroization of the WASM heap struct holding instance-lifetime `K1` AES-128 round keys, CMAC state, and the `K2` raw key.
  - Per-call transient `K2` CTR key schedules zeroize on drop after each `encrypt()` or `decrypt()` call.
  - `Cipher::new` zeroizes its temporary WASM `Vec<u8>` key copy on both success and failure without mutating the caller's JavaScript buffer.
  - **V8 GC limit:** V8 garbage collection does not guarantee heap erasure for JavaScript buffers (caller keys or returned plaintext `Uint8Array` instances). Call `key.fill(0)` explicitly after constructing `Cipher` if JS-side key wiping is required.
  - **WASM shadow-stack limit:** On `wasm32-unknown-unknown`, LLVM stores the Rust shadow stack inside WASM linear memory. `Cipher::new`'s by-value `Result<Cipher, JsError>` return-slot copy of `Aes128Siv` (before moving into `Box<Cipher>`) and upstream `aes`/`cmac` stack locals remain in shadow-stack memory until overwritten by subsequent calls.

## System Overview

The repository builds the Rust library crate `aes_siv_wasm` (`[Cargo.toml:lib]`, package `aes-siv`, Edition 2024, MSRV Rust `1.89`, `publish = false`) into Node.js WebAssembly artifacts (`pkg/aes_siv_wasm.js`, `pkg/aes_siv_wasm_bg.wasm`) using `wasm-pack` (`[justfile:build]`: `wasm-pack build --target nodejs --weak-refs --no-pack --no-gitignore --no-typescript -- --locked`, with `CARGO_ENCODED_RUSTFLAGS` path remapping via `[justfile:_wasm-pack]`).

A tracked static CommonJS facade (`js/index.js`) and TypeScript declarations (`js/index.d.ts`) wrap `pkg/aes_siv_wasm.js` and are published from the root `package.json` (`@skunkteam/aes-siv`) with `"exports"` exposing only `"."` and `"./package.json"`.

Release builds configure `opt-level = 3`, `lto = "fat"`, and `codegen-units = 1` (`[Cargo.toml:profile.release]`), leaving `panic` and `strip` unset so `wasm-pack build` and `wasm-pack test --release --node` share one `target/wasm32-unknown-unknown/release` cache and `target_features` stay intact for `wasm-opt`. `[package.metadata.wasm-pack.profile.release]` configures `wasm-opt = ["-O3", "-g"]` to preserve the WASM `name` custom section.

## Subdirectories & System Boundaries

- `src/`: [src/README.md](https://github.com/skunkteam/aes-siv/blob/master/src/README.md) — Core Rust/WASM `aes_siv_wasm` library exposing `Cipher` (`new`, `encrypt`, `decrypt`) over `aes_siv::siv::Aes128Siv`, compile-time `ZeroizeOnDrop` verification, and optional `set_panic_hook`.
- `js/`: [js/index.js](https://github.com/skunkteam/aes-siv/blob/master/js/index.js), [js/index.d.ts](https://github.com/skunkteam/aes-siv/blob/master/js/index.d.ts) — Tracked static CommonJS facade and TypeScript declarations enforcing cross-realm `Uint8Array` validation, fixed backing buffers, byte-length limits, idempotent disposal (`free()` / `[Symbol.dispose]()`), and a strict `['Cipher']` export surface.
- `tests/js/`: [tests/js/README.md](https://github.com/skunkteam/aes-siv/blob/master/tests/js/README.md) — Backend-agnostic Node.js contract suite, WASM lifecycle tests, and TypeScript consumer checks. Packaging, binary hygiene, and offline tarball tests live outside `tests/js/` at [tests/packaging.test.mjs](https://github.com/skunkteam/aes-siv/blob/master/tests/packaging.test.mjs).

## Global Invariants

- `[src/lib.rs:Algorithm]` / `[src/lib.rs:Cipher]`: Fixed to `aes_siv::siv::Aes128Siv` (AES-CMAC-SIV with a 128-bit underlying key), requiring a 32-byte (256-bit) `K1 || K2` key in `Cipher::new`. Output bytes remain bit-for-bit identical to `v1.0.0`, verified against `tests/fixtures/golden-vectors.json`.
- `[js/index.js:Cipher]`: Validates cross-realm `Uint8Array` arguments, fixed backing buffers (`!detached`, `!resizable`, `!growable`), signed 32-bit length bounds (`0x7fff_ffff`; `0x7fff_ffef` for `encrypt()`'s `plaintext`), and 32-byte key length before allocating WASM memory; enforces idempotent `free()` / `[Symbol.dispose]()` and throws `Error("Cipher instance has been freed")` on post-disposal calls.
- `[src/lib.rs:Cipher::new]`, `[src/lib.rs:Cipher::encrypt]`, `[src/lib.rs:Cipher::decrypt]`: In-Rust cryptographic and tag-reservation failures never expose underlying Rust error details; they map to `JsError` messages `"invalid key length"`, `"error while encrypting"`, and `"error while decrypting"`. `encrypt` and `decrypt` always pass `aad` as a single-element array `[aad]`.
- `[Cargo.toml:dependencies]` / `[src/lib.rs]`: `aes-siv` (`0.8.0`, `default-features = false`, `features = ["alloc", "zeroize"]`), `aes` (`0.9`, `default-features = false`, `features = ["zeroize"]`), `cmac` (`0.8`, `default-features = false`, `features = ["zeroize"]`), and `zeroize` (`1`, `default-features = false`, `features = ["alloc"]`) unify transitive `zeroize`, enforced on every build by an unconditional compile-time assertion on `Algorithm` type identity and `ZeroizeOnDrop`. `wasm-bindgen` (`0.2.130`) enforces `features = ["strict-macro"]`; `console_error_panic_hook` (`0.1.7`) is optional and disabled by default.
- `[package.json]` / `[justfile:build]`: `wasm-pack` omits `pkg/package.json`, `pkg/.gitignore`, and `pkg/aes_siv_wasm.d.ts`, preventing accidental publishing from `pkg/`. Root `package.json` enforces `"prepublishOnly": "just check"`, and `tests/packaging.test.mjs` asserts `package.json` and `Cargo.toml` versions match.

## Global Side Effects

- `[src/lib.rs:set_panic_hook]`: Only when optional feature `[Cargo.toml:console_error_panic_hook]` is enabled, WASM module initialization installs a global Rust panic hook once via `console_error_panic_hook::set_once()` to log panics through `console.error`.
- `[src/lib.rs:Cipher::new]`: Wraps the owned temporary WASM `Vec<u8>` key buffer in `zeroize::Zeroizing` so the WASM copy is zeroed on drop without mutating the caller's JS buffer.
- `[src/lib.rs:Cipher::encrypt]` / `[src/lib.rs:Cipher::decrypt]`: Mutate the owned WASM `Vec<u8>` input buffer (`plaintext` / `ciphertext`) in place using `&mut self` (reserving exact `IV_SIZE` headroom via `try_reserve_exact` before encryption) before returning the resulting buffer; caller JS buffers are never mutated.
- `[justfile:clean-pkg]` / `[justfile:clean]` / `[justfile:build]`: `just clean-pkg` deletes the gitignored `pkg/` directory, and `just build` depends on `clean-pkg` before regenerating `pkg/`; `just clean` deletes `pkg/` and `tmp/pack-smoke/` without removing unrelated files in `tmp/`.

## System Verification

Local toolchain prerequisites: Rust `>= 1.89` (with `rustfmt`, `clippy`, and target `wasm32-unknown-unknown`), `wasm-pack >= 0.14` (CI pinned to `0.15.1`), `just`, and Node.js `>= 22`.

Install lockfile-pinned TypeScript dev dependencies once before running type checks or `just check`:

```sh
npm ci
```

Verification commands:

- Run the full local and CI verification gate (formatting, host and `wasm32` `clippy`, Rust host and WASM tests, `pkg/` build, Node.js contract/lifecycle suite, packaging/tarball suite, and TypeScript checks): `just check`
- Run formatting and lints only: `just lint` (`cargo fmt --check`, host `cargo clippy --locked --all-targets --all-features -- -D warnings`, and `wasm32` `cargo clippy --locked --target wasm32-unknown-unknown --all-targets --all-features -- -D warnings`)
- Run Rust host and WASM tests: `just test-rust` (`cargo test --locked` and `wasm-pack test --release --node -- --locked`)
- Run Node.js facade and lifecycle tests: `just test-node` (builds `pkg/` and runs `node --expose-gc --test tests/js/*.test.mjs`)
- Run backend-agnostic Node.js contract suite only (portable via `AES_SIV_MODULE` / `AES_SIV_BACKEND`): `just test-contract` (see [tests/js/README.md](https://github.com/skunkteam/aes-siv/blob/master/tests/js/README.md))
- Run packaging, `.wasm` hygiene, and offline tarball consumer checks: `just test-pack` (builds `pkg/` and runs `node --test tests/packaging.test.mjs`)
- Run TypeScript contract checks (requires `npm ci`): `just test-types` (`./node_modules/.bin/tsc -p tests/js/tsconfig.json --noEmit`)
- Run Rust and Node.js test suites: `just test` (`just test-rust` followed by `just test-node`)

## Releasing

Releases are automated via [`.github/workflows/release.yml`](https://github.com/skunkteam/aes-siv/blob/master/.github/workflows/release.yml) using GitHub Actions OIDC Trusted Publishing and npm **Staged Publishing** (`npm stage publish` with `--provenance`), followed by manual 2FA approval on npm. Do not publish directly from a developer machine with `npm publish`.

See [RELEASING.md](https://github.com/skunkteam/aes-siv/blob/master/RELEASING.md) for one-time GitHub/npm configuration, version-sync rules, GitHub Release tagging, and post-CI `npm stage` review/approval commands.

## License

Licensed under either of

- Apache License, Version 2.0, ([LICENSE_APACHE](https://github.com/skunkteam/aes-siv/blob/master/LICENSE_APACHE) or https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE_MIT](https://github.com/skunkteam/aes-siv/blob/master/LICENSE_MIT) or https://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
