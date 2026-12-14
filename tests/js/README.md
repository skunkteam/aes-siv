# Node.js Regression & Backend-Agnostic Contract Suite

Node.js (`node:test`) regression suite for `@skunkteam/aes-siv` (AES-128-SIV, RFC 5297). Runtime test files (`tests/js/*.test.mjs` and `tests/packaging.test.mjs`) use Node.js's built-in test runner with zero runtime dependencies; the TypeScript checks (`tests/js/types.test.ts`, `tests/js/types.esm.test.mts`) use lockfile-pinned root `devDependencies` (`typescript`, `@types/node`) installed via `npm ci`.

## Suite Architecture

The suite separates **backend-agnostic contract tests** from **WASM-specific lifecycle tests** so the cryptographic, security, and interop contract can run unchanged against the default tracked CommonJS facade (`js/index.js` backed by `pkg/`) **or** an alternative JS (`node:crypto`) or native implementation. Packaging, binary hygiene, and offline tarball tests live outside `tests/js/` at `tests/packaging.test.mjs` so running `tests/js/*.test.mjs` against alternative backends (`AES_SIV_BACKEND=js`) remains decoupled from npm packaging assertions.

| File | Scope | Portable to Alternative Backends? |
|---|---|---|
| `cipher-loader.mjs` | Backend adapter defaulting to `../../js/index.js` (verifying `pkg/aes_siv_wasm.js` and `pkg/aes_siv_wasm_bg.wasm` exist when using the default module); supports `AES_SIV_MODULE` / `AES_SIV_BACKEND` (detecting adjacent `aes_siv_wasm_bg.wasm` or `../pkg/aes_siv_wasm_bg.wasm`), shared RFC 5297 A.1 test constants, `disposeCipher`, and `withCipher` | Yes |
| `contract.golden.test.mjs` | Bit-for-bit compatibility against `tests/fixtures/golden-vectors.json` (generated from `v1.0.0` / `3d3819f`) | Yes (100% backend-agnostic) |
| `contract.security.test.mjs` | MAC/tamper failure matrix (tag, Q-mask bits, body, truncation/extension, AAD, K1/K2 keys), invalid key length rejection, post-failure state health | Yes (100% backend-agnostic) |
| `contract.interop.test.mjs` | Node `Buffer` (pooled `byteOffset > 0`), `Uint8Array.subarray`, fixed `SharedArrayBuffer`, `node:vm` cross-realm `Uint8Array`, input immutability, multi-instance isolation, CJS & direct ESM named-export loading, and strict runtime input validation (`TypeError` for non-`Uint8Array` and `detached`/`resizable`/`growable` backing buffers, `RangeError` for oversized inputs, left-to-right parameter precedence, PII-safe error messages, post-error health) | Yes (100% backend-agnostic) |
| `wasm.lifecycle.test.mjs` | Idempotent `free()` / `[Symbol.dispose]()` (double-`free()`, double-`[Symbol.dispose]()`, mixed `free()` + `[Symbol.dispose]()`), exact `Error("Cipher instance has been freed")` UAF (Precedence 1 ahead of argument checks), `FinalizationRegistry` / `WeakRef` GC (`--expose-gc`), 5,000-cycle `< 64 MiB` RSS stability, CJS export hygiene (`['Cipher']`) | Skipped automatically when `AES_SIV_BACKEND !== "wasm"` |
| `types.test.ts` + `types.esm.test.mts` + `tsconfig.json` | Compile-time TypeScript checks importing `'@skunkteam/aes-siv'` via `NodeNext` package self-referencing in both CJS (`.ts`) and ESM (`.mts`) contexts (zero-dependency exact constructor/method signature equality, positive `Uint8Array`/`Buffer`/`SharedArrayBuffer`/`using`/`Disposable` checks, and `@ts-expect-error` rejection of unexported subpaths) | Package-level (`just test-types`) |
| `../packaging.test.mjs` (outside `tests/js/`) | Root `package.json` <-> `Cargo.toml` version sync, static manifest invariants, `pkg/` layout, `--weak-refs` `FinalizationRegistry` emission, `.wasm` path-leak absence and `name` custom-section presence, isolated offline `npm pack` consumer tarball check (CJS, ESM, `ERR_PACKAGE_PATH_NOT_EXPORTED`, RFC 5297 A.1 roundtrip) | Package-level (`just test-pack`) |

## Running Against `js/index.js` + Built `pkg/`

Requires Node.js 22+ and a built `pkg/` directory (`just build`):

```sh
# Full Node.js facade + lifecycle suite (builds pkg/ first, includes --expose-gc GC test)
just test-node

# Or directly against existing pkg/:
node --expose-gc --test tests/js/*.test.mjs

# Backend-agnostic contract tests only (uses existing pkg/):
just test-contract

# Packaging, .wasm hygiene, and offline tarball consumer checks (builds pkg/ first; no npm ci needed):
just test-pack

# Full repository verification gate (lint, Rust, Node.js, packaging, and TypeScript checks; requires npm ci):
just check
```

## Running Against an Alternative Backend (e.g. `node:crypto` or Native)

Point `AES_SIV_MODULE` at any CJS or ESM entry point exporting `Cipher` and set `AES_SIV_BACKEND=js` (or `native`). When `AES_SIV_BACKEND` is omitted, `cipher-loader.mjs` auto-detects `'wasm'` if `aes_siv_wasm_bg.wasm` exists beside the module or at `../pkg/aes_siv_wasm_bg.wasm` (so `AES_SIV_MODULE=./js/index.js` resolves to `'wasm'`), and `'js'` otherwise.

```sh
# Run the backend-agnostic contract suite directly:
AES_SIV_MODULE=./path/to/alt-aes-siv.mjs AES_SIV_BACKEND=js node --test tests/js/contract.*.test.mjs

# Or run the full tests/js/ glob (wasm.lifecycle.test.mjs skips cleanly on non-WASM backends,
# and tests/packaging.test.mjs lives outside tests/js/ so it is not included):
AES_SIV_MODULE=./path/to/alt-aes-siv.mjs AES_SIV_BACKEND=js node --test tests/js/*.test.mjs
```

### Expected Module Contract (`v2.0.0`)

Any compatible backend module must expose `Cipher` (named ESM export or CJS `exports.Cipher`; WASM/CJS facade own-property export surface is strictly `['Cipher']`):

- **Input validation (Precedences 2–4, checked left-to-right before allocation, PII-safe; `<method>` is `constructor`, `encrypt`, or `decrypt`):**
  - Non-`Uint8Array` values (accepting cross-realm `Uint8Array`, pooled Node `Buffer`, and fixed-size `SharedArrayBuffer` views) throw `TypeError`: `Cipher.<method>: expected "<param>" to be a Uint8Array, received <typeTag>` (`<typeTag>` is `'null'` or `typeof value`, never reading `Symbol.toStringTag`).
  - Non-fixed backing buffers (checked in order: `detached`, `resizable`, `growable`) throw `TypeError`: `Cipher.<method>: "<param>" is backed by a <detached ArrayBuffer | resizable ArrayBuffer | growable SharedArrayBuffer>`.
  - Inputs exceeding `0x7fff_ffff` bytes (`0x7fff_ffef` bytes for `encrypt()`'s `plaintext`) throw `RangeError`: `Cipher.<method>: "<param>" exceeds maximum byte length`.
- `new Cipher(key: Uint8Array)` — validates `key` as above, requires a 32-byte (256-bit) `K1 || K2` key, and throws `Error("invalid key length")` otherwise.
- `encrypt(aad: Uint8Array, plaintext: Uint8Array): Uint8Array` — checks disposal state first (if disposable), validates `aad` then `plaintext`, computes deterministic AES-128-SIV with single-element `[aad]`, and returns `16-byte SIV tag || ciphertext` without mutating inputs; throws `Error("error while encrypting")` on encryption/reservation failure without corrupting cipher state.
- `decrypt(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array` — checks disposal state first (if disposable), validates `aad` then `ciphertext`, authenticates and decrypts without mutating inputs, and throws `Error("error while decrypting")` on `< 16`-byte ciphertext or any MAC failure without corrupting cipher state.
- `free?(): void` / `[Symbol.dispose]?(): void` — optional for GC-managed alternative JS backends (handled transparently by `disposeCipher()`). When implemented (required on WASM backends), both methods must be idempotent, and post-disposal `encrypt()`/`decrypt()` must throw `Error("Cipher instance has been freed")` ahead of argument validation (Precedence 1).

## TypeScript Type Check

`typescript` and `@types/node` are lockfile-pinned root `devDependencies` (`package.json` / `package-lock.json`). `tests/js/types.test.ts` (CJS) and `tests/js/types.esm.test.mts` (ESM) import directly from `'@skunkteam/aes-siv'` using Node.js 22 package self-referencing under `NodeNext` to verify root `package.json` `"exports"`.

```sh
npm ci
just test-types
```

`just test-types` runs `./node_modules/.bin/tsc -p tests/js/tsconfig.json --noEmit`.
