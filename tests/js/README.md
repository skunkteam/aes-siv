# Node.js Regression & Backend-Agnostic Contract Suite

Zero-dependency Node.js (`node:test`) regression suite for `@skunkteam/aes-siv` (AES-128-SIV, RFC 5297).

## Suite Architecture

The suite cleanly separates **backend-agnostic contract tests** from **WASM-specific lifecycle tests** so the entire cryptographic, security, and interop contract can run unchanged against the current Rust/WASM `pkg/` artifact **or** a future pure `node:crypto` (Option 3.C3) / native implementation:

| File | Scope | Portable to C3 (`node:crypto`)? |
|---|---|---|
| `cipher-loader.mjs` | Backend adapter (`AES_SIV_MODULE`, `AES_SIV_BACKEND`, safe `disposeCipher`) | Yes |
| `contract.golden.test.mjs` | Bit-for-bit compatibility against `tests/fixtures/golden-vectors.json` (generated from `v1.0.0` / `3d3819f`) | Yes (100% backend-agnostic) |
| `contract.security.test.mjs` | MAC/tamper failure matrix (tag, Q-mask bits, body, truncation/extension, AAD, K1/K2 keys), input validation, post-failure state health | Yes (100% backend-agnostic) |
| `contract.interop.test.mjs` | Node `Buffer` (pooled `byteOffset > 0`), `Uint8Array.subarray` guards, `SharedArrayBuffer`, input immutability, multi-instance isolation, CJS & ESM loading | Yes (100% backend-agnostic) |
| `wasm.lifecycle.test.mjs` | `free()` / UAF, `[Symbol.dispose]()`, `FinalizationRegistry` GC (`--expose-gc`), 5,000-op RSS stability, CJS export hygiene (`['Cipher']`) | Skipped automatically when `AES_SIV_BACKEND !== "wasm"` |
| `types.test.ts` + `tsconfig.json` | Compile-time TypeScript compatibility check against `pkg/aes_siv_wasm.d.ts` | Optional (`tsc`) |

## Running Against the Built WASM `pkg/`

Requires Node.js 22+ and a built `pkg/` directory (`just build`):

```sh
# Full Node.js suite (builds pkg/ first, includes --expose-gc FinalizationRegistry test)
just test-node

# Or directly:
node --expose-gc --test tests/js/*.test.mjs

# Backend-agnostic contract tests only (uses existing pkg/):
just test-contract
```

## Running Against an Alternative Backend (e.g. Option 3.C3 `node:crypto`)

Point `AES_SIV_MODULE` at any CJS or ESM entry point exporting `Cipher` and set `AES_SIV_BACKEND=js` (or `native`):

```sh
# Run the backend-agnostic contract suite directly:
AES_SIV_MODULE=./path/to/c3-aes-siv.mjs AES_SIV_BACKEND=js node --test tests/js/contract.*.test.mjs

# Or run the full glob (wasm.lifecycle.test.mjs skips cleanly on non-WASM backends):
AES_SIV_MODULE=./path/to/c3-aes-siv.mjs AES_SIV_BACKEND=js node --test tests/js/*.test.mjs
```

### Expected Module Contract

Any compatible backend module must expose `Cipher` (named ESM export or CJS `exports.Cipher`):

- `new Cipher(key: Uint8Array)` — requires a 32-byte (256-bit) key; throws `Error("invalid key length")` otherwise.
- `encrypt(aad: Uint8Array, plaintext: Uint8Array): Uint8Array` — deterministic AES-128-SIV with single-element `[aad]`; returns `16-byte SIV tag || ciphertext`.
- `decrypt(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array` — authenticates and decrypts; throws `Error("error while decrypting")` on any length or MAC failure without corrupting cipher state.
- `free?(): void` / `[Symbol.dispose]?(): void` — optional for GC-managed JS backends (handled transparently by `disposeCipher()`).

## Optional TypeScript Type Check

When `typescript` and `@types/node` are available (not bundled as repo dependencies):

```sh
npx tsc -p tests/js/tsconfig.json --noEmit
```
