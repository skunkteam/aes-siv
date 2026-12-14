/**
 * Deterministic AES-128-SIV (RFC 5297) authenticated encryption cipher backed by
 * WebAssembly (`aes-siv`).
 *
 * Key material is a 32-byte (256-bit) concatenated key `K1 || K2`, where `K1`
 * (first 16 bytes) keys AES-128-CMAC / S2V authentication and `K2` (last 16
 * bytes) keys AES-128-CTR encryption, providing a 128-bit security level.
 *
 * Output wire format follows RFC 5297: `16-byte SIV tag || ciphertext`. Both
 * `encrypt` and `decrypt` authenticate a single-element associated data vector
 * `[aad]`, and none of the caller's input `Uint8Array` views are mutated.
 *
 * **Disposal and memory management:**
 * Call {@link Cipher.free} or use `[Symbol.dispose]()` (`using`) when done to
 * release WASM heap allocations deterministically. Disposal is idempotent;
 * unfreed instances remain eligible for GC cleanup via `FinalizationRegistry`.
 * WebAssembly linear memory grows monotonically to peak demand and is not
 * returned to the OS—avoid passing unbounded multi-hundred-MiB payloads.
 *
 * **Fatal WASM traps:**
 * A `WebAssembly.RuntimeError` (for example, pre-Rust WASM linear memory
 * exhaustion during argument marshaling) skips Rust epilogues and leaks an LLVM
 * shadow-stack frame in the shared singleton `WebAssembly.Instance`. Treat any
 * `WebAssembly.RuntimeError` as fatal and restart the Node.js worker or process.
 *
 * **Key zeroization boundary:**
 * Dropping a `Cipher` performs best-effort zeroization of the WASM heap struct
 * (`K1` AES-128 round keys, CMAC state, and `K2` raw key). Per-call transient
 * `K2` CTR `Aes128` schedules zeroize on drop after each `encrypt()`/`decrypt()`
 * call, and `Cipher::new` zeroizes its temporary WASM `Vec<u8>` key copy on
 * return. However, V8 garbage collection does not guarantee heap erasure for
 * caller JS buffers or returned decrypted plaintexts, and on
 * `wasm32-unknown-unknown` the LLVM shadow stack in WASM linear memory retains
 * transient stack copies (including `Cipher::new`'s by-value return-slot copy
 * before moving into the WASM heap, plus `aes`/`cmac` stack locals) until
 * overwritten. Callers that require JS-side key wiping must zero their own key
 * buffer after construction (for example, `key.fill(0)`).
 */
export class Cipher {
  /**
   * Constructs an AES-128-SIV `Cipher` from a 32-byte (256-bit) `K1 || K2` key.
   *
   * The caller's `key` buffer is not mutated. If JS-side key erasure is
   * required, zero the buffer after construction with `key.fill(0)`.
   *
   * @param key - 32-byte (256-bit) `K1 || K2` key as a `Uint8Array` (including
   *   Node.js `Buffer` or cross-realm views) backed by a fixed-size `ArrayBuffer`
   *   or fixed-size `SharedArrayBuffer`.
   * @throws {TypeError} If `key` is not a `Uint8Array` or is backed by a
   *   detached or resizable `ArrayBuffer` or a growable `SharedArrayBuffer`.
   * @throws {RangeError} If `key.byteLength > 0x7fff_ffff`.
   * @throws {Error} With message `"invalid key length"` if `key.byteLength !== 32`.
   * @throws {WebAssembly.RuntimeError} On a fatal WASM trap (for example,
   *   linear memory exhaustion). Treat as fatal and restart the worker/process.
   */
  constructor(key: Uint8Array);

  /**
   * Deterministically encrypts and authenticates `plaintext` under
   * single-element associated data `[aad]` per RFC 5297.
   *
   * Neither `aad` nor `plaintext` is mutated.
   *
   * @param aad - Associated data authenticated as `[aad]` (not encrypted). Must
   *   be a `Uint8Array` backed by a fixed-size buffer of at most `0x7fff_ffff`
   *   bytes.
   * @param plaintext - Plaintext bytes to encrypt. Must be a `Uint8Array`
   *   backed by a fixed-size buffer of at most `0x7fff_ffef` bytes
   *   (`0x7fff_ffff - 16`, reserving room for the 16-byte SIV tag).
   * @returns A newly allocated `Uint8Array` containing
   *   `16-byte SIV tag || ciphertext` (`plaintext.byteLength + 16` bytes).
   * @throws {Error} With message `"Cipher instance has been freed"` if called
   *   after `free()` or `[Symbol.dispose]()`.
   * @throws {TypeError} If `aad` or `plaintext` is not a `Uint8Array` or is
   *   backed by a detached or resizable `ArrayBuffer` or a growable
   *   `SharedArrayBuffer` (`aad` is validated before `plaintext`).
   * @throws {RangeError} If `aad.byteLength > 0x7fff_ffff` or
   *   `plaintext.byteLength > 0x7fff_ffef`.
   * @throws {Error} With message `"error while encrypting"` if reserving the
   *   16-byte tag headroom or encryption fails; the `Cipher` remains usable.
   * @throws {WebAssembly.RuntimeError} On a fatal pre-Rust WASM allocation
   *   trap. Treat as fatal and restart the worker/process.
   */
  encrypt(aad: Uint8Array, plaintext: Uint8Array): Uint8Array;

  /**
   * Verifies the 16-byte SIV tag and decrypts `ciphertext`
   * (`16-byte SIV tag || ciphertext`) under single-element associated data
   * `[aad]` per RFC 5297.
   *
   * Neither `aad` nor `ciphertext` is mutated.
   *
   * @param aad - Associated data matching the `[aad]` used during encryption.
   *   Must be a `Uint8Array` backed by a fixed-size buffer of at most
   *   `0x7fff_ffff` bytes.
   * @param ciphertext - Authenticated ciphertext (`16-byte SIV tag || ciphertext`).
   *   Must be a `Uint8Array` backed by a fixed-size buffer of at most
   *   `0x7fff_ffff` bytes.
   * @returns A newly allocated `Uint8Array` containing the decrypted plaintext
   *   (`ciphertext.byteLength - 16` bytes).
   * @throws {Error} With message `"Cipher instance has been freed"` if called
   *   after `free()` or `[Symbol.dispose]()`.
   * @throws {TypeError} If `aad` or `ciphertext` is not a `Uint8Array` or is
   *   backed by a detached or resizable `ArrayBuffer` or a growable
   *   `SharedArrayBuffer` (`aad` is validated before `ciphertext`).
   * @throws {RangeError} If `aad.byteLength > 0x7fff_ffff` or
   *   `ciphertext.byteLength > 0x7fff_ffff`.
   * @throws {Error} With message `"error while decrypting"` if `ciphertext` is
   *   shorter than 16 bytes, tag verification fails, `aad` mismatches, or the
   *   key is wrong; the `Cipher` remains usable.
   * @throws {WebAssembly.RuntimeError} On a fatal pre-Rust WASM allocation
   *   trap. Treat as fatal and restart the worker/process.
   */
  decrypt(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array;

  /**
   * Releases the underlying WASM `Cipher` instance and performs best-effort
   * zeroization of its WASM heap state (`K1` round keys, CMAC state, and `K2`
   * raw key).
   *
   * Idempotent: repeated calls, or combining `free()` with `[Symbol.dispose]()`,
   * are safe no-ops. Subsequent calls to `encrypt()` or `decrypt()` throw
   * `Error("Cipher instance has been freed")`.
   */
  free(): void;

  /**
   * Alias for {@link Cipher.free} for TC39 Explicit Resource Management
   * (`using`). Idempotent and safe to combine with `free()`.
   */
  [Symbol.dispose](): void;
}
