import type { Buffer } from 'node:buffer';
import { Cipher } from '@skunkteam/aes-siv';

// @ts-expect-error unexported internal subpath must be blocked by package.json exports
import type { Cipher as _InternalCipher } from '@skunkteam/aes-siv/pkg/aes_siv_wasm.js';
// @ts-expect-error unexported js facade subpath with sibling .d.ts must be blocked by package.json exports
import type { Cipher as _InternalFacadeCipher } from '@skunkteam/aes-siv/js/index.js';

/**
 * Compile-time TypeScript compatibility check against `@skunkteam/aes-siv` (`js/index.d.ts`).
 * Run with: `just test-types`
 */
export function checkUint8ArrayApi(
  key: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  const cipher: Cipher = new Cipher(key);
  const ciphertext: Uint8Array = cipher.encrypt(aad, plaintext);
  const decrypted: Uint8Array = cipher.decrypt(aad, ciphertext);
  cipher.free();
  return decrypted;
}

export function checkNodeBufferApi(
  key: Buffer,
  aad: Buffer,
  plaintext: Buffer,
  ciphertext: Buffer,
): Uint8Array {
  const cipher: Cipher = new Cipher(key);
  const encrypted: Uint8Array = cipher.encrypt(aad, plaintext);
  const decrypted: Uint8Array = cipher.decrypt(aad, ciphertext);
  const disposable: Disposable = cipher;
  disposable[Symbol.dispose]();
  void encrypted;
  return decrypted;
}

export function checkSharedArrayBufferApi(): Uint8Array {
  const key = new Uint8Array(new SharedArrayBuffer(32));
  const aad = new Uint8Array(new SharedArrayBuffer(16));
  const plaintext = new Uint8Array(new SharedArrayBuffer(14));
  const cipher: Cipher = new Cipher(key);
  const encrypted: Uint8Array = cipher.encrypt(aad, plaintext);
  const ciphertext = new Uint8Array(new SharedArrayBuffer(encrypted.byteLength));
  ciphertext.set(encrypted);
  const decrypted: Uint8Array = cipher.decrypt(aad, ciphertext);
  cipher.free();
  return decrypted;
}

export function checkUsingDisposalApi(
  key: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  using scoped = new Cipher(key);
  return scoped.encrypt(aad, plaintext);
}

export function checkInvalidArgumentTypes(
  cipher: Cipher,
  valid: Uint8Array,
  arrayBuffer: ArrayBuffer,
  numberArray: number[],
  uint32Array: Uint32Array,
): void {
  // new Cipher(key)
  // @ts-expect-error string key must be rejected
  new Cipher('a'.repeat(32));
  // @ts-expect-error ArrayBuffer key must be rejected
  new Cipher(arrayBuffer);
  // @ts-expect-error number[] key must be rejected
  new Cipher(numberArray);
  // @ts-expect-error Uint32Array key must be rejected
  new Cipher(uint32Array);
  // @ts-expect-error plain object key must be rejected
  new Cipher({});

  // cipher.encrypt(aad, plaintext) - invalid aad
  // @ts-expect-error string aad must be rejected
  cipher.encrypt('aad', valid);
  // @ts-expect-error ArrayBuffer aad must be rejected
  cipher.encrypt(arrayBuffer, valid);
  // @ts-expect-error number[] aad must be rejected
  cipher.encrypt(numberArray, valid);
  // @ts-expect-error Uint32Array aad must be rejected
  cipher.encrypt(uint32Array, valid);
  // @ts-expect-error plain object aad must be rejected
  cipher.encrypt({}, valid);

  // cipher.encrypt(aad, plaintext) - invalid plaintext
  // @ts-expect-error string plaintext must be rejected
  cipher.encrypt(valid, 'plaintext');
  // @ts-expect-error ArrayBuffer plaintext must be rejected
  cipher.encrypt(valid, arrayBuffer);
  // @ts-expect-error number[] plaintext must be rejected
  cipher.encrypt(valid, numberArray);
  // @ts-expect-error Uint32Array plaintext must be rejected
  cipher.encrypt(valid, uint32Array);
  // @ts-expect-error plain object plaintext must be rejected
  cipher.encrypt(valid, {});

  // cipher.decrypt(aad, ciphertext) - invalid aad
  // @ts-expect-error string aad must be rejected
  cipher.decrypt('aad', valid);
  // @ts-expect-error ArrayBuffer aad must be rejected
  cipher.decrypt(arrayBuffer, valid);
  // @ts-expect-error number[] aad must be rejected
  cipher.decrypt(numberArray, valid);
  // @ts-expect-error Uint32Array aad must be rejected
  cipher.decrypt(uint32Array, valid);
  // @ts-expect-error plain object aad must be rejected
  cipher.decrypt({}, valid);

  // cipher.decrypt(aad, ciphertext) - invalid ciphertext
  // @ts-expect-error string ciphertext must be rejected
  cipher.decrypt(valid, 'ciphertext');
  // @ts-expect-error ArrayBuffer ciphertext must be rejected
  cipher.decrypt(valid, arrayBuffer);
  // @ts-expect-error number[] ciphertext must be rejected
  cipher.decrypt(valid, numberArray);
  // @ts-expect-error Uint32Array ciphertext must be rejected
  cipher.decrypt(valid, uint32Array);
  // @ts-expect-error plain object ciphertext must be rejected
  cipher.decrypt(valid, {});
}
