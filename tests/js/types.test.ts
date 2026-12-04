import type { Buffer } from 'node:buffer';
import { Cipher } from '../../pkg/aes_siv_wasm.js';

/**
 * Compile-time TypeScript compatibility check against `pkg/aes_siv_wasm.d.ts`.
 * Run with: `npx tsc -p tests/js/tsconfig.json --noEmit`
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
