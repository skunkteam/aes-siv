import type { Buffer } from 'node:buffer';
import { Cipher } from '@skunkteam/aes-siv';

// @ts-expect-error unexported internal subpath must be blocked by package.json exports
import type { Cipher as _InternalCipher } from '@skunkteam/aes-siv/pkg/aes_siv_wasm.js';
// @ts-expect-error unexported js facade subpath with sibling .d.ts must be blocked by package.json exports
import type { Cipher as _InternalFacadeCipher } from '@skunkteam/aes-siv/js/index.js';

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
type Expect<T extends true> = T;

/**
 * Compile-time TypeScript compatibility check against `@skunkteam/aes-siv` (`js/index.d.ts`).
 * Run with: `just test-types`
 */
export type ExactPublicSignatures = [
  Expect<Equal<ConstructorParameters<typeof Cipher>, [key: Uint8Array]>>,
  Expect<Equal<Cipher['encrypt'], (aad: Uint8Array, plaintext: Uint8Array) => Uint8Array>>,
  Expect<Equal<Cipher['decrypt'], (aad: Uint8Array, ciphertext: Uint8Array) => Uint8Array>>,
  Expect<Equal<Cipher['free'], () => void>>,
  Expect<Equal<Cipher[typeof Symbol.dispose], () => void>>,
];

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
