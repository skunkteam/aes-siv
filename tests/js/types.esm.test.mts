import { Cipher } from '@skunkteam/aes-siv';
import aesSiv from '@skunkteam/aes-siv';

// @ts-expect-error unexported js facade subpath must be blocked by package.json exports under ESM NodeNext
import type { Cipher as _UnexportedFacade } from '@skunkteam/aes-siv/js/index.js';

/**
 * Compile-time ESM (`NodeNext` `.mts`) consumer check against `@skunkteam/aes-siv`.
 * Run with: `just test-types`
 */
export function checkEsmNamedAndDefaultApi(
  key: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  using namedCipher = new Cipher(key);
  const ciphertext: Uint8Array = namedCipher.encrypt(aad, plaintext);

  using defaultCipher = new aesSiv.Cipher(key);
  return defaultCipher.decrypt(aad, ciphertext);
}
