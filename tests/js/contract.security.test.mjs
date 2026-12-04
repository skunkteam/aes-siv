import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { loadCipher, withCipher } from './cipher-loader.mjs';

const { Cipher } = await loadCipher();

const RFC_KEY = Uint8Array.from(
  Buffer.from('fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', 'hex'),
);
const RFC_AAD = Uint8Array.from(
  Buffer.from('101112131415161718191a1b1c1d1e1f2021222324252627', 'hex'),
);
const RFC_PT = Uint8Array.from(Buffer.from('112233445566778899aabbccddee', 'hex'));

function flipBit(bytes, index, mask) {
  const copy = bytes.slice();
  copy[index] ^= mask;
  return copy;
}

function concatBytes(...chunks) {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function assertExactError(fn, expectedMessage, context) {
  assert.throws(
    fn,
    (err) => {
      assert.ok(err instanceof Error, `${context}: expected Error instance, got ${typeof err}`);
      assert.equal(err.message, expectedMessage, `${context}: unexpected error message`);
      return true;
    },
    `${context}: expected throw with message "${expectedMessage}"`,
  );
}

function assertDecryptRejectedAndHealthy(
  cipher,
  badAad,
  badCt,
  validAad,
  validPt,
  validCt,
  context,
) {
  assertExactError(() => cipher.decrypt(badAad, badCt), 'error while decrypting', context);

  // Verify zero MAC/cipher state corruption on the SAME Cipher instance immediately after failure
  const reEncrypted = cipher.encrypt(validAad, validPt);
  assert.deepEqual(reEncrypted, validCt, `${context}: post-failure encrypt() corrupted state`);

  const reDecrypted = cipher.decrypt(validAad, validCt);
  assert.deepEqual(reDecrypted, validPt, `${context}: post-failure decrypt() corrupted state`);
}

describe('AES-128-SIV Security, MAC Tamper & Input Validation Contract', () => {
  describe('Input validation matrix', () => {
    it('rejects all invalid key lengths with exact Error("invalid key length")', () => {
      const invalidLengths = [0, 1, 15, 16, 24, 31, 33, 48, 64];
      for (const len of invalidLengths) {
        const badKey = new Uint8Array(len).fill(0x42);
        assertExactError(
          () => new Cipher(badKey),
          'invalid key length',
          `invalid key length ${len}`,
        );
      }
    });

    it('rejects all short ciphertexts (0..=15 bytes) with empty and non-empty AAD and keeps Cipher healthy', () => {
      withCipher(Cipher, RFC_KEY, (cipher) => {
        const validCt = cipher.encrypt(RFC_AAD, RFC_PT);
        const aadVariants = [
          { label: 'empty AAD', aad: new Uint8Array(0) },
          { label: 'non-empty AAD', aad: RFC_AAD },
        ];

        for (const { label, aad } of aadVariants) {
          for (let len = 0; len <= 15; len++) {
            const shortCt = new Uint8Array(len);
            for (let i = 0; i < len; i++) {
              shortCt[i] = (i * 17 + 3) & 0xff;
            }
            assertDecryptRejectedAndHealthy(
              cipher,
              aad,
              shortCt,
              RFC_AAD,
              RFC_PT,
              validCt,
              `short ciphertext len=${len} (${label})`,
            );
          }
        }
      });
    });
  });

  describe('MAC / Tamper & Auth-Failure matrix', () => {
    const profiles = [
      {
        name: 'empty plaintext (0B pt -> 16B tag-only ct)',
        aad: RFC_AAD,
        pt: new Uint8Array(0),
      },
      {
        name: 'short sub-block plaintext (RFC A.1 14B pt -> 30B ct)',
        aad: RFC_AAD,
        pt: RFC_PT,
      },
      {
        name: 'multi-block plaintext (64B pt -> 80B ct)',
        aad: Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 1) & 0xff),
        pt: Uint8Array.from({ length: 64 }, (_, i) => (i * 13 + 5) & 0xff),
      },
    ];

    for (const profile of profiles) {
      describe(profile.name, () => {
        it('rejects 1-bit flips in tag (byte 0, middle, byte 15, and Q-mask bits V[8]^0x80 & V[12]^0x80)', () => {
          withCipher(Cipher, RFC_KEY, (cipher) => {
            const ct = cipher.encrypt(profile.aad, profile.pt);

            const tagMutants = [
              { label: 'tag[0] ^ 0x01', badCt: flipBit(ct, 0, 0x01) },
              { label: 'tag[0] ^ 0x80', badCt: flipBit(ct, 0, 0x80) },
              { label: 'tag[7] ^ 0x10 (middle)', badCt: flipBit(ct, 7, 0x10) },
              { label: 'tag[15] ^ 0x01 (last tag byte)', badCt: flipBit(ct, 15, 0x01) },
              { label: 'Q-mask bit V[8] ^ 0x80', badCt: flipBit(ct, 8, 0x80) },
              { label: 'Q-mask bit V[12] ^ 0x80', badCt: flipBit(ct, 12, 0x80) },
              {
                label: 'both Q-mask bits V[8]^0x80 & V[12]^0x80',
                badCt: flipBit(flipBit(ct, 8, 0x80), 12, 0x80),
              },
            ];

            for (const { label, badCt } of tagMutants) {
              assertDecryptRejectedAndHealthy(
                cipher,
                profile.aad,
                badCt,
                profile.aad,
                profile.pt,
                ct,
                `${profile.name}: ${label}`,
              );
            }
          });
        });

        it('rejects 1-bit flips in ciphertext body (first, middle, last byte)', () => {
          if (profile.pt.length === 0) {
            // Tag-only ciphertext has no body bytes; covered by tag flip and length extension tests.
            return;
          }
          withCipher(Cipher, RFC_KEY, (cipher) => {
            const ct = cipher.encrypt(profile.aad, profile.pt);
            const firstBodyIdx = 16;
            const midBodyIdx = 16 + Math.floor(profile.pt.length / 2);
            const lastBodyIdx = ct.length - 1;

            const bodyMutants = [
              { label: `body first (ct[${firstBodyIdx}] ^ 0x01)`, badCt: flipBit(ct, firstBodyIdx, 0x01) },
              { label: `body middle (ct[${midBodyIdx}] ^ 0x08)`, badCt: flipBit(ct, midBodyIdx, 0x08) },
              { label: `body last (ct[${lastBodyIdx}] ^ 0x80)`, badCt: flipBit(ct, lastBodyIdx, 0x80) },
            ];

            for (const { label, badCt } of bodyMutants) {
              assertDecryptRejectedAndHealthy(
                cipher,
                profile.aad,
                badCt,
                profile.aad,
                profile.pt,
                ct,
                `${profile.name}: ${label}`,
              );
            }
          });
        });

        it('rejects truncated and extended ciphertexts', () => {
          withCipher(Cipher, RFC_KEY, (cipher) => {
            const ct = cipher.encrypt(profile.aad, profile.pt);

            const lengthMutants = [
              { label: 'truncated by 1 byte', badCt: ct.slice(0, ct.length - 1) },
              { label: 'truncated by 16 bytes', badCt: ct.slice(0, ct.length - 16) },
              { label: 'extended by +1 byte (0x00)', badCt: concatBytes(ct, new Uint8Array([0x00])) },
              { label: 'extended by +1 byte (0xff)', badCt: concatBytes(ct, new Uint8Array([0xff])) },
              { label: 'extended by +16 zero bytes', badCt: concatBytes(ct, new Uint8Array(16)) },
            ];

            for (const { label, badCt } of lengthMutants) {
              assertDecryptRejectedAndHealthy(
                cipher,
                profile.aad,
                badCt,
                profile.aad,
                profile.pt,
                ct,
                `${profile.name}: ${label}`,
              );
            }
          });
        });

        it('rejects swapped tag/body and cross-message tag/body splicing', () => {
          withCipher(Cipher, RFC_KEY, (cipher) => {
            const ct = cipher.encrypt(profile.aad, profile.pt);

            // Swapped tag & body (or reversed tag for 0B plaintext)
            const swappedCt =
              ct.length >= 32
                ? concatBytes(ct.subarray(16, 32), ct.subarray(0, 16), ct.subarray(32))
                : ct.length > 16
                  ? concatBytes(ct.subarray(16), ct.subarray(0, 16))
                  : ct.slice().reverse();

            assertDecryptRejectedAndHealthy(
              cipher,
              profile.aad,
              swappedCt,
              profile.aad,
              profile.pt,
              ct,
              `${profile.name}: swapped tag/body`,
            );

            // Ciphertext from a different message with a different AAD
            const otherAad = flipBit(profile.aad, 0, 0x01);
            const otherMsgPt =
              profile.pt.length > 0 ? flipBit(profile.pt, 0, 0xff) : new Uint8Array([0xaa]);
            const otherCt = cipher.encrypt(otherAad, otherMsgPt);

            assertDecryptRejectedAndHealthy(
              cipher,
              profile.aad,
              otherCt,
              profile.aad,
              profile.pt,
              ct,
              `${profile.name}: ciphertext from different message/AAD`,
            );

            // Splice tag from message A onto body of message B (same AAD, same length)
            if (profile.pt.length > 0) {
              const otherSameLenCt = cipher.encrypt(profile.aad, otherMsgPt);
              const spliced = concatBytes(ct.subarray(0, 16), otherSameLenCt.subarray(16));
              assertDecryptRejectedAndHealthy(
                cipher,
                profile.aad,
                spliced,
                profile.aad,
                profile.pt,
                ct,
                `${profile.name}: spliced tag A + body B`,
              );
            }
          });
        });

        it('rejects wrong AAD (empty vs non-empty, 1-bit flip, trailing byte, prefix/suffix truncation, swapped AAD/pt)', () => {
          withCipher(Cipher, RFC_KEY, (cipher) => {
            const ct = cipher.encrypt(profile.aad, profile.pt);
            const midAadIdx = Math.floor(profile.aad.length / 2);

            const aadMutants = [
              { label: 'empty AAD', badAad: new Uint8Array(0) },
              { label: 'AAD first byte ^ 0x01', badAad: flipBit(profile.aad, 0, 0x01) },
              { label: `AAD middle byte[${midAadIdx}] ^ 0x20`, badAad: flipBit(profile.aad, midAadIdx, 0x20) },
              { label: 'AAD last byte ^ 0x80', badAad: flipBit(profile.aad, profile.aad.length - 1, 0x80) },
              { label: 'AAD extra trailing 0x00 byte', badAad: concatBytes(profile.aad, new Uint8Array([0x00])) },
              { label: 'AAD prefix truncated', badAad: profile.aad.slice(1) },
              { label: 'AAD suffix truncated', badAad: profile.aad.slice(0, profile.aad.length - 1) },
              { label: 'swapped AAD and plaintext', badAad: profile.pt },
            ];

            for (const { label, badAad } of aadMutants) {
              assertDecryptRejectedAndHealthy(
                cipher,
                badAad,
                ct,
                profile.aad,
                profile.pt,
                ct,
                `${profile.name}: ${label}`,
              );
            }

            // Also verify encrypt(pt, aad) !== encrypt(aad, pt) when aad and pt differ
            const swappedEncrypt = cipher.encrypt(profile.pt, profile.aad);
            assert.notEqual(
              Buffer.compare(swappedEncrypt, ct),
              0,
              `${profile.name}: encrypt(pt, aad) must differ from encrypt(aad, pt)`,
            );
          });
        });

        it('rejects wrong keys (K1 bit flips, K2 bit flips, swapped K1/K2) and keeps wrong-key Cipher healthy', () => {
          const validCt = withCipher(Cipher, RFC_KEY, (cipher) => cipher.encrypt(profile.aad, profile.pt));

          // Per RFC 5297 §2.6, K1 (bytes 0..16) is the S2V MAC key and K2 (bytes 16..32) is
          // the AES-CTR key. When plaintext is empty (0B), CTR is never invoked so only K1
          // affects the 16-byte tag; for any non-empty plaintext, flipping either K1 or K2
          // MUST fail authentication.
          const wrongKeys = [
            { label: 'K1 byte 0 ^ 0x01', key: flipBit(RFC_KEY, 0, 0x01) },
            { label: 'K1 byte 15 ^ 0x80', key: flipBit(RFC_KEY, 15, 0x80) },
            ...(profile.pt.length > 0
              ? [
                  { label: 'K2 byte 16 ^ 0x01', key: flipBit(RFC_KEY, 16, 0x01) },
                  { label: 'K2 byte 31 ^ 0x80', key: flipBit(RFC_KEY, 31, 0x80) },
                ]
              : []),
            {
              label: 'swapped K1 and K2',
              key: concatBytes(RFC_KEY.subarray(16, 32), RFC_KEY.subarray(0, 16)),
            },
          ];

          for (const { label, key } of wrongKeys) {
            withCipher(Cipher, key, (wrongCipher) => {
              const ownValidCt = wrongCipher.encrypt(profile.aad, profile.pt);
              assertDecryptRejectedAndHealthy(
                wrongCipher,
                profile.aad,
                validCt,
                profile.aad,
                profile.pt,
                ownValidCt,
                `${profile.name}: wrong key (${label})`,
              );
            });
          }
        });
      });
    }

    it('distinguishes empty AAD ([b""]) from non-empty AAD (including single 0x00 byte)', () => {
      withCipher(Cipher, RFC_KEY, (cipher) => {
        const emptyAad = new Uint8Array(0);
        const ctEmptyAad = cipher.encrypt(emptyAad, RFC_PT);

        assertDecryptRejectedAndHealthy(
          cipher,
          new Uint8Array([0x00]),
          ctEmptyAad,
          emptyAad,
          RFC_PT,
          ctEmptyAad,
          'empty AAD ciphertext decrypted with [0x00] AAD',
        );
        assertDecryptRejectedAndHealthy(
          cipher,
          RFC_AAD,
          ctEmptyAad,
          emptyAad,
          RFC_PT,
          ctEmptyAad,
          'empty AAD ciphertext decrypted with non-empty AAD',
        );
      });
    });
  });
});
