import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { loadCipher, withCipher } from './cipher-loader.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const FIXTURE_PATH = path.resolve(__dirname, '../fixtures/golden-vectors.json');

const RFC_5297_A1 = {
  key_hex: 'fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff',
  aad_hex: '101112131415161718191a1b1c1d1e1f2021222324252627',
  plaintext_hex: '112233445566778899aabbccddee',
  ciphertext_hex: '85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c',
};

function fromHex(hex) {
  assert.equal(typeof hex, 'string', 'hex input must be a string');
  assert.equal(hex.length % 2, 0, `hex string must have even length (got ${hex.length})`);
  if (hex.length === 0) {
    return new Uint8Array(0);
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    const val = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    assert.ok(!Number.isNaN(val), `invalid hex at offset ${i * 2}`);
    bytes[i] = val;
  }
  return bytes;
}

function toHex(bytes) {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('hex');
}

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

/**
 * 32-bit unsigned xorshift32 byte stream matching `golden-vectors.json` `xorshift32_spec`.
 * @param {number} seed
 * @param {number} length
 * @returns {Uint8Array}
 */
function generateXorshift32(seed, length) {
  let state = seed >>> 0;
  assert.notEqual(state, 0, 'xorshift32 seed must be non-zero');
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    state = (state ^ (state << 13)) >>> 0;
    state = (state ^ (state >>> 17)) >>> 0;
    state = (state ^ (state << 5)) >>> 0;
    out[i] = state & 0xff;
  }
  return out;
}

function expandPattern(pattern) {
  assert.ok(pattern && typeof pattern === 'object', 'pattern must be an object');
  if (pattern.type === 'xorshift32') {
    return generateXorshift32(pattern.seed, pattern.length);
  }
  if (pattern.type === 'hex') {
    return fromHex(pattern.hex);
  }
  throw new Error(`Unsupported golden vector pattern type: ${pattern.type}`);
}

const fixture = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
const { Cipher } = await loadCipher();

describe('AES-128-SIV Golden Vector Contract (v1.0.0 compatibility oracle)', () => {
  it('fixture covers RFC 5297 A.1, empty inputs, all 4 Q-mask combinations, and >= 64 KiB chunk boundaries', () => {
    assert.equal(fixture.schema_version, 1);
    assert.equal(fixture.generated_from_commit, '3d3819f');
    assert.ok(Array.isArray(fixture.vectors) && fixture.vectors.length >= 30);
    assert.ok(Array.isArray(fixture.large_vectors) && fixture.large_vectors.length >= 4);

    // Ensure unique vector IDs across both collections
    const ids = new Set();
    for (const v of [...fixture.vectors, ...fixture.large_vectors]) {
      assert.ok(typeof v.id === 'string' && v.id.length > 0, 'vector id must be a non-empty string');
      assert.ok(!ids.has(v.id), `duplicate vector id: ${v.id}`);
      ids.add(v.id);
    }

    // 1. Exact RFC 5297 Appendix A.1 vector present
    const hasRfcA1 = fixture.vectors.some(
      (v) =>
        v.key_hex === RFC_5297_A1.key_hex &&
        v.aad_hex === RFC_5297_A1.aad_hex &&
        v.plaintext_hex === RFC_5297_A1.plaintext_hex &&
        v.ciphertext_hex === RFC_5297_A1.ciphertext_hex,
    );
    assert.ok(hasRfcA1, 'fixture must include exact RFC 5297 Appendix A.1 vector');

    // 2. Empty input coverage
    assert.ok(
      fixture.vectors.some((v) => v.plaintext_hex === '' && v.aad_hex === ''),
      'fixture must include empty plaintext + empty AAD',
    );
    assert.ok(
      fixture.vectors.some((v) => v.plaintext_hex === '' && v.aad_hex.length > 0),
      'fixture must include empty plaintext + non-empty AAD',
    );
    assert.ok(
      fixture.vectors.some((v) => v.plaintext_hex.length > 0 && v.aad_hex === ''),
      'fixture must include non-empty plaintext + empty AAD',
    );

    // 3. All 4 RFC 5297 Section 2.6 Q-mask combinations on multi-block (>= 32B) plaintexts:
    //    Q clears V[8] & 0x80 (bit 63) and V[12] & 0x80 (bit 31).
    const qMaskCombos = new Set();
    for (const v of fixture.vectors) {
      if (v.plaintext_hex.length / 2 < 32) {
        continue;
      }
      const tag = fromHex(v.ciphertext_hex.slice(0, 32));
      const b8 = (tag[8] & 0x80) !== 0 ? '1' : '0';
      const b12 = (tag[12] & 0x80) !== 0 ? '1' : '0';
      qMaskCombos.add(`${b8}${b12}`);
    }
    for (const combo of ['00', '01', '10', '11']) {
      assert.ok(
        qMaskCombos.has(combo),
        `fixture must include multi-block (>=32B) vector with Q-mask bits (V[8]&0x80, V[12]&0x80) = ${combo}`,
      );
    }

    // 4. >= 64 KiB chunk boundary coverage in large_vectors
    const largeLengths = fixture.large_vectors.map((v) => v.plaintext_pattern.length);
    assert.ok(
      largeLengths.some((len) => len >= 65536),
      'fixture must include at least one large vector with plaintext length >= 65536 (64 KiB)',
    );
    assert.ok(
      largeLengths.includes(65535) && largeLengths.includes(65536) && largeLengths.includes(65537),
      'fixture must include 64 KiB boundary lengths (65535, 65536, 65537)',
    );
  });

  it(`verifies all ${fixture.vectors.length} standard golden vectors (exact encrypt, determinism, decrypt roundtrip)`, () => {
    for (const v of fixture.vectors) {
      const key = fromHex(v.key_hex);
      const aad = fromHex(v.aad_hex);
      const pt = fromHex(v.plaintext_hex);
      const expectedCt = fromHex(v.ciphertext_hex);

      withCipher(Cipher, key, (cipher) => {
        const ct1 = cipher.encrypt(aad, pt);
        assert.ok(ct1 instanceof Uint8Array, `[${v.id}] encrypt() must return Uint8Array`);
        assert.equal(ct1.length, pt.length + 16, `[${v.id}] ciphertext length must equal pt.length + 16`);
        assert.equal(toHex(ct1), v.ciphertext_hex, `[${v.id}] ciphertext mismatch vs v1.0.0 golden vector`);

        // Repeat-call determinism on the same Cipher instance
        const ct2 = cipher.encrypt(aad, pt);
        assert.deepEqual(ct2, ct1, `[${v.id}] repeat encrypt() call must be bit-for-bit deterministic`);

        // Decrypt roundtrip (and repeat decrypt on the same Cipher instance)
        const dec1 = cipher.decrypt(aad, expectedCt);
        assert.ok(dec1 instanceof Uint8Array, `[${v.id}] decrypt() must return Uint8Array`);
        assert.deepEqual(dec1, pt, `[${v.id}] decrypt() roundtrip mismatch`);

        const dec2 = cipher.decrypt(aad, ct1);
        assert.deepEqual(dec2, pt, `[${v.id}] repeat decrypt() roundtrip mismatch`);
      });
    }
  });

  it(`verifies all ${fixture.large_vectors.length} large golden vectors (length, tag, head/tail, SHA-256, decrypt roundtrip)`, () => {
    for (const v of fixture.large_vectors) {
      const key = fromHex(v.key_hex);
      const aad = expandPattern(v.aad_pattern);
      const pt = expandPattern(v.plaintext_pattern);

      withCipher(Cipher, key, (cipher) => {
        const ct = cipher.encrypt(aad, pt);
        assert.ok(ct instanceof Uint8Array, `[${v.id}] encrypt() must return Uint8Array`);
        assert.equal(ct.length, v.ciphertext_len, `[${v.id}] ciphertext_len mismatch`);
        assert.equal(ct.length, pt.length + 16, `[${v.id}] ciphertext length must equal pt.length + 16`);

        // Verify 16-byte SIV tag
        assert.equal(toHex(ct.subarray(0, 16)), v.tag_hex, `[${v.id}] tag_hex mismatch`);

        // Verify head & tail hex slices
        const headBytes = v.ciphertext_head_hex.length / 2;
        const tailBytes = v.ciphertext_tail_hex.length / 2;
        assert.equal(
          toHex(ct.subarray(0, headBytes)),
          v.ciphertext_head_hex,
          `[${v.id}] ciphertext_head_hex mismatch`,
        );
        assert.equal(
          toHex(ct.subarray(ct.length - tailBytes)),
          v.ciphertext_tail_hex,
          `[${v.id}] ciphertext_tail_hex mismatch`,
        );

        // Verify full ciphertext SHA-256 digest
        assert.equal(sha256Hex(ct), v.ciphertext_sha256, `[${v.id}] ciphertext SHA-256 mismatch`);

        // Repeat-call determinism on the same Cipher instance
        const ctRepeat = cipher.encrypt(aad, pt);
        assert.equal(
          Buffer.compare(ctRepeat, ct),
          0,
          `[${v.id}] repeat encrypt() on large vector must be bit-for-bit identical`,
        );

        // Full decrypt roundtrip
        const dec = cipher.decrypt(aad, ct);
        assert.ok(dec instanceof Uint8Array, `[${v.id}] decrypt() must return Uint8Array`);
        assert.equal(dec.length, pt.length, `[${v.id}] decrypted length mismatch`);
        assert.equal(Buffer.compare(dec, pt), 0, `[${v.id}] large vector decrypt() roundtrip mismatch`);
      });
    }
  });
});
