import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  disposeCipher,
  isCustomModule,
  loadCipher,
  loadCipherCjs,
  loadCipherEsm,
  withCipher,
} from './cipher-loader.mjs';

const { Cipher } = await loadCipher();

const RFC_KEY = Uint8Array.from(
  Buffer.from('fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', 'hex'),
);
const RFC_AAD = Uint8Array.from(
  Buffer.from('101112131415161718191a1b1c1d1e1f2021222324252627', 'hex'),
);
const RFC_PT = Uint8Array.from(Buffer.from('112233445566778899aabbccddee', 'hex'));
const RFC_CT = Uint8Array.from(
  Buffer.from('85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c', 'hex'),
);

/**
 * Allocate a naturally pooled Node.js Buffer guaranteed to have `byteOffset > 0`.
 * @param {Uint8Array} bytes
 * @returns {Buffer}
 */
function makePooledBufferWithOffset(bytes) {
  // Prime the slab pool so the next small allocation does not land at offset 0.
  const _primer = Buffer.from([0xfe, 0xed, 0xfa, 0xce]);
  let buf = Buffer.from(bytes);
  if (buf.byteOffset === 0) {
    // Pool rotated right before `buf`; one more allocation is guaranteed non-zero offset.
    buf = Buffer.from(bytes);
  }
  assert.ok(
    buf.byteOffset > 0,
    `Expected pooled Buffer with byteOffset > 0 (got ${buf.byteOffset}); primer len=${_primer.length}`,
  );
  return buf;
}

/**
 * Create a `Uint8Array` view inside a larger backing buffer surrounded by canary guard bytes.
 * @param {Uint8Array} bytes
 * @param {number} prefixLen
 * @param {number} suffixLen
 * @param {typeof ArrayBuffer | typeof SharedArrayBuffer} BufferCtor
 */
function makeGuardedView(bytes, prefixLen, suffixLen, BufferCtor = ArrayBuffer) {
  const backing = new BufferCtor(prefixLen + bytes.length + suffixLen);
  const full = new Uint8Array(backing);
  full.fill(0xaa, 0, prefixLen);
  full.set(bytes, prefixLen);
  full.fill(0x55, prefixLen + bytes.length);

  const view = full.subarray(prefixLen, prefixLen + bytes.length);
  const snapshot = full.slice();

  assert.equal(view.byteOffset, prefixLen);
  assert.equal(view.byteLength, bytes.length);
  assert.ok(view.byteOffset > 0);
  assert.ok(view.byteLength < backing.byteLength);

  return { backing, full, view, snapshot };
}

describe('AES-128-SIV JavaScript / Node.js Interop Contract', () => {
  it('supports Node.js Buffer inputs (including pooled Buffers with byteOffset > 0)', () => {
    const keyBuf = makePooledBufferWithOffset(RFC_KEY);
    const aadBuf = makePooledBufferWithOffset(RFC_AAD);
    const ptBuf = makePooledBufferWithOffset(RFC_PT);
    const ctBuf = makePooledBufferWithOffset(RFC_CT);

    withCipher(Cipher, keyBuf, (cipher) => {
      const encrypted = cipher.encrypt(aadBuf, ptBuf);
      assert.ok(encrypted instanceof Uint8Array);
      assert.deepEqual(encrypted, RFC_CT);

      const decrypted = cipher.decrypt(aadBuf, ctBuf);
      assert.ok(decrypted instanceof Uint8Array);
      assert.deepEqual(decrypted, RFC_PT);
    });

    // Also test explicit Buffer.subarray slices inside a guarded Buffer
    const guarded = Buffer.alloc(16 + RFC_KEY.length + RFC_AAD.length + RFC_PT.length + 16, 0xcc);
    guarded.set(RFC_KEY, 16);
    guarded.set(RFC_AAD, 16 + RFC_KEY.length);
    guarded.set(RFC_PT, 16 + RFC_KEY.length + RFC_AAD.length);
    const before = Buffer.from(guarded);

    const keySlice = guarded.subarray(16, 16 + RFC_KEY.length);
    const aadSlice = guarded.subarray(16 + RFC_KEY.length, 16 + RFC_KEY.length + RFC_AAD.length);
    const ptSlice = guarded.subarray(
      16 + RFC_KEY.length + RFC_AAD.length,
      16 + RFC_KEY.length + RFC_AAD.length + RFC_PT.length,
    );

    withCipher(Cipher, keySlice, (cipher) => {
      const ct = cipher.encrypt(aadSlice, ptSlice);
      assert.deepEqual(ct, RFC_CT);
      const pt = cipher.decrypt(aadSlice, Buffer.from(ct));
      assert.deepEqual(pt, RFC_PT);
    });

    assert.deepEqual(guarded, before, 'guarded Buffer backing memory must remain untouched');
  });

  it('respects Uint8Array.subarray() views with non-zero byteOffset and preserves guard bytes', () => {
    const keyG = makeGuardedView(RFC_KEY, 7, 11);
    const aadG = makeGuardedView(RFC_AAD, 13, 9);
    const ptG = makeGuardedView(RFC_PT, 5, 17);
    const ctG = makeGuardedView(RFC_CT, 19, 3);

    withCipher(Cipher, keyG.view, (cipher) => {
      const ct = cipher.encrypt(aadG.view, ptG.view);
      assert.deepEqual(ct, RFC_CT);

      const pt = cipher.decrypt(aadG.view, ctG.view);
      assert.deepEqual(pt, RFC_PT);
    });

    assert.deepEqual(keyG.full, keyG.snapshot, 'key backing ArrayBuffer and guard bytes modified');
    assert.deepEqual(aadG.full, aadG.snapshot, 'aad backing ArrayBuffer and guard bytes modified');
    assert.deepEqual(ptG.full, ptG.snapshot, 'plaintext backing ArrayBuffer and guard bytes modified');
    assert.deepEqual(ctG.full, ctG.snapshot, 'ciphertext backing ArrayBuffer and guard bytes modified');
  });

  it('supports SharedArrayBuffer-backed Uint8Array views with non-zero byteOffset', () => {
    const keyG = makeGuardedView(RFC_KEY, 9, 7, SharedArrayBuffer);
    const aadG = makeGuardedView(RFC_AAD, 11, 5, SharedArrayBuffer);
    const ptG = makeGuardedView(RFC_PT, 3, 13, SharedArrayBuffer);
    const ctG = makeGuardedView(RFC_CT, 15, 9, SharedArrayBuffer);

    withCipher(Cipher, keyG.view, (cipher) => {
      const ct = cipher.encrypt(aadG.view, ptG.view);
      assert.deepEqual(ct, RFC_CT);

      const pt = cipher.decrypt(aadG.view, ctG.view);
      assert.deepEqual(pt, RFC_PT);
    });

    assert.deepEqual(keyG.full, keyG.snapshot, 'SharedArrayBuffer key backing modified');
    assert.deepEqual(aadG.full, aadG.snapshot, 'SharedArrayBuffer aad backing modified');
    assert.deepEqual(ptG.full, ptG.snapshot, 'SharedArrayBuffer plaintext backing modified');
    assert.deepEqual(ctG.full, ctG.snapshot, 'SharedArrayBuffer ciphertext backing modified');
  });

  it('never mutates input buffers (key, aad, plaintext, ciphertext) on success or auth failure', () => {
    const key = RFC_KEY.slice();
    const aad = RFC_AAD.slice();
    const pt = RFC_PT.slice();
    const ct = RFC_CT.slice();
    const tamperedCt = RFC_CT.slice();
    tamperedCt[0] ^= 0x01;

    const keySnap = key.slice();
    const aadSnap = aad.slice();
    const ptSnap = pt.slice();
    const ctSnap = ct.slice();
    const tamperedSnap = tamperedCt.slice();

    withCipher(Cipher, key, (cipher) => {
      const enc = cipher.encrypt(aad, pt);
      assert.deepEqual(enc, RFC_CT);

      const dec = cipher.decrypt(aad, ct);
      assert.deepEqual(dec, RFC_PT);

      assert.throws(() => cipher.decrypt(aad, tamperedCt), { message: 'error while decrypting' });
    });

    assert.deepEqual(key, keySnap, 'key buffer was mutated');
    assert.deepEqual(aad, aadSnap, 'aad buffer was mutated');
    assert.deepEqual(pt, ptSnap, 'plaintext buffer was mutated');
    assert.deepEqual(ct, ctSnap, 'ciphertext buffer was mutated');
    assert.deepEqual(tamperedCt, tamperedSnap, 'tampered ciphertext buffer was mutated');
  });

  it('returns independent Uint8Array instances with byteOffset === 0', () => {
    withCipher(Cipher, RFC_KEY, (cipher) => {
      const ct1 = cipher.encrypt(RFC_AAD, RFC_PT);
      assert.ok(ct1 instanceof Uint8Array);
      assert.equal(ct1.byteOffset, 0);
      assert.equal(ct1.byteLength, RFC_PT.length + 16);

      // Mutating returned ciphertext must not affect subsequent calls
      const ct1Copy = ct1.slice();
      ct1.fill(0x00);

      const ct2 = cipher.encrypt(RFC_AAD, RFC_PT);
      assert.deepEqual(ct2, ct1Copy);

      const pt1 = cipher.decrypt(RFC_AAD, ct2);
      assert.ok(pt1 instanceof Uint8Array);
      assert.equal(pt1.byteOffset, 0);
      assert.equal(pt1.byteLength, RFC_PT.length);
      assert.deepEqual(pt1, RFC_PT);

      pt1.fill(0xff);
      const pt2 = cipher.decrypt(RFC_AAD, ct2);
      assert.deepEqual(pt2, RFC_PT);
    });
  });

  it('isolates state across multiple interleaved Cipher instances', () => {
    const keys = [
      RFC_KEY,
      new Uint8Array(32).fill(0x00),
      new Uint8Array(32).fill(0xff),
      Uint8Array.from({ length: 32 }, (_, i) => i),
    ];
    const inputs = [
      { aad: RFC_AAD, pt: RFC_PT },
      { aad: new Uint8Array(0), pt: new Uint8Array([1, 2, 3, 4, 5]) },
      { aad: new Uint8Array([0xde, 0xad, 0xbe, 0xef]), pt: new Uint8Array(48).fill(0x7a) },
      { aad: Uint8Array.from({ length: 17 }, (_, i) => 255 - i), pt: new Uint8Array(0) },
    ];

    // Capture isolated single-instance reference outputs first
    const expectedCts = keys.map((k, i) =>
      withCipher(Cipher, k, (c) => c.encrypt(inputs[i].aad, inputs[i].pt)),
    );

    // Now keep all instances alive concurrently and interleave operations + an auth failure
    const ciphers = keys.map((k) => new Cipher(k));
    try {
      const actualCts = ciphers.map((c, i) => c.encrypt(inputs[i].aad, inputs[i].pt));
      for (let i = 0; i < ciphers.length; i++) {
        assert.deepEqual(actualCts[i], expectedCts[i], `interleaved encrypt mismatch on instance ${i}`);
      }

      // Trigger an auth failure on instance 1 using instance 0's ciphertext
      assert.throws(() => ciphers[1].decrypt(inputs[0].aad, actualCts[0]), {
        message: 'error while decrypting',
      });

      // Decrypt in reverse order and re-verify encryption determinism across all instances
      for (let i = ciphers.length - 1; i >= 0; i--) {
        assert.deepEqual(
          ciphers[i].decrypt(inputs[i].aad, actualCts[i]),
          inputs[i].pt,
          `interleaved decrypt mismatch on instance ${i}`,
        );
        assert.deepEqual(
          ciphers[i].encrypt(inputs[i].aad, inputs[i].pt),
          expectedCts[i],
          `post-interleave encrypt mismatch on instance ${i}`,
        );
      }
    } finally {
      for (const c of ciphers) {
        disposeCipher(c);
      }
    }
  });

  it('loads and roundtrips via ESM import()', async () => {
    const { Cipher: EsmCipher } = await loadCipherEsm();
    withCipher(EsmCipher, RFC_KEY, (cipher) => {
      const ct = cipher.encrypt(RFC_AAD, RFC_PT);
      assert.deepEqual(ct, RFC_CT);
      assert.deepEqual(cipher.decrypt(RFC_AAD, ct), RFC_PT);
    });
  });

  it('loads and roundtrips via CommonJS require()', (t) => {
    let loaded;
    try {
      loaded = loadCipherCjs();
    } catch (err) {
      if (
        isCustomModule &&
        (err?.code === 'ERR_REQUIRE_ESM' || err?.code === 'ERR_REQUIRE_ASYNC_MODULE')
      ) {
        t.skip(`Custom AES_SIV_MODULE is ESM-only (${err.code})`);
        return;
      }
      throw err;
    }

    const { Cipher: CjsCipher } = loaded;
    withCipher(CjsCipher, RFC_KEY, (cipher) => {
      const ct = cipher.encrypt(RFC_AAD, RFC_PT);
      assert.deepEqual(ct, RFC_CT);
      assert.deepEqual(cipher.decrypt(RFC_AAD, ct), RFC_PT);
    });
  });

  it('supports [Symbol.dispose]() cleanly when implemented', () => {
    const cipher = new Cipher(RFC_KEY);
    const ct = cipher.encrypt(RFC_AAD, RFC_PT);
    assert.deepEqual(ct, RFC_CT);

    if (typeof Symbol.dispose === 'symbol' && typeof cipher[Symbol.dispose] === 'function') {
      cipher[Symbol.dispose]();
    } else {
      disposeCipher(cipher);
    }
  });

  // NOTE (Bug #1 future strict JS type-guard tests):
  // The current wasm-bindgen `passArray8ToWasm0` wrapper silently coerces non-byte-array
  // inputs (e.g. strings -> zeroed bytes, `{}` / `ArrayBuffer` -> empty length 0) instead of
  // throwing a TypeError. Once Bug #1 is fixed in `src/lib.rs` (or when validating a hardened
  // Option 3.C3 pure `node:crypto` backend), enable strict type-rejection tests here verifying
  // that `new Cipher(x)`, `encrypt(x, pt)`, `encrypt(aad, x)`, `decrypt(x, ct)`, and
  // `decrypt(aad, x)` throw `TypeError` for:
  //   - string (e.g. 'a'.repeat(32))
  //   - plain object `{}` / `{ length: 32 }`
  //   - raw `new ArrayBuffer(32)`
  //   - `null` / `undefined` / `number` / `Uint16Array` / `Uint32Array`
});
