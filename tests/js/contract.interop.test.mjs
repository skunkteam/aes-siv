import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import vm from 'node:vm';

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

/**
 * Create a `Uint8Array` inside a separate `node:vm` realm (simulating Jest VM sandboxes).
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
function makeCrossRealmUint8Array(bytes) {
  const crossRealm = vm.runInNewContext('Uint8Array.from(src)', { src: Array.from(bytes) });
  assert.equal(crossRealm instanceof Uint8Array, false, 'must be a cross-realm Uint8Array');
  assert.equal(crossRealm.byteLength, bytes.length);
  return crossRealm;
}

/**
 * Create a `Uint8Array` whose `byteLength` property exceeds the signed 32-bit WASM bound
 * without allocating multi-gigabyte memory.
 * @param {number} byteLength
 * @returns {Uint8Array}
 */
function makeOversizedUint8Array(byteLength) {
  const oversized = new Uint8Array(0);
  Object.defineProperty(oversized, 'byteLength', { value: byteLength });
  return oversized;
}

/**
 * Assert that `fn` throws an exact error class (`TypeError`, `RangeError`, etc.) and message.
 * @param {() => unknown} fn
 * @param {ErrorConstructor} ErrorCtor
 * @param {string} expectedMessage
 * @param {string} context
 */
function assertExactError(fn, ErrorCtor, expectedMessage, context) {
  assert.throws(
    fn,
    (err) => {
      assert.ok(
        err instanceof ErrorCtor,
        `${context}: expected ${ErrorCtor.name}, got ${err?.constructor?.name ?? typeof err}: ${err?.message}`,
      );
      assert.equal(err.name, ErrorCtor.name, `${context}: unexpected error name`);
      assert.equal(err.message, expectedMessage, `${context}: unexpected error message`);
      return true;
    },
    `${context}: expected ${ErrorCtor.name}("${expectedMessage}")`,
  );
}

/**
 * Verify an existing `Cipher` instance remains healthy after an error.
 * @param {any} cipher
 * @param {string} context
 */
function assertCipherHealthy(cipher, context) {
  const ct = cipher.encrypt(RFC_AAD, RFC_PT);
  assert.deepEqual(ct, RFC_CT, `${context}: post-error encrypt() failed`);
  const pt = cipher.decrypt(RFC_AAD, RFC_CT);
  assert.deepEqual(pt, RFC_PT, `${context}: post-error decrypt() failed`);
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

  it('supports cross-realm node:vm Uint8Array inputs (Jest sandbox compatibility)', () => {
    const vmKey = makeCrossRealmUint8Array(RFC_KEY);
    const vmAad = makeCrossRealmUint8Array(RFC_AAD);
    const vmPt = makeCrossRealmUint8Array(RFC_PT);
    const vmCt = makeCrossRealmUint8Array(RFC_CT);

    const vmKeySnap = Uint8Array.from(vmKey);
    const vmAadSnap = Uint8Array.from(vmAad);
    const vmPtSnap = Uint8Array.from(vmPt);
    const vmCtSnap = Uint8Array.from(vmCt);

    withCipher(Cipher, vmKey, (cipher) => {
      const encrypted = cipher.encrypt(vmAad, vmPt);
      assert.ok(encrypted instanceof Uint8Array);
      assert.deepEqual(encrypted, RFC_CT);

      const decrypted = cipher.decrypt(vmAad, vmCt);
      assert.ok(decrypted instanceof Uint8Array);
      assert.deepEqual(decrypted, RFC_PT);
    });

    assert.deepEqual(Uint8Array.from(vmKey), vmKeySnap, 'cross-realm key was mutated');
    assert.deepEqual(Uint8Array.from(vmAad), vmAadSnap, 'cross-realm aad was mutated');
    assert.deepEqual(Uint8Array.from(vmPt), vmPtSnap, 'cross-realm plaintext was mutated');
    assert.deepEqual(Uint8Array.from(vmCt), vmCtSnap, 'cross-realm ciphertext was mutated');
  });

  it('loads and roundtrips via ESM import() with direct named Cipher export', async () => {
    const { Cipher: EsmCipher, mod } = await loadCipherEsm();
    assert.equal(
      typeof mod.Cipher,
      'function',
      'ESM import() must expose Cipher as a direct named export without relying on mod.default',
    );
    assert.equal(mod.Cipher, EsmCipher);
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

  describe('strict runtime argument validation (Bug #1, ES2024 buffers, RangeError, PII safety)', () => {
    const callSites = [
      {
        method: 'Cipher.constructor',
        param: 'key',
        overflowByteLength: 0x8000_0000,
        invoke: (_cipher, value) => new Cipher(value),
      },
      {
        method: 'Cipher.encrypt',
        param: 'aad',
        overflowByteLength: 0x8000_0000,
        invoke: (cipher, value) => cipher.encrypt(value, RFC_PT),
      },
      {
        method: 'Cipher.encrypt',
        param: 'plaintext',
        overflowByteLength: 0x7fff_fff0,
        invoke: (cipher, value) => cipher.encrypt(RFC_AAD, value),
      },
      {
        method: 'Cipher.decrypt',
        param: 'aad',
        overflowByteLength: 0x8000_0000,
        invoke: (cipher, value) => cipher.decrypt(value, RFC_CT),
      },
      {
        method: 'Cipher.decrypt',
        param: 'ciphertext',
        overflowByteLength: 0x8000_0000,
        invoke: (cipher, value) => cipher.decrypt(RFC_AAD, value),
      },
    ];

    it('rejects non-Uint8Array inputs across constructor, encrypt, and decrypt without reading Symbol.toStringTag', () => {
      let toStringTagInvoked = false;
      const throwingTagSpoof = {
        get [Symbol.toStringTag]() {
          toStringTagInvoked = true;
          throw new Error('Symbol.toStringTag getter must never be invoked');
        },
      };

      const proxiedUint8Array = new Proxy(new Uint8Array(32), {});
      assert.equal(proxiedUint8Array instanceof Uint8Array, true);
      const protoSpoofedUint8Array = Object.create(Uint8Array.prototype);
      assert.equal(protoSpoofedUint8Array instanceof Uint8Array, true);

      const invalidValues = [
        { label: '32-char string', value: 'a'.repeat(32), expectedType: 'string' },
        { label: 'empty plain object {}', value: {}, expectedType: 'object' },
        { label: 'array-like object { length: 32 }', value: { length: 32 }, expectedType: 'object' },
        { label: 'ArrayBuffer', value: new ArrayBuffer(32), expectedType: 'object' },
        { label: 'SharedArrayBuffer', value: new SharedArrayBuffer(32), expectedType: 'object' },
        { label: 'DataView', value: new DataView(new ArrayBuffer(32)), expectedType: 'object' },
        { label: 'Int8Array', value: new Int8Array(32), expectedType: 'object' },
        { label: 'Uint8ClampedArray', value: new Uint8ClampedArray(32), expectedType: 'object' },
        { label: 'Uint16Array', value: new Uint16Array(16), expectedType: 'object' },
        { label: 'Uint32Array', value: new Uint32Array(8), expectedType: 'object' },
        { label: 'number[]', value: Array.from(RFC_KEY), expectedType: 'object' },
        { label: 'Proxy-wrapped Uint8Array', value: proxiedUint8Array, expectedType: 'object' },
        {
          label: 'Object.create(Uint8Array.prototype)',
          value: protoSpoofedUint8Array,
          expectedType: 'object',
        },
        {
          label: 'spoofed Symbol.toStringTag value',
          value: { [Symbol.toStringTag]: 'Uint8Array' },
          expectedType: 'object',
        },
        {
          label: 'spoofed Symbol.toStringTag getter',
          value: throwingTagSpoof,
          expectedType: 'object',
        },
        { label: 'null', value: null, expectedType: 'null' },
        { label: 'undefined', value: undefined, expectedType: 'undefined' },
        { label: 'number', value: 42, expectedType: 'number' },
        { label: 'boolean', value: true, expectedType: 'boolean' },
        { label: 'bigint', value: 1n, expectedType: 'bigint' },
        { label: 'symbol', value: Symbol('s'), expectedType: 'symbol' },
      ];

      withCipher(Cipher, RFC_KEY, (cipher) => {
        for (const site of callSites) {
          for (const { label, value, expectedType } of invalidValues) {
            const expectedMessage = `${site.method}: expected "${site.param}" to be a Uint8Array, received ${expectedType}`;
            assertExactError(
              () => site.invoke(cipher, value),
              TypeError,
              expectedMessage,
              `${site.method}(${site.param}) with ${label}`,
            );
            assert.equal(
              toStringTagInvoked,
              false,
              `${site.method}(${site.param}) must not access Symbol.toStringTag`,
            );
          }
          assertCipherHealthy(cipher, `after non-Uint8Array checks on ${site.method}(${site.param})`);
        }
      });
    });

    it('rejects detached, detached-resizable, resizable (in-bounds and shrunk OOB), and growable SharedArrayBuffer views', () => {
      const nonFixedCases = [
        {
          label: 'detached ArrayBuffer',
          makeView: () => {
            const ab = new ArrayBuffer(32);
            const view = new Uint8Array(ab);
            ab.transfer();
            assert.equal(ab.detached, true);
            return view;
          },
          reason: 'backed by a detached ArrayBuffer',
        },
        {
          label: 'detached resizable ArrayBuffer (detached precedes resizable)',
          makeView: () => {
            const rab = new ArrayBuffer(32, { maxByteLength: 64 });
            const view = new Uint8Array(rab);
            rab.transfer();
            assert.equal(rab.detached, true);
            assert.equal(rab.resizable, true);
            return view;
          },
          reason: 'backed by a detached ArrayBuffer',
        },
        {
          label: 'resizable ArrayBuffer (in-bounds)',
          makeView: () => {
            const rab = new ArrayBuffer(32, { maxByteLength: 64 });
            const view = new Uint8Array(rab);
            assert.equal(rab.resizable, true);
            assert.equal(rab.detached, false);
            return view;
          },
          reason: 'backed by a resizable ArrayBuffer',
        },
        {
          label: 'resizable ArrayBuffer (shrunk out-of-bounds)',
          makeView: () => {
            const rab = new ArrayBuffer(32, { maxByteLength: 64 });
            const view = new Uint8Array(rab, 16, 16);
            rab.resize(8);
            assert.equal(rab.resizable, true);
            assert.equal(rab.detached, false);
            return view;
          },
          reason: 'backed by a resizable ArrayBuffer',
        },
        {
          label: 'growable SharedArrayBuffer',
          makeView: () => {
            const gsab = new SharedArrayBuffer(32, { maxByteLength: 64 });
            const view = new Uint8Array(gsab);
            assert.equal(gsab.growable, true);
            return view;
          },
          reason: 'backed by a growable SharedArrayBuffer',
        },
      ];

      withCipher(Cipher, RFC_KEY, (cipher) => {
        for (const site of callSites) {
          for (const { label, makeView, reason } of nonFixedCases) {
            const view = makeView();
            const expectedMessage = `${site.method}: "${site.param}" is ${reason}`;
            assertExactError(
              () => site.invoke(cipher, view),
              TypeError,
              expectedMessage,
              `${site.method}(${site.param}) with ${label}`,
            );
          }
          assertCipherHealthy(cipher, `after non-fixed buffer checks on ${site.method}(${site.param})`);
        }
      });
    });

    it('rejects oversized byteLength inputs with RangeError across constructor, encrypt, and decrypt', () => {
      withCipher(Cipher, RFC_KEY, (cipher) => {
        for (const { method, param, overflowByteLength, invoke } of callSites) {
          const oversized = makeOversizedUint8Array(overflowByteLength);
          assertExactError(
            () => invoke(cipher, oversized),
            RangeError,
            `${method}: "${param}" exceeds maximum byte length`,
            `${method}(${param}) with byteLength=0x${overflowByteLength.toString(16)}`,
          );
          assertCipherHealthy(cipher, `after oversized check on ${method}(${param})`);
        }
      });
    });

    it('accepts inclusive 0x7fff_ffff byteLength at Precedence 4 before subsequent checks', () => {
      const maxAllowed = makeOversizedUint8Array(0x7fff_ffff);

      assertExactError(
        () => new Cipher(maxAllowed),
        Error,
        'invalid key length',
        'constructor key at inclusive 0x7fff_ffff passes Precedence 4 and hits Precedence 5',
      );

      withCipher(Cipher, RFC_KEY, (cipher) => {
        assertExactError(
          () => cipher.encrypt(maxAllowed, 'bad-pt'),
          TypeError,
          'Cipher.encrypt: expected "plaintext" to be a Uint8Array, received string',
          'encrypt aad at inclusive 0x7fff_ffff passes Precedence 4 and validates plaintext',
        );
        assertExactError(
          () => cipher.decrypt(maxAllowed, 'bad-ct'),
          TypeError,
          'Cipher.decrypt: expected "ciphertext" to be a Uint8Array, received string',
          'decrypt aad at inclusive 0x7fff_ffff passes Precedence 4 and validates ciphertext',
        );
        assertCipherHealthy(cipher, 'after inclusive 0x7fff_ffff boundary checks');
      });
    });

    it('enforces left-to-right parameter validation precedence (aad before plaintext/ciphertext)', () => {
      withCipher(Cipher, RFC_KEY, (cipher) => {
        assertExactError(
          () => cipher.encrypt('bad-aad', 'bad-pt'),
          TypeError,
          'Cipher.encrypt: expected "aad" to be a Uint8Array, received string',
          'encrypt dual non-Uint8Array',
        );
        assertExactError(
          () => cipher.decrypt('bad-aad', 'bad-ct'),
          TypeError,
          'Cipher.decrypt: expected "aad" to be a Uint8Array, received string',
          'decrypt dual non-Uint8Array',
        );

        const detachedAb = new ArrayBuffer(16);
        const detachedAad = new Uint8Array(detachedAb);
        detachedAb.transfer();
        assertExactError(
          () => cipher.encrypt(detachedAad, 'bad-pt'),
          TypeError,
          'Cipher.encrypt: "aad" is backed by a detached ArrayBuffer',
          'encrypt detached aad precedes non-Uint8Array plaintext',
        );

        assertExactError(
          () => cipher.decrypt(makeOversizedUint8Array(0x8000_0000), null),
          RangeError,
          'Cipher.decrypt: "aad" exceeds maximum byte length',
          'decrypt oversized aad precedes non-Uint8Array ciphertext',
        );

        assertCipherHealthy(cipher, 'after left-to-right dual-invalid checks');
      });
    });

    it('never leaks raw input strings, bytes, or Symbol.toStringTag values in thrown error messages', () => {
      const secretMarker = 'BSN999999990SECRET';
      const secretString = `${secretMarker}_PADDING_12345`;
      assert.equal(secretString.length, 32);
      const secretTaggedObj = { [Symbol.toStringTag]: secretMarker, secret: secretMarker };
      const secretKeyBytes = new TextEncoder().encode(secretMarker); // 18 bytes !== 32

      const rab = new ArrayBuffer(32, { maxByteLength: 64 });
      const secretResizable = new Uint8Array(rab);
      secretResizable.set(secretKeyBytes);

      const assertNoLeak = (fn, context) => {
        assert.throws(
          fn,
          (err) => {
            assert.ok(err instanceof Error, `${context}: expected Error`);
            assert.equal(
              err.message.includes(secretMarker),
              false,
              `${context}: error message leaked secret input: ${err.message}`,
            );
            assert.equal(
              err.message.includes('999999990'),
              false,
              `${context}: error message leaked secret digits: ${err.message}`,
            );
            return true;
          },
          `${context}: expected throw`,
        );
      };

      assertNoLeak(() => new Cipher(secretString), 'constructor string PII');
      assertNoLeak(() => new Cipher(secretTaggedObj), 'constructor Symbol.toStringTag PII');
      assertNoLeak(() => new Cipher(secretKeyBytes), 'constructor invalid-length key PII');
      assertNoLeak(() => new Cipher(secretResizable), 'constructor resizable buffer PII');

      withCipher(Cipher, RFC_KEY, (cipher) => {
        assertNoLeak(() => cipher.encrypt(secretString, RFC_PT), 'encrypt aad string PII');
        assertNoLeak(() => cipher.encrypt(RFC_AAD, secretString), 'encrypt plaintext string PII');
        assertNoLeak(() => cipher.encrypt(secretTaggedObj, RFC_PT), 'encrypt tag spoof PII');
        assertNoLeak(() => cipher.encrypt(RFC_AAD, secretResizable), 'encrypt resizable PII');
        assertNoLeak(() => cipher.decrypt(secretString, RFC_CT), 'decrypt aad string PII');
        assertNoLeak(() => cipher.decrypt(RFC_AAD, secretString), 'decrypt ciphertext string PII');
        assertNoLeak(() => cipher.decrypt(RFC_AAD, secretKeyBytes), 'decrypt auth failure PII');
        assertCipherHealthy(cipher, 'after PII safety checks');
      });
    });
  });
});
