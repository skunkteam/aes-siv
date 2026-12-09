import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { backend, isWasmBackend, loadCipher, loadCipherCjs } from './cipher-loader.mjs';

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
const FREED_ERROR = { name: 'Error', message: 'Cipher instance has been freed' };

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Allocate unfreed Cipher instances in an isolated call frame so no stack references
 * linger in the caller when triggering GC.
 */
function allocateUnfreedCiphers(Cipher, count, observerRegistry) {
  const refs = [];
  for (let i = 0; i < count; i++) {
    const cipher = new Cipher(RFC_KEY);
    const ct = cipher.encrypt(RFC_AAD, RFC_PT);
    assert.equal(ct.length, RFC_CT.length);
    observerRegistry.register(cipher, i);
    refs.push(new WeakRef(cipher));
  }
  return refs;
}

describe(
  'WASM Lifecycle, Memory Stability & Export Hygiene',
  { skip: !isWasmBackend ? `Skipped on non-WASM backend (${backend})` : false },
  () => {
    it('free() releases the instance and use-after-free throws on encrypt() and decrypt()', async () => {
      const { Cipher } = await loadCipher();
      const cipher = new Cipher(RFC_KEY);

      const ct = cipher.encrypt(RFC_AAD, RFC_PT);
      assert.deepEqual(ct, RFC_CT);
      assert.deepEqual(cipher.decrypt(RFC_AAD, ct), RFC_PT);

      cipher.free();

      assert.throws(() => cipher.encrypt(RFC_AAD, RFC_PT), FREED_ERROR);
      assert.throws(() => cipher.decrypt(RFC_AAD, RFC_CT), FREED_ERROR);

      // Module remains completely healthy for new instances
      const fresh = new Cipher(RFC_KEY);
      try {
        assert.deepEqual(fresh.encrypt(RFC_AAD, RFC_PT), RFC_CT);
        assert.deepEqual(fresh.decrypt(RFC_AAD, RFC_CT), RFC_PT);
      } finally {
        fresh.free();
      }
    });

    it('[Symbol.dispose]() frees the WASM instance (subsequent calls throw)', async () => {
      const { Cipher } = await loadCipher();
      assert.equal(typeof Symbol.dispose, 'symbol');
      assert.equal(typeof Cipher.prototype[Symbol.dispose], 'function');

      // Note: Node 22.22 does not enable TC39 `using` declaration syntax by default,
      // so we invoke `[Symbol.dispose]()` directly.
      const cipher = new Cipher(RFC_KEY);
      assert.deepEqual(cipher.encrypt(RFC_AAD, RFC_PT), RFC_CT);

      cipher[Symbol.dispose]();

      assert.throws(() => cipher.encrypt(RFC_AAD, RFC_PT), FREED_ERROR);
      assert.throws(() => cipher.decrypt(RFC_AAD, RFC_CT), FREED_ERROR);
    });

    it('free() and [Symbol.dispose]() are idempotent across repeated and mixed calls (Bug #3)', async () => {
      const { Cipher } = await loadCipher();

      // Double / repeated free()
      const c1 = new Cipher(RFC_KEY);
      assert.deepEqual(c1.encrypt(RFC_AAD, RFC_PT), RFC_CT);
      assert.doesNotThrow(() => c1.free());
      assert.doesNotThrow(() => c1.free());
      assert.doesNotThrow(() => c1.free());
      assert.throws(() => c1.encrypt(RFC_AAD, RFC_PT), FREED_ERROR);
      assert.throws(() => c1.decrypt(RFC_AAD, RFC_CT), FREED_ERROR);

      // Double / repeated [Symbol.dispose]()
      const c2 = new Cipher(RFC_KEY);
      assert.deepEqual(c2.encrypt(RFC_AAD, RFC_PT), RFC_CT);
      assert.doesNotThrow(() => c2[Symbol.dispose]());
      assert.doesNotThrow(() => c2[Symbol.dispose]());
      assert.throws(() => c2.encrypt(RFC_AAD, RFC_PT), FREED_ERROR);
      assert.throws(() => c2.decrypt(RFC_AAD, RFC_CT), FREED_ERROR);

      // Mixed free() -> [Symbol.dispose]()
      const c3 = new Cipher(RFC_KEY);
      assert.deepEqual(c3.encrypt(RFC_AAD, RFC_PT), RFC_CT);
      assert.doesNotThrow(() => c3.free());
      assert.doesNotThrow(() => c3[Symbol.dispose]());
      assert.throws(() => c3.encrypt(RFC_AAD, RFC_PT), FREED_ERROR);

      // Mixed [Symbol.dispose]() -> free()
      const c4 = new Cipher(RFC_KEY);
      assert.deepEqual(c4.encrypt(RFC_AAD, RFC_PT), RFC_CT);
      assert.doesNotThrow(() => c4[Symbol.dispose]());
      assert.doesNotThrow(() => c4.free());
      assert.throws(() => c4.decrypt(RFC_AAD, RFC_CT), FREED_ERROR);

      // Module remains healthy for subsequent instances
      const healthy = new Cipher(RFC_KEY);
      try {
        assert.deepEqual(healthy.encrypt(RFC_AAD, RFC_PT), RFC_CT);
        assert.deepEqual(healthy.decrypt(RFC_AAD, RFC_CT), RFC_PT);
      } finally {
        healthy.free();
      }
    });

    it('post-free error takes precedence over invalid arguments (Precedence 1)', async () => {
      const { Cipher } = await loadCipher();

      const detachedAb = new ArrayBuffer(16);
      const detachedView = new Uint8Array(detachedAb);
      detachedAb.transfer();

      const oversized = new Uint8Array(0);
      Object.defineProperty(oversized, 'byteLength', { value: 0x8000_0000 });

      for (const dispose of [(c) => c.free(), (c) => c[Symbol.dispose]()]) {
        const cipher = new Cipher(RFC_KEY);
        dispose(cipher);

        assert.throws(() => cipher.encrypt('not-a-uint8array', null), FREED_ERROR);
        assert.throws(() => cipher.encrypt(detachedView, oversized), FREED_ERROR);
        assert.throws(() => cipher.decrypt(undefined, 42), FREED_ERROR);
        assert.throws(() => cipher.decrypt(oversized, detachedView), FREED_ERROR);
      }
    });

    it(
      'FinalizationRegistry reclaims unfreed Cipher instances on GC',
      { skip: typeof globalThis.gc !== 'function' ? 'Requires node --expose-gc' : false },
      async () => {
        const { Cipher } = await loadCipher();
        const count = 256;
        let finalizedCount = 0;
        const observerRegistry = new FinalizationRegistry(() => {
          finalizedCount += 1;
        });

        const weakRefs = allocateUnfreedCiphers(Cipher, count, observerRegistry);

        // Yield to a new macrotask BEFORE invoking GC so V8 clears KeptObjects
        // (calling WeakRef.deref() on a live target would re-add it to KeptObjects).
        for (let round = 0; round < 10; round++) {
          await delay(15);
          globalThis.gc({ type: 'major', execution: 'sync' });
          await delay(15);
          if (finalizedCount >= Math.floor(count * 0.9)) {
            break;
          }
        }

        const collected = weakRefs.filter((ref) => ref.deref() === undefined).length;
        assert.ok(
          collected >= Math.floor(count * 0.9),
          `Expected GC to collect unfreed Cipher instances (collected ${collected}/${count})`,
        );
        assert.ok(
          finalizedCount >= Math.floor(count * 0.9),
          `Expected FinalizationRegistry callbacks to run (finalized ${finalizedCount}/${count})`,
        );

        // Verify WASM module remains completely healthy after finalizers free Rust state
        const healthy = new Cipher(RFC_KEY);
        try {
          assert.deepEqual(healthy.encrypt(RFC_AAD, RFC_PT), RFC_CT);
          assert.deepEqual(healthy.decrypt(RFC_AAD, RFC_CT), RFC_PT);
        } finally {
          healthy.free();
        }
      },
    );

    it('sustained loop (5,000 encrypt+decrypt ops with free()) has bounded RSS growth', async () => {
      const { Cipher } = await loadCipher();
      const payload = Uint8Array.from({ length: 256 }, (_, i) => (i * 31 + 7) & 0xff);
      const aad = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 3) & 0xff);

      // Warm up JIT, V8 buffers, and WASM allocator
      for (let i = 0; i < 200; i++) {
        const c = new Cipher(RFC_KEY);
        const ct = c.encrypt(aad, payload);
        const pt = c.decrypt(aad, ct);
        assert.equal(pt.length, payload.length);
        c.free();
      }
      if (typeof globalThis.gc === 'function') {
        globalThis.gc();
      }

      const rssBefore = process.memoryUsage().rss;

      for (let i = 0; i < 5000; i++) {
        const c = new Cipher(RFC_KEY);
        const ct = c.encrypt(aad, payload);
        const pt = c.decrypt(aad, ct);
        if (i === 0 || i === 4999) {
          assert.deepEqual(pt, payload);
        }
        c.free();
      }

      if (typeof globalThis.gc === 'function') {
        globalThis.gc();
      }
      const rssAfter = process.memoryUsage().rss;
      const rssDeltaMiB = (rssAfter - rssBefore) / (1024 * 1024);

      assert.ok(
        rssDeltaMiB < 64,
        `Unexpected RSS growth across 5,000 freed encrypt+decrypt cycles: +${rssDeltaMiB.toFixed(2)} MiB`,
      );
    });

    it('exports strictly ["Cipher"] with no leaked __wasm or __wbindgen_* internals', () => {
      const { mod } = loadCipherCjs();
      assert.deepEqual(Object.keys(mod), ['Cipher']);
      assert.deepEqual(Object.getOwnPropertyNames(mod), ['Cipher']);
      assert.equal('__wasm' in mod, false);
      for (const prop of Object.getOwnPropertyNames(mod)) {
        assert.equal(
          prop.startsWith('__wbindgen'),
          false,
          `Leaked internal wasm-bindgen export: ${prop}`,
        );
      }
    });
  },
);
