'use strict';

const { types } = require('node:util');
const { Cipher: RawCipher } = require('../pkg/aes_siv_wasm.js');

const MAX_BYTE_LENGTH = 0x7fff_ffff;
const SIV_TAG_LENGTH = 16;
const MAX_PLAINTEXT_BYTE_LENGTH = MAX_BYTE_LENGTH - SIV_TAG_LENGTH;
const KEY_BYTE_LENGTH = 32;

/**
 * Validates that `value` is a `Uint8Array` (including cross-realm views and
 * Node.js `Buffer`) backed by a fixed-size buffer within `maxLength` bytes.
 *
 * @param {unknown} value
 * @param {string} methodName
 * @param {string} paramName
 * @param {number} [maxLength]
 */
function assertUint8Array(value, methodName, paramName, maxLength = MAX_BYTE_LENGTH) {
  if (!types.isUint8Array(value)) {
    const received = value === null ? 'null' : typeof value;
    throw new TypeError(
      `${methodName}: expected "${paramName}" to be a Uint8Array, received ${received}`,
    );
  }

  const { buffer } = value;
  if (buffer.detached === true) {
    throw new TypeError(`${methodName}: "${paramName}" is backed by a detached ArrayBuffer`);
  }
  if (buffer.resizable === true) {
    throw new TypeError(`${methodName}: "${paramName}" is backed by a resizable ArrayBuffer`);
  }
  if (buffer.growable === true) {
    throw new TypeError(
      `${methodName}: "${paramName}" is backed by a growable SharedArrayBuffer`,
    );
  }

  if (value.byteLength > maxLength) {
    throw new RangeError(`${methodName}: "${paramName}" exceeds maximum byte length`);
  }
}

class Cipher {
  #inner;

  constructor(key) {
    assertUint8Array(key, 'Cipher.constructor', 'key');
    if (key.byteLength !== KEY_BYTE_LENGTH) {
      throw new Error('invalid key length');
    }
    this.#inner = new RawCipher(key);
  }

  encrypt(aad, plaintext) {
    if (this.#inner === null) {
      throw new Error('Cipher instance has been freed');
    }
    assertUint8Array(aad, 'Cipher.encrypt', 'aad');
    assertUint8Array(plaintext, 'Cipher.encrypt', 'plaintext', MAX_PLAINTEXT_BYTE_LENGTH);
    return this.#inner.encrypt(aad, plaintext);
  }

  decrypt(aad, ciphertext) {
    if (this.#inner === null) {
      throw new Error('Cipher instance has been freed');
    }
    assertUint8Array(aad, 'Cipher.decrypt', 'aad');
    assertUint8Array(ciphertext, 'Cipher.decrypt', 'ciphertext');
    return this.#inner.decrypt(aad, ciphertext);
  }

  free() {
    if (this.#inner === null) {
      return;
    }
    const inner = this.#inner;
    this.#inner = null;
    inner.free();
  }

  [Symbol.dispose]() {
    this.free();
  }
}

exports.Cipher = Cipher;
