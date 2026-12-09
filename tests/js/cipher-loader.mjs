import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const defaultModulePath = path.resolve(__dirname, '../../js/index.js');
const defaultPkgFiles = [
  path.resolve(__dirname, '../../pkg/aes_siv_wasm.js'),
  path.resolve(__dirname, '../../pkg/aes_siv_wasm_bg.wasm'),
];
const envModule = process.env.AES_SIV_MODULE?.trim();

export const isCustomModule = Boolean(envModule);
export const modulePath = isCustomModule
  ? path.resolve(process.cwd(), envModule)
  : defaultModulePath;

const hasAdjacentWasm =
  fs.existsSync(path.join(path.dirname(modulePath), 'aes_siv_wasm_bg.wasm')) ||
  fs.existsSync(path.resolve(path.dirname(modulePath), '../pkg/aes_siv_wasm_bg.wasm'));

const explicitBackend = process.env.AES_SIV_BACKEND?.trim().toLowerCase();
export const backend = explicitBackend
  ? explicitBackend
  : !isCustomModule
    ? 'wasm'
    : hasAdjacentWasm
      ? 'wasm'
      : 'js';

export const isWasmBackend = backend === 'wasm';

function ensureModuleExists() {
  const hint = isCustomModule
    ? `Check AES_SIV_MODULE=${process.env.AES_SIV_MODULE}.`
    : "Run 'just build' first or set AES_SIV_MODULE to test an alternative implementation.";
  if (!fs.existsSync(modulePath)) {
    throw new Error(`AES-SIV module not found at ${modulePath}. ${hint}`);
  }
  if (!isCustomModule) {
    for (const pkgFile of defaultPkgFiles) {
      if (!fs.existsSync(pkgFile)) {
        throw new Error(`AES-SIV WASM artifact not found at ${pkgFile}. ${hint}`);
      }
    }
  }
}

function extractCipher(mod, loaderName) {
  const Cipher = mod?.Cipher ?? mod?.default?.Cipher;
  if (typeof Cipher !== 'function') {
    throw new Error(
      `Module at ${modulePath} loaded via ${loaderName} does not export a Cipher constructor.`,
    );
  }
  return Cipher;
}

/**
 * Load the module under test via CommonJS `require()`.
 * @returns {{ Cipher: any, mod: Record<string, any> }}
 */
export function loadCipherCjs() {
  ensureModuleExists();
  const require = createRequire(import.meta.url);
  const mod = require(modulePath);
  const Cipher = extractCipher(mod, 'CJS require()');
  return { Cipher, mod };
}

/**
 * Load the module under test via ES Module dynamic `import()`.
 * Works for both CJS (`.js`/`.cjs`) and ESM (`.mjs`/`.js`) entry points in Node.js.
 * @returns {Promise<{ Cipher: any, mod: Record<string, any> }>}
 */
export async function loadCipherEsm() {
  ensureModuleExists();
  const mod = await import(pathToFileURL(modulePath).href);
  const Cipher = extractCipher(mod, 'ESM import()');
  return { Cipher, mod };
}

/**
 * Load the module under test in a format-agnostic way (ESM or CJS).
 * @returns {Promise<{ Cipher: any, mod: Record<string, any> }>}
 */
export async function loadCipher() {
  try {
    return await loadCipherEsm();
  } catch (esmErr) {
    try {
      return loadCipherCjs();
    } catch {
      throw esmErr;
    }
  }
}

/**
 * Backend-safe resource disposal: calls `cipher.free()` if present, else `[Symbol.dispose]()`
 * if present, else no-op (for pure JS / Option C3 implementations that rely on GC).
 * @param {any} cipher
 */
export function disposeCipher(cipher) {
  if (!cipher || typeof cipher !== 'object') {
    return;
  }
  if (typeof cipher.free === 'function') {
    cipher.free();
  } else if (typeof Symbol.dispose === 'symbol' && typeof cipher[Symbol.dispose] === 'function') {
    cipher[Symbol.dispose]();
  }
}

/**
 * Instantiate `Cipher`, invoke `fn(cipher)`, and always dispose cleanly in `finally`.
 * @template T
 * @param {any} Cipher
 * @param {Uint8Array} key
 * @param {(cipher: any) => T} fn
 * @returns {T}
 */
export function withCipher(Cipher, key, fn) {
  const cipher = new Cipher(key);
  try {
    return fn(cipher);
  } finally {
    disposeCipher(cipher);
  }
}
