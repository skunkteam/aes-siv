import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..');

const RFC_KEY_HEX = 'fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff';
const RFC_AAD_HEX = '101112131415161718191a1b1c1d1e1f2021222324252627';
const RFC_PT_HEX = '112233445566778899aabbccddee';
const RFC_CT_HEX = '85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c';

const EXPECTED_TARBALL_FILES = [
  'LICENSE_APACHE',
  'LICENSE_MIT',
  'README.md',
  'js/index.d.ts',
  'js/index.js',
  'package.json',
  'pkg/aes_siv_wasm.js',
  'pkg/aes_siv_wasm_bg.wasm',
];

/**
 * Extract `package.version` from `Cargo.toml` without matching dependency versions.
 * @param {string} cargoTomlPath
 * @returns {string}
 */
function readCargoPackageVersion(cargoTomlPath) {
  const lines = fs.readFileSync(cargoTomlPath, 'utf8').split(/\r?\n/);
  let inPackageSection = false;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (line.startsWith('[')) {
      inPackageSection = line === '[package]';
      continue;
    }
    if (inPackageSection) {
      const match = line.match(/^version\s*=\s*"([^"]+)"/);
      if (match) {
        return match[1];
      }
    }
  }
  throw new Error(`Could not find [package] version in ${cargoTomlPath}`);
}

describe('Packaging, WASM Binary Hygiene & Isolated Consumer Tarball Contract', () => {
  it('enforces root package.json invariants and version sync with Cargo.toml', () => {
    const pkgJson = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    const cargoVersion = readCargoPackageVersion(path.join(repoRoot, 'Cargo.toml'));

    assert.equal(pkgJson.name, '@skunkteam/aes-siv');
    assert.equal(pkgJson.version, cargoVersion, 'package.json version must match Cargo.toml');
    assert.equal(pkgJson.type, undefined, 'root package.json must omit "type" (CommonJS default)');
    assert.equal(pkgJson.main, './js/index.js');
    assert.equal(pkgJson.types, './js/index.d.ts');
    assert.deepEqual(
      Object.keys(pkgJson.exports['.']),
      ['types', 'default'],
      'exports["."] keys must be ordered ["types", "default"]',
    );
    assert.equal(pkgJson.exports['.'].types, './js/index.d.ts');
    assert.equal(pkgJson.exports['.'].default, './js/index.js');
    assert.equal(pkgJson.exports['./package.json'], './package.json');
    assert.equal(pkgJson.scripts?.prepublishOnly, 'just check');
  });

  it('verifies pkg/ layout and --weak-refs FinalizationRegistry emission', () => {
    const pkgDir = path.join(repoRoot, 'pkg');
    const wasmJsPath = path.join(pkgDir, 'aes_siv_wasm.js');
    const wasmBinPath = path.join(pkgDir, 'aes_siv_wasm_bg.wasm');

    assert.equal(fs.existsSync(wasmJsPath), true, 'expected pkg/aes_siv_wasm.js to exist');
    assert.equal(fs.existsSync(wasmBinPath), true, 'expected pkg/aes_siv_wasm_bg.wasm to exist');

    for (const omitted of ['package.json', '.gitignore', 'aes_siv_wasm.d.ts']) {
      assert.equal(
        fs.existsSync(path.join(pkgDir, omitted)),
        false,
        `pkg/${omitted} must not be generated`,
      );
    }

    const wasmJsSource = fs.readFileSync(wasmJsPath, 'utf8');
    assert.equal(
      wasmJsSource.includes('FinalizationRegistry'),
      true,
      'expected pkg/aes_siv_wasm.js to contain FinalizationRegistry (--weak-refs)',
    );
  });

  it('verifies pkg/aes_siv_wasm_bg.wasm contains no host filesystem paths and preserves the name section', () => {
    const wasmBytes = fs.readFileSync(path.join(repoRoot, 'pkg', 'aes_siv_wasm_bg.wasm'));

    const resolvedTargetDirs = [];
    const rawCargoTargetDir = process.env.CARGO_TARGET_DIR?.trim();
    if (rawCargoTargetDir) {
      const resolvedTargetDir = path.resolve(rawCargoTargetDir);
      resolvedTargetDirs.push(resolvedTargetDir);
      if (fs.existsSync(resolvedTargetDir)) {
        resolvedTargetDirs.push(fs.realpathSync(resolvedTargetDir));
      }
    }

    const forbiddenPaths = new Set(
      [
        os.homedir(),
        repoRoot,
        fs.realpathSync(repoRoot),
        process.cwd(),
        process.env.CARGO_HOME,
        ...resolvedTargetDirs,
        '.cargo/registry',
        '.rustup',
      ].filter((candidate) => typeof candidate === 'string' && candidate.length > 1),
    );

    for (const forbidden of forbiddenPaths) {
      assert.equal(
        wasmBytes.includes(Buffer.from(forbidden, 'utf8')),
        false,
        `pkg/aes_siv_wasm_bg.wasm must not contain host path substring: ${forbidden}`,
      );
    }

    const wasmModule = new WebAssembly.Module(wasmBytes);
    const nameSections = WebAssembly.Module.customSections(wasmModule, 'name');
    assert.ok(nameSections.length > 0, 'WASM binary must preserve the "name" custom section');
    assert.ok(
      nameSections.some((section) => section.byteLength > 0),
      'WASM "name" custom section must have byteLength > 0',
    );
  });

  it('packs exact 8-file tarball and verifies isolated offline CJS & ESM consumer execution', () => {
    const pkgJson = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    const tmpDir = path.join(repoRoot, 'tmp');
    const packDir = path.join(tmpDir, 'pack-smoke');
    const consumerDir = path.join(packDir, 'consumer');

    const childEnv = {
      ...process.env,
      npm_config_cache: path.join(packDir, 'npm-cache'),
    };
    delete childEnv.npm_config_dry_run;
    delete childEnv.NPM_CONFIG_DRY_RUN;
    delete childEnv.NPM_CONFIG_CACHE;

    fs.rmSync(packDir, { recursive: true, force: true });

    try {
      fs.mkdirSync(consumerDir, { recursive: true });

      // 1. Pack tarball into workspace tmp/pack-smoke and verify exact file manifest
      const packRes = spawnSync(
        'npm',
        ['pack', '--dry-run=false', '--json', '--pack-destination', packDir],
        { cwd: repoRoot, env: childEnv, encoding: 'utf8' },
      );
      assert.equal(
        packRes.status,
        0,
        `npm pack failed (status=${packRes.status}):\nstdout: ${packRes.stdout}\nstderr: ${packRes.stderr}`,
      );

      const packEntries = JSON.parse(packRes.stdout);
      assert.equal(packEntries.length, 1, 'expected npm pack --json to return a single package');
      const packed = packEntries[0];
      const packedFiles = packed.files.map((entry) => entry.path).sort();
      assert.deepEqual(
        packedFiles,
        EXPECTED_TARBALL_FILES,
        'packed tarball file list does not match exact v2.0.0 manifest',
      );

      const tarballPath = path.resolve(packDir, packed.filename);
      assert.equal(fs.existsSync(tarballPath), true, `expected tarball at ${tarballPath}`);

      // 2. Install packed tarball offline into an isolated consumer directory
      fs.writeFileSync(
        path.join(consumerDir, 'package.json'),
        `${JSON.stringify({ private: true }, null, 2)}\n`,
        'utf8',
      );
      const installRes = spawnSync(
        'npm',
        [
          'install',
          '--dry-run=false',
          '--offline',
          '--ignore-scripts',
          '--no-audit',
          '--no-fund',
          tarballPath,
        ],
        { cwd: consumerDir, env: childEnv, encoding: 'utf8' },
      );
      assert.equal(
        installRes.status,
        0,
        `npm install failed (status=${installRes.status}):\nstdout: ${installRes.stdout}\nstderr: ${installRes.stderr}`,
      );

      // 3. Verify CommonJS resolution and execution strictly inside consumerDir
      const realConsumerDir = fs.realpathSync(consumerDir);
      const consumerRequire = createRequire(path.join(consumerDir, 'package.json'));
      const resolvedMain = consumerRequire.resolve('@skunkteam/aes-siv');
      assert.ok(
        fs.realpathSync(resolvedMain).startsWith(`${realConsumerDir}${path.sep}`),
        `Expected CJS @skunkteam/aes-siv to resolve inside ${realConsumerDir}, got ${resolvedMain}`,
      );

      const resolvedPkgJson = consumerRequire.resolve('@skunkteam/aes-siv/package.json');
      assert.ok(
        fs.realpathSync(resolvedPkgJson).startsWith(`${realConsumerDir}${path.sep}`),
        `Expected @skunkteam/aes-siv/package.json to resolve inside ${realConsumerDir}, got ${resolvedPkgJson}`,
      );

      const cjsMod = consumerRequire('@skunkteam/aes-siv');
      assert.equal(typeof cjsMod.Cipher, 'function');
      assert.deepEqual(Object.keys(cjsMod), ['Cipher']);

      const cjsKey = Uint8Array.from(Buffer.from(RFC_KEY_HEX, 'hex'));
      const cjsAad = Uint8Array.from(Buffer.from(RFC_AAD_HEX, 'hex'));
      const cjsPt = Uint8Array.from(Buffer.from(RFC_PT_HEX, 'hex'));
      const cjsExpectedCt = Uint8Array.from(Buffer.from(RFC_CT_HEX, 'hex'));
      const cjsCipher = new cjsMod.Cipher(cjsKey);
      try {
        const cjsCt = cjsCipher.encrypt(cjsAad, cjsPt);
        assert.deepEqual(cjsCt, cjsExpectedCt);
        assert.deepEqual(cjsCipher.decrypt(cjsAad, cjsCt), cjsPt);
      } finally {
        cjsCipher.free();
      }

      const installedPkgJson = consumerRequire('@skunkteam/aes-siv/package.json');
      assert.equal(installedPkgJson.name, '@skunkteam/aes-siv');
      assert.equal(installedPkgJson.version, pkgJson.version);

      assert.throws(
        () => consumerRequire('@skunkteam/aes-siv/pkg/aes_siv_wasm.js'),
        { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' },
      );

      // 4. Verify ESM named import, subpath encapsulation, and RFC 5297 A.1 roundtrip in child process
      const esmScript = `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import path from 'node:path';
        import { fileURLToPath } from 'node:url';
        import { Cipher } from '@skunkteam/aes-siv';

        const resolved = fs.realpathSync(fileURLToPath(import.meta.resolve('@skunkteam/aes-siv')));
        const consumerRoot = fs.realpathSync(process.cwd());
        assert.ok(
          resolved.startsWith(consumerRoot + path.sep),
          'Expected ESM @skunkteam/aes-siv to resolve inside consumer dir, got ' + resolved,
        );
        assert.equal(typeof Cipher, 'function');

        await assert.rejects(
          () => import('@skunkteam/aes-siv/pkg/aes_siv_wasm.js'),
          { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' },
        );

        const key = Uint8Array.from(Buffer.from('${RFC_KEY_HEX}', 'hex'));
        const aad = Uint8Array.from(Buffer.from('${RFC_AAD_HEX}', 'hex'));
        const pt = Uint8Array.from(Buffer.from('${RFC_PT_HEX}', 'hex'));
        const expectedCt = Uint8Array.from(Buffer.from('${RFC_CT_HEX}', 'hex'));

        const cipher = new Cipher(key);
        try {
          const ct = cipher.encrypt(aad, pt);
          assert.deepEqual(ct, expectedCt);
          const dec = cipher.decrypt(aad, ct);
          assert.deepEqual(dec, pt);
        } finally {
          cipher.free();
        }
      `;

      const esmRes = spawnSync(process.execPath, ['--input-type=module', '-e', esmScript], {
        cwd: consumerDir,
        env: childEnv,
        encoding: 'utf8',
      });
      assert.equal(
        esmRes.status,
        0,
        `ESM consumer verification failed (status=${esmRes.status}):\nstdout: ${esmRes.stdout}\nstderr: ${esmRes.stderr}`,
      );
    } finally {
      fs.rmSync(packDir, { recursive: true, force: true });
      try {
        fs.rmdirSync(tmpDir);
      } catch {
        // Leave tmp/ untouched if unrelated files exist inside it.
      }
    }
  });
});
