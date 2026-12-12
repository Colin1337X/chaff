import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { encode } from '../../src/shared/encoding.js';

const root = new URL('../../', import.meta.url);

test('tooling uses the approved exact runtime and dependency pins', async () => {
  const pkg = JSON.parse(await readFile(new URL('package.json', root), 'utf8'));
  const nodeVersion = (await readFile(new URL('.node-version', root), 'utf8')).trim();

  assert.equal(nodeVersion, '26.13.1');
  assert.equal(pkg.engines.node, '26.13.1');
  assert.deepEqual(pkg.dependencies, {
    '@noble/ciphers': '2.4.0',
    '@noble/hashes': '2.4.0',
    '@noble/post-quantum': '0.7.1',
    '@simplewebauthn/server': '14.1.0',
    ws: '8.23.0',
  });
  assert.deepEqual(pkg.devDependencies, {
    '@playwright/test': '1.65.1',
    esbuild: '0.28.2',
    'istanbul-lib-coverage': '3.2.2',
    'istanbul-lib-instrument': '6.0.3',
  });
});

test('tooling exposes local build and test commands without starting a service', async () => {
  const pkg = JSON.parse(await readFile(new URL('package.json', root), 'utf8'));
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.scripts.build, 'node scripts/build.mjs');
  assert.equal(pkg.scripts.test, 'node --test test/unit test/integration test/scaffold');
  assert.equal(pkg.scripts['test:scaffold'], 'node --test test/scaffold');
});

test('build entry points are the planned local browser entries', async () => {
  const buildScript = await readFile(new URL('scripts/build.mjs', root), 'utf8');
  assert.match(buildScript, /src\/client\/main\.js/);
  assert.match(buildScript, /src\/client\/crypto-worker\.js/);
  assert.match(buildScript, /assertBrowserGraph/);
});

test('the local proxy binds both HTTPS and its HTTP redirect to loopback', async () => {
  const config = await readFile(new URL('ops/Caddyfile.example', root), 'utf8');
  assert.match(config, /^\s*default_bind 127\.0\.0\.1 \[::1\]\s*$/m);
  assert.match(config, /^\s*auto_https disable_redirects\s*$/m);
  assert.match(config, /http:\/\/localhost \{\s*redir https:\/\/localhost\{uri\} 308\s*\}/);
});

test('rejected browser inputs leave the last validated output intact', async (t) => {
  // Nest the isolated project under the checkout to resolve its installed esbuild.
  const fixture = await mkdtemp(path.join(fileURLToPath(root), '.build-test-'));
  t.after(() => rm(fixture, { recursive: true, force: true }));
  for (const dir of ['scripts', 'src/client', 'src/server', 'test']) {
    await mkdir(path.join(fixture, dir), { recursive: true });
  }
  const write = (name, value) => writeFile(path.join(fixture, name), value);
  const run = (overrides = {}) => spawnSync(process.execPath, ['scripts/build.mjs'], {
    cwd: fixture, encoding: 'utf8', env: { ...process.env, CHAFF_ADMISSION_PIN_FILE: '',
      CHAFF_SWIFT_WALLET_URL: '', CHAFF_SWIFT_V1_WALLET_URL: '', ...overrides },
  });
  const output = path.join(fixture, 'dist/client');
  async function snapshot() {
    const files = await readdir(output, { recursive: true, withFileTypes: true });
    const contents = {};
    for (const file of files.filter((entry) => entry.isFile())) {
      const absolute = path.join(file.parentPath, file.name);
      contents[path.relative(output, absolute)] = await readFile(absolute, 'utf8');
    }
    return contents;
  }
  await copyFile(new URL('scripts/build.mjs', root), path.join(fixture, 'scripts/build.mjs'));
  const template = await readFile(new URL('src/client/index.html', root), 'utf8');
  await write('src/client/index.html', template);
  await write('src/client/styles.css', '');
  await write('src/client/main.js', 'export const preview = true;');
  await write('src/client/crypto-worker.js', '');
  await write('src/server/example.js', 'export const example = 1;');
  await write('test/example.js', 'export const example = 2;');
  const baseline = run();
  assert.equal(baseline.status, 0, baseline.stderr);
  const previous = await snapshot();
  assert.deepEqual(JSON.parse(previous['asset-manifest.json']).swift, { walletUrl: '', legacyWalletUrl: '' });

  for (const [entry, specifier] of [
    ['main', '../server/example.js'],
    ['crypto-worker', '../../test/example.js'],
  ]) {
    await t.test(`rejects ${specifier} in ${entry}`, async () => {
      const name = `src/client/${entry}.js`;
      const original = await readFile(path.join(fixture, name), 'utf8');
      try {
        await write(name, `export { example } from '${specifier}';`);
        const result = run();
        assert.equal(result.status, 1, result.stdout);
        assert.match(result.stderr, /browser graph/);
        assert.deepEqual(await snapshot(), previous);
      } finally {
        await write(name, original);
      }
    });
  }
  await t.test('rejects server packages and remote imports without replacing the build', async () => {
    const name = 'src/client/main.js';
    const original = await readFile(path.join(fixture, name), 'utf8');
    try {
      for (const [source, message] of [
        ["export { WebSocket } from 'ws';", /Server-only package/],
        ["import 'https://example.invalid/module.js';", /External or Node import/],
      ]) {
        await write(name, source);
        const result = run();
        assert.equal(result.status, 1, result.stdout);
        assert.match(result.stderr, message);
        assert.deepEqual(await snapshot(), previous);
      }
    } finally { await write(name, original); }
  });
  await t.test('requires both entry mappings in the HTML template', async () => {
    for (const placeholder of ['__MAIN_JS__', '__CRYPTO_WORKER_URL__']) {
      await write('src/client/index.html', template.replace(placeholder, 'missing.js'));
      const result = run();
      assert.equal(result.status, 1, result.stdout);
      assert.match(result.stderr, /placeholder/i);
      assert.deepEqual(await snapshot(), previous);
    }
  });
  await t.test('records the canonical wallet URLs and preserves output on invalid wallet configuration', async () => {
    await write('src/client/index.html', template);
    const result = run({ CHAFF_SWIFT_WALLET_URL: 'https://Wallet.Example:443/wallet',
      CHAFF_SWIFT_V1_WALLET_URL: 'https://legacy.example' });
    assert.equal(result.status, 0, result.stderr);
    const configured = await snapshot();
    assert.deepEqual(JSON.parse(configured['asset-manifest.json']).swift,
      { walletUrl: 'https://wallet.example/wallet', legacyWalletUrl: 'https://legacy.example/' });
    const rejected = run({ CHAFF_SWIFT_WALLET_URL: 'http://wallet.example' });
    assert.equal(rejected.status, 1);
    assert.match(rejected.stderr, /trusted HTTPS/);
    assert.deepEqual(await snapshot(), configured);
  });
  await t.test('embeds the configured public admission pin', async () => {
    await mkdir(path.join(fixture, 'src/shared'));
    for (const file of ['encoding.js', 'errors.js']) {
      await copyFile(new URL('src/shared/' + file, root), path.join(fixture, 'src/shared', file));
    }
    const publicPin = encode('OperatorPin', { installationId: new Uint8Array(32).fill(4),
      publicKey: new Uint8Array(2592).fill(5) });
    const pinPath = path.join(fixture, 'fixture.pin');
    await writeFile(pinPath, publicPin);
    const result = run({ CHAFF_ADMISSION_PIN_FILE: pinPath });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(await readFile(path.join(output, 'operator-pin.bin')), Buffer.from(publicPin));
  });
});
