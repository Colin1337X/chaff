import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, mkdir, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { decode } from '../../src/shared/encoding.js';
import { listenTestService } from '../helpers/service.js';

const entry = (path) => fileURLToPath(new URL('../../' + path, import.meta.url));

test('operator provisioning creates a matching pin once and the service starts and stops against an initialized pair',
  { timeout: 30_000 }, async (t) => {
    const directory = await mkdtemp(join(process.env.CHAFF_TEST_DB_ROOT ?? tmpdir(), 'chaff-entrypoint-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const operator = join(directory, 'operator');
    await mkdir(operator, { mode: 0o700 });
    const env = { ...process.env, CHAFF_ORIGIN: 'https://localhost', CHAFF_RP_ID: 'localhost',
      CHAFF_DB_PATH: join(directory, 'app.db'), CHAFF_GUARD_PATH: join(directory, 'guard.db'),
      CHAFF_CSRF_KEY: randomBytes(32).toString('base64url'), CHAFF_ADMISSION_SEED_FILE: '', CHAFF_ADMISSION_PIN_FILE: '' };
    const run = (path, args = [], overrides = {}) => spawnSync(process.execPath, [entry(path), ...args], {
      env: { ...env, ...overrides }, encoding: 'utf8', timeout: 10_000, windowsHide: true,
    });
    const initialize = run('scripts/migrate.mjs', ['--init']);
    assert.equal(initialize.status, 0, initialize.stderr);
    const previous = new DatabaseSync(env.CHAFF_DB_PATH);
    try {
      previous.exec(`DROP TABLE admissions;
        DROP TABLE admission_operator;
        DELETE FROM schema_version WHERE version=3;
        PRAGMA user_version=2`);
    } finally { previous.close(); }
    const upgrade = run('scripts/migrate.mjs');
    assert.equal(upgrade.status, 0, upgrade.stderr);
    const current = new DatabaseSync(env.CHAFF_DB_PATH, { readOnly: true });
    try {
      assert.equal(current.prepare('PRAGMA user_version').get().user_version, 3);
      assert.equal(current.prepare('SELECT count(*) AS n FROM admission_operator').get().n, 0);
    } finally { current.close(); }
    const missing = run('scripts/admission-key.mjs');
    assert.equal(missing.status, 1, missing.stderr);
    assert.match(missing.stderr, /\(INVALID\)/);
    const created = run('scripts/admission-key.mjs', [operator]);
    assert.equal(created.status, 0, created.stderr);
    const pinPath = join(operator, 'operator.pin');
    const pin = await readFile(pinPath);
    const seed = await readFile(join(operator, 'operator.seed'));
    const keys = ml_dsa87.keygen(seed);
    try {
      assert.deepEqual(decode('OperatorPin', pin).publicKey, keys.publicKey);
    } finally {
      seed.fill(0);
      keys.secretKey.fill(0);
    }
    const repeat = run('scripts/admission-key.mjs', [operator]);
    assert.equal(repeat.status, 1, repeat.stderr);
    assert.match(repeat.stderr, /\(CONFLICT\)/);
    assert.deepEqual(await readFile(pinPath), pin);

    const invalid = run('src/server/main.js', [], { CHAFF_CSRF_KEY: '' });
    assert.equal(invalid.status, 1, invalid.stderr);
    assert.match(invalid.stderr, /Chaff startup failed \(INVALID\)/);
    const invalidOrigin = run('src/server/main.js', [], { CHAFF_ORIGIN: 'not a URL' });
    assert.equal(invalidOrigin.status, 1, invalidOrigin.stderr);
    assert.match(invalidOrigin.stderr, /Chaff startup failed \(INVALID\)/);
    const reserved = createServer();
    const port = await listenTestService(reserved);
    const released = once(reserved, 'close');
    reserved.close();
    await released;
    const child = spawn(process.execPath, [entry('src/server/main.js')], {
      env: { ...env, CHAFF_PORT: String(port) }, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    });
    const exited = once(child, 'exit');
    try {
      const ready = await Promise.race([once(child.stdout, 'data', { signal: AbortSignal.timeout(10_000) })
        .then(([data]) => data.toString()), exited.then(([code]) => String(code))]);
      assert.match(ready, /Chaff accounts API listening on loopback/);
      const response = await fetch(`http://127.0.0.1:${port}/v1/bootstrap`);
      assert.equal(response.status, 200);
      assert.ok((await response.arrayBuffer()).byteLength > 0);
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
      const status = await exited;
      if (process.platform !== 'win32') assert.deepEqual(status, [0, null]);
    }
  });
