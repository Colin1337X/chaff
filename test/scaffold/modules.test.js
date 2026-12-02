import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import { ChaffError } from '../../src/shared/errors.js';
import { request } from '../../src/client/api.js';

const coreModulePaths = [
  '../../src/shared/encoding.js',
  '../../src/shared/errors.js',
  '../../src/client/crypto.js',
  '../../src/client/vault.js',
  '../../src/client/identity.js',
  '../../src/server/passwords.js',
  '../../src/server/auth.js',
  '../../src/server/db.js',
  '../../src/server/http.js',
  '../../src/server/devices.js',
  '../../src/server/messages.js',
  '../../src/server/ws.js',
  '../../src/server/resets.js',
  '../../src/server/archive.js',
  '../../src/client/migration.js',
  '../../src/client/cover.js',
];
const modulePaths = coreModulePaths;

const expectedExports = {
  '../../src/shared/encoding.js': ['encode', 'decode'],
  '../../src/shared/errors.js': ['ChaffError', 'toPublicError'],
  '../../src/client/crypto.js': ['generateDeviceKeys', 'signRecord', 'verifyRecord', 'seal', 'open', 'wrapRoot', 'unwrapRoot', 'deriveNormalRoot', 'confirm'],
  '../../src/client/vault.js': ['createVault', 'unlockVault', 'lockVault'],
  '../../src/client/identity.js': ['verifyMembership', 'fingerprint'],
  '../../src/client/migration.js': ['migrate'],
  '../../src/client/cover.js': ['coverBudget', 'startCover', 'uniform'],
  '../../src/server/passwords.js': ['hashPassword', 'verifyPassword'],
  '../../src/server/auth.js': ['authenticate', 'handleAuth'],
  '../../src/server/db.js': ['callDb', 'closeDb'],
  '../../src/server/devices.js': ['enroll', 'welcome', 'revoke'],
  '../../src/server/messages.js': ['append', 'read'],
  '../../src/server/resets.js': ['requestReset', 'acceptReset', 'markReady', 'chooseWinner'],
  '../../src/server/archive.js': ['putObject', 'getRecoveryObject', 'commitCandidate', 'reconcile'],
  '../../src/server/http.js': ['createServer'],
  '../../src/server/ws.js': ['attachWebSocket', 'invalidateConversation'],
};

const entryModules = [
  '../../src/client/crypto-worker.js',
  '../../src/server/db-worker.js',
  '../../src/server/main.js',
];

test('modules expose the contracted entry points', async () => {
  for (const path of modulePaths) {
    const module = await import(path);
    assert.deepEqual(Object.keys(module).sort(), [...expectedExports[path]].sort(), path);
  }
});

test('the browser transport rejects route traversal before fetching', async () => {
  await assert.rejects(request('../bootstrap', new Uint8Array()), {
    constructor: ChaffError,
    code: 'INVALID',
  });
});

test('entry files are inert in Node imports and add no process listeners', async () => {
  const before = EventEmitter.defaultMaxListeners;
  const processListeners = Object.fromEntries(process.eventNames().map((name) => [String(name), process.listenerCount(name)]));
  for (let pass = 0; pass < 3; pass += 1) {
    await Promise.all([...modulePaths, ...entryModules].map((path) => import(path)));
  }
  assert.equal(EventEmitter.defaultMaxListeners, before);
  for (const [name, count] of Object.entries(processListeners)) {
    assert.equal(process.listenerCount(name), count, `process listener ${name}`);
  }
  for (const path of entryModules) assert.deepEqual(Object.keys(await import(path)), [], path);
});

for (const id of ['T11', 'T13', 'T16']) {
  test.todo(`${id} full release-matrix evidence remains open`);
}
