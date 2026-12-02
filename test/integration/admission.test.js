import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import test from 'node:test';
import { createServer } from '../../src/server/http.js';
import { encode } from '../../src/shared/encoding.js';
import { fixture, origin } from '../helpers/service.js';

test('D18 startup binds the configured operator to the installation and rejects missing or substituted keys', async (t) => {
  const f = await fixture(t);
  await f.stop();
  const { pin, pinFile, seedFile } = f.operator;
  const config = { origin, rpId: 'localhost', dbPath: f.dbPath, port: 8787 };
  const savedSeed = await readFile(seedFile);
  try {
    delete process.env.CHAFF_ADMISSION_SEED_FILE;
    await assert.rejects(createServer(config), { code: 'UNAVAILABLE' });
    process.env.CHAFF_ADMISSION_SEED_FILE = seedFile;
    await writeFile(pinFile, encode('OperatorPin', { ...pin, installationId: randomBytes(32) }));
    await assert.rejects(createServer(config), { code: 'VERIFY' });
    await writeFile(pinFile, encode('OperatorPin', pin));
    await writeFile(seedFile, randomBytes(32));
    await assert.rejects(createServer(config), { code: 'VERIFY' });
  } finally {
    process.env.CHAFF_ADMISSION_SEED_FILE = seedFile;
    await writeFile(pinFile, encode('OperatorPin', pin));
    await writeFile(seedFile, savedSeed);
    savedSeed.fill(0);
  }
  await f.start();
  assert.deepEqual(f.ok(await f.post(f.alice, 'conversations', {})).entries, []);
});
