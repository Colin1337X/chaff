import assert from 'node:assert/strict';
import { argon2Sync } from 'node:crypto';
import test from 'node:test';
import { hashPassword, verifyPassword } from '../../src/server/passwords.js';
import { decode } from '../../src/shared/encoding.js';
import { ChaffError } from '../../src/shared/errors.js';

test('T04 Argon2id matches RFC 9106 section 5.3 with secret and associated data', () => {
  const result = argon2Sync('argon2id', {
    message: Buffer.alloc(32, 1), nonce: Buffer.alloc(16, 2), secret: Buffer.alloc(8, 3),
    associatedData: Buffer.alloc(12, 4), memory: 32, passes: 3, parallelism: 4, tagLength: 32,
  });
  assert.equal(result.toString('hex'), '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659');
});

test('T04 fixed production profile preserves exact Unicode and uses fresh salts', async () => {
  const password = '  강물 e\u0301 🔑 secret  ';
  const stored = await hashPassword(password);
  const { profile, salt, tag } = decode('Password', stored);
  assert.equal(profile, 1);
  assert.equal(salt.length, 16);
  assert.equal(tag.length, 32);
  assert.deepEqual(tag, Uint8Array.from(argon2Sync('argon2id', {
    message: Buffer.from(password, 'utf8'), nonce: salt, memory: 65536, passes: 3, parallelism: 1, tagLength: 32,
  })));
  assert.notDeepEqual(salt, decode('Password', await hashPassword(password)).salt);
  assert.equal(await verifyPassword(password, stored), true);
  assert.equal(await verifyPassword(password.trim(), stored), false);
  assert.equal(await verifyPassword(password.normalize('NFC'), stored), false);
  const large = '🔑'.repeat(128);
  assert.equal(await verifyPassword(large, await hashPassword(large)), true);
});

test('T04 malformed secrets and unsupported stored profiles fail before hashing', async () => {
  const invalid = { constructor: ChaffError, code: 'INVALID' };
  for (const password of [undefined, 'too short', 'a'.repeat(129), '01234567890\uD800', '🔑'.repeat(129)]) {
    await assert.rejects(hashPassword(password), invalid);
  }
  const stored = await hashPassword('synthetic-only password');
  const alternate = stored.slice();
  alternate[13] = 2;
  await assert.rejects(verifyPassword('synthetic-only password', alternate), invalid);
  await assert.rejects(verifyPassword('synthetic-only password', stored.subarray(1)), invalid);
});

test('T04 Argon2 admission accepts two active jobs and eight queued jobs', async () => {
  const results = await Promise.allSettled(Array.from({ length: 12 }, (_, index) => hashPassword('synthetic-only password ' + index)));
  assert.ok(results.slice(0, 10).every((result) => result.status === 'fulfilled'));
  for (const { status, reason } of results.slice(10)) {
    assert.equal(status, 'rejected');
    assert.ok(reason instanceof ChaffError);
    assert.equal(reason.code, 'BUSY');
  }
  assert.equal(decode('Password', await hashPassword('synthetic-only password')).profile, 1);
});
