import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { setTimeout as wait } from 'node:timers/promises';
import test from 'node:test';
import { open, seal, signRecord, verifyRecord } from '../../src/client/crypto.js';
import { migrate } from '../../src/client/migration.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { fixture, hash, sign, storageHeadroom } from '../helpers/service.js';
import { deliverySet, offer } from '../helpers/reset.js';

test('T09 frozen source and durable readback reject corruption and preserve signed records and dummies', {
  timeout: 20000, skip: storageHeadroom() ? false : 'Test volume is below the required 25% free space',
}, async (t) => {
  const server = await fixture(t);
  const { alice, bob, ok, post, rejected } = server;
  const epoch = await server.publish();
  const conversationId = epoch.conversationId;
  const query = { conversationId };
  const signatures = [];
  for (const kind of [1, 2]) {
    const messageId = randomBytes(32);
    const body = { version: 1, kind, conversationId, messageId, authorAccountId: alice.device.accountId,
      authorDeviceId: alice.device.deviceId, createdMs: 1n, text: kind === 1 ? 'Durable signed record' : '', attachments: [] };
    const record = signRecord(body, alice.keys.signSecret);
    const encoded = encode('Signed', record);
    signatures.push(encoded);
    const cell = new Uint8Array(16384);
    new DataView(cell.buffer).setUint32(0, encoded.length);
    cell.set(encoded, 4);
    const context = { conversationId, epoch: 1, archiveId: epoch.archiveId, senderDeviceId: alice.device.deviceId,
      messageId, objectId: messageId, chunkIndex: 0, chunkCount: 1, purpose: 1 };
    const object = seal(epoch.root, context, cell);
    const { hash: stored } = ok(await post(alice, 'put', { scope: epoch.scope, object }));
    const ref = { objectId: messageId, purpose: 1, chunkIndex: 0, chunkCount: 1, hash: stored, length: encode('Envelope', object).length };
    ok(await post(alice, 'append', { ...query, epoch: 1, archiveId: epoch.archiveId, refs: [ref] }));
  }
  const before = ok(await post(alice, 'reset/status', query)).status;
  const request = offer({ ...epoch, manifest: before.manifest }, alice, bob, 3);
  const { t: transition } = request;
  assert.equal(ok(await post(alice, 'reset/request', request.input)).state, 3);
  rejected(await post(bob, 'list', { ...query, epoch: 1, after: 0n }), 423, 'LOCKED');
  const replacement = randomBytes(32);
  const set = deliverySet(transition, 3, replacement, alice, [alice, bob]);
  let corrupt = true;
  let readback = false;
  const call = async (op, request) => ok(await post(alice, op, request));
  const io = {
    sourceArchiveId: epoch.archiveId, deviceId: alice.device.deviceId,
    list: (target, after) => {
      if (target === 2) readback = true;
      return call('recovery/list', { t: transition, target, after });
    },
    get: async (scope, hash) => {
      const { object } = await call('recovery/get', { scope, hash });
      if (corrupt && readback && scope.target === 2) object.ciphertext[0] ^= 1;
      return object;
    },
    lookup: (context) => call('recovery/lookup', { t: transition, context }),
    put: (scope, object) => call('put', { scope, object }),
    row: (row) => call('recovery/row', { t: transition, row }),
    verifyAuthor: (_row, record) => assert.ok(verifyRecord(record, alice.device.signPk)),
    deliver: async () => {
      const received = await call('recovery/deliver', { t: transition, deliveries: set.deliveries });
      assert.deepEqual(received.setHash, Uint8Array.from(set.digest));
      const { deliveries } = await call('recovery/deliveries', { t: transition });
      assert.deepEqual(deliveries, set.deliveries);
      return received.setHash;
    },
    ready: async (result, envelopeSet) => {
      const claim = { t: transition, manifest: result.digest, envelopeSet, objectCount: result.objects,
        byteCount: result.bytes, issuer: alice.device.deviceId, readyMac: new Uint8Array() };
      const { attestation } = await call('recovery/admission', { t: transition });
      const ready = { claim, admissionDigest: hash(attestation) };
      return { ready, signature: sign('ReadyV2', ready, alice) };
    },
  };
  await assert.rejects(migrate(transition, epoch.root, replacement, new AbortController().signal, io), { code: 'VERIFY' });
  assert.equal(ok(await post(bob, 'reset/status', query)).status.state, 3);
  corrupt = false;
  const result = await migrate(transition, epoch.root, replacement, new AbortController().signal, io);
  assert.equal(ok(await post(alice, 'recovery/ready', {
    t: transition, claim: encode('ReadyV2', result.ready), sig: result.verificationSignature,
  })).state, 3);
  let observed;
  for (let count = 0; count < 20; count++) {
    observed = ok(await post(bob, 'reset/status', query)).status;
    if (observed.epoch === 2) break;
    await wait(250);
  }
  assert.equal(observed?.epoch, 2);
  const read = ok(await post(bob, 'list', { ...query, epoch: 2, after: 0n }));
  assert.equal(read.rows.length, 2);
  for (const [index, row] of read.rows.entries()) {
    const scope = { ...epoch.scope, epoch: 2, archiveId: transition.archiveId };
    const { object } = ok(await post(bob, 'get', { scope, hash: row.refs[0].hash }));
    assert.throws(() => open(epoch.root, object), { code: 'VERIFY' });
    const plaintext = open(replacement, object);
    const length = new DataView(plaintext.buffer, plaintext.byteOffset).getUint32(0);
    assert.deepEqual(plaintext.subarray(4, length + 4), signatures[index]);
    assert.equal(decode('Signed', signatures[index]).body.kind, index + 1);
  }
  const countRetired = () => server.inspect((db) =>
    db.prepare('SELECT count(*) AS n FROM objects WHERE archiveId=?').get(epoch.archiveId).n
    + db.prepare('SELECT count(*) AS n FROM deliveries WHERE archiveId=?').get(epoch.archiveId).n);
  for (let count = 0; count < 16 && countRetired(); count++) await wait(250);
  assert.equal(countRetired(), 0);
  assert.equal(server.inspect((db) => db.prepare('SELECT count(*) AS n FROM rows WHERE archiveId=?').get(epoch.archiveId).n), 2);
  await server.stop();
  await server.start();
  assert.equal(ok(await post(bob, 'list', { ...query, epoch: 2, after: 0n })).rows.length, 2);
});
