import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { open, verifyRecord } from '../../src/client/crypto.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { fixture, hash, storageHeadroom } from '../helpers/service.js';
import { preparedMessage } from '../helpers/message.js';

test('T06 staged cells and attachments publish atomically under their original author', {
  timeout: 20000, skip: storageHeadroom() ? false : 'Test volume is below the required 25% free space',
}, async (t) => {
  const server = await fixture(t);
  const convo = await server.publish();
  const { alice, bob, other, post, ok, rejected, command } = server;
  const packet = preparedMessage(convo, alice, { attachment: true });
  const get = (ref) => ({ scope: convo.scope, hash: ref.hash });
  rejected(await post(bob, 'put', { scope: convo.scope, object: packet.envelopes[0] }), 400, 'INVALID');
  for (const [index, object] of packet.envelopes.entries()) {
    const staged = ok(await post(alice, 'put', { scope: convo.scope, object }));
    assert.deepEqual(staged.hash, Uint8Array.from(packet.refs[index].hash));
  }
  rejected(await post(alice, 'get', get(packet.refs[0])), 404, 'ABSENT');
  rejected(await post(other, 'get', get(packet.refs[0])), 403, 'DENIED');
  rejected(await post(bob, 'append', packet.append), 400, 'INVALID');
  const corruptRef = { ...packet.refs[2], hash: randomBytes(64) };
  rejected(await post(alice, 'append', { ...packet.append, refs: [...packet.refs.slice(0, 2), corruptRef] }), 400, 'INVALID');
  assert.deepEqual(ok(await post(bob, 'list', { conversationId: convo.conversationId, epoch: 1, after: 0n })).rows, []);
  const swappedNonce = { ...packet.envelopes[0], nonce: randomBytes(12) };
  rejected(await post(alice, 'put', { scope: convo.scope, object: swappedNonce }), 409, 'CONFLICT');
  const wire = command(alice, 'append', packet.append);
  const accepted = await Promise.all([post(alice, 'append', undefined, { wire }), post(alice, 'append', undefined, { wire })]);
  assert.ok(accepted.every(({ status, data }) => status === 200 && data.seq === 1n));
  assert.deepEqual(accepted[0].data, accepted[1].data);
  rejected(await post(alice, 'append', packet.append), 409, 'CONFLICT');
  const { rows } = ok(await post(bob, 'list', { conversationId: convo.conversationId, epoch: 1, after: 0n }));
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].originalDevice, Uint8Array.from(alice.device.deviceId));
  const head = hash(encode('ArchiveEnd', {
    chain: hash(encode('ArchiveStep', { prior: convo.chain, row: rows[0] })),
    rows: 1n, objects: 3n, bytes: BigInt(packet.refs.reduce((total, ref) => total + ref.length, 0)),
  }));
  assert.deepEqual(accepted[0].data.head, Uint8Array.from(head));
  const message = open(convo.root, ok(await post(bob, 'get', get(packet.refs[0]))).object);
  const length = new DataView(message.buffer, message.byteOffset).getUint32(0);
  const record = decode('Signed', message.subarray(4, length + 4));
  assert.equal(verifyRecord(record, alice.device.signPk), true);
  assert.equal(verifyRecord(record, bob.device.signPk), false);
  assert.equal(record.body.text, packet.body.text);
  for (const [i, slice] of packet.slices.entries()) {
    const opened = open(convo.root, ok(await post(bob, 'get', get(packet.refs[i + 1]))).object);
    assert.deepEqual(opened, Uint8Array.from(slice));
  }
  const status = { conversationId: convo.conversationId, epoch: 1, messageId: packet.body.messageId };
  assert.equal(ok(await post(alice, 'append/status', status)).present, 1);
  assert.equal(ok(await post(bob, 'append/status', status)).present, 0);
  await server.stop();
  await server.start();
  const current = ok(await post(bob, 'reset/status', { conversationId: convo.conversationId })).status;
  assert.deepEqual(current.manifest, Uint8Array.from(head));
});
