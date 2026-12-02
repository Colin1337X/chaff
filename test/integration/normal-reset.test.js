import assert from 'node:assert/strict';
import test from 'node:test';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { confirm, deriveNormalRoot } from '../../src/client/crypto.js';
import { encode } from '../../src/shared/encoding.js';
import { fixture, hash, sign } from '../helpers/service.js';
import { offer } from '../helpers/reset.js';

function signedAnswer(reset, ephemeral, issuer, accept = 1) {
  const answer = { offerHash: hash(reset.input.offer), issuer: issuer.device.deviceId, accept,
    kemCt: new Uint8Array(), acceptMac: new Uint8Array() };
  if (accept) {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(ephemeral.publicKey);
    const transcript = encode('Transcript', { offer: reset.offer, answerDevice: issuer.device.deviceId, kemCt: cipherText });
    const root = deriveNormalRoot(sharedSecret, transcript);
    const payload = encode('ConfirmInput', { label: 'accept', transcriptHash: hash(transcript), data: new Uint8Array() });
    answer.kemCt = cipherText;
    answer.acceptMac = confirm(root, transcript, payload);
  }
  return { accept: encode('Answer', answer), sig: sign('Answer', answer, issuer) };
}

test('T07 a signed normal answer freezes the exact accepted source and survives restart', { timeout: 15000 }, async (t) => {
  const f = await fixture(t);
  const { alice, bob, other, post, ok, rejected } = f;
  const convo = await f.publish();
  const ephemeral = ml_kem1024.keygen();
  const reset = offer(convo, alice, bob, 2, ephemeral.publicKey);
  assert.equal(ok(await post(alice, 'reset/request', reset.input)).state, 1);
  const query = { conversationId: convo.conversationId };
  assert.equal(ok(await post(bob, 'reset/status', query)).status.entries.length, 1);
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(ephemeral.publicKey);
  const transcript = encode('Transcript', { offer: reset.offer, answerDevice: bob.device.deviceId, kemCt: cipherText });
  const root = deriveNormalRoot(sharedSecret, transcript);
  const payload = encode('ConfirmInput', { label: 'accept', transcriptHash: hash(transcript), data: new Uint8Array() });
  const accepted = {
    offerHash: hash(reset.input.offer), issuer: bob.device.deviceId, accept: 1,
    kemCt: cipherText, acceptMac: confirm(root, transcript, payload),
  };
  const from = (issuer) => ({ accept: encode('Answer', { ...accepted, issuer: issuer.device.deviceId }),
    sig: sign('Answer', { ...accepted, issuer: issuer.device.deviceId }, issuer) });
  rejected(await post(other, 'reset/accept', from(other)), 409, 'STALE');
  assert.equal(ok(await post(bob, 'reset/accept', from(bob))).state, 2);
  const oldKeys = { ...query, epoch: 1 };
  rejected(await post(bob, 'keys', oldKeys), 423, 'LOCKED');
  rejected(await post(bob, 'recovery/source-key', { t: reset.t }), 403, 'DENIED');
  assert.ok(ok(await post(alice, 'recovery/source-key', { t: reset.t })).delivery.length > 0);
  assert.deepEqual(deriveNormalRoot(ml_kem1024.decapsulate(cipherText, ephemeral.secretKey), transcript), root);
  await f.stop();
  await f.start();
  const after = ok(await post(alice, 'reset/status', query)).status;
  assert.equal(after.state, 2);
  assert.equal(after.generation, 1);
  assert.deepEqual(after.entries[0].answer, encode('Answer', accepted));
  rejected(await post(alice, 'list', { ...oldKeys, after: 0n }), 423, 'LOCKED');
  const emergency = offer(convo, bob, alice, 3);
  assert.equal(ok(await post(bob, 'reset/request', emergency.input)).state, 3);
  rejected(await post(alice, 'recovery/source-key', { t: reset.t }), 403, 'DENIED');
  const afterEmergency = ok(await post(alice, 'reset/status', query)).status;
  assert.equal(afterEmergency.state, 3);
  assert.equal(afterEmergency.generation, 2);
});

test('T07 a stalled normal replacement requires a fresh signed offer and peer acceptance', { timeout: 20000 }, async (t) => {
  const f = await fixture(t);
  const { alice, bob, post, ok, rejected } = f;
  const source = await f.publish();
  const query = { conversationId: source.conversationId };
  const initialKey = ml_kem1024.keygen();
  const initial = offer(source, alice, bob, 2, initialKey.publicKey);
  ok(await post(alice, 'reset/request', initial.input));
  ok(await post(bob, 'reset/accept', signedAnswer(initial, initialKey, bob)));

  await f.stop();
  f.inspect((db) => db.prepare('UPDATE candidates SET leaseExpiry=? WHERE resetId=?')
    .run(Date.now() - 61_000, initial.t.resetId), f.dbPath, false);
  await f.start();
  assert.equal(ok(await post(alice, 'reset/status', query)).status.state, 4);
  const newKey = ml_kem1024.keygen();
  const replacement = offer(source, alice, bob, 2, newKey.publicKey);
  const wrongAccount = offer(source, bob, alice, 2, newKey.publicKey);
  rejected(await post(bob, 'reset/request', wrongAccount.input), 403, 'DENIED');
  assert.equal(ok(await post(alice, 'reset/request', replacement.input)).state, 4);
  const pending = ok(await post(bob, 'reset/status', query)).status;
  assert.equal(pending.state, 4);
  assert.equal(pending.entries.length, 1);
  assert.deepEqual(pending.entries[0].offer.t.resetId, Uint8Array.from(replacement.t.resetId));
  rejected(await post(bob, 'keys', { ...query, epoch: 1 }), 423, 'LOCKED');
  rejected(await post(alice, 'recovery/source-key', { t: replacement.t }), 423, 'LOCKED');
  assert.equal(ok(await post(bob, 'reset/accept', signedAnswer(replacement, newKey, bob))).state, 2);
  const current = ok(await post(alice, 'reset/status', query)).status;
  assert.equal(current.generation, 2);
  assert.deepEqual(current.archiveId, Uint8Array.from(source.archiveId));
  rejected(await post(alice, 'recovery/source-key', { t: initial.t }), 403, 'DENIED');
  assert.ok(ok(await post(alice, 'recovery/source-key', { t: replacement.t })).delivery.length);
  rejected(await post(bob, 'list', { ...query, epoch: 1, after: 0n }), 423, 'LOCKED');
});
