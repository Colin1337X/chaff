import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { setTimeout as wait } from 'node:timers/promises';
import test from 'node:test';
import { unwrapRoot } from '../../src/client/crypto.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { fixture, hash } from '../helpers/service.js';
import { deliverySet, offer, submitReady } from '../helpers/reset.js';

test('T08/T12 complete ready candidates elect exactly one durable winner', { timeout: 20000 }, async (t) => {
  const f = await fixture(t);
  const { alice, bob, post, ok, rejected } = f;
  const convo = await f.publish();
  const first = offer(convo, alice, bob, 3);
  const second = offer(convo, bob, alice, 3);
  assert.equal(ok(await post(alice, 'reset/request', first.input)).state, 3);
  assert.equal(ok(await post(bob, 'reset/request', second.input)).state, 3);
  const ready = [];
  for (const [i, reset] of [first, second].entries()) {
    const owner = [alice, bob][i];
    const root = randomBytes(32);
    const set = deliverySet(reset.t, 3, root, owner, [alice, bob]);
    const chain = hash(encode('EmptyArchive', { conversationId: convo.conversationId, epoch: 2, archiveId: reset.t.archiveId }));
    const digest = hash(encode('ArchiveEnd', { chain, rows: 0n, objects: 0n, bytes: 0n }));
    rejected(await post(owner, 'recovery/deliver', { t: reset.t, deliveries: set.deliveries.slice(0, 1) }), 400, 'INVALID');
    ok(await post(owner, 'recovery/deliver', { t: reset.t, deliveries: set.deliveries }));
    const { attestation } = ok(await post(owner, 'recovery/admission', { t: reset.t }));
    rejected(await post(owner, 'recovery/ready', submitReady(reset.t, digest, set.digest, owner, randomBytes(64))), 400, 'INVALID');
    rejected(await post(owner, 'recovery/ready', submitReady(reset.t, randomBytes(64), set.digest, owner, attestation)), 400, 'INVALID');
    ready.push({ owner, reset, root, input: submitReady(reset.t, digest, set.digest, owner, attestation) });
  }
  for (const candidate of ready) assert.equal(ok(await post(candidate.owner, 'recovery/ready', candidate.input)).state, 3);
  const query = { conversationId: convo.conversationId };
  const pending = ok(await post(alice, 'reset/status', query)).status;
  assert.equal(pending.state, 3);
  assert.ok(pending.cutoffMs > 0n);
  await f.stop();
  await wait(Math.max(0, Number(pending.cutoffMs) - Date.now() + 50));
  await f.start();
  const committed = ok(await post(alice, 'reset/status', query)).status;
  assert.equal(committed.state, 1);
  assert.equal(committed.epoch, 2);
  const proof = decode('Proof', committed.receipt);
  const { ready: { claim: winner } } = decode('ReceiptV2', proof.receipt);
  const selected = ready.find((candidate) => Buffer.from(candidate.reset.t.resetId).equals(winner.t.resetId));
  for (const actor of [alice, bob]) {
    rejected(await post(actor, 'keys', { ...query, epoch: 1 }), 409, 'STALE');
    const keys = ok(await post(actor, 'keys', { ...query, epoch: 2 }));
    assert.deepEqual(keys.receipt, committed.receipt);
    assert.deepEqual(unwrapRoot(keys.delivery, actor.keys.kemSecret, selected.owner.device.signPk, selected.reset.t),
      Uint8Array.from(selected.root));
  }
  assert.equal(f.inspect((db) => db.prepare('SELECT count(*) AS n FROM decisions WHERE destinationEpoch=2').get().n), 1);
  assert.equal(f.inspect((db) => db.prepare('SELECT counter FROM guarded_state').get().counter, f.guardPath), 3);
});

test('T08/T12 an expired emergency candidate can resume or replace once while the source stays frozen', { timeout: 25000 }, async (t) => {
  const f = await fixture(t);
  const { alice, bob, post, ok, rejected } = f;
  const source = await f.publish();
  const reset = offer(source, alice, bob, 3);
  const competing = offer(source, bob, alice, 3);
  const query = { conversationId: source.conversationId };
  const lease = { ...query, resetId: reset.t.resetId };
  assert.equal(ok(await post(alice, 'reset/request', reset.input)).state, 3);
  assert.equal(ok(await post(bob, 'reset/request', competing.input)).state, 3);
  const { deliveries } = deliverySet(reset.t, 3, randomBytes(32), alice, [alice, bob]);
  const wire = f.command(alice, 'recovery/deliver', { t: reset.t, deliveries });
  ok(await post(alice, 'recovery/deliver', undefined, { wire }));

  async function expire(t, elapsed) {
    await f.stop();
    f.inspect((db) => db.prepare('UPDATE candidates SET leaseExpiry=? WHERE resetId=?')
      .run(Date.now() - elapsed, t.resetId), f.dbPath, false);
    await f.start();
  }
  await expire(reset.t, 1000);
  const duringCooldown = offer(source, alice, bob, 3);
  rejected(await post(alice, 'reset/request', duringCooldown.input), 429, 'BUSY');
  rejected(await post(alice, 'recovery/deliver', undefined, { wire }), 409, 'STALE');
  rejected(await post(bob, 'recovery/resume', lease), 409, 'STALE');
  assert.equal(ok(await post(alice, 'recovery/resume', lease)).status.state, 3);
  ok(await post(alice, 'recovery/deliver', undefined, { wire }));
  assert.ok(ok(await post(bob, 'recovery/source-key', { t: competing.t })).delivery.length);

  await expire(reset.t, 61_000);
  const replacement = offer(source, alice, bob, 3);
  assert.equal(ok(await post(alice, 'reset/request', replacement.input)).state, 3);
  rejected(await post(alice, 'recovery/source-key', { t: reset.t }), 409, 'STALE');
  rejected(await post(alice, 'recovery/deliver', undefined, { wire }), 409, 'STALE');
  rejected(await post(alice, 'recovery/resume', lease), 409, 'STALE');
  assert.ok(ok(await post(alice, 'recovery/source-key', { t: replacement.t })).delivery.length);
  assert.ok(ok(await post(bob, 'recovery/source-key', { t: competing.t })).delivery.length);
  assert.equal(f.inspect((db) => db.prepare('SELECT state FROM archives WHERE archiveId=?').get(reset.t.archiveId).state), 4);

  await expire(replacement.t, 61_000);
  const excess = offer(source, alice, bob, 3);
  rejected(await post(alice, 'reset/request', excess.input), 413, 'LIMIT');
  rejected(await post(bob, 'list', { ...query, epoch: 1, after: 0n }), 423, 'LOCKED');
  assert.equal(f.inspect((db) => db.prepare('SELECT state FROM archives WHERE archiveId=?').get(source.archiveId).state), 2);
});
