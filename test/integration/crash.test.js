import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { chmod, copyFile, mkdtemp, readdir, readFile, rm, stat } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { privateOutputDirectory } from '../../scripts/migrate.mjs';
import { closeDb } from '../../src/server/db.js';
import { createServer } from '../../src/server/http.js';
import { open, seal, unwrapRoot } from '../../src/client/crypto.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { fixture, hash, listenTestService, origin, storageHeadroom } from '../helpers/service.js';
import { preparedMessage } from '../helpers/message.js';
import { deliverySet, offer, submitReady } from '../helpers/reset.js';
import { spawnService, startChild } from '../helpers/crash-service.js';

test('T10/T11 a quarantined stale app backup cannot start against the current guard', async (t) => {
  const f = await fixture(t);
  const { conversationId, ...published } = await f.publish();
  const restore = join(dirname(f.dbPath), basename(f.dbPath, '.db') + '-restore-probe.db');
  f.inspect((db) => db.prepare('VACUUM INTO ?').run(restore), f.dbPath, false);
  if (process.platform !== 'win32') await chmod(restore, 0o600);

  const query = { conversationId };
  assert.equal(f.ok(await f.post(f.alice, 'reset/status', query)).status.state, 1);
  const emergency = offer({ conversationId, ...published }, f.alice, f.bob, 3);
  assert.equal(f.ok(await f.post(f.alice, 'reset/request', emergency.input)).state, 3);
  await f.stop();

  const state = (path) => f.inspect((db) => db.prepare('SELECT counter, lastOpDigest FROM guarded_state').get(), path);
  const stale = state(restore);
  const current = state(f.guardPath);
  assert.equal(current.counter, stale.counter + 1);
  await assert.rejects(createServer({ origin, rpId: 'localhost', dbPath: restore, port: 8787 }), { code: 'UNAVAILABLE' });
  assert.deepEqual(state(restore), stale);
  assert.deepEqual(state(f.guardPath), current);
  await f.start();
  assert.notEqual(f.ok(await f.post(f.bob, 'reset/status', query)).status.state, 1);
  f.rejected(await f.post(f.bob, 'list', { conversationId, epoch: 1, after: 0n }), 423, 'LOCKED');
});

test('T10 abrupt service exit after an acknowledged freeze preserves the lock', { timeout: 20_000 }, async (t) => {
  const f = await fixture(t);
  const conversation = await f.publish();
  await f.stop();
  const { child, done, address } = await startChild(t, f.dbPath);
  const input = offer(conversation, f.alice, f.bob, 3).input;
  assert.equal(f.ok(await f.post(f.alice, 'reset/request', input, { address })).state, 3);
  const query = { conversationId: conversation.conversationId };
  assert.equal(f.ok(await f.post(f.bob, 'reset/status', query, { address })).status.state, 3);
  assert.equal(child.kill('SIGKILL'), true);
  const [, signal] = await done;
  assert.equal(signal, 'SIGKILL');
  await f.start();
  assert.equal(f.ok(await f.post(f.bob, 'reset/status', query)).status.state, 3);
  f.rejected(await f.post(f.bob, 'list', { ...query, epoch: 1, after: 0n }), 423, 'LOCKED');
});

test('T10 interruption at each guarded freeze commit boundary preserves the expected startup gate', {
  timeout: 45_000,
}, async (t) => {
  const hook = new URL('../helpers/guard-crash-hook.js', import.meta.url).href;
  for (const point of ['before-guard', 'after-guard', 'before-app', 'after-app']) {
    await t.test(point, async (t) => {
      const f = await fixture(t);
      const published = await f.publish();
      const query = { conversationId: published.conversationId };
      const ledger = (path) => f.inspect((db) => db.prepare('SELECT counter,lastOpDigest FROM guarded_state').get(), path);
      const baseline = ledger(f.guardPath);
      await f.stop();
      const marker = join(dirname(f.dbPath), 'crash-point');
      const { done, address } = await startChild(t, f.dbPath, ['--import', hook], {
        ...process.env, CHAFF_TEST_CRASH_POINT: point, CHAFF_TEST_CRASH_APP: f.dbPath, CHAFF_TEST_CRASH_MARKER: marker,
      });
      const freeze = offer(published, f.alice, f.bob, 3);
      await assert.rejects(f.post(f.alice, 'reset/request', freeze.input, { address }), TypeError);
      const [code, signal] = await done;
      assert.ok(code !== 0 || signal);
      assert.equal(await readFile(marker, 'utf8'), point);
      const guard = ledger(f.guardPath);
      const app = ledger(f.dbPath);
      assert.equal(guard.counter, baseline.counter + Number(point !== 'before-guard'));
      assert.equal(app.counter, baseline.counter + Number(point === 'after-app'));
      if (app.counter !== guard.counter) {
        await assert.rejects(f.start(), { code: 'UNAVAILABLE' });
        assert.deepEqual(ledger(f.guardPath), guard);
        assert.deepEqual(ledger(f.dbPath), app);
        return;
      }
      assert.deepEqual(app, guard);
      await f.start();
      const status = f.ok(await f.post(f.bob, 'reset/status', query)).status;
      if (point === 'after-app') {
        assert.equal(status.state, 3);
        f.rejected(await f.post(f.bob, 'list', { ...query, epoch: 1, after: 0n }), 423, 'LOCKED');
      } else {
        assert.equal(status.state, 1);
        assert.deepEqual(f.ok(await f.post(f.bob, 'list', { ...query, epoch: 1, after: 0n })).rows, []);
      }
    });
  }
});

test('T10 publication crash preserves either a frozen source or a complete winner and its deliveries', {
  timeout: 40_000,
}, async (t) => {
  const hook = new URL('../helpers/guard-crash-hook.js', import.meta.url).href;
  for (const point of ['before-app', 'after-app']) {
    await t.test(point, async (t) => {
      const f = await fixture(t);
      const { alice, bob, post, ok, rejected } = f;
      const source = await f.publish();
      const query = { conversationId: source.conversationId };
      const reset = offer(source, alice, bob, 3);
      ok(await post(alice, 'reset/request', reset.input));
      const root = randomBytes(32);
      const set = deliverySet(reset.t, 3, root, alice, [alice, bob]);
      ok(await post(alice, 'recovery/deliver', { t: reset.t, deliveries: set.deliveries }));
      const archive = { ...query, epoch: 2, archiveId: reset.t.archiveId };
      const chain = hash(encode('EmptyArchive', archive));
      const manifest = hash(encode('ArchiveEnd', { chain, rows: 0n, objects: 0n, bytes: 0n }));
      await f.stop();
      const marker = join(dirname(f.dbPath), 'publication-crash-point');
      const { address, done } = await startChild(t, f.dbPath, ['--import', hook], {
        ...process.env, CHAFF_TEST_CRASH_POINT: point, CHAFF_TEST_CRASH_APP: f.dbPath, CHAFF_TEST_CRASH_MARKER: marker,
      });
      const { attestation } = ok(await post(alice, 'recovery/admission', { t: reset.t }, { address }));
      const ready = submitReady(reset.t, manifest, set.digest, alice, attestation);
      assert.equal(ok(await post(alice, 'recovery/ready', ready, { address })).state, 3);
      const [code, signal] = await done;
      assert.ok(code !== 0 || signal);
      assert.equal(await readFile(marker, 'utf8'), point);
      const durable = f.inspect((db) => db.prepare('SELECT state,epoch,archiveId FROM conversations WHERE id=?')
        .get(source.conversationId));
      const decisions = f.inspect((db) => db.prepare('SELECT count(*) AS n FROM decisions WHERE destinationEpoch=2').get().n);
      if (point === 'before-app') {
        assert.equal(decisions, 0);
        assert.equal(durable.state, 3);
        assert.equal(durable.epoch, 1);
        assert.deepEqual(durable.archiveId, Uint8Array.from(source.archiveId));
        await assert.rejects(f.start(), { code: 'UNAVAILABLE' });
        return;
      }
      assert.equal(decisions, 1);
      assert.equal(durable.state, 1);
      assert.equal(durable.epoch, 2);
      assert.deepEqual(durable.archiveId, Uint8Array.from(reset.t.archiveId));
      await f.start();
      for (const actor of [alice, bob]) {
        const keys = ok(await post(actor, 'keys', { ...query, epoch: 2 }));
        assert.deepEqual(unwrapRoot(keys.delivery, actor.keys.kemSecret, alice.device.signPk, reset.t),
          Uint8Array.from(root));
        rejected(await post(actor, 'keys', { ...query, epoch: 1 }), 409, 'STALE');
      }
    });
  }
});

async function nonemptySource(f) {
  const source = await f.publish();
  const packet = preparedMessage(source, f.alice, { attachment: true });
  for (const object of packet.envelopes) f.ok(await f.post(f.alice, 'put', { scope: source.scope, object }));
  f.ok(await f.post(f.alice, 'append', packet.append));
  const query = { conversationId: source.conversationId };
  source.manifest = f.ok(await f.post(f.alice, 'reset/status', query)).status.manifest;
  return { source, packet, query };
}

async function prepareCandidate(f, source, packet, owner = f.alice, peer = f.bob) {
  const reset = offer(source, owner, peer, 3);
  const { t } = reset;
  f.ok(await f.post(owner, 'reset/request', reset.input));
  const scope = { conversationId: t.conversationId, epoch: 2, archiveId: t.archiveId, resetId: t.resetId, target: 2 };
  const [original] = f.ok(await f.post(owner, 'recovery/list', { t, target: 1, after: 0n })).rows;
  const root = randomBytes(32);
  const objects = packet.envelopes.map((object) => {
    const plaintext = open(source.root, object);
    try {
      return seal(root, { ...object.context, epoch: 2, archiveId: t.archiveId, senderDeviceId: owner.device.deviceId }, plaintext);
    } finally { plaintext.fill(0); }
  });
  const row = { ...original, refs: original.refs.map((ref, i) => ({ ...ref, hash: hash(encode('Envelope', objects[i])) })) };
  const chain = hash(encode('ArchiveStep', { prior: hash(encode('EmptyArchive', {
    conversationId: t.conversationId, archiveId: t.archiveId, epoch: 2,
  })), row }));
  const count = BigInt(row.refs.length);
  const bytes = row.refs.reduce((sum, ref) => sum + BigInt(ref.length), 0n);
  const manifest = hash(encode('ArchiveEnd', { chain, rows: 1n, objects: count, bytes }));
  const set = deliverySet(t, 3, root, owner, [owner, peer]);
  const { attestation } = f.ok(await f.post(owner, 'recovery/admission', { t }));
  const ready = submitReady(t, manifest, set.digest, owner, attestation, count, bytes);
  return { t, scope, objects, row, root, owner, deliveries: set.deliveries, ready };
}

async function stageCandidate(f, candidate) {
  const { t, scope, row, objects, owner, deliveries } = candidate;
  for (const object of objects) f.ok(await f.post(owner, 'put', { scope, object }));
  f.ok(await f.post(owner, 'recovery/row', { t, row }));
  f.ok(await f.post(owner, 'recovery/deliver', { t, deliveries }));
}

function archiveState(f, archiveId) {
  return f.inspect((db) => {
    const counts = db.prepare('SELECT (SELECT count(*) FROM rows WHERE archiveId=?) AS rows, '
      + '(SELECT count(*) FROM refs WHERE archiveId=?) AS refs, (SELECT count(*) FROM objects WHERE archiveId=?) AS objects, '
      + '(SELECT count(*) FROM deliveries WHERE archiveId=?) AS deliveries').get(archiveId, archiveId, archiveId, archiveId);
    const inventory = db.prepare('SELECT state,rowCount,objectCount,byteCount,manifestDigest FROM archives WHERE archiveId=?')
      .get(archiveId);
    return { ...counts, ...inventory };
  });
}

function gate(f, path = f.guardPath) {
  return f.inspect((db) => db.prepare('SELECT installationId,counter,lastOpDigest FROM guarded_state').get(), path);
}

async function crashMutation(t, f, { point, prefix, archiveId, invoke, duringStartup = false }) {
  await f.stop();
  const marker = join(dirname(f.dbPath), 'mutation-' + randomUUID());
  const hook = new URL('../helpers/mutation-crash-hook.js', import.meta.url).href;
  const env = { ...process.env, CHAFF_TEST_MUTATION_CRASH: JSON.stringify({ point, prefix, marker, appPath: f.dbPath,
    archive: archiveId && Buffer.from(archiveId).toString('hex') }) };
  const service = await (duringStartup ? spawnService : startChild)(t, f.dbPath, ['--import', hook], env);
  try {
    if (invoke) await invoke(service.address);
    const [code, signal] = await service.done;
    assert.ok(code !== 0 || signal);
    assert.equal(await readFile(marker, 'utf8'), point);
  } finally {
    if (service.child.exitCode === null && service.child.signalCode === null) service.child.kill('SIGKILL');
    await service.done;
  }
}

async function expectLocked(f, source, packet) {
  for (const actor of [f.alice, f.bob]) {
    f.rejected(await f.post(actor, 'get', { scope: source.scope, hash: packet.refs[0].hash }), 423, 'LOCKED');
  }
}

async function expectWinner(f, candidate, query) {
  let status;
  for (let i = 0; i < 32; i++) {
    status = f.ok(await f.post(f.bob, 'reset/status', query)).status;
    if (status.epoch === 2) break;
    await wait(125);
  }
  assert.equal(status.epoch, 2);
  assert.deepEqual(status.archiveId, Uint8Array.from(candidate.t.archiveId));
  for (const actor of [f.alice, f.bob]) {
    const keys = f.ok(await f.post(actor, 'keys', { ...query, epoch: 2 }));
    assert.deepEqual(keys.receipt, status.receipt);
    assert.deepEqual(unwrapRoot(keys.delivery, actor.keys.kemSecret, candidate.owner.device.signPk, candidate.t),
      Uint8Array.from(candidate.root));
  }
  const { object } = f.ok(await f.post(f.bob, 'get', { scope: { ...candidate.scope, target: 0, resetId: new Uint8Array(32) },
    hash: candidate.row.refs[0].hash }));
  assert.deepEqual(open(candidate.root, object), open(candidate.root, candidate.objects[0]));
  return status;
}

test('T10 stage writes survive crashes at mutation and commit boundaries', {
  timeout: 150_000, skip: storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  const f = await fixture(t);
  const { source, packet, query } = await nonemptySource(f);
  const baseline = gate(f);
  const ordinary = preparedMessage(source, f.alice);
  const ordinaryBefore = archiveState(f, source.archiveId);
  const run = (op, wire) => (address) => assert.rejects(f.post(f.alice, op, undefined, { address, wire }), TypeError);
  const ordinaryWire = f.command(f.alice, 'put', { scope: source.scope, object: ordinary.envelopes[0] });
  for (const point of ['before-write', 'before-commit', 'after-commit']) {
    await crashMutation(t, f, { point, prefix: 'INSERT INTO objects VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?)', invoke: run('put', ordinaryWire) });
    assert.deepEqual(archiveState(f, source.archiveId), { ...ordinaryBefore, objects: ordinaryBefore.objects + Number(point === 'after-commit') });
    assert.deepEqual(gate(f), baseline);
    await f.start();
    assert.equal(f.ok(await f.post(f.bob, 'list', { ...query, epoch: 1, after: 0n })).rows.length, 1);
  }
  assert.deepEqual(f.ok(await f.post(f.alice, 'put', undefined, { wire: ordinaryWire })).hash, Uint8Array.from(ordinary.refs[0].hash));

  const candidate = await prepareCandidate(f, source, packet);
  const { t: transition, scope, objects, row, deliveries, ready } = candidate;
  const frozen = gate(f);
  const progress = () => ({ ...archiveState(f, transition.archiveId), ...f.inspect((db) => db.prepare(
    'SELECT candidates.state AS stageState, candidates.ready, conversations.deadline FROM candidates '
    + 'JOIN conversations ON conversations.id=candidates.conversationId WHERE resetId=?').get(transition.resetId)) });
  const operations = [
    { op: 'put', input: { scope, object: objects[0] }, prefix: 'INSERT INTO objects VALUES (?,?,?,?,?,?,?,?,?,?,?,3,NULL)',
      committed: (before) => ({ ...before, objects: 1 }) },
    { op: 'recovery/row', input: { t: transition, row }, prefix: 'INSERT INTO refs VALUES', middle: true,
      committed: (before) => ({ ...before, rows: 1, refs: row.refs.length, rowCount: 1, objectCount: row.refs.length,
        byteCount: row.refs.reduce((sum, ref) => sum + ref.length, 0),
        manifestDigest: decode('ReadyV2', ready.claim).claim.manifest }) },
    { op: 'recovery/deliver', input: { t: transition, deliveries }, prefix: 'INSERT INTO deliveries VALUES', middle: true,
      committed: (before) => ({ ...before, deliveries: 2 }) },
    { op: 'recovery/ready', input: ready, prefix: 'UPDATE candidates SET state=3,readyAt=', middle: true },
  ];
  for (const step of operations) {
    await t.test(step.op, async (t) => {
      if (step.op === 'recovery/row') {
        for (const object of objects.slice(1)) f.ok(await f.post(f.alice, 'put', { scope, object }));
      }
      const wire = f.command(f.alice, step.op, step.input);
      const before = progress();
      for (const point of ['before-write', ...(step.middle ? ['after-write'] : []), 'before-commit', 'after-commit']) {
        await crashMutation(t, f, { prefix: step.prefix, point, invoke: run(step.op, wire) });
        assert.equal(f.inspect((db) => db.prepare('SELECT count(*) AS n FROM decisions WHERE destinationEpoch=2').get().n), 0);
        assert.deepEqual(gate(f), frozen);
        assert.deepEqual(gate(f, f.dbPath), frozen);
        if (point !== 'after-commit') assert.deepEqual(progress(), before);
        else if (step.committed) assert.deepEqual(progress(), step.committed(before));
        else {
          const durable = progress();
          assert.ok(durable.deadline > 0);
          assert.deepEqual(durable, { ...before, stageState: 3, ready: ready.claim, deadline: durable.deadline });
        }
        await f.start();
        if (step.committed || point !== 'after-commit') await expectLocked(f, source, packet);
      }
      if (step.committed) {
        const committed = progress();
        f.ok(await f.post(f.alice, step.op, undefined, { wire }));
        assert.deepEqual(progress(), committed);
      }
    });
  }
  await expectWinner(f, candidate, query);
});

function remainingCopies(f, archiveId) {
  const { refs, objects, deliveries, rows } = archiveState(f, archiveId);
  return { refs, objects, deliveries, rows };
}

async function expectCollected(f, source, losingArchive) {
  const empty = { refs: 0, objects: 0, deliveries: 0, rows: 0 };
  const retired = { ...empty, rows: 1 };
  for (let i = 0; i < 32; i++) {
    if (remainingCopies(f, source.archiveId).objects === 0 && remainingCopies(f, source.archiveId).deliveries === 0
      && remainingCopies(f, losingArchive).rows === 0) break;
    await wait(250);
  }
  assert.deepEqual(remainingCopies(f, source.archiveId), retired);
  assert.deepEqual(remainingCopies(f, losingArchive), empty);
}

test('T10 retired reference, object, delivery and row cleanup resumes after a crash', {
  timeout: 240_000, skip: storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  for (const table of ['refs', 'objects', 'deliveries', 'rows']) {
    for (const point of ['before-commit', 'after-commit']) {
      await t.test(`${table} ${point}`, async (t) => {
        const f = await fixture(t);
        const { source, packet, query } = await nonemptySource(f);
        const winner = await prepareCandidate(f, source, packet);
        const loser = await prepareCandidate(f, source, packet, f.bob, f.alice);
        await stageCandidate(f, winner);
        await stageCandidate(f, loser);
        const archiveId = table === 'rows' ? loser.t.archiveId : source.archiveId;
        const frozen = gate(f);
        const prefix = `DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE conversationId=? AND archiveId=?`;
        await crashMutation(t, f, { point, archiveId, prefix,
          invoke: async (address) => assert.equal(f.ok(await f.post(f.alice, 'recovery/ready', winner.ready, { address })).state, 3) });

        const durable = f.inspect((db) => db.prepare('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch=2')
          .get(source.conversationId));
        const expected = { refs: 0, objects: 0, deliveries: 0, rows: 1 };
        const order = ['refs', 'objects', 'deliveries'];
        const initial = { refs: packet.refs.length, objects: packet.refs.length, deliveries: 2 };
        for (const pending of order.slice(table === 'rows' ? order.length : order.indexOf(table))) expected[pending] = initial[pending];
        if (point === 'after-commit') expected[table] = 0;
        assert.deepEqual(remainingCopies(f, archiveId), expected);
        assert.equal(archiveState(f, source.archiveId).state, 3);
        assert.equal(archiveState(f, loser.t.archiveId).state, 4);
        assert.equal(archiveState(f, winner.t.archiveId).state, 2);
        assert.equal(gate(f).counter, frozen.counter + 1);
        assert.deepEqual(gate(f, f.dbPath), gate(f));

        await f.start();
        const status = await expectWinner(f, winner, query);
        assert.deepEqual(status.receipt, durable.receipt);
        f.rejected(await f.post(f.alice, 'get', { scope: source.scope, hash: packet.refs[0].hash }), 409, 'STALE');
        await expectCollected(f, source, loser.t.archiveId);
        assert.equal(f.inspect((db) => db.prepare('PRAGMA foreign_key_check').get()), undefined);
        assert.deepEqual(remainingCopies(f, winner.t.archiveId), { refs: 3, objects: 3, deliveries: 2, rows: 1 });
      });
    }
  }
});

test('T10 expired uploads and abandoned candidates resume cleanup after a crash', {
  timeout: 120_000, skip: storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  for (const point of ['before-commit', 'after-commit']) {
    await t.test(`expired upload ${point}`, async (t) => {
      const f = await fixture(t);
      const { source, query } = await nonemptySource(f);
      const extra = preparedMessage(source, f.alice);
      const { hash: extraHash } = f.ok(await f.post(f.alice, 'put', { scope: source.scope, object: extra.envelopes[0] }));
      const before = gate(f);
      await f.stop();
      f.inspect((db) => db.prepare('UPDATE objects SET stageExpiry=? WHERE hash=? AND state=1').run(1, extraHash), f.dbPath, false);
      const prefix = 'DELETE FROM objects WHERE rowid IN (SELECT rowid FROM objects WHERE state=1 AND stageExpiry<=?';
      await crashMutation(t, f, { point, prefix, invoke: (address) =>
        assert.rejects(f.post(f.alice, 'quota', query, { address }), TypeError) });
      assert.equal(archiveState(f, source.archiveId).objects, point === 'before-commit' ? 4 : 3);
      assert.deepEqual(gate(f, f.dbPath), before);
      await f.start();
      assert.equal(f.ok(await f.post(f.alice, 'quota', query)).usedObjects, 3);
      assert.equal(archiveState(f, source.archiveId).objects, 3);
    });

    await t.test(`abandoned candidate at startup ${point}`, async (t) => {
      const f = await fixture(t);
      const { source, packet, query } = await nonemptySource(f);
      const abandoned = await prepareCandidate(f, source, packet);
      const peer = await prepareCandidate(f, source, packet, f.bob, f.alice);
      await stageCandidate(f, abandoned);
      await f.stop();
      const before = gate(f);
      f.inspect((db) => db.prepare('UPDATE candidates SET leaseExpiry=1 WHERE resetId=?').run(abandoned.t.resetId), f.dbPath, false);
      await crashMutation(t, f, { point, prefix: 'UPDATE candidates SET state=6 WHERE resetId=', duringStartup: true });
      const retired = point === 'after-commit';
      assert.equal(archiveState(f, abandoned.t.archiveId).state, retired ? 4 : 1);
      assert.equal(f.inspect((db) => db.prepare('SELECT state FROM candidates WHERE resetId=?').get(abandoned.t.resetId).state),
        retired ? 6 : 2);
      assert.deepEqual(gate(f, f.dbPath), before);
      assert.deepEqual(gate(f), before);
      await f.start();
      await expectLocked(f, source, packet);
      f.rejected(await f.post(f.alice, 'recovery/list', { t: abandoned.t, target: 1, after: 0n }), 409, 'STALE');
      assert.equal(f.ok(await f.post(f.bob, 'recovery/list', { t: peer.t, target: 1, after: 0n })).rows.length, 1);
      assert.equal(f.ok(await f.post(f.bob, 'reset/status', query)).status.epoch, 1);
      for (let i = 0; i < 24 && remainingCopies(f, abandoned.t.archiveId).rows; i++) await wait(200);
      assert.deepEqual(remainingCopies(f, abandoned.t.archiveId), { refs: 0, objects: 0, deliveries: 0, rows: 0 });
      assert.deepEqual(remainingCopies(f, source.archiveId), { refs: 3, objects: 3, deliveries: 2, rows: 1 });
    });
  }
});

const restoreGuardRoot = process.env.CHAFF_TEST_RESTORE_GUARD_ROOT;
const restoreQuarantineRoot = process.env.CHAFF_TEST_RESTORE_QUARANTINE_ROOT;

test('S09 operator restore drill keeps stale or incomplete copies offline and restores the verified current archive', {
  timeout: 150_000, skip: !restoreGuardRoot || !restoreQuarantineRoot ? 'Supply private operator guard and quarantine roots'
    : storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  const guardRoot = privateOutputDirectory(restoreGuardRoot);
  const quarantine = await mkdtemp(join(privateOutputDirectory(restoreQuarantineRoot), 'chaff-quarantine-'));
  t.after(() => rm(quarantine, { recursive: true, force: true }));
  const f = await fixture(t, { guardRoot });
  const { source, packet, query } = await nonemptySource(f);
  assert.notEqual((await stat(f.dbPath)).dev, (await stat(f.guardPath)).dev, 'Require distinct app and guard volumes');
  const inventory = [];
  const workingCopies = [];
  const digest = async (path) => createHash('sha256').update(await readFile(path)).digest('hex');
  const snapshot = async (label) => {
    assert.equal(f.server, undefined);
    const path = join(quarantine, label + '.db');
    f.inspect((db) => db.prepare('VACUUM INTO ?').run(path), f.dbPath, false);
    if (process.platform !== 'win32') await chmod(path, 0o600);
    inventory.push({ kind: label, bytes: (await stat(path)).size, sha256: await digest(path), counter: gate(f, path).counter });
    return path;
  };
  const clone = async (sourcePath, label) => {
    const path = join(dirname(f.dbPath), label + '.db');
    await copyFile(sourcePath, path);
    workingCopies.push({ kind: label, from: basename(sourcePath) });
    return path;
  };
  const checkpoint = () => f.inspect((db) => {
    db.exec('PRAGMA busy_timeout=100');
    return db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get();
  }, f.dbPath, false);
  const config = (dbPath) => ({ dbPath, origin, rpId: 'localhost', port: 8787 });
  const verifyBackup = (path, guardPath = f.guardPath) => spawnSync(process.execPath,
    [fileURLToPath(new URL('../../scripts/migrate.mjs', import.meta.url)), path], {
      env: { ...process.env, CHAFF_GUARD_PATH: guardPath }, encoding: 'utf8', windowsHide: true,
    });
  const refuse = async (path, guardPath = f.guardPath) => {
    assert.equal(verifyBackup(path, guardPath).status, 1);
    process.env.CHAFF_GUARD_PATH = guardPath;
    try {
      await assert.rejects(createServer(config(path)), { code: 'UNAVAILABLE' });
    } finally {
      process.env.CHAFF_GUARD_PATH = f.guardPath;
    }
  };
  async function isolatedRestore(path, verify) {
    const validation = verifyBackup(path);
    assert.equal(validation.status, 0, validation.stderr);
    const server = await createServer(config(path));
    try {
      const address = 'http://127.0.0.1:' + await listenTestService(server);
      await verify({ ...f, address, post: (actor, op, input, options) => f.post(actor, op, input, { ...options, address }) });
    } finally {
      if (server.listening) {
        const closed = once(server, 'close');
        server.close();
        await closed;
      }
      await closeDb();
    }
  }

  const ordinaryRead = f.command(f.bob, 'get', { scope: source.scope, hash: packet.refs[0].hash });
  const reservedUpload = preparedMessage(source, f.alice).envelopes[0];
  const ordinaryWrite = f.command(f.alice, 'put', { scope: source.scope, object: reservedUpload });
  const reader = new DatabaseSync(f.dbPath, { readOnly: true });
  let blockedCheckpoint;
  try {
    reader.exec('BEGIN');
    reader.prepare('SELECT epoch FROM conversations').get();
    f.ok(await f.post(f.alice, 'put', undefined, { wire: ordinaryWrite }));
    blockedCheckpoint = checkpoint();
    assert.equal(blockedCheckpoint.busy, 1);
    assert.ok(blockedCheckpoint.log > blockedCheckpoint.checkpointed);
  } finally {
    reader.close();
  }
  await f.stop();
  assert.equal(checkpoint().busy, 0);
  const staleOpen = await snapshot('before-freeze');
  const openGuard = gate(f);
  assert.deepEqual(gate(f, staleOpen), openGuard);

  await f.start();
  const candidate = await prepareCandidate(f, source, packet);
  await f.stop();
  const frozenGuard = gate(f);
  assert.equal(frozenGuard.counter, openGuard.counter + 1);
  const frozen = await snapshot('frozen-source');
  assert.deepEqual(gate(f, frozen), frozenGuard);
  await refuse(await clone(staleOpen, 'reject-old-open'));
  assert.deepEqual(gate(f), frozenGuard);

  const recovery = { scope: { ...source.scope, target: 1, resetId: candidate.t.resetId }, hash: packet.refs[0].hash };
  await isolatedRestore(await clone(frozen, 'matched-frozen'), async (restored) => {
    await expectLocked(restored, source, packet);
    f.rejected(await restored.post(f.bob, 'get', undefined, { wire: ordinaryRead }), 423, 'LOCKED');
    f.rejected(await restored.post(f.alice, 'put', undefined, { wire: ordinaryWrite }), 423, 'LOCKED');
    f.ok(await restored.post(f.alice, 'recovery/get', recovery));
    f.rejected(await restored.post(f.bob, 'recovery/get', recovery), 403, 'DENIED');
    const exposed = await fetch(restored.address + '/before-freeze.db');
    assert.equal(exposed.status, 400);
    await exposed.arrayBuffer();
  });

  await f.start();
  await stageCandidate(f, candidate);
  f.ok(await f.post(f.alice, 'recovery/ready', candidate.ready));
  const published = await expectWinner(f, candidate, query);
  await f.stop();
  const currentGuard = gate(f);
  assert.equal(currentGuard.counter, frozenGuard.counter + 1);
  const current = await snapshot('published-winner');
  assert.deepEqual(gate(f, current), currentGuard);
  await refuse(await clone(frozen, 'reject-old-frozen'));
  await refuse(join(dirname(f.dbPath), 'missing-application.db'));
  await refuse(await clone(current, 'reject-missing-guard'), join(dirname(f.guardPath), 'missing-guard.db'));

  const damaged = await clone(current, 'reject-missing-object');
  f.inspect((db) => {
    db.exec('PRAGMA foreign_keys=OFF');
    assert.equal(db.prepare('DELETE FROM objects WHERE hash=?').run(candidate.row.refs[0].hash).changes, 1);
  }, damaged, false);
  await refuse(damaged);
  await isolatedRestore(await clone(current, 'matched-winner'), async (restored) => {
    const status = await expectWinner(restored, candidate, query);
    assert.deepEqual(status.receipt, published.receipt);
    f.rejected(await restored.post(f.bob, 'get', undefined, { wire: ordinaryRead }), 409, 'STALE');
  });
  assert.deepEqual(gate(f), currentGuard);
  assert.deepEqual((await readdir(quarantine)).sort(), inventory.map(({ kind }) => kind + '.db').sort());
  for (const { kind, sha256 } of inventory) assert.equal(await digest(join(quarantine, kind + '.db')), sha256);
  t.diagnostic(JSON.stringify({ copyInventory: inventory, workingCopies, guardCounters: [openGuard.counter, frozenGuard.counter, currentGuard.counter],
    separateGuardDevice: true, checkpointWhileReaderHeld: blockedCheckpoint, checkpointAfterStop: 'ok', quarantine: 'private app-only snapshots',
    keyMaterial: 'guard-volume only', oldTickets: 'locked or stale', verifiedRestoreEpochs: [1, 2] }));
});
