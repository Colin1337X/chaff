import assert from 'node:assert/strict';
import { createHash, randomBytes, webcrypto } from 'node:crypto';
import { once } from 'node:events';
import { appendFile, open as openFile, readdir, stat, statfs, unlink } from 'node:fs/promises';
import { request } from 'node:http';
import { isAbsolute, join } from 'node:path';
import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import test from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { serialize } from 'node:v8';
import { open, seal, signRecord, unwrapRoot, verifyRecord } from '../../src/client/crypto.js';
import { migrate } from '../../src/client/migration.js';
import { callDb } from '../../src/server/db.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { ChaffError } from '../../src/shared/errors.js';
import { b64, fixture, hash, origin, sign, storageHeadroom } from '../helpers/service.js';
import { preparedMessage } from '../helpers/message.js';
import { deliverySet, offer } from '../helpers/reset.js';
import { startChild } from '../helpers/crash-service.js';

const mib = 1024 * 1024;
const archiveLimit = 256 * mib;
const chunkBytes = 65_536;
const sampleWindow = 600_000;
const capacityTimeout = 2 * 60 * 60_000;
const reportPath = process.env.CHAFF_TEST_CAPACITY_REPORT;

async function observe(t, event, stats = {}) {
  const sample = { event, utc: new Date().toISOString(), ...stats };
  const line = JSON.stringify(sample);
  if (reportPath) await appendFile(reportPath, line + '\n');
  t.diagnostic(line);
}

function sampleService(child) {
  let sequence = 0;
  return async (action = 'sample') => {
    const id = ++sequence;
    const reply = once(child, 'message', { signal: AbortSignal.timeout(20_000) });
    child.send({ id, action });
    const [sample] = await reply;
    assert.equal(sample.id, id);
    return sample;
  };
}

async function sizes(dbPath) {
  const files = await Promise.all(['', '-wal', '-shm'].map(async (suffix) => {
    try {
      return (await stat(dbPath + suffix)).size;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      return 0;
    }
  }));
  return { appBytes: files[0], walBytes: files[1], shmBytes: files[2] };
}

function attachmentSize(remaining, cellSize, overhead) {
  for (let count = 128; count >= 1; count--) {
    const bytes = Math.min(count * chunkBytes, remaining - cellSize - count * overhead);
    if (bytes > (count - 1) * chunkBytes) return bytes;
  }
  throw new Error('The fixture cannot fill the remaining encoded capacity exactly');
}

async function uploadMessage(post, source, author, block, length) {
  const messageId = randomBytes(32);
  const attachmentId = randomBytes(32);
  const chunkCount = Math.ceil(length / chunkBytes);
  const attachmentHash = createHash('sha3-512');
  for (let i = 0; i < chunkCount; i++) attachmentHash.update(block.subarray(0, Math.min(chunkBytes, length - i * chunkBytes)));
  const { conversationId, epoch, archiveId } = source;
  const text = 'Synthetic archive capacity fixture';
  const signed = encode('Signed', signRecord({ version: 1, kind: 1, conversationId, messageId,
    authorAccountId: author.device.accountId, authorDeviceId: author.device.deviceId, createdMs: 1n, text,
    attachments: [{ attachmentId, name: 'capacity.bin', mime: 'application/octet-stream', length: BigInt(length),
      chunkCount, digest: attachmentHash.digest() }] }, author.keys.signSecret));
  const cell = new Uint8Array(16_384);
  new DataView(cell.buffer).setUint32(0, signed.length);
  cell.set(signed, 4);
  const context = { conversationId, epoch, archiveId, messageId, senderDeviceId: author.device.deviceId };
  const refs = [];
  async function put(objectId, purpose, index, count, bytes) {
    const object = seal(source.root, { ...context, objectId, purpose, chunkIndex: index, chunkCount: count }, bytes);
    const uploaded = await post(author, 'put', { scope: source.scope, object });
    const length = encode('Envelope', object).byteLength;
    refs.push({ objectId, purpose, chunkIndex: index, chunkCount: count, hash: uploaded.hash, length });
  }
  await put(messageId, 1, 0, 1, cell);
  for (let i = 0; i < chunkCount; i++) {
    await put(attachmentId, 2, i, chunkCount, block.subarray(0, Math.min(chunkBytes, length - i * chunkBytes)));
  }
  await post(author, 'append', { conversationId, epoch, archiveId, refs });
  return { bytes: refs.reduce((sum, ref) => sum + ref.length, 0), refs };
}

async function migrateContender(post, source, owner, peer, reset, signal, progress) {
  const t = reset.t;
  const root = randomBytes(32);
  const set = deliverySet(t, 3, root, owner, [owner, peer]);
  const transfers = { source: 0, candidate: 0, uploads: 0, pageMax: 0, objectMax: 0 };
  const call = (op, input) => post(owner, op, input);
  const io = {
    sourceArchiveId: source.archiveId, deviceId: owner.device.deviceId,
    list: async (target, after) => {
      const page = await call('recovery/list', { t, target, after });
      transfers.pageMax = Math.max(transfers.pageMax, encode('P-recovery-list', page).byteLength);
      return page;
    },
    get: async (scope, hash) => {
      const { object } = await call('recovery/get', { scope, hash });
      transfers[scope.target === 1 ? 'source' : 'candidate']++;
      transfers.objectMax = Math.max(transfers.objectMax, encode('Envelope', object).byteLength);
      if (scope.target === 2 && transfers.candidate % 1024 === 0) await progress('readback', transfers.candidate);
      return object;
    },
    lookup: (context) => call('recovery/lookup', { t, context }),
    put: async (scope, object) => {
      const result = await call('put', { scope, object });
      transfers.uploads++;
      if (transfers.uploads % 1024 === 0) await progress('staged', transfers.uploads);
      return result;
    },
    row: (row) => call('recovery/row', { t, row }),
    verifyAuthor: (_row, record) => assert.ok(verifyRecord(record, source.authorKey)),
    deliver: async () => {
      const { setHash } = await call('recovery/deliver', { t, deliveries: set.deliveries });
      assert.deepEqual(setHash, Uint8Array.from(set.digest));
      const { deliveries } = await call('recovery/deliveries', { t });
      assert.deepEqual(deliveries, set.deliveries);
      return setHash;
    },
    ready: async (result, envelopeSet) => {
      const { attestation } = await call('recovery/admission', { t });
      const claim = { t, manifest: result.digest, envelopeSet, objectCount: result.objects,
        byteCount: result.bytes, issuer: owner.device.deviceId, readyMac: new Uint8Array() };
      const ready = { claim, admissionDigest: hash(attestation) };
      return { ready, signature: sign('ReadyV2', ready, owner) };
    },
  };
  const migrated = await migrate(t, source.root, root, signal, io);
  return { t, root, owner, transfers, claim: migrated.ready.claim,
    input: { t, claim: encode('ReadyV2', migrated.ready), sig: migrated.verificationSignature } };
}

async function holdReader(f, actor, address, input, signal) {
  const wire = f.command(actor, 'get', input);
  const req = request(address + '/v1/get', { method: 'POST', signal, headers: {
    Origin: origin, Cookie: actor.cookie, 'X-CSRF-Token': b64(actor.csrf), 'Content-Type': 'application/octet-stream',
    'Cache-Control': 'no-store', 'Content-Length': wire.length,
  } });
  const answer = once(req, 'response', { signal });
  req.end(wire);
  const [response] = await answer;
  assert.equal(response.statusCode, 200);
  response.pause();
  return response;
}

test('T15 the database mailbox rejects excess work and resumes normal admission', async (t) => {
  const f = await fixture(t);
  const convo = await f.publish();
  const input = serialize(randomBytes(64));
  const latency = monitorEventLoopDelay({ resolution: 10 });
  const before = process.memoryUsage().rss;
  latency.enable();
  const start = performance.now();
  try {
    const results = await Promise.allSettled(Array.from({ length: 256 }, () => callDb('@session', input)));
    const admitted = results.filter(({ status }) => status === 'fulfilled').length;
    assert.ok(admitted > 0 && admitted <= 128);
    assert.ok(results.filter(({ status }) => status === 'rejected').every(({ reason }) => reason.code === 'BUSY'));
    const { usedBytes, maxBytes } = f.ok(await f.post(f.alice, 'quota', { conversationId: convo.conversationId }));
    assert.equal(usedBytes, 0n);
    assert.equal(maxBytes, 256n * 1024n * 1024n);
    t.diagnostic(JSON.stringify({
      admitted, rejected: results.length - admitted,
      elapsedMs: Math.round(performance.now() - start),
      eventLoopP95Ms: latency.percentile(95) / 1e6,
      rssBeforeBytes: before, rssAfterBytes: process.memoryUsage().rss,
    }));
  } finally {
    latency.disable();
  }
});

test('T15 SQLite page exhaustion during a staged chunk leaves the source frozen and the slot retryable', {
  timeout: 20_000, skip: storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  const f = await fixture(t);
  const { alice, bob, ok, rejected, post } = f;
  const source = await f.publish();
  const packet = preparedMessage(source, alice, { attachment: true });
  for (const object of packet.envelopes) ok(await post(alice, 'put', { scope: source.scope, object }));
  ok(await post(alice, 'append', packet.append));
  const query = { conversationId: source.conversationId };
  const before = ok(await post(alice, 'reset/status', query)).status;
  const reset = offer({ ...source, manifest: before.manifest }, alice, bob, 3);
  ok(await post(alice, 'reset/request', reset.input));
  const { resetId, archiveId } = reset.t;
  const scope = { ...query, target: 2, epoch: 2, archiveId, resetId };
  const context = { ...packet.envelopes[1].context, epoch: 2, archiveId };
  const object = seal(randomBytes(32), context, packet.slices[0]);
  const wire = f.command(alice, 'put', { scope, object });
  await f.stop();
  const hook = new URL('../helpers/sqlite-full-hook.js', import.meta.url).href;
  const { child, done, address } = await startChild(t, f.dbPath, ['--import', hook]);
  try {
    rejected(await post(alice, 'put', undefined, { address, wire }), 413, 'LIMIT');
    assert.equal(ok(await post(alice, 'recovery/lookup', { t: reset.t, context }, { address })).present, 0);
    assert.equal(ok(await post(bob, 'reset/status', query, { address })).status.state, 3);
    rejected(await post(bob, 'list', { ...query, epoch: 1, after: 0n }, { address }), 423, 'LOCKED');
  } finally {
    child.kill('SIGKILL');
    await done;
  }
  await f.start();
  ok(await post(alice, 'put', undefined, { wire }));
  assert.equal(ok(await post(alice, 'recovery/lookup', { t: reset.t, context })).present, 1);
  rejected(await post(bob, 'get', { scope: source.scope, hash: packet.refs[1].hash }), 423, 'LOCKED');
});

test('T15 full archive, competing migrations and sustained service capacity', {
  timeout: capacityTimeout, skip: process.env.CHAFF_TEST_FULL_CAPACITY !== '1' ? 'Set CHAFF_TEST_FULL_CAPACITY=1'
    : storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  let service;
  t.after(async () => {
    if (!service) return;
    const { child, done } = service;
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await done;
  });
  const f = await fixture(t);
  const { alice, bob, ok, rejected } = f;
  const source = { ...await f.publish(), authorKey: alice.device.signPk };
  const query = { conversationId: source.conversationId };
  await f.stop();
  // The fixture starts after authentication. Its synthetic sessions must outlive the load test.
  f.inspect((db) => {
    const expiry = Date.now() + capacityTimeout;
    db.prepare('UPDATE sessions SET idleUntil=?, absoluteUntil=?, uvUntil=?').run(expiry, expiry, expiry);
  }, f.dbPath, false);
  const hook = new URL('../helpers/capacity-monitor.js', import.meta.url).href;
  service = await startChild(t, f.dbPath, ['--expose-gc', '--import', hook]);
  const { child, done, address } = service;
  const measure = sampleService(child);
  const post = async (actor, op, input) => {
    const r = await f.post(actor, op, input, { address, signal: t.signal });
    if (r.status !== 200) {
      const error = new ChaffError(r.data.code);
      error.message = `${op}: ${error.code} (${r.status})`;
      throw error;
    }
    return r.data;
  };
  const empty = await measure('gc');
  await observe(t, 'empty', { ...empty, ...await sizes(f.dbPath) });
  const block = randomBytes(chunkBytes);
  const shape = preparedMessage(source, alice, { attachment: true });
  const cellSize = shape.refs[0].length;
  const overhead = shape.refs[1].length - chunkBytes;
  let filled = 0;
  let rowCount = 0;
  let firstChunk;
  while (filled < archiveLimit) {
    const length = attachmentSize(archiveLimit - filled, cellSize, overhead);
    const uploaded = await uploadMessage(post, source, alice, block, length);
    firstChunk ??= uploaded.refs[1].hash;
    filled += uploaded.bytes;
    rowCount++;
    if (rowCount % 4 === 0 || filled === archiveLimit) await observe(t, 'filling', { filled, rowCount });
  }
  const quota = await post(alice, 'quota', query);
  assert.equal(quota.usedBytes, BigInt(archiveLimit));
  assert.equal(quota.maxBytes, quota.usedBytes);
  assert.equal(quota.usedRows, rowCount);
  rejected(await f.post(alice, 'put', { scope: source.scope, object: shape.envelopes[0] }, { address, signal: t.signal }), 413, 'LIMIT');
  const loaded = await measure('gc');
  await observe(t, 'archive-full', { ...loaded, ...await sizes(f.dbPath), rows: rowCount, slots: quota.usedObjects });
  await measure('begin');

  let hashing = true;
  let nativeHashes = 0;
  const slab = randomBytes(2 * mib);
  const native = Promise.allSettled(Array.from({ length: 2 }, async () => {
    while (hashing && !t.signal.aborted) {
      await webcrypto.subtle.digest('SHA-512', slab);
      nativeHashes++;
      await wait(50);
    }
  }));
  try {
    const delayed = await holdReader(f, bob, address, { scope: source.scope, hash: firstChunk }, t.signal);
    try {
      await wait(2000, undefined, { signal: t.signal });
      assert.equal((await post(alice, 'quota', query)).usedBytes, BigInt(archiveLimit));
    } finally {
      delayed.destroy();
    }
    await observe(t, 'delayed-reader', { heldMs: 2000 });
    const { status } = await post(alice, 'reset/status', query);
    source.manifest = status.manifest;
    const attempts = [offer(source, alice, bob, 3), offer(source, bob, alice, 3)];
    assert.equal((await post(alice, 'reset/request', attempts[0].input)).state, 3);
    assert.equal((await post(bob, 'reset/request', attempts[1].input)).state, 3);
    rejected(await f.post(bob, 'get', { scope: source.scope, hash: firstChunk }, { address, signal: t.signal }), 423, 'LOCKED');
    const candidates = await Promise.all(attempts.map((reset, i) =>
      migrateContender(post, source, [alice, bob][i], [bob, alice][i], reset, t.signal,
        async (event, slots) => {
          const stats = i === 0 ? { ...await measure(), ...await sizes(f.dbPath) } : {};
          await observe(t, event, { contender: i + 1, slots, ...stats });
        })));
    for (const { claim, transfers } of candidates) {
      assert.equal(claim.byteCount, BigInt(archiveLimit));
      assert.equal(claim.objectCount, BigInt(quota.usedObjects));
      assert.equal(transfers.uploads, quota.usedObjects);
      assert.equal(transfers.candidate, quota.usedObjects);
      assert.ok(transfers.pageMax <= 320 * 1024);
      assert.ok(transfers.objectMax < 66 * 1024);
    }
    await observe(t, 'candidates-verified', { ...await sizes(f.dbPath), transfers: candidates.map(({ transfers }) => transfers) });
    const readiness = await Promise.all(candidates.map(({ owner, input }) =>
      f.post(owner, 'recovery/ready', input, { address, signal: t.signal })));
    const readyResponses = readiness.map(({ status, data }) => ({ status, code: data.code }));
    await observe(t, 'ready-submitted', { readiness: readyResponses });
    assert.ok(readiness.some((result) => result.status === 200));
    for (const result of readiness) {
      assert.ok(result.status === 200 && result.data.state === 3
        || result.status === 409 && result.data.code === 'STALE');
    }
    let published;
    for (let i = 0; i < 60; i++) {
      published = (await post(bob, 'reset/status', query)).status;
      if (published.epoch === 2) break;
      await wait(500, undefined, { signal: t.signal });
    }
    assert.equal(published?.epoch, 2);
    const proof = decode('Proof', published.receipt);
    const { ready: { claim } } = decode('ReceiptV2', proof.receipt);
    const winner = candidates.find(({ t }) => Buffer.from(t.resetId).equals(claim.t.resetId));
    assert.ok(winner);
    for (const actor of [alice, bob]) {
      const keys = await post(actor, 'keys', { ...query, epoch: 2 });
      assert.deepEqual(unwrapRoot(keys.delivery, actor.keys.kemSecret, winner.owner.device.signPk, winner.t), Uint8Array.from(winner.root));
    }
    const liveScope = { ...source.scope, archiveId: winner.t.archiveId, epoch: 2 };
    let page = await post(bob, 'list', { ...query, epoch: 2, after: 0n });
    const ref = page.rows[0].refs[0];
    const { object } = await post(bob, 'get', { scope: liveScope, hash: ref.hash });
    assert.throws(() => open(source.root, object), { code: 'VERIFY' });
    open(winner.root, object).fill(0);
    await observe(t, 'published', { readiness: readyResponses,
      slots: quota.usedObjects, ...await measure(), ...await sizes(f.dbPath) });

    const countRetired = () => f.inspect((db) => db.prepare('SELECT count(*) AS n FROM objects WHERE archiveId<>?')
      .get(winner.t.archiveId).n);
    let final;
    let reads = 0;
    let lastSample = -30_000;
    let row = 0;
    let slot = 0;
    const cleanupDeadline = performance.now() + 240_000;
    do {
      const ref = page.rows[row].refs[slot++];
      const { object } = await post(bob, 'get', { scope: liveScope, hash: ref.hash });
      open(winner.root, object).fill(0);
      reads++;
      if (slot === page.rows[row].refs.length) {
        slot = 0;
        row++;
      }
      if (row === page.rows.length) {
        const after = page.more ? page.rows.at(-1).seq : 0n;
        page = await post(bob, 'list', { ...query, epoch: 2, after });
        row = 0;
      }
      final = await measure();
      if (final.elapsedMs - lastSample >= 30_000) {
        lastSample = final.elapsedMs;
        await observe(t, 'sustained', { ...final, reads, retiredSlots: countRetired(), nativeHashes, ...await sizes(f.dbPath) });
      }
      if (performance.now() > cleanupDeadline) assert.equal(countRetired(), 0);
      await wait(200, undefined, { signal: t.signal });
    } while (final.elapsedMs < sampleWindow || countRetired() > 0);

    const steady = await measure('gc');
    const retained = f.inspect((db) => db.prepare('SELECT count(*) AS slots, coalesce(sum(length),0) AS bytes FROM objects '
      + 'WHERE archiveId=?').get(winner.t.archiveId));
    const freelist = f.inspect((db) => db.prepare('PRAGMA freelist_count').get().freelist_count);
    assert.equal(retained.slots, quota.usedObjects);
    assert.equal(retained.bytes, archiveLimit);
    assert.equal(countRetired(), 0);
    assert.ok(freelist > 0);
    assert.ok(steady.elapsedMs >= sampleWindow && steady.p95Ms <= 100);
    assert.ok(steady.queueHighWater > 0 && steady.queueHighWater <= 128 && steady.queue <= 1);
    // A 256 MiB live archive must not be retained as JS heap by the service.
    assert.ok(loaded.heapUsed - empty.heapUsed < 16 * mib && steady.heapUsed - loaded.heapUsed < 16 * mib);
    await observe(t, 'complete', { ...steady, initialHeap: empty.heapUsed, fullHeap: loaded.heapUsed,
      retiredSlots: 0, retained, freelist, reads, nativeHashes, ...await sizes(f.dbPath) });
    child.send({ action: 'stop' });
    assert.deepEqual(await done, [0, null]);
    await f.start();
    const restarted = ok(await f.post(bob, 'quota', query));
    assert.equal(restarted.usedBytes, BigInt(archiveLimit));
    assert.equal(restarted.usedObjects, quota.usedObjects);
    const { status: durable } = ok(await f.post(bob, 'reset/status', query));
    assert.equal(durable.epoch, 2);
    assert.deepEqual(durable.receipt, published.receipt);
    const { object: reopened } = ok(await f.post(bob, 'get', { scope: liveScope, hash: ref.hash }));
    open(winner.root, reopened).fill(0);
    await observe(t, 'restarted', { epoch: durable.epoch, bytes: Number(restarted.usedBytes), slots: restarted.usedObjects });
  } finally {
    hashing = false;
    const hashed = await native;
    for (const result of hashed) if (result.status === 'rejected') throw result.reason;
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await done;
  }
});

test('T15 per-device staging quota rejects overflow while the peer can still stage', {
  timeout: 120_000, skip: process.env.CHAFF_TEST_FULL_CAPACITY !== '1' ? 'Set CHAFF_TEST_FULL_CAPACITY=1'
    : storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  const f = await fixture(t);
  const { alice, bob, ok, rejected, post } = f;
  const source = await f.publish();
  const data = randomBytes(chunkBytes);
  const limit = 9 * mib;
  const makeChunk = (actor, messageId, objectId, chunkIndex) => seal(source.root, {
    conversationId: source.conversationId, archiveId: source.archiveId, epoch: source.epoch,
    senderDeviceId: actor.device.deviceId, messageId, objectId, purpose: 2, chunkIndex, chunkCount: 128,
  }, data);
  const sample = makeChunk(alice, randomBytes(32), randomBytes(32), 0);
  const chunkLength = encode('Envelope', sample).length;
  const admitted = Math.floor(limit / chunkLength);
  let messageId;
  let objectId;
  for (let i = 0; i <= admitted; i++) {
    const index = i % 128;
    if (index === 0) {
      messageId = randomBytes(32);
      objectId = randomBytes(32);
    }
    const object = makeChunk(alice, messageId, objectId, index);
    const result = await post(alice, 'put', { scope: source.scope, object });
    if (i === admitted) rejected(result, 413, 'LIMIT');
    else ok(result);
  }
  const peerObject = makeChunk(bob, randomBytes(32), randomBytes(32), 0);
  ok(await post(bob, 'put', { scope: source.scope, object: peerObject }));
  const staged = f.inspect((db) => db.prepare('SELECT count(*) AS slots, sum(length) AS bytes FROM objects WHERE owner=? AND state=1')
    .get(alice.device.deviceId));
  assert.equal(staged.slots, admitted);
  assert.equal(staged.bytes, admitted * chunkLength);
  assert.equal(ok(await post(bob, 'quota', { conversationId: source.conversationId })).usedBytes, 0n);
  await observe(t, 'device-quota', { limit, admitted, bytes: staged.bytes, rejectedBytes: chunkLength });
});

test('T15 real OS exhaustion on a disposable bounded filesystem leaves the source frozen', {
  timeout: 30_000, skip: !process.env.CHAFF_TEST_ENOSPC_DIR ? 'Supply a new bounded tmpfs fixture with CHAFF_TEST_ENOSPC_DIR' : false,
}, async (t) => {
  const root = process.env.CHAFF_TEST_ENOSPC_DIR;
  const filesystem = await statfs(root, { bigint: true });
  assert.ok(isAbsolute(root) && root === process.env.CHAFF_TEST_DB_ROOT);
  assert.equal(filesystem.type, 0x01021994n, 'Require a dedicated tmpfs fixture');
  assert.ok(filesystem.bsize * filesystem.blocks <= 64n * BigInt(mib));
  assert.deepEqual(await readdir(root), [], 'Require a fresh empty test mount');
  const f = await fixture(t);
  const { alice, bob, ok, rejected, post } = f;
  const source = await f.publish();
  const packet = preparedMessage(source, alice, { attachment: true });
  for (const object of packet.envelopes) ok(await post(alice, 'put', { scope: source.scope, object }));
  ok(await post(alice, 'append', packet.append));
  const query = { conversationId: source.conversationId };
  const before = ok(await post(alice, 'reset/status', query)).status;
  const reset = offer({ ...source, manifest: before.manifest }, alice, bob, 3);
  ok(await post(alice, 'reset/request', reset.input));
  const { resetId, archiveId } = reset.t;
  const context = { ...packet.envelopes[1].context, epoch: 2, archiveId };
  const object = seal(randomBytes(32), context, packet.slices[0]);
  const scope = { ...query, target: 2, epoch: 2, archiveId, resetId };
  const fillerPath = join(root, 'fixture-filler');
  const filler = await openFile(fillerPath, 'wx', 0o600);
  let written = 0;
  try {
    const block = Buffer.alloc(mib, 0x56);
    await assert.rejects(async () => {
      while (written < 65 * mib) {
        const { bytesWritten } = await filler.write(block);
        assert.ok(bytesWritten > 0);
        written += bytesWritten;
      }
    }, { code: 'ENOSPC' });
    rejected(await post(alice, 'put', { scope, object }), 413, 'LIMIT');
    await observe(t, 'os-enospc', { written, volumeBytes: Number(filesystem.bsize * filesystem.blocks) });
  } finally {
    await filler.close();
    await unlink(fillerPath);
  }
  assert.equal(ok(await post(bob, 'reset/status', query)).status.state, 3);
  rejected(await post(bob, 'get', { scope: source.scope, hash: packet.refs[1].hash }), 423, 'LOCKED');
  assert.equal(ok(await post(alice, 'recovery/lookup', { t: reset.t, context })).present, 0);
  ok(await post(alice, 'put', { scope, object }));
  assert.equal(ok(await post(alice, 'recovery/lookup', { t: reset.t, context })).present, 1);
});
