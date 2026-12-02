import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, createHmac, randomBytes, randomInt } from 'node:crypto';
import { once } from 'node:events';
import { statfsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { generateDeviceKeys, wrapRoot } from '../../src/client/crypto.js';
import { closeDb } from '../../src/server/db.js';
import { createServer } from '../../src/server/http.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { testOperator } from './operator.js';

export const origin = 'https://localhost';
export const hash = (bytes) => createHash('sha3-512').update(bytes).digest();
export const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
export const sign = (name, value, actor) => ml_dsa87.sign(encode(name, value), actor.keys.signSecret);
const testRoot = () => process.env.CHAFF_TEST_DB_ROOT ?? tmpdir();
export function storageHeadroom() {
  const { bavail, blocks } = statfsSync(testRoot(), { bigint: true });
  return bavail * 4n >= blocks;
}

export async function listenTestService(server) {
  // Windows can allocate ports from a range that includes Fetch's blocked ports.
  for (let attempt = 0; ; attempt++) {
    const ready = once(server, 'listening');
    server.listen(randomInt(32_768, 61_000), '127.0.0.1');
    try {
      await ready;
      return server.address().port;
    } catch (error) {
      if (attempt === 7 || !['EADDRINUSE', 'EACCES'].includes(error.code)) throw error;
    }
  }
}

export async function fixture(t, { guardRoot } = {}) {
  const dir = await mkdtemp(join(testRoot(), 'chaff-tested-service-'));
  const guardDir = guardRoot ? await mkdtemp(join(guardRoot, 'chaff-guard-')) : dir;
  const dbPath = join(dir, 'app.db');
  const guardPath = join(guardDir, 'guard.db');
  const secret = randomBytes(32);
  process.env.CHAFF_GUARD_PATH = guardPath;
  process.env.CHAFF_CSRF_KEY = b64(secret);
  const initialized = spawnSync(process.execPath, [
    fileURLToPath(new URL('../../scripts/migrate.mjs', import.meta.url)), '--init', dbPath,
  ], { encoding: 'utf8' });
  assert.equal(initialized.status, 0, initialized.stderr);
  const operator = await testOperator(guardDir, guardPath);
  let server;
  let address;
  function inspect(work, path = dbPath, readOnly = true) {
    const db = new DatabaseSync(path, { readOnly });
    try { return work(db); } finally { db.close(); }
  }
  function createActor(db, handle) {
    const keys = generateDeviceKeys();
    const device = { accountId: randomBytes(32), deviceId: randomBytes(32), signPk: keys.signPublic, kemPk: keys.kemPublic };
    const genesis = encode('Genesis', { device });
    const head = hash(genesis);
    const password = encode('Password', { profile: 1, salt: randomBytes(16), tag: randomBytes(32) });
    const sig = ml_dsa87.sign(genesis, keys.signSecret);
    db.prepare('INSERT INTO accounts VALUES (?,?,?,?,?,1,?,1)').run(device.accountId, handle, password, genesis, sig, head);
    db.prepare('INSERT INTO devices VALUES (?,?,?,?,1,NULL)').run(device.deviceId, device.accountId, device.signPk, device.kemPk);
    const token = randomBytes(32);
    const sid = randomBytes(32);
    const csrf = createHmac('sha256', secret).update(sid).digest();
    const now = Date.now();
    db.prepare('INSERT INTO sessions VALUES (?,?,?,?,?,3,?,?,?,?,0)').run(
      hash(token), sid, device.accountId, device.deviceId, hash(csrf), now, now + 600000, now + 1200000, now + 290000,
    );
    return { device, keys, head, genesis, sid, csrf, cookie: '__Host-chaff=' + b64(token) };
  }
  const [alice, bob, other] = inspect((db) => ['alice_flow', 'bob_flow', 'other_flow'].map((handle) => createActor(db, handle)), dbPath, false);
  async function start() {
    server = await createServer({ origin, rpId: 'localhost', dbPath, port: 8787 });
    address = 'http://127.0.0.1:' + await listenTestService(server);
  }
  async function stop() {
    if (!server) return;
    const closed = once(server, 'close');
    server.close();
    await closed;
    await closeDb();
    server = undefined;
  }
  t.after(async () => {
    await stop();
    await rm(dir, { recursive: true, force: true });
    if (guardRoot) await rm(guardDir, { recursive: true, force: true });
  });
  function command(actor, op, input, requestId = randomBytes(32)) {
    const command = {
      op, requestId, sessionId: actor.sid, deviceId: actor.device.deviceId,
      expiresMs: BigInt(Date.now() + 90_000), payload: encode('Q-' + op.replaceAll('/', '-'), input),
    };
    return encode('SignedCommand', { command, sig: sign('Command', command, actor) });
  }
  async function post(actor, op, input, options = {}) {
    const suffix = op.replaceAll('/', '-');
    const response = await fetch((options.address ?? address) + '/v1/' + op, {
      method: 'POST',
      signal: options.signal,
      headers: { Origin: origin, Cookie: actor.cookie, 'X-CSRF-Token': b64(actor.csrf),
        'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', ...options.headers },
      body: options.wire ?? (options.unsigned ? encode('Q-' + suffix, input) : command(actor, op, input, options.requestId)),
    });
    const bytes = new Uint8Array(await response.arrayBuffer());
    return { status: response.status, data: decode(response.ok ? 'P-' + suffix : 'Error', bytes) };
  }
  function ok(response) {
    assert.equal(response.status, 200, response.data.code);
    return response.data;
  }
  function rejected(response, status, code) {
    assert.equal(response.status, status, response.data.code);
    assert.equal(response.data.code, code);
  }
  async function publish() {
    const invite = {
      conversationId: randomBytes(32), archiveId: randomBytes(32), inviteId: randomBytes(32),
      fromAccount: alice.device.accountId, toAccount: bob.device.accountId, fromHead: alice.head, toHead: bob.head,
      issuer: alice.device.deviceId, expiresMs: BigInt(Date.now() + 120_000),
    };
    const inviteBytes = encode('Invite', invite);
    ok(await post(alice, 'invite', { invite: inviteBytes, sig: sign('Invite', invite, alice) }, { requestId: invite.inviteId }));
    const accept = { inviteHash: hash(inviteBytes), issuer: bob.device.deviceId };
    ok(await post(bob, 'invite/accept', { acceptance: encode('AcceptInvite', accept), sig: sign('AcceptInvite', accept, bob) }));
    const t = { resetId: invite.inviteId, conversationId: invite.conversationId, sourceEpoch: 0, destinationEpoch: 1,
      sourceManifestDigest: new Uint8Array(64), membershipRevision: 1, archiveId: invite.archiveId };
    const root = randomBytes(32);
    const recipients = [alice.device, bob.device].sort((a, b) => Buffer.compare(a.deviceId, b.deviceId));
    const deliveries = recipients.map((recipient) => wrapRoot(root, {
      mode: 1, recipientAccount: recipient.accountId, recipientDevice: recipient.deviceId,
      kemPk: recipient.kemPk, signerDevice: alice.device.deviceId,
    }, t, alice.keys.signSecret));
    const { conversationId, archiveId } = invite;
    const chain = hash(encode('EmptyArchive', { conversationId, archiveId, epoch: 1 }));
    const manifest = hash(encode('ArchiveEnd', { chain, rows: 0n, objects: 0n, bytes: 0n }));
    const commit = { inviteHash: accept.inviteHash, acceptHash: hash(encode('AcceptInvite', accept)), manifest,
      envelopeSet: hash(encode('DeliverySet', { hashes: deliveries.map(hash) })) };
    ok(await post(alice, 'invite/finish', { conversationId, deliveries, commitSig: sign('BootstrapCommit', commit, alice) }));
    return { conversationId, archiveId, epoch: 1, manifest, root, chain,
      scope: { conversationId, archiveId, epoch: 1, resetId: new Uint8Array(32), target: 0 } };
  }
  await start();
  return { alice, bob, other, dbPath, guardPath, operator, get address() { return address; }, get server() { return server; },
    post, ok, rejected, command, publish, inspect, start, stop };
}
