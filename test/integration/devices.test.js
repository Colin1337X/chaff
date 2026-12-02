import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { chromium } from 'playwright';
import { generateDeviceKeys, unwrapRoot, wrapRoot } from '../../src/client/crypto.js';
import { closeDb } from '../../src/server/db.js';
import { createServer } from '../../src/server/http.js';
import { decode, encode } from '../../src/shared/encoding.js';

const origin = 'https://localhost';
const hash = (bytes) => createHash('sha3-512').update(bytes).digest();
const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
const detached = (type, value, signer) => ml_dsa87.sign(encode(type, value), signer.keys.signSecret);
const asEmpty = () => new Uint8Array();

function createDevice(accountId = randomBytes(32)) {
  const keys = generateDeviceKeys();
  return { keys, device: { accountId, deviceId: randomBytes(32), signPk: keys.signPublic, kemPk: keys.kemPublic } };
}

test('T05 enrollment, guarded invitation, welcome and revocation', { timeout: 60000 }, async (t) => {
  const directory = await mkdtemp(join(process.env.CHAFF_TEST_DB_ROOT ?? tmpdir(), 'chaff-devices-'));
  const dbPath = join(directory, 'app.db');
  const guardPath = join(directory, 'guard.db');
  const serviceKey = randomBytes(32);
  process.env.CHAFF_GUARD_PATH = guardPath;
  process.env.CHAFF_CSRF_KEY = b64(serviceKey);
  const migration = fileURLToPath(new URL('../../scripts/migrate.mjs', import.meta.url));
  const seeded = spawnSync(process.execPath, [migration, '--init', dbPath], { encoding: 'utf8' });
  assert.equal(seeded.status, 0, seeded.stderr);
  let server;
  let base;
  t.after(async () => {
    await stop();
    await rm(directory, { recursive: true, force: true });
  });

  function inspect(path, work, readOnly = true) {
    const db = new DatabaseSync(path, { readOnly });
    try { return work(db); } finally { db.close(); }
  }
  const scalar = (query, path = dbPath) => inspect(path, (db) => Object.values(db.prepare(query).get())[0]);
  async function start() {
    server = await createServer({ origin, rpId: 'localhost', dbPath, port: 8787 });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    base = 'http://127.0.0.1:' + server.address().port;
  }
  async function stop() {
    if (!server) return;
    const stopped = once(server, 'close');
    server.close();
    await stopped;
    await closeDb();
    server = undefined;
  }

  const alice = createDevice();
  const bob = createDevice();
  const other = createDevice();
  const newcomer = createDevice(alice.device.accountId);
  function seedAccount(db, profile, handle) {
    const { device } = profile;
    const genesis = encode('Genesis', { device });
    const sig = detached('Genesis', { device }, profile);
    // The S02 suite exercises real password and passkey ceremonies. Start this
    // isolated S03 fixture at their post-transaction database boundary.
    const passwordBlob = encode('Password', { profile: 1, salt: randomBytes(16), tag: randomBytes(32) });
    db.prepare('INSERT INTO accounts VALUES (?,?,?,?,?,1,?,1)').run(device.accountId, handle, passwordBlob, genesis, sig, hash(genesis));
    db.prepare('INSERT INTO devices VALUES (?,?,?,?,1,NULL)').run(device.deviceId, device.accountId, device.signPk, device.kemPk);
    return hash(genesis);
  }
  function seedSession(db, profile, bound) {
    const token = randomBytes(32);
    const sid = randomBytes(32);
    const csrf = createHmac('sha256', serviceKey).update(sid).digest();
    const now = Date.now();
    db.prepare('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,0)').run(
      hash(token), sid, profile.device.accountId, bound ? profile.device.deviceId : null,
      hash(csrf), bound ? 3 : 2, now, now + 900000, now + 1800000, bound ? now + 290000 : 0,
    );
    return { sid, csrf, cookie: '__Host-chaff=' + b64(token), profile };
  }
  const fixtures = inspect(dbPath, (db) => ({
    aliceHead: seedAccount(db, alice, 'alice_fixture'),
    bobHead: seedAccount(db, bob, 'bob_fixture'),
    otherHead: seedAccount(db, other, 'other_fixture'),
    alice: seedSession(db, alice, true), bob: seedSession(db, bob, true),
    other: seedSession(db, other, true), newcomer: seedSession(db, newcomer, false),
  }), false);
  await start();

  function command(actor, op, value, requestId = randomBytes(32)) {
    const command = { op, requestId, sessionId: actor.sid, deviceId: actor.profile.device.deviceId,
      expiresMs: BigInt(Date.now() + 90000), payload: encode('Q-' + op.replaceAll('/', '-'), value) };
    return encode('SignedCommand', { command, sig: detached('Command', command, actor.profile) });
  }
  async function post(actor, op, value, signed = false, raw = false) {
    const suffix = op.replaceAll('/', '-');
    const body = raw ? value : signed ? command(actor, op, value) : encode('Q-' + suffix, value);
    const r = await fetch(base + '/v1/' + op, { method: 'POST', headers: {
      Origin: origin, Cookie: actor.cookie, 'X-CSRF-Token': b64(actor.csrf),
      'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store',
    }, body });
    const bytes = new Uint8Array(await r.arrayBuffer());
    return { code: r.status, value: decode(r.ok ? 'P-' + suffix : 'Error', bytes), cookie: r.headers.get('set-cookie') };
  }
  function ok(result) {
    assert.equal(result.code, 200, result.value.code);
    return result.value;
  }
  function denied(result, status, label) {
    assert.equal(result.code, status, result.value.code);
    assert.equal(result.value.code, label);
  }
  const { alice: a, bob: b, other: foreign, newcomer: pendingDevice } = fixtures;
  const invite = {
    conversationId: randomBytes(32), archiveId: randomBytes(32), inviteId: randomBytes(32),
    fromAccount: alice.device.accountId, toAccount: bob.device.accountId, fromHead: fixtures.aliceHead,
    toHead: fixtures.bobHead, issuer: alice.device.deviceId, expiresMs: BigInt(Date.now() + 180000),
  };
  const inviteBytes = encode('Invite', invite);
  const t0 = {
    resetId: invite.inviteId, conversationId: invite.conversationId, sourceEpoch: 0, destinationEpoch: 1,
    sourceManifestDigest: new Uint8Array(64), membershipRevision: 1, archiveId: invite.archiveId,
  };
  const keyQuery = { conversationId: invite.conversationId, epoch: 1 };
  const chain = hash(encode('EmptyArchive', { conversationId: invite.conversationId, epoch: 1, archiveId: invite.archiveId }));
  const manifest = hash(encode('ArchiveEnd', { chain, rows: 0n, objects: 0n, bytes: 0n }));
  const root = randomBytes(32);
  let receipt;
  let enrollment;
  let approvedEvent;
  let approved;

  await t.test('lookup is exact and an accepted invite publishes only a valid D16 commitment', async () => {
    const request = { accountId: bob.device.accountId, afterRevision: 0 };
    denied(await post(a, 'roster', request), 403, 'DENIED');
    denied(await post(a, 'contact', { handle: 'bob_other' }, true), 404, 'ABSENT');
    assert.deepEqual(ok(await post(a, 'contact', { handle: 'bob_fixture' }, true)).accountId, Uint8Array.from(bob.device.accountId));
    assert.deepEqual(hash(ok(await post(a, 'roster', request)).genesis), fixtures.bobHead);
    const signed = command(a, 'invite', { invite: inviteBytes, sig: detached('Invite', invite, alice) }, invite.inviteId);
    ok(await post(a, 'invite', signed, true, true));
    const accept = { inviteHash: hash(inviteBytes), issuer: bob.device.deviceId };
    ok(await post(b, 'invite/accept', { acceptance: encode('AcceptInvite', accept), sig: detached('AcceptInvite', accept, bob) }, true));
    denied(await post(b, 'keys', keyQuery, true), 403, 'DENIED');
    const deliveries = [alice, bob].sort((x, y) => Buffer.compare(x.device.deviceId, y.device.deviceId)).map(({ device }) =>
      wrapRoot(root, { mode: 1, recipientAccount: device.accountId, recipientDevice: device.deviceId,
        kemPk: device.kemPk, signerDevice: alice.device.deviceId }, t0, alice.keys.signSecret));
    const deliveryHashes = deliveries.map(hash);
    const commitment = {
      inviteHash: hash(inviteBytes), acceptHash: hash(encode('AcceptInvite', accept)), manifest,
      envelopeSet: hash(encode('DeliverySet', { hashes: deliveryHashes })),
    };
    const finish = { conversationId: invite.conversationId, deliveries, commitSig: detached('BootstrapCommit', commitment, alice) };
    for (const key of Object.keys(commitment)) {
      const sig = detached('BootstrapCommit', { ...commitment, [key]: randomBytes(64) }, alice);
      denied(await post(a, 'invite/finish', { ...finish, commitSig: sig }, true), 400, 'INVALID');
    }
    denied(await post(a, 'invite/finish', { ...finish, commitSig: detached('BootstrapCommit', commitment, bob) }, true), 400, 'INVALID');
    denied(await post(a, 'invite/finish', { ...finish, deliveries: deliveries.slice().reverse() }, true), 400, 'INVALID');
    assert.equal(scalar('SELECT count(*) FROM conversations'), 0);
    assert.equal(scalar('SELECT counter FROM guarded_state', guardPath), 0);
    const wire = command(a, 'invite/finish', finish);
    const issued = await Promise.all([post(a, 'invite/finish', wire, true, true), post(a, 'invite/finish', wire, true, true)]);
    assert.ok(issued.every((result) => result.code === 200 && result.value.epoch === 1));
    assert.equal(scalar('SELECT count(*) FROM conversations'), 1);
    assert.equal(scalar('SELECT counter FROM guarded_state', guardPath), 1);

    await stop();
    await start();
    const keys = ok(await post(b, 'keys', keyQuery, true));
    receipt = keys.receipt;
    const proof = decode('Proof', keys.receipt);
    const original = decode('BootstrapReceipt', proof.receipt);
    assert.equal(ml_dsa87.verify(original.commitSig, encode('BootstrapCommit', commitment), alice.device.signPk), true);
    assert.ok(proof.deliveryHashes.some((digest) => Buffer.from(digest).equals(hash(keys.delivery))));
    assert.deepEqual(unwrapRoot(keys.delivery, bob.keys.kemSecret, alice.device.signPk, t0), Uint8Array.from(root));
    denied(await post(foreign, 'keys', keyQuery, true), 403, 'DENIED');
  });

  await t.test('account-only enrollment checks the exact deadline, identity and both approved keys', async () => {
    const options = ok(await post(pendingDevice, 'auth/options', { action: 4 }));
    const enroll = { device: newcomer.device, sessionId: pendingDevice.sid, challenge: options.challenge, expiresMs: options.expiresMs };
    const submit = (value) => post(pendingDevice, 'device/enroll', { enroll: encode('Enroll', value), sig: detached('Enroll', value, newcomer) });
    denied(await submit({ ...enroll, expiresMs: options.expiresMs + 1n }), 401, 'AUTH');
    denied(await submit({ ...enroll, sessionId: randomBytes(32) }), 401, 'AUTH');
    ok(await submit(enroll));
    denied(await submit(enroll), 401, 'AUTH');
    enrollment = encode('Enroll', enroll);
    assert.equal(ok(await post(a, 'device/pending', {})).entries.length, 1);
    assert.equal(ok(await post(b, 'device/pending', {})).entries.length, 0);
    denied(await post(pendingDevice, 'keys', keyQuery), 403, 'DENIED');
    const member = {
      accountId: alice.device.accountId, revision: 2, previous: fixtures.aliceHead, action: 1,
      device: newcomer.device, enrollDigest: hash(enrollment), approver: alice.device.deviceId,
    };
    const event = (member) => encode('Event', { member, sig: detached('Member', member, alice) });
    for (const k of ['kemPk', 'signPk']) {
      denied(await post(a, 'device/welcome', { event: event({ ...member, device: { ...member.device, [k]: other.device[k] } }) }, true), 400, 'INVALID');
    }
    approvedEvent = event(member);
    const approved = await Promise.all([
      post(a, 'device/welcome', { event: approvedEvent }, true), post(a, 'device/welcome', { event: approvedEvent }, true),
    ]);
    assert.deepEqual(approved.map((result) => result.code).sort(), [200, 409]);
    assert.equal(scalar('SELECT memberRev FROM conversations'), 2);
    assert.equal(scalar('SELECT count(*) FROM events'), 1);
  });

  await t.test('same-epoch welcome binds the active account, roster and recipient', async () => {
    const options = ok(await post(pendingDevice, 'auth/options', { action: 3 }));
    const bind = { sessionId: pendingDevice.sid, challenge: options.challenge, deviceId: newcomer.device.deviceId, expiresMs: options.expiresMs };
    const response = await post(pendingDevice, 'auth/bind', { proof: encode('Bind', bind), sig: detached('Bind', bind, newcomer) });
    const bound = ok(response);
    approved = { sid: bound.sessionId, csrf: bound.csrf, cookie: response.cookie.split(';')[0], profile: newcomer };
    denied(await post(approved, 'keys', keyQuery, true), 404, 'ABSENT');
    const welcome = { ...t0, resetId: randomBytes(32), sourceEpoch: 1, sourceManifestDigest: manifest, membershipRevision: 2 };
    const target = { mode: 4, recipientAccount: newcomer.device.accountId, recipientDevice: newcomer.device.deviceId, kemPk: newcomer.device.kemPk };
    const from = (actor, t = welcome) => wrapRoot(root, { ...target, signerDevice: actor.device.deviceId }, t, actor.keys.signSecret);
    denied(await post(b, 'device/deliver', { delivery: from(bob) }, true), 403, 'DENIED');
    denied(await post(a, 'device/deliver', { delivery: from(alice, { ...welcome, membershipRevision: 1 }) }, true), 409, 'STALE');
    const delivery = from(alice);
    ok(await post(a, 'device/deliver', { delivery }, true));
    const keys = ok(await post(approved, 'keys', keyQuery, true));
    assert.deepEqual(keys.receipt, receipt);
    assert.deepEqual(keys.delivery, delivery);
    assert.deepEqual(unwrapRoot(keys.delivery, newcomer.keys.kemSecret, alice.device.signPk, welcome), Uint8Array.from(root));
    denied(await post(a, 'device/deliver', { delivery: from(alice) }, true), 409, 'CONFLICT');
  });

  await t.test('revocation atomically freezes key access, invalidates sessions and persists history', async () => {
    const value = {
      accountId: alice.device.accountId, revision: 3, previous: hash(approvedEvent), action: 2,
      device: newcomer.device, enrollDigest: new Uint8Array(64), approver: alice.device.deviceId,
    };
    const event = encode('Event', { member: value, sig: detached('Member', value, alice) });
    assert.equal(ok(await post(a, 'device/revoke', { event }, true)).revision, 3);
    assert.equal(scalar('SELECT counter FROM guarded_state', guardPath), 2);
    assert.equal(scalar('SELECT generation FROM conversations'), 1);
    assert.equal(scalar('SELECT count(*) FROM events'), 2);
    denied(await post(approved, 'keys', keyQuery, true), 401, 'AUTH');
    denied(await post(a, 'keys', keyQuery, true), 423, 'LOCKED');
    denied(await post(b, 'keys', keyQuery, true), 423, 'LOCKED');
    const lineage = ok(await post(b, 'reset/lineage', { conversationId: invite.conversationId, afterEpoch: 0 }, true));
    assert.deepEqual(lineage.proofs[0], receipt);
    await stop();
    await start();
    denied(await post(b, 'keys', keyQuery, true), 423, 'LOCKED');
    const roster = ok(await post(b, 'roster', { accountId: alice.device.accountId, afterRevision: 1 }));
    assert.deepEqual(roster.events.map((bytes) => decode('Event', bytes).member.action), [1, 2]);
  });
});

test('T05 browser worker installs guarded roots and detects conflicting vault writers', {
  skip: process.env.CHAFF_TEST_CHROME ? false : 'Set CHAFF_TEST_CHROME to a Chromium executable',
  timeout: 75000,
}, async (t) => {
  const directory = await mkdtemp(join(process.env.CHAFF_TEST_DB_ROOT ?? tmpdir(), 'chaff-browser-t05-'));
  const dbPath = join(directory, 'app.db');
  const guardPath = join(directory, 'guard.db');
  const serviceKey = randomBytes(32);
  process.env.CHAFF_GUARD_PATH = guardPath;
  process.env.CHAFF_CSRF_KEY = b64(serviceKey);
  const configPath = join(directory, 'openssl.cnf');
  const keyPath = join(directory, 'tls.key');
  const certificatePath = join(directory, 'tls.pem');
  await writeFile(configPath, '[req]\ndistinguished_name=dn\n[dn]\nCN=localhost\n');
  const certificate = spawnSync(process.env.CHAFF_TEST_OPENSSL ?? 'openssl', [
    'req', '-config', configPath, '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath,
    '-out', certificatePath, '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
  ], { encoding: 'utf8' });
  let app;
  let proxy;
  let browser;
  t.after(async () => {
    await browser?.close();
    for (const server of [proxy, app]) if (server?.listening) {
      const stopped = once(server, 'close');
      server.close();
      await stopped;
    }
    await closeDb();
    await rm(directory, { recursive: true, force: true });
  });
  assert.equal(certificate.status, 0, certificate.stderr);
  const migration = fileURLToPath(new URL('../../scripts/migrate.mjs', import.meta.url));
  const initialized = spawnSync(process.execPath, [migration, '--init', dbPath], { encoding: 'utf8' });
  assert.equal(initialized.status, 0, initialized.stderr);
  const client = new URL('../../dist/client/', import.meta.url);
  const built = JSON.parse(await readFile(new URL('asset-manifest.json', client)));
  const sources = new Map([
    ['/shared/encoding.js', await readFile(new URL('../../src/shared/encoding.js', import.meta.url))],
    ['/shared/errors.js', await readFile(new URL('../../src/shared/errors.js', import.meta.url))],
    ['/worker.js', await readFile(new URL(built.cryptoWorker, client))],
  ]);
  proxy = createHttps({ key: await readFile(keyPath), cert: await readFile(certificatePath) }, (req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' }).end('<!doctype html><title>Chaff synthetic T05</title>');
    } else if (sources.has(req.url)) {
      res.writeHead(200, { 'Content-Type': 'text/javascript' }).end(sources.get(req.url));
    } else if (app && req.url.startsWith('/v1/')) {
      const upstream = request({ hostname: '127.0.0.1', port: app.address().port, path: req.url, method: req.method,
        headers: req.headers }, (reply) => { res.writeHead(reply.statusCode, reply.headers); reply.pipe(res); });
      upstream.on('error', () => res.writeHead(502).end());
      req.pipe(upstream);
    } else res.writeHead(404).end();
  });
  proxy.listen(0, '127.0.0.1');
  await once(proxy, 'listening');
  const address = 'https://localhost:' + proxy.address().port;
  browser = await chromium.launch({ executablePath: process.env.CHAFF_TEST_CHROME });

  async function instance(accountId) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    await page.goto(address);
    const init = { accountId, deviceId: randomBytes(32), unlockSecret: randomBytes(32) };
    const birth = await page.evaluate(async (data) => {
      const { encode, decode } = await import('/shared/encoding.js');
      const rand = () => crypto.getRandomValues(new Uint8Array(32));
      const b64 = (value) => btoa(String.fromCharCode(...value)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
      const init = Object.fromEntries(Object.entries(data).map(([key, bytes]) => [key, Uint8Array.from(bytes)]));
      const worker = new Worker('/worker.js', { type: 'module' });
      let session;
      async function rpc(type, value, target = worker) {
        const requestId = rand();
        const answer = await new Promise((resolve, reject) => {
          const wait = setTimeout(() => reject(Error('Worker timed out on ' + type)), 8000);
          target.addEventListener('message', ({ data }) => {
            clearTimeout(wait);
            resolve(data);
          }, { once: true });
          target.postMessage({ requestId, type, payload: encode('W-' + type, value) });
        });
        if (!answer.ok) throw Error(answer.errorCode);
        return answer.payload;
      }
      async function api(op, input, sign = false, requestId = rand()) {
        const suffix = op.replaceAll('/', '-');
        let body = input && encode('Q-' + suffix, input);
        if (input && sign) {
          const command = { requestId, op, sessionId: session.sessionId, deviceId: init.deviceId,
            payload: body, expiresMs: BigInt(Date.now() + 90000) };
          body = await rpc('SIGN', { command });
        }
        const response = await fetch('/v1/' + op, input ? { method: 'POST', body, headers: {
          'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-CSRF-Token': b64(session.csrf),
        } } : {});
        const bytes = new Uint8Array(await response.arrayBuffer());
        if (!response.ok) throw Error(op + ' ' + decode('Error', bytes).code);
        const result = decode('P-' + suffix, bytes);
        if (result.csrf) session = result;
        return result;
      }
      Object.assign(window, { init, rpc, api, encode, decode, rand, worker });
      return [...await rpc('INIT', init)];
    }, Object.fromEntries(Object.entries(init).map(([key, bytes]) => [key, [...bytes]])));
    return { context, page, init, birth: decode('NewDevice', Uint8Array.from(birth)) };
  }

  const alice = await instance(randomBytes(32));
  const bob = await instance(randomBytes(32));
  const db = new DatabaseSync(dbPath);
  try {
    for (const [entry, handle] of [[alice, 'browser_alice'], [bob, 'browser_bob']]) {
      const genesis = encode('Genesis', entry.birth.genesis);
      const { device } = entry.birth.genesis;
      const passwordBlob = encode('Password', { profile: 1, salt: randomBytes(16), tag: randomBytes(32) });
      db.prepare('INSERT INTO accounts VALUES (?,?,?,?,?,1,?,1)').run(
        device.accountId, handle, passwordBlob, genesis, entry.birth.sig, hash(genesis),
      );
      db.prepare('INSERT INTO devices VALUES (?,?,?,?,1,NULL)').run(device.deviceId, device.accountId, device.signPk, device.kemPk);
      const token = randomBytes(32);
      const publicId = randomBytes(32);
      const csrf = createHmac('sha256', serviceKey).update(publicId).digest();
      const now = Date.now();
      db.prepare('INSERT INTO sessions VALUES (?,?,?,?,?,3,?,?,?,?,0)').run(
        hash(token), publicId, device.accountId, device.deviceId, hash(csrf), now, now + 600000, now + 1200000, now + 299000,
      );
      await entry.context.addCookies([{ name: '__Host-chaff', value: b64(token), url: address, httpOnly: true,
        secure: true, sameSite: 'Strict' }]);
    }
  } finally {
    db.close();
  }
  app = await createServer({ origin: address, rpId: 'localhost', dbPath, port: 8787 });
  app.listen(0, '127.0.0.1');
  await once(app, 'listening');
  for (const [side, other] of [[alice, bob], [bob, alice]]) {
    const bytes = encode('Genesis', other.birth.genesis);
    await side.page.evaluate(async ({ genesis, digest }) => {
      await api('bootstrap');
      await rpc('CHECK_CONTACT', { genesis: decode('Genesis', Uint8Array.from(genesis)), expectedDigest: Uint8Array.from(digest) });
    }, { genesis: [...bytes], digest: [...hash(bytes)] });
  }
  const a = alice.birth.genesis.device;
  const b = bob.birth.genesis.device;
  const invite = {
    conversationId: randomBytes(32), archiveId: randomBytes(32), inviteId: randomBytes(32),
    fromAccount: a.accountId, toAccount: b.accountId, issuer: a.deviceId,
    fromHead: hash(encode('Genesis', alice.birth.genesis)), toHead: hash(encode('Genesis', bob.birth.genesis)),
    expiresMs: BigInt(Date.now() + 200000),
  };
  const inviteWire = encode('Invite', invite);
  await alice.page.evaluate(async (wire) => {
    const invite = Uint8Array.from(wire);
    await api('contact', { handle: 'browser_bob' }, true);
    const sig = await rpc('INVITE', { action: 1, payload: invite });
    await api('invite', { invite, sig }, true, decode('Invite', invite).inviteId);
  }, [...inviteWire]);
  const accept = { inviteHash: hash(inviteWire), issuer: b.deviceId };
  await bob.page.evaluate(async (wire) => {
    const acceptance = Uint8Array.from(wire);
    const sig = await rpc('INVITE', { action: 2, payload: acceptance });
    await api('invite/accept', { acceptance, sig }, true);
  }, [...encode('AcceptInvite', accept)]);
  await alice.page.evaluate(async () => {
    const { entries } = await api('conversations', {}, true);
    const row = decode('Summary', entries[0]);
    const task = { action: 3, payload: encode('StartBootstrap', {
      invite: decode('SignedInvite', row.invite), accept: decode('SignedAcceptance', row.acceptance), memberRev: 1,
    }) };
    const first = await rpc('INVITE', task);
    const retry = await rpc('INVITE', task);
    if (first.length !== retry.length || !first.every((byte, index) => byte === retry[index])) throw Error('retry bytes changed');
    await api('invite/finish', decode('Q-invite-finish', first), true);
  });
  const chunk = randomBytes(193);
  const messageId = await alice.page.evaluate(async ({ cid, archiveId, bytes, digest }) => {
    const conversationId = Uint8Array.from(cid);
    const archive = Uint8Array.from(archiveId);
    const latest = await api('keys', { conversationId, epoch: 1 }, true);
    await rpc('WELCOME', { action: 3, payload: encode('Install', {
      delivery: decode('Delivery', latest.delivery), proof: decode('Proof', latest.receipt),
    }) });
    const messageId = rand();
    const attachmentId = rand();
    const context = { conversationId, epoch: 1, archiveId: archive, senderDeviceId: init.deviceId, messageId,
      objectId: messageId, chunkIndex: 0, chunkCount: 1, purpose: 1 };
    const body = encode('Body', {
      version: 1, kind: 1, conversationId, messageId, authorAccountId: init.accountId,
      authorDeviceId: init.deviceId, text: '<img> literal markup', createdMs: 2n,
      attachments: [{ attachmentId, name: 'hello.bin', mime: 'application/octet-stream',
        length: BigInt(bytes.length), chunkCount: 1, digest: Uint8Array.from(digest) }],
    });
    const first = await rpc('SEAL', { context, input: body });
    const repeated = await rpc('SEAL', { context, input: body });
    if (!first.every((byte, index) => byte === repeated[index])) throw Error('Cell changed on worker retry');
    const fileContext = { ...context, objectId: attachmentId, purpose: 2 };
    const file = await rpc('SEAL', { context: fileContext, input: Uint8Array.from(bytes) });
    const scope = { conversationId, epoch: 1, archiveId: archive, target: 0, resetId: new Uint8Array(32) };
    const refs = [];
    for (const envelope of [first, file]) {
      const object = decode('Envelope', envelope);
      const { hash } = await api('put', { scope, object }, true);
      const { objectId, chunkIndex, chunkCount, purpose } = object.context;
      refs.push({ objectId, chunkIndex, chunkCount, purpose, hash, length: envelope.length });
    }
    await api('append', { conversationId, epoch: 1, archiveId: archive, refs }, true);
    const status = await api('append/status', { conversationId, epoch: 1, messageId }, true);
    if (status.present !== 1) throw Error('Committed message was not acknowledged');
    return [...messageId];
  }, { cid: [...invite.conversationId], archiveId: [...invite.archiveId], bytes: [...chunk], digest: [...hash(chunk)] });
  const result = await bob.page.evaluate(async ({ cid, expectedMessage }) => {
    const duplicate = new Worker('/worker.js', { type: 'module' });
    let conflict;
    try { await rpc('UNLOCK', init, duplicate); } catch (error) { conflict = error.message; }
    duplicate.terminate();
    const response = await api('keys', { conversationId: Uint8Array.from(cid), epoch: 1 }, true);
    const delivery = decode('Delivery', response.delivery);
    const proof = decode('Proof', response.receipt);
    const changed = decode('BootstrapReceipt', proof.receipt);
    changed.commitSig[0] ^= 1;
    let tampered;
    try { await rpc('WELCOME', { action: 3, payload: encode('Install', {
      delivery, proof: { ...proof, receipt: encode('BootstrapReceipt', changed) },
    }) }); } catch (error) { tampered = error.message; }
    await rpc('LOCK', {});
    const reopened = new Worker('/worker.js', { type: 'module' });
    await rpc('UNLOCK', init, reopened);
    const installed = await rpc('WELCOME', { action: 3, payload: encode('Install', { delivery, proof }) }, reopened);
    const command = async (op, input) => {
      const session = await api('bootstrap');
      const suffix = op.replaceAll('/', '-');
      const command = { op, requestId: rand(), deviceId: init.deviceId, sessionId: session.sessionId,
        expiresMs: BigInt(Date.now() + 90000), payload: encode('Q-' + suffix, input) };
      const wire = await rpc('SIGN', { command }, reopened);
      const csrf = btoa(String.fromCharCode(...session.csrf)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
      const response = await fetch('/v1/' + op, { method: 'POST', body: wire, headers: {
        'Cache-Control': 'no-store', 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': csrf,
      } });
      return decode('P-' + suffix, new Uint8Array(await response.arrayBuffer()));
    };
    const conversationId = Uint8Array.from(cid);
    const { rows } = await command('list', { conversationId, epoch: 1, after: 0n });
    const row = rows[0];
    if (!row.messageId.every((byte, index) => byte === expectedMessage[index])) throw Error('Unknown message');
    const scope = { conversationId, archiveId: delivery.wrapped.aad.target.t.archiveId, epoch: 1,
      resetId: new Uint8Array(32), target: 0 };
    const cell = (await command('get', { scope, hash: row.refs[0].hash })).object;
    const file = (await command('get', { scope, hash: row.refs[1].hash })).object;
    let wrongAuthor;
    try { await rpc('OPEN', { envelope: cell, row: { ...row, originalDevice: rand() } }, reopened); }
    catch (error) { wrongAuthor = error.message; }
    const opened = decode('Opened', await rpc('OPEN', { envelope: cell, row }, reopened));
    const attachment = decode('Attachment', opened.attachment);
    const downloaded = decode('Opened', await rpc('OPEN', { envelope: file, row }, reopened));
    const name = 'chaff-v1/' + [init.accountId, init.deviceId].map((bytes) => Array.from(bytes,
      (byte) => byte.toString(16).padStart(2, '0')).join('')).join('/');
    const db = await new Promise((resolve, reject) => {
      const req = indexedDB.open(name, 1);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    const changeGeneration = db.transaction('records', 'readwrite');
    const keys = changeGeneration.objectStore('records');
    const primary = 'KeyBox/' + name.split('/').at(-1);
    let rootRecords;
    const all = keys.getAllKeys();
    all.onsuccess = () => { rootRecords = all.result.filter((key) => key.startsWith('LocalRoot/')).length; };
    const existing = keys.get(primary);
    existing.onsuccess = () => {
      const record = decode('Vault', existing.result);
      record.generation++;
      keys.put(encode('Vault', record), primary);
    };
    await new Promise((resolve) => { changeGeneration.oncomplete = resolve; });
    db.close();
    let cas;
    try { await rpc('WELCOME', { action: 3, payload: encode('Install', { delivery, proof }) }, reopened); }
    catch (error) { cas = error.message; }
    reopened.terminate();
    return { conflict, tampered, cas, installed: installed.length, rootRecords, wrongAuthor,
      text: opened.text, attachmentName: attachment.name, downloaded: [...downloaded.chunk] };
  }, { cid: [...invite.conversationId], expectedMessage: messageId });
  assert.deepEqual(result, { conflict: 'CONFLICT', tampered: 'VERIFY', cas: 'CONFLICT', installed: 0, rootRecords: 1,
    wrongAuthor: 'VERIFY', text: '<img> literal markup', attachmentName: 'hello.bin', downloaded: [...chunk] });
});
