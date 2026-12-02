import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { generateDeviceKeys } from '../../src/client/crypto.js';
import { closeDb } from '../../src/server/db.js';
import { createServer } from '../../src/server/http.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { listenTestService } from '../helpers/service.js';

const origin = 'https://localhost';
const rpId = 'localhost';
const password = 'Synthetic-only testing passphrase';
const changedPassword = 'Synthetic-only replacement passphrase';
const json = (value) => Buffer.from(JSON.stringify(value));
const fromJson = (value) => JSON.parse(Buffer.from(value).toString('utf8'));
const base64 = (bytes) => Buffer.from(bytes).toString('base64url');
const sha = (value) => createHash('sha256').update(value).digest();

function u16(value) {
  const result = Buffer.alloc(2);
  result.writeUInt16BE(value);
  return result;
}

function u32(value) {
  const result = Buffer.alloc(4);
  result.writeUInt32BE(value);
  return result;
}

function cborBytes(value) {
  assert.ok(value.length < 256);
  return Buffer.concat([Buffer.from([0x58, value.length]), value]);
}

function cborText(value) {
  assert.ok(Buffer.byteLength(value) < 24);
  return Buffer.concat([Buffer.from([0x60 + Buffer.byteLength(value)]), Buffer.from(value)]);
}

// Synthetic ES256 authenticator. Every assertion goes through the pinned
// verifier with a real signature over authenticatorData and clientDataJSON.
function authenticator({ synced = false } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const cose = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]),
    cborBytes(Buffer.from(jwk.x, 'base64url')),
    Buffer.from([0x22]), cborBytes(Buffer.from(jwk.y, 'base64url')),
  ]);
  const id = randomBytes(32);
  const credentialId = base64(id);
  let counter = 0;

  function clientData(type, options, override) {
    return json({ type, challenge: options.challenge, origin, crossOrigin: false, ...override.client });
  }

  function authData(options, counter, at, override) {
    const name = options.rpId ?? options.rp.id;
    const flags = (override.uv === false ? 1 : 5) | (synced ? 0x18 : 0) | (at ? 0x40 : 0);
    return Buffer.concat([sha(override.rpId ?? name), Buffer.from([flags]), u32(counter)]);
  }

  function credential(response) {
    return json({ id: credentialId, rawId: credentialId, type: 'public-key', response, clientExtensionResults: {} });
  }

  return {
    id,
    create(options, override = {}) {
      const data = Buffer.concat([
        authData(options, 0, true, override), Buffer.alloc(16), u16(id.length), id, cose,
      ]);
      const attestation = Buffer.concat([
        Buffer.from([0xa3]), cborText('fmt'), cborText('none'),
        cborText('authData'), cborBytes(data), cborText('attStmt'), Buffer.from([0xa0]),
      ]);
      return credential({
        attestationObject: base64(attestation), clientDataJSON: base64(clientData('webauthn.create', options, override)),
        transports: ['internal'],
      });
    },
    get(options, user, override = {}) {
      const client = clientData('webauthn.get', options, override);
      const data = authData(options, override.counter ?? (synced ? 0 : ++counter), false, override);
      const signature = sign('sha256', Buffer.concat([data, sha(client)]), privateKey);
      return credential({
        authenticatorData: base64(data), clientDataJSON: base64(client), signature: base64(signature), userHandle: base64(user),
      });
    },
  };
}

function session(result) {
  assert.equal(result.status, 200, result.data.code);
  assert.match(result.cookie, /^__Host-chaff=[A-Za-z0-9_-]{43}; Max-Age=\d+; Path=\/; Secure; HttpOnly; SameSite=Strict$/);
  const cookies = result.cookie.split(';')[0];
  return { sid: result.data.sessionId, csrf: result.data.csrf, cookie: cookies };
}

function error(result, status, code) {
  assert.equal(result.status, status);
  assert.equal(result.data.code, code);
}

function signed(s, d, op, value, requestId = randomBytes(32)) {
  const command = {
    op, requestId, sessionId: s.sid, deviceId: d.id, expiresMs: BigInt(Date.now() + 90_000),
    payload: encode('Q-' + op.replaceAll('/', '-'), value),
  };
  return encode('SignedCommand', { command, sig: ml_dsa87.sign(encode('Command', command), d.keys.signSecret) });
}

test('T04 guarded account and session lifecycle', { timeout: 75_000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'chaff-auth-'));
  const appPath = join(dir, 'chaff.db');
  const guardPath = join(dir, 'guard.db');
  const config = { origin, rpId, dbPath: appPath, port: 8787 };
  const csrfKey = randomBytes(32).toString('base64url');
  const migrations = new URL('../../scripts/migrate.mjs', import.meta.url);
  let server;
  let address;
  t.after(async () => {
    try {
      await stop();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  async function start() {
    server = await createServer(config);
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

  async function post(op, s, value, headers = {}, raw = false) {
    const type = op.replaceAll('/', '-');
    const response = await fetch(address + '/v1/' + op, {
      method: 'POST',
      headers: {
        origin, 'content-type': 'application/octet-stream', 'cache-control': 'no-store',
        ...(s && { cookie: s.cookie, 'x-csrf-token': base64(s.csrf) }),
        ...headers,
      },
      body: raw ? value : encode('Q-' + type, value),
    });
    assert.equal(response.headers.get('cache-control'), 'no-store');
    return {
      status: response.status, cookie: response.headers.get('set-cookie'),
      data: decode(response.ok ? 'P-' + type : 'Error', new Uint8Array(await response.arrayBuffer())),
    };
  }

  async function boot(s) {
    const response = await fetch(address + '/v1/bootstrap', { headers: s && { cookie: s.cookie } });
    const type = response.ok ? 'P-bootstrap' : 'Error';
    assert.equal(response.headers.get('cache-control'), 'no-store');
    return {
      status: response.status, cookie: response.headers.get('set-cookie'), data: decode(type, new Uint8Array(await response.arrayBuffer())),
    };
  }

  function inspect(callback, path = appPath, readOnly = true) {
    const db = new DatabaseSync(path, { readOnly });
    try {
      return callback(db);
    } finally {
      db.close();
    }
  }

  const handle = 'synthetic_account';
  const fee = authenticator();
  const device = { id: randomBytes(32), keys: generateDeviceKeys() };
  let accountId;
  let registered;
  let enrolled;
  let secondary;

  async function initiateLogin(s, supplied = password, ip = '192.0.2.25') {
    return post('login', s, { handle, password: supplied }, { 'x-forwarded-for': ip });
  }

  async function successfulLogin(passkey, supplied = password) {
    const initial = session(await boot());
    const step = await initiateLogin(initial, supplied);
    assert.equal(step.status, 200, JSON.stringify(step.data));
    const result = await post('login/finish', initial, {
      challenge: step.data.challenge, credential: passkey.get(fromJson(step.data.options), accountId),
    });
    assert.deepEqual(result.data.accountId, accountId);
    return session(result);
  }

  async function bind(s, override = {}, challenge) {
    const options = challenge ?? (await post('auth/options', s, { action: 3 })).data;
    const value = encode('Bind', { sessionId: s.sid, challenge: options.challenge, deviceId: device.id, expiresMs: options.expiresMs, ...override });
    return post('auth/bind', s, { proof: value, sig: ml_dsa87.sign(value, device.keys.signSecret) });
  }

  async function stepUp(s, passkey) {
    const step = await post('auth/options', s, { action: 1 });
    assert.equal(step.status, 200);
    const verified = await post('auth/verify', s, {
      challenge: step.data.challenge, credential: passkey.get(fromJson(step.data.options), accountId),
    });
    assert.equal(verified.status, 200);
    assert.ok(verified.data.untilMs > BigInt(Date.now()));
    return verified;
  }

  await t.test('startup requires a deliberate, matching schema and guard pair', async () => {
    delete process.env.CHAFF_CSRF_KEY;
    delete process.env.CHAFF_GUARD_PATH;
    await assert.rejects(createServer(config), { code: 'INVALID' });
    process.env.CHAFF_CSRF_KEY = csrfKey;
    process.env.CHAFF_GUARD_PATH = guardPath;
    await assert.rejects(createServer(config), { code: 'UNAVAILABLE' });
    const args = [fileURLToPath(migrations), '--init', appPath];
    const initialized = spawnSync(process.execPath, args, { encoding: 'utf8' });
    assert.equal(initialized.status, 0, initialized.stderr);
    assert.equal(spawnSync(process.execPath, args).status, 1);
    await start();
    assert.equal(inspect((db) => db.prepare('PRAGMA user_version').get().user_version), 3);
    assert.equal(inspect((db) => db.prepare("SELECT count(*) AS total FROM pragma_table_list WHERE strict = 1").get().total), 25);
  });

  await t.test('bootstrap is same-session resumable, Origin and CSRF gate mutations', async () => {
    const anon = session(await boot());
    const stored = inspect((db) => db.prepare('SELECT tokenHash, csrfHash FROM sessions WHERE publicId=?').get(anon.sid));
    const hash512 = (value) => Uint8Array.from(createHash('sha3-512').update(value).digest());
    assert.deepEqual(stored.tokenHash, hash512(Buffer.from(anon.cookie.split('=')[1], 'base64url')));
    assert.deepEqual(stored.csrfHash, hash512(anon.csrf));
    const again = await boot(anon);
    assert.deepEqual(again.data.sessionId, anon.sid);
    assert.deepEqual(again.data.csrf, anon.csrf);
    assert.equal(again.cookie, null);
    error(await post('register', anon, { handle, password }, { origin: 'https://other.invalid' }), 403, 'DENIED');
    error(await post('register', anon, { handle, password }, { 'x-csrf-token': base64(randomBytes(32)) }), 403, 'DENIED');
    error(await post('register', anon, { handle: 'INVALID_case', password }), 400, 'INVALID');
    error(await post('login', anon, { handle, password }, { 'content-type': 'text/plain' }), 400, 'INVALID');
    error(await post('register', anon, new Uint8Array(384 * 1024 + 1), {}, true), 413, 'LIMIT');
    const query = await fetch(address + '/v1/bootstrap?next=anything');
    assert.equal(query.status, 400);
  });

  await t.test('registration verifies the reserved genesis, RP, and UV and commits once', async () => {
    const preauth = session(await boot());
    const reservation = await post('register', preauth, { handle, password });
    assert.equal(reservation.status, 200);
    accountId = reservation.data.accountId;
    const options = fromJson(reservation.data.options);
    assert.equal(options.user.id, base64(accountId));
    assert.equal(options.challenge, base64(reservation.data.challenge));
    assert.equal(options.authenticatorSelection.userVerification, 'required');
    const { signPublic, kemPublic } = device.keys;
    const genesis = (id) => encode('Genesis', { device: { accountId: id, deviceId: device.id, signPk: signPublic, kemPk: kemPublic } });
    const correct = genesis(accountId);
    const proof = (genesis, credential, badSig = false) => ({
      challenge: reservation.data.challenge, credential, genesis,
      genesisSig: badSig ? new Uint8Array(4627) : ml_dsa87.sign(genesis, device.keys.signSecret),
    });
    const valid = fee.create(options);
    const other = session(await boot());
    error(await post('register', other, { handle, password }), 409, 'CONFLICT');
    error(await post('register/finish', other, proof(correct, valid)), 401, 'AUTH');
    error(await post('register/finish', preauth, proof(genesis(randomBytes(32)), valid)), 400, 'INVALID');
    error(await post('register/finish', preauth, proof(correct, valid, true)), 400, 'INVALID');
    error(await post('register/finish', preauth, proof(correct, fee.create(options, { rpId: 'other.invalid' }))), 401, 'AUTH');
    error(await post('register/finish', preauth, proof(correct, fee.create(options, { uv: false }))), 401, 'AUTH');
    error(await post('register/finish', preauth, proof(correct, fee.create(options, { client: { crossOrigin: true } }))), 401, 'AUTH');
    assert.equal(inspect((db) => db.prepare('SELECT count(*) AS total FROM accounts').get().total), 0);
    const request = proof(correct, valid);
    const results = await Promise.all([post('register/finish', preauth, request), post('register/finish', preauth, request)]);
    assert.deepEqual(results.map((result) => result.status).sort(), [200, 401]);
    registered = session(results.find((result) => result.status === 200));
    assert.notDeepEqual(registered.sid, preauth.sid);
    assert.notDeepEqual(registered.csrf, preauth.csrf);
    assert.equal(inspect((db) => db.prepare('SELECT count(*) AS total FROM devices').get().total), 1);
    assert.equal(inspect((db) => db.prepare('SELECT count(*) AS total FROM credentials').get().total), 1);
  });

  await t.test('login requires password plus a session-scoped one-use verified assertion', async () => {
    const preauth = session(await boot());
    const wrong = await initiateLogin(preauth, 'wrong synthetic passphrase', '192.0.2.31');
    const unknown = await post('login', preauth, { handle: 'unknown_fixture', password }, { 'x-forwarded-for': '192.0.2.31' });
    error(wrong, 401, 'AUTH');
    assert.equal(unknown.status, wrong.status);
    assert.deepEqual(unknown.data, wrong.data);
    const tryAssertion = async (override, ip) => {
      const other = session(await boot());
      const step = await initiateLogin(other, password, ip);
      assert.equal(step.status, 200);
      const proof = { challenge: step.data.challenge, credential: fee.get(fromJson(step.data.options), accountId, override) };
      error(await post('login/finish', other, proof), 401, 'AUTH');
      error(await post('login/finish', other, {
        ...proof, credential: fee.get(fromJson(step.data.options), accountId),
      }), 401, 'AUTH');
    };
    await tryAssertion({ client: { origin: 'https://other.invalid' } }, '192.0.2.32');
    await tryAssertion({ uv: false }, '192.0.2.33');

    const step = await initiateLogin(preauth, password, '192.0.2.32');
    assert.equal(step.status, 200);
    const options = fromJson(step.data.options);
    assert.equal(options.allowCredentials[0].id, base64(fee.id));
    assert.equal(options.userVerification, 'required');
    const proof = { challenge: step.data.challenge, credential: fee.get(options, accountId) };
    error(await post('login/finish', session(await boot()), proof), 401, 'AUTH');
    const results = await Promise.all([post('login/finish', preauth, proof), post('login/finish', preauth, proof)]);
    assert.deepEqual(results.map((result) => result.status).sort(), [200, 401]);
    secondary = session(results.find((result) => result.status === 200));
    assert.notDeepEqual(secondary.sid, preauth.sid);
    assert.deepEqual(results.find((result) => result.status === 200).data.accountId, accountId);
  });

  await t.test('device binding uses the service deadline and account-only sessions cannot read archives', async () => {
    for (let i = 0; i < 2; i++) {
      const enrollment = await post('auth/options', registered, { action: 4 });
      assert.equal(enrollment.status, 200);
      assert.equal(enrollment.data.options.length, 0);
      assert.ok(enrollment.data.expiresMs > BigInt(Date.now()));
    }
    error(await post('auth/options', registered, { action: 4 }), 429, 'BUSY');
    const op = await post('auth/options', registered, { action: 3 });
    assert.equal(op.status, 200);
    assert.equal(op.data.options.length, 0);
    assert.ok(op.data.expiresMs > BigInt(Date.now()));
    assert.equal(inspect((db) => db.prepare('SELECT deadline FROM challenges WHERE id=?').get(op.data.challenge).deadline), Number(op.data.expiresMs));
    error(await bind(registered, { expiresMs: op.data.expiresMs + 1n }, op.data), 401, 'AUTH');
    error(await bind(registered, { deviceId: randomBytes(32) }, op.data), 401, 'AUTH');
    error(await post('keys', registered, { conversationId: randomBytes(32), epoch: 1 }), 403, 'DENIED');
    enrolled = session(await bind(registered, {}, op.data));
    assert.notDeepEqual(enrolled.sid, registered.sid);
    error(await bind(registered, {}, op.data), 401, 'AUTH');
    error(await post('keys', enrolled, signed(enrolled, device, 'keys', { conversationId: randomBytes(32), epoch: 1 }), {}, true), 403, 'DENIED');
  });

  await t.test('expired challenges and expired step-up are denied using service time', async () => {
    const result = await post('auth/options', secondary, { action: 3 });
    assert.equal(result.status, 200);
    await stepUp(enrolled, fee);
    await stop();
    inspect((db) => {
      db.prepare('UPDATE challenges SET deadline=? WHERE id=?').run(Date.now() - 1, result.data.challenge);
      db.prepare('UPDATE sessions SET uvUntil=? WHERE publicId=?').run(Date.now() - 1, enrolled.sid);
    }, appPath, false);
    await start();
    error(await bind(secondary, {}, result.data), 401, 'AUTH');
    error(await post('auth/password', enrolled, signed(enrolled, device, 'auth/password', { password: changedPassword }), {}, true), 403, 'DENIED');
    await stepUp(enrolled, fee);
    error(await post('auth/passkey-remove', enrolled, signed(enrolled, device, 'auth/passkey-remove', { credentialId: fee.id }), {}, true), 409, 'CONFLICT');
  });

  await t.test('signed credential changes require freshness, keep a passkey and revoke all sessions', async () => {
    const requestId = randomBytes(32);
    const change = signed(enrolled, device, 'auth/password', { password: changedPassword }, requestId);
    const altered = change.slice();
    altered[altered.length - 1] ^= 1;
    error(await post('auth/password', enrolled, altered, {}, true), 400, 'INVALID');
    const freshPassword = await post('auth/password', enrolled, change, {}, true);
    assert.equal(freshPassword.status, 200);
    assert.match(freshPassword.cookie, /Max-Age=0/);
    error(await post('auth/password', enrolled, change, {}, true), 401, 'AUTH');
    error(await post('auth/options', secondary, { action: 1 }), 401, 'AUTH');
    error(await initiateLogin(session(await boot()), password, '192.0.2.42'), 401, 'AUTH');
    const afterPassword = session(await bind(await successfulLogin(fee, changedPassword)));
    await stepUp(afterPassword, fee);
    error(await post('auth/password', afterPassword,
      signed(afterPassword, device, 'auth/password', { password: 'Synthetic unused replacement' }, requestId), {}, true), 409, 'CONFLICT');

    const adding = await post('auth/options', afterPassword, { action: 2 });
    assert.equal(adding.status, 200);
    const replacement = authenticator({ synced: true });
    const value = {
      challenge: adding.data.challenge, credential: replacement.create(fromJson(adding.data.options)), password: changedPassword,
    };
    error(await post('auth/passkey-add', afterPassword, signed(afterPassword, device, 'auth/passkey-add', {
      ...value, password: 'Wrong synthetic passphrase',
    }), {}, true), 401, 'AUTH');
    const added = await post('auth/passkey-add', afterPassword, signed(afterPassword, device, 'auth/passkey-add', value), {}, true);
    assert.equal(added.status, 200);
    error(await post('auth/options', afterPassword, { action: 1 }), 401, 'AUTH');

    const replacementSession = session(await bind(await successfulLogin(replacement, changedPassword)));
    await stepUp(replacementSession, replacement);
    const removed = await post('auth/passkey-remove', replacementSession,
      signed(replacementSession, device, 'auth/passkey-remove', { credentialId: fee.id }), {}, true);
    assert.equal(removed.status, 200);
    error(await post('auth/options', replacementSession, { action: 1 }), 401, 'AUTH');
    assert.equal(inspect((db) => db.prepare('SELECT count(*) AS total FROM credentials').get().total), 1);
    const logged = await successfulLogin(replacement, changedPassword);
    assert.equal((await post('logout', logged, {})).status, 200);
    error(await post('auth/options', logged, { action: 1 }), 401, 'AUTH');
    assert.equal((await post('logout', logged, {})).status, 200);
    assert.notDeepEqual(session(await boot(logged)).sid, logged.sid);
  });

  await t.test('login admission persists account and IP attempt limits across restart', async () => {
    const preauth = session(await boot());
    assert.equal(inspect((db) => db.prepare('SELECT count(*) AS total FROM throttles').get().total) > 0, true);
    const bad = (name, ip) => post('login', preauth, { handle: name, password }, { 'x-forwarded-for': ip });
    for (let i = 0; i < 5; i++) error(await bad('persistent_unknown', '192.0.2.99'), 401, 'AUTH');
    for (let i = 0; i < 5; i++) error(await bad('second_unknown', '192.0.2.99'), 401, 'AUTH');
    await stop();
    await start();
    error(await bad('persistent_unknown', '192.0.2.100'), 429, 'BUSY');
    error(await bad('third_unknown', '192.0.2.99'), 429, 'BUSY');
  });

  await t.test('a guard mismatch prevents serving instead of recreating database state', async () => {
    await stop();
    inspect((db) => db.exec('UPDATE guarded_state SET counter=counter+1 WHERE singleton=1'), guardPath, false);
    await assert.rejects(createServer(config), { code: 'UNAVAILABLE' });
  });
});
