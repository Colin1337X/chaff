import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { readFile, writeFile } from 'node:fs/promises';
import { request } from 'node:https';
import { createServer as createTcpServer } from 'node:net';
import { dirname, join } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import test from 'node:test';
import WebSocket from 'ws';
import { decode, encode } from '../../src/shared/encoding.js';
import { preparedMessage } from '../helpers/message.js';
import { offer } from '../helpers/reset.js';
import { b64, fixture, origin, storageHeadroom } from '../helpers/service.js';

test('T11 freeze closes both member subscriptions and rejects replay of old HTTP tickets', {
  timeout: 15000, skip: storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  const f = await fixture(t);
  const { alice, bob } = f;
  const old = await f.publish();
  const subscribe = async (actor) => {
    const client = new WebSocket(f.address.replace('http:', 'ws:') + '/v1/ws', 'chaff.v1', {
      origin, headers: { cookie: actor.cookie },
    });
    t.after(() => client.terminate());
    await once(client, 'open');
    client.send(encode('Subscribe', { csrf: actor.csrf, conversationId: old.conversationId }));
    return client;
  };
  const clients = await Promise.all([subscribe(alice), subscribe(bob)]);
  const packet = preparedMessage(old, alice);
  const hints = Promise.all(clients.map((client) => once(client, 'message')));
  const object = packet.envelopes[0];
  const input = { scope: old.scope, object };
  const put = f.command(alice, 'put', input);
  const append = f.command(alice, 'append', packet.append);
  const get = f.command(bob, 'get', { scope: old.scope, hash: packet.refs[0].hash });
  f.ok(await f.post(alice, 'put', undefined, { wire: put }));
  f.ok(await f.post(alice, 'append', undefined, { wire: append }));
  f.ok(await f.post(bob, 'get', undefined, { wire: get }));
  for (const [bytes] of await hints) assert.deepEqual(decode('Hint', bytes).conversationId, Uint8Array.from(old.conversationId));

  const query = { conversationId: old.conversationId };
  const current = f.ok(await f.post(alice, 'reset/status', query)).status;
  const reset = offer({ ...old, manifest: current.manifest }, alice, bob, 3);
  const closed = Promise.all(clients.map((client) => once(client, 'close')));
  const frozen = f.post(alice, 'reset/request', reset.input);
  // Queue old traffic while the guarded reset and reads contend for the same conversation gate.
  const late = f.post(bob, 'get', undefined, { wire: get }).then(({ status }) => status, (error) => {
    if (error.cause?.code === 'UND_ERR_SOCKET') return 'canceled';
    throw error;
  });
  const [acknowledgement, lateResult] = await Promise.all([frozen, late]);
  assert.equal(f.ok(acknowledgement).state, 3);
  await closed;
  assert.ok([200, 423, 'canceled'].includes(lateResult));
  for (const [actor, op, wire] of [[alice, 'put', put], [alice, 'append', append], [bob, 'get', get]]) {
    f.rejected(await f.post(actor, op, undefined, { wire }), 423, 'LOCKED');
  }
  f.rejected(await f.post(bob, 'recovery/get', {
    scope: { ...old.scope, target: 1, resetId: reset.t.resetId }, hash: packet.refs[0].hash,
  }), 403, 'DENIED');
  await f.stop();
  await f.start();
  f.rejected(await f.post(bob, 'get', undefined, { wire: get }), 423, 'LOCKED');
});

test('T11 Caddy serves no object from upstream writers still held when an emergency freeze commits', {
  timeout: 45_000, skip: !process.env.CHAFF_TEST_CADDY ? 'Set CHAFF_TEST_CADDY to a pinned Caddy executable'
    : storageHeadroom() ? false : 'Insufficient fixture volume headroom',
}, async (t) => {
  let closeProxy = async () => {};
  t.after(() => closeProxy());
  const f = await fixture(t);
  const { alice, bob } = f;
  const old = await f.publish();
  const packet = preparedMessage(old, alice, { attachment: true });
  for (const object of packet.envelopes) f.ok(await f.post(alice, 'put', { scope: old.scope, object }));
  f.ok(await f.post(alice, 'append', packet.append));
  const query = { conversationId: old.conversationId };
  const before = f.ok(await f.post(alice, 'reset/status', query)).status;
  const get = { scope: old.scope, hash: packet.refs[1].hash };
  const reset = offer({ ...old, manifest: before.manifest }, alice, bob, 3);

  const directory = dirname(f.dbPath);
  const key = join(directory, 'test.key');
  const cert = join(directory, 'test.pem');
  const opensslConfig = join(directory, 'openssl.cnf');
  await writeFile(opensslConfig, '[req]\ndistinguished_name=dn\n[dn]\nCN=localhost\n');
  const generated = spawnSync(process.env.CHAFF_TEST_OPENSSL ?? 'openssl', [
    'req', '-config', opensslConfig, '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert,
    '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
  ], { encoding: 'utf8' });
  assert.equal(generated.status, 0, generated.stderr);
  const ca = await readFile(cert);
  const reservation = createTcpServer();
  reservation.listen(0, '127.0.0.1');
  await once(reservation, 'listening');
  const { port } = reservation.address();
  await new Promise((resolve, reject) => reservation.close((error) => error ? reject(error) : resolve()));

  const config = join(directory, 'Caddyfile');
  const quote = (path) => JSON.stringify(path.replaceAll('\\', '/'));
  await writeFile(config, `{
  admin off
  auto_https disable_redirects
}
https://127.0.0.1:${port} {
  bind 127.0.0.1
  tls ${quote(cert)} ${quote(key)}
  reverse_proxy ${new URL(f.address).host} {
    flush_interval -1
  }
}
`);
  const caddy = spawn(process.env.CHAFF_TEST_CADDY, ['run', '--config', config, '--adapter', 'caddyfile'], {
    cwd: directory, env: { ...process.env, XDG_CONFIG_HOME: directory, XDG_DATA_HOME: directory },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const caddyDone = once(caddy, 'exit');
  let caddyLog = '';
  caddy.stderr.setEncoding('utf8');
  caddy.stderr.on('data', (part) => { caddyLog = (caddyLog + part).slice(-4096); });
  let heldCount = 0;
  let lastRelease = 0;
  const held = Promise.withResolvers();
  const clients = [];
  closeProxy = async () => {
    for (const client of clients) client.terminate();
    if (caddy.exitCode === null && caddy.signalCode === null) caddy.kill('SIGKILL');
    await caddyDone;
  };
  function viaProxy(actor, op, input, options = {}) {
    const wire = options.wire ?? f.command(actor, op, input);
    return new Promise((resolve, reject) => {
      const req = request({ host: '127.0.0.1', port, ca, signal: t.signal, method: 'POST', path: '/v1/' + op,
        headers: { origin, cookie: actor.cookie, 'X-CSRF-Token': b64(actor.csrf), 'Cache-Control': 'no-store',
          'Content-Type': 'application/octet-stream', 'Content-Length': wire.byteLength, ...options.headers } }, (res) => {
        const parts = [];
        res.on('data', (part) => parts.push(part));
        res.on('error', reject);
        res.on('end', () => resolve({ status: res.statusCode, bytes: Buffer.concat(parts) }));
      });
      req.on('error', reject);
      req.setTimeout(8000, () => req.destroy(Error('Caddy fixture request timed out')));
      req.end(wire);
    });
  }
  let serving;
  let startupError;
  const startupDeadline = performance.now() + 10_000;
  while (performance.now() < startupDeadline && caddy.exitCode === null) {
    try {
      serving = await viaProxy(alice, 'get', get);
      break;
    } catch (error) {
      startupError = error;
      await wait(100, undefined, { signal: t.signal });
    }
  }
  assert.equal(serving?.status, 200, `Caddy startup exit=${caddy.exitCode} ${startupError ?? ''}\n${caddyLog}`);
  assert.equal(decode('P-get', serving.bytes).object.context.chunkIndex, 0);

  for (const actor of [alice, bob]) {
    const client = new WebSocket('wss://127.0.0.1:' + port + '/v1/ws', 'chaff.v1', {
      ca, origin, headers: { cookie: actor.cookie },
    });
    clients.push(client);
    await once(client, 'open');
    client.send(encode('Subscribe', { csrf: actor.csrf, conversationId: old.conversationId }));
  }

  const marks = [];
  f.server.prependListener('request', (req, res) => {
    if (req.url !== '/v1/get' || req.headers['x-chaff-fixture-hold'] !== '1') return;
    const end = res.end;
    res.end = function (...args) {
      if (this.statusCode !== 200) return end.apply(this, args);
      heldCount++;
      held.resolve();
      return this;
    };
    res.on('close', () => {
      lastRelease = performance.now();
      marks.push(f.inspect((db) => db.prepare('SELECT state FROM conversations WHERE id=?').get(old.conversationId).state));
    });
  });
  const hold = { headers: { 'X-Chaff-Fixture-Hold': '1' } };
  const first = viaProxy(alice, 'get', get, hold);
  await held.promise;
  const forged = f.command(alice, 'reset/request', reset.input);
  forged[forged.length - 1] ^= 1;
  const denied = await viaProxy(alice, 'reset/request', undefined, { wire: forged });
  assert.equal(denied.status, 400);
  assert.equal(decode('Error', denied.bytes).code, 'INVALID');
  assert.equal(marks.length, 0);
  const second = viaProxy(bob, 'get', get, hold);
  const closed = Promise.all(clients.map((client) => once(client, 'close')));
  const frozen = viaProxy(alice, 'reset/request', reset.input);
  const [freezeAck, blockedAlice, blockedBob] = await Promise.all([frozen, first, second]);
  const ackMs = performance.now();
  assert.equal(freezeAck.status, 200);
  assert.equal(decode('P-reset-request', freezeAck.bytes).state, 3);
  assert.ok(heldCount >= 1);
  assert.ok(lastRelease <= ackMs);
  assert.ok(marks.includes(1));
  for (const response of [blockedAlice, blockedBob]) assert.notEqual(response.status, 200);
  await closed;
  const after = await viaProxy(bob, 'get', get);
  assert.equal(after.status, 423);
  assert.equal(decode('Error', after.bytes).code, 'LOCKED');
  t.diagnostic(JSON.stringify({ wedgedWriters: heldCount, appStatesAtWriterClose: marks,
    lastReleaseToFreezeAckMs: Math.round(ackMs - lastRelease) }));
});
