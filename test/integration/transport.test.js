import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { setTimeout as wait } from 'node:timers/promises';
import test from 'node:test';
import { MessagePort } from 'node:worker_threads';
import WebSocket from 'ws';
import { decode, encode } from '../../src/shared/encoding.js';
import { fixture, origin } from '../helpers/service.js';

test('T14 a complete signed reset status survives slow session lookup', { timeout: 30_000 }, async (t) => {
  const f = await fixture(t);
  const source = await f.publish();
  const send = MessagePort.prototype.postMessage;
  let delayed = false;
  t.mock.method(MessagePort.prototype, 'postMessage', function (message, ...args) {
    if (!delayed && message?.op === '@session') {
      delayed = true;
      setTimeout(() => send.call(this, message, ...args), 10_500);
      return;
    }
    return send.call(this, message, ...args);
  });

  const query = { conversationId: source.conversationId };
  const reply = await f.post(f.alice, 'reset/status', query, { signal: t.signal });
  assert.ok(delayed);
  assert.equal(f.ok(reply).status.epoch, 1);
});

test('T14 the static asset allowlist serves the hashed build under a restrictive CSP', async (t) => {
  const f = await fixture(t);
  const index = await fetch(f.address + '/');
  assert.equal(index.status, 200);
  assert.equal(index.headers.get('cache-control'), 'no-store');
  const csp = index.headers.get('content-security-policy');
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /connect-src 'self' wss:\/\/localhost/);
  assert.match(csp, /worker-src 'self'/);
  assert.doesNotMatch(csp, /unsafe-inline/);
  await index.arrayBuffer();
  const manifest = JSON.parse(await readFile(new URL('../../dist/client/asset-manifest.json', import.meta.url), 'utf8'));
  for (const asset of [manifest.main, manifest.cryptoWorker]) {
    const response = await fetch(f.address + '/' + asset, { method: 'HEAD' });
    assert.equal(response.status, 200);
    assert.match(response.headers.get('cache-control'), /immutable/);
  }
  for (const path of ['/index.html?ignored=1', '/assets%2f' + manifest.main.slice(7), '/asset-manifest.json',
    '/operator-pin.bin', '/app.db']) {
    const response = await fetch(f.address + path);
    assert.equal(response.status, 400);
    assert.equal(decode('Error', new Uint8Array(await response.arrayBuffer())).code, 'INVALID');
  }
});

test('T14 WS subscriptions authenticate the origin, CSRF, scope and session', { timeout: 15000 }, async (t) => {
  const server = await fixture(t);
  const { alice, bob, other, post, ok } = server;
  const convo = await server.publish();
  const url = server.address.replace('http:', 'ws:');
  const denied = (actor, suffix, inputOrigin) => new Promise((resolve, reject) => {
    const ws = new WebSocket(url + suffix, 'chaff.v1', { origin: inputOrigin, headers: { cookie: actor.cookie } });
    ws.on('unexpected-response', (_request, response) => { response.resume(); resolve(response.statusCode); });
    ws.on('error', reject);
    ws.on('open', () => { ws.terminate(); reject(Error('Unexpected authenticated upgrade')); });
  });
  assert.equal(await denied(alice, '/v1/ws', 'https://other.invalid'), 403);
  assert.equal(await denied(alice, '/v1/ws?session=hidden', origin), 403);
  const connect = async (actor) => {
    const ws = new WebSocket(url + '/v1/ws', 'chaff.v1', { origin, headers: { cookie: actor.cookie } });
    t.after(() => ws.terminate());
    await once(ws, 'open');
    assert.equal(ws.protocol, 'chaff.v1');
    assert.equal(ws.extensions, '');
    return ws;
  };
  const subscribe = (ws, csrf) => ws.send(encode('Subscribe', { csrf, conversationId: convo.conversationId }));
  const bad = await connect(alice);
  const badClosed = once(bad, 'close');
  subscribe(bad, randomBytes(32));
  assert.equal((await badClosed)[0], 1008);
  const outsider = await connect(other);
  const outsideClosed = once(outsider, 'close');
  subscribe(outsider, other.csrf);
  assert.equal((await outsideClosed)[0], 1008);
  const oversized = await connect(alice);
  const oversizedClosed = once(oversized, 'close');
  oversized.send(new Uint8Array(513));
  assert.equal((await oversizedClosed)[0], 1009);
  const good = await connect(bob);
  const goodClosed = once(good, 'close');
  subscribe(good, bob.csrf);
  good.on('message', (bytes) => {
    const hint = decode('Hint', bytes);
    assert.deepEqual(hint.conversationId, Uint8Array.from(convo.conversationId));
  });
  await wait(60);
  ok(await post(bob, 'logout', {}, { unsigned: true }));
  await goodClosed;
});
