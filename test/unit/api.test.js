import assert from 'node:assert/strict';
import test from 'node:test';
import { request } from '../../src/client/api.js';
import { encode } from '../../src/shared/encoding.js';

const octets = { 'Content-Type': 'application/octet-stream' };

test('transport rejects nonbinary and oversized replies and cancels their bodies', async (t) => {
  let cancelled = 0;
  let response;
  t.mock.method(globalThis, 'fetch', async () => response);
  response = new Response(new ReadableStream({ cancel() { cancelled++; } }), { headers: { 'Content-Type': 'text/html' } });
  await assert.rejects(request('bootstrap'), { code: 'UNAVAILABLE' });
  response = new Response(new ReadableStream({
    start(controller) { controller.enqueue(new Uint8Array(384 * 1024 + 1)); },
    cancel() { cancelled++; },
  }), { headers: octets });
  await assert.rejects(request('bootstrap'), { code: 'LIMIT' });
  assert.equal(cancelled, 2);
});

test('transport validates inputs, preserves abort reasons and refreshes authentication after an AUTH response', async (t) => {
  await assert.rejects(request('post', 'text'), { code: 'INVALID' });
  await assert.rejects(request('bootstrap', new Uint8Array(1)), { code: 'INVALID' });
  const csrf = new Uint8Array(32).fill(7);
  const session = encode('P-bootstrap', { csrf, sessionId: new Uint8Array(32).fill(9), expiresMs: 5n });
  const denied = encode('Error', { code: 'AUTH', retryable: 0, requestId: new Uint8Array(32) });
  const urls = [];
  const control = new AbortController();
  const reason = new Error('Cancelled fixture request');
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    urls.push(url);
    if (options.signal) throw options.signal.reason;
    if (url === '/v1/bootstrap') return new Response(session, { headers: octets });
    assert.equal(options.headers['X-CSRF-Token'], Buffer.from(csrf).toString('base64url'));
    return new Response(denied, { status: 401, headers: octets });
  });
  control.abort(reason);
  await assert.rejects(request('bootstrap', undefined, control.signal), (error) => error === reason);
  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(request('conversations', new Uint8Array()), { code: 'AUTH' });
  }
  assert.deepEqual(urls, ['/v1/bootstrap', '/v1/bootstrap', '/v1/conversations', '/v1/bootstrap', '/v1/conversations']);
});
