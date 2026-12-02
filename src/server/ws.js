import { createHmac, timingSafeEqual } from 'node:crypto';
import { createRequire } from 'node:module';
import { deserialize } from 'node:v8';
import { decode, encode } from '../shared/encoding.js';
import { authenticate } from './auth.js';
import { callDb } from './db.js';

const peerStates = new Set();
const tag = (id) => Buffer.from(id).toString('hex');
const same = (a, b) => a && b && a.length === b.length && timingSafeEqual(a, b);
const isBound = (actor) => actor.deviceId.some((byte) => byte !== 0);

function terminateMatching(predicate) {
  for (const state of peerStates) if (predicate(state)) {
    state.stopped = true;
    state.ws.terminate();
  }
}

async function membership(state, actor) {
  return deserialize(await callDb('@ws-state', encode('DbCall', { ...actor, request: state.subscription })));
}

/** @param {import('node:http').Server} server */
export function attachWebSocket(server) {
  // Set the documented opt-out before ws loads optional native modules.
  process.env.WS_NO_BUFFER_UTIL = '1';
  process.env.WS_NO_UTF_8_VALIDATE = '1';
  const require = createRequire(import.meta.url);
  const { WebSocketServer } = require('ws');
  const { origin, csrfKey, isFreezing } = server.chaffTransport;
  const wss = new WebSocketServer({
    noServer: true, perMessageDeflate: false, maxPayload: 512,
    handleProtocols: (protocols) => protocols.has('chaff.v1') && 'chaff.v1',
  });
  const counts = new Map();
  const local = new Set();
  let stopped = false;

  function close(state, code) {
    state.stopped = true;
    state.ws.close(code);
  }

  async function tick(state) {
    if (state.stopped || !state.subscription || state.busy) return;
    if (state.ws.bufferedAmount > 16 * 1024) {
      close(state, 1013);
      return;
    }
    state.busy = true;
    try {
      const actor = await authenticate(state.req);
      if (!isBound(actor) || !same(actor.sessionId, state.actor.sessionId)) {
        close(state, 1008);
        return;
      }
      const fresh = await membership(state, actor);
      if (state.stopped) return;
      if (isFreezing(state.conversationId)) {
        close(state, 1008);
        return;
      }
      if (fresh.highSeq !== state.cursor.highSeq || fresh.revision !== state.cursor.revision) {
        const hint = encode('Hint', { conversationId: state.conversationId, revision: fresh.revision });
        state.ws.send(hint, { binary: true });
      }
      state.cursor = fresh;
    } catch (error) {
      close(state, error.code === 'BUSY' || error.code === 'UNAVAILABLE' ? 1013 : 1008);
    } finally {
      state.busy = false;
    }
  }

  wss.on('connection', (ws, req, actor) => {
    const key = tag(actor.deviceId);
    const state = { ws, req, actor, stopped: false, busy: false, nextPing: Date.now() + 30000 };
    peerStates.add(state);
    local.add(state);
    const firstFrame = setTimeout(() => close(state, 1008), 5000);
    ws.on('error', () => { state.stopped = true; });
    ws.on('close', () => {
      clearTimeout(firstFrame);
      local.delete(state);
      peerStates.delete(state);
      const remaining = (counts.get(key) ?? 1) - 1;
      if (remaining) counts.set(key, remaining);
      else counts.delete(key);
    });
    ws.on('pong', () => { state.pongBy = undefined; });
    ws.on('message', async (bytes, isBinary) => {
      if (!isBinary || state.subscription || state.busy || state.stopped) {
        close(state, 1008);
        return;
      }
      state.busy = true;
      try {
        const { csrf, conversationId } = decode('Subscribe', bytes);
        const expected = createHmac('sha256', csrfKey).update(actor.sessionId).digest();
        if (!same(csrf, expected) || isFreezing(conversationId)) {
          close(state, 1008);
          return;
        }
        state.subscription = bytes;
        state.conversationId = conversationId;
        state.cursor = await membership(state, actor);
        if (state.stopped) return;
        if (isFreezing(conversationId)) {
          close(state, 1008);
          return;
        }
        clearTimeout(firstFrame);
      } catch (error) {
        close(state, error.code === 'BUSY' || error.code === 'UNAVAILABLE' ? 1013 : 1008);
      } finally {
        state.busy = false;
      }
    });
  });

  server.on('upgrade', async (req, socket, head) => {
    const reject = (status) => socket.end('HTTP/1.1 ' + status + '\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    socket.on('error', () => {});
    if (stopped || req.url !== '/v1/ws' || req.headers.origin !== origin || req.headers['sec-websocket-protocol'] !== 'chaff.v1') {
      reject('403 Forbidden');
      return;
    }
    try {
      const actor = await authenticate(req);
      if (!isBound(actor)) {
        reject('403 Forbidden');
        return;
      }
      const key = tag(actor.deviceId);
      const count = counts.get(key) ?? 0;
      if (count >= 4 || stopped) {
        reject('429 Too Many Requests');
        return;
      }
      wss.handleUpgrade(req, socket, head, (ws) => {
        counts.set(key, count + 1);
        wss.emit('connection', ws, req, actor);
      });
    } catch {
      reject('401 Unauthorized');
    }
  });

  server.on('chaffSessionChange', (change) => terminateMatching((state) => local.has(state) && (
    same(change.sessionId, state.actor.sessionId) || same(change.accountId, state.actor.accountId)
    || same(change.deviceId, state.actor.deviceId) || same(change.frozenAccount, state.cursor?.low)
    || same(change.frozenAccount, state.cursor?.high)
  )));
  const poller = setInterval(() => {
    const now = Date.now();
    for (const state of local) {
      if (state.stopped) continue;
      if (state.pongBy && now >= state.pongBy) {
        state.stopped = true;
        state.ws.terminate();
        continue;
      }
      if (now >= state.nextPing) {
        state.nextPing = now + 30000;
        state.pongBy = now + 10000;
        state.ws.ping();
      }
      void tick(state);
    }
  }, 1000);
  poller.unref();
  const closeServer = server.close;
  server.close = function (...args) {
    stopped = true;
    clearInterval(poller);
    terminateMatching((state) => local.has(state));
    wss.close();
    return closeServer.apply(this, args);
  };
}

/** @param {Uint8Array} id */
export async function invalidateConversation(id) {
  terminateMatching((state) => same(id, state.conversationId));
}
