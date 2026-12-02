import { createServer as createHttpServer } from 'node:http';
import { open, readFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { serialize } from 'node:v8';
import { encode } from '../shared/encoding.js';
import { ChaffError, toPublicError } from '../shared/errors.js';
import { handleAuth } from './auth.js';
import { callDb, closeDb } from './db.js';
import { attachWebSocket, invalidateConversation } from './ws.js';

const maxBody = 384 * 1024;
const postOperations = new Set([
  'register', 'register/finish', 'login', 'login/finish', 'auth/options', 'auth/verify', 'auth/bind',
  'auth/password', 'auth/passkey-add', 'auth/passkey-remove', 'logout',
  'roster', 'contact', 'device/enroll', 'device/pending', 'device/welcome', 'device/revoke', 'device/deliver',
  'invite', 'invite/accept', 'invite/finish', 'conversations', 'keys', 'roster/snapshot', 'reset/lineage',
  'put', 'append', 'list', 'get', 'append/status', 'quota', 'reset/status', 'reset/request', 'reset/accept',
  'recovery/source-key', 'recovery/list', 'recovery/get', 'recovery/row', 'recovery/lookup',
  'recovery/deliver', 'recovery/deliveries', 'recovery/admission', 'recovery/ready', 'recovery/resume',
  'reset/adopt', 'reset/adoptions',
]);
const statuses = {
  INVALID: 400, AUTH: 401, DENIED: 403, ABSENT: 404, CONFLICT: 409, STALE: 409, LOCKED: 423,
  LIMIT: 413, BUSY: 429, UNAVAILABLE: 503, INTERNAL: 500,
};
const zeroId = new Uint8Array(32);

function check(condition, code = 'INVALID') {
  if (!condition) throw new ChaffError(code);
}

function settings(config) {
  check(config && typeof config.origin === 'string' && typeof config.rpId === 'string'
    && typeof config.dbPath === 'string' && isAbsolute(config.dbPath)
    && Number.isInteger(config.port) && config.port >= 1 && config.port <= 65535);
  let url;
  try {
    url = new URL(config.origin);
  } catch {
    throw new ChaffError('INVALID');
  }
  check(url.protocol === 'https:' && url.origin === config.origin);
  const host = config.rpId;
  check(host.length <= 253 && host.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    && (url.hostname === host || url.hostname.endsWith('.' + host)));

  const key = process.env.CHAFF_CSRF_KEY;
  const guardPath = process.env.CHAFF_GUARD_PATH;
  check(typeof key === 'string' && /^[A-Za-z0-9_-]{43}$/.test(key) && guardPath && isAbsolute(guardPath));
  const csrfKey = Buffer.from(key, 'base64url');
  check(csrfKey.length === 32 && csrfKey.toString('base64url') === key && csrfKey.some((byte) => byte !== 0));
  return { origin: url.origin, rpId: host, appPath: config.dbPath, guardPath, csrfKey };
}

function identify(req, origin) {
  const url = req.url ?? '';
  if (url === '/v1/bootstrap' && req.method === 'GET') {
    check(req.headers.origin === undefined || req.headers.origin === origin, 'DENIED');
    check(req.headers['transfer-encoding'] === undefined
      && (req.headers['content-length'] === undefined || req.headers['content-length'] === '0'));
    return 'bootstrap';
  }
  const op = url.slice(4);
  check(url.startsWith('/v1/') && req.method === 'POST' && postOperations.has(op));
  check(req.headers.origin === origin, 'DENIED');
  check(req.headers['content-type'] === 'application/octet-stream');
  check(req.headers['cache-control']?.split(',').some((part) => part.trim().toLowerCase() === 'no-store'));
  check(req.headers['content-encoding'] === undefined);
  const length = req.headers['content-length'];
  if (length !== undefined) {
    check(/^\d+$/.test(length));
    check(Number(length) <= maxBody, 'LIMIT');
  }
  return op;
}

function defaultHeaders(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
}

async function staticFiles() {
  const root = new URL('../../dist/client/', import.meta.url);
  let manifest;
  try {
    manifest = JSON.parse(await readFile(new URL('asset-manifest.json', root), 'utf8'));
  } catch (error) {
    if (error.code === 'ENOENT') return new Map();
    throw error;
  }
  const main = manifest?.main;
  const worker = manifest?.cryptoWorker;
  check(/^assets\/main-[A-Z\d]{8}\.js$/.test(main)
    && /^assets\/crypto-worker-[A-Z\d]{8}\.js$/.test(worker));
  const files = new Map();
  for (const [name, type, immutable] of [
    ['index.html', 'text/html; charset=utf-8', false],
    ['styles.css', 'text/css; charset=utf-8', false],
    [main, 'text/javascript; charset=utf-8', true],
    [worker, 'text/javascript; charset=utf-8', true],
  ]) {
    const file = await open(new URL(name, root), 'r');
    try {
      const { size } = await file.stat();
      check(size > 0 && size <= 2 * 1024 * 1024, 'LIMIT');
      const body = Buffer.alloc(size);
      check((await file.read(body, 0, size, 0)).bytesRead === size);
      files.set('/' + name, { body, type, immutable });
    } finally {
      await file.close();
    }
  }
  files.set('/', files.get('/index.html'));
  return files;
}

function failure(req, res, error) {
  if (res.destroyed) return;
  if (res.headersSent) {
    res.destroy();
    return;
  }
  const mapped = toPublicError(error);
  const code = Object.hasOwn(statuses, mapped.code) ? mapped.code : 'INTERNAL';
  const body = encode('Error', { code, retryable: Number(mapped.retryable), requestId: req.chaff?.requestId ?? zeroId });
  if (!req.complete || req.readableLength) res.setHeader('Connection', 'close');
  res.writeHead(statuses[code], { 'Content-Type': 'application/octet-stream' }).end(body);
}

/** @param {{origin:string,rpId:string,dbPath:string,port:number}} config @returns {Promise<import('node:http').Server>} */
export async function createServer(config) {
  const { origin, rpId, appPath, guardPath, csrfKey } = settings(config);
  const files = await staticFiles();
  const csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' "
    + origin.replace(/^https:/, 'wss:')
    + "; worker-src 'self'; img-src 'self' blob:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";
  let builtPin;
  if (config.requireBuiltPin) {
    builtPin = await readFile(new URL('../../dist/client/operator-pin.bin', import.meta.url)).catch((error) => {
      if (error.code !== 'ENOENT') throw error;
      return new Uint8Array();
    });
  }
  await callDb('startup', serialize({ appPath, guardPath, builtPin }));
  try {
    await callDb('@identity-site', serialize({ origin, rpId }));
  } catch (error) {
    await closeDb();
    throw error;
  }
  const perDevice = new Map();
  let requests = 0;
  let barrier = Promise.resolve();
  const inConversation = new Map();
  const pendingResponses = new Map();
  const freezes = new Map();
  const tag = (id) => Buffer.from(id).toString('hex');

  function conversationGate(res, id, work, { freezeTargets = [], data = false } = {}) {
    const slot = id && tag(id);
    const targets = freezeTargets.map(tag);
    for (const target of targets) {
      freezes.set(target, (freezes.get(target) ?? 0) + 1);
      for (const pending of pendingResponses.get(target) ?? []) {
        if (!pending.writableFinished) pending.destroy();
      }
    }
    for (const target of freezeTargets) void invalidateConversation(target);
    let responses;
    if (data && slot) {
      responses = pendingResponses.get(slot) ?? new Set();
      responses.add(res);
      pendingResponses.set(slot, responses);
    }
    const previous = slot ? Promise.all([barrier, inConversation.get(slot)])
      : Promise.all([barrier, ...inConversation.values()]);
    const entry = previous.then(async () => {
      if (res.destroyed && !freezeTargets.length) return;
      await work();
      if (res.writableFinished || res.destroyed) return;
      await new Promise((resolve) => {
        const timer = setTimeout(() => { res.destroy(); finish(); }, 1000);
        function finish() {
          clearTimeout(timer);
          res.off('finish', finish);
          res.off('close', finish);
          resolve();
        }
        res.once('finish', finish);
        res.once('close', finish);
      });
    });
    const tail = entry.catch(() => {}).then(() => {
      if (responses) {
        responses.delete(res);
        if (!responses.size) pendingResponses.delete(slot);
      }
      for (const target of targets) {
        const remaining = freezes.get(target) - 1;
        if (remaining) freezes.set(target, remaining);
        else freezes.delete(target);
      }
    });
    if (slot) {
      inConversation.set(slot, tail);
      void tail.then(() => {
        if (inConversation.get(slot) === tail) inConversation.delete(slot);
      });
    } else {
      barrier = tail;
    }
    return entry;
  }

  function admitDevice(device) {
    if (!device) return () => {};
    const active = perDevice.get(device) ?? 0;
    check(active < 32, 'BUSY');
    perDevice.set(device, active + 1);
    return () => {
      const remaining = perDevice.get(device) - 1;
      if (remaining) perDevice.set(device, remaining);
      else perDevice.delete(device);
    };
  }

  const server = createHttpServer({
    headersTimeout: 10_000, requestTimeout: 10_000, connectionsCheckingInterval: 1000,
  }, async (req, res) => {
    defaultHeaders(res);
    const deadline = Date.now() + 10_000;
    if (requests >= 128) {
      failure(req, res, new ChaffError('BUSY'));
      return;
    }
    requests++;
    try {
      const file = files.get(req.url);
      if (file && (req.method === 'GET' || req.method === 'HEAD')) {
        check(req.headers['transfer-encoding'] === undefined
          && (req.headers['content-length'] === undefined || req.headers['content-length'] === '0'));
        res.setHeader('Content-Security-Policy', csp);
        if (file.immutable) res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
        res.writeHead(200, { 'Content-Type': file.type, 'Content-Length': file.body.length })
          .end(req.method === 'HEAD' ? undefined : file.body);
        return;
      }
      const op = identify(req, origin);
      req.chaff = { origin, rpId, csrfKey, op, admitDevice, deadline, conversationGate,
        sessionChanged: (change) => server.emit('chaffSessionChange', change) };
      await handleAuth(req, res);
    } catch (error) {
      failure(req, res, error);
    } finally {
      requests--;
      delete req.chaff;
    }
  });
  server.on('checkContinue', (req, res) => {
    defaultHeaders(res);
    failure(req, res, new ChaffError('INVALID'));
  });
  server.once('close', () => { void closeDb().catch(() => {}); });
  let checkingReset = false;
  const resetTimer = setInterval(async () => {
    if (checkingReset) return;
    checkingReset = true;
    try {
      await callDb('@reset-tick', new Uint8Array());
    } catch {
      // The DB worker stays responsible for a fail-closed unhealthy state.
    } finally {
      checkingReset = false;
    }
  }, 500);
  resetTimer.unref();
  server.once('close', () => clearInterval(resetTimer));
  server.chaffTransport = { origin, csrfKey, isFreezing: (id) => freezes.has(tag(id)) };
  attachWebSocket(server);
  return server;
}
