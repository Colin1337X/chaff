import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { deserialize, serialize } from 'node:v8';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';
import { callDb } from './db.js';
import { putObject } from './archive.js';
import { enroll, revoke, welcome } from './devices.js';
import { append, read } from './messages.js';
import { acceptReset, requestReset } from './resets.js';
import { invalidateConversation } from './ws.js';
import { hashPassword, verifyPassword } from './passwords.js';

const cookieName = '__Host-chaff';
const zeroId = new Uint8Array(32);
const maxBody = 384 * 1024;
const text = new TextDecoder('utf-8', { fatal: true });
const transports = new Set(['ble', 'cable', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb']);
const signedRoutes = new Set(['auth/password', 'auth/passkey-add', 'auth/passkey-remove']);
const signedIdentity = new Set([
  'contact', 'device/welcome', 'device/revoke', 'device/deliver', 'invite', 'invite/accept', 'invite/finish',
  'conversations', 'keys', 'roster/snapshot', 'reset/lineage',
  'put', 'append', 'list', 'get', 'append/status', 'quota', 'reset/status', 'reset/request', 'reset/accept',
  'recovery/source-key', 'recovery/list', 'recovery/get', 'recovery/row', 'recovery/lookup',
  'recovery/deliver', 'recovery/deliveries', 'recovery/admission', 'recovery/ready', 'recovery/resume',
  'reset/adopt', 'reset/adoptions',
]);
const unsignedIdentity = new Set(['device/enroll', 'device/pending', 'roster']);
const actions = ['uv', 'passkey-add', 'bind', 'enroll'];
let dummyPassword;

function check(condition, code = 'AUTH') {
  if (!condition) throw new ChaffError(code);
}

function same(left, right) {
  return left instanceof Uint8Array && right instanceof Uint8Array
    && left.length === right.length && timingSafeEqual(left, right);
}

function hash(bytes) {
  return createHash('sha3-512').update(bytes).digest();
}

function base64(value) {
  return Buffer.from(value).toString('base64url');
}

function parseBase64(value, max = 1023) {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3) || !/^[\w-]+$/.test(value)) return undefined;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length > 0 && bytes.length <= max && base64(bytes) === value ? bytes : undefined;
}

function tokenHash(req) {
  const cookies = req.headers.cookie?.split(';') ?? [];
  const entries = cookies.map((part) => part.trim()).filter((part) => part.startsWith(cookieName + '='));
  if (entries.length !== 1) return undefined;
  const token = parseBase64(entries[0].slice(cookieName.length + 1), 32);
  return token?.length === 32 ? hash(token) : undefined;
}

function csrfFor(key, sessionId) {
  return createHmac('sha256', key).update(sessionId).digest();
}

function sessionMaterial(key) {
  const token = randomBytes(32);
  const publicId = randomBytes(32);
  const csrf = csrfFor(key, publicId);
  return { token, csrf, material: { publicId, tokenHash: hash(token), csrfHash: hash(csrf) } };
}

function cookie(res, token, age) {
  res.setHeader('Set-Cookie', cookieName + '=' + (token ? base64(token) : '')
    + '; Max-Age=' + age + '; Path=/; Secure; HttpOnly; SameSite=Strict');
}

async function db(op, s, args) {
  const request = serialize(args);
  const input = s ? encode('DbCall', {
    accountId: s.accountId ?? zeroId, deviceId: s.deviceId ?? zeroId, sessionId: s.publicId, request,
  }) : request;
  return deserialize(await callDb(op, input));
}

async function session(req) {
  const digest = tokenHash(req);
  return digest && await db('@session', null, digest);
}

/** @param {import('node:http').IncomingMessage} req @returns {Promise<object>} */
export async function authenticate(req) {
  const s = await session(req);
  check(s && s.level >= 2);
  return { accountId: s.accountId, deviceId: s.deviceId ?? zeroId.slice(), sessionId: s.publicId };
}

function readBody(req, signal) {
  check(Date.now() < req.chaff.deadline, 'INVALID');
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    const timeout = setTimeout(() => fail(new ChaffError('INVALID')), Math.max(0, req.chaff.deadline - Date.now()));
    function stop() {
      clearTimeout(timeout);
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('close', onClose);
      req.off('error', onClose);
      signal.removeEventListener('abort', onClose);
    }
    function fail(error) {
      stop();
      req.pause();
      reject(error);
    }
    function onData(chunk) {
      size += chunk.length;
      if (size > maxBody) fail(new ChaffError('LIMIT'));
      else chunks.push(chunk);
    }
    function onEnd() {
      stop();
      resolve(Buffer.concat(chunks, size));
    }
    function onClose() {
      fail(new ChaffError('INVALID'));
    }
    req.on('data', onData);
    req.once('end', onEnd);
    req.once('close', onClose);
    req.once('error', onClose);
    signal.addEventListener('abort', onClose, { once: true });
    if (req.destroyed) onClose();
  });
}

function responseName(op) {
  return 'P-' + op.replaceAll('/', '-');
}

function respond(res, op, value) {
  const output = encode(responseName(op), value);
  res.writeHead(200, { 'Content-Type': 'application/octet-stream' }).end(output);
}

function jsonBytes(value) {
  return Buffer.from(JSON.stringify(value), 'utf8');
}

function parseCredential(bytes) {
  try {
    const value = JSON.parse(text.decode(bytes));
    const id = parseBase64(value.id);
    const clientBytes = parseBase64(value.response?.clientDataJSON, 65536);
    check(id && clientBytes && value.id === value.rawId && value.type === 'public-key');
    const client = JSON.parse(text.decode(clientBytes));
    check(client && (client.crossOrigin === undefined || client.crossOrigin === false)
      && !Object.hasOwn(client, 'topOrigin'));
    return { response: value, id };
  } catch {
    throw new ChaffError('AUTH');
  }
}

function descriptor({ credentialId, transports }) {
  return { id: base64(credentialId), transports: JSON.parse(text.decode(transports)) };
}

function registrationOptions(ctx, id, accountId, handle, existing = []) {
  return generateRegistrationOptions({
    rpName: 'Chaff',
    rpID: ctx.rpId,
    userID: accountId,
    userName: handle,
    challenge: id,
    attestationType: 'none',
    excludeCredentials: existing.map(descriptor),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
}

function assertionOptions(ctx, id, registered) {
  check(registered.length > 0);
  return generateAuthenticationOptions({
    rpID: ctx.rpId, challenge: id, userVerification: 'required', allowCredentials: registered.map(descriptor),
  });
}

function expected(challenge) {
  return {
    expectedChallenge: base64(challenge.id), expectedOrigin: challenge.origin,
    expectedRPID: challenge.rpId, requireUserVerification: true,
  };
}

async function verifiedRegistration(challenge, bytes) {
  const { response, id } = parseCredential(bytes);
  try {
    const result = await verifyRegistrationResponse({ ...expected(challenge), response, expectedType: 'webauthn.create' });
    check(result.verified && result.registrationInfo?.credential.id === base64(id));
    const info = result.registrationInfo;
    const { publicKey, counter } = info.credential;
    const hints = Array.isArray(info.credential.transports)
      ? [...new Set(info.credential.transports.filter((hint) => transports.has(hint)))] : [];
    return { id, publicKey, counter, transports: jsonBytes(hints),
      deviceType: info.credentialDeviceType, backedUp: Number(info.credentialBackedUp) };
  } catch {
    throw new ChaffError('AUTH');
  }
}

async function verifiedAssertion(challenge, saved, response, id) {
  try {
    const handle = response.response.userHandle;
    check(handle === undefined || handle === null || handle === base64(challenge.accountId));
    const result = await verifyAuthenticationResponse({
      ...expected(challenge), response, expectedType: 'webauthn.get',
      credential: { ...descriptor(saved), publicKey: saved.publicKey, counter: saved.counter },
    });
    const details = result.authenticationInfo;
    check(result.verified && details?.credentialID === base64(id) && details.credentialDeviceType === saved.deviceType);
    return { id, counter: details.newCounter, priorCounter: saved.counter,
      deviceType: saved.deviceType, backedUp: Number(details.credentialBackedUp) };
  } catch {
    throw new ChaffError('AUTH');
  }
}

function verifyDevice(signature, message, pk) {
  try {
    return ml_dsa87.verify(signature, message, pk);
  } catch {
    return false;
  }
}

function challengeAt(ctx, action, id) {
  return { action, id, origin: ctx.origin, rpId: ctx.rpId };
}

function rotateResponse(res, op, next, result, fields = {}) {
  cookie(res, next.token, 12 * 60 * 60);
  respond(res, op, { sessionId: result.publicId, csrf: next.csrf, ...fields });
}

function clientAddress(req) {
  const remote = req.socket.remoteAddress ?? '';
  const localProxy = ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(remote);
  // The loopback Caddy proxy supplies the rightmost address. Other peers use
  // their socket address. Keys are normalized and stored as keyed digests.
  const forwarded = localProxy && req.headers['x-forwarded-for']?.split(',').at(-1).trim();
  const address = (isIP(forwarded || '') ? forwarded : remote).replace(/^::ffff:(?=\d+\.)/i, '');
  return isIP(address) === 6 ? new URL('http://[' + address + ']').hostname : address;
}

function rateKey(ctx, kind, identifier) {
  return createHmac('sha256', ctx.csrfKey).update(kind + '\0').update(identifier).digest();
}

async function bootstrap(req, res) {
  const ctx = req.chaff;
  const next = sessionMaterial(ctx.csrfKey);
  const { session: current, created } = await db('bootstrap', null, { tokenHash: tokenHash(req), material: next.material });
  const csrf = csrfFor(ctx.csrfKey, current.publicId);
  if (!created) check(same(hash(csrf), current.csrfHash), 'UNAVAILABLE');
  else cookie(res, next.token, 300);
  respond(res, 'bootstrap', { csrf, sessionId: current.publicId, expiresMs: BigInt(current.idleUntil) });
}

async function register(req, res, s, input) {
  const ctx = req.chaff;
  check(/^[a-z0-9_]{3,32}$/.test(input.handle), 'INVALID');
  await db('@register-admit', s, { ipKey: rateKey(ctx, 'register-ip', clientAddress(req)) });
  const passwordBlob = await hashPassword(input.password);
  const accountId = randomBytes(32);
  const id = randomBytes(32);
  const options = jsonBytes(await registrationOptions(ctx, id, accountId, input.handle));
  await db('register', s, { ...challengeAt(ctx, 'register', id), accountId, passwordBlob, handle: input.handle });
  respond(res, 'register', { accountId, challenge: id, options });
}

async function finishRegistration(req, res, s, input) {
  const ctx = req.chaff;
  const where = challengeAt(ctx, 'register', input.challenge);
  const { challenge } = await db('@challenge', s, where);
  const { device } = decode('Genesis', input.genesis);
  check(same(device.accountId, challenge.accountId), 'INVALID');
  check(verifyDevice(input.genesisSig, input.genesis, device.signPk), 'INVALID');
  const credential = await verifiedRegistration(challenge, input.credential);
  const next = sessionMaterial(ctx.csrfKey);
  const result = await db('register/finish', s, {
    ...where, device, credential, material: next.material,
    genesis: input.genesis, genesisSig: input.genesisSig, head: hash(input.genesis),
  });
  rotateResponse(res, 'register/finish', next, result);
}

async function login(req, res, s, input) {
  const ctx = req.chaff;
  check(/^[a-z0-9_]{3,32}$/.test(input.handle));
  const throttleAccount = rateKey(ctx, 'login-handle', input.handle);
  const throttleIp = rateKey(ctx, 'login-ip', clientAddress(req));
  const { account, credentials, window } = await db('@login-admit', s, { handle: input.handle, throttleAccount, throttleIp });
  const reservation = { throttleAccount, throttleIp, throttleWindow: window };
  try {
    dummyPassword ??= encode('Password', { profile: 1, salt: randomBytes(16), tag: randomBytes(32) });
    const accepted = await verifyPassword(input.password, account?.passwordBlob ?? dummyPassword);
    check(accepted && account);
    const id = randomBytes(32);
    const options = jsonBytes(await assertionOptions(ctx, id, credentials));
    await db('login', s, {
      ...challengeAt(ctx, 'login', id), ...reservation, accountId: account.id, authRevision: account.authRevision,
    });
    respond(res, 'login', { challenge: id, options });
  } catch (error) {
    if (error.code === 'BUSY' || error.code === 'UNAVAILABLE') {
      await db('@login-release', s, reservation).catch(() => {});
    }
    if (error.code === 'INVALID') throw new ChaffError('AUTH');
    throw error;
  }
}

async function assertion(req, res, s, input, action) {
  const ctx = req.chaff;
  const where = challengeAt(ctx, action, input.challenge);
  let proof;
  try {
    const { response, id } = parseCredential(input.credential);
    const { challenge, credential } = await db('@challenge', s, { ...where, credentialId: id });
    proof = await verifiedAssertion(challenge, credential, response, id);
  } catch (error) {
    if (action === 'login' && error.code === 'AUTH') await db('@login-failed', s, where).catch(() => {});
    throw error;
  }
  if (action === 'uv') {
    const until = await db('auth/verify', s, { ...where, credential: proof });
    respond(res, 'auth/verify', { untilMs: BigInt(until) });
  } else {
    const next = sessionMaterial(ctx.csrfKey);
    const result = await db('login/finish', s, { ...where, credential: proof, material: next.material });
    rotateResponse(res, 'login/finish', next, result, { accountId: result.accountId });
  }
}

async function authOptions(req, res, s, input) {
  const ctx = req.chaff;
  const action = actions[input.action - 1];
  const id = randomBytes(32);
  const where = challengeAt(ctx, action, id);
  const { credentials, handle } = await db('@options-admit', s, { action, key: rateKey(ctx, 'options', s.publicId) });
  let options = new Uint8Array();
  if (action === 'uv') options = jsonBytes(await assertionOptions(ctx, id, credentials));
  if (action === 'passkey-add') options = jsonBytes(await registrationOptions(ctx, id, s.accountId, handle, credentials));
  check(options.length <= 65536, 'LIMIT');
  const deadline = await db('auth/options', s, where);
  respond(res, 'auth/options', { challenge: id, options, expiresMs: BigInt(deadline) });
}

async function bind(req, res, s, input) {
  const ctx = req.chaff;
  const proof = decode('Bind', input.proof);
  check(same(proof.sessionId, s.publicId));
  const where = { ...challengeAt(ctx, 'bind', proof.challenge), deviceId: proof.deviceId, expires: Number(proof.expiresMs) };
  const verifiedKey = await db('@bind-key', s, where);
  check(verifyDevice(input.sig, input.proof, verifiedKey), 'INVALID');
  const next = sessionMaterial(ctx.csrfKey);
  const result = await db('auth/bind', s, { ...where, verifiedKey, material: next.material });
  rotateResponse(res, 'auth/bind', next, result);
}

async function signedAccountChange(req, res, s, signed) {
  const ctx = req.chaff;
  const { command, sig } = signed;
  check(s.level === 3, 'DENIED');
  check(command.op === ctx.op && same(command.sessionId, s.publicId) && same(command.deviceId, s.deviceId), 'INVALID');
  const input = decode('Q-' + command.op.replaceAll('/', '-'), command.payload);
  const expires = Number(command.expiresMs);
  const { signPk, passwordBlob } = await db('@command-authority', s, { expires });
  const bytes = encode('Command', command);
  let digest;
  try {
    check(verifyDevice(sig, bytes, signPk), 'INVALID');
    digest = hash(bytes);
  } finally {
    bytes.fill(0);
  }
  const result = encode(responseName(command.op), {});
  const args = { expires, requestId: command.requestId, digest, result };
  const stored = await db('@operation', s, { ...args, op: command.op });
  if (stored) {
    cookie(res, undefined, 0);
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' }).end(stored);
    return;
  }

  if (command.op === 'auth/password') args.passwordBlob = await hashPassword(input.password);
  else if (command.op === 'auth/passkey-add') {
    const where = challengeAt(ctx, 'passkey-add', input.challenge);
    const { challenge } = await db('@challenge', s, where);
    try {
      check(await verifyPassword(input.password, passwordBlob));
    } catch (error) {
      if (error.code === 'INVALID') throw new ChaffError('AUTH');
      throw error;
    }
    Object.assign(args, where, { verifiedPasswordBlob: passwordBlob, credential: await verifiedRegistration(challenge, input.credential) });
  } else {
    args.credentialId = input.credentialId;
  }
  const output = await db(command.op, s, args);
  ctx.sessionChanged({ accountId: s.accountId });
  cookie(res, undefined, 0);
  res.writeHead(200, { 'Content-Type': 'application/octet-stream' }).end(output);
}

const handlers = new Map([
  ['register', register],
  ['register/finish', finishRegistration],
  ['login', login],
  ['login/finish', (req, res, s, input) => assertion(req, res, s, input, 'login')],
  ['auth/options', authOptions],
  ['auth/verify', (req, res, s, input) => assertion(req, res, s, input, 'uv')],
  ['auth/bind', bind],
]);

async function handleIdentity(req, res, s, body) {
  const { op, conversationGate, sessionChanged } = req.chaff;
  const actor = { accountId: s.accountId, deviceId: s.deviceId ?? zeroId, sessionId: s.publicId };
  let signed;
  if (signedIdentity.has(op)) {
    check(s.level === 3, 'DENIED');
    signed = decode('SignedCommand', body);
    check(signed.command.op === op, 'INVALID');
    req.chaff.requestId = signed.command.requestId;
  }
  const reset = op === 'reset/request'
    ? decode('Offer', decode('Q-reset-request', signed.command.payload).offer) : undefined;
  const freezeTargets = op === 'device/revoke' || op === 'reset/accept' || reset?.mode === 3
    ? deserialize(await callDb('@freeze-scope', encode('DbCall', { ...actor, request: body }))) : [];
  const dispatch = async () => {
    let output;
    if (op === 'device/enroll') output = await enroll(actor, body);
    else if (op === 'device/welcome') output = await welcome(actor, signed.command.payload, body);
    else if (op === 'device/revoke') {
      output = await revoke(actor, signed.command.payload, body);
      const { event } = decode('Q-device-revoke', signed.command.payload);
      sessionChanged({ frozenAccount: s.accountId, deviceId: decode('Event', event).member.device.deviceId });
    } else if (op === 'put') output = await putObject(actor, signed.command.payload, body);
    else if (op === 'append') output = await append(actor, signed.command.payload, body);
    else if (op === 'list' || op === 'get') output = await read(actor, signed.command.payload, body);
    else if (op === 'reset/request') {
      output = await requestReset(actor, signed.command.payload, body);
      if (freezeTargets.length && decode('P-reset-request', output).state === 3) {
        await invalidateConversation(reset.t.conversationId);
      }
    } else if (op === 'reset/accept') {
      output = await acceptReset(actor, signed.command.payload, body);
      if (freezeTargets.length && decode('P-reset-accept', output).state === 2) {
        await invalidateConversation(freezeTargets[0]);
      }
    }
    else output = deserialize(await callDb(op, encode('DbCall', { ...actor, request: body })));
    if (!res.destroyed) res.writeHead(200, { 'Content-Type': 'application/octet-stream' }).end(output);
  };
  if (op === 'device/revoke' || op === 'reset/accept') await conversationGate(res, undefined, dispatch, { freezeTargets });
  else if (reset) await conversationGate(res, reset.t.conversationId, dispatch, { freezeTargets });
  else if (['keys', 'put', 'append', 'list', 'get', 'append/status'].includes(op)) {
    const request = decode('Q-' + op.replaceAll('/', '-'), signed.command.payload);
    await conversationGate(res, request.conversationId ?? request.scope.conversationId, dispatch, { data: true });
  } else if (op.startsWith('recovery/')) {
    const request = decode('Q-' + op.replaceAll('/', '-'), signed.command.payload);
    await conversationGate(res, request.conversationId ?? request.scope?.conversationId ?? request.t.conversationId, dispatch, { data: true });
  } else await dispatch();
}

/** @param {import('node:http').IncomingMessage} req @param {import('node:http').ServerResponse} res @returns {Promise<void>} */
export async function handleAuth(req, res) {
  const ctx = req.chaff;
  if (ctx.op === 'bootstrap') return bootstrap(req, res);
  // Start the wire deadline on arrival. The DB mailbox can delay session lookup
  // while the request body is already available. Decode only after authorization.
  const reader = new AbortController();
  const wire = readBody(req, reader.signal);
  void wire.catch(() => {});
  let done;
  try {
    const s = await session(req);
    if (!s && ctx.op === 'logout') {
      decode('Q-logout', await wire);
      cookie(res, undefined, 0);
      return respond(res, ctx.op, {});
    }
    check(s);
    const csrf = parseBase64(req.headers['x-csrf-token'], 32);
    check(csrf?.length === 32 && same(csrf, csrfFor(ctx.csrfKey, s.publicId)) && same(hash(csrf), s.csrfHash), 'DENIED');
    const device = s.deviceId && base64(s.deviceId);
    done = ctx.admitDevice(device);
    const preauth = ctx.op === 'register' || ctx.op.startsWith('register/') || ctx.op === 'login' || ctx.op.startsWith('login/');
    if (ctx.op !== 'logout') check(preauth ? s.level === 1 : s.level >= 2, 'DENIED');
    const body = await wire;
    if (signedRoutes.has(ctx.op)) {
      const signed = decode('SignedCommand', body);
      ctx.requestId = signed.command.requestId;
      return await signedAccountChange(req, res, s, signed);
    }
    if (signedIdentity.has(ctx.op) || unsignedIdentity.has(ctx.op)) return await handleIdentity(req, res, s, body);
    const input = decode('Q-' + ctx.op.replaceAll('/', '-'), body);
    if (ctx.op === 'logout') {
      await db('logout', s, {}).catch((error) => { if (error.code !== 'AUTH') throw error; });
      ctx.sessionChanged({ sessionId: s.publicId });
      cookie(res, undefined, 0);
      return respond(res, ctx.op, {});
    }
    const handle = handlers.get(ctx.op);
    check(handle, 'INVALID');
    await handle(req, res, s, input);
  } finally {
    reader.abort();
    done?.();
  }
}
