import { gcmsiv } from '@noble/ciphers/aes.js';
import { equalBytes } from '@noble/ciphers/utils.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';

const kinds = new Set(['KeyBox', 'Pin', 'LocalRoot', 'Cursor', 'EpochAnchor', 'Job', 'PendingOffer', 'Envelope', 'Q-reset-request', 'Q-reset-accept']);
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const id = (value) => value instanceof Uint8Array && value.length === 32 && value.some((byte) => byte !== 0);
let current;

function check(condition, code) {
  if (!condition) throw new ChaffError(code);
}

function assertLive(state) {
  check(state && current === state, 'VAULT_LOCKED');
}

function unlockKey(secret) {
  check(id(secret), 'INVALID');
  return secret;
}

function acquire(state) {
  return new Promise((resolve, reject) => {
    const hold = new Promise((release) => { state.release = release; });
    navigator.locks.request(state.name, { ifAvailable: true }, async (lock) => {
      if (!lock) {
        reject(new ChaffError('CONFLICT'));
        return;
      }
      if (current !== state) {
        reject(new ChaffError('VAULT_LOCKED'));
        return;
      }
      resolve();
      await hold;
    }).catch(() => reject(new ChaffError('UNAVAILABLE')));
  });
}

function openDatabase(state) {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(state.name, 1);
    req.onupgradeneeded = () => {
      if (state.creating && state === current) req.result.createObjectStore('records');
      else req.transaction.abort();
    };
    req.onerror = () => reject(new ChaffError(state.creating ? 'UNAVAILABLE' : 'VAULT_LOCKED'));
    req.onblocked = () => reject(new ChaffError('CONFLICT'));
    req.onsuccess = () => {
      if (current !== state) {
        req.result.close();
        reject(new ChaffError('VAULT_LOCKED'));
        return;
      }
      resolve(req.result);
    };
  });
}

async function start(accountId, deviceId, creating) {
  check(id(accountId) && id(deviceId), 'INVALID');
  check(!current, 'CONFLICT');
  check(globalThis.indexedDB && globalThis.navigator?.locks, 'UNAVAILABLE');
  const state = {
    name: 'chaff-v1/' + hex(accountId) + '/' + hex(deviceId),
    accountId: accountId.slice(), deviceId: deviceId.slice(), creating,
    transactions: new Set(), observed: new Map(), ready: false,
  };
  current = state;
  try {
    await acquire(state);
    assertLive(state);
    state.db = await openDatabase(state);
    assertLive(state);
    state.db.onversionchange = () => {
      if (current === state) lockVault();
    };
    return state;
  } catch (error) {
    if (current === state) lockVault();
    throw error;
  }
}

function transact(state, mode, perform) {
  assertLive(state);
  return new Promise((resolve, reject) => {
    const tx = state.db.transaction('records', mode, mode === 'readwrite' ? { durability: 'strict' } : {});
    state.transactions.add(tx);
    let result;
    let failure;
    tx.oncomplete = () => {
      state.transactions.delete(tx);
      if (state === current) resolve(result);
      else reject(new ChaffError('VAULT_LOCKED'));
    };
    tx.onabort = () => {
      state.transactions.delete(tx);
      reject(current !== state ? new ChaffError('VAULT_LOCKED') : failure ?? new ChaffError('UNAVAILABLE'));
    };
    const run = (operation) => {
      try {
        assertLive(state);
        operation();
      } catch (error) {
        failure = error;
        tx.abort();
      }
    };
    run(() => perform(tx.objectStore('records'), (value) => { result = value; }, run));
  });
}

function recordId(name, value, state) {
  switch (name) {
    case 'KeyBox':
      check(equalBytes(value.accountId, state.accountId) && equalBytes(value.deviceId, state.deviceId), 'VERIFY');
      return value.deviceId;
    case 'Pin': return value.accountId;
    case 'LocalRoot':
    case 'EpochAnchor':
    case 'Cursor': return value.conversationId;
    case 'Envelope': return sha3_512(encode('Context', value.context)).slice(0, 32);
    case 'Q-reset-request': return decode('Offer', value.offer).t.resetId;
    case 'Q-reset-accept': return decode('Answer', value.accept).offerHash.slice(0, 32);
    default: return value.t.resetId;
  }
}

function storageKey(name, record) {
  check(kinds.has(name) && id(record), 'INVALID');
  return name + '/' + hex(record);
}

function observePrimary(state, store, guard) {
  if (!state.ready) return;
  const name = storageKey('KeyBox', state.deviceId);
  const query = store.get(name);
  query.onsuccess = () => guard(() => {
    check(sameVersion(state.observed.get(name), query.result), 'CONFLICT');
  });
}

function sameVersion(observed, latest) {
  return observed === undefined ? latest === undefined
    : latest instanceof Uint8Array && equalBytes(observed.digest, sha3_512(latest));
}

function derive(secret, header) {
  const aad = encode('VaultAAD', header);
  const label = 'vault';
  const salt = sha3_512(encode('Salt', { label }));
  const prk = extract(sha3_512, secret, salt);
  try {
    return { aad, key: expand(sha3_512, prk, encode('Info', { label, ctx: aad }), 32) };
  } finally {
    prk.fill(0);
  }
}

function crypt(secret, header, nonce, input, mode) {
  const { key, aad } = derive(secret, header);
  try {
    return gcmsiv(key, nonce, aad)[mode](input);
  } finally {
    key.fill(0);
  }
}

function protect(state, secret, recordName, bytes, initial) {
  check(kinds.has(recordName), 'INVALID');
  const record = decode(recordName, bytes);
  const recordKey = recordId(recordName, record, state);
  if (recordName === 'KeyBox') {
    record.signSecret.fill(0);
    record.kemSecret.fill(0);
  }
  const name = storageKey(recordName, recordKey);
  check(initial || state.observed.has(name), 'CONFLICT');
  const before = state.observed.get(name);
  const generation = before ? before.generation + 1n : 1n;
  const header = {
    accountId: state.accountId, deviceId: state.deviceId, salt: randomBytes(32),
    recordName, recordId: recordKey, generation,
  };
  const nonce = randomBytes(12);
  const sealed = crypt(secret, header, nonce, bytes, 'encrypt');
  return { name, before, generation, value: encode('Vault', { ...header, nonce, sealed }) };
}

async function write(state, secret, records, initial = false) {
  const staged = records.map(({ name, bytes, remove }) => {
    if (!remove) return protect(state, secret, name, bytes, initial);
    check(name === 'Envelope' || name === 'Job' || name === 'PendingOffer', 'INVALID');
    const key = storageKey(name, remove);
    check(state.observed.has(key), 'CONFLICT');
    return { name: key, before: state.observed.get(key) };
  });
  check(new Set(staged.map(({ name }) => name)).size === staged.length, 'INVALID');
  await transact(state, 'readwrite', (store, _result, guard) => {
    observePrimary(state, store, guard);
    for (const item of staged) {
      const query = store.get(item.name);
      query.onsuccess = () => guard(() => {
        const latest = query.result;
        check(sameVersion(item.before, latest), 'CONFLICT');
        if (item.value) store.put(item.value, item.name);
        else store.delete(item.name);
      });
    }
  });
  for (const item of staged) state.observed.set(item.name, item.value
    ? { generation: item.generation, digest: sha3_512(item.value) } : undefined);
}

async function read(state, secret, name, record) {
  const key = storageKey(name, record);
  const stored = await transact(state, 'readonly', (store, result, guard) => {
    observePrimary(state, store, guard);
    const query = store.get(key);
    query.onsuccess = () => result(query.result);
  });
  if (state.observed.has(key)) {
    const previous = state.observed.get(key);
    check(sameVersion(previous, stored), 'CONFLICT');
  }
  if (stored === undefined) {
    state.observed.set(key, undefined);
    throw new ChaffError('ABSENT');
  }
  let plaintext;
  try {
    const { nonce, sealed, ...header } = decode('Vault', stored);
    check(header.recordName === name && equalBytes(header.recordId, record)
      && equalBytes(header.accountId, state.accountId) && equalBytes(header.deviceId, state.deviceId)
      && header.generation > 0n, 'VERIFY');
    plaintext = crypt(secret, header, nonce, sealed, 'decrypt');
    const value = decode(name, plaintext);
    check(equalBytes(recordId(name, value, state), record), 'VERIFY');
    if (name === 'KeyBox') {
      value.signSecret.fill(0);
      value.kemSecret.fill(0);
    }
    state.observed.set(key, { generation: header.generation, digest: sha3_512(stored) });
    return plaintext;
  } catch {
    plaintext?.fill(0);
    throw new ChaffError('VERIFY');
  }
}

/** Creates the primary KeyBox or commits already observed worker-owned records. */
export async function createVault(unlockSecret, keys, additionalRecords) {
  const secret = unlockKey(unlockSecret);
  let state = current;
  try {
    if (additionalRecords === undefined) {
      const keyBox = decode('KeyBox', keys);
      keyBox.signSecret.fill(0);
      keyBox.kemSecret.fill(0);
      state = await start(keyBox.accountId, keyBox.deviceId, true);
      await write(state, secret, [{ name: 'KeyBox', bytes: keys }], true);
      state.ready = true;
      return;
    }
    assertLive(state);
    check(state.ready && keys === null && additionalRecords.length > 0 && additionalRecords.length <= 8
      && additionalRecords.every(({ name }) => name !== 'KeyBox'), 'INVALID');
    await write(state, secret, additionalRecords);
  } catch (error) {
    if (state && current === state && (!state.ready || error.code === 'CONFLICT')) lockVault();
    throw error instanceof ChaffError ? error : new ChaffError('UNAVAILABLE');
  }
}

/** Unlocks a selected device namespace or decrypts a worker-owned record. */
export async function unlockVault(unlockSecret, scope, record) {
  const secret = unlockKey(unlockSecret);
  let state = current;
  try {
    if (scope) state = await start(scope.accountId, scope.deviceId, false);
    assertLive(state);
    const { name, id: key } = record ?? { name: 'KeyBox', id: state.deviceId };
    check(state.ready || name === 'KeyBox', 'VAULT_LOCKED');
    const plaintext = await read(state, secret, name, key);
    if (name === 'KeyBox') state.ready = true;
    return plaintext;
  } catch (error) {
    if (state && current === state && (!state.ready || error.code === 'CONFLICT' || error.code === 'VERIFY')) lockVault();
    throw error instanceof ChaffError ? error : new ChaffError('UNAVAILABLE');
  }
}

export function lockVault() {
  const state = current;
  current = undefined;
  if (!state) return;
  for (const tx of state.transactions) {
    try { tx.abort(); } catch { /* A completed transaction is already inert. */ }
  }
  state.db?.close();
  state.release?.();
}
