const hour = 3_600_000;
const pairBytes = 32 * 1024;
const deviceBytes = 512 * 1024;
const headerBytes = 4 * 1024;
const empty = () => ({ time: 0, entries: [] });

export function uniform(lo, hi, draw = () => crypto.getRandomValues(new Uint32Array(1))[0]) {
  const size = hi - lo + 1;
  const limit = Math.floor(2 ** 32 / size) * size;
  let value;
  do { value = draw(); } while (value >= limit);
  return lo + value % size;
}

const key = (id) => Array.from(id, (byte) => byte.toString(16).padStart(2, '0')).join('');

export function coverBudget(previous, now, conversation, size, token) {
  const time = Math.max(previous.time, now);
  const entries = previous.entries.filter((entry) => entry.time > time - hour);
  const available = now >= previous.time
    && entries.length < 24 && (entries.length + 1) * pairBytes <= deviceBytes
    && entries.filter((entry) => entry.conversation === conversation).length < 8;
  const accepted = available && size > 0 && size + headerBytes <= pairBytes;
  if (accepted) entries.push({ time, conversation, size, token, sent: 0 });
  return { time, entries, available, accepted };
}

function openBudget() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('chaff-cover-v1', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('devices');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error('Cover budget unavailable'));
  });
}

function updateBudget(db, device, mutate) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction('devices', 'readwrite', { durability: 'strict' });
    const store = tx.objectStore('devices');
    const request = store.get(device);
    let state;
    request.onsuccess = () => {
      state = mutate(request.result ?? empty());
      store.put({ time: state.time, entries: state.entries }, device);
    };
    tx.oncomplete = () => resolve({
      accepted: state.accepted,
      available: state.available,
      attempts: state.entries.length,
      reservedBytes: state.entries.length * pairBytes,
      measuredBytes: state.entries.reduce((sum, entry) => sum + (entry.sent ?? 0), 0),
    });
    tx.onabort = () => reject(tx.error);
  });
}

function reserve(db, device, conversation, size = 0, token) {
  return updateBudget(db, device, (state) => coverBudget(state, Date.now(), conversation, size, token));
}

function countBody(db, device, token, size) {
  return updateBudget(db, device, (previous) => {
    const state = coverBudget(previous, Date.now(), '', 0);
    const entry = state.entries.find((item) => item.token === token);
    if (entry) entry.sent = Math.min(entry.size, entry.sent + size);
    return state;
  });
}

/**
 * prepare only seals and signs. send performs one ordinary put/append pair and
 * never retries internally. Every subsequent send requires a new reservation.
 */
export function startCover(conversationIds, send, context) {
  if (!context?.deviceId || !Array.isArray(conversationIds) || !navigator.locks || !globalThis.indexedDB) return () => {};
  const device = key(context.deviceId);
  const conversations = [...new Map(conversationIds.map((id) => [key(id), id.slice()]))].sort(([left], [right]) =>
    left < right ? -1 : Number(left > right));
  const controller = new AbortController();
  const { signal } = controller;
  let timer;
  let cursor = 0;
  let db;
  let running = false;
  let release;
  let attempt;
  const changed = () => {
    clearTimeout(timer);
    if (signal.aborted) return;
    const reason = document.visibilityState !== 'visible' ? 'Page hidden' : context.pauseReason();
    if (reason) attempt?.abort();
    context.status?.({ reason });
    if (!signal.aborted && db && !running && !reason && conversations.length) {
      timer = setTimeout(tick, uniform(45, 105) * 1000);
    }
  };
  const eligible = () => !signal.aborted && document.visibilityState === 'visible' && !context.pauseReason();

  async function tick() {
    running = true;
    attempt = new AbortController();
    const check = AbortSignal.any([signal, attempt.signal]);
    try {
      const batch = uniform(1, 3);
      let attempts = 0;
      for (let visited = 0; visited < conversations.length && attempts < batch && !check.aborted && eligible(); visited++) {
        const [idKey, id] = conversations[cursor];
        cursor = (cursor + 1) % conversations.length;
        if (!(await reserve(db, device, idKey)).available
          || !await context.ready(id, check) || check.aborted || !eligible()) continue;
        const pair = await context.prepare(id, check);
        if (!pair || check.aborted || !eligible()) continue;
        const size = pair.put.byteLength + pair.append.byteLength;
        const token = crypto.randomUUID();
        const budget = await reserve(db, device, idKey, size, token);
        context.status?.(budget);
        if (!budget.accepted || check.aborted || !eligible()) continue;
        attempts++;
        await send(id, pair, check, async (length) => context.status?.(await countBody(db, device, token, length)));
      }
    } catch (error) {
      if (!check.aborted) context.status?.({ reason: error.code ?? 'Cover send interrupted' });
      if (['LOCKED', 'LIMIT', 'VAULT_LOCKED', 'AUTH', 'DENIED'].includes(error.code)) stop();
    } finally {
      attempt = undefined;
      running = false;
      changed();
    }
  }

  function stop() {
    controller.abort();
    clearTimeout(timer);
    document.removeEventListener('visibilitychange', changed);
    context.events?.removeEventListener('change', changed);
    db?.close();
    release?.();
  }

  void navigator.locks.request('chaff-cover/' + device, { ifAvailable: true }, async (lock) => {
    if (!lock || signal.aborted) return;
    try {
      db = await openBudget();
      if (signal.aborted) return;
      context.status?.(await reserve(db, device));
      if (signal.aborted) return;
      document.addEventListener('visibilitychange', changed);
      context.events?.addEventListener('change', changed);
      changed();
      await new Promise((resolve) => { release = resolve; });
    } finally {
      db?.close();
    }
  }).catch(() => {
    context.status?.({ reason: 'Cover budget unavailable' });
    stop();
  });
  return stop;
}
