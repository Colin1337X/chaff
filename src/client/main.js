import { sha3_256, sha3_512 } from '@noble/hashes/sha3.js';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';
import { request } from './api.js';
import { startCover } from './cover.js';
import { parseSwift, swiftBridge } from './swift.js';
import { button, element, field, icon, render } from './views.js';

const workerMapping = document.querySelector('meta[name="crypto-worker"]')?.content ?? '';
document.documentElement.dataset.cryptoWorker = workerMapping;

for (const slot of document.querySelectorAll('[data-icon]')) {
  slot.append(icon(slot.dataset.icon));
}

const themeKey = 'chaff.theme';
const appearance = document.querySelector('#appearance');
const appearanceTrigger = document.querySelector('.appearance-trigger');
const themeChoices = [...appearance.querySelectorAll('input[name="theme"]')];

try {
  const savedTheme = localStorage.getItem(themeKey);
  const choice = themeChoices.find(({ value }) => value === savedTheme);
  if (choice) {
    choice.checked = true;
    document.documentElement.dataset.theme = choice.value;
  }
} catch {
  // The default layout works when browser storage is unavailable.
}

appearanceTrigger.addEventListener('click', () => {
  appearance.showModal();
  appearance.querySelector('input:checked').focus();
});

for (const choice of themeChoices) {
  choice.addEventListener('change', () => {
    document.documentElement.dataset.theme = choice.value;
    try {
      localStorage.setItem(themeKey, choice.value);
    } catch {
      // The selected layout still applies to the current page.
    }
  });
}

const root = document.querySelector('#app');
const navigation = [...document.querySelectorAll('.site-nav a')];
const status = document.querySelector('.footer-status');
const utf8 = new TextEncoder();
const utf8Text = new TextDecoder('utf-8', { fatal: true });
const rand = () => crypto.getRandomValues(new Uint8Array(32));
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const fromHex = (value, length) => {
  if (!new RegExp('^[0-9a-fA-F]{' + length * 2 + '}$').test(value)) throw new ChaffError('INVALID');
  return Uint8Array.from(value.match(/../g), (pair) => Number.parseInt(pair, 16));
};
const same = (a, b) => a && b && hex(a) === hex(b);
const hash = (type, value) => sha3_512(encode(type, value));
const suffix = (op) => op.replaceAll('/', '-');
const groups = (panel) => panel.appendChild(element('div', 'live-controls'));
const note = (panel, text) => panel.appendChild(element('p', '', text));
const storageKey = (accountId) => 'chaff.device.' + hex(accountId);
const fingerprintKey = (accountId) => 'chaff.fingerprint.' + hex(accountId);
const errors = {
  AUTH: 'Sign-in or step-up is required.',
  DENIED: 'This account or device lacks access.',
  VERIFY: 'Verification failed. The requested data could not be opened.',
  INVALID: 'Check the supplied values and try again.',
  ABSENT: 'The requested record is unavailable.',
  CONFLICT: 'The vault is open in another tab or this action conflicted with a prior change.',
  STALE: 'The conversation or device state changed. Refresh and recheck it.',
  LOCKED: 'The conversation is frozen.',
  VAULT_LOCKED: 'Unlock the vault to continue.',
  LIMIT: 'The resource limit was reached.',
  BUSY: 'The service is busy. Try again.',
  UNAVAILABLE: 'The service or requested feature is unavailable.',
};
let session;
let account;
let worker;
let bound = false;
let binding;
let running;
let busy = false;
let generation = 0;
let timer;
let selected;
let entries = [];
let messages = [];
let after = 0n;
let more = false;
let loaded = false;
let failure = '';
let contact;
let pending;
let ownRoster;
let reset;
let newKey;
let enrollment;
let outbox;
let draft = '';
let swiftDraft;
const swift = swiftBridge(__CHAFF_SWIFT_WALLET_URL__, __CHAFF_SWIFT_V1_WALLET_URL__, (scope, text) => {
  if (!canUseSwift(scope) || swiftDraft) return false;
  if (draft || outbox || attached || busy) {
    swiftDraft = text;
    report('Wallet result ready. Add it once the composer is empty.');
  } else {
    draft = text;
    report('Wallet result added to the composer. Review and send it in Chaff.');
  }
  if (!busy) updateScreen();
  return true;
});
let attached;
let stopCover;
let coverState = {};
const channels = new Map();
const coverTasks = new Map();
const coverEvents = new EventTarget();
const coverOptIn = new Set();
const waiting = new Map();
const downloads = new Set();

function report(message) { status.textContent = message; }

async function bootstrap(signal) {
  session = decode('P-bootstrap', await request('bootstrap', undefined, signal));
  return session;
}

async function post(op, input, signal) {
  const name = suffix(op);
  return decode('P-' + name, await request(op, encode('Q-' + name, input), signal));
}

function rpc(type, input) {
  if (!worker && ['INIT', 'UNLOCK'].includes(type)) {
    worker = new Worker(workerMapping, { type: 'module' });
    worker.addEventListener('message', ({ data }) => {
      const job = waiting.get(hex(data.requestId));
      if (!job) return;
      waiting.delete(hex(data.requestId));
      clearTimeout(job.timeout);
      if (data.ok) job.resolve(data.payload);
      else job.reject(new ChaffError(data.errorCode));
    });
    worker.addEventListener('error', () => {
      lock();
      updateScreen();
    });
  }
  if (!worker) throw new ChaffError('VAULT_LOCKED');
  const payload = encode('W-' + type, input);
  const requestId = rand();
  const id = hex(requestId);
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      waiting.delete(id);
      lock();
      reject(new ChaffError('VAULT_LOCKED'));
      updateScreen();
    }, 20_000);
    waiting.set(id, { resolve, reject, timeout });
    worker.postMessage({ requestId, type, payload }, [payload.buffer]);
  });
}

async function sign(op, input, requestId = rand()) {
  if (!bound) throw new ChaffError('VAULT_LOCKED');
  const cmd = { op, requestId, deviceId: account.deviceId, sessionId: session.sessionId,
    expiresMs: BigInt(Date.now() + 90_000), payload: encode('Q-' + suffix(op), input) };
  return rpc('SIGN', { command: cmd });
}

async function signed(op, input, signal, requestId) {
  const wire = await sign(op, input, requestId);
  return decode('P-' + suffix(op), await request(op, wire, signal));
}

function closeSocket(id) {
  for (const [key, channel] of channels) {
    if (id !== undefined && id !== key) continue;
    channels.delete(key);
    channel.abort.abort();
    clearInterval(channel.quotaTimer);
    channel.socket.close();
  }
  coverEvents.dispatchEvent(new Event('change'));
}

function lock({ cancelAction = true } = {}) {
  if (cancelAction) running?.abort();
  clearTimeout(timer);
  closeSocket();
  stopCover?.();
  stopCover = undefined;
  coverOptIn.clear();
  generation++;
  const previous = worker;
  worker = undefined;
  if (previous) {
    previous.postMessage({ requestId: rand(), type: 'LOCK', payload: encode('W-LOCK', {}) });
    setTimeout(() => previous.terminate(), 100);
  }
  for (const job of waiting.values()) {
    clearTimeout(job.timeout);
    job.reject(new ChaffError('VAULT_LOCKED'));
  }
  waiting.clear();
  for (const url of downloads) URL.revokeObjectURL(url);
  downloads.clear();
  bound = false;
  selected = undefined;
  after = 0n;
  more = false;
  loaded = false;
  entries = [];
  messages = [];
  pending = undefined;
  contact = undefined;
  ownRoster = undefined;
  reset = undefined;
  newKey = undefined;
  enrollment = undefined;
  outbox = undefined;
  coverTasks.clear();
  attached = undefined;
  draft = '';
  swiftDraft = undefined;
  swift?.cancel();
  coverState = {};
  report(account ? 'Vault locked' : 'Signed out');
}

function run(task, { refresh = true } = {}) {
  if (busy) return;
  const action = new AbortController();
  running = action;
  busy = true;
  failure = '';
  if (worker) touch();
  coverEvents.dispatchEvent(new Event('change'));
  const active = document.activeElement;
  const controls = [...root.querySelectorAll('button[type="submit"], button[type="button"]')]
    .filter((node) => !node.disabled);
  for (const node of controls) node.disabled = true;
  void (async () => {
    try {
      await task(action.signal);
    } catch (error) {
      if (!action.signal.aborted) {
        failure = error.name === 'NotAllowedError' ? 'The passkey prompt was canceled or timed out.'
          : errors[error.code] ?? errors.UNAVAILABLE;
        if (error.code === 'VAULT_LOCKED' || (error.code === 'AUTH' && bound)) {
          lock();
          updateScreen();
        }
        report(failure);
      }
    } finally {
      busy = false;
      if (running === action) running = undefined;
      for (const node of controls) node.disabled = false;
      coverEvents.dispatchEvent(new Event('change'));
      if (!action.signal.aborted && (refresh || failure || swiftDraft)) {
        const label = active?.textContent;
        updateScreen();
        [...root.querySelectorAll('button')].find((node) => node.textContent === label)?.focus({ preventScroll: true });
      }
    }
  })();
}

function touch() {
  clearTimeout(timer);
  timer = setTimeout(() => { lock(); updateScreen(); }, 4 * 60_000);
}

async function passkey(bytes, creation, signal) {
  if (!globalThis.PublicKeyCredential) throw new ChaffError('UNAVAILABLE');
  const raw = JSON.parse(utf8Text.decode(bytes));
  const publicKey = creation ? PublicKeyCredential.parseCreationOptionsFromJSON(raw)
    : PublicKeyCredential.parseRequestOptionsFromJSON(raw);
  const credential = await (creation ? navigator.credentials.create({ publicKey, signal })
    : navigator.credentials.get({ publicKey, signal }));
  signal.throwIfAborted();
  if (!credential) throw new ChaffError('AUTH');
  return utf8.encode(JSON.stringify(credential.toJSON()));
}

async function stepUp(signal) {
  const response = await post('auth/options', { action: 1 }, signal);
  await post('auth/verify', { challenge: response.challenge, credential: await passkey(response.options, false, signal) }, signal);
}

async function bindVault(signal) {
  await bootstrap(signal);
  if (same(binding?.sessionId, session.sessionId) && same(binding.deviceId, account.deviceId)) {
    bound = true;
    try {
      await signed('conversations', {}, signal);
    } catch (error) {
      bound = false;
      throw error;
    }
  } else {
    const { challenge, expiresMs } = await post('auth/options', { action: 3 }, signal);
    const proof = { sessionId: session.sessionId, deviceId: account.deviceId, challenge, expiresMs };
    const sig = await rpc('BIND', { proof });
    session = await post('auth/bind', { proof: encode('Bind', proof), sig }, signal);
    binding = { sessionId: session.sessionId, deviceId: account.deviceId };
    bound = true;
  }
  touch();
  report('Vault unlocked · device authorized');
}

function readProfile(accountId) {
  const stored = localStorage.getItem(storageKey(accountId));
  return stored && /^[a-f0-9]{64}$/.test(stored) ? fromHex(stored, 32) : undefined;
}

async function initialize(accountId) {
  const deviceId = rand();
  const secret = rand();
  try {
    const birth = decode('NewDevice', await rpc('INIT', { accountId, deviceId, unlockSecret: secret }));
    return { birth, deviceId, key: hex(secret) };
  } finally {
    secret.fill(0);
  }
}

function accountView(panel) {
  if (!account) {
    const form = panel.appendChild(element('form', 'live-content'));
    const handle = field(form, 'Account handle', 'text', 'username');
    handle.required = true;
    handle.pattern = '[a-z0-9_]{3,32}';
    const password = field(form, 'Password', 'password', 'current-password');
    password.required = true;
    const actions = groups(form);
    for (const [label, mode] of [['Sign in', 'login'], ['Create account', 'register']]) {
      const submit = actions.appendChild(element('button', '', label));
      submit.type = 'submit';
      submit.value = mode;
    }
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      const mode = event.submitter?.value ?? 'login';
      const input = { handle: handle.value, password: password.value };
      password.value = '';
      run(async (signal) => {
        await bootstrap(signal);
        let start;
        try {
          start = await post(mode, input, signal);
        } catch (error) {
          if (error.code !== 'DENIED') throw error;
          await post('logout', {}, signal);
          await bootstrap(signal);
          start = await post(mode, input, signal);
        }
        input.password = '';
        const credential = await passkey(start.options, mode === 'register', signal);
        if (mode === 'login') {
          const result = await post('login/finish', { challenge: start.challenge, credential }, signal);
          account = { accountId: result.accountId, deviceId: readProfile(result.accountId), handle: input.handle,
            fingerprint: localStorage.getItem(fingerprintKey(result.accountId)) };
          report('Signed in · vault locked');
          return;
        }
        const { birth, deviceId, key } = await initialize(start.accountId);
        try {
          await post('register/finish', { challenge: start.challenge, credential,
            genesis: encode('Genesis', birth.genesis), genesisSig: birth.sig }, signal);
          localStorage.setItem(storageKey(start.accountId), hex(deviceId));
          const fingerprint = hex(hash('Genesis', birth.genesis));
          localStorage.setItem(fingerprintKey(start.accountId), fingerprint);
          account = { accountId: start.accountId, deviceId, fingerprint, handle: input.handle };
          newKey = key;
          try {
            await bindVault(signal);
          } catch (error) {
            if (signal.aborted) throw error;
            lock({ cancelAction: false });
            newKey = key;
            failure = errors[error.code] ?? errors.UNAVAILABLE;
            report(failure);
            updateScreen();
          }
        } catch (error) {
          lock({ cancelAction: false });
          throw error;
        }
      });
    });
    return;
  }
  note(panel, 'Signed in as ' + account.handle);
  if (newKey) {
    note(panel, 'Save this vault key securely. You’ll need it to unlock this browser again.');
    panel.append(element('code', '', newKey));
    panel.append(button('I saved the vault key', () => { newKey = undefined; updateScreen(); }));
  }
  if (bound) panel.append(button('Lock vault', () => { lock(); updateScreen(); }));
  else if (account.deviceId && !worker) {
    const form = panel.appendChild(element('form', 'live-content'));
    const secret = field(form, 'Vault key', 'password');
    secret.required = true;
    const submit = form.appendChild(element('button', '', 'Unlock vault'));
    submit.type = 'submit';
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      const value = secret.value;
      secret.value = '';
      run(async (signal) => {
        const unlockSecret = fromHex(value.trim(), 32);
        try {
          await rpc('UNLOCK', { accountId: account.accountId, deviceId: account.deviceId, unlockSecret });
          await bindVault(signal);
        } catch (error) {
          lock({ cancelAction: false });
          throw error;
        } finally {
          unlockSecret.fill(0);
        }
      });
    });
  } else if (!bound) note(panel, 'Use Devices to request approval for this browser.');
  panel.append(button('Sign out', () => run(async (signal) => {
    swift?.cancel();
    await post('logout', {}, signal);
    account = undefined;
    binding = undefined;
    lock({ cancelAction: false });
    updateScreen();
  })));
}

async function readRoster(accountId, signal) {
  let revision = 0;
  let genesis;
  let head;
  let response;
  const devices = new Map();
  do {
    response = await post('roster', { accountId, afterRevision: revision }, signal);
    if (!genesis) {
      genesis = response.genesis;
      head = sha3_512(genesis);
      if (same(accountId, account?.accountId) && account.fingerprint && hex(head) !== account.fingerprint) {
        throw new ChaffError('VERIFY');
      }
      revision = 1;
      const { device } = decode('Genesis', genesis);
      devices.set(hex(device.deviceId), device);
    }
    for (const wire of response.events) {
      const { member } = decode('Event', wire);
      if (member.revision !== revision + 1 || !same(member.previous, head)) throw new ChaffError('VERIFY');
      head = sha3_512(wire);
      revision = member.revision;
      if (member.action === 1) devices.set(hex(member.device.deviceId), member.device);
      else devices.delete(hex(member.device.deviceId));
    }
    if (response.more && response.events.length === 0) throw new ChaffError('VERIFY');
  } while (response.more && revision < 47);
  if (response.more) throw new ChaffError('LIMIT');
  // The worker independently verifies the signed roster before any action that relies on it.
  return { genesis, head, revision, devices };
}

async function refreshDevices(signal) {
  ownRoster = await readRoster(account.accountId, signal);
  pending = (await post('device/pending', {}, signal)).entries.map((wire) => decode('Pending', wire));
}

async function enroll(ownDigest, signal) {
  await bootstrap(signal);
  const { genesis } = await readRoster(account.accountId, signal);
  const expectedDigest = fromHex(ownDigest.trim(), 64);
  if (!same(sha3_512(genesis), expectedDigest)) throw new ChaffError('VERIFY');
  const { birth, deviceId, key } = await initialize(account.accountId);
  try {
    await rpc('CHECK_CONTACT', { genesis: decode('Genesis', genesis), expectedDigest });
    const { challenge, expiresMs } = await post('auth/options', { action: 4 }, signal);
    const enroll = { device: birth.genesis.device, sessionId: session.sessionId, challenge, expiresMs };
    const sig = await rpc('ENROLL', { enroll });
    const wire = encode('Enroll', enroll);
    await post('device/enroll', { enroll: wire, sig }, signal);
    localStorage.setItem(storageKey(account.accountId), hex(deviceId));
    localStorage.setItem(fingerprintKey(account.accountId), hex(expectedDigest));
    account.deviceId = deviceId;
    account.fingerprint = hex(expectedDigest);
    enrollment = { digest: hex(sha3_512(wire)), expiresMs };
    newKey = key;
    touch();
    report('Device approval requested');
  } catch (error) {
    lock({ cancelAction: false });
    throw error;
  }
}

async function membership(device, action, enrollDigest, signal) {
  await stepUp(signal);
  const roster = await readRoster(account.accountId, signal);
  const member = { accountId: account.accountId, revision: roster.revision + 1, previous: roster.head,
    action, device, enrollDigest, approver: account.deviceId };
  const event = await rpc('WELCOME', { action: 1, payload: encode('Member', member) });
  await signed(action === 1 ? 'device/welcome' : 'device/revoke', { event }, signal);
  await refreshDevices(signal);
  report(action === 1 ? 'Device approved' : 'Device revoked');
}

async function deliverTo(row, device, signal) {
  await install(row, signal);
  const { status } = await signed('reset/status', { conversationId: row.conversationId }, signal);
  const t = { resetId: rand(), conversationId: row.conversationId, sourceEpoch: row.epoch,
    destinationEpoch: row.epoch, sourceManifestDigest: status.manifest,
    membershipRevision: status.memberRev, archiveId: status.archiveId };
  const target = { t, mode: 4, recipientAccount: device.accountId, recipientDevice: device.deviceId,
    kemPkHash: sha3_512(device.kemPk), signerDevice: account.deviceId };
  const delivery = await rpc('WELCOME', { action: 2, payload: encode('WrapRequest', { t, target, kemPk: device.kemPk }) });
  await signed('device/deliver', { delivery }, signal);
  report('Current archive key delivered');
}

function devicesView(panel) {
  if (!account) {
    note(panel, 'Sign in to manage devices.');
    return;
  }
  if (!bound) {
    if (enrollment) {
      note(panel, 'Compare this full fingerprint with a trusted device before approval.');
      panel.append(element('code', '', enrollment.digest));
      note(panel, 'Expires ' + new Date(Number(enrollment.expiresMs)).toLocaleString());
      panel.append(button('Bind approved device', () => run(bindVault)));
      if (newKey) {
        note(panel, 'Save this vault key securely.');
        panel.append(element('code', '', newKey), button('I saved the vault key', () => { newKey = undefined; updateScreen(); }));
      }
    } else if (!account.deviceId) {
      const digest = field(panel, 'Full account fingerprint from a trusted device');
      panel.append(button('Request device approval', () => run((signal) => enroll(digest.value, signal))));
    }
    else note(panel, 'Unlock your vault in Account.');
    return;
  }
  panel.append(button('Refresh devices', () => run(refreshDevices)));
  if (!ownRoster) return;
  if (account.fingerprint) {
    note(panel, 'Account fingerprint');
    panel.append(element('code', '', account.fingerprint));
  }
  for (const { enroll: proposal } of pending ?? []) {
    const expected = hash('Enroll', proposal);
    const box = panel.appendChild(element('section', 'live-content'));
    note(box, 'Pending device');
    box.append(element('code', '', hex(expected)));
    const comparison = field(box, 'Full fingerprint from the requesting device');
    box.append(button('Approve compared device', () => run(async (signal) => {
      if (!same(expected, fromHex(comparison.value.trim(), 64))) throw new ChaffError('VERIFY');
      await membership(proposal.device, 1, expected, signal);
    })));
  }
  for (const device of ownRoster.devices.values()) {
    if (same(device.deviceId, account.deviceId)) continue;
    const box = panel.appendChild(element('section', 'live-content'));
    box.append(element('code', '', hex(device.deviceId)));
    const actions = groups(box);
    const row = entries.find((entry) => same(entry.conversationId, selected));
    if (row?.epoch && row.state === 1) {
      actions.append(button('Deliver selected conversation key', () => run((signal) => deliverTo(row, device, signal))));
    }
    actions.append(button('Revoke device', () => {
      if (confirm('Revoke this device and freeze its affected conversations?')) {
        run((signal) => membership(device, 2, new Uint8Array(64), signal));
      }
    }));
  }
}

async function lookup(handle, signal) {
  const result = await signed('contact', { handle }, signal);
  contact = { ...result, handle };
}

async function pin(expected) {
  await rpc('CHECK_CONTACT', { genesis: decode('Genesis', contact.genesis), expectedDigest: fromHex(expected.trim(), 64) });
  contact.confirmed = true;
  report('Contact fingerprint verified');
}

async function inviteContact(signal) {
  const [own, peer] = await Promise.all([readRoster(account.accountId, signal), readRoster(contact.accountId, signal)]);
  const invite = { conversationId: rand(), archiveId: rand(), inviteId: rand(),
    fromAccount: account.accountId, toAccount: contact.accountId, issuer: account.deviceId,
    fromHead: own.head, toHead: peer.head, expiresMs: BigInt(Date.now() + 240_000) };
  const wire = encode('Invite', invite);
  const sig = await rpc('INVITE', { action: 1, payload: wire });
  await signed('invite', { invite: wire, sig }, signal, invite.inviteId);
  await refreshConversations(signal);
  report('Invitation sent');
}

function contactsView(panel) {
  const handle = field(panel, 'Contact handle');
  panel.append(button('Look up contact', () => run((signal) => lookup(handle.value, signal))));
  if (!contact) return;
  note(panel, contact.handle + (contact.confirmed ? ' · fingerprint verified' : ' · awaiting comparison'));
  panel.append(element('code', '', hex(sha3_512(contact.genesis))));
  const expected = field(panel, 'Full fingerprint received directly from this contact');
  const controls = groups(panel);
  controls.append(button('Verify contact fingerprint', () => run(() => pin(expected.value))));
  if (contact.confirmed) controls.append(button('Send invitation', () => run(inviteContact)));
}

const stateText = (row) => row.epoch === 0 ? (row.acceptance.length ? 'Accepted invitation' : 'Pending invitation')
  : row.state === 1 ? 'Open'
    : row.state === 3 ? 'Emergency freeze' : row.state === 4 || row.state === 5 ? 'Recovery stalled' : 'Conversation frozen';

function current() { return entries.find((row) => same(row.conversationId, selected)); }

async function refreshConversations(signal) {
  const before = current();
  const received = await signed('conversations', {}, signal);
  entries = received.entries.map((wire) => decode('Summary', wire));
  for (const [key, channel] of channels) {
    if (!entries.some((row) => row.state === 1 && row.epoch === channel.row.epoch
      && same(row.archiveId, channel.row.archiveId) && hex(row.conversationId) === key)) closeSocket(key);
  }
  const row = current();
  if (before && (!row || row.state !== 1 || before.epoch !== row.epoch || !same(before.archiveId, row.archiveId))) {
    setSelection(row?.conversationId);
  }
}

function setSelection(id) {
  swift?.cancel();
  swiftDraft = undefined;
  if (selected && !coverOptIn.has(hex(selected))) closeSocket(hex(selected));
  selected = id;
  after = 0n;
  more = false;
  loaded = false;
  messages = [];
  reset = undefined;
  outbox = undefined;
  draft = '';
  attached = undefined;
}

function connect(row) {
  if (!bound || row.state !== 1 || !row.epoch || location.protocol !== 'https:') return;
  const key = hex(row.conversationId);
  if (channels.has(key)) return;
  const next = new WebSocket('wss://' + location.host + '/v1/ws', 'chaff.v1');
  next.binaryType = 'arraybuffer';
  const channel = { row, socket: next, abort: new AbortController() };
  channels.set(key, channel);
  const active = () => channels.get(key) === channel && bound;
  next.addEventListener('open', () => {
    if (!active()) return;
    next.send(encode('Subscribe', { csrf: session.csrf, conversationId: row.conversationId }));
    const refreshQuota = async () => {
      if (busy || document.visibilityState !== 'visible' || !active()) return;
      const before = channel.quota?.allowed;
      try {
        const signal = AbortSignal.any([channel.abort.signal, AbortSignal.timeout(5000)]);
        const quota = await signed('quota', { conversationId: row.conversationId }, signal);
        if (!active()) return;
        const allowed = quota.usedBytes * 10n < quota.maxBytes * 9n && quota.usedRows * 10 < quota.maxRows * 9
          && quota.usedObjects * 10 < quota.maxObjects * 9;
        channel.quota = { allowed, until: Date.now() + 35_000 };
      } catch {
        channel.quota = undefined;
      }
      if (active() && before !== channel.quota?.allowed) coverEvents.dispatchEvent(new Event('change'));
    };
    void refreshQuota();
    channel.quotaTimer = setInterval(refreshQuota, 20_000);
    coverEvents.dispatchEvent(new Event('change'));
  });
  next.addEventListener('message', ({ data }) => {
    try {
      const hint = decode('Hint', new Uint8Array(data));
      if (active() && !same(hint.conversationId, row.conversationId)) closeSocket(key);
    } catch {
      closeSocket(key);
    }
    // Hints cover real and dummy rows. Transcript loading and notifications are independent of hint volume.
  });
  next.addEventListener('close', () => {
    if (!active()) return;
    closeSocket(key);
    if (same(row.conversationId, selected)) {
      messages = [];
      after = 0n;
      loaded = false;
      updateScreen();
    }
  });
}

async function install(row, signal) {
  const { delivery, receipt } = await signed('keys', { conversationId: row.conversationId, epoch: row.epoch }, signal);
  if (row.epoch > 1) {
    await rpc('RESET', { action: 4, payload: encode('Finish', { proof: decode('Proof', receipt) }) });
    return;
  }
  await rpc('WELCOME', { action: 3, payload: encode('Install', {
    delivery: decode('Delivery', delivery), proof: decode('Proof', receipt),
  }) });
}

const scopeOf = ({ conversationId, epoch, archiveId }) =>
  ({ conversationId, epoch, archiveId, resetId: new Uint8Array(32), target: 0 });

async function readMessages(row, signal, restart = false) {
  if (row.state !== 1) throw new ChaffError('LOCKED');
  const local = generation;
  if (!loaded) await install(row, signal);
  const result = await signed('list', { conversationId: row.conversationId, epoch: row.epoch, after: restart ? 0n : after }, signal);
  const verified = [];
  for (const item of result.rows) {
    const { object } = await signed('get', { scope: scopeOf(row), hash: item.refs[0].hash }, signal);
    const opened = decode('Opened', await rpc('OPEN', { envelope: object, row: item }));
    if (opened.kind === 1) verified.push({ row: item, text: opened.text,
      attachment: opened.attachment.length ? decode('Attachment', opened.attachment) : undefined });
  }
  signal.throwIfAborted();
  if (local !== generation || !same(row.conversationId, selected)) return;
  messages = restart ? verified : [...messages, ...verified].slice(-64);
  after = result.rows.at(-1)?.seq ?? (restart ? 0n : after);
  more = Boolean(result.more);
  loaded = true;
  connect(row);
}

function filename(name) {
  const safe = name.replace(/[<>:"/\\|?*\p{Cc}\p{Cf}]/gu, '_').replace(/^\.+|[. ]+$/g, '');
  return !safe || /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(safe) ? 'download.bin' : safe;
}

async function saveAttachment(row, message, signal) {
  const local = generation;
  const parts = [];
  try {
    for (const ref of message.row.refs.slice(1)) {
      const { object } = await signed('get', { scope: scopeOf(row), hash: ref.hash }, signal);
      const result = decode('Opened', await rpc('OPEN', { envelope: object, row: message.row }));
      parts.push(result.chunk);
    }
    signal.throwIfAborted();
    if (local !== generation || !same(selected, row.conversationId)) return;
    const url = URL.createObjectURL(new Blob(parts, { type: 'application/octet-stream' }));
    downloads.add(url);
    const link = element('a');
    link.href = url;
    link.download = filename(message.attachment.name);
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => { URL.revokeObjectURL(url); downloads.delete(url); }, 1000);
  } finally {
    for (const chunk of parts) chunk.fill(0);
  }
}

async function buildMessage(row, kind, text, file) {
  const archive = { conversationId: row.conversationId, epoch: row.epoch, archiveId: row.archiveId };
  const messageId = rand();
  let bytes;
  try {
    if (file) {
      if (file.size < 1 || file.size > 8 * 1024 * 1024) throw new ChaffError('LIMIT');
      bytes = new Uint8Array(await file.arrayBuffer());
    }
    const attachment = bytes && { attachmentId: rand(), length: BigInt(bytes.length),
      chunkCount: Math.ceil(bytes.length / 65536), digest: sha3_512(bytes), name: file.name,
      mime: /^[\x20-\x7e]{1,96}$/.test(file.type) ? file.type : 'application/octet-stream' };
    const body = encode('Body', { version: 1, kind, conversationId: row.conversationId, messageId, text,
      authorAccountId: account.accountId, authorDeviceId: account.deviceId, createdMs: BigInt(Date.now()),
      attachments: attachment ? [attachment] : [] });
    const context = { ...archive, senderDeviceId: account.deviceId, messageId,
      objectId: messageId, purpose: 1, chunkCount: 1, chunkIndex: 0 };
    const task = { archive, messageId, objects: [], refs: [] };
    const seal = async (context, input) => {
      const wire = await rpc('SEAL', { context, input });
      const { objectId, purpose, chunkIndex, chunkCount } = context;
      task.objects.push(decode('Envelope', wire));
      task.refs.push({ objectId, purpose, chunkIndex, chunkCount, length: wire.length, hash: sha3_512(wire) });
    };
    try {
      await seal(context, body);
    } finally {
      body.fill(0);
    }
    if (attachment) {
      for (let chunkIndex = 0; chunkIndex < attachment.chunkCount; chunkIndex++) {
        await seal({ ...context, purpose: 2, objectId: attachment.attachmentId, chunkIndex,
          chunkCount: attachment.chunkCount }, bytes.subarray(chunkIndex * 65536, (chunkIndex + 1) * 65536));
      }
    }
    return task;
  } finally {
    bytes?.fill(0);
  }
}

async function clearOutbox(task, signal) {
  const { conversationId, epoch } = task.archive;
  return signed('append/status', { conversationId, epoch, messageId: task.messageId }, signal);
}

async function submitMessage(row, signal) {
  report('Message pending');
  const retry = Boolean(outbox);
  outbox ??= await buildMessage(row, 1, draft, attached);
  if (!same(outbox.archive.archiveId, row.archiveId)) throw new ChaffError('STALE');
  if (!retry || !(await clearOutbox(outbox, signal)).present) {
    for (const [index, object] of outbox.objects.entries()) {
      const { hash } = await signed('put', { scope: scopeOf(row), object }, signal);
      if (!same(hash, outbox.refs[index].hash)) throw new ChaffError('VERIFY');
    }
    await signed('append', { ...outbox.archive, refs: outbox.refs }, signal);
  }
  const committed = outbox;
  outbox = undefined;
  draft = '';
  attached = undefined;
  report('Message persisted');
  await clearOutbox(committed, signal).catch(() => {});
}

function canUseSwift(row) {
  const active = current();
  return bound && loaded && active?.state === 1 && active.epoch === row.epoch
    && same(active.conversationId, row.conversationId) && same(active.archiveId, row.archiveId);
}

function openSwift(kind, row, payload) {
  if (!canUseSwift(row)) {
    report('Verify and open the current archive before using the wallet.');
    return;
  }
  if (swiftDraft && kind !== 'verify') {
    report('Review the wallet result already waiting for this conversation.');
    return;
  }
  if (!swift.open(kind, row, payload)) report('The wallet could not open. Check popups and try again.');
}

function showSwift(article, value, row, own) {
  const network = value.network.slice(0, 12);
  const unit = value.version === 2 ? 'SHKL' : 'SCP';
  if (value.kind === 'address') {
    const address = value.version === 2 ? hex(sha3_256(utf8.encode(value.address))).slice(0, 16).match(/.{4}/g).join('-') : value.address;
    note(article, 'SWIFT wallet · ' + network + ' · ' + address);
    if (!own) article.append(button('Send ' + unit + ' in SWIFT', () => openSwift('transfer', row, value)));
  } else {
    note(article, 'Shared SWIFT receipt · ' + value.amount + ' ' + unit + ' · ' + value.tx);
    article.append(button('Verify in SWIFT', () => openSwift('verify', row, value)));
  }
}

function inboxView(workspace) {
  const empty = workspace.querySelector('.index-empty');
  const indicator = workspace.querySelector('.index-count');
  const label = workspace.querySelector('.account-label');
  if (account) {
    const access = bound ? 'Vault unlocked' : 'Vault locked';
    label.replaceChildren(element('strong', '', account.handle), element('small', '', access));
    label.closest('a').setAttribute('aria-label', account.handle + ' · ' + access + ' · Account access');
  }
  if (!bound) {
    empty.querySelector('p').textContent = 'Sign in and unlock your vault to open conversations.';
    return;
  }
  const links = element('div', 'conversation-links');
  empty.replaceWith(links);
  indicator.textContent = String(entries.length);
  links.append(button('Refresh conversations', () => run(refreshConversations)));
  if (!entries.length) note(links, 'No conversations yet');
  for (const row of entries) {
    const link = button(hex(row.peerId).slice(0, 12) + ' · ' + stateText(row), () => {
      setSelection(row.conversationId);
      updateScreen({ focus: true });
    });
    if (same(row.conversationId, selected)) link.setAttribute('aria-current', 'true');
    links.append(link);
  }
  const row = current();
  const transcript = workspace.querySelector('.transcript');
  const content = workspace.querySelector('.transcript-empty');
  const contacts = element('section', 'live-content live-transcript');
  contacts.append(element('h2', '', 'Contacts'));
  contactsView(contacts);
  if (!row) {
    transcript.append(contacts);
    return;
  }
  workspace.querySelector('.transcript-status').textContent = stateText(row);
  content.className = 'live-transcript';
  const heading = element('h1', 'page-heading', 'Conversation');
  heading.tabIndex = -1;
  content.replaceChildren(heading, element('p', '', 'Peer ' + hex(row.peerId)));
  if (row.epoch === 0) {
    const invitation = decode('SignedInvite', row.invite);
    const incoming = same(invitation.invite.toAccount, account.accountId);
    if (incoming && !row.acceptance.length) {
      content.append(button('Accept verified invitation', () => run(async (signal) => {
        const acceptance = encode('AcceptInvite', { inviteHash: hash('Invite', invitation.invite), issuer: account.deviceId });
        const sig = await rpc('INVITE', { action: 2, payload: acceptance });
        await signed('invite/accept', { acceptance, sig }, signal);
        await refreshConversations(signal);
        report('Invitation accepted');
      })));
    } else if (!incoming && row.acceptance.length) {
      content.append(button('Open accepted conversation', () => run(async (signal) => {
        const payload = encode('StartBootstrap', { invite: invitation, accept: decode('SignedAcceptance', row.acceptance), memberRev: 1 });
        const wire = await rpc('INVITE', { action: 3, payload });
        await signed('invite/finish', decode('Q-invite-finish', wire), signal);
        await refreshConversations(signal);
        report('Conversation published');
      })));
    }
    transcript.append(contacts);
    return;
  }
  if (row.state !== 1) {
    note(content, 'See Protection for the current archive state.');
    return;
  }
  content.append(button(loaded ? 'Check for messages' : 'Verify and open archive', () => run((signal) => readMessages(row, signal))));
  for (const message of messages) {
    const article = content.appendChild(element('article'));
    const own = same(message.row.originalAccount, account.accountId);
    article.append(element('small', '', own ? 'You · verified' : 'Peer · verified'));
    const payment = swift && !message.attachment && parseSwift(message.text);
    if (payment && swift.supports(payment.version)) showSwift(article, payment, row, own);
    else article.append(element('p', '', message.text));
    if (message.attachment) {
      note(article, message.attachment.name + ' · ' + message.attachment.mime + ' · verified');
      article.append(button('Save verified attachment', () => run((signal) => saveAttachment(row, message, signal), { refresh: false })));
    }
  }
  if (more) note(content, 'More rows are available.');
  if (!loaded) {
    transcript.append(contacts);
    return;
  }
  const compose = workspace.querySelector('.composer');
  const input = compose.querySelector('textarea');
  const send = compose.querySelector('button');
  const tools = element('div', 'compose-tools');
  const counter = element('output', '', utf8.encode(draft).length + ' / 8000 bytes');
  const file = field(tools, 'Attachment', 'file');
  file.addEventListener('change', () => { attached = file.files[0]; });
  if (attached) note(tools, attached.name);
  tools.append(counter);
  if (swift) {
    if (swift.supports(2)) tools.append(button('Share SWIFT wallet address', () => openSwift('address', row)));
    if (swiftDraft) {
      const insert = button('Add wallet result to composer', () => {
        if (draft || attached || outbox) return report('Clear the composer before adding the wallet result.');
        draft = swiftDraft;
        swiftDraft = undefined;
        updateScreen();
      });
      tools.append(insert);
    }
  }
  compose.before(tools);
  input.disabled = Boolean(outbox);
  input.placeholder = 'Write a message';
  input.value = draft;
  input.addEventListener('input', () => {
    draft = input.value;
    counter.textContent = utf8.encode(draft).length + ' / 8000 bytes';
  });
  send.disabled = false;
  if (outbox) {
    send.textContent = 'Retry send';
    file.disabled = true;
  }
  send.addEventListener('click', () => run((signal) => submitMessage(row, signal)));
}

async function refreshProtection(row, signal) {
  await refreshConversations(signal);
  reset = (await signed('reset/status', { conversationId: row.conversationId }, signal)).status;
}

async function beginRotation(row, mode, signal) {
  if (mode === 3 || reset?.state === 4) await stepUp(signal);
  await refreshProtection(row, signal);
  const source = reset;
  if (source.state === 1) await install(current(), signal);
  const t = { resetId: rand(), conversationId: row.conversationId, sourceEpoch: source.epoch,
    destinationEpoch: source.epoch + 1, sourceManifestDigest: source.manifest,
    membershipRevision: source.memberRev, archiveId: rand() };
  const payload = encode('Start', { t, peerAccount: row.peerId, expiresMs: BigInt(Date.now() + 110_000) });
  const wire = await rpc('RESET', { action: mode === 2 ? 1 : 3, payload });
  await signed('reset/request', decode('Q-reset-request', wire), signal, t.resetId);
  await refreshProtection(row, signal);
}

async function respondToRotation(row, entry, accept, signal) {
  const payload = encode('Respond', { offer: entry.offer, sig: entry.offerSig, accept });
  const wire = await rpc('RESET', { action: 2, payload });
  await signed('reset/accept', decode('Q-reset-accept', wire), signal);
  await refreshProtection(row, signal);
}

async function migrateForPublication(row, t, signal) {
  report('Verifying and migrating the frozen archive');
  const bytes = await rpc('MIGRATE', { t });
  const { ready, sig } = decode('ReadyEvidenceV2', bytes);
  await signed('recovery/ready', { t, claim: encode('ReadyV2', ready), sig }, signal);
  await refreshProtection(row, signal);
  report('Candidate ready for publication');
}

function protectionView(panel) {
  const row = current();
  if (!row?.epoch) {
    note(panel, 'Select a published conversation in Inbox.');
    return;
  }
  note(panel, stateText(row));
  panel.append(button('Refresh protection state', () => run((signal) => refreshProtection(row, signal))));
  if (reset) {
    note(panel, 'Archive epoch ' + reset.epoch);
    note(panel, 'Roster revision ' + reset.memberRev);
    for (const entry of reset.entries) {
      const own = same(entry.offer.issuer, account.deviceId);
      if (entry.state === 1) {
        note(panel, own ? 'Your cooperative rotation awaits peer acceptance.' : 'A cooperative rotation has been offered.');
        if (same(entry.offer.peerAccount, account.accountId)) {
          panel.append(button('Accept rotation', () => run((signal) => respondToRotation(row, entry, 1, signal))),
            button('Decline rotation', () => run((signal) => respondToRotation(row, entry, 0, signal))));
        }
      }
      if (entry.state === 2 && own) {
        if ([2, 3].includes(reset.state)) {
          panel.append(button('Migrate frozen archive', () => run((signal) => migrateForPublication(row, entry.offer.t, signal))));
        } else {
          panel.append(button('Resume saved migration', () => run(async (signal) => {
            await stepUp(signal);
            await rpc('RESET', { action: 5, payload: encode('ResumeStored', { t: entry.offer.t }) });
            await refreshProtection(row, signal);
          })));
        }
      }
    }
    if (reset.entries.some((entry) => entry.state === 3)) note(panel, 'A verified candidate is awaiting publication.');
  }
  if ([1, 4].includes(row.state) && !reset?.entries.some((entry) => entry.state === 1)) {
    panel.append(button('Offer cooperative rotation', () => run((signal) => beginRotation(row, 2, signal))));
  }
  if (row.state !== 3 || !reset?.entries.some((entry) => same(entry.offer.issuer, account.deviceId))) {
    panel.append(button('Start emergency protection', () => {
      if (confirm('Freeze the current archive for emergency migration?')) {
        run((signal) => beginRotation(row, 3, signal));
      }
    }));
  }
}

function restartCover() {
  stopCover?.();
  stopCover = undefined;
  const rows = entries.filter((row) => row.epoch > 0 && row.state === 1 && coverOptIn.has(hex(row.conversationId)));
  if (!bound || !rows.length) return;
  const pause = (channel) => {
    if (channel?.socket.readyState !== WebSocket.OPEN || channel.socket.bufferedAmount > 16 * 1024) return 'Connection unavailable';
    if (!channel.quota || Date.now() > channel.quota.until) return 'Quota check pending';
    return channel.quota.allowed ? '' : 'Archive quota at 90%';
  };
  stopCover = startCover(rows.map((row) => row.conversationId), async (id, pair, signal, count) => {
    if (pause(channels.get(hex(id)))) return;
    signal.throwIfAborted();
    const uploaded = request('put', pair.put, signal);
    uploaded.catch(() => {});
    await count(pair.put.byteLength);
    const result = decode('P-put', await uploaded);
    if (!same(result.hash, pair.task.refs[0].hash)) throw new ChaffError('VERIFY');
    signal.throwIfAborted();
    const appended = request('append', pair.append, signal);
    appended.catch(() => {});
    await count(pair.append.byteLength);
    await appended;
    coverTasks.delete(hex(id));
    await clearOutbox(pair.task, signal).catch(() => {});
  }, {
    deviceId: account.deviceId,
    events: coverEvents,
    pauseReason: () => {
      if (!bound) return 'Vault locked';
      if (busy) return 'Request in progress';
      const reasons = rows.map((row) => pause(channels.get(hex(row.conversationId))));
      return reasons.includes('') ? '' : reasons[0];
    },
    ready: (id) => !pause(channels.get(hex(id))),
    prepare: async (id, signal) => {
      const key = hex(id);
      const channel = channels.get(key);
      if (!channel) return;
      const { row } = channel;
      const onGeneration = generation;
      const coverTask = coverTasks.get(key);
      if (coverTask && (await clearOutbox(coverTask, signal)).present) {
        coverTasks.delete(key);
        return;
      }
      const task = coverTask ?? await buildMessage(row, 2, '', undefined);
      if (onGeneration !== generation || channels.get(key) !== channel) return;
      coverTasks.set(key, task);
      return { task, put: await sign('put', { scope: scopeOf(row), object: task.objects[0] }),
        append: await sign('append', { ...task.archive, refs: task.refs }) };
    },
    status: (update) => {
      Object.assign(coverState, update);
      const details = document.querySelector('#cover-status');
      if (details) details.textContent = coverSummary();
    },
  });
}

function coverSummary() {
  return [coverState.reason, (coverState.attempts ?? 0) + ' attempts in the past hour',
    (coverState.reservedBytes ?? 0) + ' / 524288 application bytes reserved',
    (coverState.measuredBytes ?? 0) + ' encoded request bytes attempted'].filter(Boolean).join(' · ');
}

function coverView(panel) {
  const row = current();
  if (!row || row.state !== 1 || !row.epoch || !loaded) {
    note(panel, 'Verify and open a conversation in Inbox to enable cover traffic.');
    return;
  }
  const id = hex(row.conversationId);
  const label = panel.appendChild(element('label', 'live-controls'));
  const enabled = element('input');
  enabled.type = 'checkbox';
  enabled.checked = coverOptIn.has(id);
  enabled.disabled = !enabled.checked && coverOptIn.size >= 3;
  label.append(enabled, document.createTextNode('Enable cover traffic for this conversation'));
  enabled.addEventListener('change', () => {
    if (enabled.checked) coverOptIn.add(id);
    else coverOptIn.delete(id);
    if (enabled.checked) connect(row);
    restartCover();
  });
  if (enabled.disabled) note(panel, 'Three conversations already have cover traffic enabled.');
  const output = note(panel, coverSummary());
  output.id = 'cover-status';
  note(panel, 'Background traffic uses archive space and can pause whenever this browser is inactive or its connection is unavailable.');
}

const pages = { account: accountView, inbox: inboxView, devices: devicesView, protection: protectionView, cover: coverView };

function updateScreen({ focus = false } = {}) {
  const target = navigation.find((link) => link.hash === location.hash) ?? navigation[0];
  for (const link of navigation) {
    if (link === target) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  const screen = target.dataset.screen;
  render({ screen, phase: bound ? 'active' : 'locked', rows: [], actions: [], error: failure, build: pages[screen] }, root);
  if (focus) root.querySelector('h1').focus({ preventScroll: true });
}

updateScreen();
window.addEventListener('hashchange', () => {
  running?.abort();
  failure = '';
  updateScreen({ focus: true });
});
window.addEventListener('pagehide', () => { lock(); updateScreen(); });
