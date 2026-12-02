import assert from 'node:assert/strict';
import test from 'node:test';
import { parseSwift, swiftBridge } from '../../src/client/swift.js';

const chatOrigin = 'https://chaff.example';
const walletOrigin = 'https://wallet.example';
const legacyOrigin = 'https://legacy.example';
const network = '1'.repeat(64);
const address = 'sw2_' + 'A'.repeat(2198);
const tx = '2'.repeat(64);
const tag = '3'.repeat(64);
const legacyAddress = '4'.repeat(64);

function browser(t) {
  const previous = { window: globalThis.window, location: globalThis.location };
  const messages = [];
  const popup = { postMessage(message, origin) { messages.push({ message, origin }); } };
  let target;
  let listener;
  let blocked = false;
  globalThis.window = {
    addEventListener(event, handle) {
      assert.equal(event, 'message');
      listener = handle;
    },
    open(url) {
      if (blocked) return null;
      target = new URL(url);
      return popup;
    },
  };
  globalThis.location = { origin: chatOrigin };
  t.after(() => {
    globalThis.window = previous.window;
    globalThis.location = previous.location;
  });
  return {
    messages,
    get target() { return target; },
    get fields() { return new URLSearchParams(target.hash.slice(1)); },
    blockPopup() { blocked = true; },
    receive(data, changes) {
      listener({ origin: target.origin, source: popup, data: { token: this.fields.get('token'), ...data }, ...changes });
    },
  };
}

test('SHKL popup checks origin and source, completes one handshake and acknowledges one staged receipt', (t) => {
  const tab = browser(t);
  const staged = [];
  let accept = false;
  const bridge = swiftBridge(walletOrigin, '', (scope, text, session) => {
    if (!accept) return false;
    staged.push({ scope, text, session });
    return true;
  });
  t.after(bridge.cancel);
  const intent = { version: 2, network, address };
  assert.equal(bridge.supports(2), true);
  assert.equal(bridge.supports(1), false);
  assert.ok(bridge.open('transfer', 'verified conversation', intent));
  assert.deepEqual([...tab.fields.keys()], ['token']);
  const token = tab.fields.get('token');
  assert.match(token, /^[a-f0-9]{64}$/);
  const ready = { type: 'swift-shkl/v2-ready' };
  const receipt = ['swift-shkl', 2, 'receipt', network, tx, tag, 13].join(':');
  const result = { type: 'swift-shkl/v2', text: receipt };
  tab.receive(result);
  tab.receive(ready, { origin: legacyOrigin });
  tab.receive(ready, { source: {} });
  tab.receive({ ...ready, token: tx });
  assert.deepEqual(tab.messages, []);
  assert.deepEqual(staged, []);

  tab.receive(ready);
  tab.receive(ready);
  assert.deepEqual(tab.messages, [{ origin: walletOrigin, message: {
    type: 'swift-shkl/v2-request', token, kind: 'transfer', network, ref: address, tag: undefined, amount: undefined,
  } }]);
  tab.receive(result);
  assert.equal(tab.messages.length, 1);
  accept = true;
  assert.equal(bridge.open('transfer', 'bad intent', { version: 2 }), false);
  tab.blockPopup();
  assert.equal(bridge.open('address', 'other conversation'), false);
  tab.receive({ ...result, text: receipt.replace(network, tx) });
  tab.receive({ ...result, type: 'swift-scp/v1' });
  assert.deepEqual(staged, []);
  tab.receive(result);
  tab.receive(result);
  assert.deepEqual(staged, [{ scope: 'verified conversation', text: receipt,
    session: { kind: 'transfer', version: 2, network, ref: address } }]);
  assert.deepEqual(tab.messages.at(-1), { origin: walletOrigin, message: { type: 'swift-shkl/v2-ack', token } });
});

test('verify and address intents preserve protocol versions and use only configured HTTPS wallet origins', (t) => {
  const tab = browser(t);
  const staged = [];
  const bridge = swiftBridge(walletOrigin, legacyOrigin + '/receive', (_scope, text) => staged.push(text));
  t.after(bridge.cancel);
  assert.equal(swiftBridge(chatOrigin, 'http://legacy.example', () => {}), undefined);
  assert.equal(swiftBridge(walletOrigin + '?query', walletOrigin + '#key', () => {}), undefined);
  assert.equal(bridge.supports(1), true);
  assert.ok(bridge.open('address', 'conversation'));
  assert.deepEqual([...tab.fields.keys()], ['token']);
  const legacyAddressText = ['swift-scp', 1, 'address', network, legacyAddress].join(':');
  const addressText = ['swift-shkl', 2, 'address', network, address].join(':');
  const ready = { type: 'swift-shkl/v2-ready' };
  tab.receive({ type: 'swift-scp/v1', text: legacyAddressText });
  tab.receive({ type: 'swift-shkl/v2', text: addressText });
  assert.deepEqual(staged, []);
  tab.receive(ready);
  tab.receive({ type: 'swift-shkl/v2', text: addressText });
  assert.deepEqual(staged, [addressText]);

  assert.ok(bridge.open('verify', 'conversation', { version: 2, network, tx, tag, amount: 13 }));
  assert.deepEqual([...tab.fields.keys()], ['token']);
  tab.receive(ready);
  assert.equal(tab.messages.at(-1).message.amount, 13);
  assert.equal(tab.messages.at(-1).message.tag, tag);
  tab.receive({ type: 'swift-shkl/v2', text: addressText });
  assert.deepEqual(staged, [addressText]);

  assert.ok(bridge.open('transfer', 'conversation', { version: 1, network, address: legacyAddress }));
  assert.equal(tab.target.origin, legacyOrigin);
  assert.equal(tab.target.pathname, '/receive');
  assert.equal(tab.fields.get('ref'), legacyAddress);
  const receipt = ['swift-scp', 1, 'receipt', network, tx, tag, legacyAddress, 13].join(':');
  tab.receive({ type: 'swift-scp/v1', text: receipt.replace(legacyAddress, tx) });
  assert.deepEqual(staged, [addressText]);
  tab.receive({ type: 'swift-scp/v1', text: receipt });
  assert.deepEqual(staged, [addressText, receipt]);
});

test('payment text rejects malformed encodings but retains historical SCP records', () => {
  const receipt = ['swift-shkl', 2, 'receipt', network, tx, tag, 1_000_000_000].join(':');
  assert.equal(parseSwift(receipt)?.amount, 1_000_000_000);
  assert.equal(parseSwift(receipt + '\n'), undefined);
  assert.equal(parseSwift(receipt.replace('1000000000', '1000000001')), undefined);
  assert.equal(parseSwift(receipt.replace('1000000000', '0013')), undefined);
  assert.equal(parseSwift(undefined), undefined);
  assert.equal(parseSwift(['swift-shkl', 2, 'address', network, address].join(':'))?.address, address);
  assert.equal(parseSwift(['swift-shkl', 2, 'address', network, address.slice(0, -1) + 'B'].join(':')), undefined);
  assert.equal(parseSwift(['swift-scp', 1, 'address', network, legacyAddress].join(':'))?.address, legacyAddress);
});
