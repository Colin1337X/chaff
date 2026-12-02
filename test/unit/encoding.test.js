import assert from 'node:assert/strict';
import test from 'node:test';
import { decode, encode } from '../../src/shared/encoding.js';
import { ChaffError, toPublicError } from '../../src/shared/errors.js';

const bytes = (length, marker) => new Uint8Array(length).fill(marker);
const id = (marker) => bytes(32, marker);
const digest = (marker) => bytes(64, marker);
const signature = bytes(4627, 0xa7);
const hex = (value) => Buffer.from(value).toString('hex');
const invalid = { constructor: ChaffError, code: 'INVALID' };
const fromHex = (value) => Uint8Array.from(Buffer.from(value, 'hex'));

const context = {
  conversationId: id(1), epoch: 1, archiveId: id(2), senderDeviceId: id(3),
  messageId: id(4), objectId: id(4), chunkIndex: 0, chunkCount: 1, purpose: 1,
};
const goldenContext = '4348460107436f6e74657874' + '01'.repeat(32) + '00000001'
  + '02'.repeat(32) + '03'.repeat(32) + '04'.repeat(64) + '000000000000000101';

test('T02 Context byte layout matches the independent field-by-field golden value', () => {
  assert.equal(hex(encode('Context', context)), goldenContext);
  assert.deepEqual(decode('Context', fromHex(goldenContext)), context);
  assert.throws(() => encode('Context', { ...context, objectId: id(5) }), invalid);
  assert.throws(() => encode('Context', { ...context, chunkCount: 2 }), invalid);
  assert.throws(() => encode('Context', { ...context, epoch: 0 }), invalid);
  assert.throws(() => encode('Context', { ...context, epoch: 1n }), invalid);
  assert.throws(() => encode('Context', { ...context, epoch: 0x1_0000_0000 }), invalid);
  assert.throws(() => encode('Context', { ...context, conversationId: id(0) }), invalid);
});

test('T02 codec rejects bytes with a wrong header, unexpected tail or truncated field', () => {
  const canonical = fromHex(goldenContext);
  for (const i of [0, 3, 4, 5]) {
    const changed = canonical.slice();
    changed[i] ^= 1;
    assert.throws(() => decode('Context', changed), invalid);
  }
  assert.throws(() => decode('Context', canonical.slice(0, -1)), invalid);
  assert.throws(() => decode('Context', Uint8Array.of(...canonical, 0)), invalid);
  assert.throws(() => decode('Transition', canonical), invalid);
  assert.throws(() => decode('constructor', canonical), invalid);
  assert.throws(() => decode('Context', new Uint8Array(384 * 1024 + 1)), invalid);
});

test('T02 UTF-8 preserves BOM, scalar values and distinct canonical spellings', () => {
  const body = {
    version: 1, kind: 1, conversationId: id(1), messageId: id(4), authorAccountId: id(5),
    authorDeviceId: id(3), createdMs: 1n, text: '\ufeff한글🙂é', attachments: [],
  };
  const prefix = '4348460104426f6479' + '0101' + '01'.repeat(32) + '04'.repeat(32)
    + '05'.repeat(32) + '03'.repeat(32) + '0000000000000001';
  const golden = prefix + '0000000fefbbbfed959ceab880f09f9982c3a900000000';
  assert.equal(hex(encode('Body', body)), golden);
  assert.deepEqual(decode('Body', fromHex(golden)), body);
  const decomposed = { ...body, text: body.text.normalize('NFD') };
  assert.notDeepEqual(encode('Body', decomposed), encode('Body', body));
  assert.equal(decode('Body', encode('Body', decomposed)).text, decomposed.text);
  assert.throws(() => decode('Body', fromHex(prefix + '00000002c08000000000')), invalid);
  assert.throws(() => decode('Body', fromHex(prefix + '00000003eda08000000000')), invalid);
  assert.throws(() => decode('Body', fromHex(prefix + 'ffffffff')), invalid);
  assert.throws(() => decode('Body', fromHex(prefix + '0000000161ffffffff')), invalid);
  for (const text of ['\ud800', '\udc00', '한'.repeat(2667)]) {
    assert.throws(() => encode('Body', { ...body, text }), invalid);
  }
  assert.throws(() => encode('Body', { ...body, createdMs: 1 }), invalid);
  assert.throws(() => encode('Body', { ...body, createdMs: 1n << 53n }), invalid);
  assert.throws(() => encode('ArchiveEnd', { chain: digest(1), rows: 1n << 64n, objects: 0n, bytes: 0n }), invalid);
  assert.throws(() => encode('Body', { ...body, text: '' }), invalid);
  const cover = { ...body, text: '', kind: 2 };
  assert.deepEqual(decode('Body', encode('Body', cover)), cover);
  assert.throws(() => encode('Body', { ...body, kind: 2 }), invalid);
  assert.throws(() => encode('Body', { ...body, attachments: undefined }), invalid);
});

test('T02 only declared own data fields and bounded dense lists are encodable', () => {
  assert.throws(() => encode('Context', { ...context, extra: 1 }), invalid);
  assert.throws(() => encode('Context', Object.create(context)), invalid);
  assert.throws(() => encode('Context', { ...context, [Symbol('extra')]: 1 }), invalid);
  let accessed = false;
  const withGetter = { ...context, get epoch() { accessed = true; return 1; } };
  assert.throws(() => encode('Context', withGetter), invalid);
  assert.equal(accessed, false);
  assert.throws(() => encode('DeliverySet', { hashes: Array(1) }), invalid);
  assert.throws(() => encode('DeliverySet', { hashes: Array(11).fill(digest(1)) }), invalid);
  const scope = { conversationId: id(1), epoch: 1, archiveId: id(2), resetId: id(0), target: 0 };
  assert.deepEqual(decode('Scope', encode('Scope', scope)), scope);
  assert.throws(() => encode('Scope', { ...scope, target: 1 }), invalid);
  assert.throws(() => encode('Scope', { ...scope, resetId: id(3) }), invalid);
});

const tuple = (name, fields) => {
  const label = Buffer.from(name, 'ascii');
  return Buffer.concat([Buffer.from([0x43, 0x48, 0x46, 1, label.length]), label, ...fields]);
};
const span = (value) => {
  const size = Buffer.alloc(4);
  size.writeUInt32BE(value.length);
  return Buffer.concat([size, value]);
};

test('T02 D16 BootstrapCommit, receipt, worker and invite finish have the amended wire layout', () => {
  const invite = {
    conversationId: id(1), archiveId: id(2), inviteId: id(3), fromAccount: id(4), toAccount: id(5),
    fromHead: digest(6), toHead: digest(7), issuer: id(8), expiresMs: 1234n,
  };
  const accept = { inviteHash: digest(9), issuer: id(10) };
  const manifest = digest(11);
  const envelopeSet = digest(12);
  const commit = { inviteHash: digest(13), acceptHash: digest(14), manifest, envelopeSet };
  assert.equal(hex(encode('BootstrapCommit', commit)), hex(tuple('BootstrapCommit', [
    digest(13), digest(14), manifest, envelopeSet,
  ])));

  const inviteBytes = tuple('Invite', [
    id(1), id(2), id(3), id(4), id(5), digest(6), digest(7), id(8), fromHex('00000000000004d2'),
  ]);
  const acceptBytes = tuple('AcceptInvite', [digest(9), id(10)]);
  const receiptBeforeCommit = tuple('BootstrapReceipt', [
    span(inviteBytes), signature, span(acceptBytes), signature, manifest, envelopeSet,
  ]);
  const receipt = { invite, inviteSig: signature, accept, acceptSig: signature, manifest, envelopeSet, commitSig: signature };
  const golden = Buffer.concat([receiptBeforeCommit, signature]);
  assert.equal(hex(encode('BootstrapReceipt', receipt)), hex(golden));
  assert.deepEqual(decode('BootstrapReceipt', golden), receipt);
  assert.throws(() => decode('BootstrapReceipt', receiptBeforeCommit), invalid);

  const payload = tuple('StartBootstrap', [
    span(tuple('SignedInvite', [span(inviteBytes), signature])),
    span(tuple('SignedAcceptance', [span(acceptBytes), signature])),
    fromHex('00000001'),
  ]);
  const actual = encode('W-INVITE', { action: 3, payload });
  assert.equal(hex(actual), hex(tuple('W-INVITE', [fromHex('03'), span(payload)])));
  assert.throws(() => encode('W-INVITE', { action: 2, payload }), invalid);

  const t = { resetId: id(3), conversationId: id(1), sourceEpoch: 0, destinationEpoch: 1,
    sourceManifestDigest: digest(0), membershipRevision: 1, archiveId: id(2) };
  const delivery = encode('Delivery', {
    wrapped: {
      aad: { target: { t, mode: 1, recipientAccount: id(4), recipientDevice: id(8), kemPkHash: digest(6), signerDevice: id(8) }, kemCt: bytes(1568, 2) },
      nonce: bytes(12, 3), sealed: bytes(48, 4),
    },
    sig: signature,
  });
  const finishBeforeCommit = tuple('Q-invite-finish', [id(1), fromHex('00000001'), span(delivery)]);
  const finish = { conversationId: id(1), deliveries: [delivery], commitSig: signature };
  assert.equal(hex(encode('Q-invite-finish', finish)), hex(Buffer.concat([finishBeforeCommit, signature])));
  assert.throws(() => decode('Q-invite-finish', finishBeforeCommit), invalid);
  assert.throws(() => encode('Q-invite-finish', { ...finish, deliveries: [delivery, delivery] }), invalid);
  const twoDeliveries = tuple('Q-invite-finish', [id(1), fromHex('00000002'), span(delivery), span(delivery), signature]);
  assert.throws(() => decode('Q-invite-finish', twoDeliveries), invalid);
});

test('T02 D17 carries the exact challenge expiry and binds typed command payloads', () => {
  const challenge = id(1);
  const expiry = { challenge, options: new Uint8Array(), expiresMs: 1234n };
  const golden = tuple('P-auth-options', [challenge, fromHex('0000000000000000000004d2')]);
  assert.equal(hex(encode('P-auth-options', expiry)), hex(golden));
  assert.deepEqual(decode('P-auth-options', golden), expiry);
  assert.throws(() => decode('P-auth-options', golden.subarray(0, -8)), invalid);
  const payload = encode('Q-keys', { conversationId: id(2), epoch: 1 });
  const command = { op: 'keys', requestId: id(3), sessionId: id(4), deviceId: id(5), expiresMs: 1234n, payload };
  assert.deepEqual(decode('W-SIGN', encode('W-SIGN', { command })), { command });
  assert.throws(() => encode('W-SIGN', { command: { ...command, op: 'get' } }), invalid);
  assert.throws(() => encode('W-SIGN', { command: { ...command, op: 'login', payload: encode('Q-login', { handle: 'test', password: 'synthetic-only' }) } }), invalid);
});

test('public errors reveal only the code and wire-safe retry behavior', () => {
  assert.deepEqual(toPublicError(new Error('private details')), { code: 'INTERNAL', retryable: false });
  assert.deepEqual(toPublicError(new ChaffError('unknown text')), { code: 'INTERNAL', retryable: false });
  assert.deepEqual(toPublicError(new ChaffError('STALE')), { code: 'STALE', retryable: false });
  assert.deepEqual(toPublicError(new ChaffError('LOCKED')), { code: 'LOCKED', retryable: false });
  assert.deepEqual(toPublicError(new ChaffError('VERIFY')), { code: 'VERIFY', retryable: false });
  assert.deepEqual(toPublicError(new ChaffError('BUSY')), { code: 'BUSY', retryable: true });
  assert.deepEqual(toPublicError(new ChaffError('UNAVAILABLE')), { code: 'UNAVAILABLE', retryable: true });
});
