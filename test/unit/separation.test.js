import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import test from 'node:test';
import { gcmsiv } from '@noble/ciphers/aes.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { confirm, deriveNormalRoot, generateDeviceKeys, open, seal, signRecord, unwrapRoot, verifyRecord, wrapRoot } from '../../src/client/crypto.js';
import { decode, encode } from '../../src/shared/encoding.js';
import { ChaffError } from '../../src/shared/errors.js';

const bytes = (length, value) => new Uint8Array(length).fill(value);
const id = (value) => bytes(32, value);
const root = id(8);
const invalid = { constructor: ChaffError, code: 'INVALID' };
const verify = { constructor: ChaffError, code: 'VERIFY' };
const context = {
  conversationId: id(1), epoch: 1, archiveId: id(2), senderDeviceId: id(3),
  messageId: id(4), objectId: id(4), chunkIndex: 0, chunkCount: 1, purpose: 1,
};
const body = {
  version: 1, kind: 1, conversationId: id(1), messageId: id(4), authorAccountId: id(5),
  authorDeviceId: id(3), createdMs: 1245n, text: 'Synthetic record', attachments: [],
};
const transition = {
  resetId: id(9), conversationId: id(1), sourceEpoch: 1, destinationEpoch: 2,
  sourceManifestDigest: bytes(64, 10), membershipRevision: 1, archiveId: id(11),
};

function paddedCell(signed) {
  const encoded = encode('Signed', signed);
  const cell = new Uint8Array(16384);
  new DataView(cell.buffer).setUint32(0, encoded.length);
  cell.set(encoded, 4);
  return cell;
}

function flip(value, index = 0) {
  const modified = value.slice();
  modified[index] ^= 1;
  return modified;
}

function hash(data) {
  return createHash('sha3-512').update(data).digest();
}

function tuple(name, fields) {
  const header = Buffer.from([0x43, 0x48, 0x46, 1, name.length]);
  return Buffer.concat([header, Buffer.from(name, 'ascii'), ...fields]);
}

function span(value) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(value.length);
  return Buffer.concat([length, value]);
}

function independentDerive(ikm, label, contextBytes) {
  const text = span(Buffer.from(label, 'ascii'));
  const salt = hash(tuple('Salt', [text]));
  const info = tuple('Info', [text, span(contextBytes)]);
  const prk = createHmac('sha3-512', salt).update(ikm).digest();
  // With a 32-byte output, only the first SHA3-512 HKDF expansion block is needed.
  const block = createHmac('sha3-512', prk).update(info).update(Uint8Array.of(1)).digest();
  return Uint8Array.from(block.subarray(0, 32));
}

test('T03 immutable authorship survives a new root, sender, archive and epoch', () => {
  const author = generateDeviceKeys();
  const migrator = generateDeviceKeys();
  const signed = signRecord(body, author.signSecret);
  assert.equal(verifyRecord(signed, author.signPublic), true);
  assert.equal(verifyRecord(signed, migrator.signPublic), false);
  assert.equal(verifyRecord({ ...signed, signature: flip(signed.signature) }, author.signPublic), false);
  assert.equal(verifyRecord({ ...signed, body: { ...body, text: 'Changed' } }, author.signPublic), false);
  assert.throws(() => verifyRecord({ ...signed, signature: signed.signature.slice(1) }, author.signPublic), invalid);

  const cell = paddedCell(signed);
  const first = seal(root, context, cell);
  const once = encode('Envelope', first);
  assert.deepEqual(encode('Envelope', decode('Envelope', once)), once);
  assert.deepEqual(open(root, decode('Envelope', once)), cell);
  const migratedContext = { ...context, epoch: 2, archiveId: id(11), senderDeviceId: id(7) };
  const migrated = seal(id(12), migratedContext, cell);
  const restored = open(id(12), migrated);
  assert.deepEqual(restored, cell);

  const originalSigned = restored.subarray(4, 4 + new DataView(restored.buffer, restored.byteOffset).getUint32(0));
  assert.deepEqual(originalSigned, encode('Signed', signed));
  const reopened = decode('Signed', originalSigned);
  assert.equal(verifyRecord(reopened, author.signPublic), true);
  assert.equal(verifyRecord(reopened, migrator.signPublic), false);
  assert.throws(() => open(root, migrated), verify);
  assert.throws(() => seal(root, context, flip(cell, cell.length - 1)), invalid);
  assert.throws(() => seal(root, { ...context, messageId: id(7), objectId: id(7) }, cell), invalid);
});

test('T03 chunk keys and authentication bind each context field and the purpose', () => {
  const ctx = { ...context, purpose: 2, objectId: id(6), chunkIndex: 1, chunkCount: 3 };
  const chunk = bytes(65536, 0xc7);
  const envelope = seal(root, ctx, chunk);
  const aad = encode('Context', ctx);
  const expectedKey = independentDerive(root, 'chunk', aad);
  assert.deepEqual(envelope.ciphertext, gcmsiv(expectedKey, envelope.nonce, aad).encrypt(chunk));
  assert.deepEqual(open(root, envelope), chunk);
  const variations = {
    conversationId: id(11), epoch: 2, archiveId: id(12), senderDeviceId: id(13),
    messageId: id(14), objectId: id(15), chunkIndex: 0, chunkCount: 4,
  };
  for (const [key, value] of Object.entries(variations)) {
    const changed = { ...ctx, [key]: value };
    const changedAad = encode('Context', changed);
    assert.notDeepEqual(independentDerive(root, 'chunk', changedAad), expectedKey);
    assert.throws(() => open(root, { ...envelope, context: changed }), verify);
  }
  assert.notDeepEqual(independentDerive(root, 'record', aad), expectedKey);
  assert.throws(() => open(root, { ...envelope, nonce: flip(envelope.nonce) }), verify);
  assert.throws(() => open(root, { ...envelope, ciphertext: flip(envelope.ciphertext, envelope.ciphertext.length - 1) }), verify);
  assert.throws(() => open(id(3), envelope), verify);
  assert.throws(() => seal(root, ctx, chunk.slice(1)), invalid);
  const singleChunk = { ...context, purpose: 2 };
  const shortChunk = seal(root, singleChunk, bytes(16384, 0xbc));
  assert.throws(() => open(root, { ...shortChunk, context }), verify);
  assert.throws(() => seal(root, singleChunk, new Uint8Array()), invalid);
});

test('T03 a valid tag does not authorize malformed cell padding or mismatched inner IDs', () => {
  const author = generateDeviceKeys();
  const signed = signRecord(body, author.signSecret);
  const nonce = bytes(12, 5);
  const aad = encode('Context', context);
  const key = independentDerive(root, 'record', aad);
  const wrongBody = signRecord({ ...body, conversationId: id(9) }, author.signSecret);
  for (const cell of [flip(paddedCell(signed), 16383), paddedCell(wrongBody), bytes(16384, 0)]) {
    const ciphertext = gcmsiv(key, nonce, aad).encrypt(cell);
    assert.throws(() => open(root, { context, nonce, ciphertext }), verify);
  }
});

test('T03 delivery binds the issued transition, signer, recipient key and wrap AAD', () => {
  const signer = generateDeviceKeys();
  const recipient = generateDeviceKeys();
  const outsider = generateDeviceKeys();
  const input = {
    mode: 2, recipientAccount: id(5), recipientDevice: id(6), kemPk: recipient.kemPublic, signerDevice: id(3),
  };
  const wire = wrapRoot(root, input, transition, signer.signSecret);
  assert.deepEqual(unwrapRoot(wire, recipient.kemSecret, signer.signPublic, transition), root);
  assert.throws(() => unwrapRoot(wire, outsider.kemSecret, signer.signPublic, transition), verify);
  assert.throws(() => unwrapRoot(wire, recipient.kemSecret, outsider.signPublic, transition), verify);
  assert.throws(() => unwrapRoot(wire, recipient.kemSecret, signer.signPublic, { ...transition, archiveId: id(31) }), verify);
  assert.throws(() => unwrapRoot(wire, recipient.kemSecret, signer.signPublic, { ...transition, conversationId: id(31) }), verify);
  assert.throws(() => wrapRoot(root, { ...input, mode: 4 }, transition, signer.signSecret), invalid);
  assert.throws(() => wrapRoot(root, { ...input, mode: 1 }, transition, signer.signSecret), invalid);

  const { wrapped, sig } = decode('Delivery', wire);
  assert.throws(() => unwrapRoot(encode('Delivery', { wrapped, sig: flip(sig) }), recipient.kemSecret, signer.signPublic, transition), verify);
  const { target, kemCt } = wrapped.aad;
  for (const aad of [
    { target: { ...target, recipientAccount: id(13) }, kemCt },
    { target: { ...target, recipientDevice: id(13) }, kemCt },
    { target: { ...target, mode: 3 }, kemCt },
    { target, kemCt: flip(kemCt) },
  ]) {
    const modified = { ...wrapped, aad };
    const newSig = ml_dsa87.sign(encode('Wrapped', modified), signer.signSecret);
    const forged = encode('Delivery', { wrapped: modified, sig: newSig });
    assert.throws(() => unwrapRoot(forged, recipient.kemSecret, signer.signPublic, transition), verify);
  }
});

test('T03 normal root and confirmation match independently encoded Node crypto inputs', () => {
  const candidate = generateDeviceKeys();
  const offer = {
    mode: 2, t: transition, issuer: id(3), peerAccount: id(5), ephemeralPk: candidate.kemPublic,
    challenge: id(15), expiresMs: 123_000n,
  };
  const transcript = encode('Transcript', { offer, answerDevice: id(16), kemCt: bytes(1568, 20) });
  const otherTranscript = encode('Transcript', { offer, answerDevice: id(17), kemCt: bytes(1568, 20) });
  const sharedSecret = id(13);
  const expectedRoot = independentDerive(sharedSecret, 'normal-root', transcript);
  assert.deepEqual(deriveNormalRoot(sharedSecret, transcript), expectedRoot);
  assert.notDeepEqual(deriveNormalRoot(sharedSecret, otherTranscript), expectedRoot);
  const digest = hash(transcript);
  const payload = tuple('ConfirmInput', [span(Buffer.from('accept')), digest, span(Buffer.alloc(0))]);
  const expectedKey = independentDerive(expectedRoot, 'confirm', digest);
  const mac = confirm(expectedRoot, transcript, payload);
  assert.equal(mac.length, 64);
  assert.deepEqual(mac, Uint8Array.from(createHmac('sha3-512', expectedKey).update(payload).digest()));
  assert.notDeepEqual(confirm(expectedRoot, otherTranscript, payload), mac);
  assert.notDeepEqual(confirm(id(9), transcript, payload), mac);
  assert.notDeepEqual(confirm(expectedRoot, transcript, flip(Uint8Array.from(payload))), mac);
});
