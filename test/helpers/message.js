import { randomBytes } from 'node:crypto';
import { seal, signRecord } from '../../src/client/crypto.js';
import { encode } from '../../src/shared/encoding.js';
import { hash } from './service.js';

export function preparedMessage(convo, author, { attachment = false, text = '<img src=x> text' } = {}) {
  const messageId = randomBytes(32);
  const attachId = randomBytes(32);
  const slices = attachment ? [randomBytes(65_536), randomBytes(193)] : [];
  const bytes = Buffer.concat(slices);
  const body = {
    version: 1, kind: 1, conversationId: convo.conversationId, messageId,
    authorAccountId: author.device.accountId, authorDeviceId: author.device.deviceId, createdMs: 1234n, text,
    attachments: attachment ? [{
      attachmentId: attachId, name: 'synthetic.bin', mime: 'application/octet-stream',
      length: BigInt(bytes.length), chunkCount: slices.length, digest: hash(bytes),
    }] : [],
  };
  const signed = encode('Signed', signRecord(body, author.keys.signSecret));
  const cell = new Uint8Array(16384);
  new DataView(cell.buffer).setUint32(0, signed.length);
  cell.set(signed, 4);
  const { conversationId, epoch, archiveId } = convo;
  const base = { conversationId, epoch, archiveId, senderDeviceId: author.device.deviceId, messageId };
  const envelopes = [
    seal(convo.root, { ...base, objectId: messageId, purpose: 1, chunkIndex: 0, chunkCount: 1 }, cell),
    ...slices.map((slice, chunkIndex) => seal(convo.root, { ...base, objectId: attachId, purpose: 2,
      chunkIndex, chunkCount: slices.length }, slice)),
  ];
  const refs = envelopes.map((object) => {
    const { objectId, chunkIndex, chunkCount, purpose } = object.context;
    const encoded = encode('Envelope', object);
    return { objectId, chunkIndex, chunkCount, purpose, hash: hash(encoded), length: encoded.length };
  });
  return { envelopes, refs, body, slices, append: { conversationId, archiveId, epoch, refs } };
}
