import { equalBytes } from '@noble/ciphers/utils.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { open, seal } from './crypto.js';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';

const encoder = new TextEncoder();
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

function check(condition, code = 'VERIFY') {
  if (!condition) throw new ChaffError(code);
}

function number(width, value) {
  const bytes = new Uint8Array(width);
  const view = new DataView(bytes.buffer);
  if (width === 8) view.setBigUint64(0, value);
  else view.setUint32(0, value);
  return bytes;
}

function logical(conversationId) {
  const digest = sha3_512.create().update(encoder.encode('CHF-PLA1')).update(conversationId);
  let rows = 0n;
  let bytes = 0n;
  return {
    begin(row, record, signed) {
      if (record.body.kind === 2) return;
      rows++;
      digest.update(Uint8Array.of(1)).update(number(8, row.seq)).update(number(4, signed.length)).update(signed);
      digest.update(number(4, record.body.attachments.length));
      for (const attachment of record.body.attachments) {
        digest.update(attachment.attachmentId).update(number(8, attachment.length));
      }
    },
    chunk(value) { bytes += BigInt(value.length); digest.update(value); },
    finish() {
      const hash = digest.update(Uint8Array.of(0)).update(number(8, rows)).update(number(8, bytes)).digest();
      return { hash, rows, bytes };
    },
    close() { digest.destroy(); },
  };
}

function inventory(scope) {
  let chain = sha3_512(encode('EmptyArchive', {
    conversationId: scope.conversationId, epoch: scope.epoch, archiveId: scope.archiveId,
  }));
  let rows = 0n;
  let objects = 0n;
  let bytes = 0n;
  return {
    append(row) {
      check(row.seq === rows + 1n && row.seq <= 8192n);
      rows = row.seq;
      objects += BigInt(row.refs.length);
      for (const ref of row.refs) bytes += BigInt(ref.length);
      check(objects <= 16384n && bytes <= 268435456n);
      chain = sha3_512(encode('ArchiveStep', { prior: chain, row }));
    },
    finish() {
      const manifest = encode('ArchiveEnd', { chain, rows, objects, bytes });
      return { manifest, digest: sha3_512(manifest), rows, objects, bytes };
    },
  };
}

function sameSlot(old, current) {
  return old.purpose === current.purpose && old.chunkIndex === current.chunkIndex && old.chunkCount === current.chunkCount
    && old.length === current.length && equalBytes(old.objectId, current.objectId);
}

function sameRow(old, current) {
  return old.seq === current.seq && old.originalRevision === current.originalRevision
    && equalBytes(old.originalAccount, current.originalAccount) && equalBytes(old.originalDevice, current.originalDevice)
    && equalBytes(old.messageId, current.messageId) && old.refs.length === current.refs.length
    && old.refs.every((ref, index) => sameSlot(ref, current.refs[index]));
}

function checkObject(scope, row, ref, object, sender) {
  const { context } = object;
  const bytes = encode('Envelope', object);
  check(bytes.length === ref.length && equalBytes(sha3_512(bytes), ref.hash)
    && equalBytes(context.conversationId, scope.conversationId) && context.epoch === scope.epoch
    && equalBytes(context.archiveId, scope.archiveId) && equalBytes(context.messageId, row.messageId)
    && (!sender || equalBytes(context.senderDeviceId, sender)) && equalBytes(context.objectId, ref.objectId)
    && context.chunkIndex === ref.chunkIndex && context.chunkCount === ref.chunkCount && context.purpose === ref.purpose);
}

async function delay(milliseconds, signal) {
  signal.throwIfAborted();
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => cleanup(resolve), milliseconds);
    function abort() { cleanup(() => reject(signal.reason)); }
    function cleanup(done) {
      clearTimeout(timer);
      signal.removeEventListener('abort', abort);
      done();
    }
    signal.addEventListener('abort', abort, { once: true });
  });
}

async function retry(work, signal) {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted();
    try {
      const value = await work();
      signal.throwIfAborted();
      return value;
    } catch (error) {
      signal.throwIfAborted();
      if (attempt === 3 || (error.code !== 'BUSY' && error.code !== 'UNAVAILABLE')) throw error;
      // 0..250 ms via rejection sampling, with no modulo bias.
      let sample;
      do { sample = randomBytes(1)[0]; } while (sample > 250);
      await delay([1000, 4000, 16000][attempt] + sample, signal);
    }
  }
}

async function* rows(io, target, signal) {
  let after = 0n;
  for (;;) {
    const page = await retry(() => io.list(target, after), signal);
    check(page.more === 0 || (page.more === 1 && page.rows.length > 0));
    for (const row of page.rows) {
      signal.throwIfAborted();
      check(row.seq === after + 1n && row.seq <= 8192n);
      after = row.seq;
      yield row;
    }
    if (!page.more) return;
  }
}

async function read(io, scope, row, ref, root, signal, sender) {
  const object = await retry(() => io.get(scope, ref.hash), signal);
  checkObject(scope, row, ref, object, sender);
  return open(root, object);
}

async function cell(io, scope, row, root, signal, sender) {
  const bytes = await read(io, scope, row, row.refs[0], root, signal, sender);
  try {
    const length = new DataView(bytes.buffer, bytes.byteOffset).getUint32(0);
    const signed = bytes.subarray(4, 4 + length);
    const record = decode('Signed', signed);
    check(equalBytes(record.body.messageId, row.messageId) && equalBytes(record.body.conversationId, scope.conversationId)
      && equalBytes(record.body.authorAccountId, row.originalAccount) && equalBytes(record.body.authorDeviceId, row.originalDevice));
    await io.verifyAuthor(row, record);
    return { bytes, signed, record };
  } catch (error) {
    bytes.fill(0);
    throw error;
  }
}

async function chunks(io, scope, row, attachment, root, stream, signal, consume, sender) {
  check(row.refs.length === 1 + (attachment?.chunkCount ?? 0));
  if (!attachment) return;
  const digest = sha3_512.create();
  let length = 0n;
  try {
    for (const ref of row.refs.slice(1)) {
      check(equalBytes(ref.objectId, attachment.attachmentId));
      const bytes = await read(io, scope, row, ref, root, signal, sender);
      try {
        digest.update(bytes);
        length += BigInt(bytes.length);
        stream.chunk(bytes);
        if (consume) await consume(ref, bytes);
      } finally {
        bytes.fill(0);
      }
    }
    check(length === attachment.length && equalBytes(attachment.digest, digest.digest()));
  } finally {
    digest.destroy();
  }
}

async function stage(io, scope, row, ref, plaintext, root, signal) {
  const context = { conversationId: scope.conversationId, epoch: scope.epoch, archiveId: scope.archiveId,
    senderDeviceId: io.deviceId, messageId: row.messageId, objectId: ref.objectId, purpose: ref.purpose,
    chunkIndex: ref.chunkIndex, chunkCount: ref.chunkCount };
  let envelope;
  return retry(async () => {
    const known = await io.lookup(context);
    if (known.present) {
      const object = await io.get(scope, known.hash);
      const result = { ...ref, hash: known.hash, length: known.length };
      checkObject(scope, row, result, object, io.deviceId);
      const verified = open(root, object);
      try { check(equalBytes(verified, plaintext)); } finally { verified.fill(0); }
      return result;
    }
    envelope ??= seal(root, context, plaintext);
    const bytes = encode('Envelope', envelope);
    const digest = sha3_512(bytes);
    const committed = await io.put(scope, envelope);
    check(equalBytes(committed.hash, digest));
    return { ...ref, hash: digest, length: bytes.length };
  }, signal);
}

/** Performs both durable passes using the authenticated transport owned by the worker. */
export async function migrate(t, oldRoot, newRoot, signal, io) {
  check(io, 'VAULT_LOCKED');
  const source = { conversationId: t.conversationId, archiveId: io.sourceArchiveId,
    epoch: t.sourceEpoch, resetId: t.resetId, target: 1 };
  const candidate = { conversationId: t.conversationId, archiveId: t.archiveId,
    epoch: t.destinationEpoch, resetId: t.resetId, target: 2 };
  const frozen = inventory(source);
  const initial = logical(t.conversationId);
  const verified = logical(t.conversationId);
  const attachmentIds = new Set();
  try {
    for await (const row of rows(io, 1, signal)) {
      frozen.append(row);
      const loaded = await cell(io, source, row, oldRoot, signal, t.sourceEpoch === 1 ? row.originalDevice : undefined);
      try {
        initial.begin(row, loaded.record, loaded.signed);
        const attachment = loaded.record.body.attachments[0];
        if (attachment) {
          const id = hex(attachment.attachmentId);
          check(!attachmentIds.has(id));
          attachmentIds.add(id);
        }
        const refs = [await stage(io, candidate, row, row.refs[0], loaded.bytes, newRoot, signal)];
        await chunks(io, source, row, attachment, oldRoot, initial, signal, async (ref, bytes) => {
          refs.push(await stage(io, candidate, row, ref, bytes, newRoot, signal));
        }, t.sourceEpoch === 1 ? row.originalDevice : undefined);
        await retry(() => io.row({ ...row, refs }), signal);
      } finally {
        loaded.bytes.fill(0);
      }
    }
    const sourceEnd = frozen.finish();
    check(equalBytes(sourceEnd.digest, t.sourceManifestDigest));
    const baseline = initial.finish();
    const result = inventory(candidate);
    const originals = rows(io, 1, signal)[Symbol.asyncIterator]();
    for await (const row of rows(io, 2, signal)) {
      result.append(row);
      const { value: original, done } = await originals.next();
      check(!done && sameRow(original, row));
      const next = await cell(io, candidate, row, newRoot, signal, io.deviceId);
      try {
        const previous = await cell(io, source, original, oldRoot, signal, t.sourceEpoch === 1 ? row.originalDevice : undefined);
        try { check(equalBytes(previous.signed, next.signed)); } finally { previous.bytes.fill(0); }
        verified.begin(row, next.record, next.signed);
        await chunks(io, candidate, row, next.record.body.attachments[0], newRoot, verified, signal, undefined, io.deviceId);
      } finally {
        next.bytes.fill(0);
      }
    }
    check((await originals.next()).done);
    const actual = result.finish();
    const readback = verified.finish();
    check(actual.rows === sourceEnd.rows && actual.objects === sourceEnd.objects && actual.bytes === sourceEnd.bytes
      && baseline.rows === readback.rows && baseline.bytes === readback.bytes && equalBytes(baseline.hash, readback.hash));
    const envelopeSetDigest = await io.deliver(newRoot);
    signal.throwIfAborted();
    const { ready, signature } = await io.ready(actual, envelopeSetDigest);
    signal.throwIfAborted();
    return { manifest: actual.manifest, manifestDigest: actual.digest, envelopeSetDigest, transition: t,
      verificationSignature: signature, ready };
  } finally {
    initial.close();
    verified.close();
  }
}
