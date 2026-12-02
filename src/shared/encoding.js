import { ChaffError } from './errors.js';

const maxBytes = 384 * 1024;
const chunkBytes = 65536;
const maxChunks = 128;
const cellBytes = 16384;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

// Field types follow the wire tables. A trailing [n] bounds a list, and ~Type
// is a length-prefixed canonical child whose public representation is bytes.
const fieldLayouts = {
  Salt: 'label:s1..48',
  Info: 'label:s1..48 ctx:b',
  Attachment: 'attachmentId:id name:s1..128 mime:ascii1..96 length:seq chunkCount:pos digest:h',
  Body: 'version:u8 kind:u8 conversationId:id messageId:id authorAccountId:id authorDeviceId:id createdMs:ms text:s0..8000 attachments:Attachment[1]',
  Signed: 'body:Body signature:b4627',
  Context: 'conversationId:id epoch:pos archiveId:id senderDeviceId:id messageId:id objectId:id chunkIndex:u32 chunkCount:pos purpose:u8',
  Envelope: 'context:Context nonce:b12 ciphertext:b17..65552',
  Transition: 'resetId:id conversationId:id sourceEpoch:u32 destinationEpoch:pos sourceManifestDigest:h membershipRevision:pos archiveId:id',
  Target: 't:Transition mode:u8 recipientAccount:id recipientDevice:id kemPkHash:h signerDevice:id',
  WrapAAD: 'target:Target kemCt:b1568',
  Wrapped: 'aad:WrapAAD nonce:b12 sealed:b48',
  Delivery: 'wrapped:Wrapped sig:b4627',
  Command: 'op:ascii1..43 requestId:id sessionId:id deviceId:id expiresMs:ms payload:b',
  SignedCommand: 'command:Command sig:b4627',

  Offer: 'mode:u8 t:Transition issuer:id peerAccount:id ephemeralPk:b0..1568 challenge:id expiresMs:ms',
  Answer: 'offerHash:h issuer:id accept:u8 kemCt:b0..1568 acceptMac:b0..64',
  Transcript: 'offer:Offer answerDevice:id kemCt:b1568',
  ConfirmInput: 'label:ascii1..6 transcriptHash:h data:b',
  Ready: 't:Transition manifest:h envelopeSet:h objectCount:u64 byteCount:u64 issuer:id readyMac:b0..64',
  ReadyEvidence: 'ready:Ready sig:b4627',
  Receipt: 'cohortId:id ready:Ready readySig:b4627 selectedMs:ms',
  OperatorPin: 'installationId:id publicKey:b2592',
  Admission: 'installationId:id keyDigest:h cohortId:id generation:pos mode:u8 t:Transition sourceArchive:id '
    + 'previousProofDigest:h sourceRows:u32 offerDigest:h answerDigest:h offeredMs:ms admittedMs:ms '
    + 'lowAccount:id lowRevision:pos lowHead:h highAccount:id highRevision:pos highHead:h',
  SignedAdmission: 'admission:Admission sig:b4627',
  ReadyV2: 'claim:Ready admissionDigest:h',
  ReadyEvidenceV2: 'ready:ReadyV2 sig:b4627',
  ReceiptV2: 'cohortId:id ready:ReadyV2 readySig:b4627 selectedMs:ms admission:SignedAdmission',
  BootstrapCommit: 'inviteHash:h acceptHash:h manifest:h envelopeSet:h',
  BootstrapReceipt: 'invite:Invite inviteSig:b4627 accept:AcceptInvite acceptSig:b4627 manifest:h envelopeSet:h commitSig:b4627',
  Entry: 'state:u8 offer:Offer offerSig:b4627 answer:b0..2048 answerSig:b0..4627',
  Status: 'state:u8 epoch:pos archiveId:id manifest:h memberRev:pos generation:u32 cutoffMs:ms entries:Entry[2] receipt:b',
  Adopt: 't:Transition manifest:h deviceId:id',
  Proof: 'receipt:b entry:b deliveryHashes:h[10] history:b[0]',
  DeliverySet: 'hashes:h[10]',
  AdoptionEvidence: 'adoption:Adopt mac:b64 command:Command sig:b4627',

  Device: 'accountId:id deviceId:id signPk:b2592 kemPk:b1568',
  Genesis: 'device:Device',
  Bind: 'sessionId:id challenge:id deviceId:id expiresMs:ms',
  Enroll: 'device:Device sessionId:id challenge:id expiresMs:ms',
  Member: 'accountId:id revision:pos previous:h action:u8 device:Device enrollDigest:h approver:id',
  Event: 'member:Member sig:b4627',
  Chain: 'genesis:Genesis sig:b4627 events:Event[46]',
  Pending: 'enroll:Enroll sig:b4627',
  Invite: 'conversationId:id archiveId:id inviteId:id fromAccount:id toAccount:id fromHead:h toHead:h issuer:id expiresMs:ms',
  AcceptInvite: 'inviteHash:h issuer:id',
  SignedInvite: 'invite:Invite sig:b4627',
  SignedAcceptance: 'acceptance:AcceptInvite sig:b4627',
  Summary: 'conversationId:id peerId:id epoch:u32 membershipRevision:u32 archiveId:id state:u8 invite:b acceptance:b',
  Password: 'profile:u8 salt:b16 tag:b32',
  KeyBox: 'accountId:id deviceId:id signSecret:b4896 kemSecret:b3168',
  LocalRoot: 'conversationId:id epoch:pos archiveId:id root:b32',
  Pin: 'accountId:id genesis:Genesis revision:pos head:h',
  Cursor: 'conversationId:id epoch:pos archiveId:id seq:u64 chain:h objects:u64 bytes:u64',
  EpochAnchor: 'conversationId:id epoch:pos archiveId:id proofDigest:h generation:pos memberRev:pos',
  Job: 't:Transition root:b32 ephemeralSecret:b0..3168 lastSeq:u64 retryEnvelope:b',
  PendingOffer: 't:Transition ephemeralSecret:b3168 offer:Offer',
  VaultAAD: 'accountId:id deviceId:id salt:b32 recordName:ascii1..48 recordId:id generation:u64',
  Vault: 'accountId:id deviceId:id salt:b32 recordName:ascii1..48 recordId:id generation:u64 nonce:b12 sealed:b16..393216',

  Scope: 'conversationId:id epoch:pos archiveId:id resetId:id0 target:u8',
  Ref: 'objectId:id chunkIndex:u32 chunkCount:pos purpose:u8 length:pos hash:h',
  Row: 'seq:seq messageId:id originalAccount:id originalDevice:id originalRevision:pos refs:Ref[129]',
  EmptyArchive: 'conversationId:id epoch:pos archiveId:id',
  ArchiveStep: 'prior:h row:Row',
  ArchiveEnd: 'chain:h rows:u64 objects:u64 bytes:u64',
  DbCall: 'accountId:id0 deviceId:id0 sessionId:id request:b',
  Error: 'code:ascii1..32 retryable:u8 requestId:id0',
  Subscribe: 'csrf:id conversationId:id',
  Hint: 'conversationId:id revision:pos',

  'W-UNLOCK': 'accountId:id deviceId:id unlockSecret:b32',
  'W-LOCK': '',
  'W-SIGN': 'command:Command',
  'W-BIND': 'proof:Bind',
  'W-SEAL': 'context:Context input:b1..65536',
  'W-OPEN': 'envelope:Envelope row:Row',
  'W-MIGRATE': 't:Transition',
  'W-WELCOME': 'action:u8 payload:b',
  'W-RESET': 'action:u8 payload:b',
  'W-INIT': 'accountId:id deviceId:id unlockSecret:b32',
  'W-ENROLL': 'enroll:Enroll',
  'W-CHECK_CONTACT': 'genesis:Genesis expectedDigest:h',
  'W-INVITE': 'action:u8 payload:b',
  Opened: 'kind:u8 text:s0..8000 attachment:b0..512 chunk:b0..65536',
  WrapRequest: 't:Transition target:Target kemPk:b1568',
  Install: 'delivery:Delivery proof:Proof',
  Start: 't:Transition peerAccount:id expiresMs:ms',
  Respond: 'offer:Offer sig:b4627 accept:u8',
  Finish: 'proof:Proof',
  ResumeStored: 't:Transition',
  NewDevice: 'genesis:Genesis sig:b4627',
  StartBootstrap: 'invite:SignedInvite accept:SignedAcceptance memberRev:pos',
};

// Literal operation names and their request/response layouts in shared/05.
const routes = {
  bootstrap: ['', 'csrf:id sessionId:id expiresMs:ms'],
  register: ['handle:ascii3..32 password:s0..512', 'accountId:id challenge:id options:b1..65536'],
  'register/finish': ['challenge:id credential:b1..65536 genesis:~Genesis genesisSig:b4627', 'sessionId:id csrf:id'],
  login: ['handle:ascii3..32 password:s0..512', 'challenge:id options:b1..65536'],
  'login/finish': ['challenge:id credential:b1..65536', 'accountId:id sessionId:id csrf:id'],
  'auth/options': ['action:u8', 'challenge:id options:b0..65536 expiresMs:ms'],
  'auth/verify': ['challenge:id credential:b1..65536', 'untilMs:ms'],
  'auth/bind': ['proof:~Bind sig:b4627', 'sessionId:id csrf:id'],
  'auth/password': ['password:s0..512', ''],
  'auth/passkey-add': ['password:s0..512 challenge:id credential:b1..65536', ''],
  'auth/passkey-remove': ['credentialId:b1..65536', ''],
  logout: ['', ''],
  roster: ['accountId:id afterRevision:u32', 'genesis:~Genesis genesisSig:b4627 events:~Event[8] more:u8'],
  contact: ['handle:ascii3..32', 'accountId:id genesis:~Genesis genesisSig:b4627'],
  'device/enroll': ['enroll:~Enroll sig:b4627', 'enrollmentId:id'],
  'device/pending': ['', 'entries:~Pending[5]'],
  'device/welcome': ['event:~Event', 'revision:pos'],
  'device/revoke': ['event:~Event', 'revision:pos'],
  'device/deliver': ['delivery:~Delivery', ''],
  invite: ['invite:~Invite sig:b4627', ''],
  'invite/accept': ['acceptance:~AcceptInvite sig:b4627', ''],
  'invite/finish': ['conversationId:id deliveries:~Delivery[10] commitSig:b4627', 'epoch:pos'],
  conversations: ['', 'entries:~Summary[20]'],
  keys: ['conversationId:id epoch:pos', 'delivery:~Delivery receipt:~Proof'],
  put: ['scope:Scope object:Envelope', 'hash:h'],
  append: ['conversationId:id epoch:pos archiveId:id refs:Ref[129]', 'seq:seq head:h'],
  list: ['conversationId:id epoch:pos after:u64', 'rows:Row[16] more:u8'],
  get: ['scope:Scope hash:h', 'object:Envelope'],
  'reset/request': ['offer:~Offer sig:b4627', 'state:u8'],
  'reset/accept': ['accept:~Answer sig:b4627', 'state:u8'],
  'reset/status': ['conversationId:id', 'status:Status'],
  'recovery/source-key': ['t:Transition', 'delivery:~Delivery'],
  'recovery/list': ['t:Transition after:u64 target:u8', 'rows:Row[16] more:u8'],
  'recovery/get': ['scope:Scope hash:h', 'object:Envelope'],
  'recovery/row': ['t:Transition row:Row', ''],
  'recovery/deliver': ['t:Transition deliveries:~Delivery[10]', 'setHash:h'],
  'recovery/deliveries': ['t:Transition', 'deliveries:~Delivery[10]'],
  'recovery/admission': ['t:Transition', 'attestation:~SignedAdmission'],
  'recovery/ready': ['t:Transition claim:~ReadyV2 sig:b4627', 'state:u8'],
  'recovery/resume': ['conversationId:id resetId:id', 'status:Status'],
  'reset/adopt': ['adoption:~Adopt mac:b64', ''],
  'roster/snapshot': ['conversationId:id memberRev:pos', 'fromAccount:id fromRevision:pos fromHead:h toAccount:id toRevision:pos toHead:h'],
  'reset/lineage': ['conversationId:id afterEpoch:u32', 'proofs:~Proof[4] more:u8'],
  'reset/adoptions': ['conversationId:id epoch:pos', 'entries:~AdoptionEvidence[10]'],
  'recovery/lookup': ['t:Transition context:Context', 'present:u8 hash:h length:u32'],
  'append/status': ['conversationId:id epoch:pos messageId:id', 'present:u8 seq:u64 head:h'],
  quota: ['conversationId:id', 'usedBytes:u64 maxBytes:u64 usedRows:u32 maxRows:u32 usedObjects:u32 maxObjects:u32'],
};

const deviceCommands = new Set([
  'auth/password', 'auth/passkey-add', 'auth/passkey-remove', 'contact',
  'device/welcome', 'device/revoke', 'device/deliver', 'invite', 'invite/accept', 'invite/finish',
  'conversations', 'keys', 'put', 'append', 'list', 'get', 'reset/request', 'reset/accept',
  'reset/status', 'recovery/source-key', 'recovery/list', 'recovery/get', 'recovery/row',
  'recovery/deliver', 'recovery/deliveries', 'recovery/admission', 'recovery/ready', 'recovery/resume', 'reset/adopt',
  'roster/snapshot', 'reset/lineage', 'reset/adoptions', 'recovery/lookup', 'append/status', 'quota',
]);

for (const [op, [request, response]] of Object.entries(routes)) {
  const name = op.replaceAll('/', '-');
  fieldLayouts['Q-' + name] = request;
  fieldLayouts['P-' + name] = response;
}

function requireValid(condition) {
  if (!condition) throw new ChaffError('INVALID');
}

function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function isZero(bytes) {
  let bits = 0;
  for (const byte of bytes) bits |= byte;
  return bits === 0;
}

function checkObject(value, fields) {
  requireValid(value !== null && typeof value === 'object');
  const prototype = Object.getPrototypeOf(value);
  requireValid(prototype === Object.prototype || prototype === null);
  const descriptors = Object.getOwnPropertyDescriptors(value);
  requireValid(Reflect.ownKeys(descriptors).length === fields.length);
  const data = Object.create(null);
  for (const [name] of fields) {
    requireValid(Object.hasOwn(descriptors, name) && Object.hasOwn(descriptors[name], 'value'));
    data[name] = descriptors[name].value;
  }
  return data;
}

const byteView = Object.getPrototypeOf(Uint8Array.prototype);
const byteLength = Object.getOwnPropertyDescriptor(byteView, 'byteLength').get;
const byteOffset = Object.getOwnPropertyDescriptor(byteView, 'byteOffset').get;
const underlyingBuffer = Object.getOwnPropertyDescriptor(byteView, 'buffer').get;

function checkBytes(value) {
  requireValid(ArrayBuffer.isView(value) && value instanceof Uint8Array);
  const buffer = underlyingBuffer.call(value);
  requireValid(buffer instanceof ArrayBuffer);
  return new Uint8Array(buffer, byteOffset.call(value), byteLength.call(value));
}

function utf8Length(value, max, ascii) {
  requireValid(typeof value === 'string' && value.length <= max);
  let bytes = 0;
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit <= 0x7f) bytes++;
    else if (ascii) requireValid(false);
    else if (unit < 0x800) bytes += 2;
    else if (unit >= 0xd800 && unit <= 0xdbff) {
      const low = value.charCodeAt(++i);
      requireValid(low >= 0xdc00 && low <= 0xdfff);
      bytes += 4;
    } else {
      requireValid(unit < 0xdc00 || unit > 0xdfff);
      bytes += 3;
    }
  }
  requireValid(bytes <= max);
  return bytes;
}

class Writer {
  buffer = new Uint8Array(256);
  offset = 0;

  reserve(length) {
    const start = this.offset;
    const end = start + length;
    requireValid(end <= maxBytes);
    if (end > this.buffer.length) {
      const next = new Uint8Array(Math.min(maxBytes, Math.max(end, this.buffer.length * 2)));
      next.set(this.buffer.subarray(0, start));
      this.buffer = next;
    }
    this.offset = end;
    return start;
  }

  setInt(offset, width, value) {
    const view = new DataView(this.buffer.buffer);
    if (width === 8) view.setBigUint64(offset, value);
    if (width === 4) view.setUint32(offset, value);
    if (width === 2) view.setUint16(offset, value);
    if (width === 1) view.setUint8(offset, value);
  }

  int(width, value) {
    this.setInt(this.reserve(width), width, value);
  }

  bytes(value) {
    const offset = this.reserve(value.length);
    this.buffer.set(value, offset);
  }

  string(value, length) {
    const offset = this.reserve(length);
    encoder.encodeInto(value, this.buffer.subarray(offset, offset + length));
  }
}

class Reader {
  offset = 0;

  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  }

  take(length) {
    const start = this.offset;
    requireValid(length <= this.bytes.length - start);
    this.offset += length;
    return start;
  }

  int(width) {
    const offset = this.take(width);
    if (width === 8) return this.view.getBigUint64(offset);
    if (width === 4) return this.view.getUint32(offset);
    if (width === 2) return this.view.getUint16(offset);
    return this.view.getUint8(offset);
  }

  span(length) {
    const start = this.take(length);
    return this.bytes.subarray(start, this.offset);
  }
}

const ids = { id: 32, id0: 32, h: 64 };
const integers = {
  u8: [1, 0, 0xff],
  u16: [2, 0, 0xffff],
  u32: [4, 0, 0xffffffff],
  pos: [4, 1, 0xffffffff],
  u64: [8, 0n, 0xffffffffffffffffn],
  seq: [8, 1n, 0xffffffffffffffffn],
  ms: [8, 0n, BigInt(Number.MAX_SAFE_INTEGER)],
};

function parseType(type) {
  const list = /^(.+)\[(\d+)\]$/.exec(type);
  if (list) return { kind: 'list', item: parseType(list[1]), max: Number(list[2]) };
  if (Object.hasOwn(integers, type)) {
    const [width, min, max] = integers[type];
    return { kind: 'integer', width, min, max };
  }
  if (Object.hasOwn(ids, type)) return { kind: 'fixed', width: ids[type], nonzero: type === 'id' };
  const bounded = /^(b|s|ascii)(?:(\d+)(?:\.\.(\d+))?)?$/.exec(type);
  if (bounded) {
    const [, kind, lower, upper] = bounded;
    if (kind === 'b' && lower !== undefined && upper === undefined) return { kind: 'fixed', width: Number(lower) };
    return { kind, min: Number(lower ?? 0), max: Number(upper ?? maxBytes) };
  }
  return { kind: 'child', name: type.replace(/^~/, ''), opaque: type.startsWith('~') };
}

const schemas = new Map(Object.entries(fieldLayouts).map(([name, layout]) => [
  name,
  {
    header: encoder.encode('CHF\x01' + String.fromCharCode(name.length) + name),
    fields: layout ? layout.split(' ').map((field) => {
      const [key, type] = field.split(':');
      return [key, parseType(type)];
    }) : [],
  },
]));

function checkInteger({ width, min, max }, value) {
  requireValid((width === 8 ? typeof value === 'bigint' : Number.isInteger(value)) && value >= min && value <= max);
}

function writeField(writer, type, value, depth) {
  switch (type.kind) {
    case 'integer':
      checkInteger(type, value);
      writer.int(type.width, value);
      return value;
    case 'fixed': {
      const bytes = checkBytes(value);
      requireValid(bytes.length === type.width && (!type.nonzero || !isZero(bytes)));
      writer.bytes(bytes);
      return bytes;
    }
    case 'b': {
      const bytes = checkBytes(value);
      requireValid(bytes.length >= type.min && bytes.length <= type.max);
      writer.int(4, bytes.length);
      writer.bytes(bytes);
      return bytes;
    }
    case 's':
    case 'ascii': {
      const size = utf8Length(value, type.max, type.kind === 'ascii');
      requireValid(size >= type.min);
      writer.int(4, size);
      writer.string(value, size);
      return value;
    }
    case 'list': {
      requireValid(Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype);
      const length = Object.getOwnPropertyDescriptor(value, 'length')?.value;
      requireValid(Number.isInteger(length) && length >= 0 && length <= type.max);
      const descriptors = Object.getOwnPropertyDescriptors(value);
      requireValid(Reflect.ownKeys(descriptors).length === length + 1);
      writer.int(4, length);
      const items = [];
      for (let i = 0; i < length; i++) {
        requireValid(Object.hasOwn(descriptors, i) && Object.hasOwn(descriptors[i], 'value'));
        items.push(writeField(writer, type.item, descriptors[i].value, depth));
      }
      return items;
    }
    case 'child': {
      const prefix = writer.reserve(4);
      let child;
      if (type.opaque) {
        child = checkBytes(value);
        readExact(type.name, child, depth + 1);
        writer.bytes(child);
      } else {
        child = writeSchema(writer, type.name, value, depth + 1);
      }
      writer.setInt(prefix, 4, writer.offset - prefix - 4);
      return child;
    }
  }
}

function readField(reader, type, depth) {
  switch (type.kind) {
    case 'integer': {
      const value = reader.int(type.width);
      checkInteger(type, value);
      return value;
    }
    case 'fixed': {
      const bytes = reader.span(type.width);
      requireValid(!type.nonzero || !isZero(bytes));
      return bytes.slice();
    }
    case 'b':
    case 's':
    case 'ascii': {
      const length = reader.int(4);
      requireValid(length >= type.min && length <= type.max);
      const bytes = reader.span(length);
      if (type.kind === 'b') return bytes.slice();
      if (type.kind === 'ascii') requireValid(bytes.every((byte) => byte <= 0x7f));
      return decoder.decode(bytes);
    }
    case 'list': {
      const count = reader.int(4);
      requireValid(count <= type.max && count <= reader.bytes.length - reader.offset);
      const values = [];
      for (let i = 0; i < count; i++) values.push(readField(reader, type.item, depth));
      return values;
    }
    case 'child': {
      const bytes = reader.span(reader.int(4));
      const decoded = readExact(type.name, bytes, depth + 1);
      return type.opaque ? bytes.slice() : decoded;
    }
  }
}

const checks = {
  Attachment: (v) => requireValid(v.length <= 8388608n && v.chunkCount === Math.ceil(Number(v.length) / chunkBytes)),
  Body: (v) => requireValid(v.version === 1 && (
    (v.kind === 1 && (v.text.length > 0 || v.attachments.length === 1))
    || (v.kind === 2 && v.text.length === 0 && v.attachments.length === 0)
  )),
  Context: (v) => {
    checkSlot(v);
    if (v.purpose === 1) requireValid(equalBytes(v.objectId, v.messageId));
  },
  Envelope: (v) => {
    const { purpose, chunkIndex, chunkCount } = v.context;
    if (purpose === 1) requireValid(v.ciphertext.length === cellBytes + 16);
    else if (chunkIndex + 1 < chunkCount) requireValid(v.ciphertext.length === chunkBytes + 16);
  },
  Transition: (v) => {
    if (v.sourceEpoch === 0) requireValid(v.destinationEpoch === 1 && isZero(v.sourceManifestDigest));
    else requireValid(v.destinationEpoch === v.sourceEpoch || v.destinationEpoch === v.sourceEpoch + 1);
  },
  Target: (v) => {
    if (v.mode === 1) requireValid(v.t.sourceEpoch === 0 && v.t.membershipRevision === 1);
    else if (v.mode === 4) requireValid(v.t.sourceEpoch === v.t.destinationEpoch);
    else requireValid([2, 3].includes(v.mode) && v.t.sourceEpoch > 0 && v.t.destinationEpoch === v.t.sourceEpoch + 1);
  },
  Command: (v, depth) => {
    requireValid(deviceCommands.has(v.op));
    readExact('Q-' + v.op.replaceAll('/', '-'), v.payload, depth + 1);
  },
  Offer: (v) => {
    requireValid(v.t.sourceEpoch > 0 && v.t.destinationEpoch === v.t.sourceEpoch + 1);
    requireValid((v.mode === 2 && v.ephemeralPk.length === 1568) || (v.mode === 3 && v.ephemeralPk.length === 0));
  },
  Answer: (v) => requireValid(
    (v.accept === 0 && v.kemCt.length === 0 && v.acceptMac.length === 0)
    || (v.accept === 1 && v.kemCt.length === 1568 && v.acceptMac.length === 64),
  ),
  Transcript: (v) => requireValid(v.offer.mode === 2),
  ConfirmInput: (v) => requireValid(['accept', 'ready', 'adopt'].includes(v.label)),
  Ready: (v) => {
    requireValid(v.t.sourceEpoch > 0 && v.t.destinationEpoch === v.t.sourceEpoch + 1);
    requireValid(v.readyMac.length === 0 || v.readyMac.length === 64);
  },
  Admission: (v) => {
    requireValid([2, 3].includes(v.mode) && v.t.sourceEpoch > 0 && v.t.destinationEpoch === v.t.sourceEpoch + 1
      && !equalBytes(v.t.archiveId, v.sourceArchive) && v.sourceRows <= 8192 && !equalBytes(v.lowAccount, v.highAccount)
      && v.offeredMs > 0n && v.admittedMs >= v.offeredMs && (v.mode === 3) === isZero(v.answerDigest));
  },
  Entry: (v, depth) => {
    requireValid(v.state >= 1 && v.state <= 6);
    requireValid(v.answerSig.length === (v.answer.length === 0 ? 0 : 4627));
    if (v.answer.length) readExact('Answer', checkBytes(v.answer), depth + 1);
  },
  Status: (v, depth) => {
    requireValid(v.state >= 1 && v.state <= 5);
    if (v.receipt.length) readExact('Proof', checkBytes(v.receipt), depth + 1);
  },
  Proof: (v, depth) => {
    requireValid(v.deliveryHashes.length > 0);
    if (v.entry.length) {
      readExact('Entry', checkBytes(v.entry), depth + 1);
      const bytes = checkBytes(v.receipt);
      const { header } = getSchema('ReceiptV2', depth + 1);
      readExact(equalBytes(bytes.subarray(0, header.length), header) ? 'ReceiptV2' : 'Receipt', bytes, depth + 1);
    } else {
      readExact('BootstrapReceipt', checkBytes(v.receipt), depth + 1);
    }
  },
  Member: (v) => {
    requireValid(v.revision > 1 && equalBytes(v.accountId, v.device.accountId));
    requireValid(!equalBytes(v.device.deviceId, v.approver));
    requireValid((v.action === 1 && !isZero(v.enrollDigest)) || (v.action === 2 && isZero(v.enrollDigest)));
  },
  Invite: (v) => requireValid(!equalBytes(v.fromAccount, v.toAccount)),
  Summary: (v, depth) => {
    if (v.invite.length) readExact('SignedInvite', checkBytes(v.invite), depth + 1);
    if (v.acceptance.length) readExact('SignedAcceptance', checkBytes(v.acceptance), depth + 1);
  },
  Password: (v) => requireValid(v.profile === 1),
  LocalRoot: (v) => requireValid(!isZero(v.root)),
  Job: (v) => requireValid(v.ephemeralSecret.length === 0 || v.ephemeralSecret.length === 3168),
  Scope: (v) => requireValid(v.target <= 2 && (v.target === 0) === isZero(v.resetId)),
  Ref: checkSlot,
  Row: (v) => checkRefs(v.messageId, v.refs),
  Error: (v) => requireValid(v.retryable <= 1),
  'W-SEAL': (v, depth) => {
    const { context, input } = v;
    if (context.purpose === 1) readExact('Body', checkBytes(input), depth + 1);
    else if (context.chunkIndex + 1 < context.chunkCount) requireValid(input.length === chunkBytes);
  },
  'W-WELCOME': (v, depth) => checkAction(v, depth, ['Member', 'WrapRequest', 'Install']),
  'W-RESET': (v, depth) => checkAction(v, depth, ['Start', 'Respond', 'Start', 'Finish', 'ResumeStored']),
  'W-INVITE': (v, depth) => checkAction(v, depth, ['Invite', 'AcceptInvite', 'StartBootstrap']),
  Opened: (v, depth) => {
    requireValid(v.kind === 1 || (v.kind === 2 && !v.text.length && !v.attachment.length && !v.chunk.length));
    if (v.attachment.length) readExact('Attachment', checkBytes(v.attachment), depth + 1);
  },
  Respond: (v) => requireValid(v.accept <= 1),
  'Q-append': (v) => checkRefs(v.refs[0]?.objectId, v.refs),
  'Q-auth-options': (v) => requireValid(v.action >= 1 && v.action <= 4),
  'Q-recovery-list': (v) => requireValid(v.target === 1 || v.target === 2),
  'Q-invite-finish': checkDeliveryList,
  'Q-recovery-deliver': checkDeliveryList,
  'P-recovery-deliveries': checkDeliveryList,
  'P-conversations': (v, depth) => {
    const ids = new Set();
    for (const entry of v.entries) checkUnique(ids, readExact('Summary', checkBytes(entry), depth + 1).conversationId);
  },
};

function checkAction(value, depth, types) {
  requireValid(value.action >= 1 && value.action <= types.length);
  readExact(types[value.action - 1], checkBytes(value.payload), depth + 1);
}

function checkUnique(found, id) {
  const key = id.join(',');
  requireValid(!found.has(key));
  found.add(key);
}

function checkDeliveryList(value, depth) {
  const ids = new Set();
  for (const delivery of value.deliveries) {
    const { wrapped } = readExact('Delivery', checkBytes(delivery), depth + 1);
    checkUnique(ids, wrapped.aad.target.recipientDevice);
  }
}

function checkSlot(v) {
  if (v.purpose === 1) requireValid(v.chunkIndex === 0 && v.chunkCount === 1);
  else requireValid(v.purpose === 2 && v.chunkCount <= maxChunks && v.chunkIndex < v.chunkCount);
}

function checkRefs(messageId, refs) {
  requireValid(refs.length > 0 && refs[0].purpose === 1 && equalBytes(refs[0].objectId, messageId));
  if (refs.length === 1) return;
  const firstChunk = refs[1];
  requireValid(firstChunk.chunkCount === refs.length - 1);
  for (let i = 1; i < refs.length; i++) {
    const ref = refs[i];
    requireValid(ref.purpose === 2 && ref.chunkIndex === i - 1 && ref.chunkCount === firstChunk.chunkCount);
    requireValid(equalBytes(ref.objectId, firstChunk.objectId));
  }
}

function getSchema(type, depth) {
  requireValid(depth <= 8 && schemas.has(type));
  return schemas.get(type);
}

function writeSchema(writer, type, value, depth) {
  const { header, fields } = getSchema(type, depth);
  const data = checkObject(value, fields);
  writer.bytes(header);
  for (const [name, field] of fields) data[name] = writeField(writer, field, data[name], depth);
  if (Object.hasOwn(checks, type)) checks[type](data, depth);
  return data;
}

function readExact(type, bytes, depth) {
  const { header, fields } = getSchema(type, depth);
  requireValid(bytes.length <= maxBytes);
  const reader = new Reader(bytes);
  requireValid(equalBytes(reader.span(header.length), header));
  const value = {};
  for (const [name, field] of fields) value[name] = readField(reader, field, depth);
  requireValid(reader.offset === bytes.length);
  if (Object.hasOwn(checks, type)) checks[type](value, depth);
  return value;
}

function encodeValue(type, value) {
  const writer = new Writer();
  writeSchema(writer, type, value, 1);
  return writer.buffer.slice(0, writer.offset);
}

/** @param {string} type @param {object} value @returns {Uint8Array} */
export function encode(type, value) {
  try {
    return encodeValue(type, value);
  } catch {
    throw new ChaffError('INVALID');
  }
}

/** @param {string} type @param {Uint8Array} bytes @returns {object} */
export function decode(type, bytes) {
  try {
    const input = checkBytes(bytes);
    const result = readExact(type, input, 1);
    requireValid(equalBytes(encodeValue(type, result), input));
    return result;
  } catch {
    throw new ChaffError('INVALID');
  }
}
