import { gcmsiv } from '@noble/ciphers/aes.js';
import { equalBytes } from '@noble/ciphers/utils.js';
import { extract, expand } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';

const rootSize = 32;
const nonceSize = 12;
const cellSize = 16384;
const chunkSize = 65536;
const maxBytes = 384 * 1024;
const byteView = Object.getPrototypeOf(Uint8Array.prototype);
const getLength = Object.getOwnPropertyDescriptor(byteView, 'byteLength').get;
const getOffset = Object.getOwnPropertyDescriptor(byteView, 'byteOffset').get;
const getBuffer = Object.getOwnPropertyDescriptor(byteView, 'buffer').get;

function requireValid(condition) {
  if (!condition) throw new ChaffError('INVALID');
}

function bytes(value, length) {
  requireValid(ArrayBuffer.isView(value) && value instanceof Uint8Array);
  const buffer = getBuffer.call(value);
  const byteLength = getLength.call(value);
  requireValid(buffer instanceof ArrayBuffer);
  requireValid(length === undefined ? byteLength <= maxBytes : byteLength === length);
  try {
    return new Uint8Array(buffer, getOffset.call(value), byteLength);
  } catch {
    throw new ChaffError('INVALID');
  }
}

function derive(ikm, label, ctx) {
  const salt = sha3_512(encode('Salt', { label }));
  const info = encode('Info', { label, ctx });
  const prk = extract(sha3_512, ikm, salt);
  try {
    return expand(sha3_512, prk, info, rootSize);
  } finally {
    prk.fill(0);
  }
}

function verifySignature(signature, message, publicKey) {
  try {
    return ml_dsa87.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

function sealBytes(key, nonce, aad, plaintext) {
  try {
    return gcmsiv(key, nonce, aad).encrypt(plaintext);
  } finally {
    key.fill(0);
  }
}

function openBytes(key, nonce, aad, ciphertext) {
  try {
    return gcmsiv(key, nonce, aad).decrypt(ciphertext);
  } finally {
    key.fill(0);
  }
}

function checkPlaintext(context, plaintext) {
  if (context.purpose === 2) {
    const nonFinal = context.chunkIndex + 1 < context.chunkCount;
    requireValid(plaintext.length > 0 && plaintext.length <= chunkSize);
    requireValid(!nonFinal || plaintext.length === chunkSize);
    return;
  }
  requireValid(plaintext.length === cellSize);
  const length = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(0);
  const end = 4 + length;
  requireValid(length > 0 && end <= cellSize);
  let padding = 0;
  for (let i = end; i < cellSize; i++) padding |= plaintext[i];
  requireValid(padding === 0);
  const { body } = decode('Signed', plaintext.subarray(4, end));
  requireValid(equalBytes(body.conversationId, context.conversationId) && equalBytes(body.messageId, context.messageId));
}

/** @returns {{signPublic:Uint8Array,signSecret:Uint8Array,kemPublic:Uint8Array,kemSecret:Uint8Array}} */
export function generateDeviceKeys() {
  let signing;
  try {
    signing = ml_dsa87.keygen();
    const delivery = ml_kem1024.keygen();
    return {
      signPublic: signing.publicKey,
      signSecret: signing.secretKey,
      kemPublic: delivery.publicKey,
      kemSecret: delivery.secretKey,
    };
  } catch {
    signing?.secretKey.fill(0);
    throw new ChaffError('INTERNAL');
  }
}

/** @param {object} body @param {Uint8Array} sk @returns {object} */
export function signRecord(body, sk) {
  const key = bytes(sk, 4896);
  const message = encode('Body', body);
  try {
    const canonicalBody = decode('Body', message);
    return { body: canonicalBody, signature: ml_dsa87.sign(message, key) };
  } finally {
    message.fill(0);
  }
}

/** @param {object} record @param {Uint8Array} pk @returns {boolean} */
export function verifyRecord(record, pk) {
  const key = bytes(pk, 2592);
  const encoded = encode('Signed', record);
  try {
    const { body, signature } = decode('Signed', encoded);
    const message = encode('Body', body);
    try {
      return verifySignature(signature, message, key);
    } finally {
      message.fill(0);
    }
  } finally {
    encoded.fill(0);
  }
}

/** @param {Uint8Array} root @param {object} ctx @param {Uint8Array} plaintext @returns {object} */
export function seal(root, ctx, plaintext) {
  const secret = bytes(root, rootSize);
  const input = bytes(plaintext);
  const aad = encode('Context', ctx);
  const context = decode('Context', aad);
  checkPlaintext(context, input);
  const nonce = randomBytes(nonceSize);
  const key = derive(secret, context.purpose === 1 ? 'record' : 'chunk', aad);
  const ciphertext = sealBytes(key, nonce, aad, input);
  return { context, nonce, ciphertext };
}

/** @param {Uint8Array} root @param {object} envelope @returns {Uint8Array} */
export function open(root, envelope) {
  let plaintext;
  try {
    const secret = bytes(root, rootSize);
    const { context, nonce, ciphertext } = decode('Envelope', encode('Envelope', envelope));
    const aad = encode('Context', context);
    const key = derive(secret, context.purpose === 1 ? 'record' : 'chunk', aad);
    plaintext = openBytes(key, nonce, aad, ciphertext);
    checkPlaintext(context, plaintext);
    return plaintext;
  } catch {
    plaintext?.fill(0);
    throw new ChaffError('VERIFY');
  }
}

function checkRecipient(recipient) {
  requireValid(recipient !== null && typeof recipient === 'object');
  const prototype = Object.getPrototypeOf(recipient);
  requireValid(prototype === Object.prototype || prototype === null);
  const fields = Object.getOwnPropertyDescriptors(recipient);
  const names = ['mode', 'recipientAccount', 'recipientDevice', 'kemPk', 'signerDevice'];
  requireValid(Reflect.ownKeys(fields).length === names.length);
  for (const name of names) {
    requireValid(Object.hasOwn(fields, name) && Object.hasOwn(fields[name], 'value'));
  }
  return Object.fromEntries(names.map((name) => [name, fields[name].value]));
}

/** @param {Uint8Array} root @param {object} recipient @param {object} transition @param {Uint8Array} sk @returns {Uint8Array} */
export function wrapRoot(root, recipient, transition, sk) {
  const secret = bytes(root, rootSize);
  const key = bytes(sk, 4896);
  const { kemPk, ...identity } = checkRecipient(recipient);
  const kemKey = bytes(kemPk, 1568);
  const target = { t: transition, ...identity, kemPkHash: sha3_512(kemKey) };
  const validatedTarget = decode('Target', encode('Target', target));

  let encapsulation;
  try {
    encapsulation = ml_kem1024.encapsulate(kemKey);
  } catch {
    throw new ChaffError('INVALID');
  }
  const { cipherText, sharedSecret } = encapsulation;
  try {
    const aad = { target: validatedTarget, kemCt: cipherText };
    const aadBytes = encode('WrapAAD', aad);
    const nonce = randomBytes(nonceSize);
    const wrapKey = derive(sharedSecret, 'wrap', aadBytes);
    const sealed = sealBytes(wrapKey, nonce, aadBytes, secret);
    const wrapped = { aad, nonce, sealed };
    const sig = ml_dsa87.sign(encode('Wrapped', wrapped), key);
    return encode('Delivery', { wrapped, sig });
  } finally {
    sharedSecret.fill(0);
  }
}

/** @param {Uint8Array} envelope @param {Uint8Array} sk @param {Uint8Array} signerPk @param {object} transition @returns {Uint8Array} */
export function unwrapRoot(envelope, sk, signerPk, transition) {
  try {
    const kemKey = bytes(sk, 3168);
    const issuer = bytes(signerPk, 2592);
    const expected = encode('Transition', transition);
    const { wrapped, sig } = decode('Delivery', envelope);
    const { aad, nonce, sealed } = wrapped;
    const { target, kemCt } = aad;
    requireValid(equalBytes(expected, encode('Transition', target.t)));
    requireValid(verifySignature(sig, encode('Wrapped', wrapped), issuer));
    requireValid(equalBytes(target.kemPkHash, sha3_512(ml_kem1024.getPublicKey(kemKey))));

    const sharedSecret = ml_kem1024.decapsulate(kemCt, kemKey);
    try {
      const aadBytes = encode('WrapAAD', aad);
      const wrapKey = derive(sharedSecret, 'wrap', aadBytes);
      return openBytes(wrapKey, nonce, aadBytes, sealed);
    } finally {
      sharedSecret.fill(0);
    }
  } catch {
    throw new ChaffError('VERIFY');
  }
}

/** @param {Uint8Array} sharedSecret @param {Uint8Array} transcript @returns {Uint8Array} */
export function deriveNormalRoot(sharedSecret, transcript) {
  return derive(bytes(sharedSecret, rootSize), 'normal-root', bytes(transcript));
}

/** @param {Uint8Array} root @param {Uint8Array} transcript @param {Uint8Array} payload @returns {Uint8Array} */
export function confirm(root, transcript, payload) {
  const data = bytes(payload);
  const key = derive(bytes(root, rootSize), 'confirm', sha3_512(bytes(transcript)));
  try {
    return hmac(sha3_512, key, data);
  } finally {
    key.fill(0);
  }
}
