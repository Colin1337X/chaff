import { deserialize } from 'node:v8';
import { encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';
import { callDb } from './db.js';

async function control(op, actor, request) {
  return deserialize(await callDb(op, encode('DbCall', { ...actor, request })));
}

export async function requestReset(actor, request, wire) {
  return control(wire ? 'reset/request' : '@reset-request', actor, wire ?? request);
}

export async function acceptReset(actor, request, wire) {
  return control(wire ? 'reset/accept' : '@reset-accept', actor, wire ?? request);
}
export async function markReady(actor, claim, wire) {
  return control(wire ? 'recovery/ready' : '@reset-ready', actor, wire ?? claim);
}
/** @param {Uint8Array} conversationId @param {bigint} nowMs @returns {Promise<Uint8Array>} */
export async function chooseWinner(conversationId, nowMs) {
  if (!(conversationId instanceof Uint8Array) || conversationId.length !== 32 || typeof nowMs !== 'bigint') {
    throw new ChaffError('INVALID');
  }
  // The worker owns clock observation and does not accept a caller-supplied cutoff.
  return deserialize(await callDb('@reset-winner', conversationId));
}
