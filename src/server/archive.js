import { deserialize } from 'node:v8';
import { encode } from '../shared/encoding.js';
import { callDb } from './db.js';
import { markReady } from './resets.js';

/** @param {object} actor @param {Uint8Array} request @returns {Promise<Uint8Array>} */
export async function putObject(actor, request, wire) {
  return deserialize(await callDb(wire ? 'put' : '@put', encode('DbCall', { ...actor, request: wire ?? request })));
}
export async function getRecoveryObject(actor, request, wire) {
  return deserialize(await callDb(wire ? 'recovery/get' : '@recovery-get', encode('DbCall', { ...actor, request: wire ?? request })));
}
/** @param {object} actor @param {Uint8Array} request @returns {Promise<Uint8Array>} */
export async function commitCandidate(actor, request) { return markReady(actor, request); }
/** @returns {Promise<void>} */
export async function reconcile() { await callDb('@reset-tick', new Uint8Array()); }
