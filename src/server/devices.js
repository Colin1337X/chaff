import { deserialize } from 'node:v8';
import { encode } from '../shared/encoding.js';
import { callDb } from './db.js';

async function submit(op, actor, request) {
  return deserialize(await callDb(op, encode('DbCall', { ...actor, request })));
}

export async function enroll(actor, request) {
  return submit('device/enroll', actor, request);
}

export async function welcome(actor, approval, wire) {
  return submit(wire ? 'device/welcome' : '@device-welcome', actor, wire ?? approval);
}

export async function revoke(actor, request, wire) {
  return submit(wire ? 'device/revoke' : '@device-revoke', actor, wire ?? request);
}
