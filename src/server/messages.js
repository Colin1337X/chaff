import { deserialize } from 'node:v8';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';
import { callDb } from './db.js';

async function submit(op, actor, request) {
  return deserialize(await callDb(op, encode('DbCall', { ...actor, request })));
}

export async function append(actor, request, wire) {
  return submit(wire ? 'append' : '@append', actor, wire ?? request);
}

export async function read(actor, request, wire) {
  let op;
  try {
    decode('Q-list', request);
    op = 'list';
  } catch (error) {
    if (!(error instanceof ChaffError)) throw error;
    decode('Q-get', request);
    op = 'get';
  }
  return submit(wire ? op : '@' + op, actor, wire ?? request);
}
