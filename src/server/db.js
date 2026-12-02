import { deserialize } from 'node:v8';
import { MessageChannel, Worker } from 'node:worker_threads';
import { ChaffError } from '../shared/errors.js';

const maxBytes = 384 * 1024;
let database;

function fail(state) {
  state.failed = true;
  for (const { reject } of state.pending.values()) reject(new ChaffError('UNAVAILABLE'));
  state.pending.clear();
}

function start(input) {
  const { appPath, guardPath, builtPin } = deserialize(input);
  const { port1, port2 } = new MessageChannel();
  let worker;
  try {
    worker = new Worker(new URL('./db-worker.js', import.meta.url), {
      workerData: { port: port2, appPath, guardPath, builtPin },
      transferList: [port2],
    });
  } catch (error) {
    port1.close();
    port2.close();
    throw error;
  }
  const state = { worker, port: port1, pending: new Map(), nextId: 0, failed: false, closing: null };
  port1.on('message', ({ id, output, error }) => {
    const pending = state.pending.get(id);
    if (!pending) return;
    state.pending.delete(id);
    if (error) pending.reject(new ChaffError(error));
    else if (output instanceof Uint8Array && output.byteLength <= maxBytes) pending.resolve(output);
    else pending.reject(new ChaffError('UNAVAILABLE'));
  });
  port1.on('messageerror', () => fail(state));
  port1.on('close', () => fail(state));
  worker.on('error', () => fail(state));
  worker.on('exit', () => fail(state));
  return state;
}

function send(state, op, input) {
  if (state.failed) throw new ChaffError('UNAVAILABLE');
  if (state.pending.size >= 128 && op !== 'close') throw new ChaffError('BUSY');
  const id = ++state.nextId;
  return new Promise((resolve, reject) => {
    state.pending.set(id, { resolve, reject });
    try {
      state.port.postMessage({ id, op, input });
    } catch {
      state.pending.delete(id);
      reject(new ChaffError('UNAVAILABLE'));
    }
  });
}

/** @param {string} op @param {Uint8Array} input @returns {Promise<Uint8Array>} */
export async function callDb(op, input) {
  if (typeof op !== 'string' || op.length > 48 || !(input instanceof Uint8Array) || input.byteLength > maxBytes) {
    throw new ChaffError('INVALID');
  }
  if (op === 'startup') {
    if (database) throw new ChaffError('CONFLICT');
    try {
      database = start(input);
    } catch {
      throw new ChaffError('UNAVAILABLE');
    }
    try {
      return await send(database, op, new Uint8Array());
    } catch (error) {
      await closeDb();
      throw error;
    }
  }
  if (!database || database.closing) throw new ChaffError('UNAVAILABLE');
  if (op === 'close') throw new ChaffError('INVALID');
  return send(database, op, input);
}

/** @returns {Promise<void>} */
export async function closeDb() {
  const state = database;
  if (!state) return;
  if (!state.closing) {
    state.closing = (async () => {
      try {
        if (!state.failed) {
          // Shutdown enters the FIFO after the current requests.
          await send(state, 'close', new Uint8Array());
        }
      } finally {
        state.port.close();
        await state.worker.terminate();
        if (database === state) database = undefined;
      }
    })();
  }
  await state.closing;
}
