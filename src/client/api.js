import { decode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';

const maxBytes = 384 * 1024;
let session;

function base64(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

async function boundedResponse(response) {
  const length = response.headers.get('Content-Length');
  if (!response.body || (length !== null && Number(length) > maxBytes)
    || response.headers.get('Content-Type') !== 'application/octet-stream') {
    await response.body?.cancel();
    throw new ChaffError('UNAVAILABLE');
  }
  const reader = response.body.getReader();
  let size = 0;
  const chunks = [];
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > maxBytes) throw new ChaffError('LIMIT');
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return bytes;
}

/** @param {string} op @param {Uint8Array} payload @param {AbortSignal} [signal] @returns {Promise<Uint8Array>} */
export async function request(op, payload, signal) {
  if (typeof op !== 'string' || !/^[a-z]+(?:\/[a-z]+(?:-[a-z]+)?)?$/.test(op)) throw new ChaffError('INVALID');
  const bootstrap = op === 'bootstrap';
  if ((!bootstrap || payload !== undefined) && (!(payload instanceof Uint8Array) || payload.length > maxBytes)) {
    throw new ChaffError('INVALID');
  }
  if (bootstrap && payload?.length) throw new ChaffError('INVALID');
  if (!bootstrap && !session) await request('bootstrap', undefined, signal);
  try {
    // Preserve the Origin header on these relative POSTs under Referrer-Policy: no-referrer.
    const response = await fetch('/v1/' + op, {
      credentials: 'same-origin', cache: 'no-store', mode: 'cors', redirect: 'error', signal,
      ...(bootstrap ? {} : {
        method: 'POST', body: payload, headers: {
          'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-CSRF-Token': base64(session.csrf),
        },
      }),
    });
    const body = await boundedResponse(response);
    if (!response.ok) {
      const { code } = decode('Error', body);
      if (code === 'AUTH') session = undefined;
      throw new ChaffError(code);
    }
    const result = decode('P-' + op.replaceAll('/', '-'), body);
    if (result.csrf) session = result;
    if (op === 'logout' || ['auth/password', 'auth/passkey-add', 'auth/passkey-remove'].includes(op)) session = undefined;
    return body;
  } catch (error) {
    if (signal?.aborted) throw signal.reason;
    throw error instanceof ChaffError ? error : new ChaffError('UNAVAILABLE');
  }
}
