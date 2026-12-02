/** Error type used by the public Chaff interfaces. */
export class ChaffError extends Error {
  /** @param {string} code */
  constructor(code) {
    super(code);
    this.name = 'ChaffError';
    this.code = code;
  }
}

const knownCodes = new Set([
  'INVALID', 'AUTH', 'DENIED', 'ABSENT', 'CONFLICT', 'STALE', 'LOCKED', 'LIMIT',
  'BUSY', 'UNAVAILABLE', 'INTERNAL', 'VERIFY', 'VAULT_LOCKED',
]);

/** @param {Error} error @returns {{code:string,retryable:boolean}} */
export function toPublicError(error) {
  const code = error instanceof ChaffError && knownCodes.has(error.code) ? error.code : 'INTERNAL';
  return { code, retryable: code === 'BUSY' || code === 'UNAVAILABLE' };
}
