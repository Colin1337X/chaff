import { equalBytes } from '@noble/ciphers/utils.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { encode } from './encoding.js';
import { ChaffError } from './errors.js';

const minute = 60_000n;
const digest = (type, value) => sha3_512(encode(type, value));

export function verifyAdmission(pin, signed, entry) {
  try {
    const { admission, sig } = signed;
    const { offer, answer } = entry;
    const answerDigest = answer.length ? sha3_512(answer) : new Uint8Array(64);
    if (equalBytes(admission.installationId, pin.installationId)
      && equalBytes(admission.keyDigest, digest('OperatorPin', pin))
      && admission.mode === offer.mode
      && equalBytes(encode('Transition', admission.t), encode('Transition', offer.t))
      && equalBytes(admission.offerDigest, digest('Offer', offer))
      && equalBytes(admission.answerDigest, answerDigest)
      && (offer.mode === 2 ? answer.length > 0 : !answer.length && admission.offeredMs === admission.admittedMs)
      && admission.offeredMs > 0n && admission.offeredMs <= admission.admittedMs
      && admission.admittedMs < offer.expiresMs && offer.expiresMs <= admission.offeredMs + 2n * minute
      && ml_dsa87.verify(sig, encode('Admission', admission), pin.publicKey)) return admission;
  } catch {
    // Every malformed or unauthenticated stamp has the same public result.
  }
  throw new ChaffError('VERIFY');
}
