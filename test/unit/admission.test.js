import assert from 'node:assert/strict';
import test from 'node:test';
import { randomBytes } from 'node:crypto';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { verifyAdmission } from '../../src/shared/admission.js';
import { decode, encode } from '../../src/shared/encoding.js';

test('D18 rejects admission substitutions and accepts later publication after an on-time admission', () => {
  const { publicKey, secretKey } = ml_dsa87.keygen();
  const pin = { installationId: randomBytes(32), publicKey };
  const t = { conversationId: randomBytes(32), resetId: randomBytes(32), sourceEpoch: 1, destinationEpoch: 2,
    sourceManifestDigest: randomBytes(64), membershipRevision: 1, archiveId: randomBytes(32) };
  const lowAccount = randomBytes(32);
  const highAccount = randomBytes(32);
  const offer = { mode: 2, t, issuer: randomBytes(32), peerAccount: highAccount, ephemeralPk: randomBytes(1568),
    challenge: randomBytes(32), expiresMs: 120_001n };
  const offerDigest = sha3_512(encode('Offer', offer));
  const answer = encode('Answer', { offerHash: offerDigest, issuer: randomBytes(32), accept: 1,
    kemCt: randomBytes(1568), acceptMac: randomBytes(64) });
  const entry = { offer, answer };
  const admission = { t, installationId: pin.installationId, keyDigest: sha3_512(encode('OperatorPin', pin)),
    cohortId: randomBytes(32), generation: 1, mode: 2, sourceArchive: randomBytes(32), sourceRows: 1,
    previousProofDigest: randomBytes(64), offerDigest, answerDigest: sha3_512(answer), offeredMs: 1n, admittedMs: 120_000n,
    lowAccount, lowRevision: 1, lowHead: randomBytes(64), highAccount, highRevision: 1, highHead: randomBytes(64) };
  const stamp = (value) => ({ admission: value, sig: ml_dsa87.sign(encode('Admission', value), secretKey) });
  try {
    const signed = stamp(admission);
    const ready = { claim: { t, manifest: randomBytes(64), envelopeSet: randomBytes(64), objectCount: 1n, byteCount: 16_500n,
      issuer: offer.issuer, readyMac: randomBytes(64) }, admissionDigest: sha3_512(encode('SignedAdmission', signed)) };
    const receipt = decode('ReceiptV2', encode('ReceiptV2', { cohortId: admission.cohortId, ready, readySig: randomBytes(4627),
      selectedMs: 300_000n, admission: signed }));
    assert.equal(verifyAdmission(pin, receipt.admission, entry).admittedMs, 120_000n);
    assert.throws(() => verifyAdmission(pin, stamp({ ...admission, admittedMs: offer.expiresMs }), entry), { code: 'VERIFY' });
    assert.throws(() => verifyAdmission(pin, stamp({ ...admission, installationId: randomBytes(32) }), entry), { code: 'VERIFY' });
    assert.throws(() => verifyAdmission({ ...pin, publicKey: ml_dsa87.keygen().publicKey }, signed, entry), { code: 'VERIFY' });
    assert.throws(() => verifyAdmission(pin, signed, { ...entry, offer: { ...offer, challenge: randomBytes(32) } }), { code: 'VERIFY' });
    assert.throws(() => verifyAdmission(pin, signed, { ...entry, answer: signed.sig }), { code: 'VERIFY' });
    signed.sig[0] ^= 1;
    assert.throws(() => verifyAdmission(pin, signed, entry), { code: 'VERIFY' });
  } finally {
    secretKey.fill(0);
  }
});
