import { randomBytes } from 'node:crypto';
import { wrapRoot } from '../../src/client/crypto.js';
import { encode } from '../../src/shared/encoding.js';
import { hash, sign } from './service.js';

export function offer(convo, owner, peer, mode, ephemeralPk = new Uint8Array()) {
  const t = {
    resetId: randomBytes(32), conversationId: convo.conversationId, sourceEpoch: convo.epoch,
    destinationEpoch: convo.epoch + 1, sourceManifestDigest: convo.manifest, membershipRevision: convo.memberRev ?? 1,
    archiveId: randomBytes(32),
  };
  const value = { mode, t, issuer: owner.device.deviceId, peerAccount: peer.device.accountId,
    ephemeralPk, challenge: randomBytes(32), expiresMs: BigInt(Date.now() + 105_000) };
  return { t, offer: value, input: { offer: encode('Offer', value), sig: sign('Offer', value, owner) } };
}

export function deliverySet(t, mode, root, actor, recipients) {
  const targets = recipients.map(({ device }) => device).sort((a, b) => Buffer.compare(a.deviceId, b.deviceId));
  const deliveries = targets.map((device) => wrapRoot(root, {
    mode, recipientAccount: device.accountId, recipientDevice: device.deviceId,
    kemPk: device.kemPk, signerDevice: actor.device.deviceId,
  }, t, actor.keys.signSecret));
  return { deliveries, digest: hash(encode('DeliverySet', { hashes: deliveries.map(hash) })) };
}

export const submitReady = (t, manifest, envelopeSet, owner, admission, objectCount = 0n, byteCount = 0n, readyMac = new Uint8Array()) => {
  const claim = { t, manifest, envelopeSet, objectCount, byteCount, issuer: owner.device.deviceId, readyMac };
  const value = { claim, admissionDigest: hash(admission) };
  return { t, claim: encode('ReadyV2', value), sig: sign('ReadyV2', value, owner) };
};
