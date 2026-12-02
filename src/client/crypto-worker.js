import { equalBytes } from '@noble/ciphers/utils.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { decode, encode } from '../shared/encoding.js';
import { verifyAdmission } from '../shared/admission.js';
import { ChaffError, toPublicError } from '../shared/errors.js';
import { confirm, deriveNormalRoot, generateDeviceKeys, open, seal, signRecord, unwrapRoot, verifyRecord, wrapRoot } from './crypto.js';
import { verifyMembership } from './identity.js';
import { migrate } from './migration.js';
import { createVault, lockVault, unlockVault } from './vault.js';

const empty = new Uint8Array();
const pinText = typeof __CHAFF_ADMISSION_PIN__ === 'string' ? __CHAFF_ADMISSION_PIN__ : '';
const operatorPin = pinText ? decode('OperatorPin',
  Uint8Array.from(atob(pinText.replaceAll('-', '+').replaceAll('_', '/')), (ch) => ch.charCodeAt(0))) : undefined;
const maxBytes = 384 * 1024;
const hex = (value) => Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('');
const sorted = (devices) => devices.sort((a, b) => {
  const x = hex(a.deviceId);
  const y = hex(b.deviceId);
  return x < y ? -1 : Number(x > y);
});
const matches = (name, a, b) => equalBytes(encode(name, a), encode(name, b));
const operations = new Set([
  'UNLOCK', 'LOCK', 'SIGN', 'BIND', 'SEAL', 'OPEN', 'MIGRATE', 'WELCOME', 'RESET',
  'INIT', 'ENROLL', 'CHECK_CONTACT', 'INVITE',
]);
const network = new AbortController();
const queue = [];
let active;
let running = false;
let closed = false;
let suppressReplies = false;
let inactivity;

function check(condition, code = 'VERIFY') {
  if (!condition) throw new ChaffError(code);
}

function sign(s, type, value) {
  check(!closed && s === active, 'VAULT_LOCKED');
  return ml_dsa87.sign(encode(type, value), s.signSecret);
}

function verify(type, value, sig, pk) {
  try {
    check(ml_dsa87.verify(sig, encode(type, value), pk));
  } catch {
    throw new ChaffError('VERIFY');
  }
}

function base64(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

async function readResponse(response) {
  const length = response.headers.get('Content-Length');
  check(length === null || Number(length) <= maxBytes, 'LIMIT');
  check(response.body && response.headers.get('Content-Type') === 'application/octet-stream', 'UNAVAILABLE');
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      check(total <= maxBytes, 'LIMIT');
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let pos = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, pos);
    pos += chunk.length;
  }
  return bytes;
}

async function api(op, payload, csrf) {
  check(!closed, 'VAULT_LOCKED');
  try {
    // Keep the same Origin behavior as the page transport under the no-referrer policy.
    const response = await fetch('/v1/' + op, {
      credentials: 'same-origin', cache: 'no-store', redirect: 'error', mode: 'cors', signal: network.signal,
      ...(payload === undefined ? {} : {
        method: 'POST', body: payload,
        headers: { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-CSRF-Token': base64(csrf) },
      }),
    });
    const bytes = await readResponse(response);
    if (!response.ok) throw new ChaffError(toPublicError(new ChaffError(decode('Error', bytes).code)).code);
    return decode('P-' + op.replaceAll('/', '-'), bytes);
  } catch (error) {
    if (closed) throw new ChaffError('VAULT_LOCKED');
    throw error instanceof ChaffError ? error : new ChaffError('UNAVAILABLE');
  }
}

function unsigned(ctx, op, value) {
  return api(op, encode('Q-' + op.replaceAll('/', '-'), value), ctx.csrf);
}

function signed(s, ctx, op, value) {
  const command = {
    op, requestId: randomBytes(32), sessionId: ctx.sessionId, deviceId: s.device.deviceId,
    expiresMs: BigInt(Date.now() + 90_000), payload: encode('Q-' + op.replaceAll('/', '-'), value),
  };
  return api(op, encode('SignedCommand', { command, sig: sign(s, 'Command', command) }), ctx.csrf);
}

async function optionalRecord(s, name, id) {
  try {
    const bytes = await unlockVault(s.secret, undefined, { name, id });
    try { return decode(name, bytes); } finally { bytes.fill(0); }
  } catch (error) {
    if (error.code === 'ABSENT') return undefined;
    if (error.code === 'CONFLICT' || error.code === 'VERIFY') dispose();
    throw error;
  }
}

async function store(s, records) {
  check(!closed && s === active, 'VAULT_LOCKED');
  if (records.length === 0) return;
  try {
    await createVault(s.secret, null, records);
  } catch (error) {
    if (error.code === 'CONFLICT' || error.code === 'VAULT_LOCKED') dispose();
    throw error;
  } finally {
    for (const { bytes } of records) bytes?.fill(0);
  }
}

async function checkContact(s, { genesis, expectedDigest }) {
  const value = encode('Genesis', genesis);
  check(equalBytes(sha3_512(value), expectedDigest));
  const accountId = genesis.device.accountId;
  const saved = await optionalRecord(s, 'Pin', accountId);
  if (saved) {
    check(matches('Genesis', saved.genesis, genesis));
    return empty;
  }
  await store(s, [{ name: 'Pin', bytes: encode('Pin', { accountId, genesis, revision: 1, head: expectedDigest }) }]);
  return empty;
}

async function roster(s, ctx, accountId) {
  const pin = await optionalRecord(s, 'Pin', accountId);
  const genesis = pin?.genesis ?? (equalBytes(accountId, s.device.accountId) ? { device: s.device } : undefined);
  check(genesis);
  const pinned = encode('Genesis', genesis);
  let state;
  for (;;) {
    const page = await unsigned(ctx, 'roster', { accountId, afterRevision: state?.revision ?? 0 });
    check(equalBytes(page.genesis, pinned) && [0, 1].includes(page.more));
    check(!page.more || page.events.length === 8);
    const chain = encode('Chain', {
      genesis, sig: page.genesisSig, events: page.events.map((bytes) => decode('Event', bytes)),
    });
    state = verifyMembership(chain, pinned, state);
    if (!page.more) break;
  }
  if (pin) {
    const previous = state.history.get(pin.revision);
    check(previous && equalBytes(previous.head, pin.head));
  }
  return {
    ...state, pin: !pin || pin.revision < state.revision
      ? { name: 'Pin', bytes: encode('Pin', { accountId, genesis, revision: state.revision, head: state.head }) }
      : undefined,
  };
}

function devicesAt(roster, revision = roster.revision) {
  return [...roster.devices.values()].filter((device) => device.firstRev <= revision
    && (device.revokeRev === null || device.revokeRev > revision));
}

function findDevice(roster, deviceId, revision = roster.revision) {
  const device = devicesAt(roster, revision).find((candidate) => equalBytes(candidate.deviceId, deviceId));
  check(device);
  return device;
}

async function summaries(s, ctx) {
  return (await signed(s, ctx, 'conversations', {})).entries.map((bytes) => decode('Summary', bytes));
}

async function inviteRosters(s, ctx, invite) {
  const own = s.device.accountId;
  check(equalBytes(own, invite.fromAccount) || equalBytes(own, invite.toAccount));
  return Promise.all([roster(s, ctx, invite.fromAccount), roster(s, ctx, invite.toAccount)]);
}

function bootstrapTransition(invite) {
  return {
    resetId: invite.inviteId, conversationId: invite.conversationId, sourceEpoch: 0, destinationEpoch: 1,
    sourceManifestDigest: new Uint8Array(64), membershipRevision: 1, archiveId: invite.archiveId,
  };
}

function genesisArchive(invite) {
  const chain = sha3_512(encode('EmptyArchive', { conversationId: invite.conversationId, epoch: 1, archiveId: invite.archiveId }));
  const manifest = sha3_512(encode('ArchiveEnd', { chain, rows: 0n, objects: 0n, bytes: 0n }));
  return { chain, manifest };
}

function commitments(invite, accept, manifest, deliveryHashes) {
  return {
    inviteHash: sha3_512(encode('Invite', invite)), acceptHash: sha3_512(encode('AcceptInvite', accept)),
    manifest, envelopeSet: sha3_512(encode('DeliverySet', { hashes: deliveryHashes })),
  };
}

async function prepareMembership(s, ctx, member) {
  check(equalBytes(member.accountId, s.device.accountId) && equalBytes(member.approver, s.device.deviceId));
  const account = await roster(s, ctx, s.device.accountId);
  const approver = findDevice(account, s.device.deviceId);
  check(equalBytes(approver.signPk, s.device.signPk) && member.revision === account.revision + 1
    && equalBytes(account.head, member.previous));
  const known = account.devices.get(hex(member.device.deviceId));
  if (member.action === 1) {
    check(!known && devicesAt(account).length < 5 && ![...account.devices.values()].some((device) =>
      equalBytes(device.signPk, member.device.signPk) || equalBytes(device.kemPk, member.device.kemPk)));
    const pending = await unsigned(ctx, 'device/pending', {});
    const proposal = pending.entries.map((bytes) => decode('Pending', bytes))
      .find(({ enroll }) => equalBytes(sha3_512(encode('Enroll', enroll)), member.enrollDigest));
    check(proposal && matches('Device', proposal.enroll.device, member.device));
    verify('Enroll', proposal.enroll, proposal.sig, member.device.signPk);
  } else {
    check(known?.revokeRev === null && devicesAt(account).length > 1
      && matches('Device', member.device, {
        accountId: known.accountId, deviceId: known.deviceId, signPk: known.signPk, kemPk: known.kemPk,
      }));
  }
  const output = encode('Event', { member, sig: sign(s, 'Member', member) });
  await store(s, [account.pin].filter(Boolean));
  return output;
}

function checkLiveInvite(invite, from, to) {
  check(equalBytes(invite.fromHead, from.head) && equalBytes(invite.toHead, to.head));
  return findDevice(from, invite.issuer);
}

async function invite(s, ctx, action, payload) {
  if (action === 1) {
    const value = decode('Invite', payload);
    check(equalBytes(value.fromAccount, s.device.accountId) && equalBytes(value.issuer, s.device.deviceId));
    const [from, to] = await inviteRosters(s, ctx, value);
    const issuer = checkLiveInvite(value, from, to);
    check(equalBytes(issuer.signPk, s.device.signPk));
    const signature = sign(s, 'Invite', value);
    await store(s, [from.pin, to.pin].filter(Boolean));
    return signature;
  }
  if (action === 2) {
    const accept = decode('AcceptInvite', payload);
    check(equalBytes(accept.issuer, s.device.deviceId));
    const row = (await summaries(s, ctx)).find(({ invite }) => invite.length && equalBytes(
      sha3_512(encode('Invite', decode('SignedInvite', invite).invite)), accept.inviteHash,
    ));
    check(row);
    const { invite: value, sig } = decode('SignedInvite', row.invite);
    check(equalBytes(value.toAccount, s.device.accountId));
    const [from, to] = await inviteRosters(s, ctx, value);
    const issuer = checkLiveInvite(value, from, to);
    verify('Invite', value, sig, issuer.signPk);
    check(equalBytes(findDevice(to, accept.issuer).signPk, s.device.signPk));
    const signature = sign(s, 'AcceptInvite', accept);
    await store(s, [from.pin, to.pin].filter(Boolean));
    return signature;
  }
  const { invite: original, accept: response, memberRev } = decode('StartBootstrap', payload);
  const value = original.invite;
  const accept = response.acceptance;
  check(memberRev === 1 && equalBytes(value.fromAccount, s.device.accountId) && equalBytes(value.issuer, s.device.deviceId)
    && equalBytes(accept.inviteHash, sha3_512(encode('Invite', value))));
  const row = (await summaries(s, ctx)).find(({ conversationId }) => equalBytes(conversationId, value.conversationId));
  check(row && row.epoch === 0 && equalBytes(row.invite, encode('SignedInvite', original))
    && equalBytes(row.acceptance, encode('SignedAcceptance', response)));
  const [from, to] = await inviteRosters(s, ctx, value);
  const issuer = checkLiveInvite(value, from, to);
  check(equalBytes(issuer.signPk, s.device.signPk));
  verify('Invite', value, original.sig, issuer.signPk);
  verify('AcceptInvite', accept, response.sig, findDevice(to, accept.issuer).signPk);
  const t = bootstrapTransition(value);
  const { manifest } = genesisArchive(value);
  const previous = await optionalRecord(s, 'Job', t.resetId);
  if (previous) {
    try {
      check(matches('Transition', previous.t, t));
      const saved = decode('Q-invite-finish', previous.retryEnvelope);
      check(equalBytes(saved.conversationId, t.conversationId));
      verify('BootstrapCommit', commitments(value, accept, manifest, saved.deliveries.map((bytes) => sha3_512(bytes))),
        saved.commitSig, issuer.signPk);
      return previous.retryEnvelope;
    } finally {
      previous.root.fill(0);
    }
  }
  const root = randomBytes(32);
  try {
    const recipients = sorted([...devicesAt(from), ...devicesAt(to)]);
    const deliveries = recipients.map((device) => wrapRoot(root, {
      mode: 1, recipientAccount: device.accountId, recipientDevice: device.deviceId,
      kemPk: device.kemPk, signerDevice: s.device.deviceId,
    }, t, s.signSecret));
    const commit = commitments(value, accept, manifest, deliveries.map((bytes) => sha3_512(bytes)));
    const output = encode('Q-invite-finish', { conversationId: t.conversationId, deliveries, commitSig: sign(s, 'BootstrapCommit', commit) });
    await store(s, [from.pin, to.pin, {
      name: 'Job', bytes: encode('Job', { t, root, ephemeralSecret: empty, lastSeq: 0n, retryEnvelope: output }),
    }].filter(Boolean));
    return output;
  } finally {
    root.fill(0);
  }
}

function snapshotRevision(snapshot, roster, header) {
  const isFirst = equalBytes(snapshot.fromAccount, roster.accountId);
  check(isFirst || equalBytes(snapshot.toAccount, roster.accountId));
  const revision = isFirst ? snapshot.fromRevision : snapshot.toRevision;
  const head = isFirst ? snapshot.fromHead : snapshot.toHead;
  const verified = roster.history.get(revision);
  check(verified && equalBytes(verified.head, head) && (!header || equalBytes(header, head)));
  return revision;
}

async function bootstrapProof(s, ctx, summary, proof) {
  const { invite, inviteSig, accept, acceptSig, commitSig, manifest, envelopeSet } = decode('BootstrapReceipt', proof.receipt);
  check(!proof.entry.length && !proof.history.length && summary.epoch === 1 && summary.state === 1
    && equalBytes(summary.conversationId, invite.conversationId) && equalBytes(summary.archiveId, invite.archiveId));
  const [from, to] = await inviteRosters(s, ctx, invite);
  const snapshot = await signed(s, ctx, 'roster/snapshot', { conversationId: invite.conversationId, memberRev: 1 });
  const fromRev = snapshotRevision(snapshot, from, invite.fromHead);
  const toRev = snapshotRevision(snapshot, to, invite.toHead);
  const signer = findDevice(from, invite.issuer, fromRev);
  const accepter = findDevice(to, accept.issuer, toRev);
  const recipients = sorted([...devicesAt(from, fromRev), ...devicesAt(to, toRev)]);
  const archive = genesisArchive(invite);
  check(recipients.length === proof.deliveryHashes.length && equalBytes(archive.manifest, manifest));
  const commit = commitments(invite, accept, manifest, proof.deliveryHashes);
  check(equalBytes(commit.inviteHash, accept.inviteHash) && equalBytes(commit.envelopeSet, envelopeSet));
  verify('Invite', invite, inviteSig, signer.signPk);
  verify('AcceptInvite', accept, acceptSig, accepter.signPk);
  verify('BootstrapCommit', commit, commitSig, signer.signPk);
  const ownsFrom = equalBytes(from.accountId, s.device.accountId);
  const own = ownsFrom ? from : to;
  const peer = ownsFrom ? to : from;
  check(equalBytes(summary.peerId, peer.accountId) && equalBytes(findDevice(own, s.device.deviceId).signPk, s.device.signPk));
  return { invite, signer, recipients, archive, own, peer, ownInitialRev: ownsFrom ? fromRev : toRev,
    pins: [from.pin, to.pin].filter(Boolean) };
}

function cursorManifest(cursor) {
  return sha3_512(encode('ArchiveEnd', { chain: cursor.chain, rows: cursor.seq, objects: cursor.objects, bytes: cursor.bytes }));
}

async function rotatedPublication(s, ctx, proof, prior, parties, previousCursor) {
  const receipt = decode('ReceiptV2', proof.receipt);
  const entry = decode('Entry', proof.entry);
  const admission = verifyAdmission(operatorPin, receipt.admission, entry);
  const { claim, admissionDigest } = receipt.ready;
  const { t } = claim;
  check(entry.state === 4 && matches('Transition', t, admission.t) && t.sourceEpoch === prior.epoch
    && equalBytes(t.conversationId, prior.conversationId) && equalBytes(admission.sourceArchive, prior.archiveId)
    && equalBytes(admission.previousProofDigest, prior.proofDigest) && admission.generation > prior.generation
    && t.membershipRevision >= prior.memberRev && equalBytes(receipt.cohortId, admission.cohortId)
    && equalBytes(admissionDigest, sha3_512(encode('SignedAdmission', receipt.admission)))
    && receipt.selectedMs >= admission.admittedMs);
  if (previousCursor?.epoch === prior.epoch) {
    check(equalBytes(previousCursor.archiveId, admission.sourceArchive) && previousCursor.seq <= BigInt(admission.sourceRows));
    if (previousCursor.seq === BigInt(admission.sourceRows)) {
      check(equalBytes(cursorManifest(previousCursor), t.sourceManifestDigest));
    }
  }
  const { own, peer } = parties;
  const snapshot = await signed(s, ctx, 'roster/snapshot', { conversationId: t.conversationId, memberRev: t.membershipRevision });
  check(equalBytes(snapshot.fromAccount, admission.lowAccount) && snapshot.fromRevision === admission.lowRevision
    && equalBytes(snapshot.fromHead, admission.lowHead) && equalBytes(snapshot.toAccount, admission.highAccount)
    && snapshot.toRevision === admission.highRevision && equalBytes(snapshot.toHead, admission.highHead));
  const ownRevision = snapshotRevision(snapshot, own);
  const peerRevision = snapshotRevision(snapshot, peer);
  const ownDevices = devicesAt(own, ownRevision);
  const peerDevices = devicesAt(peer, peerRevision);
  const signer = [...ownDevices, ...peerDevices].find(({ deviceId }) => equalBytes(deviceId, entry.offer.issuer));
  check(signer && equalBytes(claim.issuer, entry.offer.issuer)
    && equalBytes(entry.offer.peerAccount, equalBytes(signer.accountId, own.accountId) ? peer.accountId : own.accountId)
    && claim.readyMac.length === (entry.offer.mode === 2 ? 64 : 0));
  verify('Offer', entry.offer, entry.offerSig, signer.signPk);
  verify('ReadyV2', receipt.ready, receipt.readySig, signer.signPk);
  let transcript;
  let answer;
  if (entry.offer.mode === 2) {
    answer = decode('Answer', entry.answer);
    const opposite = equalBytes(signer.accountId, own.accountId) ? peerDevices : ownDevices;
    const responder = opposite.find(({ deviceId }) => equalBytes(deviceId, answer.issuer));
    check(responder && answer.accept === 1 && equalBytes(answer.offerHash, admission.offerDigest));
    verify('Answer', answer, entry.answerSig, responder.signPk);
    transcript = encode('Transcript', { offer: entry.offer, answerDevice: answer.issuer, kemCt: answer.kemCt });
  }
  const recipients = sorted([...ownDevices, ...peerDevices]);
  check(recipients.length === proof.deliveryHashes.length
    && equalBytes(sha3_512(encode('DeliverySet', { hashes: proof.deliveryHashes })), claim.envelopeSet));
  const archive = { chain: sha3_512(encode('EmptyArchive', {
    conversationId: t.conversationId, epoch: t.destinationEpoch, archiveId: t.archiveId,
  })), manifest: claim.manifest };
  return { t, signer, own, ownInitialRev: ownRevision, recipients, archive, entry, claim, transcript, answer,
    sourceRows: admission.sourceRows, pins: parties.pins,
    anchor: { conversationId: t.conversationId, archiveId: t.archiveId, epoch: t.destinationEpoch,
      generation: admission.generation, memberRev: t.membershipRevision, proofDigest: sha3_512(encode('Proof', proof)) } };
}

async function publicationProof(s, ctx, summary, proof) {
  if (summary.epoch === 1) return bootstrapProof(s, ctx, summary, proof);
  check(operatorPin, 'UNAVAILABLE');
  let parties;
  let prior;
  let verified;
  const local = await optionalRecord(s, 'EpochAnchor', summary.conversationId);
  const cursor = await optionalRecord(s, 'Cursor', summary.conversationId);
  check(!local || (local.epoch <= summary.epoch && cursor && local.epoch === cursor.epoch));
  let afterEpoch = 0;
  for (;;) {
    const page = await signed(s, ctx, 'reset/lineage', { conversationId: summary.conversationId, afterEpoch });
    check(page.proofs.length > 0);
    for (const raw of page.proofs) {
      const next = decode('Proof', raw);
      if (!prior) {
        const { invite } = decode('BootstrapReceipt', next.receipt);
        parties = await bootstrapProof(s, ctx, { ...summary, epoch: 1, archiveId: invite.archiveId }, next);
        prior = { conversationId: summary.conversationId, archiveId: invite.archiveId, epoch: 1, generation: 0,
          memberRev: 1, proofDigest: sha3_512(raw) };
      } else {
        verified = await rotatedPublication(s, ctx, next, prior, parties, cursor);
        prior = verified.anchor;
      }
      check(prior.epoch <= summary.epoch);
      if (local?.epoch === prior.epoch) check(matches('EpochAnchor', prior, local));
      if (prior.epoch === summary.epoch) {
        check(verified && equalBytes(raw, encode('Proof', proof)) && equalBytes(prior.archiveId, summary.archiveId)
          && prior.memberRev <= summary.membershipRevision && !page.more && raw === page.proofs.at(-1));
        const counts = await verifyManifest(s, ctx, summary, verified.archive, verified.archive.manifest);
        check(counts.rows === BigInt(verified.sourceRows) && counts.objects === verified.claim.objectCount
          && counts.bytes === verified.claim.byteCount);
        check(equalBytes(findDevice(verified.own, s.device.deviceId).signPk, s.device.signPk));
        return verified;
      }
    }
    check(page.more === 1 && prior.epoch > afterEpoch);
    afterEpoch = prior.epoch;
  }
}

async function activeSummary(s, ctx, t) {
  const row = (await summaries(s, ctx)).find(({ conversationId }) => equalBytes(conversationId, t.conversationId));
  check(row && row.epoch === t.destinationEpoch && equalBytes(row.archiveId, t.archiveId));
  check(row.state === 1, 'LOCKED');
  return row;
}

async function deliveryTarget(s, ctx, summary, verified, target) {
  const { own, archive, ownInitialRev } = verified;
  const { t, signerDevice, recipientDevice } = target;
  check(target.mode === 4 && equalBytes(own.accountId, target.recipientAccount) && !equalBytes(signerDevice, recipientDevice)
    && t.sourceEpoch === summary.epoch && t.membershipRevision <= summary.membershipRevision);
  await verifyManifest(s, ctx, summary, archive, t.sourceManifestDigest);
  const snapshot = await signed(s, ctx, 'roster/snapshot', { conversationId: t.conversationId, memberRev: t.membershipRevision });
  const revision = snapshotRevision(snapshot, own);
  const issuer = findDevice(own, signerDevice, revision);
  const recipient = findDevice(own, recipientDevice, revision);
  check(issuer.revokeRev === null && recipient.revokeRev === null && recipient.firstRev > ownInitialRev
    && own.history.get(recipient.firstRev)?.event?.member.action === 1
    && equalBytes(sha3_512(recipient.kemPk), target.kemPkHash));
  return { issuer, recipient };
}

async function wrapWelcome(s, ctx, request) {
  const { t, target, kemPk } = request;
  check(matches('Transition', t, target.t) && equalBytes(target.signerDevice, s.device.deviceId));
  const summary = await activeSummary(s, ctx, t);
  check(summary.membershipRevision === t.membershipRevision, 'STALE');
  const { status } = await signed(s, ctx, 'reset/status', { conversationId: t.conversationId });
  check(status.state === 1 && status.epoch === t.sourceEpoch && status.memberRev === t.membershipRevision
    && equalBytes(status.archiveId, t.archiveId) && equalBytes(status.manifest, t.sourceManifestDigest), 'STALE');
  const committed = await signed(s, ctx, 'keys', { conversationId: t.conversationId, epoch: t.destinationEpoch });
  const proof = await publicationProof(s, ctx, summary, decode('Proof', committed.receipt));
  const { recipient } = await deliveryTarget(s, ctx, summary, proof, target);
  check(equalBytes(kemPk, recipient.kemPk));
  const saved = await optionalRecord(s, 'LocalRoot', t.conversationId);
  check(saved, 'VAULT_LOCKED');
  try {
    check(saved.epoch === t.destinationEpoch && equalBytes(saved.archiveId, t.archiveId));
    const previous = await optionalRecord(s, 'Job', t.resetId);
    if (previous) {
      try {
        const delivery = decode('Delivery', previous.retryEnvelope);
        check(matches('Transition', previous.t, t) && equalBytes(previous.root, saved.root)
          && matches('Target', target, delivery.wrapped.aad.target));
        verify('Wrapped', delivery.wrapped, delivery.sig, s.device.signPk);
        return previous.retryEnvelope;
      } finally {
        previous.root.fill(0);
      }
    }
    const output = wrapRoot(saved.root, {
      mode: 4, recipientAccount: target.recipientAccount, recipientDevice: target.recipientDevice, kemPk,
      signerDevice: s.device.deviceId,
    }, t, s.signSecret);
    await store(s, [...proof.pins, { name: 'Job', bytes: encode('Job', {
      t, root: saved.root, ephemeralSecret: empty, lastSeq: 0n, retryEnvelope: output,
    }) }]);
    return output;
  } finally {
    saved.root.fill(0);
  }
}

async function installRoot(s, ctx, { delivery, proof }) {
  const { target } = delivery.wrapped.aad;
  const { t } = target;
  check(equalBytes(target.recipientAccount, s.device.accountId) && equalBytes(target.recipientDevice, s.device.deviceId)
    && equalBytes(target.kemPkHash, sha3_512(s.device.kemPk)));
  const summary = await activeSummary(s, ctx, t);
  const committed = await signed(s, ctx, 'keys', { conversationId: t.conversationId, epoch: t.destinationEpoch });
  const bytes = encode('Delivery', delivery);
  check(equalBytes(committed.delivery, bytes) && equalBytes(committed.receipt, encode('Proof', proof)));
  const verified = await publicationProof(s, ctx, summary, proof);
  let issuer;
  if (target.mode === 1) {
    check(matches('Transition', t, bootstrapTransition(verified.invite)) && equalBytes(target.signerDevice, verified.signer.deviceId));
    const index = verified.recipients.findIndex((device) => equalBytes(device.deviceId, target.recipientDevice));
    check(index >= 0 && equalBytes(proof.deliveryHashes[index], sha3_512(bytes)));
    issuer = verified.signer;
  } else if (target.mode === 4) {
    ({ issuer } = await deliveryTarget(s, ctx, summary, verified, target));
  } else {
    check(verified.entry && target.mode === verified.entry.offer.mode && matches('Transition', t, verified.t)
      && equalBytes(target.signerDevice, verified.signer.deviceId));
    const index = verified.recipients.findIndex(({ deviceId }) => equalBytes(deviceId, target.recipientDevice));
    check(index >= 0 && equalBytes(proof.deliveryHashes[index], sha3_512(bytes)));
    issuer = verified.signer;
  }
  const root = unwrapRoot(bytes, s.kemSecret, issuer.signPk, t);
  try {
    const records = verified.pins;
    const old = await optionalRecord(s, 'LocalRoot', t.conversationId);
    if (old) {
      try {
        check(old.epoch <= t.destinationEpoch);
        if (old.epoch === t.destinationEpoch) check(equalBytes(old.archiveId, t.archiveId) && equalBytes(old.root, root));
      } finally {
        old.root.fill(0);
      }
    }
    if (verified.transcript) {
      const transcript = verified.transcript;
      const data = new Uint8Array(128);
      data.set(verified.claim.manifest);
      data.set(verified.claim.envelopeSet, 64);
      check(equalBytes(confirm(root, transcript, confirmInput('accept', transcript)), verified.answer.acceptMac)
        && equalBytes(confirm(root, transcript, confirmInput('ready', transcript, data)), verified.claim.readyMac));
    }
    if (verified.anchor) {
      await optionalRecord(s, 'EpochAnchor', t.conversationId);
      records.push({ name: 'EpochAnchor', bytes: encode('EpochAnchor', verified.anchor) });
      const job = await optionalRecord(s, 'Job', verified.t.resetId);
      if (job) {
        try {
          check(matches('Transition', job.t, verified.t) && equalBytes(job.root, root));
          records.push({ name: 'Job', remove: verified.t.resetId });
        } finally {
          job.root.fill(0);
        }
      }
      const pending = await optionalRecord(s, 'PendingOffer', verified.t.resetId);
      if (pending) {
        pending.ephemeralSecret.fill(0);
        records.push({ name: 'PendingOffer', remove: verified.t.resetId });
      }
    }
    if (!old || old.epoch < t.destinationEpoch) {
      records.push({ name: 'LocalRoot', bytes: encode('LocalRoot', {
        conversationId: t.conversationId, epoch: t.destinationEpoch, archiveId: t.archiveId, root,
      }) });
    }
    const cursor = { conversationId: t.conversationId, epoch: t.destinationEpoch, archiveId: t.archiveId,
      seq: 0n, chain: verified.archive.chain, objects: 0n, bytes: 0n };
    const oldCursor = await optionalRecord(s, 'Cursor', t.conversationId);
    check(!oldCursor || oldCursor.epoch <= cursor.epoch);
    if (!oldCursor || oldCursor.epoch < cursor.epoch) records.push({ name: 'Cursor', bytes: encode('Cursor', cursor) });
    else {
      check(equalBytes(oldCursor.archiveId, cursor.archiveId));
      await verifyManifest(s, ctx, summary, verified.archive, cursorManifest(oldCursor));
    }
    const latest = await signed(s, ctx, 'keys', { conversationId: t.conversationId, epoch: t.destinationEpoch });
    check(equalBytes(committed.receipt, latest.receipt) && equalBytes(committed.delivery, latest.delivery), 'STALE');
    await store(s, records);
    if (verified.anchor) {
      const adoption = encode('Adopt', { t: verified.t, manifest: verified.claim.manifest, deviceId: s.device.deviceId });
      const transcript = verified.transcript ?? encode('Transition', verified.t);
      await signed(s, ctx, 'reset/adopt', { adoption, mac: confirm(root, transcript, confirmInput('adopt', transcript, adoption)) });
    }
    return empty;
  } finally {
    root.fill(0);
  }
}

function slotId(context) {
  return sha3_512(encode('Context', context)).slice(0, 32);
}

function cellRecord(bytes) {
  const length = new DataView(bytes.buffer, bytes.byteOffset, bytes.length).getUint32(0);
  return decode('Signed', bytes.subarray(4, 4 + length));
}

function padded(record) {
  const encoded = encode('Signed', record);
  const cell = new Uint8Array(16384);
  try {
    check(encoded.length + 4 <= cell.length, 'LIMIT');
    new DataView(cell.buffer).setUint32(0, encoded.length);
    cell.set(encoded, 4);
    return cell;
  } finally {
    encoded.fill(0);
  }
}

async function messageScope(s, ctx, context) {
  const summary = await activeSummary(s, ctx, { ...context, destinationEpoch: context.epoch });
  const root = await optionalRecord(s, 'LocalRoot', context.conversationId);
  check(root, 'VAULT_LOCKED');
  if (!equalBytes(root.archiveId, context.archiveId) || root.epoch !== context.epoch) {
    root.root.fill(0);
    throw new ChaffError('STALE');
  }
  return { summary, root: root.root };
}

async function sealMessage(s, ctx, { context, input }) {
  check(equalBytes(context.senderDeviceId, s.device.deviceId));
  const { root } = await messageScope(s, ctx, context);
  try {
    const id = slotId(context);
    const saved = await optionalRecord(s, 'Envelope', id);
    if (saved) {
      const plaintext = open(root, saved);
      try {
        check(context.purpose === 1 ? equalBytes(encode('Body', cellRecord(plaintext).body), input) : equalBytes(plaintext, input), 'CONFLICT');
        return encode('Envelope', saved);
      } finally {
        plaintext.fill(0);
      }
    }
    const status = await signed(s, ctx, 'append/status', { conversationId: context.conversationId,
      epoch: context.epoch, messageId: context.messageId });
    check(status.present === 0, 'CONFLICT');
    let cell;
    try {
      if (context.purpose === 1) {
        const body = decode('Body', input);
        check(equalBytes(body.authorAccountId, s.device.accountId) && equalBytes(body.authorDeviceId, s.device.deviceId));
        cell = padded(signRecord(body, s.signSecret));
      }
      const bytes = encode('Envelope', seal(root, context, cell ?? input));
      await store(s, [{ name: 'Envelope', bytes: bytes.slice() }]);
      return bytes;
    } finally {
      cell?.fill(0);
    }
  } finally {
    root.fill(0);
    input.fill(0);
  }
}

function verifySlot(envelope, ref, summary, row) {
  const { context } = envelope;
  const bytes = encode('Envelope', envelope);
  check(bytes.length === ref.length && equalBytes(sha3_512(bytes), ref.hash));
  check(equalBytes(context.conversationId, summary.conversationId) && equalBytes(context.archiveId, summary.archiveId)
    && context.epoch === summary.epoch && equalBytes(context.messageId, row.messageId)
    && (summary.epoch !== 1 || equalBytes(context.senderDeviceId, row.originalDevice))
    && equalBytes(context.objectId, ref.objectId) && context.purpose === ref.purpose
    && context.chunkIndex === ref.chunkIndex && context.chunkCount === ref.chunkCount);
}

async function fetchSlot(s, ctx, summary, row, ref) {
  const scope = { conversationId: summary.conversationId, archiveId: summary.archiveId,
    epoch: summary.epoch, resetId: new Uint8Array(32), target: 0 };
  const { object } = await signed(s, ctx, 'get', { scope, hash: ref.hash });
  verifySlot(object, ref, summary, row);
  return object;
}

async function verifyManifest(s, ctx, summary, genesis, wanted) {
  let chain = genesis.chain;
  let sequence = 0n;
  let objects = 0n;
  let length = 0n;
  for (;;) {
    const head = sha3_512(encode('ArchiveEnd', { chain, rows: sequence, objects, bytes: length }));
    if (equalBytes(wanted, head)) return { rows: sequence, objects, bytes: length };
    const page = await signed(s, ctx, 'list', { conversationId: summary.conversationId, epoch: summary.epoch, after: sequence });
    check(page.rows.length > 0);
    for (const row of page.rows) {
      check(row.seq === sequence + 1n && row.seq <= 8192n);
      sequence = row.seq;
      objects += BigInt(row.refs.length);
      length += row.refs.reduce((sum, ref) => sum + BigInt(ref.length), 0n);
      chain = sha3_512(encode('ArchiveStep', { prior: chain, row }));
      const head = sha3_512(encode('ArchiveEnd', { chain, rows: sequence, objects, bytes: length }));
      if (equalBytes(wanted, head)) return { rows: sequence, objects, bytes: length };
    }
    check(page.more === 1);
  }
}

async function verifyAuthor(s, ctx, summary, row, record) {
  const { body } = record;
  check(equalBytes(body.messageId, row.messageId) && equalBytes(body.conversationId, summary.conversationId)
    && equalBytes(body.authorAccountId, row.originalAccount) && equalBytes(body.authorDeviceId, row.originalDevice)
    && (equalBytes(row.originalAccount, s.device.accountId) || equalBytes(row.originalAccount, summary.peerId)));
  const account = await roster(s, ctx, row.originalAccount);
  const snapshot = await signed(s, ctx, 'roster/snapshot', { conversationId: summary.conversationId, memberRev: row.originalRevision });
  const author = findDevice(account, row.originalDevice, snapshotRevision(snapshot, account));
  check(verifyRecord(record, author.signPk));
  return account.pin;
}

async function verifyAttachment(s, ctx, summary, row, root, attachment) {
  check(row.refs.length === (attachment?.chunkCount ?? 0) + 1);
  if (!attachment) return;
  const identifier = hex(sha3_512(encode('Row', row))) + ':' + hex(summary.archiveId);
  if (s.verifiedAttachments.has(identifier)) return;
  const digest = sha3_512.create();
  let total = 0n;
  try {
    for (let index = 0; index < attachment.chunkCount; index++) {
      const ref = row.refs[index + 1];
      check(equalBytes(ref.objectId, attachment.attachmentId));
      const object = await fetchSlot(s, ctx, summary, row, ref);
      const bytes = open(root, object);
      try {
        total += BigInt(bytes.length);
        digest.update(bytes);
      } finally {
        bytes.fill(0);
      }
    }
    check(total === attachment.length && equalBytes(digest.digest(), attachment.digest));
    if (s.verifiedAttachments.size === 8) s.verifiedAttachments.delete(s.verifiedAttachments.keys().next().value);
    s.verifiedAttachments.add(identifier);
  } finally {
    digest.destroy();
  }
}

async function advanceCursor(s, summary, row, records) {
  const id = summary.conversationId;
  const current = await optionalRecord(s, 'Cursor', id);
  check(current && current.epoch === summary.epoch && equalBytes(current.archiveId, summary.archiveId));
  if (row.seq === current.seq + 1n) {
    records.push({ name: 'Cursor', bytes: encode('Cursor', {
      ...current, seq: row.seq, chain: sha3_512(encode('ArchiveStep', { prior: current.chain, row })),
      objects: current.objects + BigInt(row.refs.length), bytes: current.bytes + row.refs.reduce((sum, ref) => sum + BigInt(ref.length), 0n),
    }) });
  }
}

async function openMessage(s, ctx, { envelope, row }) {
  const { context } = envelope;
  const { root, summary } = await messageScope(s, ctx, context);
  try {
    const admitted = await signed(s, ctx, 'list', { conversationId: summary.conversationId, epoch: summary.epoch, after: row.seq - 1n });
    check(admitted.rows[0] && matches('Row', admitted.rows[0], row));
    const ref = row.refs[context.purpose === 1 ? 0 : context.chunkIndex + 1];
    check(ref);
    verifySlot(envelope, ref, summary, row);
    const cell = context.purpose === 1 ? envelope : await fetchSlot(s, ctx, summary, row, row.refs[0]);
    const plaintext = open(root, cell);
    let record;
    try { record = cellRecord(plaintext); } finally { plaintext.fill(0); }
    const pin = await verifyAuthor(s, ctx, summary, row, record);
    const { body } = record;
    const attachment = body.attachments[0];
    await verifyAttachment(s, ctx, summary, row, root, attachment);
    const records = pin ? [pin] : [];
    if (context.purpose === 1) await advanceCursor(s, summary, row, records);
    await store(s, records);
    const chunk = context.purpose === 2 ? open(root, envelope) : empty;
    try {
      return encode('Opened', {
        kind: body.kind, text: context.purpose === 1 ? body.text : '',
        attachment: context.purpose === 1 && attachment ? encode('Attachment', attachment) : empty, chunk,
      });
    } finally {
      chunk.fill(0);
    }
  } finally {
    root.fill(0);
  }
}

async function forgetCommitted(s, ctx, query) {
  const status = await signed(s, ctx, 'append/status', query);
  if (status.present !== 1) return;
  const { rows } = await signed(s, ctx, 'list', { conversationId: query.conversationId, epoch: query.epoch, after: status.seq - 1n });
  const row = rows[0];
  check(row && equalBytes(row.messageId, query.messageId) && equalBytes(row.originalDevice, s.device.deviceId));
  const summary = (await summaries(s, ctx)).find(({ conversationId }) => equalBytes(conversationId, query.conversationId));
  check(summary && summary.state === 1 && summary.epoch === query.epoch);
  const records = [];
  for (const ref of row.refs) {
    const id = slotId({
      conversationId: query.conversationId, epoch: query.epoch, archiveId: summary.archiveId,
      senderDeviceId: s.device.deviceId, messageId: query.messageId, objectId: ref.objectId,
      chunkIndex: ref.chunkIndex, chunkCount: ref.chunkCount, purpose: ref.purpose,
    });
    const saved = await optionalRecord(s, 'Envelope', id);
    if (saved) {
      verifySlot(saved, ref, summary, row);
      records.push({ name: 'Envelope', remove: id });
    }
    if (records.length === 8) await store(s, records.splice(0));
  }
  await store(s, records);
}

function checkTransition(status, t) {
  check(status.epoch === t.sourceEpoch && t.destinationEpoch === status.epoch + 1
    && equalBytes(status.manifest, t.sourceManifestDigest) && status.memberRev === t.membershipRevision
    && !equalBytes(status.archiveId, t.archiveId), 'STALE');
}

async function resetParties(s, ctx, t) {
  const summary = (await summaries(s, ctx)).find((row) => equalBytes(row.conversationId, t.conversationId));
  check(summary);
  const [own, peer] = await Promise.all([roster(s, ctx, s.device.accountId), roster(s, ctx, summary.peerId)]);
  const snapshot = await signed(s, ctx, 'roster/snapshot', { conversationId: t.conversationId, memberRev: t.membershipRevision });
  check(snapshotRevision(snapshot, own) === own.revision && snapshotRevision(snapshot, peer) === peer.revision, 'STALE');
  check(equalBytes(findDevice(own, s.device.deviceId).signPk, s.device.signPk));
  return { own, peer };
}

function confirmInput(label, transcript, data = empty) {
  return encode('ConfirmInput', { label, transcriptHash: sha3_512(transcript), data });
}

async function startReset(s, ctx, action, payload) {
  check(operatorPin, 'UNAVAILABLE');
  const { t, peerAccount, expiresMs } = decode('Start', payload);
  const { status } = await signed(s, ctx, 'reset/status', { conversationId: t.conversationId });
  checkTransition(status, t);
  if (action === 1) check(status.state === 1 || status.state === 4, 'LOCKED');
  const source = await optionalRecord(s, 'LocalRoot', t.conversationId);
  try {
    check(source && source.epoch === status.epoch && equalBytes(source.archiveId, status.archiveId), 'VAULT_LOCKED');
  } finally {
    source?.root.fill(0);
  }
  const { own, peer } = await resetParties(s, ctx, t);
  check(equalBytes(peerAccount, peer.accountId));
  const cached = await optionalRecord(s, 'Q-reset-request', t.resetId);
  const mode = action === 1 ? 2 : 3;
  if (cached) {
    const offer = decode('Offer', cached.offer);
    check(matches('Transition', offer.t, t) && offer.mode === mode && offer.expiresMs === expiresMs
      && equalBytes(offer.peerAccount, peerAccount), 'CONFLICT');
    return encode('Q-reset-request', cached);
  }
  const ephemeral = mode === 2 ? ml_kem1024.keygen() : undefined;
  try {
    const offer = { mode, t, issuer: s.device.deviceId, peerAccount,
      ephemeralPk: ephemeral?.publicKey ?? empty, challenge: randomBytes(32), expiresMs };
    const output = encode('Q-reset-request', { offer: encode('Offer', offer), sig: sign(s, 'Offer', offer) });
    const records = [own.pin, peer.pin, { name: 'Q-reset-request', bytes: output.slice() }].filter(Boolean);
    if (ephemeral) {
      await optionalRecord(s, 'PendingOffer', t.resetId);
      records.push({ name: 'PendingOffer', bytes: encode('PendingOffer', { t, ephemeralSecret: ephemeral.secretKey, offer }) });
    }
    await store(s, records);
    return output;
  } finally {
    ephemeral?.secretKey.fill(0);
  }
}

async function answerReset(s, ctx, payload) {
  check(operatorPin, 'UNAVAILABLE');
  const { offer, sig, accept } = decode('Respond', payload);
  const t = offer.t;
  const { status } = await signed(s, ctx, 'reset/status', { conversationId: t.conversationId });
  checkTransition(status, t);
  check(offer.mode === 2 && (status.state === 1 || status.state === 4) && equalBytes(offer.peerAccount, s.device.accountId)
    && status.entries.some((entry) => entry.state === 1 && matches('Offer', entry.offer, offer) && equalBytes(entry.offerSig, sig)));
  const { own, peer } = await resetParties(s, ctx, t);
  verify('Offer', offer, sig, findDevice(peer, offer.issuer).signPk);
  const offerHash = sha3_512(encode('Offer', offer));
  const cached = await optionalRecord(s, 'Q-reset-accept', offerHash.slice(0, 32));
  if (cached) {
    const answer = decode('Answer', cached.accept);
    check(answer.accept === accept && equalBytes(answer.offerHash, offerHash), 'CONFLICT');
    return encode('Q-reset-accept', cached);
  }
  const answer = { offerHash, issuer: s.device.deviceId, accept, kemCt: empty, acceptMac: empty };
  let root;
  try {
    if (accept) {
      const { cipherText, sharedSecret } = ml_kem1024.encapsulate(offer.ephemeralPk);
      const transcript = encode('Transcript', { offer, answerDevice: answer.issuer, kemCt: cipherText });
      try { root = deriveNormalRoot(sharedSecret, transcript); } finally { sharedSecret.fill(0); }
      answer.kemCt = cipherText;
      answer.acceptMac = confirm(root, transcript, confirmInput('accept', transcript));
    }
    const output = encode('Q-reset-accept', { accept: encode('Answer', answer), sig: sign(s, 'Answer', answer) });
    const records = [own.pin, peer.pin, { name: 'Q-reset-accept', bytes: output.slice() }].filter(Boolean);
    if (root) {
      check(!await optionalRecord(s, 'Job', t.resetId), 'CONFLICT');
      records.push({ name: 'Job', bytes: encode('Job', { t, root, ephemeralSecret: empty, lastSeq: 0n, retryEnvelope: output }) });
    }
    await store(s, records);
    return output;
  } finally {
    root?.fill(0);
  }
}

async function candidateRoot(s, entry, peer) {
  if (entry.offer.mode === 3) return { root: randomBytes(32), transcript: empty };
  const t = entry.offer.t;
  const saved = await optionalRecord(s, 'PendingOffer', t.resetId);
  check(saved && matches('Offer', saved.offer, entry.offer), 'VAULT_LOCKED');
  const answer = decode('Answer', entry.answer);
  check(answer.accept === 1 && equalBytes(answer.offerHash, sha3_512(encode('Offer', entry.offer))));
  verify('Answer', answer, entry.answerSig, findDevice(peer, answer.issuer).signPk);
  const transcript = encode('Transcript', { offer: entry.offer, answerDevice: answer.issuer, kemCt: answer.kemCt });
  try {
    const shared = ml_kem1024.decapsulate(answer.kemCt, saved.ephemeralSecret);
    try {
      const root = deriveNormalRoot(shared, transcript);
      if (!equalBytes(confirm(root, transcript, confirmInput('accept', transcript)), answer.acceptMac)) {
        root.fill(0);
        throw new ChaffError('VERIFY');
      }
      return { root, transcript };
    } finally {
      shared.fill(0);
    }
  } finally {
    saved.ephemeralSecret.fill(0);
  }
}

async function runMigration(s, ctx, t) {
  check(operatorPin, 'UNAVAILABLE');
  const { status } = await signed(s, ctx, 'reset/status', { conversationId: t.conversationId });
  checkTransition(status, t);
  check([2, 3].includes(status.state), 'LOCKED');
  const entry = status.entries.find(({ offer }) => matches('Transition', offer.t, t));
  check(entry && [2, 3].includes(entry.state) && equalBytes(entry.offer.issuer, s.device.deviceId), 'DENIED');
  verify('Offer', entry.offer, entry.offerSig, s.device.signPk);
  const { own, peer } = await resetParties(s, ctx, t);
  const { attestation } = await signed(s, ctx, 'recovery/admission', { t });
  const admission = verifyAdmission(operatorPin, decode('SignedAdmission', attestation), entry);
  const admissionDigest = sha3_512(attestation);
  check(admission.generation === status.generation && equalBytes(admission.sourceArchive, status.archiveId)
    && equalBytes(admission.previousProofDigest, sha3_512(status.receipt)));
  const old = await optionalRecord(s, 'LocalRoot', t.conversationId);
  check(old && old.epoch === t.sourceEpoch && equalBytes(old.archiveId, status.archiveId), 'VAULT_LOCKED');
  let root;
  let job;
  try {
    job = await optionalRecord(s, 'Job', t.resetId);
    if (job) check(matches('Transition', job.t, t), 'CONFLICT');
    let transcript = empty;
    if (entry.offer.mode === 2) {
      const derived = await candidateRoot(s, entry, peer);
      root = derived.root;
      transcript = derived.transcript;
      if (job) check(equalBytes(root, job.root), 'VERIFY');
    } else {
      root = job?.root ?? randomBytes(32);
    }
    if (job?.retryEnvelope.length) {
      const cached = decode('ReadyEvidenceV2', job.retryEnvelope);
      check(matches('Transition', cached.ready.claim.t, t) && equalBytes(cached.ready.admissionDigest, admissionDigest));
      verify('ReadyV2', cached.ready, cached.sig, s.device.signPk);
      return job.retryEnvelope;
    }
    if (!job) {
      await store(s, [own.pin, peer.pin, { name: 'Job', bytes: encode('Job', {
        t, root, ephemeralSecret: empty, lastSeq: 0n, retryEnvelope: empty,
      }) }].filter(Boolean));
    }
    const call = (op, value) => signed(s, ctx, op, value);
    const summary = { conversationId: t.conversationId, peerId: peer.accountId };
    const historicalAuthors = new Map();
    const result = await migrate(t, old.root, root, network.signal, {
      deviceId: s.device.deviceId,
      sourceArchiveId: status.archiveId,
      list: (target, after) => call('recovery/list', { t, target, after }),
      get: async (scope, hash) => (await call('recovery/get', { scope, hash })).object,
      lookup: (context) => call('recovery/lookup', { t, context }),
      put: (scope, object) => call('put', { scope, object }),
      row: (row) => call('recovery/row', { t, row }),
      verifyAuthor: async (row, record) => {
        check(equalBytes(row.originalAccount, own.accountId) || equalBytes(row.originalAccount, summary.peerId));
        const key = row.originalRevision + ':' + hex(row.originalDevice);
        let author = historicalAuthors.get(key);
        if (!author) {
          const roster = equalBytes(row.originalAccount, own.accountId) ? own : peer;
          const snapshot = await call('roster/snapshot', { conversationId: t.conversationId, memberRev: row.originalRevision });
          author = findDevice(roster, row.originalDevice, snapshotRevision(snapshot, roster));
          if (historicalAuthors.size === 32) historicalAuthors.delete(historicalAuthors.keys().next().value);
          historicalAuthors.set(key, author);
        }
        check(verifyRecord(record, author.signPk));
      },
      deliver: async (secret) => {
        const recipients = sorted([...devicesAt(own), ...devicesAt(peer)]);
        const confirmed = await call('recovery/deliveries', { t });
        let deliveries = confirmed.deliveries;
        if (!deliveries.length) deliveries = recipients.map((device) => wrapRoot(secret, {
          mode: entry.offer.mode, recipientAccount: device.accountId, recipientDevice: device.deviceId,
          kemPk: device.kemPk, signerDevice: s.device.deviceId,
        }, t, s.signSecret));
        check(deliveries.length === recipients.length);
        for (const [i, bytes] of deliveries.entries()) {
          const { wrapped, sig } = decode('Delivery', bytes);
          const { target } = wrapped.aad;
          const device = recipients[i];
          check(target.mode === entry.offer.mode && matches('Transition', target.t, t)
            && equalBytes(target.signerDevice, s.device.deviceId)
            && equalBytes(target.recipientAccount, device.accountId) && equalBytes(target.recipientDevice, device.deviceId)
            && equalBytes(target.kemPkHash, sha3_512(device.kemPk)));
          verify('Wrapped', wrapped, sig, s.device.signPk);
          if (equalBytes(device.deviceId, s.device.deviceId)) {
            const recovered = unwrapRoot(bytes, s.kemSecret, s.device.signPk, t);
            try { check(equalBytes(recovered, secret)); } finally { recovered.fill(0); }
          }
        }
        const set = sha3_512(encode('DeliverySet', { hashes: deliveries.map((bytes) => sha3_512(bytes)) }));
        if (!confirmed.deliveries.length) {
          const reply = await call('recovery/deliver', { t, deliveries });
          check(equalBytes(reply.setHash, set));
        }
        const saved = (await call('recovery/deliveries', { t })).deliveries;
        check(saved.length === deliveries.length && saved.every((bytes, index) => equalBytes(bytes, deliveries[index])));
        return set;
      },
      ready: (actual, envelopeSet) => {
        const data = new Uint8Array(128);
        data.set(actual.digest);
        data.set(envelopeSet, 64);
        const claim = { t, manifest: actual.digest, envelopeSet, objectCount: actual.objects, byteCount: actual.bytes,
          issuer: s.device.deviceId, readyMac: transcript.length ? confirm(root, transcript, confirmInput('ready', transcript, data)) : empty };
        const ready = { claim, admissionDigest };
        return { ready, signature: sign(s, 'ReadyV2', ready) };
      },
    });
    const output = encode('ReadyEvidenceV2', { ready: result.ready, sig: result.verificationSignature });
    await store(s, [{ name: 'Job', bytes: encode('Job', {
      t, root, ephemeralSecret: empty, lastSeq: decode('ArchiveEnd', result.manifest).rows, retryEnvelope: output,
    }) }]);
    return output;
  } finally {
    old.root.fill(0);
    root?.fill(0);
    job?.root.fill(0);
  }
}

async function start(type, { accountId, deviceId, unlockSecret }) {
  check(!active, 'CONFLICT');
  let box;
  let bytes;
  try {
    if (type === 'INIT') {
      const keys = generateDeviceKeys();
      box = { accountId, deviceId, signSecret: keys.signSecret, kemSecret: keys.kemSecret };
      bytes = encode('KeyBox', box);
      await createVault(unlockSecret, bytes);
    } else {
      bytes = await unlockVault(unlockSecret, { accountId, deviceId });
      box = decode('KeyBox', bytes);
    }
    check(!closed, 'VAULT_LOCKED');
    const device = { accountId, deviceId, signPk: ml_dsa87.getPublicKey(box.signSecret), kemPk: ml_kem1024.getPublicKey(box.kemSecret) };
    active = { device, secret: unlockSecret.slice(), signSecret: box.signSecret, kemSecret: box.kemSecret,
      verifiedAttachments: new Set() };
    if (type === 'UNLOCK') return empty;
    const genesis = { device };
    return encode('NewDevice', { genesis, sig: sign(active, 'Genesis', genesis) });
  } catch (error) {
    box?.signSecret.fill(0);
    box?.kemSecret.fill(0);
    lockVault();
    throw error;
  } finally {
    bytes?.fill(0);
    unlockSecret.fill(0);
  }
}

async function execute(type, input) {
  if (type === 'INIT' || type === 'UNLOCK') return start(type, input);
  const s = active;
  check(s, 'VAULT_LOCKED');
  if (type === 'CHECK_CONTACT') return checkContact(s, input);
  const ctx = await api('bootstrap');
  if (type === 'MIGRATE') return runMigration(s, ctx, input.t);
  if (type === 'SEAL') return sealMessage(s, ctx, input);
  if (type === 'OPEN') return openMessage(s, ctx, input);
  if (type === 'BIND') {
    check(equalBytes(input.proof.deviceId, s.device.deviceId) && equalBytes(input.proof.sessionId, ctx.sessionId));
    return sign(s, 'Bind', input.proof);
  }
  if (type === 'ENROLL') {
    check(matches('Device', input.enroll.device, s.device) && equalBytes(input.enroll.sessionId, ctx.sessionId));
    return sign(s, 'Enroll', input.enroll);
  }
  if (type === 'SIGN') {
    const { command } = input;
    check(equalBytes(command.sessionId, ctx.sessionId) && equalBytes(command.deviceId, s.device.deviceId));
    await summaries(s, ctx);
    if (command.op === 'append/status') await forgetCommitted(s, ctx, decode('Q-append-status', command.payload));
    return encode('SignedCommand', { command, sig: sign(s, 'Command', command) });
  }
  if (type === 'INVITE') return invite(s, ctx, input.action, input.payload);
  if (type === 'RESET') {
    if (input.action === 1 || input.action === 3) return startReset(s, ctx, input.action, input.payload);
    if (input.action === 2) return answerReset(s, ctx, input.payload);
    if (input.action === 5) {
      check(operatorPin, 'UNAVAILABLE');
      const { t } = decode('ResumeStored', input.payload);
      const job = await optionalRecord(s, 'Job', t.resetId);
      try {
        check(job && matches('Transition', job.t, t), 'ABSENT');
        const source = await optionalRecord(s, 'LocalRoot', t.conversationId);
        try {
          check(source && source.epoch === t.sourceEpoch, 'VAULT_LOCKED');
        } finally {
          source?.root.fill(0);
        }
        await signed(s, ctx, 'recovery/resume', { conversationId: t.conversationId, resetId: t.resetId });
        return empty;
      } finally {
        job?.root.fill(0);
        job?.ephemeralSecret.fill(0);
      }
    }
    const { proof } = decode('Finish', input.payload);
    const { t } = decode('ReceiptV2', proof.receipt).ready.claim;
    const committed = await signed(s, ctx, 'keys', { conversationId: t.conversationId, epoch: t.destinationEpoch });
    check(equalBytes(committed.receipt, encode('Proof', proof)));
    return installRoot(s, ctx, { delivery: decode('Delivery', committed.delivery), proof });
  }
  if (input.action === 1) return prepareMembership(s, ctx, decode('Member', input.payload));
  if (input.action === 2) return wrapWelcome(s, ctx, decode('WrapRequest', input.payload));
  return installRoot(s, ctx, decode('Install', input.payload));
}

function reply(requestId, payload, errorCode = '') {
  const transferable = payload.length ? payload : new Uint8Array();
  self.postMessage({ requestId, ok: !errorCode, payload: transferable, errorCode }, [transferable.buffer]);
}

function dispose() {
  closed = true;
  clearTimeout(inactivity);
  network.abort();
  lockVault();
  active?.secret.fill(0);
  active?.signSecret.fill(0);
  active?.kemSecret.fill(0);
  active = undefined;
  for (const item of queue) item.input.unlockSecret?.fill(0);
  queue.length = 0;
}

async function drain() {
  if (running || closed) return;
  running = true;
  while (queue.length && !closed) {
    const { type, requestId, input } = queue.shift();
    try {
      const output = await execute(type, input);
      if (!closed) {
        reply(requestId, output);
        if (active) {
          clearTimeout(inactivity);
          inactivity = setTimeout(() => {
            suppressReplies = true;
            dispose();
            self.close();
          }, 5 * 60_000);
        }
      }
    } catch (error) {
      if (!suppressReplies) reply(requestId, empty, error instanceof ChaffError ? toPublicError(error).code : 'UNAVAILABLE');
      if (closed) self.close();
    } finally {
      input.unlockSecret?.fill(0);
    }
  }
  running = false;
}

function dispatch({ data }) {
  const requestId = data?.requestId;
  if (closed || !(requestId instanceof Uint8Array) || requestId.length !== 32 || !requestId.some((byte) => byte !== 0)) return;
  const { type, payload } = data;
  if (Reflect.ownKeys(data).length !== 3 || !operations.has(type)) {
    reply(requestId, empty, 'INVALID');
    return;
  }
  if (type !== 'LOCK' && queue.length + Number(running) >= 8) {
    reply(requestId, empty, 'BUSY');
    return;
  }
  try {
    const input = decode('W-' + type, payload);
    if (type === 'LOCK') {
      suppressReplies = true;
      dispose();
      reply(requestId, empty);
      self.close();
      return;
    }
    if (input.unlockSecret) payload.fill(0);
    queue.push({ type, requestId, input });
    void drain();
  } catch {
    reply(requestId, empty, 'INVALID');
  }
}

if (typeof DedicatedWorkerGlobalScope !== 'undefined' && globalThis instanceof DedicatedWorkerGlobalScope) {
  self.addEventListener('message', dispatch);
}
