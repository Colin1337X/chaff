import { createHash, timingSafeEqual } from 'node:crypto';
import { statfsSync } from 'node:fs';
import { dirname } from 'node:path';
import { deserialize, serialize } from 'node:v8';
import { isMainThread, workerData } from 'node:worker_threads';
import { openPair } from '../../scripts/migrate.mjs';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { decode, encode } from '../shared/encoding.js';
import { verifyAdmission } from '../shared/admission.js';
import { ChaffError } from '../shared/errors.js';
import { epochOperations } from './epoch-state.js';
import { admissionSigner } from './admission.js';

const minute = 60_000;
const challengeLifetime = 5 * minute;
const loginWindow = 15 * minute;
const sessionLimit = 8192;
const throttleLimit = 16_384;
const credentialLimit = 32;
const maxBytes = 384 * 1024;
const sqliteFull = 13;
const zero = new Uint8Array(32);

function check(condition, code = 'AUTH') {
  if (!condition) throw new ChaffError(code);
}

function same(a, b) {
  return a instanceof Uint8Array && b instanceof Uint8Array && a.length === b.length && timingSafeEqual(a, b);
}

function hash(bytes) {
  return createHash('sha3-512').update(bytes).digest();
}

function verifySignature(sig, bytes, pk) {
  try {
    return ml_dsa87.verify(sig, bytes, pk);
  } catch {
    return false;
  }
}

function emptyArchive(conversationId, archiveId) {
  const chain = hash(encode('EmptyArchive', { conversationId, archiveId, epoch: 1 }));
  const manifest = hash(encode('ArchiveEnd', { chain, rows: 0n, objects: 0n, bytes: 0n }));
  return { chain, manifest };
}

const signedIdentityRoutes = new Set([
  'contact', 'device/welcome', 'device/revoke', 'device/deliver', 'invite', 'invite/accept',
  'invite/finish', 'conversations', 'keys', 'roster/snapshot', 'reset/lineage',
  'put', 'append', 'list', 'get', 'append/status', 'quota', 'reset/status', 'reset/request', 'reset/accept',
  'recovery/source-key', 'recovery/list', 'recovery/get', 'recovery/row', 'recovery/lookup',
  'recovery/deliver', 'recovery/deliveries', 'recovery/admission', 'recovery/ready', 'recovery/resume',
  'reset/adopt', 'reset/adoptions',
]);
const signedIdentityWrites = new Set([
  'contact', 'device/welcome', 'device/revoke', 'device/deliver', 'invite', 'invite/accept', 'invite/finish',
  'put', 'append', 'reset/request', 'reset/accept',
  'recovery/row', 'recovery/deliver', 'recovery/ready', 'recovery/resume', 'reset/adopt',
]);
const guardedIdentityWrites = new Set(['device/revoke', 'invite/finish']);
const freezeOperations = new Set(['device/revoke', 'reset/request', 'reset/accept']);

function bootstrapTransition(invite) {
  return {
    resetId: invite.inviteId, conversationId: invite.conversationId, sourceEpoch: 0, destinationEpoch: 1,
    sourceManifestDigest: Buffer.alloc(64), membershipRevision: 1, archiveId: invite.archiveId,
  };
}

function deviceValue(row) {
  return { accountId: row.accountId, deviceId: row.id, signPk: row.signPk, kemPk: row.kemPk };
}

function validatePublishedState(db, operator) {
  const published = db.prepare('SELECT c.*, a.manifestDigest AS archiveManifest, a.chain, a.state AS archiveState, '
    + 'a.rowCount, a.objectCount, a.byteCount, r.lowRevision, r.highRevision, r.lowHead, r.highHead, '
    + 'l.revision AS actualLow, h.revision AS actualHigh, l.head AS actualLowHead, h.head AS actualHighHead, '
    + 'd.receipt AS proof, d.transition FROM conversations c '
    + 'JOIN accounts l ON l.id=c.lowAccount JOIN accounts h ON h.id=c.highAccount '
    + 'LEFT JOIN archives a ON a.conversationId=c.id AND a.archiveId=c.archiveId AND a.epoch=c.epoch '
    + 'LEFT JOIN rosters r ON r.conversationId=c.id AND r.memberRev=c.memberRev '
    + 'LEFT JOIN decisions d ON d.conversationId=c.id AND d.destinationEpoch=c.epoch');
  for (const c of published.iterate()) {
    check(c.epoch >= 1 && c.state >= 1 && c.state <= 5 && c.archiveState === 2
      && c.rowCount === c.highSeq && c.byteCount === c.usedBytes
      && c.lowRevision === c.actualLow && c.highRevision === c.actualHigh
      && same(c.lowHead, c.actualLowHead) && same(c.highHead, c.actualHighHead), 'UNAVAILABLE');
    const sealedHead = hash(encode('ArchiveEnd', {
      chain: c.chain, rows: BigInt(c.rowCount), objects: BigInt(c.objectCount), bytes: BigInt(c.byteCount),
    }));
    const proof = decode('Proof', c.proof);
    check(same(sealedHead, c.archiveManifest) && same(sealedHead, c.manifestDigest), 'UNAVAILABLE');
    if (c.epoch === 1) {
      const { chain, manifest } = emptyArchive(c.id, c.archiveId);
      const { invite, manifest: committed } = decode('BootstrapReceipt', proof.receipt);
      check(same(invite.conversationId, c.id) && same(invite.archiveId, c.archiveId)
        && same(committed, manifest) && (c.rowCount > 0 || same(chain, c.chain))
        && same(encode('Transition', bootstrapTransition(invite)), c.transition), 'UNAVAILABLE');
    } else {
      let attested;
      try {
        attested = decode('ReceiptV2', proof.receipt);
      } catch {
        // Legacy rotated receipts are left readable for diagnostics.
      }
      const ready = attested ? attested.ready.claim : decode('Receipt', proof.receipt).ready;
      const entry = decode('Entry', proof.entry);
      check(entry.state === 4 && ready.t.destinationEpoch === c.epoch && same(ready.t.conversationId, c.id)
        && same(ready.t.archiveId, c.archiveId) && same(encode('Transition', ready.t), c.transition)
        && same(encode('Transition', entry.offer.t), c.transition), 'UNAVAILABLE');
      if (attested) {
        check(operator, 'UNAVAILABLE');
        const admission = verifyAdmission(operator.pin, attested.admission, entry);
        const previous = db.prepare('SELECT receipt,transition FROM decisions WHERE conversationId=? AND destinationEpoch=?')
          .get(c.id, c.epoch - 1);
        const signer = db.prepare('SELECT signPk FROM devices WHERE id=?').get(ready.issuer);
        check(previous && signer && same(admission.cohortId, attested.cohortId)
          && same(admission.previousProofDigest, hash(previous.receipt))
          && same(admission.sourceArchive, decode('Transition', previous.transition).archiveId)
          && same(encode('Transition', admission.t), c.transition) && same(entry.offer.issuer, ready.issuer)
          && same(hash(encode('SignedAdmission', attested.admission)), attested.ready.admissionDigest)
          && verifySignature(attested.readySig, encode('ReadyV2', attested.ready), signer.signPk)
          && attested.selectedMs >= admission.admittedMs, 'UNAVAILABLE');
      }
    }
    if (c.cohort) {
      const frozen = db.prepare('SELECT * FROM cohorts WHERE id=?').get(c.cohort);
      check(frozen?.locked === 1 && same(frozen.conversationId, c.id)
        && same(frozen.sourceArchive, c.archiveId) && same(frozen.sourceManifest, c.manifestDigest)
        && frozen.sourceEpoch === c.epoch && frozen.memberRev === c.memberRev && frozen.generation === c.generation
        && (frozen.mode === 2 ? [2, 4].includes(c.state) : [3, 5].includes(c.state)), 'UNAVAILABLE');
    }
  }
}

function membershipOperations({ sql, activeDevice, activeSession, pending, useChallenge, rate, charge, volume, retireCandidates }) {
  const min = 60_000;
  function getAccount(id) {
    return sql('SELECT id, genesis, genesisSig, revision, head FROM accounts WHERE id=?').get(id);
  }

  function availableKeys(device) {
    return !sql('SELECT 1 FROM devices WHERE id=? OR signPk=? OR kemPk=?')
      .get(device.deviceId, device.signPk, device.kemPk);
  }

  function liveDevices(accountId) {
    return sql('SELECT * FROM devices WHERE accountId=? AND revokeRev IS NULL ORDER BY id').all(accountId);
  }

  function pendingEnrollments(accountId, now) {
    return sql('SELECT e.* FROM enrollments e JOIN sessions s ON s.publicId=e.ownerSession '
      + 'WHERE e.accountId=? AND e.state=1 AND e.deadline>? AND s.accountId=e.accountId AND s.level=2 '
      + 'AND s.revoked=0 AND s.idleUntil>? AND s.absoluteUntil>? ORDER BY e.id LIMIT 5').all(accountId, now, now, now);
  }

  function enrollment(s, input, now, site) {
    check(s.level === 2, 'DENIED');
    const enroll = decode('Enroll', input.enroll);
    const { device } = enroll;
    check(same(device.accountId, s.accountId) && same(enroll.sessionId, s.publicId));
    const challenge = pending(s, { ...site, id: enroll.challenge, action: 'enroll' }, now);
    check(enroll.expiresMs === BigInt(challenge.deadline));
    check(verifySignature(input.sig, input.enroll, device.signPk), 'INVALID');
    const existing = pendingEnrollments(s.accountId, now);
    check(existing.length < 5, 'LIMIT');
    check(availableKeys(device) && !existing.some(({ enroll: bytes }) => {
      const previous = decode('Enroll', bytes).device;
      return same(previous.deviceId, device.deviceId) || same(previous.signPk, device.signPk) || same(previous.kemPk, device.kemPk);
    }), 'CONFLICT');
    return () => {
      useChallenge(challenge);
      sql('DELETE FROM enrollments WHERE rowid IN (SELECT e.rowid FROM enrollments e '
        + 'LEFT JOIN sessions s ON s.publicId=e.ownerSession '
        + 'WHERE e.state<>1 OR e.deadline<=? OR s.publicId IS NULL OR s.revoked=1 OR s.idleUntil<=? '
        + 'ORDER BY e.deadline LIMIT 64)').run(now, now);
      sql('INSERT INTO enrollments VALUES (?,?,?,?,?,?,1)')
        .run(enroll.challenge, s.accountId, s.publicId, input.enroll, input.sig, challenge.deadline);
      return { enrollmentId: enroll.challenge };
    };
  }

  function writeSnapshot(conversationId, memberRev, lowAccount, highAccount) {
    const low = getAccount(lowAccount);
    const high = getAccount(highAccount);
    sql('INSERT INTO rosters VALUES (?,?,?,?,?,?)')
      .run(conversationId, memberRev, low.revision, low.head, high.revision, high.head);
  }

  function memberEvent(s, input, now, action) {
    const event = decode('Event', input.event);
    const { member, sig } = event;
    const { accountId, device } = member;
    check(member.action === action && same(accountId, s.accountId) && same(member.approver, s.deviceId), 'INVALID');
    const account = getAccount(accountId);
    check(member.revision === account.revision + 1 && same(member.previous, account.head), 'STALE');
    check(verifySignature(sig, encode('Member', member), activeDevice(accountId, s.deviceId).signPk), 'INVALID');
    const devices = liveDevices(accountId);
    let proposed;
    if (action === 1) {
      check(devices.length < 5, 'LIMIT');
      proposed = pendingEnrollments(accountId, now).find((row) => same(hash(row.enroll), member.enrollDigest));
      check(proposed, 'STALE');
      const enroll = decode('Enroll', proposed.enroll);
      const owner = activeSession(sql('SELECT * FROM sessions WHERE publicId=?').get(proposed.ownerSession), now);
      check(owner?.level === 2 && same(owner.accountId, accountId) && same(enroll.sessionId, owner.publicId)
        && enroll.expiresMs === BigInt(proposed.deadline) && same(enroll.challenge, proposed.id)
        && same(encode('Device', enroll.device), encode('Device', device))
        && verifySignature(proposed.sig, proposed.enroll, device.signPk), 'INVALID');
      check(availableKeys(device), 'CONFLICT');
    } else {
      const target = devices.find(({ id }) => same(id, device.deviceId));
      check(devices.length > 1 && target && same(encode('Device', deviceValue(target)), encode('Device', device)), 'DENIED');
    }
    const conversations = sql('SELECT * FROM conversations WHERE lowAccount=? OR highAccount=?').all(accountId, accountId);
    check(conversations.every((row) => row.memberRev < 0xffffffff && (action === 1 || row.generation < 0xffffffff)), 'LIMIT');
    const head = hash(input.event);
    return { freezeTargets: action === 2 ? conversations.map(({ id }) => id) : [], apply: () => {
      const changed = sql('UPDATE accounts SET revision=?,head=? WHERE id=? AND revision=? AND head=?')
        .run(member.revision, head, accountId, account.revision, account.head).changes;
      check(changed === 1, 'STALE');
      sql('INSERT INTO events VALUES (?,?,?,?)').run(accountId, member.revision, input.event, head);
      if (action === 1) {
        check(sql('UPDATE enrollments SET state=2 WHERE id=? AND state=1').run(proposed.id).changes === 1, 'STALE');
        sql('INSERT INTO devices VALUES (?,?,?,?,?,NULL)')
          .run(device.deviceId, accountId, device.signPk, device.kemPk, member.revision);
      } else {
        check(sql('UPDATE devices SET revokeRev=? WHERE id=? AND accountId=? AND revokeRev IS NULL')
          .run(member.revision, device.deviceId, accountId).changes === 1, 'STALE');
        sql('UPDATE sessions SET revoked=1 WHERE deviceId=?').run(device.deviceId);
      }
      sql('UPDATE invites SET state=4 WHERE state IN (1,2) AND (lowAccount=? OR highAccount=?)').run(accountId, accountId);
      for (const c of conversations) {
        writeSnapshot(c.id, c.memberRev + 1, c.lowAccount, c.highAccount);
        const updated = sql('UPDATE conversations SET memberRev=?, state=?, generation=?, cohort=NULL, deadline=NULL, winner=NULL '
          + 'WHERE id=? AND epoch=? AND archiveId=? AND memberRev=? AND generation=? AND state=?')
          .run(c.memberRev + 1, action === 2 ? 3 : c.state, c.generation + (action === 2 || c.state !== 1 ? 1 : 0),
            c.id, c.epoch, c.archiveId, c.memberRev, c.generation, c.state).changes;
        check(updated === 1, 'STALE');
        retireCandidates(c);
      }
      return { revision: member.revision };
    } };
  }

  function listInvites(accountId, now) {
    return sql('SELECT * FROM invites WHERE (lowAccount=? OR highAccount=?) AND state IN (1,2) '
      + 'AND deadline>? ORDER BY id LIMIT 20').all(accountId, accountId, now);
  }

  function peers(accountId, peerId) {
    return sql('SELECT 1 FROM conversations WHERE (lowAccount=? AND highAccount=?) OR (lowAccount=? AND highAccount=?)')
      .get(accountId, peerId, peerId, accountId);
  }

  function roster(s, input, now) {
    const { accountId, afterRevision } = input;
    const granted = same(accountId, s.accountId) || peers(s.accountId, accountId)
      || listInvites(s.accountId, now).some((row) => same(row.lowAccount, accountId) || same(row.highAccount, accountId))
      || (s.level === 3 && sql('SELECT result FROM operations WHERE accountId=? AND deviceId=? AND op=? AND expires>?')
        .all(s.accountId, s.deviceId, 'contact', now)
        .some(({ result }) => same(decode('P-contact', result).accountId, accountId)));
    check(granted, 'DENIED');
    const account = getAccount(accountId);
    check(account && afterRevision <= account.revision, 'STALE');
    const events = sql('SELECT event FROM events WHERE accountId=? AND revision>? ORDER BY revision LIMIT 9')
      .all(accountId, afterRevision);
    return { genesis: account.genesis, genesisSig: account.genesisSig,
      events: events.slice(0, 8).map(({ event }) => event), more: Number(events.length > 8) };
  }

  function contact(s, input, now) {
    check(/^[a-z0-9_]{3,32}$/.test(input.handle), 'INVALID');
    const key = createHash('sha256').update('chaff-contact\0').update(s.deviceId).digest();
    rate(key, now, min, 10);
    // Count misses as well as successful lookups.
    const found = sql('SELECT id, genesis, genesisSig FROM accounts WHERE handle=?').get(input.handle);
    return () => {
      charge(key, now);
      return found ? { accountId: found.id, genesis: found.genesis, genesisSig: found.genesisSig } : undefined;
    };
  }

  function currentHeads(invite) {
    const from = getAccount(invite.fromAccount);
    const to = getAccount(invite.toAccount);
    check(from && to && same(from.head, invite.fromHead) && same(to.head, invite.toHead), 'STALE');
    return { from, to };
  }

  const ordered = (a, b) => Buffer.compare(a, b) < 0 ? [a, b] : [b, a];

  function invitePeer(s, input, now, _site, auth) {
    const invite = decode('Invite', input.invite);
    check(same(invite.fromAccount, s.accountId) && same(invite.issuer, s.deviceId)
      && same(invite.inviteId, auth.requestId) && invite.expiresMs > BigInt(now)
      && invite.expiresMs <= BigInt(now + 5 * min), 'INVALID');
    currentHeads(invite);
    check(verifySignature(input.sig, input.invite, activeDevice(s.accountId, s.deviceId).signPk), 'INVALID');
    const [low, high] = ordered(invite.fromAccount, invite.toAccount);
    check(!peers(low, high) && !sql('SELECT 1 FROM invites WHERE lowAccount=? AND highAccount=? '
      + 'AND state IN (1,2) AND deadline>?').get(low, high, now), 'CONFLICT');
    check(!sql('SELECT 1 FROM conversations WHERE id=?').get(invite.conversationId), 'CONFLICT');
    for (const account of [low, high]) {
      const active = sql('SELECT count(*) AS total FROM conversations WHERE lowAccount=? OR highAccount=?')
        .get(account, account).total;
      check(active + listInvites(account, now).length < 20, 'LIMIT');
    }
    return () => {
      sql('UPDATE invites SET state=4 WHERE lowAccount=? AND highAccount=? AND state IN (1,2) AND deadline<=?').run(low, high, now);
      sql('INSERT INTO invites VALUES (?,?,?,?,?,NULL,NULL,?,1)').run(
        invite.inviteId, low, high, input.invite, input.sig, Number(invite.expiresMs),
      );
      return {};
    };
  }

  function acceptInvite(s, input, now) {
    const accept = decode('AcceptInvite', input.acceptance);
    check(same(accept.issuer, s.deviceId), 'INVALID');
    const record = listInvites(s.accountId, now).find((row) => row.state === 1 && same(hash(row.invite), accept.inviteHash));
    check(record, 'STALE');
    const invite = decode('Invite', record.invite);
    check(same(invite.toAccount, s.accountId), 'DENIED');
    currentHeads(invite);
    const inviter = activeDevice(invite.fromAccount, invite.issuer);
    check(inviter && verifySignature(record.sig, record.invite, inviter.signPk)
      && verifySignature(input.sig, input.acceptance, activeDevice(s.accountId, s.deviceId).signPk), 'INVALID');
    return () => {
      check(sql('UPDATE invites SET state=2,acceptance=?,acceptanceSig=? WHERE id=? AND state=1')
        .run(input.acceptance, input.sig, record.id).changes === 1, 'STALE');
      return {};
    };
  }

  function activateInvite(s, input, now) {
    const record = listInvites(s.accountId, now).find((row) => row.state === 2
      && same(decode('Invite', row.invite).conversationId, input.conversationId));
    check(record, 'STALE');
    const invite = decode('Invite', record.invite);
    check(same(invite.fromAccount, s.accountId) && same(invite.issuer, s.deviceId), 'DENIED');
    currentHeads(invite);
    check(!peers(invite.fromAccount, invite.toAccount) && !sql('SELECT 1 FROM conversations WHERE id=?')
      .get(invite.conversationId), 'CONFLICT');
    const signer = activeDevice(invite.fromAccount, invite.issuer);
    const accept = decode('AcceptInvite', record.acceptance);
    const accepter = activeDevice(invite.toAccount, accept.issuer);
    check(signer && accepter && same(accept.inviteHash, hash(record.invite))
      && verifySignature(record.sig, record.invite, signer.signPk)
      && verifySignature(record.acceptanceSig, record.acceptance, accepter.signPk), 'INVALID');
    const devices = [...liveDevices(invite.fromAccount), ...liveDevices(invite.toAccount)]
      .sort((a, b) => Buffer.compare(a.id, b.id));
    check(devices.length === input.deliveries.length, 'INVALID');
    const t = bootstrapTransition(invite);
    const transition = encode('Transition', t);
    const deliveries = input.deliveries.map((bytes, index) => {
      const { wrapped, sig } = decode('Delivery', bytes);
      const { target } = wrapped.aad;
      const device = devices[index];
      check(target.mode === 1 && same(encode('Transition', target.t), transition)
        && same(target.signerDevice, invite.issuer) && same(target.recipientAccount, device.accountId)
        && same(target.recipientDevice, device.id) && same(target.kemPkHash, hash(device.kemPk))
        && verifySignature(sig, encode('Wrapped', wrapped), signer.signPk), 'INVALID');
      return { device, bytes };
    });
    const deliveryHashes = deliveries.map(({ bytes }) => hash(bytes));
    const envelopeSet = hash(encode('DeliverySet', { hashes: deliveryHashes }));
    const { chain, manifest } = emptyArchive(invite.conversationId, invite.archiveId);
    const commit = encode('BootstrapCommit', { inviteHash: hash(record.invite), acceptHash: hash(record.acceptance), manifest, envelopeSet });
    check(verifySignature(input.commitSig, commit, signer.signPk), 'INVALID');
    const receipt = encode('BootstrapReceipt', {
      invite, inviteSig: record.sig, accept, acceptSig: record.acceptanceSig, manifest, envelopeSet, commitSig: input.commitSig,
    });
    const proof = encode('Proof', { receipt, entry: new Uint8Array(), deliveryHashes, history: [] });
    return () => {
      const [low, high] = ordered(invite.fromAccount, invite.toAccount);
      sql('INSERT INTO conversations VALUES (?,?,?,1,?,?,1,1,0,NULL,NULL,NULL,0,0)')
        .run(invite.conversationId, low, high, invite.archiveId, manifest);
      writeSnapshot(invite.conversationId, 1, low, high);
      sql('INSERT INTO archives VALUES (?,?,1,?,1,?,2,?,?,0,0,0)')
        .run(invite.conversationId, invite.archiveId, t.sourceManifestDigest, invite.fromAccount, manifest, chain);
      sql('INSERT INTO decisions VALUES (?,?,1,?,?,NULL,NULL,NULL,?,?)')
        .run(invite.inviteId, invite.conversationId, invite.inviteId, transition, proof, now);
      for (const { device, bytes } of deliveries) {
        sql('INSERT INTO deliveries VALUES (?,?,?,?,1,?,1,?)')
          .run(invite.conversationId, invite.archiveId, device.id, invite.inviteId, bytes, s.deviceId);
      }
      check(sql('UPDATE invites SET state=3 WHERE id=? AND state=2').run(record.id).changes === 1, 'STALE');
      return { epoch: 1 };
    };
  }

  function conversation(s, id) {
    const row = sql('SELECT * FROM conversations WHERE id=? AND (lowAccount=? OR highAccount=?)').get(id, s.accountId, s.accountId);
    check(row, 'DENIED');
    return row;
  }

  function deliveryFor(c, id) {
    return sql('SELECT * FROM deliveries WHERE conversationId=? AND archiveId=? AND recipientDevice=? ORDER BY mode LIMIT 1')
      .get(c.id, c.archiveId, id);
  }

  function keys(s, input) {
    const c = conversation(s, input.conversationId);
    check(c.state === 1, 'LOCKED');
    check(c.epoch === input.epoch, 'STALE');
    const delivery = deliveryFor(c, s.deviceId);
    check(delivery, 'ABSENT');
    const issuer = sql('SELECT 1 FROM devices WHERE id=? AND revokeRev IS NULL').get(delivery.issuer);
    const decision = sql('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch=?').get(c.id, c.epoch);
    check(issuer && decision, 'UNAVAILABLE');
    return { delivery: delivery.delivery, receipt: decision.receipt };
  }

  function deliver(s, input) {
    const { wrapped, sig } = decode('Delivery', input.delivery);
    const { target } = wrapped.aad;
    const t = target.t;
    check(target.mode === 4 && same(target.recipientAccount, s.accountId) && same(target.signerDevice, s.deviceId)
      && !same(target.recipientDevice, s.deviceId), 'DENIED');
    const c = conversation(s, t.conversationId);
    check(c.state === 1, 'LOCKED');
    check(t.sourceEpoch === c.epoch && t.destinationEpoch === c.epoch && same(t.archiveId, c.archiveId)
      && t.membershipRevision === c.memberRev && same(t.sourceManifestDigest, c.manifestDigest), 'STALE');
    const targetDevice = liveDevices(s.accountId).find(({ id }) => same(id, target.recipientDevice));
    const initial = sql('SELECT * FROM rosters WHERE conversationId=? AND memberRev=1').get(c.id);
    const initialRevision = same(c.lowAccount, s.accountId) ? initial.lowRevision : initial.highRevision;
    check(targetDevice && targetDevice.firstRev > initialRevision && deliveryFor(c, s.deviceId), 'DENIED');
    const eventRow = sql('SELECT event FROM events WHERE accountId=? AND revision=?').get(s.accountId, targetDevice.firstRev);
    check(eventRow && decode('Event', eventRow.event).member.action === 1, 'DENIED');
    check(same(target.kemPkHash, hash(targetDevice.kemPk))
      && verifySignature(sig, encode('Wrapped', wrapped), activeDevice(s.accountId, s.deviceId).signPk), 'INVALID');
    const existing = deliveryFor(c, targetDevice.id);
    if (existing) {
      check(same(existing.delivery, input.delivery), 'CONFLICT');
      return {};
    }
    return () => {
      sql('INSERT INTO deliveries VALUES (?,?,?,?,4,?,?,?)').run(
        c.id, c.archiveId, targetDevice.id, t.resetId, input.delivery, c.memberRev, s.deviceId,
      );
      return {};
    };
  }

  function adopt(s, input, _now, _site, authorization) {
    const adoption = decode('Adopt', input.adoption);
    const { t, manifest, deviceId } = adoption;
    const c = conversation(s, t.conversationId);
    check(c.state === 1, 'LOCKED');
    check(c.epoch > 1 && c.epoch === t.destinationEpoch && same(c.archiveId, t.archiveId), 'STALE');
    check(same(s.deviceId, deviceId) && deliveryFor(c, deviceId) && authorization?.command, 'DENIED');
    const decision = sql('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch=?').get(c.id, c.epoch);
    const winner = decode('ReceiptV2', decode('Proof', decision.receipt).receipt).ready.claim;
    check(same(encode('Transition', winner.t), encode('Transition', t)) && same(winner.manifest, manifest), 'INVALID');
    const previous = sql('SELECT mac FROM adoptions WHERE conversationId=? AND epoch=? AND deviceId=?')
      .get(c.id, c.epoch, deviceId);
    if (previous) {
      check(same(previous.mac, input.mac), 'CONFLICT');
      return {};
    }
    const proof = encode('AdoptionEvidence', { adoption, mac: input.mac, command: authorization.command, sig: authorization.sig });
    return () => {
      sql('INSERT INTO adoptions VALUES (?,?,?,?,?)').run(c.id, c.epoch, deviceId, proof, input.mac);
      return {};
    };
  }

  function summaries(s, _input, now) {
    const active = sql('SELECT * FROM conversations WHERE lowAccount=? OR highAccount=? ORDER BY id')
      .all(s.accountId, s.accountId);
    const empty = new Uint8Array();
    const entries = active.map((row) => encode('Summary', {
      conversationId: row.id, peerId: same(s.accountId, row.lowAccount) ? row.highAccount : row.lowAccount,
      epoch: row.epoch, membershipRevision: row.memberRev, archiveId: row.archiveId, state: row.state, invite: empty, acceptance: empty,
    }));
    for (const row of listInvites(s.accountId, now)) {
      const invite = decode('Invite', row.invite);
      entries.push(encode('Summary', {
        conversationId: invite.conversationId, peerId: same(s.accountId, row.lowAccount) ? row.highAccount : row.lowAccount,
        epoch: 0, membershipRevision: 0, archiveId: invite.archiveId, state: row.state,
        invite: encode('SignedInvite', { invite, sig: row.sig }),
        acceptance: row.acceptance ? encode('SignedAcceptance', {
          acceptance: decode('AcceptInvite', row.acceptance), sig: row.acceptanceSig,
        }) : empty,
      }));
    }
    return { entries };
  }

  const maxArchiveBytes = 256 * 1024 * 1024;
  const maxRows = 8192;
  const maxObjects = 16384;
  const maxStages = 9 * 1024 * 1024;
  const totalCapacity = 4 * 1024 ** 3;
  function currentArchive(s, conversationId, epoch, archiveId) {
    const c = conversation(s, conversationId);
    check(c.state === 1, 'LOCKED');
    check(c.epoch === epoch && (!archiveId || same(c.archiveId, archiveId)), 'STALE');
    check(deliveryFor(c, s.deviceId), 'DENIED');
    const archive = sql('SELECT * FROM archives WHERE conversationId=? AND archiveId=? AND state=2').get(c.id, c.archiveId);
    check(archive && archive.epoch === c.epoch && same(archive.manifestDigest, c.manifestDigest), 'UNAVAILABLE');
    return { c, archive };
  }

  function dataScope(s, scope) {
    check(scope.target === 0, 'DENIED');
    return currentArchive(s, scope.conversationId, scope.epoch, scope.archiveId);
  }

  function checkSpace(bytes, alreadyStaged = false) {
    const { bavail, blocks, bsize } = statfsSync(volume, { bigint: true });
    check(blocks > 0n && bavail * 4n >= blocks && bavail * bsize >= BigInt(bytes), 'LIMIT');
    const used = sql('SELECT coalesce(sum(length),0) AS total FROM objects').get().total;
    const committed = sql('SELECT coalesce(sum(usedBytes),0) AS total FROM conversations').get().total;
    check(used + 2 * committed + (alreadyStaged ? 2 : 3) * bytes <= totalCapacity, 'LIMIT');
  }

  function put(s, input, now) {
    const { c, archive } = dataScope(s, input.scope);
    const { context } = input.object;
    check(same(context.conversationId, c.id) && context.epoch === c.epoch
      && same(context.archiveId, c.archiveId) && same(context.senderDeviceId, s.deviceId), 'INVALID');
    const envelope = encode('Envelope', input.object);
    const digest = hash(envelope);
    const existing = sql('SELECT state,stageExpiry,envelope FROM objects WHERE conversationId=? AND archiveId=? '
      + 'AND sender=? AND messageId=? AND objectId=? AND purpose=? AND chunkIndex=?')
      .get(c.id, c.archiveId, s.deviceId, context.messageId, context.objectId, context.purpose, context.chunkIndex);
    if (existing) {
      check(same(existing.envelope, envelope), 'CONFLICT');
      if (existing.state === 2 || existing.stageExpiry > now) return { hash: digest };
    }
    return () => {
      if (existing) sql('DELETE FROM objects WHERE conversationId=? AND archiveId=? AND hash=? AND state=1 AND stageExpiry<=?')
        .run(c.id, c.archiveId, digest, now);
      checkSpace(envelope.length);
      const stage = sql('SELECT coalesce(sum(length),0) AS total FROM objects WHERE owner=? AND state=1 AND stageExpiry>?')
        .get(s.deviceId, now).total;
      check(stage + envelope.length <= maxStages && c.usedBytes + envelope.length <= maxArchiveBytes
        && archive.objectCount < maxObjects && c.highSeq < maxRows, 'LIMIT');
      sql('INSERT INTO objects VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?)').run(
        c.id, c.archiveId, digest, envelope, envelope.length, s.deviceId, s.deviceId,
        context.messageId, context.objectId, context.purpose, context.chunkIndex, now + 10 * min,
      );
      return { hash: digest };
    };
  }

  function append(s, input, now) {
    const { c, archive } = currentArchive(s, input.conversationId, input.epoch, input.archiveId);
    const messageId = input.refs[0].objectId;
    check(!sql('SELECT 1 FROM rows WHERE conversationId=? AND archiveId=? AND messageId=?')
      .get(c.id, c.archiveId, messageId), 'CONFLICT');
    let byteCount = 0;
    for (const ref of input.refs) {
      const object = sql('SELECT * FROM objects WHERE conversationId=? AND archiveId=? AND hash=?')
        .get(c.id, c.archiveId, ref.hash);
      check(object && object.state === 1 && object.stageExpiry > now && object.length === ref.length
        && same(object.owner, s.deviceId), 'INVALID');
      const { context } = decode('Envelope', object.envelope);
      check(same(context.senderDeviceId, s.deviceId) && same(context.conversationId, c.id) && context.epoch === c.epoch
        && same(context.archiveId, c.archiveId) && same(context.messageId, messageId) && same(context.objectId, ref.objectId)
        && context.chunkIndex === ref.chunkIndex && context.chunkCount === ref.chunkCount && context.purpose === ref.purpose
        && same(hash(object.envelope), ref.hash), 'INVALID');
      byteCount += object.length;
    }
    const seq = BigInt(c.highSeq + 1);
    const nextBytes = c.usedBytes + byteCount;
    const nextObjects = archive.objectCount + input.refs.length;
    check(seq <= BigInt(maxRows) && nextObjects <= maxObjects && nextBytes <= maxArchiveBytes, 'LIMIT');
    const row = { seq, messageId, originalAccount: s.accountId, originalDevice: s.deviceId,
      originalRevision: c.memberRev, refs: input.refs };
    const nextChain = hash(encode('ArchiveStep', { prior: archive.chain, row }));
    const head = hash(encode('ArchiveEnd', { chain: nextChain, rows: seq, objects: BigInt(nextObjects), bytes: BigInt(nextBytes) }));
    return () => {
      checkSpace(byteCount, true);
      sql('INSERT INTO rows VALUES (?,?,?,?,?,?,?,?)').run(
        c.id, c.archiveId, seq, encode('Row', row), row.messageId, s.accountId, s.deviceId, c.memberRev,
      );
      for (const [ordinal, ref] of input.refs.entries()) {
        const updated = sql('UPDATE objects SET state=2,stageExpiry=NULL WHERE conversationId=? AND archiveId=? AND hash=? AND state=1')
          .run(c.id, c.archiveId, ref.hash).changes;
        check(updated === 1, 'CONFLICT');
        sql('INSERT INTO refs VALUES (?,?,?,?,?,?,?,?,?)').run(
          c.id, c.archiveId, seq, ordinal, ref.hash, ref.purpose, ref.objectId, ref.chunkIndex, ref.chunkCount,
        );
      }
      const updated = sql('UPDATE conversations SET manifestDigest=?,highSeq=?,usedBytes=? '
        + 'WHERE id=? AND archiveId=? AND epoch=? AND memberRev=? AND generation=? AND state=1 AND highSeq=?')
        .run(head, seq, nextBytes, c.id, c.archiveId, c.epoch, c.memberRev, c.generation, c.highSeq).changes;
      check(updated === 1, 'STALE');
      sql('UPDATE archives SET manifestDigest=?,chain=?,rowCount=?,objectCount=?,byteCount=? WHERE conversationId=? AND archiveId=?')
        .run(head, nextChain, seq, nextObjects, nextBytes, c.id, c.archiveId);
      return { seq, head };
    };
  }

  function list(s, input) {
    const { c } = currentArchive(s, input.conversationId, input.epoch);
    const after = input.after > BigInt(maxRows) ? BigInt(maxRows) : input.after;
    const rows = [];
    let size = 32;
    const page = sql('SELECT row FROM rows WHERE conversationId=? AND archiveId=? AND seq>? ORDER BY seq LIMIT 17')
      .all(c.id, c.archiveId, after);
    for (const { row } of page) {
      if (rows.length === 16 || size + row.length + 4 > 320 * 1024) break;
      rows.push(decode('Row', row));
      size += row.length + 4;
    }
    return { rows, more: Number(page.length > rows.length) };
  }

  function get(s, input) {
    const { c } = dataScope(s, input.scope);
    const selected = sql('SELECT o.envelope FROM objects o JOIN refs r ON r.conversationId=o.conversationId '
      + 'AND r.archiveId=o.archiveId AND r.hash=o.hash WHERE o.conversationId=? AND o.archiveId=? AND o.hash=? AND o.state=2')
      .get(c.id, c.archiveId, input.hash);
    check(selected, 'ABSENT');
    check(same(hash(selected.envelope), input.hash), 'UNAVAILABLE');
    return { object: decode('Envelope', selected.envelope) };
  }

  const routes = new Map([
    ['device/enroll', enrollment],
    ['device/pending', (s, _input, now) => ({ entries: pendingEnrollments(s.accountId, now)
      .filter((row) => s.level === 3 || same(row.ownerSession, s.publicId))
      .map((row) => encode('Pending', { enroll: decode('Enroll', row.enroll), sig: row.sig })) })],
    ['device/welcome', (s, input, now) => memberEvent(s, input, now, 1)],
    ['device/revoke', (s, input, now) => memberEvent(s, input, now, 2)],
    ['device/deliver', deliver],
    ['roster', roster],
    ['contact', contact],
    ['invite', invitePeer],
    ['invite/accept', acceptInvite],
    ['invite/finish', activateInvite],
    ['conversations', summaries],
    ['keys', keys],
    ['put', put],
    ['append', append],
    ['list', list],
    ['get', get],
    ['append/status', (s, input) => {
      const { c } = currentArchive(s, input.conversationId, input.epoch);
      const found = sql('SELECT seq FROM rows WHERE conversationId=? AND archiveId=? AND messageId=? AND originalDevice=?')
        .get(c.id, c.archiveId, input.messageId, s.deviceId);
      return found ? { present: 1, seq: BigInt(found.seq), head: c.manifestDigest }
        : { present: 0, seq: 0n, head: Buffer.alloc(64) };
    }],
    ['quota', (s, { conversationId }) => {
      const c = conversation(s, conversationId);
      const { archive } = currentArchive(s, conversationId, c.epoch);
      return { usedBytes: BigInt(archive.byteCount), maxBytes: BigInt(maxArchiveBytes),
        usedRows: archive.rowCount, maxRows, usedObjects: archive.objectCount, maxObjects };
    }],
    ['reset/status', (s, { conversationId }) => {
      const c = conversation(s, conversationId);
      const decision = sql('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch=?').get(c.id, c.epoch);
      check(decision, 'UNAVAILABLE');
      return { status: { state: c.state, epoch: c.epoch, archiveId: c.archiveId, manifest: c.manifestDigest,
        memberRev: c.memberRev, generation: c.generation, cutoffMs: BigInt(c.deadline ?? 0), entries: [], receipt: decision.receipt } };
    }],
    ['@ws-state', (s, { conversationId }) => {
      const c = conversation(s, conversationId);
      currentArchive(s, conversationId, c.epoch);
      return { highSeq: c.highSeq, revision: c.memberRev, low: c.lowAccount, high: c.highAccount };
    }],
    ['roster/snapshot', (s, input) => {
      const c = conversation(s, input.conversationId);
      const snapshot = sql('SELECT * FROM rosters WHERE conversationId=? AND memberRev=?').get(c.id, input.memberRev);
      check(snapshot, 'ABSENT');
      return { fromAccount: c.lowAccount, fromRevision: snapshot.lowRevision, fromHead: snapshot.lowHead,
        toAccount: c.highAccount, toRevision: snapshot.highRevision, toHead: snapshot.highHead };
    }],
    ['reset/lineage', (s, input) => {
      const c = conversation(s, input.conversationId);
      const rows = sql('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch>? ORDER BY destinationEpoch LIMIT 5')
        .all(c.id, input.afterEpoch);
      return { proofs: rows.slice(0, 4).map(({ receipt }) => receipt), more: Number(rows.length > 4) };
    }],
    ['reset/adopt', adopt],
    ['reset/adoptions', (s, { conversationId, epoch }) => {
      const c = conversation(s, conversationId);
      check(c.state === 1 && c.epoch === epoch && deliveryFor(c, s.deviceId), 'DENIED');
      const rows = sql('SELECT a.proof FROM adoptions a JOIN devices d ON d.id=a.deviceId '
        + 'WHERE a.conversationId=? AND a.epoch=? AND d.revokeRev IS NULL ORDER BY a.deviceId LIMIT 10').all(c.id, epoch);
      return { entries: rows.map(({ proof }) => proof) };
    }],
  ]);
  return { routes, currentArchive };
}

function operations(db, guard, volume, operator) {
  const statements = new Map();
  let site;
  let guardPending = false;
  function sql(text) {
    if (!statements.has(text)) statements.set(text, db.prepare(text));
    return statements.get(text);
  }

  function transaction(work) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      if (error.errcode === sqliteFull) throw new ChaffError('LIMIT');
      throw error;
    }
  }

  function guardedTransaction(digest, work) {
    const stateQuery = sql('SELECT * FROM guarded_state WHERE singleton=1');
    stateQuery.setReadBigInts(true);
    const old = stateQuery.get();
    const counter = old.counter + 1n;
    check(counter <= 0x7fffffffffffffffn, 'UNAVAILABLE');
    guardPending = true;
    guard.exec('BEGIN IMMEDIATE');
    try {
      const changed = guard.prepare('UPDATE guarded_state SET counter=?, lastOpDigest=? '
        + 'WHERE singleton=1 AND installationId=? AND counter=? AND lastOpDigest=?')
        .run(counter, digest, old.installationId, old.counter, old.lastOpDigest).changes;
      check(changed === 1, 'UNAVAILABLE');
      guard.exec('COMMIT');
    } catch (error) {
      if (guard.isTransaction) guard.exec('ROLLBACK');
      throw error;
    }
    const result = transaction(() => {
      const value = work();
      const changed = sql('UPDATE guarded_state SET counter=?, lastOpDigest=? '
        + 'WHERE singleton=1 AND installationId=? AND counter=? AND lastOpDigest=?')
        .run(counter, digest, old.installationId, old.counter, old.lastOpDigest).changes;
      check(changed === 1, 'UNAVAILABLE');
      return value;
    });
    guardPending = false;
    return result;
  }

  function activeDevice(accountId, deviceId) {
    return sql('SELECT signPk FROM devices WHERE accountId=? AND id=? AND revokeRev IS NULL').get(accountId, deviceId);
  }

  function activeSession(session, now) {
    if (!session || session.revoked || now >= session.idleUntil || now >= session.absoluteUntil) return undefined;
    if (session.level === 3 && !activeDevice(session.accountId, session.deviceId)) return undefined;
    return session;
  }

  function scopedSession(call, now) {
    const s = activeSession(sql('SELECT * FROM sessions WHERE publicId=?').get(call.sessionId), now);
    check(s && same(s.accountId ?? zero, call.accountId) && same(s.deviceId ?? zero, call.deviceId));
    return s;
  }

  function touch(session, now) {
    if (session.level === 1) return session;
    const idleUntil = Math.min(session.absoluteUntil, Math.max(session.idleUntil, now + 30 * minute));
    if (idleUntil > session.idleUntil) {
      sql('UPDATE sessions SET idleUntil=? WHERE publicId=?').run(idleUntil, session.publicId);
      session.idleUntil = idleUntil;
    }
    return session;
  }

  function cleanup(now) {
    sql('DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions '
      + 'WHERE revoked=1 OR idleUntil<=? ORDER BY idleUntil LIMIT 64)').run(now);
    sql('DELETE FROM challenges WHERE rowid IN (SELECT rowid FROM challenges '
      + 'WHERE consumed=1 OR deadline<=? ORDER BY deadline LIMIT 64)').run(now);
    sql('DELETE FROM throttles WHERE rowid IN (SELECT rowid FROM throttles WHERE window<=? ORDER BY window LIMIT 64)')
      .run(now - 60 * minute);
    sql('DELETE FROM operations WHERE rowid IN (SELECT rowid FROM operations WHERE expires<=? ORDER BY expires LIMIT 64)')
      .run(now);
    sql('DELETE FROM objects WHERE rowid IN (SELECT rowid FROM objects WHERE state=1 AND stageExpiry<=? ORDER BY stageExpiry LIMIT 64)')
      .run(now);
  }

  function newSession(material, level, accountId, deviceId, now) {
    const absoluteUntil = now + (level === 1 ? challengeLifetime : 12 * 60 * minute);
    const idleUntil = level === 1 ? absoluteUntil : now + 30 * minute;
    check(sql('SELECT count(*) AS total FROM sessions').get().total < sessionLimit, 'UNAVAILABLE');
    sql('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,0,0)').run(
      material.tokenHash, material.publicId, accountId, deviceId, material.csrfHash, level, now, idleUntil, absoluteUntil,
    );
    return { publicId: material.publicId, idleUntil };
  }

  function rotate(s, material, level, accountId, deviceId, now) {
    sql('UPDATE sessions SET revoked=1 WHERE publicId=?').run(s.publicId);
    sql('DELETE FROM challenges WHERE sessionId=?').run(s.publicId);
    return newSession(material, level, accountId, deviceId, now);
  }

  function rate(key, now, duration, limit, code = 'BUSY') {
    const count = sql('SELECT coalesce(sum(count),0) AS total FROM throttles WHERE bucketKey=? AND window>?')
      .get(key, now - duration).total;
    check(count < limit, code);
  }

  function throttleCapacity(rows) {
    check(sql('SELECT count(*) AS total FROM throttles').get().total <= throttleLimit - rows, 'UNAVAILABLE');
  }

  function charge(key, now) {
    throttleCapacity(1);
    sql('INSERT INTO throttles VALUES (?,?,1) ON CONFLICT(bucketKey,window) DO UPDATE SET count=count+1')
      .run(key, now);
  }

  function release(key, window) {
    const deleted = sql('DELETE FROM throttles WHERE bucketKey=? AND window=? AND count=1').run(key, window).changes;
    if (!deleted) sql('UPDATE throttles SET count=count-1 WHERE bucketKey=? AND window=? AND count>1').run(key, window);
  }

  function insertChallenge(s, args, action, accountId, now, extra = {}) {
    const outstanding = sql('SELECT count(*) AS total FROM challenges '
      + 'WHERE sessionId=? AND action=? AND consumed=0 AND deadline>?').get(s.publicId, action, now).total;
    check(outstanding < 2, 'BUSY');
    check(sql('SELECT count(*) AS total FROM challenges').get().total < 1024, 'UNAVAILABLE');
    const deadline = Math.min(now + challengeLifetime, s.idleUntil);
    sql('INSERT INTO challenges (id, sessionId, action, accountId, origin, rpId, deadline, consumed, handle, '
      + 'passwordBlob, authRevision, throttleAccount, throttleIp, throttleWindow) VALUES (?,?,?,?,?,?,?,0,?,?,?,?,?,?)')
      .run(args.id, s.publicId, action, accountId, args.origin, args.rpId, deadline,
        extra.handle ?? null, extra.passwordBlob ?? null, extra.authRevision ?? null,
        extra.throttleAccount ?? null, extra.throttleIp ?? null, extra.throttleWindow ?? null);
    return deadline;
  }

  function pending(s, args, now) {
    const row = sql('SELECT * FROM challenges WHERE id=? AND sessionId=? AND action=? AND origin=? AND rpId=? '
      + 'AND consumed=0 AND deadline>?').get(args.id, s.publicId, args.action, args.origin, args.rpId, now);
    check(row && (s.level === 1 ? ['register', 'login'].includes(row.action) : same(row.accountId, s.accountId)));
    return row;
  }

  function useChallenge(challenge) {
    check(sql('UPDATE challenges SET consumed=1, handle=NULL, passwordBlob=NULL WHERE id=? AND consumed=0')
      .run(challenge.id).changes === 1);
  }

  function accountById(id) {
    return sql('SELECT id, handle, passwordBlob, authRevision FROM accounts WHERE id=?').get(id);
  }

  function descriptors(id) {
    return sql('SELECT credentialId, transports FROM credentials WHERE accountId=? ORDER BY credentialId LIMIT 32').all(id);
  }

  function credential(accountId, id) {
    const result = sql('SELECT * FROM credentials WHERE accountId=? AND credentialId=?').get(accountId, id);
    check(result);
    return result;
  }

  function addCredential(accountId, data) {
    check(!sql('SELECT 1 FROM credentials WHERE credentialId=?').get(data.id), 'CONFLICT');
    check(sql('SELECT count(*) AS total FROM credentials WHERE accountId=?').get(accountId).total < credentialLimit, 'LIMIT');
    sql('INSERT INTO credentials VALUES (?,?,?,?,?,?,?)')
      .run(data.id, accountId, data.publicKey, data.counter, data.transports, data.deviceType, data.backedUp);
  }

  function assertCounter(accountId, data) {
    check(sql('UPDATE credentials SET counter=?, backedUp=? WHERE credentialId=? AND accountId=? AND counter=? AND deviceType=?')
      .run(data.counter, data.backedUp, data.id, accountId, data.priorCounter, data.deviceType).changes === 1);
  }

  function optionAccount(s, action, now) {
    check(s.level >= 2, 'DENIED');
    if (action === 'passkey-add') check(s.level === 3 && now < s.uvUntil, 'DENIED');
    if (action === 'bind' || action === 'enroll') check(s.level === 2, 'DENIED');
    check(['uv', 'passkey-add', 'bind', 'enroll'].includes(action), 'INVALID');
  }

  function commandAuthority(s, args, now) {
    check(s.level === 3 && now < s.uvUntil, 'DENIED');
    check(args.expires > now && args.expires <= now + 120_000, 'AUTH');
    return activeDevice(s.accountId, s.deviceId);
  }

  function replay(op, s, args) {
    const previous = sql('SELECT digest, op, result FROM operations WHERE accountId=? AND deviceId=? AND requestId=?')
      .get(s.accountId, s.deviceId, args.requestId);
    if (!previous) return undefined;
    check(previous.op === op && same(previous.digest, args.digest), 'CONFLICT');
    return previous.result;
  }

  function mutateCredentials(op, s, args, now) {
    commandAuthority(s, args, now);
    const previous = replay(op, s, args);
    if (previous) return previous;
    if (op === 'auth/password') {
      sql('UPDATE accounts SET passwordBlob=? WHERE id=?').run(args.passwordBlob, s.accountId);
    } else if (op === 'auth/passkey-add') {
      const challenge = pending(s, args, now);
      check(same(accountById(s.accountId)?.passwordBlob, args.verifiedPasswordBlob));
      addCredential(s.accountId, args.credential);
      useChallenge(challenge);
    } else {
      credential(s.accountId, args.credentialId);
      check(sql('SELECT count(*) AS total FROM credentials WHERE accountId=?').get(s.accountId).total > 1, 'CONFLICT');
      sql('DELETE FROM credentials WHERE accountId=? AND credentialId=?').run(s.accountId, args.credentialId);
    }
    sql('UPDATE accounts SET authRevision=authRevision+1 WHERE id=?').run(s.accountId);
    sql('UPDATE sessions SET revoked=1 WHERE accountId=?').run(s.accountId);
    sql('DELETE FROM challenges WHERE accountId=?').run(s.accountId);
    sql('INSERT INTO operations VALUES (?,?,?,?,?,?,?)')
      .run(s.accountId, s.deviceId, args.requestId, args.digest, op, args.result, args.expires + 120_000);
    return args.result;
  }

  const epochs = epochOperations({ sql, activeDevice, rate, charge, throttleCapacity, volume, operator });
  const { routes: identity, currentArchive } = membershipOperations({
    sql, activeDevice, activeSession, pending, useChallenge, rate, charge, volume,
    retireCandidates: epochs.retireCandidates,
  });
  for (const [op, handler] of epochs.routes) identity.set(op, handler);
  const ordinaryPut = identity.get('put');
  identity.set('put', (s, input, now) => (input.scope.target === 2 ? epochs.stageSlot : ordinaryPut)(s, input, now));

  function reconcileResets(conversationId) {
    const due = transaction(() => {
      const now = Date.now();
      epochs.expireAbandoned(now);
      epochs.collectRetired();
      return epochs.tick(now);
    });
    for (const { row, now } of due) {
      if (conversationId && !same(row.id, conversationId)) continue;
      const operation = createHash('sha3-512').update('publish\0').update(row.cohort).digest();
      guardedTransaction(operation, () => epochs.election(row, now));
    }
    if (conversationId) {
      const current = sql('SELECT epoch FROM conversations WHERE id=?').get(conversationId);
      const committed = current && current.epoch > 1 && sql('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch=?')
        .get(conversationId, current.epoch);
      check(committed, 'STALE');
      return committed.receipt;
    }
  }

  function identityOperation(op, call, now, { trustedActor = false, preflight = false } = {}) {
    const s = scopedSession(call, now);
    const isSigned = signedIdentityRoutes.has(op);
    let request = call.request;
    let authorization;
    check(s.level >= 2, 'DENIED');
    if (isSigned) {
      check(s.level === 3, 'DENIED');
      if (op === 'device/welcome' || op === 'device/revoke') check(s.uvUntil > now, 'DENIED');
      if (!trustedActor) {
        const { command, sig } = decode('SignedCommand', request);
        const expires = Number(command.expiresMs);
        check(command.op === op && same(command.sessionId, s.publicId) && same(command.deviceId, s.deviceId), 'INVALID');
        check(expires > now && expires <= now + 120_000, 'AUTH');
        const bytes = encode('Command', command);
        check(verifySignature(sig, bytes, activeDevice(s.accountId, s.deviceId).signPk), 'INVALID');
        authorization = { requestId: command.requestId, digest: hash(bytes), expires, command, sig };
        request = command.payload;
      }
      if (op === 'recovery/resume') check(s.uvUntil > now, 'DENIED');
      if (op === 'reset/request') {
        const { offer } = decode('Q-reset-request', request);
        if (decode('Offer', offer).mode === 3) check(s.uvUntil > now, 'DENIED');
      }
    }
    const suffix = op.replaceAll('/', '-');
    const input = decode('Q-' + suffix, request);
    if (authorization && signedIdentityWrites.has(op)) {
      const previous = replay(op, s, authorization);
      if (previous) {
        if (preflight) return [];
        if (op === 'append') currentArchive(s, input.conversationId, input.epoch, input.archiveId);
        if (op === 'put' && input.scope.target === 0) {
          currentArchive(s, input.scope.conversationId, input.scope.epoch, input.scope.archiveId);
        }
        if (op === 'put' && input.scope.target === 2) epochs.authorizeScope(s, input.scope, now);
        if (['recovery/row', 'recovery/deliver', 'recovery/ready'].includes(op)) {
          epochs.authorizeCandidate(s, input.t, now);
        }
        return previous;
      }
    }
    const plan = identity.get(op)(s, input, now, site, authorization);
    if (preflight) return plan?.freezeTargets ?? [];
    const guarded = guardedIdentityWrites.has(op) || plan?.guarded === true;
    const commit = () => {
      touch(scopedSession(call, now), now);
      cleanup(now);
      const value = plan?.apply ? plan.apply() : typeof plan === 'function' ? plan() : plan;
      if (op === 'contact' && value === undefined) return undefined;
      const output = encode('P-' + suffix, value);
      if (authorization && signedIdentityWrites.has(op)) {
        const expires = guarded ? null : op === 'contact' ? now + challengeLifetime : authorization.expires + 120_000;
        sql('INSERT INTO operations VALUES (?,?,?,?,?,?,?)')
          .run(s.accountId, s.deviceId, authorization.requestId, authorization.digest, op, output, expires);
      }
      return output;
    };
    if (guarded) return guardedTransaction(authorization?.digest ?? hash(request), commit);
    const response = transaction(commit);
    if (response === undefined) throw new ChaffError('ABSENT');
    return response;
  }

  // Network routing never selects an internal job name. Scope and expiry are checked
  // after asynchronous verification, inside the same transaction as each mutation.
  const scoped = new Map([
    ['@register-admit', (s, args, now) => {
      check(s.level === 1, 'DENIED');
      rate(args.ipKey, now, minute, 10);
      charge(args.ipKey, now);
    }],
    ['register', (s, args, now) => {
      check(s.level === 1, 'DENIED');
      sql('DELETE FROM challenges WHERE handle=? AND deadline<=?').run(args.handle, now);
      check(!sql('SELECT 1 FROM accounts WHERE handle=?').get(args.handle)
        && !sql('SELECT 1 FROM challenges WHERE handle=?').get(args.handle), 'CONFLICT');
      return insertChallenge(s, args, 'register', args.accountId, now, args);
    }],
    ['@challenge', (s, args, now) => {
      const challenge = pending(s, args, now);
      return (args.action === 'login' || args.action === 'uv')
        ? { challenge, credential: credential(challenge.accountId, args.credentialId) }
        : { challenge };
    }],
    ['register/finish', (s, args, now) => {
      check(s.level === 1, 'DENIED');
      const challenge = pending(s, args, now);
      check(same(challenge.accountId, args.device.accountId));
      check(!sql('SELECT 1 FROM devices WHERE id=? OR signPk=? OR kemPk=?')
        .get(args.device.deviceId, args.device.signPk, args.device.kemPk), 'CONFLICT');
      sql('INSERT INTO accounts (id,handle,passwordBlob,genesis,genesisSig,revision,head) VALUES (?,?,?,?,?,1,?)')
        .run(challenge.accountId, challenge.handle, challenge.passwordBlob, args.genesis, args.genesisSig, args.head);
      sql('INSERT INTO devices VALUES (?,?,?,?,1,NULL)')
        .run(args.device.deviceId, challenge.accountId, args.device.signPk, args.device.kemPk);
      addCredential(challenge.accountId, args.credential);
      useChallenge(challenge);
      return rotate(s, args.material, 2, challenge.accountId, null, now);
    }],
    ['@login-admit', (s, args, now) => {
      check(s.level === 1, 'DENIED');
      rate(args.throttleAccount, now, loginWindow, 5);
      rate(args.throttleIp, now, loginWindow, 10);
      charge(args.throttleAccount, now);
      charge(args.throttleIp, now);
      const account = sql('SELECT id, passwordBlob, authRevision FROM accounts WHERE handle=?').get(args.handle);
      return { account, credentials: account ? descriptors(account.id) : [], window: now };
    }],
    ['@login-release', (_s, args) => {
      release(args.throttleAccount, args.throttleWindow);
      release(args.throttleIp, args.throttleWindow);
    }],
    ['login', (s, args, now) => {
      check(s.level === 1, 'DENIED');
      check(accountById(args.accountId)?.authRevision === args.authRevision);
      return insertChallenge(s, args, 'login', args.accountId, now, args);
    }],
    ['@login-failed', (s, args, now) => useChallenge(pending(s, args, now))],
    ['login/finish', (s, args, now) => {
      check(s.level === 1, 'DENIED');
      const challenge = pending(s, args, now);
      check(accountById(challenge.accountId)?.authRevision === challenge.authRevision);
      assertCounter(challenge.accountId, args.credential);
      useChallenge(challenge);
      release(challenge.throttleAccount, challenge.throttleWindow);
      release(challenge.throttleIp, challenge.throttleWindow);
      return { ...rotate(s, args.material, 2, challenge.accountId, null, now), accountId: challenge.accountId };
    }],
    ['@options-admit', (s, args, now) => {
      optionAccount(s, args.action, now);
      rate(args.key, now, minute, 10);
      charge(args.key, now);
      return { credentials: descriptors(s.accountId), handle: accountById(s.accountId).handle };
    }],
    ['auth/options', (s, args, now) => {
      optionAccount(s, args.action, now);
      return insertChallenge(s, args, args.action, s.accountId, now);
    }],
    ['auth/verify', (s, args, now) => {
      check(s.level >= 2, 'DENIED');
      const challenge = pending(s, args, now);
      assertCounter(s.accountId, args.credential);
      useChallenge(challenge);
      const until = Math.min(s.absoluteUntil, now + challengeLifetime);
      sql('UPDATE sessions SET uvUntil=? WHERE publicId=?').run(until, s.publicId);
      return until;
    }],
    ['@bind-key', (s, args, now) => {
      const challenge = pending(s, args, now);
      check(s.level === 2 && challenge.deadline === args.expires);
      const device = activeDevice(s.accountId, args.deviceId);
      check(device);
      return device.signPk;
    }],
    ['auth/bind', (s, args, now) => {
      const challenge = pending(s, args, now);
      check(s.level === 2 && challenge.deadline === args.expires);
      check(same(activeDevice(s.accountId, args.deviceId)?.signPk, args.verifiedKey));
      useChallenge(challenge);
      return rotate(s, args.material, 3, s.accountId, args.deviceId, now);
    }],
    ['@command-authority', (s, args, now) => {
      const device = commandAuthority(s, args, now);
      return { signPk: device.signPk, passwordBlob: accountById(s.accountId).passwordBlob };
    }],
    ['@operation', (s, args, now) => {
      commandAuthority(s, args, now);
      return replay(args.op, s, args);
    }],
    ['auth/password', (s, args, now) => mutateCredentials('auth/password', s, args, now)],
    ['auth/passkey-add', (s, args, now) => mutateCredentials('auth/passkey-add', s, args, now)],
    ['auth/passkey-remove', (s, args, now) => mutateCredentials('auth/passkey-remove', s, args, now)],
    ['logout', (s) => {
      sql('UPDATE sessions SET revoked=1 WHERE publicId=?').run(s.publicId);
      sql('DELETE FROM challenges WHERE sessionId=?').run(s.publicId);
    }],
  ]);

  return (op, input) => {
    check(!guardPending, 'UNAVAILABLE');
    if (op === '@identity-site') {
      check(!site, 'CONFLICT');
      site = deserialize(input);
      return;
    }
    if (op === '@reset-tick') return reconcileResets();
    if (op === '@reset-winner') return reconcileResets(input);
    if (op === '@freeze-scope') {
      check(site, 'UNAVAILABLE');
      const call = decode('DbCall', input);
      const { command } = decode('SignedCommand', call.request);
      check(freezeOperations.has(command.op), 'INVALID');
      return identityOperation(command.op, call, Date.now(), { preflight: true });
    }
    if (op === '@ws-state') {
      const call = decode('DbCall', input);
      const now = Date.now();
      const s = scopedSession(call, now);
      check(s.level === 3, 'DENIED');
      return identity.get(op)(s, decode('Subscribe', call.request), now);
    }
    if (identity.has(op)) {
      check(site, 'UNAVAILABLE');
      return identityOperation(op, decode('DbCall', input), Date.now());
    }
    const trusted = new Map([['@device-welcome', 'device/welcome'], ['@device-revoke', 'device/revoke'],
      ['@put', 'put'], ['@append', 'append'], ['@list', 'list'], ['@get', 'get'],
      ['@reset-request', 'reset/request'], ['@reset-accept', 'reset/accept'], ['@reset-ready', 'recovery/ready'],
      ['@recovery-get', 'recovery/get']]);
    if (trusted.has(op)) {
      check(site, 'UNAVAILABLE');
      return identityOperation(trusted.get(op), decode('DbCall', input), Date.now(), { trustedActor: true });
    }
    if (op === '@session') {
      const tokenHash = deserialize(input);
      check(tokenHash instanceof Uint8Array && tokenHash.length === 64, 'INVALID');
      return activeSession(sql('SELECT * FROM sessions WHERE tokenHash=?').get(tokenHash), Date.now());
    }
    if (op === 'bootstrap') {
      return transaction(() => {
        const now = Date.now();
        cleanup(now);
        const args = deserialize(input);
        const s = args.tokenHash && activeSession(sql('SELECT * FROM sessions WHERE tokenHash=?').get(args.tokenHash), now);
        return s ? { session: touch(s, now), created: false }
          : { session: newSession(args.material, 1, null, null, now), created: true };
      });
    }
    const handler = scoped.get(op);
    check(handler, 'INVALID');
    const call = decode('DbCall', input);
    const args = deserialize(call.request);
    return transaction(() => {
      const now = Date.now();
      cleanup(now);
      return handler(touch(scopedSession(call, now), now), args, now);
    });
  };
}

if (!isMainThread && workerData?.port) {
  const { port, appPath, guardPath, builtPin } = workerData;
  let pair;
  let dispatch;
  let operator;
  port.on('message', ({ id, op, input }) => {
    try {
      let result;
      if (op === 'startup' && !pair) {
        pair = openPair(appPath, guardPath);
        operator = admissionSigner(pair.app, builtPin);
        validatePublishedState(pair.app, operator);
        dispatch = operations(pair.app, pair.guard, dirname(appPath), operator);
        dispatch('@reset-tick', new Uint8Array());
      } else if (op === 'close' && pair) {
        try {
          pair.app.exec('PRAGMA wal_checkpoint(TRUNCATE)');
        } finally {
          operator?.dispose();
          pair.app.close();
          pair.guard.close();
        }
      } else {
        check(dispatch && op !== 'startup' && op !== 'close', 'UNAVAILABLE');
        result = dispatch(op, input);
      }
      const output = serialize(result);
      check(output.length <= maxBytes, 'LIMIT');
      port.postMessage({ id, output });
    } catch (error) {
      port.postMessage({ id, error: error instanceof ChaffError ? error.code : 'UNAVAILABLE' });
    }
    // The parent terminates this worker after receiving the close acknowledgement.
  });
}
