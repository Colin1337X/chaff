import { createHash, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { statfsSync } from 'node:fs';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { decode, encode } from '../shared/encoding.js';
import { verifyAdmission } from '../shared/admission.js';
import { ChaffError } from '../shared/errors.js';

const minute = 60_000;
const hour = 60 * minute;
const lease = 10 * minute;
const replacementCooldown = minute;
const open = 1;
const normalLocked = 2;
const emergencyLocked = 3;
const stalledNormal = 4;
const stalledEmergency = 5;
const offered = 1;
const migrating = 2;
const ready = 3;
const winner = 4;
const invalid = 6;
const empty = new Uint8Array();
const hash = (bytes) => createHash('sha3-512').update(bytes).digest();

function check(condition, code) {
  if (!condition) throw new ChaffError(code);
}

function same(left, right) {
  return left instanceof Uint8Array && right instanceof Uint8Array && left.length === right.length && timingSafeEqual(left, right);
}

function signature(bytes, sig, publicKey) {
  if (!publicKey) return false;
  try {
    return ml_dsa87.verify(sig, bytes, publicKey);
  } catch {
    return false;
  }
}

export function epochOperations({ sql, activeDevice, rate, charge, throttleCapacity, volume, operator }) {
  function conversation(actor, id) {
    const current = sql('SELECT * FROM conversations WHERE id=? AND (lowAccount=? OR highAccount=?)')
      .get(id, actor.accountId, actor.accountId);
    check(current, 'DENIED');
    return current;
  }

  function peer(current, account) {
    return same(current.lowAccount, account) ? current.highAccount : current.lowAccount;
  }

  function verifyTransition(current, transition) {
    check(transition.sourceEpoch === current.epoch && transition.destinationEpoch === current.epoch + 1
      && same(transition.sourceManifestDigest, current.manifestDigest) && transition.membershipRevision === current.memberRev
      && !same(transition.archiveId, current.archiveId), 'STALE');
  }

  function clock(current, time) {
    if (!current.cohort) return time;
    const now = sql('SELECT observedMs FROM cohorts WHERE id=?').get(current.cohort);
    check(now, 'UNAVAILABLE');
    return Math.max(now.observedMs, time);
  }

  function currentDelivery(current, actor) {
    return sql('SELECT 1 FROM deliveries WHERE conversationId=? AND archiveId=? AND recipientDevice=?')
      .get(current.id, current.archiveId, actor.deviceId);
  }

  function attemptKey(actor) {
    return createHash('sha256').update('reset-attempt\0').update(actor.accountId).digest();
  }

  function replacementKey(actor) {
    return createHash('sha256').update('reset-replacement\0').update(actor.accountId).digest();
  }

  function electionCount(current, now) {
    return sql('SELECT count(*) AS total FROM cohorts WHERE conversationId=? AND locked=1 AND startedMs>?')
      .get(current.id, now - hour).total;
  }

  function newCohort(current, mode, generation, now, locked) {
    const id = randomBytes(32);
    sql('INSERT INTO cohorts VALUES (?,?,?,?,?,?,?,?,?,?,NULL,?)').run(id, current.id, current.archiveId, current.epoch,
      current.manifestDigest, current.memberRev, generation, mode, now, now, Number(locked));
    return id;
  }

  function attest(current, cohortId, offer, offerBytes, answer, offeredMs, admittedMs) {
    const { generation } = sql('SELECT generation FROM cohorts WHERE id=?').get(cohortId);
    const roster = sql('SELECT lowRevision,lowHead,highRevision,highHead FROM rosters WHERE conversationId=? AND memberRev=?')
      .get(current.id, current.memberRev);
    const previous = sql('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch=?').get(current.id, current.epoch);
    const admission = {
      installationId: operator.pin.installationId, keyDigest: hash(encode('OperatorPin', operator.pin)), cohortId,
      generation, mode: offer.mode, t: offer.t, sourceArchive: current.archiveId, sourceRows: current.highSeq,
      previousProofDigest: hash(previous.receipt), offerDigest: hash(offerBytes), answerDigest: answer ? hash(answer) : Buffer.alloc(64),
      offeredMs: BigInt(offeredMs), admittedMs: BigInt(admittedMs), lowAccount: current.lowAccount, highAccount: current.highAccount,
      ...roster,
    };
    return encode('SignedAdmission', { admission, sig: operator.sign(admission) });
  }

  function stageOffer(current, cohort, actor, offer, wire, sig, state, now, attempt = 1) {
    sql('INSERT INTO candidates (resetId,cohort,conversationId,transition,accountId,mode,offer,offerSig,state,attempt,leaseExpiry) '
      + 'VALUES (?,?,?,?,?,?,?,?,?,?,?)').run(offer.t.resetId, cohort, offer.t.conversationId, encode('Transition', offer.t),
      actor.accountId, offer.mode, wire, sig, state, attempt, now + lease);
    const stamp = state === migrating ? attest(current, cohort, offer, wire, undefined, now, now) : null;
    sql('INSERT INTO admissions VALUES (?,?,?)').run(offer.t.resetId, now, stamp);
    if (stamp) newStage(offer.t, actor.accountId);
  }

  function newStage(t, owner) {
    const chain = hash(encode('EmptyArchive', { conversationId: t.conversationId, epoch: t.destinationEpoch, archiveId: t.archiveId }));
    const manifest = hash(encode('ArchiveEnd', { chain, rows: 0n, objects: 0n, bytes: 0n }));
    sql('INSERT INTO archives VALUES (?,?,?,?,?,?,1,?,?,0,0,0)')
      .run(t.conversationId, t.archiveId, t.destinationEpoch, t.sourceManifestDigest, t.membershipRevision,
        owner, manifest, chain);
  }

  function freeze(current, cohort, state, generation) {
    const changed = sql('UPDATE conversations SET state=?,generation=?,cohort=?,deadline=NULL,winner=NULL '
      + 'WHERE id=? AND archiveId=? AND epoch=? AND memberRev=? AND generation=? AND state=? AND manifestDigest=?')
      .run(state, generation, cohort, current.id, current.archiveId, current.epoch, current.memberRev,
        current.generation, current.state, current.manifestDigest).changes;
    check(changed === 1, 'STALE');
  }

  function retireCandidate(transition) {
    const t = decode('Transition', transition);
    sql('UPDATE archives SET state=4 WHERE conversationId=? AND archiveId=? AND state=1').run(t.conversationId, t.archiveId);
    sql('UPDATE candidates SET state=6 WHERE resetId=? AND state IN (1,2,3)').run(t.resetId);
  }

  function retireCandidates(current, except) {
    const obsolete = sql('SELECT transition FROM candidates WHERE conversationId=? AND state IN (2,3)').all(current.id);
    for (const { transition } of obsolete) {
      const t = decode('Transition', transition);
      if (!except || !same(except, t.resetId)) sql('UPDATE archives SET state=4 WHERE conversationId=? AND archiveId=? AND state=1')
        .run(current.id, t.archiveId);
    }
    if (except) {
      sql('UPDATE candidates SET state=6 WHERE conversationId=? AND resetId<>? AND state IN (1,2,3)').run(current.id, except);
    } else {
      sql('UPDATE candidates SET state=6 WHERE conversationId=? AND state IN (1,2,3)').run(current.id);
    }
  }

  function ensureNewStage(t) {
    check(!sql('SELECT 1 FROM archives WHERE conversationId=? AND archiveId=?').get(t.conversationId, t.archiveId), 'CONFLICT');
  }

  function replacement(current, actor, job, now) {
    check(job && job.retryAt !== null, 'CONFLICT');
    check(now >= job.retryAt, 'BUSY');
    const used = sql('SELECT 1 FROM candidates x JOIN cohorts h ON h.id=x.cohort '
      + 'WHERE x.conversationId=? AND x.accountId=? AND x.mode=? AND x.attempt>1 '
      + 'AND h.sourceEpoch=? AND h.sourceArchive=? AND h.sourceManifest=? AND h.memberRev=?')
      .get(current.id, actor.accountId, job.mode, current.epoch, current.archiveId, current.manifestDigest, current.memberRev);
    check(!used, 'LIMIT');
    const key = replacementKey(actor);
    rate(key, now, hour, 3);
    return key;
  }

  function previousAttempt(current, actor, mode) {
    return sql('SELECT x.transition, x.mode, x.attempt, x.retryAt FROM candidates x JOIN cohorts h ON h.id=x.cohort '
      + 'WHERE x.conversationId=? AND x.accountId=? AND x.mode=? AND h.locked=1 '
      + 'AND h.sourceEpoch=? AND h.sourceArchive=? AND h.sourceManifest=? AND h.memberRev=? '
      + 'ORDER BY x.attempt DESC,h.generation DESC LIMIT 1')
      .get(current.id, actor.accountId, mode, current.epoch, current.archiveId, current.manifestDigest, current.memberRev);
  }

  function request(actor, input, time) {
    check(operator, 'UNAVAILABLE');
    const offer = decode('Offer', input.offer);
    const current = conversation(actor, offer.t.conversationId);
    const now = clock(current, time);
    check(same(offer.issuer, actor.deviceId) && same(offer.peerAccount, peer(current, actor.accountId))
      && currentDelivery(current, actor), 'DENIED');
    verifyTransition(current, offer.t);
    if (current.epoch > 1) {
      const { receipt } = sql('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch=?')
        .get(current.id, current.epoch);
      try {
        decode('ReceiptV2', decode('Proof', receipt).receipt);
      } catch {
        throw new ChaffError('UNAVAILABLE');
      }
    }
    check(offer.expiresMs > BigInt(now) && offer.expiresMs <= BigInt(now + 2 * minute), 'STALE');
    check(signature(input.offer, input.sig, activeDevice(actor.accountId, actor.deviceId)?.signPk), 'INVALID');
    const earlier = sql('SELECT * FROM candidates WHERE resetId=?').get(offer.t.resetId);
    if (earlier) {
      check(same(earlier.accountId, actor.accountId) && same(earlier.offer, input.offer) && same(earlier.offerSig, input.sig), 'CONFLICT');
      check(earlier.state !== invalid, 'STALE');
      return { state: offer.mode === 2 ? open : emergencyLocked };
    }
    ensureNewStage(offer.t);
    const rateKey = attemptKey(actor);

    if (offer.mode === 2) {
      check(current.state === open || current.state === stalledNormal, 'LOCKED');
      rate(rateKey, now, minute, 5);
      const prior = sql('SELECT offer FROM candidates WHERE conversationId=? AND accountId=? AND state=1')
        .all(current.id, actor.accountId);
      const competing = prior.some(({ offer: bytes }) => {
        const previous = decode('Offer', bytes);
        return previous.expiresMs > BigInt(now) && same(previous.t.sourceManifestDigest, current.manifestDigest)
          && previous.t.membershipRevision === current.memberRev;
      });
      check(!competing, 'BUSY');
      check(electionCount(current, now) < 3, 'BUSY');
      const old = current.state === stalledNormal ? previousAttempt(current, actor, offer.mode) : undefined;
      if (current.state === stalledNormal) check(actor.uvUntil > now && old, 'DENIED');
      const retryKey = old && replacement(current, actor, old, now);
      return { apply: () => {
        charge(rateKey, now);
        if (retryKey) {
          charge(retryKey, now);
          retireCandidate(old.transition);
        }
        sql('UPDATE candidates SET state=6 WHERE conversationId=? AND accountId=? AND state=1').run(current.id, actor.accountId);
        const cohort = newCohort(current, 2, current.generation, now, false);
        stageOffer(current, cohort, actor, offer, input.offer, input.sig, offered, now, retryKey ? 2 : 1);
        return { state: current.state };
      } };
    }

    check(actor.uvUntil > now, 'DENIED');
    if ([emergencyLocked, stalledEmergency].includes(current.state) && current.cohort) {
      check(current.deadline === null || current.state === stalledEmergency, 'LOCKED');
      rate(rateKey, now, minute, 5);
      const prior = previousAttempt(current, actor, offer.mode);
      const retryKey = prior && replacement(current, actor, prior, now);
      const closedElection = current.deadline !== null;
      if (closedElection) {
        check(electionCount(current, now) < 3, 'BUSY');
        check(current.generation < 0xffffffff, 'LIMIT');
        throttleCapacity(retryKey ? 2 : 1);
      }
      return { guarded: closedElection, freezeTargets: closedElection ? [current.id] : [], apply: () => {
        charge(rateKey, now);
        if (retryKey) {
          charge(retryKey, now);
          retireCandidate(prior.transition);
        }
        let cohort = current.cohort;
        if (closedElection) {
          retireCandidates(current);
          const generation = current.generation + 1;
          cohort = newCohort(current, 3, generation, now, true);
          freeze(current, cohort, emergencyLocked, generation);
        } else {
          sql('UPDATE cohorts SET observedMs=? WHERE id=?').run(now, cohort);
          sql('UPDATE conversations SET state=? WHERE id=? AND cohort=?').run(emergencyLocked, current.id, cohort);
        }
        stageOffer(current, cohort, actor, offer, input.offer, input.sig, migrating, now, retryKey ? 2 : 1);
        return { state: emergencyLocked };
      } };
    }
    check(current.generation < 0xffffffff, 'LIMIT');
    // Emergency escalation closes admission even when the caller has used its
    // ordinary request or election budget. Replacement storage is admitted later.
    return { guarded: true, freezeTargets: [current.id], apply: () => {
      retireCandidates(current);
      const generation = current.generation + 1;
      const cohort = newCohort(current, 3, generation, now, true);
      freeze(current, cohort, emergencyLocked, generation);
      stageOffer(current, cohort, actor, offer, input.offer, input.sig, migrating, now);
      return { state: emergencyLocked };
    } };
  }

  function accept(actor, input, time) {
    const answer = decode('Answer', input.accept);
    check(same(answer.issuer, actor.deviceId)
      && signature(input.accept, input.sig, activeDevice(actor.accountId, actor.deviceId)?.signPk), 'INVALID');
    const candidates = sql('SELECT x.* FROM candidates x JOIN conversations c ON c.id=x.conversationId '
      + 'WHERE x.mode=2 AND x.state IN (1,2,3,4,6) AND (c.lowAccount=? OR c.highAccount=?)')
      .iterate(actor.accountId, actor.accountId);
    let accepted;
    for (const item of candidates) {
      if (same(answer.offerHash, hash(item.offer))) {
        accepted = item;
        break;
      }
    }
    check(accepted, 'STALE');
    const offer = decode('Offer', accepted.offer);
    const current = conversation(actor, offer.t.conversationId);
    const now = clock(current, time);
    check(same(offer.peerAccount, actor.accountId) && currentDelivery(current, actor), 'DENIED');
    check(signature(accepted.offer, accepted.offerSig, activeDevice(accepted.accountId, offer.issuer)?.signPk), 'INVALID');
    if (accepted.answer) {
      check(same(accepted.answer, input.accept) && same(accepted.answerSig, input.sig), 'CONFLICT');
      return { state: answer.accept === 1 ? normalLocked : open };
    }
    const eligiblePhase = accepted.attempt === 1 ? current.state === open : current.state === stalledNormal;
    check(accepted.state === offered && eligiblePhase && offer.expiresMs > BigInt(now), 'STALE');
    verifyTransition(current, offer.t);
    if (!answer.accept) return { apply: () => {
      sql('UPDATE candidates SET state=6,answer=?,answerSig=? WHERE resetId=? AND state=1')
        .run(input.accept, input.sig, accepted.resetId);
      return { state: current.state };
    } };
    check(current.generation < 0xffffffff, 'LIMIT');
    check(electionCount(current, now) < 3, 'BUSY');
    ensureNewStage(offer.t);
    const issued = sql('SELECT offeredMs FROM admissions WHERE resetId=?').get(accepted.resetId);
    check(operator && issued && issued.offeredMs <= now && BigInt(issued.offeredMs + 2 * minute) >= offer.expiresMs, 'UNAVAILABLE');
    return { guarded: true, freezeTargets: [current.id], apply: () => {
      retireCandidates(current, accepted.resetId);
      const generation = current.generation + 1;
      sql('UPDATE cohorts SET locked=1,generation=?,startedMs=?,observedMs=? WHERE id=? AND locked=0')
        .run(generation, now, now, accepted.cohort);
      freeze(current, accepted.cohort, normalLocked, generation);
      check(sql('UPDATE candidates SET state=2,answer=?,answerSig=?,leaseExpiry=? WHERE resetId=? AND state=1')
        .run(input.accept, input.sig, now + lease, accepted.resetId).changes === 1, 'STALE');
      const stamp = attest(current, accepted.cohort, offer, accepted.offer, input.accept, issued.offeredMs, now);
      check(sql('UPDATE admissions SET attestation=? WHERE resetId=? AND attestation IS NULL')
        .run(stamp, accepted.resetId).changes === 1, 'STALE');
      newStage(offer.t, accepted.accountId);
      return { state: normalLocked };
    } };
  }

  function status(actor, input, time) {
    const current = conversation(actor, input.conversationId);
    const now = clock(current, time);
    const decision = sql('SELECT receipt FROM decisions WHERE conversationId=? AND destinationEpoch=?')
      .get(current.id, current.epoch);
    check(decision, 'UNAVAILABLE');
    const list = sql('SELECT * FROM candidates WHERE conversationId=? AND ((cohort=? AND state IN (2,3)) '
      + 'OR (? AND state=1)) ORDER BY state, resetId LIMIT 2').all(current.id, current.cohort,
      Number([open, stalledNormal].includes(current.state)));
    const entries = list.filter((item) => item.state !== offered || decode('Offer', item.offer).expiresMs > BigInt(now))
      .map((item) => ({ state: item.state, offer: decode('Offer', item.offer), offerSig: item.offerSig,
        answer: item.answer ?? empty, answerSig: item.answerSig ?? empty }));
    return { status: { state: current.state, epoch: current.epoch, archiveId: current.archiveId, manifest: current.manifestDigest,
      memberRev: current.memberRev, generation: current.generation, cutoffMs: BigInt(current.deadline ?? 0),
      entries, receipt: decision.receipt } };
  }

  function candidate(actor, t, time, { writable = false } = {}) {
    const current = conversation(actor, t.conversationId);
    const now = clock(current, time);
    verifyTransition(current, t);
    check([normalLocked, emergencyLocked].includes(current.state) && current.cohort, 'LOCKED');
    const job = sql('SELECT * FROM candidates WHERE resetId=? AND cohort=?').get(t.resetId, current.cohort);
    check(job && same(job.accountId, actor.accountId) && same(decode('Offer', job.offer).issuer, actor.deviceId), 'DENIED');
    check(same(job.transition, encode('Transition', t)) && [migrating, ready].includes(job.state), 'STALE');
    check(!writable || job.state === migrating, 'LOCKED');
    check(job.state === ready || job.leaseExpiry > now, 'STALE');
    check(current.deadline === null || now < current.deadline || !writable, 'STALE');
    const cohort = sql('SELECT * FROM cohorts WHERE id=?').get(current.cohort);
    check(cohort && cohort.mode === job.mode && cohort.generation === current.generation
      && cohort.memberRev === current.memberRev && same(cohort.sourceArchive, current.archiveId), 'UNAVAILABLE');
    const source = sql('SELECT * FROM archives WHERE conversationId=? AND archiveId=? AND state=2').get(current.id, current.archiveId);
    const stage = sql('SELECT * FROM archives WHERE conversationId=? AND archiveId=? AND state=1').get(current.id, t.archiveId);
    check(source && stage && same(source.manifestDigest, current.manifestDigest), 'UNAVAILABLE');
    return { current, job, cohort, source, stage, t, now };
  }

  function scopedCandidate(actor, scope, time, options) {
    const found = sql('SELECT transition FROM candidates WHERE resetId=?').get(scope.resetId);
    check(found, 'DENIED');
    const t = decode('Transition', found.transition);
    const state = candidate(actor, t, time, options);
    const selected = scope.target === 1 ? state.source : state.stage;
    check([1, 2].includes(scope.target) && same(scope.conversationId, state.current.id)
      && scope.epoch === selected.epoch && same(scope.archiveId, selected.archiveId), 'STALE');
    return { ...state, selected };
  }

  function renew(state) {
    sql('UPDATE cohorts SET observedMs=? WHERE id=?').run(state.now, state.cohort.id);
    if (state.job.state === migrating) sql('UPDATE candidates SET leaseExpiry=?,retryAt=NULL WHERE resetId=?')
      .run(state.now + lease, state.job.resetId);
  }

  function page(archive, after) {
    const items = sql('SELECT row FROM rows WHERE conversationId=? AND archiveId=? AND seq>? ORDER BY seq LIMIT 17')
      .all(archive.conversationId, archive.archiveId, after > 8192n ? 8192n : after);
    const rows = [];
    let size = 32;
    for (const record of items) {
      if (rows.length === 16 || size + record.row.length + 4 > 320 * 1024) break;
      rows.push(decode('Row', record.row));
      size += record.row.length + 4;
    }
    return { rows, more: Number(items.length > rows.length) };
  }

  function sourceKey(actor, t, time) {
    const state = candidate(actor, t, time);
    const { source } = state;
    const found = sql('SELECT delivery FROM deliveries WHERE conversationId=? AND archiveId=? AND recipientDevice=? ORDER BY mode LIMIT 1')
      .get(source.conversationId, source.archiveId, actor.deviceId);
    check(found, 'DENIED');
    return () => { renew(state); return { delivery: found.delivery }; };
  }

  function recoveryObject(actor, input, time) {
    const state = scopedCandidate(actor, input.scope, time);
    const { selected } = state;
    const found = sql('SELECT envelope FROM objects WHERE conversationId=? AND archiveId=? AND hash=? AND state=?')
      .get(selected.conversationId, selected.archiveId, input.hash, input.scope.target === 1 ? 2 : 3);
    check(found && same(hash(found.envelope), input.hash), 'ABSENT');
    return () => { renew(state); return { object: decode('Envelope', found.envelope) }; };
  }

  function stageSlot(actor, input, time) {
    const state = scopedCandidate(actor, input.scope, time, { writable: true });
    check(input.scope.target === 2, 'DENIED');
    const { stage, source, t } = state;
    const { context } = input.object;
    check(same(context.senderDeviceId, actor.deviceId) && context.epoch === t.destinationEpoch
      && same(context.archiveId, t.archiveId) && same(context.conversationId, t.conversationId), 'INVALID');
    const enclosing = sql('SELECT row FROM rows WHERE conversationId=? AND archiveId=? AND messageId=?')
      .get(source.conversationId, source.archiveId, context.messageId);
    check(enclosing, 'INVALID');
    const row = decode('Row', enclosing.row);
    const ref = row.refs[context.purpose === 1 ? 0 : context.chunkIndex + 1];
    const bytes = encode('Envelope', input.object);
    check(ref && same(ref.objectId, context.objectId) && ref.purpose === context.purpose
      && ref.chunkCount === context.chunkCount && ref.length === bytes.length, 'INVALID');
    const digest = hash(bytes);
    const earlier = sql('SELECT envelope FROM objects WHERE conversationId=? AND archiveId=? AND sender=? '
      + 'AND messageId=? AND objectId=? AND purpose=? AND chunkIndex=?').get(t.conversationId, t.archiveId, actor.deviceId,
      context.messageId, context.objectId, context.purpose, context.chunkIndex);
    if (earlier) {
      check(same(earlier.envelope, bytes), 'CONFLICT');
      return { hash: digest };
    }
    const staged = sql('SELECT count(*) AS objects,coalesce(sum(length),0) AS bytes FROM objects WHERE conversationId=? AND archiveId=?')
      .get(stage.conversationId, stage.archiveId);
    const file = statfsSync(volume, { bigint: true });
    const used = sql('SELECT coalesce(sum(length),0) AS bytes FROM objects').get().bytes;
    check(file.bavail * 4n >= file.blocks && file.bavail * file.bsize >= BigInt(bytes.length)
      && staged.objects < source.objectCount && staged.bytes + bytes.length <= source.byteCount + 1024 ** 2
      && used + bytes.length <= 4 * 1024 ** 3, 'LIMIT');
    return () => {
      sql('INSERT INTO objects VALUES (?,?,?,?,?,?,?,?,?,?,?,3,NULL)').run(t.conversationId, t.archiveId, digest, bytes,
        bytes.length, actor.deviceId, actor.deviceId, context.messageId, context.objectId, context.purpose, context.chunkIndex);
      renew(state);
      return { hash: digest };
    };
  }

  function stageRow(actor, input, time) {
    const state = candidate(actor, input.t, time, { writable: true });
    const { t, stage, source } = state;
    const row = input.row;
    const bytes = encode('Row', row);
    const earlier = sql('SELECT row FROM rows WHERE conversationId=? AND archiveId=? AND seq=?')
      .get(t.conversationId, t.archiveId, row.seq);
    if (earlier) {
      check(same(bytes, earlier.row), 'CONFLICT');
      return {};
    }
    check(row.seq === BigInt(stage.rowCount + 1) && row.seq <= BigInt(source.rowCount), 'STALE');
    const selected = sql('SELECT row FROM rows WHERE conversationId=? AND archiveId=? AND seq=?')
      .get(t.conversationId, source.archiveId, row.seq);
    check(selected, 'INVALID');
    const original = decode('Row', selected.row);
    check(row.originalRevision === original.originalRevision && same(row.originalAccount, original.originalAccount)
      && same(row.originalDevice, original.originalDevice) && same(row.messageId, original.messageId)
      && row.refs.length === original.refs.length, 'INVALID');
    let usedBytes = stage.byteCount;
    for (const [index, ref] of row.refs.entries()) {
      const previous = original.refs[index];
      check(same(previous.objectId, ref.objectId) && previous.purpose === ref.purpose && previous.length === ref.length
        && previous.chunkIndex === ref.chunkIndex && previous.chunkCount === ref.chunkCount, 'INVALID');
      const object = sql('SELECT envelope,length FROM objects WHERE conversationId=? AND archiveId=? AND hash=? AND state=3')
        .get(t.conversationId, t.archiveId, ref.hash);
      check(object && object.length === ref.length && same(hash(object.envelope), ref.hash), 'INVALID');
      const { context } = decode('Envelope', object.envelope);
      check(same(context.messageId, row.messageId) && same(context.objectId, ref.objectId)
        && context.chunkIndex === ref.chunkIndex && context.chunkCount === ref.chunkCount && context.purpose === ref.purpose, 'INVALID');
      usedBytes += ref.length;
    }
    const chain = hash(encode('ArchiveStep', { prior: stage.chain, row }));
    const total = stage.objectCount + row.refs.length;
    const manifest = hash(encode('ArchiveEnd', { chain, rows: row.seq, objects: BigInt(total), bytes: BigInt(usedBytes) }));
    return () => {
      sql('INSERT INTO rows VALUES (?,?,?,?,?,?,?,?)').run(t.conversationId, t.archiveId, row.seq, bytes,
        row.messageId, row.originalAccount, row.originalDevice, row.originalRevision);
      for (const [ordinal, ref] of row.refs.entries()) {
        sql('INSERT INTO refs VALUES (?,?,?,?,?,?,?,?,?)').run(t.conversationId, t.archiveId, row.seq, ordinal,
          ref.hash, ref.purpose, ref.objectId, ref.chunkIndex, ref.chunkCount);
      }
      sql('UPDATE archives SET chain=?,manifestDigest=?,rowCount=?,objectCount=?,byteCount=? WHERE conversationId=? AND archiveId=? AND state=1')
        .run(chain, manifest, row.seq, total, usedBytes, t.conversationId, t.archiveId);
      renew(state);
      return {};
    };
  }

  function stagedDeliveries(state) {
    return sql('SELECT delivery FROM deliveries WHERE conversationId=? AND archiveId=? ORDER BY recipientDevice')
      .all(state.t.conversationId, state.t.archiveId).map(({ delivery }) => delivery);
  }

  function verifyDeliveries(state, deliveries) {
    const { current, job, t } = state;
    const issuer = decode('Offer', job.offer).issuer;
    const signer = activeDevice(job.accountId, issuer);
    check(signer, 'DENIED');
    const allowed = sql('SELECT * FROM devices WHERE (accountId=? OR accountId=?) AND revokeRev IS NULL ORDER BY id')
      .all(current.lowAccount, current.highAccount);
    check(allowed.length === deliveries.length && allowed.length >= 2, 'INVALID');
    for (const [index, bytes] of deliveries.entries()) {
      const recipient = allowed[index];
      const { wrapped, sig } = decode('Delivery', bytes);
      const { target } = wrapped.aad;
      check(target.mode === job.mode && same(encode('Transition', target.t), encode('Transition', t))
        && same(target.signerDevice, issuer) && same(target.recipientAccount, recipient.accountId)
        && same(target.recipientDevice, recipient.id) && same(target.kemPkHash, hash(recipient.kemPk))
        && signature(encode('Wrapped', wrapped), sig, signer.signPk), 'INVALID');
    }
    const hashes = deliveries.map(hash);
    return { hashes, setHash: hash(encode('DeliverySet', { hashes })) };
  }

  function deliver(actor, input, time) {
    const state = candidate(actor, input.t, time, { writable: true });
    const { setHash } = verifyDeliveries(state, input.deliveries);
    const previous = stagedDeliveries(state);
    if (previous.length) {
      check(previous.length === input.deliveries.length && previous.every((bytes, index) => same(bytes, input.deliveries[index])), 'CONFLICT');
      return { setHash };
    }
    return () => {
      for (const bytes of input.deliveries) {
        const { wrapped } = decode('Delivery', bytes);
        const { target } = wrapped.aad;
        sql('INSERT INTO deliveries VALUES (?,?,?,?,?,?,?,?)').run(state.t.conversationId, state.t.archiveId,
          target.recipientDevice, state.t.resetId, target.mode, bytes, state.t.membershipRevision, actor.deviceId);
      }
      renew(state);
      return { setHash };
    };
  }

  function admissionFor(state) {
    const stored = sql('SELECT attestation FROM admissions WHERE resetId=?').get(state.t.resetId);
    check(operator && stored?.attestation, 'UNAVAILABLE');
    const signed = decode('SignedAdmission', stored.attestation);
    const admission = verifyAdmission(operator.pin, signed, { offer: decode('Offer', state.job.offer), answer: state.job.answer ?? empty });
    check(same(admission.cohortId, state.cohort.id) && admission.generation === state.current.generation
      && same(admission.sourceArchive, state.source.archiveId) && admission.sourceRows === state.source.rowCount, 'VERIFY');
    return { signed, bytes: stored.attestation };
  }

  function checkReady(state, ready, sig) {
    const { t, job, stage, source } = state;
    const { claim, admissionDigest } = ready;
    const offer = decode('Offer', job.offer);
    const signer = activeDevice(job.accountId, offer.issuer);
    const stamp = admissionFor(state);
    check(signer && same(claim.issuer, offer.issuer) && same(encode('Transition', claim.t), encode('Transition', t))
      && same(hash(stamp.bytes), admissionDigest) && signature(encode('ReadyV2', ready), sig, signer.signPk), 'INVALID');
    check(claim.readyMac.length === (job.mode === 2 ? 64 : 0) && (job.mode === 3 || job.answer), 'INVALID');
    const slots = sql('SELECT count(*) AS total FROM objects WHERE conversationId=? AND archiveId=? AND state=3')
      .get(stage.conversationId, stage.archiveId).total;
    check(stage.rowCount === source.rowCount && stage.objectCount === source.objectCount && stage.byteCount === source.byteCount
      && slots === stage.objectCount && claim.objectCount === BigInt(stage.objectCount)
      && claim.byteCount === BigInt(stage.byteCount) && same(claim.manifest, stage.manifestDigest), 'INVALID');
    let chain = hash(encode('EmptyArchive', { conversationId: t.conversationId, epoch: t.destinationEpoch, archiveId: t.archiveId }));
    let rows = 0n;
    let objects = 0n;
    let bytes = 0n;
    const recorded = sql('SELECT row FROM rows WHERE conversationId=? AND archiveId=? ORDER BY seq')
      .iterate(t.conversationId, t.archiveId);
    for (const { row: raw } of recorded) {
      const row = decode('Row', raw);
      check(row.seq === ++rows, 'INVALID');
      for (const ref of row.refs) {
        const candidate = sql('SELECT envelope,length FROM objects WHERE conversationId=? AND archiveId=? AND hash=? AND state=3')
          .get(t.conversationId, t.archiveId, ref.hash);
        check(candidate && candidate.length === ref.length && same(hash(candidate.envelope), ref.hash), 'INVALID');
        const { context } = decode('Envelope', candidate.envelope);
        check(same(context.senderDeviceId, offer.issuer) && same(context.messageId, row.messageId)
          && same(context.objectId, ref.objectId) && context.purpose === ref.purpose
          && context.chunkIndex === ref.chunkIndex && context.chunkCount === ref.chunkCount, 'INVALID');
        objects++;
        bytes += BigInt(ref.length);
      }
      chain = hash(encode('ArchiveStep', { prior: chain, row }));
    }
    check(rows === BigInt(stage.rowCount) && objects === claim.objectCount && bytes === claim.byteCount
      && same(hash(encode('ArchiveEnd', { chain, rows, objects, bytes })), claim.manifest), 'INVALID');
    const { hashes, setHash } = verifyDeliveries(state, stagedDeliveries(state));
    check(same(claim.envelopeSet, setHash), 'INVALID');
    return { hashes, stamp: stamp.signed };
  }

  function markReady(actor, input, time) {
    const state = candidate(actor, input.t, time, { writable: true });
    const readyValue = decode('ReadyV2', input.claim);
    checkReady(state, readyValue, input.sig);
    const { claim } = readyValue;
    return () => {
      const now = clock(state.current, Date.now());
      const cutoff = state.current.deadline ?? now + 2000;
      check(now < cutoff && state.job.leaseExpiry > now, 'STALE');
      const changed = sql('UPDATE candidates SET state=3,readyAt=?,ready=?,readySig=?,manifestDigest=?,setDigest=? WHERE resetId=? AND state=2')
        .run(now, input.claim, input.sig, claim.manifest, claim.envelopeSet, state.t.resetId).changes;
      check(changed === 1, 'STALE');
      sql('UPDATE cohorts SET observedMs=?, cutoffMs=? WHERE id=?').run(now, cutoff, state.cohort.id);
      sql('UPDATE conversations SET deadline=? WHERE id=? AND cohort=?').run(cutoff, state.current.id, state.cohort.id);
      return { state: ready };
    };
  }

  function eligible(row, now) {
    const jobs = sql('SELECT * FROM candidates WHERE cohort=? AND state=3 AND readyAt<? ORDER BY resetId').all(row.cohort, row.deadline);
    const allowed = [];
    for (const job of jobs) {
      try {
        const t = decode('Transition', job.transition);
        const offer = decode('Offer', job.offer);
        const state = candidate({ accountId: job.accountId, deviceId: offer.issuer }, t, now);
        const ready = decode('ReadyV2', job.ready);
        const evidence = checkReady(state, ready, job.readySig);
        allowed.push({ ...state, offer, ready, ...evidence });
      } catch (error) {
        if (!(error instanceof ChaffError)) throw error;
      }
    }
    return allowed;
  }

  function election(row, now) {
    const candidates = eligible(row, now);
    check(candidates.length > 0, 'UNAVAILABLE');
    const selected = candidates[candidates.length === 1 ? 0 : randomInt(candidates.length)];
    const { t, job, offer, ready, stamp, hashes, source, stage } = selected;
    const { claim } = ready;
    const receipt = encode('ReceiptV2', { cohortId: row.cohort, ready, readySig: job.readySig, selectedMs: BigInt(now), admission: stamp });
    const entry = encode('Entry', { state: winner, offer, offerSig: job.offerSig, answer: job.answer ?? empty, answerSig: job.answerSig ?? empty });
    const proof = encode('Proof', { receipt, entry, deliveryHashes: hashes, history: [] });
    sql('INSERT INTO decisions VALUES (?,?,?,?,?,?,?,?,?,?)').run(row.cohort, row.id, t.destinationEpoch, t.resetId,
      job.transition, source.manifestDigest, job.ready, job.readySig, proof, now);
    sql('UPDATE archives SET state=3 WHERE conversationId=? AND archiveId=? AND state=2').run(row.id, source.archiveId);
    sql('UPDATE archives SET state=2 WHERE conversationId=? AND archiveId=? AND state=1').run(row.id, stage.archiveId);
    sql('UPDATE objects SET state=2 WHERE conversationId=? AND archiveId=? AND state=3').run(row.id, stage.archiveId);
    retireCandidates(row, t.resetId);
    sql('UPDATE candidates SET state=5 WHERE cohort=? AND resetId<>? AND state=6').run(row.cohort, t.resetId);
    sql('UPDATE candidates SET state=4 WHERE resetId=? AND state=3').run(t.resetId);
    const changed = sql('UPDATE conversations SET epoch=?,archiveId=?,manifestDigest=?,state=1,cohort=NULL,deadline=NULL,winner=?,'
      + 'highSeq=?,usedBytes=? WHERE id=? AND cohort=? AND generation=? AND state=? AND memberRev=?')
      .run(t.destinationEpoch, t.archiveId, claim.manifest, t.resetId, stage.rowCount, stage.byteCount,
        row.id, row.cohort, row.generation, row.state, row.memberRev).changes;
    check(changed === 1, 'STALE');
    return proof;
  }

  function tick(time) {
    const rows = sql('SELECT c.*, h.observedMs FROM conversations c JOIN cohorts h ON h.id=c.cohort '
      + 'WHERE c.state IN (2,3)').all();
    const due = [];
    for (const row of rows) {
      const now = Math.max(row.observedMs, time);
      sql('UPDATE cohorts SET observedMs=? WHERE id=?').run(now, row.cohort);
      if (row.deadline !== null && now >= row.deadline && eligible(row, now).length) {
        due.push({ row, now });
        continue;
      }
      sql('UPDATE candidates SET retryAt=leaseExpiry+? WHERE cohort=? AND state=2 AND leaseExpiry<=? AND retryAt IS NULL')
        .run(replacementCooldown, row.cohort, now);
      if (row.deadline !== null && now >= row.deadline) {
        sql('UPDATE candidates SET retryAt=? WHERE cohort=? AND state IN (2,3) AND retryAt IS NULL')
          .run(row.deadline + replacementCooldown, row.cohort);
      }
      const live = sql('SELECT 1 FROM candidates WHERE cohort=? AND (state=3 OR (state=2 AND leaseExpiry>?))')
        .get(row.cohort, now);
      if (!live || (row.deadline !== null && now >= row.deadline)) {
        sql('UPDATE conversations SET state=? WHERE id=? AND cohort=? AND state=?')
          .run(row.state === normalLocked ? stalledNormal : stalledEmergency, row.id, row.cohort, row.state);
      }
    }
    return due;
  }

  function expireAbandoned(time) {
    const job = sql('SELECT x.resetId, x.transition FROM candidates x JOIN cohorts h ON h.id=x.cohort '
      + 'WHERE x.state=2 AND x.leaseExpiry<=max(h.observedMs,?)-? ORDER BY x.leaseExpiry LIMIT 1').get(time, 24 * hour - lease);
    if (!job) return;
    sql('UPDATE candidates SET retryAt=coalesce(retryAt,leaseExpiry+?) WHERE resetId=?').run(replacementCooldown, job.resetId);
    retireCandidate(job.transition);
  }

  function resume(actor, { conversationId, resetId }, time) {
    const current = conversation(actor, conversationId);
    const now = clock(current, time);
    check(actor.uvUntil > now && current.state !== open && current.cohort, 'DENIED');
    const job = sql('SELECT * FROM candidates WHERE resetId=? AND cohort=? AND state=2').get(resetId, current.cohort);
    check(job && same(job.accountId, actor.accountId) && same(decode('Offer', job.offer).issuer, actor.deviceId)
      && current.deadline === null && job.leaseExpiry <= now, 'STALE');
    const t = decode('Transition', job.transition);
    verifyTransition(current, t);
    check(currentDelivery(current, actor), 'DENIED');
    const stage = sql('SELECT 1 FROM archives WHERE conversationId=? AND archiveId=? AND state=1').get(conversationId, t.archiveId);
    const source = sql('SELECT 1 FROM archives WHERE conversationId=? AND archiveId=? AND state=2 AND manifestDigest=?')
      .get(conversationId, current.archiveId, current.manifestDigest);
    check(stage && source, 'UNAVAILABLE');
    const key = attemptKey(actor);
    rate(key, now, minute, 5);
    return () => {
      charge(key, now);
      sql('UPDATE candidates SET leaseExpiry=?,retryAt=NULL WHERE resetId=?').run(now + lease, resetId);
      sql('UPDATE cohorts SET observedMs=? WHERE id=?').run(now, current.cohort);
      sql('UPDATE conversations SET state=? WHERE id=? AND cohort=?').run(job.mode === 2 ? normalLocked : emergencyLocked,
        conversationId, current.cohort);
      return status(actor, { conversationId }, now);
    };
  }

  function collectRetired() {
    // Keep the archive identity, signed decision and retired source row metadata.
    // Remove ciphertext in small foreign-key ordered batches.
    const archive = sql('SELECT a.conversationId, a.archiveId, a.state FROM archives a '
      + 'WHERE a.state IN (3,4) AND ('
      + 'EXISTS (SELECT 1 FROM objects o WHERE o.conversationId=a.conversationId AND o.archiveId=a.archiveId) OR '
      + 'EXISTS (SELECT 1 FROM deliveries d WHERE d.conversationId=a.conversationId AND d.archiveId=a.archiveId) OR '
      + '(a.state=4 AND EXISTS (SELECT 1 FROM rows r WHERE r.conversationId=a.conversationId AND r.archiveId=a.archiveId))) '
      + 'ORDER BY a.conversationId, a.archiveId LIMIT 1').get();
    if (!archive) return;
    const args = [archive.conversationId, archive.archiveId];
    const remove = (statement) => sql(statement).run(...args).changes;
    if (remove('DELETE FROM refs WHERE rowid IN (SELECT rowid FROM refs WHERE conversationId=? AND archiveId=? LIMIT 64)')) return;
    if (remove('DELETE FROM objects WHERE rowid IN (SELECT rowid FROM objects WHERE conversationId=? AND archiveId=? LIMIT 64)')) return;
    if (remove('DELETE FROM deliveries WHERE rowid IN (SELECT rowid FROM deliveries WHERE conversationId=? AND archiveId=? LIMIT 32)')) return;
    if (archive.state === 4) remove('DELETE FROM rows WHERE rowid IN (SELECT rowid FROM rows WHERE conversationId=? AND archiveId=? LIMIT 64)');
  }

  return { routes: new Map([
    ['reset/request', request], ['reset/accept', accept], ['reset/status', status],
    ['recovery/source-key', (s, input, now) => sourceKey(s, input.t, now)],
    ['recovery/list', (s, input, now) => {
      const state = candidate(s, input.t, now);
      return () => { renew(state); return page(input.target === 1 ? state.source : state.stage, input.after); };
    }],
    ['recovery/get', recoveryObject], ['recovery/row', stageRow],
    ['recovery/lookup', (s, input, now) => {
      const state = candidate(s, input.t, now);
      const c = input.context;
      check(same(c.conversationId, state.t.conversationId) && same(c.archiveId, state.t.archiveId)
        && c.epoch === state.t.destinationEpoch && same(c.senderDeviceId, s.deviceId), 'INVALID');
      const found = sql('SELECT hash,length FROM objects WHERE conversationId=? AND archiveId=? AND sender=? '
        + 'AND messageId=? AND objectId=? AND purpose=? AND chunkIndex=? AND state=3').get(c.conversationId, c.archiveId,
        s.deviceId, c.messageId, c.objectId, c.purpose, c.chunkIndex);
      return found ? { present: 1, ...found } : { present: 0, hash: Buffer.alloc(64), length: 0 };
    }],
    ['recovery/deliver', deliver],
    ['recovery/deliveries', (s, input, now) => ({ deliveries: stagedDeliveries(candidate(s, input.t, now)) })],
    ['recovery/admission', (s, input, now) => ({ attestation: admissionFor(candidate(s, input.t, now)).bytes })],
    ['recovery/ready', markReady], ['recovery/resume', resume],
  ]), tick, election, stageSlot, collectRetired, expireAbandoned, retireCandidates,
    authorizeCandidate: candidate, authorizeScope: scopedCandidate };
}
