import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import test from 'node:test';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { generateDeviceKeys, signRecord, verifyRecord } from '../../src/client/crypto.js';
import { fingerprint, verifyMembership } from '../../src/client/identity.js';
import { encode } from '../../src/shared/encoding.js';
import { ChaffError } from '../../src/shared/errors.js';

const hash = (value) => createHash('sha3-512').update(value).digest();
const denied = { constructor: ChaffError, code: 'VERIFY' };

function device(accountId) {
  const keys = generateDeviceKeys();
  return { keys, value: { accountId, deviceId: randomBytes(32), signPk: keys.signPublic, kemPk: keys.kemPublic } };
}

function anchored(origin) {
  const genesis = { device: origin.value };
  const pinned = encode('Genesis', genesis);
  const sig = ml_dsa87.sign(pinned, origin.keys.signSecret);
  return { pinned, chain: (events = []) => encode('Chain', { genesis, sig, events }) };
}

function member({ target, signer, revision, previous, action = 1 }) {
  const value = {
    accountId: target.accountId, revision, previous, action, device: target, approver: signer.value.deviceId,
    enrollDigest: action === 1 ? randomBytes(64) : new Uint8Array(64),
  };
  return { member: value, sig: ml_dsa87.sign(encode('Member', value), signer.keys.signSecret) };
}

test('T05 full genesis fingerprint anchors signed, paginated membership and historical keys', () => {
  const account = randomBytes(32);
  const owner = device(account);
  const newest = device(account);
  const { pinned, chain } = anchored(owner);
  assert.equal(fingerprint(pinned), hash(pinned).toString('hex'));
  assert.equal(fingerprint(pinned).length, 128);
  const add = member({ target: newest.value, signer: owner, revision: 2, previous: hash(pinned) });
  const revoke = member({
    target: newest.value, signer: owner, revision: 3, previous: hash(encode('Event', add)), action: 2,
  });
  const firstPage = verifyMembership(chain([add]), pinned);
  const after = verifyMembership(chain([revoke]), pinned, firstPage);
  assert.equal(after.revision, 3);
  assert.deepEqual(after.head, Uint8Array.from(hash(encode('Event', revoke))));
  assert.deepEqual(after.history.get(2).head, firstPage.head);
  assert.throws(() => verifyMembership(chain([add]), pinned, after), denied);
  const record = signRecord({
    version: 1, kind: 1, conversationId: randomBytes(32), messageId: randomBytes(32),
    authorAccountId: account, authorDeviceId: newest.value.deviceId, createdMs: 1n, text: 'Past authorship', attachments: [],
  }, newest.keys.signSecret);
  const historic = after.devices.get(newest.value.deviceId.toString('hex'));
  assert.equal(historic.revokeRev, 3);
  assert.equal(verifyRecord(record, historic.signPk), true);
});

test('T05 rejects substituted anchors and keys, revoked issuers, and gaps', () => {
  const account = randomBytes(32);
  const signer = device(account);
  const pending = device(account);
  const other = device(account);
  const { pinned, chain } = anchored(signer);
  assert.throws(() => verifyMembership(anchored(other).chain(), pinned), denied);
  const add = member({ target: pending.value, signer, revision: 2, previous: hash(pinned) });
  for (const key of ['signPk', 'kemPk']) {
    const altered = { ...add, member: { ...add.member, device: { ...pending.value, [key]: other.value[key] } } };
    assert.throws(() => verifyMembership(chain([altered]), pinned), denied);
  }
  assert.throws(() => verifyMembership(chain([
    member({ target: { ...pending.value, kemPk: signer.value.kemPk }, signer, revision: 2, previous: hash(pinned) }),
  ]), pinned), denied);
  const revoked = member({ target: pending.value, signer, revision: 3, previous: hash(encode('Event', add)), action: 2 });
  const after = verifyMembership(chain([add, revoked]), pinned);
  const unauthorized = member({ target: other.value, signer: pending, revision: 4, previous: after.head });
  assert.throws(() => verifyMembership(chain([unauthorized]), pinned, after), denied);
  assert.throws(() => verifyMembership(chain([revoked]), pinned), denied);
});
