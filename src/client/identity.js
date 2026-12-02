import { equalBytes } from '@noble/ciphers/utils.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';

const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const verifiedPages = new WeakSet();

function verify(condition) {
  if (!condition) throw new ChaffError('VERIFY');
}

/**
 * A pinned genesis anchors every page. The optional previous state comes from
 * the preceding verified page in the same worker.
 * @param {Uint8Array} chain @param {Uint8Array} pinned @param {object} [previous]
 */
export function verifyMembership(chain, pinned, previous) {
  try {
    const { genesis, sig, events } = decode('Chain', chain);
    const genesisBytes = encode('Genesis', genesis);
    const { device } = genesis;
    verify(equalBytes(genesisBytes, pinned) && ml_dsa87.verify(sig, genesisBytes, device.signPk));
    const genesisHead = sha3_512(genesisBytes);
    if (previous) verify(verifiedPages.has(previous) && equalBytes(previous.history.get(1).head, genesisHead));

    let revision = previous?.revision ?? 1;
    let head = previous?.head ?? genesisHead;
    const devices = previous ? new Map(previous.devices) : new Map([[hex(device.deviceId), {
      ...device, firstRev: 1, revokeRev: null,
    }]]);
    const history = previous ? new Map(previous.history) : new Map([[1, { head: genesisHead }]]);
    const signingKeys = new Set(Array.from(devices.values(), (known) => hex(sha3_512(known.signPk))));
    const deliveryKeys = new Set(Array.from(devices.values(), (known) => hex(sha3_512(known.kemPk))));
    let active = [...devices.values()].filter((known) => known.revokeRev === null).length;

    for (const event of events) {
      const { member } = event;
      const target = member.device;
      const id = hex(target.deviceId);
      const approver = devices.get(hex(member.approver));
      const known = devices.get(id);
      verify(equalBytes(member.accountId, device.accountId) && member.revision === revision + 1
        && equalBytes(member.previous, head) && approver?.revokeRev === null);
      verify(ml_dsa87.verify(event.sig, encode('Member', member), approver.signPk));
      if (member.action === 1) {
        const signHash = hex(sha3_512(target.signPk));
        const kemHash = hex(sha3_512(target.kemPk));
        verify(!known && active < 5 && !signingKeys.has(signHash) && !deliveryKeys.has(kemHash));
        devices.set(id, { ...target, firstRev: member.revision, revokeRev: null });
        signingKeys.add(signHash);
        deliveryKeys.add(kemHash);
        active++;
      } else {
        verify(known?.revokeRev === null && active > 1
          && equalBytes(known.signPk, target.signPk) && equalBytes(known.kemPk, target.kemPk));
        devices.set(id, { ...known, revokeRev: member.revision });
        active--;
      }
      revision = member.revision;
      head = sha3_512(encode('Event', event));
      history.set(revision, { head, event });
    }
    const state = { accountId: device.accountId, revision, head, devices, history };
    verifiedPages.add(state);
    return state;
  } catch {
    throw new ChaffError('VERIFY');
  }
}

/** @param {Uint8Array} genesis @returns {string} */
export function fingerprint(genesis) {
  decode('Genesis', genesis);
  return hex(sha3_512(genesis));
}
