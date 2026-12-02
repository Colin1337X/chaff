import { readFileSync } from 'node:fs';
import { equalBytes } from '@noble/ciphers/utils.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { readPrivateFile } from '../../scripts/migrate.mjs';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';

export function admissionSigner(app, builtPin) {
  const seedPath = process.env.CHAFF_ADMISSION_SEED_FILE;
  const pinPath = process.env.CHAFF_ADMISSION_PIN_FILE;
  const existing = app.prepare('SELECT pin FROM admission_operator').get();
  if (!seedPath && !pinPath && !existing && !builtPin?.length) return undefined;
  if (!seedPath || !pinPath) throw new ChaffError('UNAVAILABLE');
  const wire = readFileSync(pinPath);
  const pin = decode('OperatorPin', wire);
  const { installationId } = app.prepare('SELECT installationId FROM guarded_state WHERE singleton=1').get();
  if (!equalBytes(installationId, pin.installationId) || (existing && !equalBytes(existing.pin, wire))
    || (builtPin !== undefined && !equalBytes(builtPin, wire))) throw new ChaffError('VERIFY');
  const seed = readPrivateFile(seedPath, 32);
  let keys;
  try {
    if (!seed.some(Boolean)) throw new ChaffError('INVALID');
    keys = ml_dsa87.keygen(seed);
    if (!equalBytes(keys.publicKey, pin.publicKey)) throw new ChaffError('VERIFY');
    if (!existing) app.prepare('INSERT INTO admission_operator VALUES (1,?)').run(wire);
    return { pin, sign: (value) => ml_dsa87.sign(encode('Admission', value), keys.secretKey),
      dispose: () => keys.secretKey.fill(0) };
  } catch (error) {
    keys?.secretKey.fill(0);
    throw error;
  } finally {
    seed.fill(0);
  }
}
