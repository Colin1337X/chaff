import { randomBytes } from 'node:crypto';
import { existsSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { encode } from '../src/shared/encoding.js';
import { ChaffError } from '../src/shared/errors.js';
import { openPair, privateOutputDirectory } from './migrate.mjs';

if (import.meta.main) {
  let pair;
  let seed;
  let secretKey;
  try {
    if (process.argv.length !== 3) throw new ChaffError('INVALID');
    const directory = privateOutputDirectory(process.argv[2]);
    const seedFile = join(directory, 'operator.seed');
    const pinFile = join(directory, 'operator.pin');
    if (existsSync(seedFile) || existsSync(pinFile)) throw new ChaffError('CONFLICT');
    pair = openPair(process.env.CHAFF_DB_PATH, process.env.CHAFF_GUARD_PATH);
    if (pair.app.prepare('SELECT 1 FROM admission_operator').get()) throw new ChaffError('CONFLICT');
    const { installationId } = pair.guard.prepare('SELECT installationId FROM guarded_state').get();
    seed = randomBytes(32);
    const keys = ml_dsa87.keygen(seed);
    secretKey = keys.secretKey;
    const pin = encode('OperatorPin', { installationId, publicKey: keys.publicKey });
    writeFileSync(seedFile, seed, { mode: 0o600, flag: 'wx', flush: true });
    try {
      writeFileSync(pinFile, pin, { mode: 0o600, flag: 'wx', flush: true });
    } catch (error) {
      unlinkSync(seedFile);
      throw error;
    }
    console.log('Created the operator seed and public pin.');
  } catch (error) {
    console.error('Operator key provisioning failed (' + (error instanceof ChaffError ? error.code : 'UNAVAILABLE') + ').');
    process.exitCode = 1;
  } finally {
    seed?.fill(0);
    secretKey?.fill(0);
    pair?.app.close();
    pair?.guard.close();
  }
}
