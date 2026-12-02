import { randomBytes } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { encode } from '../../src/shared/encoding.js';

export async function testOperator(directory, guardPath) {
  const db = new DatabaseSync(guardPath, { readOnly: true });
  let installationId;
  try {
    ({ installationId } = db.prepare('SELECT installationId FROM guarded_state').get());
  } finally {
    db.close();
  }
  const seed = randomBytes(32);
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  secretKey.fill(0);
  const pin = { installationId, publicKey };
  const pinFile = join(directory, 'operator.pin');
  const seedFile = join(directory, 'operator.seed');
  try {
    await writeFile(seedFile, seed, { mode: 0o600, flag: 'wx' });
  } finally {
    seed.fill(0);
  }
  await writeFile(pinFile, encode('OperatorPin', pin), { mode: 0o600, flag: 'wx' });
  process.env.CHAFF_ADMISSION_SEED_FILE = seedFile;
  process.env.CHAFF_ADMISSION_PIN_FILE = pinFile;
  return { pin, pinFile, seedFile };
}
