import { argon2, randomBytes, timingSafeEqual } from 'node:crypto';
import { decode, encode } from '../shared/encoding.js';
import { ChaffError } from '../shared/errors.js';

const profile = { memory: 65536, passes: 3, parallelism: 1, tagLength: 32 };
const waiting = [];
let active = 0;

function validate(password) {
  if (typeof password !== 'string' || password.length > 256 || !password.isWellFormed()) {
    throw new ChaffError('INVALID');
  }
  let scalars = 0;
  for (const _ of password) scalars++;
  if (scalars < 12 || scalars > 128 || Buffer.byteLength(password, 'utf8') > 512) {
    throw new ChaffError('INVALID');
  }
}

function derive(password, nonce) {
  if (active === 2 && waiting.length >= 8) throw new ChaffError('BUSY');
  return new Promise((resolve, reject) => {
    const run = () => {
      active++;
      const message = Buffer.from(password, 'utf8');
      const completed = (error, tag) => {
        message.fill(0);
        active--;
        waiting.shift()?.();
        if (error) reject(new ChaffError('UNAVAILABLE'));
        else resolve(tag);
      };
      try {
        argon2('argon2id', { ...profile, message, nonce }, completed);
      } catch (error) {
        completed(error);
      }
    };
    if (active < 2) run();
    else waiting.push(run);
  });
}

/** @param {string} password @returns {Promise<Uint8Array>} */
export async function hashPassword(password) {
  validate(password);
  const salt = randomBytes(16);
  const tag = await derive(password, salt);
  try {
    return encode('Password', { profile: 1, salt, tag });
  } finally {
    tag.fill(0);
  }
}

/** @param {string} password @param {Uint8Array} stored @returns {Promise<boolean>} */
export async function verifyPassword(password, stored) {
  validate(password);
  const { salt, tag } = decode('Password', stored);
  try {
    const actual = await derive(password, salt);
    try {
      return timingSafeEqual(actual, tag);
    } finally {
      actual.fill(0);
    }
  } finally {
    tag.fill(0);
  }
}
