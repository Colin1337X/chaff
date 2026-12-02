import assert from 'node:assert/strict';
import { createHash, createHmac, hkdfSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { gcmsiv } from '@noble/ciphers/aes.js';
import { extract, expand } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha3_512 } from '@noble/hashes/sha3.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const vectors = JSON.parse(readFileSync(new URL('../fixtures/crypto-vectors.json', import.meta.url)));
const bytes = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = (value) => Buffer.from(value).toString('hex').toUpperCase();

for (const v of vectors.aes) {
  test(`T01 RFC 8452 ${v.case}`, () => {
    const key = bytes(v.key);
    const nonce = bytes(v.nonce);
    const aad = bytes(v.aad);
    const sealed = bytes(v.sealed);
    assert.deepEqual(gcmsiv(key, nonce, aad).encrypt(bytes(v.plaintext)), sealed);
    assert.deepEqual(gcmsiv(key, nonce, aad).decrypt(sealed), bytes(v.plaintext));
    const wrongKey = key.slice();
    wrongKey[0] ^= 1;
    assert.throws(() => gcmsiv(wrongKey, nonce, aad).decrypt(sealed));
    sealed[sealed.length - 1] ^= 1;
    assert.throws(() => gcmsiv(key, nonce, aad).decrypt(sealed));
  });
}

test('T01 NIST ACVP ML-KEM-1024 key generation, encapsulation and decapsulation', () => {
  const keygen = vectors.kemKeygen;
  const { publicKey, secretKey } = ml_kem1024.keygen(bytes(keygen.d + keygen.z));
  assert.equal(publicKey.length, 1568);
  assert.equal(secretKey.length, 3168);
  assert.equal(hex(publicKey), keygen.ek);
  assert.equal(hex(secretKey), keygen.dk);

  const encap = vectors.kemEncap;
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(bytes(encap.ek), bytes(encap.m));
  assert.equal(cipherText.length, 1568);
  assert.equal(sharedSecret.length, 32);
  assert.equal(hex(cipherText), encap.c);
  assert.equal(hex(sharedSecret), encap.k);
  assert.equal(hex(ml_kem1024.decapsulate(bytes(encap.c), bytes(encap.dk))), encap.k);

  const reject = vectors.kemReject;
  assert.equal(hex(ml_kem1024.decapsulate(bytes(reject.c), bytes(reject.dk))), reject.k);
});

test('T01 NIST ACVP ML-DSA-87 external pure randomized signature and rejection', () => {
  const v = vectors.dsaSign;
  const context = bytes(v.context);
  const message = bytes(v.message);
  const sk = bytes(v.sk);
  const pk = bytes(v.pk);
  assert.equal(sk.length, 4896);
  assert.equal(pk.length, 2592);
  const sig = ml_dsa87.sign(message, sk, { context, extraEntropy: bytes(v.rnd) });
  assert.equal(sig.length, 4627);
  assert.equal(hex(sig), v.signature);
  assert.equal(ml_dsa87.verify(bytes(v.signature), message, pk, { context }), true);
  message[0] ^= 1;
  assert.equal(ml_dsa87.verify(sig, message, pk, { context }), false);

  const reject = vectors.dsaReject;
  assert.equal(ml_dsa87.verify(bytes(reject.signature), bytes(reject.message), bytes(reject.pk), {
    context: bytes(reject.context),
  }), reject.testPassed);
});

test('T01 SHA3-512 known answer and HKDF/HMAC parity with Node crypto', () => {
  const v = vectors.sha3;
  const message = bytes(v.msg);
  assert.equal(message.length * 8, v.len);
  assert.equal(hex(sha3_512(message)), v.md);
  assert.equal(createHash('sha3-512').update(message).digest('hex').toUpperCase(), v.md);
  const salt = bytes('01020304');
  const info = bytes('05060708');
  const prk = extract(sha3_512, message, salt);
  const key = expand(sha3_512, prk, info, 32);
  assert.deepEqual(key, new Uint8Array(hkdfSync('sha3-512', message, salt, info, 32)));
  assert.deepEqual(hmac(sha3_512, key, message), Uint8Array.from(createHmac('sha3-512', key).update(message).digest()));
});
