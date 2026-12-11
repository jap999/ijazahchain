'use strict';
/**
 * Primitif kriptografi IjazahChain.
 * Semua memakai modul bawaan Node.js (node:crypto), tanpa library pihak ketiga.
 *
 *  - SHA-256            : sidik jari data, hash blok, Merkle tree
 *  - ECDSA P-256        : tanda tangan transaksi, blok, dan suara konsensus
 *  - AES-256-GCM        : enkripsi dokumen & data privat (kerahasiaan + integritas)
 *  - scrypt             : hash kata sandi pengguna
 *  - HMAC-SHA256        : token sesi yang tidak bisa dipalsukan
 *  - CIDv1 (raw, sha256): alamat konten bergaya IPFS untuk penyimpanan off-chain
 */
const crypto = require('node:crypto');

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/** JSON dengan urutan kunci yang stabil, supaya hash selalu deterministik. */
function canonicalJSON(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJSON).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJSON(value[k])).join(',') + '}';
}

function hashObject(obj) {
  return sha256(canonicalJSON(obj));
}

// ---------- ECDSA P-256 ----------
function generateKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function sign(privateKeyPem, message) {
  return crypto.sign('sha256', Buffer.from(message), privateKeyPem).toString('base64');
}

function verify(publicKeyPem, message, signatureB64) {
  try {
    if (typeof signatureB64 !== 'string' || !signatureB64) return false;
    return crypto.verify('sha256', Buffer.from(message), publicKeyPem, Buffer.from(signatureB64, 'base64'));
  } catch {
    return false;
  }
}

/** Sidik jari singkat kunci publik (dipakai sebagai ID identitas, mirip MSP ID). */
function keyFingerprint(publicKeyPem) {
  return sha256(publicKeyPem).slice(0, 16);
}

// ---------- AES-256-GCM ----------
function aesEncrypt(key, plaintext, aad = '') {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad) cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  // format: iv(12) | tag(16) | ciphertext
  return Buffer.concat([iv, tag, ct]);
}

function aesDecrypt(key, blob, aad = '') {
  const iv = blob.subarray(0, 12);
  const tag = blob.subarray(12, 28);
  const ct = blob.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  if (aad) decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function randomKey() {
  return crypto.randomBytes(32);
}

// ---------- Kata sandi (scrypt) ----------
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return { salt, hash };
}

function checkPassword(password, salt, expectedHex) {
  const actual = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  const expected = Buffer.from(expectedHex, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

// ---------- HMAC ----------
function hmac(secret, data) {
  return crypto.createHmac('sha256', secret).update(data).digest('base64url');
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

// ---------- CID bergaya IPFS (CIDv1, codec raw 0x55, multihash sha2-256) ----------
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
function base32(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function computeCID(buffer) {
  const digest = crypto.createHash('sha256').update(buffer).digest();
  const bytes = Buffer.concat([Buffer.from([0x01, 0x55, 0x12, 0x20]), digest]);
  return 'b' + base32(bytes);
}

function randomId(prefix = '', bytes = 8) {
  return prefix + crypto.randomBytes(bytes).toString('hex');
}

module.exports = {
  sha256,
  canonicalJSON,
  hashObject,
  generateKeyPair,
  sign,
  verify,
  keyFingerprint,
  aesEncrypt,
  aesDecrypt,
  randomKey,
  hashPassword,
  checkPassword,
  hmac,
  safeEqual,
  computeCID,
  randomId,
};
