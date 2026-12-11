'use strict';
/**
 * Merkle tree untuk transaksi dalam satu blok.
 * - Daun   = SHA-256("leaf:" + hash transaksi)
 * - Simpul = SHA-256("node:" + kiri + kanan)
 * Awalan berbeda (domain separation) mencegah serangan second-preimage.
 * Jika jumlah simpul ganjil, simpul terakhir dinaikkan apa adanya.
 *
 * Merkle proof memungkinkan verifikator membuktikan sebuah transaksi ada di
 * dalam blok hanya dengan beberapa hash, tanpa mengunduh seluruh blok.
 */
const { sha256 } = require('./crypto');

const leafHash = (txHash) => sha256('leaf:' + txHash);
const nodeHash = (l, r) => sha256('node:' + l + r);

function merkleRoot(txHashes) {
  if (!txHashes.length) return sha256('empty');
  let level = txHashes.map(leafHash);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? nodeHash(level[i], level[i + 1]) : level[i]);
    }
    level = next;
  }
  return level[0];
}

/** Bukti keanggotaan: daftar {hash, position} dari daun ke akar. */
function merkleProof(txHashes, index) {
  if (index < 0 || index >= txHashes.length) return null;
  const proof = [];
  let level = txHashes.map(leafHash);
  let idx = index;
  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const sibling = isRight ? idx - 1 : idx + 1;
    if (sibling < level.length) proof.push({ hash: level[sibling], position: isRight ? 'left' : 'right' });
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? nodeHash(level[i], level[i + 1]) : level[i]);
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return proof;
}

function verifyMerkleProof(txHash, proof, root) {
  let h = leafHash(txHash);
  for (const step of proof) {
    h = step.position === 'left' ? nodeHash(step.hash, h) : nodeHash(h, step.hash);
  }
  return h === root;
}

module.exports = { merkleRoot, merkleProof, verifyMerkleProof };
