'use strict';
/**
 * Struktur transaksi & blok, beserta seluruh aturan validasinya.
 *
 * Transaksi:
 *   { id, type, payload, creator, timestamp, nonce, signature }
 *   id        = SHA-256(kanonik{type,payload,creator,timestamp,nonce})
 *   signature = ECDSA-P256(kunci privat creator, id)
 *
 * Blok:
 *   header      = { index, timestamp, prevHash, merkleRoot, txCount, proposer, view }
 *   hash        = SHA-256(kanonik header)            -> sidik jari blok
 *   proposerSig = tanda tangan leader atas hash       -> siapa yang mengusulkan
 *   commitCert  = [{validator, signature}] >= kuorum  -> bukti konsensus BFT
 *   transactions= daftar transaksi (data)
 */
const C = require('./crypto');
const { merkleRoot } = require('./merkle');
const contract = require('./contract');

const ZERO_HASH = '0'.repeat(64);
const MAX_FUTURE_MS = 5 * 60 * 1000;

function txBody(tx) {
  return { type: tx.type, payload: tx.payload, creator: tx.creator, timestamp: tx.timestamp, nonce: tx.nonce };
}

function computeTxId(tx) {
  return C.hashObject(txBody(tx));
}

function createTx(type, payload, creatorId, privateKeyPem) {
  const tx = { type, payload, creator: creatorId, timestamp: Date.now(), nonce: C.randomId('', 8) };
  tx.id = computeTxId(tx);
  tx.signature = C.sign(privateKeyPem, tx.id);
  return tx;
}

function computeBlockHash(header) {
  return C.hashObject(header);
}

function commitMessage(hash) {
  return 'COMMIT:' + hash;
}

function createBlock({ prev, transactions, proposerId, proposerKey, view = 0 }) {
  const header = {
    index: prev.header.index + 1,
    timestamp: Math.max(Date.now(), prev.header.timestamp + 1),
    prevHash: prev.hash,
    merkleRoot: merkleRoot(transactions.map((t) => t.id)),
    txCount: transactions.length,
    proposer: proposerId,
    view,
  };
  const hash = computeBlockHash(header);
  return { header, hash, proposerSig: C.sign(proposerKey, hash), transactions, commitCert: [] };
}

function createGenesis(config) {
  const tx = { type: 'CONFIG', payload: config, creator: 'genesis', timestamp: config.createdAt, nonce: '0' };
  tx.id = computeTxId(tx);
  tx.signature = '';
  const header = {
    index: 0,
    timestamp: config.createdAt,
    prevHash: ZERO_HASH,
    merkleRoot: merkleRoot([tx.id]),
    txCount: 1,
    proposer: 'genesis',
    view: 0,
  };
  return { header, hash: computeBlockHash(header), proposerSig: '', transactions: [tx], commitCert: [] };
}

/** Konfigurasi jaringan (validator + identitas) diambil dari blok genesis. */
function readConfig(genesis) {
  const cfg = genesis.transactions[0].payload;
  const validators = Object.fromEntries(cfg.validators.map((v) => [v.id, v]));
  const identities = Object.fromEntries(cfg.identities.map((i) => [i.id, i]));
  return { ...cfg, validatorMap: validators, identityMap: identities };
}

/** Verifikasi satu transaksi: integritas id, tanda tangan, lalu aturan kontrak. */
function verifyTx(tx, state, cfg) {
  if (!tx || typeof tx !== 'object') return 'Transaksi rusak';
  if (computeTxId(tx) !== tx.id) return `Isi transaksi ${short(tx.id)} tidak cocok dengan hash-nya (data diubah)`;
  const identity = cfg.identityMap[tx.creator];
  if (!identity) return `Pembuat transaksi "${tx.creator}" tidak terdaftar di MSP jaringan`;
  if (!C.verify(identity.publicKey, tx.id, tx.signature)) return `Tanda tangan transaksi ${short(tx.id)} tidak valid (dipalsukan)`;
  return contract.validateTx(state, tx, identity);
}

/** Verifikasi sertifikat commit: minimal `quorum` tanda tangan validator berbeda yang sah. */
function verifyCommitCert(block, cfg) {
  const seen = new Set();
  let valid = 0;
  for (const vote of block.commitCert || []) {
    const v = cfg.validatorMap[vote.validator];
    if (!v || seen.has(vote.validator)) continue;
    if (C.verify(v.publicKey, commitMessage(block.hash), vote.signature)) {
      seen.add(vote.validator);
      valid++;
    }
  }
  return valid;
}

/**
 * Validasi penuh sebuah blok terhadap blok sebelumnya & state saat ini.
 * Mengembalikan { ok, reason, state } — state baru jika ok.
 */
function validateBlock(block, prev, state, cfg, opts = {}) {
  const { checkCommitCert = true, expectedProposer = null } = opts;
  if (!block || !block.header) return { ok: false, reason: 'Struktur blok rusak' };
  const h = block.header;
  if (h.prevHash !== prev.hash) return { ok: false, reason: `previousHash tidak cocok dengan hash blok #${prev.header.index} (rantai putus)` };
  if (h.index !== prev.header.index + 1) return { ok: false, reason: `Nomor blok salah (seharusnya #${prev.header.index + 1}, tertulis #${h.index}) — ada blok yang hilang/disisipkan` };
  if (computeBlockHash(h) !== block.hash) return { ok: false, reason: 'Hash blok tidak cocok dengan isi header (header diubah)' };
  if (h.timestamp <= prev.header.timestamp) return { ok: false, reason: 'Timestamp blok mundur' };
  if (h.timestamp > Date.now() + MAX_FUTURE_MS) return { ok: false, reason: 'Timestamp blok di masa depan' };
  if (!Array.isArray(block.transactions) || block.transactions.length !== h.txCount || !h.txCount) {
    return { ok: false, reason: 'Jumlah transaksi tidak cocok dengan header' };
  }
  if (merkleRoot(block.transactions.map((t) => t.id)) !== h.merkleRoot) {
    return { ok: false, reason: 'Merkle root tidak cocok (daftar transaksi diubah/disisipkan)' };
  }
  const proposer = cfg.validatorMap[h.proposer];
  if (!proposer) return { ok: false, reason: `Pengusul blok "${h.proposer}" bukan validator` };
  if (expectedProposer && h.proposer !== expectedProposer) return { ok: false, reason: `Pengusul seharusnya ${expectedProposer}` };
  if (!C.verify(proposer.publicKey, block.hash, block.proposerSig)) return { ok: false, reason: 'Tanda tangan pengusul blok tidak valid' };

  const next = contract.cloneState(state);
  for (let i = 0; i < block.transactions.length; i++) {
    const tx = block.transactions[i];
    const err = verifyTx(tx, next, cfg);
    if (err) return { ok: false, reason: err, txId: tx && tx.id };
    contract.applyTx(next, tx, h.index, i);
  }
  if (checkCommitCert) {
    const votes = verifyCommitCert(block, cfg);
    if (votes < cfg.consensus.quorum) {
      return { ok: false, reason: `Sertifikat commit hanya ${votes} tanda tangan sah, butuh ${cfg.consensus.quorum} (blok tidak pernah disepakati)` };
    }
  }
  return { ok: true, state: next };
}

function short(h) {
  return String(h || '').slice(0, 10) + '…';
}

module.exports = {
  ZERO_HASH,
  createTx,
  computeTxId,
  createBlock,
  createGenesis,
  computeBlockHash,
  commitMessage,
  readConfig,
  verifyTx,
  verifyCommitCert,
  validateBlock,
};
