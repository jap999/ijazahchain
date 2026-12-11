'use strict';
/**
 * ValidatorNode: satu peserta jaringan konsorsium.
 * Masing-masing node menyimpan salinan ledger SENDIRI di disk
 * (data/nodes/<id>/ledger.json) dan memvalidasi setiap blok secara independen.
 */
const fs = require('node:fs');
const path = require('node:path');
const C = require('./crypto');
const B = require('./block');
const contract = require('./contract');

class ValidatorNode {
  constructor({ id, name, org, privateKey, dir, genesisHash }) {
    this.id = id;
    this.name = name;
    this.org = org;
    this.privateKey = privateKey;
    this.dir = dir;
    this.file = path.join(dir, 'ledger.json');
    this.genesisHash = genesisHash;
    this.online = true;
    this.byzantine = false;
    this.blocks = [];
    this.state = contract.emptyState();
    this.cfg = null;
    this.health = { valid: true, checkedAt: 0, errors: [] };
  }

  // ---------- Penyimpanan ----------
  load() {
    const raw = fs.readFileSync(this.file, 'utf8');
    this.blocks = JSON.parse(raw);
    this.cfg = B.readConfig(this.blocks[0]);
    this.health = this.verifyChain();
    this.rebuildState();
    return this.health;
  }

  save() {
    fs.mkdirSync(this.dir, { recursive: true });
    const tmp = this.file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(this.blocks, null, 1));
    fs.renameSync(tmp, this.file);
  }

  /** State dibangun dari isi ledger node ini apa adanya (termasuk jika sudah dimanipulasi). */
  rebuildState() {
    const st = contract.emptyState();
    this.blocks.forEach((b, bi) => {
      if (bi === 0) return;
      (b.transactions || []).forEach((tx, i) => {
        try {
          contract.applyTx(st, tx, b.header.index, i);
        } catch {
          /* blok rusak: lewati */
        }
      });
    });
    this.state = st;
  }

  get height() {
    return this.blocks.length - 1;
  }

  get tip() {
    return this.blocks[this.blocks.length - 1];
  }

  get healthy() {
    return this.health.valid;
  }

  // ---------- Audit integritas seluruh rantai ----------
  verifyChain() {
    const errors = [];
    const g = this.blocks[0];
    if (!g || B.computeBlockHash(g.header) !== g.hash || g.hash !== this.genesisHash) {
      errors.push({ index: 0, reason: 'Blok genesis tidak cocok dengan jangkar kepercayaan jaringan' });
      return { valid: false, firstInvalid: 0, errors, checkedAt: Date.now() };
    }
    const cfg = B.readConfig(g);
    let state = contract.emptyState();
    for (let i = 1; i < this.blocks.length; i++) {
      const res = B.validateBlock(this.blocks[i], this.blocks[i - 1], state, cfg, { checkCommitCert: true });
      if (!res.ok) {
        errors.push({ index: i, reason: res.reason });
        // cek juga apakah blok-blok berikutnya ikut terputus (efek berantai)
        for (let j = i + 1; j < this.blocks.length; j++) {
          const b = this.blocks[j];
          const prev = this.blocks[j - 1];
          if (b.header.prevHash !== prev.hash || B.computeBlockHash(prev.header) !== prev.hash) {
            errors.push({ index: j, reason: `Tertaut ke blok #${j - 1} yang tidak sah (efek berantai)` });
          } else {
            errors.push({ index: j, reason: `Berada setelah blok #${i} yang rusak, tidak dapat dipercaya` });
          }
        }
        return { valid: false, firstInvalid: i, errors, checkedAt: Date.now() };
      }
      state = res.state;
    }
    return { valid: true, firstInvalid: -1, errors, checkedAt: Date.now() };
  }

  // ---------- Konsensus ----------
  /** Leader menyusun & menandatangani usulan blok (PRE-PREPARE). */
  propose(transactions, view) {
    let txs = transactions;
    if (this.byzantine) txs = this.maliciousTransactions(transactions);
    return B.createBlock({ prev: this.tip, transactions: txs, proposerId: this.id, proposerKey: this.privateKey, view });
  }

  /** Node jahat menyisipkan ijazah palsu & mengubah isi transaksi yang sah. */
  maliciousTransactions(transactions) {
    const tampered = transactions.map((tx) => {
      if (tx.type !== 'ISSUE') return tx;
      return { ...tx, payload: { ...tx.payload, predikat: 'Dengan Pujian (DIUBAH NODE JAHAT)' } };
    });
    const forged = {
      type: 'ISSUE',
      payload: {
        certId: 'IJZ-PALSU-' + Date.now().toString().slice(-6),
        nim: 'X000000',
        nama: 'Penyusup Jaringan',
        prodi: 'Kedokteran',
        jenjang: 'S2',
        tanggalLulus: '2026-01-01',
        predikat: 'Cumlaude',
        institusi: 'Universitas Nusantara Digital',
        docHash: C.sha256('dokumen-palsu-' + Date.now()),
        privateHash: C.sha256('x'),
        cid: 'bafkreipalsu',
      },
      creator: 'univ-nusantara',
      timestamp: Date.now(),
      nonce: C.randomId('', 8),
    };
    forged.id = B.computeTxId(forged);
    forged.signature = C.sign(this.privateKey, forged.id); // ditandatangani kunci yang salah
    return [...tampered, forged];
  }

  /** PREPARE: validasi independen lalu beri suara (tanda tangan) bila sah. */
  prepare(block, expectedProposer) {
    if (this.byzantine) {
      // node jahat menyetujui apa pun
      return { ok: true, vote: { validator: this.id, signature: C.sign(this.privateKey, B.commitMessage(block.hash)) }, note: 'menyetujui tanpa memeriksa' };
    }
    const res = B.validateBlock(block, this.tip, this.state, this.cfg, { checkCommitCert: false, expectedProposer });
    if (!res.ok) return { ok: false, reason: res.reason };
    return { ok: true, vote: { validator: this.id, signature: C.sign(this.privateKey, B.commitMessage(block.hash)) } };
  }

  /** COMMIT: blok dengan sertifikat kuorum ditambahkan ke ledger lokal. */
  commit(block) {
    const res = B.validateBlock(block, this.tip, this.state, this.cfg, { checkCommitCert: true });
    if (!res.ok) return { ok: false, reason: res.reason };
    this.blocks.push(block);
    this.state = res.state;
    this.save();
    return { ok: true };
  }

  /** Sinkronisasi (catch-up) dari peer: setiap blok diverifikasi penuh sebelum diterima. */
  syncFrom(peer) {
    let added = 0;
    for (let i = this.blocks.length; i < peer.blocks.length; i++) {
      const block = JSON.parse(JSON.stringify(peer.blocks[i]));
      const res = B.validateBlock(block, this.tip, this.state, this.cfg, { checkCommitCert: true });
      if (!res.ok) return { ok: false, added, reason: `Blok #${i} dari ${peer.id} ditolak: ${res.reason}` };
      this.blocks.push(block);
      this.state = res.state;
      added++;
    }
    if (added) this.save();
    return { ok: true, added };
  }

  /** Pemulihan: potong rantai di blok rusak pertama, lalu tarik ulang dari peer sehat. */
  recoverFrom(peer) {
    const health = this.verifyChain();
    const cut = health.valid ? this.blocks.length : Math.max(1, health.firstInvalid);
    const removed = this.blocks.length - cut;
    if (!health.valid && health.firstInvalid === 0) {
      this.blocks = [JSON.parse(JSON.stringify(peer.blocks[0]))];
    } else {
      this.blocks = this.blocks.slice(0, cut);
    }
    this.cfg = B.readConfig(this.blocks[0]);
    this.rebuildState();
    const res = this.syncFrom(peer);
    this.save();
    this.health = this.verifyChain();
    this.rebuildState();
    return { removed, added: res.added, ok: res.ok && this.health.valid, reason: res.reason };
  }

  summary() {
    return {
      id: this.id,
      name: this.name,
      org: this.org,
      online: this.online,
      byzantine: this.byzantine,
      height: this.height,
      tipHash: this.tip ? this.tip.hash : null,
      healthy: this.health.valid,
      health: this.health,
      certCount: Object.keys(this.state.certs).length,
    };
  }
}

module.exports = { ValidatorNode };
