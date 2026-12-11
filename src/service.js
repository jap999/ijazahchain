'use strict';
/**
 * Lapisan aplikasi IjazahChain: menghubungkan jaringan blockchain,
 * penyimpanan off-chain terenkripsi, dan autentikasi.
 */
const fs = require('node:fs');
const path = require('node:path');
const C = require('./crypto');
const B = require('./block');
const { merkleProof } = require('./merkle');
const { Network } = require('./network');
const { ContentStore, PrivateStore } = require('./storage');
const { Auth } = require('./auth');
const { makeIjazahPdf } = require('./pdf');

const MAX_PDF_BYTES = 8 * 1024 * 1024;

function httpError(status, message, extra = {}) {
  return Object.assign(new Error(message), { status, ...extra });
}

function publicCert(c) {
  if (!c) return null;
  const { certId, nim, nama, prodi, jenjang, tanggalLulus, predikat, institusi, docHash, cid, issuer, status, issuedAt, issueTx, issueBlock, revokedAt, revokeReason, revokeTx, revokeBlock, privateHash } = c;
  return { certId, nim, nama, prodi, jenjang, tanggalLulus, predikat, institusi, docHash, cid, privateHash, issuer, status, issuedAt, issueTx, issueBlock, revokedAt, revokeReason, revokeTx, revokeBlock };
}

class IjazahService {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.net = Network.open(dataDir);
    this.content = new ContentStore([path.join(dataDir, 'ipfs', 'peer-1'), path.join(dataDir, 'ipfs', 'peer-2')]);
    this.priv = new PrivateStore(path.join(dataDir, 'private'), this.net.masterKey);
    this.auth = new Auth(dataDir, this.net.sessionKey);
  }

  // ---------- Kueri ----------
  status() {
    const ref = this.net.referenceNode();
    const st = ref.state;
    const certs = Object.values(st.certs);
    let txCount = 0;
    for (const b of ref.blocks) txCount += b.transactions.length;
    return {
      network: this.net.cfg.network,
      channel: this.net.cfg.channel,
      consensus: this.net.cfg.consensus,
      referenceNode: ref.id,
      height: ref.height,
      blocks: ref.blocks.length,
      transactions: txCount,
      certs: { total: certs.length, valid: certs.filter((c) => c.status === 'VALID').length, revoked: certs.filter((c) => c.status === 'DICABUT').length },
      audits: st.audit.length,
      nextLeader: this.net.leaderFor(ref.height + 1, 0),
      nodes: this.net.nodes.map((n) => n.summary()),
      identities: this.net.cfg.identities.map(({ id, name, role, fingerprint }) => ({ id, name, role, fingerprint })),
      latest: ref.blocks.slice(-5).reverse().map((b) => this.blockSummary(b)),
    };
  }

  blockSummary(b) {
    return {
      index: b.header.index,
      hash: b.hash,
      prevHash: b.header.prevHash,
      merkleRoot: b.header.merkleRoot,
      timestamp: b.header.timestamp,
      proposer: b.header.proposer,
      view: b.header.view,
      txCount: b.header.txCount,
      votes: (b.commitCert || []).map((v) => v.validator),
      types: b.transactions.map((t) => t.type),
    };
  }

  blocks(offset = 0, limit = 20, nodeId = null) {
    const node = nodeId ? this.net.node(nodeId) : this.net.referenceNode();
    const h = node.health;
    const all = node.blocks.slice().reverse();
    return {
      node: node.id,
      online: node.online,
      health: { valid: h.valid, firstInvalid: h.firstInvalid, errors: h.errors },
      total: all.length,
      items: all.slice(offset, offset + limit).map((b, i) => {
        const index = node.blocks.length - 1 - offset - i;
        const err = (h.errors || []).find((e) => e.index === index);
        return { ...this.blockSummary(b), invalid: !h.valid && index >= h.firstInvalid, problem: err ? err.reason : null };
      }),
    };
  }

  block(index, nodeId = null) {
    const node = nodeId ? this.net.node(nodeId) : this.net.referenceNode();
    const b = node.blocks[index];
    if (!b) throw httpError(404, 'Blok tidak ditemukan');
    const recomputed = B.computeBlockHash(b.header);
    const h = node.health;
    const err = (h.errors || []).find((e) => e.index === index);
    return {
      node: node.id,
      ...this.blockSummary(b),
      invalid: !h.valid && index >= h.firstInvalid,
      problem: err ? err.reason : null,
      validVotes: B.verifyCommitCert(b, this.net.cfg),
      hashValid: recomputed === b.hash,
      recomputedHash: recomputed,
      proposerSig: b.proposerSig,
      commitCert: b.commitCert,
      transactions: b.transactions.map((t) => (t.type === 'CONFIG' ? { ...t, payload: { ...t.payload, validators: t.payload.validators.map(({ publicKey, ...v }) => ({ ...v, publicKey: publicKey.slice(27, 60) + '…' })), identities: t.payload.identities.map(({ publicKey, ...v }) => v) } } : t)),
    };
  }

  certFromMajority(certId) {
    return this.net.queryMajority((n) => publicCert(n.state.certs[certId]) || null);
  }

  listCerts() {
    const q = this.net.queryMajority((n) => Object.values(n.state.certs).map(publicCert).sort((a, b) => b.issuedAt - a.issuedAt));
    return { ...q, value: q.value || [] };
  }

  proof(txId) {
    if (!/^[0-9a-f]{64}$/.test(String(txId))) return null;
    const ref = this.net.referenceNode();
    const loc = ref.state.txIndex[txId];
    if (!loc) return null;
    const b = ref.blocks[loc.block];
    const ids = b.transactions.map((t) => t.id);
    return {
      txId,
      blockIndex: b.header.index,
      blockHash: b.hash,
      merkleRoot: b.header.merkleRoot,
      position: loc.position,
      proof: merkleProof(ids, loc.position),
      votes: (b.commitCert || []).map((v) => v.validator),
      quorum: this.net.quorum,
    };
  }

  /** Verifikasi publik: cari berdasarkan hash dokumen dan/atau nomor ijazah. */
  verify({ docHash, certId }) {
    docHash = docHash ? String(docHash).toLowerCase().trim() : null;
    certId = certId ? String(certId).toUpperCase().trim() : null;
    if (docHash && !/^[0-9a-f]{64}$/.test(docHash)) throw httpError(400, 'Hash dokumen harus SHA-256 64 karakter hex');
    if (!docHash && !certId) throw httpError(400, 'Isi nomor ijazah atau unggah dokumen');

    const q = this.net.queryMajority((n) => {
      const id = certId || n.state.docIndex[docHash];
      return id ? publicCert(n.state.certs[id]) || null : null;
    });
    const result = {
      query: { docHash, certId },
      consensus: { agreed: q.agreed, agreeing: q.agreeing, dissenting: q.dissenting, offline: q.offline, total: q.total },
    };
    if (!q.agreed) {
      return { ...result, verdict: 'TIDAK_PASTI', message: 'Node-node tidak mencapai kesepakatan. Hasil tidak dapat dipercaya.' };
    }
    const cert = q.value;
    if (!cert) {
      return {
        ...result,
        verdict: 'TIDAK_TERDAFTAR',
        message: docHash
          ? 'Hash dokumen tidak tercatat di blockchain. Dokumen palsu atau telah dimodifikasi.'
          : 'Nomor ijazah tidak tercatat di blockchain.',
      };
    }
    const proof = this.proof(cert.issueTx);
    const docMatch = docHash ? docHash === cert.docHash : null;
    let verdict;
    let message;
    if (docHash && !docMatch) {
      verdict = 'DIMODIFIKASI';
      message = 'Nomor ijazah terdaftar, tetapi isi dokumen yang diunggah BERBEDA dari dokumen asli (hash tidak cocok).';
    } else if (cert.status === 'DICABUT') {
      verdict = 'DICABUT';
      message = `Ijazah pernah diterbitkan tetapi telah DICABUT: ${cert.revokeReason}`;
    } else {
      verdict = 'VALID';
      message = docHash ? 'Dokumen ASLI: hash cocok dengan catatan on-chain dan status ijazah aktif.' : 'Nomor ijazah terdaftar dan berstatus aktif. Unggah dokumen untuk membuktikan keaslian berkas.';
    }
    return { ...result, verdict, message, docMatch, cert, proof };
  }

  // ---------- Transaksi ----------
  nextCertId() {
    const year = new Date().getFullYear();
    const ref = this.net.referenceNode();
    let i = Object.keys(ref.state.certs).length + 1;
    let id;
    do {
      id = `UND-${year}-${String(i++).padStart(5, '0')}`;
    } while (ref.state.certs[id]);
    return id;
  }

  issue(input, user) {
    if (!user || user.r !== 'admin') throw httpError(403, 'Hanya admin penerbit yang dapat menerbitkan ijazah');
    const clean = (v, max = 120) => String(v == null ? '' : v).trim().slice(0, max);
    const pub = {
      certId: clean(input.certId, 64).toUpperCase() || this.nextCertId(),
      nim: clean(input.nim, 30),
      nama: clean(input.nama),
      prodi: clean(input.prodi),
      jenjang: clean(input.jenjang, 10),
      tanggalLulus: clean(input.tanggalLulus, 20),
      predikat: clean(input.predikat, 40),
      institusi: 'Universitas Nusantara Digital',
    };
    const priv = {
      nik: clean(input.nik, 20),
      tempatLahir: clean(input.tempatLahir, 60),
      tanggalLahir: clean(input.tanggalLahir, 20),
      ipk: clean(input.ipk, 6),
      email: clean(input.email, 120),
    };
    for (const f of ['nim', 'nama', 'prodi', 'jenjang', 'tanggalLulus']) if (!pub[f]) throw httpError(400, `Field "${f}" wajib diisi`);
    if (!/^[A-Z0-9][A-Z0-9\-\/.]{3,63}$/.test(pub.certId)) throw httpError(400, 'Nomor ijazah hanya boleh huruf, angka, tanda -, / atau . (4–64 karakter)');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(pub.tanggalLulus)) throw httpError(400, 'Format tanggal lulus harus YYYY-MM-DD');
    if (priv.nik && !/^\d{16}$/.test(priv.nik)) throw httpError(400, 'NIK harus 16 digit angka');
    if (priv.ipk && !/^[0-4](\.\d{1,2})?$/.test(priv.ipk)) throw httpError(400, 'IPK tidak valid (0.00 - 4.00)');

    const ref = this.net.referenceNode();
    if (ref.state.certs[pub.certId]) throw httpError(409, `Nomor ijazah ${pub.certId} sudah terdaftar`);

    let pdf;
    if (input.pdfBase64) {
      pdf = Buffer.from(String(input.pdfBase64), 'base64');
      if (pdf.length > MAX_PDF_BYTES) throw httpError(413, 'Berkas PDF maksimal 8 MB');
      if (pdf.subarray(0, 5).toString('latin1') !== '%PDF-') throw httpError(400, 'Berkas yang diunggah bukan PDF');
    } else {
      pdf = makeIjazahPdf(pub);
    }

    // 1. Hash dokumen asli (jangkar integritas on-chain)
    const docHash = C.sha256(pdf);
    // 2. Enkripsi dokumen dengan DEK acak (AES-256-GCM), simpan off-chain beralamat CID
    const dek = C.randomKey();
    const encrypted = C.aesEncrypt(dek, pdf, 'doc:' + pub.certId);
    const cid = this.content.put(encrypted);
    // 3. Data privat dienkripsi dengan kunci master; on-chain hanya hash bergaram
    const privateHash = this.priv.put(pub.certId, priv, dek);
    // 4. Transaksi ditandatangani identitas penerbit lalu diajukan ke konsensus
    const tx = this.net.signAs(user.i, 'ISSUE', { ...pub, docHash, cid, privateHash });
    const res = this.net.submit([tx]);
    if (!res.ok) throw httpError(409, res.error, { trace: res.trace });
    return {
      cert: publicCert(this.net.referenceNode().state.certs[pub.certId]),
      tx: { id: tx.id, signature: tx.signature, creator: tx.creator },
      block: this.blockSummary(res.block),
      trace: res.trace,
      encryptedBytes: encrypted.length,
      pdfBase64: pdf.toString('base64'),
      fileName: `Ijazah-${pub.certId}.pdf`,
    };
  }

  revoke(certId, alasan, user) {
    if (!user || user.r !== 'admin') throw httpError(403, 'Hanya admin penerbit yang dapat mencabut ijazah');
    alasan = String(alasan || '').trim().slice(0, 300);
    if (!alasan) throw httpError(400, 'Alasan pencabutan wajib diisi');
    const tx = this.net.signAs(user.i, 'REVOKE', { certId: String(certId).toUpperCase(), alasan });
    const res = this.net.submit([tx]);
    if (!res.ok) throw httpError(409, res.error, { trace: res.trace });
    return { ok: true, block: this.blockSummary(res.block), trace: res.trace, txId: tx.id };
  }

  /** Setiap akses data sensitif WAJIB tercatat di blockchain dulu (fail-secure). */
  recordAudit(user, action, certId, detail = '') {
    const tx = this.net.signAs(user.i, 'AUDIT', { action, certId, actor: user.u, role: user.r, detail });
    const res = this.net.submit([tx]);
    if (!res.ok) throw httpError(503, 'Akses ditolak: log audit tidak dapat dicatat ke blockchain (' + res.error + ')', { trace: res.trace });
    return { txId: tx.id, block: res.block.header.index };
  }

  requireReader(user) {
    if (!user) throw httpError(401, 'Silakan login terlebih dahulu');
    if (!['admin', 'auditor'].includes(user.r)) throw httpError(403, 'Peran Anda tidak berhak mengakses data privat');
  }

  readPrivate(certId, user) {
    this.requireReader(user);
    const q = this.certFromMajority(String(certId).toUpperCase());
    if (!q.agreed || !q.value) throw httpError(404, 'Ijazah tidak ditemukan atau node tidak sepakat');
    const cert = q.value;
    const audit = this.recordAudit(user, 'BACA_DATA_PRIVAT', cert.certId);
    const { record, hash } = this.priv.read(cert.certId);
    const { salt, ...fields } = record;
    return { certId: cert.certId, data: fields, integrity: { onChain: cert.privateHash, recomputed: hash, match: hash === cert.privateHash }, audit };
  }

  getDocument(certId, user) {
    this.requireReader(user);
    const q = this.certFromMajority(String(certId).toUpperCase());
    if (!q.agreed || !q.value) throw httpError(404, 'Ijazah tidak ditemukan atau node tidak sepakat');
    const cert = q.value;
    const audit = this.recordAudit(user, 'UNDUH_DOKUMEN', cert.certId);
    const got = this.content.get(cert.cid);
    const { dek } = this.priv.read(cert.certId);
    const pdf = C.aesDecrypt(dek, got.buffer, 'doc:' + cert.certId);
    const hash = C.sha256(pdf);
    if (hash !== cert.docHash) throw httpError(409, 'Dokumen hasil dekripsi tidak cocok dengan hash on-chain');
    return { pdf, cert, audit, storage: { from: got.from, problems: got.problems, healed: got.healed } };
  }

  auditLog() {
    const ref = this.net.referenceNode();
    return ref.state.audit.slice().reverse();
  }
}

module.exports = { IjazahService, httpError, publicCert };
