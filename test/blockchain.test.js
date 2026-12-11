'use strict';
/**
 * Pengujian otomatis IjazahChain:  npm test   (atau: node --test test/)
 * Setiap pengujian memakai folder data sementara sehingga tidak mengganggu data demo.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const C = require('../src/crypto');
const { merkleRoot, merkleProof, verifyMerkleProof } = require('../src/merkle');
const { IjazahService } = require('../src/service');
const attacks = require('../src/attacks');

const ADMIN = { u: 'admin', r: 'admin', i: 'univ-nusantara', n: 'Admin' };
const AUDITOR = { u: 'auditor', r: 'auditor', i: 'auditor-independen', n: 'Auditor' };

function freshService() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ijazahchain-'));
  return new IjazahService(dir);
}

function issueSample(svc, extra = {}) {
  return svc.issue({ nim: 'H1D021001', nama: 'Ahmad Fauzi', prodi: 'Informatika', jenjang: 'S1', tanggalLulus: '2025-08-23', predikat: 'Sangat Memuaskan', nik: '3302011203030001', ipk: '3.45', ...extra }, ADMIN);
}

test('kriptografi: SHA-256, avalanche effect, AES-256-GCM, ECDSA', () => {
  assert.equal(C.sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const a = C.sha256('Blockchain2026');
  const b = C.sha256('blockchain2026');
  let diff = 0;
  for (let i = 0; i < 64; i++) if (a[i] !== b[i]) diff++;
  assert.ok(diff > 50, 'satu huruf berbeda harus mengubah hampir seluruh hash');

  const key = C.randomKey();
  const enc = C.aesEncrypt(key, Buffer.from('rahasia'), 'aad');
  assert.equal(C.aesDecrypt(key, enc, 'aad').toString(), 'rahasia');
  enc[enc.length - 1] ^= 1;
  assert.throws(() => C.aesDecrypt(key, enc, 'aad'), 'ciphertext yang diubah harus gagal (GCM auth tag)');

  const kp = C.generateKeyPair();
  const sig = C.sign(kp.privateKey, 'pesan');
  assert.ok(C.verify(kp.publicKey, 'pesan', sig));
  assert.ok(!C.verify(kp.publicKey, 'pesan diubah', sig));
});

test('Merkle tree: bukti keanggotaan valid & menolak transaksi asing', () => {
  const ids = ['a', 'b', 'c', 'd', 'e'].map((x) => C.sha256(x));
  const root = merkleRoot(ids);
  ids.forEach((id, i) => assert.ok(verifyMerkleProof(id, merkleProof(ids, i), root)));
  assert.ok(!verifyMerkleProof(C.sha256('z'), merkleProof(ids, 0), root));
});

test('alur normal: terbitkan → tercatat di 4 node → verifikasi dokumen VALID', () => {
  const svc = freshService();
  const r = issueSample(svc);
  assert.equal(r.block.index, 1);
  assert.equal(r.block.votes.length, 4);
  for (const n of svc.net.nodes) assert.equal(n.height, 1);
  const pdf = Buffer.from(r.pdfBase64, 'base64');
  const v = svc.verify({ docHash: C.sha256(pdf) });
  assert.equal(v.verdict, 'VALID');
  assert.equal(v.consensus.agreeing.length, 4);
  assert.ok(verifyMerkleProof(v.proof.txId, v.proof.proof, v.proof.merkleRoot));
});

test('dokumen yang dimodifikasi 1 byte → DIMODIFIKASI / TIDAK_TERDAFTAR', () => {
  const svc = freshService();
  const r = issueSample(svc);
  const pdf = Buffer.from(r.pdfBase64, 'base64');
  pdf[pdf.length - 20] ^= 1;
  assert.equal(svc.verify({ docHash: C.sha256(pdf) }).verdict, 'TIDAK_TERDAFTAR');
  assert.equal(svc.verify({ docHash: C.sha256(pdf), certId: r.cert.certId }).verdict, 'DIMODIFIKASI');
});

test('smart contract: duplikasi nomor ijazah ditolak, pencabutan bekerja', () => {
  const svc = freshService();
  const r = issueSample(svc);
  assert.throws(() => issueSample(svc, { certId: r.cert.certId }), /sudah terdaftar/);
  svc.revoke(r.cert.certId, 'Plagiarisme skripsi', ADMIN);
  assert.equal(svc.verify({ certId: r.cert.certId }).verdict, 'DICABUT');
  assert.throws(() => svc.revoke(r.cert.certId, 'lagi', ADMIN), /DICABUT/);
});

test('data privat terenkripsi, akses tercatat di blockchain, publik ditolak', () => {
  const svc = freshService();
  const r = issueSample(svc);
  assert.throws(() => svc.readPrivate(r.cert.certId, null), /login/);
  const p = svc.readPrivate(r.cert.certId, AUDITOR);
  assert.equal(p.data.nik, '3302011203030001');
  assert.ok(p.integrity.match);
  assert.equal(svc.auditLog()[0].action, 'BACA_DATA_PRIVAT');
  const raw = fs.readFileSync(svc.priv.file(r.cert.certId), 'utf8');
  assert.ok(!raw.includes('3302011203030001'), 'NIK tidak boleh tersimpan polos');
});

test('serangan: manipulasi ledger satu node terdeteksi & kalah suara mayoritas', () => {
  const svc = freshService();
  const r = issueSample(svc);
  const res = attacks.tamperRecord(svc, { nodeId: 'node-2', certId: r.cert.certId, field: 'predikat', value: 'Cumlaude' });
  assert.equal(res.detection.valid, false);
  assert.equal(res.majority.value.predikat, 'Sangat Memuaskan');
  assert.deepEqual(res.majority.dissenting, ['node-2']);
  const rec = svc.net.recover('node-2');
  assert.ok(rec.ok);
  assert.equal(svc.net.node('node-2').healthy, true);
});

test('serangan: recompute seluruh hash tetap terdeteksi (tanda tangan & commit cert)', () => {
  const svc = freshService();
  const r = issueSample(svc);
  issueSample(svc, { nim: 'H1D021002', nama: 'Siti' });
  const res = attacks.rewriteChain(svc, { nodeId: 'node-3', certId: r.cert.certId, field: 'nama', value: 'Orang Lain' });
  assert.equal(res.detection.valid, false);
  assert.match(res.detection.errors[0].reason, /Tanda tangan|Sertifikat commit/);
});

test('serangan: penghapusan blok memutus rantai', () => {
  const svc = freshService();
  issueSample(svc);
  issueSample(svc, { nim: 'H1D021002', nama: 'Siti' });
  const res = attacks.deleteBlock(svc, { nodeId: 'node-4', blockIndex: 1 });
  assert.equal(res.detection.valid, false);
});

test('serangan: transaksi palsu, MITM, replay, dan melampaui wewenang ditolak', () => {
  const svc = freshService();
  issueSample(svc);
  const res = attacks.forgedTransactions(svc);
  assert.equal(res.results.length, 4);
  for (const x of res.results) assert.equal(x.accepted, false, x.name);
});

test('BFT: node jahat sebagai leader → usulan ditolak, view-change, blok sah tetap masuk', () => {
  const svc = freshService();
  // blok #1 dipimpin node-2 ((1+0) mod 4 = indeks 1)
  svc.net.setByzantine('node-2', true);
  const r = issueSample(svc);
  assert.equal(r.block.index, 1);
  assert.notEqual(r.block.proposer, 'node-2');
  assert.ok(r.trace.some((t) => t.phase === 'VIEW-CHANGE'));
  assert.equal(svc.verify({ certId: r.cert.certId }).cert.predikat, 'Sangat Memuaskan');
  assert.equal(svc.verify({ certId: 'IJZ-PALSU' }).verdict, 'TIDAK_TERDAFTAR');
});

test('toleransi kegagalan: 1 node mati tetap jalan, 2 node mati ditolak, node kembali menyusul', () => {
  const svc = freshService();
  svc.net.setOnline('node-3', false);
  issueSample(svc);
  assert.equal(svc.net.node('node-3').height, 0);
  svc.net.setOnline('node-4', false);
  assert.throws(() => issueSample(svc, { nim: 'X2' }), /Konsensus gagal/);
  svc.net.setOnline('node-3', true);
  svc.net.setOnline('node-4', true);
  assert.equal(svc.net.node('node-3').height, 1);
  assert.equal(svc.net.node('node-4').height, 1);
});

test('off-chain: berkas rusak terdeteksi lewat CID & dipulihkan dari replika', () => {
  const svc = freshService();
  const r = issueSample(svc);
  const res = attacks.tamperOffchain(svc, { certId: r.cert.certId });
  assert.equal(res.detection.problems.length, 1);
  assert.deepEqual(res.detection.healed, ['ipfs-1']);
  const doc = svc.getDocument(r.cert.certId, ADMIN);
  assert.equal(C.sha256(doc.pdf), r.cert.docHash);
});

test('persistensi: ledger dimuat ulang dari disk tetap utuh', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ijazahchain-'));
  const svc1 = new IjazahService(dir);
  const r = svc1.issue({ nim: 'A1', nama: 'Uji', prodi: 'Informatika', jenjang: 'S1', tanggalLulus: '2025-01-01' }, ADMIN);
  const svc2 = new IjazahService(dir);
  assert.ok(svc2.net.nodes.every((n) => n.healthy && n.height === 1));
  assert.equal(svc2.verify({ certId: r.cert.certId }).verdict, 'VALID');
});

test('pemulihan menyeluruh: setelah 3 node diserang, jaringan kembali normal', () => {
  const svc = freshService();
  const r = issueSample(svc);
  issueSample(svc, { nim: 'H1D021002', nama: 'Siti' });
  attacks.tamperRecord(svc, { nodeId: 'node-1', certId: r.cert.certId, field: 'nama', value: 'X' });
  attacks.deleteBlock(svc, { nodeId: 'node-2', blockIndex: 1 });
  svc.net.setByzantine('node-3', true);
  svc.net.setOnline('node-4', false);
  // walau jaringan lumpuh, transaksi palsu tetap ditolak dengan alasan yang tepat
  const forged = attacks.forgedTransactions(svc);
  assert.match(forged.results[0].reason, /Tanda tangan/);
  const res = svc.net.recoverAll();
  assert.equal(res.recovered.length, 2);
  assert.ok(svc.net.nodes.every((n) => n.online && n.healthy && !n.byzantine && n.height === 2));
  assert.equal(issueSample(svc, { nim: 'H1D021003', nama: 'Budi' }).block.index, 3);
});
