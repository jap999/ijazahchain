'use strict';
/**
 * LAB SERANGAN — simulasi ancaman nyata terhadap sistem dan bukti bahwa
 * mekanisme blockchain mendeteksi / menolaknya.
 *
 * Semua serangan ledger benar-benar mengubah berkas di disk
 * (data/nodes/<node>/ledger.json), sama seperti orang dalam yang punya akses
 * ke server basis data. Anda juga bisa mengedit berkas itu manual (Notepad)
 * lalu menekan "Periksa Integritas".
 */
const fs = require('node:fs');
const path = require('node:path');
const C = require('./crypto');
const B = require('./block');
const { merkleRoot } = require('./merkle');
const { makeIjazahPdf } = require('./pdf');
const { httpError } = require('./service');

function readLedger(node) {
  return JSON.parse(fs.readFileSync(node.file, 'utf8'));
}

function writeLedger(node, blocks) {
  fs.writeFileSync(node.file, JSON.stringify(blocks, null, 1));
}

function findIssue(blocks, certId) {
  for (let bi = 1; bi < blocks.length; bi++) {
    const ti = blocks[bi].transactions.findIndex((t) => t.type === 'ISSUE' && t.payload.certId === certId);
    if (ti >= 0) return { bi, ti };
  }
  return null;
}

const EDITABLE = ['nama', 'prodi', 'predikat', 'tanggalLulus', 'jenjang', 'nim'];

function snapshot(svc, certId) {
  const q = svc.certFromMajority(certId);
  const perNode = svc.net.nodes.map((n) => {
    const c = n.state.certs[certId];
    return { node: n.id, online: n.online, healthy: n.healthy, value: c ? { nama: c.nama, prodi: c.prodi, predikat: c.predikat, tanggalLulus: c.tanggalLulus, jenjang: c.jenjang, nim: c.nim, status: c.status } : null };
  });
  return { majority: { agreed: q.agreed, agreeing: q.agreeing, dissenting: q.dissenting, value: q.value && { nama: q.value.nama, predikat: q.value.predikat, prodi: q.value.prodi } }, perNode };
}

/** Serangan 1: orang dalam mengubah data ijazah langsung di berkas ledger satu node. */
function tamperRecord(svc, { nodeId, certId, field, value }) {
  const node = svc.net.node(nodeId);
  if (!EDITABLE.includes(field)) throw httpError(400, 'Field tidak dapat dimanipulasi di simulasi ini');
  const blocks = readLedger(node);
  const loc = findIssue(blocks, certId);
  if (!loc) throw httpError(404, `Ijazah ${certId} tidak ada di ledger ${nodeId}`);
  const before = blocks[loc.bi].transactions[loc.ti].payload[field];
  blocks[loc.bi].transactions[loc.ti].payload[field] = String(value).slice(0, 120);
  writeLedger(node, blocks);
  node.load();
  svc.net.log('ATTACK', `Ledger ${nodeId} blok #${loc.bi} diubah langsung di disk: ${field} "${before}" → "${value}"`, 'bad');
  if (!node.healthy) svc.net.log('INTEGRITY', `${nodeId}: manipulasi TERDETEKSI di blok #${node.health.firstInvalid} — ${node.health.errors[0].reason}`, 'good');
  return {
    scenario: 'Manipulasi data langsung di database ledger satu node',
    action: { node: nodeId, block: loc.bi, field, before, after: value },
    detection: node.health,
    ...snapshot(svc, certId),
    lesson: 'Isi transaksi berubah → hash transaksi berubah → tidak cocok lagi dengan tanda tangan & Merkle root. Node itu otomatis dikeluarkan dari konsensus, dan jawabannya kalah suara oleh node lain.',
  };
}

/** Serangan 2: penyerang menghitung ulang semua hash agar rantai terlihat konsisten. */
function rewriteChain(svc, { nodeId, certId, field, value }) {
  const node = svc.net.node(nodeId);
  if (!EDITABLE.includes(field)) throw httpError(400, 'Field tidak dapat dimanipulasi di simulasi ini');
  const blocks = readLedger(node);
  const loc = findIssue(blocks, certId);
  if (!loc) throw httpError(404, `Ijazah ${certId} tidak ada di ledger ${nodeId}`);
  const tx = blocks[loc.bi].transactions[loc.ti];
  const before = tx.payload[field];
  tx.payload[field] = String(value).slice(0, 120);
  tx.id = B.computeTxId(tx); // hash transaksi dihitung ulang
  const attackerKey = C.generateKeyPair().privateKey; // penyerang tidak punya kunci penerbit
  tx.signature = C.sign(attackerKey, tx.id);
  for (let i = loc.bi; i < blocks.length; i++) {
    const b = blocks[i];
    b.header.prevHash = blocks[i - 1].hash;
    b.header.merkleRoot = merkleRoot(b.transactions.map((t) => t.id));
    b.hash = B.computeBlockHash(b.header);
    // penyerang menguasai server node ini, jadi bisa menandatangani ulang dengan kunci node tsb.
    b.proposerSig = C.sign(node.privateKey, b.hash);
    // tetapi tanda tangan commit milik validator LAIN tidak bisa dibuat ulang
  }
  writeLedger(node, blocks);
  node.load();
  svc.net.log('ATTACK', `Ledger ${nodeId}: ${field} diubah lalu SEMUA hash blok #${loc.bi}..#${blocks.length - 1} dihitung ulang`, 'bad');
  if (!node.healthy) svc.net.log('INTEGRITY', `${nodeId}: rantai palsu TERDETEKSI — ${node.health.errors[0].reason}`, 'good');
  const tips = svc.net.queryMajority((n) => n.tip.hash);
  return {
    scenario: 'Penulisan ulang rantai (recompute seluruh hash) di satu node',
    action: { node: nodeId, block: loc.bi, field, before, after: value, rehashedBlocks: blocks.length - loc.bi },
    detection: node.health,
    tipComparison: tips,
    ...snapshot(svc, certId),
    lesson: 'Menghitung ulang hash saja tidak cukup: transaksi harus ditandatangani kunci privat penerbit, dan setiap blok membawa sertifikat commit berisi tanda tangan ≥3 validator lain. Keduanya mustahil dipalsukan tanpa mencuri kunci mayoritas node.',
  };
}

/** Serangan 3: menghapus blok (mis. menghapus jejak log audit). */
function deleteBlock(svc, { nodeId, blockIndex }) {
  const node = svc.net.node(nodeId);
  const blocks = readLedger(node);
  const idx = Number(blockIndex);
  if (!Number.isInteger(idx) || idx < 1 || idx >= blocks.length) throw httpError(400, `Pilih blok 1..${blocks.length - 1}`);
  const removed = blocks.splice(idx, 1)[0];
  writeLedger(node, blocks);
  node.load();
  svc.net.log('ATTACK', `Blok #${idx} (${removed.transactions.map((t) => t.type).join(',')}) DIHAPUS dari ledger ${nodeId}`, 'bad');
  if (!node.healthy) svc.net.log('INTEGRITY', `${nodeId}: penghapusan TERDETEKSI — ${node.health.errors[0].reason}`, 'good');
  return {
    scenario: 'Penghapusan blok / jejak audit di satu node',
    action: { node: nodeId, removedBlock: idx, types: removed.transactions.map((t) => t.type) },
    detection: node.health,
    lesson: 'Blok sesudahnya menyimpan previousHash milik blok yang dihapus, sehingga rantai langsung putus. Salinan di node lain tetap utuh (ketahanan terhadap penghapusan).',
  };
}

/** Serangan 4: transaksi palsu / dimodifikasi / replay diajukan ke jaringan. */
function forgedTransactions(svc) {
  const results = [];
  const ref = svc.net.referenceNode();
  const anyCert = Object.values(ref.state.certs)[0];

  // a) identitas palsu: kunci penyerang, mengaku sebagai penerbit
  const fakeKey = C.generateKeyPair().privateKey;
  const fake = B.createTx('ISSUE', {
    certId: 'UND-PALSU-' + Date.now().toString().slice(-5), nim: 'X123', nama: 'Mahasiswa Fiktif', prodi: 'Kedokteran', jenjang: 'S1',
    tanggalLulus: '2026-08-17', predikat: 'Cumlaude', institusi: 'Universitas Nusantara Digital',
    docHash: C.sha256('palsu' + Date.now()), privateHash: C.sha256('p'), cid: 'bafkreifakefakefakefakefake',
  }, 'univ-nusantara', fakeKey);
  const r1 = svc.net.submit([fake]);
  results.push({ name: 'Ijazah palsu ditandatangani kunci curian/palsu', accepted: r1.ok, reason: r1.error || 'diterima', trace: r1.trace });

  // b) transaksi sah yang dimodifikasi di tengah jalan (man-in-the-middle)
  const legit = svc.net.signAs('univ-nusantara', 'REVOKE', { certId: anyCert ? anyCert.certId : 'UND-X', alasan: 'uji' });
  const mitm = { ...legit, payload: { ...legit.payload, alasan: 'diubah penyerang' } };
  const r2 = svc.net.submit([mitm]);
  results.push({ name: 'Transaksi sah diubah isinya setelah ditandatangani (MITM)', accepted: r2.ok, reason: r2.error || 'diterima', trace: r2.trace });

  // c) replay: mengirim ulang transaksi penerbitan lama
  if (anyCert) {
    const loc = ref.state.txIndex[anyCert.issueTx];
    const old = ref.blocks[loc.block].transactions[loc.position];
    const r3 = svc.net.submit([JSON.parse(JSON.stringify(old))]);
    results.push({ name: `Replay transaksi penerbitan ${anyCert.certId}`, accepted: r3.ok, reason: r3.error || 'diterima', trace: r3.trace });
  }

  // d) auditor mencoba menerbitkan ijazah (melampaui wewenang)
  const auditorIssue = svc.net.signAs('auditor-independen', 'ISSUE', {
    certId: 'UND-AUD-' + Date.now().toString().slice(-5), nim: 'A1', nama: 'Uji Wewenang', prodi: 'Informatika', jenjang: 'S1',
    tanggalLulus: '2026-08-17', institusi: 'Universitas Nusantara Digital', docHash: C.sha256('a' + Date.now()), privateHash: C.sha256('b'), cid: 'bafkreiauditorauditorauditor',
  });
  const r4 = svc.net.submit([auditorIssue]);
  results.push({ name: 'Auditor (bukan penerbit) mencoba menerbitkan ijazah', accepted: r4.ok, reason: r4.error || 'diterima', trace: r4.trace });

  svc.net.log('ATTACK', `${results.length} transaksi berbahaya diuji, ${results.filter((r) => !r.accepted).length} ditolak`, 'info');
  return {
    scenario: 'Pengajuan transaksi palsu, dimodifikasi, replay, dan melampaui wewenang',
    results,
    lesson: 'Setiap transaksi diverifikasi: hash-nya harus cocok dengan isi, tanda tangan harus dari kunci yang terdaftar di MSP genesis, dan aturan smart contract (peran, duplikasi) harus terpenuhi.',
  };
}

/** Serangan 5: berkas terenkripsi di penyimpanan off-chain dirusak. */
function tamperOffchain(svc, { certId }) {
  const q = svc.certFromMajority(String(certId).toUpperCase());
  if (!q.value) throw httpError(404, 'Ijazah tidak ditemukan');
  const file = svc.content.pathOf(q.value.cid, 0);
  const buf = fs.readFileSync(file);
  buf[buf.length - 5] ^= 0xff; // balik satu byte
  fs.writeFileSync(file, buf);
  svc.net.log('ATTACK', `Berkas off-chain ${q.value.cid.slice(0, 16)}… di ipfs-1 dirusak (1 byte diubah)`, 'bad');
  const got = svc.content.get(q.value.cid);
  svc.net.log('STORAGE', `Kerusakan terdeteksi lewat CID; ipfs-1 dipulihkan dari ${got.from}`, 'good');
  return {
    scenario: 'Perusakan berkas terenkripsi di penyimpanan off-chain (IPFS peer-1)',
    action: { cid: q.value.cid, peer: 'ipfs-1', changedBytes: 1 },
    detection: { problems: got.problems, servedFrom: got.from, healed: got.healed },
    lesson: 'Alamat berkas adalah hash isinya (CID). Begitu 1 byte berubah, CID tidak cocok, salinan rusak ditolak dan dipulihkan dari peer lain. AES-GCM juga akan gagal mendekripsi berkas yang diubah (auth tag).',
  };
}

/** Serangan 6: pemalsuan PDF ijazah (mis. mengubah predikat). */
function forgeDocument(svc, { certId, predikat }) {
  const q = svc.certFromMajority(String(certId).toUpperCase());
  if (!q.value) throw httpError(404, 'Ijazah tidak ditemukan');
  const forged = makeIjazahPdf({ ...q.value, predikat: predikat || 'Dengan Pujian (Cumlaude)' });
  const forgedHash = C.sha256(forged);
  return {
    scenario: 'Pemalsuan berkas PDF ijazah oleh pemegang/pihak ketiga',
    original: { docHash: q.value.docHash, predikat: q.value.predikat },
    forged: { docHash: forgedHash, predikat: predikat || 'Dengan Pujian (Cumlaude)', pdfBase64: forged.toString('base64'), fileName: `PALSU-${q.value.certId}.pdf` },
    verification: svc.verify({ docHash: forgedHash, certId: q.value.certId }),
    lesson: 'Perubahan sekecil apa pun mengubah SHA-256 berkas (avalanche effect), sehingga tidak cocok dengan hash yang dijangkarkan di blockchain.',
  };
}

module.exports = { tamperRecord, rewriteChain, deleteBlock, forgedTransactions, tamperOffchain, forgeDocument, EDITABLE };
