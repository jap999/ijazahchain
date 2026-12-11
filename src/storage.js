'use strict';
/**
 * Penyimpanan OFF-CHAIN.
 *
 * 1) ContentStore (bergaya IPFS): menyimpan berkas TERENKRIPSI dengan alamat
 *    berupa CID = hash isi berkas. Karena alamat = hash, setiap perubahan isi
 *    langsung ketahuan saat berkas diambil (self-verifying).
 *
 * 2) PrivateStore (setara Private Data Collection Fabric): data pribadi
 *    (NIK, tempat/tanggal lahir, IPK, email) dienkripsi AES-256-GCM dan disimpan
 *    di luar rantai. Yang masuk ke blockchain hanya hash-nya (privateHash).
 *
 * Skema kunci (envelope encryption):
 *    DEK (acak per dokumen) mengenkripsi PDF ijazah
 *    KEK (kunci master institusi, data/keys/master.key) mengenkripsi DEK & data privat
 */
const fs = require('node:fs');
const path = require('node:path');
const C = require('./crypto');

class ContentStore {
  /** `dirs` = beberapa peer penyimpanan (replika), seperti pinning di beberapa node IPFS. */
  constructor(dirs) {
    this.peers = dirs.map((dir, i) => ({ id: 'ipfs-' + (i + 1), dir }));
    for (const p of this.peers) fs.mkdirSync(p.dir, { recursive: true });
  }

  put(buffer) {
    const cid = C.computeCID(buffer);
    for (const p of this.peers) fs.writeFileSync(path.join(p.dir, cid), buffer);
    return cid;
  }

  static checkCid(cid) {
    if (typeof cid !== 'string' || !/^b[a-z2-7]{20,100}$/.test(cid)) throw Object.assign(new Error('CID tidak valid'), { status: 400 });
  }

  pathOf(cid, peerIndex = 0) {
    ContentStore.checkCid(cid);
    return path.join(this.peers[peerIndex].dir, cid);
  }

  /**
   * Ambil berkas dari peer pertama yang isinya masih cocok dengan CID.
   * Peer yang isinya rusak/hilang dicatat lalu diperbaiki dari salinan yang sah (self-healing).
   */
  get(cid) {
    ContentStore.checkCid(cid);
    const problems = [];
    let good = null;
    for (const p of this.peers) {
      const file = path.join(p.dir, cid);
      if (!fs.existsSync(file)) {
        problems.push({ peer: p.id, reason: 'berkas hilang' });
        continue;
      }
      const buf = fs.readFileSync(file);
      const actual = C.computeCID(buf);
      if (actual !== cid) {
        problems.push({ peer: p.id, reason: `isi tidak cocok dengan CID (hash sekarang ${actual.slice(0, 16)}…)` });
        continue;
      }
      if (!good) good = { buffer: buf, from: p.id };
    }
    if (!good) {
      const err = new Error('Semua salinan berkas off-chain rusak/hilang: ' + problems.map((x) => `${x.peer} ${x.reason}`).join('; '));
      err.code = 'CID_MISMATCH';
      err.status = 409;
      throw err;
    }
    const healed = [];
    for (const pr of problems) {
      const p = this.peers.find((x) => x.id === pr.peer);
      fs.writeFileSync(path.join(p.dir, cid), good.buffer);
      healed.push(pr.peer);
    }
    return { buffer: good.buffer, from: good.from, problems, healed };
  }
}

class PrivateStore {
  constructor(dir, kek) {
    this.dir = dir;
    this.kek = kek;
    fs.mkdirSync(dir, { recursive: true });
  }

  file(certId) {
    return path.join(this.dir, certId.replace(/[^A-Za-z0-9\-.]/g, '_') + '.json');
  }

  /** Simpan data privat + DEK terbungkus. Mengembalikan privateHash untuk on-chain. */
  put(certId, privateFields, dek) {
    const salt = C.randomId('', 16); // salt mencegah tebak-hash data berentropi rendah (mis. tanggal lahir)
    const record = { ...privateFields, salt };
    const privateHash = C.hashObject(record);
    const encData = C.aesEncrypt(this.kek, Buffer.from(JSON.stringify(record)), 'private:' + certId);
    const wrappedDek = C.aesEncrypt(this.kek, dek, 'dek:' + certId);
    fs.writeFileSync(
      this.file(certId),
      JSON.stringify({ certId, encData: encData.toString('base64'), wrappedDek: wrappedDek.toString('base64') }, null, 1),
    );
    return privateHash;
  }

  read(certId) {
    const raw = JSON.parse(fs.readFileSync(this.file(certId), 'utf8'));
    const record = JSON.parse(C.aesDecrypt(this.kek, Buffer.from(raw.encData, 'base64'), 'private:' + certId).toString());
    const dek = C.aesDecrypt(this.kek, Buffer.from(raw.wrappedDek, 'base64'), 'dek:' + certId);
    return { record, hash: C.hashObject(record), dek };
  }
}

module.exports = { ContentStore, PrivateStore };
