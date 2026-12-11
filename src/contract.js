'use strict';
/**
 * Smart contract (setara "chaincode" pada Hyperledger Fabric) untuk ijazah.
 *
 * Setiap node menjalankan kontrak ini secara independen saat memvalidasi blok.
 * State (world state) TIDAK disimpan terpisah; state dibangun ulang dengan
 * memutar ulang (replay) semua transaksi di ledger, sehingga state selalu
 * konsisten dengan rantai blok yang tervalidasi.
 *
 * Jenis transaksi:
 *   CONFIG  : hanya di blok genesis, berisi daftar validator & identitas (MSP)
 *   ISSUE   : penerbitan ijazah oleh institusi penerbit
 *   REVOKE  : pencabutan ijazah oleh penerbit yang sama
 *   AUDIT   : jejak audit akses data privat / dokumen (tamper-evident log)
 */

const HEX64 = /^[0-9a-f]{64}$/;
const CERT_ID = /^[A-Z0-9][A-Z0-9\-\/.]{3,63}$/;

function emptyState() {
  return { certs: {}, docIndex: {}, txIndex: {}, audit: [], counts: { ISSUE: 0, REVOKE: 0, AUDIT: 0 } };
}

function cloneState(state) {
  return {
    certs: Object.fromEntries(Object.entries(state.certs).map(([k, v]) => [k, { ...v }])),
    docIndex: { ...state.docIndex },
    txIndex: { ...state.txIndex },
    audit: state.audit.slice(),
    counts: { ...state.counts },
  };
}

function requireString(obj, field, max = 200) {
  const v = obj[field];
  if (typeof v !== 'string' || !v.trim()) return `Field "${field}" wajib diisi`;
  if (v.length > max) return `Field "${field}" terlalu panjang`;
  return null;
}

/**
 * Validasi aturan bisnis. `identity` adalah identitas terdaftar pembuat transaksi
 * (sudah lolos verifikasi tanda tangan di lapisan ledger).
 */
function validateTx(state, tx, identity) {
  const p = tx.payload || {};
  switch (tx.type) {
    case 'ISSUE': {
      if (!identity || identity.role !== 'issuer') return 'Hanya institusi penerbit terdaftar yang boleh menerbitkan ijazah';
      for (const f of ['certId', 'nim', 'nama', 'prodi', 'jenjang', 'tanggalLulus', 'institusi']) {
        const e = requireString(p, f);
        if (e) return e;
      }
      if (!CERT_ID.test(p.certId)) return 'Format nomor ijazah tidak valid';
      if (!HEX64.test(p.docHash || '')) return 'docHash harus SHA-256 (64 hex)';
      if (!HEX64.test(p.privateHash || '')) return 'privateHash harus SHA-256 (64 hex)';
      if (typeof p.cid !== 'string' || !p.cid.startsWith('b')) return 'CID dokumen tidak valid';
      if (state.certs[p.certId]) return `Nomor ijazah ${p.certId} sudah pernah diterbitkan (duplikasi ditolak)`;
      if (state.docIndex[p.docHash]) return 'Dokumen dengan hash yang sama sudah terdaftar';
      return null;
    }
    case 'REVOKE': {
      if (!identity || identity.role !== 'issuer') return 'Hanya penerbit yang boleh mencabut ijazah';
      const e = requireString(p, 'certId') || requireString(p, 'alasan', 300);
      if (e) return e;
      const cert = state.certs[p.certId];
      if (!cert) return `Ijazah ${p.certId} tidak ditemukan`;
      if (cert.status !== 'VALID') return `Ijazah ${p.certId} sudah berstatus ${cert.status}`;
      if (cert.issuer !== tx.creator) return 'Ijazah hanya dapat dicabut oleh institusi yang menerbitkannya';
      return null;
    }
    case 'AUDIT': {
      if (!identity || !['issuer', 'auditor'].includes(identity.role)) return 'Identitas tidak berhak menulis log audit';
      const e = requireString(p, 'action', 60) || requireString(p, 'actor', 60);
      if (e) return e;
      return null;
    }
    case 'CONFIG':
      return 'Transaksi CONFIG hanya diizinkan di blok genesis';
    default:
      return `Jenis transaksi tidak dikenal: ${tx.type}`;
  }
}

function applyTx(state, tx, blockIndex, position) {
  const p = tx.payload;
  state.txIndex[tx.id] = { block: blockIndex, position };
  switch (tx.type) {
    case 'ISSUE':
      state.certs[p.certId] = {
        certId: p.certId,
        nim: p.nim,
        nama: p.nama,
        prodi: p.prodi,
        jenjang: p.jenjang,
        tanggalLulus: p.tanggalLulus,
        predikat: p.predikat || '',
        institusi: p.institusi,
        docHash: p.docHash,
        cid: p.cid,
        privateHash: p.privateHash,
        issuer: tx.creator,
        status: 'VALID',
        issuedAt: tx.timestamp,
        issueTx: tx.id,
        issueBlock: blockIndex,
      };
      state.docIndex[p.docHash] = p.certId;
      state.counts.ISSUE++;
      break;
    case 'REVOKE': {
      const c = state.certs[p.certId];
      if (!c) break;
      c.status = 'DICABUT';
      c.revokedAt = tx.timestamp;
      c.revokeReason = p.alasan;
      c.revokeTx = tx.id;
      c.revokeBlock = blockIndex;
      state.counts.REVOKE++;
      break;
    }
    case 'AUDIT':
      state.audit.push({ txId: tx.id, block: blockIndex, timestamp: tx.timestamp, creator: tx.creator, ...p });
      state.counts.AUDIT++;
      break;
    default:
      break;
  }
}

module.exports = { emptyState, cloneState, validateTx, applyTx };
