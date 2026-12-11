'use strict';
/**
 * Jaringan konsorsium permissioned + konsensus BFT sederhana (gaya PBFT).
 *
 *   n = 4 validator, toleransi f = floor((n-1)/3) = 1 node rusak/jahat
 *   kuorum commit = 2f + 1 = 3 suara
 *
 * Alur satu putaran konsensus:
 *   1. PRE-PREPARE : leader (bergilir: (tinggi + view) mod n) menyusun blok & menandatanganinya
 *   2. PREPARE     : setiap validator memvalidasi blok SECARA INDEPENDEN, lalu menandatangani suara
 *   3. COMMIT      : bila suara sah >= kuorum, tanda tangan dikumpulkan menjadi "commit certificate"
 *                    dan setiap node menambahkan blok ke ledger masing-masing
 *   4. VIEW-CHANGE : bila leader mati/jahat/kuorum gagal, ganti leader berikutnya
 */
const fs = require('node:fs');
const path = require('node:path');
const C = require('./crypto');
const B = require('./block');
const { ValidatorNode } = require('./node');

const VALIDATORS = [
  { id: 'node-1', name: 'Node Universitas', org: 'Universitas Nusantara Digital (penerbit)' },
  { id: 'node-2', name: 'Node Regulator', org: 'Regulator Pendidikan Tinggi' },
  { id: 'node-3', name: 'Node Pengguna Lulusan', org: 'Asosiasi HRD / Pemberi Kerja' },
  { id: 'node-4', name: 'Node Auditor', org: 'Auditor Independen' },
];

const IDENTITIES = [
  { id: 'univ-nusantara', name: 'Universitas Nusantara Digital', role: 'issuer' },
  { id: 'auditor-independen', name: 'Auditor Independen', role: 'auditor' },
];

class Network {
  constructor(dataDir) {
    this.dataDir = dataDir;
    this.keysDir = path.join(dataDir, 'keys');
    this.events = [];
    this.nodes = [];
    this.identityKeys = {};
  }

  static open(dataDir) {
    const net = new Network(dataDir);
    if (!fs.existsSync(path.join(dataDir, 'network.json'))) net.bootstrap();
    net.load();
    return net;
  }

  // ---------- Bootstrap jaringan & blok genesis ----------
  bootstrap() {
    fs.mkdirSync(this.keysDir, { recursive: true });
    const validators = VALIDATORS.map((v) => {
      const kp = C.generateKeyPair();
      fs.writeFileSync(path.join(this.keysDir, v.id + '.pem'), kp.privateKey, { mode: 0o600 });
      return { ...v, publicKey: kp.publicKey };
    });
    const identities = IDENTITIES.map((i) => {
      const kp = C.generateKeyPair();
      fs.writeFileSync(path.join(this.keysDir, i.id + '.pem'), kp.privateKey, { mode: 0o600 });
      return { ...i, publicKey: kp.publicKey, fingerprint: C.keyFingerprint(kp.publicKey) };
    });
    const n = validators.length;
    const f = Math.floor((n - 1) / 3);
    const config = {
      network: 'IjazahChain',
      channel: 'ijazah-channel',
      createdAt: Date.now(),
      consensus: { algorithm: 'BFT (PBFT sederhana, leader bergilir)', n, f, quorum: 2 * f + 1, replyQuorum: f + 1 },
      validators,
      identities,
    };
    const genesis = B.createGenesis(config);
    for (const v of validators) {
      const dir = path.join(this.dataDir, 'nodes', v.id);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'ledger.json'), JSON.stringify([genesis], null, 1));
    }
    fs.writeFileSync(path.join(this.keysDir, 'master.key'), C.randomKey().toString('hex'), { mode: 0o600 });
    fs.writeFileSync(path.join(this.keysDir, 'session.key'), C.randomKey().toString('hex'), { mode: 0o600 });
    fs.writeFileSync(
      path.join(this.dataDir, 'network.json'),
      JSON.stringify({ name: 'IjazahChain', genesisHash: genesis.hash, createdAt: config.createdAt, validators: VALIDATORS.map((v) => v.id) }, null, 1),
    );
  }

  load() {
    const meta = JSON.parse(fs.readFileSync(path.join(this.dataDir, 'network.json'), 'utf8'));
    this.meta = meta;
    this.nodes = meta.validators.map((id) => {
      const v = VALIDATORS.find((x) => x.id === id) || { id, name: id, org: '' };
      const node = new ValidatorNode({
        ...v,
        privateKey: fs.readFileSync(path.join(this.keysDir, id + '.pem'), 'utf8'),
        dir: path.join(this.dataDir, 'nodes', id),
        genesisHash: meta.genesisHash,
      });
      try {
        node.load();
      } catch (e) {
        node.blocks = [];
        node.health = { valid: false, firstInvalid: 0, errors: [{ index: 0, reason: 'Ledger tidak dapat dibaca: ' + e.message }] };
      }
      return node;
    });
    const healthy = this.nodes.find((n) => n.healthy) || this.nodes[0];
    this.cfg = healthy.cfg;
    for (const i of IDENTITIES) {
      this.identityKeys[i.id] = fs.readFileSync(path.join(this.keysDir, i.id + '.pem'), 'utf8');
    }
    this.masterKey = Buffer.from(fs.readFileSync(path.join(this.keysDir, 'master.key'), 'utf8').trim(), 'hex');
    this.sessionKey = fs.readFileSync(path.join(this.keysDir, 'session.key'), 'utf8').trim();
    for (const n of this.nodes) {
      if (!n.healthy) this.log('INTEGRITY', `${n.id}: ledger TIDAK VALID saat dimuat — ${n.health.errors[0]?.reason}`, 'bad');
    }
    this.log('SYSTEM', `Jaringan dimuat: ${this.nodes.length} validator, kuorum ${this.quorum}`, 'info');
  }

  get quorum() {
    return this.cfg.consensus.quorum;
  }

  get f() {
    return this.cfg.consensus.f;
  }

  node(id) {
    const n = this.nodes.find((x) => x.id === id);
    if (!n) throw Object.assign(new Error('Node tidak ditemukan'), { status: 404 });
    return n;
  }

  log(type, message, level = 'info') {
    this.events.unshift({ time: Date.now(), type, message, level });
    if (this.events.length > 300) this.events.length = 300;
  }

  leaderFor(index, view) {
    const ids = this.cfg.validators.map((v) => v.id);
    return ids[(index + view) % ids.length];
  }

  /** Node yang dipakai sebagai acuan tampilan: online, sehat, dengan rantai tertinggi. */
  referenceNode() {
    const cands = this.nodes.filter((n) => n.online && n.healthy);
    const pool = cands.length ? cands : this.nodes.filter((n) => n.healthy);
    const list = pool.length ? pool : this.nodes;
    return list.reduce((a, b) => (b.height > a.height ? b : a));
  }

  // ---------- Sinkronisasi (gossip catch-up) ----------
  syncLagging() {
    const active = this.nodes.filter((n) => n.online && n.healthy);
    if (!active.length) return;
    const best = active.reduce((a, b) => (b.height > a.height ? b : a));
    for (const n of active) {
      if (n.height < best.height) {
        const res = n.syncFrom(best);
        if (res.ok) this.log('SYNC', `${n.id} mengejar ketertinggalan: +${res.added} blok dari ${best.id} (tinggi ${n.height})`, 'good');
        else this.log('SYNC', `${n.id} gagal sinkron: ${res.reason}`, 'bad');
      }
    }
  }

  // ---------- Konsensus ----------
  submit(transactions) {
    const trace = [];
    this.lastTrace = trace;
    const push = (phase, node, ok, message) => {
      trace.push({ phase, node, ok, message });
      this.log(phase, (node ? node + ': ' : '') + message, ok === false ? 'bad' : ok === true ? 'good' : 'info');
    };

    this.syncLagging();
    const voters = this.nodes.filter((n) => n.online && n.healthy);
    const ref = this.referenceNode();
    const index = ref.height + 1;

    // Pra-validasi di node acuan supaya transaksi tidak sah langsung ditolak dengan pesan jelas.
    let preState = ref.state;
    const cfg = ref.cfg;
    for (const tx of transactions) {
      const err = B.verifyTx(tx, preState, cfg);
      if (err) {
        push('REJECT', null, false, `Transaksi ${tx.type} ditolak smart contract: ${err}`);
        return { ok: false, error: err, trace };
      }
    }

    if (voters.length < this.quorum) {
      push('FAIL', null, false, `Hanya ${voters.length}/${this.nodes.length} node aktif & sehat; kuorum ${this.quorum} tidak mungkin tercapai. Transaksi ditolak (safety lebih utama dari liveness).`);
      return { ok: false, error: `Konsensus gagal: hanya ${voters.length} node aktif & sehat, butuh ${this.quorum}`, trace };
    }

    for (let view = 0; view < this.nodes.length; view++) {
      const leaderId = this.leaderFor(index, view);
      const leader = this.node(leaderId);
      if (view > 0) push('VIEW-CHANGE', null, null, `Ganti view → ${view}, leader baru ${leaderId}`);
      if (!leader.online) {
        push('PRE-PREPARE', leaderId, false, `Leader untuk blok #${index} sedang OFFLINE (timeout)`);
        continue;
      }
      if (!leader.healthy) {
        push('PRE-PREPARE', leaderId, false, 'Leader memiliki ledger rusak, tidak dapat mengusulkan blok');
        continue;
      }
      const proposal = leader.propose(transactions, view);
      push('PRE-PREPARE', leaderId, true, `Mengusulkan blok #${index} (${proposal.transactions.length} tx, hash ${proposal.hash.slice(0, 12)}…)${leader.byzantine ? ' [NODE JAHAT]' : ''}`);

      const votes = [];
      for (const n of voters) {
        const res = n.prepare(proposal, leaderId);
        if (res.ok) {
          votes.push(res.vote);
          push('PREPARE', n.id, true, `Setuju & menandatangani${res.note ? ' (' + res.note + ')' : ''}`);
        } else {
          push('PREPARE', n.id, false, `Menolak: ${res.reason}`);
        }
      }

      if (votes.length >= this.quorum) {
        proposal.commitCert = votes;
        let committed = 0;
        for (const n of voters) {
          const r = n.commit(proposal);
          if (r.ok) committed++;
          else push('COMMIT', n.id, false, `Gagal commit: ${r.reason}`);
        }
        push('COMMIT', null, true, `Blok #${index} disepakati ${votes.length}/${this.nodes.length} suara & ditulis ke ${committed} ledger`);
        return { ok: true, block: proposal, view, votes: votes.length, trace };
      }
      push('PREPARE', null, false, `Hanya ${votes.length} suara, kuorum ${this.quorum} tidak tercapai — blok #${index} dibuang`);
    }
    push('FAIL', null, false, 'Semua leader gagal; transaksi tidak dicatat');
    return { ok: false, error: 'Konsensus gagal setelah semua view dicoba', trace };
  }

  // ---------- Kueri dengan kesepakatan mayoritas ----------
  /**
   * Bertanya ke semua node online, kelompokkan jawaban yang identik.
   * Jawaban dipercaya bila minimal f+1 node memberi jawaban yang sama
   * (minimal satu di antaranya pasti jujur).
   */
  queryMajority(fn) {
    const online = this.nodes.filter((n) => n.online);
    const groups = new Map();
    for (const n of online) {
      let value;
      try {
        value = fn(n);
      } catch {
        value = { error: true };
      }
      const key = C.hashObject(value === undefined ? null : value);
      if (!groups.has(key)) groups.set(key, { value, nodes: [] });
      groups.get(key).nodes.push(n.id);
    }
    const sorted = [...groups.values()].sort((a, b) => b.nodes.length - a.nodes.length);
    const best = sorted[0] || { value: null, nodes: [] };
    const agreed = best.nodes.length >= this.cfg.consensus.replyQuorum && (sorted.length < 2 || sorted[1].nodes.length < best.nodes.length);
    return {
      agreed,
      value: agreed ? best.value : null,
      agreeing: best.nodes,
      dissenting: sorted.slice(1).flatMap((g) => g.nodes),
      offline: this.nodes.filter((n) => !n.online).map((n) => n.id),
      total: this.nodes.length,
    };
  }

  // ---------- Kontrol node ----------
  setOnline(id, online) {
    const n = this.node(id);
    n.online = !!online;
    this.log('NODE', `${id} ${online ? 'dinyalakan kembali' : 'dimatikan (crash/maintenance)'}`, online ? 'good' : 'bad');
    if (online) this.syncLagging();
    return n.summary();
  }

  setByzantine(id, byzantine) {
    const n = this.node(id);
    n.byzantine = !!byzantine;
    this.log('NODE', `${id} ${byzantine ? 'DIKUASAI PENYERANG (perilaku Byzantine)' : 'kembali jujur'}`, byzantine ? 'bad' : 'good');
    return n.summary();
  }

  /** Muat ulang setiap ledger dari disk lalu audit seluruh rantai. */
  checkIntegrity() {
    const report = [];
    for (const n of this.nodes) {
      try {
        n.load();
      } catch (e) {
        n.health = { valid: false, firstInvalid: 0, errors: [{ index: 0, reason: 'Ledger tidak dapat dibaca: ' + e.message }], checkedAt: Date.now() };
      }
      report.push({ node: n.id, valid: n.health.valid, height: n.height, tipHash: n.tip ? n.tip.hash : null, errors: n.health.errors });
      if (!n.health.valid) this.log('INTEGRITY', `${n.id}: MANIPULASI TERDETEKSI di blok #${n.health.firstInvalid} — ${n.health.errors[0].reason}`, 'bad');
      else this.log('INTEGRITY', `${n.id}: ${n.height + 1} blok utuh, hash tip ${n.tip.hash.slice(0, 12)}…`, 'good');
    }
    const tips = this.queryMajority((n) => (n.healthy ? n.tip.hash : 'RUSAK:' + n.id));
    return { nodes: report, consensusTip: tips };
  }

  recover(id) {
    const n = this.node(id);
    const peers = this.nodes.filter((p) => p.id !== id && p.healthy);
    if (!peers.length) throw Object.assign(new Error('Tidak ada peer sehat untuk sumber pemulihan'), { status: 409 });
    const peer = peers.reduce((a, b) => (b.height > a.height ? b : a));
    const res = n.recoverFrom(peer);
    this.log('RECOVERY', `${id} dipulihkan dari ${peer.id}: ${res.removed} blok rusak dibuang, ${res.added} blok sah disalin ulang`, res.ok ? 'good' : 'bad');
    return { ...res, source: peer.id, node: n.summary() };
  }

  /** Kembalikan semua node ke kondisi normal: online, jujur, dan ledger utuh. */
  recoverAll() {
    const out = [];
    for (const n of this.nodes) {
      n.byzantine = false;
      n.online = true;
    }
    for (const n of this.nodes) {
      if (!n.healthy) out.push({ ...this.recover(n.id), node: n.id });
    }
    this.syncLagging();
    this.log('RECOVERY', `Pemulihan menyeluruh selesai: ${out.length} ledger diperbaiki, semua node online & jujur`, 'good');
    return { recovered: out.map((r) => ({ node: r.node, removed: r.removed, added: r.added, source: r.source })) };
  }

  signAs(identityId, type, payload) {
    const key = this.identityKeys[identityId];
    if (!key) throw new Error('Identitas tidak dikenal');
    return B.createTx(type, payload, identityId, key);
  }
}

module.exports = { Network, VALIDATORS, IDENTITIES };
