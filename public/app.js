'use strict';
/* IjazahChain — klien web (vanilla JS, tanpa framework). Semua data dinamis di-escape (anti-XSS). */

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => Array.from(el.querySelectorAll(sel));
const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const short = (h, n = 10) => (h ? esc(String(h).slice(0, n)) + '…' : '–');
const fmtTime = (t) => new Date(t).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'medium' });
const fmtClock = (t) => new Date(t).toLocaleTimeString('id-ID', { hour12: false });
const NODE_IDS = ['node-1', 'node-2', 'node-3', 'node-4'];

const state = { me: null, status: null, page: 'verifikasi', fileHash: null, fileName: null, lastTrace: null, explorerNode: '', selectedBlock: null, certs: [] };

// ---------- API ----------
async function api(path, opts = {}) {
  const res = await fetch(path, {
    method: opts.method || 'GET',
    credentials: opts.credentials || 'same-origin',
    headers: opts.body ? { 'Content-Type': 'application/json' } : {},
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const type = res.headers.get('content-type') || '';
  const data = type.includes('application/json') ? await res.json() : await res.blob();
  if (!res.ok) {
    const err = new Error((data && data.error) || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return opts.withHeaders ? { data, headers: res.headers } : data;
}

function toast(msg, kind = '') {
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => el.remove(), kind === 'bad' ? 7000 : 4500);
}

function downloadBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function b64ToBlob(b64, type = 'application/pdf') {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return new Blob([arr], { type });
}

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).split(',')[1]);
    r.onerror = reject;
    r.readAsDataURL(file);
  });
}

async function busy(btn, fn) {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = 'Memproses…';
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
}

const hasRole = (...roles) => state.me && roles.includes(state.me.role);

// ---------- Router ----------
const PAGES = { verifikasi: [], explorer: [], jaringan: [], terbitkan: ['admin'], ijazah: ['admin', 'auditor'], lab: ['admin'], audit: ['admin', 'auditor'] };

function route() {
  let page = (location.hash || '#verifikasi').slice(1);
  if (!PAGES[page]) page = 'verifikasi';
  const need = PAGES[page];
  if (need.length && !hasRole(...need)) {
    openLogin(`Halaman ini khusus ${need.join(' / ')}. Silakan masuk.`, page);
    page = 'verifikasi';
    history.replaceState(null, '', '#verifikasi');
  }
  state.page = page;
  $$('.page').forEach((p) => (p.hidden = p.dataset.page !== page));
  $$('.nav a').forEach((a) => (a.dataset.nav === page ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')));
  const loaders = { explorer: loadExplorer, jaringan: loadNetwork, ijazah: loadCerts, lab: renderLabs, audit: loadAudit, terbitkan: prepIssueForm };
  if (loaders[page]) loaders[page]();
  $('#main').focus({ preventScroll: true });
}

function applyRoles() {
  $$('[data-role]').forEach((el) => {
    el.hidden = !hasRole(...el.dataset.role.split(' '));
  });
  const acc = $('#account');
  if (state.me) {
    acc.innerHTML = `<span class="who"><b>${esc(state.me.username)}</b><span class="muted small">${esc(state.me.role)}, kunci ${esc(state.me.identity)}</span></span>
      <button class="btn btn-ghost btn-small" id="logoutBtn" type="button">Keluar</button>`;
    $('#logoutBtn').onclick = logout;
  } else {
    acc.innerHTML = '<button class="btn btn-ghost" id="loginBtn" type="button">Masuk</button>';
    $('#loginBtn').onclick = () => openLogin();
  }
}

// ---------- Login ----------
let afterLogin = null;
function openLogin(message, target) {
  afterLogin = target || null;
  $('#loginError').textContent = message || '';
  $('#loginDialog').showModal();
  $('#l-user').focus();
}

async function logout() {
  await api('/api/logout', { method: 'POST' }).catch(() => {});
  state.me = null;
  applyRoles();
  location.hash = '#verifikasi';
  route();
  toast('Anda sudah keluar.');
}

$('#loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const { user } = await api('/api/login', { method: 'POST', body: { username: $('#l-user').value, password: $('#l-pass').value } });
    state.me = user;
    $('#l-pass').value = '';
    $('#loginDialog').close();
    applyRoles();
    toast(`Masuk sebagai ${user.username} (${user.role}).`, 'good');
    if (afterLogin) location.hash = '#' + afterLogin;
    route();
  } catch (err) {
    $('#loginError').textContent = err.message;
  }
});
$('#loginCancel').onclick = () => $('#loginDialog').close();

// ---------- Status & denyut jaringan ----------
function nodeClass(n) {
  if (!n.online) return 'off';
  if (!n.healthy) return 'bad';
  if (n.byzantine) return 'byz';
  return '';
}

function nodeState(n) {
  if (!n.online) return 'offline';
  if (!n.healthy) return 'ledger rusak';
  if (n.byzantine) return 'dikuasai penyerang';
  return 'online, utuh';
}

async function loadStatus() {
  try {
    state.status = await api('/api/status');
  } catch {
    return;
  }
  const s = state.status;
  $('#pulseDots').innerHTML = s.nodes.map((n) => `<span class="dot ${nodeClass(n)}" title="${esc(n.id)}: ${esc(nodeState(n))}"></span>`).join('');
  $('#pulseHeight').textContent = `blok #${s.height}`;
  $('#pulse').title = s.nodes.map((n) => `${n.id}: ${nodeState(n)}`).join('\n');
  if (state.page === 'jaringan') renderLedgers();
}

// =====================================================================
// VERIFIKASI
// =====================================================================
const drop = $('#drop');
['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', (e) => { if (e.dataTransfer.files[0]) pickFile(e.dataTransfer.files[0]); });
$('#verifyFile').addEventListener('change', (e) => { if (e.target.files[0]) pickFile(e.target.files[0]); });

async function pickFile(file) {
  const buf = await file.arrayBuffer();
  state.fileHash = await window.IjzHash.sha256Hex(buf);
  state.fileName = file.name;
  drop.classList.add('has-file');
  $('#dropTitle').textContent = file.name;
  $('#dropSub').textContent = `${(file.size / 1024).toFixed(1)} KB — klik untuk mengganti berkas`;
  $('#fileHash').innerHTML = chunkHash(state.fileHash);
  $('#hashPreview').hidden = false;
}

function chunkHash(h) {
  return esc(h).replace(/(.{8})/g, '$1 ').trim();
}

$('#verifyClear').onclick = () => {
  state.fileHash = null;
  $('#verifyFile').value = '';
  $('#verifyCertId').value = '';
  drop.classList.remove('has-file');
  $('#dropTitle').textContent = 'Letakkan PDF ijazah di sini';
  $('#dropSub').textContent = 'atau klik untuk memilih berkas';
  $('#hashPreview').hidden = true;
  $('#verifyResult').innerHTML = '';
};

$('#verifyForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const certId = $('#verifyCertId').value.trim();
  if (!state.fileHash && !certId) {
    toast('Pilih berkas PDF atau isi nomor ijazah dulu.', 'bad');
    return;
  }
  const q = new URLSearchParams();
  if (state.fileHash) q.set('hash', state.fileHash);
  if (certId) q.set('certId', certId);
  const btn = e.submitter || $('#verifyForm button[type=submit]');
  await busy(btn, async () => {
    try {
      const res = await api('/api/verify?' + q);
      await renderVerdict(res);
    } catch (err) {
      $('#verifyResult').innerHTML = `<div class="panel bad"><b>Verifikasi gagal.</b> ${esc(err.message)}</div>`;
    }
  });
});

async function merkleCheck(proof) {
  const H = window.IjzHash.sha256Hex;
  let h = await H('leaf:' + proof.txId);
  for (const step of proof.proof) h = step.position === 'left' ? await H('node:' + step.hash + h) : await H('node:' + h + step.hash);
  return h === proof.merkleRoot;
}

const VERDICTS = {
  VALID: { word: 'Asli', sub: 'tercatat & aktif', cls: '' },
  DICABUT: { word: 'Dicabut', sub: 'tidak berlaku lagi', cls: 'revoked' },
  DIMODIFIKASI: { word: 'Dimodifikasi', sub: 'isi berkas berbeda', cls: 'fraud' },
  TIDAK_TERDAFTAR: { word: 'Tak terdaftar', sub: 'tidak ada di blockchain', cls: 'fraud' },
  TIDAK_PASTI: { word: 'Tidak pasti', sub: 'node tidak sepakat', cls: 'unknown' },
};

function agreementChips(c) {
  return NODE_IDS.map((id) => {
    if (c.offline.includes(id)) return `<span class="chip off">${id} offline</span>`;
    if (c.agreeing.includes(id)) return `<span class="chip ok">${id} sepakat</span>`;
    return `<span class="chip no">${id} berbeda</span>`;
  }).join('');
}

async function renderVerdict(r) {
  const v = VERDICTS[r.verdict] || VERDICTS.TIDAK_PASTI;
  const c = r.cert;
  let proofHtml = '';
  if (r.proof) {
    const ok = await merkleCheck(r.proof);
    proofHtml = `<div class="proof ${ok ? '' : 'bad'}">
      <b>${ok ? 'Merkle proof terverifikasi di browser Anda' : 'Merkle proof GAGAL diverifikasi'}</b>
      <div class="muted">Transaksi <code>${short(r.proof.txId, 16)}</code> ada di blok #${r.proof.blockIndex} (Merkle root <code>${short(r.proof.merkleRoot, 16)}</code>), disetujui ${r.proof.votes.length} validator: ${r.proof.votes.map(esc).join(', ')}.</div>
      <ol>${r.proof.proof.map((s) => `<li><code>${short(s.hash, 20)}</code> di ${s.position === 'left' ? 'kiri' : 'kanan'}</li>`).join('') || '<li>Blok hanya berisi 1 transaksi: hash daun = root</li>'}</ol>
    </div>`;
  }
  const hashCompare = r.query.docHash
    ? `<dt>Hash berkas Anda</dt><dd class="hashdd"><code class="hash">${chunkHash(r.query.docHash)}</code></dd>`
    : '';
  $('#verifyResult').innerHTML = `
    <article class="verdict">
      <div>
        <div class="stamp ${v.cls}" role="img" aria-label="Hasil: ${esc(v.word)}"><span class="stamp-word">${esc(v.word)}</span><span class="stamp-sub">${esc(v.sub)}</span></div>
        <p class="verdict-msg">${esc(r.message)}</p>
        <h3 class="h3">Kesepakatan node</h3>
        <p class="muted small">${r.consensus.agreeing.length} dari ${r.consensus.total} node memberi jawaban identik (minimal 2 diperlukan).</p>
        <div class="agree">${agreementChips(r.consensus)}</div>
      </div>
      <div>
        ${c ? `
          <p class="cert-name">${esc(c.nama)}</p>
          <p class="cert-sub">${esc(c.jenjang)} ${esc(c.prodi)} — ${esc(c.institusi)}</p>
          <dl class="facts">
            <dt>Nomor ijazah</dt><dd>${esc(c.certId)}</dd>
            <dt>NIM</dt><dd>${esc(c.nim)}</dd>
            <dt>Tanggal lulus</dt><dd>${esc(c.tanggalLulus)}${c.predikat ? ', ' + esc(c.predikat) : ''}</dd>
            <dt>Status</dt><dd><span class="status ${esc(c.status)}">${esc(c.status)}</span>${c.revokeReason ? ' — ' + esc(c.revokeReason) : ''}</dd>
            <dt>Diterbitkan</dt><dd>${fmtTime(c.issuedAt)} (blok #${esc(c.issueBlock)})</dd>
            <dt>Hash on-chain</dt><dd class="hashdd"><code class="hash">${chunkHash(c.docHash)}</code></dd>
            ${hashCompare}
            <dt>CID berkas</dt><dd class="hashdd"><code class="hash">${esc(c.cid)}</code></dd>
          </dl>
          ${proofHtml}` : `
          <dl class="facts">${hashCompare}${r.query.certId ? `<dt>Nomor dicari</dt><dd>${esc(r.query.certId)}</dd>` : ''}</dl>
          <p class="muted">Tidak ada catatan yang cocok. Bila berkas ini mengaku sebagai ijazah resmi, besar kemungkinan isinya telah diubah atau dibuat sendiri.</p>`}
      </div>
    </article>`;
  $('#verifyResult').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
}

// =====================================================================
// EXPLORER
// =====================================================================
async function loadExplorer() {
  const sel = $('#explorerNode');
  if (!sel.options.length) {
    sel.innerHTML = `<option value="">Node acuan (mayoritas)</option>` + NODE_IDS.map((id) => `<option value="${id}">${id}</option>`).join('');
    sel.onchange = () => { state.explorerNode = sel.value; state.selectedBlock = null; loadExplorer(); };
  }
  const q = new URLSearchParams({ limit: '100' });
  if (state.explorerNode) q.set('node', state.explorerNode);
  const data = await api('/api/blocks?' + q);
  const note = data.health.valid ? '' : `<li class="panel bad small">Ledger ${esc(data.node)} rusak mulai blok #${esc(data.health.firstInvalid)}: ${esc(data.health.errors[0].reason)}</li>`;
  $('#chain').innerHTML = note + data.items.map((b) => `
    <li class="blk ${b.invalid ? 'broken' : ''} ${state.selectedBlock === b.index ? 'active' : ''}">
      <span class="blk-node" aria-hidden="true"></span>
      <button type="button" data-block="${b.index}" aria-label="Blok ${b.index}">
        <span class="blk-no">#${b.index}</span>
        <span class="blk-types">${b.index === 0 ? 'Genesis (konfigurasi jaringan)' : b.types.map(esc).join(', ')}</span>
        <span class="blk-time">${fmtClock(b.timestamp)}</span>
        <span class="blk-hash">${b.invalid ? '✗ ' + esc(b.problem || 'tidak dapat dipercaya') : 'hash ' + esc(b.hash) }</span>
      </button>
    </li>`).join('');
  $$('#chain button').forEach((btn) => (btn.onclick = () => showBlock(Number(btn.dataset.block))));
  if (state.selectedBlock == null && data.items.length) showBlock(data.items[0].index);
  else if (state.selectedBlock != null) showBlock(state.selectedBlock);
}

async function showBlock(index) {
  state.selectedBlock = index;
  $$('#chain .blk').forEach((li) => li.classList.toggle('active', Number($('button', li).dataset.block) === index));
  const q = state.explorerNode ? '?node=' + state.explorerNode : '';
  const b = await api(`/api/blocks/${index}${q}`);
  const txs = b.transactions.map((t) => `
    <details ${b.transactions.length === 1 ? 'open' : ''}>
      <summary>${esc(t.type)} <code>${short(t.id, 14)}</code> oleh ${esc(t.creator)}</summary>
      <pre class="json">${esc(JSON.stringify(t, null, 2))}</pre>
    </details>`).join('');
  $('#blockDetail').innerHTML = `
    <h2 class="h2">Blok #${b.index}</h2>
    ${b.problem ? `<p class="panel bad small">${esc(b.problem)}</p>` : ''}
    <dl class="kv">
      <dt>Hash tersimpan</dt><dd><code>${esc(b.hash)}</code></dd>
      <dt>Hash dihitung ulang</dt><dd><code>${esc(b.recomputedHash)}</code> ${b.hashValid ? '<span class="chip ok">cocok</span>' : '<span class="chip no">tidak cocok</span>'}</dd>
      <dt>Previous hash</dt><dd><code>${esc(b.prevHash)}</code></dd>
      <dt>Merkle root</dt><dd><code>${esc(b.merkleRoot)}</code></dd>
      <dt>Waktu</dt><dd>${fmtTime(b.timestamp)}</dd>
      <dt>Pengusul (leader)</dt><dd>${esc(b.proposer)}${b.view ? ` (setelah ${b.view}× view-change)` : ''}</dd>
      <dt>Sertifikat commit</dt><dd>${b.index === 0 ? 'genesis (jangkar kepercayaan)' : `${b.validVotes} tanda tangan sah: ${b.votes.map(esc).join(', ')}`}</dd>
    </dl>
    <h3 class="h3">${b.transactions.length} transaksi</h3>
    ${txs}`;
}

// =====================================================================
// JARINGAN
// =====================================================================
async function loadNetwork() {
  await loadStatus();
  renderLedgers();
  renderTrace();
  loadEvents();
}

function renderLedgers() {
  const s = state.status;
  if (!s) return;
  $('#networkLede').textContent = `Konsorsium ${s.consensus.n} organisasi dengan ${s.consensus.algorithm}. Blok sah bila disetujui minimal ${s.consensus.quorum} node; jaringan tahan terhadap ${s.consensus.f} node yang mati atau curang. Leader blok berikutnya: ${s.nextLeader}.`;
  const admin = hasRole('admin');
  $('#ledgers').innerHTML = s.nodes.map((n) => `
    <article class="ledger ${nodeClass(n)}">
      <div class="ledger-id">${esc(n.id)}</div>
      <div class="ledger-org">${esc(n.name)}<br>${esc(n.org)}</div>
      <div class="ledger-height">${n.height + 1}<small>blok</small></div>
      <div><span class="chip ${n.online ? (n.healthy ? (n.byzantine ? 'warn' : 'ok') : 'no') : 'off'}">${esc(nodeState(n))}</span></div>
      <div class="ledger-tip" title="Hash blok terakhir">tip ${short(n.tipHash, 24)}</div>
      ${!n.healthy ? `<ul class="ledger-errors">${n.health.errors.slice(0, 3).map((e) => `<li>#${e.index}: ${esc(e.reason)}</li>`).join('')}</ul>` : ''}
      ${admin ? `<div class="row">
        <button class="btn btn-ghost btn-small" data-act="online" data-node="${esc(n.id)}" data-val="${!n.online}">${n.online ? 'Matikan' : 'Nyalakan'}</button>
        <button class="btn btn-ghost btn-small" data-act="byzantine" data-node="${esc(n.id)}" data-val="${!n.byzantine}">${n.byzantine ? 'Jadikan jujur' : 'Jadikan jahat'}</button>
        ${!n.healthy ? `<button class="btn btn-primary btn-small" data-act="recover" data-node="${esc(n.id)}">Pulihkan ledger</button>` : ''}
      </div>` : ''}
    </article>`).join('');
  $$('#ledgers [data-act]').forEach((b) => (b.onclick = () => nodeAction(b)));
}

async function nodeAction(btn) {
  const { act, node, val } = btn.dataset;
  await busy(btn, async () => {
    try {
      if (act === 'recover') {
        const r = await api(`/api/nodes/${node}/recover`, { method: 'POST' });
        toast(`${node} dipulihkan dari ${r.source}: ${r.removed} blok rusak dibuang, ${r.added} blok disalin ulang.`, 'good');
      } else {
        await api(`/api/nodes/${node}/${act}`, { method: 'POST', body: { [act]: val === 'true' } });
      }
    } catch (err) {
      toast(err.message, 'bad');
    }
  });
  await loadStatus();
  renderLedgers();
  loadEvents();
}

$('#integrityBtn').onclick = async (e) => {
  await busy(e.currentTarget, async () => {
    const r = await api('/api/integrity', { method: 'POST' });
    const bad = r.nodes.filter((n) => !n.valid);
    toast(bad.length ? `Manipulasi terdeteksi di ${bad.map((n) => n.node).join(', ')}.` : 'Semua ledger utuh dan identik.', bad.length ? 'bad' : 'good');
  });
  await loadStatus();
  loadEvents();
};

function setTrace(trace) {
  if (trace && trace.length) state.lastTrace = trace;
}

function traceHtml(trace) {
  return trace.map((t) => `<li class="${t.ok === true ? 'ok' : t.ok === false ? 'no' : 'mid'}"><span class="phase">${esc(t.phase)}${t.node ? '<br><span class="muted">' + esc(t.node) + '</span>' : ''}</span><span>${esc(t.message)}</span></li>`).join('');
}

function renderTrace() {
  if (state.lastTrace) $('#lastTrace').innerHTML = traceHtml(state.lastTrace);
}

async function loadEvents() {
  const data = await api('/api/events').catch(() => ({ events: [], lastTrace: null }));
  if (data.lastTrace && data.lastTrace.length) {
    state.lastTrace = data.lastTrace;
    renderTrace();
  }
  const ev = data.events;
  $('#events').innerHTML = ev.map((e) => `<li class="${esc(e.level)}"><time>${fmtClock(e.time)}</time><span class="type">${esc(e.type)}</span><span>${esc(e.message)}</span></li>`).join('');
}

// =====================================================================
// TERBITKAN
// =====================================================================
function prepIssueForm() {
  const f = $('#issueForm');
  if (!f.tanggalLulus.value) f.tanggalLulus.value = new Date().toISOString().slice(0, 10);
}

$$('#issueForm input[name=pdfMode]').forEach((r) => r.addEventListener('change', () => { $('#issuePdf').hidden = $('#issueForm').pdfMode.value !== 'upload'; }));

$('#issueForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const body = Object.fromEntries(['nama', 'nim', 'prodi', 'jenjang', 'tanggalLulus', 'predikat', 'certId', 'nik', 'ipk', 'tempatLahir', 'tanggalLahir', 'email'].map((k) => [k, f[k].value]));
  if (f.pdfMode.value === 'upload') {
    const file = $('#issuePdf').files[0];
    if (!file) return toast('Pilih berkas PDF yang akan diunggah.', 'bad');
    body.pdfBase64 = await fileToBase64(file);
  }
  await busy($('#issueBtn'), async () => {
    try {
      const r = await api('/api/certs', { method: 'POST', body });
      setTrace(r.trace);
      state.lastIssued = r;
      $('#issueResult').innerHTML = `
        <div class="panel good">
          <h2 class="h2">Ijazah ${esc(r.cert.certId)} tercatat di blok #${r.block.index}</h2>
          <p class="muted">Disetujui ${r.block.votes.length} validator (${r.block.votes.map(esc).join(', ')}). Leader: ${esc(r.block.proposer)}.</p>
          <dl class="kv">
            <dt>Hash dokumen (SHA-256)</dt><dd><code>${esc(r.cert.docHash)}</code></dd>
            <dt>CID berkas terenkripsi</dt><dd><code>${esc(r.cert.cid)}</code> (${r.encryptedBytes} byte, AES-256-GCM)</dd>
            <dt>Hash data pribadi</dt><dd><code>${esc(r.cert.privateHash)}</code></dd>
            <dt>ID transaksi</dt><dd><code>${esc(r.tx.id)}</code></dd>
            <dt>Tanda tangan ECDSA</dt><dd><code>${short(r.tx.signature, 48)}</code></dd>
          </dl>
          <div class="row"><button class="btn btn-primary" type="button" id="dlIssued">Unduh PDF ijazah</button>
          <a class="btn btn-ghost" href="#verifikasi">Coba verifikasi</a></div>
          <h3 class="h3">Jejak konsensus</h3>
          <ol class="trace">${traceHtml(r.trace)}</ol>
        </div>`;
      $('#dlIssued').onclick = () => downloadBlob(b64ToBlob(r.pdfBase64), r.fileName);
      toast(`Ijazah ${r.cert.certId} berhasil diterbitkan.`, 'good');
      f.reset();
      prepIssueForm();
      $('#issuePdf').hidden = true;
      loadStatus();
    } catch (err) {
      if (err.data && err.data.trace) setTrace(err.data.trace);
      $('#issueResult').innerHTML = `<div class="panel bad"><b>Penerbitan ditolak.</b> ${esc(err.message)}${err.data && err.data.trace ? `<ol class="trace">${traceHtml(err.data.trace)}</ol>` : ''}</div>`;
    }
  });
});

// =====================================================================
// DAFTAR IJAZAH
// =====================================================================
async function loadCerts() {
  const r = await api('/api/certs');
  state.certs = r.value || [];
  const tbody = $('#certTable tbody');
  if (!state.certs.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty">Belum ada ijazah. ${hasRole('admin') ? 'Terbitkan di menu Terbitkan atau isi data contoh di Lab serangan.' : ''}</td></tr>`;
    return;
  }
  tbody.innerHTML = state.certs.map((c) => `
    <tr>
      <td><code>${esc(c.certId)}</code></td>
      <td>${esc(c.nama)}<br><span class="muted small">${esc(c.nim)}</span></td>
      <td>${esc(c.jenjang)} ${esc(c.prodi)}</td>
      <td>${esc(c.tanggalLulus)}</td>
      <td><span class="status ${esc(c.status)}">${esc(c.status)}</span></td>
      <td>#${esc(c.issueBlock)}</td>
      <td><div class="row">
        <button class="btn btn-ghost btn-small" data-act="private" data-id="${esc(c.certId)}">Data pribadi</button>
        <button class="btn btn-ghost btn-small" data-act="doc" data-id="${esc(c.certId)}">Unduh PDF</button>
        ${hasRole('admin') && c.status === 'VALID' ? `<button class="btn btn-ghost btn-small btn-danger-text" data-act="revoke" data-id="${esc(c.certId)}">Cabut</button>` : ''}
      </div></td>
    </tr>`).join('');
  $$('#certTable [data-act]').forEach((b) => (b.onclick = () => certAction(b)));
}

const PRIVATE_LABELS = { nik: 'NIK', tempatLahir: 'Tempat lahir', tanggalLahir: 'Tanggal lahir', ipk: 'IPK', email: 'Email' };

async function certAction(btn) {
  const { act, id } = btn.dataset;
  const panel = $('#certPanel');
  if (act === 'private') {
    await busy(btn, async () => {
      try {
        const r = await api(`/api/certs/${encodeURIComponent(id)}/private`);
        panel.innerHTML = `<div class="panel ${r.integrity.match ? 'good' : 'bad'}">
          <h2 class="h2">Data pribadi ${esc(r.certId)}</h2>
          <p class="muted small">Didekripsi dengan kunci master institusi. Akses ini tercatat di blok #${r.audit.block} (tx <code>${short(r.audit.txId, 14)}</code>).</p>
          <dl class="kv">${Object.entries(r.data).map(([k, v]) => `<dt>${esc(PRIVATE_LABELS[k] || k)}</dt><dd>${esc(v || '–')}</dd>`).join('')}
            <dt>Hash on-chain</dt><dd><code>${esc(r.integrity.onChain)}</code></dd>
            <dt>Hash dihitung ulang</dt><dd><code>${esc(r.integrity.recomputed)}</code> ${r.integrity.match ? '<span class="chip ok">cocok</span>' : '<span class="chip no">tidak cocok</span>'}</dd></dl>
        </div>`;
        loadStatus();
      } catch (err) {
        panel.innerHTML = `<div class="panel bad">${esc(err.message)}</div>`;
      }
      panel.scrollIntoView({ block: 'nearest' });
    });
  } else if (act === 'doc') {
    await busy(btn, async () => {
      try {
        const { data, headers } = await api(`/api/certs/${encodeURIComponent(id)}/document`, { withHeaders: true });
        downloadBlob(data, `Ijazah-${id}.pdf`);
        const healed = headers.get('X-Storage-Healed');
        toast(`Dokumen didekripsi & hash-nya cocok. Akses dicatat (tx ${String(headers.get('X-Audit-Tx')).slice(0, 10)}…).${healed && healed !== '-' ? ' Salinan rusak di ' + healed + ' dipulihkan.' : ''}`, 'good');
      } catch (err) {
        toast(err.message, 'bad');
      }
    });
  } else if (act === 'revoke') {
    panel.innerHTML = `<form class="panel bad" id="revokeForm">
      <h2 class="h2">Cabut ijazah ${esc(id)}</h2>
      <p class="muted small">Pencabutan tidak menghapus riwayat. Blok penerbitan tetap ada; transaksi pencabutan ditambahkan sebagai blok baru.</p>
      <div class="field"><label for="revokeReason">Alasan pencabutan</label><input id="revokeReason" required maxlength="300" placeholder="contoh: terbukti plagiarisme skripsi"></div>
      <div class="row"><button class="btn btn-primary" type="submit">Cabut ijazah</button><button class="btn btn-ghost" type="button" id="revokeCancel">Batal</button></div>
    </form>`;
    $('#revokeReason').focus();
    $('#revokeCancel').onclick = () => (panel.innerHTML = '');
    $('#revokeForm').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const r = await api(`/api/certs/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: { alasan: $('#revokeReason').value } });
        setTrace(r.trace);
        toast(`Ijazah ${id} dicabut di blok #${r.block.index}.`, 'good');
        panel.innerHTML = '';
        loadCerts();
        loadStatus();
      } catch (err) {
        toast(err.message, 'bad');
      }
    };
  }
}

// =====================================================================
// LOG AUDIT
// =====================================================================
async function loadAudit() {
  const rows = await api('/api/audit');
  $('#auditTable tbody').innerHTML = rows.length
    ? rows.map((a) => `<tr><td>${fmtTime(a.timestamp)}</td><td>${esc(a.action)}</td><td><code>${esc(a.certId)}</code></td><td>${esc(a.actor)} <span class="muted">(${esc(a.role)})</span></td><td>${esc(a.creator)}</td><td>#${esc(a.block)}</td><td><code>${short(a.txId, 12)}</code></td></tr>`).join('')
    : '<tr><td colspan="7" class="empty">Belum ada akses data pribadi atau dokumen.</td></tr>';
}

// =====================================================================
// LAB SERANGAN
// =====================================================================
const FIELDS = [['predikat', 'Predikat'], ['nama', 'Nama'], ['prodi', 'Program studi'], ['tanggalLulus', 'Tanggal lulus'], ['jenjang', 'Jenjang'], ['nim', 'NIM']];
const SAMPLE_NAMES = ['Dewi Lestari', 'Rizky Pratama', 'Nadia Putri', 'Fajar Nugroho', 'Intan Permata', 'Yoga Saputra', 'Laras Wulandari'];

function opts(list, sel) {
  return list.map(([v, l]) => `<option value="${esc(v)}" ${v === sel ? 'selected' : ''}>${esc(l)}</option>`).join('');
}
const nodeOpts = (sel) => opts(NODE_IDS.map((id) => [id, id]), sel);
const certOpts = () => opts(state.certs.map((c) => [c.certId, `${c.certId} — ${c.nama}`]));

function demoCert() {
  const nama = SAMPLE_NAMES[Math.floor(Math.random() * SAMPLE_NAMES.length)];
  return { nama, nim: 'H1D02' + String(Math.floor(Math.random() * 9000) + 1000), prodi: 'Informatika', jenjang: 'S1', tanggalLulus: new Date().toISOString().slice(0, 10), predikat: 'Sangat Memuaskan' };
}

const LABS = [
  {
    id: 'tamper', title: 'Ubah data langsung di database satu node',
    desc: 'Orang dalam dengan akses server mengedit isi ijazah di berkas ledger satu node, misalnya menaikkan predikat.',
    controls: () => `<div class="field"><label>Node korban</label><select name="nodeId">${nodeOpts('node-2')}</select></div>
      <div class="field"><label>Ijazah</label><select name="certId">${certOpts()}</select></div>
      <div class="field"><label>Field</label><select name="field">${opts(FIELDS)}</select></div>
      <div class="field"><label>Nilai baru</label><input name="value" value="Dengan Pujian (Cumlaude)"></div>`,
    run: (v) => api('/api/attack/tamper', { method: 'POST', body: v }),
    render: (r) => detectionHtml(r) + compareHtml(r),
  },
  {
    id: 'rewrite', title: 'Tulis ulang rantai & hitung ulang semua hash',
    desc: 'Penyerang lebih pintar: setelah mengubah data, ia menghitung ulang hash transaksi, Merkle root, dan hash semua blok sesudahnya agar rantai tampak konsisten.',
    controls: () => `<div class="field"><label>Node korban</label><select name="nodeId">${nodeOpts('node-3')}</select></div>
      <div class="field"><label>Ijazah</label><select name="certId">${certOpts()}</select></div>
      <div class="field"><label>Field</label><select name="field">${opts(FIELDS, 'nama')}</select></div>
      <div class="field"><label>Nilai baru</label><input name="value" value="Nama Pemalsu"></div>`,
    run: (v) => api('/api/attack/rewrite', { method: 'POST', body: v }),
    render: (r) => detectionHtml(r) + `<p class="small">Hash tip ledger: ${r.tipComparison.agreeing.length} node sepakat (${r.tipComparison.agreeing.map(esc).join(', ')}), berbeda: ${r.tipComparison.dissenting.map(esc).join(', ') || '–'}.</p>` + compareHtml(r),
  },
  {
    id: 'delete', title: 'Hapus blok untuk menghilangkan jejak',
    desc: 'Pelaku menghapus satu blok (misalnya blok berisi log audit) dari ledger sebuah node.',
    controls: () => `<div class="field"><label>Node korban</label><select name="nodeId">${nodeOpts('node-4')}</select></div>
      <div class="field"><label>Nomor blok</label><input name="blockIndex" type="number" min="1" value="1"></div>`,
    run: (v) => api('/api/attack/delete-block', { method: 'POST', body: v }),
    render: (r) => detectionHtml(r),
  },
  {
    id: 'forged', title: 'Kirim transaksi palsu ke jaringan',
    desc: 'Empat percobaan sekaligus: ijazah bertanda tangan kunci palsu, transaksi diubah di tengah jalan (MITM), replay transaksi lama, dan auditor yang mencoba menerbitkan ijazah.',
    controls: () => '',
    run: () => api('/api/attack/forged-tx', { method: 'POST' }),
    render: (r) => `<ul class="results">${r.results.map((x) => `<li><b>${esc(x.name)}</b><span class="${x.accepted ? 'acc' : 'rej'}">${x.accepted ? 'DITERIMA' : 'Ditolak'}</span> — ${esc(x.reason)}</li>`).join('')}</ul>`,
  },
  {
    id: 'byzantine', title: 'Node dikuasai penyerang (Byzantine)',
    desc: 'Node jahat menjadi leader lalu menyisipkan ijazah palsu dan mengubah predikat di blok yang diusulkan. Node jujur memeriksa sendiri dan menolak.',
    controls: () => `<div class="field"><label>Node jahat</label><select name="nodeId">${nodeOpts(state.status ? state.status.nextLeader : 'node-2')}</select></div>
      <div class="field"><label>Leader blok berikutnya</label><input value="${esc(state.status ? state.status.nextLeader : '')}" disabled></div>`,
    run: async (v) => {
      await api(`/api/nodes/${v.nodeId}/byzantine`, { method: 'POST', body: { byzantine: true } });
      try {
        return await api('/api/certs', { method: 'POST', body: demoCert() });
      } finally {
        await api(`/api/nodes/${v.nodeId}/byzantine`, { method: 'POST', body: { byzantine: false } });
      }
    },
    render: (r) => `<p>Ijazah sah <code>${esc(r.cert.certId)}</code> tetap tercatat di blok #${r.block.index} oleh leader <b>${esc(r.block.proposer)}</b>. Node jahat dikembalikan jujur setelah simulasi.</p><ol class="trace">${traceHtml(r.trace)}</ol>`,
  },
  {
    id: 'crash', title: 'Node mati (crash) lalu hidup kembali',
    desc: 'Matikan node, lalu terbitkan ijazah. Dengan 1 node mati jaringan tetap jalan; dengan 2 node mati transaksi ditolak demi keamanan. Node yang hidup kembali langsung mengejar blok yang tertinggal.',
    controls: () => `<div class="field"><label>Node dimatikan</label><select name="a">${nodeOpts('node-3')}</select></div>
      <div class="field"><label>Node kedua (opsional)</label><select name="b"><option value="">— tidak ada —</option>${nodeOpts('')}</select></div>`,
    run: async (v) => {
      const off = [v.a, v.b].filter(Boolean).filter((x, i, arr) => arr.indexOf(x) === i);
      for (const id of off) await api(`/api/nodes/${id}/online`, { method: 'POST', body: { online: false } });
      let issue;
      try {
        issue = { ok: true, data: await api('/api/certs', { method: 'POST', body: demoCert() }) };
      } catch (err) {
        issue = { ok: false, error: err.message, trace: err.data && err.data.trace };
      }
      const before = (await api('/api/status')).nodes;
      for (const id of off) await api(`/api/nodes/${id}/online`, { method: 'POST', body: { online: true } });
      const after = (await api('/api/status')).nodes;
      return { off, issue, before, after };
    },
    render: (r) => `${r.issue.ok
      ? `<p>Dengan ${r.off.length} node mati, ijazah <code>${esc(r.issue.data.cert.certId)}</code> <b>tetap tercatat</b> di blok #${r.issue.data.block.index} (${r.issue.data.block.votes.length} suara).</p><ol class="trace">${traceHtml(r.issue.data.trace)}</ol>`
      : `<p>Dengan ${r.off.length} node mati, transaksi <b>ditolak</b>: ${esc(r.issue.error)}</p>${r.issue.trace ? `<ol class="trace">${traceHtml(r.issue.trace)}</ol>` : ''}`}
      <div class="compare">${r.after.map((n) => {
        const b = r.before.find((x) => x.id === n.id);
        return `<div><b>${esc(n.id)}</b>saat simulasi: blok #${b.height}${b.online ? '' : ' (mati)'}<br>setelah hidup: blok #${n.height}</div>`;
      }).join('')}</div>`,
  },
  {
    id: 'offchain', title: 'Rusak berkas di penyimpanan off-chain',
    desc: 'Satu byte berkas ijazah terenkripsi di peer IPFS pertama diubah. Alamat berkas (CID) adalah hash isinya.',
    controls: () => `<div class="field"><label>Ijazah</label><select name="certId">${certOpts()}</select></div>`,
    run: (v) => api('/api/attack/offchain', { method: 'POST', body: v }),
    render: (r) => `<p>CID <code>${short(r.action.cid, 24)}</code>:</p><ul class="results">${r.detection.problems.map((p) => `<li><b>${esc(p.peer)}</b>${esc(p.reason)}</li>`).join('')}<li><b>Dilayani dari ${esc(r.detection.servedFrom)}</b>salinan sah; ${esc(r.detection.healed.join(', '))} dipulihkan otomatis.</li></ul>`,
  },
  {
    id: 'forge', title: 'Palsukan berkas PDF ijazah',
    desc: 'Pemegang ijazah membuat ulang PDF dengan predikat lebih tinggi. Tampilannya sama meyakinkan, tetapi sidik jarinya berbeda.',
    controls: () => `<div class="field"><label>Ijazah</label><select name="certId">${certOpts()}</select></div>
      <div class="field"><label>Predikat palsu</label><input name="predikat" value="Dengan Pujian (Cumlaude)"></div>`,
    run: (v) => api('/api/attack/forge-document', { method: 'POST', body: v }),
    render: (r) => `<dl class="kv"><dt>Hash asli</dt><dd><code>${esc(r.original.docHash)}</code></dd><dt>Hash palsu</dt><dd><code>${esc(r.forged.docHash)}</code></dd><dt>Hasil verifikasi</dt><dd><span class="chip no">${esc(r.verification.verdict)}</span> ${esc(r.verification.message)}</dd></dl>
      <div class="row"><button class="btn btn-ghost btn-small" type="button" data-dl-forged>Unduh PDF palsu</button><span class="muted small">lalu coba unggah di halaman Verifikasi</span></div>`,
    after: (out, r) => { const b = $('[data-dl-forged]', out); if (b) b.onclick = () => downloadBlob(b64ToBlob(r.forged.pdfBase64), r.forged.fileName); },
  },
  {
    id: 'unauth', title: 'Akses data pribadi tanpa login',
    desc: 'Pihak luar memanggil API data pribadi tanpa sesi yang sah. Token sesi diikat HMAC sehingga tidak bisa dipalsukan.',
    controls: () => `<div class="field"><label>Ijazah</label><select name="certId">${certOpts()}</select></div>`,
    run: async (v) => {
      const res = await fetch(`/api/certs/${encodeURIComponent(v.certId)}/private`, { credentials: 'omit' });
      const fakePayload = btoa(JSON.stringify({ u: 'admin', r: 'admin', i: 'univ-nusantara', exp: Date.now() + 3600e3, j: 'x' })).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
      const forged = await fetch(`/api/certs/${encodeURIComponent(v.certId)}/private`, { credentials: 'omit', headers: { Authorization: `Bearer ${fakePayload}.tandaTanganPalsu` } });
      return { status: res.status, body: await res.json(), forgedStatus: forged.status };
    },
    render: (r) => `<ul class="results"><li><b>Tanpa cookie sesi</b><span class="rej">HTTP ${r.status}</span> — ${esc(r.body.error)}</li><li><b>Token buatan sendiri</b><span class="rej">HTTP ${r.forgedStatus}</span> — tanda tangan HMAC tidak cocok, dianggap tidak login</li></ul>`,
  },
];

function detectionHtml(r) {
  const d = r.detection;
  return `<p><b>${d.valid ? 'Tidak terdeteksi' : 'Manipulasi terdeteksi'}</b> ${d.valid ? '' : `di ${esc(r.action.node)}, blok #${esc(d.firstInvalid)}:`}</p>
    <ul class="results">${(d.errors || []).slice(0, 4).map((e) => `<li><b>Blok #${e.index}</b>${esc(e.reason)}</li>`).join('')}</ul>`;
}

function compareHtml(r) {
  if (!r.perNode) return '';
  return `<p class="small">Jawaban tiap node untuk ijazah ini (mayoritas: ${r.majority.agreeing.map(esc).join(', ')}):</p>
    <div class="compare">${r.perNode.map((n) => {
      const dissent = r.majority.dissenting.includes(n.node);
      return `<div class="${dissent ? 'no' : ''}"><b>${esc(n.node)}</b>${n.value ? `${esc(n.value.nama)}<br>${esc(n.value.predikat || '–')}` : 'tidak ada'}${dissent ? '<br>kalah suara' : ''}</div>`;
    }).join('')}</div>`;
}

async function renderLabs() {
  await loadStatus();
  try {
    state.certs = (await api('/api/certs')).value || [];
  } catch {
    state.certs = [];
  }
  const noCert = !state.certs.length;
  const broken = state.status ? state.status.nodes.filter((n) => !n.healthy || !n.online || n.byzantine).map((n) => n.id) : [];
  $('#labs').innerHTML = (noCert ? `<div class="panel lab-out"><b>Belum ada ijazah.</b> Tekan "Isi data contoh" agar skenario yang membutuhkan ijazah bisa dijalankan.</div>` : '') +
    (broken.length ? `<div class="panel bad lab-out"><b>${broken.length} node sedang tidak normal (${broken.map(esc).join(', ')}).</b> Bila 2 node atau lebih bermasalah, kuorum tidak tercapai dan transaksi baru ditolak. Tekan "Pulihkan semua node" sebelum skenario berikutnya.</div>` : '') +
    LABS.map((l) => `
    <form class="lab" data-lab="${l.id}">
      <h2 class="h3">${esc(l.title)}</h2>
      <p>${esc(l.desc)}</p>
      <div class="controls">${l.controls()}</div>
      <div class="row"><button class="btn btn-primary btn-small" type="submit">Jalankan serangan</button></div>
      <div class="lab-out"></div>
    </form>`).join('');
  $$('#labs form.lab').forEach((form) => {
    form.onsubmit = async (e) => {
      e.preventDefault();
      const lab = LABS.find((x) => x.id === form.dataset.lab);
      const values = Object.fromEntries($$('[name]', form).map((el) => [el.name, el.value]));
      const out = $('.lab-out', form);
      await busy($('button[type=submit]', form), async () => {
        try {
          const r = await lab.run(values);
          if (r && r.trace) setTrace(r.trace);
          out.innerHTML = `<div class="panel good">${lab.render(r)}${r && r.lesson ? `<div class="lesson"><b>Mengapa gagal?</b>${esc(r.lesson)}</div>` : ''}
            ${r && r.detection && r.detection.valid === false && r.action && r.action.node ? `<div class="row"><button class="btn btn-ghost btn-small" type="button" data-recover="${esc(r.action.node)}">Pulihkan ${esc(r.action.node)} dari peer sehat</button></div>` : ''}</div>`;
          if (lab.after) lab.after(out, r);
          const rec = $('[data-recover]', out);
          if (rec) rec.onclick = async () => {
            const x = await api(`/api/nodes/${rec.dataset.recover}/recover`, { method: 'POST' }).catch((err) => toast(err.message, 'bad'));
            if (x) toast(`${rec.dataset.recover} pulih: ${x.removed} blok dibuang, ${x.added} blok sah disalin dari ${x.source}.`, 'good');
            loadStatus();
          };
        } catch (err) {
          out.innerHTML = `<div class="panel bad">${esc(err.message)}${err.data && err.data.trace ? `<ol class="trace">${traceHtml(err.data.trace)}</ol>` : ''}</div>`;
        }
      });
      loadStatus();
    };
  });
}

$('#seedBtn').onclick = async (e) => {
  await busy(e.currentTarget, async () => {
    try {
      const r = await api('/api/demo/seed', { method: 'POST' });
      toast(r.created.length ? `${r.created.length} ijazah contoh diterbitkan: ${r.created.join(', ')}` : 'Data contoh sudah ada.', 'good');
    } catch (err) {
      toast(err.message, 'bad');
    }
  });
  renderLabs();
};

$('#recoverAllBtn').onclick = async (e) => {
  await busy(e.currentTarget, async () => {
    try {
      const r = await api('/api/nodes/recover-all', { method: 'POST' });
      toast(r.recovered.length ? `Ledger dipulihkan: ${r.recovered.map((x) => `${x.node} (−${x.removed}/+${x.added} blok)`).join(', ')}. Semua node online & jujur.` : 'Semua node sudah online, jujur, dan utuh.', 'good');
    } catch (err) {
      toast(err.message, 'bad');
    }
  });
  renderLabs();
};

$('#resetBtn').onclick = async (e) => {
  if (!confirm('Reset akan menghapus SELURUH ledger, kunci, berkas, dan akun demo, lalu membuat jaringan baru. Lanjutkan?')) return;
  await busy(e.currentTarget, async () => {
    try {
      const r = await api('/api/demo/reset', { method: 'POST' });
      alert(r.message);
      state.me = null;
      state.lastTrace = null;
      applyRoles();
      location.hash = '#verifikasi';
    } catch (err) {
      toast(err.message, 'bad');
    }
  });
};

// ---------- Mulai ----------
(async function init() {
  try {
    state.me = (await api('/api/me')).user;
  } catch {
    state.me = null;
  }
  applyRoles();
  await loadStatus();
  route();
  window.addEventListener('hashchange', route);
  setInterval(() => {
    loadStatus();
    if (state.page === 'jaringan') loadEvents();
  }, 4000);
})();
