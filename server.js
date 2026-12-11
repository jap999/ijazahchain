'use strict';
/**
 * IjazahChain — Sistem Penerbitan & Verifikasi Ijazah Digital berbasis Blockchain
 * Jalankan:  node server.js   lalu buka http://localhost:3000
 * Tanpa dependensi eksternal (hanya modul bawaan Node.js >= 18).
 */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { IjazahService, httpError } = require('./src/service');
const attacks = require('./src/attacks');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_BODY = 12 * 1024 * 1024;
const COOKIE = 'ijz_session';

let svc = new IjazahService(DATA_DIR);

// ---------- utilitas HTTP ----------
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

function send(res, status, body, headers = {}) {
  const isBuf = Buffer.isBuffer(body);
  const payload = isBuf ? body : JSON.stringify(body);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': isBuf ? headers['Content-Type'] || 'application/octet-stream' : 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(payload);
}

function parseCookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(httpError(413, 'Permintaan terlalu besar'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {});
      } catch {
        reject(httpError(400, 'Body JSON tidak valid'));
      }
    });
    req.on('error', reject);
  });
}

/** Perlindungan CSRF: permintaan yang mengubah data wajib berasal dari origin yang sama. */
function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return; // klien non-browser (curl, tes)
  const host = req.headers.host;
  if (origin !== `http://${host}` && origin !== `https://${host}`) throw httpError(403, 'Origin tidak diizinkan (perlindungan CSRF)');
}

function currentUser(req) {
  // Cookie HttpOnly (browser) atau header Authorization: Bearer <token> (klien API / curl)
  const auth = req.headers.authorization || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : null;
  return svc.auth.verifyToken(bearer || parseCookies(req)[COOKIE]);
}

function requireRole(user, roles) {
  if (!user) throw httpError(401, 'Silakan login terlebih dahulu');
  if (!roles.includes(user.r)) throw httpError(403, 'Peran Anda tidak berhak melakukan aksi ini');
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8' };

function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : pathname.slice(1);
  const file = path.resolve(PUBLIC_DIR, rel);
  if (!file.startsWith(PUBLIC_DIR + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    return send(res, 404, { error: 'Tidak ditemukan' });
  }
  res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
  fs.createReadStream(file).pipe(res);
}

// ---------- router ----------
const routes = [];
const route = (method, pattern, handler) => {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => (keys.push(k), '([^/]+)')) + '$');
  routes.push({ method, re, keys, handler });
};

route('GET', '/api/status', () => svc.status());
route('GET', '/api/events', () => ({ events: svc.net.events.slice(0, 120), lastTrace: svc.net.lastTrace || null }));
route('GET', '/api/blocks', ({ query }) => svc.blocks(Number(query.get('offset') || 0), Math.min(100, Number(query.get('limit') || 20)), query.get('node')));
route('GET', '/api/blocks/:index', ({ params, query }) => svc.block(Number(params.index), query.get('node')));
route('GET', '/api/tx/:id/proof', ({ params }) => svc.proof(params.id) || Promise.reject(httpError(404, 'Transaksi tidak ditemukan')));
route('GET', '/api/verify', ({ query }) => svc.verify({ docHash: query.get('hash'), certId: query.get('certId') }));

route('POST', '/api/login', async ({ req, body, res }) => {
  const ip = req.socket.remoteAddress || 'unknown';
  const { token, user } = svc.auth.login(body.username, body.password, ip);
  res.setHeader('Set-Cookie', `${COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7200`);
  svc.net.log('AUTH', `Login berhasil: ${user.username} (${user.role})`, 'info');
  return { user };
});
route('POST', '/api/logout', ({ req, res }) => {
  svc.auth.logout(parseCookies(req)[COOKIE]);
  res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
  return { ok: true };
});
route('GET', '/api/me', ({ user }) => ({ user: user ? svc.auth.publicUser(user) : null }));

route('GET', '/api/certs', ({ user }) => (requireRole(user, ['admin', 'auditor']), svc.listCerts()));
route('POST', '/api/certs', ({ user, body }) => (requireRole(user, ['admin']), svc.issue(body, user)));
route('POST', '/api/certs/:id/revoke', ({ user, body, params }) => (requireRole(user, ['admin']), svc.revoke(params.id, body.alasan, user)));
route('GET', '/api/certs/:id/private', ({ user, params }) => svc.readPrivate(params.id, user));
route('GET', '/api/certs/:id/document', ({ user, params, res }) => {
  const doc = svc.getDocument(params.id, user);
  send(res, 200, doc.pdf, {
    'Content-Type': 'application/pdf',
    'Content-Disposition': `attachment; filename="Ijazah-${doc.cert.certId}.pdf"`,
    'X-Audit-Tx': doc.audit.txId,
    'X-Storage-Peer': doc.storage.from,
    'X-Storage-Healed': doc.storage.healed.join(',') || '-',
  });
  return undefined;
});
route('GET', '/api/audit', ({ user }) => (requireRole(user, ['admin', 'auditor']), svc.auditLog()));

// kontrol jaringan (simulasi infrastruktur) — khusus admin
route('POST', '/api/nodes/recover-all', ({ user }) => (requireRole(user, ['admin']), svc.net.recoverAll()));
route('POST', '/api/nodes/:id/online', ({ user, params, body }) => (requireRole(user, ['admin']), svc.net.setOnline(params.id, body.online)));
route('POST', '/api/nodes/:id/byzantine', ({ user, params, body }) => (requireRole(user, ['admin']), svc.net.setByzantine(params.id, body.byzantine)));
route('POST', '/api/nodes/:id/recover', ({ user, params }) => (requireRole(user, ['admin']), svc.net.recover(params.id)));
route('POST', '/api/integrity', ({ user }) => (requireRole(user, ['admin', 'auditor']), svc.net.checkIntegrity()));

// lab serangan — khusus admin
route('POST', '/api/attack/tamper', ({ user, body }) => (requireRole(user, ['admin']), attacks.tamperRecord(svc, body)));
route('POST', '/api/attack/rewrite', ({ user, body }) => (requireRole(user, ['admin']), attacks.rewriteChain(svc, body)));
route('POST', '/api/attack/delete-block', ({ user, body }) => (requireRole(user, ['admin']), attacks.deleteBlock(svc, body)));
route('POST', '/api/attack/forged-tx', ({ user }) => (requireRole(user, ['admin']), attacks.forgedTransactions(svc)));
route('POST', '/api/attack/offchain', ({ user, body }) => (requireRole(user, ['admin']), attacks.tamperOffchain(svc, body)));
route('POST', '/api/attack/forge-document', ({ user, body }) => (requireRole(user, ['admin']), attacks.forgeDocument(svc, body)));

route('POST', '/api/demo/seed', ({ user }) => {
  requireRole(user, ['admin']);
  const samples = [
    { nim: 'H1D021001', nama: 'Ahmad Fauzi Ramadhan', prodi: 'Informatika', jenjang: 'S1', tanggalLulus: '2025-08-23', predikat: 'Sangat Memuaskan', nik: '3302011203030001', tempatLahir: 'Purwokerto', tanggalLahir: '2003-03-12', ipk: '3.45', email: 'ahmad.fauzi@contoh.ac.id' },
    { nim: 'H1D021045', nama: 'Siti Nur Rahmawati', prodi: 'Informatika', jenjang: 'S1', tanggalLulus: '2025-08-23', predikat: 'Dengan Pujian', nik: '3302015507030002', tempatLahir: 'Banyumas', tanggalLahir: '2003-07-15', ipk: '3.87', email: 'siti.rahma@contoh.ac.id' },
    { nim: 'H1A020077', nama: 'Budi Santoso', prodi: 'Teknik Elektro', jenjang: 'S1', tanggalLulus: '2025-02-15', predikat: 'Memuaskan', nik: '3301020909020003', tempatLahir: 'Cilacap', tanggalLahir: '2002-09-09', ipk: '3.02', email: 'budi.santoso@contoh.ac.id' },
  ];
  const ref = svc.net.referenceNode();
  const existing = new Set(Object.values(ref.state.certs).map((c) => c.nim));
  const created = [];
  for (const s of samples) if (!existing.has(s.nim)) created.push(svc.issue(s, user).cert.certId);
  return { created };
});

route('POST', '/api/demo/reset', ({ user }) => {
  requireRole(user, ['admin']);
  for (const sub of ['nodes', 'ipfs', 'private']) fs.rmSync(path.join(DATA_DIR, sub), { recursive: true, force: true });
  for (const f of ['network.json', 'users.json', 'akun-demo.txt']) fs.rmSync(path.join(DATA_DIR, f), { force: true });
  fs.rmSync(path.join(DATA_DIR, 'keys'), { recursive: true, force: true });
  svc = new IjazahService(DATA_DIR);
  printAccounts();
  return { ok: true, message: 'Jaringan direset. Akun & kata sandi baru dibuat: lihat data/akun-demo.txt atau terminal.' };
});

// ---------- server ----------
async function handle(req, res) {
  let url;
  let pathname;
  try {
    url = new URL(req.url, 'http://localhost');
    pathname = decodeURIComponent(url.pathname);
  } catch {
    return send(res, 400, { error: 'URL tidak valid' });
  }
  if (!pathname.startsWith('/api/')) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Metode tidak diizinkan' });
    return serveStatic(req, res, pathname);
  }
  const r = routes.find((x) => x.method === req.method && x.re.test(pathname));
  if (!r) return send(res, 404, { error: 'Endpoint tidak ditemukan' });
  try {
    if (req.method !== 'GET') checkOrigin(req);
    const m = pathname.match(r.re);
    const params = Object.fromEntries(r.keys.map((k, i) => [k, m[i + 1]]));
    const body = req.method === 'POST' ? await readBody(req) : {};
    const user = currentUser(req);
    const out = await r.handler({ req, res, params, query: url.searchParams, body, user });
    if (out !== undefined && !res.headersSent) send(res, 200, out);
  } catch (e) {
    const status = e.status || 500;
    if (status === 500) console.error(e);
    if (!res.headersSent) send(res, status, { error: status === 500 ? 'Kesalahan internal server' : e.message, trace: e.trace });
  }
}

function printAccounts() {
  if (svc.auth.created) {
    console.log('\n  Akun demo dibuat (juga disimpan di data/akun-demo.txt):');
    for (const a of svc.auth.created) console.log(`    ${a.username.padEnd(8)} ${a.password}   (${a.role})`);
  }
}

if (require.main === module) {
  http.createServer((req, res) => {
    handle(req, res).catch((e) => {
      console.error(e);
      if (!res.headersSent) send(res, 500, { error: 'Kesalahan internal server' });
    });
  }).listen(PORT, HOST, () => {
    console.log('\n  IjazahChain berjalan di  http://' + (HOST === '0.0.0.0' ? 'localhost' : HOST) + ':' + PORT);
    console.log('  Data ledger            : ' + DATA_DIR);
    console.log('  Validator              : ' + svc.net.nodes.map((n) => `${n.id}(${n.healthy ? 'utuh' : 'RUSAK'})`).join(', '));
    printAccounts();
    if (!svc.auth.created) console.log('  Akun demo              : lihat data/akun-demo.txt');
    console.log('');
  });
}

module.exports = { handle, getService: () => svc };
