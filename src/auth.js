'use strict';
/**
 * Autentikasi & otorisasi (RBAC) aplikasi.
 *  - Kata sandi di-hash dengan scrypt + salt unik (tidak pernah disimpan polos)
 *  - Token sesi = payload + HMAC-SHA256 (tidak bisa dipalsukan tanpa kunci server)
 *  - Cookie HttpOnly + SameSite=Strict (menahan pencurian via XSS & serangan CSRF)
 *  - Pembatasan percobaan login (anti brute force)
 *
 * Peran:
 *   admin   -> staf akademik institusi penerbit (identitas blockchain: univ-nusantara)
 *   auditor -> auditor independen (identitas blockchain: auditor-independen)
 *   publik  -> tanpa login, hanya bisa memverifikasi
 */
const fs = require('node:fs');
const path = require('node:path');
const C = require('./crypto');

const SESSION_TTL_MS = 2 * 60 * 60 * 1000;
const MAX_FAILS = 5;
const FAIL_WINDOW_MS = 5 * 60 * 1000;

class Auth {
  constructor(dataDir, sessionKey) {
    this.file = path.join(dataDir, 'users.json');
    this.dataDir = dataDir;
    this.secret = sessionKey;
    this.revoked = new Set();
    this.fails = new Map();
    this.created = null;
    if (!fs.existsSync(this.file)) this.created = this.bootstrap();
    this.users = JSON.parse(fs.readFileSync(this.file, 'utf8')).users;
  }

  bootstrap() {
    const gen = () => C.randomId('', 6).replace(/(.{4})/g, '$1-').replace(/-$/, '');
    const accounts = [
      { username: 'admin', role: 'admin', identity: 'univ-nusantara', name: 'Bagian Akademik', password: process.env.ADMIN_PASSWORD || gen() },
      { username: 'auditor', role: 'auditor', identity: 'auditor-independen', name: 'Auditor Independen', password: process.env.AUDITOR_PASSWORD || gen() },
    ];
    const users = accounts.map(({ password, ...u }) => ({ ...u, ...C.hashPassword(password) }));
    fs.writeFileSync(this.file, JSON.stringify({ users }, null, 1), { mode: 0o600 });
    const note = [
      'AKUN DEMO IjazahChain (dibuat otomatis saat pertama kali dijalankan)',
      'Simpan berkas ini baik-baik. Di sistem nyata, berkas ini tidak boleh ada.',
      '',
      ...accounts.map((a) => `${a.username.padEnd(8)} : ${a.password}   (peran: ${a.role})`),
      '',
    ].join('\n');
    fs.writeFileSync(path.join(this.dataDir, 'akun-demo.txt'), note, { mode: 0o600 });
    return accounts.map((a) => ({ username: a.username, password: a.password, role: a.role }));
  }

  tooManyFails(ip) {
    const now = Date.now();
    const list = (this.fails.get(ip) || []).filter((t) => now - t < FAIL_WINDOW_MS);
    this.fails.set(ip, list);
    return list.length >= MAX_FAILS;
  }

  login(username, password, ip) {
    if (this.tooManyFails(ip)) {
      throw Object.assign(new Error('Terlalu banyak percobaan gagal. Coba lagi 5 menit lagi.'), { status: 429 });
    }
    const user = this.users.find((u) => u.username === String(username || ''));
    // tetap menjalankan scrypt walau user tidak ada, supaya waktu respons tidak membocorkan username
    const ok = user
      ? C.checkPassword(String(password || ''), user.salt, user.hash)
      : (C.checkPassword(String(password || ''), 'x', '00'.repeat(64)), false);
    if (!ok) {
      this.fails.get(ip).push(Date.now());
      throw Object.assign(new Error('Username atau kata sandi salah'), { status: 401 });
    }
    this.fails.delete(ip);
    const payload = { u: user.username, r: user.role, i: user.identity, n: user.name, exp: Date.now() + SESSION_TTL_MS, j: C.randomId('', 8) };
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return { token: body + '.' + C.hmac(this.secret, body), user: this.publicUser(payload) };
  }

  verifyToken(token) {
    if (!token || typeof token !== 'string' || !token.includes('.')) return null;
    const [body, mac] = token.split('.');
    if (!C.safeEqual(mac, C.hmac(this.secret, body))) return null;
    let payload;
    try {
      payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    } catch {
      return null;
    }
    if (payload.exp < Date.now() || this.revoked.has(payload.j)) return null;
    return payload;
  }

  logout(token) {
    const p = this.verifyToken(token);
    if (p) this.revoked.add(p.j);
  }

  publicUser(p) {
    return { username: p.u, role: p.r, identity: p.i, name: p.n, expiresAt: p.exp };
  }
}

module.exports = { Auth, SESSION_TTL_MS };
