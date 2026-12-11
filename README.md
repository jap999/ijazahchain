# IjazahChain

Sistem penerbitan dan verifikasi **ijazah digital** yang diamankan dengan **blockchain permissioned**.
Proyek mata kuliah Keamanan Informasi (IF21503).

Ijazah diterbitkan oleh institusi dan dicatat di ledger yang disalin ke **4 node validator** milik organisasi berbeda.
Blok baru hanya sah bila disepakati lewat **konsensus BFT** (minimal 3 dari 4 node).
Siapa pun dapat membuktikan keaslian berkas PDF ijazah dalam hitungan detik. Pemalsuan, manipulasi database, dan penghapusan jejak akan langsung terdeteksi.

> Tanpa dependensi eksternal: hanya Node.js ≥ 18 (modul bawaan `node:crypto`, `node:http`, `node:test`).

---

## Menjalankan

**Windows:** klik dua kali `start.bat`. Browser akan terbuka otomatis di <http://localhost:3000>.

**Terminal (semua OS):**

```bash
npm start          # atau: node server.js
npm test           # menjalankan 15 pengujian otomatis
```

Saat pertama kali dijalankan, sistem otomatis:

1. membuat pasangan kunci ECDSA P-256 untuk 4 validator dan 2 identitas (penerbit, auditor),
2. membuat blok genesis berisi konfigurasi jaringan (daftar validator dan MSP),
3. membuat kunci master AES-256 dan kunci sesi,
4. membuat **akun demo dengan kata sandi acak**. Kata sandinya ditampilkan di terminal dan disimpan di `data/akun-demo.txt`.

| Akun      | Peran                           | Hak                                                                 |
|-----------|---------------------------------|---------------------------------------------------------------------|
| `admin`   | Bagian akademik (penerbit)      | Menerbitkan/mencabut ijazah, membuka data pribadi, lab serangan, kontrol node |
| `auditor` | Auditor independen              | Membaca daftar ijazah, data pribadi, dan log audit; memeriksa integritas |
| (publik)  | Siapa saja tanpa login          | Verifikasi ijazah, explorer blok, status jaringan                   |

Variabel lingkungan opsional: `PORT` (bawaan 3000), `HOST` (bawaan 127.0.0.1), `DATA_DIR`, `ADMIN_PASSWORD`, `AUDITOR_PASSWORD`.

---

## Skenario demo (±10 menit)

1. **Masuk** sebagai `admin`. Buka **Lab serangan**, lalu tekan **Isi data contoh** (3 ijazah diterbitkan).
2. **Terbitkan** satu ijazah baru, lalu unduh PDF-nya. Perhatikan jejak konsensus: *pre-prepare → prepare → commit*.
3. Buka **Verifikasi** (bisa dari jendela penyamaran, tanpa login), lalu unggah PDF tadi. Hasilnya stempel **Asli**, 4/4 node sepakat, dan Merkle proof terverifikasi di browser.
4. Di **Lab serangan**, jalankan **Palsukan berkas PDF ijazah**, unduh PDF palsunya, lalu verifikasi. Hasilnya **Dimodifikasi**.
5. Jalankan **Ubah data langsung di database satu node**. Node korban terdeteksi rusak dan jawabannya kalah suara. Buka **Explorer**, pilih ledger node tersebut, dan rantainya tampak putus (merah).
6. Jalankan **Tulis ulang rantai & hitung ulang semua hash**. Hash memang konsisten lagi, tetapi tanda tangan dan sertifikat commit tidak bisa dipalsukan.
7. Tekan **Pulihkan semua node**. Ledger rusak dipotong lalu disalin ulang dari peer sehat.
8. Jalankan **Node dikuasai penyerang** dan **Node mati (crash)**: lihat *view-change*, toleransi 1 node, dan penolakan bila 2 node mati.
9. Di **Ijazah**, buka **Data pribadi** salah satu lulusan, lalu lihat **Log audit**: akses tersebut tercatat permanen sebagai transaksi.

Anda juga bisa menyerang secara manual: buka `data/nodes/node-2/ledger.json` dengan Notepad, ubah satu huruf nama, simpan, lalu tekan **Periksa integritas semua ledger** di halaman Jaringan.

---

## Arsitektur

```
                    ┌──────────────── Browser ────────────────┐
                    │ SHA-256 berkas dihitung lokal (WebCrypto)│
                    │ Merkle proof diverifikasi lokal          │
                    └───────────────┬──────────────────────────┘
                                    │ HTTP (JSON) + cookie HttpOnly
┌───────────────────────────────────▼───────────────────────────────────┐
│ server.js   API, RBAC, CSRF check, security headers, rate limit       │
│ service.js  alur penerbitan / verifikasi / audit                      │
├──────────────── ON-CHAIN ───────────────┬─────────── OFF-CHAIN ───────┤
│ network.js  konsensus BFT (n=4, f=1)    │ storage.js                  │
│   node-1  node-2  node-3  node-4        │  ContentStore (IPFS-like)   │
│   ledger  ledger  ledger  ledger        │   ipfs/peer-1, peer-2       │
│   (JSON per node, divalidasi mandiri)   │   PDF terenkripsi AES-GCM,  │
│ contract.js smart contract ijazah       │   alamat = CID (hash isi)   │
│ block.js    struktur & validasi blok    │  PrivateStore (≈ Fabric PDC)│
│ merkle.js   Merkle tree + proof         │   NIK, TTL, IPK, email      │
│ crypto.js   SHA-256, ECDSA, AES, scrypt │   dienkripsi kunci master   │
└─────────────────────────────────────────┴─────────────────────────────┘
```

**Isi blok:**
`header {index, timestamp, prevHash, merkleRoot, txCount, proposer, view}`,
`hash = SHA-256(header)`, `proposerSig`, `commitCert[≥3 tanda tangan validator]`, dan `transactions[]`.

**Isi transaksi:**
`{type, payload, creator, timestamp, nonce}`, `id = SHA-256(isi)`, dan `signature = ECDSA(kunci creator, id)`.

---

## Mekanisme keamanan

| Ancaman | Mekanisme | Dibuktikan oleh |
|---|---|---|
| PDF ijazah dipalsukan/diedit | SHA-256 berkas dijangkarkan on-chain; verifikasi menghitung ulang hash di browser | Lab: *Palsukan berkas PDF* |
| Orang dalam mengubah data di 1 server | Hash chain + Merkle root + tanda tangan; kueri butuh kesepakatan ≥ f+1 node | Lab: *Ubah data langsung* |
| Penyerang menghitung ulang semua hash | Tanda tangan ECDSA penerbit + sertifikat commit dari ≥3 validator | Lab: *Tulis ulang rantai* |
| Menghapus jejak / log audit | `prevHash` blok berikutnya putus; salinan di node lain utuh | Lab: *Hapus blok* |
| Transaksi palsu, MITM, replay | Verifikasi id = hash isi, tanda tangan dari MSP genesis, aturan smart contract | Lab: *Kirim transaksi palsu* |
| Node validator dikuasai penyerang | Konsensus BFT: setiap node memvalidasi sendiri; view-change | Lab: *Node dikuasai penyerang* |
| Node mati (availability) | Kuorum 3/4; node yang kembali melakukan *catch-up* dengan verifikasi penuh | Lab: *Node mati* |
| Berkas off-chain dirusak | Alamat konten (CID) + replika, self-healing; AES-GCM auth tag | Lab: *Rusak berkas off-chain* |
| Kebocoran data pribadi | AES-256-GCM (envelope encryption), on-chain hanya hash bergaram | Tes 6 |
| Akses tanpa hak | RBAC, token sesi HMAC-SHA256, cookie HttpOnly + SameSite=Strict | Lab: *Akses tanpa login* |
| Penyalahgunaan akses oleh admin | Setiap baca data pribadi/unduh dokumen wajib tercatat on-chain dulu (*fail-secure*) | Halaman Log audit |
| Brute force, CSRF, XSS, clickjacking | Rate limit login, cek `Origin`, escape output + CSP ketat, `X-Frame-Options: DENY` | `server.js` |

---

## Hubungan dengan contoh Hyperledger Fabric di perkuliahan

| Hyperledger Fabric (video) | IjazahChain |
|---|---|
| Organisasi orgA/orgB/orgC, MSP & Fabric CA | 4 validator + 2 identitas; kunci publik terdaftar di blok genesis |
| 3 orderer orgC (Raft hanya tahan node mati) | BFT ala PBFT (4 node, toleransi 1 node mati **atau curang**) |
| Chaincode `medrec` | `src/contract.js` (ISSUE, REVOKE, AUDIT) |
| Private Data Collection | `PrivateStore` (data pribadi terenkripsi; hash on-chain) |
| IPFS privat + enkripsi AES-256-GCM | `ContentStore` 2 peer, CIDv1 (`bafkrei…`), AES-256-GCM |
| Soal 2: gossip catch-up | `syncLagging()` / `syncFrom()` saat node kembali online |
| Soal 3: failover peer | Leader mati, lalu view-change; 1 node mati tetap jalan |
| Soal 4: penolakan PDC, verifikasi auditor | RBAC data pribadi, log audit on-chain, peran auditor |
| Hyperledger Explorer | Halaman Explorer & Jaringan |

---

## Struktur folder

```
server.js            server HTTP + REST API + keamanan web
src/crypto.js        SHA-256, ECDSA P-256, AES-256-GCM, scrypt, HMAC, CID
src/merkle.js        Merkle tree dan Merkle proof
src/block.js         struktur transaksi/blok dan validasi penuh
src/contract.js      smart contract ijazah (world state dari replay ledger)
src/node.js          ValidatorNode: ledger per node, prepare/commit, sync, recovery
src/network.js       bootstrap genesis, konsensus BFT, kueri mayoritas
src/storage.js       penyimpanan off-chain (IPFS-like) dan data privat
src/auth.js          akun, scrypt, token sesi HMAC, rate limit
src/service.js       logika aplikasi (terbit, cabut, verifikasi, audit)
src/attacks.js       skenario lab serangan
src/pdf.js           pembuat PDF ijazah tanpa library
public/              antarmuka web (HTML/CSS/JS murni, font lokal OFL)
test/                15 pengujian otomatis (node:test)
data/                dibuat saat runtime: ledger tiap node, kunci, berkas
docs/LAPORAN.md      laporan teknis proyek
```

## API ringkas

| Metode & path | Akses | Fungsi |
|---|---|---|
| `GET /api/verify?hash=&certId=` | publik | Verifikasi (kesepakatan mayoritas + Merkle proof) |
| `GET /api/status`, `/api/blocks`, `/api/blocks/:i` | publik | Status jaringan & explorer |
| `POST /api/login`, `/api/logout` | publik | Sesi (cookie HttpOnly) |
| `POST /api/certs` | admin | Terbitkan ijazah |
| `POST /api/certs/:id/revoke` | admin | Cabut ijazah |
| `GET /api/certs/:id/private`, `/document` | admin, auditor | Data pribadi / PDF (tercatat di log audit) |
| `POST /api/integrity` | admin, auditor | Muat ulang & audit semua ledger |
| `POST /api/nodes/:id/{online,byzantine,recover}` | admin | Simulasi infrastruktur |
| `POST /api/attack/*` | admin | Lab serangan |

## Batasan (jujur)

- Keempat node berjalan dalam **satu proses** (jaringan disimulasikan lewat pemanggilan fungsi), tetapi masing-masing punya kunci dan berkas ledger sendiri serta memvalidasi secara independen. Di produksi, tiap node adalah server milik organisasi berbeda yang berkomunikasi lewat TLS.
- Kunci privat semua pihak disimpan di `data/keys/` demi kemudahan demo. Di dunia nyata, kunci disimpan di HSM atau wallet masing-masing organisasi.
- HTTP polos untuk localhost. Untuk jaringan, gunakan HTTPS (reverse proxy) agar cookie dapat diberi atribut `Secure`.
