# Laporan Proyek: IjazahChain

**Sistem Penerbitan & Verifikasi Ijazah Digital yang Diamankan Blockchain**

Mata kuliah: Keamanan Informasi (IF21503)
Nama / NIM: _______________________

---

## 1. Latar belakang

Pemalsuan ijazah terjadi karena data akademik biasanya tersimpan di basis data terpusat. Integritasnya bergantung pada kredensial segelintir administrator. Jika kredensial dicuri, atau ada orang dalam yang berniat buruk, data dapat diubah atau dihapus tanpa bukti. Ini adalah *single point of failure* pada aspek **Integrity** dalam segitiga CIA.

Blockchain mengganti model "percaya pada satu admin" menjadi "percaya pada matematika dan mayoritas". Data dikunci dengan rantai hash dan tanda tangan digital. Salinannya disimpan oleh beberapa organisasi, dan perubahan baru sah bila disepakati lewat konsensus.

## 2. Tujuan

1. Menerbitkan ijazah sehingga keasliannya dapat diverifikasi siapa saja dalam hitungan detik, tanpa menghubungi kampus.
2. Membuat setiap manipulasi data (di dokumen, database, maupun ledger) terdeteksi.
3. Menjaga kerahasiaan data pribadi lulusan walaupun ledger dibagikan ke banyak organisasi.
4. Menjaga sistem tetap berjalan walaupun satu node mati atau dikuasai penyerang.

## 3. Metode blockchain yang dipilih

### 3.1 Jenis: permissioned (konsorsium)

Penerbit ijazah adalah institusi yang jelas identitasnya. Karena itu, blockchain publik dengan PoW/PoS tidak diperlukan. Jaringan terdiri dari 4 organisasi:

| Node | Organisasi | Peran |
|---|---|---|
| node-1 | Universitas Nusantara Digital | penerbit |
| node-2 | Regulator Pendidikan Tinggi | pengawas |
| node-3 | Asosiasi HRD / Pemberi Kerja | pengguna verifikasi |
| node-4 | Auditor Independen | audit |

Identitas setiap peserta (kunci publik ECDSA) ditetapkan di **blok genesis**, mirip MSP pada Hyperledger Fabric.

### 3.2 Konsensus: BFT gaya PBFT dengan leader bergilir

PoW boros energi dan PoS membutuhkan aset taruhan; keduanya tidak relevan untuk konsorsium. Raft, konsensus orderer yang umum dipakai pada Fabric, hanya tahan terhadap node yang *mati*, bukan node yang *curang*. Proyek ini memakai **Byzantine Fault Tolerance**:

- n = 4 validator, sehingga mampu menoleransi f = ⌊(n−1)/3⌋ = **1 node rusak atau jahat**.
- Kuorum commit = 2f + 1 = **3 suara**.
- Leader untuk blok ke-h pada view v adalah `validator[(h + v) mod n]`.

Alur satu blok:

1. **Pre-prepare**: leader menyusun blok (hash, Merkle root) lalu menandatanganinya.
2. **Prepare**: setiap validator memvalidasi blok secara **mandiri**, yaitu memeriksa prevHash, hash header, Merkle root, tanda tangan leader, tanda tangan setiap transaksi, dan aturan smart contract. Jika semuanya sah, validator menandatangani `COMMIT:<hash>`.
3. **Commit**: ≥3 tanda tangan dikumpulkan menjadi **sertifikat commit** yang disimpan di dalam blok. Setiap node lalu menambahkan blok ke ledger miliknya.
4. **View-change**: jika leader offline, ledger-nya rusak, atau usulannya ditolak sehingga kuorum tidak tercapai, giliran berpindah ke leader berikutnya.

Karena setiap blok membawa sertifikat commit, node yang tertinggal dapat menyalin blok dari **satu** peer saja dan tetap aman. Setiap blok diverifikasi ulang sebelum diterima.

### 3.3 Smart contract

`src/contract.js` berperan seperti chaincode. Kontrak ini dijalankan oleh setiap node saat validasi:

- `ISSUE`: hanya identitas berperan *issuer*; nomor ijazah dan hash dokumen tidak boleh duplikat; format semua field diperiksa.
- `REVOKE`: hanya penerbit asli yang boleh mencabut, dan hanya bila statusnya masih `VALID`. Riwayat penerbitan tidak dihapus.
- `AUDIT`: jejak akses data pribadi dan dokumen.

World state tidak disimpan terpisah. State dibangun ulang dari ledger (*replay*), sehingga selalu konsisten dengan rantai yang tervalidasi.

## 4. Desain kriptografi

| Primitif | Kegunaan |
|---|---|
| SHA-256 | Hash dokumen, id transaksi, hash header blok, Merkle tree, CID |
| ECDSA P-256 | Tanda tangan transaksi (penerbit/auditor), tanda tangan leader, suara konsensus |
| Merkle tree (dengan *domain separation* `leaf:`/`node:`) | Membuktikan transaksi ada di blok tanpa mengunduh seluruh blok |
| AES-256-GCM | Enkripsi PDF (DEK acak per dokumen) dan data pribadi (kunci master), sekaligus deteksi perubahan via auth tag |
| Envelope encryption | DEK dibungkus kunci master (KEK), sehingga rotasi kunci tidak perlu mengenkripsi ulang semua berkas |
| Hash bergaram (salt 128-bit) | `privateHash` on-chain tidak bisa ditebak dari data berentropi rendah seperti tanggal lahir |
| scrypt (N=16384) | Hash kata sandi pengguna |
| HMAC-SHA256 | Token sesi yang tidak bisa dipalsukan |

## 5. Arsitektur on-chain / off-chain

Sesuai prinsip *hybrid architecture*, blockchain hanya menyimpan **jangkar integritas**:

- **On-chain**: data yang memang tercetak di ijazah (nomor, nama, NIM, prodi, jenjang, tanggal lulus, predikat), `docHash`, `cid`, dan `privateHash`.
- **Off-chain, terenkripsi**:
  - PDF ijazah di *ContentStore* bergaya IPFS. Alamatnya CIDv1 = hash isi, dan berkas direplikasi di 2 peer.
  - Data pribadi (NIK, tempat/tanggal lahir, IPK, email) di *PrivateStore*, setara Private Data Collection Fabric.

**Alur penerbitan:**
PDF → SHA-256 → enkripsi AES-256-GCM (DEK) → simpan di CID → data pribadi dienkripsi dan di-hash → transaksi ISSUE ditandatangani penerbit → konsensus BFT → blok baru di 4 ledger.

**Alur verifikasi publik:**
browser menghitung SHA-256 berkas (berkas tidak diunggah) → server bertanya ke semua node → jawaban dipercaya bila ≥ f+1 node identik → browser memverifikasi Merkle proof secara mandiri.

## 6. Analisis keamanan

| Aspek CIA | Ancaman | Kontrol | Hasil uji |
|---|---|---|---|
| Integrity | Edit PDF ijazah | Hash dokumen on-chain | Terdeteksi: verdict `DIMODIFIKASI` / `TIDAK_TERDAFTAR` |
| Integrity | Edit ledger 1 node | Hash transaksi ≠ isi; kueri mayoritas | Node korban ditandai rusak, jawabannya kalah 3:1 |
| Integrity | Rekalkulasi semua hash | Tanda tangan penerbit & sertifikat commit | Terdeteksi: "tanda tangan tidak valid" |
| Integrity | Hapus blok (log audit) | prevHash berantai | Terdeteksi: "previousHash tidak cocok (rantai putus)" |
| Integrity | Transaksi palsu, MITM, replay | id = hash isi, tanda tangan MSP, aturan kontrak | 4/4 ditolak |
| Integrity | Validator curang (Byzantine) | Validasi mandiri + kuorum 3/4 | Usulan ditolak, view-change, blok sah tetap masuk |
| Integrity | Berkas off-chain dirusak | CID + replika + GCM | Terdeteksi & dipulihkan dari peer-2 |
| Confidentiality | Kebocoran data pribadi | AES-256-GCM; on-chain hanya hash bergaram | NIK tidak tersimpan polos (tes 6) |
| Confidentiality | Akses tanpa hak | RBAC, sesi HMAC, cookie HttpOnly/SameSite | HTTP 401 untuk tanpa sesi & token palsu |
| Availability | 1 node mati | Kuorum 3/4 | Transaksi tetap tercatat; node menyusul saat kembali |
| Availability | 2 node mati | Safety > liveness | Transaksi ditolak (tidak ada fork) |
| Akuntabilitas | Admin menyalahgunakan akses | Log audit on-chain, *fail-secure* | Setiap akses tercatat; jika tidak bisa dicatat, akses ditolak |

Kontrol aplikasi web lainnya: Content-Security-Policy ketat (tanpa skrip inline), escape seluruh output (anti-XSS), pemeriksaan header `Origin` (anti-CSRF), `X-Frame-Options: DENY`, batas ukuran body, rate limit login (5 kali gagal per 5 menit), pesan login yang tidak membocorkan username, dan perlindungan *path traversal* pada berkas statis.

## 7. Pengujian

Pengujian otomatis dijalankan dengan `npm test` (15 tes, semuanya lulus):

1. Kriptografi: SHA-256 (vektor uji "abc"), *avalanche effect*, AES-256-GCM, ECDSA
2. Merkle proof valid dan menolak transaksi asing
3. Alur normal: terbit, lalu tercatat di 4 node, lalu verifikasi VALID
4. Dokumen diubah 1 byte, hasilnya DIMODIFIKASI / TIDAK_TERDAFTAR
5. Duplikasi ditolak; pencabutan bekerja
6. Data pribadi terenkripsi, akses tercatat on-chain, publik ditolak
7. Manipulasi ledger 1 node terdeteksi dan kalah suara
8. Rekalkulasi semua hash tetap terdeteksi
9. Penghapusan blok memutus rantai
10. Transaksi palsu, MITM, replay, dan pelampauan wewenang ditolak
11. Leader Byzantine ditolak, view-change, blok sah masuk
12. 1 node mati tetap jalan; 2 node mati ditolak; node yang kembali menyusul
13. Berkas off-chain rusak terdeteksi via CID dan dipulihkan
14. Ledger dimuat ulang dari disk tetap utuh
15. Pemulihan menyeluruh setelah 3 node diserang

Selain itu, setiap skenario dapat diperagakan langsung dari menu **Lab serangan** pada antarmuka web.

## 8. Perbandingan dengan contoh Hyperledger Fabric

Video perkuliahan membangun Fabric 3.1 di 3 VM. Isinya: orgA/orgB sebagai peer dengan CouchDB, orgC sebagai 3 orderer, channel `medicalchannel`, chaincode Node.js `medrec`, Private Data Collection, IPFS privat dengan *swarm key* untuk berkas terenkripsi AES-256-GCM, serta Explorer dan Grafana. Soal latihannya menguji alur normal, *gossip catch-up*, *failover*, dan penolakan PDC.

IjazahChain menerapkan konsep yang sama dengan implementasi sendiri. Alasannya:

- **Konsensus tahan penyerang**: dengan BFT, node yang curang pun dapat ditoleransi, bukan hanya node yang mati seperti pada Raft.
- **Mudah dijalankan & diperiksa**: tanpa Docker atau VM; cukup Node.js. Setiap baris logika keamanan dapat dibaca dan diuji.
- **Pemetaan konsep tetap jelas**: MSP diwakili blok genesis, chaincode oleh `contract.js`, PDC oleh `PrivateStore`, IPFS oleh `ContentStore`, gossip oleh `syncFrom`, dan Explorer oleh halaman Explorer/Jaringan.

## 9. Keterbatasan dan pengembangan

- Keempat node berjalan dalam satu proses. Langkah berikutnya: memisahkan node menjadi proses atau server berbeda yang berkomunikasi lewat HTTPS/mTLS.
- Kunci privat disimpan sebagai berkas. Di produksi, kunci sebaiknya disimpan di HSM atau wallet, ditambah rotasi kunci.
- Smart contract yang sama dapat diport menjadi chaincode Fabric agar berjalan di jaringan Fabric dari perkuliahan.
- QR code pada PDF yang menautkan langsung ke halaman verifikasi.

## 10. Kesimpulan

IjazahChain menunjukkan bahwa blockchain permissioned dengan konsensus BFT dapat memindahkan kepercayaan dari administrator tunggal ke bukti kriptografis yang dapat diverifikasi siapa saja. Semua skenario manipulasi yang diuji berhasil terdeteksi atau ditolak, yaitu:

- dokumen yang diubah
- database yang diubah
- penulisan ulang seluruh hash
- penghapusan blok
- transaksi palsu
- validator curang
- berkas off-chain yang dirusak

Kerahasiaan data pribadi tetap terjaga melalui enkripsi AES-256-GCM, dan ketersediaan tetap terjamin saat satu node gagal.
