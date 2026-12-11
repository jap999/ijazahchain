'use strict';
/**
 * Pembuat PDF ijazah sederhana (A4 lanskap) tanpa library eksternal.
 * Hanya untuk demo: PDF yang dihasilkan bisa diunduh lalu diverifikasi ulang.
 */

// Lebar glyph Helvetica & Helvetica-Bold (AFM standar) untuk karakter ASCII 32..126
const HELV = [278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584];
const HELVB = [278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584];

function ascii(s) {
  return String(s)
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .replace(/[^\x20-\x7e]/g, '?');
}

function width(text, size, bold) {
  const table = bold ? HELVB : HELV;
  let w = 0;
  for (const ch of text) w += table[ch.charCodeAt(0) - 32] || 556;
  return (w / 1000) * size;
}

function esc(s) {
  return s.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function makeIjazahPdf(d) {
  const W = 842;
  const H = 595;
  const ops = [];
  const text = (str, y, size, bold = false, align = 'center', x = W / 2, gray = 0) => {
    const s = ascii(str);
    const w = width(s, size, bold);
    const tx = align === 'center' ? x - w / 2 : align === 'right' ? x - w : x;
    ops.push(`BT ${gray} g /${bold ? 'F2' : 'F1'} ${size} Tf ${tx.toFixed(2)} ${y} Td (${esc(s)}) Tj ET`);
  };

  // bingkai
  ops.push('0.078 0.208 0.18 RG 4 w 24 24 794 547 re S');
  ops.push('0.75 0.6 0.2 RG 1.2 w 34 34 774 527 re S');
  ops.push('0.078 0.208 0.18 rg 34 500 774 61 re f');

  ops.push(`BT 1 g /F2 20 Tf ${(W / 2 - width(ascii(d.institusi.toUpperCase()), 20, true) / 2).toFixed(2)} 532 Td (${esc(ascii(d.institusi.toUpperCase()))}) Tj ET`);
  ops.push(`BT 1 g /F1 10 Tf ${(W / 2 - width('Dokumen akademik terlindungi blockchain - IjazahChain', 10) / 2).toFixed(2)} 513 Td (Dokumen akademik terlindungi blockchain - IjazahChain) Tj ET`);

  text('I J A Z A H', 455, 34, true);
  text(`Nomor: ${d.certId}`, 432, 12, false);
  text('Dengan ini menyatakan bahwa', 395, 13);
  text(d.nama, 360, 28, true);
  text(`NIM ${d.nim}`, 336, 13);
  text(`telah menyelesaikan seluruh persyaratan pendidikan Program ${d.jenjang} pada Program Studi ${d.prodi}`, 304, 13);
  text(`dan dinyatakan LULUS pada tanggal ${d.tanggalLulus}${d.predikat ? ' dengan predikat ' + d.predikat : ''}.`, 284, 13);
  text('Kepadanya diberikan hak dan kewenangan yang melekat pada gelar tersebut.', 264, 13);

  // kolom tanda tangan
  text('Rektor,', 190, 12, false, 'center', 640);
  text('[ditandatangani secara digital]', 150, 10, false, 'center', 640, 0.4);
  text('ECDSA P-256 - Universitas Nusantara Digital', 136, 9, false, 'center', 640, 0.4);
  ops.push('0 G 0.8 w 540 128 m 740 128 l S');

  // panel verifikasi
  ops.push('0.93 0.95 0.92 rg 60 60 400 120 re f');
  ops.push('0.078 0.208 0.18 RG 0.8 w 60 60 400 120 re S');
  text('VERIFIKASI KEASLIAN', 160, 11, true, 'left', 74);
  text('1. Buka aplikasi IjazahChain, menu "Verifikasi".', 140, 9.5, false, 'left', 74);
  text('2. Unggah berkas PDF ini atau masukkan nomor ijazah.', 126, 9.5, false, 'left', 74);
  text('3. Sistem mencocokkan SHA-256 berkas dengan hash on-chain.', 112, 9.5, false, 'left', 74);
  text(`Nomor ijazah : ${d.certId}`, 92, 9.5, true, 'left', 74);
  text('Perubahan 1 bit pun pada berkas ini akan membuatnya TIDAK VALID.', 74, 8.5, false, 'left', 74, 0.35);

  const content = ops.join('\n');
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${W} ${H}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>`,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>',
    `<< /Length ${Buffer.byteLength(content)} >>\nstream\n${content}\nendstream`,
    `<< /Title (${esc(ascii('Ijazah ' + d.certId + ' - ' + d.nama))}) /Producer (IjazahChain) /Subject (${esc(ascii(d.certId))}) >>`,
  ];
  let pdf = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n';
  const offsets = [];
  objects.forEach((obj, i) => {
    offsets.push(Buffer.byteLength(pdf, 'latin1'));
    pdf += `${i + 1} 0 obj\n${obj}\nendobj\n`;
  });
  const xref = Buffer.byteLength(pdf, 'latin1');
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) pdf += String(off).padStart(10, '0') + ' 00000 n \n';
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 7 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(pdf, 'latin1');
}

module.exports = { makeIjazahPdf };
