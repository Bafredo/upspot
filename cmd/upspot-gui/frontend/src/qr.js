// Lightweight pure-JS QR Code SVG generator (Versions 1-6, Byte Mode, ECC-L).
// Produces scannable Wi-Fi QR codes (WIFI:T:WPA;S:<ssid>;P:<pass>;H:<hidden>;;) with zero deps.

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsPoly(ecCount) {
  let poly = [1];
  for (let i = 0; i < ecCount; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsEncode(data, ecCount) {
  const gen = rsPoly(ecCount);
  const res = new Uint8Array(data.length + ecCount);
  res.set(data);
  for (let i = 0; i < data.length; i++) {
    const coef = res[i];
    if (coef !== 0) {
      for (let j = 0; j < gen.length; j++) {
        res[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return res.slice(data.length);
}

// Versions 1-6 ECC Level L specs: { size, blocks: [dataCap...], ecPerBlock, align }
const VERSIONS = [
  { ver: 1, size: 21, maxBytes: 17, blocks: [19], ec: 7, align: [] },
  { ver: 2, size: 25, maxBytes: 32, blocks: [34], ec: 10, align: [6, 18] },
  { ver: 3, size: 29, maxBytes: 53, blocks: [55], ec: 15, align: [6, 22] },
  { ver: 4, size: 33, maxBytes: 78, blocks: [80], ec: 20, align: [6, 26] },
  { ver: 5, size: 37, maxBytes: 106, blocks: [108], ec: 26, align: [6, 30] },
  { ver: 6, size: 41, maxBytes: 134, blocks: [68, 68], ec: 18, align: [6, 34] },
];

function encodeBytes(text) {
  const bytes = new TextEncoder().encode(text);
  const spec = VERSIONS.find(v => bytes.length <= v.maxBytes);
  if (!spec) return null;

  const totalData = spec.blocks.reduce((a, b) => a + b, 0);
  const bits = [];
  const pushBits = (val, n) => {
    for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };

  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, 8);
  for (const b of bytes) pushBits(b, 8);

  const maxBits = totalData * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    codewords.push(v);
  }
  const padBytes = [0xec, 0x11];
  for (let i = 0; codewords.length < totalData; i++) {
    codewords.push(padBytes[i % 2]);
  }

  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const len of spec.blocks) {
    const blk = Uint8Array.from(codewords.slice(offset, offset + len));
    offset += len;
    dataBlocks.push(blk);
    ecBlocks.push(rsEncode(blk, spec.ec));
  }

  const finalBytes = [];
  const maxDataLen = Math.max(...spec.blocks);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) finalBytes.push(blk[i]);
  }
  for (let i = 0; i < spec.ec; i++) {
    for (const ec of ecBlocks) finalBytes.push(ec[i]);
  }

  const finalBits = [];
  for (const b of finalBytes) {
    for (let i = 7; i >= 0; i--) finalBits.push((b >> i) & 1);
  }
  return { spec, finalBits };
}

function buildMatrix(spec, finalBits) {
  const n = spec.size;
  const mat = Array.from({ length: n }, () => new Int8Array(n).fill(-1));
  const reserved = Array.from({ length: n }, () => new Uint8Array(n));

  const setMod = (r, c, v, isRes = true) => {
    if (r < 0 || c < 0 || r >= n || c >= n) return;
    mat[r][c] = v ? 1 : 0;
    if (isRes) reserved[r][c] = 1;
  };

  const placeFinder = (r0, c0) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        if (r0 + r < 0 || c0 + c < 0 || r0 + r >= n || c0 + c >= n) continue;
        const inBox = r >= 0 && r <= 6 && c >= 0 && c <= 6;
        const dark = inBox && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
        setMod(r0 + r, c0 + c, dark);
      }
    }
  };

  placeFinder(0, 0);
  placeFinder(0, n - 7);
  placeFinder(n - 7, 0);

  for (let i = 8; i < n - 8; i++) {
    setMod(6, i, i % 2 === 0);
    setMod(i, 6, i % 2 === 0);
  }

  if (spec.align.length >= 2) {
    for (const r0 of spec.align) {
      for (const c0 of spec.align) {
        if (reserved[r0][c0]) continue;
        for (let r = -2; r <= 2; r++) {
          for (let c = -2; c <= 2; c++) {
            const dark = Math.max(Math.abs(r), Math.abs(c)) !== 1;
            setMod(r0 + r, c0 + c, dark);
          }
        }
      }
    }
  }

  setMod(n - 8, 8, 1); // dark module
  // Reserve format info bits
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      reserved[8][i] = 1;
      reserved[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i++) {
    reserved[8][n - 1 - i] = 1;
    reserved[n - 1 - i][8] = 1;
  }

  // Place data bits zigzag upward/downward
  let idx = 0;
  let up = true;
  for (let col = n - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < n; step++) {
      const r = up ? n - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (!reserved[r][c]) {
          const bit = idx < finalBits.length ? finalBits[idx++] : 0;
          mat[r][c] = bit ^ ((r + c) % 2 === 0 ? 1 : 0); // Mask 0
        }
      }
    }
    up = !up;
  }

  // Format string for ECC-L (01) + Mask 0 (000) -> 01000
  const fmtBits = computeFormatBits(0b01, 0);
  for (let i = 0; i < 6; i++) setMod(8, i, fmtBits[i]);
  setMod(8, 7, fmtBits[6]);
  setMod(8, 8, fmtBits[7]);
  setMod(7, 8, fmtBits[8]);
  for (let i = 9; i < 15; i++) setMod(14 - i, 8, fmtBits[i]);

  for (let i = 0; i < 8; i++) setMod(8, n - 1 - i, fmtBits[14 - i]);
  for (let i = 0; i < 7; i++) setMod(n - 1 - i, 8, fmtBits[i]);

  return mat;
}

function computeFormatBits(ecLevelBits, mask) {
  const data = (ecLevelBits << 3) | mask;
  let d = data << 10;
  const gen = 0b10100110111;
  for (let i = 14; i >= 10; i--) {
    if ((d >> i) & 1) d ^= gen << (i - 10);
  }
  const raw = ((data << 10) | d) ^ 0b101010000010010;
  const out = [];
  for (let i = 14; i >= 0; i--) out.push((raw >> i) & 1);
  return out;
}

export function wifiQRPayload(ssid, password, hidden) {
  const esc = s => String(s || '').replace(/([\\;,:"])/g, '\\$1');
  if (!password) {
    return `WIFI:T:nopass;S:${esc(ssid)};H:${hidden ? 'true' : 'false'};;`;
  }
  return `WIFI:T:WPA;S:${esc(ssid)};P:${esc(password)};H:${hidden ? 'true' : 'false'};;`;
}

export function renderQRSvg(text) {
  const enc = encodeBytes(text);
  if (!enc) {
    return `<svg viewBox="0 0 100 100"><text x="8" y="52" font-size="10" fill="#334155">Text too long</text></svg>`;
  }
  const mat = buildMatrix(enc.spec, enc.finalBits);
  const n = mat.length;
  const pad = 2;
  const total = n + pad * 2;
  let rects = '';
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (mat[r][c] === 1) {
        rects += `<rect x="${c + pad}" y="${r + pad}" width="1" height="1"/>`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#ffffff"/><g fill="#0f172a">${rects}</g></svg>`;
}
