// Zero-dependency pure-JS SHA-256, midstate compression, HMAC-SHA256, PBKDF2-SHA256, RIPEMD-160, and BIP-340 taggedHash.

export const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

export const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const W_SCRATCH = new Uint32Array(64);
const textEncoder = new TextEncoder();

export function utf8ToBytes(str) {
  return textEncoder.encode(String(str ?? ''));
}

export function concatBytes(arrays) {
  let total = 0;
  for (let i = 0; i < arrays.length; i++) total += arrays[i].length;
  const out = new Uint8Array(total);
  let off = 0;
  for (let i = 0; i < arrays.length; i++) {
    out.set(arrays[i], off);
    off += arrays[i].length;
  }
  return out;
}

export function bytesToHex(bytes, prefix = '') {
  let s = prefix;
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, '0');
  }
  return s;
}

export function hexToBytes(hexStr) {
  const clean = String(hexStr || '').trim().replace(/^0x/i, '');
  if (clean.length % 2 !== 0 || (clean.length > 0 && !/^[0-9a-fA-F]+$/.test(clean))) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function u32be(val) {
  const out = new Uint8Array(4);
  const v = val >>> 0;
  out[0] = (v >>> 24) & 0xff;
  out[1] = (v >>> 16) & 0xff;
  out[2] = (v >>> 8) & 0xff;
  out[3] = v & 0xff;
  return out;
}

export function u64be(val) {
  let x = typeof val === 'bigint' ? val : BigInt(val);
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

export function sha256Compress(iv, block, offset = 0) {
  const w = W_SCRATCH;
  for (let t = 0; t < 16; t++) {
    const p = offset + t * 4;
    w[t] = ((block[p] << 24) | (block[p + 1] << 16) | (block[p + 2] << 8) | block[p + 3]) >>> 0;
  }
  for (let t = 16; t < 64; t++) {
    const w15 = w[t - 15];
    const w2 = w[t - 2];
    const s0 = (((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)) >>> 0;
    const s1 = (((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)) >>> 0;
    w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
  }

  let a = iv[0], b = iv[1], c = iv[2], d = iv[3];
  let e = iv[4], f = iv[5], g = iv[6], h = iv[7];

  for (let t = 0; t < 64; t++) {
    const bigS1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
    const ch = ((e & f) ^ ((~e) & g)) >>> 0;
    const temp1 = (h + bigS1 + ch + SHA256_K[t] + w[t]) >>> 0;
    const bigS0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
    const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
    const temp2 = (bigS0 + maj) >>> 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  const out = new Uint32Array(8);
  out[0] = (iv[0] + a) >>> 0;
  out[1] = (iv[1] + b) >>> 0;
  out[2] = (iv[2] + c) >>> 0;
  out[3] = (iv[3] + d) >>> 0;
  out[4] = (iv[4] + e) >>> 0;
  out[5] = (iv[5] + f) >>> 0;
  out[6] = (iv[6] + g) >>> 0;
  out[7] = (iv[7] + h) >>> 0;
  return out;
}

export function sha256FromMidstate(initState, prefixBytes, data) {
  let st = initState;
  let off = 0;
  while (off + 64 <= data.length) {
    st = sha256Compress(st, data, off);
    off += 64;
  }
  const rem = data.length - off;
  const totalBits = (BigInt(prefixBytes) + BigInt(data.length)) * 8n;
  let blk = new Uint8Array(64);
  blk.set(data.subarray(off), 0);
  blk[rem] = 0x80;
  if (rem + 1 > 56) {
    st = sha256Compress(st, blk, 0);
    blk = new Uint8Array(64);
  }
  blk.set(u64be(totalBits), 56);
  st = sha256Compress(st, blk, 0);

  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const w = st[i];
    out[i * 4] = (w >>> 24) & 0xff;
    out[i * 4 + 1] = (w >>> 16) & 0xff;
    out[i * 4 + 2] = (w >>> 8) & 0xff;
    out[i * 4 + 3] = w & 0xff;
  }
  return out;
}

export function sha256(data) {
  const buf = data instanceof Uint8Array ? data : utf8ToBytes(data);
  return sha256FromMidstate(SHA256_IV, 0, buf);
}

export function taggedHash(tag, msgBytes) {
  const tagH = sha256(utf8ToBytes(tag));
  return sha256(concatBytes([tagH, tagH, msgBytes]));
}

export function hmacSha256(keyBytes, msgBytes) {
  let key = keyBytes;
  if (key.length > 64) key = sha256(key);
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    const kb = i < key.length ? key[i] : 0;
    ipad[i] = 0x36 ^ kb;
    opad[i] = 0x5c ^ kb;
  }
  const inner = sha256(concatBytes([ipad, msgBytes]));
  return sha256(concatBytes([opad, inner]));
}

export function pbkdf2Sha256Sync(passwordBytes, saltBytes, iterations, dkLen) {
  const out = new Uint8Array(dkLen);
  const numBlocks = Math.ceil(dkLen / 32);
  let outPos = 0;
  for (let blockIndex = 1; blockIndex <= numBlocks; blockIndex++) {
    const uInit = concatBytes([saltBytes, u32be(blockIndex)]);
    let u = hmacSha256(passwordBytes, uInit);
    const t = new Uint8Array(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacSha256(passwordBytes, u);
      for (let j = 0; j < 32; j++) t[j] ^= u[j];
    }
    const take = Math.min(32, dkLen - outPos);
    out.set(t.subarray(0, take), outPos);
    outPos += take;
  }
  return out;
}

// Pure-JS RIPEMD-160 for Bitcoin Hash160 (P2PKH / P2WPKH)
const RMD_ZL = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
const RMD_ZR = [
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
const RMD_SL = [
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
const RMD_SR = [
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
const RMD_KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const RMD_KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

function rotl32(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function rmdF(j, x, y, z) {
  if (j < 16) return (x ^ y ^ z) >>> 0;
  if (j < 32) return ((x & y) | ((~x) & z)) >>> 0;
  if (j < 48) return ((x | (~y)) ^ z) >>> 0;
  if (j < 64) return ((x & z) | (y & (~z))) >>> 0;
  return (x ^ (y | (~z))) >>> 0;
}

export function ripemd160(msg) {
  const len = msg.length;
  const bitLen = BigInt(len) * 8n;
  const padLen = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(msg, 0);
  buf[len] = 0x80;
  for (let i = 0; i < 8; i++) {
    buf[padLen - 8 + i] = Number((bitLen >> BigInt(i * 8)) & 0xffn);
  }

  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const x = new Uint32Array(16);

  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      x[i] = (buf[p] | (buf[p + 1] << 8) | (buf[p + 2] << 16) | (buf[p + 3] << 24)) >>> 0;
    }
    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;

    for (let j = 0; j < 80; j++) {
      const rnd = (j / 16) | 0;
      const tl = (rotl32((al + rmdF(j, bl, cl, dl) + x[RMD_ZL[j]] + RMD_KL[rnd]) >>> 0, RMD_SL[j]) + el) >>> 0;
      al = el; el = dl; dl = rotl32(cl, 10); cl = bl; bl = tl;

      const tr = (rotl32((ar + rmdF(79 - j, br, cr, dr) + x[RMD_ZR[j]] + RMD_KR[rnd]) >>> 0, RMD_SR[j]) + er) >>> 0;
      ar = er; er = dr; dr = rotl32(cr, 10); cr = br; br = tr;
    }

    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0;
    h2 = (h3 + el + ar) >>> 0;
    h3 = (h4 + al + br) >>> 0;
    h4 = (h0 + bl + cr) >>> 0;
    h0 = t;
  }

  const out = new Uint8Array(20);
  const words = [h0, h1, h2, h3, h4];
  for (let i = 0; i < 5; i++) {
    out[i * 4] = words[i] & 0xff;
    out[i * 4 + 1] = (words[i] >>> 8) & 0xff;
    out[i * 4 + 2] = (words[i] >>> 16) & 0xff;
    out[i * 4 + 3] = (words[i] >>> 24) & 0xff;
  }
  return out;
}

export function hash160(msg) {
  return ripemd160(sha256(msg));
}
