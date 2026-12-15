// Zero-dependency pure-JS secp256k1, BIP-32 HD derivation, RFC 6979 low-S DER ECDSA,
// and BIP-84 SegWit v0 (P2WPKH / P2WSH) self-custodial Bitcoin key management.

import {
  bytesToHex,
  concatBytes,
  hash160,
  hexToBytes,
  hmacSha256,
  sha256,
  u32be,
  utf8ToBytes,
} from './sha256.js';
import { hmacSha512 } from './sha512.js';
import { hrpForNetwork, segwitEncode } from './bip360_bip361.js';

export const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_HALF_N = SECP256K1_N >> 1n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const P_SQRT_EXP = (SECP256K1_P + 1n) >> 2n;

function mod(a, m = SECP256K1_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a, m = SECP256K1_P) {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error('Scalar not invertible');
  return t < 0n ? t + m : t;
}

function modPow(base, exp, m) {
  let res = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = mod(res * b, m);
    b = mod(b * b, m);
    e >>= 1n;
  }
  return res;
}

function bytesToBigInt(bytes) {
  let x = 0n;
  for (let i = 0; i < bytes.length; i++) x = (x << 8n) | BigInt(bytes[i]);
  return x;
}

function bigIntToBytes32(n) {
  const out = new Uint8Array(32);
  let tmp = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return out;
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (y1 !== y2 || y1 === 0n) return null;
    const lam = mod(3n * x1 * x1 * modInv(2n * y1));
    const x3 = mod(lam * lam - 2n * x1);
    const y3 = mod(lam * (x1 - x3) - y1);
    return [x3, y3];
  }
  const lam = mod((y2 - y1) * modInv(mod(x2 - x1)));
  const x3 = mod(lam * lam - x1 - x2);
  const y3 = mod(lam * (x1 - x3) - y1);
  return [x3, y3];
}

function pointMul(kBigInt, pt = [GX, GY]) {
  let k = mod(kBigInt, SECP256K1_N);
  if (k === 0n) return null;
  let res = null;
  let cur = pt;
  while (k > 0n) {
    if (k & 1n) res = pointAdd(res, cur);
    cur = pointAdd(cur, cur);
    k >>= 1n;
  }
  return res;
}

function encodeCompressedPoint([x, y]) {
  const out = new Uint8Array(33);
  out[0] = (y & 1n) === 0n ? 0x02 : 0x03;
  out.set(bigIntToBytes32(x), 1);
  return out;
}

function decodeCompressedPoint(pub33) {
  const p = pub33 instanceof Uint8Array ? pub33 : hexToBytes(pub33);
  if (p.length !== 33 || (p[0] !== 0x02 && p[0] !== 0x03)) {
    throw new Error('Expected 33-byte compressed secp256k1 public key');
  }
  const x = bytesToBigInt(p.subarray(1));
  if (x >= SECP256K1_P) throw new Error('Public key x >= P');
  const y2 = mod(mod(mod(x * x) * x) + 7n);
  let y = modPow(y2, P_SQRT_EXP, SECP256K1_P);
  if (mod(y * y) !== y2) throw new Error('Invalid point on secp256k1');
  const odd = (y & 1n) === 1n;
  const wantOdd = p[0] === 0x03;
  if (odd !== wantOdd) y = SECP256K1_P - y;
  return [x, y];
}

export function compressedPubFromPrivKey(privKeyInput) {
  const privBytes = privKeyInput instanceof Uint8Array ? privKeyInput : hexToBytes(privKeyInput);
  if (privBytes.length !== 32) throw new Error('secp256k1 private key must be 32 bytes');
  const k = bytesToBigInt(privBytes);
  if (k <= 0n || k >= SECP256K1_N) throw new Error('secp256k1 private key out of range');
  return encodeCompressedPoint(pointMul(k));
}

export function compressedPubFromScalar(scalarBytes32) {
  const k = mod(bytesToBigInt(scalarBytes32), SECP256K1_N - 1n) + 1n;
  return encodeCompressedPoint(pointMul(k));
}

// Strict BIP-66 DER integer encoding
function encodeDerInt(val) {
  if (val <= 0n) throw new Error('DER integer must be positive');
  const raw = bigIntToBytes32(val);
  let start = 0;
  while (start < 31 && raw[start] === 0) start++;
  if (raw[start] & 0x80) {
    const out = new Uint8Array(32 - start + 1);
    out[0] = 0x00;
    out.set(raw.subarray(start), 1);
    return out;
  }
  return raw.subarray(start);
}

function encodeDerSig(r, s) {
  const rBytes = encodeDerInt(r);
  const sBytes = encodeDerInt(s);
  const bodyLen = 2 + rBytes.length + 2 + sBytes.length;
  const out = new Uint8Array(2 + bodyLen);
  out[0] = 0x30;
  out[1] = bodyLen;
  out[2] = 0x02;
  out[3] = rBytes.length;
  out.set(rBytes, 4);
  const sOff = 4 + rBytes.length;
  out[sOff] = 0x02;
  out[sOff + 1] = sBytes.length;
  out.set(sBytes, sOff + 2);
  return out;
}

function decodeDerSig(derBytes) {
  const b = derBytes instanceof Uint8Array ? derBytes : hexToBytes(derBytes);
  if (b.length < 8 || b[0] !== 0x30 || b[1] !== b.length - 2) {
    throw new Error('Malformed DER signature');
  }
  if (b[2] !== 0x02) throw new Error('Malformed DER r marker');
  const rLen = b[3];
  if (rLen === 0 || 4 + rLen >= b.length) throw new Error('Malformed DER r length');
  const rSlice = b.subarray(4, 4 + rLen);
  if ((rSlice[0] & 0x80) !== 0 || (rLen > 1 && rSlice[0] === 0 && (rSlice[1] & 0x80) === 0)) {
    throw new Error('Non-canonical DER r');
  }
  const sHdr = 4 + rLen;
  if (b[sHdr] !== 0x02) throw new Error('Malformed DER s marker');
  const sLen = b[sHdr + 1];
  if (sLen === 0 || sHdr + 2 + sLen !== b.length) throw new Error('Malformed DER s length');
  const sSlice = b.subarray(sHdr + 2, sHdr + 2 + sLen);
  if ((sSlice[0] & 0x80) !== 0 || (sLen > 1 && sSlice[0] === 0 && (sSlice[1] & 0x80) === 0)) {
    throw new Error('Non-canonical DER s');
  }
  return { r: bytesToBigInt(rSlice), s: bytesToBigInt(sSlice) };
}

// RFC 6979 deterministic ECDSA signing with BIP-62 low-S enforcement
export function ecdsaSignRfc6979(privKeyInput, msgHash32Input) {
  const privBytes = privKeyInput instanceof Uint8Array ? privKeyInput : hexToBytes(privKeyInput);
  const msgHash = msgHash32Input instanceof Uint8Array ? msgHash32Input : hexToBytes(msgHash32Input);
  if (privBytes.length !== 32 || msgHash.length !== 32) {
    throw new Error('ecdsaSignRfc6979 expects 32-byte privKey and 32-byte digest');
  }
  const d = bytesToBigInt(privBytes);
  if (d <= 0n || d >= SECP256K1_N) throw new Error('Invalid secp256k1 private key');

  const hInt = bytesToBigInt(msgHash);
  const z = hInt >= SECP256K1_N ? hInt - SECP256K1_N : hInt;
  const bx = concatBytes([bigIntToBytes32(d), bigIntToBytes32(z)]);

  let V = new Uint8Array(32).fill(0x01);
  let K = new Uint8Array(32).fill(0x00);

  K = hmacSha256(K, concatBytes([V, new Uint8Array([0x00]), bx]));
  V = hmacSha256(K, V);
  K = hmacSha256(K, concatBytes([V, new Uint8Array([0x01]), bx]));
  V = hmacSha256(K, V);

  for (let attempt = 0; attempt < 64; attempt++) {
    V = hmacSha256(K, V);
    const k = bytesToBigInt(V);
    if (k >= 1n && k < SECP256K1_N) {
      const pt = pointMul(k);
      const r = pt ? mod(pt[0], SECP256K1_N) : 0n;
      if (r !== 0n) {
        let s = mod(modInv(k, SECP256K1_N) * mod(z + mod(r * d, SECP256K1_N), SECP256K1_N), SECP256K1_N);
        if (s !== 0n) {
          if (s > SECP256K1_HALF_N) s = SECP256K1_N - s;
          return encodeDerSig(r, s);
        }
      }
    }
    K = hmacSha256(K, concatBytes([V, new Uint8Array([0x00])]));
    V = hmacSha256(K, V);
  }
  throw new Error('RFC 6979 failed to find valid nonce k');
}

export function ecdsaVerifyDer(pub33Input, msgHash32Input, derSigInput) {
  try {
    const pubPt = decodeCompressedPoint(pub33Input);
    const msgHash = msgHash32Input instanceof Uint8Array ? msgHash32Input : hexToBytes(msgHash32Input);
    if (msgHash.length !== 32) return false;
    const { r, s } = decodeDerSig(derSigInput);
    if (r <= 0n || r >= SECP256K1_N || s <= 0n || s >= SECP256K1_N) return false;
    const z = mod(bytesToBigInt(msgHash), SECP256K1_N);
    const w = modInv(s, SECP256K1_N);
    const u1 = mod(z * w, SECP256K1_N);
    const u2 = mod(r * w, SECP256K1_N);
    const p1 = pointMul(u1);
    const p2 = pointMul(u2, pubPt);
    const sum = pointAdd(p1, p2);
    if (!sum) return false;
    return mod(sum[0], SECP256K1_N) === r;
  } catch (_) {
    return false;
  }
}

// --- Full BIP-32 HD Key Derivation ---

export function bip32MasterFromSeed(seedBytes) {
  const seed = seedBytes instanceof Uint8Array ? seedBytes : hexToBytes(seedBytes);
  if (seed.length < 16 || seed.length > 64) throw new Error('BIP-32 seed must be 16-64 bytes');
  const I = hmacSha512(utf8ToBytes('Bitcoin seed'), seed);
  const il = I.subarray(0, 32);
  const ir = I.subarray(32, 64);
  const k = bytesToBigInt(il);
  if (k === 0n || k >= SECP256K1_N) throw new Error('Invalid BIP-32 master key');
  const pubCompressed = compressedPubFromPrivKey(il);
  const fp = hash160(pubCompressed).subarray(0, 4);
  return { privKey: il, chainCode: ir, pubCompressed, fingerprint: fp, depth: 0 };
}

export function bip32DeriveChild(node, index, hardened = false) {
  const idx = hardened ? (index | 0x80000000) >>> 0 : index >>> 0;
  const data = hardened
    ? concatBytes([new Uint8Array([0x00]), node.privKey, u32be(idx)])
    : concatBytes([node.pubCompressed, u32be(idx)]);
  const I = hmacSha512(node.chainCode, data);
  const ilNum = bytesToBigInt(I.subarray(0, 32));
  const kPar = bytesToBigInt(node.privKey);
  if (ilNum >= SECP256K1_N) throw new Error('BIP-32 derived IL >= N');
  const childK = mod(ilNum + kPar, SECP256K1_N);
  if (childK === 0n) throw new Error('BIP-32 derived child key == 0');
  const privKey = bigIntToBytes32(childK);
  const chainCode = I.subarray(32, 64);
  const pubCompressed = compressedPubFromPrivKey(privKey);
  const fp = hash160(pubCompressed).subarray(0, 4);
  return {
    privKey,
    chainCode,
    pubCompressed,
    fingerprint: fp,
    parentFingerprint: node.fingerprint,
    depth: node.depth + 1,
  };
}

export function bip32DerivePath(seedBytes, pathStr) {
  const parts = String(pathStr).trim().split('/');
  if (parts[0] !== 'm') throw new Error(`Invalid BIP-32 path: ${pathStr}`);
  let node = bip32MasterFromSeed(seedBytes);
  for (let i = 1; i < parts.length; i++) {
    const seg = parts[i];
    if (!seg) continue;
    const hardened = seg.endsWith("'") || seg.endsWith('h');
    const rawIdx = parseInt(hardened ? seg.slice(0, -1) : seg, 10);
    if (!Number.isInteger(rawIdx) || rawIdx < 0) throw new Error(`Invalid BIP-32 path segment: ${seg}`);
    node = bip32DeriveChild(node, rawIdx, hardened);
  }
  return node;
}

function formatBip84Key(node, { path, change, index, network, hrp }) {
  const pubCompressed = node.pubCompressed;
  const pkh20 = hash160(pubCompressed);
  const p2wpkhAddress = segwitEncode(hrp, 0, pkh20);

  // Witness v0 1-of-1 P2WSH script: <33B pubCompressed> OP_CHECKSIG (0xac)
  const p2wshWitnessScript = concatBytes([new Uint8Array([33]), pubCompressed, new Uint8Array([0xac])]);
  const wsh32 = sha256(p2wshWitnessScript);
  const p2wshAddress = segwitEncode(hrp, 0, wsh32);

  return {
    path,
    change,
    index,
    network,
    hrp,
    privKey: node.privKey,
    privKeyHex: bytesToHex(node.privKey, '0x'),
    pubCompressed,
    pubCompressedHex: bytesToHex(pubCompressed, '0x'),
    hash160Hex: bytesToHex(pkh20, '0x'),
    p2wpkhAddress,
    p2wpkhScriptPubKeyHex: '0014' + bytesToHex(pkh20),
    p2wshAddress,
    p2wshWitnessScript,
    p2wshWitnessScriptHex: bytesToHex(p2wshWitnessScript),
    p2wshScriptPubKeyHex: '0020' + bytesToHex(wsh32),
  };
}

export function deriveBip84AccountKey(seed64, opts = {}) {
  const network = opts.network || 'bip360-simnet';
  const hrp = hrpForNetwork(network);
  const coinType = hrp === 'bc' ? 0 : 1;
  const account = Number(opts.account || 0);
  const change = Number(opts.change || 0);
  const index = Number(opts.index || 0);
  const path = `m/84'/${coinType}'/${account}'/${change}/${index}`;
  const node = bip32DerivePath(seed64, path);
  return formatBip84Key(node, { path, change, index, network, hrp });
}

export function deriveBip84Range(seed64, opts = {}) {
  const network = opts.network || 'bip360-simnet';
  const hrp = hrpForNetwork(network);
  const coinType = hrp === 'bc' ? 0 : 1;
  const account = Number(opts.account || 0);
  const change = Number(opts.change || 0);
  const startIndex = Math.max(0, Number(opts.startIndex || 0));
  const endIndex = Math.max(startIndex, Number(opts.endIndex || 0));
  const branchPath = `m/84'/${coinType}'/${account}'/${change}`;
  const branchNode = bip32DerivePath(seed64, branchPath);
  const out = [];
  for (let index = startIndex; index <= endIndex; index++) {
    const child = bip32DeriveChild(branchNode, index, false);
    out.push(formatBip84Key(child, { path: `${branchPath}/${index}`, change, index, network, hrp }));
  }
  return out;
}

export function deriveSingleUseBtcKeys(masterSeed, index = 0, network = 'bip360-simnet') {
  const seedBuf = masterSeed instanceof Uint8Array ? masterSeed : hexToBytes(masterSeed);
  if (seedBuf.length >= 32 && seedBuf.length <= 64) {
    return deriveBip84AccountKey(seedBuf, { network, change: 0, index });
  }
  const padded = sha512(seedBuf);
  return deriveBip84AccountKey(padded, { network, change: 0, index });
}
