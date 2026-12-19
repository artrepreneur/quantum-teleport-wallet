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

// --- Base58Check & BIP-32 Extended Public Keys (zpub / xpub / vpub / tpub) ---

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map(BASE58_ALPHABET.split('').map((c, i) => [c, i]));

const EXT_PUB_VERSIONS = {
  zpub: { bytes: new Uint8Array([0x04, 0xb2, 0x47, 0x46]), isMainnet: true },
  xpub: { bytes: new Uint8Array([0x04, 0x88, 0xb2, 0x1e]), isMainnet: true },
  vpub: { bytes: new Uint8Array([0x04, 0x5f, 0x1c, 0xf6]), isMainnet: false },
  tpub: { bytes: new Uint8Array([0x04, 0x35, 0x87, 0xcf]), isMainnet: false },
};

function dsha256Keys(bytes) {
  return sha256(sha256(bytes));
}

export function base58CheckEncode(payloadBytes) {
  const payload = payloadBytes instanceof Uint8Array ? payloadBytes : hexToBytes(payloadBytes);
  const checksum = dsha256Keys(payload).subarray(0, 4);
  const full = concatBytes([payload, checksum]);
  let num = bytesToBigInt(full);
  const chars = [];
  while (num > 0n) {
    chars.push(BASE58_ALPHABET[Number(num % 58n)]);
    num /= 58n;
  }
  chars.reverse();
  let zeros = 0;
  while (zeros < full.length && full[zeros] === 0) zeros++;
  return '1'.repeat(zeros) + chars.join('');
}

export function base58CheckDecodeRaw(str) {
  const clean = String(str || '').trim();
  let val = 0n;
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE58_MAP.get(clean[i]);
    if (idx === undefined) throw new Error(`Invalid Base58 char '${clean[i]}'`);
    val = val * 58n + BigInt(idx);
  }
  const bytes = [];
  while (val > 0n) {
    bytes.push(Number(val & 0xffn));
    val >>= 8n;
  }
  bytes.reverse();
  let zeros = 0;
  while (zeros < clean.length && clean[zeros] === '1') zeros++;
  const full = new Uint8Array(zeros + bytes.length);
  full.set(bytes, zeros);
  if (full.length < 5) throw new Error('Base58Check payload too short');
  const payload = full.subarray(0, full.length - 4);
  const checksum = full.subarray(full.length - 4);
  const chk = dsha256Keys(payload);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== chk[i]) throw new Error('Base58Check invalid checksum');
  }
  return payload;
}

export function parseBip32Path(pathStr) {
  const parts = String(pathStr || '').trim().split('/');
  if (parts[0] !== 'm') throw new Error(`Invalid BIP-32 path: ${pathStr}`);
  const indices = [];
  for (let i = 1; i < parts.length; i++) {
    const seg = parts[i];
    if (!seg) continue;
    const hardened = seg.endsWith("'") || seg.endsWith('h');
    const rawIdx = parseInt(hardened ? seg.slice(0, -1) : seg, 10);
    if (!Number.isInteger(rawIdx) || rawIdx < 0 || rawIdx >= 0x80000000) {
      throw new Error(`Invalid BIP-32 path segment: ${seg}`);
    }
    indices.push(hardened ? ((rawIdx | 0x80000000) >>> 0) : (rawIdx >>> 0));
  }
  return indices;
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
  return {
    privKey: il,
    chainCode: ir,
    pubCompressed,
    fingerprint: fp,
    parentFingerprint: new Uint8Array(4),
    depth: 0,
    childNumber: 0,
  };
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
    childNumber: idx,
  };
}

export function encodeExtendedPubKey(node, { network = 'mainnet', format } = {}) {
  if (!node || !node.pubCompressed || !node.chainCode) {
    throw new Error('encodeExtendedPubKey requires a BIP-32 node with pubCompressed and chainCode');
  }
  const hrp = hrpForNetwork(network);
  const resolvedFmt = format ? String(format).toLowerCase() : (hrp === 'bc' ? 'zpub' : 'vpub');
  const verInfo = EXT_PUB_VERSIONS[resolvedFmt];
  if (!verInfo) throw new Error(`Unsupported extended public key format '${resolvedFmt}'`);
  const parentFp = node.parentFingerprint && node.parentFingerprint.length === 4
    ? node.parentFingerprint
    : new Uint8Array(4);
  const payload = concatBytes([
    verInfo.bytes,
    new Uint8Array([Number(node.depth || 0) & 0xff]),
    parentFp,
    u32be(Number(node.childNumber || 0) >>> 0),
    node.chainCode,
    node.pubCompressed,
  ]);
  if (payload.length !== 78) throw new Error(`Invalid extended pubkey payload length: ${payload.length}`);
  return base58CheckEncode(payload);
}

export function parseExtendedPubKey(extPubStr) {
  const payload = base58CheckDecodeRaw(extPubStr);
  if (payload.length !== 78) {
    throw new Error(`Invalid extended public key payload length (${payload.length}, expected 78)`);
  }
  const verBytes = payload.subarray(0, 4);
  let matchedFormat = null;
  let matchedMeta = null;
  for (const [fmt, meta] of Object.entries(EXT_PUB_VERSIONS)) {
    if (
      verBytes[0] === meta.bytes[0] &&
      verBytes[1] === meta.bytes[1] &&
      verBytes[2] === meta.bytes[2] &&
      verBytes[3] === meta.bytes[3]
    ) {
      matchedFormat = fmt;
      matchedMeta = meta;
      break;
    }
  }
  if (!matchedFormat) {
    throw new Error(`Unsupported extended public key version prefix: 0x${bytesToHex(verBytes)}`);
  }
  const depth = payload[4];
  const parentFingerprint = payload.subarray(5, 9);
  const childNumber =
    ((payload[9] << 24) | (payload[10] << 16) | (payload[11] << 8) | payload[12]) >>> 0;
  const chainCode = payload.subarray(13, 45);
  const pubCompressed = payload.subarray(45, 78);
  decodeCompressedPoint(pubCompressed);
  const fingerprint = hash160(pubCompressed).subarray(0, 4);
  return {
    format: matchedFormat,
    isMainnet: matchedMeta.isMainnet,
    networkHint: matchedMeta.isMainnet ? 'mainnet' : 'testnet4',
    depth,
    parentFingerprint,
    parentFingerprintHex: bytesToHex(parentFingerprint),
    childNumber,
    chainCode,
    pubCompressed,
    fingerprint,
    fingerprintHex: bytesToHex(fingerprint),
    privKey: null,
    watchOnly: true,
  };
}

export function bip32DerivePublicChild(pubNode, index) {
  const idx = Number(index);
  if (!Number.isInteger(idx) || idx < 0 || idx >= 0x80000000) {
    throw new Error(`BIP-32 CKDpub only supports non-hardened indices (got ${index})`);
  }
  if (!pubNode || !pubNode.pubCompressed || !pubNode.chainCode) {
    throw new Error('bip32DerivePublicChild requires pubCompressed and chainCode');
  }
  const data = concatBytes([pubNode.pubCompressed, u32be(idx >>> 0)]);
  const I = hmacSha512(pubNode.chainCode, data);
  const ilNum = bytesToBigInt(I.subarray(0, 32));
  if (ilNum === 0n || ilNum >= SECP256K1_N) throw new Error('BIP-32 CKDpub derived IL out of range');
  const parentPt = decodeCompressedPoint(pubNode.pubCompressed);
  const tweakPt = pointMul(ilNum);
  const childPt = pointAdd(tweakPt, parentPt);
  if (!childPt) throw new Error('BIP-32 CKDpub derived point at infinity');
  const pubCompressed = encodeCompressedPoint(childPt);
  const chainCode = I.subarray(32, 64);
  const fingerprint = hash160(pubCompressed).subarray(0, 4);
  return {
    privKey: null,
    chainCode,
    pubCompressed,
    fingerprint,
    parentFingerprint: pubNode.fingerprint,
    depth: Number(pubNode.depth || 0) + 1,
    childNumber: idx >>> 0,
    watchOnly: true,
  };
}

export function exportBip84AccountXpub(seed64, opts = {}) {
  const network = opts.network || 'mainnet';
  const hrp = hrpForNetwork(network);
  const coinType = hrp === 'bc' ? 0 : 1;
  const account = Math.max(0, Number(opts.account || 0));
  const master = bip32MasterFromSeed(seed64);
  const masterFingerprintHex = bytesToHex(master.fingerprint);
  const accountPath = `m/84'/${coinType}'/${account}'`;
  const acctNode = bip32DerivePath(seed64, accountPath);
  return {
    network,
    coinType,
    account,
    accountPath,
    masterFingerprintHex,
    zpub: encodeExtendedPubKey(acctNode, { network, format: coinType === 0 ? 'zpub' : 'vpub' }),
    xpub: encodeExtendedPubKey(acctNode, { network, format: coinType === 0 ? 'xpub' : 'tpub' }),
    pubCompressedHex: bytesToHex(acctNode.pubCompressed, '0x'),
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

function formatBip84Key(node, { path, change, index, network, hrp, masterFingerprintHex = '' }) {
  const pubCompressed = node.pubCompressed;
  const pkh20 = hash160(pubCompressed);
  const p2wpkhAddress = segwitEncode(hrp, 0, pkh20);

  // Witness v0 1-of-1 P2WSH script: <33B pubCompressed> OP_CHECKSIG (0xac)
  const p2wshWitnessScript = concatBytes([new Uint8Array([33]), pubCompressed, new Uint8Array([0xac])]);
  const wsh32 = sha256(p2wshWitnessScript);
  const p2wshAddress = segwitEncode(hrp, 0, wsh32);

  const hasPriv = Boolean(node.privKey && node.privKey.length === 32);
  return {
    path,
    bip32PathArray: parseBip32Path(path),
    masterFingerprintHex: String(masterFingerprintHex || '').trim().toLowerCase(),
    change,
    index,
    network,
    hrp,
    watchOnly: !hasPriv,
    privKey: hasPriv ? node.privKey : null,
    privKeyHex: hasPriv ? bytesToHex(node.privKey, '0x') : null,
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
  const master = bip32MasterFromSeed(seed64);
  const masterFingerprintHex = bytesToHex(master.fingerprint);
  const node = bip32DerivePath(seed64, path);
  return formatBip84Key(node, { path, change, index, network, hrp, masterFingerprintHex });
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
  const master = bip32MasterFromSeed(seed64);
  const masterFingerprintHex = bytesToHex(master.fingerprint);
  const branchNode = bip32DerivePath(seed64, branchPath);
  const out = [];
  for (let index = startIndex; index <= endIndex; index++) {
    const child = bip32DeriveChild(branchNode, index, false);
    out.push(formatBip84Key(child, { path: `${branchPath}/${index}`, change, index, network, hrp, masterFingerprintHex }));
  }
  return out;
}

export function deriveBip84WatchOnlyRange(extPubStr, opts = {}) {
  const parsed = parseExtendedPubKey(extPubStr);
  const resolvedNetwork = opts.network || parsed.networkHint;
  const hrp = hrpForNetwork(resolvedNetwork);
  const coinType = hrp === 'bc' ? 0 : 1;
  const account = Math.max(0, Number(opts.account || 0));
  const change = Math.max(0, Number(opts.change || 0));
  const startIndex = Math.max(0, Number(opts.startIndex || 0));
  const endIndex = Math.max(startIndex, Number(opts.endIndex ?? 20));
  const masterFingerprintHex = String(opts.masterFingerprintHex || '').trim().toLowerCase();
  const branchNode = bip32DerivePublicChild(parsed, change);
  const branchPath = `m/84'/${coinType}'/${account}'/${change}`;
  const out = [];
  for (let index = startIndex; index <= endIndex; index++) {
    const child = bip32DerivePublicChild(branchNode, index);
    out.push(
      formatBip84Key(child, {
        path: `${branchPath}/${index}`,
        change,
        index,
        network: resolvedNetwork,
        hrp,
        masterFingerprintHex,
      })
    );
  }
  return out;
}

// --- Hardened BIP-84 Shard Isolation (Zero-zpub / Zero Chain Code Watch Bundles) ---

export const HARDENED_CHANGE_SHARD_OFFSET = 10000;

export function deriveHardenedBip84ShardKey(seed64, opts = {}) {
  const network = opts.network || 'mainnet';
  const hrp = hrpForNetwork(network);
  const coinType = hrp === 'bc' ? 0 : 1;
  const shardIndex = Math.max(0, Number(opts.shardIndex ?? 0));
  const change = Number(opts.change || 0) === 1 ? 1 : 0;
  const index = Math.max(0, Number(opts.index || 0));
  const path = `m/84'/${coinType}'/${shardIndex}'/${change}/${index}`;
  const master = bip32MasterFromSeed(seed64);
  const masterFingerprintHex = bytesToHex(master.fingerprint);
  const node = bip32DerivePath(seed64, path);
  return {
    ...formatBip84Key(node, {
      path,
      change,
      index: opts.logicalIndex !== undefined ? Number(opts.logicalIndex) : shardIndex,
      network,
      hrp,
      masterFingerprintHex,
    }),
    shardIndex,
    hardenedShard: true,
  };
}

export function deriveHardenedBip84ShardRange(seed64, opts = {}) {
  const network = opts.network || 'mainnet';
  const change = Number(opts.change || 0) === 1 ? 1 : 0;
  const startIndex = Math.max(0, Number(opts.startIndex || 0));
  const endIndex = Math.max(startIndex, Number(opts.endIndex ?? 19));
  const out = [];
  for (let i = startIndex; i <= endIndex; i++) {
    const shardIndex = change === 1 ? HARDENED_CHANGE_SHARD_OFFSET + i : i;
    out.push(
      deriveHardenedBip84ShardKey(seed64, {
        network,
        shardIndex,
        change,
        index: 0,
        logicalIndex: i,
      })
    );
  }
  return out;
}

function stripPrivateShardFields(k) {
  return {
    index: k.index,
    shardIndex: k.shardIndex,
    change: k.change,
    path: k.path,
    pubCompressedHex: k.pubCompressedHex,
    p2wpkhAddress: k.p2wpkhAddress,
    p2wshAddress: k.p2wshAddress,
    p2wshWitnessScriptHex: k.p2wshWitnessScriptHex,
    p2wshScriptPubKeyHex: k.p2wshScriptPubKeyHex,
  };
}

export function exportHardenedShardBundle(seed64, opts = {}) {
  const network = opts.network || 'mainnet';
  const receiveCount = Math.max(1, Math.min(200, Number(opts.receiveCount ?? 25)));
  const changeCount = Math.max(1, Math.min(200, Number(opts.changeCount ?? 15)));
  const master = bip32MasterFromSeed(seed64);
  const masterFingerprintHex = bytesToHex(master.fingerprint);
  const recv = deriveHardenedBip84ShardRange(seed64, {
    network,
    change: 0,
    startIndex: 0,
    endIndex: receiveCount - 1,
  });
  const chg = deriveHardenedBip84ShardRange(seed64, {
    network,
    change: 1,
    startIndex: 0,
    endIndex: changeCount - 1,
  });
  return {
    format: 'QT-HARDENED-SHARDS-V1',
    network,
    masterFingerprintHex,
    preferBunkerChange: true,
    pqAddress: String(opts.pqAddress || '').trim(),
    pqPkHex: String(opts.pqPkHex || '').trim(),
    p2mrMerkleRootHex: String(opts.p2mrMerkleRootHex || '').trim(),
    receiveShards: recv.map(stripPrivateShardFields),
    changeShards: chg.map(stripPrivateShardFields),
  };
}

function validateAndHydrateShard(entry, { expectedChange, network, hrp, masterFingerprintHex }) {
  if (!entry || typeof entry !== 'object') {
    throw new Error('ERR_INVALID_HARDENED_SHARD: Shard entry must be an object');
  }
  if (entry.privKey || entry.privKeyHex || entry.chainCode || entry.mnemonic || entry.zpub || entry.xpub) {
    throw new Error('ERR_INVALID_HARDENED_SHARD: Secret or chainCode fields are forbidden in watch-only shard bundles');
  }
  const pubHexClean = String(entry.pubCompressedHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^(02|03)[0-9a-f]{64}$/.test(pubHexClean)) {
    throw new Error('ERR_INVALID_HARDENED_SHARD: Invalid compressed pubkey hex');
  }
  const pubCompressed = hexToBytes(pubHexClean);
  decodeCompressedPoint(pubCompressed);

  const pkh20 = hash160(pubCompressed);
  const expectedP2wpkh = segwitEncode(hrp, 0, pkh20);
  const expectedWitnessScript = concatBytes([new Uint8Array([33]), pubCompressed, new Uint8Array([0xac])]);
  const expectedWitnessHex = bytesToHex(expectedWitnessScript).toLowerCase();
  const wsh32 = sha256(expectedWitnessScript);
  const expectedP2wsh = segwitEncode(hrp, 0, wsh32);
  const expectedWshSpkHex = '0020' + bytesToHex(wsh32).toLowerCase();

  if (entry.p2wpkhAddress && entry.p2wpkhAddress !== expectedP2wpkh) {
    throw new Error(`ERR_INVALID_HARDENED_SHARD: p2wpkhAddress mismatch at shard index ${entry.index}`);
  }
  if (entry.p2wshAddress && entry.p2wshAddress !== expectedP2wsh) {
    throw new Error(`ERR_INVALID_HARDENED_SHARD: p2wshAddress mismatch at shard index ${entry.index}`);
  }
  if (entry.p2wshWitnessScriptHex && String(entry.p2wshWitnessScriptHex).toLowerCase() !== expectedWitnessHex) {
    throw new Error(`ERR_INVALID_HARDENED_SHARD: p2wshWitnessScriptHex mismatch at shard index ${entry.index}`);
  }
  if (entry.p2wshScriptPubKeyHex && String(entry.p2wshScriptPubKeyHex).toLowerCase() !== expectedWshSpkHex) {
    throw new Error(`ERR_INVALID_HARDENED_SHARD: p2wshScriptPubKeyHex mismatch at shard index ${entry.index}`);
  }

  const index = Math.max(0, Number(entry.index ?? 0));
  const shardIndex = Math.max(0, Number(entry.shardIndex ?? (expectedChange === 1 ? HARDENED_CHANGE_SHARD_OFFSET + index : index)));
  const coinType = hrp === 'bc' ? 0 : 1;
  const path = String(entry.path || `m/84'/${coinType}'/${shardIndex}'/${expectedChange}/0`).trim();
  const bip32PathArray = parseBip32Path(path);

  return {
    path,
    bip32PathArray,
    masterFingerprintHex,
    change: expectedChange,
    index,
    shardIndex,
    hardenedShard: true,
    network,
    hrp,
    watchOnly: true,
    privKey: null,
    privKeyHex: null,
    pubCompressed,
    pubCompressedHex: '0x' + pubHexClean,
    hash160Hex: bytesToHex(pkh20, '0x'),
    p2wpkhAddress: expectedP2wpkh,
    p2wpkhScriptPubKeyHex: '0014' + bytesToHex(pkh20),
    p2wshAddress: expectedP2wsh,
    p2wshWitnessScript: expectedWitnessScript,
    p2wshWitnessScriptHex: expectedWitnessHex,
    p2wshScriptPubKeyHex: expectedWshSpkHex,
  };
}

export function parseHardenedShardBundle(input) {
  let obj = input;
  if (typeof input === 'string') {
    try {
      obj = JSON.parse(input.trim());
    } catch (_) {
      throw new Error('ERR_INVALID_HARDENED_SHARD: Invalid JSON bundle');
    }
  }
  if (!obj || typeof obj !== 'object' || obj.format !== 'QT-HARDENED-SHARDS-V1') {
    throw new Error('ERR_INVALID_HARDENED_SHARD: Expected format QT-HARDENED-SHARDS-V1');
  }
  if (obj.chainCode || obj.privKey || obj.privKeyHex || obj.mnemonic || obj.zpub || obj.xpub || obj.vpub || obj.tpub) {
    throw new Error('ERR_INVALID_HARDENED_SHARD: Bundle must not contain extended keys, chain codes, or secrets');
  }
  if (!Array.isArray(obj.receiveShards) || obj.receiveShards.length === 0) {
    throw new Error('ERR_INVALID_HARDENED_SHARD: Missing receiveShards');
  }
  if (!Array.isArray(obj.changeShards) || obj.changeShards.length === 0) {
    throw new Error('ERR_INVALID_HARDENED_SHARD: Missing changeShards');
  }

  const network = String(obj.network || 'mainnet').trim();
  const hrp = hrpForNetwork(network);
  const cleanFp = String(obj.masterFingerprintHex || '').trim().replace(/^0x/i, '').toLowerCase();
  const masterFingerprintHex = /^[0-9a-f]{8}$/.test(cleanFp) ? cleanFp : '';

  const recvKeys = obj.receiveShards.map((s) =>
    validateAndHydrateShard(s, { expectedChange: 0, network, hrp, masterFingerprintHex })
  );
  const chgKeys = obj.changeShards.map((s) =>
    validateAndHydrateShard(s, { expectedChange: 1, network, hrp, masterFingerprintHex })
  );

  return {
    format: obj.format,
    network,
    masterFingerprintHex,
    preferBunkerChange: obj.preferBunkerChange !== false,
    pqAddress: String(obj.pqAddress || '').trim(),
    pqPkHex: String(obj.pqPkHex || '').trim(),
    p2mrMerkleRootHex: String(obj.p2mrMerkleRootHex || '').trim(),
    recvKeys,
    chgKeys,
  };
}

export function deriveSingleUseBtcKeys(masterSeed, index = 0, network = 'bip360-simnet') {
  const seedBuf = masterSeed instanceof Uint8Array ? masterSeed : hexToBytes(masterSeed);
  if (seedBuf.length >= 32 && seedBuf.length <= 64) {
    return deriveBip84AccountKey(seedBuf, { network, change: 0, index });
  }
  const padded = sha512(seedBuf);
  return deriveBip84AccountKey(padded, { network, change: 0, index });
}
