// Pure-JS NIST FIPS 205 SLH-DSA-SHA2-128s implementation matching rust-crypto/src/slh_dsa_128s.rs bit-for-bit.
// Compliance note: NIST FIPS 205 ONLY (does not claim CNSA 2.0 compliance).

import {
  SHA256_IV,
  bytesToHex,
  concatBytes,
  hexToBytes,
  hmacSha256,
  sha256,
  sha256Compress,
  sha256FromMidstate,
  u32be,
  u64be,
  utf8ToBytes,
} from './sha256.js';

export const SLH_PARAM_SET = 'SLH-DSA-SHA2-128s';
export const SLH_STANDARD = 'NIST-FIPS-205-SLH-DSA-SHA2-128s';
export const SLH_N = 16;
export const SLH_H = 63;
export const SLH_D = 7;
export const SLH_H_PRIME = 9;
export const SLH_A = 12;
export const SLH_K = 14;
export const SLH_W = 16;
export const SLH_LOG_W = 4;
export const SLH_LEN1 = 32;
export const SLH_LEN2 = 3;
export const SLH_LEN = SLH_LEN1 + SLH_LEN2; // 35
export const SLH_M_BYTES = 30;
export const SLH_PK_BYTES = 32;
export const SLH_SK_BYTES = 64;
export const SLH_SIG_BYTES = (1 + SLH_K * (1 + SLH_A) + SLH_H + SLH_D * SLH_LEN) * SLH_N; // 7856

const ADRS_WOTS_HASH = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_FORS_TREE = 3;
const ADRS_FORS_ROOTS = 4;
const ADRS_WOTS_PRF = 5;
const ADRS_FORS_PRF = 6;

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M_CONST = 0x2bc830a3;

class Adrs {
  constructor(init = null) {
    this.bytes = init ? new Uint8Array(init) : new Uint8Array(32);
  }
  clone() {
    return new Adrs(this.bytes);
  }
  setLayerAddress(layer) {
    this.bytes.set(u32be(layer), 0);
  }
  setTreeAddress(treeBigInt) {
    this.bytes.fill(0, 4, 8);
    this.bytes.set(u64be(treeBigInt), 8);
  }
  setTypeAndClear(ty) {
    this.bytes.set(u32be(ty), 16);
    this.bytes.fill(0, 20, 32);
  }
  setKeyPairAddress(kp) {
    this.bytes.set(u32be(kp), 20);
  }
  getKeyPairAddress() {
    return (
      ((this.bytes[20] << 24) |
        (this.bytes[21] << 16) |
        (this.bytes[22] << 8) |
        this.bytes[23]) >>>
      0
    );
  }
  setChainAddress(chain) {
    this.bytes.set(u32be(chain), 24);
  }
  setTreeHeight(height) {
    this.bytes.set(u32be(height), 24);
  }
  setHashAddress(hash) {
    this.bytes.set(u32be(hash), 28);
  }
  setTreeIndex(idx) {
    this.bytes.set(u32be(idx), 28);
  }
  getTreeIndex() {
    return (
      ((this.bytes[28] << 24) |
        (this.bytes[29] << 16) |
        (this.bytes[30] << 8) |
        this.bytes[31]) >>>
      0
    );
  }
  compressed() {
    const c = new Uint8Array(22);
    c[0] = this.bytes[3];
    c.set(this.bytes.subarray(8, 16), 1);
    c[9] = this.bytes[19];
    c.set(this.bytes.subarray(20, 32), 10);
    return c;
  }
}

class Sha2Ctx {
  constructor(pkSeed) {
    this.pkSeed = new Uint8Array(pkSeed);
    const blk = new Uint8Array(64);
    blk.set(this.pkSeed, 0);
    this.midstate = sha256Compress(SHA256_IV, blk, 0);
  }
  f(adrs, m1) {
    const buf = new Uint8Array(22 + SLH_N);
    buf.set(adrs.compressed(), 0);
    buf.set(m1, 22);
    return sha256FromMidstate(this.midstate, 64, buf).subarray(0, SLH_N);
  }
  h(adrs, m1, m2) {
    const buf = new Uint8Array(22 + 2 * SLH_N);
    buf.set(adrs.compressed(), 0);
    buf.set(m1, 22);
    buf.set(m2, 22 + SLH_N);
    return sha256FromMidstate(this.midstate, 64, buf).subarray(0, SLH_N);
  }
  t_l(adrs, ml) {
    const buf = new Uint8Array(22 + ml.length * SLH_N);
    buf.set(adrs.compressed(), 0);
    for (let i = 0; i < ml.length; i++) {
      buf.set(ml[i], 22 + i * SLH_N);
    }
    return sha256FromMidstate(this.midstate, 64, buf).subarray(0, SLH_N);
  }
  prf(skSeed, adrs) {
    const buf = new Uint8Array(22 + SLH_N);
    buf.set(adrs.compressed(), 0);
    buf.set(skSeed, 22);
    return sha256FromMidstate(this.midstate, 64, buf).subarray(0, SLH_N);
  }
  hMsg(r, pkRoot, msg) {
    const innerIn = new Uint8Array(3 * SLH_N + 2 + msg.length);
    innerIn.set(r, 0);
    innerIn.set(this.pkSeed, SLH_N);
    innerIn.set(pkRoot, 2 * SLH_N);
    innerIn[3 * SLH_N] = 0x00;
    innerIn[3 * SLH_N + 1] = 0x00;
    innerIn.set(msg, 3 * SLH_N + 2);
    const innerHash = sha256(innerIn);

    const mgfIn = new Uint8Array(2 * SLH_N + 32 + 4);
    mgfIn.set(r, 0);
    mgfIn.set(this.pkSeed, SLH_N);
    mgfIn.set(innerHash, 2 * SLH_N);
    const mask = sha256(mgfIn);
    return mask.subarray(0, SLH_M_BYTES);
  }
  static prfMsg(skPrf, optRand, msg) {
    const full = hmacSha256(skPrf, concatBytes([optRand, new Uint8Array([0x00, 0x00]), msg]));
    return full.subarray(0, SLH_N);
  }
}

function base2b(bytes, b, outLen) {
  let inIdx = 0;
  let bits = 0;
  let total = 0;
  const mask = (1 << b) - 1;
  const out = new Uint32Array(outLen);
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = ((total << 8) | bytes[inIdx++]) >>> 0;
      bits += 8;
    }
    bits -= b;
    out[i] = (total >>> bits) & mask;
  }
  return out;
}

function chain(ctx, x, start, steps, adrs) {
  let tmp = x;
  for (let j = start; j < start + steps; j++) {
    adrs.setHashAddress(j);
    tmp = ctx.f(adrs, tmp);
  }
  return tmp;
}

function wotsMessageLengths(msg) {
  const msgNibbles = base2b(msg, SLH_LOG_W, SLH_LEN1);
  let csum = 0;
  for (let i = 0; i < msgNibbles.length; i++) {
    csum += (SLH_W - 1) - msgNibbles[i];
  }
  const csumShifted = (csum << 4) & 0xffff;
  const csumBytes = new Uint8Array([(csumShifted >>> 8) & 0xff, csumShifted & 0xff]);
  const csumNibbles = base2b(csumBytes, SLH_LOG_W, SLH_LEN2);
  const out = new Uint32Array(SLH_LEN);
  out.set(msgNibbles, 0);
  out.set(csumNibbles, SLH_LEN1);
  return out;
}

function wotsPkGen(ctx, skSeed, adrs) {
  const skAdrs = adrs.clone();
  skAdrs.setTypeAndClear(ADRS_WOTS_PRF);
  skAdrs.setKeyPairAddress(adrs.getKeyPairAddress());

  const workAdrs = adrs.clone();
  const pks = new Array(SLH_LEN);
  for (let i = 0; i < SLH_LEN; i++) {
    skAdrs.setChainAddress(i);
    skAdrs.setHashAddress(0);
    const sk = ctx.prf(skSeed, skAdrs);
    workAdrs.setChainAddress(i);
    pks[i] = chain(ctx, sk, 0, SLH_W - 1, workAdrs);
  }
  const pkAdrs = adrs.clone();
  pkAdrs.setTypeAndClear(ADRS_WOTS_PK);
  pkAdrs.setKeyPairAddress(adrs.getKeyPairAddress());
  return ctx.t_l(pkAdrs, pks);
}

function wotsSign(ctx, msg, skSeed, adrs) {
  const lengths = wotsMessageLengths(msg);
  const skAdrs = adrs.clone();
  skAdrs.setTypeAndClear(ADRS_WOTS_PRF);
  skAdrs.setKeyPairAddress(adrs.getKeyPairAddress());

  const workAdrs = adrs.clone();
  const sig = new Array(SLH_LEN);
  for (let i = 0; i < SLH_LEN; i++) {
    skAdrs.setChainAddress(i);
    skAdrs.setHashAddress(0);
    const sk = ctx.prf(skSeed, skAdrs);
    workAdrs.setChainAddress(i);
    sig[i] = chain(ctx, sk, 0, lengths[i], workAdrs);
  }
  return sig;
}

function wotsPkFromSig(ctx, sig, msg, adrs) {
  const lengths = wotsMessageLengths(msg);
  const workAdrs = adrs.clone();
  const tmp = new Array(SLH_LEN);
  for (let i = 0; i < SLH_LEN; i++) {
    workAdrs.setChainAddress(i);
    const start = lengths[i];
    const steps = (SLH_W - 1) - start;
    tmp[i] = chain(ctx, sig[i], start, steps, workAdrs);
  }
  const pkAdrs = adrs.clone();
  pkAdrs.setTypeAndClear(ADRS_WOTS_PK);
  pkAdrs.setKeyPairAddress(adrs.getKeyPairAddress());
  return ctx.t_l(pkAdrs, tmp);
}

function xmssNode(ctx, skSeed, idx, height, adrs) {
  if (height === 0) {
    adrs.setTypeAndClear(ADRS_WOTS_HASH);
    adrs.setKeyPairAddress(idx);
    return wotsPkGen(ctx, skSeed, adrs);
  }
  const lnode = xmssNode(ctx, skSeed, 2 * idx, height - 1, adrs);
  const rnode = xmssNode(ctx, skSeed, 2 * idx + 1, height - 1, adrs);
  adrs.setTypeAndClear(ADRS_TREE);
  adrs.setTreeHeight(height);
  adrs.setTreeIndex(idx);
  return ctx.h(adrs, lnode, rnode);
}

function xmssSign(ctx, msg, skSeed, idx, adrs) {
  const auth = new Array(SLH_H_PRIME);
  for (let j = 0; j < SLH_H_PRIME; j++) {
    const k = (idx >>> j) ^ 1;
    auth[j] = xmssNode(ctx, skSeed, k, j, adrs);
  }
  adrs.setTypeAndClear(ADRS_WOTS_HASH);
  adrs.setKeyPairAddress(idx);
  const wots = wotsSign(ctx, msg, skSeed, adrs);
  return { wots, auth };
}

function xmssPkFromSig(ctx, idx, wotsSig, auth, msg, adrs) {
  adrs.setTypeAndClear(ADRS_WOTS_HASH);
  adrs.setKeyPairAddress(idx);
  let node = wotsPkFromSig(ctx, wotsSig, msg, adrs);

  adrs.setTypeAndClear(ADRS_TREE);
  adrs.setTreeIndex(idx);
  for (let k = 0; k < SLH_H_PRIME; k++) {
    adrs.setTreeHeight(k + 1);
    const curIdx = adrs.getTreeIndex();
    if (((idx >>> k) & 1) === 0) {
      adrs.setTreeIndex(curIdx >>> 1);
      node = ctx.h(adrs, node, auth[k]);
    } else {
      adrs.setTreeIndex((curIdx - 1) >>> 1);
      node = ctx.h(adrs, auth[k], node);
    }
  }
  return node;
}

function forsSkGen(ctx, skSeed, adrs, idx) {
  const skAdrs = adrs.clone();
  skAdrs.setTypeAndClear(ADRS_FORS_PRF);
  skAdrs.setKeyPairAddress(adrs.getKeyPairAddress());
  skAdrs.setTreeHeight(0);
  skAdrs.setTreeIndex(idx);
  return ctx.prf(skSeed, skAdrs);
}

function forsNode(ctx, skSeed, idx, height, adrs) {
  if (height === 0) {
    const sk = forsSkGen(ctx, skSeed, adrs, idx);
    adrs.setTreeHeight(0);
    adrs.setTreeIndex(idx);
    return ctx.f(adrs, sk);
  }
  const lnode = forsNode(ctx, skSeed, 2 * idx, height - 1, adrs);
  const rnode = forsNode(ctx, skSeed, 2 * idx + 1, height - 1, adrs);
  adrs.setTreeHeight(height);
  adrs.setTreeIndex(idx);
  return ctx.h(adrs, lnode, rnode);
}

function forsSign(ctx, md, skSeed, adrs) {
  const indices = base2b(md, SLH_A, SLH_K);
  const sig = [];
  for (let i = 0; i < indices.length; i++) {
    const ind = indices[i];
    const idx = (i << SLH_A) + ind;
    sig.push(forsSkGen(ctx, skSeed, adrs, idx));
    for (let j = 0; j < SLH_A; j++) {
      const s = (ind >>> j) ^ 1;
      const treeIdx = (i << (SLH_A - j)) + s;
      sig.push(forsNode(ctx, skSeed, treeIdx, j, adrs));
    }
  }
  return sig;
}

function forsPkFromSig(ctx, forsSig, md, adrs) {
  const indices = base2b(md, SLH_A, SLH_K);
  const roots = new Array(SLH_K);
  const stride = 1 + SLH_A;
  for (let i = 0; i < indices.length; i++) {
    const ind = indices[i];
    const base = i * stride;
    const sk = forsSig[base];
    adrs.setTreeHeight(0);
    adrs.setTreeIndex((i << SLH_A) + ind);
    let node = ctx.f(adrs, sk);
    for (let j = 0; j < SLH_A; j++) {
      adrs.setTreeHeight(j + 1);
      const auth = forsSig[base + 1 + j];
      const curIdx = adrs.getTreeIndex();
      if (((ind >>> j) & 1) === 0) {
        adrs.setTreeIndex(curIdx >>> 1);
        node = ctx.h(adrs, node, auth);
      } else {
        adrs.setTreeIndex((curIdx - 1) >>> 1);
        node = ctx.h(adrs, auth, node);
      }
    }
    roots[i] = node;
  }
  const forspkAdrs = adrs.clone();
  forspkAdrs.setTypeAndClear(ADRS_FORS_ROOTS);
  forspkAdrs.setKeyPairAddress(adrs.getKeyPairAddress());
  return ctx.t_l(forspkAdrs, roots);
}

function splitDigest(digest) {
  const md = digest.subarray(0, 21);
  let idxTree = 0n;
  for (let i = 21; i < 28; i++) {
    idxTree = (idxTree << 8n) | BigInt(digest[i]);
  }
  idxTree &= (1n << BigInt(SLH_H - SLH_H_PRIME)) - 1n;
  const idxLeaf = (((digest[28] << 8) | digest[29]) & ((1 << SLH_H_PRIME) - 1)) >>> 0;
  return { md, idxTree, idxLeaf };
}

export function slhKeygen(seed48 = null) {
  let seeds;
  if (seed48) {
    seeds = typeof seed48 === 'string' ? hexToBytes(seed48) : new Uint8Array(seed48);
    if (seeds.length !== 48) throw new Error('SLH-DSA seed48 must be 48 bytes');
  } else {
    seeds = new Uint8Array(48);
    globalThis.crypto.getRandomValues(seeds);
  }
  const skSeed = seeds.subarray(0, 16);
  const skPrf = seeds.subarray(16, 32);
  const pkSeed = seeds.subarray(32, 48);

  const ctx = new Sha2Ctx(pkSeed);
  const adrs = new Adrs();
  adrs.setLayerAddress(SLH_D - 1);
  const pkRoot = xmssNode(ctx, skSeed, 0, SLH_H_PRIME, adrs);

  const pk = concatBytes([pkSeed, pkRoot]);
  const sk = concatBytes([skSeed, skPrf, pkSeed, pkRoot]);

  return {
    paramSet: SLH_PARAM_SET,
    standard: SLH_STANDARD,
    pk,
    sk,
    pkHex: bytesToHex(pk, '0x'),
    skHex: bytesToHex(sk, '0x'),
    pkSeedHex: bytesToHex(pkSeed, '0x'),
    pkRootHex: bytesToHex(pkRoot, '0x'),
    pqAddress: derivePqAddress(pk),
  };
}

export function slhSign(skInput, msgInput, optRandInput = null) {
  const sk = typeof skInput === 'string' ? hexToBytes(skInput) : new Uint8Array(skInput);
  if (sk.length !== SLH_SK_BYTES) {
    throw new Error(`Expected ${SLH_SK_BYTES}-byte SLH-DSA secret key`);
  }
  const msg = typeof msgInput === 'string' && /^0x[0-9a-fA-F]+$/.test(msgInput)
    ? hexToBytes(msgInput)
    : msgInput instanceof Uint8Array
      ? msgInput
      : utf8ToBytes(msgInput);

  const skSeed = sk.subarray(0, 16);
  const skPrf = sk.subarray(16, 32);
  const pkSeed = sk.subarray(32, 48);
  const pkRoot = sk.subarray(48, 64);

  const opt = optRandInput ? new Uint8Array(optRandInput) : pkSeed;
  const ctx = new Sha2Ctx(pkSeed);

  const r = Sha2Ctx.prfMsg(skPrf, opt, msg);
  const digest = ctx.hMsg(r, pkRoot, msg);
  let { md, idxTree, idxLeaf } = splitDigest(digest);

  const sig = new Uint8Array(SLH_SIG_BYTES);
  let pos = 0;
  sig.set(r, pos);
  pos += SLH_N;

  const adrs = new Adrs();
  adrs.setTreeAddress(idxTree);
  adrs.setTypeAndClear(ADRS_FORS_TREE);
  adrs.setKeyPairAddress(idxLeaf);

  const forsSig = forsSign(ctx, md, skSeed, adrs);
  for (let i = 0; i < forsSig.length; i++) {
    sig.set(forsSig[i], pos);
    pos += SLH_N;
  }
  let root = forsPkFromSig(ctx, forsSig, md, adrs);

  for (let j = 0; j < SLH_D; j++) {
    const htAdrs = new Adrs();
    htAdrs.setLayerAddress(j);
    htAdrs.setTreeAddress(idxTree);
    const { wots, auth } = xmssSign(ctx, root, skSeed, idxLeaf, htAdrs);
    for (let i = 0; i < wots.length; i++) {
      sig.set(wots[i], pos);
      pos += SLH_N;
    }
    for (let i = 0; i < auth.length; i++) {
      sig.set(auth[i], pos);
      pos += SLH_N;
    }
    root = xmssPkFromSig(ctx, idxLeaf, wots, auth, root, htAdrs);
    idxLeaf = Number(idxTree & ((1n << BigInt(SLH_H_PRIME)) - 1n));
    idxTree >>= BigInt(SLH_H_PRIME);
  }
  return sig;
}

export function slhVerify(pkInput, msgInput, sigInput) {
  const pk = typeof pkInput === 'string' ? hexToBytes(pkInput) : new Uint8Array(pkInput);
  const sig = typeof sigInput === 'string' ? hexToBytes(sigInput) : new Uint8Array(sigInput);
  if (pk.length !== SLH_PK_BYTES || sig.length !== SLH_SIG_BYTES) return false;
  const msg = typeof msgInput === 'string' && /^0x[0-9a-fA-F]+$/.test(msgInput)
    ? hexToBytes(msgInput)
    : msgInput instanceof Uint8Array
      ? msgInput
      : utf8ToBytes(msgInput);

  const pkSeed = pk.subarray(0, 16);
  const pkRoot = pk.subarray(16, 32);
  const ctx = new Sha2Ctx(pkSeed);

  const r = sig.subarray(0, SLH_N);
  const digest = ctx.hMsg(r, pkRoot, msg);
  let { md, idxTree, idxLeaf } = splitDigest(digest);

  const forsCount = SLH_K * (1 + SLH_A);
  let off = SLH_N;
  const forsSig = new Array(forsCount);
  for (let i = 0; i < forsCount; i++) {
    forsSig[i] = sig.subarray(off, off + SLH_N);
    off += SLH_N;
  }

  const adrs = new Adrs();
  adrs.setTreeAddress(idxTree);
  adrs.setTypeAndClear(ADRS_FORS_TREE);
  adrs.setKeyPairAddress(idxLeaf);

  let node = forsPkFromSig(ctx, forsSig, md, adrs);

  for (let j = 0; j < SLH_D; j++) {
    const wotsSig = new Array(SLH_LEN);
    for (let i = 0; i < SLH_LEN; i++) {
      wotsSig[i] = sig.subarray(off, off + SLH_N);
      off += SLH_N;
    }
    const auth = new Array(SLH_H_PRIME);
    for (let i = 0; i < SLH_H_PRIME; i++) {
      auth[i] = sig.subarray(off, off + SLH_N);
      off += SLH_N;
    }
    const htAdrs = new Adrs();
    htAdrs.setLayerAddress(j);
    htAdrs.setTreeAddress(idxTree);
    node = xmssPkFromSig(ctx, idxLeaf, wotsSig, auth, node, htAdrs);
    idxLeaf = Number(idxTree & ((1n << BigInt(SLH_H_PRIME)) - 1n));
    idxTree >>= BigInt(SLH_H_PRIME);
  }

  for (let i = 0; i < SLH_N; i++) {
    if (node[i] !== pkRoot[i]) return false;
  }
  return true;
}

// Bech32m encoding matching rust-crypto/src/pq_settlement_chain.rs
function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (let i = 0; i < values.length; i++) {
    const top = chk >>> 25;
    chk = (((chk & 0x01ffffff) << 5) ^ values[i]) >>> 0;
    for (let b = 0; b < 5; b++) {
      if ((top >>> b) & 1) chk = (chk ^ GEN[b]) >>> 0;
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (let i = 0; i < data.length; i++) {
    const v = data[i];
    acc = (acc << fromBits) | v;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad && bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  return ret;
}

export function derivePqAddress(pkInput) {
  const pk = typeof pkInput === 'string' ? hexToBytes(pkInput) : new Uint8Array(pkInput);
  if (pk.length !== SLH_PK_BYTES) throw new Error('Expected 32-byte SLH-DSA public key');
  const hash = sha256(concatBytes([utf8ToBytes('LSS-PQ-ADDR-V1'), pk]));
  const addr20 = hash.subarray(0, 20);
  const data = convertBits(addr20, 8, 5, true);
  const vals = [...hrpExpand('pq'), ...data, 0, 0, 0, 0, 0, 0];
  const pm = (bech32Polymod(vals) ^ BECH32M_CONST) >>> 0;
  let out = 'pq1';
  for (let i = 0; i < data.length; i++) out += BECH32_CHARSET[data[i]];
  for (let i = 0; i < 6; i++) out += BECH32_CHARSET[(pm >>> (5 * (5 - i))) & 31];
  return out;
}

function lenPrefixedUtf8(str) {
  const b = utf8ToBytes(str || '');
  return concatBytes([u32be(b.length), b]);
}

export function computePqTxDigest(tx) {
  return sha256(
    concatBytes([
      utf8ToBytes('LSS-PQ-TX-V1'),
      u64be(tx.chainId),
      lenPrefixedUtf8(tx.txType),
      lenPrefixedUtf8(tx.fromAddress),
      u64be(tx.nonce),
      lenPrefixedUtf8(tx.assetSymbol),
      u64be(tx.amountUnits),
      lenPrefixedUtf8(tx.toAddress || ''),
      lenPrefixedUtf8(tx.destChain || ''),
      lenPrefixedUtf8(tx.destAddress || ''),
      lenPrefixedUtf8(tx.memo || ''),
      u64be(tx.timestampSecs),
    ])
  );
}
