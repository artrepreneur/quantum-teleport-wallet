// Stateless-only SHRINCS / BIP-360 signer-side safety primitives (v0.2.11).
// Implements the SHRINCS wallet implementation checklist rules for stateless signing,
// 24-word (256-bit) seed hardening, domain-separated 48-byte key triples,
// lowest-valid-counter WOTS+C grinding, 5,777-byte stateless witness planning,
// hybrid key nonce/seed isolation, and offline full-P2MR script-tree verification.
//
// NOTE: SHRINCS (PR #2407) and CHECKSIGMUX remain unmerged Bitcoin draft specs.
// Mainnet bc1z P2MR outputs remain strictly locked until consensus activation.

import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  hmacSha256,
  sha256,
  u32be,
  u64be,
  utf8ToBytes,
} from './sha256.js';
import {
  buildDefaultWalletP2mrTree,
  encodeP2mrAddress,
} from './bip360_bip361.js';

export const SHRINCS_DEFAULT_MODE = 'STATELESS_ONLY';
export const SHRINCS_STATELESS_WITNESS_BYTES = 5777;
export const TAPSCRIPT_MAX_STACK_ITEM_BYTES = 520;
export const SHRINCS_STATELESS_MAX_SIGS = 1n << 40n; // 2^40 theoretical stateless cap
export const SHRINCS_WALLET_ROTATION_ADVISORY = 1024; // Rotate keys long before 2^40
export const SHRINCS_WALLET_ROTATION_HARD_CAP = 65536;
export const SHRINCS_MIN_RECOMMENDED_ENTROPY_BITS = 256; // 24-word BIP-39 phrase

const SEED48_DOMAIN_PREFIX = 'QT-SHRINCS-SEED48-V1';
const RANDOMIZER_DOMAIN_PREFIX = 'QT-SHRINCS-RAND-V1';
const WOTSC_DOMAIN_PREFIX = 'QT-SHRINCS-WOTSC-V1';

function toKeyBytes(input, label = 'input') {
  if (input instanceof Uint8Array) return input;
  if (typeof input === 'string') {
    const clean = input.trim();
    if (/^(0x)?[0-9a-fA-F]+$/.test(clean) && clean.replace(/^0x/, '').length % 2 === 0) {
      return hexToBytes(clean);
    }
    throw new Error(`Invalid ${label}: expected Uint8Array or hex string`);
  }
  throw new Error(`Invalid ${label}: expected Uint8Array or hex string`);
}

function toMessageBytes(input, label = 'message') {
  if (input instanceof Uint8Array) return input;
  if (typeof input === 'string') {
    // Never auto-guess raw hex for plain UTF-8 strings (e.g. "deadbeef" stays UTF-8 unless explicitly Uint8Array).
    return utf8ToBytes(input);
  }
  throw new Error(`Invalid ${label}: expected Uint8Array or UTF-8 string`);
}

function hasSubsliceOverlap(a, b, windowLen = 8) {
  if (!a || !b || a.length < windowLen || b.length < windowLen) return false;
  for (let i = 0; i <= a.length - windowLen; i++) {
    for (let j = 0; j <= b.length - windowLen; j++) {
      let match = true;
      for (let k = 0; k < windowLen; k++) {
        if (a[i + k] !== b[j + k]) {
          match = false;
          break;
        }
      }
      if (match) return true;
    }
  }
  return false;
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Derive a domain-separated 48-byte PQ key triple (skSeed || skPrf || pkSeed)
 * per keyIndex and per fixed pruning/parameter setting.
 *
 * Uses explicit uint32 length prefixes for `setting` and `pruningMode` to prevent
 * delimiter-collision ambiguity (e.g. ("A|B","C") vs ("A","B|C")).
 */
export function deriveShrincsKeySeed48(masterSeedInput, opts = {}) {
  const masterSeed = toKeyBytes(masterSeedInput, 'masterSeed');
  if (masterSeed.length < 32) {
    throw new Error('masterSeed must be at least 32 bytes');
  }
  const keyIndex = Number(opts.keyIndex ?? 0);
  if (!Number.isInteger(keyIndex) || keyIndex < 0 || keyIndex > 0xffffffff) {
    throw new Error('keyIndex must be an integer between 0 and 2^32-1');
  }
  const setting = String(opts.setting || 'SHRINCS-STATELESS-V1').trim();
  const pruningMode = String(opts.pruningMode || 'unpruned').trim();
  if (!setting || !pruningMode) {
    throw new Error('setting and pruningMode must be non-empty strings');
  }

  const settingBytes = utf8ToBytes(setting);
  const pruningBytes = utf8ToBytes(pruningMode);
  const domainHeader = concatBytes([
    utf8ToBytes(SEED48_DOMAIN_PREFIX),
    u32be(settingBytes.length),
    settingBytes,
    u32be(pruningBytes.length),
    pruningBytes,
    u32be(keyIndex),
  ]);

  const skSeed = sha256(concatBytes([domainHeader, new Uint8Array([0x01]), masterSeed])).subarray(0, 16);
  const skPrf = sha256(concatBytes([domainHeader, new Uint8Array([0x02]), masterSeed])).subarray(0, 16);
  const pkSeed = sha256(concatBytes([domainHeader, new Uint8Array([0x03]), masterSeed])).subarray(0, 16);
  const seed48 = concatBytes([skSeed, skPrf, pkSeed]);

  return {
    mode: SHRINCS_DEFAULT_MODE,
    setting,
    pruningMode,
    keyIndex,
    skSeed,
    skPrf,
    pkSeed,
    seed48,
    skSeedHex: '0x' + bytesToHex(skSeed),
    skPrfHex: '0x' + bytesToHex(skPrf),
    pkSeedHex: '0x' + bytesToHex(pkSeed),
    seed48Hex: '0x' + bytesToHex(seed48),
  };
}

/**
 * Derive a deterministic 16-byte signing randomizer bound to:
 * secret key PRF (skPrf), public seed (pkSeed), message, context string,
 * and (only if explicitly supplied in stateful research mode) one-time key position.
 */
export function deriveShrincsRandomizer({
  skPrf,
  pkSeed,
  message,
  context = 'SHRINCS-STATELESS-SIGN',
  statePosition = null,
}) {
  const skPrfBytes = toKeyBytes(skPrf, 'skPrf');
  const pkSeedBytes = toKeyBytes(pkSeed, 'pkSeed');
  const msgBytes = toMessageBytes(message, 'message');
  const ctxBytes = utf8ToBytes(String(context || ''));

  if (skPrfBytes.length !== 16) throw new Error('skPrf must be 16 bytes');
  if (pkSeedBytes.length !== 16) throw new Error('pkSeed must be 16 bytes');
  if (ctxBytes.length === 0) throw new Error('context string must be non-empty');

  const parts = [
    utf8ToBytes(RANDOMIZER_DOMAIN_PREFIX),
    pkSeedBytes,
    u32be(ctxBytes.length),
    ctxBytes,
  ];
  if (statePosition !== null && statePosition !== undefined) {
    const posBig = BigInt(statePosition);
    if (posBig < 0n) throw new Error('statePosition must be non-negative');
    parts.push(new Uint8Array([0x01]), u64be(posBig));
  } else {
    parts.push(new Uint8Array([0x00]));
  }
  parts.push(u32be(msgBytes.length), msgBytes);

  return hmacSha256(skPrfBytes, concatBytes(parts)).subarray(0, 16);
}

/**
 * Compute base-16 (w=16) nibble digits and their sum for WOTS+C grinding.
 */
function wotsCDigits(digestBytes, len = 32) {
  const digits = new Uint8Array(len);
  let sum = 0;
  for (let i = 0; i < len; i++) {
    const b = digestBytes[i >> 1];
    const d = (i & 1) === 0 ? (b >>> 4) & 0x0f : b & 0x0f;
    digits[i] = d;
    sum += d;
  }
  return { digits, sum };
}

function wotsCHash(pkSeedBytes, adrsBytes, msgBytes, counter) {
  return sha256(
    concatBytes([
      utf8ToBytes(WOTSC_DOMAIN_PREFIX),
      pkSeedBytes,
      adrsBytes,
      u32be(counter),
      msgBytes,
    ])
  );
}

/**
 * Interim research helper for WOTS+C lowest-valid-counter grinding.
 * NOTE: Draft SHRINCS PR #2407 uses WOTS+C with a 16-bit counter in stateful mode only
 * (not stateless mode) with draft-specific tweakable hashes; this helper is NOT wire-compatible
 * with PR #2407 and is provided solely as a minimal-counter grinding reference utility.
 */
export function findLowestWotsCCounter(pkSeedInput, adrsInput, msgInput, opts = {}) {
  const pkSeed = toKeyBytes(pkSeedInput, 'pkSeed');
  const adrs = toKeyBytes(adrsInput, 'adrs');
  const msg = toMessageBytes(msgInput, 'msg');
  const len = Number(opts.len ?? 32);
  const targetSum = Number(opts.targetSum ?? Math.floor((len * 15) / 2));
  const maxCounter = Number(opts.maxCounter ?? 1 << 18);

  if (len <= 0 || len > 64 || len % 2 !== 0) {
    throw new Error('WOTS+C len must be an even integer in [2, 64]');
  }
  for (let counter = 0; counter <= maxCounter; counter++) {
    const h = wotsCHash(pkSeed, adrs, msg, counter);
    const { digits, sum } = wotsCDigits(h, len);
    if (sum === targetSum) {
      return {
        counter,
        digits,
        sum,
        targetSum,
        digestHex: '0x' + bytesToHex(h),
        isMinimal: true,
      };
    }
  }
  throw new Error(`No valid WOTS+C grinding counter found within 0..${maxCounter}`);
}

/**
 * Verify a WOTS+C grinding counter.
 * - Verifiers accept any valid counter meeting targetSum (`valid: true`).
 * - When `requireMinimal: true` (for signer-side self-audit), rejects non-minimal counters.
 */
export function verifyWotsCCounter(pkSeedInput, adrsInput, msgInput, counter, opts = {}) {
  const pkSeed = toKeyBytes(pkSeedInput, 'pkSeed');
  const adrs = toKeyBytes(adrsInput, 'adrs');
  const msg = toMessageBytes(msgInput, 'msg');
  const len = Number(opts.len ?? 32);
  const targetSum = Number(opts.targetSum ?? Math.floor((len * 15) / 2));

  if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
    return { valid: false, isMinimal: false, reason: 'Counter out of uint32 range' };
  }
  const h = wotsCHash(pkSeed, adrs, msg, counter);
  const { digits, sum } = wotsCDigits(h, len);
  if (sum !== targetSum) {
    return {
      valid: false,
      isMinimal: false,
      sum,
      targetSum,
      reason: `Digit sum ${sum} != targetSum ${targetSum}`,
    };
  }
  if (opts.requireMinimal) {
    for (let c = 0; c < counter; c++) {
      const earlier = wotsCDigits(wotsCHash(pkSeed, adrs, msg, c), len);
      if (earlier.sum === targetSum) {
        return {
          valid: true,
          isMinimal: false,
          lowestCounter: c,
          sum,
          targetSum,
          reason: `Non-minimal WOTS+C counter ${counter}; lowest valid counter is ${c}`,
        };
      }
    }
    return { valid: true, isMinimal: true, lowestCounter: counter, sum, targetSum, digits };
  }
  return { valid: true, isMinimal: null, sum, targetSum, digits };
}

/**
 * Assess stateless PQ key signature budget well below the 2^40 theoretical limit.
 */
export function assessPqKeySignatureBudget(signatureCount = 0) {
  const count = Number(signatureCount);
  if (!Number.isFinite(count) || !Number.isInteger(count) || count < 0) {
    throw new Error(`Invalid signatureCount: expected non-negative integer, got ${signatureCount}`);
  }
  return {
    mode: SHRINCS_DEFAULT_MODE,
    signatureCount: count,
    advisoryRotateAt: SHRINCS_WALLET_ROTATION_ADVISORY,
    hardCap: SHRINCS_WALLET_ROTATION_HARD_CAP,
    theoreticalLimit: SHRINCS_STATELESS_MAX_SIGS.toString(),
    rotateRecommended: count >= SHRINCS_WALLET_ROTATION_ADVISORY,
    blocked: count >= SHRINCS_WALLET_ROTATION_HARD_CAP,
  };
}

/**
 * Plan witness & vByte sizing for 5,777-byte SHRINCS stateless witnesses.
 */
export function estimateShrincsStatelessTxWeight({
  inputCount = 1,
  outputCount = 2,
  controlBlockBytes = 33,
  scriptBytes = 34,
} = {}) {
  const ins = Math.max(1, Number(inputCount || 1));
  const outs = Math.max(1, Number(outputCount || 1));
  const baseBytes = 10 + ins * 41 + outs * 43;
  const perInputWitnessBytes = 1 + 3 + SHRINCS_STATELESS_WITNESS_BYTES + 1 + scriptBytes + 1 + controlBlockBytes;
  const witnessBytes = 2 + ins * perInputWitnessBytes;
  const weightUnits = baseBytes * 4 + witnessBytes;
  const vbytes = Math.ceil(weightUnits / 4);
  return {
    statelessWitnessBytes: SHRINCS_STATELESS_WITNESS_BYTES,
    tapscriptCurrentItemLimitBytes: TAPSCRIPT_MAX_STACK_ITEM_BYTES,
    exceedsCurrentTapscriptLimit: SHRINCS_STATELESS_WITNESS_BYTES > TAPSCRIPT_MAX_STACK_ITEM_BYTES,
    requiresConsensusRuleChange: true,
    baseBytes,
    witnessBytes,
    weightUnits,
    vbytes,
  };
}

/**
 * Offline / hardware signer rule:
 * Rebuild the ENTIRE BIP-360 P2MR script tree locally from seed-derived public keys
 * (both everyday PQ leaf AND backup/fallback leaf), compute the exact Merkle root
 * and address on-device, and reject any host-supplied root or leaf mismatch.
 */
export function verifyOfflineP2mrTree({
  slhPk32,
  btcFallbackPub33,
  network = 'bip360-simnet',
  hostClaimedRootHex = '',
  hostClaimedAddress = '',
  hostClaimedLeaves = null,
}) {
  const rebuiltTree = buildDefaultWalletP2mrTree(slhPk32, btcFallbackPub33);
  const rebuiltAddr = encodeP2mrAddress(rebuiltTree.root32, network);
  const errors = [];
  const hasHostClaim = Boolean(
    String(hostClaimedRootHex || '').trim() ||
    String(hostClaimedAddress || '').trim() ||
    Array.isArray(hostClaimedLeaves)
  );
  if (!hasHostClaim) {
    errors.push(
      'NO_HOST_CLAIM_PROVIDED: Rebuilt tree locally, but no host-claimed root, address, or leaves were supplied to verify.'
    );
  }

  if (hostClaimedRootHex) {
    const cleanHost = String(hostClaimedRootHex).trim().replace(/^0x/i, '').toLowerCase();
    const expected = rebuiltTree.rootHex.replace(/^0x/i, '').toLowerCase();
    if (cleanHost !== expected) {
      errors.push(
        `HOST_ROOT_MISMATCH: Host supplied Merkle root 0x${cleanHost}, but offline seed rebuilt 0x${expected}. Refusing host-chosen root.`
      );
    }
  }

  if (hostClaimedAddress) {
    const cleanAddr = String(hostClaimedAddress).trim().toLowerCase();
    if (cleanAddr !== rebuiltAddr.address.toLowerCase()) {
      errors.push(
        `HOST_ADDRESS_MISMATCH: Host supplied P2MR address ${hostClaimedAddress}, but offline seed rebuilt ${rebuiltAddr.address}.`
      );
    }
  }

  if (Array.isArray(hostClaimedLeaves)) {
    if (hostClaimedLeaves.length !== rebuiltTree.leaves.length) {
      errors.push(
        `HOST_LEAF_COUNT_MISMATCH: Expected ${rebuiltTree.leaves.length} script-tree leaves (including backup leaf), got ${hostClaimedLeaves.length}.`
      );
    } else {
      for (let i = 0; i < rebuiltTree.leaves.length; i++) {
        const exp = rebuiltTree.leaves[i];
        const got = hostClaimedLeaves[i] || {};
        const gotScript = String(got.scriptHex || '').trim().replace(/^0x/i, '').toLowerCase();
        const hasVer = got.leafVersion !== undefined && got.leafVersion !== null && got.leafVersion !== '';
        const gotVer = hasVer ? Number(got.leafVersion) : NaN;
        if (gotScript !== exp.scriptHex.toLowerCase() || !Number.isInteger(gotVer) || gotVer !== exp.leafVersion) {
          errors.push(
            `HOST_LEAF_MISMATCH at leaf[${i}] (${exp.label}): Host leaf does not match offline seed-derived script/version.`
          );
        }
      }
    }
  }

  return {
    verified: errors.length === 0,
    errors,
    rebuiltRootHex: rebuiltTree.rootHex,
    rebuiltAddress: rebuiltAddr.address,
    rebuiltScriptPubKeyHex: rebuiltAddr.scriptPubKeyHex,
    leavesVerified: rebuiltTree.leaves.length,
    leaves: rebuiltTree.leaves.map((l) => ({
      index: l.index,
      label: l.label,
      leafVersion: l.leafVersion,
      scriptHex: l.scriptHex,
      leafHashHex: l.leafHashHex,
      merklePathHex: l.merklePathHex,
    })),
  };
}

/**
 * Hybrid key isolation check: verify classical secp256k1 secret/nonce
 * shares zero state or bytes with PQ secret seed / PRF / randomizer.
 */
export function assertHybridKeyIsolation({
  classicalPriv32,
  classicalNonce32,
  pqSkSeed16,
  pqSkPrf16,
  pqRandomizer16,
  previousClassicalNonces = [],
  previousPqRandomizers = [],
}) {
  const cPriv = toKeyBytes(classicalPriv32, 'classicalPriv32');
  const cNonce = toKeyBytes(classicalNonce32, 'classicalNonce32');
  const pSeed = toKeyBytes(pqSkSeed16, 'pqSkSeed16');
  const pPrf = toKeyBytes(pqSkPrf16, 'pqSkPrf16');
  const pRand = toKeyBytes(pqRandomizer16, 'pqRandomizer16');

  if (hasSubsliceOverlap(cPriv, pSeed, 8)) {
    throw new Error('HYBRID_ISOLATION_VIOLATION: Classical private key overlaps PQ skSeed');
  }
  if (hasSubsliceOverlap(cPriv, pPrf, 8)) {
    throw new Error('HYBRID_ISOLATION_VIOLATION: Classical private key overlaps PQ skPrf');
  }
  if (hasSubsliceOverlap(cNonce, pRand, 8)) {
    throw new Error('HYBRID_ISOLATION_VIOLATION: Classical nonce overlaps PQ randomizer');
  }
  if (hasSubsliceOverlap(pSeed, pPrf, 8)) {
    throw new Error('HYBRID_ISOLATION_VIOLATION: PQ skSeed and skPrf must be independent');
  }
  const seenClassical = new Set([bytesToHex(cNonce)]);
  for (const prev of previousClassicalNonces || []) {
    const prevBytes = toKeyBytes(prev, 'previousClassicalNonce');
    const hex = bytesToHex(prevBytes);
    if (seenClassical.has(hex) || hasSubsliceOverlap(prevBytes, pRand, 8)) {
      throw new Error('HYBRID_ISOLATION_VIOLATION: Classical signing nonce reused or overlaps PQ randomizer');
    }
    seenClassical.add(hex);
  }
  const seenPq = new Set([bytesToHex(pRand)]);
  for (const prev of previousPqRandomizers || []) {
    const prevBytes = toKeyBytes(prev, 'previousPqRandomizer');
    const hex = bytesToHex(prevBytes);
    if (seenPq.has(hex) || hasSubsliceOverlap(cNonce, prevBytes, 8)) {
      throw new Error('HYBRID_ISOLATION_VIOLATION: PQ signing randomizer reused or overlaps classical nonce');
    }
    seenPq.add(hex);
  }
  return { isolated: true };
}
