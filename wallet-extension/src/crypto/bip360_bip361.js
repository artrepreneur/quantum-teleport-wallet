// BIP 360 (Pay-to-Merkle-Root, witness version 2 `bc1z`/`tb1z`/`bcrt1z`) &
// BIP 361 (Post-Quantum Migration & Legacy Signature Sunset Policy Engine).

import { bytesToHex, concatBytes, hexToBytes, sha256, taggedHash, utf8ToBytes } from './sha256.js';

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

export const BIP360_TAPSCRIPT_LEAF_VERSION = 0xc0;
export const BIP360_PQ_LEAF_VERSION = 0xc2; // Experimental simnet SLH-DSA leaf marker

export function hrpForNetwork(network = 'bip360-simnet') {
  const n = String(network || '').toLowerCase();
  if (n === 'mainnet' || n === 'bitcoin') return 'bc';
  if (n === 'testnet4' || n === 'testnet3' || n === 'testnet' || n === 'signet' || n === 'signet-bip360') {
    return 'tb';
  }
  return 'bcrt';
}

function polymod(values) {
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

export function convertBits(data, fromBits, toBits, pad = true) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (let i = 0; i < data.length; i++) {
    const v = data[i];
    if (v < 0 || v >> fromBits !== 0) throw new Error('convertBits value out of range');
    acc = (acc << fromBits) | v;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid convertBits padding');
  }
  return new Uint8Array(ret);
}

export function bech32Encode(hrp, data5, isBech32m = true) {
  const specConst = isBech32m ? BECH32M_CONST : BECH32_CONST;
  const vals = [...hrpExpand(hrp), ...data5, 0, 0, 0, 0, 0, 0];
  const pm = (polymod(vals) ^ specConst) >>> 0;
  let out = `${hrp}1`;
  for (let i = 0; i < data5.length; i++) out += BECH32_CHARSET[data5[i]];
  for (let i = 0; i < 6; i++) out += BECH32_CHARSET[(pm >>> (5 * (5 - i))) & 31];
  return out;
}

export function bech32Decode(str) {
  const s = String(str || '').trim();
  const lower = s.toLowerCase();
  if (s !== lower && s !== s.toUpperCase()) throw new Error('Mixed case Bech32 address');
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length || lower.length > 90) {
    throw new Error('Invalid Bech32 length');
  }
  const hrp = lower.slice(0, pos);
  const dataPart = lower.slice(pos + 1);
  const vals = [];
  for (let i = 0; i < dataPart.length; i++) {
    const idx = BECH32_CHARSET.indexOf(dataPart[i]);
    if (idx === -1) throw new Error(`Invalid Bech32 char '${dataPart[i]}'`);
    vals.push(idx);
  }
  const pm = polymod([...hrpExpand(hrp), ...vals]);
  let isBech32m;
  if (pm === BECH32M_CONST) isBech32m = true;
  else if (pm === BECH32_CONST) isBech32m = false;
  else throw new Error('Invalid Bech32 checksum');

  return {
    hrp,
    data5: new Uint8Array(vals.slice(0, -6)),
    isBech32m,
  };
}

export function segwitEncode(hrp, version, programBytes) {
  if (version < 0 || version > 16) throw new Error(`Invalid SegWit version ${version}`);
  const prog = programBytes instanceof Uint8Array ? programBytes : hexToBytes(programBytes);
  const data5 = convertBits(prog, 8, 5, true);
  const full = new Uint8Array(1 + data5.length);
  full[0] = version;
  full.set(data5, 1);
  return bech32Encode(hrp, full, version !== 0);
}

export function segwitDecode(addr) {
  const { hrp, data5, isBech32m } = bech32Decode(addr);
  if (hrp !== 'bc' && hrp !== 'tb' && hrp !== 'bcrt') {
    throw new Error(`Unsupported Bitcoin SegWit HRP '${hrp}'`);
  }
  if (data5.length < 1) throw new Error('Empty SegWit payload');
  const version = data5[0];
  if (version > 16) throw new Error(`Invalid SegWit version ${version}`);
  if (version === 0 && isBech32m) throw new Error('SegWit v0 must use Bech32, not Bech32m');
  if (version !== 0 && !isBech32m) throw new Error('SegWit v1+ must use Bech32m');
  const program = convertBits(data5.subarray(1), 5, 8, false);
  if (program.length < 2 || program.length > 40) throw new Error('Invalid SegWit program length');
  if (version === 0 && program.length !== 20 && program.length !== 32) {
    throw new Error('SegWit v0 program must be 20 or 32 bytes');
  }
  if ((version === 1 || version === 2) && program.length !== 32) {
    throw new Error(`SegWit v${version} program must be 32 bytes`);
  }
  return { hrp, version, program, isBech32m };
}

// --- BIP 360: Pay-to-Merkle-Root (P2MR, witness v2, NO key path) ---

function compactSize(n) {
  if (n < 0xfd) return new Uint8Array([n]);
  if (n <= 0xffff) return new Uint8Array([0xfd, n & 0xff, (n >> 8) & 0xff]);
  throw new Error('Script size too large');
}

export function tapLeafHash(leafVersion, scriptBytes) {
  const s = scriptBytes instanceof Uint8Array ? scriptBytes : hexToBytes(scriptBytes);
  return taggedHash('TapLeaf', concatBytes([new Uint8Array([leafVersion & 0xfe]), compactSize(s.length), s]));
}

function compareBytesLex(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export function tapBranchHash(a32, b32) {
  return compareBytesLex(a32, b32) <= 0
    ? taggedHash('TapBranch', concatBytes([a32, b32]))
    : taggedHash('TapBranch', concatBytes([b32, a32]));
}

export function buildP2mrScriptTree(leavesInput) {
  if (!Array.isArray(leavesInput) || leavesInput.length === 0) {
    throw new Error('BIP 360 P2MR script tree requires at least 1 leaf');
  }
  const leaves = leavesInput.map((leaf, idx) => {
    const ver = (leaf.leafVersion ?? BIP360_TAPSCRIPT_LEAF_VERSION) & 0xfe;
    const scriptBytes = leaf.script instanceof Uint8Array ? leaf.script : hexToBytes(leaf.scriptHex || leaf.script);
    const hash = tapLeafHash(ver, scriptBytes);
    return {
      index: idx,
      label: leaf.label || `leaf_${idx}`,
      leafVersion: ver,
      script: scriptBytes,
      scriptHex: bytesToHex(scriptBytes),
      leafHash: hash,
      leafHashHex: '0x' + bytesToHex(hash),
      merklePath: [],
    };
  });

  function buildNode(indices) {
    if (indices.length === 1) {
      return leaves[indices[0]].leafHash;
    }
    const mid = Math.ceil(indices.length / 2);
    const leftIndices = indices.slice(0, mid);
    const rightIndices = indices.slice(mid);
    const leftHash = buildNode(leftIndices);
    const rightHash = buildNode(rightIndices);
    for (const i of leftIndices) leaves[i].merklePath.push(rightHash);
    for (const i of rightIndices) leaves[i].merklePath.push(leftHash);
    return tapBranchHash(leftHash, rightHash);
  }

  const root32 = buildNode(leaves.map((_, i) => i));
  return {
    root32,
    rootHex: '0x' + bytesToHex(root32),
    leaves: leaves.map((l) => ({
      ...l,
      merklePathHex: l.merklePath.map((p) => '0x' + bytesToHex(p)),
    })),
  };
}

export function buildDefaultWalletP2mrTree(slhPk32, btcFallbackPub33Or32) {
  const slhPk = slhPk32 instanceof Uint8Array ? slhPk32 : hexToBytes(slhPk32);
  const btcPubRaw = btcFallbackPub33Or32 instanceof Uint8Array ? btcFallbackPub33Or32 : hexToBytes(btcFallbackPub33Or32);
  if (slhPk.length !== 32) throw new Error('Expected 32-byte SLH-DSA public key for PQ P2MR leaf');
  if (btcPubRaw.length !== 33 && btcPubRaw.length !== 32) {
    throw new Error('Expected 32-byte x-only or 33-byte compressed pubkey for BIP-342 fallback P2MR leaf');
  }
  // BIP 342 Tapscript requires a 32-byte x-only pubkey (33-byte keys are unknown key types that succeed trivially).
  const btcXOnly32 = btcPubRaw.length === 33 ? btcPubRaw.subarray(1, 33) : btcPubRaw;

  // Experimental simnet-only PQ placeholder leaf (NOT for mainnet: leaf version 0xc2 & opcode 0xb8 are unactivated draft placeholders).
  const pqScript = concatBytes([new Uint8Array([32]), slhPk, new Uint8Array([0xb8])]);
  // BIP 342 Tapscript fallback leaf: <32B x-only pubkey> OP_CHECKSIG (0xac)
  const tapscriptFallback = concatBytes([new Uint8Array([32]), btcXOnly32, new Uint8Array([0xac])]);

  return buildP2mrScriptTree([
    { label: 'PQ_SLHDSA_128S_LEAF', leafVersion: BIP360_PQ_LEAF_VERSION, script: pqScript },
    { label: 'SEGWIT_FALLBACK_LEAF', leafVersion: BIP360_TAPSCRIPT_LEAF_VERSION, script: tapscriptFallback },
  ]);
}

export function assertP2mrSendSafe(network = 'bip360-simnet', bip360MainnetActive = false) {
  const n = String(network || '').toLowerCase();
  if ((n === 'mainnet' || n === 'bitcoin' || n === 'bc') && !bip360MainnetActive) {
    throw new Error(
      'ERR_BIP360_MAINNET_NOT_ACTIVATED: Witness v2 (bc1z P2MR) is not yet soft-fork activated on Bitcoin mainnet and would be anyone-can-spend. Use regtest / bip360-simnet or single-use P2WPKH/P2WSH on mainnet.'
    );
  }
}

export function encodeP2mrAddress(root32Input, network = 'bip360-simnet') {
  const root32 = root32Input instanceof Uint8Array ? root32Input : hexToBytes(root32Input);
  if (root32.length !== 32) throw new Error('P2MR Merkle root must be 32 bytes');
  const hrp = hrpForNetwork(network);
  const address = segwitEncode(hrp, 2, root32);
  return {
    address,
    witnessVersion: 2,
    hrp,
    merkleRootHex: '0x' + bytesToHex(root32),
    // OP_2 (0x52) OP_PUSHBYTES_32 (0x20) <32-byte Merkle root>
    scriptPubKeyHex: '5220' + bytesToHex(root32),
  };
}

// BIP 360 Control Block omits Taproot's 32-byte internal public key `P`:
// [controlByte(1B) || path(32*m)] where parity LSB MUST be 1 per BIP 360 spec.
export function buildP2mrControlBlock(leafVersion, merklePath = []) {
  const controlByte = (leafVersion & 0xfe) | 0x01;
  const parts = [new Uint8Array([controlByte])];
  for (const node of merklePath) {
    const b = node instanceof Uint8Array ? node : hexToBytes(node);
    if (b.length !== 32) throw new Error('Control block Merkle node must be 32 bytes');
    parts.push(b);
  }
  return concatBytes(parts);
}

export function verifyP2mrControlBlock(root32Input, leafScriptInput, controlBlockInput, opts = {}) {
  const root32 = root32Input instanceof Uint8Array ? root32Input : hexToBytes(root32Input);
  const cb = controlBlockInput instanceof Uint8Array ? controlBlockInput : hexToBytes(controlBlockInput);
  if (root32.length !== 32 || cb.length < 1 || (cb.length - 1) % 32 !== 0) {
    return false;
  }
  const depth = (cb.length - 1) / 32;
  if (depth > 128) return false;
  if ((cb[0] & 0x01) !== 1) return false;
  if (opts.disallowDepthZero && depth === 0) return false;

  const leafVersion = cb[0] & 0xfe;
  let k = tapLeafHash(leafVersion, leafScriptInput);
  for (let off = 1; off < cb.length; off += 32) {
    k = tapBranchHash(k, cb.subarray(off, off + 32));
  }
  for (let i = 0; i < 32; i++) {
    if (k[i] !== root32[i]) return false;
  }
  return true;
}

export function buildP2mrFromSpecTree(scriptTree, opts = {}) {
  if (opts.internalPubkey) {
    throw new Error('P2MR does not support internal pubkeys');
  }
  if (!scriptTree || (Array.isArray(scriptTree) && scriptTree.length === 0)) {
    throw new Error('P2MR requires a script tree with at least one leaf');
  }

  const leaves = [];
  function walk(node) {
    if (!node) {
      throw new Error('P2MR requires a script tree with at least one leaf');
    }
    if (!Array.isArray(node)) {
      const ver = (node.leafVersion ?? BIP360_TAPSCRIPT_LEAF_VERSION) & 0xfe;
      const scriptBytes =
        node.script instanceof Uint8Array ? node.script : hexToBytes(node.scriptHex || node.script);
      const leafHash = tapLeafHash(ver, scriptBytes);
      const leafObj = {
        id: node.id ?? leaves.length,
        label: node.label || `leaf_${leaves.length}`,
        leafVersion: ver,
        script: scriptBytes,
        scriptHex: bytesToHex(scriptBytes),
        leafHash,
        leafHashHex: bytesToHex(leafHash),
        merklePath: [],
      };
      leaves.push(leafObj);
      return { hash: leafHash, leaves: [leafObj] };
    }
    if (node.length === 0) {
      throw new Error('P2MR requires a script tree with at least one leaf');
    }
    if (node.length === 1) {
      return walk(node[0]);
    }
    const [leftNode, rightNode] =
      node.length === 2
        ? [node[0], node[1]]
        : [
            node.slice(0, Math.ceil(node.length / 2)),
            node.slice(Math.ceil(node.length / 2)),
          ];
    const left = walk(leftNode);
    const right = walk(rightNode);
    for (const l of left.leaves) l.merklePath.push(right.hash);
    for (const l of right.leaves) l.merklePath.push(left.hash);
    return {
      hash: tapBranchHash(left.hash, right.hash),
      leaves: [...left.leaves, ...right.leaves],
    };
  }

  const root = walk(scriptTree);
  const net = opts.network || 'mainnet';
  const enc = encodeP2mrAddress(root.hash, net);
  const scriptPathControlBlocks = leaves.map((l) =>
    bytesToHex(buildP2mrControlBlock(l.leafVersion, l.merklePath))
  );
  return {
    leafHashes: leaves.map((l) => l.leafHashHex),
    merkleRoot: bytesToHex(root.hash),
    root32: root.hash,
    scriptPubKey: enc.scriptPubKeyHex,
    bip350Address: enc.address,
    scriptPathControlBlocks,
    leaves: leaves.map((l) => ({
      ...l,
      merklePathHex: l.merklePath.map((p) => '0x' + bytesToHex(p)),
    })),
  };
}

export function validateP2mrWitnessStack(witnessProgram32Input, witnessStackInput) {
  const q32 =
    witnessProgram32Input instanceof Uint8Array
      ? witnessProgram32Input
      : hexToBytes(witnessProgram32Input);
  if (q32.length !== 32) {
    return { valid: false, error: 'witness program must be 32 bytes' };
  }
  if (!Array.isArray(witnessStackInput) || witnessStackInput.length === 0) {
    return { valid: false, error: 'empty witness' };
  }
  const toBytes = (el) =>
    el instanceof Uint8Array ? el : typeof el === 'string' && el.length > 0 ? hexToBytes(el) : new Uint8Array(0);
  const stack = witnessStackInput.map(toBytes);
  if (stack.length < 2) {
    return { valid: false, error: 'fewer than two witness elements' };
  }
  let hasAnnex = false;
  let effective = stack;
  const last = stack[stack.length - 1];
  if (last.length > 0 && last[0] === 0x50) {
    if (stack.length === 2) {
      return { valid: false, error: 'annex with fewer than two remaining witness elements' };
    }
    hasAnnex = true;
    effective = stack.slice(0, -1);
  }
  if (effective.length < 2) {
    return { valid: false, error: 'fewer than two witness elements' };
  }
  const scriptBytes = effective[effective.length - 2];
  const controlBlock = effective[effective.length - 1];
  if (controlBlock.length < 1 || (controlBlock.length - 1) % 32 !== 0) {
    return { valid: false, error: 'invalid control block size' };
  }
  const depth = (controlBlock.length - 1) / 32;
  if (depth > 128) {
    return { valid: false, error: 'invalid control block size' };
  }
  if ((controlBlock[0] & 0x01) !== 1) {
    return { valid: false, error: 'invalid control byte' };
  }
  if (!verifyP2mrControlBlock(q32, scriptBytes, controlBlock)) {
    return { valid: false, error: 'witness program mismatch' };
  }
  return {
    valid: true,
    leafVersion: controlBlock[0] & 0xfe,
    depth,
    depthZeroAnyoneCanSpend: depth === 0,
    hasAnnex,
    scriptBytes,
    controlBlock,
    initialStack: effective.slice(0, -2),
  };
}

// --- BIP 361: Post-Quantum Migration & Legacy Signature Sunset Policy Engine ---

export function classifyBtcAddress(address) {
  const trim = String(address || '').trim();
  if (!trim) throw new Error('Empty Bitcoin address');

  if (/^(bc1|tb1|bcrt1)/i.test(trim)) {
    const dec = segwitDecode(trim);
    if (dec.version === 1 && dec.program.length === 32) {
      return {
        address: trim,
        type: 'P2TR',
        witnessVersion: 1,
        hrp: dec.hrp,
        exposesPubKeyInOutput: true,
        scriptPubKeyHex: '5120' + bytesToHex(dec.program),
      };
    }
    if (dec.version === 2 && dec.program.length === 32) {
      return {
        address: trim,
        type: 'P2MR',
        witnessVersion: 2,
        hrp: dec.hrp,
        exposesPubKeyInOutput: false,
        scriptPubKeyHex: '5220' + bytesToHex(dec.program),
      };
    }
    if (dec.version === 0 && dec.program.length === 20) {
      return {
        address: trim,
        type: 'P2WPKH',
        witnessVersion: 0,
        hrp: dec.hrp,
        exposesPubKeyInOutput: false,
        scriptPubKeyHex: '0014' + bytesToHex(dec.program),
      };
    }
    if (dec.version === 0 && dec.program.length === 32) {
      return {
        address: trim,
        type: 'P2WSH',
        witnessVersion: 0,
        hrp: dec.hrp,
        exposesPubKeyInOutput: false,
        scriptPubKeyHex: '0020' + bytesToHex(dec.program),
      };
    }
    return { address: trim, type: `SEGWIT_V${dec.version}`, witnessVersion: dec.version, hrp: dec.hrp };
  }

  if (/^[1mn][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(trim)) {
    return {
      address: trim,
      type: 'P2PKH',
      witnessVersion: null,
      hrp: trim.startsWith('1') ? 'bc' : 'tb',
      exposesPubKeyInOutput: false,
    };
  }
  if (/^[23][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(trim)) {
    return {
      address: trim,
      type: 'P2SH',
      witnessVersion: null,
      hrp: trim.startsWith('3') ? 'bc' : 'tb',
      exposesPubKeyInOutput: false,
    };
  }
  throw new Error(`Unrecognized Bitcoin address: ${trim}`);
}

export function classifyUtxoQuantumExposure(utxo, opts = {}) {
  const reusedSet = opts.reusedAddresses instanceof Set
    ? opts.reusedAddresses
    : new Set(opts.reusedAddresses || []);
  const cls = utxo.scriptType ? { type: utxo.scriptType, hrp: utxo.hrp } : classifyBtcAddress(utxo.address);
  const isReused = Boolean(utxo.addressReused || (utxo.address && reusedSet.has(utxo.address)));

  if (cls.type === 'P2TR' || cls.type === 'P2PK') {
    return {
      addressType: cls.type,
      exposureClass: 'EXPOSED_LONG',
      riskLevel: 'CRITICAL',
      migrationRecommended: true,
      note: `${cls.type} exposes raw classical public key directly on-chain before spend (vulnerable to Shor long-exposure attack).`,
    };
  }
  if (isReused) {
    return {
      addressType: cls.type,
      exposureClass: 'EXPOSED_LONG',
      riskLevel: 'CRITICAL',
      migrationRecommended: true,
      note: `Address ${utxo.address} was spent previously, leaving its public key permanently exposed on-chain.`,
    };
  }
  if (cls.type === 'P2PKH') {
    return {
      addressType: 'P2PKH',
      exposureClass: 'LEGACY_P2PKH_EXPOSED_ON_SPEND',
      riskLevel: 'HIGH',
      migrationRecommended: true,
      note: 'Legacy P2PKH targeted for BIP 361 Phase-A/B sunset; subject to ECDSA mempool spend-racing on spend.',
    };
  }
  if (cls.type === 'P2WPKH' || cls.type === 'P2WSH' || cls.type === 'P2SH') {
    return {
      addressType: cls.type,
      exposureClass: 'HASH_PROTECTED_UNTIL_SPEND',
      riskLevel: 'MEDIUM',
      migrationRecommended: cls.type !== 'P2WSH',
      note: 'Hash-protected at rest; public key reveals in mempool upon spend (short-exposure quantum spend-racing ceiling).',
    };
  }
  if (cls.type === 'P2MR') {
    const hasPqLeaf = Boolean(utxo.hasPqLeaf);
    return {
      addressType: 'P2MR',
      exposureClass: hasPqLeaf ? 'P2MR_PQ_READY' : 'P2MR_KEYLESS_SCRIPT',
      riskLevel: hasPqLeaf ? 'QUANTUM_READY_SIMNET' : 'LOW_LONG_EXPOSURE',
      migrationRecommended: false,
      note: hasPqLeaf
        ? 'BIP 360 witness v2 P2MR without key-path and with PQ SLH-DSA script leaf (simnet/regtest).'
        : 'BIP 360 witness v2 P2MR removes key-path long exposure; script leaf spend still requires PQ opcode activation for short-exposure immunity.',
    };
  }
  return {
    addressType: cls.type,
    exposureClass: 'UNKNOWN',
    riskLevel: 'HIGH',
    migrationRecommended: true,
    note: 'Unknown output script.',
  };
}

export function enforceBip361SendPolicy(destAddress, opts = {}) {
  const phase = String(opts.phase || 'PHASE_A').toUpperCase();
  const network = opts.network || 'bip360-simnet';
  const bip360MainnetActive = Boolean(opts.bip360MainnetActive);
  const expectedHrp = hrpForNetwork(network);
  const isMainnet = expectedHrp === 'bc';

  const cls = classifyBtcAddress(destAddress);

  // Reject future / unactivated SegWit witness versions (v3..v16) — anyone-can-spend on current Bitcoin consensus
  if (/^SEGWIT_V/i.test(cls.type)) {
    throw new Error(
      `ERR_UNSUPPORTED_WITNESS_VERSION: Refusing spend to unactivated witness version ${cls.type} (${destAddress}).`
    );
  }

  // Enforce strict network match BEFORE any witness-type allowance (blocks tb1z/bcrt1z on mainnet & bc1* on testnet)
  if (isMainnet && cls.hrp && cls.hrp !== 'bc') {
    throw new Error(`Network mismatch: mainnet wallet cannot send to '${cls.hrp}' address (${destAddress})`);
  }
  if (!isMainnet && cls.hrp === 'bc') {
    throw new Error(`Network mismatch: ${network} wallet cannot send to mainnet 'bc' address (${destAddress})`);
  }
  if (!isMainnet && expectedHrp === 'tb' && cls.hrp && cls.hrp !== 'tb') {
    throw new Error(`Network mismatch: ${network} wallet cannot send to '${cls.hrp}' address (${destAddress})`);
  }

  if (cls.type === 'P2MR') {
    if ((isMainnet || cls.hrp === 'bc') && !bip360MainnetActive) {
      throw new Error(
        'ERR_BIP360_MAINNET_NOT_ACTIVATED: Mainnet bc1z P2MR outputs are locked until soft-fork activation.'
      );
    }
    return { allowed: true, phase, classification: cls };
  }

  if (cls.type === 'P2TR' || cls.type === 'P2PK') {
    throw new Error(
      `BIP 361 (${phase}): Refusing spend to ${cls.type} destination (${destAddress}) because public key is exposed in output.`
    );
  }
  if (phase !== 'OFF' && cls.type === 'P2PKH') {
    throw new Error(
      `BIP 361 (${phase}): Sending to legacy P2PKH (${destAddress}) is sunset; use fresh P2WSH/P2WPKH or simnet BIP 360 P2MR (bcrt1z).`
    );
  }
  return { allowed: true, phase, classification: cls };
}

export function buildBip361MigrationPlan(utxos, opts = {}) {
  const targetMode = opts.targetMode || 'P2MR_SIMNET';
  const network = opts.network || 'bip360-simnet';
  const feeRateSatVb = Number(opts.feeRateSatVb || 2);
  const destAddress = opts.destAddress;
  const phase = opts.phase || 'PHASE_A';

  if (targetMode === 'P2MR_SIMNET') {
    assertP2mrSendSafe(network, Boolean(opts.bip360MainnetActive));
  }
  if (targetMode !== 'BRIDGE_TO_PQ_CHAIN') {
    if (!destAddress) throw new Error('Destination address required for migration plan');
    enforceBip361SendPolicy(destAddress, { phase, network, bip360MainnetActive: opts.bip360MainnetActive });
  } else if (!destAddress || !String(destAddress).startsWith('pq1')) {
    throw new Error('BRIDGE_TO_PQ_CHAIN requires valid pq1... target address');
  }

  const reusedSet = opts.reusedAddresses instanceof Set ? opts.reusedAddresses : new Set(opts.reusedAddresses || []);
  const selected = [];
  let totalInputSats = 0;

  for (const u of utxos) {
    const audit = classifyUtxoQuantumExposure(u, { reusedAddresses: reusedSet });
    if (opts.onlyExposed !== false && !audit.migrationRecommended) continue;
    selected.push({ ...u, audit });
    totalInputSats += Number(u.valueSats || 0);
  }
  if (selected.length === 0) {
    throw new Error('No exposed UTXOs eligible for BIP 361 migration');
  }

  const estVbytes = 11 + selected.length * 68 + 43;
  const feeSats = estVbytes * feeRateSatVb;
  const outputSats = totalInputSats - feeSats;
  if (outputSats <= 546) {
    throw new Error(`Migrated amount (${totalInputSats} sats) too small to cover fee (${feeSats} sats)`);
  }

  return {
    standard: 'BIP-360 + BIP-361',
    targetMode,
    network,
    destAddress,
    inputCount: selected.length,
    inputs: selected,
    totalInputSats,
    estVbytes,
    feeRateSatVb,
    feeSats,
    outputSats,
    quantumPostureAfterMigration:
      targetMode === 'BRIDGE_TO_PQ_CHAIN'
        ? 'BRIDGED_TO_FIPS205_PQ_CHAIN (pqBTC on pq1...; zero L1 UTXO exposure)'
        : targetMode === 'P2MR_SIMNET'
          ? 'BIP360_P2MR_KEYLESS_SCRIPT (long-exposure eliminated)'
          : 'SINGLE_USE_P2WSH (hash-protected until spent)',
  };
}
