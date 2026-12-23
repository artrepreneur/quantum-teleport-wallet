// Zero-dependency pure-JS Bitcoin SegWit v0 (BIP-141 / BIP-143) & PSBT (BIP-174) transaction builder,
// RFC 6979 low-S signer, and BIP-360/361 policy guard.

import { bytesToHex, concatBytes, hash160, hexToBytes, sha256, utf8ToBytes } from './sha256.js';
import {
  base58CheckEncode,
  ecdsaSignRfc6979,
  ecdsaVerifyDer,
  parseBip32Path,
} from './btc_keys.js';
import {
  classifyBtcAddress,
  enforceBip361SendPolicy,
  hrpForNetwork,
  segwitDecode,
  segwitEncode,
} from './bip360_bip361.js';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map(BASE58_ALPHABET.split('').map((c, i) => [c, i]));

export function dsha256(bytes) {
  return sha256(sha256(bytes));
}

export function reverseBytes(bytes) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[bytes.length - 1 - i];
  return out;
}

export function u32le(v) {
  const b = new Uint8Array(4);
  const n = Number(v) >>> 0;
  b[0] = n & 0xff;
  b[1] = (n >>> 8) & 0xff;
  b[2] = (n >>> 16) & 0xff;
  b[3] = (n >>> 24) & 0xff;
  return b;
}

export function u64le(v) {
  let x = BigInt(v);
  const b = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    b[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return b;
}

export function readU32le(buf, off) {
  return (
    (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0
  );
}

export function readU64le(buf, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(buf[off + i]);
  return Number(v);
}

export function encodeVarInt(n) {
  const x = Number(n);
  if (x < 0xfd) return new Uint8Array([x]);
  if (x <= 0xffff) return new Uint8Array([0xfd, x & 0xff, (x >>> 8) & 0xff]);
  if (x <= 0xffffffff) return concatBytes([new Uint8Array([0xfe]), u32le(x)]);
  return concatBytes([new Uint8Array([0xff]), u64le(x)]);
}

export function readVarInt(buf, off) {
  const first = buf[off];
  if (first < 0xfd) return { value: first, size: 1 };
  if (first === 0xfd) return { value: buf[off + 1] | (buf[off + 2] << 8), size: 3 };
  if (first === 0xfe) return { value: readU32le(buf, off + 1), size: 5 };
  return { value: readU64le(buf, off + 1), size: 9 };
}

export function base58CheckDecode(str) {
  let val = 0n;
  for (let i = 0; i < str.length; i++) {
    const idx = BASE58_MAP.get(str[i]);
    if (idx === undefined) throw new Error(`Invalid Base58 char '${str[i]}'`);
    val = val * 58n + BigInt(idx);
  }
  const bytes = [];
  while (val > 0n) {
    bytes.push(Number(val & 0xffn));
    val >>= 8n;
  }
  bytes.reverse();
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros++;
  const full = new Uint8Array(zeros + bytes.length);
  full.set(bytes, zeros);
  if (full.length < 5) throw new Error('Base58Check payload too short');
  const payload = full.subarray(0, full.length - 4);
  const checksum = full.subarray(full.length - 4);
  const chk = dsha256(payload);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== chk[i]) throw new Error('Base58Check invalid checksum');
  }
  return { version: payload[0], hash: payload.subarray(1) };
}

export function addressToScriptPubKey(address) {
  const trim = String(address || '').trim();
  if (/^(bc1|tb1|bcrt1)/i.test(trim)) {
    const dec = segwitDecode(trim);
    const opVer = dec.version === 0 ? 0x00 : 0x50 + dec.version;
    return concatBytes([new Uint8Array([opVer, dec.program.length]), dec.program]);
  }
  const { version, hash } = base58CheckDecode(trim);
  if (hash.length !== 20) throw new Error('Unsupported Base58 payload length');
  if (version === 0x00 || version === 0x6f) {
    return concatBytes([new Uint8Array([0x76, 0xa9, 0x14]), hash, new Uint8Array([0x88, 0xac])]);
  }
  if (version === 0x05 || version === 0xc4) {
    return concatBytes([new Uint8Array([0xa9, 0x14]), hash, new Uint8Array([0x87])]);
  }
  throw new Error(`Unsupported Base58 version ${version}`);
}

export function serializeRawTx({ version = 2, inputs = [], outputs = [], locktime = 0, includeWitness = true }) {
  const parts = [u32le(version)];
  if (includeWitness) {
    parts.push(new Uint8Array([0x00, 0x01]));
  }
  parts.push(encodeVarInt(inputs.length));
  for (const inp of inputs) {
    const txidLe = reverseBytes(hexToBytes(inp.txidHex));
    if (txidLe.length !== 32) throw new Error(`Invalid input txid length: ${inp.txidHex}`);
    const sigScript = inp.scriptSig ? inp.scriptSig : new Uint8Array(0);
    parts.push(
      txidLe,
      u32le(inp.vout),
      encodeVarInt(sigScript.length),
      sigScript,
      u32le(inp.sequence ?? 0xfffffffd)
    );
  }
  parts.push(encodeVarInt(outputs.length));
  for (const out of outputs) {
    const spk =
      out.scriptPubKey instanceof Uint8Array
        ? out.scriptPubKey
        : hexToBytes(out.scriptPubKeyHex || addressToScriptPubKey(out.address));
    parts.push(u64le(out.valueSats), encodeVarInt(spk.length), spk);
  }
  if (includeWitness) {
    for (const inp of inputs) {
      const wit = Array.isArray(inp.witness) ? inp.witness : [];
      parts.push(encodeVarInt(wit.length));
      for (const item of wit) {
        const b = item instanceof Uint8Array ? item : hexToBytes(item);
        parts.push(encodeVarInt(b.length), b);
      }
    }
  }
  parts.push(u32le(locktime));
  return concatBytes(parts);
}

export function parseUnsignedRawTx(rawBytes) {
  let off = 0;
  const version = readU32le(rawBytes, off);
  off += 4;
  if (rawBytes[off] === 0x00 && rawBytes[off + 1] === 0x01) {
    throw new Error('PSBT_GLOBAL_UNSIGNED_TX must omit witness marker/flag');
  }
  const inCount = readVarInt(rawBytes, off);
  off += inCount.size;
  const inputs = [];
  for (let i = 0; i < inCount.value; i++) {
    const txidHex = bytesToHex(reverseBytes(rawBytes.subarray(off, off + 32)));
    off += 32;
    const vout = readU32le(rawBytes, off);
    off += 4;
    const sLen = readVarInt(rawBytes, off);
    off += sLen.size;
    const scriptSig = rawBytes.subarray(off, off + sLen.value);
    off += sLen.value;
    const sequence = readU32le(rawBytes, off);
    off += 4;
    inputs.push({ txidHex, vout, scriptSig, sequence });
  }
  const outCount = readVarInt(rawBytes, off);
  off += outCount.size;
  const outputs = [];
  for (let i = 0; i < outCount.value; i++) {
    const valueSats = readU64le(rawBytes, off);
    off += 8;
    const spkLen = readVarInt(rawBytes, off);
    off += spkLen.size;
    const scriptPubKey = rawBytes.subarray(off, off + spkLen.value);
    off += spkLen.value;
    outputs.push({ valueSats, scriptPubKey });
  }
  const locktime = readU32le(rawBytes, off);
  return { version, inputs, outputs, locktime };
}

export function parseRawTx(rawInput) {
  const rawBytes = rawInput instanceof Uint8Array ? rawInput : hexToBytes(rawInput);
  if (rawBytes.length < 10) throw new Error('Invalid raw transaction length');
  let off = 0;
  const version = readU32le(rawBytes, off);
  off += 4;
  let isSegwit = false;
  if (rawBytes[off] === 0x00 && rawBytes[off + 1] === 0x01) {
    isSegwit = true;
    off += 2;
  }
  const inCount = readVarInt(rawBytes, off);
  off += inCount.size;
  if (inCount.value === 0) throw new Error('Raw transaction has zero inputs');
  const inputs = [];
  for (let i = 0; i < inCount.value; i++) {
    const txidHex = bytesToHex(reverseBytes(rawBytes.subarray(off, off + 32)));
    off += 32;
    const vout = readU32le(rawBytes, off);
    off += 4;
    const sLen = readVarInt(rawBytes, off);
    off += sLen.size;
    const scriptSig = rawBytes.subarray(off, off + sLen.value);
    off += sLen.value;
    const sequence = readU32le(rawBytes, off);
    off += 4;
    inputs.push({ txidHex, vout, scriptSig, sequence });
  }
  const outCount = readVarInt(rawBytes, off);
  off += outCount.size;
  if (outCount.value === 0) throw new Error('Raw transaction has zero outputs');
  const outputs = [];
  for (let i = 0; i < outCount.value; i++) {
    const valueSats = readU64le(rawBytes, off);
    off += 8;
    const spkLen = readVarInt(rawBytes, off);
    off += spkLen.size;
    const scriptPubKey = rawBytes.subarray(off, off + spkLen.value);
    off += spkLen.value;
    outputs.push({ valueSats, scriptPubKey });
  }
  if (isSegwit) {
    for (let i = 0; i < inputs.length; i++) {
      const itemCount = readVarInt(rawBytes, off);
      off += itemCount.size;
      const witness = [];
      for (let w = 0; w < itemCount.value; w++) {
        const wLen = readVarInt(rawBytes, off);
        off += wLen.size;
        witness.push(rawBytes.subarray(off, off + wLen.value));
        off += wLen.value;
      }
      inputs[i].witness = witness;
    }
  }
  if (off + 4 !== rawBytes.length) {
    throw new Error(`Invalid raw transaction trailing bytes (${rawBytes.length - (off + 4)})`);
  }
  const locktime = readU32le(rawBytes, off);
  const txObj = { version, isSegwit, inputs, outputs, locktime };
  txObj.txidHex = computeTxidHex(txObj);
  return txObj;
}

export function computeTxidHex(txObj) {
  const nonWitness = serializeRawTx({ ...txObj, includeWitness: false });
  return bytesToHex(reverseBytes(dsha256(nonWitness)));
}

export function computeSegwitV0Sighash({
  version = 2,
  inputs,
  outputs,
  locktime = 0,
  inputIndex,
  scriptCode,
  valueSats,
  sighashType = 0x01,
}) {
  const inp = inputs[inputIndex];
  const prevoutsParts = [];
  const seqParts = [];
  for (const item of inputs) {
    prevoutsParts.push(reverseBytes(hexToBytes(item.txidHex)), u32le(item.vout));
    seqParts.push(u32le(item.sequence ?? 0xfffffffd));
  }
  const hashPrevouts = dsha256(concatBytes(prevoutsParts));
  const hashSequence = dsha256(concatBytes(seqParts));

  const outParts = [];
  for (const out of outputs) {
    const spk =
      out.scriptPubKey instanceof Uint8Array
        ? out.scriptPubKey
        : hexToBytes(out.scriptPubKeyHex);
    outParts.push(u64le(out.valueSats), encodeVarInt(spk.length), spk);
  }
  const hashOutputs = dsha256(concatBytes(outParts));

  const preimage = concatBytes([
    u32le(version),
    hashPrevouts,
    hashSequence,
    reverseBytes(hexToBytes(inp.txidHex)),
    u32le(inp.vout),
    encodeVarInt(scriptCode.length),
    scriptCode,
    u64le(valueSats),
    u32le(inp.sequence ?? 0xfffffffd),
    hashOutputs,
    u32le(locktime),
    u32le(sighashType),
  ]);
  return dsha256(preimage);
}

// --- BIP-174 PSBT ---

const PSBT_MAGIC = new Uint8Array([0x70, 0x73, 0x62, 0x74, 0xff]);

function writeKvMap(entries) {
  const parts = [];
  for (const [k, v] of entries) {
    parts.push(encodeVarInt(k.length), k, encodeVarInt(v.length), v);
  }
  parts.push(new Uint8Array([0x00]));
  return concatBytes(parts);
}

function readKvMap(buf, state) {
  const entries = [];
  while (state.off < buf.length) {
    const kLen = readVarInt(buf, state.off);
    state.off += kLen.size;
    if (kLen.value === 0) break;
    const key = buf.subarray(state.off, state.off + kLen.value);
    state.off += kLen.value;
    const vLen = readVarInt(buf, state.off);
    state.off += vLen.size;
    const val = buf.subarray(state.off, state.off + vLen.value);
    state.off += vLen.value;
    entries.push([key, val]);
  }
  return entries;
}

export function scriptPubKeyToAddress(spkInput, network = 'mainnet') {
  const spk = spkInput instanceof Uint8Array ? spkInput : hexToBytes(spkInput);
  const hrp = hrpForNetwork(network);
  if (spk.length === 0) return 'UNKNOWN_SCRIPT:';
  if (spk[0] === 0x6a) return 'OP_RETURN';
  // SegWit v0: 0x00 <20|32> <program>
  if (spk[0] === 0x00 && ((spk[1] === 0x14 && spk.length === 22) || (spk[1] === 0x20 && spk.length === 34))) {
    return segwitEncode(hrp, 0, spk.subarray(2));
  }
  // SegWit v1..v16: 0x51..0x60 <len 2..40> <program>
  if (spk[0] >= 0x51 && spk[0] <= 0x60 && spk[1] >= 2 && spk[1] <= 40 && spk.length === spk[1] + 2) {
    return segwitEncode(hrp, spk[0] - 0x50, spk.subarray(2));
  }
  // Legacy P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
  if (
    spk.length === 25 &&
    spk[0] === 0x76 &&
    spk[1] === 0xa9 &&
    spk[2] === 0x14 &&
    spk[23] === 0x88 &&
    spk[24] === 0xac
  ) {
    const ver = hrp === 'bc' ? 0x00 : 0x6f;
    return base58CheckEncode(concatBytes([new Uint8Array([ver]), spk.subarray(3, 23)]));
  }
  // Legacy P2SH: OP_HASH160 <20> OP_EQUAL
  if (spk.length === 23 && spk[0] === 0xa9 && spk[1] === 0x14 && spk[22] === 0x87) {
    const ver = hrp === 'bc' ? 0x05 : 0xc4;
    return base58CheckEncode(concatBytes([new Uint8Array([ver]), spk.subarray(2, 22)]));
  }
  return `UNKNOWN_SCRIPT:${bytesToHex(spk)}`;
}

function classifySpkType(spk) {
  if (!spk || spk.length === 0) return 'UNKNOWN';
  if (spk[0] === 0x6a) return 'OP_RETURN';
  if (spk.length === 22 && spk[0] === 0x00 && spk[1] === 0x14) return 'P2WPKH';
  if (spk.length === 34 && spk[0] === 0x00 && spk[1] === 0x20) return 'P2WSH';
  if (spk.length === 34 && spk[0] === 0x51 && spk[1] === 0x20) return 'P2TR';
  if (spk.length === 34 && spk[0] === 0x52 && spk[1] === 0x20) return 'P2MR';
  if (spk.length === 25 && spk[0] === 0x76 && spk[1] === 0xa9 && spk[2] === 0x14) return 'P2PKH';
  if (spk.length === 23 && spk[0] === 0xa9 && spk[1] === 0x14 && spk[22] === 0x87) return 'P2SH';
  return 'OTHER';
}

function decodeOpReturnText(spk) {
  if (!spk || spk.length < 2 || spk[0] !== 0x6a) return '';
  let data;
  if (spk[1] <= 0x4b) {
    data = spk.subarray(2, 2 + spk[1]);
  } else if (spk[1] === 0x4c && spk.length >= 3) {
    data = spk.subarray(3, 3 + spk[2]);
  } else {
    return '';
  }
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(data);
  } catch (_) {
    return bytesToHex(data);
  }
}

function encodeBip32DerivationVal(masterFingerprintHex, pathOrArr) {
  const fpClean = String(masterFingerprintHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{8}$/.test(fpClean)) return null;
  const pathArr = Array.isArray(pathOrArr)
    ? pathOrArr.map((x) => Number(x) >>> 0)
    : (typeof pathOrArr === 'string' && pathOrArr.trim().startsWith('m')
        ? parseBip32Path(pathOrArr)
        : null);
  if (!pathArr || pathArr.length === 0) return null;
  return concatBytes([hexToBytes(fpClean), ...pathArr.map((idx) => u32le(idx))]);
}

function decodeBip32DerivationEntry(keyBytes, valBytes) {
  if (!keyBytes || keyBytes.length !== 34 || !valBytes || valBytes.length < 4 || (valBytes.length - 4) % 4 !== 0) {
    return null;
  }
  const pubHex = bytesToHex(keyBytes.subarray(1));
  const masterFingerprintHex = bytesToHex(valBytes.subarray(0, 4));
  const segs = [];
  for (let off = 4; off < valBytes.length; off += 4) {
    const idx = readU32le(valBytes, off);
    const isHard = (idx & 0x80000000) !== 0;
    const raw = (idx & 0x7fffffff) >>> 0;
    segs.push(isHard ? `${raw}'` : String(raw));
  }
  return {
    pubCompressedHex: pubHex,
    masterFingerprintHex,
    path: segs.length > 0 ? `m/${segs.join('/')}` : 'm',
  };
}

export function decodePsbtInput(psbtInput) {
  if (psbtInput instanceof Uint8Array) return psbtInput;
  const raw = String(psbtInput || '').trim().replace(/\s+/g, '');
  if (!raw) throw new Error('Empty PSBT input');
  if (/^(0x)?70736274ff[0-9a-f]*$/i.test(raw) && raw.replace(/^0x/i, '').length % 2 === 0) {
    return hexToBytes(raw);
  }
  if (/^[0-9a-f]+$/i.test(raw) && raw.length % 2 === 0 && raw.length >= 10) {
    const maybeHex = hexToBytes(raw);
    if (maybeHex.length >= 5 && maybeHex[0] === 0x70 && maybeHex[1] === 0x73) return maybeHex;
  }
  return base64ToBytes(raw);
}

export function createSegwitPsbt({ version = 2, inputs, outputs, locktime = 0 }) {
  const unsignedTx = serializeRawTx({ version, inputs, outputs, locktime, includeWitness: false });
  const globalMap = writeKvMap([[new Uint8Array([0x00]), unsignedTx]]);

  const inputMaps = [];
  for (const inp of inputs) {
    const spk =
      inp.scriptPubKey instanceof Uint8Array
        ? inp.scriptPubKey
        : hexToBytes(inp.scriptPubKeyHex || bytesToHex(addressToScriptPubKey(inp.address)));
    const witnessUtxo = concatBytes([u64le(inp.valueSats), encodeVarInt(spk.length), spk]);
    const kvs = [];
    if (inp.nonWitnessUtxo || inp.nonWitnessUtxoHex) {
      const prevTxBytes =
        inp.nonWitnessUtxo instanceof Uint8Array
          ? inp.nonWitnessUtxo
          : hexToBytes(inp.nonWitnessUtxoHex);
      kvs.push([new Uint8Array([0x00]), prevTxBytes]);
    }
    kvs.push([new Uint8Array([0x01]), witnessUtxo]);
    if (inp.witnessScript || inp.witnessScriptHex) {
      const ws =
        inp.witnessScript instanceof Uint8Array
          ? inp.witnessScript
          : hexToBytes(inp.witnessScriptHex);
      kvs.push([new Uint8Array([0x05]), ws]);
    }
    if (inp.pubCompressed || inp.pubCompressedHex) {
      const derivVal = encodeBip32DerivationVal(inp.masterFingerprintHex, inp.bip32PathArray || inp.path);
      if (derivVal) {
        const pub33 =
          inp.pubCompressed instanceof Uint8Array
            ? inp.pubCompressed
            : hexToBytes(inp.pubCompressedHex);
        if (pub33.length === 33) {
          kvs.push([concatBytes([new Uint8Array([0x06]), pub33]), derivVal]);
        }
      }
    }
    inputMaps.push(writeKvMap(kvs));
  }

  const outputMaps = outputs.map((out) => {
    const kvs = [];
    if (out.witnessScript || out.witnessScriptHex) {
      const ws =
        out.witnessScript instanceof Uint8Array
          ? out.witnessScript
          : hexToBytes(out.witnessScriptHex);
      kvs.push([new Uint8Array([0x01]), ws]);
    }
    if (out.pubCompressed || out.pubCompressedHex) {
      const derivVal = encodeBip32DerivationVal(out.masterFingerprintHex, out.bip32PathArray || out.path);
      if (derivVal) {
        const pub33 =
          out.pubCompressed instanceof Uint8Array
            ? out.pubCompressed
            : hexToBytes(out.pubCompressedHex);
        if (pub33.length === 33) {
          kvs.push([concatBytes([new Uint8Array([0x02]), pub33]), derivVal]);
        }
      }
    }
    return writeKvMap(kvs);
  });
  return concatBytes([PSBT_MAGIC, globalMap, ...inputMaps, ...outputMaps]);
}

export function parseSegwitPsbt(psbtInput) {
  const buf = decodePsbtInput(psbtInput);
  if (buf.length < 5) throw new Error('Invalid PSBT length');
  for (let i = 0; i < 5; i++) {
    if (buf[i] !== PSBT_MAGIC[i]) throw new Error('Invalid PSBT magic header');
  }
  const state = { off: 5 };
  const globalEntries = readKvMap(buf, state);
  const unsignedEntry = globalEntries.find(([k]) => k[0] === 0x00 && k.length === 1);
  if (!unsignedEntry) throw new Error('PSBT missing global unsigned transaction');
  const tx = parseUnsignedRawTx(unsignedEntry[1]);

  const inputMaps = tx.inputs.map(() => readKvMap(buf, state));
  const outputMaps = tx.outputs.map(() => readKvMap(buf, state));
  return { tx, globalEntries, inputMaps, outputMaps };
}

export function serializeParsedPsbt({ globalEntries, inputMaps, outputMaps }) {
  return concatBytes([
    PSBT_MAGIC,
    writeKvMap(globalEntries),
    ...inputMaps.map(writeKvMap),
    ...outputMaps.map(writeKvMap),
  ]);
}

function p2pkhScriptCodeFromHash160(hash20) {
  return concatBytes([new Uint8Array([0x76, 0xa9, 0x14]), hash20, new Uint8Array([0x88, 0xac])]);
}

function verifyPsbtInputPrevTx(inp, entries, inputIdx, { requireNonWitnessUtxo = false } = {}) {
  const nonWitEntry = entries.find(([k]) => k[0] === 0x00 && k.length === 1);
  const wUtxo = entries.find(([k]) => k[0] === 0x01 && k.length === 1);
  if (!wUtxo && !nonWitEntry) {
    throw new Error(`PSBT input[${inputIdx}] missing PSBT_IN_WITNESS_UTXO and PSBT_IN_NON_WITNESS_UTXO`);
  }
  let valueSats;
  let spk;
  if (wUtxo) {
    valueSats = readU64le(wUtxo[1], 0);
    const spkLen = readVarInt(wUtxo[1], 8);
    spk = wUtxo[1].subarray(8 + spkLen.size, 8 + spkLen.size + spkLen.value);
  }
  let prevTxVerified = false;
  if (nonWitEntry) {
    const prevTx = parseRawTx(nonWitEntry[1]);
    if (prevTx.txidHex.toLowerCase() !== String(inp.txidHex || '').toLowerCase()) {
      throw new Error(
        `ERR_PREVTX_TXID_MISMATCH: PSBT input[${inputIdx}] full previous tx hash ${prevTx.txidHex} does not match input txid ${inp.txidHex}`
      );
    }
    if (inp.vout < 0 || inp.vout >= prevTx.outputs.length) {
      throw new Error(
        `ERR_PREVTX_VOUT_OUT_OF_RANGE: PSBT input[${inputIdx}] vout ${inp.vout} out of range for previous tx`
      );
    }
    const prevOut = prevTx.outputs[inp.vout];
    if (wUtxo) {
      if (Number(prevOut.valueSats) !== Number(valueSats)) {
        throw new Error(
          `ERR_HIDDEN_FEE_SPOOF: PSBT input[${inputIdx}] witnessUtxo claims ${valueSats} sats, but verified previous tx output has ${prevOut.valueSats} sats`
        );
      }
      if (bytesToHex(prevOut.scriptPubKey).toLowerCase() !== bytesToHex(spk).toLowerCase()) {
        throw new Error(
          `ERR_PREVTX_SCRIPT_MISMATCH: PSBT input[${inputIdx}] witnessUtxo scriptPubKey does not match previous tx output`
        );
      }
    } else {
      valueSats = prevOut.valueSats;
      spk = prevOut.scriptPubKey;
    }
    prevTxVerified = true;
  } else if (requireNonWitnessUtxo) {
    throw new Error(
      `ERR_MISSING_NON_WITNESS_UTXO: PSBT input[${inputIdx}] is missing full previous transaction (PSBT_IN_NON_WITNESS_UTXO). Offline signing requires full prevtx for every SegWit input to prevent hidden-fee spoofing.`
    );
  }
  return {
    valueSats,
    spk,
    spkHex: bytesToHex(spk).toLowerCase(),
    prevTxVerified,
  };
}

export function signSegwitPsbt(psbtInput, keyEntries, opts = {}) {
  const parsed = parseSegwitPsbt(psbtInput);
  const keyList = Array.isArray(keyEntries) ? keyEntries : Object.values(keyEntries);
  const bySpkHex = new Map();
  const byPubHex = new Map();
  for (const k of keyList) {
    if (k.p2wpkhScriptPubKeyHex) bySpkHex.set(k.p2wpkhScriptPubKeyHex.toLowerCase(), k);
    if (k.p2wshScriptPubKeyHex) bySpkHex.set(k.p2wshScriptPubKeyHex.toLowerCase(), k);
    if (k.pubCompressedHex) byPubHex.set(k.pubCompressedHex.replace(/^0x/, '').toLowerCase(), k);
  }

  for (let i = 0; i < parsed.tx.inputs.length; i++) {
    const entries = parsed.inputMaps[i];
    const { valueSats, spk, spkHex } = verifyPsbtInputPrevTx(parsed.tx.inputs[i], entries, i, {
      requireNonWitnessUtxo: Boolean(opts.requireNonWitnessUtxo),
    });

    const matchedKey = bySpkHex.get(spkHex);
    if (!matchedKey) {
      throw new Error(`No signing key in wallet for input[${i}] scriptPubKey ${spkHex}`);
    }

    let scriptCode;
    if (spk.length === 22 && spk[0] === 0x00 && spk[1] === 0x14) {
      scriptCode = p2pkhScriptCodeFromHash160(spk.subarray(2, 22));
    } else if (spk.length === 34 && spk[0] === 0x00 && spk[1] === 0x20) {
      const wsEntry = entries.find(([k]) => k[0] === 0x05 && k.length === 1);
      scriptCode = wsEntry ? wsEntry[1] : matchedKey.p2wshWitnessScript;
      if (!scriptCode) throw new Error(`PSBT input[${i}] P2WSH missing witnessScript`);
    } else {
      throw new Error(`PSBT input[${i}] unsupported output script ${spkHex}`);
    }

    const sighash = computeSegwitV0Sighash({
      version: parsed.tx.version,
      inputs: parsed.tx.inputs,
      outputs: parsed.tx.outputs,
      locktime: parsed.tx.locktime,
      inputIndex: i,
      scriptCode,
      valueSats,
      sighashType: 0x01,
    });

    if (!matchedKey.privKey && !matchedKey.privKeyHex) {
      throw new Error(`Watch-only key cannot sign input[${i}] (private key not available)`);
    }

    const privBytes =
      matchedKey.privKey instanceof Uint8Array ? matchedKey.privKey : hexToBytes(matchedKey.privKeyHex);
    const pub33 =
      matchedKey.pubCompressed instanceof Uint8Array
        ? matchedKey.pubCompressed
        : hexToBytes(matchedKey.pubCompressedHex);
    const derSig = ecdsaSignRfc6979(privBytes, sighash);
    const sigWithType = concatBytes([derSig, new Uint8Array([0x01])]);

    const partialKey = concatBytes([new Uint8Array([0x02]), pub33]);
    let nextEntries = entries.filter(
      ([k]) => !(k[0] === 0x02 && bytesToHex(k) === bytesToHex(partialKey))
    );
    if (spk.length === 34 && spk[0] === 0x00 && spk[1] === 0x20) {
      const hasWs = nextEntries.some(([k]) => k[0] === 0x05 && k.length === 1);
      if (!hasWs && scriptCode) {
        nextEntries.push([new Uint8Array([0x05]), scriptCode]);
      }
    }
    nextEntries.push([partialKey, sigWithType]);
    parsed.inputMaps[i] = nextEntries;
  }

  return serializeParsedPsbt(parsed);
}

export function finalizeSegwitPsbt(psbtInput) {
  const parsed = parseSegwitPsbt(psbtInput);
  const signedInputs = [];

  for (let i = 0; i < parsed.tx.inputs.length; i++) {
    const entries = parsed.inputMaps[i];
    const wUtxo = entries.find(([k]) => k[0] === 0x01 && k.length === 1);
    const spkLen = readVarInt(wUtxo[1], 8);
    const spk = wUtxo[1].subarray(8 + spkLen.size, 8 + spkLen.size + spkLen.value);

    const partialSigEntry = entries.find(([k]) => k[0] === 0x02 && k.length === 34);
    if (!partialSigEntry) throw new Error(`PSBT input[${i}] not signed`);
    const pub33 = partialSigEntry[0].subarray(1);
    const sigWithType = partialSigEntry[1];

    let witnessStack;
    if (spk.length === 22 && spk[0] === 0x00 && spk[1] === 0x14) {
      witnessStack = [sigWithType, pub33];
    } else if (spk.length === 34 && spk[0] === 0x00 && spk[1] === 0x20) {
      const wsEntry = entries.find(([k]) => k[0] === 0x05 && k.length === 1);
      if (!wsEntry) throw new Error(`PSBT input[${i}] missing witnessScript`);
      witnessStack = [sigWithType, wsEntry[1]];
    } else {
      throw new Error(`Unsupported witness script type at input[${i}]`);
    }

    const encodedWitness = concatBytes([
      encodeVarInt(witnessStack.length),
      ...witnessStack.flatMap((w) => [encodeVarInt(w.length), w]),
    ]);

    parsed.inputMaps[i] = [
      [wUtxo[0], wUtxo[1]],
      [new Uint8Array([0x08]), encodedWitness],
    ];
    signedInputs.push({
      ...parsed.tx.inputs[i],
      witness: witnessStack,
    });
  }

  const finalPsbtBytes = serializeParsedPsbt(parsed);
  const rawTxBytes = serializeRawTx({
    version: parsed.tx.version,
    inputs: signedInputs,
    outputs: parsed.tx.outputs,
    locktime: parsed.tx.locktime,
    includeWitness: true,
  });
  const baseBytes = serializeRawTx({
    version: parsed.tx.version,
    inputs: signedInputs,
    outputs: parsed.tx.outputs,
    locktime: parsed.tx.locktime,
    includeWitness: false,
  });
  const weight = baseBytes.length * 3 + rawTxBytes.length;
  const vbytes = Math.ceil(weight / 4);

  return {
    rawTxHex: bytesToHex(rawTxBytes),
    txid: computeTxidHex({
      version: parsed.tx.version,
      inputs: signedInputs,
      outputs: parsed.tx.outputs,
      locktime: parsed.tx.locktime,
    }),
    vbytes,
    weight,
    psbtHex: bytesToHex(finalPsbtBytes),
    psbtBase64: bytesToBase64(finalPsbtBytes),
  };
}

function readWitnessStackFromFinalized(encodedWitness) {
  let off = 0;
  const count = readVarInt(encodedWitness, off);
  off += count.size;
  const items = [];
  for (let i = 0; i < count.value; i++) {
    const len = readVarInt(encodedWitness, off);
    off += len.size;
    items.push(encodedWitness.subarray(off, off + len.value));
    off += len.value;
  }
  return items;
}

export function inspectSegwitPsbt(
  psbtInput,
  { network = 'mainnet', knownKeys = [], requireNonWitnessUtxo = false } = {}
) {
  const parsed = parseSegwitPsbt(psbtInput);
  const keyList = keyEntries(knownKeys);
  const bySpkHex = new Map();
  for (const k of keyList) {
    if (k.p2wpkhScriptPubKeyHex) bySpkHex.set(k.p2wpkhScriptPubKeyHex.toLowerCase(), { key: k, scriptType: 'P2WPKH' });
    if (k.p2wshScriptPubKeyHex) bySpkHex.set(k.p2wshScriptPubKeyHex.toLowerCase(), { key: k, scriptType: 'P2WSH' });
  }

  let totalInputSats = 0;
  let signedCount = 0;
  let allPrevTxVerified = true;
  const inputs = [];
  for (let i = 0; i < parsed.tx.inputs.length; i++) {
    const inp = parsed.tx.inputs[i];
    const entries = parsed.inputMaps[i];
    const { valueSats, spk, spkHex, prevTxVerified } = verifyPsbtInputPrevTx(inp, entries, i, {
      requireNonWitnessUtxo,
    });
    if (!prevTxVerified) allPrevTxVerified = false;
    const match = bySpkHex.get(spkHex) || null;
    const hasPartialSig = entries.some(([k]) => k[0] === 0x02 && k.length === 34);
    const hasFinalWitness = entries.some(([k]) => k[0] === 0x08 && k.length === 1);
    const signed = hasPartialSig || hasFinalWitness;
    if (signed) signedCount += 1;
    totalInputSats += valueSats;

    const bip32Derivations = entries
      .filter(([k]) => k[0] === 0x06 && k.length === 34)
      .map(([k, v]) => decodeBip32DerivationEntry(k, v))
      .filter(Boolean);

    inputs.push({
      index: i,
      txid: inp.txidHex,
      vout: inp.vout,
      valueSats,
      address: scriptPubKeyToAddress(spk, network),
      scriptType: classifySpkType(spk),
      scriptPubKeyHex: spkHex,
      prevTxVerified,
      hasPartialSig,
      hasFinalWitness,
      signed,
      belongsToWallet: Boolean(match),
      matchedPath: match ? match.key.path : null,
      bip32Derivations,
    });
  }

  let totalOutputSats = 0;
  const outputs = [];
  for (let i = 0; i < parsed.tx.outputs.length; i++) {
    const out = parsed.tx.outputs[i];
    const spk = out.scriptPubKey;
    const spkHex = bytesToHex(spk).toLowerCase();
    const scriptType = classifySpkType(spk);
    const address = scriptPubKeyToAddress(spk, network);
    const match = bySpkHex.get(spkHex) || null;
    totalOutputSats += Number(out.valueSats || 0);
    outputs.push({
      index: i,
      valueSats: Number(out.valueSats || 0),
      address,
      scriptType,
      scriptPubKeyHex: spkHex,
      opReturnText: scriptType === 'OP_RETURN' ? decodeOpReturnText(spk) : '',
      belongsToWallet: Boolean(match),
      isChange: Boolean(match && match.key.change === 1),
      isOwnReceive: Boolean(match && match.key.change === 0),
      matchedPath: match ? match.key.path : null,
    });
  }

  if (totalInputSats <= 0) throw new Error('PSBT has zero total input value');
  const feeSats = totalInputSats - totalOutputSats;
  if (feeSats < 0) throw new Error(`Invalid PSBT: outputs (${totalOutputSats}) exceed inputs (${totalInputSats})`);
  const estimatedVbytes = estimateSegwitTxVbytes(inputs.length, outputs.length);
  const feeRateSatVb = Number((feeSats / Math.max(1, estimatedVbytes)).toFixed(2));

  return {
    txid: computeTxidHex(parsed.tx),
    version: parsed.tx.version,
    locktime: parsed.tx.locktime,
    inputs,
    outputs,
    totalInputSats,
    totalOutputSats,
    feeSats,
    estimatedVbytes,
    feeRateSatVb,
    signedCount,
    allSigned: signedCount === inputs.length && inputs.length > 0,
    allPrevTxVerified: allPrevTxVerified && inputs.length > 0,
  };
}

export function finalizeAndVerifySignedPsbt(signedPsbtInput, { network = 'mainnet' } = {}) {
  const parsed = parseSegwitPsbt(signedPsbtInput);
  const summary = inspectSegwitPsbt(signedPsbtInput, { network });
  const signedInputs = [];
  let hasUnfinalized = false;

  for (let i = 0; i < parsed.tx.inputs.length; i++) {
    const entries = parsed.inputMaps[i];
    const wUtxo = entries.find(([k]) => k[0] === 0x01 && k.length === 1);
    if (!wUtxo) throw new Error(`PSBT input[${i}] missing PSBT_IN_WITNESS_UTXO`);
    const valueSats = readU64le(wUtxo[1], 0);
    const spkLen = readVarInt(wUtxo[1], 8);
    const spk = wUtxo[1].subarray(8 + spkLen.size, 8 + spkLen.size + spkLen.value);

    const partialSigEntry = entries.find(([k]) => k[0] === 0x02 && k.length === 34);
    const finalWitEntry = entries.find(([k]) => k[0] === 0x08 && k.length === 1);

    let sigWithType;
    let pub33;
    let scriptCode;
    let witnessStack;

    if (finalWitEntry) {
      witnessStack = readWitnessStackFromFinalized(finalWitEntry[1]);
      if (witnessStack.length !== 2) {
        throw new Error(`ERR_INVALID_PSBT_SIGNATURE: Unsupported witness stack depth ${witnessStack.length} at input[${i}]`);
      }
      sigWithType = witnessStack[0];
      if (spk.length === 22 && spk[0] === 0x00 && spk[1] === 0x14) {
        pub33 = witnessStack[1];
        const pkh = hash160(pub33);
        if (bytesToHex(pkh) !== bytesToHex(spk.subarray(2, 22))) {
          throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] pubkey hash160 mismatch`);
        }
        scriptCode = p2pkhScriptCodeFromHash160(spk.subarray(2, 22));
      } else if (spk.length === 34 && spk[0] === 0x00 && spk[1] === 0x20) {
        scriptCode = witnessStack[1];
        const wsh = sha256(scriptCode);
        if (bytesToHex(wsh) !== bytesToHex(spk.subarray(2, 34))) {
          throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] P2WSH witnessScript SHA256 mismatch`);
        }
        if (scriptCode.length !== 35 || scriptCode[0] !== 33 || scriptCode[34] !== 0xac) {
          throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] unsupported P2WSH script shape`);
        }
        pub33 = scriptCode.subarray(1, 34);
      } else {
        throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] unsupported scriptPubKey`);
      }
    } else if (partialSigEntry) {
      hasUnfinalized = true;
      pub33 = partialSigEntry[0].subarray(1);
      sigWithType = partialSigEntry[1];
      if (spk.length === 22 && spk[0] === 0x00 && spk[1] === 0x14) {
        const pkh = hash160(pub33);
        if (bytesToHex(pkh) !== bytesToHex(spk.subarray(2, 22))) {
          throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] pubkey hash160 mismatch`);
        }
        scriptCode = p2pkhScriptCodeFromHash160(spk.subarray(2, 22));
        witnessStack = [sigWithType, pub33];
      } else if (spk.length === 34 && spk[0] === 0x00 && spk[1] === 0x20) {
        const wsEntry = entries.find(([k]) => k[0] === 0x05 && k.length === 1);
        if (!wsEntry) throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] P2WSH missing witnessScript`);
        scriptCode = wsEntry[1];
        const wsh = sha256(scriptCode);
        if (bytesToHex(wsh) !== bytesToHex(spk.subarray(2, 34))) {
          throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] P2WSH witnessScript SHA256 mismatch`);
        }
        if (scriptCode.length !== 35 || scriptCode[0] !== 33 || scriptCode[34] !== 0xac) {
          throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] unsupported P2WSH script shape`);
        }
        if (bytesToHex(pub33) !== bytesToHex(scriptCode.subarray(1, 34))) {
          throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] partial signature pubkey != witnessScript pubkey`);
        }
        witnessStack = [sigWithType, scriptCode];
      } else {
        throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] unsupported scriptPubKey`);
      }
    } else {
      throw new Error(`ERR_INVALID_PSBT_SIGNATURE: PSBT input[${i}] is not signed`);
    }

    if (!sigWithType || sigWithType.length < 9) {
      throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] signature too short`);
    }
    const sighashType = sigWithType[sigWithType.length - 1];
    if (sighashType !== 0x01) {
      throw new Error(`ERR_INVALID_PSBT_SIGNATURE: input[${i}] requires SIGHASH_ALL (0x01), got 0x${sighashType.toString(16)}`);
    }
    const derSig = sigWithType.subarray(0, sigWithType.length - 1);
    const sighash = computeSegwitV0Sighash({
      version: parsed.tx.version,
      inputs: parsed.tx.inputs,
      outputs: parsed.tx.outputs,
      locktime: parsed.tx.locktime,
      inputIndex: i,
      scriptCode,
      valueSats,
      sighashType: 0x01,
    });
    if (!ecdsaVerifyDer(pub33, sighash, derSig)) {
      throw new Error(`ERR_INVALID_PSBT_SIGNATURE: ECDSA signature verification failed for input[${i}]`);
    }

    signedInputs.push({
      ...parsed.tx.inputs[i],
      witness: witnessStack,
    });
  }

  let finalized;
  if (hasUnfinalized) {
    finalized = finalizeSegwitPsbt(signedPsbtInput);
  } else {
    const rawTxBytes = serializeRawTx({
      version: parsed.tx.version,
      inputs: signedInputs,
      outputs: parsed.tx.outputs,
      locktime: parsed.tx.locktime,
      includeWitness: true,
    });
    const baseBytes = serializeRawTx({
      version: parsed.tx.version,
      inputs: signedInputs,
      outputs: parsed.tx.outputs,
      locktime: parsed.tx.locktime,
      includeWitness: false,
    });
    const weight = baseBytes.length * 3 + rawTxBytes.length;
    const vbytes = Math.ceil(weight / 4);
    const psbtBytes = decodePsbtInput(signedPsbtInput);
    finalized = {
      rawTxHex: bytesToHex(rawTxBytes),
      txid: computeTxidHex({
        version: parsed.tx.version,
        inputs: signedInputs,
        outputs: parsed.tx.outputs,
        locktime: parsed.tx.locktime,
      }),
      vbytes,
      weight,
      psbtHex: bytesToHex(psbtBytes),
      psbtBase64: bytesToBase64(psbtBytes),
    };
  }

  return {
    ...finalized,
    totalInputSats: summary.totalInputSats,
    totalOutputSats: summary.totalOutputSats,
    feeSats: summary.feeSats,
    feeRateSatVb: Number((summary.feeSats / Math.max(1, finalized.vbytes)).toFixed(2)),
    inputs: summary.inputs,
    outputs: summary.outputs,
  };
}

export function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  if (typeof globalThis.btoa === 'function') return globalThis.btoa(bin);
  return Buffer.from(bytes).toString('base64');
}

export function base64ToBytes(b64Str) {
  const clean = String(b64Str || '').trim().replace(/\s+/g, '');
  if (!clean) return new Uint8Array(0);
  if (typeof globalThis.atob === 'function') {
    const bin = globalThis.atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(clean, 'base64'));
}

export function estimateSegwitTxVbytes(numInputs, numOutputs, extraVbytes = 0) {
  // Exact SegWit v0 estimate: overhead (~10.5 vB) + P2WPKH/P2WSH input (~68-74 vB conservative) + output (~31-43 vB)
  return Math.ceil(11 + numInputs * 72 + numOutputs * 43 + Math.max(0, Number(extraVbytes || 0)));
}

export function buildOpReturnScript(memoTextOrBytes) {
  const payload =
    memoTextOrBytes instanceof Uint8Array
      ? memoTextOrBytes
      : utf8ToBytes(String(memoTextOrBytes || ''));
  if (payload.length === 0) {
    throw new Error('OP_RETURN memo cannot be empty');
  }
  if (payload.length > 80) {
    throw new Error(`OP_RETURN memo exceeds 80-byte Bitcoin relay limit (got ${payload.length} bytes)`);
  }
  if (payload.length <= 75) {
    return concatBytes([new Uint8Array([0x6a, payload.length]), payload]);
  }
  return concatBytes([new Uint8Array([0x6a, 0x4c, payload.length]), payload]);
}

export const MIN_SHARD_CHANGE_SATS = 100_000;

export function buildUnsignedBtcPsbt({
  utxos,
  toAddress,
  amountSats,
  feeRateSatVb = 2,
  changeAddress,
  changeKey = null,
  changeKeys = null,
  changeSplitCount = 1,
  preferBunkerChange = true,
  keys,
  selectedUtxoIds = null,
  network = 'bip360-simnet',
  bip361Phase = 'PHASE_A',
  bip360MainnetActive = false,
  opReturnMemo = '',
  masterFingerprintHex = '',
  prevTxHexByTxid = null,
}) {
  // Step 1: BIP-361 & BIP-360 mainnet safety guard BEFORE building PSBT
  const policy = enforceBip361SendPolicy(toAddress, {
    phase: bip361Phase,
    network,
    bip360MainnetActive,
  });

  const targetSats = Math.floor(Number(amountSats || 0));
  if (!Number.isFinite(targetSats) || targetSats <= 546) {
    throw new Error('Bitcoin send amount must exceed 546 satoshi dust limit');
  }
  const feeRate = Math.max(1, Number(feeRateSatVb || 2));

  const hasOpReturn =
    opReturnMemo instanceof Uint8Array
      ? opReturnMemo.length > 0
      : Boolean(String(opReturnMemo || '').trim());
  const opReturnScript = hasOpReturn ? buildOpReturnScript(opReturnMemo) : null;
  const opReturnExtraVbytes = opReturnScript ? 9 + opReturnScript.length : 0;

  const keyList = Array.isArray(keyEntries(keys)) ? keyEntries(keys) : [];
  const signableAddrs = new Set();
  const keyMapByAddr = new Map();
  for (const k of keyList) {
    if (k.p2wpkhAddress) {
      signableAddrs.add(k.p2wpkhAddress);
      keyMapByAddr.set(k.p2wpkhAddress, k);
    }
    if (k.p2wshAddress) {
      signableAddrs.add(k.p2wshAddress);
      keyMapByAddr.set(k.p2wshAddress, k);
    }
  }

  let candidates = (utxos || []).filter((u) => !u.spent && signableAddrs.has(u.address));
  if (Array.isArray(selectedUtxoIds) && selectedUtxoIds.length > 0) {
    const idSet = new Set(selectedUtxoIds);
    candidates = candidates.filter((u) => idSet.has(u.utxoId));
  } else {
    candidates = candidates.slice().sort((a, b) => Number(b.valueSats) - Number(a.valueSats));
  }

  if (candidates.length === 0) {
    throw new Error('No spendable self-custodial SegWit v0 UTXOs available (note: P2MR requires BIP 360 activation / script path)');
  }

  const chosen = [];
  let totalIn = 0;
  let feeSats = 0;
  let changeSats = 0;

  for (const u of candidates) {
    chosen.push(u);
    totalIn += Number(u.valueSats);
    const estTwoOut = estimateSegwitTxVbytes(chosen.length, 2, opReturnExtraVbytes);
    const feeTwoOut = Math.ceil(estTwoOut * feeRate);
    if (totalIn >= targetSats + feeTwoOut) {
      const rem = totalIn - targetSats - feeTwoOut;
      if (rem > 546) {
        feeSats = feeTwoOut;
        changeSats = rem;
        break;
      }
      // Change would be dust; fold into fee or check 1-output fee
      const estOneOut = estimateSegwitTxVbytes(chosen.length, 1, opReturnExtraVbytes);
      const feeOneOut = Math.ceil(estOneOut * feeRate);
      if (totalIn >= targetSats + feeOneOut) {
        feeSats = totalIn - targetSats;
        changeSats = 0;
        break;
      }
    }
  }

  if (totalIn < targetSats + feeSats || feeSats === 0) {
    const maxEstFee = Math.ceil(estimateSegwitTxVbytes(chosen.length, 1, opReturnExtraVbytes) * feeRate);
    if (totalIn < targetSats + maxEstFee) {
      throw new Error(
        `Insufficient spendable BTC balance: have ${totalIn.toLocaleString()} sats, need ${(targetSats + maxEstFee).toLocaleString()} sats`
      );
    }
    feeSats = totalIn - targetSats;
    changeSats = 0;
  }

  const destSpk = addressToScriptPubKey(toAddress);
  const outputs = [{ address: toAddress, valueSats: targetSats, scriptPubKey: destSpk }];
  if (opReturnScript) {
    outputs.push({
      address: 'OP_RETURN',
      valueSats: 0,
      scriptPubKey: opReturnScript,
    });
  }

  const changeAddresses = [];
  let usedChangeCount = 0;
  const requestedSplits = Math.max(1, Math.min(5, Math.floor(Number(changeSplitCount || 1))));
  const useP2wshChange = Boolean(
    preferBunkerChange !== false ||
      (changeKey && changeAddress === changeKey.p2wshAddress) ||
      (changeAddress && keyMapByAddr.get(changeAddress)?.p2wshAddress === changeAddress)
  );

  if (changeSats > 546) {
    let appliedSplit = false;
    if (requestedSplits >= 2 && Array.isArray(changeKeys) && changeKeys.length >= 2) {
      const maxAffordableSplits = Math.min(
        requestedSplits,
        changeKeys.length,
        Math.floor(changeSats / MIN_SHARD_CHANGE_SATS)
      );
      if (maxAffordableSplits >= 2) {
        const estMultiOut = estimateSegwitTxVbytes(chosen.length, 1 + maxAffordableSplits, opReturnExtraVbytes);
        const feeMultiOut = Math.ceil(estMultiOut * feeRate);
        const totalMultiChange = totalIn - targetSats - feeMultiOut;
        const perShard = Math.floor(totalMultiChange / maxAffordableSplits);
        if (perShard >= MIN_SHARD_CHANGE_SATS) {
          const remainder = totalMultiChange - perShard * maxAffordableSplits;
          feeSats = feeMultiOut;
          changeSats = totalMultiChange;
          for (let s = 0; s < maxAffordableSplits; s++) {
            const ck = changeKeys[s];
            const cAddr = useP2wshChange && ck.p2wshAddress ? ck.p2wshAddress : ck.p2wpkhAddress;
            const val = s === 0 ? perShard + remainder : perShard;
            outputs.push({
              address: cAddr,
              valueSats: val,
              scriptPubKey: addressToScriptPubKey(cAddr),
              witnessScript: useP2wshChange && ck.p2wshAddress ? ck.p2wshWitnessScript : undefined,
              pubCompressed: ck.pubCompressed,
              masterFingerprintHex: masterFingerprintHex || ck.masterFingerprintHex || '',
              path: ck.path,
              bip32PathArray: ck.bip32PathArray,
            });
            changeAddresses.push(cAddr);
          }
          usedChangeCount = maxAffordableSplits;
          appliedSplit = true;
        }
      }
    }

    if (!appliedSplit) {
      if (!changeAddress) throw new Error('Fresh changeAddress required');
      const resolvedChangeKey = changeKey || keyMapByAddr.get(changeAddress) || null;
      const isChangeP2wsh = Boolean(resolvedChangeKey && changeAddress === resolvedChangeKey.p2wshAddress);
      outputs.push({
        address: changeAddress,
        valueSats: changeSats,
        scriptPubKey: addressToScriptPubKey(changeAddress),
        witnessScript: isChangeP2wsh ? resolvedChangeKey.p2wshWitnessScript : undefined,
        pubCompressed: resolvedChangeKey ? resolvedChangeKey.pubCompressed : undefined,
        masterFingerprintHex: masterFingerprintHex || (resolvedChangeKey ? resolvedChangeKey.masterFingerprintHex : ''),
        path: resolvedChangeKey ? resolvedChangeKey.path : undefined,
        bip32PathArray: resolvedChangeKey ? resolvedChangeKey.bip32PathArray : undefined,
      });
      changeAddresses.push(changeAddress);
      usedChangeCount = 1;
    }
  }

  const psbtInputs = chosen.map((u) => {
    const key = keyMapByAddr.get(u.address);
    const isP2wsh = u.address === key.p2wshAddress || u.scriptType === 'P2WSH';
    const prevHex =
      u.nonWitnessUtxoHex ||
      u.rawTxHex ||
      (prevTxHexByTxid && typeof prevTxHexByTxid === 'object' ? prevTxHexByTxid[u.txid] : '') ||
      '';
    return {
      txidHex: u.txid,
      vout: Number(u.vout),
      valueSats: Number(u.valueSats),
      address: u.address,
      scriptPubKeyHex: isP2wsh ? key.p2wshScriptPubKeyHex : key.p2wpkhScriptPubKeyHex,
      witnessScript: isP2wsh ? key.p2wshWitnessScript : undefined,
      nonWitnessUtxo: u.nonWitnessUtxo instanceof Uint8Array ? u.nonWitnessUtxo : undefined,
      nonWitnessUtxoHex: prevHex || undefined,
      pubCompressed: key.pubCompressed,
      masterFingerprintHex: masterFingerprintHex || key.masterFingerprintHex || '',
      path: key.path,
      bip32PathArray: key.bip32PathArray,
      sequence: 0xfffffffd,
    };
  });

  const unsignedPsbtBytes = createSegwitPsbt({ version: 2, inputs: psbtInputs, outputs, locktime: 0 });
  const estimatedVbytes = estimateSegwitTxVbytes(chosen.length, outputs.length, opReturnExtraVbytes);
  const txid = computeTxidHex({ version: 2, inputs: psbtInputs, outputs, locktime: 0 });

  return {
    unsignedPsbtBytes,
    unsignedPsbtHex: bytesToHex(unsignedPsbtBytes),
    unsignedPsbtBase64: bytesToBase64(unsignedPsbtBytes),
    txid,
    estimatedVbytes,
    toAddress,
    destClassification: policy.classification.type,
    amountSats: targetSats,
    changeAddress: changeAddresses.length > 0 ? changeAddresses[0] : null,
    changeAddresses,
    usedChangeCount,
    changeSats,
    feeSats,
    feeRateSatVb: Number((feeSats / Math.max(1, estimatedVbytes)).toFixed(2)),
    totalInputSats: totalIn,
    inputs: chosen.map((u) => ({ utxoId: u.utxoId, txid: u.txid, vout: u.vout, valueSats: u.valueSats, address: u.address })),
    outputs: outputs.map((o) => ({ address: o.address, valueSats: o.valueSats })),
  };
}

export function buildAndSignBtcTransaction(opts) {
  const unsigned = buildUnsignedBtcPsbt(opts);
  const keyList = Array.isArray(keyEntries(opts.keys)) ? keyEntries(opts.keys) : [];
  const signedPsbt = signSegwitPsbt(unsigned.unsignedPsbtBytes, keyList);
  const finalized = finalizeSegwitPsbt(signedPsbt);

  return {
    ...finalized,
    unsignedPsbtHex: unsigned.unsignedPsbtHex,
    unsignedPsbtBase64: unsigned.unsignedPsbtBase64,
    signedPsbtHex: bytesToHex(signedPsbt),
    signedPsbtBase64: bytesToBase64(signedPsbt),
    toAddress: unsigned.toAddress,
    destClassification: unsigned.destClassification,
    amountSats: unsigned.amountSats,
    changeAddress: unsigned.changeAddress,
    changeAddresses: unsigned.changeAddresses,
    usedChangeCount: unsigned.usedChangeCount,
    changeSats: unsigned.changeSats,
    feeSats: unsigned.feeSats,
    feeRateSatVb: Number((unsigned.feeSats / finalized.vbytes).toFixed(2)),
    totalInputSats: unsigned.totalInputSats,
    inputs: unsigned.inputs,
    outputs: unsigned.outputs,
  };
}

function keyEntries(keys) {
  if (!keys) return [];
  if (Array.isArray(keys)) return keys;
  return Object.values(keys);
}

export function buildP2mrScriptSpendWitness(initialStackItems = [], leafScriptInput, controlBlockInput) {
  const stack = (initialStackItems || []).map((item) =>
    item instanceof Uint8Array ? item : hexToBytes(item)
  );
  const leafScript =
    leafScriptInput instanceof Uint8Array ? leafScriptInput : hexToBytes(leafScriptInput);
  const controlBlock =
    controlBlockInput instanceof Uint8Array ? controlBlockInput : hexToBytes(controlBlockInput);
  return [...stack, leafScript, controlBlock];
}
