// Encrypted WebCrypto Vault (PBKDF2-SHA256 + AES-256-GCM) & deterministic PQ/BIP-84/BIP-360 derivation.

import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  sha256,
  utf8ToBytes,
} from './sha256.js';
import {
  generateBip39Mnemonic,
  mnemonicToSeedSync,
  normalizeBip39Mnemonic,
  validateBip39Mnemonic,
} from './bip39_english.js';
import { slhKeygen, slhSign } from './slh_dsa_128s.js';
import { deriveBip84AccountKey } from './btc_keys.js';
import { buildDefaultWalletP2mrTree, encodeP2mrAddress } from './bip360_bip361.js';

export function generateMnemonic12() {
  return generateBip39Mnemonic(128);
}

export function normalizeMnemonic(mnemonic) {
  const norm = normalizeBip39Mnemonic(mnemonic);
  const words = norm ? norm.split(' ') : [];
  if (words.length < 12) {
    throw new Error('Recovery phrase must contain at least 12 BIP-39 words');
  }
  if (!validateBip39Mnemonic(norm)) {
    throw new Error('Invalid BIP-39 recovery phrase checksum or unknown word');
  }
  return norm;
}

export function deriveMasterSeed(mnemonic) {
  const norm = normalizeBip39Mnemonic(mnemonic);
  return mnemonicToSeedSync(norm, '');
}

export function deriveWalletStateFromMnemonic(
  mnemonic,
  network = 'bip360-simnet',
  btcIndex = 0,
  changeIndex = 0
) {
  const norm = normalizeBip39Mnemonic(mnemonic);
  const masterSeed = deriveMasterSeed(norm);

  // NIST FIPS 205 SLH-DSA-SHA2-128s seed48 (zero classical dependency for PQ Chain account)
  const s1 = sha256(concatBytes([utf8ToBytes('LSS-WALLET-FIPS205-ACCT-V1:0'), masterSeed]));
  const s2 = sha256(concatBytes([utf8ToBytes('LSS-WALLET-FIPS205-ACCT-V1:1'), masterSeed]));
  const seed48 = concatBytes([s1, s2.subarray(0, 16)]);
  const slhKeys = slhKeygen(seed48);

  // Standard BIP-84 HD SegWit v0 keys (m/84'/coin'/0'/change/index)
  const receiveIdx = Math.max(0, Number(btcIndex || 0));
  const internalIdx = Math.max(0, Number(changeIndex || 0));
  const btcKeys = deriveBip84AccountKey(masterSeed, { network, change: 0, index: receiveIdx });
  const btcChangeKeys = deriveBip84AccountKey(masterSeed, { network, change: 1, index: internalIdx });

  // Derive HD lookahead keybag covering active + prior indices for self-custodial UTXO discovery & signing
  const btcHdKeys = [];
  const maxRecvLookahead = Math.max(4, receiveIdx + 2);
  for (let i = 0; i <= maxRecvLookahead; i++) {
    btcHdKeys.push(
      i === receiveIdx ? btcKeys : deriveBip84AccountKey(masterSeed, { network, change: 0, index: i })
    );
  }
  const maxChgLookahead = Math.max(2, internalIdx + 1);
  for (let c = 0; c <= maxChgLookahead; c++) {
    btcHdKeys.push(
      c === internalIdx
        ? btcChangeKeys
        : deriveBip84AccountKey(masterSeed, { network, change: 1, index: c })
    );
  }

  // BIP 360 P2MR script tree & witness v2 address (parity-1 control blocks, no Taproot internal key)
  const p2mrTree = buildDefaultWalletP2mrTree(hexToBytes(slhKeys.pkHex), btcKeys.pubCompressed);
  const p2mrOut = encodeP2mrAddress(p2mrTree.root32, network);

  return {
    mnemonic: norm,
    network,
    btcIndex: receiveIdx,
    changeIndex: internalIdx,
    pqAddress: slhKeys.pqAddress,
    pqPkHex: slhKeys.pkHex,
    pqSkHex: slhKeys.skHex,
    btcPath: btcKeys.path,
    btcP2wpkhAddress: btcKeys.p2wpkhAddress,
    btcP2wshAddress: btcKeys.p2wshAddress,
    btcPubCompressedHex: btcKeys.pubCompressedHex,
    btcChangeAddress: btcChangeKeys.p2wpkhAddress,
    btcChangePath: btcChangeKeys.path,
    btcHdKeys,
    p2mrAddress: p2mrOut.address,
    p2mrMerkleRootHex: p2mrOut.merkleRootHex,
    p2mrScriptPubKeyHex: p2mrOut.scriptPubKeyHex,
    p2mrLeaves: p2mrTree.leaves.map((l) => ({
      index: l.index,
      label: l.label,
      leafVersion: l.leafVersion,
      scriptHex: l.scriptHex,
      leafHashHex: l.leafHashHex,
      merklePathHex: l.merklePathHex,
    })),
  };
}

export const VAULT_MIN_PASSWORD_LEN = 10;
export const VAULT_PBKDF2_ITERATIONS = 600000;

export function resolveVaultIterations(encBlob) {
  if (encBlob && Number.isInteger(encBlob.iterations) && encBlob.iterations >= 100000) {
    return encBlob.iterations;
  }
  const m = String((encBlob && encBlob.kdf) || '').match(/PBKDF2-SHA256-(\d+)/i);
  if (m) {
    const parsed = Number(m[1]);
    if (Number.isInteger(parsed) && parsed >= 100000) {
      return parsed;
    }
  }
  return VAULT_PBKDF2_ITERATIONS;
}

export async function encryptVault(payloadObj, password) {
  if (!password || String(password).length < VAULT_MIN_PASSWORD_LEN) {
    throw new Error(`Vault password must be at least ${VAULT_MIN_PASSWORD_LEN} characters`);
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SubtleCrypto unavailable');

  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);

  const keyMaterial = await subtle.importKey('raw', utf8ToBytes(password), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: VAULT_PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const plaintext = utf8ToBytes(JSON.stringify(payloadObj));
  const cipherBuf = await subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext);
  return {
    version: 1,
    kdf: `PBKDF2-SHA256-${VAULT_PBKDF2_ITERATIONS}`,
    iterations: VAULT_PBKDF2_ITERATIONS,
    cipher: 'AES-256-GCM',
    saltHex: bytesToHex(salt),
    ivHex: bytesToHex(iv),
    cipherHex: bytesToHex(new Uint8Array(cipherBuf)),
  };
}

export async function decryptVault(encBlob, password) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SubtleCrypto unavailable');
  const salt = hexToBytes(encBlob.saltHex);
  const iv = hexToBytes(encBlob.ivHex);
  const cipherBytes = hexToBytes(encBlob.cipherHex);
  const iterations = resolveVaultIterations(encBlob);

  const keyMaterial = await subtle.importKey('raw', utf8ToBytes(password), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  try {
    const ptBuf = await subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipherBytes);
    const jsonStr = new TextDecoder().decode(new Uint8Array(ptBuf));
    return JSON.parse(jsonStr);
  } catch (_) {
    throw new Error('Incorrect vault password or corrupted ciphertext');
  }
}

export function signPqMessageWithVault(unlockedState, message) {
  const prefix = utf8ToBytes('LSS-PQ-MSG-V1:');
  const msgBytes = typeof message === 'string' ? utf8ToBytes(message) : new Uint8Array(message);
  const full = concatBytes([prefix, msgBytes]);
  const sig = slhSign(unlockedState.pqSkHex, full);
  return {
    address: unlockedState.pqAddress,
    pkHex: unlockedState.pqPkHex,
    standard: 'NIST-FIPS-205-SLH-DSA-SHA2-128s',
    signatureHex: '0x' + bytesToHex(sig),
  };
}
