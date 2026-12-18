// Local WebAuthn PRF Passkey vault encryption wrapper (AES-256-GCM).
// Never touches any remote server: WebAuthn PRF output from the user's device authenticator
// wraps a local secondary copy of the vault payload, while password + 12-word phrase remain valid.

import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  sha256,
  utf8ToBytes,
} from './sha256.js';

export const PASSKEY_RP_ID = 'teleporter.finance';
export const PASSKEY_RP_NAME = 'Quantum Teleport Wallet';
export const PASSKEY_VAULT_VERSION = 1;

export function normalizePrfKeyHex(prfKeyHex) {
  const clean = String(prfKeyHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64,256}$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('Valid WebAuthn PRF output (32+ bytes hex) is required');
  }
  return hexToBytes(clean);
}

export function derivePasskeyVaultKeyBytes(prfBytes) {
  if (!(prfBytes instanceof Uint8Array) || prfBytes.length < 32) {
    throw new Error('Valid WebAuthn PRF bytes required');
  }
  return sha256(concatBytes([utf8ToBytes('QT-PASSKEY-VAULT-V1:'), prfBytes]));
}

function normalizeCredentialIdHex(credentialIdHex) {
  const clean = String(credentialIdHex || '').trim().toLowerCase();
  if (!/^[0-9a-f]{8,1024}$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('Valid WebAuthn credentialIdHex is required');
  }
  return clean;
}

function normalizePrfSaltHex(prfSaltHex) {
  const clean = String(prfSaltHex || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error('Valid 32-byte WebAuthn prfSaltHex is required');
  }
  return clean;
}

export async function encryptVaultWithPrf(payloadObj, prfKeyHex, meta = {}) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SubtleCrypto unavailable');
  if (!payloadObj || typeof payloadObj !== 'object') {
    throw new Error('Vault payload object required');
  }

  const prfBytes = normalizePrfKeyHex(prfKeyHex);
  const credentialIdHex = normalizeCredentialIdHex(meta.credentialIdHex);
  const prfSaltHex = normalizePrfSaltHex(meta.prfSaltHex);
  const rpId = String(meta.rpId || PASSKEY_RP_ID).trim() || PASSKEY_RP_ID;
  const label = String(meta.label || 'Device Passkey').trim().replace(/[\r\n]+/g, ' ').slice(0, 60) || 'Device Passkey';

  const keyBytes = derivePasskeyVaultKeyBytes(prfBytes);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);

  const aesKey = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const plaintext = utf8ToBytes(JSON.stringify(payloadObj));
  const cipherBuf = await subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext);

  return {
    version: PASSKEY_VAULT_VERSION,
    cipher: 'AES-256-GCM',
    kdf: 'WEBAUTHN-PRF-SHA256',
    rpId,
    credentialIdHex,
    prfSaltHex,
    label,
    createdAt: String(meta.createdAt || new Date().toISOString()),
    ivHex: bytesToHex(iv),
    cipherHex: bytesToHex(new Uint8Array(cipherBuf)),
  };
}

export async function decryptVaultWithPrf(encBlob, prfKeyHex) {
  if (!encBlob || !encBlob.ivHex || !encBlob.cipherHex) {
    throw new Error('Passkey vault not enrolled');
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SubtleCrypto unavailable');

  const prfBytes = normalizePrfKeyHex(prfKeyHex);
  const keyBytes = derivePasskeyVaultKeyBytes(prfBytes);
  const iv = hexToBytes(encBlob.ivHex);
  const cipherBytes = hexToBytes(encBlob.cipherHex);

  const aesKey = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  try {
    const ptBuf = await subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipherBytes);
    return JSON.parse(new TextDecoder().decode(new Uint8Array(ptBuf)));
  } catch (_) {
    throw new Error('Passkey verification failed or mismatched credential');
  }
}

export function publicPasskeyMeta(encBlob) {
  if (
    !encBlob ||
    typeof encBlob !== 'object' ||
    !encBlob.credentialIdHex ||
    !encBlob.prfSaltHex ||
    !encBlob.cipherHex ||
    !encBlob.ivHex
  ) {
    return null;
  }
  return {
    rpId: String(encBlob.rpId || PASSKEY_RP_ID),
    credentialIdHex: String(encBlob.credentialIdHex),
    prfSaltHex: String(encBlob.prfSaltHex),
    label: String(encBlob.label || 'Device Passkey'),
    createdAt: String(encBlob.createdAt || ''),
  };
}
