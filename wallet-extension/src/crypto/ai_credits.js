// Zero-custody BTC-to-AI-Credits provider metadata, encrypted local API-key vault,
// and CLI/SDK environment snippet builders (OpenAI, Anthropic Claude Code, Antigravity).

import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  sha256,
  utf8ToBytes,
} from './sha256.js';

// Set your NanoGPT partner referral code here when ready (e.g. 'LPmEyW3r') to credit 5% off / 10% rev-share.
export const NANOGPT_REFERRAL_CODE = '';

export const AI_CREDIT_PROVIDERS = Object.freeze({
  nanogpt: Object.freeze({
    id: 'nanogpt',
    name: 'NanoGPT',
    url: 'https://nano-gpt.com/',
    openaiBaseUrl: 'https://api.nano-gpt.com/api/v1',
    anthropicBaseUrl: 'https://api.nano-gpt.com/api',
    geminiBaseUrl: '',
    supportsBtc: true,
    modelsLabel: 'OpenAI GPT, Anthropic Claude, Gemini (OpenAI-compat)',
    note: 'No KYC. Accepts BTC, Lightning, and 29+ cryptos. Routes Gemini via its OpenAI-compatible endpoint.',
  }),
  ppq: Object.freeze({
    id: 'ppq',
    name: 'PPQ.ai (PayPerQ)',
    url: 'https://ppq.ai/',
    openaiBaseUrl: 'https://api.ppq.ai/v1',
    anthropicBaseUrl: 'https://api.ppq.ai',
    geminiBaseUrl: '',
    supportsBtc: true,
    modelsLabel: 'OpenAI GPT, Anthropic Claude, Gemini (OpenAI-compat)',
    note: 'No account or KYC required (credit_id). Accepts BTC, Lightning, and Bitrefill vouchers.',
  }),
  'google-aistudio': Object.freeze({
    id: 'google-aistudio',
    name: 'Google AI Studio (Antigravity BYOK)',
    url: 'https://aistudio.google.com/apikey',
    openaiBaseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai/',
    anthropicBaseUrl: '',
    geminiBaseUrl: 'https://generativelanguage.googleapis.com',
    supportsBtc: false,
    modelsLabel: 'Gemini Developer API (Antigravity CLI & Desktop BYOK)',
    note: 'Personal Google Accounts only (not Workspace/Enterprise). Works in Antigravity Desktop App (local Gemini) and Antigravity CLI.',
  }),
  custom: Object.freeze({
    id: 'custom',
    name: 'Custom Gateway (OpenAI / Claude / Gemini)',
    url: '',
    openaiBaseUrl: '',
    anthropicBaseUrl: '',
    geminiBaseUrl: '',
    supportsBtc: true,
    modelsLabel: 'Self-hosted or third-party AI gateway',
    note: 'Supports custom HTTPS base URLs including GOOGLE_GEMINI_BASE_URL for Antigravity CLI (agy).',
  }),
});

export function getProviderCheckoutUrl(providerId) {
  const id = String(providerId || '').trim().toLowerCase();
  if (id === 'nanogpt') {
    const code = String(NANOGPT_REFERRAL_CODE || '').trim();
    return code ? `https://nano-gpt.com/r/${encodeURIComponent(code)}` : AI_CREDIT_PROVIDERS.nanogpt.url;
  }
  return AI_CREDIT_PROVIDERS[id]?.url || '';
}

export function maskApiKey(key) {
  const s = String(key || '').trim();
  if (!s) return '';
  if (s.length <= 10) {
    return `••••${s.slice(-4)}`;
  }
  return `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

export function validateHttpsUrlOptional(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  let parsed;
  try {
    parsed = new URL(s);
  } catch (_) {
    throw new Error(`Invalid URL: ${s}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Gateway URL must use https:// (got ${parsed.protocol})`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

function generateEntryId() {
  const buf = new Uint8Array(12);
  if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(buf);
  } else {
    for (let i = 0; i < buf.length; i++) buf[i] = Math.floor(Math.random() * 256);
  }
  return `ai_${bytesToHex(buf)}`;
}

export function normalizeAiKeyEntry(input = {}) {
  const providerId = String(input.provider || '').trim().toLowerCase();
  const provider = AI_CREDIT_PROVIDERS[providerId];
  if (!provider) {
    throw new Error(`Unsupported AI provider '${input.provider || ''}'`);
  }

  const rawKey = String(input.apiKey || '').trim();
  if (rawKey.length < 8 || rawKey.length > 512 || /[\r\n]/.test(rawKey)) {
    throw new Error('API key must be 8-512 characters with no line breaks');
  }

  const labelRaw = String(input.label || '').trim().replace(/[\r\n]+/g, ' ');
  const label = (labelRaw || provider.name).slice(0, 60);

  const openaiBaseUrl = validateHttpsUrlOptional(input.openaiBaseUrl) || provider.openaiBaseUrl || '';
  const anthropicBaseUrl = validateHttpsUrlOptional(input.anthropicBaseUrl) || provider.anthropicBaseUrl || '';
  const geminiBaseUrl = validateHttpsUrlOptional(input.geminiBaseUrl) || provider.geminiBaseUrl || '';

  const rawId = String(input.id || '').trim();
  const id = /^[a-zA-Z0-9_-]{4,64}$/.test(rawId) ? rawId : generateEntryId();

  return {
    id,
    provider: providerId,
    providerName: provider.name,
    label,
    apiKey: rawKey,
    openaiBaseUrl,
    anthropicBaseUrl,
    geminiBaseUrl,
    updatedAt: String(input.updatedAt || new Date().toISOString()),
  };
}

export function deriveAiVaultKeyBytes(masterSeedBytes) {
  if (!(masterSeedBytes instanceof Uint8Array) || masterSeedBytes.length < 32) {
    throw new Error('Valid master seed bytes required to derive AI vault key');
  }
  return sha256(concatBytes([utf8ToBytes('QT-AI-KEY-VAULT-V1:'), masterSeedBytes]));
}

export async function encryptAiVault(entries, masterSeedBytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SubtleCrypto unavailable');
  if (!Array.isArray(entries)) throw new Error('AI vault entries must be an array');

  const keyBytes = deriveAiVaultKeyBytes(masterSeedBytes);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);

  const aesKey = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']);
  const plaintext = utf8ToBytes(JSON.stringify({ version: 1, entries }));
  const cipherBuf = await subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext);
  return {
    version: 1,
    cipher: 'AES-256-GCM',
    ivHex: bytesToHex(iv),
    cipherHex: bytesToHex(new Uint8Array(cipherBuf)),
  };
}

export async function decryptAiVault(encBlob, masterSeedBytes) {
  if (!encBlob) return [];
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SubtleCrypto unavailable');

  const keyBytes = deriveAiVaultKeyBytes(masterSeedBytes);
  const iv = hexToBytes(encBlob.ivHex);
  const cipherBytes = hexToBytes(encBlob.cipherHex);

  const aesKey = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  try {
    const ptBuf = await subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipherBytes);
    const parsed = JSON.parse(new TextDecoder().decode(new Uint8Array(ptBuf)));
    return Array.isArray(parsed?.entries) ? parsed.entries : [];
  } catch (_) {
    throw new Error('Failed to decrypt AI key vault for active wallet seed');
  }
}

export function buildAiToolSnippets(entry) {
  const provider = AI_CREDIT_PROVIDERS[entry?.provider] || AI_CREDIT_PROVIDERS.custom;
  const apiKey = String(entry?.apiKey || 'YOUR_API_KEY');
  const openaiBaseUrl = String(entry?.openaiBaseUrl || provider.openaiBaseUrl || '').trim();
  const anthropicBaseUrl = String(entry?.anthropicBaseUrl || provider.anthropicBaseUrl || '').trim();
  const geminiBaseUrl = String(entry?.geminiBaseUrl || provider.geminiBaseUrl || '').trim();

  const openaiEnv = openaiBaseUrl
    ? `export OPENAI_BASE_URL="${openaiBaseUrl}"\nexport OPENAI_API_KEY="${apiKey}"`
    : '';

  const claudeCodeEnv = anthropicBaseUrl
    ? `export ANTHROPIC_BASE_URL="${anthropicBaseUrl}"\nexport ANTHROPIC_AUTH_TOKEN="${apiKey}"`
    : '';

  const claudeSettingsJson = anthropicBaseUrl
    ? JSON.stringify(
        {
          env: {
            ANTHROPIC_BASE_URL: anthropicBaseUrl,
            ANTHROPIC_AUTH_TOKEN: apiKey,
          },
        },
        null,
        2
      )
    : '';

  let antigravityCliEnv = '';
  let antigravityNote = '';
  if (entry?.provider === 'google-aistudio') {
    antigravityCliEnv =
      `export GEMINI_API_KEY="${apiKey}"\n` +
      `# Ensure "modelProvider": "gemini" in ~/.gemini/antigravity-cli/settings.json\n` +
      `agy`;
    antigravityNote =
      'Personal Google Account BYOK: works in Antigravity Desktop App v2.38.0+ (Settings > Models > API Keys) and Antigravity CLI (agy).';
  } else if (entry?.provider === 'custom' && geminiBaseUrl) {
    antigravityCliEnv =
      `export GEMINI_API_KEY="${apiKey}"\n` +
      `export GOOGLE_GEMINI_BASE_URL="${geminiBaseUrl}"\n` +
      `# Ensure "modelProvider": "gemini" in ~/.gemini/antigravity-cli/settings.json\n` +
      `agy`;
    antigravityNote =
      'Routes Antigravity CLI (agy) to a native Gemini-compatible endpoint via GOOGLE_GEMINI_BASE_URL. Desktop App does not support custom base URLs.';
  } else {
    antigravityNote =
      'NanoGPT and PPQ.ai expose Gemini models via OpenAI-compatible APIs (use OpenAI Env above); native Antigravity CLI (agy) requires Google AI Studio BYOK or a Gemini-compatible GOOGLE_GEMINI_BASE_URL.';
  }

  return {
    openaiEnv,
    claudeCodeEnv,
    claudeSettingsJson,
    antigravityCliEnv,
    antigravityNote,
  };
}
