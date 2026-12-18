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

export const AI_PLAYGROUND_MODELS = Object.freeze([
  Object.freeze({ id: 'anthropic/claude-sonnet-5.5', label: 'Anthropic • Claude Sonnet 5.5' }),
  Object.freeze({ id: 'anthropic/claude-opus-5.5', label: 'Anthropic • Claude Opus 5.5' }),
  Object.freeze({ id: 'openai/gpt-5.6-sol', label: 'OpenAI • GPT-5.6 Sol' }),
  Object.freeze({ id: 'openai/gpt-5.3-codex', label: 'OpenAI • GPT-5.3 Codex' }),
  Object.freeze({ id: 'google/gemini-3.8-flash', label: 'Google • Gemini 3.8 Flash' }),
]);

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

  const creditId = String(input.creditId || '').trim();
  if (creditId.length > 256 || /[\r\n]/.test(creditId)) {
    throw new Error('Credit ID must be 256 characters or fewer with no line breaks');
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
    creditId,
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

export async function createPpqInstantAccount(fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  const resp = await fetchImpl('https://api.ppq.ai/accounts/create', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.api_key || !data.credit_id) {
    throw new Error(data.error || data.message || `Failed to create PPQ.ai account (${resp.status})`);
  }
  return {
    apiKey: String(data.api_key).trim(),
    creditId: String(data.credit_id).trim(),
    balanceUsd: Number(data.balance || 0),
  };
}

export async function createPpqBtcTopupInvoice({ apiKey, amountUsd }, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  const amt = Number(amountUsd || 0);
  if (!Number.isFinite(amt) || amt < 10 || amt > 10000) {
    throw new Error('PPQ.ai on-chain BTC top-up amount must be between $10 and $10,000 USD');
  }
  const resp = await fetchImpl('https://api.ppq.ai/topup/create/btc', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${String(apiKey || '').trim()}`,
    },
    body: JSON.stringify({ amount: amt, currency: 'USD' }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.payment_address || !data.crypto_amount_due) {
    throw new Error(data.error || data.message || `Failed to create BTC top-up invoice (${resp.status})`);
  }
  const cryptoAmountDue = Number(data.crypto_amount_due);
  return {
    invoiceId: String(data.invoice_id || ''),
    amountUsd: Number(data.amount || amt),
    currency: String(data.currency || 'USD'),
    paymentAddress: String(data.payment_address).trim(),
    cryptoAmountDue,
    amountSats: Math.round(cryptoAmountDue * 1e8),
    checkoutUrl: String(data.checkout_url || ''),
    expiresAt: Number(data.expires_at || 0),
    paid: false,
  };
}

export async function checkPpqTopupStatus(invoiceId, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  const id = String(invoiceId || '').trim();
  if (!id) throw new Error('Invoice ID required');
  const resp = await fetchImpl(`https://api.ppq.ai/topup/status/${encodeURIComponent(id)}`);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || data.message || `Failed to check invoice status (${resp.status})`);
  }
  const st = String(data.status || data.state || 'pending').toLowerCase();
  const paid = st === 'paid' || st === 'completed' || st === 'confirmed' || st === 'settled' || data.paid === true;
  return { invoiceId: id, status: st, paid };
}

export async function fetchAiCreditBalance(entry, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  if (!entry || !entry.apiKey) throw new Error('AI account entry required');

  if (entry.provider === 'nanogpt') {
    const resp = await fetchImpl('https://api.nano-gpt.com/api/check-balance', {
      method: 'POST',
      headers: { 'x-api-key': entry.apiKey },
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || data.message || `NanoGPT balance check failed (${resp.status})`);
    }
    return {
      provider: 'nanogpt',
      balanceUsd: Number(data.usd_balance || 0),
      nanoBalance: data.nano_balance !== undefined ? Number(data.nano_balance) : null,
    };
  }

  if (entry.provider === 'ppq') {
    if (!entry.creditId) {
      throw new Error('PPQ Credit ID missing — add Credit ID to check balance');
    }
    const resp = await fetchImpl('https://api.ppq.ai/credits/balance', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ credit_id: entry.creditId }),
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || data.message || `PPQ balance check failed (${resp.status})`);
    }
    return {
      provider: 'ppq',
      balanceUsd: Number(data.balance || 0),
      nanoBalance: null,
    };
  }

  return { provider: entry.provider, balanceUsd: null, nanoBalance: null };
}

export async function queryAiChatCompletion(entry, { model, prompt, maxTokens = 768 }, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  if (!entry || !entry.apiKey) throw new Error('No AI API key selected');
  const providerCfg = AI_CREDIT_PROVIDERS[entry.provider] || AI_CREDIT_PROVIDERS.custom;
  const baseUrl = String(entry.openaiBaseUrl || providerCfg.openaiBaseUrl || '').trim().replace(/\/+$/, '');
  if (!baseUrl) {
    throw new Error(`Provider '${entry.provider}' does not have an OpenAI-compatible chat URL`);
  }
  const cleanPrompt = String(prompt || '').trim();
  if (!cleanPrompt) throw new Error('Prompt cannot be empty');
  const chosenModel = String(model || AI_PLAYGROUND_MODELS[0].id).trim();

  const resp = await fetchImpl(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${entry.apiKey}`,
    },
    body: JSON.stringify({
      model: chosenModel,
      messages: [{ role: 'user', content: cleanPrompt }],
      max_tokens: maxTokens,
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (resp.status === 402) {
    throw new Error('Insufficient AI credit balance ($0.00). Create and pay a BTC invoice above first.');
  }
  if (!resp.ok) {
    throw new Error(data.error?.message || data.error || data.message || `AI request failed (${resp.status})`);
  }
  const reply = String(data.choices?.[0]?.message?.content || '').trim() || '(Empty model response)';
  const usage = data.usage || {};
  return {
    reply,
    model: String(data.model || chosenModel),
    usage: {
      promptTokens: Number(usage.prompt_tokens || 0),
      completionTokens: Number(usage.completion_tokens || 0),
      totalTokens: Number(usage.total_tokens || (Number(usage.prompt_tokens || 0) + Number(usage.completion_tokens || 0))),
    },
  };
}
