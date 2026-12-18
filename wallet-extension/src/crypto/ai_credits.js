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
  Object.freeze({ id: 'anthropic/claude-sonnet-5.5', name: 'Claude Sonnet 5.5', label: 'Anthropic • Claude Sonnet 5.5', owner: 'Anthropic', type: 'chat', contextLength: 200000, inputPer1M: null, outputPer1M: null }),
  Object.freeze({ id: 'anthropic/claude-opus-5.5', name: 'Claude Opus 5.5', label: 'Anthropic • Claude Opus 5.5', owner: 'Anthropic', type: 'chat', contextLength: 200000, inputPer1M: null, outputPer1M: null }),
  Object.freeze({ id: 'openai/gpt-5.6-sol', name: 'GPT-5.6 Sol', label: 'OpenAI • GPT-5.6 Sol', owner: 'OpenAI', type: 'chat', contextLength: 1050000, inputPer1M: null, outputPer1M: null }),
  Object.freeze({ id: 'openai/gpt-5.3-codex', name: 'GPT-5.3 Codex', label: 'OpenAI • GPT-5.3 Codex', owner: 'OpenAI', type: 'chat', contextLength: 400000, inputPer1M: null, outputPer1M: null }),
  Object.freeze({ id: 'google/gemini-3.8-flash', name: 'Gemini 3.8 Flash', label: 'Google • Gemini 3.8 Flash', owner: 'Google', type: 'chat', contextLength: 1048576, inputPer1M: null, outputPer1M: null }),
]);

export const AI_FUNDING_RAILS = Object.freeze({
  btc: Object.freeze({ id: 'btc', label: 'Bitcoin L1 (BTC)', symbol: 'BTC', kind: 'btc', minUsd: 10, maxUsd: 10000, originAsset: 'nep141:btc.omft.near', addrKind: 'btc' }),
  'btc-lightning': Object.freeze({ id: 'btc-lightning', label: 'Bitcoin Lightning ($1+)', symbol: 'BTC-LN', kind: 'lightning', minUsd: 1, maxUsd: 1000, originAsset: 'btc-lightning', addrKind: 'lightning' }),
  sol: Object.freeze({ id: 'sol', label: 'Solana (SOL)', symbol: 'SOL', kind: 'near-1click', minUsd: 12, maxUsd: 10000, originAsset: 'nep141:sol.omft.near', addrKind: 'solana' }),
  'sol-usdc': Object.freeze({ id: 'sol-usdc', label: 'Solana (USDC)', symbol: 'USDC (SOL)', kind: 'near-1click', minUsd: 12, maxUsd: 10000, originAsset: 'nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near', addrKind: 'solana', decimals: 6 }),
  eth: Object.freeze({ id: 'eth', label: 'Ethereum (ETH)', symbol: 'ETH', kind: 'near-1click', minUsd: 12, maxUsd: 10000, originAsset: 'nep141:eth.omft.near', addrKind: 'evm', chainId: '0x1', decimals: 18 }),
  'eth-usdc': Object.freeze({ id: 'eth-usdc', label: 'Ethereum (USDC)', symbol: 'USDC (ETH)', kind: 'near-1click', minUsd: 12, maxUsd: 10000, originAsset: 'nep141:eth-0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48.omft.near', addrKind: 'evm', chainId: '0x1', decimals: 6, erc20Address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' }),
  'base-eth': Object.freeze({ id: 'base-eth', label: 'Base (ETH)', symbol: 'ETH (Base)', kind: 'near-1click', minUsd: 12, maxUsd: 10000, originAsset: 'nep141:base.omft.near', addrKind: 'evm', chainId: '0x2105', decimals: 18 }),
  'base-usdc': Object.freeze({ id: 'base-usdc', label: 'Base (USDC)', symbol: 'USDC (Base)', kind: 'near-1click', minUsd: 12, maxUsd: 10000, originAsset: 'nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near', addrKind: 'evm', chainId: '0x2105', decimals: 6, erc20Address: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' }),
});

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
    rail: 'btc',
    paid: false,
  };
}

export async function createPpqLightningTopupInvoice({ apiKey, amountUsd }, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  const amt = Number(amountUsd || 0);
  if (!Number.isFinite(amt) || amt < 1 || amt > 1000) {
    throw new Error('PPQ.ai Lightning top-up amount must be between $1 and $1,000 USD');
  }
  const resp = await fetchImpl('https://api.ppq.ai/topup/create/btc-lightning', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${String(apiKey || '').trim()}`,
    },
    body: JSON.stringify({ amount: amt, currency: 'USD' }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data.lightning_invoice || !data.crypto_amount_due) {
    throw new Error(data.error || data.message || `Failed to create Lightning top-up invoice (${resp.status})`);
  }
  const cryptoAmountDue = Number(data.crypto_amount_due);
  return {
    invoiceId: String(data.invoice_id || ''),
    amountUsd: Number(data.amount || amt),
    currency: String(data.currency || 'USD'),
    paymentAddress: '',
    lightningInvoice: String(data.lightning_invoice).trim(),
    cryptoAmountDue,
    amountSats: Math.round(cryptoAmountDue * 1e8),
    checkoutUrl: String(data.checkout_url || ''),
    expiresAt: Number(data.expires_at || 0),
    rail: 'btc-lightning',
    paid: false,
  };
}

export async function createCrossChainAiFundingQuote(
  {
    originAsset,
    amountSats,
    btcPaymentAddress,
    refundTo,
    slippageTolerance = 100,
    dry = false,
    proxyUrl = 'https://teleporter.finance/api/ai/funding-quote',
  },
  fetchImpl = globalThis.fetch
) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  const sats = Math.floor(Number(amountSats || 0));
  if (!Number.isFinite(sats) || sats < 10000) {
    throw new Error('Cross-chain funding swap requires at least 10,000 sats ($12+ recommended)');
  }
  if (!String(btcPaymentAddress || '').trim()) {
    throw new Error('BTC invoice payment address required');
  }
  if (!String(refundTo || '').trim()) {
    throw new Error('Origin chain refund address required');
  }
  const resp = await fetchImpl(proxyUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      dry: Boolean(dry),
      originAsset: String(originAsset || '').trim(),
      amount: String(sats),
      recipient: String(btcPaymentAddress).trim(),
      refundTo: String(refundTo).trim(),
      slippageTolerance: Number(slippageTolerance || 100),
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || !data?.quote) {
    throw new Error(data.error || data.message || `Cross-chain funding quote failed (${resp.status})`);
  }
  const q = data.quote;
  return {
    depositAddress: String(q.depositAddress || '').trim(),
    amountIn: String(q.amountIn || ''),
    amountInFormatted: String(q.amountInFormatted || ''),
    amountInUsd: String(q.amountInUsd || ''),
    amountOut: String(q.amountOut || ''),
    amountOutFormatted: String(q.amountOutFormatted || ''),
    amountOutUsd: String(q.amountOutUsd || ''),
    timeEstimateSec: Number(q.timeEstimate || 0),
    deadline: String(q.deadline || ''),
    originAsset: String(originAsset || '').trim(),
    btcPaymentAddress: String(btcPaymentAddress || '').trim(),
  };
}

function inferModelOwner(m) {
  const explicit = String(m?.owned_by || '').trim();
  if (explicit && explicit.toLowerCase() !== 'unknown') {
    return explicit;
  }
  const prefix = String(m?.id || '').split('/')[0] || '';
  if (!prefix) return 'Other';
  return prefix.charAt(0).toUpperCase() + prefix.slice(1);
}

export async function fetchAiModelCatalog(providerId = 'ppq', fetchImpl = globalThis.fetch) {
  const prov = String(providerId || 'ppq').trim().toLowerCase();
  const fallback = {
    provider: prov,
    live: false,
    models: AI_PLAYGROUND_MODELS.slice(),
    owners: ['Anthropic', 'OpenAI', 'Google'],
  };
  if (typeof fetchImpl !== 'function') return fallback;

  const url =
    prov === 'nanogpt'
      ? 'https://api.nano-gpt.com/api/v1/models'
      : prov === 'ppq' || !prov
        ? 'https://api.ppq.ai/v1/models'
        : '';
  if (!url) return fallback;

  try {
    const resp = await fetchImpl(url);
    if (!resp.ok) return fallback;
    const json = await resp.json().catch(() => null);
    const list = Array.isArray(json?.data) ? json.data : [];
    if (list.length === 0) return fallback;

    const normalized = [];
    const ownerCounts = {};
    for (const raw of list) {
      const id = String(raw?.id || '').trim();
      if (!id) continue;
      const owner = inferModelOwner(raw);
      const name = String(raw?.name || id).trim();
      const pricing = raw?.pricing || {};
      const inputPer1M = pricing.input_per_1M_tokens != null ? Number(pricing.input_per_1M_tokens) : null;
      const outputPer1M = pricing.output_per_1M_tokens != null ? Number(pricing.output_per_1M_tokens) : null;
      ownerCounts[owner] = (ownerCounts[owner] || 0) + 1;
      normalized.push({
        id,
        name,
        label: `${owner} • ${name}`,
        owner,
        type: String(raw?.type || 'chat'),
        contextLength: raw?.context_length ? Number(raw.context_length) : null,
        inputPer1M: Number.isFinite(inputPer1M) ? inputPer1M : null,
        outputPer1M: Number.isFinite(outputPer1M) ? outputPer1M : null,
        popular: Boolean(raw?.popular),
      });
    }
    const owners = Object.keys(ownerCounts).sort((a, b) => (ownerCounts[b] - ownerCounts[a]) || a.localeCompare(b));
    return {
      provider: prov,
      live: true,
      models: normalized,
      owners,
      ownerCounts,
    };
  } catch (_) {
    return fallback;
  }
}

export async function createPpqScopedKey({ creditId, name, limitUsd }, fetchImpl = globalThis.fetch) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  const cid = String(creditId || '').trim();
  if (!cid) throw new Error('PPQ credit_id is required to create a scoped key');
  const keyName = String(name || 'QT Scoped Key').trim().slice(0, 60) || 'QT Scoped Key';
  const body = { name: keyName };
  if (limitUsd !== undefined && limitUsd !== null && Number(limitUsd) > 0) {
    body.usage_limit_usd = Number(limitUsd);
  }
  const resp = await fetchImpl('https://api.ppq.ai/keys', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-credit-id': cid,
    },
    body: JSON.stringify(body),
  });
  const json = await resp.json().catch(() => ({}));
  const payload = json?.data || json;
  const apiKey = String(payload?.api_key || '').trim();
  if (!resp.ok || !apiKey) {
    throw new Error(json?.error || json?.message || `Failed to create scoped key (${resp.status})`);
  }
  return {
    apiKey,
    creditId: cid,
    name: String(payload?.name || keyName),
    usageLimitUsd: payload?.usage_limit_usd ?? null,
    createdAt: String(payload?.created_at || new Date().toISOString()),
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

export async function queryAiChatCompletion(
  entry,
  { model, prompt, messages, systemPrompt, temperature = 0.7, maxTokens = 1024 },
  fetchImpl = globalThis.fetch
) {
  if (typeof fetchImpl !== 'function') throw new Error('Fetch API unavailable');
  if (!entry || !entry.apiKey) throw new Error('No AI API key selected');
  const providerCfg = AI_CREDIT_PROVIDERS[entry.provider] || AI_CREDIT_PROVIDERS.custom;
  const baseUrl = String(entry.openaiBaseUrl || providerCfg.openaiBaseUrl || '').trim().replace(/\/+$/, '');
  if (!baseUrl) {
    throw new Error(`Provider '${entry.provider}' does not have an OpenAI-compatible chat URL`);
  }

  const chatMessages = [];
  const cleanSystem = String(systemPrompt || '').trim();
  if (cleanSystem) {
    chatMessages.push({ role: 'system', content: cleanSystem });
  }
  if (Array.isArray(messages) && messages.length > 0) {
    const trimmed = messages.slice(-20);
    for (const m of trimmed) {
      const role = m?.role === 'assistant' ? 'assistant' : 'user';
      const content = String(m?.content || '').trim();
      if (content) chatMessages.push({ role, content });
    }
  } else {
    const cleanPrompt = String(prompt || '').trim();
    if (!cleanPrompt) throw new Error('Prompt cannot be empty');
    chatMessages.push({ role: 'user', content: cleanPrompt });
  }
  if (!chatMessages.some((m) => m.role === 'user')) {
    throw new Error('At least one user message is required');
  }

  const chosenModel = String(model || AI_PLAYGROUND_MODELS[0].id).trim();
  const safeTemp = Math.min(2, Math.max(0, Number.isFinite(Number(temperature)) ? Number(temperature) : 0.7));
  const safeMaxTokens = Math.min(8192, Math.max(64, Math.floor(Number(maxTokens || 1024))));

  const resp = await fetchImpl(`${baseUrl}/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${entry.apiKey}`,
    },
    body: JSON.stringify({
      model: chosenModel,
      messages: chatMessages,
      temperature: safeTemp,
      max_tokens: safeMaxTokens,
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
