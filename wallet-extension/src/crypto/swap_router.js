// Pure zero-dependency non-custodial Bitcoin L1 cross-chain swap quote router.
// Primary rail: NEAR Intents 1Click API (native BTC -> ETH/USDC/SOL/Base, standard SegWit deposit).
// Fallback rail: THORChain (native BTC OP_RETURN memo settlement).
// Never fabricates quotes when offline or on testnets; returns explicit unavailable state.

import { utf8ToBytes } from './sha256.js';

export const NEAR_INTENTS_CONFIG = {
  quoteEndpoint: 'https://1click.chaindefuser.com/v0/quote',
  proxyQuoteEndpoint: 'https://teleporter.finance/api/swap/quote',
  originAssetBtc: 'nep141:btc.omft.near',
  appFeeRecipient: 'wetbelt9955.near',
  appFeeBps: 35,
};

export const THORCHAIN_AFFILIATE_CONFIG = {
  affiliate: '',
  affiliateBps: 0,
};

export const THORNODE_ENDPOINTS = [
  'https://gateway.liquify.com/chain/thorchain_api',
];

export const SUPPORTED_L1_SWAP_TARGETS = {
  'ETH.ETH': {
    id: 'ETH.ETH',
    symbol: 'ETH',
    name: 'Ethereum',
    network: 'Ethereum Mainnet',
    decimals: 8,
    nearDecimals: 18,
    nearAssetId: 'nep141:eth.omft.near',
    thorAsset: 'ETH.ETH',
    addressKind: 'evm',
  },
  'ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48': {
    id: 'ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48',
    symbol: 'USDC',
    name: 'USD Coin (ERC-20)',
    network: 'Ethereum Mainnet',
    decimals: 8,
    nearDecimals: 6,
    nearAssetId: 'nep141:eth-0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48.omft.near',
    thorAsset: 'ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48',
    addressKind: 'evm',
  },
  'SOL.SOL': {
    id: 'SOL.SOL',
    symbol: 'SOL',
    name: 'Solana',
    network: 'Solana Mainnet',
    decimals: 8,
    nearDecimals: 9,
    nearAssetId: 'nep141:sol.omft.near',
    thorAsset: 'SOL.SOL',
    addressKind: 'solana',
  },
  'SOL.USDC': {
    id: 'SOL.USDC',
    symbol: 'USDC',
    name: 'USD Coin (Solana)',
    network: 'Solana Mainnet',
    decimals: 8,
    nearDecimals: 6,
    nearAssetId: 'nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near',
    thorAsset: null,
    addressKind: 'solana',
  },
  'BASE.ETH': {
    id: 'BASE.ETH',
    symbol: 'ETH',
    name: 'Ethereum (Base)',
    network: 'Base Mainnet',
    decimals: 8,
    nearDecimals: 18,
    nearAssetId: 'nep141:base.omft.near',
    thorAsset: 'BASE.ETH',
    addressKind: 'evm',
  },
  'BASE.USDC': {
    id: 'BASE.USDC',
    symbol: 'USDC',
    name: 'USD Coin (Base)',
    network: 'Base Mainnet',
    decimals: 8,
    nearDecimals: 6,
    nearAssetId: 'nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near',
    thorAsset: 'BASE.USDC-0X833589FCD6EDB6E08F4C7C32D4F71B54BDA02913',
    addressKind: 'evm',
  },
};

export function resolveL1SwapTarget(targetId) {
  const key = String(targetId || '').trim().toUpperCase();
  if (key === 'ETH.USDC') {
    return SUPPORTED_L1_SWAP_TARGETS['ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48'];
  }
  const found = SUPPORTED_L1_SWAP_TARGETS[key];
  if (!found) {
    throw new Error(`Unsupported Bitcoin L1 swap destination asset: ${targetId}`);
  }
  return found;
}

export function validateDestinationForAsset(targetId, address) {
  const target = resolveL1SwapTarget(targetId);
  const clean = String(address || '').trim();
  if (target.addressKind === 'evm') {
    return /^0x[0-9a-fA-F]{40}$/.test(clean);
  }
  if (target.addressKind === 'solana') {
    return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(clean);
  }
  return false;
}

function isValidMainnetBtcAddress(addr) {
  const clean = String(addr || '').trim();
  return /^(bc1[a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(clean);
}

function formatAtomicUnits(rawVal, decimals, displayDecimals = 6) {
  const str = String(rawVal || '0').trim();
  if (!/^\d+$/.test(str)) return Number(0).toFixed(displayDecimals);
  const d = Math.max(0, Number(decimals || 0));
  const padded = str.padStart(d + 1, '0');
  const intPart = d === 0 ? padded : padded.slice(0, padded.length - d);
  const fracPart = d === 0 ? '' : padded.slice(padded.length - d);
  const num = Number(`${intPart}.${fracPart}`);
  if (!Number.isFinite(num)) return Number(0).toFixed(displayDecimals);
  return num.toFixed(displayDecimals);
}

export function isQuoteExpired(quote, nowMs = Date.now()) {
  if (!quote || !quote.expiresAtMs) return true;
  return Number(nowMs) >= Number(quote.expiresAtMs);
}

export function parseNearIntentsSwapQuote(
  raw,
  {
    amountSats,
    targetId,
    destAddress = '',
    refundAddress = '',
    slippageBps = 100,
    nowMs = Date.now(),
    endpoint = NEAR_INTENTS_CONFIG.quoteEndpoint,
  } = {}
) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Malformed NEAR Intents quote payload');
  }
  if (raw.error || (raw.message && !raw.quote)) {
    throw new Error(String(raw.error || raw.message));
  }
  const q = raw.quote;
  if (!q || typeof q !== 'object') {
    throw new Error('NEAR Intents response missing quote object');
  }

  const target = resolveL1SwapTarget(targetId);
  const sats = Math.floor(Number(amountSats || 0));
  if (!Number.isFinite(sats) || sats <= 546) {
    throw new Error('Swap input amount must exceed dust threshold');
  }

  const depositAddress = String(q.depositAddress || '').trim();
  if (!isValidMainnetBtcAddress(depositAddress)) {
    throw new Error('ERR_SWAP_INVALID_DEPOSIT_ADDRESS: NEAR Intents quote missing valid Bitcoin Mainnet depositAddress');
  }

  const reqEcho = raw.quoteRequest && typeof raw.quoteRequest === 'object' ? raw.quoteRequest : null;
  const cleanDest = String(destAddress || '').trim();
  if (cleanDest && reqEcho && reqEcho.recipient) {
    const echoedDest = String(reqEcho.recipient).trim();
    const matchesDest =
      target.addressKind === 'evm'
        ? echoedDest.toLowerCase() === cleanDest.toLowerCase()
        : echoedDest === cleanDest;
    if (!matchesDest) {
      throw new Error('ERR_SWAP_RECIPIENT_MISMATCH: NEAR Intents quote recipient does not match destination address');
    }
  }
  const cleanRefund = String(refundAddress || '').trim();
  if (cleanRefund && reqEcho && reqEcho.refundTo) {
    if (String(reqEcho.refundTo).trim() !== cleanRefund) {
      throw new Error('ERR_SWAP_REFUND_MISMATCH: NEAR Intents quote refundTo does not match wallet SegWit address');
    }
  }

  const minIn = Number(q.minAmountIn || 0);
  if (minIn > 0 && sats < minIn) {
    throw new Error(`Amount ${sats} sats is below router minimum (${minIn} sats)`);
  }

  const outFloat =
    q.amountOutFormatted !== undefined && q.amountOutFormatted !== null
      ? Number(q.amountOutFormatted)
      : Number(formatAtomicUnits(q.amountOut, target.nearDecimals, 8));
  if (!Number.isFinite(outFloat) || outFloat <= 0) {
    throw new Error('NEAR Intents quote returned non-positive amountOut');
  }

  const boundedSlippage = Math.max(10, Math.min(5000, Math.floor(Number(slippageBps || 100))));
  const minOutFloat =
    q.minAmountOut !== undefined && q.minAmountOut !== null
      ? Number(formatAtomicUnits(q.minAmountOut, target.nearDecimals, 8))
      : outFloat * ((10000 - boundedSlippage) / 10000);

  const deadlineIso = q.deadline || q.timeWhenInactive || '';
  const parsedDeadlineMs = deadlineIso ? Date.parse(deadlineIso) : Number(nowMs) + 10 * 60 * 1000;
  if (!Number.isFinite(parsedDeadlineMs) || parsedDeadlineMs <= Number(nowMs)) {
    throw new Error('ERR_SWAP_QUOTE_EXPIRED');
  }
  // Cap local UI confirmation window to 10 minutes so users never execute stale pricing
  const expiresAtMs = Math.min(parsedDeadlineMs, Number(nowMs) + 10 * 60 * 1000);

  const expectedOutUnits = Math.round(outFloat * 1e8);
  const minReceivedUnits = Math.round(minOutFloat * 1e8);
  const rateOutPerBtc = outFloat / (sats / 1e8);
  const estimatedSeconds = Math.max(30, Number(q.timeEstimate || 600));
  const withdrawFeeDisplay =
    q.withdrawFee !== undefined && q.withdrawFee !== null
      ? formatAtomicUnits(q.withdrawFee, target.nearDecimals, 6)
      : '0.000000';

  const amountInUsd = q.amountInUsd !== undefined ? Number(q.amountInUsd) : null;
  const amountOutUsd = q.amountOutUsd !== undefined ? Number(q.amountOutUsd) : null;
  const impliedTotalBps =
    amountInUsd && amountOutUsd && amountInUsd > 0
      ? Math.max(0, Math.round(((amountInUsd - amountOutUsd) / amountInUsd) * 10000))
      : 25;

  return {
    available: true,
    provider: 'NEAR Intents',
    endpoint,
    requiresOpReturn: false,
    inAsset: 'BTC',
    inNetwork: 'Bitcoin Mainnet',
    amountSats: sats,
    targetId: target.id,
    outSymbol: target.symbol,
    outNetwork: target.network,
    inboundAddress: depositAddress,
    refundAddress: cleanRefund || (reqEcho ? String(reqEcho.refundTo || '') : ''),
    routerAddress: null,
    memo: '',
    expectedOutUnits,
    expectedOutDisplay: outFloat.toFixed(6),
    minReceivedUnits,
    minReceivedDisplay: minOutFloat.toFixed(6),
    amountInUsd: amountInUsd !== null && Number.isFinite(amountInUsd) ? amountInUsd.toFixed(2) : null,
    amountOutUsd: amountOutUsd !== null && Number.isFinite(amountOutUsd) ? amountOutUsd.toFixed(2) : null,
    correlationId: raw.correlationId ? String(raw.correlationId) : null,
    slippageBps: boundedSlippage,
    slippagePct: (boundedSlippage / 100).toFixed(2) + '%',
    rateOutPerBtc: rateOutPerBtc.toFixed(6),
    fees: {
      asset: target.symbol,
      outboundFeeUnits: Math.round(Number(withdrawFeeDisplay) * 1e8),
      outboundFeeDisplay: withdrawFeeDisplay,
      liquidityFeeUnits: 0,
      affiliateFeeUnits: 0,
      totalBps: impliedTotalBps,
      recommendedGasRateSatVb: 5,
    },
    estimatedSeconds,
    expiresAtMs,
    quotedAtMs: Number(nowMs),
    warning: null,
    custodyRiskNote:
      'Non-custodial NEAR Intents 1Click swap sends BTC to a single-use solver deposit address (no OP_RETURN required). Failed or expired swaps refund to your own SegWit address.',
  };
}

export function parseThorchainSwapQuote(
  raw,
  { amountSats, targetId, destAddress = '', slippageBps = 100, nowMs = Date.now(), endpoint = '' } = {}
) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Malformed THORChain quote payload');
  }
  if (raw.error) {
    throw new Error(String(raw.error));
  }
  const target = resolveL1SwapTarget(targetId);
  const sats = Math.floor(Number(amountSats || 0));
  if (!Number.isFinite(sats) || sats <= 546) {
    throw new Error('Swap input amount must exceed dust threshold');
  }

  const inboundAddress = String(raw.inbound_address || '').trim();
  const memo = String(raw.memo || '').trim();
  if (!inboundAddress || !memo) {
    throw new Error('Swap quote missing inbound_address or OP_RETURN memo');
  }
  const cleanDest = String(destAddress || '').trim();
  if (cleanDest) {
    const matchesDest =
      target.addressKind === 'evm'
        ? memo.toLowerCase().includes(cleanDest.toLowerCase())
        : memo.includes(cleanDest);
    if (!matchesDest) {
      throw new Error('ERR_SWAP_MEMO_DEST_MISMATCH: Returned THORChain memo does not match destination address');
    }
  }
  const memoBytes = utf8ToBytes(memo);
  if (memoBytes.length > 80) {
    throw new Error(`Swap quote memo exceeds 80-byte OP_RETURN limit (${memoBytes.length} bytes)`);
  }

  const expectedOutUnits = Number(raw.expected_amount_out || 0);
  if (!Number.isFinite(expectedOutUnits) || expectedOutUnits <= 0) {
    throw new Error('Swap quote returned non-positive expected_amount_out');
  }

  const expirySecs = Number(raw.expiry || 0);
  const expiresAtMs = expirySecs > 1e12 ? expirySecs : expirySecs * 1000;
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= Number(nowMs)) {
    throw new Error('ERR_SWAP_QUOTE_EXPIRED');
  }

  const minIn = Number(raw.recommended_min_amount_in || 0);
  if (minIn > 0 && sats < minIn) {
    throw new Error(`Amount ${sats} sats is below router minimum (${minIn} sats)`);
  }

  const boundedSlippage = Math.max(10, Math.min(5000, Math.floor(Number(slippageBps || 100))));
  const minReceivedUnits = Math.floor((expectedOutUnits * (10000 - boundedSlippage)) / 10000);
  const fees = raw.fees || {};
  const outboundFeeUnits = Number(fees.outbound || 0);
  const liquidityFeeUnits = Number(fees.liquidity || 0);
  const affiliateFeeUnits = Number(fees.affiliate || 0);
  const totalBps = Number(fees.total_bps || 0);
  const recommendedGasRateSatVb = Math.max(1, Number(raw.recommended_gas_rate || 5));
  const estimatedSeconds = Number(raw.total_swap_seconds || 600);
  const rateOutPerBtc = expectedOutUnits / sats;

  return {
    available: true,
    provider: 'THORChain',
    endpoint,
    requiresOpReturn: true,
    inAsset: 'BTC',
    inNetwork: 'Bitcoin Mainnet',
    amountSats: sats,
    targetId: target.id,
    outSymbol: target.symbol,
    outNetwork: target.network,
    inboundAddress,
    routerAddress: raw.router ? String(raw.router) : null,
    memo,
    expectedOutUnits,
    expectedOutDisplay: (expectedOutUnits / 1e8).toFixed(6),
    minReceivedUnits,
    minReceivedDisplay: (minReceivedUnits / 1e8).toFixed(6),
    slippageBps: boundedSlippage,
    slippagePct: (boundedSlippage / 100).toFixed(2) + '%',
    rateOutPerBtc: rateOutPerBtc.toFixed(6),
    fees: {
      asset: String(fees.asset || target.symbol),
      outboundFeeUnits,
      outboundFeeDisplay: (outboundFeeUnits / 1e8).toFixed(6),
      liquidityFeeUnits,
      affiliateFeeUnits,
      totalBps,
      recommendedGasRateSatVb,
    },
    estimatedSeconds,
    expiresAtMs,
    quotedAtMs: Number(nowMs),
    warning: raw.warning ? String(raw.warning) : null,
    custodyRiskNote:
      'Multi-leg cross-chain swap routes BTC into a THORChain threshold vault before native settlement on the target chain. Bitcoin L1 mempool confirmation and router settlement remain independent legs.',
  };
}

async function fetchNearIntentsBtcQuote({
  target,
  sats,
  destAddress,
  refundAddress,
  slippageBps,
  activeFetch,
  nowFn,
  quoteEndpoint,
}) {
  const cleanRefund = String(refundAddress || '').trim();
  if (!isValidMainnetBtcAddress(cleanRefund)) {
    throw new Error('NEAR Intents quote requires a valid Bitcoin Mainnet SegWit refund address');
  }
  const nowMs = Number(nowFn());
  const deadlineIso = new Date(nowMs + 30 * 60 * 1000).toISOString();
  const payload = {
    dry: false,
    swapType: 'EXACT_INPUT',
    slippageTolerance: Math.max(10, Math.min(5000, Math.floor(Number(slippageBps || 100)))),
    originAsset: NEAR_INTENTS_CONFIG.originAssetBtc,
    depositType: 'ORIGIN_CHAIN',
    destinationAsset: target.nearAssetId,
    amount: String(sats),
    refundTo: cleanRefund,
    refundType: 'ORIGIN_CHAIN',
    recipient: String(destAddress).trim(),
    recipientType: 'DESTINATION_CHAIN',
    deadline: deadlineIso,
  };
  if (NEAR_INTENTS_CONFIG.appFeeRecipient && Number(NEAR_INTENTS_CONFIG.appFeeBps || 0) > 0) {
    payload.appFees = [
      {
        recipient: NEAR_INTENTS_CONFIG.appFeeRecipient,
        fee: Math.max(0, Math.min(500, Math.floor(Number(NEAR_INTENTS_CONFIG.appFeeBps)))),
      },
    ];
  }

  const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ac ? setTimeout(() => ac.abort(), 8000) : null;
  try {
    const res = await activeFetch(quoteEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: ac ? ac.signal : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.message || data.error || `HTTP ${res.status} from NEAR Intents`);
    }
    return parseNearIntentsSwapQuote(data, {
      amountSats: sats,
      targetId: target.id,
      destAddress,
      refundAddress: cleanRefund,
      slippageBps,
      nowMs: Number(nowFn()),
      endpoint: quoteEndpoint,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new Error('NEAR Intents quote request timed out');
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function fetchThorchainBtcQuote({
  target,
  sats,
  destAddress,
  slippageBps,
  affiliate,
  affiliateBps,
  activeFetch,
  nowFn,
  endpoints,
}) {
  if (!target.thorAsset) {
    return {
      available: false,
      reason: `THORChain does not support ${target.symbol} on ${target.network}.`,
    };
  }
  const paramsObj = {
    from_asset: 'BTC.BTC',
    to_asset: target.thorAsset,
    amount: String(sats),
    destination: String(destAddress).trim(),
    tolerance_bps: String(Math.max(10, Math.min(5000, Math.floor(Number(slippageBps || 100))))),
  };
  const cleanAffiliate = String(affiliate || '').trim();
  const boundedAffBps = Math.max(0, Math.min(500, Math.floor(Number(affiliateBps || 0))));
  if (cleanAffiliate && boundedAffBps > 0) {
    paramsObj.affiliate = cleanAffiliate;
    paramsObj.affiliate_bps = String(boundedAffBps);
  }
  const qs = new URLSearchParams(paramsObj).toString();

  const verifiedQuotes = [];
  let lastErr = 'THORChain router unreachable';
  for (const base of endpoints) {
    const cleanBase = String(base).replace(/\/+$/, '');
    const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ac ? setTimeout(() => ac.abort(), 6000) : null;
    try {
      const res = await activeFetch(`${cleanBase}/thorchain/quote/swap?${qs}`, {
        method: 'GET',
        signal: ac ? ac.signal : undefined,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        lastErr = data.error || `HTTP ${res.status} from ${cleanBase}`;
        continue;
      }
      const parsed = parseThorchainSwapQuote(data, {
        amountSats: sats,
        targetId: target.id,
        destAddress,
        slippageBps,
        nowMs: Number(nowFn()),
        endpoint: cleanBase,
      });
      verifiedQuotes.push(parsed);
      if (verifiedQuotes.length >= 2) break;
    } catch (err) {
      lastErr = err && err.name === 'AbortError' ? 'Quote request timed out' : err.message || 'Fetch error';
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  if (verifiedQuotes.length >= 2 && verifiedQuotes[0].inboundAddress !== verifiedQuotes[1].inboundAddress) {
    return {
      available: false,
      reason: 'ERR_SWAP_INBOUND_MISMATCH: Thornode endpoints disagreed on inbound vault address; swap aborted for safety.',
    };
  }
  if (verifiedQuotes.length >= 1) {
    return {
      ...verifiedQuotes[0],
      crossVerified: verifiedQuotes.length >= 2,
      verifiedEndpoints: verifiedQuotes.length,
    };
  }
  return {
    available: false,
    reason: `Quote unavailable — ${lastErr}`,
  };
}

export async function fetchLiveBtcSwapQuote({
  network,
  amountSats,
  targetId,
  destAddress,
  refundAddress = '',
  slippageBps = 100,
  provider = 'auto',
  nearQuoteEndpoint = '',
  affiliate = THORCHAIN_AFFILIATE_CONFIG.affiliate,
  affiliateBps = THORCHAIN_AFFILIATE_CONFIG.affiliateBps,
  fetchImpl = null,
  nowFn = () => Date.now(),
  endpoints = THORNODE_ENDPOINTS,
} = {}) {
  const netNorm = String(network || '').toLowerCase();
  if (netNorm !== 'mainnet') {
    return {
      available: false,
      reason: 'Live Bitcoin L1 swap quotes (NEAR Intents / THORChain) require Bitcoin Mainnet; switch to Mainnet or use Quantum Chain Swap on local simnet.',
    };
  }

  let target;
  try {
    target = resolveL1SwapTarget(targetId);
  } catch (err) {
    return { available: false, reason: err.message };
  }

  if (!validateDestinationForAsset(target.id, destAddress)) {
    return {
      available: false,
      reason: `Enter a valid ${target.network} destination address for ${target.symbol}.`,
    };
  }

  const sats = Math.floor(Number(amountSats || 0));
  if (!Number.isFinite(sats) || sats < 10000) {
    return {
      available: false,
      reason: 'Minimum L1 swap input is 10,000 sats (0.00010000 BTC).',
    };
  }

  const activeFetch = fetchImpl || globalThis.fetch;
  if (typeof activeFetch !== 'function') {
    return { available: false, reason: 'Quote unavailable — network fetch API missing.' };
  }

  const mode = String(provider || 'auto').toLowerCase();
  let nearErr = null;

  // Primary rail: NEAR Intents 1Click API (server proxy first for Partner JWT + appFees, then direct fallback)
  if ((mode === 'auto' || mode === 'near-intents') && target.nearAssetId) {
    if (isValidMainnetBtcAddress(refundAddress)) {
      const nearCandidates = nearQuoteEndpoint
        ? [nearQuoteEndpoint]
        : [NEAR_INTENTS_CONFIG.proxyQuoteEndpoint, NEAR_INTENTS_CONFIG.quoteEndpoint].filter(
            (u, i, arr) => u && arr.indexOf(u) === i
          );
      for (const ep of nearCandidates) {
        try {
          return await fetchNearIntentsBtcQuote({
            target,
            sats,
            destAddress,
            refundAddress,
            slippageBps,
            activeFetch,
            nowFn,
            quoteEndpoint: ep,
          });
        } catch (err) {
          nearErr = err && err.message ? err.message : 'NEAR Intents unreachable';
          if (/ERR_SWAP_(RECIPIENT|REFUND|INVALID_DEPOSIT)_MISMATCH|ERR_SWAP_INVALID_DEPOSIT_ADDRESS/.test(nearErr)) {
            return { available: false, reason: nearErr };
          }
        }
      }
      if (mode === 'near-intents') {
        return { available: false, reason: `Quote unavailable — ${nearErr}` };
      }
    } else if (mode === 'near-intents') {
      return {
        available: false,
        reason: 'NEAR Intents quote requires a valid Bitcoin Mainnet SegWit refund address.',
      };
    }
  }

  // Fallback or explicit rail: THORChain
  const thorRes = await fetchThorchainBtcQuote({
    target,
    sats,
    destAddress,
    slippageBps,
    affiliate,
    affiliateBps,
    activeFetch,
    nowFn,
    endpoints,
  });
  if (thorRes.available) {
    return thorRes;
  }

  const combinedReason = nearErr
    ? `Quote unavailable — NEAR Intents: ${nearErr}; THORChain fallback: ${thorRes.reason.replace(/^Quote unavailable — /, '')}`
    : thorRes.reason;
  return {
    available: false,
    reason: combinedReason,
  };
}
