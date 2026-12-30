// Pure zero-dependency non-custodial Bitcoin L1 cross-chain swap quote router.
// Rail: NEAR Intents 1Click API (native BTC -> ETH/USDC/SOL/Base, standard SegWit deposit).
// Never fabricates quotes when offline or on testnets; returns explicit unavailable state.

export const NEAR_INTENTS_CONFIG = {
  quoteEndpoint: 'https://1click.chaindefuser.com/v0/quote',
  proxyQuoteEndpoint: 'https://teleporter.finance/api/swap/quote',
  originAssetBtc: 'nep141:btc.omft.near',
  appFeeRecipient: 'wetbelt9955.near',
  appFeeBps: 50,
};

export const SUPPORTED_L1_SWAP_TARGETS = {
  'ETH.ETH': {
    id: 'ETH.ETH',
    symbol: 'ETH',
    name: 'Ethereum',
    network: 'Ethereum Mainnet',
    decimals: 8,
    nearDecimals: 18,
    nearAssetId: 'nep141:eth.omft.near',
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
      : NEAR_INTENTS_CONFIG.appFeeBps;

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
    correlationId: String(raw.correlationId || ''),
    expectedOutUnits,
    expectedOutDisplay: outFloat.toFixed(6),
    minReceivedUnits,
    minReceivedDisplay: minOutFloat.toFixed(6),
    amountInUsd: Number.isFinite(amountInUsd) ? amountInUsd.toFixed(2) : null,
    amountOutUsd: Number.isFinite(amountOutUsd) ? amountOutUsd.toFixed(2) : null,
    rateOutPerBtc: rateOutPerBtc.toFixed(6),
    slippageBps: boundedSlippage,
    slippagePct: `${(boundedSlippage / 100).toFixed(2)}%`,
    expiresAtMs,
    recommendedMinSats: Math.max(10000, minIn),
    estimatedSeconds,
    fees: {
      asset: target.symbol,
      outboundFeeDisplay: withdrawFeeDisplay,
      liquidityFeeDisplay: 'included',
      affiliateFeeDisplay: NEAR_INTENTS_CONFIG.appFeeRecipient
        ? `${(NEAR_INTENTS_CONFIG.appFeeBps / 100).toFixed(2)}%`
        : '0.00%',
      totalBps: impliedTotalBps,
      recommendedGasRateSatVb: 5,
    },
    custodyRiskNote:
      'Non-custodial cross-chain swap via NEAR Intents 1Click sends a standard SegWit BTC transaction to a single-use solver deposit address before native delivery on the destination chain. Refunds route automatically back to your wallet SegWit address if unfilled.',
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
  quoteEndpoint = NEAR_INTENTS_CONFIG.quoteEndpoint,
}) {
  const deadlineMs = Number(nowFn()) + 30 * 60 * 1000;
  const boundedSlippage = Math.max(10, Math.min(5000, Math.floor(Number(slippageBps || 100))));
  const payload = {
    dry: false,
    swapType: 'EXACT_INPUT',
    slippageTolerance: boundedSlippage,
    originAsset: NEAR_INTENTS_CONFIG.originAssetBtc,
    depositType: 'ORIGIN_CHAIN',
    destinationAsset: target.nearAssetId,
    amount: String(sats),
    refundTo: String(refundAddress || '').trim(),
    refundType: 'ORIGIN_CHAIN',
    recipient: String(destAddress || '').trim(),
    recipientType: 'DESTINATION_CHAIN',
    deadline: new Date(deadlineMs).toISOString(),
  };
  if (NEAR_INTENTS_CONFIG.appFeeRecipient && NEAR_INTENTS_CONFIG.appFeeBps > 0) {
    payload.appFees = [
      {
        recipient: NEAR_INTENTS_CONFIG.appFeeRecipient,
        fee: Math.floor(Number(NEAR_INTENTS_CONFIG.appFeeBps)),
      },
    ];
  }

  const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ac ? setTimeout(() => ac.abort(), 9000) : null;
  try {
    const res = await activeFetch(quoteEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: ac ? ac.signal : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch (_) {
      json = null;
    }
    if (!res.ok) {
      throw new Error((json && (json.message || json.error)) || `HTTP ${res.status}`);
    }
    if (!json || typeof json !== 'object') {
      throw new Error('Malformed JSON from NEAR Intents');
    }
    return parseNearIntentsSwapQuote(json, {
      amountSats: sats,
      targetId: target.id,
      destAddress,
      refundAddress,
      slippageBps: boundedSlippage,
      nowMs: Number(nowFn()),
      endpoint: quoteEndpoint,
    });
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function fetchLiveBtcSwapQuote({
  network,
  amountSats,
  targetId,
  destAddress,
  refundAddress = '',
  slippageBps = 100,
  nearQuoteEndpoint = '',
  fetchImpl = null,
  nowFn = () => Date.now(),
} = {}) {
  const netNorm = String(network || '').toLowerCase();
  if (netNorm !== 'mainnet') {
    return {
      available: false,
      reason: 'Live Bitcoin L1 swap quotes (NEAR Intents) require Bitcoin Mainnet; switch to Mainnet or use Quantum Chain Swap on local simnet.',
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

  if (!isValidMainnetBtcAddress(refundAddress)) {
    return {
      available: false,
      reason: 'NEAR Intents quote requires a valid Bitcoin Mainnet SegWit refund address.',
    };
  }

  const activeFetch = fetchImpl || globalThis.fetch;
  if (typeof activeFetch !== 'function') {
    return { available: false, reason: 'Quote unavailable — network fetch API missing.' };
  }

  const nearCandidates = nearQuoteEndpoint
    ? [nearQuoteEndpoint]
    : [NEAR_INTENTS_CONFIG.proxyQuoteEndpoint, NEAR_INTENTS_CONFIG.quoteEndpoint].filter(
        (u, i, arr) => u && arr.indexOf(u) === i
      );

  let lastErr = 'NEAR Intents unreachable';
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
      lastErr = err && err.message ? err.message : 'NEAR Intents unreachable';
      if (/ERR_SWAP_(RECIPIENT|REFUND|INVALID_DEPOSIT)_MISMATCH|ERR_SWAP_INVALID_DEPOSIT_ADDRESS/.test(lastErr)) {
        return { available: false, reason: lastErr };
      }
    }
  }

  return {
    available: false,
    reason: `Quote unavailable — ${lastErr}`,
  };
}
