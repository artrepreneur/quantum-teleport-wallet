// Pure zero-dependency non-custodial Bitcoin L1 cross-chain swap quote adapter (THORChain).
// Never fabricates quotes when offline or on testnets; returns explicit unavailable state.

import { utf8ToBytes } from './sha256.js';

export const THORCHAIN_AFFILIATE_CONFIG = {
  affiliate: '',
  affiliateBps: 0,
};

export const THORNODE_ENDPOINTS = [
  'https://thornode.ninerealms.com',
  'https://thornode.thorchain.liquify.com',
];

export const SUPPORTED_L1_SWAP_TARGETS = {
  'ETH.ETH': {
    id: 'ETH.ETH',
    symbol: 'ETH',
    name: 'Ethereum',
    network: 'Ethereum Mainnet',
    decimals: 8,
    addressKind: 'evm',
  },
  'ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48': {
    id: 'ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48',
    symbol: 'USDC',
    name: 'USD Coin (ERC-20)',
    network: 'Ethereum Mainnet',
    decimals: 8,
    addressKind: 'evm',
  },
  'SOL.SOL': {
    id: 'SOL.SOL',
    symbol: 'SOL',
    name: 'Solana',
    network: 'Solana Mainnet',
    decimals: 8,
    addressKind: 'solana',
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

export function isQuoteExpired(quote, nowMs = Date.now()) {
  if (!quote || !quote.expiresAtMs) return true;
  return Number(nowMs) >= Number(quote.expiresAtMs);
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
    const matchesDest = target.addressKind === 'evm'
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

export async function fetchLiveBtcSwapQuote({
  network,
  amountSats,
  targetId,
  destAddress,
  slippageBps = 100,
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
      reason: 'Live THORChain BTC L1 quotes require Bitcoin Mainnet; switch to Mainnet or use Quantum Chain Swap on local simnet.',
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

  const paramsObj = {
    from_asset: 'BTC.BTC',
    to_asset: target.id,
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
  let lastErr = 'non-custodial swap router unreachable';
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
