// Standalone direct Esplora / Mempool.space client with multi-endpoint failover.
// Works inside the Chrome MV3 service worker and embedded browser context with zero local backend.

import { classifyBtcAddress } from './bip360_bip361.js';

export const ESPLORA_PRESETS = {
  testnet4: ['https://mempool.space/testnet4/api', 'https://mempool.testnet4.dev/api'],
  testnet: ['https://mempool.space/testnet/api', 'https://blockstream.info/testnet/api'],
  testnet3: ['https://mempool.space/testnet/api', 'https://blockstream.info/testnet/api'],
  signet: ['https://mempool.space/signet/api'],
  mainnet: ['https://mempool.space/api', 'https://blockstream.info/api'],
  bitcoin: ['https://mempool.space/api', 'https://blockstream.info/api'],
};

const MEMPOOL_WEB_BASE = {
  testnet4: 'https://mempool.space/testnet4',
  testnet: 'https://mempool.space/testnet',
  testnet3: 'https://mempool.space/testnet',
  signet: 'https://mempool.space/signet',
  mainnet: 'https://mempool.space',
  bitcoin: 'https://mempool.space',
};

export function isLiveBitcoinNetwork(network = '') {
  const n = String(network || '').toLowerCase();
  return n === 'mainnet' || n === 'bitcoin' || n === 'testnet4' || n === 'testnet3' || n === 'testnet' || n === 'signet';
}

export function defaultEsploraUrlForNetwork(network = '') {
  const n = String(network || '').toLowerCase();
  const list = ESPLORA_PRESETS[n];
  return list && list.length > 0 ? list[0] : '';
}

export function buildEsploraEndpoints(network = 'testnet4', customUrl = '') {
  const out = [];
  const pushClean = (raw) => {
    const trimmed = String(raw || '').trim().replace(/\/+$/, '');
    if (!/^https?:\/\/[^/\s]+/i.test(trimmed)) return;
    if (!out.includes(trimmed)) out.push(trimmed);
  };
  if (customUrl) {
    const n = String(network || '').toLowerCase();
    const cleanCustom = String(customUrl).trim().replace(/\/+$/, '').toLowerCase();
    const isKnownMainnetPreset =
      cleanCustom === 'https://mempool.space/api' || cleanCustom === 'https://blockstream.info/api';
    const looksWrongNet =
      ((n === 'mainnet' || n === 'bitcoin') && /\/(testnet4?|signet)(\/|$)/i.test(cleanCustom)) ||
      (n === 'testnet4' && (isKnownMainnetPreset || /\/(testnet3?|signet)(\/|$)/i.test(cleanCustom))) ||
      ((n === 'testnet' || n === 'testnet3') && (isKnownMainnetPreset || /\/(testnet4|signet)(\/|$)/i.test(cleanCustom))) ||
      (n === 'signet' && (isKnownMainnetPreset || /\/testnet4?(\/|$)/i.test(cleanCustom)));
    if (!looksWrongNet) pushClean(customUrl);
  }
  const presets = ESPLORA_PRESETS[String(network || '').toLowerCase()] || [];
  for (const p of presets) pushClean(p);
  return out;
}

export function getExplorerTxUrl(network = '', txid = '') {
  const cleanTxid = String(txid || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanTxid)) return null;
  const base = MEMPOOL_WEB_BASE[String(network || '').toLowerCase()];
  if (!base) return null;
  return `${base}/tx/${cleanTxid}`;
}

export async function fetchWithFailover(endpoints, path, opts = {}) {
  const list = Array.isArray(endpoints) ? endpoints : [endpoints].filter(Boolean);
  if (list.length === 0) {
    throw new Error('No Esplora API endpoints configured for this network');
  }
  const fetchFn = opts.fetchImpl || globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new Error('Fetch API unavailable');
  }
  const timeoutMs = Number(opts.timeoutMs || 8000);
  const responseType = opts.responseType || 'json';
  const suffix = String(path || '').startsWith('/') ? path : `/${path}`;
  let lastErr = null;

  for (const base of list) {
    const cleanBase = String(base).replace(/\/+$/, '');
    const url = `${cleanBase}${suffix}`;
    const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ac ? setTimeout(() => ac.abort(), timeoutMs) : null;
    try {
      const res = await fetchFn(url, {
        method: opts.method || 'GET',
        headers: opts.headers || {},
        body: opts.body,
        signal: ac ? ac.signal : undefined,
      });
      if (!res.ok) {
        const errBody = await res.text().catch(() => '');
        const err = new Error(`HTTP ${res.status} from ${cleanBase}: ${errBody.slice(0, 140) || res.statusText}`);
        err.status = res.status;
        // 5xx or 429 triggers failover; 4xx (except 429/408) is usually deterministic
        if (res.status >= 500 || res.status === 429 || res.status === 408) {
          lastErr = err;
          continue;
        }
        throw err;
      }
      const data = responseType === 'text' ? await res.text() : await res.json();
      return { data, endpoint: cleanBase, status: res.status };
    } catch (err) {
      if (err && err.status && err.status >= 400 && err.status < 500 && err.status !== 429 && err.status !== 408) {
        throw err;
      }
      lastErr = err?.name === 'AbortError' ? new Error(`Timeout after ${timeoutMs}ms contacting ${cleanBase}`) : err;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  throw lastErr || new Error('All Esplora endpoints failed');
}

export async function fetchTipHeight(endpoints, opts = {}) {
  const { data, endpoint } = await fetchWithFailover(endpoints, '/blocks/tip/height', {
    ...opts,
    responseType: 'text',
  });
  const height = Number.parseInt(String(data).trim(), 10);
  if (!Number.isFinite(height) || height < 0) {
    throw new Error(`Invalid block tip height from ${endpoint}`);
  }
  return { height, endpoint };
}

export async function fetchRecommendedFees(endpoints, opts = {}) {
  try {
    const { data, endpoint } = await fetchWithFailover(endpoints, '/v1/fees/recommended', opts);
    if (data && (data.fastestFee || data.halfHourFee || data.hourFee)) {
      const slow = Math.max(1, Math.round(Number(data.economyFee || data.hourFee || 2)));
      const normal = Math.max(slow, Math.round(Number(data.halfHourFee || 5)));
      const fast = Math.max(normal, Math.round(Number(data.fastestFee || 12)));
      return { slowSatVb: slow, normalSatVb: normal, fastSatVb: fast, source: `${endpoint}/v1/fees/recommended` };
    }
  } catch (_) {}

  try {
    const { data, endpoint } = await fetchWithFailover(endpoints, '/fee-estimates', opts);
    if (data && typeof data === 'object') {
      const slow = Math.max(1, Math.round(Number(data['6'] || data['12'] || 2)));
      const normal = Math.max(slow, Math.round(Number(data['3'] || data['6'] || 5)));
      const fast = Math.max(normal, Math.round(Number(data['1'] || data['2'] || 12)));
      return { slowSatVb: slow, normalSatVb: normal, fastSatVb: fast, source: `${endpoint}/fee-estimates` };
    }
  } catch (_) {}

  return { slowSatVb: 2, normalSatVb: 5, fastSatVb: 12, source: 'FALLBACK_DEFAULT' };
}

export async function fetchAddressOverview(endpoints, address, opts = {}) {
  const cleanAddr = String(address || '').trim();
  const { data, endpoint } = await fetchWithFailover(endpoints, `/address/${encodeURIComponent(cleanAddr)}`, opts);
  const chainStats = data?.chain_stats || {};
  const mempoolStats = data?.mempool_stats || {};
  const fundedTxoCount = Number(chainStats.funded_txo_count || 0) + Number(mempoolStats.funded_txo_count || 0);
  const spentTxoCount = Number(chainStats.spent_txo_count || 0) + Number(mempoolStats.spent_txo_count || 0);
  const txCount = Number(chainStats.tx_count || 0) + Number(mempoolStats.tx_count || 0);
  const confirmedSats = Number(chainStats.funded_txo_sum || 0) - Number(chainStats.spent_txo_sum || 0);
  const mempoolSats = Number(mempoolStats.funded_txo_sum || 0) - Number(mempoolStats.spent_txo_sum || 0);
  return {
    address: cleanAddr,
    fundedTxoCount,
    spentTxoCount,
    txCount,
    confirmedSats,
    mempoolSats,
    totalSats: confirmedSats + mempoolSats,
    hasSpentOnChain: spentTxoCount > 0,
    endpoint,
  };
}

async function mapWithConcurrency(items, limit, workerFn) {
  const results = new Array(items.length);
  let cursor = 0;
  async function runWorker() {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await workerFn(items[idx], idx);
    }
  }
  const workers = Array.from({ length: Math.min(limit, Math.max(1, items.length)) }, runWorker);
  await Promise.all(workers);
  return results;
}

export async function fetchWalletEsploraSnapshot({
  network = 'testnet4',
  esploraUrl = '',
  addresses = [],
  fetchImpl,
  timeoutMs = 8000,
}) {
  const endpoints = buildEsploraEndpoints(network, esploraUrl);
  const opts = { fetchImpl, timeoutMs };
  const uniqueAddrs = Array.from(new Set((addresses || []).map((a) => String(a || '').trim()).filter(Boolean)));

  const [tipRes, fees] = await Promise.all([
    fetchTipHeight(endpoints, opts),
    fetchRecommendedFees(endpoints, opts),
  ]);

  const activeEndpoint = tipRes.endpoint || endpoints[0];
  const tipHeight = tipRes.height;
  const addrSet = new Set(uniqueAddrs);

  const perAddress = await mapWithConcurrency(uniqueAddrs, 4, async (addr) => {
    let clsType = 'UNKNOWN';
    let hrp = '';
    try {
      const cls = classifyBtcAddress(addr);
      clsType = cls.type;
      hrp = cls.hrp || '';
    } catch (_) {}

    const [overview, utxoRes] = await Promise.all([
      fetchAddressOverview(endpoints, addr, opts),
      fetchWithFailover(endpoints, `/address/${encodeURIComponent(addr)}/utxo`, opts),
    ]);

    const txs = overview.txCount > 0
      ? (await fetchWithFailover(endpoints, `/address/${encodeURIComponent(addr)}/txs`, opts).catch(() => ({ data: [] }))).data
      : [];

    return { addr, clsType, hrp, overview, rawUtxos: Array.isArray(utxoRes.data) ? utxoRes.data : [], rawTxs: Array.isArray(txs) ? txs : [] };
  });

  const utxos = [];
  const reusedAddresses = [];
  const auditedAddresses = [];
  const txMap = new Map();

  for (const item of perAddress) {
    if (item.overview.hasSpentOnChain) reusedAddresses.push(item.addr);
    auditedAddresses.push(item.overview);

    for (const u of item.rawUtxos) {
      const txid = String(u.txid || '').toLowerCase();
      const vout = Number(u.vout || 0);
      const blockHeight = u.status?.confirmed ? Number(u.status.block_height || 0) : null;
      const confirmations = blockHeight && tipHeight >= blockHeight ? tipHeight - blockHeight + 1 : 0;
      utxos.push({
        utxoId: `${txid}:${vout}`,
        txid,
        vout,
        address: item.addr,
        scriptType: item.clsType,
        hrp: item.hrp,
        valueSats: Number(u.value || 0),
        confirmations,
        blockHeight,
        confirmed: Boolean(u.status?.confirmed),
        spent: false,
        addressReused: item.overview.hasSpentOnChain,
        spentTxoCount: item.overview.spentTxoCount,
        backend: 'ESPLORA_HTTP',
        explorerUrl: getExplorerTxUrl(network, txid),
      });
    }

    for (const t of item.rawTxs) {
      if (!t || !t.txid || txMap.has(t.txid)) continue;
      let spentByWallet = 0;
      let receivedByWallet = 0;
      for (const vin of t.vin || []) {
        const prevAddr = vin?.prevout?.scriptpubkey_address;
        if (prevAddr && addrSet.has(prevAddr)) spentByWallet += Number(vin.prevout.value || 0);
      }
      for (const vout of t.vout || []) {
        const outAddr = vout?.scriptpubkey_address;
        if (outAddr && addrSet.has(outAddr)) receivedByWallet += Number(vout.value || 0);
      }
      const isOutgoing = spentByWallet > 0;
      const totalOutSats = isOutgoing
        ? Math.max(0, spentByWallet - receivedByWallet - Number(t.fee || 0))
        : receivedByWallet;
      const vbytes = Math.ceil(Number(t.weight || 0) / 4);
      txMap.set(t.txid, {
        txid: t.txid,
        direction: isOutgoing ? 'OUT' : 'IN',
        totalOutSats,
        feeSats: Number(t.fee || 0),
        vbytes: vbytes || null,
        confirmed: Boolean(t.status?.confirmed),
        blockHeight: t.status?.confirmed ? Number(t.status.block_height || 0) : null,
        timestampMs: t.status?.block_time ? Number(t.status.block_time) * 1000 : Date.now(),
        backend: 'ESPLORA_HTTP',
        explorerUrl: getExplorerTxUrl(network, t.txid),
      });
    }
  }

  const recentTxs = Array.from(txMap.values()).sort((a, b) => Number(b.timestampMs || 0) - Number(a.timestampMs || 0));

  return {
    online: true,
    mode: 'ESPLORA_HTTP',
    network,
    endpoint: activeEndpoint,
    blockHeight: tipHeight,
    fees,
    utxos,
    reusedAddresses,
    recentTxs,
    auditedAddresses,
  };
}

export async function broadcastRawTxEsplora({
  network = 'testnet4',
  esploraUrl = '',
  rawTxHex = '',
  fetchImpl,
  timeoutMs = 10000,
}) {
  const cleanHex = String(rawTxHex || '').trim();
  if (!/^[0-9a-fA-F]+$/.test(cleanHex)) {
    throw new Error('Raw transaction must be valid hex');
  }
  const endpoints = buildEsploraEndpoints(network, esploraUrl);
  const { data, endpoint } = await fetchWithFailover(endpoints, '/tx', {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain' },
    body: cleanHex,
    responseType: 'text',
    fetchImpl,
    timeoutMs,
  });
  const txid = String(data || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(txid)) {
    throw new Error(`Unexpected broadcast response from ${endpoint}: ${String(data).slice(0, 120)}`);
  }
  return {
    ok: true,
    txid,
    backend: 'ESPLORA_HTTP',
    endpoint,
    explorerUrl: getExplorerTxUrl(network, txid),
  };
}

export async function fetchSpotBtcUsd({ fetchImpl, timeoutMs = 4000 } = {}) {
  const fetchFn = fetchImpl || globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    return { btcUsd: null, mode: 'UNAVAILABLE', updatedAt: null };
  }
  const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ac ? setTimeout(() => ac.abort(), timeoutMs) : null;
  try {
    const res = await fetchFn('https://api.coinbase.com/v2/prices/BTC-USD/spot', {
      signal: ac ? ac.signal : undefined,
    });
    if (!res.ok) return { btcUsd: null, mode: 'UNAVAILABLE', updatedAt: null };
    const json = await res.json();
    const amount = Number(json?.data?.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
      return { btcUsd: null, mode: 'UNAVAILABLE', updatedAt: null };
    }
    return {
      btcUsd: amount,
      mode: 'COINBASE_SPOT',
      updatedAt: new Date().toISOString(),
    };
  } catch (_) {
    return { btcUsd: null, mode: 'UNAVAILABLE', updatedAt: null };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
