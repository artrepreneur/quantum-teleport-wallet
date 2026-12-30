// Shared controller powering both the Chrome/Brave MV3 service worker (`background.js`)
// and the in-browser floating plugin bridge (`embed_bridge.js`) without duplicated logic.

import { bytesToHex } from './crypto/sha256.js';
import { computePqTxDigest, slhSign } from './crypto/slh_dsa_128s.js';
import {
  assertP2mrSendSafe,
  buildBip361MigrationPlan,
  classifyBtcAddress,
  classifyUtxoQuantumExposure,
  enforceBip361SendPolicy,
} from './crypto/bip360_bip361.js';
import {
  buildAndSignBtcTransaction,
  buildUnsignedBtcPsbt,
  estimateSegwitTxVbytes,
  finalizeAndVerifySignedPsbt,
  inspectSegwitPsbt,
  parseRawTx,
  scriptPubKeyToAddress,
} from './crypto/btc_tx.js';
import { parseExtendedPubKey, parseHardenedShardBundle } from './crypto/btc_keys.js';
import {
  broadcastRawTxEsplora,
  buildEsploraEndpoints,
  defaultEsploraUrlForNetwork,
  fetchAddressOverview,
  fetchRawTxHexEsplora,
  fetchSpotBtcUsd,
  fetchWalletEsploraSnapshot,
  isLiveBitcoinNetwork,
} from './crypto/esplora_client.js';
import {
  fetchLiveBtcSwapQuote,
  isQuoteExpired,
} from './crypto/swap_router.js';
import {
  VAULT_MIN_PASSWORD_LEN,
  VAULT_PBKDF2_ITERATIONS,
  decryptVault,
  deriveHardenedWatchOnlyWalletState,
  deriveMasterSeed,
  deriveWalletStateFromMnemonic,
  deriveWatchOnlyWalletState,
  encryptVault,
  generateDefaultMnemonic,
  generateMnemonic12,
  generateMnemonic24,
  normalizeMnemonic,
  resolveVaultIterations,
  signPqMessageWithVault,
} from './crypto/vault.js';
import {
  decryptVaultWithPrf,
  encryptVaultWithPrf,
  publicPasskeyMeta,
} from './crypto/passkey_vault.js';
import {
  AI_CREDIT_PROVIDERS,
  AI_FUNDING_RAILS,
  AI_PLAYGROUND_MODELS,
  buildAiToolSnippets,
  checkPpqTopupStatus,
  createCrossChainAiFundingQuote,
  createPpqBtcTopupInvoice,
  createPpqInstantAccount,
  createPpqLightningTopupInvoice,
  createPpqScopedKey,
  decryptAiVault,
  encryptAiVault,
  fetchAiCreditBalance,
  fetchAiModelCatalog,
  maskApiKey,
  normalizeAiKeyEntry,
  queryAiChatCompletion,
} from './crypto/ai_credits.js';

export const STORAGE_KEY_VAULT = 'qt_wallet_vault_v1';
export const LEGACY_STORAGE_KEY_VAULT = 'lss_pq_wallet_vault_v1';
export const STORAGE_KEY_PASSKEY_VAULT = 'qt_wallet_vault_passkey_v1';
export const STORAGE_KEY_AI_VAULT = 'qt_wallet_ai_vault_v1';
export const STORAGE_KEY_SETTINGS = 'qt_wallet_settings_v1';
export const LEGACY_STORAGE_KEY_SETTINGS = 'lss_pq_wallet_settings_v1';
export const STORAGE_KEY_SESSION = 'qt_wallet_session_unlocked_v1';
export const LEGACY_STORAGE_KEY_SESSION = 'lss_pq_wallet_session_unlocked_v1';
export const STORAGE_KEY_LAST_ACTIVE = 'qt_wallet_last_active_v1';
export const STORAGE_KEY_LOCAL_TXS = 'qt_wallet_local_txs_v1';
export const PQ_CHAIN_ID = 7777;
export const MAX_UI_FEE_RATE_SAT_VB = 500;
export const MAX_DAPP_FEE_RATE_SAT_VB = 200;

export function createWalletController({
  defaultRpcUrl = 'http://127.0.0.1:3848',
  storage,
  requestApproval,
  onStateChanged = () => {},
  embeddedFlag = false,
  fetchImpl = null,
  nowFn = () => Date.now(),
}) {
  let unlockedWallet = null;
  let sessionGeneration = 0;
  const activeFetch = (...args) => {
    const fn = fetchImpl || globalThis.fetch;
    if (typeof fn !== 'function') throw new Error('Fetch API unavailable');
    return fn(...args);
  };

  async function readWithMigration(getFn, setFn, key, legacyKey) {
    const current = await getFn(key);
    if (current !== undefined && current !== null) return current;
    if (!legacyKey) return undefined;
    const legacy = await getFn(legacyKey);
    if (legacy !== undefined && legacy !== null) {
      await setFn(key, legacy);
      return legacy;
    }
    return undefined;
  }

  async function getVaultBlob() {
    return readWithMigration(storage.getLocal, storage.setLocal, STORAGE_KEY_VAULT, LEGACY_STORAGE_KEY_VAULT);
  }

  async function getSettings() {
    const res = await readWithMigration(
      storage.getLocal,
      storage.setLocal,
      STORAGE_KEY_SETTINGS,
      LEGACY_STORAGE_KEY_SETTINGS
    );
    const resolvedRpc = typeof defaultRpcUrl === 'function' ? defaultRpcUrl() : defaultRpcUrl;
    const isLocalRpc = /^https?:\/\/(127\.0\.0\.1|localhost)(:|\/|$)/i.test(String(resolvedRpc || ''));
    const merged = Object.assign(
      {
        rpcUrl: resolvedRpc,
        network: isLocalRpc ? 'bip360-simnet' : 'mainnet',
        bip361Phase: 'PHASE_A',
        bip360MainnetActive: false,
        connectedOrigins: {},
        btcIndex: 0,
        changeIndex: 0,
        btcBackendMode: isLocalRpc ? 'SIMNET_LOCAL' : 'ESPLORA_HTTP',
        esploraUrl: isLocalRpc ? 'https://mempool.space/testnet4/api' : 'https://mempool.space/api',
        autoLockMinutes: 15,
        developerMode: false,
        seedBackedUp: false,
        bunkerSpendLocked: true,
        watchAddresses: [],
      },
      res || {}
    );
    const netLow = String(merged.network || '').toLowerCase();
    // Auto-migrate legacy local simnet defaults on production Chrome Web Store builds
    // so upgrading users are never trapped on an unreachable local simnet.
    if (!isLocalRpc && netLow === 'bip360-simnet' && merged.btcBackendMode === 'SIMNET_LOCAL') {
      merged.network = 'mainnet';
      merged.btcBackendMode = 'ESPLORA_HTTP';
      if (!merged.esploraUrl || /testnet4/i.test(String(merged.esploraUrl))) {
        merged.esploraUrl = 'https://mempool.space/api';
      }
      if (/^https?:\/\/(127\.0\.0\.1|localhost)/i.test(String(merged.rpcUrl || ''))) {
        merged.rpcUrl = resolvedRpc;
      }
      await storage.setLocal(STORAGE_KEY_SETTINGS, merged);
    }
    const finalNetLow = String(merged.network || '').toLowerCase();
    if (finalNetLow === 'mainnet' || finalNetLow === 'bitcoin' || finalNetLow === 'bc') {
      merged.bip360MainnetActive = false;
    }
    return merged;
  }

  async function saveSettings(next) {
    await storage.setLocal(STORAGE_KEY_SETTINGS, next);
    return next;
  }

  function rederiveActiveWallet(wallet, network, btcIndex, changeIndex) {
    if (wallet && wallet.watchOnly) {
      if (wallet.watchMode === 'HARDENED_SHARDS' && wallet.hardenedBundle) {
        return deriveHardenedWatchOnlyWalletState({
          bundle: wallet.hardenedBundle,
          network,
          btcIndex,
          changeIndex,
          preferBunkerChange: wallet.preferBunkerChange !== false,
        });
      }
      return deriveWatchOnlyWalletState({
        extPub: wallet.extPub,
        masterFingerprintHex: wallet.masterFingerprintHex,
        pqAddress: wallet.pqAddress,
        pqPkHex: wallet.pqPkHex,
        network,
        btcIndex,
        changeIndex,
        preferBunkerChange: wallet.preferBunkerChange !== false,
      });
    }
    return deriveWalletStateFromMnemonic(wallet.mnemonic, network, btcIndex, changeIndex);
  }

  function assertNotWatchOnly(wallet, actionLabel = 'This action') {
    if (wallet && wallet.watchOnly) {
      throw new Error(
        `ERR_WATCH_ONLY_COLD_VAULT: ${actionLabel} requires private keys, which are never stored in Watch-Only Cold Vault mode. Export an unsigned BIP-174 PSBT and sign it on your offline air-gapped signer.`
      );
    }
  }

  async function loadDecryptedAiEntries(wallet) {
    if (!wallet || !wallet.mnemonic) throw new Error('Wallet locked');
    const encBlob = await storage.getLocal(STORAGE_KEY_AI_VAULT);
    if (!encBlob) return [];
    const masterSeed = deriveMasterSeed(wallet.mnemonic);
    return decryptAiVault(encBlob, masterSeed);
  }

  async function saveEncryptedAiEntries(wallet, entries) {
    if (!wallet || !wallet.mnemonic) throw new Error('Wallet locked');
    if (entries.length > 30) {
      throw new Error('Maximum of 30 stored AI gateway keys reached');
    }
    const masterSeed = deriveMasterSeed(wallet.mnemonic);
    const encBlob = await encryptAiVault(entries, masterSeed);
    await storage.setLocal(STORAGE_KEY_AI_VAULT, encBlob);
  }

  function maskAiEntry(entry) {
    const snippets = buildAiToolSnippets(entry);
    return {
      id: entry.id,
      provider: entry.provider,
      providerName: entry.providerName || AI_CREDIT_PROVIDERS[entry.provider]?.name || entry.provider,
      label: entry.label,
      maskedKey: maskApiKey(entry.apiKey),
      hasCreditId: Boolean(entry.creditId),
      openaiBaseUrl: entry.openaiBaseUrl || '',
      anthropicBaseUrl: entry.anthropicBaseUrl || '',
      geminiBaseUrl: entry.geminiBaseUrl || '',
      updatedAt: entry.updatedAt || '',
      supportsOpenAi: Boolean(snippets.openaiEnv),
      supportsQuery: Boolean(snippets.openaiEnv),
      supportsClaudeCode: Boolean(snippets.claudeCodeEnv),
      supportsAntigravityCli: Boolean(snippets.antigravityCliEnv),
      antigravityNote: snippets.antigravityNote,
    };
  }

  async function touchActivity() {
    await storage.setSession(STORAGE_KEY_LAST_ACTIVE, Number(nowFn()));
  }

  async function ensureSessionLoaded() {
    if (!unlockedWallet) {
      const res = await readWithMigration(
        storage.getSession,
        storage.setSession,
        STORAGE_KEY_SESSION,
        LEGACY_STORAGE_KEY_SESSION
      );
      if (res && (res.pqAddress || res.watchOnly)) {
        unlockedWallet = res;
      }
    }
    if (!unlockedWallet) {
      const vaultBlob = await getVaultBlob();
      if (vaultBlob && vaultBlob.mode === 'WATCH_ONLY_HARDENED' && vaultBlob.hardenedBundle) {
        const settings = await getSettings();
        const btcIdx = Math.max(Number(vaultBlob.btcIndex || 0), Number(settings.btcIndex || 0));
        const chgIdx = Math.max(Number(vaultBlob.changeIndex || 0), Number(settings.changeIndex || 0));
        unlockedWallet = deriveHardenedWatchOnlyWalletState({
          bundle: vaultBlob.hardenedBundle,
          network: settings.network,
          btcIndex: btcIdx,
          changeIndex: chgIdx,
          preferBunkerChange: vaultBlob.preferBunkerChange !== false,
        });
        await storage.setSession(STORAGE_KEY_SESSION, unlockedWallet);
      } else if (vaultBlob && vaultBlob.mode === 'WATCH_ONLY' && vaultBlob.extPub) {
        const settings = await getSettings();
        const btcIdx = Math.max(Number(vaultBlob.btcIndex || 0), Number(settings.btcIndex || 0));
        const chgIdx = Math.max(Number(vaultBlob.changeIndex || 0), Number(settings.changeIndex || 0));
        unlockedWallet = deriveWatchOnlyWalletState({
          extPub: vaultBlob.extPub,
          masterFingerprintHex: vaultBlob.masterFingerprintHex || '',
          pqAddress: vaultBlob.pqAddress || '',
          pqPkHex: vaultBlob.pqPkHex || '',
          network: settings.network,
          btcIndex: btcIdx,
          changeIndex: chgIdx,
          preferBunkerChange: vaultBlob.preferBunkerChange !== false,
        });
        await storage.setSession(STORAGE_KEY_SESSION, unlockedWallet);
      }
    }
    if (!unlockedWallet) return null;

    if (unlockedWallet.watchOnly) {
      return unlockedWallet;
    }

    const settings = await getSettings();
    const timeoutMin = Number(settings.autoLockMinutes ?? 15);
    if (timeoutMin > 0) {
      const lastActive = await storage.getSession(STORAGE_KEY_LAST_ACTIVE);
      if (lastActive !== undefined && lastActive !== null) {
        const elapsedMs = Number(nowFn()) - Number(lastActive);
        if (elapsedMs > timeoutMin * 60 * 1000) {
          sessionGeneration += 1;
          unlockedWallet = null;
          await storage.setSession(STORAGE_KEY_SESSION, null);
          await storage.setSession(LEGACY_STORAGE_KEY_SESSION, null);
          await storage.setSession(STORAGE_KEY_LAST_ACTIVE, null);
          return null;
        }
      } else {
        await touchActivity();
      }
    }
    return unlockedWallet;
  }

  async function setSessionWallet(wallet, opts = {}) {
    if (!wallet || opts.bumpGeneration !== false) {
      sessionGeneration += 1;
    }
    unlockedWallet = wallet;
    await storage.setSession(STORAGE_KEY_SESSION, wallet);
    if (!wallet) {
      await storage.setSession(LEGACY_STORAGE_KEY_SESSION, null);
      await storage.setSession(STORAGE_KEY_LAST_ACTIVE, null);
    } else {
      await touchActivity();
    }
  }

  async function setSessionWalletIfCurrent(wallet, expectedGen) {
    if (expectedGen !== sessionGeneration || !unlockedWallet) {
      return false;
    }
    await setSessionWallet(wallet, { bumpGeneration: false });
    return true;
  }

  function dappAccountView(wallet, settings) {
    if (!wallet) return null;
    // Strict minimal view for external websites: omits extPub (watch-only zpub), raw public keys,
    // full HD derivation list, and P2MR script-tree leaves.
    return {
      watchOnly: Boolean(wallet.watchOnly),
      watchMode: wallet.watchMode || (wallet.watchOnly ? 'XPUB' : 'HOT'),
      pqAddress: wallet.pqAddress || '',
      btcSegwitAddress: wallet.btcP2wpkhAddress,
      btcP2wshAddress: wallet.btcP2wshAddress,
      btcP2mrAddress: wallet.p2mrAddress,
      network: settings.network,
      bip361Phase: settings.bip361Phase,
      bip360MainnetActive: settings.bip360MainnetActive,
      standard: 'NIST-FIPS-205-SLH-DSA-SHA2-128s',
      embeddedPlugin: embeddedFlag,
    };
  }

  function inspectAndValidateRawTxOutputs(rawTxHex, settings) {
    const cleanHex = String(rawTxHex || '').trim().replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]+$/.test(cleanHex) || cleanHex.length < 20 || cleanHex.length % 2 !== 0) {
      throw new Error('ERR_INVALID_RAW_TX: Invalid raw Bitcoin transaction hex');
    }
    const parsed = parseRawTx(cleanHex);
    const decodedOutputs = [];
    let totalOutputSats = 0;
    for (let i = 0; i < parsed.outputs.length; i++) {
      const out = parsed.outputs[i];
      const spk = out.scriptPubKey;
      const isOpReturn = spk.length > 0 && spk[0] === 0x6a;
      const address = isOpReturn ? 'OP_RETURN' : scriptPubKeyToAddress(spk, settings.network);
      if (!isOpReturn) {
        if (!address || address.startsWith('UNKNOWN_SCRIPT')) {
          throw new Error(`ERR_UNSUPPORTED_OUTPUT_SCRIPT: Raw tx output[${i}] uses unrecognized scriptPubKey`);
        }
        enforceBip361SendPolicy(address, {
          phase: settings.bip361Phase,
          network: settings.network,
          bip360MainnetActive: settings.bip360MainnetActive,
        });
      }
      totalOutputSats += Number(out.valueSats || 0);
      decodedOutputs.push({
        index: i,
        address,
        valueSats: Number(out.valueSats || 0),
        isOpReturn,
      });
    }
    return {
      txid: parsed.txidHex,
      inputCount: parsed.inputs.length,
      outputs: decodedOutputs,
      totalOutputSats,
    };
  }

  async function hasVaultStored() {
    const res = await getVaultBlob();
    return Boolean(res);
  }

  function publicAccountView(wallet, settings) {
    if (!wallet) return null;
    return {
      watchOnly: Boolean(wallet.watchOnly),
      watchMode: wallet.watchMode || (wallet.watchOnly ? 'XPUB' : 'HOT'),
      shardReceiveCount: Number(wallet.shardReceiveCount || 0),
      shardChangeCount: Number(wallet.shardChangeCount || 0),
      extPub: wallet.extPub || '',
      extPubFormat: wallet.extPubFormat || '',
      masterFingerprintHex: wallet.masterFingerprintHex || '',
      preferBunkerChange: wallet.preferBunkerChange !== false,
      pqAddress: wallet.pqAddress || '',
      pqPubKeyHex: wallet.pqPkHex || '',
      seedWordCount: Number(wallet.seedWordCount || 0),
      seedEntropyBits: Number(wallet.seedEntropyBits || 0),
      pqShrincsProfile: wallet.pqShrincsProfile || null,
      btcPath: wallet.btcPath,
      btcIndex: wallet.btcIndex ?? settings.btcIndex ?? 0,
      changeIndex: wallet.changeIndex ?? settings.changeIndex ?? 0,
      btcSegwitAddress: wallet.btcP2wpkhAddress,
      btcP2wshAddress: wallet.btcP2wshAddress,
      btcChangeAddress: wallet.btcChangeAddress,
      btcChangeP2wshAddress: wallet.btcChangeP2wshAddress || '',
      btcChangePath: wallet.btcChangePath,
      btcPubCompressedHex: wallet.btcPubCompressedHex,
      hdReceiveAddresses: (wallet.btcHdKeys || []).map((k) => ({
        path: k.path,
        change: k.change,
        index: k.index,
        p2wpkhAddress: k.p2wpkhAddress,
        p2wshAddress: k.p2wshAddress,
      })),
      btcP2mrAddress: wallet.p2mrAddress,
      p2mrMerkleRootHex: wallet.p2mrMerkleRootHex,
      p2mrScriptPubKeyHex: wallet.p2mrScriptPubKeyHex,
      p2mrLeaves: wallet.p2mrLeaves,
      network: settings.network,
      bip361Phase: settings.bip361Phase,
      bip360MainnetActive: settings.bip360MainnetActive,
      btcBackendMode: settings.btcBackendMode || 'SIMNET_LOCAL',
      standard: 'NIST-FIPS-205-SLH-DSA-SHA2-128s',
      embeddedPlugin: embeddedFlag,
    };
  }

  async function fetchJson(url, opts = {}) {
    const res = await activeFetch(url, {
      method: opts.method || 'GET',
      headers: Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {}),
      body: opts.body ? JSON.stringify(opts.body) : undefined,
      signal: opts.signal,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status} from ${url}`);
    }
    return data;
  }

  async function appendLocalTxRecord(network, record) {
    const map = (await storage.getLocal(STORAGE_KEY_LOCAL_TXS)) || {};
    const list = Array.isArray(map[network]) ? map[network] : [];
    const deduped = [record, ...list.filter((t) => t.txid !== record.txid)].slice(0, 20);
    map[network] = deduped;
    await storage.setLocal(STORAGE_KEY_LOCAL_TXS, map);
  }

  async function getLocalTxRecords(network) {
    const map = (await storage.getLocal(STORAGE_KEY_LOCAL_TXS)) || {};
    return Array.isArray(map[network]) ? map[network] : [];
  }

  let cachedChainSnapshot = null;
  let cachedChainSnapshotKey = '';
  let cachedChainSnapshotAt = 0;
  let inFlightChainSync = null;
  let inFlightChainSyncKey = '';

  function snapshotCacheKey(settings, wallet) {
    if (!wallet) return '';
    return `${settings?.network || ''}:${settings?.btcBackendMode || ''}:${wallet.btcP2wpkhAddress || ''}:${wallet.btcP2wshAddress || ''}:${wallet.btcIndex || 0}:${wallet.changeIndex || 0}`;
  }

  function invalidateSnapshotCache() {
    cachedChainSnapshot = null;
    cachedChainSnapshotKey = '';
    cachedChainSnapshotAt = 0;
  }

  function getWalletBtcAddressSet(wallet, opts = {}) {
    const addrs = new Set();
    if (!wallet) return addrs;
    const activeOnly = Boolean(opts.activeOnly);
    const excludeP2mr = Boolean(opts.excludeP2mr);
    addrs.add(wallet.btcP2wpkhAddress);
    if (wallet.btcP2wshAddress) addrs.add(wallet.btcP2wshAddress);
    if (wallet.btcChangeAddress) addrs.add(wallet.btcChangeAddress);
    if (wallet.btcChangeP2wshAddress) addrs.add(wallet.btcChangeP2wshAddress);
    if (!excludeP2mr && wallet.p2mrAddress) addrs.add(wallet.p2mrAddress);

    const curRecv = Number(wallet.btcIndex || 0);
    const curChg = Number(wallet.changeIndex || 0);
    const maxRecvWpkhIdx = activeOnly ? curRecv + 2 : Number.POSITIVE_INFINITY;
    const maxChgWpkhIdx = activeOnly ? curChg + 1 : Number.POSITIVE_INFINITY;
    const maxBunkerP2wshIdx = activeOnly ? curRecv + 2 : Number.POSITIVE_INFINITY;
    const maxChgP2wshIdx = activeOnly ? curChg + 1 : Number.POSITIVE_INFINITY;

    for (const k of wallet.btcHdKeys || []) {
      const idx = Number(k.index || 0);
      if (k.change === 0) {
        if (idx <= maxRecvWpkhIdx && k.p2wpkhAddress) addrs.add(k.p2wpkhAddress);
        if (idx <= maxBunkerP2wshIdx && k.p2wshAddress) addrs.add(k.p2wshAddress);
      } else if (k.change === 1) {
        if (idx <= maxChgWpkhIdx && k.p2wpkhAddress) addrs.add(k.p2wpkhAddress);
        if (idx <= maxChgP2wshIdx && k.p2wshAddress) addrs.add(k.p2wshAddress);
      }
    }
    return addrs;
  }

  function getSignableBtcAddressSet(wallet) {
    const addrs = new Set();
    for (const k of wallet?.btcHdKeys || []) {
      addrs.add(k.p2wpkhAddress);
      addrs.add(k.p2wshAddress);
    }
    return addrs;
  }

  function getBunkerP2wshAddressSet(wallet) {
    const addrs = new Set();
    if (wallet?.btcP2wshAddress) addrs.add(wallet.btcP2wshAddress);
    for (const k of wallet?.btcHdKeys || []) {
      if (k.p2wshAddress) addrs.add(k.p2wshAddress);
    }
    return addrs;
  }

  async function auditSingleExternalAddress(rawAddr, settings, useEsplora = true) {
    const addr = String(rawAddr || '').trim();
    if (!addr) throw new Error('Bitcoin address is required to audit');
    const cls = classifyBtcAddress(addr);
    let targetNet = settings.network;
    if (cls.hrp === 'bc') targetNet = 'mainnet';
    else if (cls.hrp === 'tb' && !isLiveBitcoinNetwork(settings.network)) targetNet = 'testnet4';

    let overview = null;
    if ((settings.btcBackendMode === 'ESPLORA_HTTP' || isLiveBitcoinNetwork(targetNet)) && useEsplora) {
      try {
        const endpoints = buildEsploraEndpoints(targetNet, targetNet === settings.network ? settings.esploraUrl : '');
        overview = await fetchAddressOverview(endpoints, addr, { fetchImpl: activeFetch });
      } catch (_) {}
    }
    const audit = classifyUtxoQuantumExposure(
      { address: addr, scriptType: cls.type, hrp: cls.hrp, addressReused: Boolean(overview?.hasSpentOnChain) },
      {}
    );
    return {
      address: addr,
      network: targetNet,
      classification: cls,
      audit,
      overview,
      liveOnChainChecked: Boolean(overview),
    };
  }

  function auditUtxoList(utxos, signableSet, externalReused = []) {
    const unspent = (utxos || []).filter((u) => !u.spent);
    const addrCounts = new Map();
    for (const u of utxos || []) {
      addrCounts.set(u.address, (addrCounts.get(u.address) || 0) + 1);
    }
    const reusedSet = new Set(externalReused || []);
    for (const [addr, count] of addrCounts.entries()) {
      if (count > 1) reusedSet.add(addr);
    }
    for (const u of utxos || []) {
      if (u.addressReused && u.address) reusedSet.add(u.address);
    }
    const reused = Array.from(reusedSet);
    return unspent.map((u) => ({
      ...u,
      signable: signableSet ? signableSet.has(u.address) : false,
      audit: classifyUtxoQuantumExposure(u, { reusedAddresses: reused }),
    }));
  }

  async function fetchOptionalPqOverlay(base, wallet) {
    if (!base || !/^https?:\/\//i.test(base) || !wallet || !wallet.pqAddress) return null;
    const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ac ? setTimeout(() => ac.abort(), 1500) : null;
    try {
      const [chainResp, acctResp] = await Promise.all([
        fetchJson(`${base}/api/pq-chain/state`, { signal: ac ? ac.signal : undefined }),
        fetchJson(`${base}/api/pq-chain/account/${encodeURIComponent(wallet.pqAddress)}`, {
          signal: ac ? ac.signal : undefined,
        }),
      ]);
      return {
        chainState: chainResp.pqChain || chainResp,
        account: acctResp.account,
        btcUtxos: acctResp.btcUtxos || [],
        recentTxs: acctResp.recentTxs || [],
      };
    } catch (_) {
      return null;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async function fetchChainSnapshot(settings, wallet, opts = {}) {
    if (!wallet) return { online: false };
    const genAtStart = sessionGeneration;
    const base = String(settings.rpcUrl || '').replace(/\/$/, '');
    const signableSet = getSignableBtcAddressSet(wallet);
    const useDirectEsplora =
      settings.btcBackendMode === 'ESPLORA_HTTP' ||
      (isLiveBitcoinNetwork(settings.network) && settings.btcBackendMode !== 'BITCOIN_CORE_RPC');
    const activeOnly = opts.deepScan === true ? false : Boolean(opts.activeOnly);

    if (useDirectEsplora) {
      try {
        const scanAddrs = Array.from(
          getWalletBtcAddressSet(wallet, { activeOnly, excludeP2mr: !settings.bip360MainnetActive })
        );
        const workPromise = Promise.all([
          fetchWalletEsploraSnapshot({
            network: settings.network,
            esploraUrl: settings.esploraUrl,
            addresses: scanAddrs,
            fetchImpl: activeFetch,
          }),
          fetchSpotBtcUsd({ fetchImpl: activeFetch }),
          fetchOptionalPqOverlay(base, wallet),
          getLocalTxRecords(settings.network),
        ]);
        const timeoutMs = Number(opts.overallTimeoutMs || 12000);
        let timer = null;
        const [esploraSnap, spotRates, pqOverlay, localTxs] = await Promise.race([
          workPromise,
          new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error('Bitcoin network sync timed out — click Refresh to retry')), timeoutMs);
          }),
        ]).finally(() => {
          if (timer) clearTimeout(timer);
        });

        const l1Audited = auditUtxoList(esploraSnap.utxos || [], signableSet, esploraSnap.reusedAddresses || []);
        const pqAudited = pqOverlay ? auditUtxoList(pqOverlay.btcUtxos || [], signableSet) : [];

        // Auto-discover higher active HD gap indices from Esplora history (e.g., on phrase import or stale index)
        if (Array.isArray(esploraSnap.auditedAddresses) && esploraSnap.auditedAddresses.length > 0) {
          const usedSet = new Set(
            esploraSnap.auditedAddresses.filter((a) => Number(a.txCount || 0) > 0).map((a) => a.address)
          );
          let nextRecv = Number(settings.btcIndex || 0);
          let nextChg = Number(settings.changeIndex || 0);
          for (const k of wallet.btcHdKeys || []) {
            if (usedSet.has(k.p2wpkhAddress) || usedSet.has(k.p2wshAddress)) {
              if (k.change === 0 && Number(k.index) > nextRecv) nextRecv = Number(k.index);
              if (k.change === 1 && Number(k.index) > nextChg) nextChg = Number(k.index);
            }
          }
          if (nextRecv > Number(settings.btcIndex || 0) || nextChg > Number(settings.changeIndex || 0)) {
            if (genAtStart === sessionGeneration && unlockedWallet) {
              settings.btcIndex = nextRecv;
              settings.changeIndex = nextChg;
              await saveSettings(settings);
              const bumped = rederiveActiveWallet(wallet, settings.network, nextRecv, nextChg);
              await setSessionWalletIfCurrent(bumped, genAtStart);
            }
          }
        }

        const bunkerSet = getBunkerP2wshAddressSet(wallet);
        let spendableSegwitSats = 0;
        let bunkerP2wshSats = 0;
        let p2mrSats = 0;
        let exposedP2trSats = 0;
        let legacyExposedSats = 0;
        for (const u of l1Audited) {
          const val = Number(u.valueSats || 0);
          if (u.signable && (u.scriptType === 'P2WSH' || bunkerSet.has(u.address))) {
            bunkerP2wshSats += val;
            spendableSegwitSats += val;
          } else if (u.signable) {
            spendableSegwitSats += val;
          } else if (u.scriptType === 'P2MR') {
            p2mrSats += val;
          } else if (u.scriptType === 'P2TR') {
            exposedP2trSats += val;
          } else {
            legacyExposedSats += val;
          }
        }

        const mergedTxMap = new Map();
        for (const t of esploraSnap.recentTxs || []) {
          if (t && t.txid) mergedTxMap.set(t.txid, t);
        }
        for (const lt of localTxs) {
          if (lt && lt.txid && !mergedTxMap.has(lt.txid)) mergedTxMap.set(lt.txid, lt);
        }
        const recentL1Txs = Array.from(mergedTxMap.values())
          .sort((a, b) => Number(a.timestampMs || 0) - Number(b.timestampMs || 0));

        return {
          online: true,
          btcL1Online: true,
          pqChainOnline: Boolean(pqOverlay),
          chainState: pqOverlay ? pqOverlay.chainState : { height: 0, mode: 'STANDALONE_L1_ONLY' },
          account: pqOverlay ? pqOverlay.account : { balances: { pqBTC: 0, tAAPL: 0, tNVDA: 0 }, nonce: 0 },
          btcUtxos: pqAudited,
          btcL1Utxos: l1Audited,
          auditedAddresses: esploraSnap.auditedAddresses || [],
          btcBalance: {
            spendableSegwitSats,
            bunkerP2wshSats,
            p2mrSats,
            exposedP2trSats,
            totalSats: spendableSegwitSats + p2mrSats + exposedP2trSats + legacyExposedSats,
          },
          bunkerSpendLocked: settings.bunkerSpendLocked !== false,
          btcFees: esploraSnap.fees,
          btcL1Status: {
            mode: 'ESPLORA_HTTP',
            network: settings.network,
            endpoint: esploraSnap.endpoint,
            blockHeight: esploraSnap.blockHeight,
            recentTxs: recentL1Txs,
          },
          oracleRates: spotRates,
          recentTxs: pqOverlay ? pqOverlay.recentTxs || [] : [],
        };
      } catch (err) {
        return { online: false, btcL1Online: false, pqChainOnline: false, error: err.message };
      }
    }

    try {
      const addrQuery = encodeURIComponent(Array.from(getWalletBtcAddressSet(wallet)).join(','));
      const [chainResp, acctResp, l1UtxoResp, l1FeesResp, l1StatusResp, oracleResp] = await Promise.all([
        fetchJson(`${base}/api/pq-chain/state`),
        fetchJson(`${base}/api/pq-chain/account/${encodeURIComponent(wallet.pqAddress)}`),
        fetchJson(`${base}/api/btc-l1/utxos?addresses=${addrQuery}`).catch(() => ({ utxos: [] })),
        fetchJson(`${base}/api/btc-l1/fees`).catch(() => ({ slowSatVb: 2, normalSatVb: 5, fastSatVb: 12 })),
        fetchJson(`${base}/api/btc-l1/status`).catch(() => ({ btcL1: { mode: 'SIMNET_LOCAL' } })),
        fetchJson(`${base}/api/pq-chain/oracle/rates`).catch(() => ({ rates: { btcUsd: 95000, mode: 'FALLBACK_SIMNET' } })),
      ]);

      const pqAudited = auditUtxoList(acctResp.btcUtxos || [], signableSet);
      const l1Audited = auditUtxoList(l1UtxoResp.utxos || [], signableSet);

      const bunkerSet = getBunkerP2wshAddressSet(wallet);
      let spendableSegwitSats = 0;
      let bunkerP2wshSats = 0;
      let p2mrSats = 0;
      let exposedP2trSats = 0;
      for (const u of l1Audited) {
        const val = Number(u.valueSats || 0);
        if (u.signable && (u.scriptType === 'P2WSH' || bunkerSet.has(u.address))) {
          bunkerP2wshSats += val;
          spendableSegwitSats += val;
        } else if (u.signable) {
          spendableSegwitSats += val;
        } else if (u.scriptType === 'P2MR') {
          p2mrSats += val;
        } else if (u.scriptType === 'P2TR') {
          exposedP2trSats += val;
        }
      }

      return {
        online: true,
        btcL1Online: true,
        pqChainOnline: true,
        chainState: chainResp.pqChain || chainResp,
        account: acctResp.account,
        btcUtxos: pqAudited,
        btcL1Utxos: l1Audited,
        btcBalance: {
          spendableSegwitSats,
          bunkerP2wshSats,
          p2mrSats,
          exposedP2trSats,
          totalSats: spendableSegwitSats + p2mrSats + exposedP2trSats,
        },
        bunkerSpendLocked: settings.bunkerSpendLocked !== false,
        btcFees: l1FeesResp,
        btcL1Status: l1StatusResp.btcL1 || l1StatusResp,
        oracleRates: oracleResp.rates || oracleResp,
        recentTxs: acctResp.recentTxs || [],
      };
    } catch (err) {
      return { online: false, btcL1Online: false, pqChainOnline: false, error: err.message };
    }
  }

  function signPqTxLocally(wallet, txDraft) {
    const tx = {
      chainId: Number(txDraft.chainId || PQ_CHAIN_ID),
      txType: String(txDraft.txType || 'PQ_TRANSFER'),
      fromAddress: wallet.pqAddress,
      fromPkHex: wallet.pqPkHex,
      nonce: Number(txDraft.nonce),
      assetSymbol: String(txDraft.assetSymbol || 'pqBTC'),
      amountUnits: Number(txDraft.amountUnits),
      toAddress: String(txDraft.toAddress || ''),
      destChain: String(txDraft.destChain || ''),
      destAddress: String(txDraft.destAddress || ''),
      memo: String(txDraft.memo || ''),
      timestampSecs: Number(txDraft.timestampSecs || Math.floor(Date.now() / 1000)),
      slhSigHex: '',
    };
    const digest = computePqTxDigest(tx);
    const sig = slhSign(wallet.pqSkHex, digest);
    tx.slhSigHex = '0x' + bytesToHex(sig);
    return { tx, txDigestHex: '0x' + bytesToHex(digest) };
  }

  async function buildBtcTxFromWallet(wallet, settings, params = {}) {
    const snap = await fetchChainSnapshot(settings, wallet);
    const bunkerSet = getBunkerP2wshAddressSet(wallet);
    const rawUtxos = [...(snap.btcL1Utxos || [])];
    const allowBunker = params.isDappRequest === true ? false : params.allowBunkerSpend === true;
    const bunkerLocked = settings.bunkerSpendLocked !== false && !allowBunker;
    const candidateUtxos = bunkerLocked
      ? rawUtxos.filter((u) => u.scriptType !== 'P2WSH' && !bunkerSet.has(u.address))
      : rawUtxos;
    if (bunkerLocked && rawUtxos.length > 0 && candidateUtxos.length === 0) {
      throw new Error(
        'Available BTC UTXOs are spend-locked inside your Quantum Bunker (P2WSH). Unlock Bunker Spend in Shield before spending.'
      );
    }
    const feeRateSatVb = Number(params.feeRateSatVb ?? snap.btcFees?.normalSatVb ?? 5);
    const maxFeeCap = params.isDappRequest === true ? MAX_DAPP_FEE_RATE_SAT_VB : MAX_UI_FEE_RATE_SAT_VB;
    if (!Number.isFinite(feeRateSatVb) || feeRateSatVb < 1 || feeRateSatVb > maxFeeCap) {
      throw new Error(
        `ERR_FEE_RATE_EXCEEDS_CAP: Fee rate ${feeRateSatVb} sat/vB must be between 1 and ${maxFeeCap} sat/vB`
      );
    }
    const changeKey = (wallet.btcHdKeys || []).find(
      (k) => k.p2wpkhAddress === wallet.btcChangeAddress || k.p2wshAddress === wallet.btcChangeAddress
    ) || null;
    const changeKeys = (wallet.btcHdKeys || [])
      .filter((k) => k.change === 1 && Number(k.index || 0) >= Number(wallet.changeIndex || 0))
      .sort((a, b) => Number(a.index || 0) - Number(b.index || 0));
    const changeSplitCount = Math.max(1, Math.min(5, Math.floor(Number(params.changeSplitCount || 1))));
    // Cold Vault routes split change to 256-bit P2WSH shards; Hot Wallet keeps split change spendable
    // (fresh P2WPKH shards when Bunker Spend Lock is active, or fresh P2WSH shards when unlocked).
    const useP2wshSplitChange = wallet.watchOnly
      ? wallet.preferBunkerChange !== false
      : settings.bunkerSpendLocked === false;
    if (params.unsignedOnly === true || wallet.watchOnly) {
      const baseOpts = {
        utxos: candidateUtxos,
        toAddress: String(params.toAddress || '').trim(),
        amountSats: Number(params.amountSats),
        feeRateSatVb,
        changeAddress: wallet.btcChangeAddress,
        changeKey,
        changeKeys,
        changeSplitCount,
        preferBunkerChange: useP2wshSplitChange,
        keys: wallet.btcHdKeys,
        selectedUtxoIds: Array.isArray(params.selectedUtxoIds) ? params.selectedUtxoIds : null,
        network: settings.network,
        bip361Phase: settings.bip361Phase,
        bip360MainnetActive: settings.bip360MainnetActive,
        opReturnMemo: params.opReturnMemo || '',
        masterFingerprintHex: wallet.masterFingerprintHex || '',
      };
      // Dry-run coin selection first so we ONLY fetch previous transactions for the exact chosen inputs
      // (avoids unnecessary Esplora rate-limit bursts across unused UTXOs).
      const draftPsbt = buildUnsignedBtcPsbt(baseOpts);
      const useEsploraPrev =
        settings.btcBackendMode === 'ESPLORA_HTTP' ||
        (isLiveBitcoinNetwork(settings.network) && settings.btcBackendMode !== 'BITCOIN_CORE_RPC');
      if (!useEsploraPrev) return draftPsbt;

      const chosenTxids = Array.from(new Set((draftPsbt.inputs || []).map((u) => u.txid).filter(Boolean)));
      const prevTxHexByTxid = {};
      const missingPrevTxids = [];
      await Promise.all(
        chosenTxids.map(async (txid) => {
          const preloaded = candidateUtxos.find((u) => u.txid === txid && (u.nonWitnessUtxoHex || u.rawTxHex));
          if (preloaded) {
            prevTxHexByTxid[txid] = preloaded.nonWitnessUtxoHex || preloaded.rawTxHex;
            return;
          }
          try {
            prevTxHexByTxid[txid] = await fetchRawTxHexEsplora({
              network: settings.network,
              esploraUrl: settings.esploraUrl,
              txid,
              fetchImpl: activeFetch,
            });
          } catch (_) {
            missingPrevTxids.push(txid);
          }
        })
      );
      if (missingPrevTxids.length > 0 && params.allowMissingPrevTx !== true) {
        throw new Error(
          `ERR_PREVTX_FETCH_FAILED: Could not download full previous transaction(s) (${missingPrevTxids.map((t) => t.slice(0, 12)).join(', ')}) required for safe offline PSBT fee verification. Check connection and retry.`
        );
      }
      return buildUnsignedBtcPsbt({ ...baseOpts, prevTxHexByTxid });
    }
    return buildAndSignBtcTransaction({
      utxos: candidateUtxos,
      toAddress: String(params.toAddress || '').trim(),
      amountSats: Number(params.amountSats),
      feeRateSatVb,
      changeAddress: wallet.btcChangeAddress,
      changeKey,
      changeKeys,
      changeSplitCount,
      preferBunkerChange: useP2wshSplitChange,
      keys: wallet.btcHdKeys,
      selectedUtxoIds: Array.isArray(params.selectedUtxoIds) ? params.selectedUtxoIds : null,
      network: settings.network,
      bip361Phase: settings.bip361Phase,
      bip360MainnetActive: settings.bip360MainnetActive,
      opReturnMemo: params.opReturnMemo || '',
      masterFingerprintHex: wallet.masterFingerprintHex || '',
    });
  }

  async function broadcastAndRecordBtcTx(wallet, settings, base, built, opts = {}) {
    const genAtStart = sessionGeneration;
    const useDirectEsplora =
      settings.btcBackendMode === 'ESPLORA_HTTP' ||
      (isLiveBitcoinNetwork(settings.network) && settings.btcBackendMode !== 'BITCOIN_CORE_RPC');

    let res;
    if (useDirectEsplora) {
      res = await broadcastRawTxEsplora({
        network: settings.network,
        esploraUrl: settings.esploraUrl,
        rawTxHex: built.rawTxHex,
        fetchImpl: activeFetch,
      });
      await appendLocalTxRecord(settings.network, {
        txid: res.txid,
        direction: 'OUT',
        totalOutSats: built.amountSats || Number(opts.amountSats || 0),
        feeSats: built.feeSats || null,
        vbytes: built.vbytes || null,
        confirmed: false,
        blockHeight: null,
        timestampMs: Number(nowFn()),
        backend: 'ESPLORA_HTTP',
        explorerUrl: res.explorerUrl,
        swapMeta: opts.swapMeta || null,
      });
    } else {
      res = await fetchJson(`${base}/api/btc-l1/broadcast`, {
        method: 'POST',
        body: {
          rawTxHex: built.rawTxHex,
          bip361Phase: settings.bip361Phase,
          bip360MainnetActive: settings.bip360MainnetActive,
        },
      });
    }

    if (built.changeSats && built.changeSats > 546) {
      if (genAtStart === sessionGeneration && unlockedWallet) {
        const chgStep = Math.max(1, Number(built.usedChangeCount || 1));
        settings.changeIndex = Number(settings.changeIndex || 0) + chgStep;
        await saveSettings(settings);
        const rederived = rederiveActiveWallet(
          wallet,
          settings.network,
          settings.btcIndex || 0,
          settings.changeIndex
        );
        await setSessionWalletIfCurrent(rederived, genAtStart);
      }
    }
    await notifyChange();
    return res;
  }

  async function notifyChange() {
    const settings = await getSettings();
    const wallet = await ensureSessionLoaded();
    try {
      await onStateChanged({
        hasVault: await hasVaultStored(),
        unlocked: Boolean(wallet),
        account: publicAccountView(wallet, settings),
      });
    } catch (_) {}
  }

  async function handleUiMessage(msg) {
    const settings = await getSettings();
    const wallet = await ensureSessionLoaded();
    const base = String(settings.rpcUrl || '').replace(/\/$/, '');

    switch (msg.type) {
      case 'LSS_UI_GET_STATE': {
        const hasVault = await hasVaultStored();
        const vaultBlob = hasVault ? await getVaultBlob() : null;
        const isWatchOnly = Boolean(
          wallet?.watchOnly || vaultBlob?.mode === 'WATCH_ONLY' || vaultBlob?.mode === 'WATCH_ONLY_HARDENED'
        );
        const vaultKdfIterations =
          !isWatchOnly && vaultBlob ? resolveVaultIterations(vaultBlob) : VAULT_PBKDF2_ITERATIONS;
        const vaultNeedsUpgrade = Boolean(
          !isWatchOnly && vaultBlob && vaultKdfIterations < VAULT_PBKDF2_ITERATIONS
        );
        const passkeyBlob = hasVault && !isWatchOnly ? await storage.getLocal(STORAGE_KEY_PASSKEY_VAULT) : null;
        const passkeyMeta = publicPasskeyMeta(passkeyBlob);
        let chainSnapshot = null;
        if (wallet) {
          const cacheKey = snapshotCacheKey(settings, wallet);
          if (msg.skipSync === true) {
            if (cachedChainSnapshot && cachedChainSnapshotKey === cacheKey) {
              chainSnapshot = cachedChainSnapshot;
            } else {
              chainSnapshot = {
                online: false,
                syncing: true,
                btcL1Online: false,
                pqChainOnline: false,
                btcL1Status: { mode: settings.btcBackendMode, network: settings.network, recentTxs: [] },
              };
            }
          } else {
            chainSnapshot = await fetchChainSnapshot(settings, wallet, { deepScan: true });
            cachedChainSnapshot = chainSnapshot;
            cachedChainSnapshotKey = cacheKey;
            cachedChainSnapshotAt = Number(nowFn());
          }
        }
        let aiKeyCount = 0;
        if (wallet && !isWatchOnly) {
          try {
            aiKeyCount = (await loadDecryptedAiEntries(wallet)).length;
          } catch (_) {
            aiKeyCount = 0;
          }
        }
        return {
          hasVault,
          watchOnly: isWatchOnly,
          unlocked: Boolean(wallet),
          hasPasskey: Boolean(passkeyMeta),
          passkeyMeta,
          vaultKdfIterations,
          vaultNeedsUpgrade,
          aiKeyCount,
          account: publicAccountView(wallet, settings),
          settings,
          chainSnapshot,
        };
      }

      case 'LSS_UI_SYNC_CHAIN': {
        if (!wallet) {
          return { unlocked: false, chainSnapshot: null, settings };
        }
        const cacheKey = snapshotCacheKey(settings, wallet);
        const ageMs = Number(nowFn()) - cachedChainSnapshotAt;
        const force = Boolean(msg.force);
        const deepScan = Boolean(msg.deepScan);
        if (!force && !deepScan && cachedChainSnapshot && cachedChainSnapshotKey === cacheKey && ageMs < 15000) {
          return {
            unlocked: true,
            account: publicAccountView(wallet, settings),
            settings,
            chainSnapshot: cachedChainSnapshot,
          };
        }
        if (inFlightChainSync && inFlightChainSyncKey === cacheKey && !deepScan) {
          const snap = await inFlightChainSync;
          const latestWallet = (await ensureSessionLoaded()) || wallet;
          const latestSettings = await getSettings();
          return {
            unlocked: true,
            account: publicAccountView(latestWallet, latestSettings),
            settings: latestSettings,
            chainSnapshot: snap,
          };
        }
        const p = fetchChainSnapshot(settings, wallet, { activeOnly: !deepScan, deepScan })
          .then((snap) => {
            cachedChainSnapshot = snap;
            cachedChainSnapshotKey = cacheKey;
            cachedChainSnapshotAt = Number(nowFn());
            return snap;
          })
          .finally(() => {
            if (inFlightChainSync === p) {
              inFlightChainSync = null;
              inFlightChainSyncKey = '';
            }
          });
        inFlightChainSync = p;
        inFlightChainSyncKey = cacheKey;
        const snap = await p;
        const latestWallet = (await ensureSessionLoaded()) || wallet;
        const latestSettings = await getSettings();
        return {
          unlocked: true,
          account: publicAccountView(latestWallet, latestSettings),
          settings: latestSettings,
          chainSnapshot: snap,
        };
      }

      case 'LSS_UI_IMPORT_WATCH_VAULT': {
        if ((await hasVaultStored()) && msg.forceOverwrite !== true) {
          throw new Error(
            'ERR_VAULT_ALREADY_EXISTS: A wallet vault already exists. Reset the existing vault before importing a Watch-Only Cold Vault.'
          );
        }
        let rawExtPub = String(msg.extPub || '').trim();
        let masterFingerprintHex = String(msg.masterFingerprintHex || '').trim();
        let pqAddress = String(msg.pqAddress || '').trim();
        let pqPkHex = String(msg.pqPkHex || '').trim();
        let requestedNetwork = String(msg.network || '').trim();
        let preferBunkerChange = msg.preferBunkerChange !== false;

        if (rawExtPub.startsWith('{')) {
          let parsedJson;
          try {
            parsedJson = JSON.parse(rawExtPub);
          } catch (_) {
            throw new Error('Invalid Watch-Only Cold Vault JSON');
          }
          if (parsedJson.format === 'QT-HARDENED-SHARDS-V1') {
            const parsedShards = parseHardenedShardBundle(parsedJson);
            const targetNetwork = requestedNetwork || parsedShards.network || 'mainnet';
            settings.network = targetNetwork;
            if (isLiveBitcoinNetwork(targetNetwork)) {
              settings.btcBackendMode = 'ESPLORA_HTTP';
              settings.esploraUrl = defaultEsploraUrlForNetwork(targetNetwork);
            }
            settings.btcIndex = 0;
            settings.changeIndex = 0;
            settings.seedBackedUp = true;
            await saveSettings(settings);

            const watchBlob = {
              version: 1,
              mode: 'WATCH_ONLY_HARDENED',
              hardenedBundle: parsedJson,
              masterFingerprintHex: parsedShards.masterFingerprintHex,
              pqAddress: parsedShards.pqAddress,
              pqPkHex: parsedShards.pqPkHex,
              preferBunkerChange: typeof parsedJson.preferBunkerChange === 'boolean' ? parsedJson.preferBunkerChange : preferBunkerChange,
              btcIndex: 0,
              changeIndex: 0,
            };
            const derived = deriveHardenedWatchOnlyWalletState({
              bundle: parsedJson,
              network: targetNetwork,
              btcIndex: 0,
              changeIndex: 0,
              preferBunkerChange: watchBlob.preferBunkerChange,
            });
            await storage.setLocal(STORAGE_KEY_VAULT, watchBlob);
            await storage.setLocal(STORAGE_KEY_PASSKEY_VAULT, null);
            invalidateSnapshotCache();
            await setSessionWallet(derived);
            await notifyChange();
            return { account: publicAccountView(derived, settings), settings };
          }
          rawExtPub = String(parsedJson.extPub || parsedJson.zpub || parsedJson.vpub || parsedJson.xpub || '').trim();
          if (!masterFingerprintHex && parsedJson.masterFingerprintHex) {
            masterFingerprintHex = String(parsedJson.masterFingerprintHex).trim();
          }
          if (!pqAddress && parsedJson.pqAddress) pqAddress = String(parsedJson.pqAddress).trim();
          if (!pqPkHex && parsedJson.pqPkHex) pqPkHex = String(parsedJson.pqPkHex).trim();
          if (!requestedNetwork && parsedJson.network) requestedNetwork = String(parsedJson.network).trim();
          if (typeof parsedJson.preferBunkerChange === 'boolean') {
            preferBunkerChange = parsedJson.preferBunkerChange;
          }
        }

        const parsedExt = parseExtendedPubKey(rawExtPub);
        const targetNetwork = requestedNetwork || (parsedExt.isMainnet ? 'mainnet' : 'testnet4');
        const cleanFp = masterFingerprintHex.replace(/^0x/i, '').toLowerCase();
        const validFp = /^[0-9a-f]{8}$/.test(cleanFp) ? cleanFp : '';

        settings.network = targetNetwork;
        if (isLiveBitcoinNetwork(targetNetwork)) {
          settings.btcBackendMode = 'ESPLORA_HTTP';
          settings.esploraUrl = defaultEsploraUrlForNetwork(targetNetwork);
        }
        settings.btcIndex = 0;
        settings.changeIndex = 0;
        settings.seedBackedUp = true;
        await saveSettings(settings);

        const watchBlob = {
          version: 1,
          mode: 'WATCH_ONLY',
          extPub: rawExtPub,
          masterFingerprintHex: validFp,
          pqAddress,
          pqPkHex,
          preferBunkerChange,
          btcIndex: 0,
          changeIndex: 0,
        };
        const derived = deriveWatchOnlyWalletState({
          ...watchBlob,
          network: targetNetwork,
        });
        await storage.setLocal(STORAGE_KEY_VAULT, watchBlob);
        await storage.setLocal(STORAGE_KEY_PASSKEY_VAULT, null);
        await setSessionWallet(derived);
        await notifyChange();
        return { account: publicAccountView(derived, settings), settings };
      }

      case 'LSS_UI_GENERATE_MNEMONIC': {
        const reqWords = Number(msg.words || 24);
        const mnemonic = reqWords === 12 ? generateMnemonic12() : generateMnemonic24();
        return { mnemonic, words: reqWords === 12 ? 12 : 24, entropyBits: reqWords === 12 ? 128 : 256 };
      }

      case 'LSS_UI_CREATE_OR_IMPORT': {
        if ((await hasVaultStored()) && msg.forceOverwrite !== true) {
          throw new Error(
            'ERR_VAULT_ALREADY_EXISTS: A wallet vault already exists. Reset the existing vault before creating or importing a new phrase.'
          );
        }
        const mnemonic = msg.mnemonic ? normalizeMnemonic(msg.mnemonic) : generateDefaultMnemonic();
        settings.btcIndex = 0;
        settings.changeIndex = 0;
        if (typeof msg.seedBackedUp === 'boolean') settings.seedBackedUp = msg.seedBackedUp;
        await saveSettings(settings);
        const derived = deriveWalletStateFromMnemonic(mnemonic, settings.network, 0, 0);
        const vaultBlob = await encryptVault({ mnemonic, btcIndex: 0, changeIndex: 0 }, msg.password);
        await storage.setLocal(STORAGE_KEY_VAULT, vaultBlob);
        await storage.setLocal(STORAGE_KEY_PASSKEY_VAULT, null);
        invalidateSnapshotCache();
        await setSessionWallet(derived);
        await notifyChange();
        return { account: publicAccountView(derived, settings), mnemonic, settings };
      }

      case 'LSS_UI_UNLOCK': {
        const genAtStart = sessionGeneration;
        const vaultBlob = await getVaultBlob();
        if (!vaultBlob) throw new Error('No wallet initialized');
        const plain = await decryptVault(vaultBlob, msg.password);
        if (genAtStart !== sessionGeneration) {
          throw new Error('ERR_SESSION_CHANGED: Wallet was locked or reset during unlock');
        }
        const btcIdx = Math.max(Number(plain.btcIndex || 0), Number(settings.btcIndex || 0));
        const chgIdx = Math.max(Number(plain.changeIndex || 0), Number(settings.changeIndex || 0));
        if (btcIdx !== Number(settings.btcIndex || 0) || chgIdx !== Number(settings.changeIndex || 0)) {
          settings.btcIndex = btcIdx;
          settings.changeIndex = chgIdx;
          await saveSettings(settings);
        }
        if (
          resolveVaultIterations(vaultBlob) < VAULT_PBKDF2_ITERATIONS &&
          String(msg.password || '').length >= VAULT_MIN_PASSWORD_LEN
        ) {
          const upgradedBlob = await encryptVault(
            { mnemonic: plain.mnemonic, btcIndex: btcIdx, changeIndex: chgIdx },
            msg.password
          );
          if (genAtStart !== sessionGeneration) {
            throw new Error('ERR_SESSION_CHANGED: Wallet was locked or reset during unlock');
          }
          await storage.setLocal(STORAGE_KEY_VAULT, upgradedBlob);
        }
        const derived = deriveWalletStateFromMnemonic(plain.mnemonic, settings.network, btcIdx, chgIdx);
        if (genAtStart !== sessionGeneration) {
          throw new Error('ERR_SESSION_CHANGED: Wallet was locked or reset during unlock');
        }
        await setSessionWallet(derived);
        await notifyChange();
        return { account: publicAccountView(derived, settings) };
      }

      case 'LSS_UI_PASSKEY_ENROLL': {
        if (wallet?.watchOnly) assertNotWatchOnly(wallet, 'Passkey enrollment');
        const vaultBlob = await getVaultBlob();
        if (!vaultBlob) throw new Error('No wallet initialized');
        if (vaultBlob.mode === 'WATCH_ONLY' || vaultBlob.mode === 'WATCH_ONLY_HARDENED') assertNotWatchOnly({ watchOnly: true }, 'Passkey enrollment');
        const plain = await decryptVault(vaultBlob, msg.password);
        const btcIdx = Math.max(Number(plain.btcIndex || 0), Number(settings.btcIndex || 0));
        const chgIdx = Math.max(Number(plain.changeIndex || 0), Number(settings.changeIndex || 0));
        const passkeyBlob = await encryptVaultWithPrf(
          { mnemonic: plain.mnemonic, btcIndex: btcIdx, changeIndex: chgIdx },
          msg.prfKeyHex,
          {
            credentialIdHex: msg.credentialIdHex,
            prfSaltHex: msg.prfSaltHex,
            rpId: msg.rpId,
            label: msg.label,
            createdAt: msg.createdAt || new Date(Number(nowFn())).toISOString(),
          }
        );
        await storage.setLocal(STORAGE_KEY_PASSKEY_VAULT, passkeyBlob);
        if (wallet) await touchActivity();
        await notifyChange();
        return { ok: true, hasPasskey: true, passkeyMeta: publicPasskeyMeta(passkeyBlob) };
      }

      case 'LSS_UI_PASSKEY_UNLOCK': {
        const genAtStart = sessionGeneration;
        const passkeyBlob = await storage.getLocal(STORAGE_KEY_PASSKEY_VAULT);
        if (!passkeyBlob) throw new Error('No passkey enrolled for this vault');
        const plain = await decryptVaultWithPrf(passkeyBlob, msg.prfKeyHex);
        if (genAtStart !== sessionGeneration) {
          throw new Error('ERR_SESSION_CHANGED: Wallet was locked or reset during passkey unlock');
        }
        const btcIdx = Math.max(Number(plain.btcIndex || 0), Number(settings.btcIndex || 0));
        const chgIdx = Math.max(Number(plain.changeIndex || 0), Number(settings.changeIndex || 0));
        if (btcIdx !== Number(settings.btcIndex || 0) || chgIdx !== Number(settings.changeIndex || 0)) {
          settings.btcIndex = btcIdx;
          settings.changeIndex = chgIdx;
          await saveSettings(settings);
        }
        const derived = deriveWalletStateFromMnemonic(plain.mnemonic, settings.network, btcIdx, chgIdx);
        if (genAtStart !== sessionGeneration) {
          throw new Error('ERR_SESSION_CHANGED: Wallet was locked or reset during passkey unlock');
        }
        await setSessionWallet(derived);
        await notifyChange();
        return { account: publicAccountView(derived, settings) };
      }

      case 'LSS_UI_PASSKEY_DISABLE': {
        if (wallet) await touchActivity();
        await storage.setLocal(STORAGE_KEY_PASSKEY_VAULT, null);
        await notifyChange();
        return { ok: true, hasPasskey: false, passkeyMeta: null };
      }

      case 'LSS_UI_CHANGE_PASSWORD': {
        if (wallet?.watchOnly) assertNotWatchOnly(wallet, 'Password change');
        const vaultBlob = await getVaultBlob();
        if (!vaultBlob) throw new Error('No wallet initialized');
        if (vaultBlob.mode === 'WATCH_ONLY' || vaultBlob.mode === 'WATCH_ONLY_HARDENED') assertNotWatchOnly({ watchOnly: true }, 'Password change');
        const plain = await decryptVault(vaultBlob, msg.currentPassword);
        const newPassword = String(msg.newPassword || '');
        if (newPassword.length < VAULT_MIN_PASSWORD_LEN) {
          throw new Error(`New vault password must be at least ${VAULT_MIN_PASSWORD_LEN} characters`);
        }
        const btcIdx = Math.max(Number(plain.btcIndex || 0), Number(settings.btcIndex || 0));
        const chgIdx = Math.max(Number(plain.changeIndex || 0), Number(settings.changeIndex || 0));
        const upgradedBlob = await encryptVault(
          { mnemonic: plain.mnemonic, btcIndex: btcIdx, changeIndex: chgIdx },
          newPassword
        );
        await storage.setLocal(STORAGE_KEY_VAULT, upgradedBlob);
        if (wallet) await touchActivity();
        await notifyChange();
        return { ok: true, iterations: VAULT_PBKDF2_ITERATIONS };
      }

      case 'LSS_UI_LOCK': {
        invalidateSnapshotCache();
        await setSessionWallet(null);
        await notifyChange();
        return { locked: true };
      }

      case 'LSS_UI_NEXT_BTC_ADDRESS': {
        if (!wallet) throw new Error('Wallet locked');
        const genAtStart = sessionGeneration;
        await touchActivity();
        if (genAtStart !== sessionGeneration || !unlockedWallet) {
          throw new Error('ERR_SESSION_CHANGED: Wallet was locked or reset during this action');
        }
        settings.btcIndex = Number(settings.btcIndex || 0) + 1;
        await saveSettings(settings);
        const rederived = rederiveActiveWallet(
          wallet,
          settings.network,
          settings.btcIndex,
          settings.changeIndex || 0
        );
        if (genAtStart !== sessionGeneration || !unlockedWallet) {
          throw new Error('ERR_SESSION_CHANGED: Wallet was locked or reset during this action');
        }
        await setSessionWallet(rederived, { bumpGeneration: false });
        await notifyChange();
        return { account: publicAccountView(rederived, settings) };
      }

      case 'LSS_UI_TOUCH_ACTIVITY': {
        if (wallet) await touchActivity();
        return { unlocked: Boolean(wallet) };
      }

      case 'LSS_UI_DISCONNECT_ORIGIN': {
        const originToDrop = String(msg.origin || '').trim();
        if (originToDrop && settings.connectedOrigins && settings.connectedOrigins[originToDrop]) {
          delete settings.connectedOrigins[originToDrop];
          await saveSettings(settings);
          await notifyChange();
        }
        return { connectedOrigins: settings.connectedOrigins || {} };
      }

      case 'LSS_UI_AUDIT_EXTERNAL_ADDRESS': {
        return auditSingleExternalAddress(msg.address, settings, msg.useEsplora !== false);
      }

      case 'LSS_UI_SET_BUNKER_LOCK': {
        if (wallet) await touchActivity();
        settings.bunkerSpendLocked = msg.locked !== false;
        await saveSettings(settings);
        await notifyChange();
        return { bunkerSpendLocked: settings.bunkerSpendLocked };
      }

      case 'LSS_UI_WATCH_ADD': {
        if (wallet) await touchActivity();
        const audited = await auditSingleExternalAddress(msg.address, settings, msg.useEsplora !== false);
        const list = Array.isArray(settings.watchAddresses) ? settings.watchAddresses.slice() : [];
        if (!list.some((item) => item.address === audited.address)) {
          if (list.length >= 25) {
            throw new Error('Watch-only limit reached (max 25 cold addresses)');
          }
          list.push({
            address: audited.address,
            label: String(msg.label || '').trim().slice(0, 48),
            addedAt: Number(nowFn()),
          });
          settings.watchAddresses = list;
          await saveSettings(settings);
          await notifyChange();
        }
        return { watchAddresses: settings.watchAddresses || [], audited };
      }

      case 'LSS_UI_WATCH_REMOVE': {
        if (wallet) await touchActivity();
        const targetAddr = String(msg.address || '').trim();
        const list = Array.isArray(settings.watchAddresses) ? settings.watchAddresses : [];
        settings.watchAddresses = list.filter((item) => item.address !== targetAddr);
        await saveSettings(settings);
        await notifyChange();
        return { watchAddresses: settings.watchAddresses };
      }

      case 'LSS_UI_WATCH_AUDIT_ALL': {
        if (wallet) await touchActivity();
        const list = Array.isArray(settings.watchAddresses) ? settings.watchAddresses : [];
        const items = [];
        for (const entry of list) {
          try {
            const res = await auditSingleExternalAddress(entry.address, settings, msg.useEsplora !== false);
            items.push({ ...res, label: entry.label || '' });
          } catch (err) {
            items.push({ address: entry.address, label: entry.label || '', error: err.message });
          }
        }
        let totalSats = 0;
        let exposedSats = 0;
        let exposedCount = 0;
        for (const it of items) {
          const bal = Number(it.overview?.totalSats || 0);
          totalSats += bal;
          if (it.audit && (it.audit.riskLevel === 'CRITICAL' || it.audit.riskLevel === 'HIGH')) {
            exposedCount += 1;
            exposedSats += bal;
          }
        }
        return { items, totalSats, exposedSats, exposedCount };
      }

      case 'LSS_UI_SET_SETTINGS': {
        const genAtStart = sessionGeneration;
        if (wallet) await touchActivity();
        if (msg.network || msg.btcBackendMode || msg.esploraUrl || msg.rpcUrl) {
          invalidateSnapshotCache();
        }
        const targetNetwork = String(msg.network || settings.network || '').toLowerCase();
        const isMainnetTarget = targetNetwork === 'mainnet' || targetNetwork === 'bitcoin' || targetNetwork === 'bc';
        if (msg.bip360MainnetActive === true && isMainnetTarget) {
          throw new Error(
            'ERR_BIP360_MAINNET_NOT_ACTIVATED: Mainnet BIP-360 activation is hardcoded disabled until consensus soft-fork activation.'
          );
        }
        if (msg.network) {
          settings.network = msg.network;
          if (!msg.btcBackendMode) {
            if (isLiveBitcoinNetwork(msg.network)) {
              settings.btcBackendMode = 'ESPLORA_HTTP';
              settings.esploraUrl = defaultEsploraUrlForNetwork(msg.network);
            } else if (settings.btcBackendMode === 'ESPLORA_HTTP') {
              settings.btcBackendMode = 'SIMNET_LOCAL';
            }
          }
        }
        if (msg.btcBackendMode) settings.btcBackendMode = String(msg.btcBackendMode).toUpperCase();
        if (msg.esploraUrl) settings.esploraUrl = String(msg.esploraUrl).trim();
        if (msg.bip361Phase) settings.bip361Phase = String(msg.bip361Phase).toUpperCase();
        if (isMainnetTarget) {
          settings.bip360MainnetActive = false;
        } else if (typeof msg.bip360MainnetActive === 'boolean') {
          settings.bip360MainnetActive = msg.bip360MainnetActive;
        }
        if (typeof msg.developerMode === 'boolean') settings.developerMode = msg.developerMode;
        if (typeof msg.seedBackedUp === 'boolean') settings.seedBackedUp = msg.seedBackedUp;
        if (msg.autoLockMinutes !== undefined && Number.isFinite(Number(msg.autoLockMinutes))) {
          settings.autoLockMinutes = Math.max(0, Number(msg.autoLockMinutes));
        }
        if (msg.rpcUrl) settings.rpcUrl = String(msg.rpcUrl).trim();
        await saveSettings(settings);
        if (wallet && genAtStart === sessionGeneration && unlockedWallet) {
          const rederived = rederiveActiveWallet(
            wallet,
            settings.network,
            settings.btcIndex || 0,
            settings.changeIndex || 0
          );
          await setSessionWalletIfCurrent(rederived, genAtStart);
        }
        await notifyChange();
        return { settings, account: publicAccountView(await ensureSessionLoaded(), settings) };
      }

      case 'LSS_UI_SET_BTC_BACKEND': {
        if (wallet) await touchActivity();
        if (msg.mode) settings.btcBackendMode = String(msg.mode).toUpperCase();
        if (msg.esploraUrl) settings.esploraUrl = String(msg.esploraUrl).trim();
        await saveSettings(settings);
        if (settings.btcBackendMode === 'ESPLORA_HTTP') {
          await notifyChange();
          return {
            ok: true,
            mode: 'ESPLORA_HTTP',
            network: settings.network,
            esploraUrl: settings.esploraUrl || defaultEsploraUrlForNetwork(settings.network),
          };
        }
        const out = await fetchJson(`${base}/api/btc-l1/config`, {
          method: 'POST',
          body: {
            mode: settings.btcBackendMode,
            network: settings.network,
            esploraUrl: msg.esploraUrl || settings.esploraUrl,
            coreRpcUrl: msg.coreRpcUrl,
            coreRpcUser: msg.coreRpcUser,
            coreRpcPass: msg.coreRpcPass,
          },
        });
        await notifyChange();
        return out;
      }

      case 'LSS_UI_REFRESH_ORACLE':
        return fetchJson(`${base}/api/pq-chain/oracle/refresh`, { method: 'POST', body: {} });

      case 'LSS_UI_SEED_BTC': {
        if (!wallet) throw new Error('Wallet locked');
        const [pqSeed, l1Seed] = await Promise.all([
          fetchJson(`${base}/api/pq-chain/faucet-btc-utxos`, {
            method: 'POST',
            body: {
              pqAddress: wallet.pqAddress,
              pqPkHex: wallet.pqPkHex,
              p2wpkhAddress: wallet.btcP2wpkhAddress,
              p2mrAddress: wallet.p2mrAddress,
              p2mrScriptPubKeyHex: wallet.p2mrScriptPubKeyHex,
            },
          }),
          fetchJson(`${base}/api/btc-l1/faucet`, {
            method: 'POST',
            body: {
              receiveP2wpkh: wallet.btcP2wpkhAddress,
              receiveP2wsh: wallet.btcP2wshAddress,
              receiveP2mr: wallet.p2mrAddress,
              p2mrScriptPubKeyHex: wallet.p2mrScriptPubKeyHex,
              ownerPqAddress: wallet.pqAddress,
            },
          }),
        ]);
        await notifyChange();
        return { ok: true, pqSeeded: pqSeed.seeded, l1Seeded: l1Seed.seeded };
      }

      case 'LSS_UI_CLASSIFY_BTC_ADDRESS':
        return { classification: classifyBtcAddress(msg.address || '') };

      case 'LSS_UI_BUILD_BTC_PSBT': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        return buildBtcTxFromWallet(wallet, settings, msg);
      }

      case 'LSS_UI_BUILD_UNSIGNED_PSBT': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        return buildBtcTxFromWallet(wallet, settings, {
          ...msg,
          unsignedOnly: true,
          allowBunkerSpend: msg.allowBunkerSpend !== undefined ? Boolean(msg.allowBunkerSpend) : Boolean(wallet.watchOnly),
        });
      }

      case 'LSS_UI_INSPECT_SIGNED_PSBT': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const inspected = inspectSegwitPsbt(msg.psbt, {
          network: settings.network,
          knownKeys: wallet.btcHdKeys || [],
        });
        const verified = finalizeAndVerifySignedPsbt(msg.psbt, {
          network: settings.network,
        });
        return {
          valid: true,
          txid: verified.txid,
          vbytes: verified.vbytes,
          weight: verified.weight,
          totalInputSats: verified.totalInputSats,
          totalOutputSats: verified.totalOutputSats,
          feeSats: verified.feeSats,
          feeRateSatVb: verified.feeRateSatVb,
          inputs: inspected.inputs,
          outputs: inspected.outputs,
          rawTxHex: verified.rawTxHex,
        };
      }

      case 'LSS_UI_BROADCAST_SIGNED_PSBT': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const inspected = inspectSegwitPsbt(msg.psbt, {
          network: settings.network,
          knownKeys: wallet.btcHdKeys || [],
        });
        const verified = finalizeAndVerifySignedPsbt(msg.psbt, {
          network: settings.network,
        });
        for (const out of verified.outputs || []) {
          if (out.scriptType !== 'OP_RETURN' && out.address && !out.address.startsWith('UNKNOWN_SCRIPT')) {
            enforceBip361SendPolicy(out.address, {
              phase: settings.bip361Phase,
              network: settings.network,
              bip360MainnetActive: settings.bip360MainnetActive,
            });
          }
        }
        const ownChangeOutputs = inspected.outputs.filter((o) => o.isChange);
        const ownChangeSats = ownChangeOutputs.reduce((s, o) => s + Number(o.valueSats || 0), 0);
        const externalOutSats = inspected.outputs
          .filter((o) => !o.belongsToWallet && o.scriptType !== 'OP_RETURN')
          .reduce((s, o) => s + Number(o.valueSats || 0), 0);
        const res = await broadcastAndRecordBtcTx(
          wallet,
          settings,
          base,
          {
            rawTxHex: verified.rawTxHex,
            feeSats: verified.feeSats,
            vbytes: verified.vbytes,
            amountSats: externalOutSats || verified.totalOutputSats,
            changeSats: ownChangeSats,
            usedChangeCount: ownChangeOutputs.length || 1,
          },
          { amountSats: externalOutSats || verified.totalOutputSats }
        );
        return {
          ...res,
          txid: verified.txid,
          vbytes: verified.vbytes,
          feeSats: verified.feeSats,
          feeRateSatVb: verified.feeRateSatVb,
          outputs: inspected.outputs,
        };
      }

      case 'LSS_UI_SEND_BTC_L1': {
        if (!wallet) throw new Error('Wallet locked');
        if (!msg.rawTxHex) assertNotWatchOnly(wallet, 'Direct hot-wallet Bitcoin send');
        await touchActivity();
        let built;
        if (msg.rawTxHex) {
          inspectAndValidateRawTxOutputs(msg.rawTxHex, settings);
          built = { rawTxHex: msg.rawTxHex };
        } else {
          built = await buildBtcTxFromWallet(wallet, settings, msg);
        }
        const res = await broadcastAndRecordBtcTx(wallet, settings, base, built, { amountSats: msg.amountSats });
        return {
          ...res,
          psbtHex: built.signedPsbtHex,
          vbytes: built.vbytes || res.vbytes,
          feeSats: built.feeSats ?? res.feeSats,
          usedChangeCount: built.usedChangeCount || 0,
          changeSats: built.changeSats || 0,
          changeAddresses: built.changeAddresses || [],
        };
      }

      case 'LSS_UI_GET_L1_SWAP_QUOTE': {
        if (wallet) await touchActivity();
        const quote = await fetchLiveBtcSwapQuote({
          network: settings.network,
          amountSats: msg.amountSats,
          targetId: msg.targetId,
          destAddress: msg.destAddress,
          refundAddress: wallet ? wallet.btcP2wpkhAddress : '',
          slippageBps: msg.slippageBps,
          provider: msg.provider || 'auto',
          fetchImpl: activeFetch,
          nowFn,
        });
        return { ok: Boolean(quote.available), quote };
      }

      case 'LSS_UI_EXECUTE_L1_SWAP': {
        if (!wallet) throw new Error('Wallet locked');
        assertNotWatchOnly(wallet, 'Direct cross-chain swap');
        await touchActivity();
        const quote = msg.quote;
        if (!quote || typeof quote !== 'object') {
          throw new Error('Missing swap quote payload');
        }
        if (isQuoteExpired(quote, Number(nowFn()))) {
          throw new Error('ERR_SWAP_QUOTE_EXPIRED: Quote expired; fetch a fresh quote before confirming.');
        }
        const inboundAddress = String(quote.inboundAddress || '').trim();
        const requiresMemo = quote.requiresOpReturn !== false;
        const memo = String(quote.memo || '').trim();
        const amountSats = Math.floor(Number(msg.amountSats || quote.amountSats || 0));
        if (!inboundAddress || (requiresMemo && !memo) || amountSats <= 546) {
          throw new Error('Swap quote is missing required inboundAddress, memo, or amount');
        }
        const feeRateSatVb = Number(
          msg.feeRateSatVb || quote.fees?.recommendedGasRateSatVb || 5
        );
        const built = await buildBtcTxFromWallet(wallet, settings, {
          toAddress: inboundAddress,
          amountSats,
          feeRateSatVb,
          selectedUtxoIds: msg.selectedUtxoIds,
          opReturnMemo: requiresMemo ? memo : '',
        });
        const swapProvider = quote.provider || 'NEAR Intents';
        const res = await broadcastAndRecordBtcTx(wallet, settings, base, built, {
          amountSats,
          swapMeta: {
            provider: swapProvider,
            targetId: quote.targetId,
            outSymbol: quote.outSymbol,
            expectedOutUnits: quote.expectedOutUnits,
            inboundAddress,
            memo: requiresMemo ? memo : '',
          },
        });
        return {
          ...res,
          provider: swapProvider,
          inboundAddress,
          memo: requiresMemo ? memo : '',
          targetId: quote.targetId,
          outSymbol: quote.outSymbol,
          expectedOutUnits: quote.expectedOutUnits,
          psbtHex: built.signedPsbtHex,
          vbytes: built.vbytes || res.vbytes,
          feeSats: built.feeSats ?? res.feeSats,
        };
      }

      case 'LSS_UI_SWEEP_TO_FRESH_SEGWIT': {
        if (!wallet) throw new Error('Wallet locked');
        assertNotWatchOnly(wallet, 'Direct hot-wallet sweep');
        await touchActivity();
        const snap = await fetchChainSnapshot(settings, wallet);
        const targetType = msg.targetType === 'P2WSH_BUNKER' ? 'P2WSH_BUNKER' : 'P2WPKH';
        const bunkerSet = getBunkerP2wshAddressSet(wallet);
        const signableUtxos = (snap.btcL1Utxos || []).filter((u) => !u.spent && u.signable);
        const nonBunkerSignable = signableUtxos.filter((u) => u.scriptType !== 'P2WSH' && !bunkerSet.has(u.address));
        const exposedUtxos = signableUtxos.filter(
          (u) => u.audit && (u.audit.riskLevel === 'CRITICAL' || u.audit.riskLevel === 'HIGH')
        );
        const toSweep = msg.includeAllNonBunker
          ? nonBunkerSignable
          : msg.includeAllSignable
            ? signableUtxos
            : exposedUtxos;
        if (toSweep.length === 0) {
          throw new Error(
            targetType === 'P2WSH_BUNKER'
              ? 'No eligible exposed/standard UTXOs found to sweep into Quantum Bunker (P2WSH)'
              : 'No exposed signable SegWit UTXOs found to sweep (external Taproot keys must be swept from their originating wallet)'
          );
        }
        const totalIn = toSweep.reduce((s, u) => s + Number(u.valueSats || 0), 0);
        const feeRate = Math.max(1, Number(msg.feeRateSatVb || snap.btcFees?.normalSatVb || 5));
        const feeSats = Math.ceil(estimateSegwitTxVbytes(toSweep.length, 1) * feeRate);
        const sendSats = totalIn - feeSats;
        if (sendSats <= 546) {
          throw new Error(`Sweep total (${totalIn} sats) too small to cover estimated fee (${feeSats} sats)`);
        }

        const dirtyAddrs = new Set(signableUtxos.filter((u) => u.addressReused).map((u) => u.address));
        let freshIdx = Number(settings.btcIndex || 0) + 1;
        let freshState = deriveWalletStateFromMnemonic(
          wallet.mnemonic,
          settings.network,
          freshIdx,
          settings.changeIndex || 0
        );
        const pickDest = (st) => (targetType === 'P2WSH_BUNKER' ? st.btcP2wshAddress : st.btcP2wpkhAddress);
        while (dirtyAddrs.has(pickDest(freshState)) && freshIdx < Number(settings.btcIndex || 0) + 50) {
          freshIdx += 1;
          freshState = deriveWalletStateFromMnemonic(
            wallet.mnemonic,
            settings.network,
            freshIdx,
            settings.changeIndex || 0
          );
        }

        const destAddress = pickDest(freshState);
        const built = buildAndSignBtcTransaction({
          utxos: toSweep,
          toAddress: destAddress,
          amountSats: sendSats,
          feeRateSatVb: feeRate,
          changeAddress: freshState.btcChangeAddress,
          keys: wallet.btcHdKeys,
          selectedUtxoIds: toSweep.map((u) => u.utxoId),
          network: settings.network,
          bip361Phase: settings.bip361Phase,
          bip360MainnetActive: settings.bip360MainnetActive,
        });

        const sweepGenAtStart = sessionGeneration;
        const useDirectEsplora =
          settings.btcBackendMode === 'ESPLORA_HTTP' ||
          (isLiveBitcoinNetwork(settings.network) && settings.btcBackendMode !== 'BITCOIN_CORE_RPC');

        const broadcastRes = useDirectEsplora
          ? await broadcastRawTxEsplora({
              network: settings.network,
              esploraUrl: settings.esploraUrl,
              rawTxHex: built.rawTxHex,
              fetchImpl: activeFetch,
            })
          : await fetchJson(`${base}/api/btc-l1/broadcast`, {
              method: 'POST',
              body: {
                rawTxHex: built.rawTxHex,
                bip361Phase: settings.bip361Phase,
                bip360MainnetActive: settings.bip360MainnetActive,
              },
            });

        if (sweepGenAtStart === sessionGeneration && unlockedWallet) {
          settings.btcIndex = freshIdx;
          await saveSettings(settings);
        }
        await appendLocalTxRecord(settings.network, {
          txid: broadcastRes.txid,
          direction: 'OUT',
          totalOutSats: sendSats,
          feeSats: built.feeSats,
          vbytes: built.vbytes,
          confirmed: false,
          blockHeight: null,
          timestampMs: Number(nowFn()),
          backend: broadcastRes.backend || settings.btcBackendMode,
          explorerUrl: broadcastRes.explorerUrl || null,
        });
        await setSessionWalletIfCurrent(freshState, sweepGenAtStart);
        await notifyChange();
        return {
          ok: true,
          targetType,
          txid: broadcastRes.txid,
          sweptCount: toSweep.length,
          sweptSats: sendSats,
          feeSats: built.feeSats,
          destAddress,
          explorerUrl: broadcastRes.explorerUrl || null,
          backend: broadcastRes.backend || settings.btcBackendMode,
        };
      }

      case 'LSS_UI_SUBMIT_MIGRATION': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const snap = await fetchChainSnapshot(settings, wallet);
        const targetMode = msg.targetMode || 'P2MR_SIMNET';
        const destAddress =
          targetMode === 'BRIDGE_TO_PQ_CHAIN'
            ? wallet.pqAddress
            : targetMode === 'FRESH_P2WSH'
              ? wallet.btcP2wshAddress
              : wallet.p2mrAddress;
        const plan = buildBip361MigrationPlan(snap.btcUtxos || [], {
          targetMode,
          destAddress,
          network: settings.network,
          phase: settings.bip361Phase,
          bip360MainnetActive: settings.bip360MainnetActive,
          onlyExposed: msg.onlyExposed !== false,
        });
        const out = await fetchJson(`${base}/api/pq-chain/bip360/submit-migration`, {
          method: 'POST',
          body: {
            plan,
            pqAddress: wallet.pqAddress,
            pqPkHex: wallet.pqPkHex,
            btcOwnerAddr: wallet.btcP2wpkhAddress,
            p2mrLeaves: wallet.p2mrLeaves,
            p2mrMerkleRootHex: wallet.p2mrMerkleRootHex,
          },
        });
        await notifyChange();
        return out;
      }

      case 'LSS_UI_GET_FEE_QUOTE':
        return fetchJson(`${base}/api/pq-chain/bridge/quote`, { method: 'POST', body: msg.params || {} });

      case 'LSS_UI_BRIDGE_DEPOSIT': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const out = await fetchJson(`${base}/api/pq-chain/bridge/route-wrap`, {
          method: 'POST',
          body: {
            utxoId: msg.utxoId || null,
            amountSats: Number(msg.amountSats || 10000000),
            recipientPqAddress: wallet.pqAddress,
            recipientPqPkHex: wallet.pqPkHex,
            proveStark: Boolean(msg.proveStark),
            route: msg.route || 'QUANTUM_CHAIN',
            destChain: msg.destChain || 'QUANTUM_CHAIN',
            destEvmAddress: msg.destEvmAddress || '',
          },
        });
        await notifyChange();
        return out;
      }

      case 'LSS_UI_SIGN_SEND_PQ_TX': {
        if (!wallet) throw new Error('Wallet locked');
        assertNotWatchOnly(wallet, 'Quantum Chain transaction signing');
        await touchActivity();
        const draft = Object.assign({}, msg.txDraft || {});
        if (
          draft.txType === 'PQ_UNWRAP_TO_BTC' ||
          (draft.txType === 'PQ_BRIDGE_SWAP' && String(draft.destChain || '').toUpperCase().startsWith('BITCOIN'))
        ) {
          enforceBip361SendPolicy(draft.destAddress, {
            phase: settings.bip361Phase,
            network: settings.network,
            bip360MainnetActive: settings.bip360MainnetActive,
          });
        }
        const snap = await fetchChainSnapshot(settings, wallet);
        draft.nonce = Number(draft.nonce || ((snap.account && snap.account.nonce) || 0) + 1);
        const { tx } = signPqTxLocally(wallet, draft);
        const out = await fetchJson(`${base}/api/pq-chain/tx/submit`, {
          method: 'POST',
          body: {
            tx,
            bip361Phase: settings.bip361Phase,
            bip360MainnetActive: settings.bip360MainnetActive,
          },
        });
        await notifyChange();
        return out;
      }

      case 'LSS_UI_EXPORT_MNEMONIC': {
        if (wallet?.watchOnly) assertNotWatchOnly(wallet, 'Recovery phrase export');
        if (!msg.password) throw new Error('Vault password is required to reveal your recovery phrase');
        if (wallet) await touchActivity();
        const vaultBlob = await getVaultBlob();
        if (!vaultBlob) throw new Error('No wallet initialized');
        if (vaultBlob.mode === 'WATCH_ONLY' || vaultBlob.mode === 'WATCH_ONLY_HARDENED') assertNotWatchOnly({ watchOnly: true }, 'Recovery phrase export');
        const plain = await decryptVault(vaultBlob, msg.password);
        if (msg.markBackedUp !== false) {
          settings.seedBackedUp = true;
          await saveSettings(settings);
        }
        return { mnemonic: plain.mnemonic, seedBackedUp: settings.seedBackedUp };
      }

      case 'LSS_UI_AI_LIST_KEYS': {
        if (!wallet) throw new Error('Wallet locked');
        const entries = await loadDecryptedAiEntries(wallet);
        return {
          entries: entries.map(maskAiEntry),
          providers: AI_CREDIT_PROVIDERS,
          models: AI_PLAYGROUND_MODELS,
          rails: AI_FUNDING_RAILS,
        };
      }

      case 'LSS_UI_AI_LIST_MODELS': {
        if (!wallet) throw new Error('Wallet locked');
        const entries = await loadDecryptedAiEntries(wallet);
        const targetId = String(msg.id || '').trim();
        const entry = targetId ? entries.find((e) => e.id === targetId) : entries[0];
        const providerId = String(msg.provider || entry?.provider || 'ppq').trim().toLowerCase();
        return fetchAiModelCatalog(providerId, activeFetch);
      }

      case 'LSS_UI_AI_SAVE_KEY': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const normalized = normalizeAiKeyEntry({
          id: msg.id,
          provider: msg.provider,
          label: msg.label,
          apiKey: msg.apiKey,
          creditId: msg.creditId,
          openaiBaseUrl: msg.openaiBaseUrl,
          anthropicBaseUrl: msg.anthropicBaseUrl,
          geminiBaseUrl: msg.geminiBaseUrl,
          updatedAt: new Date(Number(nowFn())).toISOString(),
        });
        const entries = await loadDecryptedAiEntries(wallet);
        const idx = entries.findIndex((e) => e.id === normalized.id);
        if (idx >= 0) {
          entries[idx] = normalized;
        } else {
          entries.unshift(normalized);
        }
        await saveEncryptedAiEntries(wallet, entries);
        await notifyChange();
        return {
          entry: maskAiEntry(normalized),
          entries: entries.map(maskAiEntry),
        };
      }

      case 'LSS_UI_AI_REVEAL_KEY': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const targetId = String(msg.id || '').trim();
        const entries = await loadDecryptedAiEntries(wallet);
        const found = entries.find((e) => e.id === targetId);
        if (!found) throw new Error('AI gateway key not found');
        return {
          entry: found,
          snippets: buildAiToolSnippets(found),
        };
      }

      case 'LSS_UI_AI_DELETE_KEY': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const targetId = String(msg.id || '').trim();
        const entries = await loadDecryptedAiEntries(wallet);
        const nextEntries = entries.filter((e) => e.id !== targetId);
        if (nextEntries.length === entries.length) {
          throw new Error('AI gateway key not found');
        }
        await saveEncryptedAiEntries(wallet, nextEntries);
        await notifyChange();
        return { entries: nextEntries.map(maskAiEntry) };
      }

      case 'LSS_UI_AI_CREATE_PPQ_ACCOUNT': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const created = await createPpqInstantAccount(activeFetch);
        const normalized = normalizeAiKeyEntry({
          provider: 'ppq',
          label: String(msg.label || 'PPQ.ai Instant').trim(),
          apiKey: created.apiKey,
          creditId: created.creditId,
          updatedAt: new Date(Number(nowFn())).toISOString(),
        });
        const entries = await loadDecryptedAiEntries(wallet);
        entries.unshift(normalized);
        await saveEncryptedAiEntries(wallet, entries);
        await notifyChange();
        return {
          entry: maskAiEntry(normalized),
          entries: entries.map(maskAiEntry),
          balanceUsd: created.balanceUsd,
        };
      }

      case 'LSS_UI_AI_CREATE_BTC_INVOICE': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const entries = await loadDecryptedAiEntries(wallet);
        const targetId = String(msg.id || '').trim();
        let entry = targetId ? entries.find((e) => e.id === targetId) : entries.find((e) => e.provider === 'ppq');
        if (!entry) {
          const created = await createPpqInstantAccount(activeFetch);
          entry = normalizeAiKeyEntry({
            provider: 'ppq',
            label: 'PPQ.ai Instant',
            apiKey: created.apiKey,
            creditId: created.creditId,
            updatedAt: new Date(Number(nowFn())).toISOString(),
          });
          entries.unshift(entry);
          await saveEncryptedAiEntries(wallet, entries);
          await notifyChange();
        }
        if (entry.provider !== 'ppq') {
          throw new Error('Instant in-wallet BTC invoices use a PPQ.ai key (select or create a PPQ account)');
        }
        const invoice = await createPpqBtcTopupInvoice(
          { apiKey: entry.apiKey, amountUsd: msg.amountUsd },
          activeFetch
        );
        return {
          entry: maskAiEntry(entry),
          entries: entries.map(maskAiEntry),
          invoice,
        };
      }

      case 'LSS_UI_AI_CREATE_FUNDING_INVOICE': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const railId = String(msg.rail || 'btc').trim().toLowerCase();
        const railCfg = AI_FUNDING_RAILS[railId];
        if (!railCfg) {
          throw new Error(`Unsupported AI funding asset '${railId}'`);
        }

        const entries = await loadDecryptedAiEntries(wallet);
        const targetId = String(msg.id || '').trim();
        let entry = targetId ? entries.find((e) => e.id === targetId) : entries.find((e) => e.provider === 'ppq');
        if (!entry) {
          const created = await createPpqInstantAccount(activeFetch);
          entry = normalizeAiKeyEntry({
            provider: 'ppq',
            label: 'PPQ.ai Instant',
            apiKey: created.apiKey,
            creditId: created.creditId,
            updatedAt: new Date(Number(nowFn())).toISOString(),
          });
          entries.unshift(entry);
          await saveEncryptedAiEntries(wallet, entries);
          await notifyChange();
        }
        if (entry.provider !== 'ppq') {
          throw new Error('In-wallet AI invoices use a PPQ.ai key (select or create a PPQ account)');
        }

        let invoice;
        let fundingQuote = null;
        if (railCfg.kind === 'lightning') {
          invoice = await createPpqLightningTopupInvoice(
            { apiKey: entry.apiKey, amountUsd: msg.amountUsd },
            activeFetch
          );
        } else if (railCfg.kind === 'btc') {
          invoice = await createPpqBtcTopupInvoice(
            { apiKey: entry.apiKey, amountUsd: msg.amountUsd },
            activeFetch
          );
        } else {
          const amt = Number(msg.amountUsd || 0);
          if (!Number.isFinite(amt) || amt < railCfg.minUsd) {
            throw new Error(`${railCfg.label} funding requires at least $${railCfg.minUsd} USD`);
          }
          invoice = await createPpqBtcTopupInvoice(
            { apiKey: entry.apiKey, amountUsd: amt },
            activeFetch
          );
          fundingQuote = await createCrossChainAiFundingQuote(
            {
              originAsset: railCfg.originAsset,
              amountSats: invoice.amountSats,
              btcPaymentAddress: invoice.paymentAddress,
              refundTo: msg.refundTo,
              slippageTolerance: msg.slippageTolerance || 100,
              dry: Boolean(msg.dry),
              proxyUrl: msg.proxyUrl || 'https://teleporter.finance/api/ai/funding-quote',
            },
            activeFetch
          );
        }

        return {
          rail: railId,
          railConfig: railCfg,
          entry: maskAiEntry(entry),
          entries: entries.map(maskAiEntry),
          invoice,
          fundingQuote,
        };
      }

      case 'LSS_UI_AI_CREATE_SCOPED_KEY': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const entries = await loadDecryptedAiEntries(wallet);
        const targetId = String(msg.id || '').trim();
        const parentEntry = targetId ? entries.find((e) => e.id === targetId) : entries.find((e) => e.provider === 'ppq' && e.creditId);
        if (!parentEntry || !parentEntry.creditId) {
          throw new Error('Active PPQ.ai account with Credit ID required to issue scoped sub-keys');
        }
        const scoped = await createPpqScopedKey(
          {
            creditId: parentEntry.creditId,
            name: msg.name || 'QT Scoped Key',
            limitUsd: msg.limitUsd,
          },
          activeFetch
        );
        const normalized = normalizeAiKeyEntry({
          provider: 'ppq',
          label: scoped.name,
          apiKey: scoped.apiKey,
          creditId: parentEntry.creditId,
          updatedAt: new Date(Number(nowFn())).toISOString(),
        });
        entries.unshift(normalized);
        await saveEncryptedAiEntries(wallet, entries);
        await notifyChange();
        return {
          entry: maskAiEntry(normalized),
          entries: entries.map(maskAiEntry),
          scoped,
        };
      }

      case 'LSS_UI_AI_CHECK_INVOICE': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        return checkPpqTopupStatus(msg.invoiceId, activeFetch);
      }

      case 'LSS_UI_AI_GET_BALANCE': {
        if (!wallet) throw new Error('Wallet locked');
        const entries = await loadDecryptedAiEntries(wallet);
        const targetId = String(msg.id || '').trim();
        const entry = targetId ? entries.find((e) => e.id === targetId) : entries[0];
        if (!entry) throw new Error('No saved AI account found');
        const bal = await fetchAiCreditBalance(entry, activeFetch);
        return {
          id: entry.id,
          provider: bal.provider,
          balanceUsd: bal.balanceUsd,
          nanoBalance: bal.nanoBalance,
        };
      }

      case 'LSS_UI_AI_QUERY': {
        if (!wallet) throw new Error('Wallet locked');
        await touchActivity();
        const entries = await loadDecryptedAiEntries(wallet);
        const targetId = String(msg.id || '').trim();
        const entry = targetId ? entries.find((e) => e.id === targetId) : entries.find((e) => Boolean(buildAiToolSnippets(e).openaiEnv));
        if (!entry) throw new Error('Save or create an AI credit account before querying');
        const queryRes = await queryAiChatCompletion(
          entry,
          {
            model: msg.model,
            prompt: msg.prompt,
            messages: msg.messages,
            systemPrompt: msg.systemPrompt,
            temperature: msg.temperature,
            maxTokens: msg.maxTokens || 1024,
          },
          activeFetch
        );
        let balanceUsd = null;
        try {
          const bal = await fetchAiCreditBalance(entry, activeFetch);
          balanceUsd = bal.balanceUsd;
        } catch (_) {}
        return {
          id: entry.id,
          reply: queryRes.reply,
          model: queryRes.model,
          usage: queryRes.usage,
          balanceUsd,
        };
      }

      case 'LSS_UI_RESET_VAULT': {
        await storage.setLocal(STORAGE_KEY_VAULT, null);
        await storage.setLocal(LEGACY_STORAGE_KEY_VAULT, null);
        await storage.setLocal(STORAGE_KEY_PASSKEY_VAULT, null);
        await storage.setLocal(STORAGE_KEY_AI_VAULT, null);
        await setSessionWallet(null);
        settings.btcIndex = 0;
        settings.changeIndex = 0;
        settings.seedBackedUp = false;
        await saveSettings(settings);
        await storage.setLocal(LEGACY_STORAGE_KEY_SETTINGS, null);
        await notifyChange();
        return { reset: true };
      }

      default:
        throw new Error(`Unknown UI message type '${msg.type}'`);
    }
  }

  async function handleDappRpc({ origin, title, method, params = {} }) {
    const settings = await getSettings();
    const wallet = await ensureSessionLoaded();
    const base = String(settings.rpcUrl || '').replace(/\/$/, '');

    if (method === 'disconnect') {
      if (settings.connectedOrigins[origin]) {
        delete settings.connectedOrigins[origin];
        await saveSettings(settings);
      }
      return { connected: false };
    }
    if (method === 'getAccounts') {
      if (!wallet || (!embeddedFlag && !settings.connectedOrigins[origin])) return null;
      return dappAccountView(wallet, settings);
    }
    if (method === 'getBip360Info') {
      if (!wallet) return { locked: true };
      if (!embeddedFlag && !settings.connectedOrigins[origin]) {
        throw new Error(`Site ${origin} is not connected`);
      }
      return {
        network: settings.network,
        bip361Phase: settings.bip361Phase,
        bip360MainnetActive: settings.bip360MainnetActive,
        p2mrAddress: wallet.p2mrAddress,
        p2mrMerkleRootHex: wallet.p2mrMerkleRootHex,
        p2mrScriptPubKeyHex: wallet.p2mrScriptPubKeyHex,
      };
    }
    if (method === 'getFeeQuote') {
      return fetchJson(`${base}/api/pq-chain/bridge/quote`, { method: 'POST', body: params });
    }
    if (method === 'connect') {
      if (!wallet) {
        if (embeddedFlag) {
          throw new Error('Create or unlock your vault inside the Quantum Teleport Wallet plugin first');
        }
      } else if (embeddedFlag || settings.connectedOrigins[origin]) {
        return dappAccountView(wallet, settings);
      }
      const approved = await requestApproval({
        action: 'CONNECT_DAPP',
        origin,
        title,
        summary: `Connect site ${origin} to view NIST FIPS 205 (pq1...) & Bitcoin HD/BIP-360 addresses`,
        details: { origin, network: settings.network, bip361Phase: settings.bip361Phase },
      });
      if (!approved) throw new Error('Connection rejected by user');
      const latestWallet = await ensureSessionLoaded();
      const latestSettings = await getSettings();
      latestSettings.connectedOrigins[origin] = { connectedAt: Date.now(), title };
      await saveSettings(latestSettings);
      return dappAccountView(latestWallet, latestSettings);
    }

    if (!wallet) throw new Error('Wallet is locked; open Quantum Teleport Wallet to unlock');
    if (!embeddedFlag && !settings.connectedOrigins[origin]) throw new Error(`Site ${origin} is not connected`);

    if (method === 'getBtcBalance') {
      const snap = await fetchChainSnapshot(settings, wallet);
      return snap.btcBalance;
    }
    if (method === 'getBtcUtxos') {
      const snap = await fetchChainSnapshot(settings, wallet);
      return snap.btcL1Utxos;
    }
    if (method === 'getNextFreshBtcAddress') {
      return handleUiMessage({ type: 'LSS_UI_NEXT_BTC_ADDRESS' });
    }
    if (method === 'buildAndSignPsbt') {
      assertNotWatchOnly(wallet, 'dApp PSBT signing');
      const safePsbtParams = {
        toAddress: params.toAddress,
        amountSats: params.amountSats,
        feeRateSatVb: params.feeRateSatVb,
        selectedUtxoIds: params.selectedUtxoIds,
        opReturnMemo: params.opReturnMemo,
        isDappRequest: true,
      };
      enforceBip361SendPolicy(safePsbtParams.toAddress, {
        phase: settings.bip361Phase,
        network: settings.network,
        bip360MainnetActive: settings.bip360MainnetActive,
      });
      const approved = await requestApproval({
        action: 'SIGN_BTC_PSBT',
        origin,
        title,
        summary: `Sign BIP-174 PSBT sending ${Number(safePsbtParams.amountSats || 0).toLocaleString()} sats -> ${safePsbtParams.toAddress}`,
        details: safePsbtParams,
      });
      if (!approved) throw new Error('PSBT signing rejected');
      return buildBtcTxFromWallet(await ensureSessionLoaded(), settings, safePsbtParams);
    }
    if (method === 'sendBitcoin') {
      assertNotWatchOnly(wallet, 'dApp Bitcoin send');
      let resolvedFeeRate = params.feeRateSatVb;
      if (resolvedFeeRate === undefined || resolvedFeeRate === null || resolvedFeeRate === '') {
        try {
          const feeSnap = await fetchChainSnapshot(settings, wallet);
          resolvedFeeRate = Number(feeSnap?.btcFees?.normalSatVb ?? 5);
        } catch (_) {
          resolvedFeeRate = 5;
        }
      }
      const safeSendParams = {
        toAddress: params.toAddress,
        amountSats: params.amountSats,
        feeRateSatVb: Number(resolvedFeeRate),
        selectedUtxoIds: params.selectedUtxoIds,
        opReturnMemo: params.opReturnMemo,
        isDappRequest: true,
      };
      enforceBip361SendPolicy(safeSendParams.toAddress, {
        phase: settings.bip361Phase,
        network: settings.network,
        bip360MainnetActive: settings.bip360MainnetActive,
      });
      const approved = await requestApproval({
        action: 'SEND_BITCOIN_L1',
        origin,
        title,
        summary: `Send ${Number(safeSendParams.amountSats || 0).toLocaleString()} sats BTC -> ${safeSendParams.toAddress} (${safeSendParams.feeRateSatVb} sat/vB)`,
        details: safeSendParams,
      });
      if (!approved) throw new Error('Bitcoin send rejected');
      return handleUiMessage({
        type: 'LSS_UI_SEND_BTC_L1',
        toAddress: safeSendParams.toAddress,
        amountSats: safeSendParams.amountSats,
        feeRateSatVb: safeSendParams.feeRateSatVb,
        selectedUtxoIds: safeSendParams.selectedUtxoIds,
        opReturnMemo: safeSendParams.opReturnMemo,
        isDappRequest: true,
      });
    }
    if (method === 'pushTx') {
      const rawTxHex = String(params.rawTxHex || '').trim();
      const decoded = inspectAndValidateRawTxOutputs(rawTxHex, settings);
      const outSummary = decoded.outputs
        .map((o) =>
          o.isOpReturn
            ? o.valueSats > 0
              ? `OP_RETURN (BURNS ${o.valueSats.toLocaleString()} sats!)`
              : 'OP_RETURN (0 sats)'
            : `${o.valueSats.toLocaleString()} sats -> ${o.address}`
        )
        .join(', ');
      const approved = await requestApproval({
        action: 'PUSH_BTC_TX',
        origin,
        title,
        summary: `Broadcast signed Bitcoin TX (${decoded.txid.slice(0, 12)}...): ${outSummary}`,
        details: {
          txid: decoded.txid,
          inputCount: decoded.inputCount,
          totalOutputSats: decoded.totalOutputSats,
          outputs: decoded.outputs,
        },
      });
      if (!approved) throw new Error('Broadcast rejected');
      return handleUiMessage({ type: 'LSS_UI_SEND_BTC_L1', rawTxHex, isDappRequest: true });
    }
    if (method === 'signPqMessage') {
      assertNotWatchOnly(wallet, 'dApp PQ message signing');
      const approved = await requestApproval({
        action: 'SIGN_PQ_MESSAGE',
        origin,
        title,
        summary: 'Sign message with NIST FIPS 205 SLH-DSA-SHA2-128s',
        details: { from: wallet.pqAddress, message: params.message || '' },
      });
      if (!approved) throw new Error('Message signing rejected');
      return signPqMessageWithVault(await ensureSessionLoaded(), params.message || '');
    }
    if (method === 'signPqTransaction') {
      assertNotWatchOnly(wallet, 'dApp PQ transaction signing');
      const draft = Object.assign({}, params.txDraft || {});
      if (!draft.nonce) {
        const snap = await fetchChainSnapshot(settings, wallet);
        draft.nonce = ((snap.account && snap.account.nonce) || 0) + 1;
      }
      if (
        draft.txType === 'PQ_UNWRAP_TO_BTC' ||
        (draft.txType === 'PQ_BRIDGE_SWAP' && String(draft.destChain || '').toUpperCase().startsWith('BITCOIN'))
      ) {
        enforceBip361SendPolicy(draft.destAddress, {
          phase: settings.bip361Phase,
          network: settings.network,
          bip360MainnetActive: settings.bip360MainnetActive,
        });
      }
      const approved = await requestApproval({
        action: 'SIGN_PQ_TRANSACTION',
        origin,
        title,
        summary: `${draft.txType || 'PQ_TRANSFER'}: ${draft.amountUnits || 0} ${draft.assetSymbol || 'pqBTC'}`,
        details: draft,
      });
      if (!approved) throw new Error('Transaction rejected by user');
      return signPqTxLocally(await ensureSessionLoaded(), draft);
    }
    if (method === 'requestBip361Migration') {
      const snap = await fetchChainSnapshot(settings, wallet);
      const targetMode = params.targetMode || 'P2MR_SIMNET';
      const destAddress =
        targetMode === 'BRIDGE_TO_PQ_CHAIN'
          ? wallet.pqAddress
          : targetMode === 'FRESH_P2WSH'
            ? wallet.btcP2wshAddress
            : wallet.p2mrAddress;
      const plan = buildBip361MigrationPlan(snap.btcUtxos || [], {
        targetMode,
        destAddress,
        network: settings.network,
        phase: settings.bip361Phase,
        bip360MainnetActive: settings.bip360MainnetActive,
        onlyExposed: params.onlyExposed !== false,
      });
      const approved = await requestApproval({
        action: 'BIP361_MIGRATION',
        origin,
        title,
        summary: `Sweep ${plan.inputCount} exposed UTXOs (${plan.totalInputSats} sats) -> ${targetMode}`,
        details: plan,
      });
      if (!approved) throw new Error('BIP 361 migration rejected');
      return handleUiMessage({
        type: 'LSS_UI_SUBMIT_MIGRATION',
        targetMode,
        onlyExposed: params.onlyExposed !== false,
      });
    }
    if (method === 'requestBridgeDeposit') {
      const amountSats = Number(params.amountSats || 10000000);
      const route = String(params.route || 'QUANTUM_CHAIN').toUpperCase();
      const safeDeposit = {
        utxoId: params.utxoId || null,
        amountSats,
        proveStark: Boolean(params.proveStark),
        route,
        destChain: params.destChain || 'QUANTUM_CHAIN',
        destEvmAddress: params.destEvmAddress || '',
      };
      const approved = await requestApproval({
        action: 'BRIDGE_BTC_TO_PQ',
        origin,
        title,
        summary: `Bridge ${amountSats.toLocaleString()} sats BTC via ${route}`,
        details: safeDeposit,
      });
      if (!approved) throw new Error('Bridge deposit rejected');
      return handleUiMessage({ type: 'LSS_UI_BRIDGE_DEPOSIT', ...safeDeposit });
    }
    if (method === 'requestQuantumSwap') {
      const inAsset = String(params.inAsset || 'pqBTC');
      const outAsset = String(params.outAsset || 'tAAPL');
      const amountUnits = Number(params.amountUnits || 0);
      const destChain = String(params.destChain || 'QUANTUM_CHAIN').toUpperCase();
      const destAddress = String(params.destAddress || '').trim();
      if (destChain.startsWith('BITCOIN')) {
        enforceBip361SendPolicy(destAddress, {
          phase: settings.bip361Phase,
          network: settings.network,
          bip360MainnetActive: settings.bip360MainnetActive,
        });
      }
      const quote = await fetchJson(`${base}/api/pq-chain/bridge/quote`, {
        method: 'POST',
        body: { operation: 'SWAP', inAsset, outAsset, amountUnits },
      });
      const approved = await requestApproval({
        action: 'QUANTUM_BRIDGE_SWAP',
        origin,
        title,
        summary: `Swap ${amountUnits.toLocaleString()} ${inAsset} -> ~${Number(quote.estimatedOutUnits).toLocaleString()} ${outAsset} (${quote.quantumBps} bps)`,
        details: { ...params, quote },
      });
      if (!approved) throw new Error('Quantum swap rejected');
      return handleUiMessage({
        type: 'LSS_UI_SIGN_SEND_PQ_TX',
        txDraft: {
          txType: 'PQ_BRIDGE_SWAP',
          assetSymbol: inAsset,
          amountUnits,
          toAddress: destChain === 'QUANTUM_CHAIN' ? (destAddress || wallet.pqAddress) : '',
          destChain,
          destAddress: destChain === 'QUANTUM_CHAIN' ? '' : destAddress,
          memo: `SWAP_OUT:${outAsset}|quantum-15bps`,
        },
      });
    }

    throw new Error(`Unsupported window.quantumTeleportWallet method '${method}'`);
  }

  return {
    getSettings,
    ensureSessionLoaded,
    hasVaultStored,
    publicAccountView,
    handleUiMessage,
    handleDappRpc,
  };
}
