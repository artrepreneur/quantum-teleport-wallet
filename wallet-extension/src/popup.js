// Chrome MV3 & Full-Screen / Floating Plugin Controller (strict MV3 CSP compliant).

function bgCall(type, payload = {}) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(Object.assign({ type }, payload), (resp) => {
      if (chrome.runtime.lastError) {
        return reject(new Error(chrome.runtime.lastError.message));
      }
      if (!resp || !resp.ok) {
        return reject(new Error((resp && resp.error) || 'Extension error'));
      }
      resolve(resp.result);
    });
  });
}

let bannerTimer = null;
function showBanner(msg, isError = false) {
  const el = document.getElementById('banner-msg');
  el.textContent = msg;
  el.className = isError ? 'banner error' : 'banner';
  if (bannerTimer) clearTimeout(bannerTimer);
  bannerTimer = setTimeout(() => {
    el.className = 'banner hidden';
  }, 5000);
}

function showOnlyView(viewId) {
  for (const id of ['view-setup', 'view-unlock', 'view-approval', 'view-main']) {
    document.getElementById(id).classList.toggle('hidden', id !== viewId);
  }
  const inMain = viewId === 'view-main';
  document.getElementById('hdr-settings-btn').classList.toggle('hidden', !inMain);
  document.getElementById('hdr-lock-btn').classList.toggle('hidden', !inMain || Boolean(cachedAccount?.watchOnly));
}

function formatUnits(units, decimals = 8) {
  const num = Number(units || 0) / Math.pow(10, decimals);
  return num.toFixed(decimals);
}

function shortAddr(addr, head = 10, tail = 6) {
  const s = String(addr || '');
  if (s.length <= head + tail + 3) return s;
  return `${s.slice(0, head)}...${s.slice(-tail)}`;
}

let cachedAccount = null;
let cachedSnapshot = null;
let cachedSettings = null;
let pendingCreateMnemonic = '';
let activeReceiveType = 'btc';
let activeSendRail = 'btc';
let activeSwapRail = 'pq';
let userPickedBridgeMode = false;
let cachedL1SwapQuote = null;
let l1SwapExpiryTimer = null;
let btcAmountUnit = 'btc';
let lastBroadcastTxid = '';
let unlockResetConfirmTimer = null;
let settingsResetPending = false;
let settingsResetTimer = null;
let cachedPasskeyMeta = null;
let cachedAiEntries = [];
let cachedAiRails = {};
let cachedAiCatalog = null;
let cachedAiChatHistory = [];
let cachedAiKeyRevealed = '';
let lastUnsignedPsbtB64 = '';
let lastUnsignedPsbtTxid = '';
let verifiedSignedPsbt = '';
let watchReceiveDefaulted = false;

function base64ToUint8Array(b64) {
  const clean = String(b64 || '').trim().replace(/\s+/g, '');
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function uint8ArrayToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function isTopFullScreen() {
  const p = new URLSearchParams(window.location.search);
  return (window === window.top && p.get('full') === '1') || (window === window.top && window.innerWidth >= 640);
}

function syncFullscreenUi() {
  const p = new URLSearchParams(window.location.search);
  const full = p.get('full') === '1' || window.innerWidth >= 640;
  const embeddedDrawer = p.get('embed') === '1' && window !== window.top;
  document.body.classList.toggle('fullscreen-mode', full);
  document.body.classList.toggle('embedded-drawer', embeddedDrawer);
  const expandBtn = document.getElementById('hdr-expand-btn');
  if (expandBtn) {
    expandBtn.classList.toggle('hidden', isTopFullScreen() || embeddedDrawer);
  }
}

function applyDevModeUi(isDev) {
  const enabled = Boolean(isDev);
  document.body.classList.toggle('dev-mode', enabled);
  const hdrBtn = document.getElementById('hdr-dev-toggle');
  if (hdrBtn) hdrBtn.setAttribute('aria-pressed', enabled ? 'true' : 'false');
  const setChk = document.getElementById('set-dev-mode-toggle');
  if (setChk) setChk.checked = enabled;
  if (!enabled) {
    const panel = document.getElementById('btc-tech-panel');
    const localBtn = document.getElementById('btc-toggle-dev-local');
    if (panel) panel.classList.remove('open');
    if (localBtn) localBtn.textContent = 'Technical signing details \u2193';
  }
}

function renderWordGrid(containerEl, mnemonicStr) {
  if (!containerEl) return;
  const words = String(mnemonicStr || '').trim().split(/\s+/).filter(Boolean);
  containerEl.replaceChildren();
  words.forEach((word, i) => {
    const chip = document.createElement('div');
    chip.className = 'seed-chip';
    const num = document.createElement('span');
    num.className = 'seed-num';
    num.textContent = `${i + 1}.`;
    const w = document.createElement('span');
    w.className = 'seed-word';
    w.textContent = word;
    chip.append(num, w);
    containerEl.appendChild(chip);
  });
}

function renderQrInto(containerEl, payload) {
  if (!containerEl) return;
  const text = String(payload || '').trim();
  if (!text) {
    containerEl.textContent = '--';
    return;
  }
  const qrLib = globalThis.QRCode;
  if (!qrLib || typeof qrLib.toString !== 'function') {
    const fallback = document.createElement('div');
    fallback.className = 'muted mono';
    fallback.style.color = '#101112';
    fallback.textContent = shortAddr(text, 10, 8);
    containerEl.replaceChildren(fallback);
    return;
  }
  qrLib.toString(text, { type: 'svg', margin: 4, width: 180, color: { dark: '#101112', light: '#ffffff' } }, (err, svgString) => {
    if (err || !svgString) {
      containerEl.textContent = 'QR unavailable';
      return;
    }
    const parsed = new DOMParser().parseFromString(svgString, 'image/svg+xml');
    if (parsed && parsed.documentElement && parsed.documentElement.nodeName.toLowerCase() === 'svg') {
      containerEl.replaceChildren(document.importNode(parsed.documentElement, true));
    }
  });
}

function hideRevealedSeed() {
  const box = document.getElementById('revealed-seed-box');
  const grid = document.getElementById('revealed-seed-grid');
  const pw = document.getElementById('reveal-seed-pw');
  if (box) box.classList.add('hidden');
  if (grid) grid.replaceChildren();
  if (pw) pw.value = '';
}

function switchTab(tabName) {
  if (tabName !== 'settings') {
    hideRevealedSeed();
  }
  for (const b of document.querySelectorAll('.w-nav-btn')) {
    b.classList.toggle('active', b.dataset.tab === tabName);
  }
  for (const p of document.querySelectorAll('.tab-page')) {
    p.classList.toggle('active', p.id === `page-${tabName}`);
  }
  const scroller = document.querySelector('#view-main .tab-pages');
  if (scroller) scroller.scrollTop = 0;
  if (tabName === 'receive') {
    renderReceiveView();
  }
}

function getBtcSendSats() {
  const raw = document.getElementById('btc-send-amt')?.value;
  const num = Number(raw || 0);
  if (!Number.isFinite(num) || num <= 0) return 0;
  return btcAmountUnit === 'btc' ? Math.round(num * 1e8) : Math.round(num);
}

function setBtcSendSats(sats) {
  const input = document.getElementById('btc-send-amt');
  if (!input) return;
  const clean = Math.max(0, Math.round(Number(sats || 0)));
  if (btcAmountUnit === 'btc') {
    input.value = clean === 0 ? '' : (clean / 1e8).toFixed(8).replace(/\.?0+$/, '');
  } else {
    input.value = clean === 0 ? '' : String(clean);
  }
  updateBtcSendUsdAndSummary();
}

function isLiveEsploraNetwork(network) {
  const n = String(network || '').toLowerCase();
  return n === 'mainnet' || n === 'bitcoin' || n === 'testnet4' || n === 'testnet3' || n === 'testnet' || n === 'signet';
}

function isSafeExplorerUrl(url) {
  return typeof url === 'string' && /^https:\/\/mempool\.space\/(testnet4\/|testnet\/|signet\/)?tx\/[0-9a-f]{64}$/i.test(url);
}

function getSpotBtcUsd(snapshot) {
  const raw = snapshot?.oracleRates?.btcUsd;
  const num = Number(raw);
  return Number.isFinite(num) && num > 0 ? num : null;
}

function formatNetworkStatusName(network) {
  const n = String(network || '').toLowerCase();
  if (n === 'mainnet' || n === 'bitcoin') return 'Mainnet';
  if (n === 'testnet4') return 'Testnet4';
  if (n === 'testnet' || n === 'testnet3') return 'Testnet3';
  if (n === 'signet') return 'Signet';
  if (n === 'regtest') return 'Regtest';
  return 'Simnet';
}

function updateBtcSendUsdAndSummary() {
  const sats = getBtcSendSats();
  const btcUsd = getSpotBtcUsd(cachedSnapshot);
  const availSats = Number(cachedSnapshot?.btcBalance?.spendableSegwitSats || 0);
  const feeRate = Number(document.getElementById('btc-fee-rate')?.value || 5);
  const splitSel = Number(document.getElementById('airgap-change-splits')?.value || 3);
  const estOutputs = 1 + Math.max(1, Math.min(5, splitSel));
  const estFeeSats = Math.ceil((11 + 72 + estOutputs * 43) * feeRate);
  const estFeeUsd = btcUsd !== null ? `$${((estFeeSats / 1e8) * btcUsd).toFixed(2)} USD` : 'Fiat price unavailable';
  const sendUsdText = btcUsd !== null ? `\u2248 $${((sats / 1e8) * btcUsd).toFixed(2)} USD` : 'USD spot: \u2014';

  const usdEl = document.getElementById('btc-send-usd-preview');
  const noteEl = document.getElementById('btc-fee-est-note');
  const sumEl = document.getElementById('btc-send-summary');
  if (usdEl) usdEl.textContent = sendUsdText;
  if (noteEl) noteEl.textContent = `Available: ${formatUnits(availSats, 8)} BTC`;
  if (sumEl) {
    const shardNote = splitSel > 1
      ? ` Change auto-splits across up to ${splitSel} fresh shards (\u2265100k sats/ea).`
      : ' Change routes to 1 fresh address.';
    sumEl.textContent = `Est. fee ~${formatUnits(estFeeSats, 8)} BTC (${estFeeUsd}).${shardNote}`;
  }
}

function updateBtcSendPolicyBadge() {
  const pill = document.getElementById('btc-send-cls-pill');
  const toVal = document.getElementById('btc-send-to').value.trim();
  if (!pill) return;
  if (!toVal) {
    pill.textContent = 'Bitcoin Ready';
    pill.className = 'pill pill-net';
    return;
  }
  bgCall('LSS_UI_CLASSIFY_BTC_ADDRESS', { address: toVal })
    .then(({ classification }) => {
      if (!classification) return;
      const net = String(cachedSettings?.network || 'mainnet').toLowerCase();
      const isMainnet = net === 'mainnet' || net === 'bitcoin' || net === 'bc';
      if (/^SEGWIT_V/i.test(classification.type)) {
        pill.textContent = `${classification.type} Blocked`;
        pill.className = 'pill pill-danger';
      } else if (isMainnet && classification.hrp && classification.hrp !== 'bc') {
        pill.textContent = 'Wrong Network';
        pill.className = 'pill pill-danger';
      } else if (!isMainnet && classification.hrp === 'bc') {
        pill.textContent = 'Mainnet Addr';
        pill.className = 'pill pill-danger';
      } else if (classification.type === 'P2TR' || classification.type === 'P2PK') {
        pill.textContent = `${classification.type} Blocked`;
        pill.className = 'pill pill-danger';
      } else if (classification.type === 'P2PKH') {
        const strict = String(cachedSettings?.bip361Phase || 'PHASE_A').toUpperCase() !== 'OFF';
        pill.textContent = strict ? 'Legacy Blocked' : 'Legacy Warning';
        pill.className = strict ? 'pill pill-danger' : 'pill pill-warn';
      } else if (classification.type === 'P2MR' && (isMainnet || classification.hrp === 'bc')) {
        pill.textContent = 'Mainnet bc1z Locked';
        pill.className = 'pill pill-danger';
      } else {
        pill.textContent = `${classification.type} Valid`;
        pill.className = 'pill pill-ok';
      }
    })
    .catch(() => {
      pill.textContent = 'Check Address';
      pill.className = 'pill pill-warn';
    });
}

function renderReceiveView() {
  if (!cachedAccount) return;
  const isLiveNet = isLiveEsploraNetwork(cachedSettings?.network) || cachedSettings?.btcBackendMode === 'ESPLORA_HTTP';
  const isMainnetLockedP2mr = cachedSettings?.network === 'mainnet' && !cachedSettings?.bip360MainnetActive;
  const p2mrTabBtn = document.querySelector('#receive-mode-tabs [data-recv-type="p2mr"]');
  if (p2mrTabBtn) {
    p2mrTabBtn.classList.toggle('hidden', isMainnetLockedP2mr && !cachedSettings?.developerMode);
  }
  if (isMainnetLockedP2mr && activeReceiveType === 'p2mr' && !cachedSettings?.developerMode) {
    activeReceiveType = 'btc';
  }
  for (const btn of document.querySelectorAll('#receive-mode-tabs .tab-mini-btn')) {
    btn.classList.toggle('active', btn.dataset.recvType === activeReceiveType);
  }
  const titleEl = document.getElementById('receive-card-title');
  if (titleEl) titleEl.textContent = cachedAccount.watchOnly ? 'Receive to Cold Vault' : 'Receive to Hot Wallet';
  const pill = document.getElementById('receive-net-pill');
  const sub = document.getElementById('receive-subtitle');
  const warn = document.getElementById('receive-p2mr-warn');
  const testnet4Note = document.getElementById('receive-testnet4-note');
  const addrEl = document.getElementById('receive-addr-val');
  const pathEl = document.getElementById('receive-path-note');
  const freshBtn = document.getElementById('receive-fresh-btn');
  const copyBtn = document.getElementById('receive-copy-btn');
  const faucetBtn = document.getElementById('receive-faucet-btn');
  const qrBox = document.getElementById('receive-qr-box');

  const pqOffline = Boolean(cachedSnapshot && cachedSnapshot.pqChainOnline === false);
  let address = cachedAccount.btcSegwitAddress;
  let qrPayload = `bitcoin:${address}`;
  if (activeReceiveType === 'pq') {
    address = cachedAccount.pqAddress;
    qrPayload = address;
    pill.textContent = pqOffline ? 'FIPS 205 ID' : 'PQ Chain';
    sub.textContent = pqOffline
      ? 'Locally derived NIST FIPS 205 (SLH-DSA-SHA2-128s) identity. On-chain pqBTC transfers open in Phase 2 Public Testnet.'
      : 'Receive pqBTC, tAAPL, or tNVDA on the NIST FIPS 205 Quantum Chain.';
    warn.classList.add('hidden');
    if (testnet4Note) testnet4Note.classList.add('hidden');
    freshBtn.classList.add('hidden');
    if (copyBtn) copyBtn.disabled = false;
    pathEl.textContent = 'SLH-DSA-SHA2-128s Bech32m';
  } else if (activeReceiveType === 'bunker') {
    address = cachedAccount.btcP2wshAddress;
    qrPayload = `bitcoin:${address}`;
    const bunkerLocked = cachedSettings?.bunkerSpendLocked !== false;
    pill.textContent = bunkerLocked ? '256-bit SHA256 · Locked' : '256-bit SHA256 · P2WSH';
    sub.textContent =
      'Self-custodial L1 Quantum Bunker (256-bit SHA256 P2WSH). Keeps pubkeys behind a 128-bit preimage hash; spend-locked against accidental sends until BIP-360 activates.';
    warn.classList.add('hidden');
    if (testnet4Note) testnet4Note.classList.add('hidden');
    freshBtn.classList.remove('hidden');
    if (copyBtn) copyBtn.disabled = false;
    pathEl.textContent = `${cachedAccount.btcPath || "m/84'/0'/0'/0/0"} (1-of-1 P2WSH)`;
  } else if (activeReceiveType === 'p2mr') {
    address = cachedAccount.btcP2mrAddress;
    qrPayload = `bitcoin:${address}`;
    pill.textContent = isMainnetLockedP2mr ? 'Locked on Mainnet' : 'BIP 360';
    sub.textContent = isMainnetLockedP2mr
      ? 'BIP-360 (bc1z) is NOT activated on Bitcoin Mainnet. QR and copy are locked to protect your funds.'
      : isLiveNet
        ? 'Experimental witness v2 address (test environment only; not for mainnet funds).'
        : 'Experimental BIP-360 P2MR witness v2 test address (Simnet / Regtest only — do not use for mainnet funds).';
    warn.classList.toggle('hidden', !isMainnetLockedP2mr);
    if (testnet4Note) testnet4Note.classList.add('hidden');
    freshBtn.classList.add('hidden');
    if (copyBtn) copyBtn.disabled = isMainnetLockedP2mr;
    pathEl.textContent = 'BIP-360 P2MR Merkle Root';
  } else {
    pill.textContent = isLiveNet ? `${formatNetworkStatusName(cachedSettings?.network)} BTC` : 'SegWit L1';
    sub.textContent = `Only send Bitcoin (BTC) on ${formatNetworkStatusName(cachedSettings?.network)} to this SegWit address.`;
    warn.classList.add('hidden');
    if (testnet4Note) {
      testnet4Note.classList.toggle('hidden', String(cachedSettings?.network || '').toLowerCase() !== 'testnet4');
    }
    freshBtn.classList.remove('hidden');
    if (copyBtn) copyBtn.disabled = false;
    pathEl.textContent = cachedAccount.btcPath || "m/84'/1'/0'/0/0";
  }

  addrEl.textContent = address || '--';
  if (activeReceiveType === 'p2mr' && isMainnetLockedP2mr) {
    qrBox.replaceChildren();
    const lockNote = document.createElement('div');
    lockNote.className = 'muted';
    lockNote.style.padding = '16px';
    lockNote.style.textAlign = 'center';
    lockNote.textContent = 'Mainnet bc1z QR disabled until Bitcoin consensus activates BIP-360.';
    qrBox.appendChild(lockNote);
  } else {
    renderQrInto(qrBox, qrPayload);
  }

  if (faucetBtn) {
    faucetBtn.classList.toggle('hidden', isLiveNet);
  }
}

function renderBuyView() {
  if (!cachedAccount) return;
  const net = String(cachedSettings?.network || 'mainnet');
  const pill = document.getElementById('buy-net-pill');
  const warn = document.getElementById('buy-non-mainnet-warn');
  const addrEl = document.getElementById('buy-btc-addr');
  if (pill) {
    pill.textContent = `${formatNetworkStatusName(net)} BTC`;
    pill.className = net === 'mainnet' ? 'pill pill-ok' : 'pill pill-warn';
  }
  if (warn) warn.classList.toggle('hidden', net === 'mainnet');
  if (addrEl) {
    const buyAddr = cachedAccount.watchOnly && cachedAccount.btcP2wshAddress
      ? cachedAccount.btcP2wshAddress
      : cachedAccount.btcSegwitAddress;
    addrEl.textContent = buyAddr || '--';
  }
}

let cachedActiveAiInvoice = null;
let cachedActiveAiFundingQuote = null;
let cachedActiveAiRail = 'btc';

function bytesToHexLocal(bytes) {
  return Array.from(new Uint8Array(bytes)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytesLocal(hex) {
  const clean = String(hex || '').trim().replace(/^0x/i, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function assertPasskeyPrf(meta) {
  if (!window.PublicKeyCredential || !navigator.credentials?.get) {
    throw new Error('Passkeys (WebAuthn) are not supported in this browser context');
  }
  if (!meta?.credentialIdHex || !meta?.prfSaltHex) {
    throw new Error('Passkey metadata incomplete');
  }
  const challenge = new Uint8Array(32);
  window.crypto.getRandomValues(challenge);
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      rpId: meta.rpId || 'teleporter.finance',
      allowCredentials: [{ id: hexToBytesLocal(meta.credentialIdHex), type: 'public-key' }],
      userVerification: 'required',
      timeout: 60000,
      extensions: {
        prf: {
          eval: { first: hexToBytesLocal(meta.prfSaltHex) },
        },
      },
    },
  });
  const ext = assertion?.getClientExtensionResults?.() || {};
  const first = ext?.prf?.results?.first;
  if (!first) {
    throw new Error('This authenticator did not return WebAuthn PRF output. Unlock with your Vault Password instead.');
  }
  return bytesToHexLocal(first);
}

async function enrollPasskeyPrfCredential() {
  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    throw new Error('Passkeys (WebAuthn) are not supported in this browser context');
  }
  const challenge = new Uint8Array(32);
  const userId = new Uint8Array(16);
  const prfSalt = new Uint8Array(32);
  window.crypto.getRandomValues(challenge);
  window.crypto.getRandomValues(userId);
  window.crypto.getRandomValues(prfSalt);

  const rpId = window.location.protocol.startsWith('http') ? window.location.hostname : 'teleporter.finance';
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Quantum Teleport Wallet', id: rpId },
      user: {
        id: userId,
        name: 'vault@teleporter.finance',
        displayName: 'Quantum Teleport Vault',
      },
      challenge,
      pubKeyCredParams: [
        { alg: -7, type: 'public-key' },
        { alg: -257, type: 'public-key' },
      ],
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
      timeout: 60000,
      attestation: 'none',
      extensions: {
        prf: { eval: { first: prfSalt } },
      },
    },
  });
  if (!cred || !cred.rawId) {
    throw new Error('Passkey creation cancelled');
  }
  const credentialIdHex = bytesToHexLocal(cred.rawId);
  const prfSaltHex = bytesToHexLocal(prfSalt);
  const ext = cred.getClientExtensionResults?.() || {};
  let first = ext?.prf?.results?.first;
  if (!first && ext?.prf?.enabled) {
    const challenge2 = new Uint8Array(32);
    window.crypto.getRandomValues(challenge2);
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: challenge2,
        rpId,
        allowCredentials: [{ id: cred.rawId, type: 'public-key' }],
        userVerification: 'required',
        timeout: 60000,
        extensions: { prf: { eval: { first: prfSalt } } },
      },
    });
    first = assertion?.getClientExtensionResults?.()?.prf?.results?.first;
  }
  if (!first) {
    throw new Error('Your authenticator does not support the WebAuthn PRF extension needed to wrap keys locally. Password unlock remains active.');
  }
  return {
    rpId,
    credentialIdHex,
    prfSaltHex,
    prfKeyHex: bytesToHexLocal(first),
    label: 'Device Passkey',
  };
}

function toggleAiCustomUrlsWrap() {
  const sel = document.getElementById('ai-key-provider');
  const wrap = document.getElementById('ai-custom-urls-wrap');
  const creditWrap = document.getElementById('ai-key-credit-id-wrap');
  if (wrap && sel) wrap.classList.toggle('hidden', sel.value !== 'custom');
  if (creditWrap && sel) creditWrap.classList.toggle('hidden', sel.value !== 'ppq');
}

function syncAiPayRailUi() {
  const sel = document.getElementById('ai-pay-rail');
  const rail = sel ? sel.value : 'btc';
  cachedActiveAiRail = rail;
  const railCfg = cachedAiRails[rail] || null;
  const pill = document.getElementById('ai-pay-rail-pill');
  const refundWrap = document.getElementById('ai-pay-refund-wrap');
  const refundInput = document.getElementById('ai-pay-refund-addr');
  const usdInput = document.getElementById('ai-buy-usd');
  const preset5 = document.getElementById('ai-preset-5');
  const createBtn = document.getElementById('ai-create-invoice-btn');

  if (pill) pill.textContent = railCfg ? railCfg.symbol : (rail === 'btc-lightning' ? 'BTC-LN' : 'BTC');
  const needsCrossChain = rail !== 'btc' && rail !== 'btc-lightning';
  if (refundWrap) refundWrap.classList.toggle('hidden', !needsCrossChain);
  if (refundInput) {
    refundInput.placeholder = rail.startsWith('sol')
      ? 'Your Solana address (for refund safety)'
      : 'Your 0x... Ethereum / Base refund address';
  }
  if (preset5) preset5.classList.toggle('hidden', rail !== 'btc-lightning');
  if (usdInput) {
    const minUsd = railCfg ? railCfg.minUsd : (rail === 'btc-lightning' ? 1 : rail === 'btc' ? 10 : 12);
    usdInput.min = String(minUsd);
    if (Number(usdInput.value || 0) < minUsd) {
      usdInput.value = String(Math.max(10, minUsd));
    }
  }
  if (createBtn) {
    createBtn.textContent = rail === 'btc'
      ? 'Create BTC Invoice'
      : rail === 'btc-lightning'
        ? 'Create Lightning Invoice'
        : `Get ${(railCfg?.symbol || rail).toUpperCase()} Quote & Invoice`;
  }
}

function renderActiveAiKeyBar(selectedEntry) {
  const bar = document.getElementById('ai-active-key-bar');
  const valEl = document.getElementById('ai-active-key-val');
  const urlEl = document.getElementById('ai-active-base-url');
  const toggleBtn = document.getElementById('ai-active-key-toggle-btn');
  const scopedForm = document.getElementById('ai-scoped-key-form');
  if (!bar) return;

  cachedAiKeyRevealed = '';
  if (!selectedEntry) {
    bar.classList.add('hidden');
    if (scopedForm) scopedForm.classList.add('hidden');
    return;
  }
  bar.classList.remove('hidden');
  if (valEl) valEl.textContent = selectedEntry.maskedKey || 'sk-••••';
  if (urlEl) urlEl.textContent = selectedEntry.openaiBaseUrl || selectedEntry.anthropicBaseUrl || selectedEntry.geminiBaseUrl || 'Custom';
  if (toggleBtn) toggleBtn.textContent = 'Show Key';
  if (scopedForm) scopedForm.classList.toggle('hidden', !(selectedEntry.provider === 'ppq' && selectedEntry.hasCreditId));
}

function renderAiChatThread() {
  const thread = document.getElementById('ai-chat-thread');
  if (!thread) return;
  if (cachedAiChatHistory.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'muted';
    empty.textContent = 'Select any provider & model above and send a message. Multi-turn context stays in this thread.';
    thread.replaceChildren(empty);
    return;
  }
  thread.replaceChildren();
  for (const msg of cachedAiChatHistory) {
    const box = document.createElement('div');
    box.className = `ai-chat-msg ${msg.role === 'user' ? 'user' : 'assistant'}`;
    const roleEl = document.createElement('div');
    roleEl.className = 'ai-chat-role';
    roleEl.textContent = msg.role === 'user' ? 'You' : (msg.model || 'Assistant');
    const bodyEl = document.createElement('div');
    bodyEl.textContent = msg.content;
    box.append(roleEl, bodyEl);
    thread.appendChild(box);
  }
  thread.scrollTop = thread.scrollHeight;
}

function updateSelectedModelMeta() {
  const modelSel = document.getElementById('ai-query-model');
  const metaEl = document.getElementById('ai-query-model-meta');
  if (!modelSel || !metaEl) return;
  const id = modelSel.value;
  const found = (cachedAiCatalog?.models || []).find((m) => m.id === id);
  if (!found) {
    metaEl.textContent = cachedAiCatalog?.live ? 'Live catalog ready' : 'Using offline starter models';
    return;
  }
  const parts = [];
  if (found.owner) parts.push(found.owner);
  if (found.contextLength) parts.push(`${Math.round(found.contextLength / 1000)}k ctx`);
  if (found.inputPer1M !== null && found.outputPer1M !== null) {
    parts.push(`$${found.inputPer1M}/$${found.outputPer1M} per 1M tok`);
  }
  metaEl.textContent = parts.join(' \u00b7 ') || found.id;
}

function renderAiModelDropdown() {
  const provSel = document.getElementById('ai-query-provider');
  const searchEl = document.getElementById('ai-query-model-search');
  const modelSel = document.getElementById('ai-query-model');
  if (!modelSel) return;

  const catalogModels = cachedAiCatalog?.models || [];
  const chosenOwner = provSel ? provSel.value : 'ALL';
  const query = String(searchEl?.value || '').trim().toLowerCase();
  const prevModel = modelSel.value;

  const filtered = catalogModels.filter((m) => {
    if (chosenOwner !== 'ALL' && m.owner !== chosenOwner) return false;
    if (query) {
      const hay = `${m.id} ${m.name} ${m.owner}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  modelSel.replaceChildren();
  if (filtered.length === 0) {
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = 'No matching models';
    modelSel.appendChild(opt);
  } else {
    for (const m of filtered.slice(0, 250)) {
      const opt = document.createElement('option');
      opt.value = m.id;
      opt.textContent = m.label || `${m.owner} \u2022 ${m.name}`;
      modelSel.appendChild(opt);
    }
    if (prevModel && filtered.some((m) => m.id === prevModel)) {
      modelSel.value = prevModel;
    } else {
      modelSel.value = filtered[0].id;
    }
  }
  updateSelectedModelMeta();
}

async function loadAiModelCatalogForActiveEntry(selectedEntry) {
  const provSel = document.getElementById('ai-query-provider');
  const provider = selectedEntry?.provider || 'ppq';
  try {
    const res = await bgCall('LSS_UI_AI_LIST_MODELS', { id: selectedEntry?.id || '', provider });
    cachedAiCatalog = res;
    if (provSel && Array.isArray(res?.owners)) {
      const prevOwner = provSel.value || 'ALL';
      provSel.replaceChildren();
      const allOpt = document.createElement('option');
      allOpt.value = 'ALL';
      allOpt.textContent = `All Providers (${res.models?.length || 0})`;
      provSel.appendChild(allOpt);
      for (const owner of res.owners) {
        const cnt = res.ownerCounts?.[owner] || '';
        const opt = document.createElement('option');
        opt.value = owner;
        opt.textContent = cnt ? `${owner} (${cnt})` : owner;
        provSel.appendChild(opt);
      }
      if (prevOwner === 'ALL' || res.owners.includes(prevOwner)) {
        provSel.value = prevOwner;
      }
    }
    renderAiModelDropdown();
  } catch (_) {
    updateSelectedModelMeta();
  }
}

function renderActiveAiInvoice(inv, fundingQuote = null, rail = 'btc') {
  cachedActiveAiInvoice = inv;
  cachedActiveAiFundingQuote = fundingQuote || null;
  cachedActiveAiRail = rail || inv?.rail || 'btc';

  const card = document.getElementById('ai-invoice-card');
  const dueEl = document.getElementById('ai-inv-btc-due');
  const addrEl = document.getElementById('ai-inv-addr');
  const routeNoteEl = document.getElementById('ai-inv-route-note');
  const sendBtn = document.getElementById('ai-inv-prefill-send-btn');
  const copyAddrBtn = document.getElementById('ai-inv-copy-addr-btn');
  if (!card || !inv) return;

  if (fundingQuote && fundingQuote.depositAddress) {
    const railCfg = cachedAiRails[cachedActiveAiRail] || {};
    if (dueEl) dueEl.textContent = `Send ${fundingQuote.amountInFormatted} ${railCfg.symbol || cachedActiveAiRail.toUpperCase()} (~$${Number(inv.amountUsd).toFixed(0)})`;
    if (addrEl) addrEl.textContent = fundingQuote.depositAddress;
    if (routeNoteEl) {
      routeNoteEl.textContent = `Routes via NEAR Intents to BTC invoice (${inv.cryptoAmountDue} BTC). Est. ~${Math.max(1, Math.round((fundingQuote.timeEstimateSec || 420) / 60))} min.`;
    }
    if (sendBtn) sendBtn.classList.add('hidden');
    if (copyAddrBtn) copyAddrBtn.textContent = 'Copy Deposit Addr';
  } else if (inv.lightningInvoice) {
    if (dueEl) dueEl.textContent = `${inv.cryptoAmountDue} BTC Lightning (~$${Number(inv.amountUsd).toFixed(2)})`;
    if (addrEl) addrEl.textContent = inv.lightningInvoice;
    if (routeNoteEl) routeNoteEl.textContent = 'Pay with any Bitcoin Lightning wallet or scan Hosted QR.';
    if (sendBtn) sendBtn.classList.add('hidden');
    if (copyAddrBtn) copyAddrBtn.textContent = 'Copy Lightning Inv';
  } else {
    if (dueEl) dueEl.textContent = `${inv.cryptoAmountDue} BTC (~$${Number(inv.amountUsd).toFixed(0)})`;
    if (addrEl) addrEl.textContent = inv.paymentAddress;
    if (routeNoteEl) routeNoteEl.textContent = 'Send exact BTC L1 amount from your Quantum Wallet or copy address.';
    if (sendBtn) sendBtn.classList.remove('hidden');
    if (copyAddrBtn) copyAddrBtn.textContent = 'Copy Address';
  }

  const pill = document.getElementById('ai-inv-status-pill');
  if (pill) {
    pill.textContent = inv.paid ? 'Paid' : 'Unpaid';
    pill.className = inv.paid ? 'pill pill-ok' : 'pill pill-warn';
  }
  const qrBtn = document.getElementById('ai-inv-qr-btn');
  if (qrBtn) {
    qrBtn.classList.toggle('hidden', !(inv.checkoutUrl && inv.checkoutUrl.startsWith('https://')));
  }
  card.classList.remove('hidden');
}

async function refreshActiveAiBalance() {
  const pill = document.getElementById('ai-balance-pill');
  const activeSel = document.getElementById('ai-active-account');
  const selectedId = activeSel ? activeSel.value : '';
  const selectedEntry = cachedAiEntries.find((e) => e.id === selectedId) || null;
  renderActiveAiKeyBar(selectedEntry);
  if (!pill) return;
  if (!cachedAccount || !selectedId) {
    pill.textContent = '$0.00 USD';
    pill.className = 'pill pill-net';
    return;
  }
  try {
    const res = await bgCall('LSS_UI_AI_GET_BALANCE', { id: selectedId });
    if (typeof res?.balanceUsd === 'number') {
      const usd = res.balanceUsd;
      pill.textContent = `$${usd.toFixed(usd >= 1 || usd === 0 ? 2 : 4)} USD`;
      pill.className = usd > 0 ? 'pill pill-ok' : 'pill pill-warn';
    } else {
      pill.textContent = 'Key Only';
      pill.className = 'pill pill-net';
    }
  } catch (err) {
    pill.textContent = 'Balance n/a';
    pill.className = 'pill pill-net';
  }
}

async function copyAiSnippet(id, kind, successLabel) {
  try {
    const res = await bgCall('LSS_UI_AI_REVEAL_KEY', { id });
    let text = '';
    if (kind === 'key') {
      text = res.entry?.apiKey || '';
    } else if (kind === 'openai') {
      text = res.snippets?.openaiEnv || '';
    } else if (kind === 'claude') {
      text = res.snippets?.claudeSettingsJson || res.snippets?.claudeCodeEnv || '';
    } else if (kind === 'antigravity') {
      text = res.snippets?.antigravityCliEnv || '';
    }
    if (!text) {
      throw new Error(res.snippets?.antigravityNote || 'Snippet unavailable for this provider');
    }
    await navigator.clipboard.writeText(text);
    showBanner(`${successLabel} copied to clipboard!`);
  } catch (err) {
    showBanner(err.message, true);
  }
}

async function renderAiView() {
  const listEl = document.getElementById('ai-keys-list');
  const countPill = document.getElementById('ai-vault-count-pill');
  const activeSel = document.getElementById('ai-active-account');
  toggleAiCustomUrlsWrap();
  syncAiPayRailUi();
  renderAiChatThread();
  if (!listEl) return;
  if (!cachedAccount) {
    if (countPill) countPill.textContent = '0 keys';
    return;
  }
  try {
    const prevSelected = activeSel ? activeSel.value : '';
    const res = await bgCall('LSS_UI_AI_LIST_KEYS');
    const entries = Array.isArray(res?.entries) ? res.entries : [];
    cachedAiEntries = entries;
    if (res?.rails) cachedAiRails = res.rails;
    syncAiPayRailUi();
    if (countPill) {
      countPill.textContent = `${entries.length} ${entries.length === 1 ? 'key' : 'keys'}`;
    }
    if (activeSel) {
      activeSel.replaceChildren();
      if (entries.length === 0) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'No AI key yet — click Get Instant Key';
        activeSel.appendChild(opt);
      } else {
        for (const item of entries) {
          const opt = document.createElement('option');
          opt.value = item.id;
          opt.textContent = `${item.label} (${item.maskedKey})`;
          activeSel.appendChild(opt);
        }
        if (prevSelected && entries.some((e) => e.id === prevSelected)) {
          activeSel.value = prevSelected;
        } else {
          activeSel.value = entries[0].id;
        }
      }
    }
    const chosenEntry = entries.find((e) => e.id === activeSel?.value) || entries[0] || null;
    await refreshActiveAiBalance();
    await loadAiModelCatalogForActiveEntry(chosenEntry);

    if (entries.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'muted';
      empty.textContent = 'No AI keys stored yet.';
      listEl.replaceChildren(empty);
      return;
    }

    listEl.replaceChildren();
    for (const item of entries) {
      const card = document.createElement('div');
      card.className = 'utxo-item';

      const top = document.createElement('div');
      top.className = 'utxo-top';
      const title = document.createElement('strong');
      title.textContent = item.label || item.providerName || item.provider;

      const keyPill = document.createElement('span');
      keyPill.className = 'pill pill-net mono';
      keyPill.textContent = item.maskedKey || '••••';
      top.append(title, keyPill);

      const sub = document.createElement('div');
      sub.className = 'muted';
      sub.textContent = `${item.providerName || item.provider}`;

      const btnRow = document.createElement('div');
      btnRow.style.display = 'flex';
      btnRow.style.flexWrap = 'wrap';
      btnRow.style.gap = '6px';
      btnRow.style.marginTop = '6px';

      const copyKeyBtn = document.createElement('button');
      copyKeyBtn.type = 'button';
      copyKeyBtn.className = 'btn-copy';
      copyKeyBtn.textContent = 'Copy Key';
      copyKeyBtn.addEventListener('click', () => copyAiSnippet(item.id, 'key', 'API Key'));
      btnRow.appendChild(copyKeyBtn);

      if (item.supportsOpenAi) {
        const openaiBtn = document.createElement('button');
        openaiBtn.type = 'button';
        openaiBtn.className = 'btn-copy';
        openaiBtn.textContent = 'OpenAI Env';
        openaiBtn.addEventListener('click', () => copyAiSnippet(item.id, 'openai', 'OpenAI Env'));
        btnRow.appendChild(openaiBtn);
      }
      if (item.supportsClaudeCode) {
        const claudeBtn = document.createElement('button');
        claudeBtn.type = 'button';
        claudeBtn.className = 'btn-copy';
        claudeBtn.textContent = 'Claude Code';
        claudeBtn.addEventListener('click', () => copyAiSnippet(item.id, 'claude', 'Claude Code JSON'));
        btnRow.appendChild(claudeBtn);
      }
      if (item.supportsAntigravityCli) {
        const agyBtn = document.createElement('button');
        agyBtn.type = 'button';
        agyBtn.className = 'btn-copy';
        agyBtn.textContent = 'Antigravity CLI';
        agyBtn.addEventListener('click', () => copyAiSnippet(item.id, 'antigravity', 'Antigravity CLI Env'));
        btnRow.appendChild(agyBtn);
      }

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn-copy';
      delBtn.textContent = 'Delete';
      delBtn.addEventListener('click', async () => {
        try {
          await bgCall('LSS_UI_AI_DELETE_KEY', { id: item.id });
          showBanner('Removed encrypted AI key');
          await renderAiView();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      btnRow.appendChild(delBtn);

      card.append(top, sub, btnRow);
      listEl.appendChild(card);
    }
  } catch (err) {
    showBanner(err.message, true);
  }
}

function getFriendlyExposureBadge(audit) {
  if (!audit) return { label: 'Not assessed', cls: 'pill-net' };
  if (audit.addressType === 'P2TR') return { label: 'Public key exposed (Taproot)', cls: 'pill-danger' };
  if (audit.addressType === 'P2PK' || audit.addressType === 'P2PKH') return { label: 'Public key exposed (Legacy)', cls: 'pill-danger' };
  if (audit.riskLevel === 'QUANTUM_READY' || audit.addressType === 'P2MR') return { label: 'Experimental P2MR (Test)', cls: 'pill-info' };
  if (audit.riskLevel === 'HIGH' || audit.exposureClass === 'EXPOSED_LONG') return { label: 'Public key exposed (Reused)', cls: 'pill-warn' };
  return { label: 'Pubkey not observed on-chain', cls: 'pill-net' };
}

function formatFriendlyActivity(t, isL1) {
  if (isL1) {
    const isIncoming = t.direction === 'IN';
    const confLabel = t.confirmed === false
      ? 'Pending mempool'
      : (t.blockHeight ? `Block #${t.blockHeight}` : (t.backend || 'L1'));
    return {
      title: isIncoming ? 'Received Bitcoin' : 'Sent Bitcoin',
      amount: `${isIncoming ? '+' : '-'}${formatUnits(t.totalOutSats || 0, 8)} BTC`,
      badgeClass: isIncoming ? 'pill-ok' : 'pill-net',
      shortMeta: `${confLabel} \u2022 ${shortAddr(t.txid, 10, 6)}`,
      devMeta: `Block #${t.blockHeight ?? '--'} \u2022 ${t.vbytes || '-'} vB \u2022 fee ${t.feeSats ?? '-'} sats \u2022 ${t.txid}`,
      explorerUrl: isSafeExplorerUrl(t.explorerUrl) ? t.explorerUrl : null,
    };
  }
  const type = t.txType || t.type || '';
  const sym = t.assetSymbol || 'pqBTC';
  const units = Number(t.amountUnits || 0);
  const amtText = sym === 'pqBTC' ? `${formatUnits(units, 8)} pqBTC` : `${units.toLocaleString()} ${sym}`;
  let title = 'Quantum Transfer';
  if (type === 'PQ_WRAP_MINT' || type === 'WRAP_DEPOSIT') title = 'Wrapped BTC \u2192 pqBTC';
  else if (type === 'PQ_BRIDGE_SWAP') title = 'Quantum Swap';
  else if (type === 'PQ_UNWRAP_TO_BTC') title = 'Unwrapped to BTC';
  return {
    title,
    amount: amtText,
    badgeClass: 'pill-ok',
    shortMeta: `Block #${t.blockHeight || '--'}`,
    devMeta: `PQ Blk #${t.blockHeight || '--'} \u2022 ${type} \u2022 ${t.txDigestHex || t.id || ''}`,
  };
}

function renderMainState(state) {
  const { account, settings, chainSnapshot } = state;
  cachedAccount = account;
  cachedSnapshot = chainSnapshot;
  cachedSettings = settings;

  applyDevModeUi(Boolean(settings.developerMode));

  document.getElementById('hdr-net-pill').textContent = settings.network;
  document.getElementById('backup-reminder-btn').classList.toggle('hidden', Boolean(settings.seedBackedUp));

  const backupPill = document.getElementById('settings-backup-pill');
  if (backupPill) {
    backupPill.textContent = settings.seedBackedUp ? 'Backed Up' : 'Not Verified';
    backupPill.className = settings.seedBackedUp ? 'pill pill-ok' : 'pill pill-warn';
  }
  const kdfPill = document.getElementById('settings-kdf-pill');
  if (kdfPill) {
    const iters = Number(state.vaultKdfIterations || 600000);
    if (state.vaultNeedsUpgrade) {
      kdfPill.textContent = `Legacy ${Math.round(iters / 1000)}k \u2014 Upgrade`;
      kdfPill.className = 'pill pill-warn';
    } else {
      kdfPill.textContent = `PBKDF2 ${Math.round(iters / 1000)}k`;
      kdfPill.className = 'pill pill-ok';
    }
  }
  cachedPasskeyMeta = state.passkeyMeta || null;
  const pkPill = document.getElementById('settings-passkey-pill');
  const pkDesc = document.getElementById('settings-passkey-desc');
  const pkEnrollForm = document.getElementById('passkey-enroll-form');
  const pkDisableBtn = document.getElementById('passkey-disable-btn');
  if (pkPill) {
    pkPill.textContent = state.hasPasskey ? 'Enabled' : 'Not Set';
    pkPill.className = state.hasPasskey ? 'pill pill-ok' : 'pill pill-net';
  }
  if (pkDesc) {
    pkDesc.textContent = state.hasPasskey
      ? `Passkey unlock is active (${state.passkeyMeta?.rpId || 'teleporter.finance'}). Your Vault Password and recovery phrase remain valid anytime.`
      : 'Enroll Touch ID, Face ID, or Windows Hello (WebAuthn PRF) as a fast alternative to your vault password. Your password and recovery phrase remain valid anytime.';
  }
  if (pkEnrollForm) pkEnrollForm.classList.toggle('hidden', Boolean(state.hasPasskey));
  if (pkDisableBtn) pkDisableBtn.classList.toggle('hidden', !state.hasPasskey);

  const isWatchOnly = Boolean(account.watchOnly);
  if (isWatchOnly && !watchReceiveDefaulted) {
    activeReceiveType = 'bunker';
    watchReceiveDefaulted = true;
  } else if (!isWatchOnly) {
    watchReceiveDefaulted = false;
  }
  const hdrLockBtn = document.getElementById('hdr-lock-btn');
  if (hdrLockBtn) hdrLockBtn.classList.toggle('hidden', isWatchOnly);
  const btcModeTag = document.getElementById('asset-btc-mode-tag');
  if (btcModeTag) btcModeTag.textContent = isWatchOnly ? 'Cold Vault (Watch-Only)' : 'Hot Wallet';
  const sendSubmitBtn = document.getElementById('btc-send-submit-btn');
  if (sendSubmitBtn) sendSubmitBtn.textContent = isWatchOnly ? 'Build Unsigned PSBT (Air-Gapped)' : 'Send Bitcoin';
  const airgapCard = document.getElementById('airgap-psbt-card');
  if (airgapCard) airgapCard.classList.toggle('hidden', !isWatchOnly && !lastUnsignedPsbtB64);

  const coldCard = document.getElementById('settings-cold-vault-card');
  const pkCard = document.getElementById('settings-passkey-card');
  const pwCard = document.getElementById('settings-password-card');
  const seedCard = document.getElementById('settings-seed-card');
  if (coldCard) coldCard.classList.toggle('hidden', !isWatchOnly);
  if (pkCard) pkCard.classList.toggle('hidden', isWatchOnly);
  if (pwCard) pwCard.classList.toggle('hidden', isWatchOnly);
  if (seedCard) seedCard.classList.toggle('hidden', isWatchOnly);
  if (isWatchOnly) {
    const isHardened = account.watchMode === 'HARDENED_SHARDS';
    const modePill = document.getElementById('settings-cold-mode-pill');
    const descEl = document.getElementById('settings-cold-desc');
    const keyLbl = document.getElementById('settings-cold-key-lbl');
    const extEl = document.getElementById('settings-cold-extpub');
    const fpEl = document.getElementById('settings-cold-fp');
    const shardsEl = document.getElementById('settings-cold-shards');
    if (modePill) modePill.textContent = isHardened ? 'Hardened Shards (0 zpub)' : '0 Private Keys';
    if (descEl) {
      descEl.textContent = isHardened
        ? 'Hardened Shards mode: zero zpub chain code and zero private keys exist in Chrome. Cracking one spent key cannot derive any sibling shard.'
        : 'Extended PubKey mode: zero private keys exist in Chrome. Upgrade to Hardened Shards JSON for complete cryptographic shard isolation.';
    }
    if (keyLbl) keyLbl.textContent = isHardened ? 'Active Shard Receive Address (P2WSH)' : 'Account Extended Public Key';
    if (extEl) extEl.textContent = isHardened ? (account.btcP2wshAddress || '--') : (account.extPub || '--');
    if (fpEl) fpEl.textContent = `Master Fingerprint: ${account.masterFingerprintHex || 'none'}`;
    if (shardsEl) {
      if (isHardened) {
        const remRecv = Math.max(0, Number(account.shardReceiveCount || 0) - Number(account.btcIndex || 0));
        const remChg = Math.max(0, Number(account.shardChangeCount || 0) - Number(account.changeIndex || 0));
        shardsEl.textContent = `Unused shards remaining: ${remRecv} receive / ${remChg} change`;
      } else {
        shardsEl.textContent = '';
      }
    }
  }

  document.getElementById('asset-btc-addr-short').textContent = `SegWit \u2022 ${shortAddr(account.btcSegwitAddress, 8, 6)}`;

  const pqOfflineNow = Boolean(chainSnapshot && chainSnapshot.pqChainOnline === false);
  const isLiveNet = isLiveEsploraNetwork(settings.network) || settings.btcBackendMode === 'ESPLORA_HTTP';
  const hideSimAssets = isLiveNet && pqOfflineNow;
  const taaplRow = document.getElementById('asset-row-taapl');
  const tnvdaRow = document.getElementById('asset-row-tnvda');
  if (taaplRow) taaplRow.classList.toggle('hidden', hideSimAssets);
  if (tnvdaRow) tnvdaRow.classList.toggle('hidden', hideSimAssets);
  const pqTag = document.getElementById('asset-pq-tag');
  if (pqTag) pqTag.textContent = pqOfflineNow ? 'Pre-Launch' : 'PQ Chain';
  document.getElementById('asset-pq-addr-short').textContent = pqOfflineNow
    ? `FIPS 205 ID (Phase 2) \u2022 ${shortAddr(account.pqAddress, 8, 6)}`
    : `Quantum \u2022 ${shortAddr(account.pqAddress, 8, 6)}`;

  document.getElementById('btc-hd-path-label').textContent = `BTC SegWit v0 (${account.btcPath || "m/84'/1'/0'/0/0"})`;
  document.getElementById('addr-p2wpkh').textContent = account.btcSegwitAddress;
  document.getElementById('addr-p2mr').textContent = account.btcP2mrAddress;
  document.getElementById('addr-pq').textContent = account.pqAddress;

  document.getElementById('set-network').value = settings.network;
  if (document.getElementById('settings-network-select')) {
    document.getElementById('settings-network-select').value = settings.network;
  }
  if (document.getElementById('set-autolock')) {
    document.getElementById('set-autolock').value = String(settings.autoLockMinutes ?? 15);
  }
  document.getElementById('set-bip361-phase').value = settings.bip361Phase;
  const bip361GuardChk = document.getElementById('set-bip361-guardrail-toggle');
  if (bip361GuardChk) {
    bip361GuardChk.checked = String(settings.bip361Phase || 'PHASE_A').toUpperCase() !== 'OFF';
  }
  document.getElementById('set-rpc-url').value = settings.rpcUrl;
  if (document.getElementById('set-btc-backend')) {
    document.getElementById('set-btc-backend').value = settings.btcBackendMode || 'SIMNET_LOCAL';
  }
  if (document.getElementById('set-btc-backend-url') && settings.esploraUrl) {
    document.getElementById('set-btc-backend-url').value = settings.esploraUrl;
  }

  const seedDevBtn = document.getElementById('seed-btc-btn');
  if (seedDevBtn) seedDevBtn.classList.toggle('hidden', isLiveNet);

  const sweepFreshBtn = document.getElementById('sweep-fresh-segwit-btn');
  const sweepBunkerBtn = document.getElementById('sweep-bunker-p2wsh-btn');
  const sweepP2mrBtn = document.getElementById('sweep-p2mr-btn');
  if (sweepFreshBtn) sweepFreshBtn.classList.toggle('hidden', !isLiveNet);
  if (sweepBunkerBtn) sweepBunkerBtn.classList.toggle('hidden', !isLiveNet);
  if (sweepP2mrBtn) sweepP2mrBtn.classList.toggle('hidden', isLiveNet);

  const bunkerPill = document.getElementById('bunker-balance-pill');
  const bunkerToggle = document.getElementById('set-bunker-lock-toggle');
  const bunkerDesc = document.getElementById('bunker-lock-desc');
  const bunkerSats = Number(chainSnapshot?.btcBalance?.bunkerP2wshSats || 0);
  const bunkerLocked = settings.bunkerSpendLocked !== false;
  if (bunkerPill) {
    bunkerPill.textContent = bunkerSats > 0 ? `${formatUnits(bunkerSats, 8)} BTC` : '0 sats';
    bunkerPill.className = bunkerSats > 0 ? 'pill pill-ok' : 'pill pill-net';
  }
  if (bunkerToggle) bunkerToggle.checked = bunkerLocked;
  if (bunkerDesc) {
    bunkerDesc.textContent = bunkerLocked
      ? 'P2WSH UTXOs excluded from regular sends & swaps.'
      : 'Unlocked: P2WSH UTXOs may be spent in regular transactions.';
  }

  renderWatchMonitorList(settings.watchAddresses || [], null);

  const originsEntries = Object.entries(settings.connectedOrigins || {});
  const originsCountEl = document.getElementById('settings-origins-count');
  const originsListEl = document.getElementById('settings-origins-list');
  if (originsCountEl) originsCountEl.textContent = `${originsEntries.length} ${originsEntries.length === 1 ? 'site' : 'sites'}`;
  if (originsListEl) {
    if (originsEntries.length === 0) {
      originsListEl.innerHTML = '<div class="muted">No sites connected yet.</div>';
    } else {
      originsListEl.replaceChildren();
      for (const [orig, meta] of originsEntries) {
        const row = document.createElement('div');
        row.className = 'origin-row';
        const left = document.createElement('div');
        left.className = 'origin-meta';
        const urlDiv = document.createElement('div');
        urlDiv.className = 'origin-url';
        urlDiv.textContent = orig;
        const subDiv = document.createElement('div');
        subDiv.className = 'muted';
        subDiv.textContent = meta?.title || 'Connected dApp';
        left.append(urlDiv, subDiv);
        const dropBtn = document.createElement('button');
        dropBtn.type = 'button';
        dropBtn.className = 'btn-copy';
        dropBtn.textContent = 'Disconnect';
        dropBtn.addEventListener('click', async () => {
          try {
            await bgCall('LSS_UI_DISCONNECT_ORIGIN', { origin: orig });
            showBanner(`Disconnected ${orig}`);
            await refreshUI();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        row.append(left, dropBtn);
        originsListEl.appendChild(row);
      }
    }
  }

  const lockBadge = document.getElementById('bip360-lock-badge');
  if (settings.network === 'mainnet' && !settings.bip360MainnetActive) {
    lockBadge.textContent = 'Unavailable on this network';
    lockBadge.className = 'pill pill-warn';
  } else {
    lockBadge.textContent = isLiveNet ? 'Testnet SegWit Active' : 'Experimental P2MR \u2014 test only';
    lockBadge.className = 'pill pill-info';
  }

  document.getElementById('p2mr-tree-info').textContent =
    `Address: ${account.btcP2mrAddress}\n` +
    `Merkle Root: ${account.p2mrMerkleRootHex}\n` +
    `scriptPubKey: ${account.p2mrScriptPubKeyHex}\n` +
    `Leaves (parity=1): ${account.p2mrLeaves.map((l) => `${l.label} (cb=0x${((l.leafVersion & 0xfe) | 0x01).toString(16)})`).join(' | ')}`;

  renderReceiveView();
  renderBuyView();

  const pqOffline = Boolean(chainSnapshot && chainSnapshot.pqChainOnline === false);
  const bridgeOfflineNote = document.getElementById('bridge-pq-offline-note');
  if (bridgeOfflineNote) {
    bridgeOfflineNote.classList.toggle('hidden', !pqOffline);
  }
  const pqSendBtn = document.getElementById('pq-send-submit-btn');
  if (pqSendBtn) {
    pqSendBtn.disabled = pqOffline;
    pqSendBtn.textContent = pqOffline ? 'Quantum Chain Opens in Phase 2 Testnet' : 'Send on Quantum Chain';
  }
  const depBtn = document.getElementById('bridge-deposit-submit-btn');
  if (depBtn) {
    depBtn.disabled = pqOffline;
    depBtn.textContent = pqOffline ? 'Wrap Opens in Phase 2 Testnet' : 'Wrap BTC to Quantum Chain';
  }
  const pqSwapBtn = document.getElementById('bridge-swap-submit-btn');
  if (pqSwapBtn) {
    pqSwapBtn.disabled = pqOffline;
    pqSwapBtn.textContent = pqOffline ? 'PQ Swap Opens in Phase 2 Testnet' : 'Swap Assets';
  }
  const unwrapBtn = document.getElementById('bridge-unwrap-submit-btn');
  if (unwrapBtn) {
    unwrapBtn.disabled = pqOffline;
    unwrapBtn.textContent = pqOffline ? 'Unwrap Opens in Phase 2 Testnet' : 'Unwrap to Bitcoin';
  }
  if (pqOffline && isLiveNet && !userPickedBridgeMode) {
    setBridgeMode('swap');
    setSwapRail('l1');
  }
  const sweepPqBtn = document.getElementById('sweep-pqchain-btn');
  if (sweepPqBtn) {
    sweepPqBtn.disabled = Boolean(chainSnapshot && chainSnapshot.pqChainOnline === false);
    sweepPqBtn.title = sweepPqBtn.disabled ? 'Quantum Chain node is offline in standalone L1 mode' : '';
  }

  const syncPill = document.getElementById('chain-sync-pill');
  if (chainSnapshot && chainSnapshot.syncing) {
    syncPill.textContent = `Syncing \u2022 ${formatNetworkStatusName(settings.network)}...`;
    syncPill.className = 'pill pill-net';
    updateBtcSendUsdAndSummary();
    return;
  }
  if (!chainSnapshot || !chainSnapshot.online) {
    syncPill.textContent = isLiveNet ? 'Esplora Offline' : 'Node Offline';
    syncPill.className = 'pill pill-warn';
    updateBtcSendUsdAndSummary();
    return;
  }

  syncPill.textContent =
    chainSnapshot.btcL1Status?.mode === 'ESPLORA_HTTP'
      ? `Connected \u2022 ${formatNetworkStatusName(settings.network)}`
      : `Connected \u2022 ${chainSnapshot.btcL1Status?.mode === 'SIMNET_LOCAL' ? 'Simnet' : chainSnapshot.btcL1Status?.mode || 'Live'}`;
  syncPill.className = 'pill pill-ok';

  const bal = (chainSnapshot.account && chainSnapshot.account.balances) || {};
  const l1Sats = Number(chainSnapshot.btcBalance?.spendableSegwitSats || 0);
  const pqSats = Number(bal.pqBTC || 0);
  const btcUsd = getSpotBtcUsd(chainSnapshot);

  document.getElementById('hero-total-usd').textContent =
    btcUsd === null
      ? '\u2014'
      : `$${(((l1Sats + pqSats) / 1e8) * btcUsd).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  document.getElementById('hero-total-sub').textContent = `${formatUnits(l1Sats, 8)} BTC \u2022 ${formatUnits(pqSats, 8)} pqBTC`;

  document.getElementById('hero-btcl1').textContent = `${formatUnits(l1Sats, 8)} BTC`;
  document.getElementById('hero-btcl1-usd').textContent =
    btcUsd === null
      ? '\u2014'
      : `$${((l1Sats / 1e8) * btcUsd).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  document.getElementById('hero-pqbtc').textContent = `${formatUnits(pqSats, 8)} pqBTC`;
  document.getElementById('hero-pqbtc-usd').textContent =
    btcUsd === null
      ? '\u2014'
      : `$${((pqSats / 1e8) * btcUsd).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  document.getElementById('hero-taapl').textContent = Number(bal.tAAPL || 0).toLocaleString();
  document.getElementById('hero-tnvda').textContent = Number(bal.tNVDA || 0).toLocaleString();
  document.getElementById('hero-sub-tokens').textContent =
    `tAAPL: ${bal.tAAPL || 0} \u2022 tNVDA: ${bal.tNVDA || 0} \u2022 N: ${(chainSnapshot.account && chainSnapshot.account.nonce) || 0}`;

  const oraclePill = document.getElementById('bridge-oracle-pill');
  if (oraclePill) {
    oraclePill.textContent = btcUsd === null ? 'BTC Spot: \u2014' : `BTC: $${btcUsd.toLocaleString()}`;
  }

  const l1AvailEl = document.getElementById('l1-swap-avail-btc');
  if (l1AvailEl) {
    l1AvailEl.textContent = `Available: ${formatUnits(l1Sats, 8)} BTC`;
  }
  if (chainSnapshot.pqChainOnline === false && isLiveNet) {
    setSwapRail('l1');
  }

  if (chainSnapshot.btcFees) {
    document.getElementById('fee-slow-v').textContent = chainSnapshot.btcFees.slowSatVb;
    document.getElementById('fee-norm-v').textContent = chainSnapshot.btcFees.normalSatVb;
    document.getElementById('fee-fast-v').textContent = chainSnapshot.btcFees.fastSatVb;
  }
  updateBtcSendUsdAndSummary();

  // Coin Control checklist (inside Developer Signing Details)
  const ccList = document.getElementById('btc-coin-control-list');
  const spendableUtxos = (chainSnapshot.btcL1Utxos || []).filter((u) => !u.spent && u.signable);
  if (spendableUtxos.length === 0) {
    ccList.innerHTML = '<div class="muted">No spendable UTXOs loaded. Visit Receive to fund your wallet.</div>';
  } else {
    ccList.replaceChildren();
    for (const u of spendableUtxos) {
      const row = document.createElement('div');
      row.className = 'coin-control-row';
      const lbl = document.createElement('label');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.className = 'btc-cc-checkbox';
      cb.value = u.utxoId;
      cb.checked = true;
      const txt = document.createElement('span');
      txt.className = 'mono';
      txt.textContent = `${u.scriptType} \u00b7 ${shortAddr(u.address, 8, 4)}`;
      lbl.append(cb, txt);
      const amt = document.createElement('strong');
      amt.className = 'mono';
      amt.textContent = `${Number(u.valueSats).toLocaleString()} s`;
      row.append(lbl, amt);
      ccList.appendChild(row);
    }
  }

  // Quantum Shield Audit List
  const utxoWrap = document.getElementById('utxo-list');
  const combinedMap = new Map();
  for (const u of [...(chainSnapshot.btcUtxos || []), ...(chainSnapshot.btcL1Utxos || [])]) {
    if (!u.spent) combinedMap.set(u.utxoId, u);
  }
  const utxos = Array.from(combinedMap.values());
  const totalSats = utxos.reduce((s, u) => s + Number(u.valueSats || 0), 0);
  const exposedUtxos = utxos.filter((u) => u.audit && (u.audit.riskLevel === 'CRITICAL' || u.audit.riskLevel === 'HIGH'));
  const exposedSats = exposedUtxos.reduce((s, u) => s + Number(u.valueSats || 0), 0);

  document.getElementById('utxo-total-sats').textContent = `${formatUnits(totalSats, 8)} BTC (${utxos.length})`;
  const healthTitle = document.getElementById('shield-health-title');
  const healthDesc = document.getElementById('shield-health-desc');
  if (utxos.length === 0) {
    healthTitle.textContent = 'No BTC deposits audited yet';
    healthDesc.textContent = 'Receive BTC to automatically monitor Taproot/legacy quantum exposure.';
  } else if (exposedUtxos.length > 0) {
    healthTitle.textContent = `${exposedUtxos.length} exposed deposit(s) found (${formatUnits(exposedSats, 8)} BTC)`;
    healthDesc.textContent = 'Move exposed funds onto the Quantum Chain or sweep to a Taproot-free P2MR address.';
  } else {
    healthTitle.textContent = `All ${utxos.length} tracked UTXOs look healthy`;
    healthDesc.textContent = 'No exposed Taproot or reused legacy addresses detected.';
  }

  // Overview Security Instrument Panel (strictly factual, derived from real state)
  const ovSecPill = document.getElementById('ov-sec-status-pill');
  const ovSecSigning = document.getElementById('ov-sec-signing');
  const ovSecExposure = document.getElementById('ov-sec-exposure');
  const ovSecP2mr = document.getElementById('ov-sec-p2mr');
  if (ovSecSigning) {
    ovSecSigning.textContent = isWatchOnly ? 'Air-Gapped PSBT (0 keys in browser)' : 'Standard Bitcoin signatures';
  }
  if (ovSecExposure) {
    ovSecExposure.classList.remove('warning-text', 'danger-text');
    if (utxos.length === 0) {
      ovSecExposure.textContent = 'Public-key exposure not assessed';
      ovSecExposure.classList.add('warning-text');
    } else if (exposedUtxos.length > 0) {
      ovSecExposure.textContent = `Public key exposed (${exposedUtxos.length} UTXO)`;
      ovSecExposure.classList.add('danger-text');
    } else {
      ovSecExposure.textContent = 'Public key not observed on-chain';
    }
  }
  if (ovSecP2mr) {
    ovSecP2mr.textContent = (settings.network === 'mainnet' && !settings.bip360MainnetActive)
      ? 'Unavailable on this network'
      : 'Experimental P2MR — test environment only';
  }
  if (ovSecPill) {
    if (exposedUtxos.length > 0) {
      ovSecPill.textContent = `${exposedUtxos.length} Exposed`;
      ovSecPill.className = 'pill pill-danger';
    } else if (utxos.length > 0) {
      ovSecPill.textContent = `${utxos.length} Audited`;
      ovSecPill.className = 'pill pill-net';
    } else {
      ovSecPill.textContent = 'Not assessed';
      ovSecPill.className = 'pill pill-warn';
    }
  }

  if (utxos.length === 0) {
    utxoWrap.innerHTML = '<div class="muted">No UTXOs tracked yet. Visit Receive to fund your wallet.</div>';
  } else {
    utxoWrap.replaceChildren();
    for (const u of utxos) {
      const card = document.createElement('div');
      card.className = 'utxo-item';
      const top = document.createElement('div');
      top.className = 'utxo-top';
      const amt = document.createElement('strong');
      amt.textContent = `${formatUnits(u.valueSats, 8)} BTC`;
      const badge = getFriendlyExposureBadge(u.audit);
      const pill = document.createElement('span');
      pill.className = `pill ${badge.cls}`;
      pill.textContent = badge.label;
      top.append(amt, pill);

      const addrEl = document.createElement('div');
      addrEl.className = 'mono muted';
      addrEl.textContent = shortAddr(u.address, 14, 10);
      const noteEl = document.createElement('div');
      noteEl.className = 'muted dev-only';
      noteEl.textContent = `${u.audit.addressType} \u2022 ${u.audit.note}`;
      card.append(top, addrEl, noteEl);
      utxoWrap.appendChild(card);
    }
  }

  // Activity List (consumer-friendly with optional dev details)
  const actList = document.getElementById('activity-list');
  const pqHeightLabel = chainSnapshot.pqChainOnline === false
    ? 'L1 Only'
    : `PQ #${chainSnapshot.chainState?.height ?? 0}`;
  document.getElementById('activity-height').textContent = `${pqHeightLabel} \u2022 L1 #${chainSnapshot.btcL1Status?.blockHeight ?? '-'}`;
  const l1Items = ((chainSnapshot.btcL1Status && chainSnapshot.btcL1Status.recentTxs) || []).map((t) =>
    formatFriendlyActivity(t, true)
  );
  const pqItems = (chainSnapshot.recentTxs || []).map((t) => formatFriendlyActivity(t, false));
  const allItems = [...l1Items.reverse(), ...pqItems.reverse()].slice(0, 14);

  if (allItems.length === 0) {
    actList.innerHTML = '<div class="muted">No transactions recorded yet.</div>';
  } else {
    actList.replaceChildren();
    for (const item of allItems) {
      const box = document.createElement('div');
      box.className = 'act-item';
      const head = document.createElement('div');
      head.className = 'utxo-top';
      const left = document.createElement('strong');
      left.textContent = item.title;
      const right = document.createElement('span');
      right.className = `pill ${item.badgeClass}`;
      right.textContent = item.amount;
      head.append(left, right);
      const subShort = document.createElement('div');
      subShort.className = 'muted';
      subShort.textContent = item.shortMeta;
      if (item.explorerUrl) {
        const expLink = document.createElement('a');
        expLink.href = item.explorerUrl;
        expLink.target = '_blank';
        expLink.rel = 'noopener noreferrer';
        expLink.className = 'btn-copy';
        expLink.style.marginLeft = '8px';
        expLink.textContent = 'Mempool \u2197';
        subShort.appendChild(expLink);
      }
      const subDev = document.createElement('div');
      subDev.className = 'mono muted dev-only';
      subDev.style.marginTop = '2px';
      subDev.textContent = item.devMeta;
      box.append(head, subShort, subDev);
      actList.appendChild(box);
    }
  }
}

async function loadNewCreateMnemonic() {
  const gen = await bgCall('LSS_UI_GENERATE_MNEMONIC');
  pendingCreateMnemonic = gen.mnemonic;
  renderWordGrid(document.getElementById('setup-word-grid'), pendingCreateMnemonic);
  const chk = document.getElementById('setup-seed-confirm');
  if (chk) chk.checked = false;
}

let activeBackgroundSyncSeq = 0;

function triggerBackgroundSync(opts = {}) {
  const seq = ++activeBackgroundSyncSeq;
  bgCall('LSS_UI_SYNC_CHAIN', {
    force: Boolean(opts.force),
    deepScan: Boolean(opts.deepScan),
  })
    .then((res) => {
      if (seq !== activeBackgroundSyncSeq) return;
      if (!res || !res.unlocked || !res.account) return;
      const mainView = document.getElementById('view-main');
      if (!mainView || mainView.classList.contains('hidden')) return;
      renderMainState({
        account: res.account,
        settings: res.settings || cachedSettings,
        chainSnapshot: res.chainSnapshot,
        hasPasskey: Boolean(cachedPasskeyMeta),
        passkeyMeta: cachedPasskeyMeta,
      });
    })
    .catch(() => {});
}

async function refreshUI(opts = {}) {
  const options = opts && typeof opts === 'object' && !(opts instanceof Event) ? opts : {};
  syncFullscreenUi();
  const urlParams = new URLSearchParams(window.location.search);
  const approvalId = urlParams.get('approval');
  if (approvalId) {
    const info = await bgCall('LSS_UI_GET_APPROVAL', { reqId: approvalId });
    if (info.found) {
      showOnlyView('view-approval');
      document.getElementById('app-action-badge').textContent = info.payload.action;
      document.getElementById('app-title').textContent = info.payload.title || 'DApp Signature Request';
      document.getElementById('app-origin').textContent = info.payload.origin;
      document.getElementById('app-summary').textContent = info.payload.summary;
      document.getElementById('app-details').textContent = JSON.stringify(info.payload.details, null, 2);
      document.getElementById('app-locked-box').classList.toggle('hidden', info.unlocked);
      document.getElementById('app-approve-btn').disabled = !info.unlocked;
      return;
    }
  }

  // Always fetch local state instantly (<50ms, zero network blocking) so UI never hangs blank!
  const state = await bgCall('LSS_UI_GET_STATE', { skipSync: true });
  cachedPasskeyMeta = state.passkeyMeta || null;
  const unlockPkBtn = document.getElementById('unlock-passkey-btn');
  if (unlockPkBtn) unlockPkBtn.classList.toggle('hidden', !(state.hasPasskey && state.passkeyMeta));
  const appUnlockPkBtn = document.getElementById('app-unlock-passkey-btn');
  if (appUnlockPkBtn) appUnlockPkBtn.classList.toggle('hidden', !(state.hasPasskey && state.passkeyMeta));

  if (!state.hasVault) {
    applyDevModeUi(false);
    showOnlyView('view-setup');
    await loadNewCreateMnemonic();
    return;
  }
  if (!state.unlocked) {
    applyDevModeUi(Boolean(state.settings?.developerMode));
    showOnlyView('view-unlock');
    return;
  }
  showOnlyView('view-main');
  renderMainState(state);
  if (!options.skipBackgroundSync) {
    triggerBackgroundSync({
      force: Boolean(options.forceSync),
      deepScan: Boolean(options.deepScan),
    });
  }
}

function selectedCoinControlIds() {
  return Array.from(document.querySelectorAll('.btc-cc-checkbox:checked')).map((el) => el.value);
}

function openFullScreenPopout() {
  const isMv3 = typeof globalThis.chrome !== 'undefined' && Boolean(globalThis.chrome.runtime?.id && globalThis.chrome.runtime?.getURL);
  const url = isMv3
    ? globalThis.chrome.runtime.getURL('src/popup.html?full=1')
    : `${window.location.origin}/wallet-extension/src/popup.html?embed=1&full=1`;
  if (isMv3 && globalThis.chrome.tabs && typeof globalThis.chrome.tabs.create === 'function') {
    globalThis.chrome.tabs.create({ url }, () => {
      if (globalThis.chrome.runtime?.lastError) {
        window.open(url, '_blank', 'noopener');
      }
    });
    return;
  }
  window.open(url, '_blank', 'noopener');
}

function clearL1SwapQuote(unavailableMsg = '') {
  cachedL1SwapQuote = null;
  if (l1SwapExpiryTimer) {
    clearInterval(l1SwapExpiryTimer);
    l1SwapExpiryTimer = null;
  }
  const qBox = document.getElementById('l1-swap-quote-box');
  const unavailEl = document.getElementById('l1-swap-unavailable');
  const confirmBtn = document.getElementById('l1-swap-confirm-btn');
  if (qBox) qBox.classList.add('hidden');
  if (confirmBtn) confirmBtn.disabled = true;
  if (unavailEl) {
    unavailEl.textContent = unavailableMsg || 'Quote unavailable';
    unavailEl.classList.toggle('hidden', !unavailableMsg);
  }
}

function setBridgeMode(mode) {
  for (const b of document.querySelectorAll('#bridge-mode-tabs .tab-mini-btn')) {
    b.classList.toggle('active', b.dataset.bridgeMode === mode);
  }
  document.getElementById('bridge-panel-wrap').classList.toggle('hidden', mode !== 'wrap');
  document.getElementById('bridge-panel-swap').classList.toggle('hidden', mode !== 'swap');
  document.getElementById('bridge-panel-unwrap').classList.toggle('hidden', mode !== 'unwrap');
}

function setSwapRail(rail) {
  activeSwapRail = rail === 'l1' ? 'l1' : 'pq';
  for (const btn of document.querySelectorAll('#swap-rail-tabs .tab-mini-btn')) {
    btn.classList.toggle('active', btn.dataset.swapRail === activeSwapRail);
  }
  const pqSub = document.getElementById('swap-subpanel-pq');
  const l1Sub = document.getElementById('swap-subpanel-l1');
  if (pqSub) pqSub.classList.toggle('hidden', activeSwapRail !== 'pq');
  if (l1Sub) l1Sub.classList.toggle('hidden', activeSwapRail !== 'l1');
}

function updateL1SwapCountdown() {
  const expEl = document.getElementById('l1-swap-expiry');
  const confirmBtn = document.getElementById('l1-swap-confirm-btn');
  if (!cachedL1SwapQuote || !expEl || !confirmBtn) return;
  const remSecs = Math.max(0, Math.floor((Number(cachedL1SwapQuote.expiresAtMs) - Date.now()) / 1000));
  if (remSecs <= 0) {
    expEl.textContent = 'Quote expired \u2014 refresh to continue';
    expEl.className = 'pill pill-danger mono';
    confirmBtn.disabled = true;
    if (l1SwapExpiryTimer) {
      clearInterval(l1SwapExpiryTimer);
      l1SwapExpiryTimer = null;
    }
    return;
  }
  expEl.textContent = `Expires in ${remSecs}s`;
  expEl.className = remSecs <= 30 ? 'pill pill-warn mono' : 'pill pill-ok mono';
  confirmBtn.disabled = false;
}

function renderL1SwapQuote(quote) {
  if (!quote || !quote.available) {
    clearL1SwapQuote((quote && quote.reason) || 'Quote unavailable');
    return;
  }
  cachedL1SwapQuote = quote;
  const unavailEl = document.getElementById('l1-swap-unavailable');
  const qBox = document.getElementById('l1-swap-quote-box');
  const provEl = document.getElementById('l1-swap-provider');
  const detEl = document.getElementById('l1-swap-quote-details');
  const riskEl = document.getElementById('l1-swap-risk-note');
  if (unavailEl) unavailEl.classList.add('hidden');
  if (provEl) provEl.textContent = quote.provider || 'NEAR Intents';
  if (detEl) {
    const usdNote =
      quote.amountInUsd && quote.amountOutUsd ? ` (~$${quote.amountInUsd} -> ~$${quote.amountOutUsd})` : '';
    const legLines =
      quote.requiresOpReturn === false
        ? `Deposit Address: ${shortAddr(quote.inboundAddress, 14, 10)}\n` +
          (quote.refundAddress ? `Refund SegWit: ${shortAddr(quote.refundAddress, 14, 10)}\n` : '') +
          `Deposit Mode: Standard SegWit BTC (no OP_RETURN)`
        : `Inbound Vault: ${shortAddr(quote.inboundAddress, 12, 8)}\n` +
          `Memo: ${quote.memo}`;
    detEl.textContent =
      `Estimated: ~${quote.expectedOutDisplay} ${quote.outSymbol} (${quote.outNetwork})${usdNote}\n` +
      `Rate: 1 BTC \u2248 ${quote.rateOutPerBtc} ${quote.outSymbol}\n` +
      `Min Received (${quote.slippagePct} slippage): ${quote.minReceivedDisplay} ${quote.outSymbol}\n` +
      `Outbound Fee: ${quote.fees?.outboundFeeDisplay || '--'} ${quote.fees?.asset || quote.outSymbol} (${quote.fees?.totalBps ?? '--'} bps total)\n` +
      `Recommended L1 Miner Fee: ${quote.fees?.recommendedGasRateSatVb || 5} sat/vB\n` +
      `Est. Settlement: ~${Math.max(1, Math.round((quote.estimatedSeconds || 600) / 60))} min\n` +
      legLines;
  }
  if (riskEl && quote.custodyRiskNote) {
    riskEl.textContent = quote.custodyRiskNote;
  }
  if (qBox) qBox.classList.remove('hidden');
  if (l1SwapExpiryTimer) clearInterval(l1SwapExpiryTimer);
  updateL1SwapCountdown();
  l1SwapExpiryTimer = setInterval(updateL1SwapCountdown, 1000);
}

function wireEvents() {
  window.addEventListener('resize', syncFullscreenUi);

  document.getElementById('hdr-expand-btn').addEventListener('click', openFullScreenPopout);
  document.getElementById('hdr-settings-btn').addEventListener('click', () => switchTab('settings'));
  const hdrHome = document.getElementById('hdr-home-btn');
  if (hdrHome) {
    const goHome = () => {
      const mainView = document.getElementById('view-main');
      if (mainView && !mainView.classList.contains('hidden')) switchTab('assets');
    };
    hdrHome.addEventListener('click', goHome);
    hdrHome.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        goHome();
      }
    });
  }
  for (const backId of ['send-back-btn', 'bridge-back-btn', 'shield-back-btn', 'activity-back-btn']) {
    const backEl = document.getElementById(backId);
    if (backEl) backEl.addEventListener('click', () => switchTab('assets'));
  }
  const ovShieldBtn = document.getElementById('ov-open-shield-btn');
  if (ovShieldBtn) ovShieldBtn.addEventListener('click', () => switchTab('bip360'));

  const toggleDevMode = async () => {
    try {
      const next = !document.body.classList.contains('dev-mode');
      await bgCall('LSS_UI_SET_SETTINGS', { developerMode: next });
      applyDevModeUi(next);
      showBanner(next ? 'Developer & signing details shown' : 'Developer details hidden');
    } catch (err) {
      showBanner(err.message, true);
    }
  };
  document.getElementById('hdr-dev-toggle').addEventListener('click', toggleDevMode);
  document.getElementById('set-dev-mode-toggle').addEventListener('change', async (e) => {
    try {
      const next = Boolean(e.target.checked);
      await bgCall('LSS_UI_SET_SETTINGS', { developerMode: next });
      applyDevModeUi(next);
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  const bip361GuardToggle = document.getElementById('set-bip361-guardrail-toggle');
  if (bip361GuardToggle) {
    bip361GuardToggle.addEventListener('change', async (e) => {
      try {
        const nextPhase = e.target.checked ? 'PHASE_A' : 'OFF';
        await bgCall('LSS_UI_SET_SETTINGS', { bip361Phase: nextPhase });
        if (cachedSettings) cachedSettings.bip361Phase = nextPhase;
        const phaseSel = document.getElementById('set-bip361-phase');
        if (phaseSel) phaseSel.value = nextPhase;
        updateBtcSendPolicyBadge();
        showBanner(
          e.target.checked
            ? 'BIP-361 Guardrail enabled (blocks Legacy P2PKH & exposed P2TR sends).'
            : 'BIP-361 Legacy P2PKH block relaxed (warning only; P2TR stays blocked).'
        );
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  // Setup: Create vs Import 12 words vs Watch-Only Cold Vault (zpub)
  let setupMode = 'create';
  function applySetupMode(mode) {
    setupMode = mode;
    document.getElementById('setup-mode-create').classList.toggle('active', mode === 'create');
    document.getElementById('setup-mode-import').classList.toggle('active', mode === 'import');
    document.getElementById('setup-mode-watch').classList.toggle('active', mode === 'watch');
    document.getElementById('setup-create-box').classList.toggle('hidden', mode !== 'create');
    document.getElementById('setup-import-box').classList.toggle('hidden', mode !== 'import');
    document.getElementById('setup-watch-box').classList.toggle('hidden', mode !== 'watch');
    const isWatch = mode === 'watch';
    document.getElementById('setup-password-wrap').classList.toggle('hidden', isWatch);
    document.getElementById('setup-password').required = !isWatch;
    document.getElementById('setup-password-confirm').required = !isWatch;
    document.getElementById('setup-submit-btn').textContent = isWatch
      ? 'Import Watch-Only Cold Vault'
      : mode === 'import'
        ? 'Import & Encrypt Wallet'
        : 'Create & Encrypt Wallet';
  }
  document.getElementById('setup-mode-create').addEventListener('click', () => applySetupMode('create'));
  document.getElementById('setup-mode-import').addEventListener('click', () => applySetupMode('import'));
  document.getElementById('setup-mode-watch').addEventListener('click', () => applySetupMode('watch'));

  function loadWatchBundleFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const text = new TextDecoder('utf-8').decode(new Uint8Array(reader.result)).trim();
        document.getElementById('setup-watch-extpub').value = text;
        if (text.startsWith('{')) {
          try {
            const parsed = JSON.parse(text);
            if (parsed.masterFingerprintHex) {
              document.getElementById('setup-watch-fp').value = String(parsed.masterFingerprintHex);
            }
          } catch (_) {}
        }
        showBanner(`Loaded ${file.name}. Click Import Watch-Only Cold Vault.`);
      } catch (err) {
        showBanner(`Could not read watch file: ${err.message}`, true);
      }
    };
    reader.readAsArrayBuffer(file);
  }
  const watchFileEl = document.getElementById('setup-watch-file');
  const watchDropEl = document.getElementById('setup-watch-dropzone');
  watchFileEl.addEventListener('change', (e) => loadWatchBundleFile(e.target.files && e.target.files[0]));
  watchDropEl.addEventListener('dragover', (e) => { e.preventDefault(); watchDropEl.classList.add('drag-over'); });
  watchDropEl.addEventListener('dragleave', () => watchDropEl.classList.remove('drag-over'));
  watchDropEl.addEventListener('drop', (e) => {
    e.preventDefault();
    watchDropEl.classList.remove('drag-over');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      loadWatchBundleFile(e.dataTransfer.files[0]);
    }
  });

  document.getElementById('setup-copy-btn').addEventListener('click', async () => {
    if (!pendingCreateMnemonic) return;
    await navigator.clipboard.writeText(pendingCreateMnemonic);
    showBanner('24-word recovery phrase copied. Store it offline!');
  });
  document.getElementById('setup-regen-btn').addEventListener('click', () => {
    loadNewCreateMnemonic().catch((err) => showBanner(err.message, true));
  });

  document.getElementById('setup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const submitBtn = document.getElementById('setup-submit-btn');
    const prevLabel = submitBtn ? submitBtn.textContent : '';
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = setupMode === 'watch' ? 'Importing Cold Vault...' : 'Encrypting Vault...';
    }
    try {
      if (setupMode === 'watch') {
        const extPub = document.getElementById('setup-watch-extpub').value.trim();
        const masterFingerprintHex = document.getElementById('setup-watch-fp').value.trim();
        const preferBunkerChange = Boolean(document.getElementById('setup-watch-bunker-change').checked);
        await bgCall('LSS_UI_IMPORT_WATCH_VAULT', {
          extPub,
          masterFingerprintHex,
          preferBunkerChange,
        });
        showBanner('Watch-Only Cold Vault imported (zero private keys in browser)!');
        switchTab('assets');
        await refreshUI({ forceSync: true });
        return;
      }
      const pw = document.getElementById('setup-password').value;
      const pwConfirm = document.getElementById('setup-password-confirm').value;
      if (pw !== pwConfirm) {
        throw new Error('Passwords do not match');
      }
      if (setupMode === 'create' && !document.getElementById('setup-seed-confirm').checked) {
        throw new Error('Please check the box confirming you saved your 24-word recovery phrase offline.');
      }
      const mnemonic = setupMode === 'import'
        ? document.getElementById('setup-import-mnemonic').value
        : pendingCreateMnemonic;
      await bgCall('LSS_UI_CREATE_OR_IMPORT', { mnemonic, password: pw, seedBackedUp: true });
      showBanner('Self-custodial wallet created & encrypted!');
      switchTab('assets');
      await refreshUI({ forceSync: true, deepScan: setupMode === 'import' });
    } catch (err) {
      showBanner(err.message, true);
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
        submitBtn.textContent = prevLabel;
      }
    }
  });

  // Unlock (Passkey WebAuthn PRF + Password) + Safe Inline Reset Confirmation
  async function handlePasskeyUnlockAction(btnEl) {
    if (!cachedPasskeyMeta) {
      showBanner('No passkey enrolled for this wallet yet.', true);
      return;
    }
    if (btnEl) btnEl.disabled = true;
    try {
      const prfKeyHex = await assertPasskeyPrf(cachedPasskeyMeta);
      await bgCall('LSS_UI_PASSKEY_UNLOCK', { prfKeyHex });
      showBanner('Unlocked with Passkey!');
      switchTab('assets');
      await refreshUI();
    } catch (err) {
      showBanner(err.message || 'Passkey unlock failed', true);
    } finally {
      if (btnEl) btnEl.disabled = false;
    }
  }

  document.getElementById('unlock-passkey-btn').addEventListener('click', (e) => handlePasskeyUnlockAction(e.currentTarget));
  document.getElementById('app-unlock-passkey-btn').addEventListener('click', (e) => handlePasskeyUnlockAction(e.currentTarget));

  document.getElementById('unlock-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = e.currentTarget.querySelector('button[type="submit"]');
    const prevLabel = btn ? btn.textContent : 'Unlock Wallet';
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Unlocking...';
    }
    try {
      await bgCall('LSS_UI_UNLOCK', { password: document.getElementById('unlock-password').value });
      document.getElementById('unlock-password').value = '';
      switchTab('assets');
      await refreshUI({ forceSync: true });
    } catch (err) {
      showBanner(err.message, true);
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = prevLabel;
      }
    }
  });

  document.getElementById('unlock-reset-btn').addEventListener('click', () => {
    document.getElementById('unlock-reset-confirm').classList.remove('hidden');
    if (unlockResetConfirmTimer) clearTimeout(unlockResetConfirmTimer);
    unlockResetConfirmTimer = setTimeout(() => {
      document.getElementById('unlock-reset-confirm').classList.add('hidden');
    }, 10000);
  });
  document.getElementById('unlock-reset-cancel').addEventListener('click', () => {
    document.getElementById('unlock-reset-confirm').classList.add('hidden');
  });
  document.getElementById('unlock-reset-do').addEventListener('click', async () => {
    try {
      await bgCall('LSS_UI_RESET_VAULT');
      document.getElementById('unlock-reset-confirm').classList.add('hidden');
      showBanner('Local vault cleared. Create or import a 12- or 24-word phrase.');
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('hdr-lock-btn').addEventListener('click', async () => {
    hideRevealedSeed();
    await bgCall('LSS_UI_LOCK');
    await refreshUI();
  });

  // DApp Approval View
  document.getElementById('app-unlock-btn').addEventListener('click', async () => {
    try {
      await bgCall('LSS_UI_UNLOCK', { password: document.getElementById('app-unlock-pw').value });
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  document.getElementById('app-approve-btn').addEventListener('click', async () => {
    const reqId = new URLSearchParams(window.location.search).get('approval');
    await bgCall('LSS_UI_RESOLVE_APPROVAL', { reqId, approved: true });
    window.close();
  });
  document.getElementById('app-reject-btn').addEventListener('click', async () => {
    const reqId = new URLSearchParams(window.location.search).get('approval');
    await bgCall('LSS_UI_RESOLVE_APPROVAL', { reqId, approved: false });
    window.close();
  });

  // Main Navigation & Home Dock Shortcuts
  for (const btn of document.querySelectorAll('.w-nav-btn')) {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }
  document.getElementById('home-receive-btn').addEventListener('click', () => {
    activeReceiveType = cachedAccount?.watchOnly ? 'bunker' : 'btc';
    switchTab('receive');
  });
  document.getElementById('home-buy-btn').addEventListener('click', () => {
    renderBuyView();
    switchTab('buy');
  });
  document.getElementById('home-send-btn').addEventListener('click', () => switchTab('btc-send'));
  document.getElementById('home-bridge-btn').addEventListener('click', () => switchTab('bridge'));
  document.getElementById('home-shield-btn').addEventListener('click', () => switchTab('bip360'));
  document.getElementById('home-ai-btn').addEventListener('click', () => {
    switchTab('ai');
    renderAiView();
  });
  document.getElementById('ai-back-btn').addEventListener('click', () => switchTab('assets'));
  document.getElementById('ai-active-account').addEventListener('change', async () => {
    const id = document.getElementById('ai-active-account')?.value || '';
    const entry = cachedAiEntries.find((e) => e.id === id) || null;
    await refreshActiveAiBalance();
    await loadAiModelCatalogForActiveEntry(entry);
  });
  document.getElementById('ai-refresh-bal-btn').addEventListener('click', refreshActiveAiBalance);
  document.getElementById('ai-instant-key-btn').addEventListener('click', async () => {
    const btn = document.getElementById('ai-instant-key-btn');
    btn.disabled = true;
    btn.textContent = 'Generating Instant Key...';
    try {
      const res = await bgCall('LSS_UI_AI_CREATE_PPQ_ACCOUNT', { label: 'PPQ.ai Instant' });
      await renderAiView();
      if (res?.entry?.id) {
        const sel = document.getElementById('ai-active-account');
        if (sel) sel.value = res.entry.id;
        await refreshActiveAiBalance();
      }
      showBanner('Instant PPQ.ai API key created & encrypted in your wallet! Fund anytime with BTC, Lightning, SOL, or ETH.');
    } catch (err) {
      showBanner(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Get Instant API Key (PPQ.ai \u2014 No Signup)';
    }
  });
  document.getElementById('ai-active-key-toggle-btn').addEventListener('click', async () => {
    const id = document.getElementById('ai-active-account')?.value || '';
    const entry = cachedAiEntries.find((e) => e.id === id);
    const valEl = document.getElementById('ai-active-key-val');
    const btn = document.getElementById('ai-active-key-toggle-btn');
    if (!id || !entry || !valEl || !btn) return;
    if (cachedAiKeyRevealed === id) {
      cachedAiKeyRevealed = '';
      valEl.textContent = entry.maskedKey || 'sk-••••';
      btn.textContent = 'Show Key';
      return;
    }
    try {
      const res = await bgCall('LSS_UI_AI_REVEAL_KEY', { id });
      cachedAiKeyRevealed = id;
      valEl.textContent = res.entry?.apiKey || entry.maskedKey;
      btn.textContent = 'Hide Key';
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  document.getElementById('ai-active-key-copy-btn').addEventListener('click', () => {
    const id = document.getElementById('ai-active-account')?.value || '';
    if (id) copyAiSnippet(id, 'key', 'API Key');
  });
  document.getElementById('ai-active-url-copy-btn').addEventListener('click', async () => {
    const urlText = document.getElementById('ai-active-base-url')?.textContent || '';
    if (!urlText) return;
    await navigator.clipboard.writeText(urlText);
    showBanner(`Copied Base URL: ${urlText}`);
  });
  document.getElementById('ai-active-env-copy-btn').addEventListener('click', () => {
    const id = document.getElementById('ai-active-account')?.value || '';
    if (id) copyAiSnippet(id, 'openai', 'OpenAI CLI Env');
  });
  document.getElementById('ai-pay-rail').addEventListener('change', syncAiPayRailUi);
  for (const presetBtn of document.querySelectorAll('.ai-usd-preset')) {
    presetBtn.addEventListener('click', () => {
      document.getElementById('ai-buy-usd').value = presetBtn.dataset.usd || '25';
      for (const b of document.querySelectorAll('.ai-usd-preset')) {
        b.classList.toggle('active', b === presetBtn);
      }
    });
  }
  document.getElementById('ai-create-invoice-btn').addEventListener('click', async () => {
    const btn = document.getElementById('ai-create-invoice-btn');
    const amountUsd = Number(document.getElementById('ai-buy-usd')?.value || 0);
    const id = document.getElementById('ai-active-account')?.value || '';
    const rail = document.getElementById('ai-pay-rail')?.value || 'btc';
    const refundTo = String(document.getElementById('ai-pay-refund-addr')?.value || '').trim();
    btn.disabled = true;
    btn.textContent = 'Preparing Quote...';
    try {
      const res = await bgCall('LSS_UI_AI_CREATE_FUNDING_INVOICE', { id, rail, amountUsd, refundTo });
      await renderAiView();
      if (res?.entry?.id) {
        const sel = document.getElementById('ai-active-account');
        if (sel) sel.value = res.entry.id;
        await refreshActiveAiBalance();
      }
      if (res?.invoice) renderActiveAiInvoice(res.invoice, res.fundingQuote || null, rail);
      showBanner(
        res?.fundingQuote
          ? `${rail.toUpperCase()} deposit ready — send exact amount to fund your AI credits!`
          : 'AI invoice ready — pay now to credit your balance!'
      );
    } catch (err) {
      showBanner(err.message, true);
    } finally {
      btn.disabled = false;
      syncAiPayRailUi();
    }
  });
  document.getElementById('ai-inv-prefill-send-btn').addEventListener('click', () => {
    if (!cachedActiveAiInvoice || !cachedActiveAiInvoice.paymentAddress) return;
    const toInput = document.getElementById('btc-send-to');
    if (toInput) toInput.value = cachedActiveAiInvoice.paymentAddress;
    setBtcSendSats(cachedActiveAiInvoice.amountSats);
    switchTab('btc-send');
    showBanner(`Prefilled ${cachedActiveAiInvoice.amountSats.toLocaleString()} sats AI invoice — review fee and Send.`);
  });
  document.getElementById('ai-inv-copy-addr-btn').addEventListener('click', async () => {
    const target = cachedActiveAiFundingQuote?.depositAddress
      || cachedActiveAiInvoice?.lightningInvoice
      || cachedActiveAiInvoice?.paymentAddress
      || '';
    if (!target) return;
    await navigator.clipboard.writeText(target);
    showBanner('Copied payment address / invoice!');
  });
  document.getElementById('ai-inv-copy-amt-btn').addEventListener('click', async () => {
    const amt = cachedActiveAiFundingQuote?.amountInFormatted
      || (cachedActiveAiInvoice?.cryptoAmountDue ? String(cachedActiveAiInvoice.cryptoAmountDue) : '');
    if (!amt) return;
    await navigator.clipboard.writeText(amt);
    showBanner(`Copied exact amount: ${amt}`);
  });
  document.getElementById('ai-inv-qr-btn').addEventListener('click', () => {
    if (cachedActiveAiInvoice?.checkoutUrl && cachedActiveAiInvoice.checkoutUrl.startsWith('https://')) {
      window.open(cachedActiveAiInvoice.checkoutUrl, '_blank', 'noopener,noreferrer');
    }
  });
  document.getElementById('ai-inv-check-btn').addEventListener('click', async () => {
    if (!cachedActiveAiInvoice?.invoiceId) return;
    try {
      const st = await bgCall('LSS_UI_AI_CHECK_INVOICE', { invoiceId: cachedActiveAiInvoice.invoiceId });
      cachedActiveAiInvoice.paid = Boolean(st?.paid);
      renderActiveAiInvoice(cachedActiveAiInvoice, cachedActiveAiFundingQuote, cachedActiveAiRail);
      if (st?.paid) {
        showBanner('Invoice paid! Refreshing balance...');
        await refreshActiveAiBalance();
      } else {
        showBanner(`Invoice status: ${st?.status || 'pending'}`);
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  document.getElementById('ai-query-provider').addEventListener('change', renderAiModelDropdown);
  document.getElementById('ai-query-model-search').addEventListener('input', renderAiModelDropdown);
  document.getElementById('ai-query-model').addEventListener('change', updateSelectedModelMeta);
  document.getElementById('ai-chat-clear-btn').addEventListener('click', () => {
    cachedAiChatHistory = [];
    renderAiChatThread();
  });
  document.getElementById('ai-chat-copy-btn').addEventListener('click', async () => {
    const lastAsst = [...cachedAiChatHistory].reverse().find((m) => m.role === 'assistant');
    if (!lastAsst?.content) return;
    await navigator.clipboard.writeText(lastAsst.content);
    showBanner('Copied last AI reply!');
  });
  document.getElementById('ai-query-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('ai-active-account')?.value || '';
    const model = document.getElementById('ai-query-model')?.value || 'anthropic/claude-sonnet-5.5';
    const promptEl = document.getElementById('ai-query-prompt');
    const prompt = String(promptEl?.value || '').trim();
    const systemPrompt = String(document.getElementById('ai-query-system')?.value || '').trim();
    const temperature = Number(document.getElementById('ai-query-temp')?.value ?? 0.7);
    const maxTokens = Number(document.getElementById('ai-query-max-tokens')?.value || 1024);
    if (!prompt || !model) return;

    const btn = document.getElementById('ai-query-submit-btn');
    const pill = document.getElementById('ai-query-usage-pill');
    const nextHistory = [...cachedAiChatHistory, { role: 'user', content: prompt }];
    cachedAiChatHistory = nextHistory;
    if (promptEl) promptEl.value = '';
    renderAiChatThread();

    btn.disabled = true;
    btn.textContent = 'Thinking...';
    if (pill) {
      pill.textContent = 'Running';
      pill.className = 'pill pill-info';
    }
    try {
      const res = await bgCall('LSS_UI_AI_QUERY', {
        id,
        model,
        messages: nextHistory,
        systemPrompt,
        temperature,
        maxTokens,
      });
      cachedAiChatHistory = [
        ...cachedAiChatHistory,
        { role: 'assistant', model: res.model || model, content: res.reply || '(Empty response)' },
      ];
      renderAiChatThread();
      if (pill) {
        pill.textContent = `${res.usage?.totalTokens || 0} tokens`;
        pill.className = 'pill pill-ok';
      }
      if (typeof res.balanceUsd === 'number') {
        const bp = document.getElementById('ai-balance-pill');
        if (bp) {
          bp.textContent = `$${res.balanceUsd.toFixed(res.balanceUsd >= 1 || res.balanceUsd === 0 ? 2 : 4)} USD`;
          bp.className = res.balanceUsd > 0 ? 'pill pill-ok' : 'pill pill-warn';
        }
      } else {
        await refreshActiveAiBalance();
      }
    } catch (err) {
      cachedAiChatHistory = [
        ...cachedAiChatHistory,
        { role: 'assistant', model: 'Error', content: err.message },
      ];
      renderAiChatThread();
      if (pill) {
        pill.textContent = 'Error';
        pill.className = 'pill pill-warn';
      }
    } finally {
      btn.disabled = false;
      btn.textContent = 'Send Message \u2192';
    }
  });
  document.getElementById('ai-scoped-key-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('ai-active-account')?.value || '';
    const name = document.getElementById('ai-scoped-key-name')?.value.trim() || 'QT Scoped Key';
    const rawLimit = document.getElementById('ai-scoped-key-limit')?.value;
    const limitUsd = rawLimit ? Number(rawLimit) : undefined;
    try {
      const res = await bgCall('LSS_UI_AI_CREATE_SCOPED_KEY', { id, name, limitUsd });
      document.getElementById('ai-scoped-key-name').value = '';
      document.getElementById('ai-scoped-key-limit').value = '';
      showBanner('Created spending-capped scoped sub-key & encrypted locally!');
      await renderAiView();
      if (res?.entry?.id) {
        const sel = document.getElementById('ai-active-account');
        if (sel) sel.value = res.entry.id;
        await refreshActiveAiBalance();
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  for (const aiBtn of document.querySelectorAll('[data-ai-provider-url]')) {
    aiBtn.addEventListener('click', () => {
      const targetUrl = aiBtn.dataset.aiProviderUrl || '';
      if (targetUrl) window.open(targetUrl, '_blank', 'noopener,noreferrer');
    });
  }
  document.getElementById('ai-key-provider').addEventListener('change', toggleAiCustomUrlsWrap);
  document.getElementById('ai-key-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const provider = document.getElementById('ai-key-provider').value;
      const label = document.getElementById('ai-key-label').value.trim();
      const creditId = provider === 'ppq' ? document.getElementById('ai-key-credit-id').value.trim() : '';
      const apiKey = document.getElementById('ai-key-secret').value.trim();
      const openaiBaseUrl = provider === 'custom' ? document.getElementById('ai-custom-openai-url').value.trim() : '';
      const anthropicBaseUrl = provider === 'custom' ? document.getElementById('ai-custom-anthropic-url').value.trim() : '';
      const geminiBaseUrl = provider === 'custom' ? document.getElementById('ai-custom-gemini-url').value.trim() : '';
      const savedRes = await bgCall('LSS_UI_AI_SAVE_KEY', {
        provider,
        label,
        creditId,
        apiKey,
        openaiBaseUrl,
        anthropicBaseUrl,
        geminiBaseUrl,
      });
      document.getElementById('ai-key-secret').value = '';
      document.getElementById('ai-key-label').value = '';
      document.getElementById('ai-key-credit-id').value = '';
      showBanner('AI API key encrypted & saved in local wallet vault!');
      await renderAiView();
      if (savedRes?.entry?.id) {
        const sel = document.getElementById('ai-active-account');
        if (sel) sel.value = savedRes.entry.id;
        await refreshActiveAiBalance();
      }
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  document.getElementById('backup-reminder-btn').addEventListener('click', () => switchTab('settings'));
  document.getElementById('asset-row-btc').addEventListener('click', () => {
    activeReceiveType = cachedAccount?.watchOnly ? 'bunker' : 'btc';
    switchTab('receive');
  });
  document.getElementById('asset-row-pqbtc').addEventListener('click', () => {
    activeReceiveType = 'pq';
    switchTab('receive');
  });
  document.getElementById('receive-back-btn').addEventListener('click', () => switchTab('assets'));
  document.getElementById('buy-back-btn').addEventListener('click', () => switchTab('assets'));
  document.getElementById('buy-copy-addr-btn').addEventListener('click', async () => {
    if (!cachedAccount?.btcSegwitAddress) return;
    await navigator.clipboard.writeText(cachedAccount.btcSegwitAddress);
    showBanner('Copied your Bitcoin SegWit address');
  });
  for (const buyBtn of document.querySelectorAll('[data-buy-provider]')) {
    buyBtn.addEventListener('click', async () => {
      const provider = buyBtn.dataset.buyProvider || 'Provider';
      const fallbackUrl = buyBtn.dataset.buyUrl || '';
      const segwitAddr = cachedAccount?.btcSegwitAddress || '';
      if (segwitAddr && navigator.clipboard) {
        try {
          await navigator.clipboard.writeText(segwitAddr);
        } catch (_) {}
      }
      if (provider === 'Coinbase' && String(cachedSettings?.network || '') === 'mainnet' && segwitAddr) {
        try {
          const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
          const timer = ac ? setTimeout(() => ac.abort(), 4000) : null;
          let openedOnramp = false;
          try {
            const resp = await fetch('https://teleporter.finance/api/onramp/session', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ address: segwitAddr }),
              signal: ac ? ac.signal : undefined,
            });
            const data = await resp.json().catch(() => ({}));
            if (resp.ok && data && typeof data.onrampUrl === 'string' && data.onrampUrl.startsWith('https://pay.coinbase.com/')) {
              window.open(data.onrampUrl, '_blank', 'noopener,noreferrer');
              showBanner('Opened Coinbase Onramp for your BTC SegWit address.');
              openedOnramp = true;
            }
          } finally {
            if (timer) clearTimeout(timer);
          }
          if (openedOnramp) return;
        } catch (_) {}
      }
      if (fallbackUrl) window.open(fallbackUrl, '_blank', 'noopener,noreferrer');
      showBanner(`Copied BTC SegWit address & opened ${provider}.`);
    });
  }
  document.getElementById('settings-back-btn').addEventListener('click', () => switchTab('assets'));

  // Receive View Actions
  for (const rbtn of document.querySelectorAll('#receive-mode-tabs .tab-mini-btn')) {
    rbtn.addEventListener('click', () => {
      activeReceiveType = rbtn.dataset.recvType;
      renderReceiveView();
    });
  }
  document.getElementById('receive-copy-btn').addEventListener('click', async () => {
    const val = document.getElementById('receive-addr-val').textContent.trim();
    if (!val || val === '--') return;
    await navigator.clipboard.writeText(val);
    showBanner(cachedAccount?.watchOnly ? 'Cold Vault address copied!' : 'Wallet address copied!');
  });
  document.getElementById('receive-fresh-btn').addEventListener('click', async () => {
    try {
      const res = await bgCall('LSS_UI_NEXT_BTC_ADDRESS');
      showBanner(`Generated fresh SegWit deposit address (${res.account.btcPath})`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  document.getElementById('receive-faucet-btn').addEventListener('click', async () => {
    try {
      await bgCall('LSS_UI_SEED_BTC');
      showBanner('Funded test hot wallet with BTC L1 + audit UTXOs!');
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  // Dev Address Copy & Dev Faucet / Refresh
  for (const cbtn of document.querySelectorAll('.btn-copy')) {
    if (!cbtn.dataset.copy) continue;
    cbtn.addEventListener('click', async () => {
      if (!cachedAccount) return;
      const k = cbtn.dataset.copy;
      const val = k === 'pq' ? cachedAccount.pqAddress : k === 'p2mr' ? cachedAccount.btcP2mrAddress : cachedAccount.btcSegwitAddress;
      await navigator.clipboard.writeText(val);
      showBanner(`Copied ${k.toUpperCase()} address!`);
    });
  }
  document.getElementById('next-btc-addr-btn').addEventListener('click', async () => {
    try {
      const res = await bgCall('LSS_UI_NEXT_BTC_ADDRESS');
      showBanner(`Rotated fresh SegWit path: ${res.account.btcPath}`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  document.getElementById('seed-btc-btn').addEventListener('click', async () => {
    try {
      await bgCall('LSS_UI_SEED_BTC');
      showBanner('Seeded spendable BTC L1 SegWit + BIP 360/361 audit UTXOs!');
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });
  document.getElementById('sync-now-btn').addEventListener('click', () => {
    refreshUI({ forceSync: true, deepScan: true }).catch((err) => showBanner(err.message, true));
  });

  // Send Tab: Bitcoin L1 vs Quantum Chain Switch
  for (const railBtn of document.querySelectorAll('#send-rail-tabs .tab-mini-btn')) {
    railBtn.addEventListener('click', () => {
      activeSendRail = railBtn.dataset.sendRail;
      for (const b of document.querySelectorAll('#send-rail-tabs .tab-mini-btn')) {
        b.classList.toggle('active', b === railBtn);
      }
      document.getElementById('send-panel-btc').classList.toggle('hidden', activeSendRail !== 'btc');
      document.getElementById('send-panel-pq').classList.toggle('hidden', activeSendRail !== 'pq');
    });
  }

  // Unit Toggle (BTC / sats) + Amount + Speed Tiers
  for (const uBtn of document.querySelectorAll('#btc-unit-btc, #btc-unit-sats')) {
    uBtn.addEventListener('click', () => {
      const nextUnit = uBtn.dataset.unit;
      if (nextUnit === btcAmountUnit) return;
      const currentSats = getBtcSendSats();
      btcAmountUnit = nextUnit;
      document.getElementById('btc-unit-btc').classList.toggle('active', nextUnit === 'btc');
      document.getElementById('btc-unit-sats').classList.toggle('active', nextUnit === 'sats');
      document.getElementById('btc-send-amt').step = nextUnit === 'btc' ? 'any' : '1';
      setBtcSendSats(currentSats);
    });
  }

  document.getElementById('btc-send-to').addEventListener('input', updateBtcSendPolicyBadge);
  document.getElementById('btc-send-amt').addEventListener('input', updateBtcSendUsdAndSummary);
  document.getElementById('btc-fee-rate').addEventListener('input', updateBtcSendUsdAndSummary);
  const splitSelEl = document.getElementById('airgap-change-splits');
  if (splitSelEl) splitSelEl.addEventListener('change', updateBtcSendUsdAndSummary);

  for (const pbtn of document.querySelectorAll('.fee-preset-btn')) {
    pbtn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.fee-preset-btn')) b.classList.toggle('active', b === pbtn);
      const tier = pbtn.dataset.feeTier;
      const fees = (cachedSnapshot && cachedSnapshot.btcFees) || { slowSatVb: 2, normalSatVb: 5, fastSatVb: 12 };
      const val = tier === 'slow' ? fees.slowSatVb : tier === 'fast' ? fees.fastSatVb : fees.normalSatVb;
      document.getElementById('btc-fee-rate').value = val;
      updateBtcSendUsdAndSummary();
    });
  }

  document.getElementById('btc-send-max-btn').addEventListener('click', () => {
    if (!cachedSnapshot) return;
    const ids = new Set(selectedCoinControlIds());
    const spendable = (cachedSnapshot.btcL1Utxos || []).filter((u) => !u.spent && u.signable && (ids.size === 0 || ids.has(u.utxoId)));
    const total = spendable.reduce((s, u) => s + Number(u.valueSats || 0), 0);
    const feeRate = Number(document.getElementById('btc-fee-rate').value || 5);
    const estFee = Math.ceil((11 + Math.max(1, spendable.length) * 72 + 43) * feeRate);
    setBtcSendSats(Math.max(547, total - estFee));
  });

  document.getElementById('btc-toggle-dev-local').addEventListener('click', () => {
    const panel = document.getElementById('btc-tech-panel');
    const isOpen = panel.classList.toggle('open');
    document.getElementById('btc-toggle-dev-local').textContent = isOpen
      ? 'Hide technical signing details \u2191'
      : 'Technical signing details \u2193';
  });

  document.getElementById('btc-inspect-psbt-btn').addEventListener('click', async () => {
    const outBox = document.getElementById('btc-tx-result');
    try {
      const amountSats = getBtcSendSats();
      const built = await bgCall('LSS_UI_BUILD_BTC_PSBT', {
        toAddress: document.getElementById('btc-send-to').value.trim(),
        amountSats,
        feeRateSatVb: Number(document.getElementById('btc-fee-rate').value),
        selectedUtxoIds: selectedCoinControlIds(),
        changeSplitCount: Number(document.getElementById('airgap-change-splits')?.value || 3),
      });
      outBox.classList.remove('hidden');
      outBox.textContent =
        `BIP-174 PSBT (Signed Offline, Ready to Broadcast)\n` +
        `TXID: ${built.txid}\n` +
        `vBytes: ${built.vbytes} | Fee: ${built.feeSats} sats (${built.feeRateSatVb} sat/vB)\n` +
        `Change: ${built.changeSats} sats -> ${built.changeAddress || 'none'}\n` +
        `PSBT Hex: ${built.psbtHex.slice(0, 140)}...`;
      showBanner('Built & signed BIP-174 PSBT offline!');
    } catch (err) {
      outBox.classList.remove('hidden');
      outBox.textContent = `Blocked: ${err.message}`;
      showBanner(err.message, true);
    }
  });

  document.getElementById('btc-l1-send-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const outBox = document.getElementById('btc-tx-result');
    const confirmCard = document.getElementById('btc-send-confirm-card');
    try {
      const amountSats = getBtcSendSats();
      const toAddress = document.getElementById('btc-send-to').value.trim();
      const feeRateSatVb = Number(document.getElementById('btc-fee-rate').value);
      const selectedUtxoIds = selectedCoinControlIds();
      const changeSplitCount = Number(document.getElementById('airgap-change-splits')?.value || 3);

      if (cachedAccount?.watchOnly) {
        const built = await bgCall('LSS_UI_BUILD_UNSIGNED_PSBT', {
          toAddress,
          amountSats,
          feeRateSatVb,
          selectedUtxoIds,
          changeSplitCount,
        });
        lastUnsignedPsbtB64 = built.unsignedPsbtBase64 || '';
        lastUnsignedPsbtTxid = built.txid || '';
        const card = document.getElementById('airgap-psbt-card');
        const box = document.getElementById('airgap-unsigned-box');
        const sumEl = document.getElementById('airgap-unsigned-summary');
        const qrEl = document.getElementById('airgap-unsigned-qr');
        const b64El = document.getElementById('airgap-unsigned-b64');
        if (card) card.classList.remove('hidden');
        if (box) box.classList.remove('hidden');
        if (b64El) b64El.value = lastUnsignedPsbtB64;
        if (sumEl) {
          const splitNote = built.usedChangeCount > 1
            ? ` | Change split: ${built.usedChangeCount} fresh P2WSH shards (${built.changeSats.toLocaleString()} sats total)`
            : built.changeSats > 0
              ? ` | Change: ${built.changeSats.toLocaleString()} sats -> ${shortAddr(built.changeAddress, 10, 6)}`
              : '';
          sumEl.textContent = `Send ${amountSats.toLocaleString()} sats -> ${shortAddr(toAddress, 10, 6)} | Fee: ${built.feeSats} sats (${built.feeRateSatVb} sat/vB)${splitNote}`;
        }
        if (qrEl) {
          if (lastUnsignedPsbtB64.length <= 1800) {
            renderQrInto(qrEl, lastUnsignedPsbtB64);
          } else {
            qrEl.textContent = 'PSBT exceeds single QR capacity — use Download .psbt File (USB).';
          }
        }
        showBanner('Unsigned BIP-174 PSBT built! Transfer to your offline air-gapped signer.');
        return;
      }

      const res = await bgCall('LSS_UI_SEND_BTC_L1', {
        toAddress,
        amountSats,
        feeRateSatVb,
        selectedUtxoIds,
        changeSplitCount,
      });
      lastBroadcastTxid = res.txid;
      confirmCard.classList.remove('hidden');
      document.getElementById('btc-confirm-badge').textContent = res.backend || 'Confirmed';
      const hotSplitNote = res.usedChangeCount > 1
        ? ` \u2022 Change sharded across ${res.usedChangeCount} fresh addresses`
        : '';
      document.getElementById('btc-confirm-summary').textContent =
        `${formatUnits(amountSats, 8)} BTC \u2192 ${shortAddr(toAddress, 10, 6)} (Fee: ${res.feeSats || '-'} sats${hotSplitNote})`;
      document.getElementById('btc-confirm-txid').textContent = shortAddr(res.txid, 14, 10);
      const expEl = document.getElementById('btc-confirm-explorer-link');
      if (expEl) {
        if (isSafeExplorerUrl(res.explorerUrl)) {
          expEl.href = res.explorerUrl;
          expEl.classList.remove('hidden');
        } else {
          expEl.removeAttribute('href');
          expEl.classList.add('hidden');
        }
      }

      outBox.classList.remove('hidden');
      outBox.textContent =
        `Broadcast Confirmed (${res.backend})\n` +
        `TXID: ${res.txid}\n` +
        `vBytes: ${res.vbytes || '-'} | Fee: ${res.feeSats || '-'} sats`;
      showBanner(`Sent ${formatUnits(amountSats, 8)} BTC!`);
      await refreshUI();
    } catch (err) {
      outBox.classList.remove('hidden');
      outBox.textContent = `Error: ${err.message}`;
      showBanner(err.message, true);
    }
  });

  // Air-Gapped Cold Vault PSBT Export / Import / Verify / Broadcast
  document.getElementById('airgap-download-psbt-btn').addEventListener('click', () => {
    if (!lastUnsignedPsbtB64) {
      showBanner('Build an unsigned PSBT first.', true);
      return;
    }
    const bytes = base64ToUint8Array(lastUnsignedPsbtB64);
    const blob = new Blob([bytes], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `qt-unsigned-${(lastUnsignedPsbtTxid || 'tx').slice(0, 8)}.psbt`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showBanner('Downloaded unsigned .psbt file for USB transfer.');
  });

  document.getElementById('airgap-copy-psbt-btn').addEventListener('click', async () => {
    if (!lastUnsignedPsbtB64) return;
    await navigator.clipboard.writeText(lastUnsignedPsbtB64);
    showBanner('Unsigned PSBT Base64 copied!');
  });

  function loadSignedPsbtFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const bytes = new Uint8Array(reader.result);
        const isBinaryPsbt = bytes.length >= 5 && bytes[0] === 0x70 && bytes[1] === 0x73 && bytes[2] === 0x62 && bytes[3] === 0x74 && bytes[4] === 0xff;
        const val = isBinaryPsbt ? uint8ArrayToBase64(bytes) : new TextDecoder('utf-8').decode(bytes).trim();
        document.getElementById('airgap-signed-input').value = val;
        verifiedSignedPsbt = '';
        document.getElementById('airgap-broadcast-btn').disabled = true;
        showBanner(`Loaded ${file.name} (${bytes.length} bytes). Click Verify Signed PSBT.`);
      } catch (err) {
        showBanner(`Failed to read PSBT file: ${err.message}`, true);
      }
    };
    reader.readAsArrayBuffer(file);
  }
  const signedDropEl = document.getElementById('airgap-signed-dropzone');
  document.getElementById('airgap-signed-file').addEventListener('change', (e) => loadSignedPsbtFile(e.target.files && e.target.files[0]));
  signedDropEl.addEventListener('dragover', (e) => { e.preventDefault(); signedDropEl.classList.add('drag-over'); });
  signedDropEl.addEventListener('dragleave', () => signedDropEl.classList.remove('drag-over'));
  signedDropEl.addEventListener('drop', (e) => {
    e.preventDefault();
    signedDropEl.classList.remove('drag-over');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      loadSignedPsbtFile(e.dataTransfer.files[0]);
    }
  });

  document.getElementById('airgap-verify-signed-btn').addEventListener('click', async () => {
    const psbt = document.getElementById('airgap-signed-input').value.trim();
    const pre = document.getElementById('airgap-signed-preview');
    const bcastBtn = document.getElementById('airgap-broadcast-btn');
    verifiedSignedPsbt = '';
    bcastBtn.disabled = true;
    try {
      const info = await bgCall('LSS_UI_INSPECT_SIGNED_PSBT', { psbt });
      verifiedSignedPsbt = psbt;
      bcastBtn.disabled = false;
      const outLines = (info.outputs || []).map((o) =>
        `  - ${o.valueSats.toLocaleString()} sats -> ${o.address} ${o.isChange ? '[VERIFIED CHANGE]' : o.isOwnReceive ? '[OWN RECEIVE]' : '[EXTERNAL]'}`
      );
      pre.classList.remove('hidden');
      pre.textContent =
        `VERIFIED SIGNED PSBT (ECDSA OK)\n` +
        `TXID: ${info.txid}\n` +
        `Size: ${info.vbytes} vB | Fee: ${info.feeSats.toLocaleString()} sats (${info.feeRateSatVb} sat/vB)\n` +
        `Outputs:\n${outLines.join('\n')}`;
      showBanner('Signed PSBT cryptographically verified! Ready to broadcast.');
    } catch (err) {
      pre.classList.remove('hidden');
      pre.textContent = `Verification Failed: ${err.message}`;
      showBanner(err.message, true);
    }
  });

  document.getElementById('airgap-broadcast-btn').addEventListener('click', async () => {
    if (!verifiedSignedPsbt) return;
    const confirmCard = document.getElementById('btc-send-confirm-card');
    try {
      const res = await bgCall('LSS_UI_BROADCAST_SIGNED_PSBT', { psbt: verifiedSignedPsbt });
      lastBroadcastTxid = res.txid;
      verifiedSignedPsbt = '';
      document.getElementById('airgap-broadcast-btn').disabled = true;
      confirmCard.classList.remove('hidden');
      document.getElementById('btc-confirm-badge').textContent = res.backend || 'Broadcast';
      document.getElementById('btc-confirm-summary').textContent =
        `Air-gapped TX broadcast (Fee: ${res.feeSats || '-'} sats | ${res.vbytes || '-'} vB)`;
      document.getElementById('btc-confirm-txid').textContent = shortAddr(res.txid, 14, 10);
      const expEl = document.getElementById('btc-confirm-explorer-link');
      if (expEl) {
        if (isSafeExplorerUrl(res.explorerUrl)) {
          expEl.href = res.explorerUrl;
          expEl.classList.remove('hidden');
        } else {
          expEl.removeAttribute('href');
          expEl.classList.add('hidden');
        }
      }
      showBanner(`Broadcast air-gapped TX ${shortAddr(res.txid, 10, 6)}!`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('settings-cold-copy-btn').addEventListener('click', async () => {
    const val = cachedAccount?.watchMode === 'HARDENED_SHARDS'
      ? (cachedAccount?.btcP2wshAddress || '')
      : (cachedAccount?.extPub || '');
    if (!val) return;
    await navigator.clipboard.writeText(val);
    showBanner(cachedAccount?.watchMode === 'HARDENED_SHARDS' ? 'Active P2WSH shard address copied!' : 'Account extended public key copied!');
  });

  document.getElementById('btc-confirm-copy-btn').addEventListener('click', async () => {
    if (!lastBroadcastTxid) return;
    await navigator.clipboard.writeText(lastBroadcastTxid);
    showBanner('Transaction ID copied!');
  });

  document.getElementById('quick-send-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await bgCall('LSS_UI_SIGN_SEND_PQ_TX', {
        txDraft: {
          txType: 'PQ_TRANSFER',
          assetSymbol: document.getElementById('send-asset').value,
          toAddress: document.getElementById('send-to').value.trim(),
          amountUnits: Number(document.getElementById('send-amt').value),
        },
      });
      showBanner(`Sent on Quantum Chain (Block #${res.block.height})`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  // Bridge Mode Tabs (Wrap / Swap / Unwrap)
  for (const bbtn of document.querySelectorAll('#bridge-mode-tabs .tab-mini-btn')) {
    bbtn.addEventListener('click', () => {
      userPickedBridgeMode = true;
      setBridgeMode(bbtn.dataset.bridgeMode);
    });
  }

  const handleNetworkChange = async (e) => {
    try {
      await bgCall('LSS_UI_SET_SETTINGS', { network: e.target.value });
      showBanner(`Switched network \u2192 ${formatNetworkStatusName(e.target.value)}`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  };
  document.getElementById('set-network').addEventListener('change', handleNetworkChange);
  const settingsNetSel = document.getElementById('settings-network-select');
  if (settingsNetSel) settingsNetSel.addEventListener('change', handleNetworkChange);

  const autoLockSel = document.getElementById('set-autolock');
  if (autoLockSel) {
    autoLockSel.addEventListener('change', async (e) => {
      try {
        const mins = Number(e.target.value);
        await bgCall('LSS_UI_SET_SETTINGS', { autoLockMinutes: mins });
        showBanner(mins > 0 ? `Auto-lock set to ${mins} minutes` : 'Auto-lock disabled');
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  document.getElementById('set-bip361-phase').addEventListener('change', async (e) => {
    try {
      await bgCall('LSS_UI_SET_SETTINGS', { bip361Phase: e.target.value });
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  const sweepFreshBtn = document.getElementById('sweep-fresh-segwit-btn');
  if (sweepFreshBtn) {
    sweepFreshBtn.addEventListener('click', async () => {
      try {
        const res = await bgCall('LSS_UI_SWEEP_TO_FRESH_SEGWIT');
        showBanner(`Swept ${res.sweptCount} exposed UTXO(s) -> ${shortAddr(res.destAddress, 10, 6)}`);
        await refreshUI();
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  const sweepBunkerBtn = document.getElementById('sweep-bunker-p2wsh-btn');
  if (sweepBunkerBtn) {
    sweepBunkerBtn.addEventListener('click', async () => {
      try {
        const exposed = (cachedSnapshot?.btcL1Utxos || []).filter(
          (u) => !u.spent && u.signable && u.audit && (u.audit.riskLevel === 'CRITICAL' || u.audit.riskLevel === 'HIGH')
        );
        const res = await bgCall('LSS_UI_SWEEP_TO_FRESH_SEGWIT', {
          targetType: 'P2WSH_BUNKER',
          includeAllNonBunker: exposed.length === 0,
        });
        showBanner(`Moved ${res.sweptCount} UTXO(s) to spend-locked P2WSH Quantum Bunker (${shortAddr(res.destAddress, 10, 6)})`);
        await refreshUI();
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  const bunkerLockToggle = document.getElementById('set-bunker-lock-toggle');
  if (bunkerLockToggle) {
    bunkerLockToggle.addEventListener('change', async (e) => {
      try {
        const locked = Boolean(e.target.checked);
        await bgCall('LSS_UI_SET_BUNKER_LOCK', { locked });
        showBanner(locked ? 'Quantum Bunker spend-lock enabled (zero-spend at rest).' : 'Quantum Bunker spend-lock unlocked for manual spends.');
        await refreshUI();
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  const watchAddBtn = document.getElementById('shield-watch-add-btn');
  if (watchAddBtn) {
    watchAddBtn.addEventListener('click', async () => {
      try {
        const input = document.getElementById('shield-scan-addr');
        const address = input ? input.value.trim() : '';
        const res = await bgCall('LSS_UI_WATCH_ADD', { address });
        if (input) input.value = '';
        showBanner(`Added ${shortAddr(res.audited.address, 10, 6)} to Watch-Only Cold Monitor`);
        const allAudit = await bgCall('LSS_UI_WATCH_AUDIT_ALL');
        renderWatchMonitorList(res.watchAddresses || [], allAudit);
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  const watchRefreshBtn = document.getElementById('watch-refresh-all-btn');
  if (watchRefreshBtn) {
    watchRefreshBtn.addEventListener('click', async () => {
      try {
        watchRefreshBtn.disabled = true;
        watchRefreshBtn.textContent = 'Scanning Watched Addresses...';
        const res = await bgCall('LSS_UI_WATCH_AUDIT_ALL');
        renderWatchMonitorList(cachedSettings?.watchAddresses || [], res);
        showBanner(`Audited ${res.items.length} cold address(es): ${formatUnits(res.totalSats, 8)} BTC total (${res.exposedCount} exposed)`);
      } catch (err) {
        showBanner(err.message, true);
      } finally {
        watchRefreshBtn.disabled = false;
        watchRefreshBtn.textContent = 'Refresh Watched Exposure Balances';
      }
    });
  }

  const shieldScanForm = document.getElementById('shield-scan-form');
  if (shieldScanForm) {
    shieldScanForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const box = document.getElementById('shield-scan-result');
      try {
        const address = document.getElementById('shield-scan-addr').value.trim();
        const res = await bgCall('LSS_UI_AUDIT_EXTERNAL_ADDRESS', { address });
        const badge = getFriendlyExposureBadge(res.audit);
        const top = document.createElement('div');
        top.className = 'utxo-top';
        const addrStrong = document.createElement('strong');
        addrStrong.className = 'mono';
        addrStrong.textContent = shortAddr(res.address, 12, 8);
        const pill = document.createElement('span');
        pill.className = `pill ${badge.cls}`;
        pill.textContent = badge.label;
        top.append(addrStrong, pill);

        const desc = document.createElement('div');
        desc.className = 'muted';
        desc.style.marginTop = '4px';
        desc.textContent = res.audit.note;

        const stats = document.createElement('div');
        stats.className = 'mono muted';
        stats.style.marginTop = '6px';
        stats.textContent = res.overview
          ? `On-chain (${res.network}): ${res.overview.spentTxoCount} prior spends \u2022 ${formatUnits(res.overview.totalSats, 8)} BTC`
          : `Format check only (${res.classification.type}; live on-chain check offline)`;

        box.className = 'shield-summary';
        box.replaceChildren(top, desc, stats);
        box.classList.remove('hidden');
      } catch (err) {
        box.className = 'callout-warn';
        box.style.marginTop = '10px';
        box.textContent = err.message;
        box.classList.remove('hidden');
      }
    });
  }

  document.getElementById('sweep-p2mr-btn').addEventListener('click', async () => {
    try {
      const res = await bgCall('LSS_UI_SUBMIT_MIGRATION', { targetMode: 'P2MR_SIMNET', onlyExposed: true });
      showBanner(`Swept ${res.plan.inputCount} exposed UTXOs into BIP 360 P2MR (${res.newUtxo.valueSats.toLocaleString()} sats)!`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('sweep-pqchain-btn').addEventListener('click', async () => {
    try {
      const res = await bgCall('LSS_UI_SUBMIT_MIGRATION', { targetMode: 'BRIDGE_TO_PQ_CHAIN', onlyExposed: true });
      showBanner(`Bridged ${res.mintedUnits.toLocaleString()} pqBTC to ${shortAddr(cachedAccount.pqAddress, 8, 6)}!`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('bridge-refresh-oracle-btn').addEventListener('click', async () => {
    try {
      const res = await bgCall('LSS_UI_REFRESH_ORACLE');
      showBanner(`Spot BTC = $${Number(res.rates.btcUsd).toLocaleString()} (${res.rates.mode})`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('bridge-dest-chain').addEventListener('change', (e) => {
    document.getElementById('bridge-evm-wrap').classList.toggle('hidden', e.target.value !== 'EVM');
  });

  document.getElementById('swap-dest-chain').addEventListener('change', (e) => {
    document.getElementById('swap-dest-addr-wrap').classList.toggle('hidden', e.target.value === 'QUANTUM_CHAIN');
  });

  document.getElementById('bridge-deposit-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const amountSats = Number(document.getElementById('bridge-dep-sats').value);
      const proveStark = document.getElementById('bridge-dep-stark').checked;
      const route = document.getElementById('bridge-route').value;
      const destChain = document.getElementById('bridge-dest-chain').value;
      const destEvmAddress = document.getElementById('bridge-dest-evm').value.trim();
      showBanner(proveStark ? 'Generating proof & wrapping...' : 'Wrapping BTC via Quantum Chain...');
      const res = await bgCall('LSS_UI_BRIDGE_DEPOSIT', {
        amountSats,
        proveStark,
        route,
        destChain,
        destEvmAddress,
      });
      showBanner(
        `Wrapped ${formatUnits(res.mintedUnits, 8)} ${destChain === 'EVM' ? 'qtBTC' : 'pqBTC'} (saved ${res.feeSavedUnits} sats)`
      );
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  for (const rbtn of document.querySelectorAll('#swap-rail-tabs .tab-mini-btn')) {
    rbtn.addEventListener('click', () => {
      setSwapRail(rbtn.dataset.swapRail);
    });
  }

  for (const id of ['l1-swap-amt-sats', 'l1-swap-slippage', 'l1-swap-target', 'l1-swap-dest-addr']) {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener('input', () => clearL1SwapQuote(''));
      el.addEventListener('change', () => clearL1SwapQuote(''));
    }
  }

  const l1SwapForm = document.getElementById('l1-swap-form');
  if (l1SwapForm) {
    l1SwapForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        clearL1SwapQuote('');
        const res = await bgCall('LSS_UI_GET_L1_SWAP_QUOTE', {
          amountSats: Number(document.getElementById('l1-swap-amt-sats').value),
          targetId: document.getElementById('l1-swap-target').value,
          destAddress: document.getElementById('l1-swap-dest-addr').value.trim(),
          slippageBps: Number(document.getElementById('l1-swap-slippage').value),
        });
        renderL1SwapQuote(res.quote);
      } catch (err) {
        clearL1SwapQuote(err.message || 'Quote unavailable');
        showBanner(err.message || 'Quote unavailable', true);
      }
    });
  }

  const l1SwapConfirmBtn = document.getElementById('l1-swap-confirm-btn');
  if (l1SwapConfirmBtn) {
    l1SwapConfirmBtn.addEventListener('click', async () => {
      if (!cachedL1SwapQuote) return;
      try {
        l1SwapConfirmBtn.disabled = true;
        const res = await bgCall('LSS_UI_EXECUTE_L1_SWAP', {
          quote: cachedL1SwapQuote,
          amountSats: Number(document.getElementById('l1-swap-amt-sats').value),
          selectedUtxoIds: selectedCoinControlIds(),
        });
        clearL1SwapQuote('');
        showBanner(`L1 Swap broadcast (${shortAddr(res.txid, 10, 6)}) \u2192 ${res.outSymbol}`);
        await refreshUI();
      } catch (err) {
        showBanner(err.message, true);
        updateL1SwapCountdown();
      }
    });
  }

  document.getElementById('bridge-swap-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const inAsset = document.getElementById('swap-in-asset').value;
      const outAsset = document.getElementById('swap-out-asset').value;
      const amountUnits = Number(document.getElementById('swap-amt').value);
      const destChain = document.getElementById('swap-dest-chain').value;
      const destAddress = document.getElementById('swap-dest-addr').value.trim();
      const res = await bgCall('LSS_UI_SIGN_SEND_PQ_TX', {
        txDraft: {
          txType: 'PQ_BRIDGE_SWAP',
          assetSymbol: inAsset,
          amountUnits,
          toAddress: destChain === 'QUANTUM_CHAIN' ? cachedAccount.pqAddress : '',
          destChain,
          destAddress: destChain === 'QUANTUM_CHAIN' ? '' : destAddress,
          memo: `SWAP_OUT:${outAsset}|popup-15bps`,
        },
      });
      showBanner(`Swapped ${amountUnits.toLocaleString()} ${inAsset} \u2192 ${res.tx.outUnits.toLocaleString()} ${outAsset}`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('bridge-unwrap-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const destAddress = document.getElementById('unwrap-dest-btc').value.trim();
      const amountUnits = Number(document.getElementById('unwrap-amt-sats').value);
      await bgCall('LSS_UI_SIGN_SEND_PQ_TX', {
        txDraft: {
          txType: 'PQ_UNWRAP_TO_BTC',
          assetSymbol: 'pqBTC',
          amountUnits,
          destChain: 'BITCOIN_BIP360_SIMNET',
          destAddress,
        },
      });
      showBanner(`Unwrapped ${formatUnits(amountUnits, 8)} BTC \u2192 ${shortAddr(destAddress, 10, 6)}`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  // Settings: Passkey Enroll/Disable, Change Password, Reveal 12-word phrase, Reset Vault, RPC config
  document.getElementById('passkey-enroll-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = document.getElementById('passkey-enroll-btn');
    const password = document.getElementById('passkey-enroll-pw').value;
    if (btn) btn.disabled = true;
    try {
      const enrolled = await enrollPasskeyPrfCredential();
      await bgCall('LSS_UI_PASSKEY_ENROLL', {
        password,
        rpId: enrolled.rpId,
        credentialIdHex: enrolled.credentialIdHex,
        prfSaltHex: enrolled.prfSaltHex,
        prfKeyHex: enrolled.prfKeyHex,
        label: enrolled.label,
      });
      document.getElementById('passkey-enroll-pw').value = '';
      showBanner('Passkey biometric unlock enabled!');
      await refreshUI();
    } catch (err) {
      showBanner(err.message || 'Passkey enrollment failed', true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById('passkey-disable-btn').addEventListener('click', async () => {
    try {
      await bgCall('LSS_UI_PASSKEY_DISABLE');
      showBanner('Passkey unlock disabled (password & recovery phrase remain active).');
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('change-pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const currentPassword = document.getElementById('change-pw-current').value;
      const newPassword = document.getElementById('change-pw-new').value;
      const confirmPassword = document.getElementById('change-pw-confirm').value;
      if (newPassword !== confirmPassword) {
        throw new Error('New vault passwords do not match');
      }
      await bgCall('LSS_UI_CHANGE_PASSWORD', { currentPassword, newPassword });
      document.getElementById('change-pw-current').value = '';
      document.getElementById('change-pw-new').value = '';
      document.getElementById('change-pw-confirm').value = '';
      showBanner('Vault password updated & encrypted with PBKDF2-SHA256 (600,000 iterations).');
      await refreshUI();
    } catch (err) {
      showBanner(err.message || 'Password update failed', true);
    }
  });

  document.getElementById('reveal-seed-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const password = document.getElementById('reveal-seed-pw').value;
      const res = await bgCall('LSS_UI_EXPORT_MNEMONIC', { password, markBackedUp: true });
      renderWordGrid(document.getElementById('revealed-seed-grid'), res.mnemonic);
      document.getElementById('revealed-seed-box').dataset.mnemonic = res.mnemonic;
      document.getElementById('revealed-seed-box').classList.remove('hidden');
      document.getElementById('reveal-seed-pw').value = '';
      showBanner('Recovery phrase decrypted! Keep it offline.');
      await refreshUI();
    } catch (err) {
      showBanner(err.message || 'Incorrect vault password', true);
    }
  });

  document.getElementById('revealed-seed-copy-btn').addEventListener('click', async () => {
    const phrase = document.getElementById('revealed-seed-box').dataset.mnemonic || '';
    if (!phrase) return;
    await navigator.clipboard.writeText(phrase);
    showBanner('Recovery phrase copied! Clear clipboard when done.');
  });

  document.getElementById('revealed-seed-hide-btn').addEventListener('click', () => {
    document.getElementById('revealed-seed-box').dataset.mnemonic = '';
    hideRevealedSeed();
  });

  document.getElementById('settings-reset-btn').addEventListener('click', async () => {
    const btn = document.getElementById('settings-reset-btn');
    if (!settingsResetPending) {
      settingsResetPending = true;
      btn.textContent = 'Click again to wipe local vault & start fresh';
      if (settingsResetTimer) clearTimeout(settingsResetTimer);
      settingsResetTimer = setTimeout(() => {
        settingsResetPending = false;
        btn.textContent = 'Reset / Remove Vault';
      }, 8000);
      return;
    }
    try {
      settingsResetPending = false;
      btn.textContent = 'Reset / Remove Vault';
      hideRevealedSeed();
      await bgCall('LSS_UI_RESET_VAULT');
      showBanner('Local vault wiped. Set up or import your recovery phrase.');
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('btc-backend-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const mode = document.getElementById('set-btc-backend').value;
      const url = document.getElementById('set-btc-backend-url').value.trim();
      const payload = mode === 'BITCOIN_CORE_RPC' ? { mode, coreRpcUrl: url } : { mode, esploraUrl: url };
      await bgCall('LSS_UI_SET_BTC_BACKEND', payload);
      showBanner(`BTC backend switched \u2192 ${mode}`);
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('rpc-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await bgCall('LSS_UI_SET_SETTINGS', { rpcUrl: document.getElementById('set-rpc-url').value.trim() });
      showBanner('Saved RPC URL');
      await refreshUI();
    } catch (err) {
      showBanner(err.message, true);
    }
  });
}

document.addEventListener('DOMContentLoaded', () => {
  syncFullscreenUi();
  wireEvents();
  let lastTouchMs = 0;
  const recordActivity = () => {
    const now = Date.now();
    if (now - lastTouchMs < 15000) return;
    lastTouchMs = now;
    bgCall('LSS_UI_TOUCH_ACTIVITY').catch(() => {});
  };
  document.addEventListener('pointerdown', recordActivity, { passive: true });
  document.addEventListener('keydown', recordActivity, { passive: true });
  refreshUI().catch((err) => showBanner(err.message, true));

  // Keep Side Panel and Full-Screen tabs synchronized on lock/unlock/reset/network changes
  if (typeof globalThis.chrome !== 'undefined' && globalThis.chrome.storage?.onChanged) {
    globalThis.chrome.storage.onChanged.addListener((changes) => {
      if (
        changes.qt_wallet_session_unlocked_v1 ||
        changes.qt_wallet_vault_v1 ||
        changes.qt_wallet_settings_v1 ||
        changes.lss_pq_wallet_session_unlocked_v1
      ) {
        refreshUI({ skipBackgroundSync: false }).catch(() => {});
      }
    });
  }
});

window.addEventListener('lss-embed-refresh', () => {
  refreshUI().catch(() => {});
});

function renderWatchMonitorList(savedList = [], auditResult = null) {
  const wrap = document.getElementById('watch-list-wrap');
  const summaryEl = document.getElementById('watch-monitor-summary');
  const refreshBtn = document.getElementById('watch-refresh-all-btn');
  if (!wrap) return;

  const auditMap = new Map();
  if (auditResult && Array.isArray(auditResult.items)) {
    for (const item of auditResult.items) {
      auditMap.set(item.address, item);
    }
  }

  if (summaryEl) {
    if (auditResult && savedList.length > 0) {
      summaryEl.textContent = `${savedList.length} watched · ${formatUnits(auditResult.exposedSats || 0, 8)} BTC exposed`;
    } else {
      summaryEl.textContent = `${savedList.length} ${savedList.length === 1 ? 'address' : 'addresses'}`;
    }
  }
  if (refreshBtn) refreshBtn.classList.toggle('hidden', savedList.length === 0);

  if (savedList.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'muted';
    empty.textContent = 'Add external Taproot, Legacy, or Hardware Vault addresses above to monitor exposure without importing keys.';
    wrap.replaceChildren(empty);
    return;
  }

  wrap.replaceChildren();
  for (const entry of savedList) {
    const item = auditMap.get(entry.address);
    const card = document.createElement('div');
    card.className = 'utxo-item';

    const top = document.createElement('div');
    top.className = 'utxo-top';
    const addrStrong = document.createElement('strong');
    addrStrong.className = 'mono';
    addrStrong.textContent = shortAddr(entry.address, 10, 8);

    const rightControls = document.createElement('div');
    rightControls.style.display = 'flex';
    rightControls.style.gap = '6px';
    rightControls.style.alignItems = 'center';

    const pill = document.createElement('span');
    if (item && item.audit) {
      const badge = getFriendlyExposureBadge(item.audit);
      pill.className = `pill ${badge.cls}`;
      pill.textContent = item.overview
        ? `${formatUnits(item.overview.totalSats, 8)} BTC`
        : item.classification?.type || 'Audited';
    } else {
      pill.className = 'pill pill-net';
      pill.textContent = 'Click Refresh';
    }

    const rmBtn = document.createElement('button');
    rmBtn.type = 'button';
    rmBtn.className = 'btn-copy';
    rmBtn.textContent = 'Remove';
    rmBtn.addEventListener('click', async () => {
      try {
        await bgCall('LSS_UI_WATCH_REMOVE', { address: entry.address });
        await refreshUI();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    rightControls.append(pill, rmBtn);
    top.append(addrStrong, rightControls);

    const sub = document.createElement('div');
    sub.className = 'muted';
    sub.textContent = item && item.audit
      ? `${item.audit.addressType} · ${item.overview ? `${item.overview.spentTxoCount} prior spends` : 'offline format check'}`
      : 'Watch-only external monitor (click Refresh Watched Exposure Balances)';

    card.append(top, sub);
    wrap.appendChild(card);
  }
}
