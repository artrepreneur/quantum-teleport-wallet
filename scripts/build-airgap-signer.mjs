#!/usr/bin/env node
'use strict';

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const CRYPTO_DIR = path.join(ROOT_DIR, 'wallet-extension', 'src', 'crypto');
const VENDOR_QR_PATH = path.join(ROOT_DIR, 'wallet-extension', 'src', 'vendor', 'qrcode.min.js');
const OUT_DIR = path.join(ROOT_DIR, 'dist');
const OUT_HTML_PATH = path.join(OUT_DIR, 'quantum-teleport-airgap-signer.html');
const OUT_SHA_PATH = path.join(OUT_DIR, 'quantum-teleport-airgap-signer.html.sha256');
const DOWNLOADS_DIR = path.join(ROOT_DIR, 'downloads');
const DOWNLOADS_HTML_PATH = path.join(DOWNLOADS_DIR, 'quantum-teleport-airgap-signer.html');
const DOWNLOADS_SHA_PATH = path.join(DOWNLOADS_DIR, 'quantum-teleport-airgap-signer.html.sha256');
const VAULT_CHECKSUM_PATH = path.join(ROOT_DIR, 'web', 'vault', 'checksum.json');

const MODULE_ORDER = [
  'sha256.js',
  'sha512.js',
  'bip39_english.js',
  'bip360_bip361.js',
  'btc_keys.js',
  'btc_tx.js',
  'slh_dsa_128s.js',
  'shrincs_stateless.js',
  'vault.js',
];

function transformEsmModule(modName, source) {
  const exportedNames = new Set();

  // Replace static named imports (single-line or multi-line)
  let code = source.replace(
    /^\s*import\s*\{([\s\S]*?)\}\s*from\s*['"]\.\/([^'"]+)['"]\s*;?/gm,
    (_, specifiers, target) => {
      const cleaned = specifiers
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => s.replace(/\s+as\s+/g, ': '))
        .join(', ');
      return `const { ${cleaned} } = __mods[${JSON.stringify(target)}];`;
    }
  );

  // Strip `export ` on declarations and collect exported symbol names
  code = code.replace(
    /^\s*export\s+(async\s+)?(function|const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)/gm,
    (_, asyncKw = '', declKw, ident) => {
      exportedNames.add(ident);
      return `${asyncKw}${declKw} ${ident}`;
    }
  );

  // Safety check: ensure no stray import/export remains at line start
  if (/^\s*(import|export)\s/m.test(code)) {
    throw new Error(`Unhandled import/export statement in ${modName}`);
  }

  const returnObj = Array.from(exportedNames).join(', ');
  return `  __mods[${JSON.stringify(modName)}] = (function () {\n${code}\n    return { ${returnObj} };\n  })();\n`;
}

function buildBundledCryptoJs() {
  const chunks = [];
  for (const modName of MODULE_ORDER) {
    const abs = path.join(CRYPTO_DIR, modName);
    const src = fs.readFileSync(abs, 'utf8');
    chunks.push(transformEsmModule(modName, src));
  }
  return [
    'const __mods = Object.create(null);',
    ...chunks,
    'window.__QT_AIRGAP_CRYPTO__ = Object.assign({}, __mods["sha256.js"], __mods["bip39_english.js"], __mods["bip360_bip361.js"], __mods["btc_keys.js"], __mods["btc_tx.js"], __mods["slh_dsa_128s.js"], __mods["shrincs_stateless.js"], __mods["vault.js"]);',
  ].join('\n');
}

function buildHtml(cryptoBundleJs, qrVendorJs) {
  // Escape closing script tags defensively inside inline script blocks
  const safeQr = qrVendorJs.replace(/<\/script/gi, '<\\/script');
  const safeCrypto = cryptoBundleJs.replace(/<\/script/gi, '<\\/script');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none';" />
<title>Quantum Teleport — Air-Gapped Offline Signer</title>
<style>
  :root {
    --bg: #0b0c0d;
    --surface: #121417;
    --surface-2: #181b1f;
    --border: #2a2f36;
    --text: #f3f5f7;
    --muted: #98a0aa;
    --accent: #d4ff40;
    --accent-ink: #0b0c0d;
    --ok: #38d39f;
    --warn: #f5b942;
    --danger: #ff5d6c;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.45;
  }
  .shell {
    max-width: 920px;
    margin: 0 auto;
    padding: 20px 16px 48px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 14px;
    margin-bottom: 16px;
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .logo {
    width: 34px; height: 34px; border-radius: 6px;
    background: var(--accent); color: var(--accent-ink);
    display: grid; place-items: center; font-weight: 800; font-size: 13px;
  }
  .brand h1 { margin: 0; font-size: 17px; letter-spacing: -0.02em; }
  .brand .sub { font-size: 12px; color: var(--muted); }
  .pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--muted);
    text-transform: uppercase; letter-spacing: 0.04em;
  }
  .pill-ok { border-color: rgba(56,211,159,.45); color: var(--ok); background: rgba(56,211,159,.1); }
  .pill-warn { border-color: rgba(245,185,66,.5); color: var(--warn); background: rgba(245,185,66,.12); }
  .pill-danger { border-color: rgba(255,93,108,.5); color: var(--danger); background: rgba(255,93,108,.12); }
  .pill-accent { border-color: rgba(212,255,64,.45); color: var(--accent); background: rgba(212,255,64,.08); }
  .banner {
    padding: 10px 12px; border-radius: 8px; margin-bottom: 14px;
    border: 1px solid var(--border); background: var(--surface-2); font-size: 13px;
  }
  .banner.warn { border-color: rgba(245,185,66,.5); background: rgba(245,185,66,.1); color: #ffe09e; }
  .banner.ok { border-color: rgba(56,211,159,.45); background: rgba(56,211,159,.08); color: #b5f4dc; }
  .banner.error { border-color: rgba(255,93,108,.5); background: rgba(255,93,108,.12); color: #ffc2c8; }
  .tabs { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 16px; }
  .tab-btn {
    padding: 10px 8px; border-radius: 8px; cursor: pointer;
    border: 1px solid var(--border); background: var(--surface); color: var(--muted);
    font-weight: 600; font-size: 12.5px; text-align: center;
  }
  .tab-btn.active { border-color: var(--accent); color: var(--accent); background: rgba(212,255,64,.08); }
  .panel { display: none; }
  .panel.active { display: block; }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px; margin-bottom: 14px;
  }
  .card-hdr { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
  .card h2 { margin: 0; font-size: 15px; }
  .muted { color: var(--muted); font-size: 12.5px; }
  .mono { font-family: var(--mono); }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
  textarea, input[type="text"], select {
    width: 100%; background: #0d0f12; color: var(--text);
    border: 1px solid var(--border); border-radius: 6px; padding: 9px 10px;
    font-family: var(--mono); font-size: 12.5px;
  }
  textarea:focus, input:focus, select:focus { outline: none; border-color: var(--accent); }
  .row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
  button.btn {
    padding: 9px 14px; border-radius: 6px; border: 1px solid var(--border);
    background: var(--surface-2); color: var(--text); font-weight: 700; font-size: 12.5px; cursor: pointer;
  }
  button.btn:hover:not(:disabled) { border-color: var(--accent); }
  button.btn:disabled { opacity: 0.45; cursor: not-allowed; }
  button.btn-primary { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); }
  button.btn-danger { background: rgba(255,93,108,.15); color: var(--danger); border-color: rgba(255,93,108,.45); }
  .seed-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin: 10px 0; }
  .seed-chip {
    background: #0d0f12; border: 1px solid var(--border); border-radius: 6px;
    padding: 7px 9px; font-family: var(--mono); font-size: 13px; display: flex; gap: 6px;
  }
  .seed-num { color: var(--muted); min-width: 22px; }
  .kv { background: #0d0f12; border: 1px solid var(--border); border-radius: 6px; padding: 10px; word-break: break-all; font-family: var(--mono); font-size: 12px; }
  .qr-wrap { background: #fff; display: inline-flex; padding: 10px; border-radius: 8px; min-width: 190px; min-height: 190px; align-items: center; justify-content: center; color: #111; font-size: 12px; text-align: center; }
  .item-list { display: flex; flex-direction: column; gap: 8px; }
  .item {
    background: #0d0f12; border: 1px solid var(--border); border-radius: 8px; padding: 10px;
  }
  .item-top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px; margin-bottom: 4px; }
  .hidden { display: none !important; }
  @media (max-width: 680px) {
    .tabs { grid-template-columns: 1fr 1fr; }
    .row { grid-template-columns: 1fr; }
    .seed-grid { grid-template-columns: repeat(2, 1fr); }
  }
</style>
</head>
<body>
<div class="shell">
  <header>
    <div class="brand">
      <div class="logo">QT</div>
      <div>
        <h1>Quantum Teleport &mdash; Air-Gapped Offline Signer</h1>
        <div class="sub">Single-file zero-network BIP-84 / 256-bit P2WSH / BIP-174 PSBT / FIPS 205 tool</div>
      </div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <span id="airgap-pill" class="pill pill-warn">Checking...</span>
      <button type="button" class="btn btn-danger" id="wipe-ram-btn">Wipe Seed from RAM</button>
    </div>
  </header>

  <div id="network-banner" class="banner warn"></div>
  <div id="status-banner" class="banner hidden"></div>

  <div class="tabs">
    <button type="button" class="tab-btn active" data-tab="seed">1. Seed (RAM Only)</button>
    <button type="button" class="tab-btn" data-tab="watch">2. Export Watch-Only</button>
    <button type="button" class="tab-btn" data-tab="verify">3. Verify Receive Addr</button>
    <button type="button" class="tab-btn" data-tab="sign">4. Inspect &amp; Sign PSBT</button>
  </div>

  <!-- TAB 1: SEED -->
  <section id="panel-seed" class="panel active">
    <div class="card">
      <div class="card-hdr">
        <h2>Seed &amp; Network (Stays Strictly in Memory)</h2>
        <span id="seed-status-pill" class="pill">No Seed Loaded</span>
      </div>
      <div class="row" style="margin-bottom:10px;">
        <div>
          <label for="net-select">Bitcoin Network</label>
          <select id="net-select">
            <option value="mainnet">Bitcoin Mainnet (bc1q / zpub)</option>
            <option value="testnet4">Bitcoin Testnet4 (tb1q / vpub)</option>
            <option value="regtest">Regtest / Simnet (bcrt1q / vpub)</option>
          </select>
        </div>
        <div style="display:flex;align-items:flex-end;gap:8px;">
          <button type="button" class="btn btn-primary" id="gen-seed-btn" style="width:100%;">Generate New 24-Word Seed (256-bit)</button>
        </div>
      </div>

      <label for="mnemonic-input">Or Paste Existing 12- or 24-Word BIP-39 Recovery Phrase</label>
      <textarea id="mnemonic-input" rows="2" placeholder="word1 word2 ... (12 or 24 BIP-39 words)" autocomplete="off" spellcheck="false"></textarea>
      <div class="btn-row">
        <button type="button" class="btn btn-primary" id="load-seed-btn">Wake Up Seed in RAM</button>
      </div>

      <div id="seed-display-wrap" class="hidden" style="margin-top:14px;">
        <div class="card-hdr">
          <span class="muted"><strong>Write these recovery words on paper/metal offline.</strong> 24 words (256-bit) recommended for post-quantum multi-wallet defense.</span>
          <span class="pill pill-accent" id="fp-pill">FP: --</span>
        </div>
        <div id="seed-grid" class="seed-grid"></div>
      </div>
    </div>

    <div class="card">
      <h2>Honest Bitcoin L1 Quantum Boundary</h2>
      <p class="muted" style="margin:6px 0 0;">
        <strong>At rest (Dormant Cold UTXOs):</strong> Single-use, never-spent 256-bit SHA-256 <span class="mono">P2WSH</span> outputs keep your <span class="mono">secp256k1</span> public key off-chain (Grover ~2<sup>128</sup> preimage cost).<br/>
        <strong>In transit (Spend-time mempool window):</strong> Broadcasting a spend must reveal the 33-byte public key + ECDSA signature until Bitcoin activates a PQ soft fork (BIP-360 <span class="mono">P2MR</span> + SLH-DSA/SHRINCS). Always use zero address reuse and high-priority next-block fee rates when waking cold coins.
      </p>
    </div>
  </section>

  <!-- TAB 2: EXPORT WATCH-ONLY -->
  <section id="panel-watch" class="panel">
    <div class="card">
      <div class="card-hdr">
        <h2>Export Watch-Only Cold Vault to Chrome Extension</h2>
        <span class="pill pill-ok">Public Data Only &bull; 0 Private Keys</span>
      </div>
      <div id="watch-no-seed" class="banner warn">Load or generate your 24-word seed in Tab 1 first.</div>
      <div id="watch-content" class="hidden">
        <div class="btn-row" style="margin-top:0;margin-bottom:12px;">
          <button type="button" class="btn btn-primary" id="export-mode-shards-btn">Mode A: Hardened Shards (Zero zpub &bull; Default)</button>
          <button type="button" class="btn" id="export-mode-zpub-btn">Mode B: Standard zpub/vpub (Sparrow / SeedSigner)</button>
        </div>

        <div id="watch-mode-banner" class="banner ok">
          <strong>Hardened Shards Mode (QT-HARDENED-SHARDS-V1):</strong> Exports 25 hardened receive + 15 hardened change 256-bit P2WSH shards with <strong>zero zpub chain code</strong>. Even if Chrome leaks this file and a quantum computer cracks one spent key, zero sibling shards can be derived.
        </div>

        <div class="row">
          <div>
            <label id="watch-main-lbl">Active Export Summary</label>
            <div class="kv" id="watch-zpub-val">--</div>
            <div class="row" style="margin-top:10px;">
              <div>
                <label>Derivation Path</label>
                <div class="kv" id="watch-path-val">--</div>
              </div>
              <div>
                <label>Master Fingerprint</label>
                <div class="kv" id="watch-fp-val">--</div>
              </div>
            </div>
            <div class="btn-row">
              <button type="button" class="btn btn-primary" id="dl-watch-json-btn">Download qt-hardened-shards.json</button>
              <button type="button" class="btn" id="copy-watch-json-btn">Copy JSON Bundle</button>
              <button type="button" class="btn hidden" id="copy-zpub-btn">Copy zpub/vpub</button>
            </div>
          </div>
          <div style="display:flex;flex-direction:column;align-items:center;gap:6px;">
            <div id="watch-qr" class="qr-wrap">QR</div>
            <span class="muted">Transfer JSON via USB (or scan zpub QR)</span>
          </div>
        </div>

        <div style="margin-top:14px;">
          <label>Day-1 Post-Quantum Readiness (Derived from Same Seed)</label>
          <div class="kv" id="watch-pq-val">--</div>
          <div class="muted" style="margin-top:4px;">NIST FIPS 205 (SLH-DSA-SHA2-128s) identity + BIP-360 P2MR Merkle Root prepared for future Bitcoin soft-fork migration.</div>
        </div>

        <div style="margin-top:12px;">
          <label id="watch-json-lbl">Hardened Shards JSON Bundle (QT-HARDENED-SHARDS-V1)</label>
          <textarea id="watch-json-out" rows="5" readonly></textarea>
        </div>
      </div>
    </div>
  </section>

  <!-- TAB 3: VERIFY RECEIVE ADDRESS -->
  <section id="panel-verify" class="panel">
    <div class="card">
      <div class="card-hdr">
        <h2>Independently Verify Receive Address Offline</h2>
        <span class="pill pill-accent">Checks Hardened Shards + Standard BIP-84</span>
      </div>
      <div id="verify-no-seed" class="banner warn">Load your seed in Tab 1 first.</div>
      <div id="verify-content" class="hidden">
        <label for="verify-addr-input">Paste Address Shown by Chrome / Exchange Withdrawal Screen</label>
        <input type="text" id="verify-addr-input" placeholder="bc1q... or tb1q..." autocomplete="off" />
        <div class="btn-row">
          <button type="button" class="btn btn-primary" id="verify-addr-btn">Verify Address Belongs to My Seed</button>
        </div>
        <div id="verify-result" class="banner hidden" style="margin-top:10px;"></div>

        <div style="margin-top:14px;padding-top:14px;border-top:1px solid var(--border);">
          <div class="card-hdr">
            <h2 style="font-size:14px;">Full BIP-360 P2MR Script-Tree Verification (Never Trust Host Root)</h2>
            <span class="pill pill-ok">Local Tree Rebuild (No Host Root)</span>
          </div>
          <p class="muted" style="margin:0 0 8px;">Rebuilds ALL leaves (primary PQ leaf + backup fallback leaf) directly from your offline seed and rejects any host-chosen root mismatch.</p>
          <div class="kv" id="verify-p2mr-rebuilt-val">--</div>
          <label for="verify-p2mr-host-input" style="margin-top:8px;">Paste Host-Claimed P2MR Merkle Root (0x...) or Address (bc1z/tb1z/bcrt1z)</label>
          <input type="text" id="verify-p2mr-host-input" placeholder="0x... Merkle root or bc1z.../bcrt1z... address" autocomplete="off" />
          <div class="btn-row">
            <button type="button" class="btn btn-primary" id="verify-p2mr-btn">Rebuild Tree &amp; Verify Host Root</button>
          </div>
          <div id="verify-p2mr-result" class="banner hidden" style="margin-top:10px;"></div>
        </div>

        <h2 style="margin:14px 0 8px;font-size:14px;">First 20 Hardened P2WSH Receive Shards (Zero Chain Code)</h2>
        <div id="verify-addr-list" class="item-list"></div>
      </div>
    </div>
  </section>

  <!-- TAB 4: INSPECT & SIGN PSBT -->
  <section id="panel-sign" class="panel">
    <div class="card">
      <div class="card-hdr">
        <h2>Inspect &amp; Sign BIP-174 PSBT Offline</h2>
        <span class="pill pill-ok">RFC 6979 Low-S ECDSA</span>
      </div>
      <div id="sign-no-seed" class="banner warn">Load your seed in Tab 1 first.</div>
      <div id="sign-content" class="hidden">
        <label for="psbt-file-input">Load Unsigned .psbt File (via USB)</label>
        <input type="file" id="psbt-file-input" accept=".psbt,.txt,application/octet-stream" style="margin-bottom:8px;" />
        <label for="psbt-text-input">Or Paste Unsigned PSBT (Base64 / Hex)</label>
        <textarea id="psbt-text-input" rows="4" placeholder="cHNidP8..."></textarea>
        <div class="btn-row">
          <button type="button" class="btn" id="inspect-psbt-btn">Inspect PSBT</button>
          <button type="button" class="btn btn-primary" id="sign-psbt-btn" disabled>Sign Offline (RFC 6979 Low-S)</button>
        </div>

        <div id="psbt-inspect-box" class="hidden" style="margin-top:14px;">
          <div id="psbt-fee-banner" class="banner"></div>
          <h2 style="font-size:13.5px;margin:8px 0 6px;">Inputs</h2>
          <div id="psbt-inputs-list" class="item-list"></div>
          <h2 style="font-size:13.5px;margin:12px 0 6px;">Outputs (Verify Every Address &amp; Amount!)</h2>
          <div id="psbt-outputs-list" class="item-list"></div>
        </div>

        <div id="psbt-signed-box" class="hidden" style="margin-top:14px;padding-top:14px;border-top:1px solid var(--border);">
          <div class="card-hdr">
            <h2>Signed &amp; Self-Verified Output</h2>
            <span class="pill pill-ok">ECDSA Signature Verified</span>
          </div>
          <div class="row">
            <div>
              <label>TXID</label>
              <div class="kv" id="signed-txid-val">--</div>
              <label style="margin-top:8px;">Signed PSBT (Base64 for Chrome / Sparrow)</label>
              <textarea id="signed-psbt-b64" rows="4" readonly></textarea>
              <div class="btn-row">
                <button type="button" class="btn btn-primary" id="dl-signed-psbt-btn">Download Signed .psbt</button>
                <button type="button" class="btn" id="copy-signed-psbt-btn">Copy Signed Base64</button>
              </div>
              <label style="margin-top:10px;">Finalized Raw TX Hex</label>
              <textarea id="signed-rawtx-hex" rows="3" readonly></textarea>
              <div class="btn-row">
                <button type="button" class="btn" id="copy-rawtx-btn">Copy Raw TX Hex</button>
              </div>
            </div>
            <div style="display:flex;flex-direction:column;align-items:center;gap:6px;">
              <div id="signed-psbt-qr" class="qr-wrap">QR</div>
              <span class="muted">Signed PSBT QR (or use USB .psbt file)</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>
</div>

<script>
${safeQr}
</script>
<script>
${safeCrypto}
</script>
<script>
(function () {
  const C = window.__QT_AIRGAP_CRYPTO__;
  let activeMnemonic = '';
  let activeSeed = null;
  let activeNetwork = 'mainnet';
  let activeRecvKeys = [];
  let activeChgKeys = [];
  let activeHardenedRecvKeys = [];
  let activeHardenedChgKeys = [];
  let activeAllKeys = [];
  let activeWatchBundle = null;
  let activeHardenedBundle = null;
  let activeExportMode = 'shards';
  let activeXpubInfo = null;
  let activeUnsignedPsbt = '';
  let lastSignedPsbtB64 = '';
  let lastSignedTxid = '';

  function $(id) { return document.getElementById(id); }

  function showStatus(msg, kind) {
    const el = $('status-banner');
    el.textContent = msg;
    el.className = 'banner ' + (kind === 'error' ? 'error' : kind === 'ok' ? 'ok' : '');
  }

  function clearStatus() {
    $('status-banner').className = 'banner hidden';
  }

  function updateAirgapBanner() {
    const online = Boolean(navigator && navigator.onLine);
    const pill = $('airgap-pill');
    const banner = $('network-banner');
    if (online) {
      pill.textContent = 'ONLINE DETECTED';
      pill.className = 'pill pill-warn';
      banner.className = 'banner warn';
      banner.textContent = 'Network detected — for real funds, copy this single HTML file onto a USB drive and open it on a permanently offline computer (Wi-Fi/Ethernet disabled). Zero network requests are ever made (CSP connect-src none).';
    } else {
      pill.textContent = 'OFFLINE AIR-GAP';
      pill.className = 'pill pill-ok';
      banner.className = 'banner ok';
      banner.textContent = 'Offline environment detected. This file runs strictly in RAM with CSP connect-src none.';
    }
  }

  function renderQr(containerEl, text) {
    const s = String(text || '').trim();
    if (!s) { containerEl.textContent = '--'; return; }
    if (s.length > 1800) {
      containerEl.textContent = 'Too large for single QR (' + s.length + ' chars). Use Download file (USB).';
      return;
    }
    if (!window.QRCode || typeof window.QRCode.toString !== 'function') {
      containerEl.textContent = 'QR unavailable';
      return;
    }
    window.QRCode.toString(s, { type: 'svg', margin: 2, width: 190, color: { dark: '#101112', light: '#ffffff' } }, function (err, svg) {
      if (err || !svg) { containerEl.textContent = 'QR unavailable'; return; }
      const doc = new DOMParser().parseFromString(svg, 'image/svg+xml');
      if (doc && doc.documentElement && doc.documentElement.nodeName.toLowerCase() === 'svg') {
        containerEl.replaceChildren(document.importNode(doc.documentElement, true));
      }
    });
  }

  function downloadBlob(filename, bytes, mime) {
    const blob = new Blob([bytes], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function formatBtc(sats) {
    return (Number(sats || 0) / 1e8).toFixed(8) + ' BTC';
  }

  function renderSeedGrid(mnemonic) {
    const grid = $('seed-grid');
    grid.replaceChildren();
    mnemonic.trim().split(/\\s+/).filter(Boolean).forEach(function (w, i) {
      const chip = document.createElement('div');
      chip.className = 'seed-chip';
      const n = document.createElement('span');
      n.className = 'seed-num';
      n.textContent = (i + 1) + '.';
      const word = document.createElement('span');
      word.textContent = w;
      chip.append(n, word);
      grid.appendChild(chip);
    });
  }

  function renderExportPanel() {
    if (!activeXpubInfo || !activeHardenedBundle || !activeWatchBundle) return;
    const isShards = activeExportMode === 'shards';
    $('export-mode-shards-btn').className = 'btn ' + (isShards ? 'btn-primary' : '');
    $('export-mode-zpub-btn').className = 'btn ' + (!isShards ? 'btn-primary' : '');
    $('copy-zpub-btn').classList.toggle('hidden', isShards);
    const modeBanner = $('watch-mode-banner');
    if (isShards) {
      modeBanner.className = 'banner ok';
      modeBanner.textContent = 'Hardened Shards Mode (QT-HARDENED-SHARDS-V1): Exports 25 hardened receive + 15 hardened change 256-bit P2WSH shards with ZERO zpub chain code. Cracking one spent key cannot derive any sibling shard.';
      $('watch-main-lbl').textContent = 'Export Mode Summary (Zero Chain Code)';
      $('watch-zpub-val').textContent = '25 Receive + 15 Change Hardened P2WSH Shards (No zpub / No chainCode)';
      $('watch-path-val').textContent = "m/84'/" + activeXpubInfo.coinType + "'/k'/0/0 & 10000+k'";
      $('dl-watch-json-btn').textContent = 'Download qt-hardened-shards.json';
      $('watch-json-lbl').textContent = 'Hardened Shards JSON Bundle (QT-HARDENED-SHARDS-V1)';
      $('watch-json-out').value = JSON.stringify(activeHardenedBundle, null, 2);
      $('watch-qr').textContent = 'Bundle contains 40 hardened P2WSH shards — use Download JSON (USB) to transfer cleanly.';
    } else {
      const fmt = activeNetwork === 'mainnet' ? 'zpub' : 'vpub';
      modeBanner.className = 'banner warn';
      modeBanner.textContent = 'Standard ' + fmt + ' Mode (QT-WATCH-VAULT-V1): Compatible with Sparrow / SeedSigner, but exports a shared non-hardened chain code. Prefer Mode A (Hardened Shards) for maximum isolation.';
      $('watch-main-lbl').textContent = 'Account Extended Public Key (' + fmt + ')';
      $('watch-zpub-val').textContent = activeXpubInfo.zpub;
      $('watch-path-val').textContent = activeXpubInfo.accountPath;
      $('dl-watch-json-btn').textContent = 'Download qt-watch-vault.json';
      $('watch-json-lbl').textContent = 'Watch-Only JSON Bundle (QT-WATCH-VAULT-V1)';
      $('watch-json-out').value = JSON.stringify(activeWatchBundle, null, 2);
      renderQr($('watch-qr'), activeXpubInfo.zpub);
    }
    $('watch-fp-val').textContent = activeXpubInfo.masterFingerprintHex;
  }

  function deriveAllForSeed() {
    if (!activeMnemonic) return;
    activeNetwork = $('net-select').value;
    activeSeed = C.deriveMasterSeed(activeMnemonic);
    activeXpubInfo = C.exportBip84AccountXpub(activeSeed, { network: activeNetwork, account: 0 });
    activeRecvKeys = C.deriveBip84Range(activeSeed, { network: activeNetwork, change: 0, startIndex: 0, endIndex: 50 });
    activeChgKeys = C.deriveBip84Range(activeSeed, { network: activeNetwork, change: 1, startIndex: 0, endIndex: 30 });
    activeHardenedRecvKeys = C.deriveHardenedBip84ShardRange(activeSeed, { network: activeNetwork, change: 0, startIndex: 0, endIndex: 30 });
    activeHardenedChgKeys = C.deriveHardenedBip84ShardRange(activeSeed, { network: activeNetwork, change: 1, startIndex: 0, endIndex: 20 });
    activeAllKeys = activeHardenedRecvKeys.concat(activeHardenedChgKeys, activeRecvKeys, activeChgKeys);

    const wState = C.deriveWalletStateFromMnemonic(activeMnemonic, activeNetwork, 0, 0);
    window.__QT_ACTIVE_WSTATE__ = wState;
    activeWatchBundle = {
      format: 'QT-WATCH-VAULT-V1',
      network: activeNetwork,
      accountPath: activeXpubInfo.accountPath,
      masterFingerprintHex: activeXpubInfo.masterFingerprintHex,
      extPub: activeXpubInfo.zpub,
      xpub: activeXpubInfo.xpub,
      preferBunkerChange: true,
      pqAddress: wState.pqAddress,
      pqPkHex: wState.pqPkHex,
      p2mrMerkleRootHex: wState.p2mrMerkleRootHex,
    };
    activeHardenedBundle = C.exportHardenedShardBundle(activeSeed, {
      network: activeNetwork,
      receiveCount: 25,
      changeCount: 15,
      pqAddress: wState.pqAddress,
      pqPkHex: wState.pqPkHex,
      p2mrMerkleRootHex: wState.p2mrMerkleRootHex,
    });

    $('seed-status-pill').textContent = 'Seed Active (RAM)';
    $('seed-status-pill').className = 'pill pill-ok';
    $('fp-pill').textContent = 'FP: ' + activeXpubInfo.masterFingerprintHex;
    $('seed-display-wrap').classList.remove('hidden');
    renderSeedGrid(activeMnemonic);

    $('watch-no-seed').classList.add('hidden');
    $('watch-content').classList.remove('hidden');
    $('watch-pq-val').textContent = 'PQ Account: ' + wState.pqAddress + '\\nP2MR Root: ' + wState.p2mrMerkleRootHex;
    renderExportPanel();

    $('verify-no-seed').classList.add('hidden');
    $('verify-content').classList.remove('hidden');
    const p2mrCheck = C.verifyOfflineP2mrTree({
      slhPk32: C.hexToBytes(wState.pqPkHex),
      btcFallbackPub33: C.hexToBytes(wState.btcPubCompressedHex),
      network: activeNetwork,
    });
    $('verify-p2mr-rebuilt-val').textContent =
      'Rebuilt Root: ' + p2mrCheck.rebuiltRootHex +
      '\\nRebuilt P2MR Addr: ' + p2mrCheck.rebuiltAddress +
      '\\nLeaves Verified Locally: ' + p2mrCheck.leavesVerified + ' (' + p2mrCheck.leaves.map(function (l) { return l.label; }).join(' + ') + ')';
    const list = $('verify-addr-list');
    list.replaceChildren();
    activeHardenedRecvKeys.slice(0, 20).forEach(function (k) {
      const div = document.createElement('div');
      div.className = 'item';
      const top = document.createElement('div');
      top.className = 'item-top';
      const pathSpan = document.createElement('strong');
      pathSpan.className = 'mono';
      pathSpan.textContent = k.path;
      const badge = document.createElement('span');
      badge.className = 'pill pill-accent';
      badge.textContent = 'Hardened Shard #' + k.index;
      top.append(pathSpan, badge);
      const wsh = document.createElement('div');
      wsh.className = 'mono';
      wsh.style.fontSize = '12px';
      wsh.textContent = 'Bunker P2WSH (256-bit): ' + k.p2wshAddress;
      const wpkh = document.createElement('div');
      wpkh.className = 'mono muted';
      wpkh.style.fontSize = '11.5px';
      wpkh.textContent = 'Standard P2WPKH: ' + k.p2wpkhAddress;
      div.append(top, wsh, wpkh);
      list.appendChild(div);
    });

    $('sign-no-seed').classList.add('hidden');
    $('sign-content').classList.remove('hidden');
  }

  function wipeRam() {
    activeMnemonic = '';
    activeSeed = null;
    activeRecvKeys = [];
    activeChgKeys = [];
    activeHardenedRecvKeys = [];
    activeHardenedChgKeys = [];
    activeAllKeys = [];
    activeWatchBundle = null;
    activeHardenedBundle = null;
    activeXpubInfo = null;
    window.__QT_ACTIVE_WSTATE__ = null;
    activeUnsignedPsbt = '';
    lastSignedPsbtB64 = '';
    lastSignedTxid = '';
    $('mnemonic-input').value = '';
    $('seed-grid').replaceChildren();
    $('seed-display-wrap').classList.add('hidden');
    $('seed-status-pill').textContent = 'No Seed Loaded';
    $('seed-status-pill').className = 'pill';
    $('watch-content').classList.add('hidden');
    $('watch-no-seed').classList.remove('hidden');
    $('watch-json-out').value = '';
    $('verify-content').classList.add('hidden');
    $('verify-no-seed').classList.remove('hidden');
    $('verify-addr-list').replaceChildren();
    $('sign-content').classList.add('hidden');
    $('sign-no-seed').classList.remove('hidden');
    $('psbt-text-input').value = '';
    $('psbt-inspect-box').classList.add('hidden');
    $('psbt-signed-box').classList.add('hidden');
    $('signed-psbt-b64').value = '';
    $('signed-rawtx-hex').value = '';
    $('sign-psbt-btn').disabled = true;
    showStatus('Wiped seed and derived keys from browser RAM.', 'ok');
  }

  function switchTab(name) {
    document.querySelectorAll('.tab-btn').forEach(function (b) {
      b.classList.toggle('active', b.dataset.tab === name);
    });
    document.querySelectorAll('.panel').forEach(function (p) {
      p.classList.toggle('active', p.id === 'panel-' + name);
    });
  }

  document.querySelectorAll('.tab-btn').forEach(function (b) {
    b.addEventListener('click', function () { switchTab(b.dataset.tab); });
  });
  window.addEventListener('online', updateAirgapBanner);
  window.addEventListener('offline', updateAirgapBanner);
  updateAirgapBanner();

  $('wipe-ram-btn').addEventListener('click', wipeRam);
  $('net-select').addEventListener('change', function () {
    if (activeMnemonic) {
      deriveAllForSeed();
      showStatus('Re-derived keys for ' + activeNetwork + '.', 'ok');
    }
  });

  $('gen-seed-btn').addEventListener('click', function () {
    try {
      activeMnemonic = C.generateMnemonic24();
      $('mnemonic-input').value = activeMnemonic;
      deriveAllForSeed();
      showStatus('Generated new 24-word (256-bit) BIP-39 seed in RAM using WebCrypto CSPRNG.', 'ok');
    } catch (err) {
      showStatus(err.message, 'error');
    }
  });

  $('load-seed-btn').addEventListener('click', function () {
    try {
      activeMnemonic = C.normalizeMnemonic($('mnemonic-input').value);
      deriveAllForSeed();
      showStatus('Seed verified and derived locally in RAM.', 'ok');
    } catch (err) {
      showStatus(err.message, 'error');
    }
  });

  $('export-mode-shards-btn').addEventListener('click', function () {
    activeExportMode = 'shards';
    renderExportPanel();
  });
  $('export-mode-zpub-btn').addEventListener('click', function () {
    activeExportMode = 'zpub';
    renderExportPanel();
  });

  $('copy-watch-json-btn').addEventListener('click', function () {
    if (!activeHardenedBundle && !activeWatchBundle) return;
    navigator.clipboard.writeText($('watch-json-out').value);
    showStatus('Watch-Only JSON copied (zero private keys).', 'ok');
  });
  $('copy-zpub-btn').addEventListener('click', function () {
    if (!activeWatchBundle) return;
    navigator.clipboard.writeText(activeWatchBundle.extPub);
    showStatus('Extended public key copied.', 'ok');
  });
  $('dl-watch-json-btn').addEventListener('click', function () {
    if (!activeXpubInfo) return;
    const bytes = new TextEncoder().encode($('watch-json-out').value);
    const fname = activeExportMode === 'shards'
      ? 'qt-hardened-shards-' + activeXpubInfo.masterFingerprintHex + '.json'
      : 'qt-watch-vault-' + activeXpubInfo.masterFingerprintHex + '.json';
    downloadBlob(fname, bytes, 'application/json');
    showStatus('Downloaded ' + fname + ' for Chrome.', 'ok');
  });

  $('verify-addr-btn').addEventListener('click', function () {
    const target = $('verify-addr-input').value.trim();
    const resEl = $('verify-result');
    resEl.classList.remove('hidden');
    if (!target) {
      resEl.className = 'banner warn';
      resEl.textContent = 'Enter a Bitcoin address to verify.';
      return;
    }
    const found = activeAllKeys.find(function (k) {
      return k.p2wshAddress === target || k.p2wpkhAddress === target;
    });
    if (found) {
      const kind = found.p2wshAddress === target ? '256-bit SHA-256 P2WSH Quantum Bunker' : 'Standard P2WPKH SegWit';
      const branch = found.change === 1 ? 'Change' : 'Receive';
      resEl.className = 'banner ok';
      resEl.textContent = 'VERIFIED! Belongs to your offline seed (' + branch + ' ' + found.path + ' — ' + kind + '). Safe to receive funds.';
    } else {
      resEl.className = 'banner error';
      resEl.textContent = 'WARNING: Address NOT found in first 50 receive / 30 change addresses of this seed! Do NOT send funds.';
    }
  });

  $('verify-p2mr-btn').addEventListener('click', function () {
    const claimed = $('verify-p2mr-host-input').value.trim();
    const resEl = $('verify-p2mr-result');
    resEl.classList.remove('hidden');
    const wState = window.__QT_ACTIVE_WSTATE__;
    if (!wState) {
      resEl.className = 'banner warn';
      resEl.textContent = 'Load your seed in Tab 1 first.';
      return;
    }
    if (!claimed) {
      resEl.className = 'banner warn';
      resEl.textContent = 'Paste a host-claimed P2MR Merkle root (0x...) or P2MR address.';
      return;
    }
    const isHexRoot = /^(0x)?[0-9a-fA-F]{64}$/.test(claimed);
    const check = C.verifyOfflineP2mrTree({
      slhPk32: C.hexToBytes(wState.pqPkHex),
      btcFallbackPub33: C.hexToBytes(wState.btcPubCompressedHex),
      network: activeNetwork,
      hostClaimedRootHex: isHexRoot ? claimed : '',
      hostClaimedAddress: isHexRoot ? '' : claimed,
    });
    if (check.verified) {
      resEl.className = 'banner ok';
      resEl.textContent = 'VERIFIED! Full P2MR script tree (' + check.leavesVerified + ' leaves incl. backup leaf) rebuilt offline matches host claim byte-for-byte.';
    } else {
      resEl.className = 'banner error';
      resEl.textContent = 'REJECTED! ' + check.errors.join(' ');
    }
  });

  function readUnsignedPsbtFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = function () {
      const bytes = new Uint8Array(reader.result);
      const isBin = bytes.length >= 5 && bytes[0] === 0x70 && bytes[1] === 0x73 && bytes[2] === 0x62 && bytes[3] === 0x74 && bytes[4] === 0xff;
      $('psbt-text-input').value = isBin ? C.bytesToBase64(bytes) : new TextDecoder('utf-8').decode(bytes).trim();
      $('sign-psbt-btn').disabled = true;
      showStatus('Loaded ' + file.name + ' (' + bytes.length + ' bytes). Click Inspect PSBT.', 'ok');
    };
    reader.readAsArrayBuffer(file);
  }
  $('psbt-file-input').addEventListener('change', function (e) {
    readUnsignedPsbtFile(e.target.files && e.target.files[0]);
  });
  $('psbt-text-input').addEventListener('dragover', function (e) { e.preventDefault(); });
  $('psbt-text-input').addEventListener('drop', function (e) {
    e.preventDefault();
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      readUnsignedPsbtFile(e.dataTransfer.files[0]);
    }
  });

  function assertPsbtOutputsPolicySafe(info) {
    for (let i = 0; i < (info.outputs || []).length; i++) {
      const out = info.outputs[i];
      if (out.scriptType === 'OP_RETURN') continue;
      if (!out.address || String(out.address).startsWith('UNKNOWN_SCRIPT')) {
        throw new Error('Refusing output #' + out.index + ': unrecognized scriptPubKey.');
      }
      C.enforceBip361SendPolicy(out.address, {
        phase: 'PHASE_A',
        network: activeNetwork,
        bip360MainnetActive: false,
      });
    }
  }

  $('inspect-psbt-btn').addEventListener('click', function () {
    clearStatus();
    $('psbt-signed-box').classList.add('hidden');
    $('sign-psbt-btn').disabled = true;
    try {
      const raw = $('psbt-text-input').value.trim();
      const info = C.inspectSegwitPsbt(raw, {
        network: activeNetwork,
        knownKeys: activeAllKeys,
        requireNonWitnessUtxo: true,
      });
      assertPsbtOutputsPolicySafe(info);
      activeUnsignedPsbt = raw;

      const feePct = info.totalInputSats > 0 ? (info.feeSats / info.totalInputSats) * 100 : 0;
      const feeWarn = info.feeRateSatVb > 200 || feePct > 5;
      const feeBanner = $('psbt-fee-banner');
      feeBanner.className = 'banner ' + (feeWarn ? 'warn' : 'ok');
      feeBanner.textContent = 'Fee: ' + info.feeSats.toLocaleString() + ' sats (' + formatBtc(info.feeSats) + ', ~' + info.feeRateSatVb + ' sat/vB, ' + feePct.toFixed(2) + '% of input)' + (feeWarn ? ' — HIGH FEE WARNING!' : '') + ' | TXID: ' + info.txid;

      const inList = $('psbt-inputs-list');
      inList.replaceChildren();
      info.inputs.forEach(function (inp) {
        const div = document.createElement('div');
        div.className = 'item';
        const top = document.createElement('div');
        top.className = 'item-top';
        const l = document.createElement('strong');
        l.className = 'mono';
        l.textContent = '#' + inp.index + ' ' + formatBtc(inp.valueSats) + ' (' + inp.valueSats.toLocaleString() + ' sats)';
        const p = document.createElement('span');
        p.className = 'pill ' + (inp.belongsToWallet ? 'pill-ok' : 'pill-danger');
        p.textContent = inp.belongsToWallet ? (inp.scriptType + ' • ' + inp.matchedPath) : 'UNKNOWN INPUT KEY';
        top.append(l, p);
        const addr = document.createElement('div');
        addr.className = 'mono muted';
        addr.textContent = inp.address;
        div.append(top, addr);
        inList.appendChild(div);
      });

      const changeTotalCount = info.outputs.filter(function (o) { return o.isChange; }).length;
      let changeSeen = 0;
      const outList = $('psbt-outputs-list');
      outList.replaceChildren();
      info.outputs.forEach(function (out) {
        const div = document.createElement('div');
        div.className = 'item';
        const top = document.createElement('div');
        top.className = 'item-top';
        const l = document.createElement('strong');
        l.className = 'mono';
        l.textContent = '#' + out.index + ' ' + formatBtc(out.valueSats) + ' (' + out.valueSats.toLocaleString() + ' sats)';
        const p = document.createElement('span');
        if (out.isChange) {
          changeSeen += 1;
          p.className = 'pill pill-ok';
          const shardLbl = changeTotalCount > 1 ? (' (Shard ' + changeSeen + '/' + changeTotalCount + ')') : '';
          p.textContent = 'YOUR VERIFIED CHANGE' + shardLbl + ' • ' + out.scriptType + ' • ' + out.matchedPath;
        } else if (out.isOwnReceive) {
          p.className = 'pill pill-accent';
          p.textContent = 'OWN RECEIVE • ' + out.scriptType + ' • ' + out.matchedPath;
        } else if (out.scriptType === 'OP_RETURN') {
          p.className = 'pill';
          p.textContent = 'OP_RETURN MEMO';
        } else {
          p.className = 'pill pill-warn';
          p.textContent = 'EXTERNAL RECIPIENT • ' + out.scriptType;
        }
        top.append(l, p);
        const addr = document.createElement('div');
        addr.className = 'mono';
        addr.style.wordBreak = 'break-all';
        addr.textContent = out.scriptType === 'OP_RETURN' ? ('OP_RETURN: ' + out.opReturnText) : out.address;
        div.append(top, addr);
        outList.appendChild(div);
      });

      $('psbt-inspect-box').classList.remove('hidden');
      const allMine = info.inputs.every(function (i) { return i.belongsToWallet; });
      $('sign-psbt-btn').disabled = !allMine;
      if (!allMine) {
        showStatus('Cannot sign: one or more inputs do not belong to the loaded seed.', 'error');
      }
    } catch (err) {
      showStatus('PSBT inspect error: ' + err.message, 'error');
    }
  });

  $('sign-psbt-btn').addEventListener('click', function () {
    try {
      if (!activeUnsignedPsbt) throw new Error('Inspect a PSBT first');
      const recheck = C.inspectSegwitPsbt(activeUnsignedPsbt, {
        network: activeNetwork,
        knownKeys: activeAllKeys,
        requireNonWitnessUtxo: true,
      });
      assertPsbtOutputsPolicySafe(recheck);
      const signedBytes = C.signSegwitPsbt(activeUnsignedPsbt, activeAllKeys, {
        requireNonWitnessUtxo: true,
      });
      const signedB64 = C.bytesToBase64(signedBytes);
      const verified = C.finalizeAndVerifySignedPsbt(signedB64, { network: activeNetwork });
      lastSignedPsbtB64 = signedB64;
      lastSignedTxid = verified.txid;

      $('signed-txid-val').textContent = verified.txid;
      $('signed-psbt-b64').value = signedB64;
      $('signed-rawtx-hex').value = verified.rawTxHex;
      renderQr($('signed-psbt-qr'), signedB64);
      $('psbt-signed-box').classList.remove('hidden');
      showStatus('Signed offline with RFC 6979 low-S ECDSA and self-verified! Transfer signed .psbt back to Chrome.', 'ok');
    } catch (err) {
      showStatus('Signing failed: ' + err.message, 'error');
    }
  });

  $('dl-signed-psbt-btn').addEventListener('click', function () {
    if (!lastSignedPsbtB64) return;
    downloadBlob('qt-signed-' + (lastSignedTxid || 'tx').slice(0, 8) + '.psbt', C.base64ToBytes(lastSignedPsbtB64), 'application/octet-stream');
  });
  $('copy-signed-psbt-btn').addEventListener('click', function () {
    if (!lastSignedPsbtB64) return;
    navigator.clipboard.writeText(lastSignedPsbtB64);
    showStatus('Signed PSBT Base64 copied.', 'ok');
  });
  $('copy-rawtx-btn').addEventListener('click', function () {
    const hex = $('signed-rawtx-hex').value;
    if (!hex) return;
    navigator.clipboard.writeText(hex);
    showStatus('Finalized raw TX hex copied.', 'ok');
  });
})();
</script>
</body>
</html>
`;
}

function main() {
  const cryptoBundleJs = buildBundledCryptoJs();
  const qrVendorJs = fs.readFileSync(VENDOR_QR_PATH, 'utf8');
  const html = buildHtml(cryptoBundleJs, qrVendorJs);

  fs.mkdirSync(OUT_DIR, { recursive: true });
  fs.writeFileSync(OUT_HTML_PATH, html, 'utf8');
  const buf = Buffer.from(html, 'utf8');
  const sha = crypto.createHash('sha256').update(buf).digest('hex');
  const shaLine = `${sha}  quantum-teleport-airgap-signer.html\n`;
  fs.writeFileSync(OUT_SHA_PATH, shaLine, 'utf8');

  fs.mkdirSync(DOWNLOADS_DIR, { recursive: true });
  fs.writeFileSync(DOWNLOADS_HTML_PATH, html, 'utf8');
  fs.writeFileSync(DOWNLOADS_SHA_PATH, shaLine, 'utf8');

  fs.mkdirSync(path.dirname(VAULT_CHECKSUM_PATH), { recursive: true });
  fs.writeFileSync(
    VAULT_CHECKSUM_PATH,
    JSON.stringify(
      {
        filename: 'quantum-teleport-airgap-signer.html',
        version: '0.2.11-airgap',
        sizeBytes: buf.length,
        sha256: sha,
        builtAt: new Date().toISOString(),
      },
      null,
      2
    ) + '\n',
    'utf8'
  );

  console.log(`✓ Built single-file air-gapped offline signer: ${OUT_HTML_PATH}`);
  console.log(`  Size: ${(buf.length / 1024).toFixed(1)} KiB`);
  console.log(`  SHA-256: ${sha}`);
  console.log(`✓ Synced download artifacts to ${DOWNLOADS_DIR} and ${VAULT_CHECKSUM_PATH}`);
}

main();
