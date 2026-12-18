# Quantum Teleport Wallet (Chrome MV3 Extension)

**Chrome Web Store:** [Add Quantum Teleport Wallet to Chrome](https://chromewebstore.google.com/detail/quantum-teleport-wallet/ngbiimmchaafpanmfdgeimoohhhmkcbo)  
**Website:** [https://teleporter.finance/](https://teleporter.finance/)  
**Documentation:** [https://teleporter.finance/docs/](https://teleporter.finance/docs/)  
**Privacy Policy:** [https://teleporter.finance/site/privacy.html](https://teleporter.finance/site/privacy.html)  
**Support:** [support@teleporter.finance](mailto:support@teleporter.finance)  
**Security Disclosure:** [security@teleporter.finance](mailto:security@teleporter.finance)

Self-custodial, 100% client-side Chrome MV3 Bitcoin wallet supporting **BIP-84 Native SegWit (`bc1q` / `tb1q`)**, optional **WebAuthn PRF Passkey biometric unlock (`v0.2.7`)**, live on-chain **Quantum UTXO Exposure Audits** & **256-bit P2WSH Quantum Bunker**, **NEAR Intents 1Click** (+ THORChain fallback) swaps, pre-filled **Coinbase Onramp**, multi-chain funded **AI Credits (BTC/Lightning/SOL/ETH) + 380+ model multi-turn studio (`v0.2.7`)**, and deterministic **NIST FIPS 205 (`SLH-DSA-SHA2-128s`)** post-quantum identities (`pq1...`).

* **Live on Chrome Web Store:** `v0.2.4`
* **Latest Tagged Source:** `v0.2.7` (`https://github.com/artrepreneur/quantum-teleport-wallet/tree/v0.2.7`)
* **AI Credits & Multi-Model Studio:** [https://teleporter.finance/ai/](https://teleporter.finance/ai/)

---

## Security & Cryptographic Scope

- **Zero Server Telemetry / Local AES-256-GCM Vault:** Mnemonics, private keys, and optional AI gateway API keys & PPQ Credit IDs (`v0.2.7`) never leave your browser sandbox. Vaults encrypt inside `chrome.storage.local` using PBKDF2-SHA256 (`600,000` iterations, 10+ char minimum password, optional WebAuthn PRF Passkey unlock, `chrome.alarms` idle auto-lock).
- **Bitcoin L1 Signing:** RFC 6979 deterministic `secp256k1` signing, strict DER & low-S normalization, fresh change addresses.
- **UTXO Exposure Audit:** Inspects on-chain transaction history via public Esplora endpoints to flag Taproot (`P2TR`), Legacy (`P2PKH`), and reused SegWit outputs (`spent_txo_count > 0`), with 1-click sweep to fresh BIP-84 SegWit.
- **BIP-360 Mainnet Safety Guard:** Bitcoin Mainnet `bc1z` destinations remain hard-locked (`ERR_BIP360_MAINNET_NOT_ACTIVATED`) unless activated by Bitcoin consensus.
- **Strict MV3 Content Security Policy:** `script-src 'self'; object-src 'self';` (zero `unsafe-eval`, zero inline scripts, zero external CDN dependencies).

---

## Reproducible Release & Bundle Verification

Build and verify the **`v0.2.7`** bundle locally from tagged source ([`tree/v0.2.7`](https://github.com/artrepreneur/quantum-teleport-wallet/tree/v0.2.7)) with Node.js (`>= 18`) and `zip`, or install **`v0.2.4`** directly from the Chrome Web Store:

```bash
node scripts/package-extension.mjs --production --out dist
cd dist
shasum -a 256 -c SHA256SUMS.txt   # macOS
sha256sum -c SHA256SUMS.txt      # Linux
```

Compare every digest in `SHA256SUMS.txt` against [`SHA256SUMS.txt`](./SHA256SUMS.txt) and the published Chrome Web Store package.

## Load Unpacked Locally (Developer Mode)

1. Run `node scripts/package-extension.mjs --production --out dist`.
2. Open `chrome://extensions` in Chrome or Brave and toggle **Developer mode** on.
3. Click **Load unpacked** and select `dist/quantum-teleport-wallet-v0.2.7-production/`.
