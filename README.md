# Quantum Teleport Wallet (Chrome MV3 Extension)

**Website:** [https://teleporter.finance/](https://teleporter.finance/)  
**Documentation:** [https://teleporter.finance/docs/](https://teleporter.finance/docs/)  
**Privacy Policy:** [https://teleporter.finance/site/privacy.html](https://teleporter.finance/site/privacy.html)  
**Support:** [support@teleporter.finance](mailto:support@teleporter.finance)  
**Security Disclosure:** [security@teleporter.finance](mailto:security@teleporter.finance)

Self-custodial, 100% client-side Chrome MV3 Bitcoin wallet supporting **BIP-84 Native SegWit (`bc1q` / `tb1q`)**, live on-chain **Quantum UTXO Exposure Audits**, non-custodial **Bitcoin L1 swaps (THORChain)**, and deterministic **NIST FIPS 205 (`SLH-DSA-SHA2-128s`)** post-quantum identities (`pq1...`).

---

## Security & Cryptographic Scope

- **Zero Server Telemetry / Local AES-256-GCM Vault:** Mnemonics and private keys never leave your browser sandbox. Vaults encrypt inside `chrome.storage.local` using PBKDF2-SHA256 (`600,000` iterations, 10+ char minimum password).
- **Bitcoin L1 Signing:** RFC 6979 deterministic `secp256k1` signing, strict DER & low-S normalization, fresh change addresses.
- **UTXO Exposure Audit:** Inspects on-chain transaction history via public Esplora endpoints to flag Taproot (`P2TR`), Legacy (`P2PKH`), and reused SegWit outputs (`spent_txo_count > 0`), with 1-click sweep to fresh BIP-84 SegWit.
- **BIP-360 Mainnet Safety Guard:** Bitcoin Mainnet `bc1z` destinations remain hard-locked (`ERR_BIP360_MAINNET_NOT_ACTIVATED`) unless activated by Bitcoin consensus.
- **Strict MV3 Content Security Policy:** `script-src 'self'; object-src 'self';` (zero `unsafe-eval`, zero inline scripts, zero external CDN dependencies).

---

## Reproducible Chrome Web Store Build Verification

Requires Node.js (`>= 18`) and `zip`:

```bash
node scripts/package-extension.mjs --production --out dist
sha256sum dist/quantum-teleport-wallet-v0.1.0-production.zip
```

Compare the output SHA-256 digest against [`SHA256SUMS.txt`](./SHA256SUMS.txt) and the published Chrome Web Store package.

## Load Unpacked Locally (Developer Mode)

1. Run `node scripts/package-extension.mjs --production --out dist`.
2. Open `chrome://extensions` in Chrome or Brave and toggle **Developer mode** on.
3. Click **Load unpacked** and select `dist/quantum-teleport-wallet-v0.1.0-production/`.
