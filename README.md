# Quantum Teleport Wallet (Chrome MV3 Extension)

**Chrome Web Store:** [Add Quantum Teleport Wallet to Chrome](https://chromewebstore.google.com/detail/quantum-teleport-wallet/ngbiimmchaafpanmfdgeimoohhhmkcbo)  
**Website:** https://teleporter.finance/  
**Cold Vault & Offline Signer:** https://teleporter.finance/vault/  
**Exposure Audit:** https://teleporter.finance/audit/  
**AI Credits (Bitcoin & Lightning):** https://teleporter.finance/ai/  
**Documentation & Whitepaper:** https://teleporter.finance/docs/ · [Whitepaper (GitHub)](./docs/QUANTUM_TELEPORT_WHITEPAPER.md) · [Whitepaper (Web)](https://teleporter.finance/docs/whitepaper.html)  
**Privacy Policy:** https://teleporter.finance/site/privacy.html  
**Support:** support@teleporter.finance · **Security Disclosure:** security@teleporter.finance

Bitcoin-first, self-custodial Chrome MV3 Side Panel wallet supporting **BIP-84 Native SegWit (`bc1q` / `tb1q`)**, a built-in **Offline Cold Vault with Hardened 256-bit `P2WSH` Shards** (zero `zpub` chain code in Chrome, dust-safe multi-output change splitting ≥ 100,000 sats, single-file zero-network offline HTML BIP-174 signer), live on-chain **Quantum UTXO Exposure Audits**, optional **WebAuthn PRF Passkey biometric unlock (`v0.2.7`)**, optional native BTC L1 swaps (NEAR Intents 1Click + THORChain fallback) & Coinbase Onramp, optional **Bitcoin & Lightning AI Credits (`/ai/`)**, and deterministic **NIST FIPS 205 (`SLH-DSA-SHA2-128s`)** post-quantum identities (`pq1...`).

* **Live on Chrome Web Store:** `v0.2.9` (`v0.2.10` in review; **`v0.2.11`** security release packaged & ready)
* **Latest Reviewed Source (`v0.2.11`):** 24-word (256-bit) default BIP-39 seeds (12-word import preserved), BIP-361 Legacy Send Guardrail in Settings, full `PSBT_IN_NON_WITNESS_UTXO` previous-tx verification against hidden-fee spoofing, hardened mainnet witness/network policy (`tb1z`/`bcrt1z`/v3–v16 blocked), monotonic session-generation Lock/Reset race guards, full 20-address Bunker `P2WSH` restore gap, decoded `pushTx` output policy, minimal dApp account view, and UTC-deterministic reproducible `.zip` builds.

---

## Security & Cryptographic Scope

- **Zero Server Telemetry / Local AES-256-GCM Vault:** Mnemonics, private keys, and optional AI gateway API keys never leave your browser sandbox. Vaults encrypt inside `chrome.storage.local` using PBKDF2-SHA256 (`600,000` iterations, 10+ char minimum password, optional WebAuthn PRF Passkey unlock, `chrome.alarms` idle auto-lock).
- **Hardened 256-bit `P2WSH` Cold Vault (`QT-HARDENED-SHARDS-V1`):** Watch-only mode imports isolated hardened receive/change shards (`m/84'/coin'/k'/0/0` & `10000+k'/1/0`) with zero extended public keys (`zpub`/`xpub`) and zero chain codes stored in Chrome. Includes dust-safe 1-to-5 output change splitting (`>= 100,000` sats) and a verifiable single-file zero-network offline HTML signer (`downloads/quantum-teleport-airgap-signer.html` + `.sha256`).
- **Bitcoin L1 Signing:** RFC 6979 deterministic `secp256k1` signing, strict DER & low-S normalization, fresh change addresses.
- **UTXO Exposure Audit:** Inspects on-chain transaction history via public Esplora endpoints to flag Taproot (`P2TR`), Legacy (`P2PKH`), and reused SegWit outputs (`spent_txo_count > 0`), with 1-click sweep to fresh SegWit or `P2WSH` buckets.
- **BIP-360 Mainnet Safety Guard:** Bitcoin Mainnet `bc1z` destinations remain hard-locked (`ERR_BIP360_MAINNET_NOT_ACTIVATED`) until activated by Bitcoin consensus.
- **Strict MV3 Content Security Policy:** `script-src 'self'; object-src 'self';` (zero `unsafe-eval`, zero inline scripts, zero external CDN dependencies).

---

## Reproducible Release & Bundle Verification

Build and verify the **`v0.2.11`** UTC-deterministic bundle and the offline signer locally with Node.js (`>= 18`) and `zip`, or install the published release directly from the Chrome Web Store:

```bash
# Chrome MV3 production extension bundle
node scripts/package-extension.mjs --production --out dist
cd dist && shasum -a 256 -c SHA256SUMS.txt   # Linux: sha256sum -c SHA256SUMS.txt

# Verify the prebuilt offline HTML signer checksum
shasum -a 256 -c downloads/quantum-teleport-airgap-signer.html.sha256
```

Compare every digest against [`SHA256SUMS.txt`](./SHA256SUMS.txt) and the published Chrome Web Store package.

## Load Unpacked Locally (Developer Mode)

1. Run `node scripts/package-extension.mjs --production --out dist`.
2. Open `chrome://extensions` in Chrome or Brave and toggle **Developer mode** on.
3. Click **Load unpacked** and select `dist/quantum-teleport-wallet-v0.2.11-production/`.

## Long-Term Vision (Phase 2 — Pre-Launch R&D)

See [`docs/QUANTUM_TELEPORT_WHITEPAPER.md`](./docs/QUANTUM_TELEPORT_WHITEPAPER.md) for the non-proprietary public specification covering the Phase 2 pure-hash NIST FIPS 205 (`SLH-DSA-SHA2-128s`) settlement chain, distributed `t-of-n` CGGMP21 threshold custody, pure-hash FRI-STARK quorum verification principles, cross-chain PQ alignment (BIP-360/SHRINCS, Ethereum Lean/EIP-7702, Solana `SLH-DSA-128s`), and the `QPORT` 21M Perpetual Security Endowment specification.
