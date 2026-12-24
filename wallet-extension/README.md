# Quantum Teleport Wallet — Chrome / Brave MV3 Extension

**Chrome Web Store:** https://chromewebstore.google.com/detail/quantum-teleport-wallet/ngbiimmchaafpanmfdgeimoohhhmkcbo  
**Website:** https://teleporter.finance/  
**Cold Vault & Offline Signer:** https://teleporter.finance/vault/  
**Exposure Audit:** https://teleporter.finance/audit/  
**AI Credits (Bitcoin & Lightning):** https://teleporter.finance/ai/  
**Documentation & Whitepaper:** https://teleporter.finance/docs/ · https://teleporter.finance/docs/whitepaper.html  
**Privacy Policy:** https://teleporter.finance/site/privacy.html  
**Support / Security:** support@teleporter.finance · security@teleporter.finance

Self-custodial Manifest V3 Bitcoin-first browser wallet built around **zero-infrastructure security today** and a clear path to **NIST FIPS 205 post-quantum cross-chain settlement** tomorrow.

---

## Phase 1 — Live Today (Zero Server Custody)

- **Chrome Side Panel Bitcoin Wallet (BIP-39 / BIP-84 / BIP-174):** Clean Receive (QR + fresh HD rotation) and Send flows with RFC 6979 deterministic `secp256k1` signing, strict DER low-S normalization, fresh change addresses, Mainnet & Testnet4 support, and optional Developer Mode for Coin Control and raw PSBT inspection.
- **Built-In Offline Cold Vault & Hardened 256-bit `P2WSH` Shards (`/vault/`):**
  - Switch to the **Cold Vault (Offline)** tab to run Chrome purely as a watch-only coordinator with zero private keys and zero `zpub` chain code stored in the browser (`QT-HARDENED-SHARDS-V1`).
  - Uses isolated hardened paths (`m/84'/coin'/k'/0/0` & `10000+k'/1/0`) and 256-bit SHA-256 `P2WSH` scripts so compromising a single key cannot derive sibling addresses or collapse the vault.
  - Dust-safe multi-output change splitting (`>= 100,000 sats` per output) spreads holdings across fresh shards automatically.
  - Sign unsigned `.psbt` files on any offline laptop using the verifiable single-file zero-network HTML signer at https://teleporter.finance/vault/ (matched against its published SHA-256 checksum).
- **Quantum UTXO Exposure Audit (`/audit/`):** Queries public Esplora history (`spent_txo_count`, script type) to flag Taproot (`P2TR`), Legacy (`P2PKH`), and reused SegWit outputs, with 1-click sweep to fresh `P2WSH` or Native SegWit addresses.
- **Local AES-256-GCM Vault & Passkey Unlock (`v0.2.7`):** Encrypted inside `chrome.storage.local` via PBKDF2-SHA256 (`600,000` iterations, 10+ char password), `chrome.alarms` auto-lock, and optional WebAuthn PRF biometric Passkey unlock.
- **Optional Native BTC L1 Swaps & Onramp:** Built-in BTC L1 swap quotes (NEAR Intents 1Click primary, THORChain fallback) and pre-filled Coinbase Onramp URLs with zero bridge lockup.
- **Optional Bitcoin & Lightning AI Credits (`/ai/`):** Get an instant anonymous PPQ.ai API key, fund balances strictly with Bitcoin L1 or Bitcoin Lightning, monitor balances, and chat across 380+ models with keys encrypted locally.

> **Version Status:** `v0.2.9` is live on the Chrome Web Store (`v0.2.10` in review); **`v0.2.11`** is the latest reviewed release (24-word 256-bit default seeds, BIP-361 Legacy Send Guardrail, full `PSBT_IN_NON_WITNESS_UTXO` previous-tx verification against hidden-fee spoofing, hardened mainnet witness/network policy, monotonic Lock/Reset race guards, full 20-address Bunker `P2WSH` restore gap, and UTC-deterministic builds).

---

## Phase 2 — Pre-Launch R&D Roadmap

- **NIST FIPS 205 (`SLH-DSA-SHA2-128s`) Identities (`pq1...`):** Derived deterministically alongside your BIP-84 Bitcoin account from the same local mnemonic for the upcoming pure-hash Quantum Teleport settlement chain.
- **BIP-360 (`P2MR`, `bc1z` / `tb1z` / `bcrt1z`) & BIP-361 Policy Engine:** Pre-wired for Testnet/Regtest evaluation behind a **hard mainnet safety lock (`ERR_BIP360_MAINNET_NOT_ACTIVATED`)** preventing accidental sends before Bitcoin consensus activates a standardized soft fork.
- **Quantum Chain & Pure-Hash FRI-STARK Bridge:** Pre-launch R&D (0 BTC locked in staging) — see [docs/QUANTUM_TELEPORT_WHITEPAPER.md](../docs/QUANTUM_TELEPORT_WHITEPAPER.md) for the full architecture and QPORT monetary policy specification.

> **Security & Compliance Scope:** Standardizes exclusively on NIST FIPS 205 (`SLH-DSA-SHA2-128s`) pure-hash signatures for post-quantum authentication. Live Bitcoin L1 UTXOs remain bounded by ECDSA mempool spend-racing at spend time until Bitcoin activates post-quantum Script opcodes.

---

## Reproducible Builds & Checksums

Requires Node.js (`>= 18`) and `zip`:

```bash
# Build & verify the Chrome MV3 production extension bundle
node scripts/package-extension.mjs --production --out dist
cd dist && shasum -a 256 -c SHA256SUMS.txt   # Linux: sha256sum -c SHA256SUMS.txt

# Rebuild the self-contained zero-network offline HTML signer
node scripts/build-airgap-signer.mjs
```

## Load Unpacked Locally (Developer Mode)

1. Run `node scripts/package-extension.mjs --production --out dist`.
2. Open `chrome://extensions` (or `brave://extensions`) and toggle **Developer mode** ON.
3. Click **Load unpacked** and select `dist/quantum-teleport-wallet-v0.2.11-production/` (or `wallet-extension/` directly for development).
4. Pin **Quantum Teleport Wallet** to the toolbar to open the Side Panel.
