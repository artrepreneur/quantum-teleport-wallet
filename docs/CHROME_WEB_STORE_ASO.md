# Chrome Web Store ASO & Listing Optimization (`ngbiimmchaafpanmfdgeimoohhhmkcbo`)

> **Current Release State:** `v0.2.11` is **Published - public** on the Chrome Web Store; **`v0.2.12`** (Auto-Shard Change Protection visible & enabled by default on all Sends — up to 3 fresh dust-safe shards per spend, THORChain removed for a clean NEAR Intents 1Click L1 swap experience, plus hardened `0.2.12-airgap` offline signer with full `PSBT_IN_NON_WITNESS_UTXO` verification) is **Built & Verified — Ready for Upload**.

---

## 1. High-Intent Metadata Copy (Verified Within Chrome Web Store Limits)

- **Name (max 45 chars, 23 chars):**
  `Quantum Teleport Wallet`
- **Summary (from `manifest.json`, max 132 chars, 124 chars):**
  `Self-custodial Bitcoin wallet with Watch-Only Hardened P2WSH Cold Vault, UTXO exposure audits, and NIST FIPS 205 identities.`
- **Category:**
  `Productivity` / `Tools` (primary: `Productivity`, matching existing approved listing)
- **Language:** `English (United States)`

---

## 2. Live Store Listing Description (`v0.2.12` — Ready)

```text
Quantum Teleport Wallet — Built for Post-Quantum Bitcoin Defense Today.

Self-custodial Bitcoin Native SegWit wallet for Chrome Side Panel and Full Screen, engineered for practical post-quantum defense on Bitcoin Layer 1 today — with zero server custody and zero hardware wallet firmware required.

WHAT MAKES QUANTUM TELEPORT DIFFERENT TODAY:
• Auto-Shard Change Protection on Every Send (v0.2.12): Every normal spend automatically splits remaining change into up to 3 fresh dust-safe addresses (>= 100,000 sats each; auto-collapses to 1 below 200,000 sats) — and in Watch-Only Cold Vault mode every receive and change address derives on its own isolated hardened 256-bit P2WSH path with zero zpub/xpub chain code ever stored in Chrome.
• 256-bit SHA-256 Quantum Bunker (Spend-Locked Cold Hold): Move long-term Bitcoin into a dedicated 256-bit P2WSH Quantum Bunker that keeps public keys hidden behind a 256-bit SHA-256 hash at rest and blocks accidental sends or swaps with a one-click spend lock.
• Built-In Air-Gapped Offline Cold Vault (Zero Keys in Chrome): Sign unsigned BIP-174 .psbt files offline (with full previous-transaction verification against hidden-fee spoofing) using our verifiable single-file zero-network HTML signer at https://teleporter.finance/vault/ (SHA-256 verified, zero hardware wallet required).
• 24-Word (256-bit) Default Seeds & BIP-361 Send Guardrail (v0.2.11): New vaults default to 24-word (256-bit) BIP-39 phrases (12-word import fully supported), with a Settings guardrail blocking sends to sunset Legacy (P2PKH) and exposed Taproot (P2TR) scripts, plus hardened mainnet network and witness-version checks.
• Live Quantum UTXO Exposure Audit: Scan your wallet or paste any Bitcoin address to flag exposed Taproot (P2TR), Legacy (P2PKH), and reused SegWit outputs, with 1-click sweep to fresh Native SegWit or Quantum Bunker isolation.

FAST, SELF-CUSTODIAL BITCOIN UTILITY:
• Instant Chrome Side Panel & Full-Screen Experience: Opens instantaneously with non-blocking live Bitcoin Mainnet & Testnet4 sync, automatic Esplora failover (mempool.space / blockstream.info), and real-time lock/unlock sync across Side Panel and Full-Screen tabs.
• Local AES-256-GCM Encrypted Vault: BIP-39 / BIP-84 Native SegWit (bc1q) encrypted locally with PBKDF2-SHA256 (600,000 iterations), chrome.alarms idle auto-lock, optional WebAuthn PRF Passkey unlock, and strict MV3 CSP (zero telemetry, zero external CDNs).
• Native Bitcoin L1 Swaps & Onramp: Non-custodial BTC L1 swap quotes via NEAR Intents 1Click and pre-filled Coinbase Onramp URLs with zero bridge lockup.
• Optional Bitcoin & Lightning AI Credits: Get an instant anonymous PPQ.ai API key, fund strictly with Bitcoin L1 or Bitcoin Lightning, and access 380+ AI models with keys encrypted locally.

BUILT FOR THE POST-QUANTUM FUTURE:
• Deterministic NIST FIPS 205 (SLH-DSA-SHA2-128s) identities (pq1...) derived locally from your recovery phrase for the upcoming pure-hash Quantum Teleport settlement network (Phase 2 R&D).
• BIP-360 (P2MR / bc1z) pre-wired for testnet evaluation behind a hard mainnet safety lock until Bitcoin consensus activates a soft fork.

Security & Transparency:
- Reproducible builds & UTC-deterministic SHA-256 checksums: https://github.com/artrepreneur/quantum-teleport-wallet
- Whitepaper & Docs: https://teleporter.finance/docs/whitepaper.html
- Free Web Exposure Audit: https://teleporter.finance/audit/
- Offline Cold Vault Signer: https://teleporter.finance/vault/
- Support: support@teleporter.finance | Security: security@teleporter.finance
```

---

## 3. Chrome Web Store Screenshot Pack (`1280×800`, 24-bit RGB PNG, No Alpha)

Generated in `dist/store-screenshots/` in recommended Chrome Web Store upload order:

1. `01_built_to_survive_quantum.png` — Hero overview with live Watch-Only Cold Vault Side Panel UI (`Connected • Mainnet`, `Air-Gapped PSBT (0 keys in browser)`), Sharded Spends, and 256-bit Quantum Bunker callouts. (Note: update headline text before regenerating if replacing screenshots so it matches `"Built for Post-Quantum Bitcoin Defense Today."`.)
2. `02_sharded_spends_today.png` — **"Sharded Spends. Protected Today."** Highlights live Bitcoin Mainnet Hardened 256-bit `P2WSH` Shards: zero `zpub` / chain code in Chrome, automatic 1–5 dust-safe change splitting (`>= 100,000 sats`), and Air-Gapped BIP-174 PSBT signing over USB.
3. `03_quantum_bunker_and_audit.png` — **"Quantum Bunker & Live UTXO Audit."** Showcases the live Shield tab: 256-bit SHA-256 spend-locked `P2WSH` Quantum Bunker, instant Taproot/Legacy/reused SegWit exposure grading, and Watch-Only Cold Address Monitor.
4. `04_expanding_pq_protocols.png` — **"Expanding Post-Quantum Protocol Support."** Honest 4-pillar roadmap anchored on conservative pure-hash cryptography (`SHA-2` / NIST FIPS 205 `SLH-DSA-SHA2-128s`): Bitcoin L1 (`Live Today + BIP-360 Ready` / `SHRINCS`), Quantum Teleport Chain (`Phase 2 R&D • FIPS 205` / Pure-Hash FRI-STARK), Ethereum & L2s (`Ecosystem Alignment` — Lean Consensus, Recursive STARKs, EIP-7702 PQ Accounts), and Solana Ecosystem (`Ecosystem Alignment` — `SLH-DSA-128s` Recovery, Quantumglow, Winternitz Vaults).
5. `05_instant_self_custody.png` — **"Fast, Verifiable, 100% Local."** Dual live views of Cold Vault 62-char `P2WSH` Receive QR and Bitcoin & Lightning AI Token Credits, highlighting `<50ms` instant open, Esplora failover, AES-256-GCM + Passkey unlock, and reproducible builds.
