# Quantum Teleport Whitepaper

**Version 1.0 — Public Architecture & Protocol Specification (December 2026)**  
**Project:** Quantum Teleport (`teleporter.finance`)  
**Scope:** Non-proprietary public specification. Proprietary prover circuit layouts, internal AIR trace schedules, operational infrastructure topologies, and commercial partner configurations are intentionally omitted.

---

## 1. Abstract & Design Thesis

Bitcoin holders face a practical sequencing problem: large-scale quantum computers capable of running Shor's algorithm against `secp256k1` do not exist today, yet preparing custody architecture after an attack capability arrives is too late. Conversely, deploying immature post-quantum bridges or unactivated Bitcoin script proposals on mainnet introduces immediate custody and smart-contract risk far worse than the long-term quantum threat.

**Quantum Teleport decouples immediate self-custodial defense from long-term network infrastructure:**

- **Phase 1 (Live Today — Zero Server Custody):** A Bitcoin-first Chrome MV3 Side Panel wallet paired with a built-in **Offline Cold Vault** using **Hardened 256-bit `P2WSH` Shards**, zero-`zpub` watch-only coordination, dust-safe multi-output change splitting, a verifiable single-file zero-network HTML BIP-174 PSBT signer, live UTXO exposure auditing, and optional Bitcoin & Lightning AI credit utilities.
- **Phase 2 (Pre-Launch Network Vision — Gated R&D):** A pure-hash post-quantum settlement network standardized exclusively on **NIST FIPS 205 (`SLH-DSA-SHA2-128s`)**, distributed threshold custody (`t-of-n` CGGMP21 MPC with periodic share rotation), pure-hash FRI-STARK quorum proof verification, cross-chain settlement alignment (Bitcoin BIP-360, Ethereum Lean / EIP-7702, Solana `SLH-DSA-128s`), and the **`QPORT`** perpetual security endowment specification.

No real Bitcoin enters bridge custody until Phase 2 cryptography, multi-operator key isolation, and independent external security audits are complete.

---

## 2. Honest Bitcoin L1 Threat Model

Clear engineering starts by stating exact cryptographic boundaries rather than marketing claims.

| Threat Vector | Status on Bitcoin L1 Today | Mitigation in Quantum Teleport |
| :--- | :--- | :--- |
| **At-rest public key exposure (`P2TR`, `P2PKH`, reused `P2WPKH`)** | Vulnerable to long-horizon offline key recovery because the elliptic-curve public key is already visible on-chain. | **Live UTXO Exposure Audit** flags every exposed output and enables 1-click sweep to fresh unrevealed hash-protected outputs. |
| **160-bit vs. 256-bit output hash defense** | Fresh `P2WPKH` hides the public key behind `RIPEMD-160(SHA-256(pk))` (160-bit digest); `P2WSH` hides the script and public key behind `SHA-256(witnessScript)` (256-bit digest). | **256-bit `P2WSH` Shards** wrap single-key spend policies in SHA-256 witness scripts, raising preimage defense at rest without relying on unactivated opcodes. |
| **BIP-32 `zpub` + single-key collapse** | Watch-only wallets that import a BIP-32 extended public key (`zpub`/`xpub`) expose the non-hardened chain code. If a single child private key is recovered alongside that chain code, an attacker can algebraically reconstruct every sibling private key across the account. | **Zero-`zpub` Hardened Shard Bundles (`QT-HARDENED-SHARDS-V1`)** strip all chain codes from Chrome. Compromising one shard reveals nothing about any other shard. |
| **Spend-time mempool exposure** | Once any classical Bitcoin L1 output is spent, its `secp256k1` public key is revealed in the mempool until mined. | Mitigated operationally via fresh shard rotation and multi-output change splitting today; eliminated cryptographically only when post-quantum Bitcoin Script opcodes activate (e.g., BIP-360 / SHRINCS). |
| **Hardware wallet firmware supply chain** | Dedicated hardware wallets concentrate trust in closed/signed firmware pipelines, USB/MCU stacks, and vendor update infrastructure. | **Vendor-free single-file offline HTML signer** distributed with a published SHA-256 checksum, verifiable by any user and runnable air-gapped on a standard offline laptop. |

---

## 3. Phase 1 (Live Today): Wallet-First Self-Custody & Hardened Cold Vault

### 3.1 Chrome MV3 Side Panel Wallet

The primary user entry point is the **Quantum Teleport Wallet**, a non-custodial Chrome/Brave Manifest V3 Side Panel extension running locally on Mac, Windows, Linux, or Chromebook laptops:

- **Client-Side Key Management:** BIP-39 / BIP-84 Native SegWit (`bc1q` / `tb1q`), RFC 6979 deterministic `secp256k1` signing, strict DER low-S normalization, fresh change addresses, and 20-address HD lookahead.
- **Encrypted Local Sandbox:** Vaults encrypt inside `chrome.storage.local` using AES-256-GCM keyed via PBKDF2-SHA256 (`600,000` iterations, 10+ character minimum password), `chrome.alarms` idle auto-lock, and optional WebAuthn PRF biometric Passkey unlock (`v0.2.7`).
- **Strict MV3 Content Security Policy:** `script-src 'self'; object-src 'self';` with zero `unsafe-eval`, zero inline scripts, zero external CDN dependencies, and zero server telemetry.
- **Deterministic Future Identity:** Derives a deterministic `pq1...` NIST FIPS 205 (`SLH-DSA-SHA2-128s`) identity alongside the Bitcoin account from the same local mnemonic, keeping users ready for Phase 2 without running extra software.

### 3.2 Hardened 256-bit `P2WSH` Shards (`QT-HARDENED-SHARDS-V1`)

Unlike conventional watch-only wallets that export an extended public key (`zpub`) into an online browser, the integrated **Offline Cold Vault** uses isolated hardened derivation paths:

- **Receive Shards:** `m/84'/coin'/k'/0/0`
- **Change Shards:** `m/84'/coin'/(10000 + k)'/1/0`
- **Script Wrapper:** Each shard compiles to a 256-bit `P2WSH` output (`OP_0 <SHA-256(witnessScript)>`) rather than bare `P2WPKH`.
- **Public-Only Watch Bundle:** The offline signer exports a JSON bundle containing only shard indices, public `P2WSH` addresses, witness scripts / public keys required for unsigned PSBT assembly, and derivation fingerprints — **zero extended public keys (`zpub`/`xpub`) and zero chain codes**.

Because every shard sits behind a hardened derivation index, compromising one key cannot derive its siblings or unlock the rest of the vault.

### 3.3 Dust-Safe Multi-Output Change Splitting

To reduce per-UTXO balance concentration during spends, the PSBT builder supports configurable multi-output change splitting (`changeSplitCount` from `1` to `5`). Each generated change output routes to a distinct fresh hardened change shard, enforcing a strict minimum threshold of **`100,000` satoshis** per shard output (`MIN_SHARD_CHANGE_SATS`) so users never accidentally create uneconomical dust outputs that become expensive to consolidate during fee spikes.

### 3.4 Verifiable Single-File Air-Gapped Signer

The companion offline signer is compiled into one self-contained, zero-network HTML file (`quantum-teleport-airgap-signer.html`):

1. **Verify Before Running:** Download both the `.html` signer and its `.sha256` checksum file from https://teleporter.finance/vault/ and verify locally (`shasum -a 256` / `sha256sum`) before transferring via USB to an offline machine.
2. **Air-Gapped Bundle Export:** Open offline, generate or load a 12-word recovery phrase, and export the public-only `qt-hardened-shards.json` bundle to USB.
3. **Watch-Only PSBT Signing Loop:** Import the JSON bundle into the Chrome wallet's **Cold Vault (Offline)** tab. When spending, Chrome constructs an unsigned BIP-174 `.psbt`, the offline signer validates and signs it over USB, and Chrome verifies every ECDSA signature and witness-script SHA-256 digest before optional broadcast.

### 3.5 Exposure Audit & Bitcoin-First Utility

- **Free UTXO Exposure Audit (`/audit/`):** Paste any Bitcoin Mainnet address (or scan owned/watch-only wallet addresses) to inspect script type and prior spend history (`spent_txo_count`) via public Esplora APIs.
- **Optional Native BTC L1 Swaps & Onramp:** Optional non-custodial Bitcoin L1 liquidity quotes (NEAR Intents 1Click primary, THORChain fallback) and pre-filled Coinbase Onramp links with zero bridge custody.
- **Optional Bitcoin & Lightning AI Credits (`/ai/`):** Instant anonymous PPQ.ai API key provisioning and multi-model chat funded strictly via Bitcoin L1 or Bitcoin Lightning, keeping the core experience aligned with Bitcoin-first self-custody.

---

## 4. Phase 2 (Pre-Launch Network Vision): Pure-Hash Post-Quantum Settlement

When users choose to move beyond Bitcoin L1's single-chain execution limits or prepare for cross-chain post-quantum settlement, Quantum Teleport's Phase 2 network architecture replaces elliptic-curve authentication with **pure SHA-2 hash-based cryptography**.

### 4.1 Why Pure-Hash NIST FIPS 205 (`SLH-DSA-SHA2-128s`)

Quantum Teleport standardizes post-quantum authentication exclusively on **NIST FIPS 205 (`SLH-DSA-SHA2-128s`)**, a stateless hash-based signature scheme:

- **Conservative Hardness Assumptions:** Security rests solely on preimage and collision resistance of standard SHA-2 hashes — the same assumption family underpinning Bitcoin's proof-of-work and address digests — avoiding structured algebraic assumptions used in lattice schemes.
- **Eliminates Pairing-Curve Chokepoints:** Verifier architectures avoid pairing-friendly elliptic curves (such as BN254 Groth16), which remain vulnerable to Shor's algorithm.
- **Stateless Signing:** Unlike stateful hash-based schemes (`XMSS`, `LMS`), `SLH-DSA` requires zero monotonic leaf-index state tracking across failover nodes, eliminating catastrophic nonce-reuse failure modes in distributed validator committees.

### 4.2 Distributed Threshold Custody (`t-of-n` CGGMP21 MPC)

During the transition era while Bitcoin L1 lacks native post-quantum Script opcodes, a cross-chain bridge locking BTC on Bitcoin L1 must still authorize valid Bitcoin L1 spends. Quantum Teleport specifies a **`t-of-n` threshold ECDSA committee (CGGMP21)** governed by:

- Independent validator operators generating key shares on isolated infrastructure with zero single-party key reconstruction.
- Periodic epoch share refresh/rotation to bound exposure windows.
- Strictly separated quorum attestation where validator blocks and cross-chain state transitions are authenticated with `SLH-DSA-SHA2-128s` signatures.
- Emergency pause controls with action-type domain separation to prevent cross-action nonce griefing, plus explicit constructor-enforced supply caps.

### 4.3 Pure-Hash FRI-STARK Quorum Verification Principles

Direct on-chain verification of multiple `SLH-DSA-SHA2-128s` signatures (each ~7.8 KB) is prohibitive on constrained execution layers such as EVM L1/L2s or Solana. To solve this without introducing classical SNARK trusted setups or pairing curves:

- A quorum aggregator compresses `t-of-n` validator `SLH-DSA-SHA2-128s` attestations over a canonical state-transition digest into a single **pure-hash FRI-STARK proof** over a small prime field.
- On-chain verifier contracts (`ISlhQuorumStarkVerifier` interface) verify **only hash-based FRI polynomial commitments, Merkle opening paths, and public-input bindings** (state root, committee root, action domain, nonce, and amount caps).
- Constrained verification prevents forged proof buffers or arbitrary account substitution before any wrapped supply (`qtBTC`) is minted or released.

*(Note: Specific prover trace layouts, polynomial degree schedules, and performance-tuning heuristics are proprietary implementation details omitted from this public paper.)*

### 4.4 Deterministic Quantum Chain Identity (`pq1...`)

Every Quantum Teleport wallet deterministically derives a Bech32m-style `pq1...` Quantum Chain account address tied to its `SLH-DSA-SHA2-128s` public key. Validator blocks, governance actions, and native settlement transfers carry zero classical ECDSA or Ed25519 signatures.

---

## 5. Cross-Chain & Bitcoin L1 Evolution

| Ecosystem | Emerging Native PQ Path | Quantum Teleport Alignment |
| :--- | :--- | :--- |
| **Bitcoin L1** | **BIP-360** (Pay-to-Merkle-Root / `P2MR`, `bc1z`) output type paired with separate hash-based signature proposals such as **SHRINCS** | Live UTXO exposure scanner and Hardened `P2WSH` Shards today. `bc1z` code paths are pre-wired for Testnet/Regtest evaluation behind a **non-bypassable mainnet safety lock (`ERR_BIP360_MAINNET_NOT_ACTIVATED`)** until consensus activates a soft fork. |
| **Ethereum & L2s** | Lean Consensus (`leanSig`), recursive STARK aggregation, and `EIP-7702` / `ERC-4337` post-quantum smart accounts | Pure-hash FRI-STARK settlement verifier interface (zero elliptic-curve pairings); planned `EIP-7702` delegate adapter for browser-derived `SLH-DSA-128s` authentication. |
| **Solana** | Recovery key programs (`SLH-DSA-128s`, `Falcon-512`, `ML-DSA-44`), `Quantumglow` consensus evolution, and Winternitz Vault PDAs | Uses the identical `SLH-DSA-SHA2-128s` key family already derived inside the Chrome wallet; target program binds strict PDA config/owner checks and destination recipient validation prior to mainnet launch. |

---

## 6. `QPORT` Native Monetary Policy Specification

`QPORT` is the planned native coordination and validator-security coin for the Phase 2 Quantum Teleport Chain. Its schedule mirrors Bitcoin's fixed-supply halving curve using pure integer bit-shifts while solving long-term security budget exhaustion through an autonomous on-chain **Security Endowment Pool**.

| Parameter | Specification | Economic Role |
| :--- | :--- | :--- |
| **Hard Cap & Pre-Mine** | `21,000,000 QPORT` (8 decimals) · **0 pre-mine** | Deterministic bit-shift emission caps terminal supply at `20,999,999.72700000 QPORT`; zero admin mint key. |
| **Block Cadence & Halving** | 1-minute blocks · `5.00 QPORT/block` initial subsidy · halves every `2,100,000` blocks (~4 years) | Halves 29 times and drops permanently to `0 QPORT` at block `60,900,000`. |
| **Coinbase Split** | **70%** Signing Quorum / **30%** Security Endowment Pool | Reserves ~6.3M `QPORT` inside a protocol-owned pool over the emission era. |
| **Perpetual Fee Split** | **50%** Validators / **35%** Security Endowment Pool / **15%** Burn | Replenishes the Security Pool indefinitely while permanently burning 15% of native fees. |
| **Asymptotic Pool Drip** | **2.00% / year** (`pool / 26,280,000` per block) | Releases a fixed fraction of remaining pool balance each block so validator security incentives never reach zero after block emission ends. |

> **Non-Offering Disclosure:** `QPORT` describes planned native protocol incentives and fee routing for the pre-launch Phase 2 Quantum Chain. It is **not** an active token sale, investment solicitation, or claim of future value.

---

## 7. Phased Rollout, Audit Gates & Security Boundaries

Quantum Teleport enforces explicit engineering gates separating live self-custody tools from future custodial bridge infrastructure:

1. **Phase 1 — Self-Custodial Wallet & Cold Vault (LIVE):** Zero server custody. Users control BIP-84 hot wallets or air-gapped Hardened `P2WSH` Cold Vaults directly. Optional exposure audits, native BTC L1 swaps, and Bitcoin/Lightning AI credits operate without locking BTC in a bridge.
2. **Phase 2 — Multi-Operator Public Testnet (PRE-LAUNCH):** Independent validator operators run isolated `SLH-DSA-SHA2-128s` nodes and threshold signing shares on testnet assets only, validating failover, latency, and proof verification publicly.
3. **Phase 3 — Guarded Mainnet Bridge (GATED):** Strictly gated behind:
   - Full constrained FRI-STARK proof verification inside on-chain verifiers (zero mock proof paths),
   - Strict PDA/owner/recipient validation across Solana and EVM settlement contracts,
   - Action-typed nonces on pause/governance proofs and constructor-enforced supply caps,
   - Independent third-party cryptographic and smart-contract audits.

No real BTC should be deposited into staging or pre-launch bridge contracts.

---

## 8. References & Public Links

- **Website:** https://teleporter.finance/
- **Chrome Web Store Wallet:** https://chromewebstore.google.com/detail/quantum-teleport-wallet/ngbiimmchaafpanmfdgeimoohhhmkcbo
- **Offline Cold Vault & Signer:** https://teleporter.finance/vault/
- **Free UTXO Exposure Audit:** https://teleporter.finance/audit/
- **Documentation Hub:** https://teleporter.finance/docs/
- **Web Whitepaper:** https://teleporter.finance/docs/whitepaper.html
- **Public Wallet Source & Checksums:** https://github.com/artrepreneur/quantum-teleport-wallet
- **Security Disclosures:** security@teleporter.finance (`/.well-known/security.txt`)
