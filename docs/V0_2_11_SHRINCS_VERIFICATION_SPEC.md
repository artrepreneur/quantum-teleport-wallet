# Quantum Teleport Wallet `v0.2.11` — Independent Verification Specification (SHRINCS / BIP-360 / BIP-361 / FIPS-205)

**Prepared for:** Independent adversarial audit & verification (e.g., Claude)  
**Date:** 2026-12-22  
**Repositories & Commits:**
- Core repo: `/Library/WebServer/Documents/MachineLearning/trading/PKT-CASH/ETH/test-token/SHAMIRS/LSS-MPC-ECDSA` (`main` @ `f9d19eb`)
- Public wallet repo: `https://github.com/artrepreneur/quantum-teleport-wallet` (`main` @ `c3ed08f`)
- Packaged Chrome MV3 zip: `dist/quantum-teleport-wallet-v0.2.11-production.zip` (UTC-deterministic build across time zones)
  - SHA-256: `b333a1448d67890f71fbbf8a9eb596abb245239693cf2a9d63deb5b2f8760c36`
- Single-file zero-network offline HTML signer: `dist/quantum-teleport-airgap-signer.html` (`0.2.11-airgap` — deploy to `teleporter.finance/vault/` **only after** `v0.2.11` is live on Chrome Web Store)
  - SHA-256: `6c2bb7509e7546c54ab128d6e9e56dad064aa2ed819f4945c9e7639d0d33e74c`

---

## 1. Scope & Explicit Non-Goals (Honest Boundary)

This specification covers the `v0.2.11` wallet implementation against the **SHRINCS Wallet Implementation Checklist** (BIP-360 P2MR, BIP-361 Legacy Sunset, NIST FIPS 205 SLH-DSA, stateless SHRINCS signer rules, and air-gapped Cold Vault verification).

**Explicitly IN Scope for `v0.2.11`:**
1. **Live Bitcoin L1 Quantum Defense Today:**
   - Hardened 256-bit SHA-256 `P2WSH` Shards (`QT-HARDENED-SHARDS-V1`, zero `zpub`/chainCode in Chrome) + 1–5 dust-safe change splitting (`>= 100,000 sats`).
   - Spend-locked 256-bit `P2WSH` Quantum Bunker & live Esplora UTXO exposure audit.
   - Air-gapped single-file zero-network HTML Cold Vault signer (`CSP connect-src 'none'`).
2. **SHRINCS Checklist Signer-Side & Seed Hardening (`v0.2.11`):**
   - 24-word (`256-bit`) default BIP-39 entropy for all newly created wallets and offline signer seeds (preserving 12-word import backward compatibility).
   - Strict **Stateless-Only** SHRINCS policy (`SHRINCS_DEFAULT_MODE = 'STATELESS_ONLY'`), intentionally skipping mutable stateful signing counters.
   - Indexed, domain-separated 48-byte PQ key triples (`skSeed || skPrf || pkSeed`) per key index and per fixed pruning/parameter setting.
   - Deterministic context-bound randomizer derivation (`skPrf`, `pkSeed`, `context`, `message`, optional `statePosition`).
   - WOTS+C lowest-valid-counter grinding (`findLowestWotsCCounter` / `verifyWotsCCounter`) enforcing minimal counter selection on sign while accepting any valid counter on verify.
   - Stateless signature budget guardrails (rotation advisory at `1,024`, hard cap `65,536`, well below `2^40`).
   - 5,777-byte stateless witness sizing estimator explicitly flagging Tapscript's current 520-byte stack limit.
   - Hybrid classical (`secp256k1` RFC 6979) + PQ (`skSeed`/`skPrf`/`optRand`) key & nonce isolation check.
   - Offline signer **full BIP-360 P2MR script-tree reconstruction & host-root rejection** (verifying BOTH primary PQ leaf and backup fallback leaf from offline seed).
   - User-facing **BIP-361 Legacy Send Guardrail** toggle in Settings → Preferences (default ON = `PHASE_A`, blocking sends to `P2TR`, `P2PK`, and `P2PKH`).
3. **BIP-360 & FIPS-205 Standards Already Implemented:**
   - BIP-360 witness v2 (`bc1z`/`tb1z`/`bcrt1z`) P2MR tree builder, parity-1 keyless control blocks, witness stack validator, and hard Mainnet lock (`ERR_BIP360_MAINNET_NOT_ACTIVATED`).
   - Pure-JS NIST FIPS 205 `SLH-DSA-SHA2-128s` matching the Rust reference implementation byte-for-byte.

**Explicitly OUT of Scope (Not Claimed in `v0.2.11`):**
- Full SHRINCS PR #2407 / `CHECKSIGMUX` wire-format signature generation/verification against **Anthropic's 156 SHRINCS 0.2.0 verifier test vectors** (deferred to a future R&D release because PR #2407 and `CHECKSIGMUX` remain unmerged drafts and >520-byte Tapscript witness items have no scheduled Bitcoin soft fork).
- Stateful SHRINCS counter persistence (deliberately omitted; stateless-only is now the SHRINCS default).
- Mainnet `bc1z` (P2MR) broadcast (hardcoded blocked until Bitcoin soft-fork activation).

---

## 2. File-by-File Implementation Map & Cryptographic Invariants

### A. `wallet-extension/src/crypto/shrincs_stateless.js` (395 lines)
Verify every exported primitive and its security invariants:

| Function / Constant | Lines | Expected Invariant / Behavior |
|---|---|---|
| `SHRINCS_DEFAULT_MODE` | L22 | Must equal `'STATELESS_ONLY'`. No mutable signing counter is stored anywhere. |
| `SHRINCS_STATELESS_WITNESS_BYTES` | L23 | `5777` bytes; `TAPSCRIPT_MAX_STACK_ITEM_BYTES = 520`. |
| `deriveShrincsKeySeed48(masterSeed, opts)` | L64–L99 | Derives 48 bytes = `skSeed (16B) \|\| skPrf (16B) \|\| pkSeed (16B)` via three independent domain-separated SHA-256 calls binding `QT-SHRINCS-SEED48-V1\|<setting>\|<pruningMode>\|u32be(keyIndex)\|SK_SEED/SK_PRF/PK_SEED\|masterSeed`. **Invariants to verify:** (1) `masterSeed.length >= 32`; (2) `skSeed != skPrf != pkSeed`; (3) distinct `keyIndex` yields distinct `pkSeed` & `skSeed`; (4) changing `pruningMode` or `setting` changes all 48 bytes. |
| `deriveShrincsRandomizer(params)` | L108–L137 | Computes `HMAC-SHA256(skPrf, "QT-SHRINCS-RAND-V1" \|\| pkSeed \|\| u32be(len(ctx)) \|\| ctx \|\| modeByte \|\| [u64be(statePosition)] \|\| u32be(len(msg)) \|\| msg)[0..16]`. **Invariants:** Deterministic, rejects empty context, length-prefixed to prevent concatenation ambiguity, separates stateless (`0x00`) vs stateful (`0x01 || pos`). |
| `findLowestWotsCCounter(pkSeed, adrs, msg, opts)` | L173–L199 | Searches `counter = 0, 1, 2, ...` monotonically for first counter where base-16 digits of `SHA256("QT-SHRINCS-WOTSC-V1" \|\| pkSeed \|\| adrs \|\| u32be(counter) \|\| msg)` sum to `targetSum` (default `240` for `len=32, w=16`). **Invariant:** Signer NEVER chooses a higher counter when a lower valid counter exists (`isMinimal: true`). |
| `verifyWotsCCounter(pkSeed, adrs, msg, counter, opts)` | L206–L244 | Returns `valid: true` for *any* valid uint32 counter hitting `targetSum` (verifier permissiveness); when `requireMinimal: true`, scans `0..counter-1` and returns `isMinimal: false` + `lowestCounter` if any lower valid counter exists. |
| `assessPqKeySignatureBudget(sigCount)` | L249–L260 | Advisory rotation at `1,024` sigs; hard cap at `65,536` sigs (both vastly below `2^40`). |
| `estimateShrincsStatelessTxWeight(opts)` | L265–L288 | Computes BIP-141 weight units & vBytes for `5,777`-byte witness items and flags `exceedsCurrentTapscriptLimit: true` + `requiresConsensusRuleChange: true`. |
| `verifyOfflineP2mrTree(opts)` | L296–L363 | Reconstructs the ENTIRE BIP-360 P2MR tree locally via `buildDefaultWalletP2mrTree(slhPk32, btcFallbackPub33)` (both `PQ_SLHDSA_128S_LEAF` AND `SEGWIT_FALLBACK_LEAF`), derives `encodeP2mrAddress(root32, network)`, and checks `hostClaimedRootHex`, `hostClaimedAddress`, and `hostClaimedLeaves` (including backup leaf script & version). Rejects any 1-byte mismatch (`verified: false`, `HOST_ROOT_MISMATCH` / `HOST_ADDRESS_MISMATCH` / `HOST_LEAF_MISMATCH`). |
| `assertHybridKeyIsolation(opts)` | L369–L394 | Constant-time equality check ensuring `classicalPriv32` and `classicalNonce32` share zero 16-byte slices with `pqSkSeed16`, `pqSkPrf16`, or `pqRandomizer16`, and `pqSkSeed16 !== pqSkPrf16`. |

### B. `wallet-extension/src/crypto/vault.js` (405 lines) & `bip39_english.js` (323 lines)
- `generateMnemonic24()` calls `generateBip39Mnemonic(256)` (32 bytes CSPRNG entropy → 8-bit SHA-256 checksum → 24 words).
- `generateDefaultMnemonic()` returns `generateMnemonic24()`.
- `generateMnemonic12()` remains exported for backward compatibility; `normalizeMnemonic()` accepts valid 12/15/18/21/24-word BIP-39 phrases.
- `deriveWalletStateFromMnemonic()` retains backward-compatible `LSS-WALLET-FIPS205-ACCT-V1` account-0 `pqAddress` so existing vaults do not break, and attaches `seedWordCount`, `seedEntropyBits`, and `pqShrincsProfile` (`mode: 'STATELESS_ONLY'`, `recommended24WordMet`, `pkSeedHex` from `deriveShrincsKeySeed48`).

### C. `wallet-extension/src/crypto/bip360_bip361.js` (642 lines)
- Official `bitcoin/bips` BIP-360 P2MR construction (`p2mr_construction.json`, `p2mr_pqc_construction.json`) and spending witness (`p2mr_spending.json`) test vectors verified in `test/testBip360VectorsAndBtcWallet.mjs`.
- `assertP2mrSendSafe('mainnet', false)` throws `ERR_BIP360_MAINNET_NOT_ACTIVATED`.
- `enforceBip361SendPolicy(destAddress, opts)` blocks `P2TR` & `P2PK` always, blocks `P2PKH` whenever `phase !== 'OFF'`, and blocks cross-network sends.

### D. `wallet-extension/src/wallet_controller.js` (2,438 lines), `popup.html`, `popup.js`
- `LSS_UI_GENERATE_MNEMONIC` defaults to 24 words (`entropyBits: 256`); `LSS_UI_CREATE_OR_IMPORT` defaults to `generateDefaultMnemonic()` when no phrase is passed.
- `publicAccountView()` exposes only public metadata (`seedWordCount`, `seedEntropyBits`, `pqShrincsProfile` with `pkSeedHex` — **NEVER** `skSeed`, `skPrf`, `mnemonic`, or `pqSkHex`).
- `popup.html` / `popup.js` expose `#set-bip361-guardrail-toggle` in **Settings → Preferences** synced with `settings.bip361Phase` (`PHASE_A` ↔ `OFF`), updating the live Send Assets classification badge (`Legacy Blocked` vs `Legacy Warning`).
- `manifest.json` version bumped to `0.2.11`, strict MV3 CSP (`script-src 'self'; object-src 'self';`), no `<all_urls>`.

### E. `scripts/build-airgap-signer.mjs` (1,015 lines) → `dist/quantum-teleport-airgap-signer.html`
- Strict CSP: `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none';`.
- Bundles `shrincs_stateless.js` into `window.__QT_AIRGAP_CRYPTO__`.
- Defaults Tab 1 **Generate** to `generateMnemonic24()` (24-word 256-bit seed); accepts 12- or 24-word import.
- Fixed regex escape in `renderSeedGrid`: `mnemonic.trim().split(/\\s+/)` so generated HTML contains `/\s+/` instead of `/s+/`.
- Tab 3 (**Verify**) calls `C.verifyOfflineP2mrTree()` on every seed derivation and on **Rebuild Tree & Verify Host Root**, rejecting forged roots (`HOST_ROOT_MISMATCH`).

---

## 3. Verification Commands to Run

From `/Library/WebServer/Documents/MachineLearning/trading/PKT-CASH/ETH/test-token/SHAMIRS/LSS-MPC-ECDSA`:

> **Prerequisite for clean clones:** `test/testBip360VectorsAndBtcWallet.mjs` and `test/testPqWalletExtension.mjs` invoke the compiled Rust CLI (`rust-crypto/target/release/quantum_teleport_crypto_cli`, which is git-ignored). In a fresh clone, build it first via:
> ```bash
> cargo build --release --manifest-path rust-crypto/Cargo.toml
> ```

```bash
# 1. Verify reproducible build & strict HTML/DOM/CSP checks (zip SHA-256 is deterministic)
node scripts/build-airgap-signer.mjs
node scripts/package-extension.mjs --production

# 2. Verify SHA-256 of built artifacts
shasum -a 256 dist/quantum-teleport-wallet-v0.2.11-production.zip dist/quantum-teleport-airgap-signer.html

# 3. Run all 6 unit & E2E suites (including Claude adversarial audit regressions)
node test/testShrincsV0211Checklist.mjs
node test/testAirgapColdVault.mjs
node test/testPhase1aEsploraAndHardening.mjs
node test/testPhase1cSwapAndPackaging.mjs
node test/testBip360VectorsAndBtcWallet.mjs
node test/testPqWalletExtension.mjs
```

---

## 3B. Independent Audit Remediation Log (2026-12-23)

All findings from the first independent audit were patched and covered with automated regression tests in `test/testShrincsV0211Checklist.mjs` (Section B):
- **Critical (Mainnet BIP-360 / cross-network / witness v3–v16 bypass):** Fixed `enforceBip361SendPolicy` (`bip360_bip361.js`) and `updateBtcSendPolicyBadge` (`popup.js`) to reject `SEGWIT_V3..V16`, check `hrpForNetwork(network)` before any P2MR allowance, and block `tb1z`/`bcrt1z`/`bc1z` on mainnet.
- **High (Lock / Reset race during in-flight sync or broadcast):** Added monotonic `sessionGeneration` + `setSessionWalletIfCurrent` guards across `fetchChainSnapshot`, `broadcastAndRecordBtcTx`, `LSS_UI_SET_SETTINGS`, and `LSS_UI_SWEEP_TO_FRESH`.
- **High (BIP-342 P2MR fallback leaf & receive label):** Fixed `SEGWIT_FALLBACK_LEAF` to use a 32-byte x-only pubkey (`<0x20><32B><0xac>`) and replaced `"Quantum-ready"` P2MR Receive copy with explicit simnet/regtest-only wording.
- **Medium (Offline signer hidden-fee spoofing & output policy):** Added `PSBT_IN_NON_WITNESS_UTXO` (`0x00`) prevtx verification (`verifyPsbtInputPrevTx`) and `enforceBip361SendPolicy` enforcement in both Inspect and Sign flows of `build-airgap-signer.mjs`, plus Esplora `/tx/:txid/hex` prevtx attachment in `wallet_controller.js`.
- **Medium (Bunker `P2WSH` restore gap):** Expanded full-scan `getWalletBtcAddressSet` to scan all 20 receive + 10 change `P2WSH` addresses (removed the index-5 cap).
- **Medium (`pushTx` raw tx policy & prompt + dApp leaks):** Decoded and validated raw tx outputs with `parseRawTx` + `enforceBip361SendPolicy` in both `pushTx` (with decoded prompt) and `LSS_UI_SEND_BTC_L1`; gated `getBip360Info` behind connection check; introduced minimal `dappAccountView()` stripping `extPub`, raw public keys, HD list, and `p2mrLeaves`.
- **Low (SHRINCS helpers, fee prompt, deterministic zip, labels):** Length-prefixed `setting`/`pruningMode` in `deriveShrincsKeySeed48`, removed hex auto-guessing on string messages, required a host claim and explicit integer `leafVersion` in `verifyOfflineP2mrTree`, added sliding 8-byte overlap & nonce-reuse checks in `assertHybridKeyIsolation`, rejected invalid/negative `signatureCount` in `assessPqKeySignatureBudget`, resolved live fee rate before dApp approval prompt, normalized zip mtimes under `TZ=UTC` (verified bit-for-bit identical in `America/New_York`, `UTC`, and `Asia/Tokyo`), bumped `checksum.json` to `0.2.11-airgap`, and removed overstated SHRINCS labels.
- **Follow-up Round 2 fixes:** Added `sessionGeneration` guards to `LSS_UI_UNLOCK`, `LSS_UI_PASSKEY_UNLOCK`, and `LSS_UI_NEXT_BTC_ADDRESS`; switched unsigned PSBT prevTx download to fetch ONLY the chosen input txids (avoiding rate-limit bursts), fixed `responseType: 'text'` in `fetchRawTxHexEsplora`, and threw `ERR_PREVTX_FETCH_FAILED` on download failure instead of failing silently; surfaced burned satoshi counts on non-zero `OP_RETURN` outputs in `pushTx` approval summaries. **Deployment order:** publish `v0.2.11` on Chrome Web Store first, then deploy `0.2.11-airgap` to `teleporter.finance/vault/` so existing `v0.2.9`/`v0.2.10` Cold Vault users are never blocked by `ERR_MISSING_NON_WITNESS_UTXO`.

---

## 4. Adversarial Review Checklist for Claude

Please specifically try to **break or poke holes** in the following:

1. **Key / Secret Leakage Audit:** Confirm `publicAccountView()` in `wallet_controller.js` and `qt-hardened-shards.json` / `qt-watch-vault.json` in `build-airgap-signer.mjs` leak ZERO private key material (`skSeed`, `skPrf`, `seed48`, `privKey`, `mnemonic`, or `zpub` in Hardened Shards mode).
2. **BIP-39 24-Word Edge Cases:** Inspect `entropyToBip39Mnemonic` and `validateBip39Mnemonic` in `bip39_english.js` (lines 270–316) for 256-bit entropy (`csBits = 8`): verify checksum slicing (`hash[0]` → 8 bits), word index extraction (`264 / 11 = 24`), and NFKD normalization.
3. **Domain Separation & Encoding Ambiguity in `shrincs_stateless.js`:**
   - Check `deriveShrincsKeySeed48`: could a caller craft `setting = "A|B"`, `pruningMode = "C"` vs `setting = "A"`, `pruningMode = "B|C"` to collide? (Flag if length-prefixing `setting` and `pruningMode` should replace `|` delimiters!)
   - Check `toBytes()` hex vs UTF-8 auto-detection (lines 38–42): could a message string like `"deadbeef"` be silently parsed as hex instead of UTF-8? (Flag if `deriveShrincsRandomizer` / `findLowestWotsCCounter` should take explicit `Uint8Array` or strict UTF-8 for messages!)
   - Check `findLowestWotsCCounter`: verify the WOTS+C sum target (`240` for `len=32, w=16`) and whether domain separation/parameterization cleanly distinguishes our interim WOTS+C helper from final SHRINCS PR #2407's exact bit layout.
4. **Offline Signer P2MR Verification (`build-airgap-signer.mjs`):**
   - Verify whether `verifyOfflineP2mrTree()` in Tab 3 actually protects against a malicious host during PSBT signing (and note that Tab 4 currently signs SegWit v0 `P2WPKH`/`P2WSH` PSBTs; once P2MR PSBT signing is added, `verifyOfflineP2mrTree()` must be gated inside Tab 4's sign handler too).
   - Check for any other unescaped backslashes inside the `buildHtml()` template literal in `scripts/build-airgap-signer.mjs`.
5. **BIP-361 Send Policy Consistency:**
   - Check whether `popup.js`, `wallet_controller.js`, and `btc_tx.js` agree when `bip361Phase === 'OFF'` vs `'PHASE_A'` across direct sends, Air-Gapped PSBT build, signed PSBT broadcast, and dApp requests.
6. **Honesty & Spec-Gap Verification:**
   - Confirm no code comment, UI string, or doc falsely claims full SHRINCS PR #2407 / `CHECKSIGMUX` / Anthropic 156-vector compliance yet, and verify what the cleanest next step is for `v0.2.12` if/when we add the 156 SHRINCS 0.2.0 verifier vectors.
