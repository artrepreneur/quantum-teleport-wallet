# Quantum Teleport Wallet — Browser Extension (Chrome / Brave MV3)

Self-custodial Manifest V3 browser wallet supporting:
- **Self-Custodial Bitcoin L1 (BIP-39 / BIP-84 / BIP-141 / BIP-174 PSBT):** Clean consumer Receive (QR + fresh HD address rotation) and Send flows with optional Developer Mode for Coin Control and raw PSBT inspection.
- **Native NIST FIPS 205 (`SLH-DSA-SHA2-128s`) Quantum Teleport Chain Accounts (`pq1...` Bech32m):** Zero ECDSA or Ed25519 keys for user accounts or validator block attestations.
- **BIP 360 (`P2MR`, witness version 2 `bc1z` / `tb1z` / `bcrt1z`):** Key-path removed (`OP_2 <32-byte TapLeaf Merkle Root>`), keyless Tapscript control blocks parity=1, with a **hard mainnet activation lock** preventing accidental `anyone-can-spend` mainnet sends before Bitcoin soft-fork activation.
- **BIP 361 Migration & Policy Engine:** Classifies UTXOs by quantum exposure (`EXPOSED_LONG` for `P2TR`/reused outputs, `HASH_PROTECTED_UNTIL_SPEND` for fresh `P2WPKH`/`P2WSH`, `P2MR_PQ_READY` for `bcrt1z`), enforces Phase-A/B send blocks against Taproot and legacy `P2PKH`, and builds 1-click migration sweeps to `BIP 360 P2MR` or across the Quantum Teleport bridge (`qtBTC` / `pqBTC`).
- **`window.quantumTeleportWallet` (with `window.lssPqWallet` alias) DApp Provider:** Injected cleanly in Chrome's `MAIN` world with interactive approval popups.

> **Compliance & Security Scope:** Uses **NIST FIPS 205 (`SLH-DSA-SHA2-128s`)** only (does **not** claim CNSA 2.0 compliance). Native Quantum Chain accounts and validator blocks have zero classical signatures; live Bitcoin L1 UTXOs remain bounded by ECDSA mempool spend-racing once spent until post-quantum Bitcoin Script opcodes activate.

---

## Install Locally in Chrome / Brave ("Load Unpacked")

1. Start the local Quantum Teleport Bridge & Settlement Chain server:
   ```bash
   node app/demoServer.js
   ```
   The UI runs at `http://127.0.0.1:3847`.

2. Open **Chrome** or **Brave** and navigate to `chrome://extensions` (or `brave://extensions`).
3. Toggle **Developer mode** ON (top right).
4. Click **Load unpacked** and select this `wallet-extension/` folder:
   `/Library/WebServer/Documents/MachineLearning/trading/PKT-CASH/ETH/test-token/SHAMIRS/LSS-MPC-ECDSA/wallet-extension`
5. Pin **Quantum Teleport Wallet** from the extensions toolbar menu and click its icon to create or import a 12-word recovery phrase & encrypted vault.
6. Reload `http://127.0.0.1:3847`, open the **Quantum Chain & PQ Wallet** tab, and click **Connect PQ Extension**.
