# Hardware Wallet WebHID Specification (`v0.2.6+` Backlog — Ledger & Trezor)

## Goal
Allow high-balance Bitcoin holders to connect **Ledger (Nano S Plus / Nano X / Stax / Flex)** and **Trezor (Safe 3 / Safe 5 / Model T)** directly inside the Quantum Teleport Chrome Side Panel without importing any 12/24-word seed phrase into browser storage.

---

## Architecture Over Existing BIP-174 PSBT Engine (`wallet-extension/src/crypto/btc_tx.js`)

Our Pure-JS BIP-174 serializer (`btc_tx.js`) already constructs unsigned Native SegWit (`P2WPKH` / `P2WSH`) PSBTs with witness UTXOs, `OP_RETURN` fallback swap memos, and strict change hygiene. Hardware wallet support plugs into that pipeline at two points:

1. **Read-Only `xpub` / `zpub` Account Import (`m/84'/0'/0'`):**
   - **Ledger:** `@ledgerhq/hw-transport-webhid` -> `AppBtc.getWalletXpub({ path: "84'/0'/0'", xpubVersion: 0x04b24746 })`.
   - **Trezor:** `@trezor/connect-webextension` -> `TrezorConnect.getPublicKey({ path: "m/84'/0'/0'", coin: 'btc' })`.
   - Store **only** the extended public key (`zpub`) and watch addresses in `chrome.storage.local` (`accountMode: 'WATCH_HARDWARE'`). Zero private keys ever exist in the browser.

2. **BIP-174 PSBT Co-Signing in Side Panel Foreground Page:**
   - Chrome MV3 service workers do not expose `navigator.hid`; WebHID device authorization **must** execute inside the foreground Side Panel (`src/popup.html` / `src/hw_bridge.js`), which also aligns with Chrome Side Panel persistence (staying open when plugging in USB devices unlike closing dropdown popups!).
   - Flow:
     1. `wallet_controller.js` (`LSS_UI_BUILD_UNSIGNED_PSBT`) builds and returns the unsigned BIP-174 PSBT + input origin paths + change path verification metadata.
     2. Foreground `hw_bridge.js` requests USB WebHID permission (`navigator.hid.requestDevice({ filters: [{ vendorId: 0x2c97 }] })`), streams the PSBT to the device, and waits for physical button confirmation.
     3. Returned finalized raw transaction hex is passed back to `LSS_UI_BROADCAST_RAW_TX` (`broadcastRawTxEsplora`).

---

## Security & Manifest Checklist for `v0.2.6+`
- No `"usb"` or `"hid"` Chrome manifest permissions required (standard WebHID user-gesture picker works in Side Panel).
- Update Privacy Policy disclosure noting optional local USB HID communication for hardware signing (zero device identifiers uploaded).
- Verify change outputs (`isChange: true`) on-device via BIP-32 derivation path proof so malware cannot hijack change addresses.
