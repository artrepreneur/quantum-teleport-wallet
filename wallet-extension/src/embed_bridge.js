// Embedded Browser-Plugin Adapter for Quantum Teleport Wallet (`popup.html?embed=1`).
// When loaded inside Chrome/Brave as an unpacked MV3 extension (`chrome.runtime.id` present),
// this module is a strict no-op and defers completely to `background.js`.

import { createWalletController } from './wallet_controller.js';

const IS_REAL_MV3_EXTENSION =
  typeof globalThis.chrome !== 'undefined' &&
  Boolean(globalThis.chrome.runtime && globalThis.chrome.runtime.id);

if (!IS_REAL_MV3_EXTENSION) {
  function defaultRpcUrl() {
    if (
      typeof window !== 'undefined' &&
      window.location &&
      /^https?:\/\//i.test(window.location.origin)
    ) {
      return window.location.origin;
    }
    return 'http://127.0.0.1:3848';
  }

  function lsGet(key) {
    try {
      const raw = globalThis.localStorage ? globalThis.localStorage.getItem(key) : null;
      return raw ? JSON.parse(raw) : undefined;
    } catch (_) {
      return undefined;
    }
  }

  function lsSet(key, val) {
    try {
      if (!globalThis.localStorage) return;
      if (val === null || val === undefined) globalThis.localStorage.removeItem(key);
      else globalThis.localStorage.setItem(key, JSON.stringify(val));
    } catch (_) {}
  }

  function ssGet(key) {
    try {
      const raw = globalThis.sessionStorage ? globalThis.sessionStorage.getItem(key) : null;
      return raw ? JSON.parse(raw) : undefined;
    } catch (_) {
      return undefined;
    }
  }

  function ssSet(key, val) {
    try {
      if (!globalThis.sessionStorage) return;
      if (val === null || val === undefined) globalThis.sessionStorage.removeItem(key);
      else globalThis.sessionStorage.setItem(key, JSON.stringify(val));
    } catch (_) {}
  }

  const controller = createWalletController({
    defaultRpcUrl,
    storage: {
      getLocal: async (k) => lsGet(`embed_${k}`),
      setLocal: async (k, v) => lsSet(`embed_${k}`, v),
      getSession: async (k) => ssGet(`embed_${k}`),
      setSession: async (k, v) => ssSet(`embed_${k}`, v),
    },
    requestApproval: async () => true,
    onStateChanged: async ({ hasVault, unlocked, account }) => {
      if (typeof window === 'undefined' || !window.parent || window.parent === window) return;
      try {
        window.parent.postMessage(
          {
            source: 'lss-pq-embed-wallet-state',
            hasVault,
            unlocked,
            account,
          },
          window.location.origin
        );
      } catch (_) {}
    },
    embeddedFlag: true,
  });

  // Expose chrome.runtime.sendMessage cleanly before popup.js fires DOMContentLoaded
  globalThis.chrome = Object.assign(globalThis.chrome || {}, {
    runtime: {
      lastError: null,
      sendMessage(msg, cb) {
        const handler =
          msg && msg.type === 'LSS_UI_GET_APPROVAL'
            ? Promise.resolve({ found: false })
            : msg && msg.type === 'LSS_UI_RESOLVE_APPROVAL'
              ? Promise.resolve({ resolved: true })
              : controller.handleUiMessage(msg || {});
        handler
          .then((result) => cb && cb({ ok: true, result }))
          .catch((err) =>
            cb && cb({ ok: false, error: err && err.message ? err.message : String(err) })
          );
      },
    },
  });

  if (typeof window !== 'undefined') {
    window.addEventListener('message', (event) => {
      if (event.origin !== window.location.origin || !event.data) return;
      if (event.data.source !== 'lss-pq-embed-dapp-rpc') return;
      const { id, method, params } = event.data;
      controller
        .handleDappRpc({ origin: event.origin, title: document.title, method, params: params || {} })
        .then((result) => {
          window.dispatchEvent(new CustomEvent('lss-embed-refresh'));
          event.source?.postMessage(
            { source: 'lss-pq-embed-dapp-res', id, ok: true, result },
            event.origin
          );
        })
        .catch((err) => {
          event.source?.postMessage(
            {
              source: 'lss-pq-embed-dapp-res',
              id,
              ok: false,
              error: err && err.message ? err.message : String(err),
            },
            event.origin
          );
        });
    });

    window.addEventListener('DOMContentLoaded', async () => {
      const settings = await controller.getSettings();
      const wallet = await controller.ensureSessionLoaded();
      if (typeof window !== 'undefined' && window.parent && window.parent !== window) {
        try {
          window.parent.postMessage(
            {
              source: 'lss-pq-embed-wallet-state',
              hasVault: await controller.hasVaultStored(),
              unlocked: Boolean(wallet),
              account: controller.publicAccountView(wallet, settings),
            },
            window.location.origin
          );
        } catch (_) {}
      }
    });
  }
}
