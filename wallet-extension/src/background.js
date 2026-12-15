// MV3 Background Service Worker for Quantum Teleport Wallet (Self-Custodial Bitcoin L1 + Quantum Teleport Chain + BIP 360/361).

import { createWalletController } from './wallet_controller.js';

const pendingApprovals = new Map();

function enableSidePanelOnActionClick() {
  if (chrome.sidePanel && typeof chrome.sidePanel.setPanelBehavior === 'function') {
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
  }
}

function ensureAutoLockAlarm() {
  if (chrome.alarms && typeof chrome.alarms.create === 'function') {
    chrome.alarms.create('qt_autolock_tick', { periodInMinutes: 1 });
  }
}

enableSidePanelOnActionClick();
ensureAutoLockAlarm();
if (chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    enableSidePanelOnActionClick();
    ensureAutoLockAlarm();
  });
}

function storageGet(area, key) {
  return new Promise((resolve) => {
    if (!area) return resolve(undefined);
    area.get([key], (res) => resolve(res ? res[key] : undefined));
  });
}

function storageSet(area, key, val) {
  return new Promise((resolve) => {
    if (!area) return resolve();
    if (val === null || val === undefined) area.remove(key, () => resolve());
    else area.set({ [key]: val }, () => resolve());
  });
}

function openApprovalModal(reqPayload) {
  return new Promise((resolve, reject) => {
    const reqId = `req_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
    pendingApprovals.set(reqId, { resolve, reject, payload: reqPayload, windowId: null });
    const url = chrome.runtime.getURL(`src/popup.html?approval=${encodeURIComponent(reqId)}`);
    chrome.windows.create(
      { url, type: 'popup', width: 400, height: 645, focused: true },
      (win) => {
        const entry = pendingApprovals.get(reqId);
        if (entry && win) entry.windowId = win.id;
      }
    );
  });
}

if (chrome.windows && chrome.windows.onRemoved) {
  chrome.windows.onRemoved.addListener((closedId) => {
    for (const [reqId, entry] of pendingApprovals.entries()) {
      if (entry.windowId === closedId) {
        pendingApprovals.delete(reqId);
        entry.reject(new Error('User closed approval window'));
      }
    }
  });
}

function resolveDefaultRpcUrl() {
  try {
    const manifest = chrome.runtime && typeof chrome.runtime.getManifest === 'function' ? chrome.runtime.getManifest() : null;
    const hostPerms = (manifest && manifest.host_permissions) || [];
    const hasLocal = hostPerms.some((h) => /^https?:\/\/(127\.0\.0\.1|localhost)/i.test(String(h || '')));
    return hasLocal ? 'http://127.0.0.1:3848' : 'https://teleporter.finance';
  } catch (_) {
    return 'https://teleporter.finance';
  }
}

function isExtensionUiSender(sender) {
  if (!sender || !chrome.runtime || sender.id !== chrome.runtime.id) return false;
  if (typeof sender.url !== 'string') return false;
  try {
    return sender.url.startsWith(chrome.runtime.getURL(''));
  } catch (_) {
    return false;
  }
}

function sanitizeHttpOrigin(url) {
  try {
    const u = new URL(String(url || ''));
    if (u.protocol === 'http:' || u.protocol === 'https:') {
      return u.origin;
    }
  } catch (_) {}
  return '';
}

const controller = createWalletController({
  defaultRpcUrl: resolveDefaultRpcUrl(),
  storage: {
    getLocal: (k) => storageGet(chrome.storage.local, k),
    setLocal: (k, v) => storageSet(chrome.storage.local, k, v),
    getSession: (k) => storageGet(chrome.storage.session, k),
    setSession: (k, v) => storageSet(chrome.storage.session, k, v),
  },
  requestApproval: openApprovalModal,
  embeddedFlag: false,
});

if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === 'qt_autolock_tick') {
      controller.ensureSessionLoaded().catch(() => {});
    }
  });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (!sender || !chrome.runtime || sender.id !== chrome.runtime.id) {
        throw new Error('Unauthorized extension sender');
      }
      if (msg && msg.type === 'LSS_DAPP_RPC') {
        const senderOrigin = sanitizeHttpOrigin(sender.url || (sender.tab && sender.tab.url) || '');
        const normalizedMsg = senderOrigin ? { ...msg, origin: senderOrigin } : msg;
        const result = await controller.handleDappRpc(normalizedMsg);
        sendResponse({ ok: true, result });
      } else if (msg && msg.type === 'LSS_UI_GET_APPROVAL') {
        if (!isExtensionUiSender(sender)) {
          throw new Error('Unauthorized: privileged wallet UI action rejected from non-extension page');
        }
        const entry = pendingApprovals.get(msg.reqId);
        if (!entry) {
          sendResponse({ ok: true, result: { found: false } });
        } else {
          const settings = await controller.getSettings();
          const wallet = await controller.ensureSessionLoaded();
          sendResponse({
            ok: true,
            result: {
              found: true,
              payload: entry.payload,
              hasVault: await controller.hasVaultStored(),
              unlocked: Boolean(wallet),
              account: controller.publicAccountView(wallet, settings),
            },
          });
        }
      } else if (msg && msg.type === 'LSS_UI_RESOLVE_APPROVAL') {
        if (!isExtensionUiSender(sender)) {
          throw new Error('Unauthorized: privileged wallet UI action rejected from non-extension page');
        }
        const entry = pendingApprovals.get(msg.reqId);
        if (!entry) throw new Error('Approval request expired');
        pendingApprovals.delete(msg.reqId);
        entry.resolve(Boolean(msg.approved));
        sendResponse({ ok: true, result: { resolved: true } });
      } else {
        if (!isExtensionUiSender(sender)) {
          throw new Error('Unauthorized: privileged wallet UI action rejected from non-extension page');
        }
        const result = await controller.handleUiMessage(msg || {});
        sendResponse({ ok: true, result });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err && err.message ? err.message : String(err) });
    }
  })();
  return true;
});
