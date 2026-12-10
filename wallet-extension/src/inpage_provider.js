// MAIN world DApp provider (`window.quantumTeleportWallet` + `window.lssPqWallet` alias), MV3 CSP clean.
(function () {
  if (window.quantumTeleportWallet && window.quantumTeleportWallet.isQuantumTeleportWallet) {
    return;
  }

  var nextId = 1;
  var pending = new Map();
  var listeners = {
    connect: new Set(),
    disconnect: new Set(),
    accountChanged: new Set(),
    networkChanged: new Set(),
  };

  function emit(eventName, payload) {
    var set = listeners[eventName];
    if (!set) return;
    set.forEach(function (fn) {
      try {
        fn(payload);
      } catch (_) {}
    });
  }

  window.addEventListener('message', function (event) {
    if (event.source !== window || !event.data) return;
    if (event.data.source === 'lss-pq-extension-event') {
      emit(event.data.event, event.data.data);
      return;
    }
    if (event.data.source !== 'lss-pq-extension') return;
    var entry = pending.get(event.data.id);
    if (!entry) return;
    pending.delete(event.data.id);
    if (event.data.ok) {
      entry.resolve(event.data.result);
    } else {
      entry.reject(new Error(event.data.error || 'Quantum Teleport Wallet request failed'));
    }
  });

  function callBackground(method, params) {
    return new Promise(function (resolve, reject) {
      var id = nextId++;
      var timer = setTimeout(function () {
        if (pending.has(id)) {
          pending.delete(id);
          reject(new Error('Quantum Teleport Wallet request timed out'));
        }
      }, 120000);
      pending.set(id, {
        resolve: function (res) {
          clearTimeout(timer);
          resolve(res);
        },
        reject: function (err) {
          clearTimeout(timer);
          reject(err);
        },
      });
      window.postMessage(
        { source: 'lss-pq-inpage', id: id, method: method, params: params || {} },
        '*'
      );
    });
  }

  var provider = {
    isQuantumTeleportWallet: true,
    isLssPqWallet: true,
    version: '0.1.0',
    standard: 'NIST-FIPS-205-SLH-DSA-SHA2-128s',
    bipSupport: ['BIP-360-P2MR', 'BIP-361-SUNSET-MIGRATION'],

    connect: async function () {
      var res = await callBackground('connect', {});
      emit('connect', res);
      return res;
    },
    disconnect: async function () {
      var res = await callBackground('disconnect', {});
      emit('disconnect', res);
      return res;
    },
    getAccounts: function () {
      return callBackground('getAccounts', {});
    },
    getBip360Info: function () {
      return callBackground('getBip360Info', {});
    },
    signPqMessage: function (message) {
      return callBackground('signPqMessage', { message: String(message || '') });
    },
    signPqTransaction: function (txDraft) {
      return callBackground('signPqTransaction', { txDraft: txDraft || {} });
    },
    requestBip361Migration: function (params) {
      return callBackground('requestBip361Migration', params || {});
    },
    requestBridgeDeposit: function (params) {
      return callBackground('requestBridgeDeposit', params || {});
    },
    getFeeQuote: function (params) {
      return callBackground('getFeeQuote', params || {});
    },
    requestQuantumSwap: function (params) {
      return callBackground('requestQuantumSwap', params || {});
    },
    getBtcBalance: function () {
      return callBackground('getBtcBalance', {});
    },
    getBtcUtxos: function () {
      return callBackground('getBtcUtxos', {});
    },
    getNextFreshBtcAddress: function () {
      return callBackground('getNextFreshBtcAddress', {});
    },
    buildAndSignPsbt: function (params) {
      return callBackground('buildAndSignPsbt', params || {});
    },
    sendBitcoin: function (params) {
      return callBackground('sendBitcoin', params || {});
    },
    pushTx: function (rawTxHex) {
      return callBackground('pushTx', { rawTxHex });
    },
    on: function (eventName, fn) {
      if (listeners[eventName] && typeof fn === 'function') {
        listeners[eventName].add(fn);
      }
      return function () {
        if (listeners[eventName]) listeners[eventName].delete(fn);
      };
    },
    off: function (eventName, fn) {
      if (listeners[eventName]) listeners[eventName].delete(fn);
    },
  };

  var frozenProvider = Object.freeze(provider);

  Object.defineProperty(window, 'quantumTeleportWallet', {
    value: frozenProvider,
    writable: false,
    configurable: false,
  });

  if (!window.lssPqWallet) {
    Object.defineProperty(window, 'lssPqWallet', {
      value: frozenProvider,
      writable: false,
      configurable: false,
    });
  }

  window.dispatchEvent(new CustomEvent('quantumTeleportWallet#initialized', { detail: { version: '0.1.0' } }));
  window.dispatchEvent(new CustomEvent('lssPqWallet#initialized', { detail: { version: '0.1.0' } }));
})();
