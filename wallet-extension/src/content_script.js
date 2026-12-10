// MV3 ISOLATED world relay between window.quantumTeleportWallet (MAIN world) and background service worker.
(function () {
  window.addEventListener('message', function (event) {
    if (event.source !== window || !event.data || event.data.source !== 'lss-pq-inpage') {
      return;
    }
    var reqId = event.data.id;
    var payload = {
      type: 'LSS_DAPP_RPC',
      origin: window.location.origin,
      title: document.title || window.location.host,
      id: reqId,
      method: event.data.method,
      params: event.data.params || {},
    };
    try {
      chrome.runtime.sendMessage(payload, function (response) {
        var err = chrome.runtime.lastError ? chrome.runtime.lastError.message : null;
        if (err) {
          window.postMessage(
            { source: 'lss-pq-extension', id: reqId, ok: false, error: err },
            '*'
          );
          return;
        }
        window.postMessage(
          Object.assign({ source: 'lss-pq-extension', id: reqId }, response || { ok: false, error: 'Empty extension response' }),
          '*'
        );
      });
    } catch (ex) {
      window.postMessage(
        { source: 'lss-pq-extension', id: reqId, ok: false, error: String(ex && ex.message ? ex.message : ex) },
        '*'
      );
    }
  });

  if (chrome && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener(function (msg) {
      if (msg && msg.type === 'LSS_PROVIDER_EVENT') {
        window.postMessage(
          { source: 'lss-pq-extension-event', event: msg.event, data: msg.data },
          '*'
        );
      }
    });
  }
})();
