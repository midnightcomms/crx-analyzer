window.hostMessage = function hostMessage(operation, fields = {}) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendNativeMessage("org.crx_local_analyzer.host", {
      request_id: crypto.randomUUID(), operation, ...fields
    }, response => {
      const error = chrome.runtime.lastError;
      if (error) return reject(new Error(error.message));
      if (!response?.ok) return reject(new Error(response?.error || "Host returned no result"));
      resolve(response.result);
    });
  });
};

window.openHostSession = function openHostSession() {
  const port = chrome.runtime.connectNative("org.crx_local_analyzer.host");
  const pending = new Map();
  let disconnected = false;
  port.onMessage.addListener(response => {
    const request = pending.get(response?.request_id);
    if (!request) return;
    pending.delete(response.request_id);
    if (response.ok) request.resolve(response.result);
    else request.reject(new Error(response.error || "Host returned no result"));
  });
  port.onDisconnect.addListener(() => {
    disconnected = true;
    const message = chrome.runtime.lastError?.message || "Native host disconnected";
    for (const request of pending.values()) request.reject(new Error(message));
    pending.clear();
  });
  return {
    message(operation, fields = {}) {
      if (disconnected) return Promise.reject(new Error("Native host disconnected"));
      return new Promise((resolve, reject) => {
        const request_id = crypto.randomUUID();
        pending.set(request_id, { resolve, reject });
        try { port.postMessage({ request_id, operation, ...fields }); }
        catch (error) { pending.delete(request_id); reject(error); }
      });
    },
    close() { port.disconnect(); }
  };
};
