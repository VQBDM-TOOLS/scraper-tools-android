(function () {
  if (window.__scraperAndroidSiteShim) return;
  window.__scraperAndroidSiteShim = true;
  const listeners = [];
  const bridge = window.AndroidBridge;
  const parse = (value) => { try { return JSON.parse(value || '{}'); } catch (_) { return {}; } };
  const send = (message, callback) => {
    let result = {};
    try { result = parse(bridge ? bridge.postFromSite(JSON.stringify(message || {})) : '{}'); } catch (_) {}
    if (typeof callback === 'function') callback(result);
    return Promise.resolve(result);
  };
  window.chrome = window.chrome || {};
  window.chrome.runtime = window.chrome.runtime || {};
  window.chrome.runtime.sendMessage = send;
  window.chrome.runtime.onMessage = {
    addListener(fn) { if (typeof fn === 'function') listeners.push(fn); },
    removeListener(fn) { const i = listeners.indexOf(fn); if (i >= 0) listeners.splice(i, 1); }
  };
  window.__scraperRuntimeDispatch = (message) => {
    let response;
    listeners.slice().forEach((fn) => { try { fn(message, {}, (value) => { response = value; }); } catch (_) {} });
    return response || { ok: true };
  };

  const authNames = new Set(['authorization', 'x-access-token', 'x-auth-token', 'x-csrf-token', 'x-xsrf-token']);
  function publishAuth(url, headers) {
    try {
      if (!String(url || '').startsWith('https://cco-work-agent.bantusaku.id/api/')) return;
      const out = {};
      if (headers instanceof Headers) headers.forEach((v, k) => { if (authNames.has(k.toLowerCase())) out[k] = v; });
      else if (Array.isArray(headers)) headers.forEach(([k, v]) => { if (authNames.has(String(k).toLowerCase())) out[k] = String(v); });
      else if (headers && typeof headers === 'object') Object.keys(headers).forEach((k) => { if (authNames.has(k.toLowerCase())) out[k] = String(headers[k]); });
      if (Object.keys(out).length && bridge) bridge.updateAuthHeaders(JSON.stringify(out));
    } catch (_) {}
  }
  if (window.fetch && !window.fetch.__scraperAuthWrapped) {
    const originalFetch = window.fetch.bind(window);
    const wrappedFetch = function (input, init) {
      try { publishAuth(typeof input === 'string' ? input : input && input.url, init && init.headers); } catch (_) {}
      return originalFetch(input, init);
    };
    wrappedFetch.__scraperAuthWrapped = true;
    window.fetch = wrappedFetch;
  }
  if (window.XMLHttpRequest && !XMLHttpRequest.prototype.__scraperAuthWrapped) {
    const originalSet = XMLHttpRequest.prototype.setRequestHeader;
    XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
      try { const url = this.__scraperRequestUrl || ''; if (authNames.has(String(name).toLowerCase())) publishAuth(url, { [name]: value }); } catch (_) {}
      return originalSet.apply(this, arguments);
    };
    const originalOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) { this.__scraperRequestUrl = url; return originalOpen.apply(this, arguments); };
    XMLHttpRequest.prototype.__scraperAuthWrapped = true;
  }
})();
