(function () {
  if (window.__scraperAndroidWorkspaceShim) return;
  window.__scraperAndroidWorkspaceShim = true;
  const listeners = [];
  const bridge = window.AndroidBridge;
  const parse = (value) => { try { return JSON.parse(value || '{}'); } catch (_) { return {}; } };
  const callNative = (method, payload) => {
    try { return parse(bridge && bridge[method] ? bridge[method](JSON.stringify(payload || {})) : '{}'); }
    catch (e) { return { ok: false, error: String(e) }; }
  };
  const storage = {
    async get(keys, callback) {
      const out = {};
      const wanted = keys == null ? Object.keys(localStorage) : (Array.isArray(keys) ? keys : (typeof keys === 'string' ? [keys] : Object.keys(keys)));
      wanted.forEach((key) => {
        const raw = localStorage.getItem('__scraper_ext_' + key);
        if (raw !== null) { try { out[key] = JSON.parse(raw); } catch (_) { out[key] = raw; } }
        else if (keys && !Array.isArray(keys) && typeof keys === 'object' && Object.prototype.hasOwnProperty.call(keys, key)) out[key] = keys[key];
      });
      if (callback) callback(out);
      return out;
    },
    async set(values, callback) {
      Object.keys(values || {}).forEach((key) => localStorage.setItem('__scraper_ext_' + key, JSON.stringify(values[key])));
      if (callback) callback();
    },
    async remove(keys, callback) {
      (Array.isArray(keys) ? keys : [keys]).forEach((key) => localStorage.removeItem('__scraper_ext_' + key));
      if (callback) callback();
    },
    async clear(callback) {
      Object.keys(localStorage).filter((key) => key.startsWith('__scraper_ext_')).forEach((key) => localStorage.removeItem(key));
      if (callback) callback();
    }
  };
  const sendMessage = (message, callback) => {
    const result = callNative('postFromWorkspace', message);
    if (callback) callback(result);
    return Promise.resolve(result);
  };
  window.chrome = window.chrome || {};
  window.chrome.runtime = {
    sendMessage,
    getManifest: () => ({ manifest_version: 3, name: 'Scraper Tools V5.2 Stability Edition - Android', version: '5.2.0' }),
    onMessage: {
      addListener(fn) { if (typeof fn === 'function') listeners.push(fn); },
      removeListener(fn) { const i = listeners.indexOf(fn); if (i >= 0) listeners.splice(i, 1); }
    }
  };
  window.chrome.storage = { local: storage };
  window.chrome.tabs = {
    async query(queryInfo, callback) {
      const result = callNative('postFromWorkspace', { type: 'GET_ACTIVE_TAB' });
      const list = result && result.tab ? [result.tab] : [];
      if (callback) callback(list);
      return list;
    },
    async sendMessage(tabId, message, callback) {
      const result = callNative('sendToSite', { ...(message || {}), tabId });
      if (callback) callback(result);
      return result;
    },
    async reload(tabId, callback) {
      let result = { ok: false, error: 'Perintah refresh tidak tersedia' };
      try {
        if (bridge && bridge.reloadSite) result = parse(bridge.reloadSite(Number(tabId) || 0));
      } catch (e) { result = { ok: false, error: String(e) }; }
      if (callback) callback(result);
      return result;
    },
    onUpdated: { addListener() {}, removeListener() {} }
  };
  window.__scraperWorkspaceDispatch = (message) => {
    let response;
    listeners.slice().forEach((fn) => { try { fn(message, {}, (value) => { response = value; }); } catch (_) {} });
    return response || { ok: true };
  };
})();
