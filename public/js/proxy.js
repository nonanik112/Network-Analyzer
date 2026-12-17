/* public/js/proxy.js - Ters proxy araç durumu, plan ve yerel çalışan yönetimi.
 * Dinleme daima 127.0.0.1; upstream sabit ve AuthzScope + onay kapılıdır. */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function setText(id, text) {
    var el = $(id);
    if (el) el.textContent = text == null ? '' : String(text);
  }
  async function getJSON(url) {
    var res = await fetch(url, { cache: 'no-store' });
    var text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { status: 'error', error: 'invalid_json', raw: text.slice(0, 200) }; }
  }
  async function postJSON(url, body) {
    var res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    });
    var text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { status: 'error', error: 'invalid_json', raw: text.slice(0, 200) }; }
  }

  function formatStatus(d) {
    if (!d) return 'Durum alınamadı.';
    var lines = [];
    lines.push('Ters proxy politikası: yalnızca 127.0.0.1 | açık proxy: HAYIR | onay zorunlu');
    lines.push('Çalışıyor: ' + (d.running ? 'EVET' : 'HAYIR'));
    lines.push('Kurulu araç sayısı: ' + (d.available_count || 0) + ' | yerleşik worker: ' +
      ((d.builtin && d.builtin.available) ? 'mevcut' : 'yok'));
    lines.push('');
    var tools = d.tools || {};
    Object.keys(tools).forEach(function (name) {
      var t = tools[name] || {};
      lines.push('- ' + name + ': ' + (t.available ? ('mevcut' + (t.version ? ' (' + t.version + ')' : '') + ' ' + (t.path || '')) : 'kurulu değil'));
    });
    if (d.runtime) {
      lines.push('');
      lines.push('Runtime: ' + JSON.stringify(d.runtime));
    }
    return lines.join('\n');
  }

  window.loadProxyStatus = async function (force) {
    setText('proxy-status', 'Kontrol ediliyor...');
    try {
      var d = await getJSON('/api/proxy/status' + (force ? '?refresh=1' : ''));
      setText('proxy-status', formatStatus(d));
      setText('proxy-runtime', d && d.runtime ? JSON.stringify(d.runtime, null, 2) : 'Çalışan yerel ters proxy yok.');
    } catch (e) {
      setText('proxy-status', 'Durum hatası: ' + e.message);
    }
  };

  function collect() {
    return {
      consent: !!($('proxy-consent') && $('proxy-consent').checked),
      authorized: !!($('proxy-authorized') && $('proxy-authorized').checked),
      upstream_host: (($('proxy-host') || {}).value || '').trim(),
      upstream_scheme: (($('proxy-scheme') || {}).value || 'http'),
      upstream_port: Number((($('proxy-port') || {}).value || 80)),
      listen_port: Number((($('proxy-listen-port') || {}).value || 8088)),
      engine: (($('proxy-engine') || {}).value || 'builtin')
    };
  }

  async function call(path, body) {
    setText('proxy-result', 'İşlem çalışıyor...');
    try {
      var d = await postJSON(path, body || {});
      setText('proxy-result', JSON.stringify(d, null, 2));
      await window.loadProxyStatus?.();
    } catch (e) {
      setText('proxy-result', 'API erişilemedi: ' + e.message);
    }
  }

  window.proxyPlan = function () { return call('/api/proxy/plan', collect()); };
  window.proxyStart = function () { return call('/api/proxy/start', collect()); };
  window.proxyStop = function () { return call('/api/proxy/stop', {}); };

  function bind() {
    var tab = document.querySelector('[data-tab="proxy"]');
    if (tab) tab.addEventListener('click', function () { window.loadProxyStatus?.(); });
    document.addEventListener('DOMContentLoaded', function () {
      setTimeout(function () { window.loadProxyStatus?.(); }, 600);
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();
