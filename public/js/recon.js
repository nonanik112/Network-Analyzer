/* public/js/recon.js - Bilgi Toplama Tabanı (ReconBase) paneli.
 * Yetkili hedefe karşı gerçek, sınırlı ve salt-okunur keşif adımları çalıştırır.
 * Sahte sonuç üretmez; her çalıştırma consent + authorized + AuthzScope kapısından
 * geçer ve audit log'a yazılır. */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function setText(id, text) {
    var el = $(id);
    if (el) el.textContent = text == null ? '' : String(text);
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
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

  var state = { status: null, action: null };

  function setResult(obj) {
    setText('recon-result', typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2));
  }

  function selectedAction() {
    var id = (($('recon-action') || {}).value || '');
    if (!state.status || !Array.isArray(state.status.actions)) return null;
    return state.status.actions.filter(function (a) { return a.id === id; })[0] || null;
  }

  function renderActionInfo() {
    var a = selectedAction();
    state.action = a;
    var box = $('recon-action-info');
    if (!box) return;
    if (!a) {
      box.innerHTML = '<span class="dim">Bir keşif adımı seçin.</span>';
      return;
    }
    var params = a.params && typeof a.params === 'object' ? a.params : {};
    var paramText = Object.keys(params).map(function (k) {
      return '<li><b>' + esc(k) + ':</b> ' + esc(params[k]) + '</li>';
    }).join('');
    box.innerHTML = '<div><b>' + esc(a.name) + '</b> <span class="dim">[' + esc(a.category) + ']</span></div>' +
      '<div style="margin-top:4px">' + esc(a.description) + '</div>' +
      '<div class="dim" style="margin-top:4px">MITRE ATT&CK: ' + esc((a.mitre || []).join(', ')) +
      ' · Kapsam eylemi: ' + esc(a.required_action) + '</div>' +
      (paramText ? '<ul style="margin:6px 0 0 18px;padding:0">' + paramText + '</ul>' : '') +
      '<div class="infobox" style="margin-top:6px">' + esc(a.safe_note) + '</div>' +
      (a.false_positive_note ? '<div class="infobox" style="margin-top:6px"><b>Yanlış pozitif notu:</b> ' + esc(a.false_positive_note) + '</div>' : '');
  }

  function renderStatus(d) {
    state.status = d;
    var sel = $('recon-action');
    if (sel && d && Array.isArray(d.actions)) {
      var current = sel.value;
      sel.innerHTML = d.actions.map(function (a) {
        return '<option value="' + esc(a.id) + '">' + esc(a.name) + '</option>';
      }).join('');
      if (current) sel.value = current;
    }
    var target = $('recon-target');
    if (target && !target.value && d && d.default_target) target.value = d.default_target;
    var auth = $('recon-authorized-targets');
    if (auth) {
      var list = d && Array.isArray(d.authorized_targets) ? d.authorized_targets : [];
      auth.textContent = list.length ? ('Yetkili hedefler (AuthzScope): ' + list.join(', ')) : 'Yetkili hedef tanımlı değil; çalıştırma reddedilir.';
    }
    var sum = $('recon-summary');
    if (sum) {
      sum.textContent = 'Keşif adımı: ' + ((d && d.action_count) || 0) +
        ' · Mod: ' + (d && d.simulated === false ? 'GERÇEK / SALT OKUNUR' : 'bilinmiyor') +
        ' · Onay zorunlu: ' + (d && d.consent_required ? 'evet' : 'hayır') +
        ' · Kapsam: AuthzScope ' + ((d && d.scope_action) || 'scan');
    }
    renderActionInfo();
  }

  function buildParams() {
    var action = (state.action && state.action.id) || '';
    var params = {};
    var timeout = (($('recon-timeout') || {}).value || '').trim();
    if (timeout) params.timeout = timeout;
    if (action === 'port_discovery' || action === 'service_banner') {
      var ports = (($('recon-ports') || {}).value || '').trim();
      if (ports) params.ports = ports;
    } else if (action === 'http_fingerprint' || action === 'tls_fingerprint') {
      if (action === 'http_fingerprint') params.scheme = (($('recon-scheme') || {}).value || 'http');
      var port = (($('recon-port') || {}).value || '').trim();
      if (port) params.port = port;
      var path = (($('recon-path') || {}).value || '').trim();
      if (path) params.path = path;
    } else if (action === 'email_hygiene') {
      var selectors = (($('recon-dkim-selectors') || {}).value || '').trim();
      if (selectors) params.selectors = selectors;
    }
    return params;
  }

  window.loadReconStatus = async function (force) {
    try {
      var d = await getJSON('/api/recon/status' + (force ? '?refresh=1' : ''));
      renderStatus(d);
      setResult(d);
    } catch (e) {
      setText('recon-summary', 'Durum hatası: ' + e.message);
    }
  };

  window.loadReconResults = async function () {
    try {
      var d = await getJSON('/api/recon/results');
      setText('recon-results', JSON.stringify(d, null, 2));
    } catch (e) {
      setText('recon-results', 'Kayıtlar yüklenemedi: ' + e.message);
    }
  };

  window.runRecon = async function () {
    var consent = !!($('recon-consent') && $('recon-consent').checked);
    var authorized = !!($('recon-authorized') && $('recon-authorized').checked);
    if (!consent || !authorized) {
      setResult('Onay gerekli: hem keşif onayı hem yetki onayı kutularını işaretleyin (consent=true ve authorized=true).');
      return;
    }
    var action = (($('recon-action') || {}).value || '').trim();
    if (!action) { setResult('Keşif adımı seçin.'); return; }
    var body = {
      action: action,
      target: (($('recon-target') || {}).value || '').trim(),
      params: buildParams(),
      consent: consent,
      authorized: authorized
    };
    setResult('Keşif adımı çalıştırılıyor; gerçek ağ yanıtı bekleniyor...');
    try {
      var d = await postJSON('/api/recon/run', body);
      setResult(d);
      window.loadReconResults();
    } catch (e) {
      setResult('API erişilemedi: ' + e.message);
    }
  };

  function bind() {
    var sel = $('recon-action');
    if (sel) sel.addEventListener('change', renderActionInfo);
    var tab = document.querySelector('[data-tab="recon"]');
    if (tab) {
      tab.addEventListener('click', function () {
        window.loadReconStatus?.();
        window.loadReconResults?.();
      });
    }
  }

  function initialLoad() {
    setTimeout(function () { window.loadReconStatus?.(); window.loadReconResults?.(); }, 500);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { bind(); initialLoad(); });
  } else {
    bind();
    initialLoad();
  }
})();
