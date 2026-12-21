/* public/js/attack.js - Saldırı Tabanı (AttackBase) paneli.
 * Yetkili hedefe karşı zararsız, geri döndürülebilir doğrulama adımları çalıştırır.
 * Gerçek exploit, brute-force, phishing, kalıcılık veya veri sızdırma YAPMAZ.
 * Her çalıştırma consent + authorized + AuthzScope kapısından geçer ve audit log'a yazılır. */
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
    setText('attack-result', typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2));
  }

  function selectedAction() {
    var id = (($('attack-action') || {}).value || '');
    if (!state.status || !Array.isArray(state.status.actions)) return null;
    return state.status.actions.filter(function (a) { return a.id === id; })[0] || null;
  }

  function renderActionInfo() {
    var a = selectedAction();
    state.action = a;
    var box = $('attack-action-info');
    if (!box) return;
    if (!a) {
      box.innerHTML = '<span class="dim">Bir doğrulama adımı seçin.</span>';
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
    var sel = $('attack-action');
    if (sel && d && Array.isArray(d.actions)) {
      var current = sel.value;
      sel.innerHTML = d.actions.map(function (a) {
        return '<option value="' + esc(a.id) + '">' + esc(a.name) + '</option>';
      }).join('');
      if (current) sel.value = current;
    }
    var target = $('attack-target');
    if (target && !target.value && d && d.default_target) target.value = d.default_target;
    var auth = $('attack-authorized-targets');
    if (auth) {
      var list = d && Array.isArray(d.authorized_targets) ? d.authorized_targets : [];
      auth.textContent = list.length ? ('Yetkili hedefler (AuthzScope): ' + list.join(', ')) : 'Yetkili hedef tanımlı değil; çalıştırma reddedilir.';
    }
    var sum = $('attack-summary');
    if (sum) {
      sum.textContent = 'Doğrulama adımı: ' + ((d && d.action_count) || 0) +
        ' · Mod: ' + (d && d.simulated === false ? 'GERÇEK / ZARARSIZ DOĞRULAMA' : 'bilinmiyor') +
        ' · Onay zorunlu: ' + (d && d.consent_required ? 'evet' : 'hayır') +
        ' · Kapsam: AuthzScope ' + ((d && d.scope_action) || 'vuln');
    }
    renderActionInfo();
  }

  function buildParams() {
    var action = (state.action && state.action.id) || '';
    var params = {};
    var timeout = (($('attack-timeout') || {}).value || '').trim();
    if (timeout) params.timeout = timeout;
    if (action === 'admin_surface_probe') {
      var ports = (($('attack-ports') || {}).value || '').trim();
      if (ports) params.ports = ports;
      return params;
    }
    if (action === 'tls_configuration_audit') {
      var tlsPort = (($('attack-port') || {}).value || '').trim();
      if (tlsPort) params.port = tlsPort;
      return params;
    }
    if (action === 'http_methods_audit' || action === 'security_header_audit' ||
        action === 'auth_boundary_probe' || action === 'xss_reflection_check') {
      params.scheme = (($('attack-scheme') || {}).value || 'http');
      var port = (($('attack-port') || {}).value || '').trim();
      if (port) params.port = port;
      var path = (($('attack-path') || {}).value || '').trim();
      if (path) params.path = path;
      if (action === 'xss_reflection_check') {
        var qp = (($('attack-query-params') || {}).value || '').trim();
        if (qp) params.query_params = qp;
      }
    }
    return params;
  }

  window.loadAttackStatus = async function (force) {
    try {
      var d = await getJSON('/api/attack/status' + (force ? '?refresh=1' : ''));
      renderStatus(d);
      setResult(d);
    } catch (e) {
      setText('attack-summary', 'Durum hatası: ' + e.message);
    }
  };

  window.loadAttackResults = async function () {
    try {
      var d = await getJSON('/api/attack/results');
      setText('attack-results', JSON.stringify(d, null, 2));
    } catch (e) {
      setText('attack-results', 'Kayıtlar yüklenemedi: ' + e.message);
    }
  };

  window.runAttack = async function () {
    var consent = !!($('attack-consent') && $('attack-consent').checked);
    var authorized = !!($('attack-authorized') && $('attack-authorized').checked);
    if (!consent || !authorized) {
      setResult('Onay gerekli: hem doğrulama onayı hem yetki onayı kutularını işaretleyin (consent=true ve authorized=true).');
      return;
    }
    var action = (($('attack-action') || {}).value || '').trim();
    if (!action) { setResult('Doğrulama adımı seçin.'); return; }
    var body = {
      action: action,
      target: (($('attack-target') || {}).value || '').trim(),
      params: buildParams(),
      consent: consent,
      authorized: authorized
    };
    setResult('Zararsız doğrulama çalıştırılıyor; gerçek yanıt bekleniyor...');
    try {
      var d = await postJSON('/api/attack/run', body);
      setResult(d);
      window.loadAttackResults();
    } catch (e) {
      setResult('API erişilemedi: ' + e.message);
    }
  };

  function bind() {
    var sel = $('attack-action');
    if (sel) sel.addEventListener('change', renderActionInfo);
    var tab = document.querySelector('[data-tab="attack"]');
    if (tab) {
      tab.addEventListener('click', function () {
        window.loadAttackStatus?.();
        window.loadAttackResults?.();
      });
    }
  }

  function initialLoad() {
    setTimeout(function () { window.loadAttackStatus?.(); window.loadAttackResults?.(); }, 500);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { bind(); initialLoad(); });
  } else {
    bind();
    initialLoad();
  }
})();
