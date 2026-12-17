/* public/js/mfa.js - 2FA/MFA defansif denetim paneli.
 * Secret ve doğrulama kodu asla ekrana/log'a/rapora yazılmaz; yalnızca
 * sunucudan dönen türetilmiş ölçümler gösterilir. */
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

  // Sunucu zaten secret/kod döndürmez; yine de savunma amaçlı redakte et.
  function redact(value) {
    if (Array.isArray(value)) return value.map(redact);
    if (value && typeof value === 'object') {
      var out = {};
      Object.keys(value).forEach(function (k) {
        if (/secret|otpauth|uri$|^code$|token/i.test(k)) {
          out[k] = '[redacted]';
        } else {
          out[k] = redact(value[k]);
        }
      });
      return out;
    }
    return value;
  }

  window.loadMfaStatus = async function (force) {
    setText('mfa-status', 'Kontrol ediliyor...');
    try {
      var d = await getJSON('/api/mfa/status' + (force ? '?refresh=1' : ''));
      setText('mfa-status', JSON.stringify(d, null, 2));
      if (d && d.status === 'ok' && d.self_test) {
        var hint = 'öz-test: ' + d.self_test.passed + ' geçti / ' + d.self_test.failed + ' başarısız';
        var pre = $('mfa-status');
        if (pre) pre.textContent = hint + '\n\n' + JSON.stringify(d, null, 2);
      }
    } catch (e) {
      setText('mfa-status', 'Durum hatası: ' + e.message);
    }
  };

  window.loadMfaPlaybook = async function () {
    var box = $('mfa-playbook');
    if (!box) return;
    box.textContent = 'Yükleniyor...';
    try {
      var d = await getJSON('/api/mfa/playbook');
      if (!d || d.status !== 'ok' || !Array.isArray(d.items)) {
        box.textContent = JSON.stringify(d, null, 2);
        return;
      }
      box.innerHTML = d.items.map(function (it) {
        return '<div style="margin-bottom:9px"><b>' + esc(it.title) + '</b>' +
          '<div style="color:var(--td);margin-top:2px">' + esc(it.detail) + '</div></div>';
      }).join('');
    } catch (e) {
      box.textContent = 'Oynatma kitabı yüklenemedi: ' + e.message;
    }
  };

  window.runMfaAudit = async function () {
    var consent = !!($('mfa-consent') && $('mfa-consent').checked);
    var authorized = !!($('mfa-authorized') && $('mfa-authorized').checked);
    if (!consent || !authorized) {
      setText('mfa-result', 'Onay gerekli: hem "kendi hesabım" hem "yetkim var" kutularını işaretleyin (consent=true ve authorized=true).');
      return;
    }
    var body = {
      consent: consent,
      authorized: authorized,
      otpauth_uri: (($('mfa-uri') || {}).value || '').trim(),
      secret: (($('mfa-secret') || {}).value || '').trim(),
      code: (($('mfa-code') || {}).value || '').trim(),
      algorithm: (($('mfa-algorithm') || {}).value || 'SHA1'),
      digits: Number((($('mfa-digits') || {}).value || 6)),
      period: Number((($('mfa-period') || {}).value || 30)),
      issuer: (($('mfa-issuer') || {}).value || '').trim(),
      account: (($('mfa-account') || {}).value || '').trim()
    };
    // Secret ve kod alanlarını gönderdikten hemen sonra temizle.
    if ($('mfa-secret')) $('mfa-secret').value = '';
    if ($('mfa-code')) $('mfa-code').value = '';
    if ($('mfa-uri')) $('mfa-uri').value = '';
    setText('mfa-result', 'Yerel defansif denetim çalışıyor...');
    try {
      var d = await postJSON('/api/mfa/audit', body);
      setText('mfa-result', JSON.stringify(redact(d), null, 2));
    } catch (e) {
      setText('mfa-result', 'API erişilemedi: ' + e.message);
    }
  };

  function bind() {
    var tab = document.querySelector('[data-tab="mfa"]');
    if (tab) {
      tab.addEventListener('click', function () {
        window.loadMfaStatus?.();
        window.loadMfaPlaybook?.();
      });
    }
    document.addEventListener('DOMContentLoaded', function () {
      setTimeout(function () { window.loadMfaStatus?.(); window.loadMfaPlaybook?.(); }, 500);
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();
