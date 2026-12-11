/* public/js/discovery.js — yerel servis keşfi (mDNS/SSDP/SNMP/SMB) */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }

  function checks() {
    return Array.from(document.querySelectorAll('input[data-disc]'))
      .filter(function (el) { return el.checked; })
      .map(function (el) { return el.dataset.disc; });
  }

  async function call(url, body) {
    var res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    var data = await res.json().catch(function () { return { status: 'error', error: 'invalid_json' }; });
    return data;
  }

  window.discoveryStatus = async function () {
    var out = $('discovery-result');
    if (!out) return;
    out.textContent = 'Motor durumu okunuyor...';
    try {
      var res = await fetch('/api/discovery/status');
      out.textContent = JSON.stringify(await res.json(), null, 2);
    } catch (e) {
      out.textContent = 'Durum alınamadı: ' + e.message;
    }
  };

  window.discoveryRun = async function () {
    var out = $('discovery-result');
    if (!out) return;
    var target = (($('discovery-target') || {}).value || '').trim();
    var selected = checks();
    if (!selected.length) { out.textContent = 'En az bir kontrol seçin.'; return; }
    if (!target && selected.some(function (c) { return c === 'snmp' || c === 'smb'; })) {
      out.textContent = 'SNMP/SMB için hedef IP gerekli.';
      return;
    }
    var consentEl = $('discovery-consent');
    var community = (($('discovery-community') || {}).value || '').trim();
    var timeout = parseInt((($('discovery-timeout') || {}).value || '3'), 10);
    out.textContent = 'Gerçek protokol sorguları çalışıyor (mDNS/SSDP/SNMP/SMB)...';
    try {
      var data = await call('/api/discovery/services', {
        target: target,
        checks: selected,
        timeout: isNaN(timeout) ? 3 : timeout,
        community: community,
        consent: !!(consentEl && consentEl.checked),
        authorized: !!(consentEl && consentEl.checked)
      });
      out.textContent = JSON.stringify(data, null, 2);
    } catch (e) {
      out.textContent = 'API erişilemedi: ' + e.message;
    }
  };
})();
