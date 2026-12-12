/* public/js/discovery_plus.js — Keşif+ : API'de gizli kalmış gerçek motorlar.
 * Hiçbir sonuç uydurulmaz; sunucudan dönen gerçek yanıt gösterilir. */
(function () {
  'use strict';

  function el(id) { return document.getElementById(id); }

  function show(id, data) {
    var out = el(id);
    if (!out) return;
    out.textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
  }

  async function api(path, options) {
    var res = await fetch(path, options || {});
    var text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { status: 'error', error: 'invalid_json', raw: text }; }
  }

  function postJson(body) {
    return {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    };
  }

  window.dpDnsEnum = async function () {
    var domain = ((el('dp-domain') || {}).value || '').trim();
    if (!domain) { show('dp-dns-result', 'Bir domain girin (örn. example.com).'); return; }
    show('dp-dns-result', 'Gerçek DNS kayıtları sorgulanıyor...');
    try {
      var data = await api('/api/dns/enum', postJson({ domain: domain }));
      show('dp-dns-result', data);
    } catch (e) {
      show('dp-dns-result', 'API erişilemedi: ' + e.message);
    }
  };

  window.dpFirewall = async function () {
    var target = ((el('dp-fw-target') || {}).value || '').trim();
    show('dp-fw-result', 'Gerçek TTL ve TCP durumları ölçülüyor...');
    try {
      var data = await api('/api/analyze/firewall', postJson(target ? { target: target } : {}));
      show('dp-fw-result', data);
    } catch (e) {
      show('dp-fw-result', 'API erişilemedi: ' + e.message);
    }
  };

  window.dpTraffic = async function () {
    show('dp-traffic-result', 'Oturum sayaçları okunuyor...');
    try {
      show('dp-traffic-result', await api('/api/traffic/analyze'));
    } catch (e) {
      show('dp-traffic-result', 'API erişilemedi: ' + e.message);
    }
  };

  window.dpUnknown = async function () {
    show('dp-unknown-result', 'Bilinmeyen cihazlar listeleniyor...');
    try {
      var d = await api('/api/devices/unknown');
      show('dp-unknown-result', d);
    } catch (e) {
      show('dp-unknown-result', 'API erişilemedi: ' + e.message);
    }
  };

  window.dpScore = async function () {
    show('dp-score-result', 'Gerçek durum verisinden skor hesaplanıyor...');
    try {
      show('dp-score-result', await api('/api/security/score', postJson({})));
    } catch (e) {
      show('dp-score-result', 'API erişilemedi: ' + e.message);
    }
  };

  window.dpConnection = async function () {
    show('dp-conn-result', 'Yerel bağlantı durumu okunuyor...');
    try {
      show('dp-conn-result', await api('/api/connection/status'));
    } catch (e) {
      show('dp-conn-result', 'API erişilemedi: ' + e.message);
    }
  };

  window.dpCloud = async function () {
    show('dp-cloud-result', 'Yerel bulut/container metadata uçları yoklanıyor...');
    try {
      show('dp-cloud-result', await api('/api/cloud/discover'));
    } catch (e) {
      show('dp-cloud-result', 'API erişilemedi: ' + e.message);
    }
  };
})();
