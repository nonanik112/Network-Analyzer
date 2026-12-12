/* public/js/pcap.js — çevrimdışı PCAP/PCAPNG analizi (salt okunur) */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }

  function summarize(data) {
    if (!data || data.status !== 'completed') return data;
    var f = data.file || {};
    var s = data.stats || {};
    return {
      status: data.status,
      simulated: data.simulated,
      file: f,
      packets: data.packets,
      stats: s,
      protocols: data.protocols,
      tcp_flags: data.tcp_flags,
      top_ports: (data.ports || []).slice(0, 15),
      flows: (data.flows || []).slice(0, 20),
      dns_queries: (data.dns_queries || []).slice(0, 20),
      http_requests: (data.http_requests || []).slice(0, 20),
      observations: data.observations,
      summary: data.summary
    };
  }

  window.pcapStatus = async function () {
    var out = $('pcap-result');
    if (!out) return;
    out.textContent = 'Motor durumu okunuyor...';
    try {
      var res = await fetch('/api/pcap/status');
      out.textContent = JSON.stringify(await res.json(), null, 2);
    } catch (e) {
      out.textContent = 'Durum alınamadı: ' + e.message;
    }
  };

  window.pcapAnalyze = async function () {
    var out = $('pcap-result');
    var btn = $('pcap-btn');
    if (!out) return;
    var path = (($('pcap-path') || {}).value || '').trim();
    if (!path) { out.textContent = 'Bir .pcap/.pcapng dosya yolu girin.'; return; }
    var maxEl = $('pcap-max');
    var max = parseInt((maxEl && maxEl.value) || '200000', 10);
    var stringsEl = $('pcap-strings');
    out.textContent = 'Dosya okunuyor ve paketler ayrıştırılıyor...';
    if (btn) btn.disabled = true;
    try {
      var res = await fetch('/api/pcap/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          path: path,
          max_packets: isNaN(max) ? 200000 : max,
          include_payload_strings: !!(stringsEl && stringsEl.checked)
        })
      });
      var data = await res.json().catch(function () { return { status: 'error', error: 'invalid_json', simulated: false }; });
      out.textContent = JSON.stringify(summarize(data), null, 2);
    } catch (e) {
      out.textContent = 'API erişilemedi: ' + e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  };
})();
