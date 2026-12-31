/* public/js/file_analysis.js — yerel dosya analizi (hash/entropy/PE/ELF/PDF/YARA) */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }

  function paths() {
    var el = $('file-paths');
    if (!el) return [];
    return String(el.value || '')
      .split(/\r?\n/)
      .map(function (s) { return s.trim(); })
      .filter(function (s) { return s.length > 0; });
  }

  window.fileStatus = async function () {
    var out = $('file-result');
    if (!out) return;
    out.textContent = 'Motor durumu okunuyor...';
    try {
      var res = await fetch('/api/file/status');
      out.textContent = JSON.stringify(await res.json(), null, 2);
    } catch (e) {
      out.textContent = 'Durum alınamadı: ' + e.message;
    }
  };

  window.fileAnalyze = async function () {
    var out = $('file-result');
    var btn = $('file-btn');
    if (!out) return;
    var list = paths();
    if (!list.length) {
      out.textContent = 'En az bir dosya yolu girin.';
      return;
    }
    var rulesEl = $('file-yara-rules');
    var stringsEl = $('file-strings');
    var reputationEl = $('file-reputation');
    var onlineEl = $('file-online');
    out.textContent = 'Dosyalar okunuyor ve hash/entropy/biçim analizi yapılıyor...';
    if (btn) btn.disabled = true;
    try {
      var res = await fetch('/api/file/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          paths: list,
          yara_rules: (rulesEl && rulesEl.value ? rulesEl.value.trim() : ''),
          include_strings: !!(stringsEl && stringsEl.checked),
          query_reputation: !!(reputationEl && reputationEl.checked),
          online: !!(onlineEl && onlineEl.checked)
        })
      });
      var data = await res.json().catch(function () { return { status: 'error', error: 'invalid_json', simulated: false }; });
      out.textContent = JSON.stringify(data, null, 2);
    } catch (e) {
      out.textContent = 'API erişilemedi: ' + e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  };
})();
