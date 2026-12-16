/* public/js/nessus_import.js — .nessus XML içe aktarma paneli */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }

  async function getJSON(url) {
    var res = await fetch(url, { cache: 'no-store' });
    return res.json();
  }

  async function postJSON(url, body) {
    var res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    });
    return res.json();
  }

  function setText(id, text) {
    var el = $(id);
    if (el) el.textContent = text == null ? '' : String(text);
  }

  window.loadNessusImports = async function () {
    try {
      var d = await getJSON('/api/nessus/imports');
      if (!d || !d.ok) {
        setText('nessus-import-list', 'Liste alınamadı: ' + ((d && d.reason) || 'bilinmeyen hata'));
        return;
      }
      var list = d.imports || [];
      if (!list.length) {
        setText('nessus-import-list', 'Henüz içe aktarılmış dosya yok.');
        return;
      }
      var lines = list.map(function (t) {
        var c = t.counts || {};
        return (t.import_id || '?') + ' | ' + (t.imported_at || '') + ' | ' +
          (t.report_name || t.source_name || '(isimsiz)') + ' | ' +
          (c.hosts || 0) + ' host, ' + (c.total_findings || 0) + ' bulgu | ' +
          'sha256=' + String(t.sha256 || '').slice(0, 16);
      });
      setText('nessus-import-list', lines.join('\n'));
    } catch (e) {
      setText('nessus-import-list', 'Liste hatası: ' + e.message);
    }
  };

  window.importNessusFile = async function () {
    var fileEl = $('nessus-import-file');
    var textEl = $('nessus-import-text');
    var btn = $('nessus-import-btn');
    var file = fileEl && fileEl.files && fileEl.files[0];
    var xml = '';
    var name = '';
    if (file) {
      if (file.size > 8 * 1024 * 1024) {
        setText('nessus-import-result', 'Dosya 8 MB sınırından büyük.');
        return;
      }
      name = file.name || '';
      try {
        xml = await file.text();
      } catch (e) {
        setText('nessus-import-result', 'Dosya okunamadı: ' + e.message);
        return;
      }
    } else {
      xml = (textEl && textEl.value) || '';
    }
    if (!xml.trim()) {
      setText('nessus-import-result', 'Bir .nessus dosyası seçin veya XML içeriğini yapıştırın.');
      return;
    }
    if (btn) { btn.disabled = true; btn.textContent = 'İçe aktarılıyor...'; }
    setText('nessus-import-result', 'Ayrıştırılıyor...');
    try {
      var d = await postJSON('/api/nessus/import', { xml: xml, name: name });
      if (!d || !d.ok) {
        setText('nessus-import-result', 'İçe aktarma reddedildi: ' + ((d && (d.reason || d.error)) || 'bilinmeyen hata') +
          (d && d.detail ? '\n' + JSON.stringify(d.detail) : ''));
      } else {
        var c = d.counts || {};
        var lines = [
          '✓ İçe aktarıldı: ' + (d.import_id || ''),
          'Rapor: ' + (d.report_name || '(isimsiz)') + ' | format=' + (d.format || ''),
          'Host: ' + (c.hosts || 0) + ' | Bulgu: ' + (c.total_findings || 0) +
            ' (critical=' + (c.critical || 0) + ', high=' + (c.high || 0) +
            ', medium=' + (c.medium || 0) + ', low=' + (c.low || 0) + ', info=' + (c.info || 0) + ')',
          'Açık port: ' + (c.open_ports || 0) + ' | sha256=' + (d.sha256 || ''),
          d.truncated ? 'UYARI: Bulgu sınırı aşıldı, dosyanın bir kısmı alındı.' : null,
          '',
          'İlk bulgular:'
        ].filter(function (x) { return x !== null; });
        (d.findings_preview || []).slice(0, 10).forEach(function (f) {
          lines.push(' - [' + (f.severity || 'info') + '] ' + (f.target || '') +
            (f.port ? ':' + f.port : '') + ' — ' + (f.title || ''));
        });
        setText('nessus-import-result', lines.join('\n'));
        if (textEl) textEl.value = '';
        if (fileEl) fileEl.value = '';
        await window.loadNessusImports();
        if (window.loadFindings) window.loadFindings();
      }
    } catch (e) {
      setText('nessus-import-result', 'İçe aktarma hatası: ' + e.message);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '📥 İçe Aktar'; }
    }
  };

  var tab = document.querySelector('.tab[data-tab="nessus"]');
  if (tab) tab.addEventListener('click', function () { window.loadNessusImports(); });
  document.addEventListener('DOMContentLoaded', function () {
    setTimeout(function () { if ($('nessus-import-list')) window.loadNessusImports(); }, 700);
  });
})();
