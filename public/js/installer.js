/* public/js/installer.js — Kurulum sekmesi
 * /api/tools/catalog ile her aracın gerçek durumunu ve mevcut işletim
 * sistemine uygun kurulum komutunu gösterir. "Kur" -> /api/tools/install
 * gerçek kurulumu çalıştırır; mümkün değilse doğru komutu günlüğe yazar.
 */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
  }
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

  function renderOS(d) {
    var el = $('installer-os');
    if (!el) return;
    var os = d.os || {};
    var lines = [];
    lines.push('İşletim Sistemi : ' + (os.label || '-') + '   |   Yönetici yetkisi: ' + (os.elevated ? 'evet' : 'hayır'));
    lines.push('Paket yöneticileri: ' + ((os.package_managers || []).join(', ') || 'yok'));
    if (os.wsl) {
      var wslTxt = os.wsl.usable
        ? 'çalışıyor (' + ((os.wsl.distros || []).join(', ') || 'dağıtım') + ')'
        : (os.wsl.available ? 'kurulu ama çalışmıyor — ' + (os.wsl.message || '') : 'yok');
      lines.push('WSL             : ' + wslTxt);
    }
    var t = d.totals || {};
    lines.push('Kurulu araç     : ' + (t.installed || 0) + '/' + (t.total || 0));
    el.textContent = lines.join('\n');
  }

  function render(d) {
    var container = $('installer-list');
    if (!container) return;
    var groups = d.groups || {};
    var html = '';
    Object.keys(groups).forEach(function (g) {
      html += '<div class="p" style="margin-bottom:12px">';
      html += '<div class="pt"><span class="ico">📦</span> ' + esc(g) + '</div>';
      html += '<div class="pb" style="padding:0">';
      groups[g].forEach(function (t) {
        html += '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-start;padding:9px 12px;border-bottom:1px solid rgba(255,255,255,.04)">';
        html += '<div style="min-width:190px;flex:0 0 auto"><div style="font-family:var(--mono);font-size:11px;color:var(--t)">' + esc(t.label) + '</div><div style="font-family:var(--mono);font-size:9px;color:var(--td)">' + esc(t.tool) + '</div></div>';
        html += '<div style="flex:1 1 280px;min-width:220px">';
        if (t.installed) {
          html += '<div style="color:var(--g);font-family:var(--mono);font-size:10px;word-break:break-all">✓ Kurulu — ' + esc(t.executable || '') + '</div>';
        } else {
          html += '<div style="color:var(--r);font-family:var(--mono);font-size:10px;margin-bottom:3px">✗ Eksik</div>';
          if (t.command) {
            html += '<code style="display:block;white-space:pre-wrap;word-break:break-all;font-family:var(--mono);font-size:9.5px;color:var(--w);background:var(--bg);border:1px solid var(--b);border-radius:5px;padding:4px 6px">' + esc(t.command) + '</code>';
          }
          (t.messages || []).forEach(function (m) {
            html += '<div style="font-family:var(--mono);font-size:9px;color:var(--td);margin-top:3px">ℹ ' + esc(m) + '</div>';
          });
          if (t.note) {
            html += '<div style="font-family:var(--mono);font-size:9px;color:var(--td);margin-top:2px">Not: ' + esc(t.note) + '</div>';
          }
          if ((t.alternatives || []).length) {
            html += '<details style="margin-top:3px"><summary style="cursor:pointer;font-family:var(--mono);font-size:9px;color:var(--td)">Alternatif komutlar</summary>';
            (t.alternatives || []).forEach(function (a) {
              html += '<code style="display:block;white-space:pre-wrap;word-break:break-all;font-family:var(--mono);font-size:9px;color:var(--td);margin-top:2px">' + esc(a) + '</code>';
            });
            html += '</details>';
          }
        }
        html += '</div>';
        if (!t.installed) {
          html += '<div style="flex:0 0 auto"><button class="btn ' + (t.runnable ? 'bg' : 'bd') + ' installer-btn" data-tool="' + esc(t.tool) + '" style="font-size:10px;padding:5px 12px">▶ Kur</button></div>';
        }
        html += '</div>';
      });
      html += '</div></div>';
    });
    container.innerHTML = html || '<div class="p"><div class="pb" style="font-family:var(--mono);font-size:11px;color:var(--td)">Katalog boş.</div></div>';
    container.querySelectorAll('.installer-btn').forEach(function (btn) {
      btn.addEventListener('click', function () { startInstall(btn.dataset.tool, btn); });
    });
  }

  window.loadInstallerCatalog = async function () {
    var el = $('installer-os');
    try {
      var d = await getJSON('/api/tools/catalog');
      if (!d || d.status !== 'ok') {
        if (el) el.textContent = 'Katalog alınamadı: ' + ((d && d.message) || 'bilinmeyen hata');
        return;
      }
      renderOS(d);
      render(d);
    } catch (e) {
      if (el) el.textContent = 'Katalog hatası: ' + e.message;
    }
  };

  function setOutput(text) {
    var out = $('installer-output');
    if (out) { out.textContent = text || ''; out.scrollTop = out.scrollHeight; }
  }

  function pollTask(taskId, tool) {
    var url = '/api/tools/install/' + encodeURIComponent(taskId);
    (async function loop() {
      try {
        var t = await getJSON(url);
        if (t && t.output) setOutput(t.output + (t.status === 'running' ? '\n… çalışıyor' : ''));
        if (!t || t.status === 'running') {
          setTimeout(loop, 800);
          return;
        }
        var finalLines = [];
        if (t.status === 'completed') finalLines.push('✓ ' + tool + ' kuruldu ve doğrulandı: ' + (t.executable || ''));
        else if (t.status === 'manual') finalLines.push('ℹ ' + tool + ' otomatik kurulamaz (ortam uygun değil). Yukarıdaki doğru komutu terminalinizde çalıştırın.');
        else if (t.status === 'already_installed') finalLines.push('✓ ' + tool + ' zaten kurulu: ' + (t.executable || ''));
        else finalLines.push('✗ ' + tool + ' kurulumu doğrulanamadı: ' + (t.message || t.status || 'hata'));
        (t.alternatives || []).forEach(function (a) { finalLines.push('Alternatif: ' + a); });
        setOutput((t.output || '') + '\n' + finalLines.join('\n'));
        await window.loadInstallerCatalog();
      } catch (e) {
        setOutput('Kurulum durumu alınamadı: ' + e.message);
        await window.loadInstallerCatalog();
      }
    })();
  }

  async function startInstall(tool, btn) {
    setOutput('Kurulum başlatılıyor: ' + tool + ' ...\n');
    if (btn) { btn.disabled = true; btn.textContent = 'Kuruluyor...'; }
    try {
      var r = await postJSON('/api/tools/install', { tool: tool });
      if (!r) { setOutput('Sunucudan yanıt yok.'); await window.loadInstallerCatalog(); return; }
      if (r.status === 'already_installed') {
        setOutput('✓ ' + tool + ' zaten kurulu: ' + (r.executable || ''));
        await window.loadInstallerCatalog();
        return;
      }
      if (r.status === 'error') {
        setOutput('✗ ' + tool + ': ' + (r.message || r.reason || 'hata'));
        await window.loadInstallerCatalog();
        return;
      }
      if (r.task_id) pollTask(r.task_id, tool);
      else await window.loadInstallerCatalog();
    } catch (e) {
      setOutput('Kurulum başlatılamadı: ' + e.message);
      await window.loadInstallerCatalog();
    }
  }

  function init() {
    var tab = document.querySelector('.tab[data-tab="kurulum"]');
    if (tab) tab.addEventListener('click', function () { setTimeout(window.loadInstallerCatalog, 50); });
    if (document.body && document.body.dataset) { /* no-op */ }
    setTimeout(function () {
      if (document.getElementById('installer-list')) window.loadInstallerCatalog();
    }, 400);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
