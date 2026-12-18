/* public/js/installer.js — Kurulum sekmesi
 * /api/tools/catalog ile her aracın gerçek durumunu ve mevcut işletim
 * sistemine uygun kurulum komutunu gösterir. Arama, "sadece eksik/kurulu"
 * filtreleri, komut kopyalama ve "Kur" -> /api/tools/install akışını yönetir.
 */
(function () {
  'use strict';

  var state = {
    data: null,
    query: '',
    onlyMissing: false,
    onlyInstalled: false
  };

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

  function matches(t, q) {
    if (!q) return true;
    var hay = [
      t.tool, t.label, t.manager, t.command, t.executable, t.note,
      (t.alternatives || []).join(' '), (t.messages || []).join(' ')
    ].join(' ').toLowerCase();
    return q.split(/\s+/).every(function (word) { return hay.indexOf(word) !== -1; });
  }

  function passesFilters(t) {
    if (state.onlyMissing && t.installed) return false;
    if (state.onlyInstalled && !t.installed) return false;
    return matches(t, state.query);
  }

  function badge(text, color) {
    return '<span style="display:inline-block;font-family:var(--mono);font-size:8.5px;letter-spacing:.4px;' +
      'padding:1px 6px;border-radius:4px;border:1px solid ' + color + ';color:' + color + ';margin-right:4px">' +
      esc(text) + '</span>';
  }

  function copyButton(text) {
    return '<button type="button" class="btn bd installer-copy" data-copy="' + esc(text) + '" ' +
      'style="font-size:9px;padding:4px 8px;white-space:nowrap;flex:0 0 auto">📋 Kopyala</button>';
  }

  function render() {
    var container = $('installer-list');
    if (!container) return;
    var d = state.data;
    if (!d) return;
    var groups = d.groups || {};
    var query = state.query.trim().toLowerCase();
    var totalAll = (d.totals && d.totals.total) || 0;
    var installedAll = (d.totals && d.totals.installed) || 0;
    var shown = 0;
    var html = '';

    Object.keys(groups).forEach(function (g) {
      var items = (groups[g] || []).filter(function (t) {
        return passesFilters(t) && matches(t, query);
      });
      if (!items.length) return;
      shown += items.length;
      html += '<div class="p" style="margin-bottom:12px">';
      html += '<div class="pt"><span class="ico">📦</span> ' + esc(g) +
        ' <span style="margin-left:6px;font-family:var(--mono);font-size:9px;color:var(--td)">(' + items.length + ')</span></div>';
      html += '<div class="pb" style="padding:0">';
      items.forEach(function (t) {
        html += '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-start;padding:9px 12px;border-bottom:1px solid rgba(255,255,255,.04)">';
        html += '<div style="min-width:190px;flex:0 0 auto"><div style="font-family:var(--mono);font-size:11px;color:var(--t)">' + esc(t.label) + '</div>';
        html += '<div style="font-family:var(--mono);font-size:9px;color:var(--td)">' + esc(t.tool) + '</div>';
        html += '<div style="margin-top:4px">';
        if (t.installed) html += badge('KURULU', 'var(--g)');
        if (!t.installed && t.manager) html += badge(String(t.manager).toUpperCase(), 'var(--w)');
        if (!t.installed && t.requires_admin) html += badge('YÖNETİCİ', 'var(--r)');
        if (!t.installed && t.runnable) html += badge('TEK TIK', 'var(--c)');
        html += '</div></div>';

        html += '<div style="flex:1 1 280px;min-width:220px">';
        if (t.installed) {
          html += '<div style="color:var(--g);font-family:var(--mono);font-size:10px;word-break:break-all">✓ Kurulu — ' + esc(t.executable || '') + '</div>';
        } else {
          html += '<div style="color:var(--r);font-family:var(--mono);font-size:10px;margin-bottom:3px">✗ Eksik</div>';
          if (t.command) {
            html += '<div style="display:flex;gap:6px;align-items:flex-start;margin-top:4px">';
            html += '<code style="flex:1;display:block;white-space:pre-wrap;word-break:break-all;font-family:var(--mono);font-size:9.5px;color:var(--w);background:var(--bg);border:1px solid var(--b);border-radius:5px;padding:4px 6px">' + esc(t.command) + '</code>';
            html += copyButton(t.command);
            html += '</div>';
          }
          (t.messages || []).forEach(function (m) {
            html += '<div style="font-family:var(--mono);font-size:9px;color:var(--td);margin-top:3px">ℹ ' + esc(m) + '</div>';
          });
          if (t.note) {
            html += '<div style="font-family:var(--mono);font-size:9px;color:var(--td);margin-top:2px">Not: ' + esc(t.note) + '</div>';
          }
          if ((t.alternatives || []).length) {
            html += '<details style="margin-top:3px"><summary style="cursor:pointer;font-family:var(--mono);font-size:9px;color:var(--td)">Alternatif komutlar (' + t.alternatives.length + ')</summary>';
            (t.alternatives || []).forEach(function (a) {
              html += '<div style="display:flex;gap:6px;align-items:flex-start;margin-top:3px">';
              html += '<code style="flex:1;display:block;white-space:pre-wrap;word-break:break-all;font-family:var(--mono);font-size:9px;color:var(--td)">' + esc(a) + '</code>';
              html += copyButton(a);
              html += '</div>';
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

    if (!shown) {
      html = '<div class="p"><div class="pb" style="font-family:var(--mono);font-size:11px;color:var(--td)">' +
        (query || state.onlyMissing || state.onlyInstalled
          ? 'Filtreye uyan araç bulunamadı. Arama terimini temizleyin veya filtreleri kaldırın.'
          : 'Katalog boş.') + '</div></div>';
    }
    container.innerHTML = html;

    var summary = $('installer-summary');
    if (summary) summary.textContent = shown + '/' + totalAll + ' araç gösteriliyor · Kurulu ' + installedAll + '/' + totalAll;

    container.querySelectorAll('.installer-btn').forEach(function (btn) {
      btn.addEventListener('click', function () { startInstall(btn.dataset.tool, btn); });
    });
  }

  var preflightLoaded = false;

  function preflightSymbol(status) {
    if (status === 'ok') return '✓';
    if (status === 'missing') return '✗';
    if (status === 'warn') return '!';
    return 'ℹ';
  }

  function preflightColor(status) {
    if (status === 'ok') return 'var(--g)';
    if (status === 'missing') return 'var(--r)';
    if (status === 'warn') return 'var(--w)';
    return 'var(--c)';
  }

  function renderPreflight(d) {
    var box = $('preflight-list');
    var summary = $('preflight-summary');
    if (!box) return;
    if (!d || d.status !== 'ok') {
      box.innerHTML = '<div style="color:var(--r);font-family:var(--mono);font-size:10px">Hazırlık kontrolü alınamadı: ' +
        esc((d && (d.message || d.reason)) || 'bilinmeyen hata') + '</div>';
      if (summary) summary.textContent = 'hata';
      return;
    }
    var checks = d.checks || [];
    var counts = { ok: 0, warn: 0, missing: 0, info: 0 };
    checks.forEach(function (c) { if (counts[c.status] != null) counts[c.status]++; });
    if (summary) {
      summary.textContent = (d.ready ? '✓ Hazır' : '✗ Eksik var') + ' · ' +
        counts.ok + ' tamam · ' + counts.warn + ' uyarı · ' + counts.missing + ' eksik';
      summary.style.color = d.ready ? 'var(--g)' : 'var(--r)';
    }
    var html = '';
    var plat = d.platform || {};
    html += '<div style="color:var(--td);margin-bottom:1px">' + esc(plat.label || '') +
      ' · Ruby ' + esc(plat.ruby_version || '') +
      ' · Paket yöneticileri: ' + esc((plat.package_managers || []).join(', ') || 'yok') + '</div>';
    var warnings = d.warnings || [];
    if (warnings.length) {
      html += '<div style="margin:6px 0;padding:6px 8px;border:1px solid rgba(255,180,0,.35);border-radius:5px;background:rgba(255,180,0,.06)">';
      html += '<div style="color:var(--w);margin-bottom:3px">⚠ ' + esc((plat.os || '').toUpperCase()) + ' uyarıları (' + warnings.length + ')</div>';
      warnings.forEach(function (w) {
        html += '<div style="color:var(--td);margin-top:2px">• ' + esc((w.label || w.id || '') + ': ' + (w.detail || '')) + '</div>';
        if (w.fix) {
          html += '<div style="color:var(--w);margin-top:1px">→ ' + esc(w.fix) + '</div>';
        }
      });
      html += '</div>';
    }
    checks.forEach(function (c) {
      var color = preflightColor(c.status);
      html += '<div style="display:flex;gap:8px;align-items:flex-start;padding:5px 0;border-bottom:1px solid rgba(255,255,255,.04)">';
      html += '<span style="flex:0 0 auto;color:' + color + ';width:12px;text-align:center">' + preflightSymbol(c.status) + '</span>';
      html += '<div style="flex:1;min-width:0">';
      html += '<div style="color:var(--t)">' + esc(c.label || c.id || '') + '</div>';
      html += '<div style="color:var(--td);white-space:pre-wrap;word-break:break-word">' + esc(c.detail || '') + '</div>';
      if (c.fix) {
        html += '<div style="display:flex;gap:6px;align-items:flex-start;margin-top:4px">';
        html += '<code style="flex:1;display:block;white-space:pre-wrap;word-break:break-all;font-family:var(--mono);font-size:9.5px;color:var(--w);background:var(--bg);border:1px solid var(--b);border-radius:5px;padding:4px 6px">' + esc(c.fix) + '</code>';
        html += copyButton(c.fix);
        html += '</div>';
      }
      html += '</div></div>';
    });
    box.innerHTML = html;
    box.querySelectorAll('.installer-copy').forEach(function (btn) {
      btn.addEventListener('click', function () { copyText(btn.dataset.copy || '', btn); });
    });
  }

  window.loadSystemPreflight = async function () {
    var box = $('preflight-list');
    if (box) box.textContent = 'Sistem hazırlığı kontrol ediliyor...';
    try {
      var d = await getJSON('/api/system/preflight');
      preflightLoaded = true;
      renderPreflight(d);
    } catch (e) {
      if (box) box.textContent = 'Hazırlık kontrolü hatası: ' + e.message;
    }
  };

  window.loadInstallerCatalog = async function () {
    var el = $('installer-os');
    try {
      var d = await getJSON('/api/tools/catalog');
      if (!d || d.status !== 'ok') {
        if (el) el.textContent = 'Katalog alınamadı: ' + ((d && d.message) || 'bilinmeyen hata');
        return;
      }
      state.data = d;
      renderOS(d);
      render();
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

  async function copyText(text, btn) {
    var old = btn.textContent;
    var ok = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        try {
          await navigator.clipboard.writeText(text);
          ok = true;
        } catch (_e) {
          ok = false;
        }
      }
      if (!ok) {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand('copy');
        ta.remove();
      }
    } catch (e) {
      ok = false;
    }
    btn.textContent = ok ? '✓ Kopyalandı' : '✗ Kopyalanamadı';
    setTimeout(function () { if (btn.isConnected) btn.textContent = old; }, 1500);
  }

  function bindControls() {
    var search = $('installer-search');
    if (search) {
      search.addEventListener('input', function () {
        state.query = search.value || '';
        render();
      });
    }
    var onlyMissing = $('installer-only-missing');
    if (onlyMissing) {
      onlyMissing.addEventListener('change', function () {
        state.onlyMissing = !!onlyMissing.checked;
        if (state.onlyMissing && state.onlyInstalled) {
          var other = $('installer-only-installed');
          if (other) { other.checked = false; state.onlyInstalled = false; }
        }
        render();
      });
    }
    var onlyInstalled = $('installer-only-installed');
    if (onlyInstalled) {
      onlyInstalled.addEventListener('change', function () {
        state.onlyInstalled = !!onlyInstalled.checked;
        if (state.onlyInstalled && state.onlyMissing) {
          var other = $('installer-only-missing');
          if (other) { other.checked = false; state.onlyMissing = false; }
        }
        render();
      });
    }
    var refresh = $('installer-refresh');
    if (refresh) {
      refresh.addEventListener('click', function () { window.loadInstallerCatalog(); });
    }
    var preflightBtn = $('preflight-check');
    if (preflightBtn) {
      preflightBtn.addEventListener('click', function () {
        preflightLoaded = true;
        window.loadSystemPreflight();
      });
    }
    var list = $('installer-list');
    if (list) {
      list.addEventListener('click', function (ev) {
        var btn = ev.target && ev.target.closest ? ev.target.closest('.installer-copy') : null;
        if (btn) copyText(btn.dataset.copy || '', btn);
      });
    }
  }

  function init() {
    bindControls();
    var tab = document.querySelector('.tab[data-tab="kurulum"]');
    if (tab) tab.addEventListener('click', function () {
      setTimeout(window.loadInstallerCatalog, 50);
      if (!preflightLoaded) setTimeout(function () { preflightLoaded = true; window.loadSystemPreflight(); }, 120);
    });
    setTimeout(function () {
      if (document.getElementById('installer-list')) {
        window.loadInstallerCatalog();
        if (!preflightLoaded) { preflightLoaded = true; window.loadSystemPreflight(); }
      }
    }, 400);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
