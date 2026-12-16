/* public/js/shannon.js — Shannon AI Pentester (harici CLI) paneli */
(function () {
  'use strict';

  var currentTask = null;
  var pollTimer = null;

  function $(id) { return document.getElementById(id); }
  function setText(id, text) {
    var el = $(id);
    if (el) el.textContent = text == null ? '' : String(text);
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

  function setButtons(running) {
    var start = $('shannon-start-btn');
    var stop = $('shannon-stop-btn');
    if (start) start.disabled = !!running;
    if (stop) stop.disabled = !running;
  }

  function formatStatus(d) {
    if (!d) return 'Durum alınamadı.';
    var lines = [];
    lines.push('Shannon — ' + (d.repository || ''));
    lines.push('Lisans: ' + (d.license || 'AGPL-3.0') + ' | Entegrasyon: ' + (d.integration || ''));
    lines.push('Node: ' + (d.node && d.node.available ? (d.node.version || '?') + ' (' + d.node.path + ')' : 'yok') +
      ' | minimum v' + ((d.node && d.node.minimum) || 22));
    lines.push('npx: ' + (d.npx && d.npx.available ? d.npx.path : 'yok'));
    lines.push('Docker: ' + (d.docker && d.docker.available
      ? (d.docker.version || '?') + ' | daemon=' + (d.docker.daemon_version || 'erişilemiyor')
      : 'yok'));
    lines.push('AI sağlayıcı anahtarı (sunucu ortamı): ' +
      (d.ai_credentials && d.ai_credentials.visible
        ? (d.ai_credentials.env_vars || []).join(', ')
        : 'görünmüyor — ' + ((d.ai_credentials && d.ai_credentials.accepted_env_vars) || []).join(' / ')));
    lines.push('');
    lines.push('Çalıştırılabilir: ' + (d.runnable ? 'EVET (onay + kapsam gerekli)' : 'HAYIR'));
    if (d.missing && d.missing.length) lines.push('Eksikler: ' + d.missing.join('; '));
    if (d.notes) {
      lines.push('');
      d.notes.forEach(function (n) { lines.push('ℹ ' + n); });
    }
    return lines.join('\n');
  }

  window.loadShannonStatus = async function (force) {
    setText('shannon-status', 'Kontrol ediliyor...');
    try {
      var d = await getJSON('/api/shannon/status' + (force ? '?refresh=1' : ''));
      window.__shannonStatus = d;
      setText('shannon-status', formatStatus(d));
      if (!currentTask) {
        var start = $('shannon-start-btn');
        if (start) start.disabled = !(d && d.runnable);
      }
    } catch (e) {
      setText('shannon-status', 'Durum hatası: ' + e.message);
    }
  };

  function renderTask(d) {
    if (!d) return;
    if (d.output) setText('shannon-output', d.output);
    var lines = [];
    lines.push('Durum: ' + (d.status || '?'));
    if (d.task_id) lines.push('Görev: ' + d.task_id);
    if (d.target) lines.push('Hedef: ' + d.target);
    if (d.url) lines.push('URL: ' + d.url);
    if (d.repo) lines.push('Repo: ' + d.repo);
    if (d.command) lines.push('Komut: ' + d.command);
    if (d.exit_code != null) lines.push('Çıkış kodu: ' + d.exit_code);
    if (d.error) lines.push('Hata: ' + d.error);
    if (d.counts) lines.push('Bulgu sayıları: ' + JSON.stringify(d.counts));
    if (d.duration_s != null) lines.push('Süre: ' + d.duration_s + ' sn');
    if (d.note) lines.push('Not: ' + d.note);
    var findings = d.findings || [];
    if (findings.length) {
      lines.push('');
      lines.push('Bulgular (' + findings.length + '):');
      findings.slice(0, 30).forEach(function (f) {
        lines.push(' - [' + (f.severity || 'info') + '] ' + (f.target || '') +
          (f.port ? ':' + f.port : '') + ' — ' + (f.title || ''));
      });
    }
    var arts = d.artifacts || [];
    if (arts.length) {
      lines.push('');
      lines.push('Artefaktlar (' + arts.length + '):');
      arts.slice(0, 30).forEach(function (a) {
        lines.push(' - [' + (a.type || 'file') + '] ' + (a.name || a.path) +
          (a.size != null ? ' (' + a.size + ' bayt)' : ''));
      });
    }
    setText('shannon-result', lines.join('\n'));
  }

  function stopPolling() {
    if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
  }

  function pollTask(id) {
    var loop = async function () {
      try {
        var d = await getJSON('/api/shannon/status/' + encodeURIComponent(id));
        if (!d || d.error === 'task_not_found') {
          setText('shannon-result', 'Görev bulunamadı.');
          currentTask = null; setButtons(false); return;
        }
        renderTask(d);
        if (d.status === 'running' || d.status === 'queued') {
          pollTimer = setTimeout(loop, 1500);
          return;
        }
        currentTask = null;
        setButtons(false);
        if (window.loadShannonStatus) window.loadShannonStatus(false);
        if (window.loadFindings) window.loadFindings();
        if (d.status === 'completed') loadReport(id);
      } catch (e) {
        setText('shannon-result', 'Durum hatası: ' + e.message);
        pollTimer = setTimeout(loop, 2500);
      }
    };
    loop();
  }

  async function loadReport(id) {
    try {
      var d = await getJSON('/api/shannon/report/' + encodeURIComponent(id));
      if (d && d.ok && d.markdown) setText('shannon-report', d.markdown);
      else setText('shannon-report', 'Markdown rapor bulunamadı veya henüz üretilmedi.');
    } catch (e) {
      setText('shannon-report', 'Rapor okunamadı: ' + e.message);
    }
  }

  window.startShannon = async function () {
    if (currentTask) return;
    var url = ($('shannon-url') && $('shannon-url').value || '').trim();
    var repo = ($('shannon-repo') && $('shannon-repo').value || '').trim();
    var workspace = ($('shannon-workspace') && $('shannon-workspace').value || '').trim();
    var timeout = parseInt(($('shannon-timeout') && $('shannon-timeout').value) || '7200', 10);
    var authorized = !!($('shannon-authorized') && $('shannon-authorized').checked);
    var consent = !!($('shannon-consent') && $('shannon-consent').checked);
    if (!url) { alert('Hedef URL gerekli'); return; }
    if (!repo) { alert('Kaynak kod deposu yolu gerekli'); return; }
    if (!authorized || !consent) { alert('Yetki ve onay kutularının ikisi de işaretlenmelidir.'); return; }

    setButtons(true);
    setText('shannon-result', 'Başlatılıyor...');
    setText('shannon-output', 'Shannon başlatılıyor...');
    setText('shannon-report', '--');
    try {
      var d = await postJSON('/api/shannon/start', {
        url: url, repo: repo, workspace: workspace, timeout: timeout,
        authorized: authorized, consent: consent
      });
      if (!d || !d.task_id) {
        setButtons(false);
        currentTask = null;
        setText('shannon-result', JSON.stringify(d || { error: 'api_unavailable' }, null, 2));
        if (window.loadShannonStatus) window.loadShannonStatus(false);
        return;
      }
      currentTask = d.task_id;
      pollTask(d.task_id);
    } catch (e) {
      setButtons(false);
      setText('shannon-result', 'Başlatma hatası: ' + e.message);
    }
  };

  window.stopShannon = async function () {
    if (!currentTask) return;
    try {
      await postJSON('/api/shannon/cancel/' + encodeURIComponent(currentTask), {});
      setText('shannon-result', 'İptal istendi...');
    } catch (e) {
      setText('shannon-result', 'İptal hatası: ' + e.message);
    }
  };

  var tab = document.querySelector('.tab[data-tab="shannon"]');
  if (tab) tab.addEventListener('click', function () { window.loadShannonStatus(false); });
  document.addEventListener('DOMContentLoaded', function () {
    setTimeout(function () { if ($('shannon-status')) window.loadShannonStatus(false); }, 800);
  });
})();
