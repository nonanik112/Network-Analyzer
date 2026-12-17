/* public/js/section_guide.js - Tüm sekmeler için kullanım kılavuzu paneli.
 * İçerik /api/guide/sections üzerinden yerel statik kaynaktan gelir. */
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
    var text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { status: 'error', error: 'invalid_json', raw: text.slice(0, 200) }; }
  }

  var guideData = null;

  function render() {
    var list = $('guide-list');
    var summary = $('guide-summary');
    if (!list) return;
    if (!guideData || !Array.isArray(guideData.sections)) {
      list.innerHTML = '<div class="dim">Kılavuz verisi yüklenemedi.</div>';
      return;
    }
    var q = ((($('guide-search') || {}).value) || '').trim().toLowerCase();
    var group = (($('guide-group') || {}).value) || '';
    var items = guideData.sections.filter(function (s) {
      if (group && s.group !== group) return false;
      if (!q) return true;
      var hay = [s.key, s.label, s.group, s.purpose, (s.steps || []).join(' '),
        (s.requirements || []).join(' '), s.safety].join(' ').toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    if (summary) {
      summary.textContent = items.length + ' / ' + guideData.sections.length + ' bölüm gösteriliyor' +
        (guideData.count ? ' (toplam ' + guideData.count + ' sekme)' : '');
    }
    if (!items.length) {
      list.innerHTML = '<div class="dim">Arama kriterine uyan bölüm yok.</div>';
      return;
    }
    list.innerHTML = items.map(function (s) {
      var steps = (s.steps || []).map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('');
      var reqs = (s.requirements || []).map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('');
      return '<div class="p" style="background:var(--bg3)"><div class="pb">' +
        '<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">' +
        '<b style="font-size:13px;color:var(--c)">' + esc(s.label) + '</b>' +
        '<span class="dim" style="font-size:10px;margin-left:auto">' + esc(s.group) + '</span></div>' +
        '<div style="font-size:11px;line-height:1.55;margin-bottom:8px">' + esc(s.purpose) + '</div>' +
        (steps ? '<div style="font-size:10px;color:var(--td);text-transform:uppercase;letter-spacing:.06em;margin-bottom:3px">Adımlar</div><ol style="margin:0 0 8px 18px;font-size:11px;line-height:1.55">' + steps + '</ol>' : '') +
        (reqs ? '<div style="font-size:10px;color:var(--td);text-transform:uppercase;letter-spacing:.06em;margin-bottom:3px">Gereksinimler</div><ul style="margin:0 0 8px 18px;font-size:11px;line-height:1.55">' + reqs + '</ul>' : '') +
        '<div style="font-size:10.5px;color:var(--td);line-height:1.5;margin-bottom:9px"><b>Güvenlik sınırı:</b> ' + esc(s.safety) + '</div>' +
        '<button class="btn bo" type="button" data-guide-tab="' + esc(s.key) + '" style="font-size:10px;padding:5px 10px">→ Sekmeye git</button>' +
        '</div></div>';
    }).join('');
  }

  window.loadSectionGuide = async function (force) {
    var summary = $('guide-summary');
    if (summary) summary.textContent = 'Kılavuz yükleniyor...';
    try {
      var d = await getJSON('/api/guide/sections');
      if (!d || d.status !== 'ok') {
        guideData = null;
        if (summary) summary.textContent = 'Kılavuz yüklenemedi: ' + ((d && (d.reason || d.error)) || 'bilinmiyor');
        render();
        return;
      }
      guideData = d;
      var sel = $('guide-group');
      if (sel && sel.options.length <= 1 && Array.isArray(d.groups)) {
        d.groups.forEach(function (g) {
          var opt = document.createElement('option');
          opt.value = g;
          opt.textContent = g;
          sel.appendChild(opt);
        });
      }
      render();
    } catch (e) {
      guideData = null;
      if (summary) summary.textContent = 'Kılavuz hatası: ' + e.message;
      render();
    }
  };

  function bind() {
    var search = $('guide-search');
    if (search) search.addEventListener('input', render);
    var group = $('guide-group');
    if (group) group.addEventListener('change', render);
    var list = $('guide-list');
    if (list) {
      list.addEventListener('click', function (ev) {
        var btn = ev.target && ev.target.closest ? ev.target.closest('[data-guide-tab]') : null;
        if (!btn) return;
        var key = btn.getAttribute('data-guide-tab');
        if (key && window.goTab) window.goTab(key);
      });
    }
    var tab = document.querySelector('[data-tab="rehber"]');
    if (tab) tab.addEventListener('click', function () { window.loadSectionGuide?.(); });
    document.addEventListener('DOMContentLoaded', function () {
      setTimeout(function () { window.loadSectionGuide?.(); }, 650);
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();
