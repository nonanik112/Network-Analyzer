/* public/js/report.js — Kapsam seçimli rapor oluşturucu */
(function () {
  'use strict';

  var SECTIONS = [];
  var PRESETS = [];
  var currentPreset = 'available';
  var current = null;
  var loaded = false;
  var userCustomized = false;

  function $(id) { return document.getElementById(id); }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
  }

  var loadingPromise = null;

  function loadMeta() {
    if (loadingPromise) return loadingPromise;
    loadingPromise = doLoadMeta().finally(function () { loadingPromise = null; });
    return loadingPromise;
  }

  async function doLoadMeta() {
    var hadSections = SECTIONS.length > 0;
    var previous = hadSections ? selected() : [];
    var previousPreset = currentPreset;
    try {
      var r = await fetch('/api/report/sections');
      var j = await r.json();
      SECTIONS = j.sections || [];
      PRESETS = j.presets || [];
      loaded = true;
      renderPresets();
      renderSections();
      if (userCustomized && hadSections) {
        // Kullanıcı elle seçim yaptıysa onu koru; sunucu yine boş bölümleri atar.
        var keep = new Set(previous);
        document.querySelectorAll('#report-sections input[data-sec]').forEach(function (cb) {
          cb.checked = keep.has(cb.dataset.sec);
        });
        document.querySelectorAll('#report-presets .report-preset').forEach(function (b) {
          b.classList.toggle('on', b.dataset.preset === previousPreset);
        });
        updateCount();
      } else {
        // Varsayılan: her açılışta yeniden hesaplanan "Veri Olanlar" seçimi.
        // Böylece sonradan yapılan OSINT/exploit/vuln işleri otomatik girer.
        applyPreset('available');
      }
    } catch (e) {
      // Tazeleme başarısızsa mevcut seçimi silme; yalnızca bilgi ver.
      var status = $('report-status');
      if (status) status.textContent = 'Bölüm listesi tazelenemedi: ' + e.message;
    }
  }

  // Rapor sekmesi her açıldığında gerçek kayıt sayılarını tazele.
  async function refreshAvailability() {
    await loadMeta();
  }
  window.reportRefreshAvailability = refreshAvailability;

  function presetList() {
    return [{
      key: 'available',
      label: 'Veri Olanlar',
      hint: 'Yalnızca gerçek kaydı bulunan bölümler'
    }].concat(PRESETS);
  }

  function renderPresets() {
    var box = $('report-presets');
    if (!box) return;
    box.innerHTML = presetList().map(function (p) {
      return '<button type="button" class="report-preset" data-preset="' + esc(p.key) + '">' +
        '<b>' + esc(p.label) + '</b><span>' + esc(p.hint || '') + '</span></button>';
    }).join('');
    box.querySelectorAll('[data-preset]').forEach(function (b) {
      b.addEventListener('click', function () { applyPreset(b.dataset.preset); });
    });
  }

  function renderSections() {
    var box = $('report-sections');
    if (!box) return;
    var groups = {};
    SECTIONS.forEach(function (s) {
      var name = s.group || 'Diğer';
      if (!groups[name]) {
        groups[name] = {
          name: name,
          order: typeof s.group_order === 'number' ? s.group_order : 999,
          kind: s.group_kind || 'general',
          note: s.group_note || '',
          items: []
        };
      }
      if (typeof s.group_order === 'number' && s.group_order < groups[name].order) {
        groups[name].order = s.group_order;
      }
      if (!groups[name].note && s.group_note) groups[name].note = s.group_note;
      groups[name].items.push(s);
    });
    var ordered = Object.keys(groups).map(function (g) { return groups[g]; }).sort(function (a, b) {
      return a.order - b.order || a.name.localeCompare(b.name);
    });
    var hasPassive = ordered.some(function (g) { return g.kind === 'passive'; });
    var hasActive = ordered.some(function (g) { return g.kind === 'active'; });
    var splitNote = '';
    if (hasPassive || hasActive) {
      splitNote = '<div class="report-split-note" data-customer-report-split="true">' +
        '<b>Müşteri raporu ayrımı:</b> Pasif Keşif / Doğrulama salt-okunur gözlem ve zararsız doğrulama ' +
        'kayıtlarıdır; Aktif Saldırı / Yük Testleri yalnızca açık onay + yazılı yetki kapsamında çalıştırılmış ' +
        'exploit, payload, terminal ve yük testi kayıtlarını içerir.</div>';
    }
    box.innerHTML = splitNote + ordered.map(function (g) {
      var items = g.items.map(function (s) {
        var count = s.count || 0;
        var always = s.key === 'summary' || s.key === 'methodology';
        var meta = always
          ? '<span class="report-count" title="Rapor üretimi için hazır">rapor bölümü</span>'
          : (s.available
              ? '<span class="report-count" title="Bu bölüm çalıştırıldı; gerçek kayıt sayısı">✅ çalıştı · ' + count + ' kayıt</span>'
              : '<span class="report-count empty" title="Bu bölüm çalıştırılmadı">çalıştırılmadı</span>');
        return '<label class="report-check' + (s.available ? ' has-data' : '') + '">' +
          '<input type="checkbox" data-sec="' + esc(s.key) + '"> ' +
          '<span class="report-sec-label">' + esc(s.label) + '</span>' + meta + '</label>';
      }).join('');
      var badge = g.kind === 'passive'
        ? '<span class="report-group-kind passive">PASİF</span>'
        : (g.kind === 'active' ? '<span class="report-group-kind active">AKTİF</span>' : '');
      var note = g.note ? '<div class="report-group-note">' + esc(g.note) + '</div>' : '';
      return '<div class="report-group' + (g.kind === 'passive' || g.kind === 'active' ? ' ' + esc(g.kind) : '') +
        '" data-group-kind="' + esc(g.kind) + '"><h4>' + badge + esc(g.name) + '</h4>' + note + items + '</div>';
    }).join('');
    box.querySelectorAll('input[data-sec]').forEach(function (cb) {
      cb.addEventListener('change', function () { markCustom(); updateCount(); });
    });
  }

  function applyPreset(key) {
    var p = presetList().find(function (x) { return x.key === key; });
    if (!p) return;
    var set;
    if (key === 'available') {
      set = new Set(SECTIONS.filter(function (s) { return s.available; }).map(function (s) { return s.key; }));
    } else {
      set = new Set(p.sections || []);
    }
    document.querySelectorAll('#report-sections input[data-sec]').forEach(function (cb) {
      cb.checked = set.has(cb.dataset.sec);
    });
    document.querySelectorAll('#report-presets .report-preset').forEach(function (b) {
      b.classList.toggle('on', b.dataset.preset === key);
    });
    currentPreset = key;
    userCustomized = (key !== 'available');
    updateCount();
  }

  function markCustom() {
    document.querySelectorAll('#report-presets .report-preset').forEach(function (b) {
      b.classList.remove('on');
    });
    currentPreset = 'custom';
    userCustomized = true;
  }

  function selected() {
    return Array.prototype.map.call(
      document.querySelectorAll('#report-sections input[data-sec]:checked'),
      function (c) { return c.dataset.sec; }
    );
  }

  function updateCount() {
    var el = $('report-selected-count');
    if (el) el.textContent = selected().length + ' bölüm seçili';
  }

  window.reportSelectAll = function (on) {
    var available = new Set(SECTIONS.filter(function (s) { return s.available; }).map(function (s) { return s.key; }));
    document.querySelectorAll('#report-sections input[data-sec]').forEach(function (cb) {
      cb.checked = !!on && available.has(cb.dataset.sec);
    });
    markCustom();
    updateCount();
  };

  window.generateReport = async function () {
    var auto = currentPreset === 'available';
    var secs = selected();
    var status = $('report-status');
    if (!auto && !secs.length) {
      if (status) status.textContent = 'En az bir bölüm seçin.';
      return;
    }
    var btn = $('report-generate-btn');
    if (btn) btn.disabled = true;
    if (status) status.textContent = 'Rapor oluşturuluyor...';
    var res = $('report-result');
    var prev = $('report-preview');
    var pbtn = $('report-preview-btn');
    if (res) res.style.display = 'none';
    if (prev) prev.style.display = 'none';
    if (pbtn) pbtn.disabled = true;

    var payload = {
      format: ($('report-format') || {}).value || 'html',
      // Otomatik modda sunucu yalnızca gerçek veri üretmiş bölümleri seçer.
      // Elle seçimde gönderilen liste esas alınır; veri üretmemiş bölümler
      // varsayılan olarak rapora eklenmez.
      scope: auto ? 'available' : (currentPreset === 'custom' ? 'custom' : currentPreset),
      sections: auto ? [] : secs,
      meta: {
        title: (($('report-title') || {}).value || '').trim(),
        client: (($('report-client') || {}).value || '').trim(),
        operator: (($('report-operator') || {}).value || '').trim(),
        notes: (($('report-notes') || {}).value || '').trim()
      }
    };

    try {
      var r = await fetch('/api/report/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      var j = await r.json();
      if (j.status !== 'generated') {
        if (status) status.textContent = 'Hata: ' + (j.message || j.status || 'bilinmiyor');
        return;
      }
      current = j;
      var included = new Set(j.sections || []);
      var omitted = secs.filter(function (s) { return !included.has(s); }).length;
      if (status) {
        status.textContent = j.summary + ' · ' + j.filename +
          (omitted > 0 ? ' · ' + omitted + ' boş bölüm dahil edilmedi' : '');
      }
      if (res) {
        res.style.display = 'block';
        res.innerHTML = 'Rapor hazır: <b>' + esc(j.report_id) + '</b> · kapsam: ' + esc(j.scope) +
          ' · ' + j.sections.length + ' bölüm';
      }
      var dl = $('report-download-link');
      if (dl) {
        dl.href = j.download_url;
        dl.download = j.filename;
        dl.style.display = 'inline-block';
      }
      if (pbtn) pbtn.disabled = false;
      if (j.format === 'html' || j.format === 'pdf') await loadPreview();
    } catch (e) {
      if (status) status.textContent = 'İstek hatası: ' + e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  async function loadPreview() {
    if (!current) return;
    var wrap = $('report-preview');
    if (!wrap) return;
    try {
      var r = await fetch(current.download_url);
      var text = await r.text();
      if (current.format === 'json' || current.format === 'terminal') {
        wrap.innerHTML = '<pre style="margin:0;padding:12px;max-height:560px;overflow:auto;background:#0d1117;color:#c9d1d9;font-size:11px;white-space:pre-wrap"></pre>';
        wrap.querySelector('pre').textContent = text;
      } else if (current.format === 'pdf') {
        var pdfBlob = new Blob([text], { type: 'application/pdf' });
        var pdfUrl = URL.createObjectURL(pdfBlob);
        wrap.innerHTML = '<iframe title="PDF önizleme" style="width:100%;height:640px;border:0"></iframe>';
        wrap.querySelector('iframe').src = pdfUrl;
      } else {
        var blob = new Blob([text], { type: 'text/html' });
        var url = URL.createObjectURL(blob);
        wrap.innerHTML = '<iframe title="Rapor önizleme"></iframe>';
        wrap.querySelector('iframe').src = url;
      }
      wrap.style.display = 'block';
      var pbtn = $('report-preview-btn');
      if (pbtn) pbtn.textContent = '🙈 Önizlemeyi Gizle';
    } catch (e) {
      var st = $('report-status');
      if (st) st.textContent = 'Önizleme alınamadı: ' + e.message;
    }
  }

  window.reportPreviewToggle = function () {
    var wrap = $('report-preview');
    if (!current || !wrap) return;
    if (wrap.style.display === 'block') {
      wrap.style.display = 'none';
      var pbtn = $('report-preview-btn');
      if (pbtn) pbtn.textContent = '👁 Önizle';
    } else {
      loadPreview();
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', loadMeta);
  } else {
    loadMeta();
  }
})();
