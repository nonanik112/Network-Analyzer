/* public/js/baseline.js — yerel baseline kayıtları ve değişiklik karşılaştırması */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  function fmt(value) {
    if (value === null || value === undefined || value === '') return '—';
    return esc(value);
  }

  function dateText(value) {
    if (!value) return '—';
    var d = new Date(value);
    if (isNaN(d.getTime())) return esc(value);
    return esc(d.toLocaleString('tr-TR'));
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

  function status(el, text, ok) {
    if (!el) return;
    el.textContent = text || '';
    el.style.color = ok === false ? 'var(--d)' : (ok ? 'var(--ok)' : 'var(--td)');
  }

  function table(headers, rows, emptyText) {
    if (!rows || !rows.length) {
      return '<div class="bl-empty">' + esc(emptyText || 'Kayıt yok.') + '</div>';
    }
    var head = headers.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('');
    var body = rows.map(function (row) {
      return '<tr>' + row.map(function (cell) {
        if (cell && typeof cell === 'object' && cell.html !== undefined) {
          return '<td>' + cell.html + '</td>';
        }
        return '<td>' + fmt(cell) + '</td>';
      }).join('') + '</tr>';
    }).join('');
    return '<table class="htable"><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table>';
  }

  function countText(counts) {
    if (!counts) return '—';
    return [
      counts.devices || 0,
      counts.ports || 0,
      counts.findings || 0,
      counts.http || 0,
      counts.dns || 0
    ].join(' / ');
  }

  function fillSelects(list) {
    var from = $('bl-from');
    var to = $('bl-to');
    if (!from || !to) return;
    from.innerHTML = '';
    to.innerHTML = '';
    list.forEach(function (item, index) {
      var label = item.label + ' — ' + dateText(item.created_at) +
                  (item.target ? ' (' + item.target + ')' : '');
      [from, to].forEach(function (sel) {
        var opt = document.createElement('option');
        opt.value = item.id;
        opt.textContent = label;
        sel.appendChild(opt);
      });
      if (index === 0) to.value = item.id;
      if (index === 1) from.value = item.id;
    });
    if (!from.value && list[0]) from.value = list[0].id;
    if (!to.value && list[0]) to.value = list[0].id;
  }

  function renderList(list) {
    var host = $('bl-list');
    var count = $('bl-count');
    if (count) count.textContent = list.length ? list.length + ' kayıt' : '';
    if (!host) return;

    if (!list.length) {
      host.innerHTML = '<div class="dim" style="font-size:11px">Henüz baseline yok. Yukarıdan "Baseline Kaydet" ile ilk kaydı oluşturun.</div>';
      return;
    }

    var rows = list.map(function (item) {
      return [
        item.label,
        item.target || '—',
        dateText(item.created_at),
        countText(item.counts),
        { html: '<button class="btn bo" type="button" data-bl-del="' + esc(item.id) + '">Sil</button>' }
      ];
    });
    host.innerHTML = table(['Etiket', 'Hedef', 'Tarih', 'Cihaz / Port / Bulgu / HTTP / DNS', ''], rows);
    host.querySelectorAll('[data-bl-del]').forEach(function (btn) {
      btn.addEventListener('click', function () { deleteBaseline(btn.dataset.blDel); });
    });
  }

  async function loadList() {
    var st = $('bl-status');
    try {
      var j = await getJSON('/api/baseline/list');
      if (j.status !== 'ok') {
        status(st, 'Hata: ' + (j.message || j.error || 'bilinmiyor'), false);
        return;
      }
      var list = j.baselines || [];
      renderList(list);
      fillSelects(list);
      status(st, list.length + ' baseline yüklendi.', true);
    } catch (e) {
      status(st, 'Bağlantı hatası: ' + e.message, false);
    }
  }
  window.baselineLoad = loadList;

  async function saveBaseline() {
    var st = $('bl-status');
    status(st, 'Kaydediliyor...');
    try {
      var j = await postJSON('/api/baseline/save', {
        label: ($('bl-label') || {}).value || '',
        target: ($('bl-target') || {}).value || '',
        note: ($('bl-note') || {}).value || ''
      });
      if (j.status !== 'ok') {
        status(st, 'Hata: ' + (j.message || j.error || 'bilinmiyor'), false);
        return;
      }
      var c = j.counts || {};
      status(st, 'Kaydedildi: ' + j.baseline.label + ' · ' +
        (c.devices || 0) + ' cihaz, ' + (c.ports || 0) + ' port, ' +
        (c.findings || 0) + ' bulgu.', true);
      var note = $('bl-note'); if (note) note.value = '';
      await loadList();
    } catch (e) {
      status(st, 'Bağlantı hatası: ' + e.message, false);
    }
  }
  window.baselineSave = saveBaseline;

  async function deleteBaseline(id) {
    if (!id) return;
    if (!window.confirm('Bu baseline kaydı silinsin mi?')) return;
    var st = $('bl-status');
    try {
      var res = await fetch('/api/baseline/' + encodeURIComponent(id), { method: 'DELETE' });
      var j = await res.json();
      if (j.status !== 'ok') {
        status(st, 'Silinemedi: ' + (j.error || 'bilinmiyor'), false);
        return;
      }
      status(st, 'Baseline silindi.', true);
      await loadList();
    } catch (e) {
      status(st, 'Bağlantı hatası: ' + e.message, false);
    }
  }

  window.baselineDeleteSelected = function () {
    var from = $('bl-from');
    if (from && from.value) deleteBaseline(from.value);
  };

  function deltaText(value) {
    if (value === null || value === undefined || value === '') return '—';
    var n = Number(value);
    if (isNaN(n)) return esc(value);
    return (n > 0 ? '+' : '') + n.toFixed(1);
  }

  function summaryCards(summary) {
    var keys = [
      ['devices', 'Cihaz'], ['ports', 'Port'], ['findings', 'Bulgu'],
      ['http', 'HTTP'], ['dns', 'DNS']
    ];
    var cards = keys.map(function (pair) {
      var c = (summary || {})[pair[0]] || {};
      return '<div class="bl-kpi"><div class="v">' +
        '<span style="color:var(--ok)">+' + (c.added || 0) + '</span> ' +
        '<span style="color:var(--d)">-' + (c.removed || 0) + '</span> ' +
        '<span style="color:var(--w)">~' + (c.changed || 0) + '</span>' +
        '</div><div class="k">' + esc(pair[1]) + '</div></div>';
    }).join('');
    cards += '<div class="bl-kpi"><div class="v">' + esc(deltaText(summary && summary.score_delta)) +
      '</div><div class="k">Skor değişimi</div></div>';
    return '<div class="bl-kpis">' + cards + '</div>';
  }

  function changeText(changes) {
    var parts = [];
    Object.keys(changes || {}).forEach(function (field) {
      var pair = changes[field] || [];
      parts.push(field + ': ' + (pair[0] === '' ? '—' : pair[0]) + ' → ' + (pair[1] === '' ? '—' : pair[1]));
    });
    return parts.join('; ');
  }

  function block(title, blockData, headers, mapper) {
    blockData = blockData || {};
    var added = blockData.added || [];
    var removed = blockData.removed || [];
    var changed = blockData.changed || [];
    if (!added.length && !removed.length && !changed.length) {
      return '<h4>' + esc(title) + '</h4><div class="bl-empty">Değişiklik yok.</div>';
    }
    var html = '<h4>' + esc(title) + '</h4>';
    html += table(headers, added.map(mapper), 'Eklenen yok.');
    html += table(headers, removed.map(mapper), 'Kaldırılan yok.');
    html += table(['Anahtar', 'Değişim'], changed.map(function (row) {
      return [row.key, changeText(row.changes)];
    }), 'Değişen yok.');
    return html;
  }

  function renderDiff(diff) {
    var host = $('bl-diff');
    if (!host) return;
    var from = diff.from || {};
    var to = diff.to || {};
    var summary = diff.summary || {};

    var html = '<div class="infobox" style="margin-bottom:8px">' +
      '<b>' + fmt(from.label) + '</b> (' + dateText(from.created_at) + ')' +
      ' → <b>' + fmt(to.label) + '</b> (' + dateText(to.created_at) + ')' +
      (to.target ? '<br>Hedef: ' + fmt(to.target) : '') +
      '</div>';

    html += summaryCards(summary);
    html += block('Cihazlar', diff.devices, ['IP', 'MAC', 'Hostname', 'Vendor'], function (r) {
      return [r.ip, r.mac, r.hostname, r.vendor];
    });
    html += block('Portlar', diff.ports, ['Host', 'Port', 'Servis', 'Banner'], function (r) {
      return [r.host, r.port, r.service, r.banner];
    });
    html += block('Bulgular', diff.findings, ['Önem', 'Başlık', 'Hedef', 'Port', 'CVE'], function (r) {
      return [r.severity, r.title, r.target, r.port, r.cve];
    });
    html += block('HTTP', diff.http, ['URL', 'Kod', 'Sunucu', 'TLS'], function (r) {
      return [r.url, r.status_code, r.server, r.tls_version];
    });
    html += block('DNS', diff.dns, ['Domain', 'A', 'MX', 'NS', 'TXT'], function (r) {
      return [r.domain, (r.a || []).join(', '), (r.mx || []).join(', '),
              (r.ns || []).join(', '), (r.txt || []).join(', ')];
    });
    html += '<p class="dim" style="font-size:11px;margin-top:8px">' + esc(diff.note || '') + '</p>';
    host.innerHTML = html;
  }

  async function runDiff() {
    var st = $('bl-diff-status');
    var from = $('bl-from');
    var to = $('bl-to');
    if (!from || !to || !from.value || !to.value) {
      status(st, 'İki baseline seçin.', false);
      return;
    }
    status(st, 'Karşılaştırılıyor...');
    try {
      var j = await postJSON('/api/baseline/diff', { from: from.value, to: to.value });
      if (j.status !== 'ok') {
        status(st, 'Hata: ' + (j.message || j.error || 'bilinmiyor'), false);
        return;
      }
      renderDiff(j.diff || {});
      status(st, 'Karşılaştırma hazır.', true);
    } catch (e) {
      status(st, 'Bağlantı hatası: ' + e.message, false);
    }
  }
  window.baselineDiff = runDiff;

  function init() {
    var tab = document.querySelector('.tab[data-tab="baseline"]');
    if (tab) {
      tab.addEventListener('click', function () { setTimeout(loadList, 60); });
    }
    if ($('p-baseline') && $('p-baseline').classList.contains('on')) loadList();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
