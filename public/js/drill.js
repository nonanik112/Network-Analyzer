/* public/js/drill.js - Sentetik Saldırı Zinciri Tatbikatı paneli.
 * Bu modül GERÇEK SALDIRI YAPMAZ; ağa çıkmaz, kimlik bilgisi/OTP/oturum çerezi
 * toplamaz. Kullanıcı senaryo adımlarını seçerek hangi savunma kontrollerinin
 * saldırıyı engellediğini/tespit ettiğini simüle eder. Sonuçlar sentetiktir
 * (simulated:true, synthetic:true, not_evidence:true) ve gerçek rapor kanıt
 * havuzuna yazılmaz. */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function setText(id, text) {
    var el = $(id);
    if (el) el.textContent = text == null ? '' : String(text);
  }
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
  async function postJSON(url, body) {
    var res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    });
    var text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { status: 'error', error: 'invalid_json', raw: text.slice(0, 200) }; }
  }

  var state = { status: null, run: null };
  var OUTCOME_TR = { blocked: 'ENGELENDİ', detected: 'TESPİT EDİLDİ', succeeded: 'GEÇTİ' };

  function setResult(obj) {
    setText('drill-result', typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2));
  }

  function selectedControls() {
    var out = {};
    var box = $('drill-controls');
    if (!box) return out;
    Array.prototype.forEach.call(box.querySelectorAll('input[data-control]'), function (cb) {
      out[cb.getAttribute('data-control')] = !!cb.checked;
    });
    return out;
  }

  function renderStatus(d) {
    state.status = d;
    var scenSel = $('drill-scenario');
    if (scenSel && d && Array.isArray(d.scenarios)) {
      var current = scenSel.value;
      scenSel.innerHTML = d.scenarios.map(function (s) {
        return '<option value="' + esc(s.id) + '">' + esc(s.title) + ' (' + esc(s.steps_total) + ' adım)</option>';
      }).join('');
      if (current) scenSel.value = current;
    }
    var ctrlBox = $('drill-controls');
    if (ctrlBox && d && Array.isArray(d.controls)) {
      var checked = selectedControls();
      var hadChecked = Object.keys(checked).length > 0;
      ctrlBox.innerHTML = d.controls.map(function (c) {
        var checkedAttr = hadChecked && checked[c.id] ? ' checked' : '';
        return '<label style="display:block;margin:4px 0;font-size:11px">' +
          '<input type="checkbox" data-control="' + esc(c.id) + '"' + checkedAttr + '> ' +
          '<b>' + esc(c.name) + '</b> <span class="dim">[' + esc(c.priority) + ' / ' + esc(c.category) + ']</span>' +
          '<div class="dim" style="margin-left:18px">' + esc(c.summary) + '</div></label>';
      }).join('');
    }
    var target = $('drill-target');
    if (target && !target.value && d && d.default_target) target.value = d.default_target;
    var auth = $('drill-authorized-targets');
    if (auth) {
      var list = d && Array.isArray(d.authorized_targets) ? d.authorized_targets : [];
      auth.textContent = list.length ? ('Yetkili hedefler (AuthzScope): ' + list.join(', ')) : 'Yetkili hedef tanımlı değil; başlatma reddedilir.';
    }
    var sum = $('drill-summary');
    if (sum) {
      sum.textContent = 'Senaryo: ' + ((d && d.scenario_count) || 0) +
        ' · Savunma kontrolü: ' + ((d && d.control_count) || 0) +
        ' · Mod: ' + (d && d.simulated ? 'SENTETİK / GERÇEK SALDIRI YOK' : 'bilinmiyor') +
        ' · Onay zorunlu: ' + (d && d.consent_required ? 'evet' : 'hayır');
    }
  }

  function renderRun(run) {
    state.run = run;
    if (!run || run.status === 'error' || run.status === 'denied') {
      setText('drill-run', JSON.stringify(run, null, 2));
      setText('drill-next', '—');
      return;
    }

    var meta = [
      '<b>Run:</b> ' + esc(run.id),
      '<b>Senaryo:</b> ' + esc(run.scenario_title),
      '<b>Hedef:</b> ' + esc(run.target),
      '<b>Durum:</b> ' + esc(run.status),
      '<b>Zincir sonucu:</b> ' + esc(run.chain_outcome || 'devam ediyor'),
      '<b>Risk:</b> ' + esc(run.risk_score == null ? '—' : (run.risk_score + ' / 100 (' + run.risk_level + ', ' + run.risk_grade + ')'))
    ].join(' · ');
    var html = '<div style="margin-bottom:8px">' + meta + '</div>';
    html += '<div class="infobox" style="margin-bottom:8px">Bu bir <b>sentetik masa başı tatbikatıdır</b>; gerçek saldırı, gerçek log veya gerçek bulgu değildir ve rapor kanıt havuzuna eklenmez.</div>';

    if (Array.isArray(run.results) && run.results.length) {
      html += '<table class="htable"><thead><tr><th>Adım</th><th>Seçilen yol</th><th>Sonuç</th><th>Engelleyen / Tespit</th><th>Eksik kontroller</th></tr></thead><tbody>';
      run.results.forEach(function (r) {
        var by = (r.blocked_by_controls || []).concat(r.detected_by_controls || []);
        html += '<tr><td>' + esc(r.step_id + ' — ' + r.title) + '</td><td>' + esc(r.choice_label) + '</td><td>' + esc(OUTCOME_TR[r.outcome] || r.outcome) + '</td><td>' + esc(by.join(', ') || '—') + '</td><td>' + esc((r.missing_controls || []).join(', ') || '—') + '</td></tr>';
      });
      html += '</tbody></table>';
    } else {
      html += '<div class="dim">Henüz adım yok.</div>';
    }

    if (Array.isArray(run.action_plan) && run.action_plan.length) {
      html += '<h4 style="font-size:11px;color:var(--td);margin:10px 0 4px">ÖNCELİKLİ AKSİYON PLANI</h4>';
      html += '<table class="htable"><thead><tr><th>Öncelik</th><th>Kontrol</th><th>Kategori</th><th>Neden</th><th>Nasıl doğrulanır</th></tr></thead><tbody>';
      run.action_plan.forEach(function (a) {
        html += '<tr><td>' + esc(a.priority) + '</td><td>' + esc(a.name) + '</td><td>' + esc(a.category) + '</td><td>' + esc(a.summary) + '</td><td>' + esc(a.verification) + '</td></tr>';
      });
      html += '</tbody></table>';
    }

    if (run.chain_outcome) {
      html += '<div style="margin:8px 0"><button class="btn bo" onclick="window.drillReport(\'json\')">📄 JSON Rapor</button> ' +
        '<button class="btn bo" onclick="window.drillReport(\'html\')">🌐 HTML Rapor</button></div>';
    }
    var runEl = $('drill-run');
    if (runEl) runEl.innerHTML = html;

    var nextEl = $('drill-next');
    if (run.status === 'in_progress' && run.next_step) {
      var st = run.next_step;
      var nh = '<div class="infobox" style="margin-bottom:8px"><b>Adım ' + esc(st.id) + ':</b> ' + esc(st.title) + '<br>' +
        '<b>Saldırgan bağlamı (sentetik):</b> ' + esc(st.attacker_context) + '<br>' +
        '<b>Savunmacı görünümü:</b> ' + esc(st.defender_view) + '<br>' +
        '<b>MITRE ATT&CK:</b> ' + esc((st.mitre || []).join(', ')) + '</div>';
      nh += '<div id="drill-choices">' + (st.choices || []).map(function (c) {
        return '<div style="margin-bottom:8px"><button class="btn bc" data-choice="' + esc(c.id) + '" onclick="window.drillAnswer(\'' + esc(st.id) + '\',\'' + esc(c.id) + '\')">▶ ' + esc(c.label) + '</button>' +
          '<div class="dim" style="margin-top:3px">' + esc(c.detail) + '</div></div>';
      }).join('') + '</div>';
      if (nextEl) nextEl.innerHTML = nh;
    } else if (nextEl) {
      nextEl.innerHTML = '<div class="infobox">Tatbikat tamamlandı: <b>' +
        esc(({ blocked: 'Zincir engellendi', detected_not_blocked: 'Tespit edildi ancak engellenmedi', succeeded_undetected: 'Tespit edilmeden tamamlandı' })[run.chain_outcome] || run.chain_outcome || run.status) +
        '</b>. Aksiyon planını inceleyip gerçek doğrulamaları ayrı güvenli testlerle yapın.</div>';
    }
    if (nextEl && runEl) {
      // Sonuç tablosunun altında adım kutusu görünsün.
      var wrapper = $('drill-next-wrap');
      if (wrapper) wrapper.scrollIntoView({ block: 'nearest' });
    }
  }

  window.loadDrillStatus = async function (force) {
    try {
      var d = await getJSON('/api/drill/status' + (force ? '?refresh=1' : ''));
      renderStatus(d);
      setResult(d);
    } catch (e) {
      setText('drill-summary', 'Durum hatası: ' + e.message);
    }
  };

  window.loadDrillRuns = async function () {
    try {
      var d = await getJSON('/api/drill/runs');
      setText('drill-runs', JSON.stringify(d, null, 2));
    } catch (e) {
      setText('drill-runs', 'Kayıtlar yüklenemedi: ' + e.message);
    }
  };

  window.startDrill = async function () {
    var consent = !!($('drill-consent') && $('drill-consent').checked);
    var authorized = !!($('drill-authorized') && $('drill-authorized').checked);
    if (!consent || !authorized) {
      setResult('Onay gerekli: hem tatbikat onayı hem yetki onayı kutularını işaretleyin (consent=true ve authorized=true).');
      return;
    }
    var body = {
      scenario: (($('drill-scenario') || {}).value || 'all'),
      target: (($('drill-target') || {}).value || '').trim(),
      controls: selectedControls(),
      consent: consent,
      authorized: authorized
    };
    setResult('Sentetik tatbikat başlatılıyor...');
    try {
      var d = await postJSON('/api/drill/start', body);
      renderRun(d);
      setResult(d);
      window.loadDrillRuns();
    } catch (e) {
      setResult('API erişilemedi: ' + e.message);
    }
  };

  window.drillAnswer = async function (stepId, choice) {
    if (!state.run || !state.run.id) { setResult('Önce tatbikat başlatın.'); return; }
    var consent = !!($('drill-consent') && $('drill-consent').checked);
    var authorized = !!($('drill-authorized') && $('drill-authorized').checked);
    if (!consent || !authorized) {
      setResult('Onay gerekli: adım cevaplamak için onay kutuları işaretli olmalıdır.');
      return;
    }
    try {
      var d = await postJSON('/api/drill/answer', {
        run_id: state.run.id, step_id: stepId, choice: choice,
        consent: consent, authorized: authorized
      });
      renderRun(d);
      setResult(d);
      window.loadDrillRuns();
    } catch (e) {
      setResult('API erişilemedi: ' + e.message);
    }
  };

  window.drillReport = async function (format) {
    if (!state.run || !state.run.id) { setResult('Önce tatbikat başlatın.'); return; }
    try {
      var d = await getJSON('/api/drill/report/' + encodeURIComponent(state.run.id) + '?format=' + encodeURIComponent(format || 'json'));
      setResult(d);
      if (d && d.status === 'completed' && d.format === 'html' && d.html) {
        try {
          var blob = new Blob([d.html], { type: 'text/html;charset=utf-8' });
          var a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = d.filename || ('tatbikat-' + state.run.id + '.html');
          document.body.appendChild(a);
          a.click();
          setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
        } catch (e) { /* indirme başarısız olsa da JSON içeriği görünür */ }
      }
    } catch (e) {
      setResult('Rapor alınamadı: ' + e.message);
    }
  };

  window.resetDrill = async function () {
    var consent = !!($('drill-consent') && $('drill-consent').checked);
    var authorized = !!($('drill-authorized') && $('drill-authorized').checked);
    if (!consent || !authorized) {
      setResult('Sıfırlama için onay kutularını işaretleyin.');
      return;
    }
    try {
      var d = await postJSON('/api/drill/reset', { consent: consent, authorized: authorized });
      state.run = null;
      setResult(d);
      setText('drill-next', 'Yeni tatbikat için senaryo ve kontrolleri seçip başlatın.');
      if ($('drill-run')) $('drill-run').textContent = '';
      window.loadDrillRuns();
    } catch (e) {
      setResult('Sıfırlama hatası: ' + e.message);
    }
  };

  function bind() {
    var tab = document.querySelector('[data-tab="drill"]');
    if (tab) {
      tab.addEventListener('click', function () {
        window.loadDrillStatus?.();
        window.loadDrillRuns?.();
      });
    }
    document.addEventListener('DOMContentLoaded', function () {
      setTimeout(function () { window.loadDrillStatus?.(); window.loadDrillRuns?.(); }, 500);
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();
