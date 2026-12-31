/* public/js/defense_suite.js
 * Savunma modülleri arayüzü:
 *  - Farkındalık amaçlı phishing tatbikatı (form/veri toplama YOK, departman toplamı)
 *  - Kontrollü, allowlist + sert üst sınırlı yük testi (ramp) ve acil durdurma
 *  - Pasif/salt-okunur MITM tespit ve dayanıklılık denetimi
 *  - Gerçek bulgulardan deterministik konsolide önleme planı
 * Tüm sonuçlar API'den gerçek yanıt olarak alınır; sahte metrik/bulgu/öneri üretilmez.
 */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function val(id) { var el = $(id); return el ? String(el.value || '').trim() : ''; }
  function checked(id) { var el = $(id); return !!(el && el.checked); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
  }
  function fmt(v) {
    if (v === null || v === undefined || v === '') return '-';
    return esc(v);
  }
  function pct(v) {
    var n = Number(v || 0);
    return (n * 100).toFixed(1) + '%';
  }
  function setText(id, text) {
    var el = $(id);
    if (el) el.textContent = text == null ? '' : String(text);
  }
  function setHTML(id, html) {
    var el = $(id);
    if (el) el.innerHTML = html;
  }
  function pretty(obj) {
    try { return JSON.stringify(obj, null, 2); } catch (e) { return String(obj); }
  }
  async function getJSON(url) {
    var res = await fetch(url, { cache: 'no-store' });
    var text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { status: 'error', reason: 'invalid_json', raw: text.slice(0, 300) }; }
  }
  async function postJSON(url, body) {
    var res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    });
    var text = await res.text();
    try { return JSON.parse(text); }
    catch (e) { return { status: 'error', reason: 'invalid_json', message: text.slice(0, 300) }; }
  }
  function table(headers, rows, emptyText) {
    if (!rows || !rows.length) return '<div class="dim" style="padding:6px 0">' + esc(emptyText || 'Kayıt yok.') + '</div>';
    var head = headers.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('');
    var body = rows.map(function (r) {
      return '<tr>' + r.map(function (c) {
        if (c && typeof c === 'object' && c.html !== undefined) return '<td>' + c.html + '</td>';
        return '<td>' + fmt(c) + '</td>';
      }).join('') + '</tr>';
    }).join('');
    return '<table class="htable"><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table>';
  }
  function sevTag(sev) {
    var s = String(sev || 'info').toLowerCase();
    return '<span class="sev-' + esc(s) + '">' + esc(s) + '</span>';
  }
  function errorText(j) {
    if (!j) return 'Yanıt yok';
    return [j.reason, j.error, j.detail, j.message].filter(Boolean).join(' | ');
  }

  // ------------------------------------------------------------ prevention plan
  function renderPreventionTable(containerId, data) {
    var actions = Array.isArray(data && data.actions) ? data.actions : [];
    if (!actions.length) {
      var note = (data && (data.empty_note || data.note)) || 'Gerçek bulgu yok; öneri üretilmedi. Bu "güvenli" hükmü değildir.';
      setHTML(containerId, '<div class="dim" style="padding:8px 0">' + esc(note) + '</div>');
      return;
    }
    var rows = actions.map(function (a) {
      return [
        { html: sevTag(a.severity) },
        a.title, a.target, a.recommendation,
        a.source_module || a.source_label || '-',
        a.source_timestamp || '-',
        (a.sla_hours != null ? a.sla_hours + ' saat' : '-'),
        a.owner || '',
        a.due_date || ''
      ];
    });
    setHTML(containerId, table(
      ['Önem', 'Bulgu', 'Hedef', 'Öneri', 'Kaynak Modül', 'Kaynak Zaman', 'SLA', 'Owner (boş)', 'Due Date (boş)'],
      rows, 'Öneri yok.'
    ));
  }

  async function loadPreventionPlan() {
    setText('prevention-summary', 'Yükleniyor...');
    try {
      var j = await getJSON('/api/prevention/plan');
      if (j.status !== 'ok') {
        setText('prevention-summary', 'Hata: ' + errorText(j));
        setText('prevention-raw', pretty(j));
        renderPreventionTable('prevention-table', { actions: [], empty_note: errorText(j) });
        renderPreventionTable('compliance-action-table', { actions: [], empty_note: errorText(j) });
        return;
      }
      var c = j.counts || {};
      setText('prevention-summary',
        'Toplam ' + (j.total || 0) + ' aksiyon · critical ' + (c.critical || 0) +
        ' · high ' + (c.high || 0) + ' · medium ' + (c.medium || 0) +
        ' · low ' + (c.low || 0) + ' · info ' + (c.info || 0) +
        '\n' + (j.note || '') +
        (j.empty_note ? '\n' + j.empty_note : ''));
      setText('prevention-raw', pretty(j));
      renderPreventionTable('prevention-table', j);
      renderPreventionTable('compliance-action-table', j);
    } catch (e) {
      setText('prevention-summary', 'İstek hatası: ' + e.message);
    }
  }
  window.loadPreventionPlan = loadPreventionPlan;

  // --------------------------------------------------------------- phishing
  var phishingPollTimer = null;
  var lastPhishingCampaignId = '';

  function stopPhishingPoll() {
    if (phishingPollTimer) { clearInterval(phishingPollTimer); phishingPollTimer = null; }
  }

  function phishingCampaignRows(campaigns) {
    var rows = [];
    (campaigns || []).forEach(function (c) {
      var depts = Array.isArray(c.departments) ? c.departments : [];
      if (!depts.length) {
        rows.push([c.campaign_id, c.status, c.template_name || c.template_id, '-',
          c.delivered, c.clicked_unique, pct(c.click_rate), c.finished_at || c.created_at]);
      } else {
        depts.forEach(function (d) {
          rows.push([c.campaign_id, c.status, c.template_name || c.template_id, d.department,
            d.sent, d.clicked_unique, pct(d.click_rate), c.finished_at || c.created_at]);
        });
      }
    });
    return rows;
  }

  async function loadPhishingCampaigns() {
    try {
      var j = await getJSON('/api/phishing/campaigns');
      if (j.status !== 'ok') {
        setHTML('phishing-campaigns', '<div class="err">' + esc(errorText(j)) + '</div>');
        return;
      }
      var rows = phishingCampaignRows(j.campaigns || []);
      setHTML('phishing-campaigns', table(
        ['Kampanya', 'Durum', 'Şablon', 'Departman', 'Gönderim', 'Tıklayan', 'Tıklama oranı', 'Zaman'],
        rows, 'Henüz kampanya yok.'
      ) + '<div class="dim" style="margin-top:6px">Yalnızca departman düzeyinde toplu sonuç; bireysel sonuç yoktur, form/parola verisi toplanmaz.</div>');
      var cid = val('phishing-campaign-id');
      if (!cid && lastPhishingCampaignId) {
        var inp = $('phishing-campaign-id');
        if (inp) inp.value = lastPhishingCampaignId;
      }
    } catch (e) {
      setHTML('phishing-campaigns', '<div class="err">İstek hatası: ' + esc(e.message) + '</div>');
    }
  }

  async function loadPhishingStatus() {
    try {
      var j = await getJSON('/api/phishing/status');
      if (j.available === false && j.status === 'unavailable') {
        setText('phishing-status', 'Modül kullanılamıyor: ' + errorText(j));
      } else {
        setText('phishing-status',
          'Allowlist: ' + (j.allowlist_loaded ? 'yüklendi' : 'YOK (' + (j.allowlist_error || j.allowlist_path || '-') + ')') +
          '\nTest alan adı: ' + (j.own_test_domain || '-') +
          '\nSMTP: ' + (j.smtp_configured ? 'yapılandırıldı' : 'yapılandırılmadı (sahte gönderim yapılmaz)') +
          '\nAlıcı sınırı: ' + (j.max_recipients || '-') + ' · Hız sınırı: ' + (j.max_sends_per_minute || '-') + ' e-posta/dk' +
          '\nForm/veri toplama: yok · Raporlama: sadece departman toplamı' +
          (j.safety_note ? '\n' + j.safety_note : ''));
      }
      var sel = $('phishing-template');
      if (sel && sel.options.length === 0 && Array.isArray(j.templates)) {
        sel.innerHTML = j.templates.map(function (t) {
          return '<option value="' + esc(t.id) + '">' + esc(t.name || t.id) + '</option>';
        }).join('');
      }
      await loadPhishingCampaigns();
    } catch (e) {
      setText('phishing-status', 'İstek hatası: ' + e.message);
    }
  }

  async function createPhishingCampaign() {
    var recipients = val('phishing-recipients');
    if (!recipients) { setText('phishing-status', 'Alıcı listesi boş.'); return; }
    var body = {
      template: val('phishing-template') || 'link_check',
      recipients_text: recipients,
      base_url: val('phishing-base-url') || 'http://127.0.0.1:4599',
      consent: checked('phishing-consent'),
      authorized: checked('phishing-authorized')
    };
    setText('phishing-status', 'Kampanya oluşturuluyor...');
    try {
      var j = await postJSON('/api/phishing/campaigns', body);
      setText('phishing-result', pretty(j));
      if (j.campaign_id && j.status === 'queued') {
        lastPhishingCampaignId = j.campaign_id;
        var inp = $('phishing-campaign-id');
        if (inp) inp.value = j.campaign_id;
        setText('phishing-status', 'Kampanya kuyruğa alındı: ' + j.campaign_id + ' · henüz gönderilmedi.');
      } else {
        setText('phishing-status', 'Oluşturulamadı: ' + errorText(j));
      }
      await loadPhishingCampaigns();
    } catch (e) {
      setText('phishing-status', 'İstek hatası: ' + e.message);
    }
  }

  async function sendPhishingCampaign() {
    var id = val('phishing-campaign-id');
    if (!id) { setText('phishing-status', 'Kampanya ID girin veya önce kampanya oluşturun.'); return; }
    setText('phishing-status', 'Gönderim başlatılıyor...');
    try {
      var j = await postJSON('/api/phishing/campaigns/' + encodeURIComponent(id) + '/send', {
        consent: checked('phishing-consent'), authorized: checked('phishing-authorized')
      });
      setText('phishing-result', pretty(j));
      if (j.status === 'started') {
        setText('phishing-status', 'Gönderim başladı; yalnızca departman toplamı güncellenecek.');
        stopPhishingPoll();
        phishingPollTimer = setInterval(async function () {
          try {
            var c = await getJSON('/api/phishing/campaigns/' + encodeURIComponent(id));
            if (c.campaign_id || c.status) {
              setText('phishing-result', pretty(c));
              if (['completed', 'cancelled', 'error', 'unavailable'].indexOf(String(c.status)) >= 0) {
                stopPhishingPoll();
                await loadPhishingCampaigns();
                await loadPreventionPlan();
              }
            }
          } catch (e) { /* geçici ağ hatası */ }
        }, 3000);
        await loadPhishingCampaigns();
      } else {
        setText('phishing-status', 'Gönderilemedi: ' + errorText(j));
      }
    } catch (e) {
      setText('phishing-status', 'İstek hatası: ' + e.message);
    }
  }

  async function cancelPhishingCampaign() {
    var id = val('phishing-campaign-id');
    if (!id) { setText('phishing-status', 'İptal için kampanya ID gerekli.'); return; }
    try {
      var j = await postJSON('/api/phishing/campaigns/' + encodeURIComponent(id) + '/cancel', {});
      stopPhishingPoll();
      setText('phishing-result', pretty(j));
      setText('phishing-status', j.status === 'cancelled' ? 'Kampanya iptal edildi.' : 'İptal yanıtı: ' + (j.status || errorText(j)));
      await loadPhishingCampaigns();
    } catch (e) {
      setText('phishing-status', 'İstek hatası: ' + e.message);
    }
  }
  window.loadPhishingStatus = loadPhishingStatus;
  window.loadPhishingCampaigns = loadPhishingCampaigns;
  window.createPhishingCampaign = createPhishingCampaign;
  window.sendPhishingCampaign = sendPhishingCampaign;
  window.cancelPhishingCampaign = cancelPhishingCampaign;

  // ------------------------------------------------------------- load harness
  var activeLoadRunId = null;
  var loadPollTimer = null;
  var loadChart = null;

  function parseStages() {
    return val('load-stages').split(',').map(function (s) { return parseInt(s.trim(), 10); })
      .filter(function (n) { return !isNaN(n) && n > 0; });
  }

  function loadPayload() {
    var metricsUrl = val('load-metrics-url');
    var payload = {
      url: val('load-url'),
      stages: parseStages(),
      stage_duration_sec: parseInt(val('load-stage-duration') || '10', 10),
      consent: checked('load-consent'),
      authorized: checked('load-authorized')
    };
    if (metricsUrl) payload.metrics = { url: metricsUrl };
    return payload;
  }

  function stopLoadPoll() {
    if (loadPollTimer) { clearInterval(loadPollTimer); loadPollTimer = null; }
  }

  function renderLoadSnapshot(snap) {
    if (!snap || typeof snap !== 'object') return;
    var totals = snap.totals || {};
    var dist = totals.status_counts || {};
    var metrics = snap.metrics || {};
    var msamples = Array.isArray(metrics.samples) ? metrics.samples : [];
    var lastMetric = msamples.length ? msamples[msamples.length - 1] : null;
    var stages = Array.isArray(snap.stages_completed) ? snap.stages_completed :
      (Array.isArray(snap.stages) ? snap.stages : []);

    setText('load-status',
      'Durum: ' + (snap.status || '-') +
      ' · Run: ' + (snap.run_id || activeLoadRunId || '-') +
      '\nHedef: ' + (snap.target_url || '-') +
      '\nGeçen süre: ' + (snap.elapsed_sec != null ? snap.elapsed_sec + ' sn' : '-') +
      (snap.reason ? '\nNeden: ' + snap.reason : '') +
      (snap.error ? '\nHata: ' + snap.error : '') +
      (snap.protection_detected ? '\nWAF/CAPTCHA/challenge tespit edildi: ' + (snap.protection_markers || []).join(', ') : '') +
      (snap.stopped_reason ? '\nDurdurma nedeni: ' + snap.stopped_reason : '') +
      (snap.note ? '\nNot: ' + snap.note : ''));
    setText('flood-load-status', 'Yük testi durumu: ' + (snap.status || '-') + ' · Run: ' + (snap.run_id || activeLoadRunId || '-'));

    var summary = '<div class="g3" style="margin-bottom:8px">' +
      '<div class="tool-stat"><div class="v">' + fmt(totals.total_requests || 0) + '</div><div class="k">Toplam istek</div></div>' +
      '<div class="tool-stat"><div class="v">' + fmt(totals.responses || 0) + '</div><div class="k">Yanıt</div></div>' +
      '<div class="tool-stat"><div class="v">' + fmt(totals.connection_errors || 0) + '</div><div class="k">Bağlantı hatası</div></div>' +
      '<div class="tool-stat"><div class="v">' + pct(totals.connection_error_rate) + '</div><div class="k">Hata oranı</div></div>' +
      '</div>';
    summary += '<div class="dim" style="margin:6px 0">HTTP durum dağılımı: ' +
      Object.keys(dist).sort().map(function (k) { return esc(k) + '=' + esc(dist[k]); }).join(' · ') + '</div>';
    summary += '<div class="dim" style="margin:6px 0">CPU: ' + (lastMetric && lastMetric.cpu_percent != null ? esc(lastMetric.cpu_percent) + '%' : '-') +
      ' · Bellek: ' + (lastMetric && lastMetric.memory_percent != null ? esc(lastMetric.memory_percent) + '%' : '-') +
      (metrics.configure_error ? ' · Metrik yapılandırma: ' + esc(metrics.configure_error) : '') + '</div>';
    var stageRows = stages.map(function (s) {
      var lat = s.latency || {};
      var sd = s.status_distribution || {};
      return [s.index, s.concurrency, s.duration_sec, s.status,
        sd['200'] != null ? sd['200'] : '-', sd['429'] != null ? sd['429'] : '-',
        sd['503'] != null ? sd['503'] : '-', lat.avg_ms != null ? lat.avg_ms : '-',
        lat.p95_ms != null ? lat.p95_ms : '-', pct(s.connection_error_rate),
        s.protection_detected ? 'EVET' : 'hayır', (s.protection_markers || []).join(', ')];
    });
    summary += table(['Aşama', 'Eşz.', 'Sn', 'Durum', '200', '429', '503', 'Ort. ms', 'P95 ms', 'Hata %', 'WAF/CAPTCHA', 'Belirteç'], stageRows, 'Henüz aşama verisi yok.');
    setHTML('load-summary', summary);
    setText('load-result', pretty({
      status: snap.status, run_id: snap.run_id, target_url: snap.target_url,
      totals: snap.totals, warnings: snap.warnings, protection_detected: snap.protection_detected,
      protection_markers: snap.protection_markers, stopped_reason: snap.stopped_reason,
      reason: snap.reason, error: snap.error,
      stages: stages, metrics_supported: metrics.enabled, metrics_samples: msamples.length,
      note: snap.note || snap.safety_note
    }));
    drawLoadChart(snap);
  }

  function nearestSample(samples, ts) {
    if (!samples || !samples.length || ts == null) return null;
    var best = null, bestDiff = Infinity;
    samples.forEach(function (s) {
      var t = Date.parse(s.at || '');
      if (isNaN(t)) return;
      var d = Math.abs(t - ts);
      if (d < bestDiff) { bestDiff = d; best = s; }
    });
    return bestDiff <= 2500 ? best : (bestDiff < Infinity ? best : null);
  }

  function drawLoadChart(snap) {
    var canvas = $('load-chart');
    if (!canvas) return;
    var timeline = Array.isArray(snap.timeline) ? snap.timeline : [];
    var metrics = (snap.metrics && Array.isArray(snap.metrics.samples)) ? snap.metrics.samples : [];
    if (!timeline.length && !metrics.length) {
      if (window.Chart && loadChart) { loadChart.destroy(); loadChart = null; }
      var ctx0 = canvas.getContext('2d');
      if (ctx0) { ctx0.clearRect(0, 0, canvas.width, canvas.height); }
      return;
    }
    var labels = [];
    var seen = {};
    var addLabel = function (at, sec) {
      var key = at || ('t' + sec);
      if (seen[key]) return;
      seen[key] = true;
      labels.push({ key: key, at: at, sec: sec });
    };
    timeline.forEach(function (s) { addLabel(s.at, s.second); });
    metrics.forEach(function (m) { addLabel(m.at, m.second); });
    labels.sort(function (a, b) {
      var ta = Date.parse(a.at || ''), tb = Date.parse(b.at || '');
      if (!isNaN(ta) && !isNaN(tb)) return ta - tb;
      return (a.sec || 0) - (b.sec || 0);
    });
    var avgData = [], p95Data = [], errData = [], cpuData = [], memData = [];
    labels.forEach(function (l) {
      var ts = Date.parse(l.at || '');
      var s = timeline.length ? nearestSample(timeline, ts) : null;
      if (!s && l.sec != null) s = timeline.find(function (x) { return String(x.second) === String(l.sec); }) || null;
      var m = metrics.length ? nearestSample(metrics, ts) : null;
      avgData.push(s && s.latency && s.latency.avg_ms != null ? Number(s.latency.avg_ms) : null);
      p95Data.push(s && s.latency && s.latency.p95_ms != null ? Number(s.latency.p95_ms) : null);
      errData.push(s && s.connection_error_rate != null ? Number(s.connection_error_rate) * 100 : null);
      cpuData.push(m && m.cpu_percent != null ? Number(m.cpu_percent) : null);
      memData.push(m && m.memory_percent != null ? Number(m.memory_percent) : null);
    });
    var labelTexts = labels.map(function (l, i) { return l.sec != null ? (l.sec + 's') : String(i); });
    var datasets = [
      { label: 'Ort. gecikme (ms)', data: avgData, borderColor: '#3b82f6', backgroundColor: 'rgba(59,130,246,.12)', tension: 0.2, yAxisID: 'y' },
      { label: 'P95 gecikme (ms)', data: p95Data, borderColor: '#8b5cf6', tension: 0.2, yAxisID: 'y' },
      { label: 'Bağlantı hata %', data: errData, borderColor: '#ef4444', tension: 0.2, yAxisID: 'y1' }
    ];
    if (metrics.some(function (m) { return m.cpu_percent != null; })) {
      datasets.push({ label: 'CPU %', data: cpuData, borderColor: '#f59e0b', borderDash: [4, 3], tension: 0.2, yAxisID: 'y1' });
    }
    if (metrics.some(function (m) { return m.memory_percent != null; })) {
      datasets.push({ label: 'Bellek %', data: memData, borderColor: '#10b981', borderDash: [4, 3], tension: 0.2, yAxisID: 'y1' });
    }
    if (window.Chart) {
      if (loadChart) {
        loadChart.data.labels = labelTexts;
        loadChart.data.datasets.forEach(function (ds, i) { if (datasets[i]) ds.data = datasets[i].data; });
        loadChart.update('none');
      } else {
        loadChart = new window.Chart(canvas, {
          type: 'line',
          data: { labels: labelTexts, datasets: datasets },
          options: {
            responsive: false, animation: false, parsing: false, spanGaps: true,
            plugins: { legend: { labels: { color: '#cbd5e1', boxWidth: 12 } } },
            scales: {
              x: { ticks: { color: '#94a3b8', maxTicksLimit: 12 }, grid: { color: 'rgba(148,163,184,.15)' } },
              y: { position: 'left', ticks: { color: '#94a3b8' }, grid: { color: 'rgba(148,163,184,.15)' }, title: { display: true, text: 'ms', color: '#94a3b8' } },
              y1: { position: 'right', min: 0, max: 100, ticks: { color: '#94a3b8' }, grid: { drawOnChartArea: false }, title: { display: true, text: '%', color: '#94a3b8' } }
            }
          }
        });
      }
      return;
    }
    // Chart.js henüz yüklenmediyse basit yedek çizim (ms ve % eğrisi).
    var ctx = canvas.getContext('2d');
    if (!ctx) return;
    var w = canvas.width, h = canvas.height, pad = 34;
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = 'rgba(148,163,184,.35)';
    ctx.beginPath(); ctx.moveTo(pad, 10); ctx.lineTo(pad, h - pad); ctx.lineTo(w - 10, h - pad); ctx.stroke();
    var series = [
      { data: avgData, color: '#3b82f6' },
      { data: p95Data, color: '#8b5cf6' },
      { data: errData, color: '#ef4444' }
    ];
    series.forEach(function (sr) {
      var max = 1;
      sr.data.forEach(function (v) { if (v != null && v > max) max = v; });
      ctx.strokeStyle = sr.color;
      ctx.beginPath();
      var started = false;
      sr.data.forEach(function (v, i) {
        if (v == null) return;
        var x = pad + (labels.length <= 1 ? 0 : (w - pad - 20) * i / (labels.length - 1));
        var y = (h - pad) - ((h - pad - 14) * Math.min(1, v / max));
        if (!started) { ctx.moveTo(x, y); started = true; } else { ctx.lineTo(x, y); }
      });
      ctx.stroke();
    });
  }

  async function loadLoadHarnessStatus() {
    try {
      var j = await getJSON('/api/loadtest/status');
      if (j.available === false && j.status === 'unavailable') {
        setText('load-status', 'Modül kullanılamıyor: ' + errorText(j));
        return;
      }
      var c = j.caps || {};
      setText('load-status',
        'Allowlist: ' + (j.allowlist_loaded ? 'yüklendi (' + (j.allowed_hosts || []).join(', ') + ')' : 'YOK (' + (j.allowlist_error || '-') + ')') +
        '\nSert sınırlar: max eşzamanlılık=' + (c.max_concurrency || '-') +
        ' · max RPS=' + (c.max_rps || '-') +
        ' · max aşama=' + (c.max_stages || '-') +
        ' · aşama süresi<=' + (c.max_stage_duration_sec || '-') + 'sn' +
        ' · toplam<=' + (c.max_total_duration_sec || '-') + 'sn' +
        '\nNot: ' + (j.safety_note || 'Kontrollü/allowlist sınırlı test; sınırsız DDoS değildir.'));
      if (j.active_run && j.active_run.run_id) {
        activeLoadRunId = j.active_run.run_id;
        pollLoadHarness(j.active_run.run_id);
      }
    } catch (e) {
      setText('load-status', 'İstek hatası: ' + e.message);
    }
  }

  async function loadHarnessPreflight() {
    setText('load-status', 'Ön kontrol yapılıyor...');
    try {
      var j = await postJSON('/api/loadtest/preflight', loadPayload());
      setText('load-result', pretty(j));
      setText('load-status', j.status === 'ok'
        ? 'Ön kontrol başarılı: ' + j.target_url + ' · aşamalar: ' + (j.stages || []).map(function (s) { return s.concurrency + 'x' + s.duration_sec + 's'; }).join(', ')
        : 'Ön kontrol reddedildi: ' + errorText(j));
    } catch (e) {
      setText('load-status', 'İstek hatası: ' + e.message);
    }
  }

  async function startLoadHarness() {
    setText('load-status', 'Yük testi başlatılıyor...');
    try {
      var j = await postJSON('/api/loadtest/start', loadPayload());
      setText('load-result', pretty(j));
      if (j.status === 'started' && j.run_id) {
        activeLoadRunId = j.run_id;
        setText('load-status', 'Yük testi başladı: ' + j.run_id);
        if (j.snapshot) renderLoadSnapshot(j.snapshot);
        pollLoadHarness(j.run_id);
      } else {
        setText('load-status', 'Başlatılamadı: ' + errorText(j));
      }
    } catch (e) {
      setText('load-status', 'İstek hatası: ' + e.message);
    }
  }

  function pollLoadHarness(runId) {
    stopLoadPoll();
    if (!runId) return;
    activeLoadRunId = runId;
    var tick = async function () {
      try {
        var snap = await getJSON('/api/loadtest/run/' + encodeURIComponent(runId));
        if (snap && snap.run_id) {
          renderLoadSnapshot(snap);
          if (['queued', 'running'].indexOf(String(snap.status)) < 0) {
            stopLoadPoll();
            await loadPreventionPlan();
          }
        }
      } catch (e) { /* geçici ağ hatası */ }
    };
    tick();
    loadPollTimer = setInterval(tick, 1000);
  }

  async function stopLoadHarness() {
    if (!activeLoadRunId) {
      try {
        var runs = await getJSON('/api/loadtest/runs');
        var active = (runs.runs || []).find(function (r) { return r && (r.status === 'running' || r.status === 'queued'); });
        if (active) activeLoadRunId = active.run_id;
      } catch (e) { /* yoksay */ }
    }
    if (!activeLoadRunId) { setText('load-status', 'Durdurulacak çalışan yük testi yok.'); return; }
    try {
      var j = await postJSON('/api/loadtest/stop/' + encodeURIComponent(activeLoadRunId), {});
      setText('load-status', 'Durdurma istendi: ' + (j.status || errorText(j)));
    } catch (e) {
      setText('load-status', 'İstek hatası: ' + e.message);
    }
  }

  async function loadHarnessEmergencyStop() {
    try {
      var j = await postJSON('/api/loadtest/emergency-stop', {});
      stopLoadPoll();
      var status = (j && j.status) ? j.status : '-';
      var stoppedCount = (j && j.count != null) ? j.count : 0;
      var line = 'ACİL DURDURMA: ' + status + ' · durdurulan: ' + stoppedCount;
      if (j && j.remaining != null && Number(j.remaining) > 0) line += ' · kalan: ' + j.remaining;
      setText('load-status', line);
      setText('flood-load-status', line);
    } catch (e) {
      setText('load-status', 'Acil durdurma isteği hatası: ' + e.message);
      setText('flood-load-status', 'Acil durdurma isteği hatası: ' + e.message);
    }
  }
  window.loadLoadHarnessStatus = loadLoadHarnessStatus;
  window.loadHarnessPreflight = loadHarnessPreflight;
  window.startLoadHarness = startLoadHarness;
  window.stopLoadHarness = stopLoadHarness;
  window.loadHarnessEmergencyStop = loadHarnessEmergencyStop;

  // ------------------------------------------------------------------- MITM
  async function loadMitmAudits() {
    try {
      var j = await getJSON('/api/mitm/audits');
      var audits = Array.isArray(j.audits) ? j.audits : [];
      var rows = audits.map(function (a) {
        var gw = a.gateway || {}, dns = a.dns || {};
        return [a.target, a.audited_at, a.findings_count,
          (gw.status || '-') + (gw.mismatch ? ' (uyumsuz)' : ''),
          (dns.status || '-') + (dns.mismatch ? ' (uyumsuz)' : ''),
          a.status];
      });
      var findings = [];
      audits.slice(-5).forEach(function (a) {
        (a.findings || []).forEach(function (f) {
          findings.push([a.audited_at, f.severity, f.type, f.target, f.detail || f.evidence]);
        });
      });
      var html = table(['Hedef', 'Denetim zamanı', 'Bulgu', 'Gateway', 'DNS', 'Durum'], rows, 'Henüz MITM denetimi yok.');
      if (findings.length) {
        html += '<div class="dim" style="margin:8px 0 4px">Son bulgular:</div>' +
          table(['Zaman', 'Önem', 'Tür', 'Hedef', 'Ayrıntı'], findings.map(function (r) {
            return [r[0], { html: sevTag(r[1]) }, r[2], r[3], r[4]];
          }));
      }
      setHTML('mitm-audits', html);
    } catch (e) {
      setHTML('mitm-audits', '<div class="err">İstek hatası: ' + esc(e.message) + '</div>');
    }
  }

  async function loadMitmStatus() {
    try {
      var j = await getJSON('/api/mitm/status');
      var mon = await getJSON('/api/mitm/monitor/status');
      var html = 'Pasif/salt-okunur: ' + (j.passive_only ? 'evet' : '-') +
        ' · Trafik değiştirme: ' + (j.no_traffic_modification ? 'yok' : '-') +
        '\nBeklenen gateway: ' + ((j.expected_gateways || []).join(', ') || '(tanımlı değil)') +
        '\nBeklenen DNS: ' + ((j.expected_dns || []).join(', ') || '(tanımlı değil)') +
        '\nİzlenen endpoint: ' + ((j.monitored_endpoints || []).join(', ') || '(tanımlı değil)') +
        '\nPeriyodik izleme: ' + (mon.active ? 'AKTİF · ' + (mon.interval_sec || '-') + 'sn · run=' + (mon.runs || 0) : 'kapalı');
      if (mon.last_error) html += '\nSon hata: ' + mon.last_error;
      setText('mitm-status', html);
      await loadMitmAudits();
    } catch (e) {
      setText('mitm-status', 'İstek hatası: ' + e.message);
    }
  }

  function mitmPayload() {
    var endpoints = val('mitm-endpoints').split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    return {
      target: val('mitm-target') || '127.0.0.1',
      endpoints: endpoints.length ? endpoints : null,
      interval: parseInt(val('mitm-interval') || '60', 10),
      consent: checked('mitm-consent'),
      authorized: checked('mitm-authorized')
    };
  }

  async function runMitmAudit() {
    setText('mitm-status', 'Pasif denetim çalışıyor...');
    try {
      var j = await postJSON('/api/mitm/audit', mitmPayload());
      setText('mitm-result', pretty(j));
      setText('mitm-status', j.status === 'completed'
        ? 'Denetim tamamlandı · bulgu=' + (j.findings_count || 0) + ' · pasif/salt-okunur'
        : 'Denetim yapılamadı: ' + errorText(j));
      await loadMitmAudits();
      if (j.status === 'completed') await loadPreventionPlan();
    } catch (e) {
      setText('mitm-status', 'İstek hatası: ' + e.message);
    }
  }

  async function startMitmMonitor() {
    setText('mitm-status', 'Periyodik izleme başlatılıyor...');
    try {
      var j = await postJSON('/api/mitm/monitor/start', mitmPayload());
      setText('mitm-result', pretty(j));
      setText('mitm-status', j.status === 'started'
        ? 'Periyodik pasif izleme başladı · ' + (j.interval_sec || '-') + 'sn'
        : 'İzleme başlatılamadı: ' + errorText(j));
      await loadMitmStatus();
    } catch (e) {
      setText('mitm-status', 'İstek hatası: ' + e.message);
    }
  }

  async function stopMitmMonitor() {
    try {
      var j = await postJSON('/api/mitm/monitor/stop', {});
      setText('mitm-result', pretty(j));
      setText('mitm-status', j.status === 'stopped' ? 'Periyodik izleme durduruldu.' : 'İzleme durumu: ' + (j.status || errorText(j)));
      await loadMitmStatus();
    } catch (e) {
      setText('mitm-status', 'İstek hatası: ' + e.message);
    }
  }
  window.loadMitmStatus = loadMitmStatus;
  window.loadMitmAudits = loadMitmAudits;
  window.runMitmAudit = runMitmAudit;
  window.startMitmMonitor = startMitmMonitor;
  window.stopMitmMonitor = stopMitmMonitor;

  // ------------------------------------------------------------------- init
  function init() {
    loadPreventionPlan();
    loadPhishingStatus();
    loadMitmStatus();
    loadLoadHarnessStatus();
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
