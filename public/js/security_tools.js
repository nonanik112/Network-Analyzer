/* public/js/security_tools.js — Sniffnet, NetSoc ve yeni güvenlik araçları */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (m) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m];
    });
  }

  function fmt(v) {
    if (v === null || v === undefined || v === '') return '—';
    return esc(v);
  }

  async function postJSON(url, body) {
    var res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    });
    var text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { status: 'error', error: 'invalid_json', message: text.slice(0, 200) }; }
  }

  async function getJSON(url) {
    var res = await fetch(url, { cache: 'no-store' });
    return res.json();
  }

  function riskClass(risk) {
    return 'risk-' + String(risk || 'info').toLowerCase();
  }

  function table(headers, rows) {
    if (!rows || !rows.length) return '<div class="dim" style="padding:6px 0">Kayıt yok.</div>';
    var head = headers.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('');
    var body = rows.map(function (r) {
      return '<tr>' + r.map(function (c, i) {
        var raw = c && typeof c === 'object' && c.html;
        return '<td>' + (raw ? c.html : fmt(c)) + '</td>';
      }).join('') + '</tr>';
    }).join('');
    return '<table class="htable"><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table>';
  }

  function statCards(items) {
    return items.map(function (it) {
      return '<div class="tool-stat"><div class="v">' + fmt(it.v) + '</div><div class="k">' + esc(it.k) + '</div></div>';
    }).join('');
  }

  // ------------------------------------------------------------ navigation
  var GROUPS = {
    'İzleme': ['monitor', 'wireshark', 'sniffnet', 'logs'],
    'Keşif': ['network', 'devices', 'nmap', 'ports', 'ping', 'traceroute', 'http', 'dns', 'discoveryplus', 'recon'],
    'Güvenlik': ['vulnerability', 'nessus', 'security', 'findings', 'compliance', 'authz', 'mfa', 'assets', 'malware', 'dr', 'impact'],
    'Saldırı / Test': ['attack', 'payload', 'auxiliary', 'exploit', 'flood', 'remote', 'remoteadmin', 'xss', 'stress', 'terminal', 'pentest', 'shannon', 'drill'],
    'OSINT': ['osint', 'osinthunter', 'netsoc', 'destroy'],
    'Araçlar / Rapor': ['tools', 'kurulum', 'report', 'baseline', 'stego', 'hashcrack', 'wireless', 'proxy', 'rehber']
  };
  // Sidebar bu tek kaynaktan gruplama yapar.
  window.NAV_GROUPS = GROUPS;

  function tabLabel(tab) {
    var clone = tab.cloneNode(true);
    var icon = clone.querySelector('.icon');
    if (icon) icon.remove();
    return clone.textContent.replace(/\s+/g, ' ').trim();
  }

  function goTab(key) {
    var tab = document.querySelector('.tab[data-tab="' + key + '"]');
    if (!tab) return;
    document.querySelectorAll('.tab').forEach(function (t) { t.classList.remove('on'); });
    document.querySelectorAll('.page').forEach(function (p) { p.classList.remove('on'); });
    tab.classList.add('on');
    var page = $('p-' + key);
    if (page) page.classList.add('on');
    if (key === 'sniffnet') window.sniffRefresh();
    if (key === 'baseline') window.baselineLoad?.();
    if (key === 'report') window.reportRefreshAvailability?.();
    if (key === 'mfa') { window.loadMfaStatus?.(); window.loadMfaPlaybook?.(); }
    if (key === 'destroy') window.loadDestroyStatus?.();
    if (key === 'proxy') window.loadProxyStatus?.();
    if (key === 'drill') { window.loadDrillStatus?.(); window.loadDrillRuns?.(); }
    if (key === 'recon') { window.loadReconStatus?.(); window.loadReconResults?.(); }
    if (key === 'attack') { window.loadAttackStatus?.(); window.loadAttackResults?.(); }
    if (key === 'rehber') window.loadSectionGuide?.();
    if (key === 'compliance') { window.loadPhishingStatus?.(); window.loadMitmStatus?.(); window.loadPreventionPlan?.(); }
    if (key === 'findings') window.loadPreventionPlan?.();
    if (key === 'stress') window.loadLoadHarnessStatus?.();
    if (key === 'flood') window.loadLoadHarnessStatus?.();
    window.scrollTo(0, 0);
  }
  window.goTab = goTab;

  function initSectionJump() {
    var sel = $('section-jump');
    if (!sel) return;
    var tabs = Array.prototype.slice.call(document.querySelectorAll('.tab[data-tab]'));
    var byKey = {};
    tabs.forEach(function (t) { byKey[t.dataset.tab] = t; });
    var used = {};

    Object.keys(GROUPS).forEach(function (group) {
      var keys = GROUPS[group].filter(function (k) { return byKey[k]; });
      if (!keys.length) return;
      var og = document.createElement('optgroup');
      og.label = group;
      keys.forEach(function (k) {
        used[k] = true;
        var opt = document.createElement('option');
        opt.value = k;
        opt.textContent = tabLabel(byKey[k]);
        og.appendChild(opt);
      });
      sel.appendChild(og);
    });

    var rest = tabs.filter(function (t) { return !used[t.dataset.tab]; });
    if (rest.length) {
      var og2 = document.createElement('optgroup');
      og2.label = 'Diğer';
      rest.forEach(function (t) {
        var opt = document.createElement('option');
        opt.value = t.dataset.tab;
        opt.textContent = tabLabel(t);
        og2.appendChild(opt);
      });
      sel.appendChild(og2);
    }

    sel.addEventListener('change', function () {
      if (sel.value) goTab(sel.value);
      sel.value = '';
    });
  }

  // --------------------------------------------------------------- sniffnet
  async function sniffRefresh() {
    var status = $('sniff-status');
    if (status) status.textContent = 'Güncelleniyor...';
    try {
      var j = await getJSON('/api/sniffnet/overview');
      if (j.status !== 'ok') {
        if (status) status.textContent = 'Hata: ' + (j.message || j.error || j.reason || 'bilinmiyor');
        return;
      }
      var s = j.summary || {};
      var stats = $('sniff-stats');
      if (stats) {
        stats.innerHTML = statCards([
          { v: s.connections, k: 'Bağlantı' },
          { v: s.established, k: 'Kurulu TCP' },
          { v: s.listening, k: 'Dinleyen' },
          { v: s.unique_remote_hosts, k: 'Uzak host' },
          { v: (j.capture || {}).packets_total || 0, k: 'Yakalanan paket' },
          { v: (s.exposed_admin_ports || []).length, k: 'Yönetim portu' }
        ]);
      }

      var capture = $('sniff-capture');
      if (capture) {
        var c = j.capture || {};
        capture.textContent = [
          'Yakalama      : ' + (c.capturing ? 'AKTİF' : 'kapalı'),
          'Backend       : ' + (c.backend || '—'),
          'Arayüz        : ' + (c.interface || '—'),
          'Filtre        : ' + (c.filter || '—'),
          'Başlangıç     : ' + (c.started_at || '—'),
          'Paket toplam  : ' + (c.packets_total || 0),
          'Tampon        : ' + (c.captured_buffer || 0) + ' kayıt'
        ].join('\n');
      }

      var ifaces = $('sniff-ifaces');
      if (ifaces) {
        ifaces.innerHTML = table(['Ad', 'Durum', 'IP', 'MAC', 'Hız', 'Gateway'], (j.interfaces || []).map(function (i) {
          return [i.name, i.status, (i.ips || []).join(', '), i.mac, i.speed, i.gateway];
        }));
      }

      var protos = $('sniff-protocols');
      if (protos) {
        var rows = (j.protocols || []).map(function (p) {
          return '<div style="display:flex;align-items:center;gap:8px;margin:3px 0">' +
            '<span style="width:52px">' + fmt(p.proto) + '</span>' +
            '<span style="flex:1;background:var(--bg3);border-radius:4px;height:10px;overflow:hidden">' +
            '<span style="display:block;height:100%;width:' + Math.max(0, Math.min(100, p.percent || 0)) + '%;background:var(--c)"></span></span>' +
            '<span style="width:82px;text-align:right">' + fmt(p.count) + ' · ' + fmt(p.percent) + '%</span></div>';
        }).join('');
        protos.innerHTML = rows || '<span class="dim">Protokol verisi yok.</span>';
      }

      var top = $('sniff-top');
      if (top) {
        top.innerHTML = table(['Uzak host', 'Bağlantı'], (j.top_remote || []).map(function (r) {
          return [r.host, r.connections];
        }));
      }

      var conns = $('sniff-conns');
      if (conns) {
        conns.innerHTML = table(['Proto', 'Yerel', 'Uzak', 'Durum', 'PID'], (j.connections || []).slice(0, 250).map(function (c) {
          return [c.proto, c.local, c.remote, c.state, c.pid];
        }));
      }

      var t = new Date(j.generated_at || Date.now());
      if (status) status.textContent = 'Son güncelleme: ' + t.toLocaleTimeString() + ' · salt okunur';
    } catch (e) {
      if (status) status.textContent = 'İstek hatası: ' + e.message;
    }
  }
  window.sniffRefresh = sniffRefresh;

  // ----------------------------------------------------------------- netsoc
  async function netsocSearch() {
    var user = ($('netsoc-user') || {}).value || '';
    var consent = ($('netsoc-consent') || {}).checked || false;
    var status = $('netsoc-status');
    var box = $('netsoc-result');
    user = user.trim();
    if (!user) { if (status) status.textContent = 'Kullanıcı adı girin.'; return; }
    if (status) status.textContent = 'Sorgulanıyor...';
    var btn = $('netsoc-btn');
    if (btn) btn.disabled = true;
    try {
      var j = await postJSON('/api/osinthunter/social', {
        value: user, consent: consent, authorized: consent, options: { limit: 25 }
      });
      if (j.status !== 'ok') {
        if (box) {
          box.style.display = 'block';
          box.innerHTML = '<span class="err">' + fmt(j.error || j.status) + '</span>' +
            (j.detail ? '<div class="dim">' + fmt(j.detail) + '</div>' : '');
        }
        if (status) status.textContent = '';
        return;
      }
      if (status) status.textContent = j.summary.found + ' profil bulundu · ' + j.checked + ' platform tarandı';
      if (!box) return;
      box.style.display = 'block';
      var html = '<div class="g3" style="margin-bottom:10px">' + statCards([
        { v: j.summary.found, k: 'Bulundu' },
        { v: j.summary.not_found, k: 'Yok' },
        { v: j.summary.unknown, k: 'Doğrulanamadı' }
      ]) + '</div>';
      html += table(['Platform', 'URL', 'HTTP', 'Başlık'], (j.profiles || []).map(function (p) {
        return [p.label || p.platform,
          { html: '<a href="' + esc(p.url) + '" target="_blank" rel="noopener noreferrer">' + esc(p.url) + '</a>' },
          p.http_status, p.title];
      }));
      if ((j.unknown_sites || []).length) {
        html += '<div class="dim" style="margin-top:10px">Doğrulanamayan platformlar: ' +
          esc(j.unknown_sites.map(function (u) { return u.site + ' (' + u.reason + ')'; }).join(', ')) + '</div>';
      }
      box.innerHTML = html;
    } catch (e) {
      if (status) status.textContent = 'İstek hatası: ' + e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  }
  window.netsocSearch = netsocSearch;

  // ------------------------------------------------------------- remote admin
  async function remoteAdminScan() {
    var target = ($('ra-target') || {}).value || '';
    var ports = ($('ra-ports') || {}).value || '';
    var consent = ($('ra-consent') || {}).checked || false;
    var status = $('ra-status');
    var box = $('ra-result');
    target = target.trim();
    if (!target) { if (status) status.textContent = 'Hedef girin.'; return; }
    if (!consent) { if (status) status.textContent = 'Önce yetki onayını işaretleyin.'; return; }
    if (status) status.textContent = 'Taranıyor...';
    var btn = $('ra-btn');
    if (btn) btn.disabled = true;
    try {
      var j = await postJSON('/api/remoteadmin/scan', {
        target: target, ports: ports.trim() || null, consent: true, authorized: true, timeout: 1.5
      });
      if (j.status !== 'ok') {
        if (status) status.textContent = '';
        if (box) {
          box.style.display = 'block';
          box.innerHTML = '<span class="err">' + fmt(j.error || j.status) + '</span>' +
            (j.detail ? '<div class="dim">' + fmt(typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail)) + '</div>' : '');
        }
        return;
      }
      if (status) status.textContent = j.open_count + ' açık port · ' + j.verdict;
      if (!box) return;
      box.style.display = 'block';
      var html = '<div class="g3" style="margin-bottom:10px">' + statCards([
        { v: j.open_count, k: 'Açık port' },
        { v: j.filtered_count, k: 'Filtreli' },
        { v: j.summary.high + j.summary.critical, k: 'Yüksek/kritik' }
      ]) + '</div>';
      html += table(['Port', 'Servis', 'Risk', 'Banner', 'Not'], (j.open_ports || []).map(function (p) {
        return [p.port, p.service,
          { html: '<span class="' + riskClass(p.risk) + '">' + esc(p.risk) + '</span>' },
          p.banner || '—', p.note];
      }));
      html += '<div class="dim" style="margin-top:8px">' + fmt(j.note) + '</div>';
      box.innerHTML = html;
    } catch (e) {
      if (status) status.textContent = 'İstek hatası: ' + e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  }
  window.remoteAdminScan = remoteAdminScan;

  // -------------------------------------------------------------------- xss
  async function xssTest() {
    var url = ($('xss-url') || {}).value || '';
    var params = ($('xss-params') || {}).value || '';
    var consent = ($('xss-consent') || {}).checked || false;
    var status = $('xss-status');
    var box = $('xss-result');
    url = url.trim();
    if (!url) { if (status) status.textContent = 'URL girin.'; return; }
    if (!consent) { if (status) status.textContent = 'Önce yetki onayını işaretleyin.'; return; }
    if (status) status.textContent = 'Test ediliyor...';
    var btn = $('xss-btn');
    if (btn) btn.disabled = true;
    try {
      var list = params.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      var j = await postJSON('/api/xss/reflect', {
        url: url, params: list, consent: true, authorized: true
      });
      if (j.status !== 'ok') {
        if (status) status.textContent = '';
        if (box) {
          box.style.display = 'block';
          box.innerHTML = '<span class="err">' + fmt(j.error || j.status) + '</span>' +
            (j.detail ? '<div class="dim">' + fmt(typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail)) + '</div>' : '');
        }
        return;
      }
      if (status) status.textContent = j.verdict + ' · ' + j.summary.tested + ' parametre';
      if (!box) return;
      box.style.display = 'block';
      var html = '<div class="g3" style="margin-bottom:10px">' + statCards([
        { v: j.summary.reflected_raw, k: 'Ham yansıma' },
        { v: j.summary.reflected_encoded, k: 'Kodlanmış' },
        { v: j.summary.not_reflected, k: 'Yansımadı' }
      ]) + '</div>';
      html += table(['Parametre', 'Durum', 'HTTP', 'Content-Type', 'Kanıt'], (j.findings || []).map(function (f) {
        var cls = f.state === 'reflected_raw' ? 'err' : (f.state === 'error' ? 'warn' : 'dim');
        return [f.param, { html: '<span class="' + cls + '">' + esc(f.state) + '</span>' },
          f.http_status, f.content_type, f.evidence || f.error];
      }));
      html += '<div class="dim" style="margin-top:8px">' + fmt(j.note) + '</div>';
      box.innerHTML = html;
    } catch (e) {
      if (status) status.textContent = 'İstek hatası: ' + e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  }
  window.xssTest = xssTest;

  // ------------------------------------------------------------------ stego
  async function stegoAnalyze() {
    var input = $('stego-file');
    var status = $('stego-status');
    var box = $('stego-result');
    var file = input && input.files && input.files[0];
    if (!file) { if (status) status.textContent = 'Dosya seçin.'; return; }
    if (file.size > 20 * 1024 * 1024) { if (status) status.textContent = 'Dosya 20 MB sınırını aşıyor.'; return; }
    if (status) status.textContent = 'Okunuyor...';
    var btn = $('stego-btn');
    if (btn) btn.disabled = true;
    try {
      var dataUrl = await new Promise(function (resolve, reject) {
        var fr = new FileReader();
        fr.onload = function () { resolve(fr.result); };
        fr.onerror = function () { reject(new Error('Dosya okunamadı')); };
        fr.readAsDataURL(file);
      });
      if (status) status.textContent = 'Analiz ediliyor...';
      var j = await postJSON('/api/stego/analyze', { filename: file.name, data: dataUrl });
      if (j.status !== 'ok') {
        if (status) status.textContent = '';
        if (box) {
          box.style.display = 'block';
          box.innerHTML = '<span class="err">' + fmt(j.error) + '</span> <span class="dim">' + fmt(j.message) + '</span>';
        }
        return;
      }
      if (status) status.textContent = j.verdict;
      if (!box) return;
      box.style.display = 'block';
      var html = '<div class="g3" style="margin-bottom:10px">' + statCards([
        { v: j.format_label, k: 'Format' },
        { v: (j.size_bytes / 1024).toFixed(1) + ' KB', k: 'Boyut' },
        { v: j.entropy, k: 'Entropi' },
        { v: j.trailing ? (j.trailing.size_bytes + ' B') : '0', k: 'Trailing' }
      ]) + '</div>';
      html += table(['Önem', 'Tür', 'Ayrıntı'], (j.findings || []).map(function (f) {
        return [f.severity, f.type, f.detail];
      }));
      if (j.trailing) {
        if ((j.trailing.embedded_signatures || []).length) {
          html += '<div class="warn" style="margin-top:8px">Gömülü imzalar: ' +
            esc(j.trailing.embedded_signatures.join(', ')) + '</div>';
        }
        if ((j.trailing.sample_strings || []).length) {
          html += '<div class="dim" style="margin-top:8px">Trailing metin örnekleri:</div><pre style="white-space:pre-wrap;margin:4px 0">' +
            esc(j.trailing.sample_strings.join('\n')) + '</pre>';
        }
      }
      if (j.bmp_lsb && j.bmp_lsb.text) {
        html += '<div class="dim" style="margin-top:8px">BMP LSB metni (ilk 400 karakter, yazdırılabilirlik ' +
          esc(j.bmp_lsb.printable_ratio) + '):</div><pre style="white-space:pre-wrap;margin:4px 0;max-height:180px;overflow:auto">' +
          esc(j.bmp_lsb.text) + '</pre>';
      }
      html += '<div class="dim" style="margin-top:8px">' + fmt(j.note) + '</div>';
      box.innerHTML = html;
    } catch (e) {
      if (status) status.textContent = 'Hata: ' + e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  }
  window.stegoAnalyze = stegoAnalyze;

  // ------------------------------------------------------------- hash crack
  async function loadWordlists() {
    var sel = $('hash-wordlist');
    if (!sel) return;
    try {
      var j = await getJSON('/api/hash/wordlists');
      (j.wordlists || []).forEach(function (w) {
        var opt = document.createElement('option');
        opt.value = w.name;
        opt.textContent = w.name + ' (' + w.lines + ' satır)';
        sel.appendChild(opt);
      });
    } catch (e) { /* sessiz: gömülü liste kullanılır */ }
  }

  async function hashCrack() {
    var hash = ($('hash-input') || {}).value || '';
    var wordsText = ($('hash-words') || {}).value || '';
    var wordlist = ($('hash-wordlist') || {}).value || '';
    var rules = ($('hash-rules') || {}).checked !== false;
    var status = $('hash-status');
    var box = $('hash-result');
    hash = hash.trim();
    if (!hash) { if (status) status.textContent = 'Hash girin.'; return; }
    if (status) status.textContent = 'Deneniyor...';
    var btn = $('hash-btn');
    if (btn) btn.disabled = true;
    try {
      var words = wordsText.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
      var j = await postJSON('/api/hash/crack', {
        hash: hash, words: words, wordlist: wordlist || null, rules: rules
      });
      if (j.status !== 'ok') {
        if (status) status.textContent = '';
        if (box) {
          box.style.display = 'block';
          box.innerHTML = '<span class="err">' + fmt(j.error) + '</span> <span class="dim">' + fmt(j.message) + '</span>';
        }
        return;
      }
      if (status) status.textContent = j.cracked ? 'Parola bulundu.' : 'Sözlükte bulunamadı.';
      if (!box) return;
      box.style.display = 'block';
      var html = '<div class="g3" style="margin-bottom:10px">' + statCards([
        { v: j.algorithm.toUpperCase(), k: 'Algoritma' },
        { v: j.attempts, k: 'Deneme' },
        { v: j.elapsed_ms + ' ms', k: 'Süre' },
        { v: j.candidates, k: 'Aday' }
      ]) + '</div>';
      html += j.cracked
        ? '<div class="ok" style="font-size:16px">Parola: <b>' + esc(j.password) + '</b></div>'
        : '<div class="warn">Parola bu sözlükte bulunamadı.</div>';
      html += '<div class="dim" style="margin-top:6px">Kaynak: ' + fmt(j.wordlist_source) +
        ' · Kurallar: ' + (j.rules_applied ? 'açık' : 'kapalı') + '</div>';
      html += '<div class="dim" style="margin-top:4px">' + fmt(j.note) + '</div>';
      box.innerHTML = html;
    } catch (e) {
      if (status) status.textContent = 'İstek hatası: ' + e.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  }
  window.hashCrack = hashCrack;

  // --------------------------------------------------------------- wireless
  async function wirelessScan() {
    var status = $('wireless-status');
    if (status) status.textContent = 'Taranıyor...';
    try {
      var j = await getJSON('/api/wireless/scan');
      if (j.status !== 'ok') {
        if (status) status.textContent = 'Kullanılamıyor: ' + (j.reason || j.status);
        return;
      }
      var s = j.summary || {};
      var sum = $('wireless-summary');
      if (sum) {
        sum.innerHTML = statCards([
          { v: s.networks || 0, k: 'Ağ' },
          { v: s.open || 0, k: 'Açık' },
          { v: s.wep || 0, k: 'WEP' },
          { v: s.wpa2 || 0, k: 'WPA2' },
          { v: s.wpa3 || 0, k: 'WPA3' },
          { v: s.high_risk || 0, k: 'Yüksek risk' }
        ]);
      }
      var ifaces = $('wireless-ifaces');
      if (ifaces) {
        ifaces.innerHTML = table(['Arayüz', 'Durum', 'SSID', 'Sinyal', 'Güvenlik'], (j.interfaces || []).map(function (i) {
          return [i.name, i.state, i.ssid, i.signal, i.security];
        }));
      }
      var nets = $('wireless-nets');
      if (nets) {
        nets.innerHTML = table(['SSID', 'Güvenlik', 'Şifreleme', 'Sinyal', 'Kanal', 'BSSID', 'Risk'], (j.networks || []).map(function (n) {
          var b = (n.bssids || [])[0] || {};
          return [n.ssid, n.security, n.cipher, b.signal, b.channel, b.bssid,
            { html: '<span class="' + riskClass(n.risk) + '">' + esc(n.risk) + '</span>' }];
        }));
      }
      if (status) status.textContent = (s.networks || 0) + ' ağ · kaynak: ' + (j.source || '—');
    } catch (e) {
      if (status) status.textContent = 'İstek hatası: ' + e.message;
    }
  }
  window.wirelessScan = wirelessScan;

  // ------------------------------------------------------------------ init
  function init() {
    initSectionJump();
    loadWordlists();

    var sniffTab = document.querySelector('.tab[data-tab="sniffnet"]');
    if (sniffTab) sniffTab.addEventListener('click', function () { setTimeout(sniffRefresh, 50); });
    if ($('p-sniffnet') && $('p-sniffnet').classList.contains('on')) sniffRefresh();

    setInterval(function () {
      var page = $('p-sniffnet');
      if (page && page.classList.contains('on') && document.visibilityState === 'visible') sniffRefresh();
    }, 15000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
