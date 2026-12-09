/* OsintHunter — offline dünya haritası (Natural Earth 110m land).
   Dış tile/CDN isteği YOKTUR; veri /js/worldmap.js içinde gömülüdür.
   Kullanım:
     OH_MAP_RENDER(hostElement, [{ lat: 39.0, lon: -77.5, label: '8.8.8.8', sub: 'Ashburn · Google LLC' }])
*/
(function () {
  'use strict';

  var W = 720, H = 360; // 2 birim = 1 derece (720x360 equirectangular)
  var NS = 'http://www.w3.org/2000/svg';
  var landPathCache = null;
  var styleDone = false;

  function injectStyle() {
    if (styleDone) return;
    styleDone = true;
    var css = ''
      + '.ohmap{border:1px solid var(--b,#2a2a4a);border-radius:8px;overflow:hidden;background:#070b14}'
      + '.ohmap-bar{display:flex;align-items:center;gap:8px;padding:6px 10px;background:var(--bg3,#1a1a2e);'
      + 'border-bottom:1px solid var(--b,#2a2a4a);font-family:var(--mono,monospace);font-size:10px;color:var(--td,#6b7b8d);letter-spacing:.5px}'
      + '.ohmap-bar b{color:var(--c,#00d4ff);font-weight:700;letter-spacing:1px}'
      + '.ohmap-bar .sp{margin-left:auto;display:flex;gap:4px}'
      + '.ohmap-bar button{background:transparent;border:1px solid var(--b,#2a2a4a);color:var(--td,#6b7b8d);'
      + 'font-family:var(--mono,monospace);font-size:10px;line-height:1;padding:4px 7px;border-radius:4px;cursor:pointer}'
      + '.ohmap-bar button:hover{border-color:var(--c,#00d4ff);color:var(--c,#00d4ff)}'
      + '.ohmap-body{position:relative;width:100%;aspect-ratio:2/1;min-height:170px}'
      + '.ohmap-body svg{display:block;width:100%;height:100%;cursor:grab;touch-action:none}'
      + '.ohmap-body svg.drag{cursor:grabbing}'
      + '.ohmap-cap{padding:6px 10px;font-family:var(--mono,monospace);font-size:10px;color:var(--t,#c8d6e5);'
      + 'border-top:1px solid var(--b,#2a2a4a);display:flex;flex-wrap:wrap;gap:4px 10px}'
      + '.ohmap-cap .dim{color:var(--td,#6b7b8d)}'
      + '.ohmap-cap .tag{margin-left:auto}'
      + '.ohmap-empty{padding:18px 10px;font-family:var(--mono,monospace);font-size:11px;color:var(--td,#6b7b8d)}'
      + '.ohmap .marker-ring{animation:ohmapPulse 2.4s ease-out infinite;transform-box:fill-box;transform-origin:center}'
      + '@keyframes ohmapPulse{0%{opacity:.85;transform:scale(.55)}70%{opacity:0;transform:scale(2.1)}100%{opacity:0;transform:scale(2.1)}}'
      + '@media (prefers-reduced-motion: reduce){.ohmap .marker-ring{animation:none;opacity:.25}}';
    var st = document.createElement('style');
    st.textContent = css;
    document.head.appendChild(st);
  }

  function buildLandPath() {
    if (landPathCache !== null) return landPathCache;
    var world = window.OH_WORLD;
    if (!world || !Array.isArray(world.land) || !world.land.length) {
      landPathCache = '';
      return '';
    }
    var parts = [];
    for (var r = 0; r < world.land.length; r++) {
      var ring = world.land[r];
      var d = [];
      for (var i = 0; i < ring.length; i += 2) {
        var x = (ring[i] * 0.2 + 360).toFixed(2);
        var y = (180 - ring[i + 1] * 0.2).toFixed(2);
        d.push(x + ' ' + y);
      }
      if (d.length >= 3) parts.push('M' + d.join('L') + 'Z');
    }
    landPathCache = parts.join('');
    return landPathCache;
  }

  function project(lat, lon) {
    return { x: (lon * 2) + 360, y: 180 - (lat * 2) };
  }

  function clampNum(v, lo, hi) { return v < lo ? lo : (v > hi ? hi : v); }

  function render(host, points, title) {
    if (!host) return null;
    injectStyle();
    points = (points || []).filter(function (p) {
      return p && typeof p.lat === 'number' && typeof p.lon === 'number' &&
        isFinite(p.lat) && isFinite(p.lon) && Math.abs(p.lat) <= 90 && Math.abs(p.lon) <= 180;
    });
    host.innerHTML = '';
    if (!points.length) {
      var none = document.createElement('div');
      none.className = 'ohmap-empty';
      none.textContent = 'Konum bilgisi (lat/lon) bulunamadı — harita çizilemiyor.';
      host.appendChild(none);
      return null;
    }
    var land = buildLandPath();
    if (!land) {
      var miss = document.createElement('div');
      miss.className = 'ohmap-empty';
      miss.textContent = 'Harita verisi yüklenemedi (worldmap.js bulunamadı).';
      host.appendChild(miss);
      return null;
    }

    var shell = document.createElement('div');
    shell.className = 'ohmap';
    shell.innerHTML = ''
      + '<div class="ohmap-bar"><b>KONUM HARİTASI</b><span>offline · dış tile yok</span>'
      + '<span class="sp">'
      + '<button type="button" data-act="in" title="Yakınlaştır">+</button>'
      + '<button type="button" data-act="out" title="Uzaklaştır">−</button>'
      + '<button type="button" data-act="reset" title="Sıfırla">⟲</button>'
      + '<button type="button" data-act="png" title="PNG indir">PNG</button>'
      + '</span></div>'
      + '<div class="ohmap-body"></div>'
      + '<div class="ohmap-cap"></div>';

    var body = shell.querySelector('.ohmap-body');
    var cap = shell.querySelector('.ohmap-cap');
    var svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'IP konum haritası: ' + (title || points[0].label || ''));

    // Deniz arka planı
    var sea = document.createElementNS(NS, 'rect');
    sea.setAttribute('x', 0); sea.setAttribute('y', 0);
    sea.setAttribute('width', W); sea.setAttribute('height', H);
    sea.setAttribute('fill', '#070d18');
    svg.appendChild(sea);

    var landG = document.createElementNS(NS, 'g');
    // Graticule (30°)
    for (var lon = -180; lon <= 180; lon += 30) {
      var ln = document.createElementNS(NS, 'line');
      var gx = lon * 2 + 360;
      ln.setAttribute('x1', gx); ln.setAttribute('y1', 0);
      ln.setAttribute('x2', gx); ln.setAttribute('y2', H);
      ln.setAttribute('stroke', '#12203a');
      ln.setAttribute('stroke-width', lon === 0 ? 0.9 : 0.5);
      landG.appendChild(ln);
    }
    for (var lat = -60; lat <= 60; lat += 30) {
      var lt = document.createElementNS(NS, 'line');
      var gy = 180 - lat * 2;
      lt.setAttribute('x1', 0); lt.setAttribute('y1', gy);
      lt.setAttribute('x2', W); lt.setAttribute('y2', gy);
      lt.setAttribute('stroke', lat === 0 ? '#1d3454' : '#12203a');
      lt.setAttribute('stroke-width', lat === 0 ? 0.9 : 0.5);
      landG.appendChild(lt);
    }
    var landEl = document.createElementNS(NS, 'path');
    landEl.setAttribute('d', land);
    landEl.setAttribute('fill', '#16324a');
    landEl.setAttribute('stroke', '#2f6d93');
    landEl.setAttribute('stroke-width', '0.45');
    landEl.setAttribute('stroke-linejoin', 'round');
    landG.appendChild(landEl);
    svg.appendChild(landG);

    var markerG = document.createElementNS(NS, 'g');
    svg.appendChild(markerG);
    body.appendChild(svg);

    var st = { k: 1, tx: 0, ty: 0 };
    var markers = [];

    points.forEach(function (p, idx) {
      var w = project(p.lat, p.lon);
      var g = document.createElementNS(NS, 'g');
      var color = p.color || (idx === 0 ? '#ffb800' : '#00d4ff');

      var ring = document.createElementNS(NS, 'circle');
      ring.setAttribute('r', 6);
      ring.setAttribute('fill', 'none');
      ring.setAttribute('stroke', color);
      ring.setAttribute('stroke-width', 1.2);
      ring.setAttribute('class', 'marker-ring');
      g.appendChild(ring);

      var dot = document.createElementNS(NS, 'circle');
      dot.setAttribute('r', 3.6);
      dot.setAttribute('fill', color);
      dot.setAttribute('stroke', '#02060d');
      dot.setAttribute('stroke-width', 1);
      g.appendChild(dot);

      var label = document.createElementNS(NS, 'text');
      label.setAttribute('x', 0);
      label.setAttribute('y', -9);
      label.setAttribute('text-anchor', 'middle');
      label.setAttribute('font-family', 'JetBrains Mono, Consolas, monospace');
      label.setAttribute('font-size', '9');
      label.setAttribute('fill', '#dce9f5');
      label.setAttribute('stroke', '#02060d');
      label.setAttribute('stroke-width', '2.4');
      label.setAttribute('paint-order', 'stroke');
      label.textContent = p.label || '';
      g.appendChild(label);

      var title = document.createElementNS(NS, 'title');
      title.textContent = [p.label, p.sub].filter(Boolean).join(' — ');
      g.appendChild(title);

      if (p.sub) {
        var sub = document.createElementNS(NS, 'text');
        sub.setAttribute('x', 0);
        sub.setAttribute('y', 11);
        sub.setAttribute('text-anchor', 'middle');
        sub.setAttribute('font-family', 'JetBrains Mono, Consolas, monospace');
        sub.setAttribute('font-size', '7.5');
        sub.setAttribute('fill', '#8fb0c8');
        sub.setAttribute('stroke', '#02060d');
        sub.setAttribute('stroke-width', '2');
        sub.setAttribute('paint-order', 'stroke');
        sub.textContent = p.sub.length > 42 ? p.sub.slice(0, 40) + '…' : p.sub;
        g.appendChild(sub);
      }

      markerG.appendChild(g);
      markers.push({ node: g, x: w.x, y: w.y });
    });

    function apply() {
      landG.setAttribute('transform', 'translate(' + st.tx + ' ' + st.ty + ') scale(' + st.k + ')');
      for (var i = 0; i < markers.length; i++) {
        var m = markers[i];
        m.node.setAttribute('transform',
          'translate(' + (st.k * m.x + st.tx) + ' ' + (st.k * m.y + st.ty) + ')');
      }
    }

    function clampPan() {
      st.tx = clampNum(st.tx, W - W * st.k, 0);
      st.ty = clampNum(st.ty, H - H * st.k, 0);
    }

    function zoomAt(factor, cx, cy) {
      var k2 = clampNum(st.k * factor, 1, 24);
      if (k2 === st.k) return;
      var ratio = k2 / st.k;
      st.tx = cx - ratio * (cx - st.tx);
      st.ty = cy - ratio * (cy - st.ty);
      st.k = k2;
      clampPan();
      apply();
    }

    function userPoint(clientX, clientY) {
      var rect = svg.getBoundingClientRect();
      return {
        x: ((clientX - rect.left) / rect.width) * W,
        y: ((clientY - rect.top) / rect.height) * H,
        rect: rect
      };
    }

    function reset() {
      var p = points[0];
      var w = project(p.lat, p.lon);
      st.k = 2.6;
      st.tx = W / 2 - st.k * w.x;
      st.ty = H / 2 - st.k * w.y;
      clampPan();
      apply();
    }

    // İlk noktaya odaklan
    reset();

    // Zoom / pan / export
    shell.querySelector('.ohmap-bar').addEventListener('click', function (e) {
      var act = e.target && e.target.getAttribute('data-act');
      if (!act) return;
      if (act === 'in') zoomAt(1.4, W / 2, H / 2);
      else if (act === 'out') zoomAt(1 / 1.4, W / 2, H / 2);
      else if (act === 'reset') reset();
      else if (act === 'png') exportPng();
    });

    svg.addEventListener('wheel', function (e) {
      e.preventDefault();
      var u = userPoint(e.clientX, e.clientY);
      zoomAt(e.deltaY < 0 ? 1.22 : 1 / 1.22, u.x, u.y);
    }, { passive: false });

    var drag = null;
    svg.addEventListener('pointerdown', function (e) {
      drag = { x: e.clientX, y: e.clientY, tx: st.tx, ty: st.ty };
      svg.classList.add('drag');
      if (svg.setPointerCapture) { try { svg.setPointerCapture(e.pointerId); } catch (err) {} }
    });
    svg.addEventListener('pointermove', function (e) {
      if (!drag) return;
      var rect = svg.getBoundingClientRect();
      st.tx = drag.tx + ((e.clientX - drag.x) / rect.width) * W;
      st.ty = drag.ty + ((e.clientY - drag.y) / rect.height) * H;
      clampPan();
      apply();
    });
    function endDrag() { drag = null; svg.classList.remove('drag'); }
    svg.addEventListener('pointerup', endDrag);
    svg.addEventListener('pointercancel', endDrag);
    svg.addEventListener('pointerleave', endDrag);

    function exportPng() {
      try {
        var clone = svg.cloneNode(true);
        clone.setAttribute('xmlns', NS);
        clone.setAttribute('width', W * 2);
        clone.setAttribute('height', H * 2);
        var xml = new XMLSerializer().serializeToString(clone);
        var blob = new Blob([xml], { type: 'image/svg+xml;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var img = new Image();
        img.onload = function () {
          var cv = document.createElement('canvas');
          cv.width = W * 2; cv.height = H * 2;
          var cx = cv.getContext('2d');
          cx.fillStyle = '#070d18';
          cx.fillRect(0, 0, cv.width, cv.height);
          cx.drawImage(img, 0, 0, cv.width, cv.height);
          URL.revokeObjectURL(url);
          cv.toBlob(function (b) {
            var a = document.createElement('a');
            a.href = URL.createObjectURL(b);
            a.download = 'osinthunter-map-' + String((points[0].label || 'ip')).replace(/[^a-z0-9.-]/gi, '_') + '.png';
            document.body.appendChild(a);
            a.click();
            setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1500);
          }, 'image/png');
        };
        img.onerror = function () { URL.revokeObjectURL(url); };
        img.src = url;
      } catch (err) {
        /* dışa aktarma desteklenmiyorsa sessizce geç */
      }
    }

    var first = points[0];
    var capBits = [];
    if (first.label) capBits.push('<b style="color:var(--c)">' + escapeHtml(first.label) + '</b>');
    if (first.sub) capBits.push('<span class="dim">' + escapeHtml(first.sub) + '</span>');
    var coord = (first.lat.toFixed(4) + ', ' + first.lon.toFixed(4));
    capBits.push('<span>' + coord + '</span>');
    capBits.push('<span class="dim">harita: Natural Earth 110m · offline</span>');
    cap.innerHTML = capBits.join(' ');
    host.appendChild(shell);
    return { zoom: zoomAt, reset: reset, svg: svg };
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  window.OH_MAP_RENDER = render;
  window.OH_MAP_AVAILABLE = function () {
    return !!(window.OH_WORLD && window.OH_WORLD.land && window.OH_WORLD.land.length);
  };
})();
