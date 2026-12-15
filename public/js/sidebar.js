/* public/js/sidebar.js — collapsible sidebar / navigation drawer
 * - Masaüstü: ikon-only daraltma (localStorage'da hatırlanır)
 * - Mobil: off-canvas drawer + backdrop
 * - Sekmeleri NAV_GROUPS'a göre gruplar; mevcut click handler'lar korunur.
 */
(function () {
  'use strict';

  var body = document.body;
  var sidebar = document.getElementById('sidebar');
  var toggle = document.getElementById('sidebar-toggle');
  var trigger = document.getElementById('nav-trigger');
  var backdrop = document.getElementById('sidebar-backdrop');
  var nav = sidebar ? sidebar.querySelector('nav') : null;
  if (!sidebar || !nav) return;

  var mobile = window.matchMedia('(max-width:960px)');
  var STORAGE_KEY = 'netanalyzer_sidebar_collapsed';

  function isMobile() { return mobile.matches; }

  function applyDesktopState(collapsed) {
    if (isMobile()) {
      body.classList.remove('sidebar-collapsed');
      return;
    }
    body.classList.toggle('sidebar-collapsed', !!collapsed);
    if (toggle) toggle.title = collapsed ? 'Menüyü genişlet' : 'Menüyü daralt';
  }

  function openDrawer(open) {
    body.classList.toggle('sidebar-open', !!open);
    if (backdrop) backdrop.setAttribute('aria-hidden', open ? 'false' : 'true');
    if (trigger) trigger.setAttribute('aria-expanded', open ? 'true' : 'false');
  }

  function toggleSidebar() {
    if (isMobile()) {
      openDrawer(!body.classList.contains('sidebar-open'));
      return;
    }
    var collapsed = !body.classList.contains('sidebar-collapsed');
    applyDesktopState(collapsed);
    try { localStorage.setItem(STORAGE_KEY, collapsed ? '1' : '0'); } catch (e) {}
  }

  if (toggle) toggle.addEventListener('click', toggleSidebar);
  if (trigger) trigger.addEventListener('click', toggleSidebar);
  if (backdrop) backdrop.addEventListener('click', function () { openDrawer(false); });

  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape') openDrawer(false);
    // Ctrl/Cmd + B: sidebar daralt
    if ((ev.ctrlKey || ev.metaKey) && (ev.key === 'b' || ev.key === 'B')) {
      ev.preventDefault();
      toggleSidebar();
    }
  });

  if (mobile.addEventListener) {
    mobile.addEventListener('change', function () {
      openDrawer(false);
      var stored = false;
      try { stored = localStorage.getItem(STORAGE_KEY) === '1'; } catch (e) {}
      applyDesktopState(stored);
    });
  }

  // ── Sekme etiketlerini sarmala ve grupla ─────────────────────────────
  function prepareTab(tab) {
    var icon = tab.querySelector('.icon');
    var label = tab.textContent.replace(icon ? icon.textContent : '', '').replace(/\s+/g, ' ').trim();
    tab.textContent = '';
    if (icon) tab.appendChild(icon);
    var span = document.createElement('span');
    span.className = 'lbl';
    span.textContent = label;
    tab.appendChild(span);
    tab.title = label;
  }

  var tabs = Array.prototype.slice.call(nav.querySelectorAll('.tab[data-tab]'));
  tabs.forEach(prepareTab);

  var groups = window.NAV_GROUPS || {};
  var byKey = {};
  tabs.forEach(function (t) { byKey[t.dataset.tab] = t; });
  var used = {};

  Object.keys(groups).forEach(function (name) {
    var keys = groups[name].filter(function (k) { return byKey[k] && !used[k]; });
    if (!keys.length) return;
    var head = document.createElement('div');
    head.className = 'nav-group';
    head.textContent = name;
    nav.appendChild(head);
    keys.forEach(function (k) {
      used[k] = true;
      nav.appendChild(byKey[k]);
    });
  });

  var rest = tabs.filter(function (t) { return !used[t.dataset.tab]; });
  if (rest.length) {
    var other = document.createElement('div');
    other.className = 'nav-group';
    other.textContent = 'Diğer';
    nav.appendChild(other);
    rest.forEach(function (t) { nav.appendChild(t); });
  }

  // Aktif sekmeyi görünür alana getir.
  function revealActive() {
    var active = nav.querySelector('.tab.on');
    if (active && active.scrollIntoView) {
      active.scrollIntoView({ block: 'nearest' });
    }
  }
  setTimeout(revealActive, 60);

  nav.addEventListener('click', function (ev) {
    var tab = ev.target.closest ? ev.target.closest('.tab[data-tab]') : null;
    if (tab) {
      setTimeout(revealActive, 30);
      if (isMobile()) openDrawer(false);
    }
  });

  var storedCollapsed = false;
  try { storedCollapsed = localStorage.getItem(STORAGE_KEY) === '1'; } catch (e) {}
  applyDesktopState(storedCollapsed);
  if (trigger) trigger.setAttribute('aria-expanded', 'false');
  if (backdrop) backdrop.setAttribute('aria-hidden', 'true');
})();
