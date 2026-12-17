/* public/js/destroy_list.js - DestroyList Threat Intelligence paneli.
 * Tüm sorgular consent + authorized ile gönderilir; yanıtlar güvenilmeyen
 * veri olarak sanitize edilmiş JSON şeklinde gösterilir. */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function setText(id, text) {
    var el = $(id);
    if (el) el.textContent = text == null ? '' : String(text);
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

  function consentBody() {
    return {
      consent: !!($('destroy-consent') && $('destroy-consent').checked),
      authorized: !!($('destroy-authorized') && $('destroy-authorized').checked)
    };
  }

  function showResult(d) {
    if (d && d.untrusted) {
      var prefix = 'UYARI: Bu yanıt güvenilmeyen üçüncü taraf verisidir; listede olmamak güvenli garanti değildir. ' +
        'Domain/URL otomatik ziyaret edilmez.\n\n';
      setText('destroy-result', prefix + JSON.stringify(d, null, 2));
    } else {
      setText('destroy-result', JSON.stringify(d, null, 2));
    }
  }

  window.loadDestroyStatus = async function (force) {
    setText('destroy-status', 'Yapılandırma yükleniyor...');
    try {
      var d = await getJSON('/api/destroy/status' + (force ? '?refresh=1' : ''));
      setText('destroy-status', JSON.stringify(d, null, 2));
    } catch (e) {
      setText('destroy-status', 'Durum hatası: ' + e.message);
    }
  };

  async function call(action, extra) {
    var body = Object.assign(consentBody(), extra || {});
    setText('destroy-result', 'DestroyList API sorgusu çalışıyor...');
    try {
      var d = await postJSON('/api/destroy/' + action, body);
      showResult(d);
    } catch (e) {
      setText('destroy-result', 'API erişilemedi: ' + e.message);
    }
  }

  window.destroyHealth = function () { return call('health'); };
  window.destroyStats = function () { return call('stats'); };
  window.destroyFeeds = function () { return call('feeds'); };

  window.destroyCheck = function () {
    var domain = (($('destroy-domain') || {}).value || '').trim();
    var format = (($('destroy-format') || {}).value || '').trim();
    return call('check', format ? { domain: domain, format: format } : { domain: domain });
  };

  window.destroyBulk = function () {
    var raw = (($('destroy-bulk') || {}).value || '');
    var domains = raw.split(/[\r\n,]+/).map(function (x) { return x.trim(); }).filter(Boolean);
    return call('bulk', { domains: domains });
  };

  window.destroySearch = function () {
    return call('search', {
      q: (($('destroy-search-q') || {}).value || '').trim(),
      limit: Number((($('destroy-limit') || {}).value || 50))
    });
  };

  window.destroyIntelSearch = function () {
    var limit = Math.min(10, Math.max(1, Number((($('destroy-limit') || {}).value || 5)) || 5));
    return call('intel-search', {
      q: (($('destroy-search-q') || {}).value || '').trim(),
      limit: limit
    });
  };

  window.destroyInvestigate = function () {
    return call('investigate', { domain: (($('destroy-domain') || {}).value || '').trim() });
  };

  window.destroyIntel = function () {
    return call('intel', { domain: (($('destroy-domain') || {}).value || '').trim() });
  };

  window.destroySimilar = function () {
    return call('similar', {
      domain: (($('destroy-domain') || {}).value || '').trim(),
      limit: Number((($('destroy-limit') || {}).value || 50))
    });
  };

  window.destroyCampaign = function () {
    var body = {
      limit: Number((($('destroy-limit') || {}).value || 50)),
      offset: 0
    };
    var brand = (($('destroy-brand') || {}).value || '').trim();
    var kit = (($('destroy-kit') || {}).value || '').trim();
    if (brand) body.brand = brand;
    if (kit) body.kit = kit;
    return call('campaign', body);
  };

  window.destroyFeed = function () {
    return call('feed', {
      list: (($('destroy-feed-list') || {}).value || 'primary'),
      format: (($('destroy-feed-format') || {}).value || 'json'),
      max_bytes: Number((($('destroy-max-bytes') || {}).value || 262144))
    });
  };

  window.destroyDelta = function () {
    return call('delta', {
      list: (($('destroy-feed-list') || {}).value || 'primary'),
      since: (($('destroy-since') || {}).value || '').trim(),
      limit: Number((($('destroy-delta-limit') || {}).value || 50000))
    });
  };

  function bind() {
    var tab = document.querySelector('[data-tab="destroy"]');
    if (tab) tab.addEventListener('click', function () { window.loadDestroyStatus?.(); });
    document.addEventListener('DOMContentLoaded', function () {
      setTimeout(function () { window.loadDestroyStatus?.(); }, 550);
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();
