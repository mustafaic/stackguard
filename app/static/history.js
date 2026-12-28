/* Tarayicinin geri / ileri / yenile davranisi (2026-12-28 kullanici istegi: "geri ve ileri tuslarinda uygulamanin
   tepkileri kafa karistiriyor; gosterdigi bildirimi tekrar gosteriyor, cikis yaptiysam geri tusunda arayuz giris
   yapmisim gibi gorunuyor").

   1) Bellekten donus (bfcache): sayfa geri/ileri ile tarayicinin belleginden geri gelirse sunucudan yeniden
      yuklenir. Cikis yapildiysa giris sayfasina gidilir; veri gunceldir; eski bildirim ya da acik pencere donmez.
      (HTML yanitlari ayrica `Cache-Control: no-store` tasir: app/security.py.)
   2) Form gonderiminin (POST) sonucu olan sayfa, gecmiste formun gonderildigi sayfanin GET adresine cevrilir
      (history.replaceState). Geri/ileri ya da yenileme formu YENIDEN GONDERMEZ: "Formu yeniden gonder" uyarisi,
      tekrar eden "Kaydedildi" bildirimi ve bir kez gosterilen token'in yeniden gorunmesi olmaz.
   3) Tek seferlik bildirim parametreleri (?saved=1, ?done=..., ?notice=...) adresten silinir: sayfaya geri
      gelinince ayni bildirim tekrar cikmaz.
   4) Geri/ileri ya da yenilemede tarayicinin kendiliginden geri yukledigi KAYDEDILMEMIS form degerleri sayfanin
      acildigi andaki degerlere dondurulur: ekranda kaydedilmis gibi duran eski secim/metin kalmaz. Chrome degerleri
      `load` ile `pageshow` arasinda geri yukler: `load` aninda (sunucu + betiklerin acilista koydugu degerler)
      anlik goruntu alinir, `pageshow`da farkli olanlar geri cevrilir. form.reset() KULLANILMAZ: acilista betikle
      doldurulan alanlari (sayaclar, saat araligi) bos varsayilana dondururdu.

   Diger betiklerden ONCE yuklenir. */
(function () {
  var ONE_SHOT = ['done', 'update', 'logs', 'notice', 'delete_busy', 'mapped', 'saved'];
  var POST_FROM = 'sg-post-from';
  var POST_FROM_TTL_MS = 10 * 60 * 1000;

  function store() { try { return window.sessionStorage; } catch (e) { return null; } }

  var snapshot = null;

  function valueOf(el) {
    if (el.type === 'checkbox' || el.type === 'radio') return el.checked;
    if (el.tagName === 'SELECT') return Array.prototype.map.call(el.options, function (o) { return o.selected; });
    return el.value;
  }

  window.addEventListener('load', function () {
    var type = navigationType();
    if (type !== 'back_forward' && type !== 'reload') return;
    snapshot = Array.prototype.map.call(document.querySelectorAll('input, select, textarea'), function (el) {
      return [el, valueOf(el)];
    });
  });

  window.addEventListener('pageshow', function (event) {
    if (event.persisted) { window.location.reload(); return; }
    if (!snapshot) return;
    snapshot.forEach(function (entry) {
      var el = entry[0], value = entry[1];
      if (!el.isConnected || el.type === 'file') return;
      if (el.type === 'checkbox' || el.type === 'radio') el.checked = value;
      else if (el.tagName === 'SELECT') Array.prototype.forEach.call(el.options, function (o, i) { o.selected = value[i]; });
      else if (el.value !== value) el.value = value;
    });
    snapshot = null;
  });

  // POST formunun gonderildigi sayfa: sonuc sayfasi gecmiste bu adrese cevrilir (2).
  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form || String(form.getAttribute('method') || '').toLowerCase() !== 'post') return;
    var ss = store();
    if (!ss) return;
    try {
      ss.setItem(POST_FROM, JSON.stringify({ url: location.pathname + location.search, at: Date.now() }));
    } catch (e) { /* kota dolu: yalniz bu ozellik calismaz */ }
  }, true);

  function takePostOrigin() {
    var ss = store();
    if (!ss) return null;
    var raw = ss.getItem(POST_FROM);
    ss.removeItem(POST_FROM);
    try {
      var saved = JSON.parse(raw || 'null');
      if (saved && typeof saved.url === 'string' && saved.url.charAt(0) === '/' && saved.url.charAt(1) !== '/'
          && Date.now() - saved.at < POST_FROM_TTL_MS) return saved.url;
    } catch (e) { /* bozuk kayit */ }
    return null;
  }

  function navigationType() {
    try {
      var entry = performance.getEntriesByType('navigation')[0];
      if (entry) return entry.type;
    } catch (e) { /* eski tarayici */ }
    var legacy = performance.navigation && performance.navigation.type;
    return legacy === 2 ? 'back_forward' : legacy === 1 ? 'reload' : 'navigate';
  }

  document.addEventListener('DOMContentLoaded', function () {
    var root = document.documentElement;
    var url = new URL(location.href);
    var changed = false;
    if (root.hasAttribute('data-post-result')) {
      var origin = takePostOrigin() || root.getAttribute('data-page-path');
      if (origin) {
        url = new URL(origin + location.hash, location.origin);
        changed = true;
      }
    }
    ONE_SHOT.forEach(function (key) {
      if (url.searchParams.has(key)) { url.searchParams.delete(key); changed = true; }
    });
    if (changed && window.history && history.replaceState) {
      history.replaceState(history.state, '', url.pathname + url.search + url.hash);
    }
  });
})();
