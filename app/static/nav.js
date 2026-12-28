document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('select.auto-submit, input.auto-submit').forEach(function (field) {
    field.addEventListener('change', function () {
      if (field.form && (!field.checkValidity || field.checkValidity())) field.form.submit();
    });
  });

  /* Liste filtreleri (2026-12-28): GET filtre cubugunda bir secim yapilinca filtre hemen uygulanir, ayri
     "uygula" dugmesi yok. Sayi alani (en az CVSS) yazmayi bitirince (kisa bekleme) uygulanir. Yazilan arama
     (metin) ve tarih alanlari Enter ya da "Ara" ile gonderilir: tarih yazilirken yarim deger gonderilmesin.
     "Filtreler" panelinden yapilan secimden sonra panel acik kalir. */
  var OPEN_KEY = 'sg-advanced-filters-open';
  function remember(form) {
    try { sessionStorage.setItem(OPEN_KEY, form.getAttribute('action') || location.pathname); } catch (e) { /* yok */ }
  }
  document.querySelectorAll('form.filter-bar').forEach(function (form) {
    if (String(form.getAttribute('method') || 'get').toLowerCase() !== 'get') return;
    var timer = null;
    function apply(field) {
      if (!field.checkValidity || field.checkValidity()) {
        if (field.closest('.advanced-filters')) remember(form);
        if (typeof form.requestSubmit === 'function') form.requestSubmit(); else form.submit();
      }
    }
    form.querySelectorAll('select:not(.auto-submit), input[type=number]').forEach(function (field) {
      field.addEventListener('change', function () {
        clearTimeout(timer);
        if (field.tagName === 'SELECT') apply(field);
        else timer = setTimeout(function () { apply(field); }, 600);
      });
    });
    var panel = form.querySelector('details.advanced-filters');
    if (!panel) return;
    form.addEventListener('submit', function () { if (panel.open) remember(form); });
    try {
      if (sessionStorage.getItem(OPEN_KEY) === (form.getAttribute('action') || location.pathname)) panel.open = true;
      sessionStorage.removeItem(OPEN_KEY);
    } catch (e) { /* sessionStorage yok */ }
  });

  var toggle = document.getElementById('sidebar-toggle');
  var sidebar = document.getElementById('sidebar');
  var backdrop = document.getElementById('sidebar-backdrop');
  if (!toggle || !sidebar || !backdrop) return;

  var mobile = window.matchMedia('(max-width: 1099px)');
  var main = document.querySelector('main');

  function close(restoreFocus) {
    sidebar.classList.remove('open');
    backdrop.classList.remove('open');
    toggle.setAttribute('aria-expanded', 'false');
    sidebar.inert = mobile.matches;
    main.inert = false;
    if (restoreFocus && mobile.matches) toggle.focus();
  }

  function open() {
    sidebar.inert = false;
    sidebar.classList.add('open');
    backdrop.classList.add('open');
    toggle.setAttribute('aria-expanded', 'true');
    main.inert = true;
    (sidebar.querySelector('[aria-current="page"]') || sidebar.querySelector('nav a')).focus();
  }

  close(false);
  mobile.addEventListener('change', function () { close(sidebar.contains(document.activeElement)); });
  toggle.addEventListener('click', function () {
    if (sidebar.classList.contains('open')) close(true); else open();
  });
  backdrop.addEventListener('click', function () { close(true); });
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && !document.querySelector('dialog[open]') && sidebar.classList.contains('open')) {
      event.preventDefault();
      close(true);
    }
  });
  sidebar.querySelectorAll('nav a').forEach(function (a) {
    a.addEventListener('click', function () { close(true); });
  });
});

/* Canli yenileme. Arka planda suren bir islem varken (ör. "Simdi tara" kuyrukta, baglanti dogrulaniyor) sunucu
   kapsayiciya `data-auto-refresh="<saniye>"` koyar.

   2026-12-11 kullanici geri bildirimi: 15 repo kaydedilince sayfa durmadan YENIDEN YUKLENIYOR, hicbir yere
   tiklanamiyordu. Artik sayfa yeniden YUKLENMEZ: ayni adres arka planda (fetch) istenir ve yalniz degisen
   `data-live="<anahtar>"` bolgeleri (ör. repo satirinin tarama durumu hucresi) yerinde degistirilir. Menuler,
   formlar, kaydirma konumu ve odak yerinde kalir.

   Tam yeniden yukleme YALNIZ sayfanin yapisi degisince yapilir (ör. yeni repolar eklendi: canli bolge kumesi
   farkli) ya da kapsayici `data-reload-when-done` tasiyorsa islem bitince BIR KEZ (ör. baglanti dogrulaninca repo
   secim listesi gelir). O da kullanici bir sey yazarken / bir pencere aciktayken beklenir.

   Islem bitince (yeni yanitta `data-auto-refresh` yok) yoklama durur ve kapsayicidaki `data-live-done` metni
   kose bildirimi olarak gosterilir. Ilk dakika birkac saniyede bir, sonra 15 saniyede bir; ~15 dakikada durur. */
document.addEventListener('DOMContentLoaded', function () {
  var el = document.querySelector('[data-auto-refresh]');
  if (!el) { sessionStorage.removeItem('autoRefreshCount'); return; }
  var count = parseInt(sessionStorage.getItem('autoRefreshCount') || '0', 10);
  var fast = parseInt(el.getAttribute('data-auto-refresh'), 10) || 3;
  // Kaydedilmemis bir degisiklik (ör. repo seciminde isaretlenen kutular) yenilemeyle kaybolmasin.
  var dirty = false;
  function markDirty(event) { if (event.target.closest && event.target.closest('form')) dirty = true; }
  document.addEventListener('change', markDirty);
  document.addEventListener('input', markDirty);

  function typing() {
    if (dirty || document.querySelector('[data-asset-select]:checked')) return true;
    if (document.querySelector('dialog[open]')) return true;
    var active = document.activeElement;
    return !!(active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName));
  }

  function liveKeys(root) {
    return Array.prototype.map.call(root.querySelectorAll('[data-live]'), function (n) {
      return n.getAttribute('data-live');
    }).sort().join('|');
  }

  function reloadWhenIdle() {
    if (typing() || document.querySelector('details.popover[open]')) { setTimeout(reloadWhenIdle, 1000); return; }
    window.location.reload();
  }

  function finish(doc) {
    sessionStorage.removeItem('autoRefreshCount');
    el.removeAttribute('data-auto-refresh');
    if (el.hasAttribute('data-reload-when-done')) { reloadWhenIdle(); return; }
    if (!window.showToast) return;
    // Sonuca ozel metin varsa (ör. "Tum veritabanlari zaten guncel") o gosterilir, yoksa genel "tamamlandi".
    var result = doc.querySelector('[data-toast-result]');
    if (result) { window.showToast(result.textContent.trim(), result.getAttribute('data-toast-result')); return; }
    var message = el.getAttribute('data-live-done');
    if (message) window.showToast(message, 'ok');
  }

  function swap(doc) {
    var incoming = new Map();
    doc.querySelectorAll('[data-live]').forEach(function (node) {
      incoming.set(node.dataset.live, node);
    });
    document.querySelectorAll('[data-live]').forEach(function (node) {
      var fresh = incoming.get(node.dataset.live);
      if (!fresh || fresh.innerHTML === node.innerHTML) return;
      node.innerHTML = fresh.innerHTML;
      node.classList.add('is-updated');
      node.onanimationend = function () { node.classList.remove('is-updated'); };
    });
  }

  function schedule() {
    if (count >= 75) return;
    setTimeout(poll, (count < 20 ? fast : 15) * 1000);
  }

  function poll() {
    if (document.hidden) { setTimeout(poll, 2000); return; }
    count += 1;
    sessionStorage.setItem('autoRefreshCount', String(count));
    fetch(window.location.href, { credentials: 'same-origin', headers: { 'X-Live-Refresh': '1' }, cache: 'no-store' })
      .then(function (response) {
        // Oturum dustuyse / sunucu hata verdiyse sayfa bir kez yenilenir (giris sayfasi vb. gorunsun).
        if (!response.ok || response.redirected) { reloadWhenIdle(); return null; }
        return response.text();
      })
      .then(function (html) {
        if (html === null) return;
        var doc = new DOMParser().parseFromString(html, 'text/html');
        if (liveKeys(doc) !== liveKeys(document)) { reloadWhenIdle(); return; }
        swap(doc);
        if (doc.querySelector('[data-auto-refresh]')) schedule();
        else finish(doc);
      })
      .catch(function () { schedule(); });
  }

  schedule();
});
