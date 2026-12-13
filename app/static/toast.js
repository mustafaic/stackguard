/* Kose bildirimleri (toast), 2026-12-11 kullanici istegi.

   Bir islemin sonucu ("Kaydedildi", "Token gecersiz" ...) eskiden sayfanin en ustunde yesil/kirmizi bir
   serit olarak kaliyordu. Artik ekranin sag ust kosesinde kayarak belirir, birkac saniye durur ve kayarak
   kaybolur; kosesindeki carpi ile hemen kapatilabilir. Uzerine gelince (ya da klavye odagi icindeyken)
   sure durur -- uzun bir hata metni okunurken kaybolmaz.

   Kaynak: sunucunun cizdigi `.flash[data-toast]` serit. JS calisirsa serit toast'a cevrilip sayfadan
   kaldirilir; JS kapaliysa serit oldugu gibi kalir (progressive enhancement). Kalici durum uyarilari
   (kill-switch, eksik yapilandirma ...) `data-toast` TASIMAZ: onlar sayfada kalmali.

   Diger betikler `window.showToast(mesaj, 'ok' | 'error' | 'info' | 'warning')` ile de toast acabilir. */
(function () {
  var DURATION = { ok: 5000, info: 6000, warning: 8000, error: 9000 };
  var stack = null;

  function ensureStack() {
    if (stack && document.body.contains(stack)) return stack;
    stack = document.createElement('div');
    stack.className = 'toast-stack';
    stack.setAttribute('aria-live', 'polite');
    stack.setAttribute('aria-relevant', 'additions');
    document.body.appendChild(stack);
    return stack;
  }

  var ICONS = {
    ok: '<path d="M20 6 9 17l-5-5"/>',
    error: '<circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/>',
    warning: '<path d="M12 9v4m0 4h.01M10.3 3.9 2.7 17a2 2 0 0 0 1.7 3h15.2a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>'
  };

  function dismiss(toast) {
    if (!toast || toast.classList.contains('is-leaving')) return;
    clearTimeout(toast._timer);
    toast.classList.add('is-leaving');
    var done = function () { if (toast.parentNode) toast.parentNode.removeChild(toast); };
    var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduce) { done(); return; }
    toast.addEventListener('animationend', done);
    setTimeout(done, 600); // animasyon olayi gelmezse de kaldir
  }

  function arm(toast, ms) {
    toast._remaining = ms;
    toast._started = Date.now();
    toast._timer = setTimeout(function () { dismiss(toast); }, ms);
    toast.style.setProperty('--toast-ms', ms + 'ms');
  }

  function pause(toast) {
    if (toast._paused) return;
    toast._paused = true;
    clearTimeout(toast._timer);
    toast._remaining = Math.max(1200, toast._remaining - (Date.now() - toast._started));
    toast.classList.add('is-paused');
  }

  function resume(toast) {
    if (!toast._paused) return;
    toast._paused = false;
    toast.classList.remove('is-paused');
    toast._started = Date.now();
    toast._timer = setTimeout(function () { dismiss(toast); }, toast._remaining);
  }

  function closeButton(onClose) {
    var close = document.createElement('button');
    close.type = 'button';
    close.className = 'toast-close';
    close.setAttribute('aria-label', document.documentElement.lang === 'en' ? 'Close' : 'Kapat');
    close.innerHTML = '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>';
    close.addEventListener('click', onClose);
    return close;
  }

  /* `content`: duz metin ya da (sunucudan gelen) bir DOM dugumu -- dugum TASINIR, HTML metni yorumlanmaz. */
  function showToast(content, kind) {
    kind = DURATION[kind] ? kind : 'info';
    var toast = document.createElement('div');
    toast.className = 'toast toast-' + kind;
    toast.setAttribute('role', kind === 'error' ? 'alert' : 'status');

    var icon = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    icon.setAttribute('class', 'icon toast-icon');
    icon.setAttribute('viewBox', '0 0 24 24');
    icon.setAttribute('fill', 'none');
    icon.setAttribute('stroke', 'currentColor');
    icon.setAttribute('stroke-width', '2.2');
    icon.setAttribute('stroke-linecap', 'round');
    icon.setAttribute('stroke-linejoin', 'round');
    icon.setAttribute('aria-hidden', 'true');
    icon.innerHTML = ICONS[kind];

    var body = document.createElement('div');
    body.className = 'toast-body';
    if (typeof content === 'string') body.textContent = content;
    else if (content) body.appendChild(content);

    var bar = document.createElement('span');
    bar.className = 'toast-progress';
    bar.setAttribute('aria-hidden', 'true');

    toast.appendChild(icon);
    toast.appendChild(body);
    toast.appendChild(closeButton(function () { dismiss(toast); }));
    toast.appendChild(bar);
    toast.addEventListener('mouseenter', function () { pause(toast); });
    toast.addEventListener('mouseleave', function () { resume(toast); });
    toast.addEventListener('focusin', function () { pause(toast); });
    toast.addEventListener('focusout', function () { resume(toast); });

    var holder = ensureStack();
    holder.appendChild(toast);
    // En fazla 4 toast: en eskisi kapanir.
    var all = holder.querySelectorAll('.toast:not(.is-leaving)');
    if (all.length > 4) dismiss(all[0]);
    arm(toast, DURATION[kind]);
    return toast;
  }

  window.showToast = showToast;

  document.addEventListener('DOMContentLoaded', function () {
    /* Kapatilabilir uyari seridi: kapatma bu sekme oturumu boyunca hatirlanir (sayfalar arasi
       gezinirken geri gelmez). data-dismissible degeri durum imzasidir -- sorun sayisi vb.
       degisirse serit yeniden gorunur; yeni oturumda da yeniden gorunur. */
    function store() { try { return window.sessionStorage; } catch (e) { return null; } }
    document.querySelectorAll('.flash[data-dismissible]').forEach(function (banner) {
      var key = 'sg-dismissed:' + (banner.id || banner.className) + ':' + banner.getAttribute('data-dismissible');
      var ss = store();
      if (ss && ss.getItem(key)) { banner.remove(); return; }
      banner.appendChild(closeButton(function () {
        var s2 = store();
        if (s2) { try { s2.setItem(key, '1'); } catch (e) { /* kota dolu: yalniz bu sayfada kapanir */ } }
        banner.remove();
      }));
    });
    document.querySelectorAll('.flash[data-toast]').forEach(function (flash) {
      var kind = flash.classList.contains('flash-error') ? 'error'
        : flash.classList.contains('flash-ok') ? 'ok'
        : flash.classList.contains('flash-warning') ? 'warning' : 'info';
      var content = document.createElement('div');
      while (flash.firstChild) content.appendChild(flash.firstChild);
      flash.parentNode.removeChild(flash);
      showToast(content, kind);
    });
  });
})();
