/* Onay pencereleri (native <dialog>).

   Yikici/geri alinamaz ya da is akisini degistiren islemler (repo'yu taramadan
   cikarma, token kaldirma, kullaniciyi devre disi birakma/silme, plan ve
   bildirim ayarlarini kaydetme...) dogrudan calismaz; once ekranin ortasinda,
   arkasi bulaniklastirilmis bir onay penceresi acilir ve islem SADECE
   onaylanirsa gonderilir.

   Iki kullanim:
   1) _macros.html `confirm_action`: tetikleyici buton + kendi <dialog>'u (ek
      form alani gerekiyorsa, ör. gerekce / yeni parola).
   2) Herhangi bir <form data-confirm="Baslik">: gonderilirken ORTAK onay
      penceresi (base.html #confirm-generic) acilir. Istege bagli:
      data-confirm-body, data-confirm-label, data-confirm-variant
      (danger | warning | primary).

   Native <dialog>.showModal(): odagi hapseder, Esc ile kapanir, "top layer"da
   render edilir ve ::backdrop ile bulaniklastirilir.

   ONEMLI (2026-12-06 hata duzeltmesi): satir menusu (`details.row-menu`)
   icindeki bir <dialog>, menu kapaninca KAPALI bir <details>'in icinde kalir
   ve tarayici onu cizmez -- "..." menusundeki secenekler islevsiz gorunuyordu.
   Bu yuzden tum dialog.modal ogeleri yuklemede <body>'nin sonuna tasinir;
   icindeki <form> kendi action'iyla calismaya devam eder.

   PROGRESSIVE ENHANCEMENT: <dialog> desteklenmiyorsa confirm_action paneli
   acilmaz (islem sessizce CALISMAZ -- guvenli taraf); data-confirm formlari
   ise tarayicinin yerlesik confirm() kutusuna duser. */
document.addEventListener('DOMContentLoaded', function () {
  // 1) Tum modallari kapsayicilarindan (tablo hucresi, kapali <details>...) cikar.
  document.querySelectorAll('dialog.modal').forEach(function (dialog) {
    if (dialog.parentNode !== document.body) document.body.appendChild(dialog);
    if (dialog.hasAttribute('data-show-modal')) dialog.showModal();
  });

  function dialogFor(el, attr) {
    var id = el.getAttribute(attr);
    if (!id) return null;
    var node = document.getElementById(id);
    return node && node.tagName === 'DIALOG' ? node : null;
  }

  function closeMenus(from) {
    var menu = from && from.closest ? from.closest('details') : null;
    if (menu && menu.classList.contains('popover')) menu.open = false;
  }

  document.querySelectorAll('[data-modal-open]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var dialog = dialogFor(btn, 'data-modal-open');
      if (!dialog || typeof dialog.showModal !== 'function') return;
      // Menu icinden aciliyorsa menuyu kapat -- arkada acik kalmasi kafa karistirici olurdu.
      closeMenus(btn);
      dialog.showModal();
      var menu = btn.closest('details.popover');
      dialog.addEventListener('close', function () {
        (menu ? menu.querySelector('summary') : btn).focus();
      }, { once: true });
      var field = dialog.querySelector('input:not([type=hidden]), textarea, select');
      var cancel = dialog.querySelector('[data-modal-close]');
      if (dialog.hasAttribute('data-decision') && cancel) cancel.focus();
      else if (field) field.focus();
    });
  });

  document.querySelectorAll('[data-modal-close]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var dialog = btn.closest('dialog') || dialogFor(btn, 'data-modal-close');
      if (dialog && typeof dialog.close === 'function') dialog.close();
    });
  });

  // Arka plana (backdrop) tiklayinca kapat.
  document.querySelectorAll('dialog.modal').forEach(function (dialog) {
    dialog.addEventListener('click', function (event) {
      if (event.target !== dialog) return;
      var box = dialog.getBoundingClientRect();
      var inside = event.clientX >= box.left && event.clientX <= box.right
        && event.clientY >= box.top && event.clientY <= box.bottom;
      if (!inside) dialog.close();
    });
  });

  var viewer = document.getElementById('photo-viewer');
  if (viewer && viewer.showModal) {
    var photo = viewer.querySelector('img');
    var error = viewer.querySelector('p');
    document.addEventListener('click', function (event) {
      var link = event.target.closest('a.avatar-zoom');
      if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      photo.alt = link.dataset.photoName;
      error.hidden = true;
      photo.hidden = false;
      photo.src = link.href;
      viewer.showModal();
    });
    photo.addEventListener('error', function () {
      if (!viewer.open) return;
      photo.hidden = true;
      error.hidden = false;
    });
    viewer.addEventListener('close', function () { photo.removeAttribute('src'); });
  }

  // 2) Ortak onay penceresi: <form data-confirm="...">.
  var generic = document.getElementById('confirm-generic');
  var pending = null;
  var VARIANTS = { danger: 'btn-danger', warning: 'btn-warning', primary: 'btn-primary' };

  if (generic) {
    var gTitle = generic.querySelector('.modal-title');
    var gBody = generic.querySelector('.modal-body');
    var gOk = generic.querySelector('[data-confirm-ok]');
    var okDefault = gOk.textContent;
    gOk.addEventListener('click', function () {
      var form = pending;
      pending = null;
      generic.close();
      if (!form) return;
      form.dataset.confirmed = '1';
      if (typeof form.requestSubmit === 'function') form.requestSubmit(form._confirmSubmitter || undefined);
      else form.submit();
    });
    generic.addEventListener('close', function () { pending = null; });
  }

  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      if (form.dataset.confirmed === '1') { delete form.dataset.confirmed; return; }
      // Tarayicinin kendi dogrulamasi (required vb.) once calisir; gecersiz formda onay sorulmaz.
      event.preventDefault();
      closeMenus(form);
      form._confirmSubmitter = event.submitter && event.submitter.name ? event.submitter : null;
      var title = form.getAttribute('data-confirm');
      var body = form.getAttribute('data-confirm-body') || '';
      if (!generic || typeof generic.showModal !== 'function') {
        if (window.confirm(title + (body ? '\n\n' + body : ''))) {
          form.dataset.confirmed = '1';
          form.submit();
        }
        return;
      }
      var decision = form.querySelector('select[data-current]');
      if (decision) body = decision.dataset.current + ' → ' + decision.selectedOptions[0].text + '. ' + body;
      gTitle.textContent = title;
      gBody.textContent = body;
      gBody.hidden = !body;
      gOk.textContent = form.getAttribute('data-confirm-label') || okDefault;
      gOk.className = 'btn ' + (VARIANTS[form.getAttribute('data-confirm-variant')] || 'btn-primary');
      pending = form;
      generic.showModal();
      generic.querySelector('[data-modal-close]').focus();
    });
  });
});

// Fetch the current team on demand. The same link and form work without JavaScript.
document.addEventListener('DOMContentLoaded', function () {
  var picker = document.getElementById('owner-picker');
  if (!picker || !picker.showModal) return;
  var content = picker.querySelector('.owner-content');
  // Scroll over the heading or controls should move the list, never the page below.
  picker.addEventListener('wheel', function (event) {
    var list = content.querySelector('.check-list');
    if (!list || event.ctrlKey || !event.deltaY || event.target === picker) return;
    var scroller = list.scrollHeight > list.clientHeight ? list : content.querySelector('.owner-fields');
    if (scroller.contains(event.target) || scroller.scrollHeight <= scroller.clientHeight) return;
    event.preventDefault();
    var unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? scroller.clientHeight : 1;
    scroller.scrollTop += event.deltaY * unit;
  }, { passive: false });
  var latest = 0;
  document.addEventListener('click', async function (event) {
    var link = event.target.closest('a[data-owner-picker]');
    if (!link || event.ctrlKey || event.shiftKey || event.altKey || event.metaKey) return;
    event.preventDefault();
    var ticket = ++latest;
    try {
      link.setAttribute('aria-busy', 'true');
      var response = await fetch(link.href, { credentials: 'same-origin', cache: 'no-store', headers: { 'X-Owner-Picker': '1' } });
      if (!response.ok || response.redirected) throw new Error();
      var doc = new DOMParser().parseFromString(await response.text(), 'text/html');
      var form = doc.querySelector('form.owner-selection');
      if (!form) throw new Error();
      if (ticket !== latest) return;
      form.classList.replace('card', 'modal-form');
      form.elements.return_to.value = location.pathname + location.search;
      var cancel = form.querySelector('[data-owner-close]');
      cancel.hidden = false;
      content.replaceChildren(form);
      form.dispatchEvent(new CustomEvent('pickerloaded', { bubbles: true }));
      cancel.addEventListener('click', function () { picker.close(); });
      picker.showModal();
    } catch (error) {
      if (ticket === latest) location.assign(link.href);
    } finally {
      link.removeAttribute('aria-busy');
    }
  });
});
