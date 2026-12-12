/* Profil > Parola degistir (2026-12-13): goster/gizle gozu + yazarken kural denetimi.
   Kurallar core/auth.check_password_policy ile AYNI: en az 12 karakter VE kucuk harf / buyuk harf / rakam / sembolden
   en az UCU. Sunucu yine denetler; bu yalnizca kullaniciyi onceden bilgilendirir. JS yoksa form eskisi gibi calisir. */
(function () {
  var MIN_LENGTH = 12, MIN_CLASSES = 3;

  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-pw-toggle]');
    if (!button) return;
    var input = document.getElementById(button.getAttribute('data-pw-toggle'));
    if (!input) return;
    var show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    var label = button.getAttribute(show ? 'data-label-hide' : 'data-label-show');
    button.setAttribute('aria-pressed', show ? 'true' : 'false');
    button.setAttribute('aria-label', label);
    button.setAttribute('title', label);
  });

  function classesOf(value) {
    return {
      lower: /[a-z]/.test(value), upper: /[A-Z]/.test(value),
      digit: /\d/.test(value), symbol: /[^a-zA-Z0-9]/.test(value)
    };
  }

  function mark(node, ok) { if (node) node.classList.toggle('ok', ok); }

  function check(list) {
    var form = list.closest('form');
    var fresh = document.getElementById(list.getAttribute('data-new'));
    var again = document.getElementById(list.getAttribute('data-confirm'));
    var value = fresh.value, found = classesOf(value), count = 0;
    Object.keys(found).forEach(function (key) {
      if (found[key]) count += 1;
      mark(list.querySelector('[data-class="' + key + '"]'), found[key]);
    });
    var lengthOk = value.length >= MIN_LENGTH, classesOk = count >= MIN_CLASSES;
    var matchOk = value.length > 0 && value === again.value;
    mark(list.querySelector('[data-rule="length"]'), lengthOk);
    mark(list.querySelector('[data-rule="classes"]'), classesOk);
    mark(list.querySelector('[data-rule="match"]'), matchOk);
    var submit = form.querySelector('[data-pw-submit]');
    if (submit) submit.disabled = !(lengthOk && classesOk && matchOk);
  }

  document.addEventListener('input', function (event) {
    var form = event.target.closest('[data-pw-form]');
    if (form) check(form.querySelector('[data-pw-rules]'));
  });
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-pw-rules]').forEach(check);
  });

  /* Fotograf secildi: dosya adini goster (yerel gorunum; yukleme formla gider). */
  document.addEventListener('change', function (event) {
    var input = event.target.closest('input[type="file"][data-file-name]');
    if (!input) return;
    var target = document.getElementById(input.getAttribute('data-file-name'));
    if (target) target.textContent = input.files && input.files.length ? input.files[0].name : '';
  });
})();
