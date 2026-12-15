(function () {
  var saved = null;
  try { saved = localStorage.getItem('theme'); } catch (e) { /* depolama kapali: sistem tercihi */ }
  if (saved === 'light' || saved === 'dark') {
    document.documentElement.setAttribute('data-theme', saved);
  }
})();

// Tema dugmesi (.js-theme-toggle): secim localStorage'da saklanir; hic secilmemisse isletim
// sistemi tercihi gecerlidir. Ikonu CSS secer; burada yalniz etiket (gecilecek tema) guncellenir.
document.addEventListener('DOMContentLoaded', function () {
  var toggles = document.querySelectorAll('.js-theme-toggle');
  if (!toggles.length) return;

  function current() {
    var attr = document.documentElement.getAttribute('data-theme');
    if (attr === 'light' || attr === 'dark') return attr;
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function apply(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    render();
    try { localStorage.setItem('theme', theme); } catch (e) { /* secim yalniz bu sayfada gecerli */ }
  }

  function render() {
    var next = current() === 'dark' ? 'light' : 'dark';
    toggles.forEach(function (btn) {
      var label = btn.getAttribute('data-label-' + next);
      btn.title = label;
      btn.setAttribute('aria-label', label);
    });
  }

  toggles.forEach(function (btn) {
    btn.addEventListener('click', function () { apply(current() === 'dark' ? 'light' : 'dark'); });
  });

  // Sayfa acikken isletim sistemi temasi degisirse etiket de degissin.
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', render);
  render();
});
