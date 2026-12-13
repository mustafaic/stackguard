/* Onay kutusu gruplari (2026-12-11, GitHub baglantisi repo secimi): `data-check-target="ID"` olan buton,
   o ID'li kapsayicidaki etkin onay kutularini isaretler (`data-check="all"`) ya da kaldirir ("none").
   Yalniz secimi degistirir, formu gondermez. JS yoksa kutular tek tek secilir. */
document.addEventListener('click', function (event) {
  var button = event.target.closest('[data-check-target]');
  if (!button) return;
  var scope = document.getElementById(button.getAttribute('data-check-target'));
  if (!scope) return;
  event.preventDefault();
  var value = button.getAttribute('data-check') !== 'none';
  var changedBox;
  scope.querySelectorAll('input[type="checkbox"]').forEach(function (box) {
    if (!box.disabled && !box.closest('[hidden]') && box.checked !== value) {
      box.checked = value;
      changedBox = box;
    }
  });
  if (changedBox) changedBox.dispatchEvent(new Event('change', { bubbles: true }));
});
