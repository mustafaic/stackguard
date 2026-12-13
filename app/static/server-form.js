(function () {
  var env = document.getElementById('environment');
  var ref = document.getElementById('credential_ref');
  var refs = document.getElementById('ssh-refs');
  var values = Array.from(refs.options);
  function update() {
    var prefix = env.value ? env.value + '-' : '';
    refs.replaceChildren(...values.filter(function (option) { return option.value.startsWith(prefix); }));
    ref.placeholder = prefix ? prefix + 'web' : 'prod-web / nonprod-web';
    ref.pattern = (prefix || '(prod|nonprod)-') + '[a-z0-9][a-z0-9_\\-]{0,55}';
  }
  env.addEventListener('change', update);
  update();
})();

// Preserve the server's HH:MM-HH:MM field and the original input for an invalid submission.
(function () {
  const field = document.getElementById('maintenance_window');
  if (!field || !matchMedia('(min-width: 1100px)').matches || field.hasAttribute('aria-invalid')) return;
  const pair = document.getElementById('server-window');
  const [start, end] = pair.querySelectorAll('input');
  if (field.value) {
    const [from, to] = field.value.split('-');
    start.value = from;
    end.value = to;
    if (!start.value || !end.value) return;
  }
  field.dataset.label = field.labels[0].textContent.trim();
  field.labels[0].htmlFor = start.id;
  field.hidden = true;
  pair.hidden = false;
  function sync() {
    start.required = Boolean(end.value);
    end.required = Boolean(start.value);
    field.value = start.value || end.value ? start.value + '-' + end.value : '';
  }
  pair.addEventListener('input', sync);
  pair.addEventListener('change', sync);
  sync();
})();
