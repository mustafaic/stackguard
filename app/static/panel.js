'use strict';

document.querySelectorAll('select[data-current]').forEach(select => {
  const form = select.form;
  const reason = form.elements.reason || form.elements.note;
  function sync() {
    const required = select.selectedOptions[0]?.hasAttribute('data-required');
    form.querySelector('[type=submit]').disabled = !select.value;
    form.querySelector('[data-required-label]').hidden = !required;
    reason.required = required;
    reason.pattern = required ? '.*\\S.*' : '.*';
  }
  select.addEventListener('change', sync);
  sync();
});

const validity = document.getElementById('validity');
if (validity) {
  const days = validity.form.elements.expires_in_days;
  const output = document.getElementById('expires');
  function preview() {
    const unlimited = validity.value === 'unlimited';
    days.disabled = document.getElementById('term-days').hidden = unlimited;
    days.required = !unlimited;
    const end = new Date(Date.now() + Number(days.value) * 86400000);
    const valid = /^\d+$/.test(days.value) && Number(days.value) > 0 && end.getUTCFullYear() < 10000;
    const date = valid ? end.toLocaleDateString(document.documentElement.lang, {timeZone: output.dataset.zone, dateStyle: 'long'}) : '—';
    output.value = unlimited ? validity.selectedOptions[0].text : output.dataset.label + ' · ' + date;
  }
  validity.addEventListener('change', preview);
  days.addEventListener('input', preview);
  preview();
}

function normalize(value) {
  return value.toLocaleLowerCase(document.documentElement.lang).normalize('NFKD').replace(/\p{M}/gu, '');
}

function initSelections(root) {
  root.querySelectorAll('.selection-tools').forEach(tools => {
    const search = tools.querySelector('[data-search]');
    const onlySelected = tools.querySelector('[data-selected]');
    const summary = tools.querySelector('output');
    const bulk = tools.querySelector('[data-bulk]');
    const list = tools.nextElementSibling;
    const counter = tools.parentElement.querySelector('[data-selected-count]');
    const items = [...list.querySelectorAll('label')].map(label => ({
      label, box: label.querySelector('input'), text: normalize(label.textContent)
    }));
    function update() {
      let count = 0, added = 0, removed = 0, shown = 0;
      const term = normalize(search.value.trim());
      for (const {label, box, text} of items) {
        if (box.checked) count++;
        if (box.checked !== box.defaultChecked) box.checked ? added++ : removed++;
        label.hidden = !text.includes(term) || (onlySelected.checked && !box.checked);
        if (!label.hidden) shown++;
      }
      tools.querySelector('.hint').hidden = shown > 0;
      if (counter) counter.textContent = count;
      bulk.hidden = shown === 0;
      const unselected = items.some(({label, box}) => !label.hidden && !box.checked && !box.disabled);
      bulk.textContent = unselected ? bulk.dataset.add : bulk.dataset.remove;
      summary.hidden = Boolean(counter) && !added && !removed;
      summary.value = summary.dataset.summary.replace('{n}', count).replace('{a}', added).replace('{r}', removed);
    }
    tools.hidden = false;
    search.addEventListener('input', update);
    search.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); });
    bulk.addEventListener('click', () => {
      const visible = items.filter(({label, box}) => !label.hidden && !box.disabled);
      const check = visible.some(({box}) => !box.checked);
      for (const {box} of visible) box.checked = check;
      visible[0]?.box.dispatchEvent(new Event('change', {bubbles: true}));
    });
    list.addEventListener('change', update);
    onlySelected.addEventListener('change', update);
    update();
  });
}
initSelections(document);
document.addEventListener('pickerloaded', e => initSelections(e.target));

const directory = document.querySelector('[data-directory]');
if (directory) {
  directory.hidden = false;
  const rows = [...document.querySelectorAll('#user-list tbody tr')];
  const search = directory.querySelector('input');
  const filter = () => {
    const term = normalize(search.value.trim());
    let count = 0;
    for (const row of rows) {
      row.hidden = !normalize([...row.cells].filter(c => !c.classList.contains('cell-actions')).map(c => c.textContent).join(' ')).includes(term);
      if (!row.hidden) count++;
    }
    directory.querySelector('output').value = count + ' / ' + rows.length;
  };
  search.addEventListener('input', filter);
  filter();
}

const repoSearch = document.getElementById('repo-search');
if (repoSearch) {
  const groups = [...document.querySelectorAll('#selection-table tbody')].map(group => ({
    group,
    items: [...group.querySelectorAll('.select-label')].map(label => ({
      row: label.closest('tr'), name: normalize(label.textContent)
    }))
  }));
  function filterRepos() {
    const query = normalize(repoSearch.value.trim());
    let count = 0;
    for (const {group, items} of groups) {
      const before = count;
      for (const {row, name} of items) {
        row.hidden = !name.includes(query);
        if (!row.hidden) count++;
      }
      group.hidden = count === before;
    }
    document.getElementById('repo-empty').hidden = count !== 0;
  }
  repoSearch.hidden = false;
  repoSearch.addEventListener('input', filterRepos);
  repoSearch.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); });
  filterRepos();
}

const selectionCount = document.querySelector('[data-selection-count]');
if (selectionCount) {
  const form = selectionCount.closest('form');
  const count = () => {
    selectionCount.value = selectionCount.dataset.label + ' · ' + form.querySelectorAll('[name=selected]:checked').length;
  };
  form.addEventListener('change', count);
  count();
}

// Keep native links and sortable headers. Tables with grouped or merged columns retain their comparison layout.
document.querySelectorAll('table[data-responsive]').forEach(table => {
  if (!table.tHead || table.tHead.rows.length !== 1 || table.querySelector('tbody th:not([scope=rowgroup]), [rowspan]')) return;
  const heads = [...table.tHead.rows[0].cells];
  const labels = heads.map(th => th.textContent.trim().replace(/[▲▼]/g, ''));
  const rows = [...table.tBodies].flatMap(body => [...body.rows]).filter(row => !row.classList.contains('plan-group'));
  if (rows.length === 1 && rows[0].cells.length === 1 && rows[0].cells[0].colSpan > 1) {
    table.classList.add('empty-table');
    return;
  }
  if (!rows.length || rows.some(row => [...row.cells].reduce((sum, cell) => sum + cell.colSpan, 0) !== heads.length)) return;
  let sortable = false;
  heads.forEach(th => {
    if (th.querySelector('a, button, select, input')) {
      th.classList.add('mobile-control');
      sortable = true;
    }
  });
  table.tHead.classList.toggle('mobile-controls', sortable);
  rows.forEach(row => {
    [...row.cells].forEach((cell, index) => {
      cell.dataset.label = cell.colSpan > 1 ? labels.slice(index, index + cell.colSpan).join(" / ") : labels[index];
      if (cell.querySelector('.row-link-target') || index === (heads[0].classList.contains('col-num') ? 1 : 0)) {
        cell.classList.add('mobile-title');
      }
    });
  });
  table.classList.add('mobile-rows');
});

// Keep empty checks available on demand, after actionable coverage gaps.
document.querySelectorAll('.empty-groups').forEach(group => {
  const empty = group.parentElement.querySelectorAll('.coverage-group[data-empty]');
  if (!empty.length) return;
  group.querySelector('span').textContent = empty.length;
  group.append(...empty);
  group.hidden = false;
});

// Keep ordinary fragment links, including deep links from other pages and POST responses.
const sectionNav = document.querySelector('nav[data-sections]');
const sectionLinks = sectionNav ? [...sectionNav.querySelectorAll('a[href^="#"]')] : [];
const panels = sectionLinks.map(link => document.getElementById(link.hash.slice(1))).filter(Boolean);
if (sectionNav) panels.push(...document.querySelectorAll('[data-with]'));
const panelKey = panel => panel.dataset.with || panel.id;

function revealSection() {
  const target = document.getElementById(location.hash.slice(1));
  if (panels.length) {
    const source = target || [...document.forms].find(form => form.getAttribute('action') === location.pathname);
    const selected = panelKey(panels.find(panel => panel.contains(source || null)) || panels[0]);
    for (const panel of panels) {
      panel.classList.add('section-panel');
      panel.classList.toggle('is-current', panelKey(panel) === selected);
    }
    for (const link of sectionLinks) {
      if (link.hash === '#' + selected) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    }
  }
  if (!target) return;
  let opened = false;
  for (let el = target; el; el = el.parentElement) {
    if (el.tagName === 'DETAILS' && !el.open) {
      el.open = true;
      opened = true;
    }
  }
  if (opened || target.closest('.section-panel')) target.scrollIntoView({block: 'start'});
}
window.addEventListener('hashchange', revealSection);
revealSection();

const plan = document.getElementById('plan-edit');
if (plan) {
  // Treat panel wall time as a calendar, regardless of the browser's timezone.
  const now = Date.parse(plan.dataset.now + 'Z');
  const hourMs = 3600000;
  for (const row of plan.querySelectorAll('[data-clock]')) {
    const field = suffix => plan.elements[row.dataset.clock + '_' + suffix];
    const interval = field('interval'), hour = field('hour'), day = field('weekday');
    const next = row.querySelector('.calendar-next');
    const saved = next.cloneNode(true);
    function preview() {
      const hours = Number(interval.value);
      day.hidden = hours !== 168;
      if (row.dataset.available === '0') return;
      if (field('state').value === 'paused') {
        next.textContent = plan.dataset.paused;
        return;
      }
      if (![interval, hour, day, field('state')].some(changed)) {
        next.replaceChildren(...saved.cloneNode(true).childNodes);
        return;
      }
      const base = new Date(now);
      base.setUTCHours(Number(hour.value), 0, 0, 0);
      if (hours === 168) base.setUTCDate(base.getUTCDate() + (Number(day.value) + 8 - base.getUTCDay()) % 7);
      let slot = base.getTime();
      if (hours < 24) slot += Math.floor((now - slot) / (hours * hourMs)) * hours * hourMs;
      if (slot + hourMs <= now) slot += (hours === 48 ? 24 : hours) * hourMs;
      next.textContent = slot <= now ? plan.dataset.wait : new Date(slot).toISOString().slice(0, 16).replace('T', ' ');
    }
    row.addEventListener('change', preview);
    preview();
  }
  const minimum = plan.elements.min_interval_hours;
  const updateMinimum = () => {
    document.getElementById('host-limit-note').hidden =
      Number(plan.elements.host_interval.value) >= Number(minimum.value || minimum.dataset.default);
  };
  plan.addEventListener('change', updateMinimum);
  updateMinimum();
}

const triggerLimit = document.getElementById('trigger-limit');
if (triggerLimit) {
  const enabled = triggerLimit.closest('form').elements.enabled;
  const updateLimit = () => { triggerLimit.hidden = !enabled.checked; };
  enabled.addEventListener('change', updateLimit);
  updateLimit();
}

// Compare current values with the HTML defaults. Never persist field values.
const dirty = new Set();
let submitting = null;
function changed(field) {
  if (!field.name || field.disabled || ['hidden', 'submit', 'button'].includes(field.type)) return false;
  if (field.type === 'file') return field.files.length > 0;
  if (field.type === 'checkbox' || field.type === 'radio') return field.checked !== field.defaultChecked;
  if (field.tagName === 'SELECT') {
    const index = [...field.options].findIndex(option => option.defaultSelected);
    return field.selectedIndex !== Math.max(index, 0);
  }
  return field.value !== field.defaultValue;
}
// Password managers can populate settings before the user touches the page.
// Keep other forms' programmatic changes (e.g. bulk selection) in the guard.
const manuallyEdited = new WeakSet();
function hasChanges(form) {
  const manual = form.dataset.guard === 'manual';
  return [...form.elements].some(field =>
    (!manual || manuallyEdited.has(field)) && changed(field)
  );
}
function track(event) {
  const field = event.target;
  const form = field.form;
  if (!form?.hasAttribute('data-guard')) return;
  if (form.dataset.guard === 'manual' && event.isTrusted && !field.matches(':autofill')) {
    manuallyEdited.add(field);
  }
  if (hasChanges(form)) dirty.add(form);
  else dirty.delete(form);
  const panel = form.closest('.section-panel');
  if (panel) {
    const key = panelKey(panel);
    const unsaved = [...dirty].some(f => {
      const owner = f.closest('.section-panel');
      return owner && panelKey(owner) === key;
    });
    sectionLinks.find(link => link.hash === '#' + key)?.classList.toggle('has-edits', unsaved);
  }
}
document.addEventListener('input', track);
document.addEventListener('change', track);
document.addEventListener('submit', event => {
  if (event.defaultPrevented) return;
  const form = event.target;
  submitting = form;
  const section = form.closest('details[id], .card[id]') || (form.id ? form : null);
  if (section && form.hasAttribute('data-guard') && !form.action.includes('#')) {
    form.action += '#' + section.id;
  }
});
window.addEventListener('beforeunload', event => {
  const saved = submitting;
  submitting = null;
  if ([...dirty].some(form => form !== saved && form.isConnected && !form.closest('dialog:not([open])') && hasChanges(form))) {
    event.preventDefault();
    event.returnValue = true;
  }
});

const slaExample = document.querySelector('#sla-example');
if (slaExample) {
  const days = document.getElementById('kev');
  function deadline() {
    const date = new Date(Date.now() + days.valueAsNumber * 86400000);
    slaExample.querySelector('output').value = days.valueAsNumber >= 1 && date.getUTCFullYear() < 10000
      ? date.toLocaleDateString(document.documentElement.lang, {timeZone: slaExample.dataset.zone}) : '—';
  }
  days.addEventListener('input', deadline);
  deadline();
}

const changes = document.querySelector('[data-changes]');
if (changes) {
  changes.form.addEventListener('input', () => {
    const fields = [...changes.form.elements].filter(changed).map(f => f.labels?.[0]?.textContent.trim() || f.dataset.label || f.name);
    changes.value = fields.length ? changes.dataset.changes + ' · ' + fields.join(', ') : '';
  });
}

const photo = document.getElementById('photo');
const photoPreview = document.getElementById('photo-preview');
if (photo && photoPreview) {
  photoPreview.addEventListener('error', () => { photoPreview.hidden = true; });
  photo.addEventListener('change', () => {
    const file = photo.files[0];
    photoPreview.hidden = true;
    photoPreview.removeAttribute('src');
    if (!file || file.size > 10 * 1024 * 1024 || !/^image\/(jpeg|png|webp|gif|bmp|avif)$/.test(file.type)) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (file !== photo.files[0]) return;
      photoPreview.src = reader.result;
      photoPreview.hidden = false;
    };
    reader.readAsDataURL(file);
  });
}

// Store only the detail path for the next navigation in this tab. The site sends no referrer.
try {
  const key = 'panel.returnFocus';
  const path = sessionStorage.getItem(key);
  sessionStorage.removeItem(key);
  if (path && !location.hash) {
    const link = [...document.querySelectorAll('a.row-link-target')].find(a => a.pathname === path);
    if (link) {
      link.focus({preventScroll: true});
      link.scrollIntoView({block: 'center'});
    }
  }
  document.querySelector('[data-list-return]')?.addEventListener('click', event => {
    if (!event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
      sessionStorage.setItem(key, location.pathname);
    }
  });
} catch {
  // Navigation also works with storage disabled.
}

// Row actions have their own forms. The checkboxes belong to the shared review dialog.
const assetForm = document.getElementById('asset-bulk');
if (assetForm) {
  const boxes = [...document.querySelectorAll('[data-asset-select]')];
  const all = document.getElementById('asset-all');
  const count = document.getElementById('asset-count');
  const review = document.getElementById('asset-review');
  const operation = document.getElementById('asset-operation');
  const dialog = assetForm.closest('dialog');
  const table = boxes[0].closest('table');
  const toolbar = all.closest('.asset-toolbar');
  const exit = document.getElementById('asset-exit');
  const selected = () => boxes.filter(box => box.checked);
  let opener;
  const update = row => {
    const n = selected().length;
    const active = n > 0;
    if (active !== table.classList.contains('is-selecting')) {
      // Mobile cards change height when their single-item actions disappear.
      // Keep the same row in view even far down a long page.
      const anchor = row || document.elementFromPoint(innerWidth / 2, innerHeight / 2)?.closest('tr');
      const top = anchor?.getBoundingClientRect().top;
      toolbar.hidden = !active;
      table.classList.toggle('is-selecting', active);
      boxes.forEach(box => { box.hidden = !active; });
      if (!active) {
        operation.selectedIndex = 0;
        assetForm.reset();
        (row?.querySelector('summary') || opener)?.focus({preventScroll: true});
      }
      if (anchor && table.contains(anchor)) {
        window.scrollBy({top: anchor.getBoundingClientRect().top - top, behavior: 'instant'});
        anchor.scrollIntoView({block: 'nearest', inline: 'nearest', behavior: 'instant'});
      }
    }
    all.checked = n === boxes.length;
    all.indeterminate = n > 0 && n < boxes.length;
    count.value = count.dataset.format.replace('{n}', n);
    review.disabled = !active;
  };
  const selectAll = checked => {
    boxes.forEach(box => { box.checked = checked; });
    update();
  };
  all.addEventListener('change', () => selectAll(all.checked));
  exit.addEventListener('click', () => selectAll(false));
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !toolbar.hidden && !document.querySelector('dialog[open]')) {
      selectAll(false);
    }
  });

  // A row click in selection mode must not reach the normal detail-page navigation.
  table.addEventListener('click', event => {
    const start = event.target.closest('[data-asset-start]');
    if (toolbar.hidden && !start) return;
    const row = event.target.closest('tr');
    const box = row?.querySelector('[data-asset-select]');
    if (!box || event.target === box) return;
    event.preventDefault();
    event.stopPropagation();
    if (start) {
      const menu = start.closest('details');
      opener = menu.querySelector('summary');
      menu.open = false;
    }
    box.checked = !box.checked;
    update(row);
    if (!toolbar.hidden) box.focus({preventScroll: true});
  });
  table.addEventListener('auxclick', event => {
    if (toolbar.hidden || event.button !== 1) return;
    event.preventDefault();
    event.stopPropagation();
  });
  table.addEventListener('change', event => {
    if (event.target.matches('[data-asset-select]')) update(event.target.closest('tr'));
  });
  window.addEventListener('pageshow', () => selectAll(false));
  update();

  review.addEventListener('click', () => {
    const action = operation.value;
    const title = operation.selectedOptions[0].textContent;
    const submit = assetForm.querySelector('[type=submit]');
    assetForm.elements.namedItem('action').value = action;
    assetForm.elements.namedItem('confirm_delete').checked = false;
    assetForm.querySelectorAll('[data-operation]').forEach(section => {
      section.hidden = section.dataset.operation !== action;
      section.querySelectorAll('input, select, textarea').forEach(field => { field.disabled = section.hidden; });
    });
    const selection = selected();
    document.getElementById('asset-title').textContent = title + ' (' + selection.length + ')';
    const list = assetForm.querySelector('.asset-preview');
    list.replaceChildren();
    selection.forEach(box => {
      const item = document.createElement('li');
      item.textContent = box.dataset.label;
      if (action === 'assign' && box.dataset.imageName) {
        const name = document.createElement('input');
        name.type = 'hidden';
        name.name = 'image_names';
        name.value = box.dataset.imageName;
        item.append(name);
      }
      list.append(item);
    });
    const warning = document.getElementById('asset-no-name');
    if (warning) {
      warning.hidden = action !== 'assign' || selection.every(box => box.dataset.imageName);
      submit.disabled = !warning.hidden;
    }
    submit.textContent = title;
    submit.className = action === 'delete' ? 'btn btn-danger' : 'btn btn-primary';
    dialog.showModal();
    list.scrollTop = 0;
    if (action === 'delete') assetForm.querySelector('[data-modal-close]').focus();
  });
}
