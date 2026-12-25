// Armada dashboard: Planned servicing: what is due on which device, recording and postponing work, service plans, and warranties.
'use strict';

const SERVICE_TEXT = { overdue: 'overdue', soon: 'due soon', ok: 'on schedule' };

// Dates here are days ("2027-01-31"), not moments: showing one must not
// move it into another day.
function fmtDay(s) {
  return s ? new Date(s + 'T00:00:00').toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }) : '—';
}
function localDay(offset = 0) {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')].join('-');
}
const nDays = n => `${n} day${n === 1 ? '' : 's'}`;
const daysText = n => n < 0 ? nDays(-n) + ' overdue' : n === 0 ? 'today' : 'in ' + nDays(n);
const everyText = p => p.every === 1 ? 'every ' + p.unit.replace(/s$/, '') : `every ${p.every} ${p.unit}`;

function dueCell(it) {
  return h('td', { class: 'nowrap' }, badge(SERVICE_TEXT[it.state]), h('div', { class: 'muted' }, `${fmtDay(it.due)} · ${daysText(it.days_left)}${it.postponed ? ' · postponed' : ''}`));
}

// serviceForm records work, or moves a due date, for one or more devices.
// open(what) shows it: {kind: 'done'|'postponed', devices: [{id, name}],
// plan, heading} where plan is null for work outside any plan, and heading
// is the title's level on the page (default h2).
function serviceForm(onSaved) {
  const el = h('form', { class: 'stack hidden', 'data-section': 'service-form', onsubmit: submit });
  let cur = null, f = null;
  function close() { cur = null; el.classList.add('hidden'); el.replaceChildren(); }
  function open(what) {
    cur = what;
    const { plan, devices } = what;
    const names = devices.slice(0, 5).map(d => d.name).join(', ') + (devices.length > 5 ? ` and ${devices.length - 5} more` : '');
    const buttons = label => h('div', { class: 'btn-row' }, h('button', { class: 'btn primary', type: 'submit' }, label), h('button', { class: 'btn', type: 'button', onclick: close }, 'Cancel'));
    f = { note: h('input', { maxlength: 4000, 'aria-label': 'Service note' }) };
    if (what.kind === 'postponed') {
      f.until = h('input', { type: 'date', required: true, min: localDay(1), 'aria-label': 'New date' });
      f.note.required = true;
      f.note.placeholder = 'e.g. store closed for renovation';
      replace(el, h(cur.heading || 'h2', {}, `Postpone “${plan.name}”`), h('p', { class: 'muted' }, names),
        h('div', { class: 'form-grid' }, h('label', {}, 'New date', f.until), h('label', { class: 'wide' }, 'Why', f.note)),
        h('p', { class: 'muted' }, 'Moves only the next date. After that service the usual interval applies again.'),
        buttons('Postpone'));
    } else {
      f.date = h('input', { type: 'date', required: true, value: localDay(), max: localDay(), 'aria-label': 'Done on' });
      f.by = h('input', { maxlength: 100, placeholder: 'you', 'aria-label': 'Done by' });
      f.title = plan ? null : h('input', { required: true, maxlength: 100, placeholder: 'e.g. Replaced the power supply', 'aria-label': 'What was done' });
      f.items = ((plan && plan.checklist) || []).map((item, i) => ({ item,
        result: h('select', { required: true, 'aria-label': 'Result: ' + item }, [['', 'choose…'], ['ok', 'OK'], ['problem', 'Problem'], ['skipped', 'Skipped']].map(([v, l]) => h('option', { value: v }, l))),
        note: h('input', { maxlength: 500, placeholder: 'note', 'aria-label': 'Note: ' + item }) }));
      replace(el, h(cur.heading || 'h2', {}, plan ? `Record “${plan.name}”` : 'Record other work'), h('p', { class: 'muted' }, names),
        plan && plan.instructions ? h('p', { class: 'pre-wrap' }, plan.instructions) : null,
        f.items.length ? [h('div', { class: 'svc-checks' }, f.items.map(x => [h('span', {}, x.item), x.result, x.note])),
          h('div', {}, h('button', { class: 'btn small', type: 'button', onclick: () => { for (const x of f.items) if (!x.result.value) x.result.value = 'ok'; } }, 'Mark the rest OK'))] : null,
        h('div', { class: 'form-grid' }, f.title ? h('label', { class: 'wide' }, 'What was done', f.title) : null,
          h('label', {}, 'Done on', f.date), h('label', {}, 'Done by', f.by), h('label', { class: 'wide' }, 'Note (optional)', f.note)),
        buttons(devices.length === 1 ? 'Record' : `Record on ${devices.length} devices`));
    }
    el.classList.remove('hidden');
    (f.until || f.title || (f.items.length ? f.items[0].result : f.date)).focus();
  }
  async function submit(e) {
    e.preventDefault();
    const body = { kind: cur.kind, device_ids: cur.devices.map(d => d.id), plan_id: cur.plan ? cur.plan.id : '', note: f.note.value.trim() };
    if (cur.kind === 'postponed') body.until = f.until.value;
    else {
      body.date = f.date.value;
      body.done_by = f.by.value.trim();
      if (f.title) body.title = f.title.value.trim();
      body.results = f.items.map(x => ({ item: x.item, result: x.result.value, note: x.note.value.trim() }));
    }
    const btn = el.querySelector('button[type=submit]');
    btn.disabled = true; // not twice
    const ok = await guard(() => api('POST', '/api/v1/service-records', body), cur.kind === 'postponed' ? 'Postponed' : 'Recorded');
    btn.disabled = false;
    if (ok === undefined) return;
    close();
    onSaved();
  }
  return { el, open, isOpen: () => !!cur };
}

// ---------- the Servicing page ----------

async function viewServicing(root) {
  const fleetOp = !!me && (ROLE_RANK[me.fleet_role] || 0) >= ROLE_RANK.operator;
  const scopes = ((me && me.grants) || []).filter(g => (ROLE_RANK[g.role] || 0) >= ROLE_RANK.operator && scopeText(g.scope)).map(g => g.scope);
  const canPlan = fleetOp || scopes.length > 0;
  const canEdit = sc => fleetOp || (scopeText(sc) !== '' && scopes.some(c => scopeText(c) === scopeText(sc)));

  const count = h('span', {});
  const stateSel = h('select', { 'aria-label': 'Show' }, [['', 'Overdue and due soon'], ['overdue', 'Overdue'], ['all', 'Everything planned']].map(([v, l]) => h('option', { value: v }, l)));
  const planSel = h('select', { 'aria-label': 'Service plan' });
  const list = h('div', { class: 'card flush', 'data-section': 'service-due' });
  const bar = h('div', { class: 'bulk-bar hidden need-support' });
  const plansBox = h('div', { class: 'card flush', 'data-section': 'service-plans' });
  const warrantyBox = h('div', { class: 'card flush', 'data-section': 'warranties' });
  const selected = new Map(); // "device plan" -> item
  let data = null, plans = [], planNames = new Map(), groupNames = {};
  const form = serviceForm(() => { selected.clear(); refresh(); });
  const formCard = h('div', { class: 'card mt hidden' }, form.el);
  new MutationObserver(() => formCard.classList.toggle('hidden', form.el.classList.contains('hidden'))).observe(form.el, { attributes: true });
  const section = (title, sub) => h('div', { class: 'page-head mt' }, h('div', {}, h('h2', {}, title), h('div', { class: 'muted' }, sub)));
  const pf = canPlan ? planForm() : null;

  append(root, pageHead('Servicing', count),
    h('div', { class: 'toolbar' }, stateSel, planSel), bar, formCard, h('div', { class: 'spacer' }), list,
    canPlan ? [section('Service plans', 'Which devices need what, and how often. A device is due one interval after it was last serviced.'), pf.el, plansBox] : null,
    section('Warranties', 'Ending within 60 days, or ended in the last 30. Set the date in a device\'s inventory, or import it as warranty_until.'), warrantyBox);

  const key = it => it.device_id + ' ' + it.plan_id;
  const start = (kind, items) => {
    const plan = data.plans.find(p => p.id === items[0].plan_id);
    form.open({ kind, plan, devices: items.map(it => ({ id: it.device_id, name: it.device_name })) });
    formCard.scrollIntoView({ block: 'nearest' });
  };
  function renderBar() {
    const items = [...selected.values()];
    bar.classList.toggle('hidden', !items.length);
    if (!items.length) return;
    const one = items.every(it => it.plan_id === items[0].plan_id);
    const plan = data.plans.find(p => p.id === items[0].plan_id);
    replace(bar, h('strong', {}, `${items.length} selected`),
      one ? [h('button', { class: 'btn primary', onclick: () => start('done', items) }, 'Record as done…'),
        plan && plan.can_postpone ? h('button', { class: 'btn need-operator', onclick: () => start('postponed', items) }, 'Postpone…') : null]
        : h('span', {}, 'Choose devices of one service at a time.'),
      h('button', { class: 'btn', onclick: () => { selected.clear(); render(); } }, 'Clear'));
  }
  function render() {
    const c = data.counts;
    replace(count, `${c.overdue} overdue · ${c.soon} due soon · ${c.devices} device${c.devices === 1 ? '' : 's'} under a service plan`);
    const items = data.items;
    for (const k of [...selected.keys()]) if (!items.some(it => key(it) === k)) selected.delete(k);
    const pick = (it, on) => { on ? selected.set(key(it), it) : selected.delete(key(it)); render(); };
    const allBox = h('input', { type: 'checkbox', 'aria-label': 'Select all shown', checked: items.length > 0 && items.every(it => selected.has(key(it))),
      onclick: e => { for (const it of items) e.target.checked ? selected.set(key(it), it) : selected.delete(key(it)); render(); } });
    replace(list, table([h('span', { class: 'need-support' }, allBox), 'Device', 'Service', 'Due', 'Last done', ''], items.map(it => h('tr', { class: selected.has(key(it)) ? 'selected' : '' },
      h('td', { class: 'need-support pick' }, h('input', { type: 'checkbox', 'aria-label': `Select ${it.device_name}: ${it.plan_name}`, checked: selected.has(key(it)), onchange: e => pick(it, e.target.checked) })),
      h('td', {}, h('a', { href: '#/devices/' + it.device_id }, it.device_name), h('div', { class: 'muted' }, [it.customer, it.location].filter(Boolean).join(' · '))),
      h('td', {}, it.plan_name), dueCell(it), h('td', { class: 'nowrap' }, it.last_done ? fmtDay(it.last_done) : h('span', { class: 'muted' }, 'never')),
      h('td', {}, h('div', { class: 'btn-row need-support' }, h('button', { class: 'btn small', onclick: () => start('done', [it]) }, 'Record'))))),
    c.devices ? 'Nothing is due.' : canPlan ? 'No device has planned servicing yet. Add a service plan below.' : 'No device has planned servicing.'),
    data.truncated ? h('p', { class: 'pad muted' }, `Only the first ${items.length} are shown. Choose one plan or customer to see the rest.`) : null);
    renderBar();
    replace(warrantyBox, table(['Device', 'Warranty until', ''], data.warranties.map(w => h('tr', {},
      h('td', {}, h('a', { href: '#/devices/' + w.device_id }, w.device_name), w.customer ? h('div', { class: 'muted' }, w.customer) : null),
      h('td', { class: 'nowrap' }, fmtDay(w.until)),
      h('td', {}, w.days_left < 0 ? h('span', { class: 'muted' }, `ended ${nDays(-w.days_left)} ago`) : `ends ${daysText(w.days_left)}`))), 'No warranty ends soon.'));
    // Filter choices: every plan seen so far, so filtering doesn't lose them.
    for (const p of [...data.plans, ...plans]) planNames.set(p.id, p.name);
    const keep = planSel.value;
    replace(planSel, h('option', { value: '' }, 'All services'), [...planNames].sort((a, b) => a[1].localeCompare(b[1])).map(([v, l]) => h('option', { value: v }, l)));
    planSel.value = keep;
  }
  function renderPlans() {
    if (!canPlan) return;
    replace(plansBox, table(['Plan', 'For', 'Every', 'Devices', 'Due', ''], plans.map(p => {
      const c = p.counts || { devices: 0, overdue: 0, soon: 0 }, sel = p.selector || {};
      return h('tr', {},
        h('td', {}, h('strong', {}, p.name), ' ', badge(p.enabled ? 'enabled' : 'disabled'), p.created_by ? h('div', { class: 'muted' }, 'by ' + p.created_by) : null,
          (p.checklist || []).length ? h('div', { class: 'muted' }, `${p.checklist.length} checklist item${p.checklist.length === 1 ? '' : 's'}`) : null),
        h('td', {}, scopeText(p.client_scope) ? labelChips(p.client_scope.labels) : null,
          Object.keys(sel.labels || {}).length ? labelChips(sel.labels) : null,
          (sel.device_ids || []).length ? h('div', { class: 'muted' }, `${sel.device_ids.length} named device${sel.device_ids.length === 1 ? '' : 's'}`) : null,
          sel.group ? h('div', { class: 'muted' }, 'group ' + (groupNames[sel.group] || sel.group)) : null,
          sel.channel ? h('div', { class: 'muted' }, 'channel ' + sel.channel) : null,
          !scopeText(p.client_scope) && !Object.keys(sel.labels || {}).length && !(sel.device_ids || []).length && !sel.group && !sel.channel ? h('span', { class: 'muted' }, 'every device') : null),
        h('td', { class: 'nowrap' }, everyText(p)), h('td', {}, c.devices),
        h('td', { class: 'nowrap' }, c.overdue ? h('span', { class: 'bad' }, `${c.overdue} overdue`) : null, c.overdue && c.soon ? ' · ' : null, c.soon ? `${c.soon} soon` : null, !c.overdue && !c.soon ? '—' : null),
        h('td', {}, canEdit(p.client_scope) ? h('div', { class: 'btn-row' },
          h('button', { class: 'btn small', onclick: () => pf.edit(p) }, 'Edit'),
          h('button', { class: 'btn small', onclick: async () => {
            if (await guard(() => api('PUT', '/api/v1/service-plans/' + p.id, { ...p, enabled: !p.enabled }))) refresh();
          } }, p.enabled ? 'Disable' : 'Enable'),
          h('button', { class: 'btn small danger', onclick: async () => {
            if (!confirm(`Delete the service plan ${p.name}? What was done stays in each device's history.`)) return;
            if (await guard(() => api('DELETE', '/api/v1/service-plans/' + p.id).then(() => true), 'Deleted')) { planNames.delete(p.id); if (planSel.value === p.id) planSel.value = ''; refresh(); }
          } }, 'Delete')) : null));
    }), 'No service plans yet.'));
  }

  function planForm() {
    const blank = { every: 6, unit: 'months', remind_days: 14, time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' };
    let editing = null;
    const title = h('h3', {}); // under the section's heading
    const who = fleetOp ? h('input', { placeholder: 'empty = vendor-wide, or customer=acme', 'aria-label': 'Plan for client' })
      : h('select', { 'aria-label': 'Plan for client' }, scopes.map((sc, i) => h('option', { value: String(i) }, scopeText(sc))));
    const whoLabel = h('label', { class: fleetOp || scopes.length > 1 ? '' : 'hidden' }, 'For client', who);
    const name = h('input', { required: true, maxlength: 100, placeholder: 'Clean the fans', 'aria-label': 'Plan name' });
    const every = h('input', { type: 'number', required: true, min: '1', max: '3650', 'aria-label': 'Every' });
    const unit = h('select', { 'aria-label': 'Interval unit' }, ['days', 'weeks', 'months', 'years'].map(u => h('option', { value: u }, u)));
    const labels = h('input', { placeholder: 'empty = every device, or role=kiosk', 'aria-label': 'Plan devices' });
    const first = h('input', { type: 'date', 'aria-label': 'First due' });
    const remind = h('input', { type: 'number', min: '0', max: '365', required: true, 'aria-label': 'Remind days ahead' });
    const tz = h('input', { 'aria-label': 'Plan time zone' });
    const checks = h('textarea', { rows: 4, placeholder: 'Fans clean\nVents clear\nCables firm', 'aria-label': 'Checklist, one item per line' });
    const instructions = h('textarea', { rows: 3, maxlength: 4000, placeholder: 'what it involves, tools and parts to bring', 'aria-label': 'Instructions' });
    const save = h('button', { class: 'btn primary', type: 'submit' });
    const cancel = h('button', { class: 'btn', type: 'button', onclick: () => fill(null) }, 'Cancel');
    const kept = h('p', { class: 'muted' });
    const el = h('div', { class: 'card mb', 'data-section': 'service-plan-form' }, h('form', { class: 'stack', onsubmit: submit }, title,
      h('div', { class: 'form-grid' }, whoLabel, h('label', {}, 'Name', name), h('label', {}, 'Every', h('span', { class: 'svc-every' }, every, unit)),
        h('label', {}, 'Devices (labels)', labels), h('label', {}, 'First due (optional)', first), h('label', {}, 'Due soon from (days ahead)', remind), h('label', {}, 'Time zone', tz),
        h('label', { class: 'wide' }, 'Checklist, one item per line (optional)', checks), h('label', { class: 'wide' }, 'Instructions (optional)', instructions)),
      kept, h('p', { class: 'muted' }, 'First due applies to devices already in the fleet by then; devices enrolled later are first due one interval after that. Leave it empty to count from today.'),
      h('div', { class: 'btn-row' }, save, cancel)));
    function fill(p) {
      editing = p;
      const v = p || blank, sel = (p && p.selector) || {};
      title.textContent = p ? 'Change ' + p.name : 'Add a service plan';
      save.textContent = p ? 'Save plan' : 'Add plan';
      cancel.classList.toggle('hidden', !p);
      whoLabel.classList.toggle('hidden', !!p || !(fleetOp || scopes.length > 1)); // whose it is doesn't change
      name.value = v.name || ''; every.value = v.every; unit.value = v.unit; first.value = v.first_due || '';
      labels.value = sortedEntries(sel.labels).map(([k, x]) => k + '=' + x).join(', ');
      remind.value = v.remind_days ?? 14; tz.value = v.time_zone || 'UTC';
      checks.value = (v.checklist || []).join('\n'); instructions.value = v.instructions || '';
      const other = [(sel.device_ids || []).length && 'named devices', sel.group && 'a device group', sel.channel && 'a channel'].filter(Boolean);
      kept.textContent = other.length ? `This plan also picks its devices by ${other.join(' and ')}; saving here keeps that.` : '';
      kept.classList.toggle('hidden', !other.length);
    }
    async function submit(e) {
      e.preventDefault();
      let body;
      try {
        body = { ...(editing || { enabled: true, client_scope: fleetOp ? { labels: parseLabels(who.value) } : scopes[parseInt(who.value || '0', 10)] }),
          name: name.value.trim(), every: parseInt(every.value, 10), unit: unit.value, first_due: first.value, remind_days: parseInt(remind.value, 10), time_zone: tz.value.trim(),
          checklist: checks.value.split('\n').map(s => s.trim()).filter(Boolean), instructions: instructions.value.trim() };
        body.selector = { ...body.selector, labels: parseLabels(labels.value) };
      } catch (err) { return toast(err.message, true); }
      const ok = await guard(() => editing ? api('PUT', '/api/v1/service-plans/' + editing.id, body) : api('POST', '/api/v1/service-plans', body), editing ? 'Plan saved' : 'Plan added');
      if (ok) { fill(null); refresh(); }
    }
    fill(null);
    return { el, edit: p => { fill(p); el.scrollIntoView({ block: 'nearest' }); name.focus(); } };
  }

  stateSel.addEventListener('change', () => guard(refresh));
  planSel.addEventListener('change', () => guard(refresh));
  let seq = 0;
  async function refresh() {
    const my = ++seq;
    const q = new URLSearchParams({ state: stateSel.value || 'due' });
    if (planSel.value) q.set('plan', planSel.value);
    const [d, p] = await Promise.all([api('GET', '/api/v1/servicing?' + q), canPlan ? api('GET', '/api/v1/service-plans') : []]);
    if (my !== seq) return;
    data = d; plans = p;
    render(); renderPlans();
  }
  if (fleetOp) for (const g of await api('GET', '/api/v1/groups').catch(() => [])) groupNames[g.id] = g.name;
  await guard(refresh);
  return async () => { if (!root.contains(document.activeElement) || document.activeElement === document.body) await refresh(); };
}

// ---------- the device page ----------

// deviceServicing is a device's planned servicing and service history.
function deviceServicing(id, getDevice, onChange) {
  const now = h('div', {}), history = h('div', {});
  const form = serviceForm(() => { load(); onChange(); });
  const other = h('button', { class: 'btn need-support', onclick: () => form.open({ heading: 'h3', kind: 'done', plan: null, devices: [{ id, name: getDevice().name }] }) }, 'Record other work…');
  const el = h('section', { class: 'card flush', 'aria-label': 'Servicing', 'data-section': 'device-servicing' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Servicing'), other), now, form.el, history);
  form.el.classList.add('pad');
  async function load() {
    const ds = await api('GET', `/api/v1/devices/${id}/servicing`);
    const dev = getDevice();
    other.classList.toggle('hidden', dev.lifecycle === 'retired');
    const plan = pid => ds.plans.find(p => p.id === pid);
    const open = (kind, it) => form.open({ heading: 'h3', kind, plan: plan(it.plan_id), devices: [{ id, name: dev.name }] });
    replace(now, ds.items.length ? table(['Service', 'Due', 'Last done', ''], ds.items.map(it => h('tr', {},
      h('td', {}, it.plan_name), dueCell(it), h('td', { class: 'nowrap' }, it.last_done ? fmtDay(it.last_done) : h('span', { class: 'muted' }, 'never')),
      h('td', {}, h('div', { class: 'btn-row need-support' },
        h('button', { class: 'btn small', onclick: () => open('done', it) }, 'Record'),
        plan(it.plan_id).can_postpone ? h('button', { class: 'btn small need-operator', onclick: () => open('postponed', it) }, 'Postpone') : null)))))
      : h('p', { class: 'pad muted' }, dev.lifecycle === 'active' ? 'Nothing planned for this device. ' : 'Nothing is due while the device is out of service. ', h('a', { href: '#/servicing' }, 'Service plans')));
    replace(history, ds.records.length ? h('div', { class: 'pad' }, h('h3', {}, 'What was done'), h('ul', { class: 'mini-list' }, ds.records.map(r => h('li', {},
      h('div', {}, h('strong', {}, r.title), r.kind === 'postponed' ? ` postponed to ${fmtDay(r.until)}` : ` on ${fmtDay(r.date)}`, r.problems ? [' ', badge(r.problems === 1 ? 'problem' : r.problems + ' problems')] : null),
      (r.results || []).filter(x => x.result !== 'ok').map(x => h('div', { class: x.result === 'problem' ? 'bad' : 'muted' }, `${x.item}: ${x.result}${x.note ? ', ' + x.note : ''}`)),
      r.note ? h('div', { class: 'pre-wrap' }, r.note) : null,
      h('div', { class: 'muted' }, [r.done_by && 'by ' + r.done_by, r.created_by && r.created_by !== r.done_by ? 'recorded by ' + r.created_by : null].filter(Boolean).join(' · '),
        !me.scoped || !r.vendor ? [' ', h('button', { class: 'btn small ghost need-operator', 'aria-label': `Delete the record ${r.title} of ${r.date}`, onclick: async () => {
          if (!confirm(`Delete this record of ${r.title}? Do this only if it was entered by mistake: when the device is next due is worked out from its records.`)) return;
          if (await guard(() => api('DELETE', '/api/v1/service-records/' + r.id).then(() => true), 'Record deleted')) { load(); onChange(); }
        } }, 'Delete')] : null)))),
      ds.truncated ? h('p', { class: 'muted' }, `The latest ${ds.records.length} records are shown.`) : null) : null);
  }
  return { el, load };
}
