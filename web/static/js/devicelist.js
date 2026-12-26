// Armada dashboard: the device list: filters, columns, sorting, grouping and saved views.
'use strict';

// What this browser remembers about the list: which columns, how dense,
// how sorted and grouped, and the filter sets saved by name.
const LIST_PREFS = 'armada.deviceList';
function listPrefs() {
  try { return JSON.parse(store.get(LIST_PREFS)) || {}; } catch { return {}; }
}
function saveListPrefs(change) { store.set(LIST_PREFS, JSON.stringify({ ...listPrefs(), ...change })); }

// Rows are added a page at a time: thousands at once make the page unusable.
const LIST_PAGE = 100;
const AGENT_PACKAGES = new Set(['armada-agent', 'dev.armada.agent']);
const STATUS_ORDER = { offline: 0, unknown: 1, online: 2 };

// deviceColumns: every column the list can show. Labels that name a
// customer, project or site get columns of their own; the rest stay chips.
function deviceColumns(devices, names) {
  const keys = new Set(devices.flatMap(d => Object.keys(d.labels || {})));
  const own = [...new Set([...(groupings || []).map(g => g.key), 'site'])].filter(k => keys.has(k));
  const cap = k => k.charAt(0).toUpperCase() + k.slice(1).replace(/[_-]/g, ' ');
  const software = d => Object.fromEntries(Object.entries(d.packages || {}).filter(([k]) => !AGENT_PACKAGES.has(k)));
  const agent = d => (d.packages || {})['armada-agent'] || d.info.agent_version || '';
  const platform = d => d.parent_id ? `BLE · ${d.info.model}` : `${d.info.os || '?'}/${d.info.arch || '?'}`;
  const rest = d => Object.fromEntries(Object.entries(d.labels || {}).filter(([k]) => !own.includes(k)));
  const cols = [
    { key: 'name', name: 'Device', fixed: true, sort: d => d.name.toLowerCase(), cell: d => h('td', {},
      rowLink('#/devices/' + d.id, d.name),
      d.info.serial || (d.inventory && d.inventory.asset_tag) ? h('div', { class: 'muted small detail' },
        [d.inventory && d.inventory.asset_tag ? 'asset ' + d.inventory.asset_tag : null, d.info.serial ? 'S/N ' + d.info.serial : null].filter(Boolean).join(' · ')) : null,
      d.parent_id ? h('div', { class: 'muted small' }, 'via ', names[d.parent_id] || d.parent_id) : null,
      d.agent_status ? h('div', { class: 'muted small' }, d.agent_status) : null) },
    { key: 'status', name: 'Status', on: true, sort: d => STATUS_ORDER[d.status] ?? 3, cell: d => h('td', {},
      d.lifecycle === 'retired' ? lifecycleBadge(d) : badge(d.status),
      d.lifecycle !== 'retired' && lifecycleBadge(d) ? h('div', {}, lifecycleBadge(d)) : null,
      d.license_revoked && d.lifecycle !== 'retired' ? h('div', {}, badge('revoked')) : null,
      d.busy ? h('div', {}, busyBadge(d.busy)) : null,
      d.maintenance ? h('div', {}, maintBadge(d.maintenance)) : null) },
    // An offline device's health is the last thing it said, not how it is now.
    { key: 'health', name: 'Health', on: true, sort: d => -healthRank(d.health || 'ok'), cell: d => h('td', {}, d.status === 'online' || d.lifecycle === 'retired' ? badge(d.health || 'ok')
      : h('span', { class: 'muted', title: 'What it reported before it went quiet' }, 'was ' + (d.health || 'ok'))) },
    ...own.map(k => ({ key: 'label:' + k, name: cap(k), on: k !== 'project' && new Set(devices.map(d => (d.labels || {})[k])).size > 1, sort: d => (d.labels[k] || '\uffff').toLowerCase(),
      cell: d => h('td', {}, d.labels[k] || h('span', { class: 'muted' }, '—')) })),
    { key: 'platform', name: 'Platform', on: true, sort: platform, cell: d => h('td', { class: 'nowrap' }, platform(d)) },
    { key: 'software', name: 'Software', on: true, cell: d => h('td', {}, pkgChips(software(d))) },
    { key: 'agent', name: 'Agent', sort: agent, cell: d => h('td', { class: 'nowrap' }, agent(d) || '—') },
    { key: 'channel', name: 'Channel', on: new Set(devices.map(d => d.channel)).size > 1, sort: d => d.channel, cell: d => h('td', {}, d.channel) },
    { key: 'labels', name: 'Other labels', cell: d => h('td', {}, labelChips(rest(d))) },
    { key: 'ip', name: 'IP address', sort: d => (d.info.ips || [])[0] || '', cell: d => h('td', { class: 'mono' }, (d.info.ips || []).join(', ') || '—') },
    { key: 'location', name: 'Location', sort: d => (d.inventory || {}).location || '\uffff', cell: d => h('td', {}, (d.inventory || {}).location || '—') },
    { key: 'id', name: 'Device ID', cell: d => h('td', { class: 'mono' }, d.id) },
    { key: 'seen', name: 'Last seen', on: true, sort: d => -new Date(d.last_seen_at || 0), cell: d => h('td', { class: 'nowrap', title: d.last_seen_at }, ago(d.last_seen_at)) },
  ];
  return { cols, own };
}

// splitDevices splits devices by a label or a property, the groups with the
// most trouble first: is this one device, one site or everywhere?
function splitDevices(devices, by) {
  const of = by === 'platform' ? d => d.parent_id ? 'peripheral' : d.info.os || '?' : d => (d.labels || {})[by.slice(6)] || '';
  const groups = new Map();
  for (const d of devices) {
    const k = of(d);
    if (!groups.has(k)) groups.set(k, { name: k, devices: [], offline: 0, critical: 0, warning: 0 });
    const g = groups.get(k);
    g.devices.push(d);
    if (d.status === 'offline') g.offline++;
    else if (d.health === 'critical') g.critical++;
    else if (d.health === 'warning') g.warning++;
  }
  return [...groups.values()].sort((a, b) => (b.offline + b.critical) - (a.offline + a.critical) || b.warning - a.warning || a.name.localeCompare(b.name));
}

async function viewDevices(root, query) {
  const search = h('input', { type: 'search', placeholder: 'Search name, serial, IP, label…', title: 'Name, serial number, asset tag, location, IP address, model or label (site=berlin)', 'aria-label': 'Search devices' });
  const status = h('select', { 'aria-label': 'Status filter' }, [['', 'Any status'], ['online', 'Online'], ['offline', 'Offline'], ['unknown', 'Not heard from yet']].map(([v, l]) => h('option', { value: v }, l)));
  status.options[3].title = 'Not heard from since the server was away';
  const healthSel = h('select', { 'aria-label': 'Health filter' }, ['', 'critical', 'warning', 'unknown', 'ok'].map(v => h('option', { value: v }, v ? 'Health: ' + v : 'Any health')));
  const kindSel = h('select', { 'aria-label': 'Kind filter' }, [['', 'All kinds'], ['agent', 'Agents'], ['peripheral', 'Peripherals']].map(([v, l]) => h('option', { value: v }, l)));
  const lifeSel = h('select', { 'aria-label': 'Lifecycle filter' }, [['', 'In the fleet'], ['active', 'In service'], ['spare', 'Spares'],
    ['repair', 'In repair'], ['retired', 'Retired'], ['all', 'All, with retired']].map(([v, l]) => h('option', { value: v }, l)));
  const groupSel = groupPicker('Group filter', 'All groups');
  const bySel = h('select', { 'aria-label': 'Group rows by' });
  const saved = h('select', { 'aria-label': 'Saved views', class: 'hidden' });
  const list = h('div', { class: 'card flush device-list' });
  const count = h('span', {});
  const matching = h('p', { class: 'muted list-count', role: 'status' });
  const selected = new Set();
  const bulk = bulkBar(selected, () => { render(); guard(refresh); });
  const prefs = listPrefs();
  let sortBy = prefs.sort || 'name', desc = !!prefs.desc, dense = !!prefs.dense;
  let limit = LIST_PAGE;
  const open = new Set(); // groups unfolded

  // Filters live in the URL, so a view can be bookmarked, shared and kept on refresh.
  const FILTERS = [[status, 'status'], [healthSel, 'health'], [kindSel, 'kind'], [lifeSel, 'lifecycle'], [groupSel, 'group']];
  let grouped = '', only = null; // only: devices picked elsewhere, e.g. an incident's
  const readURL = async q => {
    const params = new URLSearchParams(q || '');
    search.value = params.get('q') || '';
    await guard(() => groupSel.load(params.get('group')));
    for (const [el, key] of FILTERS.slice(0, 4)) {
      const v = params.get(key) || '';
      el.value = [...el.options].some(o => o.value === v) ? v : '';
    }
    grouped = params.get('by') || '';
    only = params.get('ids') ? new Set(params.get('ids').split(',')) : null;
  };
  await readURL(query);
  const filterQuery = () => {
    const p = new URLSearchParams();
    if (search.value.trim()) p.set('q', search.value.trim());
    for (const [el, key] of FILTERS) if (el.value) p.set(key, el.value);
    if (grouped) p.set('by', grouped);
    if (only) p.set('ids', [...only].join(','));
    return p.toString();
  };
  const syncURL = () => {
    const q = filterQuery(), hash = '#/devices' + (q ? '?' + q : '');
    if (location.hash !== hash) history.replaceState(null, '', hash);
  };
  let shownDevices = [];
  const exportCSV = () => {
    const cell = v => {
      v = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; // not a formula in spreadsheets
      return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
    };
    const head = ['id', 'name', 'serial', 'asset_tag', 'location', 'contact', 'status', 'lifecycle', 'health', 'channel', 'platform', 'labels', 'packages', 'ips', 'last_seen', 'enrolled', 'purchased_on', 'warranty_until'];
    const rows = shownDevices.map(d => { const inv = d.inventory || {}; return [d.id, d.name, d.info.serial, inv.asset_tag, inv.location, inv.contact, d.status, d.lifecycle, d.health || 'ok',
      d.channel, d.parent_id ? 'ble/' + d.info.model : `${d.info.os}/${d.info.arch}`, sortedEntries(d.labels).map(([k, v]) => k + '=' + v).join(' '),
      sortedEntries(d.packages).map(([k, v]) => k + '=' + v).join(' '), (d.info.ips || []).join(' '), d.last_seen_at, d.enrolled_at, inv.purchased_on, inv.warranty_until]; });
    saveText(`devices-${new Date().toISOString().slice(0, 10)}.csv`, [head, ...rows].map(r => r.map(cell).join(',')).join('\n') + '\n', 'text/csv');
  };

  // Saved views: named sets of filters, kept in this browser.
  const views = () => listPrefs().views || [];
  const renderSaved = () => {
    const vs = views(), now = filterQuery();
    saved.classList.toggle('hidden', !vs.length);
    replace(saved, h('option', { value: '' }, 'Saved views…'), vs.map(v => h('option', { value: v.query }, v.name)));
    const hit = vs.find(v => v.query === now);
    saved.value = hit ? hit.query : '';
    saveBtn.textContent = hit ? `Forget view "${hit.name}"` : 'Save these filters as a view…';
    saveBtn.disabled = !now;
  };
  const saveBtn = h('button', { class: 'btn small', type: 'button', onclick: () => {
    const now = filterQuery(), hit = views().find(v => v.query === now);
    if (hit) saveListPrefs({ views: views().filter(v => v !== hit && v.query !== now) });
    else {
      const name = (prompt('Name this view (it is kept in this browser; copy the address to share it):', '') || '').trim();
      if (!name) return;
      saveListPrefs({ views: [...views().filter(v => v.name !== name), { name, query: now }].sort((a, b) => a.name.localeCompare(b.name)) });
    }
    renderSaved();
  } });
  saved.addEventListener('change', async () => { if (saved.value) { await readURL(saved.value); limit = LIST_PAGE; await guard(refresh); } });

  // Columns and density, in a small menu.
  const colBoxes = h('div', { class: 'stack' });
  const denseBox = h('input', { type: 'checkbox', checked: dense, onchange: e => { dense = e.target.checked; saveListPrefs({ dense }); render(); } });
  const display = h('details', { class: 'menu' }, h('summary', { class: 'btn' }, 'Display'),
    h('div', { class: 'menu-body' }, h('strong', {}, 'Columns'), colBoxes, h('label', { class: 'check' }, denseBox, 'Compact rows'),
      h('button', { class: 'btn small', type: 'button', onclick: () => { saveListPrefs({ cols: undefined, dense: false }); denseBox.checked = dense = false; colsKey = ''; render(); } }, 'Reset display'), saveBtn));
  document.addEventListener('click', function shut(e) {
    if (!display.isConnected) return document.removeEventListener('click', shut);
    if (!display.contains(e.target)) display.open = false;
  });
  display.addEventListener('keydown', e => { if (e.key === 'Escape') { display.open = false; display.firstChild.focus(); } });

  const recent = h('div', { class: 'need-operator mt' });
  append(root, pageHead('Devices', count, h('a', { class: 'btn fleet-only', href: '#/groups' }, 'Groups'),
    h('a', { class: 'btn need-operator', href: '#/schedules' }, 'Scheduled actions'),
    h('a', { class: 'btn primary need-operator', href: '#/enroll' }, 'Enroll devices')),
    h('div', { class: 'toolbar filters' }, search, status, healthSel, lifeSel, kindSel, groupSel, bySel, saved, display,
      h('button', { class: 'btn', onclick: exportCSV, title: 'The devices that match, with their inventory, as a spreadsheet' }, 'Export CSV')),
    bulk.el, matching, list, recent);

  let devices = [], names = {}, cols = [], own = [], colsKey = '';
  // The columns depend on the devices (which labels they have); the menu is
  // only rebuilt when that changes, so a refresh doesn't close it.
  function syncColumns() {
    ({ cols, own } = deviceColumns(devices, names));
    const chosen = listPrefs().cols || {};
    for (const c of cols) c.on = c.fixed || (chosen[c.key] ?? !!c.on);
    const key = cols.map(c => c.key + c.on).join();
    if (key === colsKey) return;
    colsKey = key;
    replace(colBoxes, cols.filter(c => !c.fixed).map(c => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: c.on, onchange: e => {
      saveListPrefs({ cols: { ...listPrefs().cols, [c.key]: e.target.checked } }); render();
    } }), c.name)));
    replace(bySel, h('option', { value: '' }, 'Not grouped'), own.map(k => h('option', { value: 'label:' + k }, 'By ' + k.replace(/[_-]/g, ' '))), h('option', { value: 'platform' }, 'By platform'));
    if (grouped && ![...bySel.options].some(o => o.value === grouped)) bySel.append(h('option', { value: grouped }, 'By ' + grouped.replace('label:', '')));
    bySel.value = grouped;
  }

  function render() {
    syncColumns();
    const q = search.value.trim().toLowerCase();
    const shown = devices.filter(d => (!only || only.has(d.id)) && (!status.value || d.status === status.value) && (!healthSel.value || d.health === healthSel.value) &&
      (!kindSel.value || (kindSel.value === 'peripheral') === !!d.parent_id) &&
      (!groupSel.value || (d.groups || []).includes(groupSel.value)) && (!q || [
      d.id, d.name, d.channel, d.info.hostname, d.info.model, d.info.machine_id, d.info.serial, ...(d.info.ips || []),
      ...Object.values(d.inventory || {}),
      ...Object.entries(d.labels).map(([k, v]) => k + '=' + v),
    ].some(s => (s || '').toLowerCase().includes(q))));
    const sortCol = cols.find(c => c.key === sortBy && c.sort) || cols[0];
    const keyed = shown.map(d => [sortCol.sort(d), d]);
    keyed.sort(([a, x], [b, y]) => ((a < b ? -1 : a > b ? 1 : 0) * (desc ? -1 : 1)) || x.name.localeCompare(y.name, undefined, { numeric: true }));
    shownDevices = keyed.map(([, d]) => d);
    syncURL();
    renderSaved();
    replace(count, `${devices.length} ${lifeSel.value === 'retired' ? 'retired' : 'enrolled'} · ${devices.filter(d => d.status === 'online' && d.lifecycle !== 'retired').length} online`);
    // Selection survives refreshes and filtering, but not devices that left the list.
    const present = new Set(devices.map(d => d.id));
    for (const id of [...selected]) if (!present.has(id)) selected.delete(id);
    bulk.update(devices);

    const visible = cols.filter(c => c.on);
    const toggle = ds => e => { for (const d of ds) e.target.checked ? selected.add(d.id) : selected.delete(d.id); render(); };
    const allBox = h('input', { type: 'checkbox', 'aria-label': 'Select all shown', title: `Select all ${shownDevices.length} that match`,
      checked: shownDevices.length > 0 && shownDevices.every(d => selected.has(d.id)), onchange: toggle(shownDevices) });
    const head = c => {
      if (!c.sort) return h('th', {}, c.name);
      const on = c === sortCol;
      return h('th', { 'aria-sort': on ? (desc ? 'descending' : 'ascending') : undefined, 'data-name': c.name }, h('button', { class: 'th-sort', type: 'button', onclick: () => {
        if (on) desc = !desc; else { sortBy = c.key; desc = false; }
        saveListPrefs({ sort: sortBy, desc });
        render();
      } }, c.name, h('span', { 'aria-hidden': 'true' }, on ? (desc ? ' ↓' : ' ↑') : '')));
    };
    const row = d => {
      const tr = rowTo('#/devices/' + d.id, h('td', { class: 'need-operator pick', onclick: e => e.stopPropagation() },
        h('input', { type: 'checkbox', 'aria-label': 'Select ' + d.name, checked: selected.has(d.id), onchange: toggle([d]) })),
        visible.map(c => { const td = c.cell(d); td.dataset.col = c.key.startsWith('label:') ? 'label' : c.key; return td; }));
      if (selected.has(d.id)) tr.classList.add('selected');
      return tr;
    };
    let rows;
    if (grouped) {
      const gs = splitDevices(shownDevices, grouped);
      let budget = limit; // rows of unfolded groups
      rows = gs.flatMap(g => {
        const isOpen = open.has(g.name) || gs.length === 1;
        const bits = [g.offline && badge('offline', `${g.offline} offline`), g.critical && badge('critical', `${g.critical} critical`), g.warning && badge('warning', `${g.warning} warning`)].filter(Boolean);
        const first = h('tr', { class: 'group-row' },
          h('td', { class: 'need-operator pick' }, h('input', { type: 'checkbox', 'aria-label': `Select the ${g.devices.length} in ${g.name || 'no value'}`,
            checked: g.devices.every(d => selected.has(d.id)), onchange: toggle(g.devices) })),
          h('td', { colspan: visible.length }, h('button', { class: 'group-toggle', type: 'button', 'aria-expanded': String(isOpen), onclick: () => {
            isOpen ? open.delete(g.name) : open.add(g.name); render();
          } }, h('span', { 'aria-hidden': 'true' }, isOpen ? '▾ ' : '▸ '), h('strong', {}, g.name || '(none)')),
          h('span', { class: 'muted' }, ` ${g.devices.length} device${g.devices.length === 1 ? '' : 's'} `), bits.length ? bits.map(b => [b, ' ']) : h('span', { class: 'muted' }, '· no problems')));
        const part = isOpen ? g.devices.slice(0, budget) : [];
        budget -= part.length;
        return [first, ...part.map(row)];
      });
    } else rows = shownDevices.slice(0, limit).map(row);
    const unfolded = grouped ? splitDevices(shownDevices, grouped).filter((g, _, all) => open.has(g.name) || all.length === 1).reduce((n, g) => n + g.devices.length, 0) : shownDevices.length;
    const more = unfolded > limit ? h('div', { class: 'tl-more' }, h('button', { class: 'btn small', onclick: () => { limit += LIST_PAGE; render(); } }, `Show ${Math.min(LIST_PAGE, unfolded - limit)} more`),
      h('span', { class: 'muted' }, ` ${limit} of ${unfolded} shown`)) : null;
    const filtered = shownDevices.length !== devices.length;
    replace(matching, filtered ? [`${shownDevices.length} of ${devices.length} match. `, h('button', { class: 'btn ghost small', type: 'button', onclick: () => {
      search.value = ''; only = null; for (const [el] of FILTERS) el.value = '';
      limit = LIST_PAGE; guard(refresh);
    } }, 'Clear filters')] : null);
    matching.classList.toggle('hidden', !filtered);
    const active = document.activeElement, focusKey = active && list.contains(active) ? active.getAttribute('aria-label') || active.textContent : null;
    replace(list, table([h('th', { class: 'need-operator' }, allBox), ...visible.map(head)], rows,
      devices.length ? 'No devices match these filters.' : 'No devices enrolled yet. Create an enrollment token to add one.'), more);
    list.classList.toggle('dense', dense);
    // Redrawing must not lose the keyboard's place.
    if (focusKey) { const again = [...list.querySelectorAll('a, button, input')].find(el => (el.getAttribute('aria-label') || el.textContent) === focusKey); if (again) again.focus({ preventScroll: true }); }
  }
  const changed = () => { limit = LIST_PAGE; render(); };
  let typing;
  search.addEventListener('input', () => { clearTimeout(typing); typing = setTimeout(changed, devices.length > 500 ? 150 : 0); });
  [status, healthSel, kindSel, groupSel].forEach(el => el.addEventListener('change', changed));
  bySel.addEventListener('change', () => { grouped = bySel.value; open.clear(); changed(); });
  lifeSel.addEventListener('change', () => guard(refresh));
  let loadedAt = 0;
  async function refresh() {
    const [devs, ops] = await Promise.all([
      api('GET', '/api/v1/devices' + (lifeSel.value ? '?lifecycle=' + lifeSel.value : '')),
      atLeast('operator') ? api('GET', '/api/v1/bulk') : []]);
    loadedAt = Date.now();
    devices = devs;
    names = Object.fromEntries(devices.map(d => [d.id, d.name]));
    // Filters that can't make a difference aren't offered.
    kindSel.classList.toggle('hidden', !kindSel.value && !devices.some(d => d.parent_id));
    groupSel.classList.toggle('hidden', !groupSel.value && groupSel.options.length < 2);
    render();
    replace(recent, ops.length ? [h('h2', {}, 'Recent bulk operations'), h('div', { class: 'card flush' }, bulkTable(ops.slice(0, 5)))] : null);
  }
  await guard(refresh);
  // Ready to type, except where that would bring up an on-screen keyboard.
  if (matchMedia('(pointer: fine)').matches) search.focus();
  // A large fleet's list is megabytes: the timer reloads it less often.
  return () => { if (devices.length > 1000 && Date.now() - loadedAt < 30_000) return; return refresh(); };
}
