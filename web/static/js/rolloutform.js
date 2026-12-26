// Armada dashboard: Starting a rollout: what, to which devices, how fast; then a review of what it would do.
'use strict';

// PACES are the usual ways to roll out; anything else is "my own stages".
const PACES = [['5,25,50,100', 'Step by step: 5%, 25%, 50%, everyone'], ['10,100', 'A few first (10%), then everyone'], ['100', 'Everyone at once'], ['', 'My own stages…']];

function strategyFields() {
  const f = {
    pace: h('select', { 'aria-label': 'Pace' }, PACES.map(([v, t]) => h('option', { value: v }, t))),
    stages: h('input', { value: '5,25,50,100', 'aria-label': 'Stages' }),
    soak: h('input', { value: '15', type: 'number', min: '0', 'aria-label': 'Minutes per stage' }),
    observe: h('input', { value: '5', type: 'number', min: '0', 'aria-label': 'Minutes to watch each device' }),
    maxFail: h('input', { value: '20', type: 'number', min: '0', max: '100', 'aria-label': 'Max failure %' }),
    minSamples: h('input', { value: '3', type: 'number', min: '1', 'aria-label': 'Min samples' }),
    manual: h('input', { type: 'checkbox' }),
    downgrade: h('input', { type: 'checkbox' }),
    startAt: h('input', { type: 'datetime-local', 'aria-label': 'Start at' }),
    windows: h('input', { placeholder: 'any time, or 22:00-05:00', 'aria-label': 'Rollout windows' }),
    days: h('div', { class: 'btn-row', role: 'group', 'aria-label': 'Days' },
      ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'].map(d => h('label', { class: 'check chip' }, h('input', { type: 'checkbox', value: d }), d))),
    tz: h('input', { 'aria-label': 'Time zone' }),
  };
  try { f.tz.value = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { f.tz.value = 'UTC'; }
  const stagesLabel = h('label', { class: 'hidden' }, 'Stages (cumulative %)', f.stages);
  const syncPace = () => {
    if (f.pace.value) f.stages.value = f.pace.value;
    stagesLabel.classList.toggle('hidden', !!f.pace.value);
  };
  f.pace.addEventListener('change', syncPace);
  f.setPace = v => { f.pace.value = v; syncPace(); };
  f.more = h('details', { class: 'wide' }, h('summary', {}, 'Schedule, hours and limits'), h('div', { class: 'form-grid mt' },
    h('label', {}, 'Start at (empty = now, your local time)', f.startAt),
    h('label', {}, 'Only during (HH:MM-HH:MM, comma separated)', f.windows),
    h('label', {}, 'Time zone of those hours', f.tz),
    h('div', { class: 'wide' }, h('div', { class: 'muted mb' }, 'Only on these days (none = every day)'), f.days),
    h('label', {}, 'Results before judging failures', f.minSamples),
    h('label', { class: 'check' }, f.manual, 'I move it to the next stage myself'),
    h('label', { class: 'check' }, f.downgrade, 'Replace newer versions too')));
  f.nodes = [
    h('label', { class: 'two' }, 'Pace', f.pace), stagesLabel,
    h('label', {}, 'Minutes per stage, at least', f.soak),
    h('label', {}, 'Watch each device for (minutes)', f.observe),
    h('label', {}, 'Pause above failure %', f.maxFail),
    f.more,
  ];
  f.value = () => ({
    stages: f.stages.value.split(',').map(s => parseInt(s.trim(), 10)).filter(n => !isNaN(n)),
    stage_duration_seconds: Math.round(parseFloat(f.soak.value || '0') * 60),
    observe_seconds: Math.round(parseFloat(f.observe.value || '0') * 60) || undefined,
    auto_advance: !f.manual.checked,
    max_failure_rate: parseFloat(f.maxFail.value || '0') / 100,
    min_samples: parseInt(f.minSamples.value || '1', 10),
    allow_downgrade: f.downgrade.checked,
    start_at: f.startAt.value ? new Date(f.startAt.value).toISOString() : undefined,
    windows: f.windows.value.trim() || undefined,
    days: [...f.days.querySelectorAll('input:checked')].map(i => i.value),
    time_zone: f.windows.value.trim() || f.days.querySelector('input:checked') ? f.tz.value.trim() : undefined,
  });
  return f;
}

// reviewChecks lists what is worth a look before a change is made.
function reviewChecks(checks) {
  return h('ul', { class: 'review-checks', 'aria-label': 'Worth a look first' }, checks.map(c => h('li', { class: 'attn-item attn-' + c.severity },
    h('div', { class: 'attn-title' }, badge(c.severity, c.severity === 'info' ? 'note' : undefined), ' ', h('strong', {}, c.title)),
    c.detail ? h('div', { class: 'muted small' }, c.detail) : null,
    c.device_names ? h('div', { class: 'small' }, c.device_names.slice(0, 8).join(', ') + (c.count > 8 ? ` and ${c.count - 8} more` : '')) : null)));
}

// reviewCustomers is a review's line about whose devices change (for a dl).
function reviewCustomers(cs) {
  if (!cs || cs.length < 2) return null;
  return [h('dt', {}, `${cs.length} customers`), h('dd', {}, cs.slice(0, 8).map(c => `${c.customer || 'no customer'} ${c.devices}`).join(', ') + (cs.length > 8 ? ` and ${cs.length - 8} more` : ''))];
}

// undoOf is what it takes to undo a rollout: the version most of its devices
// came from, and those devices. Null when it changed none.
function undoOf(det) {
  const by = {};
  for (const u of det.updates || []) if (u.status === 'succeeded' && u.from_version && u.from_version !== u.version) (by[u.from_version] ||= []).push(u.device_id);
  const [version, ids] = Object.entries(by).sort((a, b) => b[1].length - a[1].length)[0] || [];
  return version ? { version, ids } : null;
}

// rolloutForm: nothing starts before its review was seen, and the server
// refuses it when other devices match by then.
function rolloutForm() {
  const relSel = h('select', { required: true, 'aria-label': 'Release' });
  const nameIn = h('input', { placeholder: 'optional', 'aria-label': 'Name' });
  const chanIn = h('input', { placeholder: 'any', 'aria-label': 'Channel' });
  const labelsIn = h('input', { placeholder: 'site=sg role=kiosk', 'aria-label': 'Labels' });
  const labelAdd = h('select', { 'aria-label': 'Add a label' });
  const devIn = h('input', { list: 'rollout-devices', placeholder: 'type a device\'s name', 'aria-label': 'Add a device' });
  const devList = h('datalist', { id: 'rollout-devices' });
  const chosenBox = h('div', { class: 'chips wide hidden', 'aria-label': 'Chosen devices' });
  const groupIn = groupPicker('Target group');
  const strat = strategyFields();
  const reach = h('p', { class: 'reach', role: 'status' });
  const review = h('section', { class: 'stack hidden', 'aria-labelledby': 'preview-h', tabindex: '-1' });
  const reviewBtn = h('button', { class: 'btn primary', type: 'submit' }, 'Review');
  const buttons = h('div', { class: 'btn-row' }, reviewBtn, h('button', { class: 'btn ghost', type: 'button', onclick: () => el.classList.add('hidden') }, 'Cancel'));
  const chosen = new Map(); // device ID -> name
  let devices = [], rels = [], timer, seq = 0;

  const request = quiet => {
    let labels;
    try { labels = parseLabels(labelsIn.value); } catch (err) { if (!quiet) toast(err.message, true); return null; }
    return { name: nameIn.value, release_id: relSel.value, strategy: strat.value(),
      selector: { channel: chanIn.value.trim(), labels, group: groupIn.value || undefined, device_ids: [...chosen.keys()] } };
  };
  const renderChosen = () => {
    chosenBox.classList.toggle('hidden', !chosen.size);
    const shown = [...chosen].slice(0, 12);
    replace(chosenBox, shown.map(([id, name]) => h('span', { class: 'chip' }, name, h('button', { type: 'button', 'aria-label': 'Remove ' + name, onclick: () => { chosen.delete(id); renderChosen(); changed(); } }, '×'))),
      chosen.size > shown.length ? h('span', { class: 'muted' }, `and ${chosen.size - shown.length} more`) : null,
      h('button', { class: 'btn ghost small', type: 'button', onclick: () => { chosen.clear(); renderChosen(); changed(); } }, 'Clear'));
  };
  const addDevice = () => {
    const d = devices.find(x => x.name === devIn.value.trim() || x.id === devIn.value.trim());
    if (!d) return;
    chosen.set(d.id, d.name); devIn.value = ''; renderChosen(); changed();
  };
  // Picking a suggestion adds it at once; while typing, "till-1" may be the
  // start of "till-12".
  devIn.addEventListener('input', e => { if (!e.inputType || e.inputType === 'insertReplacementText') addDevice(); });
  devIn.addEventListener('change', addDevice);
  devIn.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); addDevice(); if (devIn.value) toast('No device is called ' + devIn.value, true); } });
  labelAdd.addEventListener('change', () => {
    if (labelAdd.value) labelsIn.value = (labelsIn.value.trim() + ' ' + labelAdd.value).trim();
    labelAdd.value = '';
    changed();
  });

  // The number of devices is always in sight, before any review.
  const ask = async quiet => {
    const body = request(quiet), mine = ++seq;
    if (!body || !body.release_id) return null;
    let p;
    try { p = await api('POST', '/api/v1/deployments/preview', body); } catch (e) { if (mine === seq) replace(reach); if (!quiet) toast(e.message, true); return null; }
    if (mine !== seq) return null; // the form changed meanwhile
    replace(reach, h('strong', {}, p.whole_fleet ? `The whole fleet: ${countOf(p.matched, 'device')}` : countOf(p.matched, 'device') + (p.matched === 1 ? ' matches' : ' match')),
      p.matched ? `, ${p.update + p.later} would get ${p.package} ${p.version}` : null);
    return { p, body };
  };
  const changed = () => {
    review.classList.add('hidden');
    buttons.classList.remove('hidden');
    clearTimeout(timer); seq++;
    timer = setTimeout(() => ask(true), 350);
  };

  const showReview = async () => {
    clearTimeout(timer);
    const got = await ask(false);
    if (!got) return;
    const { p, body } = got, n = p.update + p.later;
    const outcome = { update: ['ok', 'updates'], later: ['info', 'later'], skip: ['', 'skipped'] };
    const why = {};
    for (const d of p.devices) if (d.outcome === 'skip') why[d.reason] = (why[d.reason] || 0) + 1;
    const reasons = Object.entries(why).sort((a, b) => b[1] - a[1]);
    const shown = p.devices.slice(0, 200), stages = body.strategy.stages;
    const least = body.strategy.auto_advance && stages.length > 1 ? (stages.length - 1) * Math.max(body.strategy.stage_duration_seconds, body.strategy.observe_seconds || 0) : 0;
    const grave = p.checks.some(c => c.severity === 'critical');
    const sure = h('input', { type: 'checkbox' });
    const go = h('button', { class: 'btn primary', type: 'button', disabled: grave || undefined }, body.strategy.start_at ? `Schedule for ${countOf(n, 'device')}` : `Start rollout to ${countOf(n, 'device')}`);
    sure.addEventListener('change', () => { go.disabled = !sure.checked; });
    go.addEventListener('click', async () => {
      go.disabled = true; // one click, one rollout
      const d = await guard(() => api('POST', '/api/v1/deployments', { ...body, expect: p.matched }));
      if (!d) { go.disabled = false; return; }
      toast(d.status === 'scheduled' ? 'Deployment scheduled' : d.status === 'awaiting_approval' ? 'Waiting for approval' : 'Deployment started');
      location.hash = '#/deployments/' + d.id;
    });
    replace(review, h('h3', { id: 'preview-h' }, `Review: ${p.package} ${p.version}`),
      h('dl', { class: 'kv' },
        h('dt', {}, 'Devices'), h('dd', {}, p.matched ? `${p.whole_fleet ? 'the whole fleet, ' : ''}${p.matched} match: ${p.update} update now, ${p.later} later, ${p.skip} skipped` : 'none match'),
        reviewCustomers(p.customers),
        n ? [h('dt', {}, 'First'), h('dd', {}, stages[0] === 100 ? 'all of them' : `about ${countOf(p.first_stage, 'device')} (${p.first_stage_percent}%)`,
          least ? `, everyone after ${duration(least)} at the earliest` : stages.length > 1 && !body.strategy.auto_advance ? ', then when you say so' : '')] : null,
        reasons.length ? [h('dt', {}, 'Skipped'), h('dd', {}, reasons.slice(0, 5).map(([r, k]) => h('div', {}, `${k}: ${r}`)), reasons.length > 5 ? h('div', { class: 'muted' }, `and ${reasons.length - 5} more reasons`) : null)] : null),
      p.checks.length ? reviewChecks(p.checks)
        : n ? h('p', { class: 'muted' }, 'None of these devices has a known obstacle: room on the disk, no earlier failure of this version, no freeze, no critical health problem.') : null,
      p.notes && p.notes.length ? h('ul', { class: 'mini-list' }, p.notes.map(x => h('li', {}, x))) : null,
      p.devices.length ? h('details', { open: p.devices.length <= 10 || undefined }, h('summary', {}, `Each device (${p.matched})`), table(['Device', 'Installed', 'Outcome', 'Why'], shown.map(d => h('tr', {},
        h('td', {}, h('a', { href: '#/devices/' + d.id, target: '_blank' }, d.name)),
        h('td', { class: 'mono' }, d.installed || '—'),
        h('td', {}, h('span', { class: 'badge ' + outcome[d.outcome][0] }, h('span', { class: 'dot ' + (outcome[d.outcome][0] === 'info' ? '' : outcome[d.outcome][0]) }), outcome[d.outcome][1])),
        h('td', {}, d.reason)))),
        p.matched > shown.length ? h('p', { class: 'muted' }, `Showing ${shown.length} of ${p.matched}.`) : null) : null,
      grave && n ? h('label', { class: 'check' }, sure, 'I have looked at this and want to start it anyway') : null,
      n ? h('div', { class: 'btn-row' }, go, h('button', { class: 'btn ghost', type: 'button', onclick: () => el.classList.add('hidden') }, 'Cancel')) : null);
    review.classList.remove('hidden');
    buttons.classList.toggle('hidden', n > 0);
    review.scrollIntoView({ block: 'nearest' });
    review.focus({ preventScroll: true });
  };

  const title = h('h2', {}, 'New deployment'), intro = h('p', { class: 'muted hidden' });
  const form = h('form', { class: 'stack', onsubmit: e => { e.preventDefault(); showReview(); } },
    h('div', { class: 'form-grid' },
      h('label', { class: 'wide' }, 'Release', relSel),
      h('label', {}, 'Name', nameIn)),
    h('h3', {}, 'Which devices'),
    h('p', { class: 'muted' }, 'Everything you fill in must hold. Nothing filled in means the whole fleet.'),
    h('div', { class: 'form-grid' },
      h('label', {}, 'Labels', labelsIn),
      h('label', {}, 'Add a label', labelAdd),
      h('label', {}, 'Target group', groupIn),
      h('label', {}, 'Channel', chanIn),
      h('label', {}, 'Only chosen devices', devIn), devList, chosenBox),
    reach,
    h('h3', {}, 'How fast'),
    h('div', { class: 'form-grid' }, strat.nodes),
    buttons);
  form.addEventListener('input', e => { if (e.target !== devIn) changed(); });
  const el = h('section', { class: 'card hidden need-operator', 'aria-label': 'New deployment' }, title, intro, form, review);

  // open shows the form, filled in for a release, for devices picked
  // elsewhere, or to undo a rollout.
  async function open({ release, name, ids, undo } = {}) {
    const got = await guard(() => Promise.all([api('GET', '/api/v1/releases'), api('GET', '/api/v1/devices'), undo ? api('GET', '/api/v1/deployments/' + undo) : null, groupIn.load()]));
    if (!got) return;
    [rels, devices] = got;
    if (!rels.length) return toast('Upload a release first.', true);
    replace(relSel, rels.map(r => h('option', { value: r.id }, `${r.package} ${r.version} (${r.channel}${r.os || r.arch ? ', ' + (r.os || 'any') + '/' + (r.arch || 'any') : ''})`)));
    replace(devList, devices.map(d => h('option', { value: d.name })));
    const labels = {};
    for (const d of devices) for (const [k, v] of Object.entries(d.labels || {})) labels[k + '=' + v] = (labels[k + '=' + v] || 0) + 1;
    replace(labelAdd, h('option', { value: '' }, 'Choose…'), sortedEntries(labels).filter(([l]) => !/[\s,]/.test(l)).slice(0, 1000).map(([l, n]) => h('option', { value: l }, `${l} (${n})`)));
    chosen.clear();
    title.textContent = 'New deployment';
    intro.classList.add('hidden');
    nameIn.value = name || '';
    strat.downgrade.checked = false;
    if (release && rels.some(r => r.id === release)) relSel.value = release;
    const names = Object.fromEntries(devices.map(d => [d.id, d.name]));
    for (const id of ids || []) if (names[id]) chosen.set(id, names[id]);
    if (undo) {
      const dep = got[2].deployment, back = undoOf(got[2]);
      const old = back && rels.filter(r => r.package === dep.package && r.version === back.version);
      if (!back || !old.length) return toast(back ? `${dep.package} ${back.version} is no longer among the releases. Upload it again to go back to it.` : 'No device took this version, so there is nothing to undo.', true);
      relSel.value = (old.find(r => r.os === got[2].release.os && r.arch === got[2].release.arch) || old[0]).id;
      for (const id of back.ids) if (names[id]) chosen.set(id, names[id]);
      nameIn.value = `Back to ${dep.package} ${back.version}`;
      strat.downgrade.checked = true;
      strat.setPace('10,100');
      title.textContent = `Go back to ${dep.package} ${back.version}`;
      replace(intro, `Puts the ${countOf(chosen.size, 'device')} that ${dep.name} updated back on the version most of them had. `,
        dep.status === 'running' ? ['That rollout is still running. ', h('a', { href: '#/deployments/' + dep.id }, 'Pause or abort it'), ' first, so that it doesn\'t update more devices.'] : null);
      intro.classList.remove('hidden');
    }
    renderChosen();
    el.classList.remove('hidden');
    relSel.focus();
    changed();
  }
  return { el, open };
}
