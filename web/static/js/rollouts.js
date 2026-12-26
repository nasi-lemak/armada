// Armada dashboard: Deployments, releases and Android apps.
'use strict';

function strategyFields() {
  const f = {
    stages: h('input', { value: '5,25,50,100', 'aria-label': 'Stages' }),
    soak: h('input', { value: '15', type: 'number', min: '0', 'aria-label': 'Minutes per stage' }),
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
  f.nodes = [
    h('label', {}, 'Stages (cumulative %)', f.stages),
    h('label', {}, 'Minutes per stage', f.soak),
    h('label', {}, 'Pause above failure %', f.maxFail),
    h('label', {}, 'Min results before judging', f.minSamples),
    h('label', { class: 'check' }, f.manual, 'Advance stages manually'),
    h('label', { class: 'check' }, f.downgrade, 'Allow downgrade (rollback)'),
    h('label', {}, 'Start at (empty = now, your local time)', f.startAt),
    h('label', {}, 'Only during (HH:MM-HH:MM, comma separated)', f.windows),
    h('label', {}, 'Window time zone', f.tz),
    h('div', { class: 'wide' }, h('div', { class: 'muted mb' }, 'Only on these days (none = every day)'), f.days),
  ];
  f.value = () => ({
    stages: f.stages.value.split(',').map(s => parseInt(s.trim(), 10)).filter(n => !isNaN(n)),
    stage_duration_seconds: Math.round(parseFloat(f.soak.value || '0') * 60),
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

// Rollout freezes: the emergency stop for every rollout, or for some
// devices (a customer, a site), and the concurrency limits in force.
function freezePanel(onChange) {
  const box = h('section', { 'aria-label': 'Rollout freezes' });
  const form = h('form', { class: 'card hidden mb stack' });
  const scopeIn = h('input', { placeholder: 'empty: every rollout; or site=sg customer=acme', 'aria-label': 'Freeze labels' });
  const reasonIn = h('input', { required: true, minlength: 3, maxlength: 500, placeholder: 'incident 42: bad batch', 'aria-label': 'Freeze reason' });
  const forSel = h('select', { 'aria-label': 'Freeze duration' },
    [['', 'until lifted'], ['3600', '1 hour'], ['14400', '4 hours'], ['86400', '1 day'], ['604800', '1 week']].map(([v, t]) => h('option', { value: v }, t)));
  append(form, h('h2', {}, 'Freeze rollouts'),
    h('p', { class: 'muted' }, 'No new updates are offered to the devices it covers; installs already under way finish. ' +
      'A freeze of every rollout also stops stages advancing and scheduled rollouts starting.'),
    h('div', { class: 'form-grid' },
      h('label', {}, 'Devices (labels)', scopeIn),
      h('label', {}, 'Reason', reasonIn),
      h('label', {}, 'For', forSel)),
    h('div', { class: 'btn-row' }, h('button', { class: 'btn danger', type: 'submit' }, 'Freeze'),
      h('button', { class: 'btn ghost', type: 'button', onclick: () => form.classList.add('hidden') }, 'Cancel')));
  form.onsubmit = async e => {
    e.preventDefault();
    let labels;
    try { labels = parseLabels(scopeIn.value); } catch (err) { toast(err.message, true); return; }
    const body = { reason: reasonIn.value, selector: { labels } };
    if (forSel.value) body.ends_at = new Date(Date.now() + Number(forSel.value) * 1000).toISOString();
    if (!Object.keys(labels).length && !confirm('Freeze every rollout? No device is offered a new update until the freeze is lifted.')) return;
    if (await guard(() => api('POST', '/api/v1/freezes', body), 'Rollouts frozen')) {
      form.classList.add('hidden');
      reasonIn.value = scopeIn.value = '';
      onChange();
    }
  };
  const scopeText = f => {
    const parts = [f.selector.channel && 'channel ' + f.selector.channel, f.selector.group && 'group ' + groupName(f.selector.group),
      ...sortedEntries(f.selector.labels).map(([k, v]) => k + '=' + v),
      f.selector.device_ids && f.selector.device_ids.length && f.selector.device_ids.length + ' device(s)'].filter(Boolean);
    return parts.length ? 'Rollouts to ' + parts.join(' ') : 'All rollouts';
  };
  const render = l => {
    const active = (l.freezes || []).filter(f => f.active);
    const lim = l.limits;
    const limits = [lim.max_concurrent ? `at most ${lim.max_concurrent} at once` : null,
      ...sortedEntries(lim.per_label).map(([k, n]) => `${n} per ${k}`)].filter(Boolean);
    replace(box, form,
      ...active.map(f => h('div', { class: 'banner', role: 'status' },
        h('strong', {}, scopeText(f) + ' frozen'), ` by ${f.created_by}: ${f.reason}`,
        f.ends_at ? h('span', { class: 'muted' }, ` · until ${new Date(f.ends_at).toLocaleString()}`) : null, ' ',
        h('button', { class: 'btn small need-operator', onclick: async () => {
          if (confirm(`Lift this freeze? ${scopeText(f)} carry on.`) && await guard(() => api('POST', `/api/v1/freezes/${f.id}/lift`), 'Freeze lifted')) onChange();
        } }, 'Lift'))),
      h('p', { class: 'muted' }, `${lim.in_flight} device${lim.in_flight === 1 ? '' : 's'} updating now` +
        (limits.length ? ` (limit: ${limits.join(', ')})` : '') + '.'));
  };
  return {
    node: box,
    open: () => { form.classList.remove('hidden'); reasonIn.focus(); },
    load: async () => render(await api('GET', '/api/v1/freezes')),
  };
}

async function viewDeployments(root) {
  const list = h('div', { class: 'card flush' });
  const form = h('div', { class: 'card hidden' });
  const freezes = freezePanel(() => refresh());
  const relSel = h('select', { required: true, 'aria-label': 'Release' });
  const nameIn = h('input', { placeholder: 'optional', 'aria-label': 'Name' });
  const chanIn = h('input', { placeholder: 'any', 'aria-label': 'Channel' });
  const labelsIn = h('input', { placeholder: 'site=sg role=kiosk', 'aria-label': 'Labels' });
  const devIn = h('input', { placeholder: 'dev_… (comma separated)', 'aria-label': 'Device IDs' });
  const groupIn = groupPicker('Target group');
  const strat = strategyFields();
  const previewOut = h('section', { class: 'stack hidden', 'aria-labelledby': 'preview-h', 'aria-live': 'polite' });
  const request = () => {
    let labels;
    try { labels = parseLabels(labelsIn.value); } catch (err) { toast(err.message, true); return null; }
    return {
      name: nameIn.value, release_id: relSel.value, strategy: strat.value(),
      selector: { channel: chanIn.value.trim(), labels, group: groupIn.value || undefined, device_ids: devIn.value.split(/[,\s]+/).filter(Boolean) },
    };
  };
  const preview = async () => {
    const body = request();
    if (!body) return;
    const p = await guard(() => api('POST', '/api/v1/deployments/preview', body));
    if (!p) return;
    const outcome = { update: ['ok', 'updates'], later: ['info', 'later'], skip: ['', 'skipped'] };
    const shown = p.devices.slice(0, 200);
    replace(previewOut, h('h3', { id: 'preview-h' }, `Preview: ${p.package} ${p.version}`),
      h('p', {}, p.matched
        ? `${p.matched} device${p.matched === 1 ? '' : 's'} match: ${p.update} would update, ${p.later} later, ${p.skip} skipped. ` +
          `The first stage (${p.first_stage_percent}%) reaches about ${p.first_stage}.`
        : 'No device matches.'),
      p.notes && p.notes.length ? h('ul', { class: 'mini-list' }, p.notes.map(n => h('li', {}, n))) : null,
      p.devices.length ? table(['Device', 'Installed', 'Outcome', 'Why'], shown.map(d => h('tr', {},
        h('td', {}, h('a', { href: '#/devices/' + d.id }, d.name)),
        h('td', { class: 'mono' }, d.installed || '—'),
        h('td', {}, h('span', { class: 'badge ' + outcome[d.outcome][0] }, h('span', { class: 'dot ' + (outcome[d.outcome][0] === 'info' ? '' : outcome[d.outcome][0]) }), outcome[d.outcome][1])),
        h('td', {}, d.reason)))) : null,
      p.matched > shown.length ? h('p', { class: 'muted' }, `Showing ${shown.length} of ${p.matched}.`) : null);
    previewOut.classList.remove('hidden');
  };
  append(form, h('h2', {}, 'New deployment'),
    h('form', { class: 'stack', oninput: () => previewOut.classList.add('hidden'), onchange: () => previewOut.classList.add('hidden'), onsubmit: async e => {
      e.preventDefault();
      const body = request();
      if (!body) return;
      const d = await guard(() => api('POST', '/api/v1/deployments', body));
      if (d) toast(d.status === 'scheduled' ? 'Deployment scheduled' : 'Deployment started');
      if (d) location.hash = '#/deployments/' + d.id;
    } },
    h('div', { class: 'form-grid' },
      h('label', { class: 'wide' }, 'Release', relSel),
      h('label', {}, 'Name', nameIn),
      h('label', {}, 'Target channel', chanIn),
      h('label', {}, 'Target labels', labelsIn),
      h('label', {}, 'Target devices', devIn),
      h('label', {}, 'Target group', groupIn)),
    h('div', { class: 'form-grid' }, strat.nodes),
    previewOut,
    h('div', { class: 'btn-row' }, h('button', { class: 'btn primary', type: 'submit' }, 'Start rollout'),
      h('button', { class: 'btn', type: 'button', onclick: preview }, 'Preview'),
      h('button', { class: 'btn ghost', type: 'button', onclick: () => form.classList.add('hidden') }, 'Cancel'))));

  append(root, pageHead('Deployments', 'Staged rollouts of releases to devices',
    h('button', { class: 'btn primary need-operator', onclick: async () => {
      const rels = await guard(() => api('GET', '/api/v1/releases'));
      if (!rels) return;
      if (!rels.length) return toast('Upload a release first.', true);
      await guard(() => groupIn.load());
      replace(relSel, rels.map(r => h('option', { value: r.id }, `${r.package} ${r.version} (${r.channel}${r.os || r.arch ? ', ' + (r.os || 'any') + '/' + (r.arch || 'any') : ''})`)));
      form.classList.remove('hidden');
      relSel.focus();
    } }, 'New deployment'),
    h('button', { class: 'btn need-operator', onclick: () => freezes.open() }, 'Freeze…')), freezes.node, h('div', { class: 'mb' }, form), list);

  async function refresh() {
    await freezes.load();
    const deps = await api('GET', '/api/v1/deployments');
    replace(list, table(['Deployment', 'Status', 'Stage', 'Progress', 'Created'],
      deps.map(d => rowTo('#/deployments/' + d.id,
        h('td', {}, rowLink('#/deployments/' + d.id, d.name), h('div', { class: 'muted mono' }, d.package + ' ' + d.version)),
        h('td', {}, badge(d.status), d.status_reason ? h('div', { class: 'muted' }, d.status_reason) : null),
        h('td', { class: 'nowrap' }, currentPercent(d) + '%', h('div', { class: 'muted' }, `stage ${Math.min(d.stage_index + 1, d.strategy.stages.length)} of ${d.strategy.stages.length}`)),
        h('td', {}, progressBar(d.stats)),
        h('td', { class: 'nowrap' }, ago(d.created_at)))),
      'No deployments yet.'));
  }
  await guard(refresh);
  return refresh;
}

async function viewDeployment(root, id) {
  const head = h('div', {});
  const summary = h('div', { class: 'card' });
  const failures = h('div', { class: 'card failures-card' });
  const devs = h('div', { class: 'card flush' });
  const waitBox = h('div', {});
  const events = h('div', { class: 'card flush' });
  append(root, head, h('div', { class: 'grid side' }, h('div', { class: 'stack' }, summary, failures, devs, waitBox), events));
  let statusFilter = '', allEvents = false;

  const op = async (name, msg) => { if (await guard(() => api('POST', `/api/v1/deployments/${id}/${name}`), msg)) refresh(); };
  // Advancing by hand skips the soak time, never the evidence. If the stage
  // hasn't shown the release works, an admin can override with a reason
  // (logged); others are told why it can't advance.
  const advance = async () => {
    try {
      await api('POST', `/api/v1/deployments/${id}/advance`);
      toast('Advanced');
    } catch (e) {
      if (!(e instanceof APIError) || e.status !== 409 || !atLeast('admin') || !e.message.startsWith("this stage hasn't")) {
        if (!(e instanceof APIError && e.status === 401)) toast(e.message, true);
        return;
      }
      const reason = prompt(e.message.replace(/; an admin can override with a reason$/, '') +
        '\n\nAdvance anyway? This is recorded in the activity log. Reason (at least 10 characters):', '');
      if (reason === null) return;
      if (!await guard(() => api('POST', `/api/v1/deployments/${id}/advance`, { override: true, reason }), 'Advanced (override logged)')) return;
    }
    refresh();
  };

  async function refresh() {
    const det = await api('GET', '/api/v1/deployments/' + id);
    const d = det.deployment, r = det.release, s = d.stats;
    const last = d.stage_index >= d.strategy.stages.length - 1;
    const buttons = [];
    if (d.needs_approval) {
      const mine = me && d.created_by === me.name, allowed = can('approve');
      buttons.push(h('button', { class: 'btn primary', disabled: mine || !allowed || undefined,
        title: !allowed ? 'Your access doesn\'t include approving rollouts' : mine ? 'Someone other than you must approve a rollout you started' : 'Let this rollout go past its first stage',
        onclick: () => confirm(`Approve ${d.name} (${d.package} ${d.version}), started by ${d.created_by}? It will continue to every targeted device.`) && op('approve', 'Approved') }, 'Approve'));
    }
    if (d.status === 'running') buttons.push(h('button', { class: 'btn', onclick: () => op('pause', 'Paused') }, 'Pause'));
    if (d.status === 'paused') buttons.push(h('button', { class: 'btn primary', onclick: () => op('resume', 'Resumed') }, 'Resume'));
    if (d.status === 'running' && !last && !d.needs_approval) buttons.push(h('button', { class: 'btn', title: 'Skip the rest of the soak time (the stage still has to show the release works)', onclick: advance }, 'Advance to ' + d.strategy.stages[d.stage_index + 1] + '%'));
    if ((d.status === 'running' || d.status === 'paused') && (s.failed || s.rolled_back)) buttons.push(h('button', { class: 'btn', onclick: () => op('retry', 'Failed devices will retry') }, 'Retry failed'));
    const open = d.status === 'running' || d.status === 'paused';
    if (open && last) buttons.push(h('button', { class: 'btn', title: 'Stop offering this release, including to devices enrolled later', onclick: () => confirm('Mark this rollout complete? It stops offering the release to devices that have not updated yet.') && op('complete', 'Marked complete') }, 'Complete'));
    if (open) buttons.push(h('button', { class: 'btn danger', onclick: () => confirm('Abort this rollout? Devices that already updated keep the new version.') && op('abort', 'Aborted') }, 'Abort'));
    replace(head, h('div', { class: 'crumb' }, h('a', { href: '#/deployments' }, 'Deployments'), ' / ', d.id),
      det.frozen ? h('div', { class: 'banner', role: 'status' }, h('strong', {}, 'All rollouts are frozen'),
        ` by ${det.frozen.created_by}: ${det.frozen.reason}. No new devices are offered updates and stages don't advance until it is lifted on the `,
        h('a', { href: '#/deployments' }, 'Deployments'), ' page.') : null,
      pageHead(d.name, h('span', {}, badge(d.status), ' ', d.status_reason || '',
        d.created_by ? h('div', { class: 'muted' }, 'started by ' + d.created_by + (d.approved_by ? ' · approved by ' + d.approved_by : d.needs_approval ? ' · needs approval by someone else to go past the first stage' : '')) : null), ...buttons.map(b => (b.classList.add('need-operator'), b))));

    const sel = d.selector;
    if (sel.group) await guard(() => loadDeviceGroups());
    const selParts = [sel.group && 'group ' + groupName(sel.group), sel.channel && 'channel ' + sel.channel, ...sortedEntries(sel.labels).map(([k, v]) => k + '=' + v),
      sel.device_ids && sel.device_ids.length && countOf(sel.device_ids.length, 'chosen device')].filter(Boolean);
    replace(summary,
      h('div', { class: 'grid cols-2' },
        h('dl', { class: 'kv' },
          h('dt', {}, 'Release'), h('dd', { class: 'mono' }, `${r.package} ${r.version}`),
          h('dt', {}, 'Targets'), h('dd', {}, selParts.join(', ') || 'all devices', h('div', { class: 'muted' }, `${countOf(det.targeted, 'device')} match · ${det.eligible} in the current stage`)),
          h('dt', {}, 'SHA-256'), h('dd', { class: 'mono' }, r.sha256.slice(0, 16) + '…')),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Stage'), h('dd', {}, d.status === 'scheduled' ? `${currentPercent(d)}% · not started yet` : `${currentPercent(d)}% · started ${ago(d.stage_started_at)}`),
          h('dt', {}, 'Advance'), h('dd', {}, last ? 'this is the last stage' : !d.strategy.auto_advance ? 'by hand' : d.strategy.stage_duration_seconds
            ? `by itself after ${duration(d.strategy.stage_duration_seconds)}, once the evidence is in` : 'by itself, as soon as the evidence is in'),
          h('dt', {}, 'Safety'), h('dd', {}, `pause above ${Math.round(d.strategy.max_failure_rate * 100)}% failures (after ${d.strategy.min_samples} results)`))),
      h('div', { class: 'mt' }, stageStrip(d), scheduleLine(d), h('div', { class: 'spacer' }), progressBar(s, det.targeted)),
      det.progression ? progressionView(det.progression) : null);

    // What went wrong first, then what is under way, then the rest.
    const order = { failed: 0, rolled_back: 0, installing: 1, downloading: 1, pending: 1 };
    const all = [...(det.updates || [])].sort((a, b) => (order[a.status] ?? 2) - (order[b.status] ?? 2));
    const names = det.device_names || {};
    const counts = {};
    all.forEach(u => { counts[u.status] = (counts[u.status] || 0) + 1; });
    const shown = all.filter(u => !statusFilter || u.status === statusFilter);
    const filter = h('select', { 'aria-label': 'Show devices by status', onchange: e => { statusFilter = e.target.value; guard(refresh); } },
      h('option', { value: '' }, `All (${all.length})`),
      ...Object.keys(counts).sort().map(st => h('option', { value: st, selected: st === statusFilter || undefined }, `${st.replace('_', ' ')} (${counts[st]})`)));
    replace(failures, failureGroupsView(det.failures || [], names));
    replace(devs, h('div', { class: 'card-head' }, h('h2', {}, 'Devices'), all.length ? filter : null),
      shown.length > DEVICE_ROWS ? h('p', { class: 'muted', style: 'padding: 0 16px' }, `Showing ${DEVICE_ROWS} of ${shown.length}, failed ones first.`) : null,
      table(['Device', 'From', 'Status', 'Updated', 'Details'],
      shown.slice(0, DEVICE_ROWS).map(u => rowTo('#/devices/' + u.device_id,
        h('td', {}, rowLink('#/devices/' + u.device_id, names[u.device_id] || u.device_id)),
        h('td', { class: 'mono' }, u.from_version || '—'),
        h('td', {}, badge(u.status)),
        h('td', { class: 'nowrap' }, ago(u.updated_at)),
        h('td', { class: 'muted' }, u.message || ''))),
      d.status === 'paused' ? 'Rollout is paused.' : 'No device has been offered this release yet. Devices pick it up on their next check-in.'));
    // Devices of this stage that haven't been offered it: why the numbers above don't add up yet.
    const waiting = det.waiting || [];
    replace(waitBox, waiting.length ? h('div', { class: 'card flush' }, h('h2', {}, `Not offered it yet (${det.waiting_total})`),
      table(['Device', 'Installed', 'Why', 'Last seen'], waiting.map(w => rowTo('#/devices/' + w.id,
        h('td', {}, rowLink('#/devices/' + w.id, w.name)), h('td', { class: 'mono' }, w.installed || '—'),
        h('td', {}, badge(w.status), h('div', { class: 'muted' }, w.status === 'offline' ? 'gets it when it is back' : d.status === 'paused' ? 'the rollout is paused' : 'at its next check-in, if nothing holds it back')),
        h('td', { class: 'nowrap' }, ago(w.last_seen_at))))),
      det.waiting_total > waiting.length ? h('p', { class: 'pad muted' }, `The first ${waiting.length}, offline ones first.`) : null) : null);
    // Each device's success is in the table; the timeline tells the story.
    const evs = det.events || [], ok = evs.filter(e => e.type === 'update.succeeded').length;
    replace(events, h('h2', {}, 'Timeline'), eventFeed(allEvents ? evs : evs.filter(e => e.type !== 'update.succeeded'), names, 'Nothing but successful updates so far.'),
      ok ? h('div', { class: 'tl-more' }, h('button', { class: 'btn small', onclick: () => { allEvents = !allEvents; guard(refresh); } }, allEvents ? 'Hide successful updates' : `Show ${countOf(ok, 'successful update')}`)) : null);
  }
  await guard(refresh);
  return refresh;
}

// DEVICE_ROWS caps the per-device table; the failure groups and the
// status filter are how to find devices in a large rollout.
const DEVICE_ROWS = 200;

// failureGroupsView: why devices failed, one line per reason, with what
// the devices in it have in common.
function failureGroupsView(groups, names = {}) {
  if (!groups.length) return null;
  const spread = (m, none) => sortedEntries(m || {}).sort((a, b) => b[1] - a[1]).slice(0, 4)
    .map(([k, n]) => `${k || none} ×${n}`).join(', ');
  return h('div', { 'data-section': 'failures' },
    h('h2', {}, 'Why devices failed'),
    h('ul', { class: 'failure-groups' }, groups.map(g => h('li', { class: 'failure-group' },
      h('div', {}, h('strong', {}, g.count === 1 ? '1 device' : `${g.count} devices`), ' ',
        sortedEntries(g.statuses).map(([st, n]) => [badge(st), n === g.count ? '' : ` ${n} `]),
        ' ', h('span', { class: 'muted' }, 'last ' + ago(g.last_at))),
      h('div', { class: 'mono failure-reason' }, g.example),
      h('div', { class: 'muted' }, [
        'from ' + spread(g.from_versions, 'unknown version'),
        spread(g.platforms, '?'),
        g.customers ? 'customers ' + spread(g.customers, '(none)') : '',
      ].filter(Boolean).join(' · ')),
      h('div', {}, g.devices.map((id, i) => [i ? ', ' : '', h('a', { href: '#/devices/' + id }, names[id] || id)]),
        g.count > g.devices.length ? h('span', { class: 'muted' }, ` and ${g.count - g.devices.length} more`) : null)))));
}

// The evidence for advancing the current stage: the gates and where the
// stage's devices are.
const GATE_NAMES = { soak: 'Soak time', cohort: 'Devices in stage', successes: 'Verified successes', completion: 'Completion', contact: 'Still in touch', unresolved: 'Unresolved' };
function progressionView(p) {
  const c = p.cohort;
  const parts = [['verified', c.verified], ['observing', c.observing], ['installing', c.downloading + c.installing], ['rebooting', c.awaiting_reboot],
    ['offered', c.pending], ['waiting for check-in', c.waiting], ['offline', c.offline], ['failed', c.failed], ['rolled back', c.rolled_back],
    ['no longer needed', c.cancelled],
    ['unknown', c.unknown], ['already on it', c.already_current], ['can\'t take it', c.excluded]].filter(([, n]) => n);
  return h('div', { class: 'mt' },
    h('h2', {}, p.final ? 'Final stage' : `Evidence to go past ${p.percent}%`),
    h('div', { class: 'muted' }, `${countOf(c.size, 'device')} in this stage` + (parts.length ? ': ' + parts.map(([w, n]) => `${n} ${w}`).join(', ') : '') +
      (c.offline_after_update ? ` · ${c.offline_after_update} went offline after taking it` : '')),
    p.final ? null : h('ul', { class: 'gates' }, p.gates.map(g => h('li', {},
      h('span', { class: g.ok ? 'ok' : 'bad', 'aria-label': g.ok ? 'passed' : 'not met' }, g.ok ? '✓ ' : '✗ '),
      h('strong', {}, GATE_NAMES[g.gate] || g.gate), ' — ', g.detail))),
    p.blocked ? h('div', { class: 'warn' }, 'Held: ' + p.blocked) : null);
}

async function viewReleases(root) {
  const list = h('div', { class: 'card flush' });
  const pkgIn = h('input', { required: true, placeholder: 'myapp or armada-agent', 'aria-label': 'Package' });
  const verIn = h('input', { required: true, placeholder: '1.4.2', 'aria-label': 'Version' });
  const chanIn = h('input', { value: 'stable', 'aria-label': 'Channel' });
  const osIn = h('select', { 'aria-label': 'OS' }, ['', 'linux', 'android', 'darwin', 'windows', 'freebsd'].map(o => h('option', { value: o }, o || 'any')));
  const vcIn = h('input', { type: 'number', min: '1', placeholder: 'e.g. 210', 'aria-label': 'Android versionCode' });
  const vcLabel = h('label', { class: 'hidden' }, 'Android versionCode', vcIn);
  osIn.addEventListener('change', () => vcLabel.classList.toggle('hidden', osIn.value !== 'android'));
  const archIn = h('select', { 'aria-label': 'Architecture' }, ['', 'amd64', 'arm64', 'arm', '386', 'riscv64'].map(o => h('option', { value: o }, o || 'any')));
  const notesIn = h('textarea', { placeholder: 'What changed (optional)', 'aria-label': 'Notes' });
  const svIn = h('input', { type: 'number', min: '0', placeholder: '0', 'aria-label': 'Security version',
    title: 'Raise it when a release fixes a security problem: devices with a release root then refuse older releases of this package.' });
  const fileIn = h('input', { type: 'file', required: true, 'aria-label': 'Artifact' });
  const trustCard = h('div', { class: 'card hidden' });
  const autoIn = h('input', { type: 'checkbox', checked: true });
  const progress = h('div', { class: 'bar hidden' }, h('span', { class: 'info' }));
  const submit = h('button', { class: 'btn primary', type: 'submit' }, 'Upload');
  const caches = cachesCard();

  const uploadCard = h('div', { class: 'card mb need-operator' }, h('h2', {}, 'Upload a release'),
      h('form', { class: 'stack', onsubmit: async e => {
        e.preventDefault();
        const fd = new FormData();
        fd.append('package', pkgIn.value.trim());
        fd.append('version', verIn.value.trim());
        fd.append('channel', chanIn.value.trim());
        fd.append('os', osIn.value);
        fd.append('arch', archIn.value);
        if (osIn.value === 'android' && vcIn.value) fd.append('version_code', vcIn.value);
        if (svIn.value) fd.append('security_version', svIn.value);
        fd.append('notes', notesIn.value);
        fd.append('auto_deploy', autoIn.checked ? 'true' : 'false');
        fd.append('file', fileIn.files[0]);
        submit.disabled = true;
        progress.classList.remove('hidden');
        const fill = progress.firstChild;
        try {
          const res = await uploadForm('/api/v1/releases', fd, p => { fill.style.width = (p * 100) + '%'; });
          toast(`Uploaded ${res.release.package} ${res.release.version}` + (res.deployment ? ' — rollout started' : ''));
          verIn.value = ''; fileIn.value = ''; notesIn.value = '';
          upload.close();
          if (res.deployment) location.hash = '#/deployments/' + res.deployment.id; else refresh();
        } catch (err) {
          if (err.status === 401) showLogin(); else toast(err.message, true);
        } finally {
          submit.disabled = false;
          progress.classList.add('hidden');
          fill.style.width = '0';
        }
      } },
      h('div', { class: 'form-grid' },
        h('label', {}, 'Package', pkgIn), h('label', {}, 'Version', verIn), h('label', {}, 'Channel', chanIn),
        h('label', {}, 'OS', osIn), h('label', {}, 'Architecture', archIn), vcLabel,
        h('label', {}, 'Security version', svIn),
        h('label', { class: 'wide' }, 'Artifact file', fileIn),
        h('label', { class: 'wide' }, 'Notes', notesIn)),
      h('label', { class: 'check' }, autoIn, 'Automatically roll out to every device on this channel (staged, auto-pauses on failures)'),
      progress,
      h('div', {}, submit)));
  const upload = foldForm('Upload a release', uploadCard, 'need-operator');
  append(root, pageHead('Releases', 'Signed artifacts that can be rolled out', upload.button), uploadCard, list,
    h('div', { class: 'spacer' }), h('div', { class: 'stack' }, trustCard, caches.el));

  // Release signing: the root and the keys it lets sign (armadactl trust).
  function renderTrust(st) {
    trustCard.classList.remove('hidden');
    const warn = (st.warnings || []).map(w => h('div', { class: 'banner warn', role: 'status' }, w));
    if (!st.root_version) {
      return replace(trustCard, h('h2', {}, 'Release signing'),
        h('p', {}, 'Releases are signed with this server\'s own key (', h('span', { class: 'mono' }, st.server_key_id), ').'),
        h('p', { class: 'muted' }, 'Keep a release root offline so that even a compromised server can\'t sign updates: armadactl trust keygen, trust init, trust delegate.'));
    }
    const keys = (st.delegated || []).map(d => h('tr', {}, h('td', {}, d.name), h('td', { class: 'mono' }, d.key_id),
      h('td', {}, (d.packages || []).join(', ') || 'every package')));
    replace(trustCard, h('h2', {}, 'Release signing'), warn,
      h('p', {}, `Release root version ${st.root_version} (${st.root_threshold} of ${(st.root_keys || []).length} keys sign). `,
        st.delegations_expire ? `Release keys valid until ${new Date(st.delegations_expire).toLocaleDateString()}.` : ''),
      keys.length ? table(['Key', 'ID', 'May sign'], keys) : null,
      h('p', { class: 'muted' }, 'Pin it on devices with "release_root": ', h('span', { class: 'mono' }, st.first_root_hash), ' in the agent config.'));
  }

  async function refresh() {
    api('GET', '/api/v1/trust').then(renderTrust).catch(() => {});
    caches.refresh().catch(() => {});
    const rels = await api('GET', '/api/v1/releases');
    upload.openIfEmpty(rels.length);
    replace(list, table(['Release', 'Channel', 'Platform', 'Size', 'Uploaded', ''],
      rels.map(r => h('tr', {},
        h('td', {}, h('strong', { class: 'mono' }, r.package + ' ' + r.version), r.notes ? h('div', { class: 'muted' }, r.notes) : null,
          h('div', { class: 'muted mono', title: r.sha256 }, 'sha256 ' + r.sha256.slice(0, 16) + '…'),
          h('div', { class: 'muted' }, r.signed_by ? `manifest signed by ${r.signed_by}` : 'no signed manifest',
            r.security_version ? ` · security version ${r.security_version}` : '')),
        h('td', {}, r.channel),
        h('td', { class: 'nowrap' }, (r.os || 'any') + '/' + (r.arch || 'any')),
        h('td', { class: 'nowrap' }, bytes(r.size)),
        h('td', { class: 'nowrap' }, ago(r.created_at)),
        h('td', {}, h('div', { class: 'btn-row need-operator' },
          h('button', { class: 'btn small', onclick: () => guard(() => downloadArtifact(r)) }, 'Download'),
          h('button', { class: 'btn small danger', onclick: async () => {
            if (!confirm(`Delete ${r.package} ${r.version}?`)) return;
            if (await guard(() => api('DELETE', '/api/v1/releases/' + r.id), 'Release deleted') !== undefined) refresh();
          } }, 'Delete'))))),
      'No releases yet.'));
  }
  await guard(refresh);
  return refresh;
}

// Android setup: a QR code scanned on a factory-reset device's welcome screen
// installs the Armada agent as Device Owner and enrolls it with this token.
function androidQR(enrollmentToken) {
  const ssid = h('input', { placeholder: 'optional', 'aria-label': 'Wi-Fi network' });
  const pass = h('input', { type: 'password', placeholder: 'optional', 'aria-label': 'Wi-Fi password' });
  const out = h('div', {});
  return h('div', { class: 'stack mt' },
    h('div', {}, h('strong', {}, 'Android devices'), ' — on a new or factory-reset device, tap the welcome screen six times and scan:'),
    h('form', { class: 'inline', onsubmit: async e => {
      e.preventDefault();
      const r = await guard(() => api('POST', '/api/v1/android/provisioning', {
        enrollment_token: enrollmentToken, wifi_ssid: ssid.value.trim(), wifi_password: pass.value,
      }));
      if (!r) return;
      $('#toast').classList.add('hidden'); // clear any earlier error
      replace(out, h('div', { class: 'stack' },
        h('img', { src: 'data:image/png;base64,' + r.qr_png, alt: 'Android provisioning QR code', class: 'qr', width: '256', height: '256' }),
        (r.warnings || []).map(w => h('div', { class: 'muted' }, '⚠ ' + w)),
        h('details', {}, h('summary', {}, 'QR payload'), h('pre', { class: 'out' }, JSON.stringify(JSON.parse(r.payload), null, 2)))));
    } },
    h('label', {}, 'Wi-Fi network', ssid), h('label', {}, 'Wi-Fi password', pass),
    h('button', { class: 'btn', type: 'submit' }, 'Show Android setup QR')),
    out);
}

async function viewApps(root) {
  const list = h('div', { class: 'card flush' });
  const pkgIn = h('input', { required: true, placeholder: 'com.yourco.app', 'aria-label': 'Package' });
  const nameIn = h('input', { placeholder: 'optional', 'aria-label': 'App name' });
  const signersIn = h('textarea', { required: true, placeholder: 'SHA-256 of the signing certificate, e.g. from: keytool -list -v -keystore release.jks\nAB:CD:…', 'aria-label': 'Signers' });
  const licIn = h('input', { type: 'checkbox', checked: true });
  const ttlIn = h('input', { type: 'number', min: '1', value: '60', 'aria-label': 'License lifetime (minutes)' });
  const fill = a => {
    pkgIn.value = a.package; nameIn.value = a.name; signersIn.value = a.signers.join('\n');
    licIn.checked = a.licensing; ttlIn.value = Math.round(a.license_ttl_seconds / 60);
    pkgIn.focus();
  };
  const formCard = h('div', { class: 'card mb need-admin' }, h('h2', {}, 'Register or update an app'),
      h('form', { class: 'stack', onsubmit: async e => {
        e.preventDefault();
        const body = {
          name: nameIn.value.trim(), licensing: licIn.checked,
          license_ttl_seconds: Math.round(parseFloat(ttlIn.value || '60') * 60),
          signers: signersIn.value.split(/[\s,]+/).filter(Boolean),
        };
        if (await guard(() => api('PUT', '/api/v1/apps/' + encodeURIComponent(pkgIn.value.trim()), body), 'App saved')) { form.close(); refresh(); }
      } },
      h('div', { class: 'form-grid' },
        h('label', {}, 'Package name', pkgIn), h('label', {}, 'Display name', nameIn),
        h('label', {}, 'License lifetime (minutes)', ttlIn),
        h('label', { class: 'wide' }, 'Signing certificate SHA-256 (one per line)', signersIn)),
      h('label', { class: 'check' }, licIn, 'Issue licenses: the app only works on devices you enrolled'),
      h('p', { class: 'muted' }, 'Register the Android agent here too (without licensing) so devices can verify its updates and the setup QR can be generated.'),
      h('div', {}, h('button', { class: 'btn primary', type: 'submit' }, 'Save'))));
  const form = foldForm('Register app', formCard, 'need-admin');
  append(root, pageHead('Apps', 'Android apps Armada installs, and licenses to enrolled devices only', form.button), formCard, list);

  async function refresh() {
    const apps = await api('GET', '/api/v1/apps');
    form.openIfEmpty(apps.length);
    replace(list, table(['App', 'Signing certificates', 'Licensing', ''],
      apps.map(a => h('tr', {},
        h('td', {}, h('strong', { class: 'mono' }, a.package), a.name ? h('div', { class: 'muted' }, a.name) : null),
        h('td', { class: 'mono' }, a.signers.map(sg => h('div', { title: sg }, sg.slice(0, 16) + '…'))),
        h('td', {}, a.licensing ? [badge('active'), h('div', { class: 'muted' }, `${Math.round(a.license_ttl_seconds / 60)} min licenses`)] : h('span', { class: 'muted' }, 'off')),
        h('td', {}, h('div', { class: 'btn-row need-admin' },
          h('button', { class: 'btn small', onclick: () => fill(a) }, 'Edit'),
          h('button', { class: 'btn small danger', onclick: async () => {
            if (!confirm(`Unregister ${a.package}? Devices will stop receiving its updates and licenses.`)) return;
            if (await guard(() => api('DELETE', '/api/v1/apps/' + encodeURIComponent(a.package)), 'App removed') !== undefined) refresh();
          } }, 'Remove'))))),
      'No apps registered yet.'));
  }
  await guard(refresh);
  return refresh;
}
