// Armada dashboard: Configuration profiles.
'use strict';

// ---------- configuration profiles ----------

const CONFIG_KINDS = {
  files: { label: 'Files (Linux agents)', target: 'Managed config name', hint: 'a name from the agent\'s managed_config, e.g. myapp' },
  android_app: { label: 'Android app settings', target: 'App package', hint: 'com.example.kiosk' },
  android_system_update: { label: 'Android OS updates', target: null },
  agent: { label: 'Agent settings', target: null },
};

async function viewConfig(root) {
  const list = h('div', { class: 'card flush' });
  const driftCard = h('section', { class: 'mt', 'aria-labelledby': 'drift-h' });
  const historyCard = h('section', { class: 'card mt hidden', 'aria-labelledby': 'history-h' });
  // History: a profile's saved versions, what each changed, and restoring one.
  async function showHistory(p) {
    const vs = await api('GET', `/api/v1/config-profiles/${p.id}/versions`);
    const diffBox = h('div', {});
    const show = async v => {
      const d = await guard(() => api('GET', `/api/v1/config-profiles/${p.id}/versions/${v.version}/diff`));
      if (!d) return;
      replace(diffBox, h('h3', {}, d.from ? `Changes in version ${d.to} (from ${d.from})` : `Version ${d.to}`),
        d.diff ? diffView(d.diff) : h('p', { class: 'muted' }, 'No changes.'));
    };
    const restore = v => async () => {
      const full = await guard(() => api('GET', `/api/v1/config-profiles/${p.id}/versions/${v.version}`));
      if (!full || !await confirmed(`Make version ${v.version} of ${p.name} the current profile again`, { ...full.profile, id: p.id })) return;
      if (await guard(() => api('POST', `/api/v1/config-profiles/${p.id}/versions/${v.version}/restore`), `Version ${v.version} restored`)) { refresh(); showHistory(p); }
    };
    replace(historyCard, h('div', { class: 'btn-row' }, h('h2', { id: 'history-h' }, 'History of ' + p.name),
      h('button', { class: 'btn small ghost', onclick: () => historyCard.classList.add('hidden') }, 'Close')),
    table(['Version', 'Saved', 'By', 'What changed', ''], vs.map((v, i) => h('tr', {},
      h('td', {}, String(v.version), i === 0 ? h('span', { class: 'muted' }, ' (current)') : null),
      h('td', { class: 'nowrap', title: new Date(v.saved_at).toLocaleString() }, ago(v.saved_at)),
      h('td', {}, v.saved_by || '—'),
      h('td', {}, v.note || ''),
      h('td', {}, h('div', { class: 'btn-row' },
        h('button', { class: 'btn small', onclick: () => show(v) }, 'Show changes'),
        i > 0 ? h('button', { class: 'btn small need-operator', onclick: restore(v) }, 'Restore') : null)))),
    'No history yet: it starts with the next save.'), diffBox);
    historyCard.classList.remove('hidden');
    if (vs.length) show(vs[0]);
    historyCard.scrollIntoView({ block: 'nearest' });
  }
  const driftState = h('select', { 'aria-label': 'Drift state filter' }, [['', 'Everything that doesn\'t match'], ['drifted', 'Changed on the device'],
    ['failed', 'Failed to apply'], ['pending', 'Not applied yet'], ['removing', 'Being removed']].map(([v, l]) => h('option', { value: v }, l)));
  const driftBody = h('div', { class: 'card flush' });
  const driftSummary = h('p', { class: 'muted' });
  append(driftCard, h('h2', { id: 'drift-h' }, 'Drift'), driftSummary, h('div', { class: 'toolbar' }, driftState), driftBody);
  driftState.addEventListener('change', () => guard(refreshDrift));
  const DRIFT_LABEL = { drifted: 'changed on device', failed: 'failed', pending: 'pending', removing: 'removing' };
  async function refreshDrift() {
    const rep = await api('GET', '/api/v1/config/drift' + (driftState.value ? '?state=' + driftState.value : ''));
    const n = rep.counts || {};
    replace(driftSummary, rep.devices ? `${rep.compliant} of ${rep.devices} device${rep.devices === 1 ? '' : 's'} match their profiles. ` : 'No devices have configuration to apply. ',
      [n.drifted && `${n.drifted} changed on the device`, n.failed && `${n.failed} failed`, n.pending && `${n.pending} not applied yet`, n.removing && `${n.removing} being removed`].filter(Boolean).join(' · '));
    const shown = rep.items.slice(0, 300);
    replace(driftBody, table(['Device', 'Configuration', 'State', 'Detail', 'Since'], shown.map(it => h('tr', {},
      h('td', {}, h('a', { href: '#/devices/' + it.device_id }, it.device_name), it.device_status === 'offline' ? h('div', { class: 'muted' }, 'offline') : null),
      h('td', {}, h('span', { class: 'mono' }, it.key), it.profile_name ? h('div', { class: 'muted' }, it.profile_name) : null),
      h('td', {}, h('span', { class: 'badge ' + (it.state === 'pending' || it.state === 'removing' ? '' : it.state === 'failed' ? 'bad' : 'warn') }, DRIFT_LABEL[it.state] || it.state)),
      h('td', {}, it.message || '', it.state === 'drifted' ? h('div', { class: 'muted' }, it.restoring ? 'putting the profile\'s files back' : 'left as is (the profile only reports drift)') : null),
      h('td', { class: 'nowrap' }, it.since ? h('span', { title: new Date(it.since).toLocaleString() }, ago(it.since)) : '—'))),
    'Every device matches its configuration profiles.'), rep.items.length > shown.length ? h('p', { class: 'muted' }, `Showing ${shown.length} of ${rep.items.length}. Narrow it with the filter, or use armadactl config drift --csv.`) : null);
  }
  let editing = null;
  const nameIn = h('input', { required: true, 'aria-label': 'Profile name' });
  const kindIn = h('select', { 'aria-label': 'Kind' }, Object.entries(CONFIG_KINDS).map(([k, v]) => h('option', { value: k }, v.label)));
  const targetIn = h('input', { 'aria-label': 'Target' });
  const targetLabel = h('label', {}, 'Target', targetIn);
  const labelsIn = h('input', { placeholder: 'all devices, or site=sg', 'aria-label': 'Device labels' });
  const chanIn = h('input', { placeholder: 'any', 'aria-label': 'Channel' });
  const prioIn = h('input', { type: 'number', value: '0', min: '-1000', max: '1000', 'aria-label': 'Priority' });
  const enabledIn = h('input', { type: 'checkbox', checked: true });
  const groupIn = groupPicker('Device group');
  const driftIn = h('select', { 'aria-label': 'When files are changed on a device' },
    h('option', { value: 'restore' }, 'Put the profile\'s files back'), h('option', { value: 'report' }, 'Leave them; only report it'));
  const driftLabel = h('label', {}, 'When the files are changed on a device', driftIn);

  // files
  const filesBox = h('div', { class: 'stack' });
  const addFile = (f = {}) => {
    const name = h('input', { placeholder: 'app.conf', value: f.name || '', 'aria-label': 'File name' });
    const mode = h('input', { placeholder: '0644', value: f.mode || '', 'aria-label': 'Mode' });
    const tmpl = h('input', { type: 'checkbox', checked: !!f.template });
    const content = h('textarea', { rows: '8', class: 'mono', 'aria-label': 'Content' });
    content.value = f.content || '';
    const row = h('div', { class: 'card inset stack' },
      h('div', { class: 'form-grid' }, h('label', {}, 'File name', name), h('label', {}, 'Mode', mode),
        h('label', { class: 'check', title: 'Use {{.Device.Name}}, {{.Device.ID}}, {{index .Device.Labels "site"}} in the content' }, tmpl, 'Fill in device values')),
      h('label', {}, 'Content', content),
      h('div', {}, h('button', { class: 'btn small ghost', type: 'button', onclick: () => { row.remove(); hideReview(); } }, 'Remove file')));
    row.read = () => ({ name: name.value.trim(), mode: mode.value.trim(), template: tmpl.checked, content: content.value });
    filesBox.append(row);
  };
  const filesFields = h('div', { class: 'stack' }, filesBox,
    h('div', {}, h('button', { class: 'btn small', type: 'button', onclick: () => { addFile(); hideReview(); } }, 'Add file')));
  // android app
  const valuesIn = h('textarea', { rows: '6', class: 'mono', placeholder: '{"server_url": "https://api.example.com", "kiosk_mode": true, "max_items": 20}', 'aria-label': 'Values (JSON)' });
  const appFields = h('label', {}, 'Managed configuration (JSON: strings, numbers, booleans, string lists)', valuesIn);
  // system update
  const suType = h('select', { 'aria-label': 'Update policy' }, [['automatic', 'Install automatically'], ['windowed', 'Install during a daily window'], ['postpone', 'Postpone (up to 30 days)']].map(([v, l]) => h('option', { value: v }, l)));
  const suStart = h('input', { placeholder: '02:00', 'aria-label': 'Window start' });
  const suEnd = h('input', { placeholder: '04:00', 'aria-label': 'Window end' });
  const suFields = h('div', { class: 'form-grid' }, h('label', {}, 'Policy', suType), h('label', {}, 'Window start (device time)', suStart), h('label', {}, 'Window end', suEnd));
  // agent
  const agWin = h('input', { placeholder: 'keep local setting, or 02:00-05:00', 'aria-label': 'Maintenance window' });
  const agAuto = h('select', { 'aria-label': 'Auto update' }, [['', 'Keep local setting'], ['true', 'On'], ['false', 'Off']].map(([v, l]) => h('option', { value: v }, l)));
  const agentFields = h('div', { class: 'form-grid' }, h('label', {}, 'Maintenance window', agWin), h('label', {}, 'Install updates automatically', agAuto));

  const syncKind = () => {
    const k = CONFIG_KINDS[kindIn.value];
    targetLabel.classList.toggle('hidden', !k.target);
    if (k.target) { targetLabel.firstChild.textContent = k.target; targetIn.placeholder = k.hint; }
    filesFields.classList.toggle('hidden', kindIn.value !== 'files');
    appFields.classList.toggle('hidden', kindIn.value !== 'android_app');
    suFields.classList.toggle('hidden', kindIn.value !== 'android_system_update');
    agentFields.classList.toggle('hidden', kindIn.value !== 'agent');
    driftLabel.classList.toggle('hidden', kindIn.value !== 'files');
    if (kindIn.value === 'files' && !filesBox.children.length) addFile();
  };
  kindIn.addEventListener('change', syncKind);
  const title = h('h2', {}, 'New profile');
  const buttons = h('div', { class: 'btn-row' }, h('button', { class: 'btn primary', type: 'submit' }, 'Review'),
    h('button', { class: 'btn ghost', type: 'button', onclick: () => { reset(); form.close(); } }, 'Cancel'));
  const review = h('section', { class: 'stack hidden', 'aria-labelledby': 'config-review-h', tabindex: '-1' });
  const hideReview = () => { review.classList.add('hidden'); buttons.classList.remove('hidden'); };
  // What a change does, in a few words: "3 get it, 2 lose it".
  const impact = p => [p.apply && `${p.apply} get it`, p.change && `${p.change} change`, p.remove && `${p.remove} lose it`].filter(Boolean).join(', ');
  const ask = (profile, del) => guard(() => api('POST', '/api/v1/config-profiles/preview', { profile, delete: del || undefined }));
  // confirmed asks before a change made with one button, saying what it does.
  const confirmed = async (what, profile, del) => {
    const p = await ask(profile, del);
    if (!p) return false;
    const back = p.devices.filter(d => (d.reason || '').startsWith('goes back')).length;
    return confirm(`${what}? ` + (impact(p) ? `Devices: ${impact(p)}${back ? ` (${back} to another profile's)` : ''}.` : 'No device changes.') + p.checks.filter(c => c.severity !== 'info').map(c => '\n\n' + c.title + '.').join(''));
  };
  const save = async body => {
    const saved = await guard(() => editing ? api('PUT', '/api/v1/config-profiles/' + editing.id, body) : api('POST', '/api/v1/config-profiles', body));
    if (!saved) return;
    toast(saved.trial ? `Saved. ${countOf(saved.trial.device_ids.length, 'device')} try it first` : 'Saved. Connected devices apply it within seconds');
    reset(); form.close(); refresh(); guard(refreshDrift);
  };
  const OUTCOME = { apply: ['ok', 'gets it'], change: ['ok', 'changes'], remove: ['warn', 'loses it'], error: ['bad', 'can\'t'] };
  const showReview = async body => {
    const p = await ask({ ...body, id: editing ? editing.id : undefined });
    if (!p) return;
    const n = p.apply + p.change + p.remove;
    if (!n && !p.checks.length) return save(body); // nothing to look at
    // First on a few: the way it starts when it reaches more than a handful.
    const online = n - p.offline, some = [1, 3, 5, 10, 20].filter(k => k < online);
    const first = h('select', { 'aria-label': 'Start with' }, some.map(k => h('option', { value: String(k) }, countOf(k, 'device') + ' first, then everyone if they stay well')),
      h('option', { value: '' }, 'Everyone at once'));
    first.value = online < 5 ? '' : online < 40 ? '1' : '3';
    const mins = h('input', { type: 'number', min: '1', max: '10080', value: '15', 'aria-label': 'Minutes to watch them' });
    const minsLabel = h('label', {}, 'Watch them for (minutes)', mins);
    const names = h('p', { class: 'muted small', role: 'status' });
    const withTrial = () => first.value ? { ...body, trial: { devices: parseInt(first.value, 10), minutes: parseInt(mins.value || '15', 10) } } : body;
    let asked = 0;
    const syncFirst = async () => {
      minsLabel.classList.toggle('hidden', !first.value);
      go.textContent = first.value ? `Save and try it on ${countOf(parseInt(first.value, 10), 'device')}` : n ? `Save and change ${countOf(n, 'device')}` : 'Save';
      const mine = ++asked;
      replace(names);
      if (!first.value) return;
      const t = await ask({ ...withTrial(), id: editing ? editing.id : undefined });
      if (!t || mine !== asked) return;
      const no = t.checks.find(c => c.title.startsWith('It can\'t be tried'));
      replace(names, no ? no.detail : `Tried on ${(t.trial || []).map(d => d.name).join(', ')}. The others keep what they have. If one of these fails, goes silent or gets a critical health problem, it stops there and the overview says so.`);
    };
    first.addEventListener('change', syncFirst);
    const shown = p.devices.slice(0, 200), grave = p.checks.some(c => c.severity === 'critical');
    const sure = h('input', { type: 'checkbox' });
    const go = h('button', { class: 'btn primary', type: 'button', disabled: grave || undefined }, 'Save');
    sure.addEventListener('change', () => { go.disabled = !sure.checked; });
    go.addEventListener('click', async () => { go.disabled = true; await save(withTrial()); go.disabled = false; });
    replace(review, h('h3', { id: 'config-review-h' }, 'Review: ' + body.name),
      h('dl', { class: 'kv' },
        h('dt', {}, 'Devices'), h('dd', {}, (p.whole_fleet ? 'the whole fleet, ' : '') + (body.enabled ? `it is for ${countOf(p.matched, 'device')}: ` : 'disabled: ') + (impact(p) || 'nothing changes') + (p.same ? `, ${p.same} stay as they are` : '')),
        reviewCustomers(p.customers)),
      n ? h('div', {}, h('div', { class: 'form-grid' }, h('label', { class: 'two' }, 'Start with', first), minsLabel), names) : null,
      p.checks.length ? reviewChecks(p.checks.filter(c => n < 2 || !c.title.endsWith('all at once'))) : null,
      p.diff ? h('details', { open: !!editing || undefined }, h('summary', {}, 'What changes in the profile'), diffView(p.diff)) : null,
      p.devices.length ? h('details', { open: p.devices.length <= 10 || undefined }, h('summary', {}, `Each device (${p.devices.length})`), table(['Device', 'Outcome', 'Why'], shown.map(d => h('tr', {},
        h('td', {}, h('a', { href: '#/devices/' + d.id, target: '_blank' }, d.name)),
        h('td', {}, h('span', { class: 'badge ' + OUTCOME[d.outcome][0] }, h('span', { class: 'dot ' + OUTCOME[d.outcome][0] }), OUTCOME[d.outcome][1])),
        h('td', {}, d.reason || '')))), p.devices.length > shown.length ? h('p', { class: 'muted' }, `Showing ${shown.length} of ${p.devices.length}.`) : null) : null,
      grave ? h('label', { class: 'check' }, sure, 'I have looked at this and want to save it anyway') : null,
      h('div', { class: 'btn-row' }, go, h('button', { class: 'btn ghost', type: 'button', onclick: () => { reset(); form.close(); } }, 'Cancel')));
    syncFirst();
    review.classList.remove('hidden');
    buttons.classList.add('hidden');
    review.scrollIntoView({ block: 'nearest' });
    review.focus({ preventScroll: true });
  };
  const reset = () => {
    editing = null;
    hideReview();
    title.textContent = 'New profile';
    nameIn.value = targetIn.value = labelsIn.value = chanIn.value = valuesIn.value = suStart.value = suEnd.value = agWin.value = '';
    prioIn.value = '0'; enabledIn.checked = true; agAuto.value = ''; kindIn.disabled = false; groupIn.value = ''; driftIn.value = 'restore';
    filesBox.replaceChildren();
    syncKind();
  };
  const fill = p => {
    reset();
    editing = p;
    title.textContent = 'Edit ' + p.name;
    nameIn.value = p.name; kindIn.value = p.kind; kindIn.disabled = true; targetIn.value = p.target || '';
    labelsIn.value = sortedEntries(p.selector.labels || {}).map(([k, v]) => k + '=' + v).join(' ');
    chanIn.value = p.selector.channel || ''; prioIn.value = p.priority; enabledIn.checked = p.enabled;
    groupIn.value = p.selector.group || ''; driftIn.value = p.on_drift || 'restore';
    filesBox.replaceChildren();
    (p.files || []).forEach(addFile);
    valuesIn.value = p.values ? JSON.stringify(p.values, null, 2) : '';
    if (p.system_update) { suType.value = p.system_update.type; suStart.value = p.system_update.window_start || ''; suEnd.value = p.system_update.window_end || ''; }
    if (p.agent) { agWin.value = p.agent.maintenance_window || ''; agAuto.value = p.agent.auto_update === undefined ? '' : String(p.agent.auto_update); }
    syncKind();
    form.open();
    nameIn.scrollIntoView({ block: 'center' });
  };

  const formCard = h('div', { class: 'card mb need-operator' }, title,
      h('form', { class: 'stack', oninput: hideReview, onsubmit: async e => {
        e.preventDefault();
        let labels;
        try { labels = parseLabels(labelsIn.value); } catch (err) { return toast(err.message, true); }
        const body = { name: nameIn.value.trim(), kind: kindIn.value, target: targetIn.value.trim(), priority: parseInt(prioIn.value || '0', 10),
          enabled: enabledIn.checked, selector: { labels, channel: chanIn.value.trim(), group: groupIn.value || undefined } };
        if (body.kind === 'files') body.on_drift = driftIn.value;
        if (body.kind === 'files') body.files = [...filesBox.children].map(r => r.read()).filter(f => f.name);
        if (body.kind === 'android_app') {
          try { body.values = JSON.parse(valuesIn.value || '{}'); } catch (err) { return toast('Values must be valid JSON: ' + err.message, true); }
        }
        if (body.kind === 'android_system_update') body.system_update = { type: suType.value, window_start: suStart.value.trim(), window_end: suEnd.value.trim() };
        if (body.kind === 'agent') {
          body.agent = {};
          if (agWin.value.trim()) body.agent.maintenance_window = agWin.value.trim();
          if (agAuto.value) body.agent.auto_update = agAuto.value === 'true';
        }
        if (editing) body.updated_at = editing.updated_at;
        await showReview(body);
      } },
      h('div', { class: 'form-grid' }, h('label', {}, 'Name', nameIn), h('label', {}, 'Kind', kindIn), targetLabel,
        h('label', {}, 'Devices (labels)', labelsIn), h('label', {}, 'Channel', chanIn), h('label', {}, 'In group', groupIn),
        h('label', {}, 'Priority (higher wins)', prioIn), driftLabel, h('label', { class: 'check' }, enabledIn, 'Enabled')),
      filesFields, appFields, suFields, agentFields,
      h('p', { class: 'muted' }, 'When several profiles of the same kind and target match a device, the highest priority wins; they are not merged. Files only go into directories the device lists in managed_config, and a failed reload restores the previous files.'),
      buttons), review);
  const form = foldForm('New profile', formCard, 'need-operator');
  form.button.addEventListener('click', () => reset());
  append(root, pageHead('Configuration', 'Settings and files kept applied on matching devices', form.button), formCard, list, historyCard, driftCard);
  reset();

  async function refresh() {
    const ps = await api('GET', '/api/v1/config-profiles');
    const del = p => async () => { if (await confirmed('Delete ' + p.name, { id: p.id }, true) && await guard(() => api('DELETE', '/api/v1/config-profiles/' + p.id), 'Profile deleted') !== undefined) refresh(); };
    form.openIfEmpty(ps.length);
    const decide = (p, what, msg, ok) => async () => { if (confirm(msg) && await guard(() => api('POST', `/api/v1/config-profiles/${p.id}/trial/${what}`), ok)) refresh(); };
    // A change being tried out, or stopped there, and what can be done.
    const trialState = p => {
      const t = p.trial, held = t.state === 'held', on = countOf(t.device_ids.length, 'device');
      return h('div', { class: 'trial-state' },
        h('div', {}, badge(held ? 'warning' : 'info', held ? 'stopped' : 'trial'), ' ', held ? t.reason : t.applied_at
          ? `on ${on}, well so far; everyone gets it ${new Date(new Date(t.applied_at).getTime() + t.minutes * 60000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
          : `waiting for ${on} to apply it`),
        h('div', { class: 'muted small' }, 'Tried on ', t.device_ids.slice(0, 5).map((id, i) => [i ? ', ' : '', h('a', { href: '#/devices/' + id }, trialNames[id] || id)]), t.device_ids.length > 5 ? ` and ${t.device_ids.length - 5} more` : '', '. ',
          t.previous ? 'The others keep the version before.' : 'The others don\'t have it.'),
        h('div', { class: 'btn-row need-operator' },
          h('button', { class: 'btn small', onclick: decide(p, 'undo', t.previous ? `Go back to the version of ${p.name} before this change?` : `Stop the trial? ${p.name} has no version before, so it is disabled.`, 'Undone') }, t.previous ? 'Go back' : 'Stop and disable'),
          h('button', { class: 'btn small ghost', onclick: decide(p, 'finish', `Give this version of ${p.name} to every device it is for now?${held ? '\n\nIt was stopped: ' + t.reason + '.' : ''}`, 'Every device gets it') }, 'Give it to everyone now')));
    };
    let trialNames = {};
    if (ps.some(p => p.trial)) trialNames = Object.fromEntries((await api('GET', '/api/v1/devices')).map(d => [d.id, d.name]));
    replace(list, table(['Profile', 'Devices', 'Priority', 'State', ''],
      ps.map(p => {
        const c = p.compliance || {};
        return h('tr', {},
          h('td', {}, h('strong', {}, p.name), ' ', p.enabled ? null : badge('disabled'),
            h('div', { class: 'muted mono' }, p.kind + (p.target ? ':' + p.target : ''))),
          h('td', {}, p.selector.channel ? h('span', { class: 'muted' }, 'channel ' + p.selector.channel + ' ') : null,
            Object.keys(p.selector.labels || {}).length ? labelChips(p.selector.labels) : h('span', { class: 'muted' }, 'all')),
          h('td', {}, String(p.priority)),
          h('td', { class: 'nowrap' }, `${c.applied || 0} applied · ${c.pending || 0} pending`,
            c.failed ? [' · ', h('span', { class: 'bad-text' }, `${c.failed} failed`)] : null,
            c.drifted ? [' · ', h('span', { class: 'warn-text' }, `${c.drifted} changed on device`)] : null,
            p.trial ? trialState(p) : null),
          h('td', {}, h('div', { class: 'btn-row need-operator' },
            h('button', { class: 'btn small', onclick: () => fill(p) }, 'Edit'),
            h('button', { class: 'btn small', onclick: () => guard(() => showHistory(p)) }, 'History'),
            h('button', { class: 'btn small', onclick: async () => {
              if (!await confirmed((p.enabled ? 'Disable ' : 'Enable ') + p.name, { ...p, enabled: !p.enabled })) return;
              if (await guard(() => api('PUT', '/api/v1/config-profiles/' + p.id, { ...p, enabled: !p.enabled }))) refresh();
            } }, p.enabled ? 'Disable' : 'Enable'),
            h('button', { class: 'btn small danger', onclick: del(p) }, 'Delete'))));
      }), 'No configuration profiles yet.'));
  }
  await guard(() => groupIn.load());
  await guard(refresh);
  await guard(refreshDrift);
  return async () => { if (!root.contains(document.activeElement) || document.activeElement === document.body) { await refresh(); await refreshDrift(); } };
}

// diffView shows a unified diff with added and removed lines marked.
function diffView(text) {
  return h('pre', { class: 'diff', tabindex: '0', 'aria-label': 'Changes' }, text.replace(/\n$/, '').split('\n').map(l => {
    const cls = l.startsWith('@@') ? 'diff-hunk' : l.startsWith('---') || l.startsWith('+++') ? 'diff-file' : l[0] === '+' ? 'diff-add' : l[0] === '-' ? 'diff-del' : '';
    return h('span', { class: cls }, l + '\n');
  }));
}
