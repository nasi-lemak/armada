// Armada dashboard: Monitoring: its tabs, and the setup in them: maintenance, health checks, alert rules and channels.
'use strict';

// ---------- monitoring: maintenance, monitors, rules, channels ----------

const MONITORING_TABS = [['', 'Alerts'], ['maintenance', 'Maintenance'], ['checks', 'Health checks', 'fleet-only'], ['rules', 'Alert rules'], ['channels', 'Notifications']];

function kvLines(text) {
  const out = {};
  for (const line of text.split('\n').map(l => l.trim()).filter(Boolean)) {
    const i = line.indexOf(':');
    if (i <= 0) throw new Error('Headers must look like "Name: value"');
    out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

async function viewMonitoring(root, tab) {
  tab = MONITORING_TABS.some(([k]) => k === tab) ? tab : '';
  const head = pageHead('Monitoring', 'What is wrong now, and who gets told when something goes wrong', h('a', { class: 'btn', href: '#/runbooks' }, 'Runbooks'));
  const tabs = h('nav', { class: 'tabs', 'aria-label': 'Monitoring' }, MONITORING_TABS.map(([k, l, cls]) =>
    h('a', { href: '#/monitoring' + (k ? '/' + k : ''), class: cls, 'aria-current': k === tab ? 'page' : undefined }, l)));
  append(root, head, tabs);
  if (!tab) {
    const alerts = alertsSection();
    append(root, alerts.el);
    await guard(alerts.refresh);
    return alerts.refresh;
  }
  const on = t => t === tab ? '' : ' hidden';
  const monitorsBox = h('div', { class: 'card flush' });
  const healBox = h('div', { class: 'card flush fleet-only' });
  const hName = h('input', { required: true, placeholder: 'e.g. restart kiosk app', 'aria-label': 'Self-healing rule name' });
  const hCheck = h('input', { required: true, placeholder: 'service kiosk, monitor kiosk-web, disk /, or a prefix*', 'aria-label': 'Check to fix' });
  const hMin = h('select', { 'aria-label': 'Fix when' }, h('option', { value: 'critical' }, 'critical'), h('option', { value: 'warning' }, 'warning or worse'));
  const hType = h('select', { 'aria-label': 'Fix' }, h('option', { value: 'restart-service' }, 'Restart a service'), h('option', { value: 'command' }, 'Run a command (needs allow_exec)'));
  const hTarget = h('input', { required: true, placeholder: 'kiosk.service', 'aria-label': 'Service or command' });
  const hLabels = h('input', { placeholder: 'empty = all devices', 'aria-label': 'Self-healing devices (labels)' });
  const hAttempts = h('input', { type: 'number', min: '1', max: '24', value: '3', 'aria-label': 'Attempts a day' });
  const hCooldown = h('input', { type: 'number', min: '1', max: '1440', value: '10', 'aria-label': 'Minutes between attempts' });
  hType.addEventListener('change', () => { hTarget.placeholder = hType.value === 'command' ? '/usr/local/bin/cleanup --quick' : 'kiosk.service'; });
  const describeHealFix = f => f.type === 'command' ? 'run ' + (f.command || []).join(' ') : 'restart ' + f.service;
  const rulesBox = h('div', { class: 'card flush' });
  const channelsBox = h('div', { class: 'card flush' });
  const deliveryBox = h('div', { class: 'card' });
  let channels = [];

  // --- monitor form ---
  const mName = h('input', { required: true, placeholder: 'kiosk-web', 'aria-label': 'Monitor name' });
  const mType = h('select', { 'aria-label': 'Check type' }, ['http', 'tcp', 'systemd', 'process', 'command'].map(t => h('option', { value: t }, t)));
  const mTarget = h('input', { placeholder: 'http://127.0.0.1:8080/healthz', 'aria-label': 'Target' });
  const mCommand = h('input', { placeholder: '/usr/lib/nagios/plugins/check_load -w 5 -c 10', 'aria-label': 'Command' });
  const mContains = h('input', { placeholder: 'optional', 'aria-label': 'Must contain' });
  const mInterval = h('input', { type: 'number', min: '10', value: '60', 'aria-label': 'Interval seconds' });
  const mLabels = h('input', { placeholder: 'all devices, or role=kiosk', 'aria-label': 'Monitor labels' });
  const targetHint = { http: 'URL', tcp: 'host:port', systemd: 'unit, e.g. myapp.service', process: 'process name', command: '' };
  const syncType = () => {
    mTarget.closest('label').classList.toggle('hidden', mType.value === 'command');
    mCommand.closest('label').classList.toggle('hidden', mType.value !== 'command');
    mTarget.placeholder = targetHint[mType.value];
  };
  mType.addEventListener('change', syncType);

  // --- rule form ---
  // Who manages which alerts: admins everything; client operators their client's.
  const isAdmin = !!me && me.fleet_role === 'admin';
  const clientScopes = ((me && me.grants) || []).filter(g => (ROLE_RANK[g.role] || 0) >= ROLE_RANK.operator && scopeText(g.scope)).map(g => g.scope);
  const canManageAlerts = isAdmin || clientScopes.length > 0;
  const canEditScope = sc => isAdmin || (scopeText(sc) !== '' && clientScopes.some(c => scopeText(c) === scopeText(sc)));
  const forClient = () => {
    const input = isAdmin
      ? h('input', { placeholder: 'empty = vendor-wide, or customer=acme', 'aria-label': 'For client' })
      : h('select', { 'aria-label': 'For client' }, clientScopes.map((sc, i) => h('option', { value: String(i) }, scopeText(sc))));
    return { input, label: h('label', { class: isAdmin || clientScopes.length > 1 ? '' : 'hidden' }, 'For client', input),
      read: () => isAdmin ? { labels: parseLabels(input.value) } : clientScopes[parseInt(input.value || '0', 10)] };
  };
  const rFor = forClient(), cFor = forClient();
  const rName = h('input', { required: true, placeholder: 'Storage failing', 'aria-label': 'Rule name' });
  const rCond = h('select', { 'aria-label': 'Condition' }, [['health', 'Health check failing'], ['device_offline', 'Device offline'], ['cert_expiry', 'Certificate expiring'],
    ['flaky_connectivity', 'Device keeps losing its connection'], ['site_outage', 'Many devices at a site offline at once'],
    ['forecast', 'Predicted to fail soon (disk, memory, storage wear, heat)'],
    ['service_due', 'Planned servicing overdue, or due soon'],
    ['vulnerability', 'Serious vulnerability (CVE) that an update fixes'],
    ...(isAdmin ? [['update_failed', 'Update failed'], ['deployment_paused', 'Rollout paused'], ['server_cert_expiry', "Server's own certificate expiring"], ['site_silent', 'A site server stopped reporting'],
      ['config', 'Configuration failed or changed on the device'], ['device_identity', 'Two devices share one identity (copied key)']] : [])].map(([v, l]) => h('option', { value: v }, l)));
  const rSev = h('select', { 'aria-label': 'Minimum severity' }, ['critical', 'warning'].map(v => h('option', { value: v }, v)));
  const rKinds = h('input', { placeholder: 'any, or storage power temperature', 'aria-label': 'Check kinds' });
  const rOffline = h('input', { type: 'number', min: '1', value: '10', 'aria-label': 'Offline minutes' });
  const rForMin = h('input', { type: 'number', min: '1', max: '10080', value: '10', 'aria-label': 'Lasting at least minutes' });
  const rWithin = h('input', { type: 'number', min: '1', max: '365', value: '7', 'aria-label': 'Days ahead' });
  const rExpiry = h('input', { type: 'number', min: '1', max: '365', value: '30', 'aria-label': 'Days before expiry' });
  const rDrops = h('input', { type: 'number', min: '1', value: '5', 'aria-label': 'Disconnections' });
  const rWindow = h('input', { type: 'number', min: '1', max: '720', value: '24', 'aria-label': 'Within hours' });
  const rGroup = h('input', { value: 'site', 'aria-label': 'Group devices by label' });
  const rMinDev = h('input', { type: 'number', min: '1', value: '3', 'aria-label': 'At least devices' });
  const rMinPct = h('input', { type: 'number', min: '1', max: '100', value: '50', 'aria-label': 'At least percent' });
  const rLabels = h('input', { placeholder: 'all devices, or site=sg', 'aria-label': 'Rule labels' });
  const rRepeat = h('input', { type: 'number', min: '0', value: '0', 'aria-label': 'Repeat minutes' });
  const rRunbook = h('input', { type: 'url', placeholder: 'empty: Armada\'s runbook for this kind of alert', 'aria-label': 'Runbook link' });
  const rResolved = h('input', { type: 'checkbox', checked: true });
  const rChannels = h('div', { class: 'chips' });
  // Escalation: up to two steps, each after some minutes unacknowledged.
  const escRows = [1, 2].map(i => ({
    after: h('input', { type: 'number', min: '1', placeholder: i === 1 ? '15' : '60', 'aria-label': `Escalation step ${i}: minutes unacknowledged` }),
    channel: h('select', { 'aria-label': `Escalation step ${i}: channel` }),
    label: h('input', { placeholder: i === 1 ? 'L2' : 'L3', 'aria-label': `Escalation step ${i}: name` }),
  }));
  const syncCond = () => {
    rSev.closest('label').classList.toggle('hidden', !['health', 'vulnerability'].includes(rCond.value));
    // Vulnerabilities are critical or high, not warnings.
    rSev.options[1].textContent = rCond.value === 'vulnerability' ? 'high' : 'warning';
    rKinds.closest('label').classList.toggle('hidden', rCond.value !== 'health' && rCond.value !== 'forecast');
    rKinds.placeholder = rCond.value === 'forecast' ? 'any, or disk_space memory storage temperature' : 'any, or storage power temperature';
    rWithin.closest('label').classList.toggle('hidden', !['forecast', 'service_due'].includes(rCond.value));
    // For servicing, 0 days ahead means only what is overdue.
    rWithin.min = rCond.value === 'service_due' ? '0' : '1';
    if (rCond.value === 'service_due' && rWithin.value === '7') rWithin.value = '0';
    if (rCond.value === 'forecast' && rWithin.value === '0') rWithin.value = '7';
    rOffline.closest('label').classList.toggle('hidden', !['device_offline', 'site_outage', 'site_silent'].includes(rCond.value));
    if (rCond.value === 'site_silent' && rOffline.value === '10') rOffline.value = '30';
    if (rCond.value === 'site_outage' && rOffline.value === '10') rOffline.value = '5';
    for (const el of [rDrops, rWindow]) el.closest('label').classList.toggle('hidden', rCond.value !== 'flaky_connectivity');
    rForMin.closest('label').classList.toggle('hidden', rCond.value !== 'config');
    for (const el of [rGroup, rMinDev, rMinPct]) el.closest('label').classList.toggle('hidden', rCond.value !== 'site_outage');
    rExpiry.closest('label').classList.toggle('hidden', rCond.value !== 'cert_expiry' && rCond.value !== 'server_cert_expiry');
    if (rCond.value === 'server_cert_expiry' && rExpiry.value === '30') rExpiry.value = '21';
  };
  rCond.addEventListener('change', syncCond);

  // --- channel form ---
  const cName = h('input', { required: true, placeholder: 'Ops on-call', 'aria-label': 'Channel name' });
  const cType = h('select', { 'aria-label': 'Channel type' }, [['webhook', 'Webhook (any service)'], ['slack', 'Slack'], ['email', 'Email (SMTP)'],
    ['rotation', 'On-call rotation (takes turns between channels)']].map(([v, l]) => h('option', { value: v }, l)));
  const localTZ = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  // Rotation fields.
  const rotMembers = h('div', { class: 'chips' });
  const rotStart = h('input', { type: 'date', value: new Date().toISOString().slice(0, 10), 'aria-label': 'First shift starts' });
  const rotShift = h('input', { type: 'number', min: '1', max: '28', value: '7', 'aria-label': 'Days per shift' });
  const rotHand = h('input', { type: 'time', value: '09:00', 'aria-label': 'Handover time' });
  const rotTZ = h('input', { value: localTZ, 'aria-label': 'Rotation time zone' });
  const rotationFields = h('div', { class: 'stack hidden' },
    h('div', {}, h('div', { class: 'muted mb' }, 'Members, in turn (tick them in the order they take shifts):'), rotMembers),
    h('div', { class: 'form-grid' }, h('label', {}, 'First shift starts', rotStart), h('label', {}, 'Days per shift', rotShift),
      h('label', {}, 'Handover at', rotHand), h('label', {}, 'Time zone', rotTZ)));
  const rotOrder = [];
  // Quiet hours, for any channel.
  const qHours = h('input', { placeholder: 'e.g. 08:00-18:00 (empty: any time)', 'aria-label': 'Active hours' });
  const qDays = h('input', { placeholder: 'e.g. mon tue wed thu fri (empty: every day)', 'aria-label': 'Active days' });
  const qTZ = h('input', { value: localTZ, 'aria-label': 'Active hours time zone' });
  const qCritical = h('input', { type: 'checkbox', checked: true });
  const quietFields = h('details', {}, h('summary', {}, 'Quiet hours (optional)'),
    h('p', { class: 'muted' }, 'Outside these hours, notifications wait until the channel\'s hours begin. Alerts that fired and resolved meanwhile arrive as one summary.'),
    h('div', { class: 'form-grid' }, h('label', {}, 'Active hours', qHours), h('label', {}, 'Active days', qDays), h('label', {}, 'Time zone', qTZ)),
    h('label', { class: 'check' }, qCritical, 'Send critical alerts at any hour'));
  const cURL = h('input', { placeholder: 'https://events.pagerduty.com/v2/enqueue', 'aria-label': 'URL' });
  const cSecret = h('input', { type: 'password', placeholder: 'optional, signs each request', 'aria-label': 'Signing secret' });
  const cHeaders = h('textarea', { placeholder: 'Authorization: Bearer …\n(one header per line, optional)', 'aria-label': 'Headers' });
  const cTemplate = h('textarea', { placeholder: 'optional Go template, e.g. {"text": {{json .Summary}}}', 'aria-label': 'Body template' });
  const cSlack = h('input', { placeholder: 'https://hooks.slack.com/services/…', 'aria-label': 'Slack webhook URL' });
  const cHost = h('input', { placeholder: 'smtp.example.com', 'aria-label': 'SMTP host' });
  const cPort = h('input', { type: 'number', value: '587', 'aria-label': 'SMTP port' });
  const cUser = h('input', { placeholder: 'optional', 'aria-label': 'SMTP user' });
  const cPass = h('input', { type: 'password', placeholder: 'optional', 'aria-label': 'SMTP password' });
  const cFrom = h('input', { placeholder: 'armada@example.com', 'aria-label': 'From' });
  const cTo = h('input', { placeholder: 'ops@example.com, oncall@example.com', 'aria-label': 'To' });
  const webhookFields = h('div', { class: 'form-grid' }, h('label', { class: 'wide' }, 'URL', cURL), h('label', {}, 'Signing secret', cSecret),
    h('label', { class: 'wide' }, 'Headers', cHeaders), h('label', { class: 'wide' }, 'Body template', cTemplate));
  const slackFields = h('div', { class: 'form-grid hidden' }, h('label', { class: 'wide' }, 'Slack incoming webhook URL', cSlack));
  const serverOnly = isAdmin ? '' : ' hidden'; // clients' email goes through the vendor's relay
  const emailFields = h('div', { class: 'form-grid hidden' }, h('label', { class: serverOnly }, 'SMTP host (empty = server relay)', cHost),
    h('label', { class: serverOnly }, 'Port', cPort), h('label', { class: serverOnly }, 'Username', cUser), h('label', { class: serverOnly }, 'Password', cPass),
    h('label', { class: serverOnly }, 'From', cFrom), h('label', { class: 'wide' }, 'To', cTo));
  if (!isAdmin) cTemplate.closest('label').classList.add('hidden');
  cType.addEventListener('change', () => {
    webhookFields.classList.toggle('hidden', cType.value !== 'webhook');
    slackFields.classList.toggle('hidden', cType.value !== 'slack');
    emailFields.classList.toggle('hidden', cType.value !== 'email');
    rotationFields.classList.toggle('hidden', cType.value !== 'rotation');
  });

  const section = (title, sub, cls, ...buttons) => h('div', { class: 'page-head mt ' + (cls || '') }, h('div', {}, h('h2', {}, title), h('div', { class: 'muted' }, sub)), buttons.length ? h('div', { class: 'btn-row' }, buttons) : null);
  monitorsBox.classList.add('fleet-only');

  // --- maintenance form ---
  // Fleet operators plan any maintenance; client operators their client's.
  const fleetOp = !!me && (ROLE_RANK[me.fleet_role] || 0) >= ROLE_RANK.operator;
  const canPlan = fleetOp || clientScopes.length > 0;
  const canEditMaint = sc => fleetOp || (scopeText(sc) !== '' && clientScopes.some(c => scopeText(c) === scopeText(sc)));
  const maintBox = h('div', { class: 'card flush' });
  const xFor = fleetOp
    ? h('input', { placeholder: 'empty = vendor, or customer=acme', 'aria-label': 'Maintenance for client' })
    : h('select', { 'aria-label': 'Maintenance for client' }, clientScopes.map((sc, i) => h('option', { value: String(i) }, scopeText(sc))));
  const xForLabel = h('label', { class: fleetOp || clientScopes.length > 1 ? '' : 'hidden' }, 'For client', xFor);
  const xName = h('input', { placeholder: 'Firmware upgrade at the Orchard store', 'aria-label': 'Maintenance name' });
  const xLabels = h('input', { required: true, placeholder: 'site=orchard (use customer=* for all of a client\'s devices)', 'aria-label': 'Maintenance devices' });
  const xKind = h('select', { 'aria-label': 'Maintenance kind' }, [['once', 'One-off'], ['recurring', 'Recurring']].map(([v, l]) => h('option', { value: v }, l)));
  const xStart = h('input', { type: 'datetime-local', 'aria-label': 'Starts' });
  const xEnd = h('input', { type: 'datetime-local', 'aria-label': 'Ends' });
  const xWindows = h('input', { placeholder: '02:00-04:00', 'aria-label': 'Daily windows' });
  const xDays = h('input', { placeholder: 'sun (empty = every day)', 'aria-label': 'Days' });
  const xTZ = h('input', { value: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC', 'aria-label': 'Time zone' });
  const xAlerts = h('input', { type: 'checkbox', checked: true });
  const xUpdates = h('input', { type: 'checkbox', checked: true });
  const xNote = h('input', { placeholder: 'optional', 'aria-label': 'Maintenance note' });
  const syncKind = () => {
    for (const el of [xWindows, xDays, xTZ]) el.closest('label').classList.toggle('hidden', xKind.value !== 'recurring');
    xEnd.closest('label').firstChild.textContent = xKind.value === 'recurring' ? 'Repeat until (optional)' : 'Ends';
  };
  xKind.addEventListener('change', syncKind);
  const maintForm = h('form', { class: 'stack', onsubmit: async e => {
    e.preventDefault();
    let labels, clientScope;
    try {
      labels = parseLabels(xLabels.value);
      clientScope = fleetOp ? { labels: parseLabels(xFor.value) } : clientScopes[parseInt(xFor.value || '0', 10)];
    } catch (err) { return toast(err.message, true); }
    const body = { name: xName.value.trim(), note: xNote.value.trim(), selector: { labels }, client_scope: clientScope,
      suppress_alerts: xAlerts.checked, pause_updates: xUpdates.checked };
    if (xStart.value) body.starts_at = new Date(xStart.value).toISOString();
    if (xEnd.value) body.ends_at = new Date(xEnd.value).toISOString();
    if (xKind.value === 'recurring') {
      body.windows = xWindows.value.trim(); body.time_zone = xTZ.value.trim();
      body.days = xDays.value.split(/[\s,]+/).filter(Boolean);
    }
    if (await maintPanel.save('/api/v1/maintenance', body, 'Maintenance planned')) refresh();
  } },
  h('div', { class: 'form-grid' }, xForLabel, h('label', {}, 'Name', xName), h('label', {}, 'Devices (labels)', xLabels), h('label', {}, 'Kind', xKind),
    h('label', {}, 'Starts (empty = now)', xStart), h('label', {}, 'Ends', xEnd),
    h('label', {}, 'Daily windows', xWindows), h('label', {}, 'Days', xDays), h('label', {}, 'Time zone', xTZ),
    h('label', { class: 'wide' }, 'Note', xNote)),
  h('label', { class: 'check' }, xAlerts, 'Hold alerts'), h('label', { class: 'check' }, xUpdates, 'Pause updates'),
  h('div', {}, h('button', { class: 'btn primary', type: 'submit' }, 'Plan maintenance')));
  const maintPanel = formPanel('maintenance', maintForm, () => syncKind());

  const words = s => s.match(/"[^"]*"|'[^']*'|\S+/g)?.map(a => a.replace(/^(["'])(.*)\1$/, '$2')) || [];
  // The same words, quoted where they need it, to edit a command.
  const quoted = argv => (argv || []).map(a => /^[^\s"']+$/.test(a) ? a : a.includes('"') ? `'${a}'` : `"${a}"`).join(' ');
  const labelText = m => sortedEntries(m).map(([k, v]) => k + '=' + v).join(' ');

  const monitorForm = h('form', { class: 'stack', onsubmit: async e => {
      e.preventDefault();
      let labels;
      try { labels = parseLabels(mLabels.value); } catch (err) { return toast(err.message, true); }
      const check = { type: mType.value, interval_seconds: parseInt(mInterval.value || '60', 10), contains: mContains.value };
      if (mType.value === 'command') check.command = words(mCommand.value);
      else check.target = mTarget.value.trim();
      const was = monitorPanel.editing();
      if (was) for (const k of ['warn_ms', 'expect_status', 'timeout_seconds']) if (was.check[k] && was.check.type === check.type) check[k] = was.check[k];
      if (await monitorPanel.save('/api/v1/monitors', { name: mName.value.trim(), enabled: true, selector: { labels }, check }, 'Monitor added')) refresh();
    } },
    h('div', { class: 'form-grid' }, h('label', {}, 'Name', mName), h('label', {}, 'Type', mType), h('label', { class: 'wide' }, 'Target', mTarget),
      h('label', { class: 'wide hidden' }, 'Command (exit 0 ok · 1 warning · 2 critical, like Nagios plugins)', mCommand),
      h('label', {}, 'Must contain', mContains), h('label', {}, 'Every (seconds)', mInterval), h('label', {}, 'Devices (labels)', mLabels)),
    h('div', {}, h('button', { class: 'btn primary', type: 'submit' }, 'Add monitor')));
  const monitorPanel = formPanel('monitor', monitorForm, m => {
    if (m) {
      mName.value = m.name; mType.value = m.check.type; mTarget.value = m.check.target || ''; mCommand.value = quoted(m.check.command);
      mContains.value = m.check.contains || ''; mInterval.value = m.check.interval_seconds || 60; mLabels.value = labelText(m.selector.labels);
    }
    syncType();
  }, 'need-operator');

  const healForm = h('form', { class: 'stack', onsubmit: async e => {
      e.preventDefault();
      let labels;
      try { labels = parseLabels(hLabels.value); } catch (err) { return toast(err.message, true); }
      const target = hTarget.value.trim();
      const fix = hType.value === 'command'
        ? { type: 'command', command: words(target) }
        : { type: 'restart-service', service: target };
      const body = { name: hName.value.trim(), enabled: true, check: hCheck.value.trim(), min_status: hMin.value, fix, selector: { labels },
        max_attempts: parseInt(hAttempts.value || '3', 10), cooldown_minutes: parseInt(hCooldown.value || '10', 10) };
      if (await healPanel.save('/api/v1/self-healing', body, 'Self-healing rule added')) refresh();
    } },
    h('div', { class: 'form-grid' }, h('label', {}, 'Name', hName), h('label', {}, 'When this check', hCheck), h('label', {}, 'Is', hMin),
      h('label', {}, 'Fix', hType), h('label', { class: 'wide' }, 'Service or command', hTarget), h('label', {}, 'Devices (labels)', hLabels),
      h('label', {}, 'At most (attempts a day)', hAttempts), h('label', {}, 'Wait between attempts (minutes)', hCooldown)),
    h('div', {}, h('button', { class: 'btn primary', type: 'submit' }, 'Add self-healing rule')));
  const healPanel = formPanel('self-healing rule', healForm, r => {
    if (r) {
      hName.value = r.name; hCheck.value = r.check; hMin.value = r.min_status === 'warning' ? 'warning' : 'critical';
      hType.value = r.fix.type; hTarget.value = r.fix.type === 'command' ? quoted(r.fix.command) : r.fix.service || '';
      hLabels.value = labelText(r.selector.labels); hAttempts.value = r.max_attempts; hCooldown.value = r.cooldown_minutes;
    }
    hType.dispatchEvent(new Event('change'));
  }, 'need-operator');

  // What an existing rule or channel is for: a client's, or vendor-wide.
  const setScope = (f, sc) => {
    f.input.value = isAdmin ? labelText((sc || {}).labels) : String(Math.max(0, clientScopes.findIndex(c => scopeText(c) === scopeText(sc))));
  };
  // An escalation set over the API can have more steps than the form shows.
  const plainEscalation = esc => (esc || []).length <= escRows.length && (esc || []).every(st => (st.channels || []).length === 1);
  const escNote = h('p', { class: 'muted hidden' }, 'Its escalation has more steps or channels than fit here. It is kept as it is; change it over the API.');
  const ruleForm = h('form', { class: 'stack', onsubmit: async e => {
      e.preventDefault();
      let labels, clientScope;
      try { labels = parseLabels(rLabels.value); clientScope = rFor.read(); } catch (err) { return toast(err.message, true); }
      const chosen = [...rChannels.querySelectorAll('input:checked')].map(i => i.value);
      if (!chosen.length) return toast('Pick at least one channel (add one under Notifications first).', true);
      // Only what this kind of alert uses: a rule doesn't carry settings that mean nothing for it.
      const on = (conds, v) => conds.includes(rCond.value) ? v : undefined, num = (el, dflt) => parseInt(el.value || String(dflt), 10);
      const body = { name: rName.value.trim(), enabled: true, condition: rCond.value, selector: { labels }, channels: chosen,
        min_severity: on(['health', 'vulnerability'], rSev.value), check_kinds: on(['health', 'forecast'], rKinds.value.split(/[\s,]+/).filter(Boolean)),
        offline_minutes: on(['device_offline', 'site_outage', 'site_silent'], num(rOffline, 10)), for_minutes: on(['config'], num(rForMin, 10)),
        expiry_days: on(['cert_expiry', 'server_cert_expiry'], num(rExpiry, 30)), within_days: on(['forecast', 'service_due'], num(rWithin, rCond.value === 'forecast' ? 7 : 0)),
        disconnections: on(['flaky_connectivity'], num(rDrops, 5)), window_hours: on(['flaky_connectivity'], num(rWindow, 24)),
        group_by: on(['site_outage'], rGroup.value.trim()), min_devices: on(['site_outage'], num(rMinDev, 3)), min_percent: on(['site_outage'], num(rMinPct, 50)),
        repeat_minutes: parseInt(rRepeat.value || '0', 10), notify_resolved: rResolved.checked, client_scope: clientScope,
        runbook_url: rRunbook.value.trim(),
        escalation: escRows.filter(r => r.after.value && r.channel.value)
          .map(r => ({ after_minutes: parseInt(r.after.value, 10), channels: [r.channel.value], label: r.label.value.trim() })) };
      if (rulePanel.editing() && !plainEscalation(rulePanel.editing().escalation)) body.escalation = rulePanel.editing().escalation;
      if (await rulePanel.save('/api/v1/alert-rules', body, 'Rule added')) refresh();
    } },
    h('div', { class: 'form-grid' }, rFor.label, h('label', {}, 'Name', rName), h('label', {}, 'When', rCond), h('label', {}, 'At least', rSev),
      h('label', {}, 'Only check kinds', rKinds), h('label', { class: 'hidden' }, 'Offline for (minutes)', rOffline),
      h('label', { class: 'hidden' }, 'Lasting at least (minutes)', rForMin),
      h('label', { class: 'hidden' }, 'Disconnections', rDrops), h('label', { class: 'hidden' }, 'Within (hours)', rWindow),
      h('label', { class: 'hidden', title: 'Devices with the same value of this label count as one site, e.g. site, project or customer' }, 'Group by label', rGroup),
      h('label', { class: 'hidden' }, 'At least (devices)', rMinDev), h('label', { class: 'hidden' }, 'And at least (%)', rMinPct),
      h('label', { class: 'hidden' }, 'Days before expiry (critical within 7)', rExpiry),
      h('label', { class: 'hidden' }, 'Within days (at the current rate)', rWithin),
      h('label', {}, 'Devices (labels)', rLabels), h('label', {}, 'Repeat every (minutes, 0 = never)', rRepeat),
      h('label', { class: 'wide' }, 'Runbook link (what to do)', rRunbook)),
    h('label', { class: 'check' }, rResolved, 'Also notify when it resolves'),
    h('div', {}, h('div', { class: 'muted mb' }, 'Notify:'), rChannels),
    escNote, h('div', { class: 'escalation' }, h('div', { class: 'muted mb' }, 'If nobody acknowledges it, escalate (optional):'),
      ...escRows.map(r => h('div', { class: 'inline mb' }, 'after', r.after, 'minutes, notify', r.channel, 'as', r.label))),
    h('div', {}, h('button', { class: 'btn primary', type: 'submit' }, 'Add rule')));
  const rulePanel = formPanel('alert rule', ruleForm, r => {
    setScope(rFor, r && r.client_scope);
    if (r) {
      rName.value = r.name; rCond.value = r.condition; rSev.value = r.min_severity || 'critical'; rKinds.value = (r.check_kinds || []).join(' ');
      for (const [el, v] of [[rOffline, r.offline_minutes], [rForMin, r.for_minutes], [rExpiry, r.expiry_days], [rDrops, r.disconnections], [rWindow, r.window_hours],
        [rMinDev, r.min_devices], [rMinPct, r.min_percent]]) if (v) el.value = v;
      if (['forecast', 'service_due'].includes(r.condition)) rWithin.value = r.within_days || 0;
      if (r.group_by) rGroup.value = r.group_by;
      rLabels.value = labelText(r.selector.labels); rRepeat.value = r.repeat_minutes || 0; rResolved.checked = !!r.notify_resolved; rRunbook.value = r.runbook_url || '';
    }
    syncCond();
    replace(rChannels); // start from the rule's own channels, not the last form's
    for (const row of escRows) replace(row.channel);
    const esc = (r && r.escalation) || [], plain = plainEscalation(esc);
    escNote.classList.toggle('hidden', plain);
    ruleForm.querySelector('.escalation').classList.toggle('hidden', !plain);
    syncRuleChannels(r ? r.channels : []);
    if (plain) esc.forEach((st, i) => { escRows[i].after.value = st.after_minutes; escRows[i].channel.value = st.channels[0]; escRows[i].label.value = st.label || ''; });
  });

  const channelForm = h('form', { class: 'stack', onsubmit: async e => {
      e.preventDefault();
      const body = { name: cName.value.trim(), type: cType.value };
      try {
        body.client_scope = cFor.read();
        if (cType.value === 'webhook') body.webhook = { url: cURL.value.trim(), secret: cSecret.value, headers: kvLines(cHeaders.value), body_template: cTemplate.value };
        if (cType.value === 'slack') body.slack = { webhook_url: cSlack.value.trim() };
        if (cType.value === 'email') body.email = { host: cHost.value.trim(), port: parseInt(cPort.value || '587', 10), username: cUser.value,
          password: cPass.value, from: cFrom.value.trim(), to: cTo.value.split(/[\s,]+/).filter(Boolean) };
        if (cType.value === 'rotation') {
          const members = rotOrder.filter(id => rotMembers.querySelector(`input[value="${id}"]`)?.checked);
          if (!members.length) throw new Error('Tick the channels that take turns.');
          body.rotation = { members, start: rotStart.value, shift_days: parseInt(rotShift.value || '7', 10), handover_at: rotHand.value, time_zone: rotTZ.value.trim() };
        }
        if (qHours.value.trim() || qDays.value.trim()) {
          body.schedule = { hours: qHours.value.trim(), days: qDays.value.split(/[\s,]+/).filter(Boolean), time_zone: qTZ.value.trim(), critical_anytime: qCritical.checked };
        }
      } catch (err) { return toast(err.message, true); }
      if (channelPanel.editing() && !body.schedule) body.schedule = null;
      if (await channelPanel.save('/api/v1/channels', body, 'Channel added')) refresh();
    } },
    h('div', { class: 'form-grid' }, cFor.label, h('label', {}, 'Name', cName), h('label', {}, 'Type', cType)),
    webhookFields, slackFields, emailFields, rotationFields, quietFields,
    h('div', {}, h('button', { class: 'btn primary', type: 'submit' }, 'Add channel')));
  const channelPanel = formPanel('channel', channelForm, c => {
    setScope(cFor, c && c.client_scope);
    cType.disabled = !!c; // a different type is a different channel
    rotOrder.length = 0;
    quietFields.open = !!(c && c.schedule);
    if (c) {
      cName.value = c.name; cType.value = c.type;
      // Secrets come back masked; sent back like that, the server keeps them.
      if (c.webhook) {
        cURL.value = c.webhook.url; cSecret.value = c.webhook.secret || ''; cTemplate.value = c.webhook.body_template || '';
        cHeaders.value = sortedEntries(c.webhook.headers).map(([k, v]) => k + ': ' + v).join('\n');
      }
      if (c.slack) cSlack.value = c.slack.webhook_url;
      if (c.email) { cHost.value = c.email.host || ''; cPort.value = c.email.port || 587; cUser.value = c.email.username || ''; cPass.value = c.email.password || ''; cFrom.value = c.email.from || ''; cTo.value = c.email.to.join(', '); }
      if (c.rotation) {
        rotOrder.push(...c.rotation.members); rotStart.value = c.rotation.start; rotShift.value = c.rotation.shift_days; rotHand.value = c.rotation.handover_at; rotTZ.value = c.rotation.time_zone || 'UTC';
      }
      if (c.schedule) { qHours.value = c.schedule.hours || ''; qDays.value = (c.schedule.days || []).join(' '); qTZ.value = c.schedule.time_zone || 'UTC'; qCritical.checked = !!c.schedule.critical_anytime; }
    }
    cType.dispatchEvent(new Event('change'));
    renderRotMembers();
  });

  const can = (yes, ...x) => yes ? x : [];
  append(root,
    h('div', { class: 'tab' + on('maintenance') },
      section('Maintenance', 'Planned work: alerts for the covered devices are held and rollouts skip them. For one device, use its page.', '', ...can(canPlan, maintPanel.button)),
      maintPanel.el, maintBox),
    h('div', { class: 'tab' + on('checks') },
      section('Health monitors', 'Program checks run by every matching device. Hardware checks (storage, temperature, power, battery) run automatically.', 'fleet-only', monitorPanel.button),
      monitorPanel.el, monitorsBox,
      section('Self-healing', 'Fix a failing check on the device as soon as it fails, then check again: if the fix works, no alert fires. Every attempt is in the device\'s timeline.', 'fleet-only', healPanel.button),
      healPanel.el, healBox),
    h('div', { class: 'tab' + on('rules') },
      section('Alert rules', isAdmin ? 'When to notify, and which channels to use. Rules for a client only see that client\'s devices and can only use its channels.'
        : 'When to notify you about your devices, and where.', '', ...can(canManageAlerts, rulePanel.button)),
      rulePanel.el, rulesBox),
    h('div', { class: 'tab' + on('channels') },
      section('Notification channels', isAdmin ? 'Webhooks reach any service (PagerDuty, Opsgenie, Teams, Discord, your own API) using an optional body template.'
        : 'Where your alerts go: a webhook (public HTTPS address; the standard JSON notification), Slack, or email.', '', ...can(canManageAlerts, channelPanel.button)),
      channelPanel.el, channelsBox, h('div', { class: 'spacer' }), deliveryBox));
  // A rule can only notify channels of the same client (or vendor channels
  // for vendor rules): offer just those.
  let allChannels = [];
  const syncRuleChannels = ticked => {
    const chosen = new Set(Array.isArray(ticked) ? ticked : [...rChannels.querySelectorAll('input:checked')].map(i => i.value));
    const escChosen = escRows.map(r => r.channel.value);
    let want = '';
    try { want = scopeText(rFor.read()); } catch { /* typing */ }
    const usable = allChannels.filter(c => scopeText(c.client_scope) === want);
    replace(rChannels, usable.length ? usable.map(c => h('label', { class: 'check chip' }, h('input', { type: 'checkbox', value: c.id, checked: chosen.has(c.id) }), c.name))
      : h('span', { class: 'muted' }, 'No channels ', want ? 'for this client ' : '', 'yet: ', h('a', { href: '#/monitoring/channels' }, 'add one'), ' first.'));
    escRows.forEach((r, i) => {
      replace(r.channel, h('option', { value: '' }, '(no one)'), usable.map(c => h('option', { value: c.id }, c.name)));
      if (usable.some(c => c.id === escChosen[i])) r.channel.value = escChosen[i];
    });
  };
  rFor.input.addEventListener(isAdmin ? 'input' : 'change', () => syncRuleChannels());
  // Rotation members: ordinary channels, ticked in shift order.
  const renderRotMembers = () => replace(rotMembers, allChannels.filter(c => c.type !== 'rotation').map(c => h('label', { class: 'check chip' },
    h('input', { type: 'checkbox', value: c.id, checked: rotOrder.includes(c.id), onchange: e => {
      const i = rotOrder.indexOf(c.id);
      if (i >= 0) rotOrder.splice(i, 1);
      if (e.target.checked) rotOrder.push(c.id);
    } }), c.name)));

  async function refresh() {
    const [monitors, rules, chs, maint, heals, sends] = await Promise.all([
      fleetWide() ? api('GET', '/api/v1/monitors') : [],
      api('GET', '/api/v1/alert-rules'),
      api('GET', '/api/v1/channels'),
      api('GET', '/api/v1/maintenance'),
      fleetWide() ? api('GET', '/api/v1/self-healing') : [],
      api('GET', '/api/v1/notifications?limit=200')]);
    channels = chs;
    const chName = Object.fromEntries(chs.map(c => [c.id, c.name]));
    const del = (path, msg) => async () => { if (confirm(msg) && await guard(() => api('DELETE', path)) !== undefined) refresh(); };
    const whenText = m => {
      const fmt = ts => new Date(ts).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
      const span = m.ends_at ? `${fmt(m.starts_at)} – ${fmt(m.ends_at)}` : 'from ' + fmt(m.starts_at);
      if (!m.windows && !(m.days || []).length) return span;
      return h('div', {}, `${m.windows || 'all day'}${(m.days || []).length ? ' ' + m.days.join(', ') : ''} ${m.time_zone || 'UTC'}`, h('div', { class: 'muted' }, span));
    };
    const targets = m => [
      (m.selector.device_ids || []).length ? h('span', { class: 'chip' }, m.selector.device_ids.length === 1 ? m.selector.device_ids[0] : m.selector.device_ids.length + ' devices') : null,
      m.selector.channel ? h('span', { class: 'chip' }, 'channel ' + m.selector.channel) : null,
      ...sortedEntries(m.selector.labels).map(([k, v]) => h('span', { class: 'chip' }, k + '=' + v))];
    replace(maintBox, table(['Maintenance', 'State', 'Devices', 'When', 'Effect', ''],
      maint.map(m => h('tr', {},
        h('td', {}, h('strong', {}, m.name), m.note ? h('div', { class: 'muted' }, m.note) : null,
          h('div', { class: 'muted' }, [scopeText(m.client_scope) ? 'for ' + scopeText(m.client_scope) : null, m.created_by ? 'by ' + m.created_by : null].filter(Boolean).join(' · '))),
        h('td', {}, badge(m.state)),
        h('td', {}, h('div', { class: 'chips' }, targets(m))),
        h('td', { class: 'nowrap' }, whenText(m)),
        h('td', {}, [m.suppress_alerts !== false && 'alerts held', m.pause_updates !== false && 'updates paused'].filter(Boolean).join(', ')),
        h('td', {}, !canEditMaint(m.client_scope) ? null : h('div', { class: 'btn-row' },
          m.state !== 'ended' ? h('button', { class: 'btn small', onclick: async () => {
            if (await guard(() => api('POST', `/api/v1/maintenance/${m.id}/end`), m.state === 'scheduled' ? 'Cancelled' : 'Ended')) refresh();
          } }, m.state === 'scheduled' ? 'Cancel' : 'End now') : null,
          h('button', { class: 'btn small danger', onclick: del('/api/v1/maintenance/' + m.id, `Delete maintenance ${m.name}?`) }, 'Delete'))))),
      'No maintenance planned.'));
    replace(monitorsBox, table(['Monitor', 'Check', 'Devices', ''],
      monitors.map(m => h('tr', {},
        h('td', {}, h('strong', {}, m.name), ' ', badge(m.enabled ? 'enabled' : 'disabled')),
        h('td', { class: 'mono' }, m.check.type + ' ' + (m.check.target || (m.check.command || []).join(' '))),
        h('td', {}, labelChips(m.selector.labels)),
        h('td', {}, h('div', { class: 'btn-row need-operator' },
          h('button', { class: 'btn small', onclick: async () => {
            if (await guard(() => api('PUT', '/api/v1/monitors/' + m.id, { ...m, enabled: !m.enabled }))) refresh();
          } }, m.enabled ? 'Disable' : 'Enable'),
          h('button', { class: 'btn small', onclick: () => monitorPanel.show(m) }, 'Edit'),
          h('button', { class: 'btn small danger', onclick: del('/api/v1/monitors/' + m.id, `Delete monitor ${m.name}?`) }, 'Delete'))))),
      'No program monitors yet.'));
    replace(healBox, table(['Rule', 'When', 'Fix', 'Devices', 'Limits', ''],
      heals.map(r => h('tr', {},
        h('td', {}, h('strong', {}, r.name), ' ', badge(r.enabled ? 'enabled' : 'disabled')),
        h('td', {}, h('span', { class: 'mono' }, r.check), ' is ', r.min_status === 'warning' ? 'warning or worse' : 'critical'),
        h('td', { class: 'mono' }, describeHealFix(r.fix)),
        h('td', {}, Object.keys(r.selector.labels || {}).length ? labelChips(r.selector.labels) : h('span', { class: 'muted' }, 'all')),
        h('td', { class: 'muted nowrap' }, `${r.max_attempts}/day, ${r.cooldown_minutes} min apart`),
        h('td', {}, h('div', { class: 'btn-row need-operator' },
          h('button', { class: 'btn small', onclick: async () => {
            if (await guard(() => api('PUT', '/api/v1/self-healing/' + r.id, { ...r, enabled: !r.enabled }))) refresh();
          } }, r.enabled ? 'Disable' : 'Enable'),
          h('button', { class: 'btn small', onclick: () => healPanel.show(r) }, 'Edit'),
          h('button', { class: 'btn small danger', onclick: del('/api/v1/self-healing/' + r.id, `Delete self-healing rule ${r.name}?`) }, 'Delete'))))),
      'No self-healing rules yet.'));
    const condLabel = { health: 'health', device_offline: 'offline', update_failed: 'update failed', deployment_paused: 'rollout paused', cert_expiry: 'certificate expiring', server_cert_expiry: "server's certificate expiring",
      config: 'configuration not applied', flaky_connectivity: 'flaky connection', site_outage: 'site outage', site_silent: 'site silent', device_identity: 'identity in question', forecast: 'predicted to fail', service_due: 'servicing due', vulnerability: 'serious vulnerability' };
    const forCell = sc => scopeText(sc) ? labelChips(sc.labels) : h('span', { class: 'muted' }, 'vendor-wide');
    replace(rulesBox, table(['Rule', 'For', 'When', 'Devices', 'Notify', ''],
      rules.map(r => h('tr', {},
        h('td', {}, h('strong', {}, r.name), ' ', badge(r.enabled ? 'enabled' : 'disabled'), r.created_by ? h('div', { class: 'muted' }, 'by ' + r.created_by) : null),
        h('td', {}, forCell(r.client_scope)),
        h('td', {}, condLabel[r.condition] || r.condition,
          r.condition === 'health' ? h('div', { class: 'muted' }, `${r.min_severity || 'critical'}+${(r.check_kinds || []).length ? ' · ' + r.check_kinds.join(', ') : ''}`) : null,
          r.condition === 'device_offline' ? h('div', { class: 'muted' }, `${r.offline_minutes || 10} min`) : null,
          r.condition === 'cert_expiry' ? h('div', { class: 'muted' }, `${r.expiry_days || 30} days before`) : null,
          r.condition === 'forecast' ? h('div', { class: 'muted' }, `within ${r.within_days || 7} days${(r.check_kinds || []).length ? ' · ' + r.check_kinds.join(', ') : ''}`) : null,
          r.condition === 'service_due' ? h('div', { class: 'muted' }, r.within_days ? `overdue, or due within ${r.within_days} days` : 'overdue') : null,
          r.condition === 'vulnerability' ? h('div', { class: 'muted' }, r.min_severity === 'warning' ? 'critical or high, with a fix' : 'critical, with a fix') : null,
          r.condition === 'site_silent' ? h('div', { class: 'muted' }, `silent ${r.offline_minutes || 30} min`) : null,
          r.condition === 'flaky_connectivity' ? h('div', { class: 'muted' }, `${r.disconnections || 5}+ drops in ${r.window_hours || 24} h`) : null,
          r.condition === 'site_outage' ? h('div', { class: 'muted' }, `${r.min_devices || 3}+ devices and ${r.min_percent || 50}%+ per ${r.group_by || 'site'}, offline ${r.offline_minutes || 5} min`) : null,
          r.condition === 'server_cert_expiry' ? h('div', { class: 'muted' }, `${r.expiry_days || 21} days before`) : null,
          r.condition === 'config' ? h('div', { class: 'muted' }, `lasting ${r.for_minutes || 10} min`) : null),
        h('td', {}, labelChips(r.selector.labels)),
        h('td', {}, r.channels.map(id => chName[id] || id).join(', '),
          ...(r.escalation || []).map((st, i) => h('div', { class: 'muted' }, `then ${st.label || 'step ' + (i + 1)} after ${st.after_minutes} min: ` + st.channels.map(id => chName[id] || id).join(', ')))),
        h('td', {}, !canEditScope(r.client_scope) ? null : h('div', { class: 'btn-row' },
          h('button', { class: 'btn small', onclick: async () => {
            if (await guard(() => api('PUT', '/api/v1/alert-rules/' + r.id, { ...r, enabled: !r.enabled }))) refresh();
          } }, r.enabled ? 'Disable' : 'Enable'),
          h('button', { class: 'btn small', onclick: () => rulePanel.show(r) }, 'Edit'),
          h('button', { class: 'btn small danger', onclick: del('/api/v1/alert-rules/' + r.id, `Delete rule ${r.name}?`) }, 'Delete'))))),
      'No alert rules yet.'));
    allChannels = chs;
    syncRuleChannels();
    renderRotMembers();
    replace(channelsBox, table(['Channel', 'For', 'Type', 'Destination', ''],
      chs.map(c => h('tr', {},
        h('td', {}, h('strong', {}, c.name), c.quiet_now ? h('div', {}, badge('quiet')) : null,
          c.schedule ? h('div', { class: 'muted' }, `active ${c.schedule.hours || 'all day'}${(c.schedule.days || []).length ? ' ' + c.schedule.days.join(' ') : ''} (${c.schedule.time_zone || 'UTC'})${c.schedule.critical_anytime ? ', critical any time' : ''}`) : null),
        h('td', {}, forCell(c.client_scope)), h('td', {}, c.type),
        h('td', { class: 'mono' }, c.webhook ? c.webhook.url : c.slack ? c.slack.webhook_url : c.email ? c.email.to.join(', ')
          : c.rotation ? h('span', {}, 'on call: ' + (c.on_call_now || '?'), h('div', { class: 'muted' }, c.rotation.members.map(id => chName[id] || id).join(' → ') + `, ${c.rotation.shift_days}-day shifts`)) : ''),
        h('td', {}, !canEditScope(c.client_scope) ? null : h('div', { class: 'btn-row' },
          h('button', { class: 'btn small', onclick: () => guard(() => api('POST', `/api/v1/channels/${c.id}/test`), 'Test notification sent') }, 'Send test'),
          h('button', { class: 'btn small', onclick: () => channelPanel.show(c) }, 'Edit'),
          h('button', { class: 'btn small danger', onclick: del('/api/v1/channels/' + c.id, `Delete channel ${c.name}?`) }, 'Delete'))))),
      'No channels yet.'));
    renderDeliveries(sends, chs);
  }
  // Notification delivery: what's waiting, retrying or was given up on.
  function renderDeliveries(sends, chs) {
    const editable = Object.fromEntries(chs.map(c => [c.id, canEditScope(c.client_scope)]));
    const trouble = sends.filter(d => d.status === 'dead' || (d.status === 'pending' && d.attempts > 0));
    const waiting = sends.filter(d => d.status === 'pending' && d.attempts === 0).length;
    const delivered = sends.filter(d => d.status === 'delivered').length;
    const state = d => d.status === 'dead' ? badge('dead')
      : d.status === 'pending' ? h('span', {}, badge('retrying'), h('div', { class: 'muted' }, `${d.attempts} failed, next ${d.next_attempt_at ? fmtTime(d.next_attempt_at) : 'soon'}`))
      : badge(d.status);
    const retry = d => async () => {
      if (await guard(() => api('POST', `/api/v1/notifications/${d.id}/retry`), 'Sending again')) refresh();
    };
    replace(deliveryBox, h('h2', {}, 'Notification delivery'),
      h('p', { class: 'muted' }, `${delivered} delivered recently, ${waiting} waiting, ${trouble.length} with problems. ` +
        'Failed sends are retried with growing delays until they succeed or are given up on (by default after 20 attempts or a day); given-up ones are kept here for 30 days.'),
      table(['Channel', 'Notification', 'State', 'Queued', 'Last error', ''],
        trouble.map(d => h('tr', {},
          h('td', {}, d.channel_name || h('span', { class: 'muted' }, 'deleted channel')),
          h('td', {}, `${d.notification.status} — ${d.notification.rule}`, d.notification.device_name ? h('div', { class: 'muted' }, d.notification.device_name) : null),
          h('td', {}, state(d)),
          h('td', {}, ago(d.created_at)),
          h('td', { class: 'mono' }, d.last_error || ''),
          h('td', {}, editable[d.channel_id] ? h('button', { class: 'btn small', onclick: retry(d) }, d.status === 'dead' ? 'Retry' : 'Retry now') : null))),
        'No delivery problems.'));
  }
  await guard(refresh);
  // Not under someone's hands: a redraw would move what they're using.
  return async () => { if (![maintPanel, monitorPanel, healPanel, rulePanel, channelPanel].some(p => p.isOpen())) await refresh(); };
}
