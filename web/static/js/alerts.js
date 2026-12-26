// Armada dashboard: Incidents: what is wrong now, the page of one incident, and what was resolved.
'use strict';

const ALERT_PAGE = 50;

// alertTools is what the pages that list alerts share: how one looks, and
// acknowledging it. refresh redraws the page after a change; inOne says the
// page is about one incident, where being part of it needs no mention.
function alertTools(refresh, inOne) {
  // Support and above may acknowledge: on the whole fleet, or their
  // client's devices (the server checks).
  const fleetSupport = !!me && (ROLE_RANK[me.fleet_role] || 0) >= ROLE_RANK.support;
  const ackScopes = ((me && me.grants) || []).filter(g => (ROLE_RANK[g.role] || 0) >= ROLE_RANK.support && scopeText(g.scope));
  const mayAck = fleetSupport || ackScopes.length > 0;
  const canAck = a => a.status === 'firing' && (fleetSupport || (!!a.device_id && !a.deployment_id && ackScopes.length > 0));
  const ack = a => async () => {
    const note = prompt(`Acknowledge "${a.rule_name}"? Repeat notifications stop until it resolves or gets worse.\n\nNote (optional):`, '');
    if (note === null) return;
    if (await guard(() => api('POST', `/api/v1/alerts/${a.id}/ack`, { note: note.trim() }), 'Acknowledged')) refresh();
  };
  const unack = a => async () => { if (await guard(() => api('POST', `/api/v1/alerts/${a.id}/unack`))) refresh(); };
  const ackIncident = inc => async () => {
    const note = prompt(`Acknowledge all ${inc.alerts} alerts of "${inc.title}"? Repeat notifications stop until they resolve or get worse.\n\nNote (optional):`, '');
    if (note === null) return;
    const res = await guard(() => api('POST', '/api/v1/alerts/ack', { ids: inc.alert_ids, note: note.trim() }));
    if (!res) return;
    toast(`Acknowledged ${res.acked.length}` + (res.skipped.length ? `; ${res.skipped.length} skipped (${res.skipped[0].reason})` : ''));
    refresh();
  };
  const runbook = a => a && a.runbook_url ? h('a', { href: a.runbook_url, target: a.runbook_url.startsWith('/') || a.runbook_url.startsWith('#') ? undefined : '_blank', rel: 'noopener' }, 'What to do') : null;
  const flags = a => a.status !== 'firing' ? null : [
    a.acked_at ? h('span', { title: 'Acknowledged ' + ago(a.acked_at) }, badge('acked')) : null,
    a.in_maintenance ? h('span', { title: 'Held: the device is in maintenance' }, badge('maintenance')) : null,
    a.grouped_under && !inOne ? h('span', { title: 'Part of a site outage: notified with the site, not on its own' }, badge('grouped')) : null,
    a.escalation_level ? h('span', { title: 'Escalated ' + ago(a.escalated_at) + ': nobody acknowledged it' }, badge('escalated')) : null];
  const about = a => a.device_id ? h('a', { href: '#/devices/' + a.device_id }, a.device_name || a.device_id)
    : a.deployment_id ? pageLink('#/deployments/' + a.deployment_id, 'a rollout') : null;
  // The device's name is a link in front, so it isn't repeated in the text.
  const text = a => a.device_name && a.summary.startsWith(a.device_name) ? a.summary.slice(a.device_name.length).replace(/^[: ]+/, '') : a.summary;

  const alertRows = list => list.map(a => h('tr', {},
    h('td', {}, badge(a.status === 'firing' ? a.severity : 'resolved'), ' ', flags(a)),
    h('td', {}, about(a) || h('span', { class: 'muted' }, '—')),
    h('td', {}, text(a), a.count > 1 ? h('span', { class: 'muted' }, ` (×${a.count})`) : null, h('div', { class: 'muted small' }, a.rule_name)),
    h('td', { class: 'nowrap', title: new Date(a.started_at).toLocaleString() }, ago(a.started_at),
      a.resolved_at ? h('div', { class: 'muted' }, 'for ' + duration(Math.max(1, (new Date(a.resolved_at) - new Date(a.started_at)) / 1000))) : null),
    h('td', {}, a.acked_at ? h('div', { class: 'muted' }, 'acked by ' + a.acked_by, a.ack_note ? ': ' + a.ack_note : '') : null,
      !canAck(a) ? null : a.acked_at ? h('button', { class: 'btn small', onclick: unack(a) }, 'Un-acknowledge')
        : h('button', { class: 'btn small', onclick: ack(a) }, 'Acknowledge'))));
  const alertTable = (list, empty) => table(['State', 'About', 'What', 'Started', 'Handled'], alertRows(list), empty);
  return { canAck, ack, unack, ackIncident, runbook, flags, alertTable, mayAck };
}

// incidentLink is an incident's page, found by one of its alerts: that link
// keeps working when the grouping changes or devices recover.
const incidentLink = inc => '#/incidents/' + (inc.root_alert_id || inc.alert_ids[0]);

// alertsSection is the first Monitoring tab. Firing alerts are listed as the
// incidents they belong to, so forty devices of a dark site are one entry.
function alertsSection() {
  const incidentsBox = h('section', { id: 'incidents', class: 'card mb', 'aria-label': 'Incidents' });
  const historyBox = h('div', { class: 'card flush' });
  const el = h('div', {}, incidentsBox, historyBox);
  const open = new Set(); // incidents whose alerts are unfolded
  let shown = ALERT_PAGE, incidentsShown = 20;

  const { canAck, ack, unack, ackIncident, runbook, flags, alertTable, mayAck } = alertTools(() => refresh());

  function incidentCard(inc, byID) {
    const alerts = inc.alert_ids.map(id => byID[id]).filter(Boolean);
    const one = inc.alerts === 1 ? alerts[0] : null;
    const ids = inc.device_ids || [];
    const names = inc.device_names.map((n, i) => [i ? ', ' : '', ids[i] ? h('a', { href: '#/devices/' + ids[i] }, n) : n]);
    const more = inc.devices - inc.device_names.length;
    const facts = [inc.title, 'started ' + ago(inc.started_at), inc.alerts > 1 ? `${inc.alerts} alerts` : null,
      (inc.customers || []).length && severalCustomers() ? inc.customers.slice(0, 4).join(', ') + (inc.customers.length > 4 ? ` and ${inc.customers.length - 4} more` : '') : null].filter(Boolean);
    const folded = alerts.length > 1 ? h('details', { open: open.has(inc.key) }, h('summary', {}, `Show the ${inc.alerts} alerts`)) : null;
    if (folded) {
      const fill = () => { if (folded.open && !folded.querySelector('.table-wrap')) folded.append(alertTable(alerts.slice(0, 200)), alerts.length > 200 ? h('p', { class: 'muted' }, `The first 200 of ${inc.alerts}.`) : ''); };
      folded.addEventListener('toggle', () => { folded.open ? open.add(inc.key) : open.delete(inc.key); fill(); });
      fill();
    }
    return h('div', { class: 'incident incident-' + inc.severity },
      h('div', { class: 'incident-head' },
        h('div', {}, badge(inc.severity), ' ', h('a', { class: 'incident-title', href: incidentLink(inc) }, inc.summary), one ? [' ', flags(one)] : null,
          one ? null : inc.acked === inc.alerts ? [' ', badge('acked')] : inc.acked ? h('span', { class: 'muted' }, ` (${inc.acked} of ${inc.alerts} acknowledged)`) : null),
        h('div', { class: 'btn-row' }, runbook(inc),
          one ? (!canAck(one) ? null : one.acked_at ? h('button', { class: 'btn small', onclick: unack(one) }, 'Un-acknowledge') : h('button', { class: 'btn small', onclick: ack(one) }, 'Acknowledge'))
            : inc.acked < inc.alerts && mayAck ? h('button', { class: 'btn small', onclick: ackIncident(inc) }, 'Acknowledge all') : null)),
      h('div', { class: 'muted' }, facts.join(' · ')),
      names.length ? h('div', { class: 'small' }, names, more > 0 ? ` and ${more} more` : '') : null,
      one && one.deployment_id && fleetWide() ? h('div', { class: 'small' }, h('a', { href: '#/deployments/' + one.deployment_id }, 'Open the rollout')) : null,
      one && one.acked_at ? h('div', { class: 'muted small' }, 'acked by ' + one.acked_by, one.ack_note ? ': ' + one.ack_note : '')
        : (inc.acked_by || []).length ? h('div', { class: 'muted small' }, 'acked by ' + inc.acked_by.join(', ')) : null,
      folded);
  }

  async function refresh() {
    const [firing, all, incidents] = await Promise.all([
      api('GET', '/api/v1/alerts?status=firing'), api('GET', '/api/v1/alerts'), api('GET', '/api/v1/incidents')]);
    const byID = Object.fromEntries(firing.map(a => [a.id, a]));
    const unacked = incidents.filter(i => i.acked < i.alerts).length;
    replace(incidentsBox, h('h2', {}, incidents.length ? `${incidents.length} open incident${incidents.length === 1 ? '' : 's'}` + (unacked < incidents.length ? `, ${unacked} not acknowledged` : '') : 'Open incidents'),
      incidents.length ? [
        h('p', { class: 'muted' }, 'Firing alerts, those that are probably one problem together: a site outage with its devices, or the same fault on several devices that started around the same time.'),
        incidents.slice(0, incidentsShown).map(inc => incidentCard(inc, byID)),
        incidents.length > incidentsShown ? h('button', { class: 'btn small mt', onclick: () => { incidentsShown += 20; guard(refresh); } }, `Show ${Math.min(20, incidents.length - incidentsShown)} more`) : null,
      ] : h('p', { class: 'attn-clear' }, badge('ok'), ' No alert is firing.'));
    const resolved = all.filter(a => a.status !== 'firing');
    replace(historyBox, h('h2', {}, 'Resolved recently'), alertTable(resolved.slice(0, shown), 'Nothing yet.'),
      resolved.length > shown ? h('div', { class: 'tl-more' }, h('button', { class: 'btn small', onclick: () => { shown += ALERT_PAGE; guard(refresh); } }, `Show ${Math.min(ALERT_PAGE, resolved.length - shown)} more`)) : null);
  }
  return { el, refresh };
}

// CHANGE_TEXT names kinds of change in plain words.
const CHANGE_TEXT = { update: 'Update', config: 'Configuration', action: 'Action', self_healing: 'Self-healing', device: 'Device', cert: 'Certificate', tunnel: 'Remote access',
  maintenance: 'Maintenance', schedule: 'Scheduled action', rollouts: 'Freeze', deployment: 'Rollout', release: 'Release', server: 'Server', device_group: 'Device group' };

// viewIncident is one incident: who it hits, what they have in common, what
// changed before it began, what was done about it, and whether it is over.
async function viewIncident(root, id) {
  const head = h('div', {}), common = h('section', { class: 'card', 'aria-label': 'What they have in common' }),
    before = h('div', { class: 'card flush' }), alertsBox = h('div', { class: 'card flush' }), story = h('div', { class: 'card flush' }), notes = h('div', { class: 'stack' });
  const { ackIncident, runbook, alertTable, mayAck } = alertTools(() => refresh(), true);
  const text = h('textarea', { rows: 3, required: true, maxlength: 4000, placeholder: 'What you found, tried or agreed with the site', 'aria-label': 'Note' });
  const shared = h('input', { type: 'checkbox' });
  const shareLabel = h('label', { class: 'check hidden' }, shared, 'Show it to the customer too');
  const noteForm = h('form', { class: 'stack' + (mayAck ? '' : ' hidden'), onsubmit: async e => {
    e.preventDefault();
    if (!text.value.trim()) return;
    if (await guard(() => api('POST', `/api/v1/incidents/${id}/notes`, { text: text.value.trim(), shared: shared.checked }), 'Note added')) { text.value = ''; shared.checked = false; refresh(); }
  } }, text, shareLabel, h('div', {}, h('button', { class: 'btn', type: 'submit' }, 'Add note')));
  append(root, head, h('div', { class: 'grid side' },
    h('div', { class: 'stack' }, common, before, alertsBox),
    h('div', { class: 'stack' }, h('div', { class: 'card stack' }, h('h2', {}, 'Notes'), notes, noteForm), story)));
  const time = t => h('span', { title: new Date(t).toLocaleString() }, ago(t));

  async function refresh() {
    const inc = await api('GET', '/api/v1/incidents/' + id);
    const list = inc.alert_list, over = inc.firing === 0, lasted = duration(Math.max(1, (new Date(inc.resolved_at || Date.now()) - new Date(inc.started_at)) / 1000));
    const hit = inc.affected, still = hit.filter(d => !d.recovered);
    const actors = inc.acked_by || [];
    replace(head, h('div', { class: 'crumb' }, h('a', { href: '#/monitoring' }, 'Monitoring'), ' / Incident'),
      pageHead(inc.summary, h('span', {}, over ? badge('resolved') : badge(inc.severity), ' ', inc.title, ' · ',
        over ? ['lasted ', lasted, ', over since ', time(inc.resolved_at)] : ['going on for ', lasted],
        !over && hit.length > still.length ? ` · ${hit.length - still.length} of ${hit.length} devices recovered` : hit.length > 1 ? ` · ${hit.length} devices` : '',
        (inc.customers || []).length && severalCustomers() ? ' · ' + inc.customers.join(', ') : '',
        actors.length ? ' · acked by ' + actors.join(', ') : over ? '' : ' · nobody has acknowledged it'),
      runbook(inc) ? h('a', { class: 'btn', href: inc.runbook_url }, 'What to do') : null,
      hit.length ? h('a', { class: 'btn', href: hit.length === 1 ? '#/devices/' + hit[0].id : '#/devices?ids=' + (over ? hit : still).slice(0, 100).map(d => d.id).join(',') },
        hit.length === 1 ? 'Open the device' : over ? 'Its devices' : 'Act on its devices') : null,
      inc.deployment_id ? h('a', { class: 'btn', href: '#/deployments/' + inc.deployment_id }, 'Open the rollout') : null,
      !over && mayAck && inc.acked < inc.alerts ? h('button', { class: 'btn primary', onclick: ackIncident({ ...inc, alert_ids: list.filter(a => a.status === 'firing').map(a => a.id) }) }, 'Acknowledge') : null));

    const of = (n, all) => n === all ? `all ${all}` : `${n} of ${all}`;
    common.classList.toggle('hidden', hit.length < 2);
    replace(common, h('h2', {}, 'What they have in common'), inc.common.length ? [
      h('ul', { class: 'mini-list' }, inc.common.map(c => h('li', {}, h('strong', {}, c.kind === 'package' ? `${c.name} ${c.value}` : `${c.name.replace(/[_-]/g, ' ')} ${c.value}`),
        h('span', { class: 'muted' }, `: ${of(c.affected, hit.length)} affected devices, ${c.others ? `${c.others} of ${inc.compared}` : 'none'} of the others`.replace(/(\d+ of \d+) of the others/, '$1 others'))))),
      h('p', { class: 'muted' }, 'As the devices are now. This is where to look first; it doesn\'t prove the cause.'),
    ] : h('p', { class: 'muted' }, 'Nothing sets them apart: no site, model, software version or label that most of them share and most other devices lack.'));

    replace(before, h('h2', {}, 'What changed in the day before'), table(['When', 'Kind', 'What'], inc.before.map(c => h('tr', {},
      h('td', { class: 'nowrap', title: new Date(c.time).toLocaleString() }, duration(Math.max(1, (new Date(inc.started_at) - new Date(c.time)) / 1000)) + ' before'),
      h('td', { class: 'nowrap' }, CHANGE_TEXT[c.type.split('.')[0]] || 'Other'),
      h('td', {}, c.devices && hit.length > 1 ? h('strong', {}, `${of(c.devices, hit.length)} devices: `) : null, c.deployment_id ? h('a', { href: '#/deployments/' + c.deployment_id }, c.title) : c.title,
        c.actor ? h('div', { class: 'muted' }, 'by ' + c.actor) : null))),
      'Nothing Armada knows of: no update, configuration, action or fleet setting changed.'));

    replace(alertsBox, h('h2', {}, `Alerts (${list.length}${over || inc.firing === list.length ? '' : `, ${inc.firing} still firing`})`), alertTable(list));
    if (list.length < inc.alerts) append(alertsBox, h('p', { class: 'pad muted' }, `The first ${list.length} of ${inc.alerts}.`));

    shareLabel.classList.toggle('hidden', !inc.can_share);
    replace(notes, inc.notes.length ? h('ul', { class: 'note-list' }, inc.notes.map(n => h('li', {},
      h('div', { class: 'muted small' }, n.author, ' · ', time(n.at), inc.can_share ? n.shared ? ' · the customer sees this' : ' · internal' : ''), h('div', { class: 'note-text' }, n.text))))
      : h('p', { class: 'muted' }, 'No notes yet.'));

    // The story: when it spread, who took it, when it ended.
    const steps = [];
    const starts = {}, ends = {};
    const minute = t => new Date(t).toISOString().slice(0, 16);
    for (const a of list) {
      (starts[minute(a.started_at)] ||= []).push(a);
      if (a.resolved_at) (ends[minute(a.resolved_at)] ||= []).push(a);
    }
    const who = as => { const ids = new Set(as.map(a => a.device_id).filter(Boolean)); return ids.size > 1 ? countOf(ids.size, 'device') : as.map(a => a.device_name).find(Boolean) || ''; };
    const rules = as => [...new Set(as.map(a => a.rule_name))].join(', ');
    for (const as of Object.values(starts)) steps.push([as[0].started_at, [who(as), rules(as)].filter(Boolean).join(': '), 'started']);
    for (const as of Object.values(ends)) steps.push([as[0].resolved_at, (who(as) || rules(as)) + (who(as) ? ' recovered' : ' resolved'), 'resolved']);
    const acks = {};
    for (const a of list) if (a.acked_at) (acks[a.acked_by + minute(a.acked_at)] ||= []).push(a);
    for (const as of Object.values(acks)) steps.push([as[0].acked_at, `${as[0].acked_by} acknowledged ${countOf(as.length, 'alert')}${as[0].ack_note ? ': ' + as[0].ack_note : ''}`, 'acknowledged']);
    for (const a of list) if (a.escalated_at) steps.push([a.escalated_at, 'Escalated: nobody had acknowledged ' + (a.device_name || a.rule_name), 'escalated']);
    steps.sort((a, b) => new Date(b[0]) - new Date(a[0]));
    replace(story, h('h2', {}, 'What happened'), h('ol', { class: 'story' }, steps.slice(0, 60).map(([t, what]) => h('li', {}, h('time', { datetime: t, title: new Date(t).toLocaleString() },
      new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })), h('span', {}, what)))));
    return over;
  }
  await guard(refresh);
  return refresh;
}
