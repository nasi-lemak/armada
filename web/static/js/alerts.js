// Armada dashboard: Monitoring: what is wrong now: incidents, the alerts in them, and what was resolved.
'use strict';

const ALERT_PAGE = 50;

// alertsSection is the first Monitoring tab. Firing alerts are listed as the
// incidents they belong to, so forty devices of a dark site are one entry.
function alertsSection() {
  const incidentsBox = h('section', { id: 'incidents', class: 'card mb', 'aria-label': 'Incidents' });
  const historyBox = h('div', { class: 'card flush' });
  const el = h('div', {}, incidentsBox, historyBox);
  const open = new Set(); // incidents whose alerts are unfolded
  let shown = ALERT_PAGE, incidentsShown = 20;

  // Support and above may acknowledge: on the whole fleet, or their
  // client's devices (the server checks).
  const fleetSupport = !!me && (ROLE_RANK[me.fleet_role] || 0) >= ROLE_RANK.support;
  const ackScopes = ((me && me.grants) || []).filter(g => (ROLE_RANK[g.role] || 0) >= ROLE_RANK.support && scopeText(g.scope));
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
    a.grouped_under ? h('span', { title: 'Part of a site outage: notified with the site, not on its own' }, badge('grouped')) : null,
    a.escalation_level ? h('span', { title: 'Escalated ' + ago(a.escalated_at) + ': nobody acknowledged it' }, badge('escalated')) : null];
  const about = a => a.device_id ? h('a', { href: '#/devices/' + a.device_id }, a.device_name || a.device_id)
    : a.deployment_id ? h('a', { href: '#/deployments/' + a.deployment_id }, 'the rollout') : null;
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

  function incidentCard(inc, byID) {
    const alerts = inc.alert_ids.map(id => byID[id]).filter(Boolean);
    const one = inc.alerts === 1 ? alerts[0] : null;
    const ids = inc.device_ids || [];
    const names = inc.device_names.map((n, i) => [i ? ', ' : '', ids[i] ? h('a', { href: '#/devices/' + ids[i] }, n) : n]);
    const more = inc.devices - inc.device_names.length;
    const facts = [inc.title, 'started ' + ago(inc.started_at), inc.alerts > 1 ? `${inc.alerts} alerts` : null,
      (inc.customers || []).length ? inc.customers.slice(0, 4).join(', ') + (inc.customers.length > 4 ? ` and ${inc.customers.length - 4} more` : '') : null].filter(Boolean);
    const folded = alerts.length > 1 ? h('details', { open: open.has(inc.key) }, h('summary', {}, `Show the ${inc.alerts} alerts`)) : null;
    if (folded) {
      const fill = () => { if (folded.open && !folded.querySelector('.table-wrap')) folded.append(alertTable(alerts.slice(0, 200)), alerts.length > 200 ? h('p', { class: 'muted' }, `The first 200 of ${inc.alerts}.`) : ''); };
      folded.addEventListener('toggle', () => { folded.open ? open.add(inc.key) : open.delete(inc.key); fill(); });
      fill();
    }
    return h('div', { class: 'incident incident-' + inc.severity },
      h('div', { class: 'incident-head' },
        h('div', {}, badge(inc.severity), ' ', h('strong', {}, inc.summary), one ? [' ', flags(one)] : null,
          one ? null : inc.acked === inc.alerts ? [' ', badge('acked')] : inc.acked ? h('span', { class: 'muted' }, ` (${inc.acked} of ${inc.alerts} acknowledged)`) : null),
        h('div', { class: 'btn-row' }, runbook(inc),
          one ? (!canAck(one) ? null : one.acked_at ? h('button', { class: 'btn small', onclick: unack(one) }, 'Un-acknowledge') : h('button', { class: 'btn small', onclick: ack(one) }, 'Acknowledge'))
            : inc.acked < inc.alerts && (fleetSupport || ackScopes.length) ? h('button', { class: 'btn small', onclick: ackIncident(inc) }, 'Acknowledge all') : null)),
      h('div', { class: 'muted' }, facts.join(' · ')),
      names.length ? h('div', { class: 'small' }, names, more > 0 ? ` and ${more} more` : '') : null,
      one && one.deployment_id ? h('div', { class: 'small' }, h('a', { href: '#/deployments/' + one.deployment_id }, 'Open the rollout')) : null,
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
