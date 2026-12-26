'use strict';
// Device snapshots and restores: what a device was set up with, and
// bringing a device (usually the replacement of a broken one) to the same
// versions, certificates and location.

const RESTORE_STEP_TONE = { install: 'warn', renew: 'warn', copy: 'warn', same: 'ok', skip: '', info: '' };
const RESTORE_STEP_TEXT = { install: 'will install', renew: 'will renew', copy: 'will copy', same: 'same', skip: 'skipped', info: 'differs' };

function restoreStep(step, done) {
  const text = done ? { install: 'installing', renew: 'CSR requested', copy: 'copied' }[step] || RESTORE_STEP_TEXT[step] : RESTORE_STEP_TEXT[step];
  const tone = RESTORE_STEP_TONE[step] || '';
  return h('span', { class: 'badge ' + tone }, h('span', { class: 'dot ' + tone }), text || step);
}

function snapshotCounts(s) {
  const n = (c, one, many) => `${c} ${c === 1 ? one : many}`;
  return [n(s.packages, 'package', 'packages'), n(s.certs, 'certificate', 'certificates'), n(s.config, 'config item', 'config items'),
    s.os_packages ? n(s.os_packages, 'OS package', 'OS packages') : null].filter(Boolean).join(' · ');
}

function snapshotsCard(id) {
  const el = h('section', { class: 'card', 'aria-label': 'Snapshots', 'data-section': 'snapshots' });
  const intro = h('div', {});
  const list = h('div', {});
  // The plan panel survives the page's refresh, so a choice isn't lost.
  const panel = h('div', { class: 'hidden mt', 'data-section': 'restore-plan' });
  const note = h('input', { placeholder: 'e.g. before the OS upgrade (optional)', 'aria-label': 'Snapshot note', maxlength: 1000 });
  const form = h('form', { class: 'stack hidden mt', onsubmit: async e => {
    e.preventDefault();
    const r = await guard(() => api('POST', `/api/v1/devices/${encodeURIComponent(id)}/snapshots`, { note: note.value.trim() }));
    if (!r) return;
    toast(`Snapshot saved: ${snapshotCounts(r)}`);
    note.value = ''; form.classList.add('hidden');
    load();
  } },
  h('label', {}, 'Note', note),
  h('div', { class: 'btn-row' }, h('button', { class: 'btn primary', type: 'submit' }, 'Save snapshot'),
    h('button', { class: 'btn', type: 'button', onclick: () => form.classList.add('hidden') }, 'Cancel')));
  append(el, h('h2', {}, 'Snapshots'), intro, list,
    h('div', { class: 'btn-row need-operator mt' }, h('button', { class: 'btn', onclick: () => { form.classList.remove('hidden'); note.focus(); } }, 'Take snapshot…')),
    form, panel);
  let dev = null;
  let snaps = [];

  async function load() {
    snaps = await api('GET', `/api/v1/devices/${encodeURIComponent(id)}/snapshots`);
    replace(list, snaps.length ? h('ul', { class: 'plain' }, snaps.slice(0, 8).map(s => h('li', { class: 'mb' },
      h('div', {}, h('strong', {}, s.reason === 'replacement' ? 'Before replacement' : 'Snapshot'), ' · ', ago(s.taken_at),
        s.taken_by ? h('span', { class: 'muted' }, ' by ' + s.taken_by) : null),
      s.note ? h('div', { class: 'muted' }, s.note) : null,
      h('div', { class: 'muted' }, snapshotCounts(s)),
      h('div', { class: 'btn-row' },
        h('button', { class: 'btn small fleet-only need-operator', onclick: () => openPlan(s.id, `this device's snapshot from ${ago(s.taken_at)}`) }, 'Restore onto this device…'),
        h('button', { class: 'btn small need-operator', onclick: async () => {
          if (!confirm('Delete this snapshot?')) return;
          if (await guard(() => api('DELETE', `/api/v1/devices/${encodeURIComponent(id)}/snapshots/${s.id}`), 'Snapshot deleted')) load();
        } }, 'Delete'))))) : h('p', { class: 'muted' }, 'No snapshots. Replacing this device saves one automatically.'));
  }

  // The plan: a dry run with everything on, then the parts the operator ticks.
  async function openPlan(snapID, what) {
    const plan = await guard(() => api('POST', `/api/v1/devices/${encodeURIComponent(id)}/restore`,
      { snapshot_id: snapID, packages: true, certificates: true, inventory: true, dry_run: true }));
    if (!plan) return;
    const box = (label, on) => { const i = h('input', { type: 'checkbox', 'aria-label': label }); i.checked = on; return i; };
    const todo = step => step === 'install' || step === 'renew' || step === 'copy';
    const pk = box('Package versions', plan.packages.some(p => todo(p.step)));
    const ce = box('Certificates', plan.certificates.some(c => todo(c.step)));
    const inv = box('Location and contact', plan.inventory.some(f => todo(f.step)));
    const down = box('Also replace newer versions', false);
    const run = async () => {
      if (!pk.checked && !ce.checked && !inv.checked) return toast('Tick what to restore', true);
      const done = await guard(() => api('POST', `/api/v1/devices/${encodeURIComponent(id)}/restore`,
        { snapshot_id: snapID, packages: pk.checked, certificates: ce.checked, inventory: inv.checked, allow_downgrade: down.checked }));
      if (!done) return;
      toast('Restore started');
      render(done, true);
    };
    // A list, not a table: the card sits in the page's narrow column.
    const item = (kind, name, step, done, ...details) => h('li', { class: 'mb' },
      h('div', {}, h('span', { class: 'muted' }, kind + ' '), h('strong', { class: 'mono' }, name), ' ', restoreStep(step, done)),
      ...details.filter(Boolean).map(d => typeof d === 'string' ? h('div', { class: 'muted' }, d) : d));
    const render = (p, done) => {
      const rows = [];
      for (const x of p.packages) rows.push(item('Package', x.package, x.step, done, `${x.have || 'not installed'} → ${x.want || '—'}`,
        x.reason, x.note, x.deployment_id && fleetWide() ? h('div', {}, h('a', { href: '#/deployments/' + x.deployment_id }, 'deployment')) : null));
      for (const x of p.certificates) rows.push(item('Certificate', x.target, x.step, done,
        [x.subject.common_name, ...(x.dns_names || [])].filter((v, i, a) => v && a.indexOf(v) === i).join(', ') || null,
        x.reason, x.renewal_id ? h('div', {}, h('a', { href: '#/certificates' }, 'sign the CSR')) : null));
      for (const x of p.inventory) rows.push(item('Inventory', x.field, x.step, done, x.want, x.have ? 'device: ' + x.have : null, x.reason));
      for (const x of p.identity) rows.push(item('Identity', x.field, 'info', done, `${x.want || '—'} (device: ${x.have || '—'})`, x.reason));
      const cfg = {};
      for (const c of p.config) cfg[c.state] = (cfg[c.state] || 0) + 1;
      const os = p.os_packages;
      replace(panel, h('h3', {}, done ? 'Restore started' : 'Restore plan'),
        h('p', { class: 'muted' }, `From ${what}: ${p.snapshot.device_name}, ${ago(p.snapshot.taken_at)}.`),
        rows.length ? h('ul', { class: 'plain' }, rows) : h('p', { class: 'muted' }, 'Nothing in the snapshot to restore.'),
        p.config.length ? h('p', { class: 'muted' }, `Configuration follows labels: ${cfg.same || 0} same, ${cfg.different || 0} different, ${cfg.missing || 0} missing, ${cfg.extra || 0} extra.`) : null,
        os ? h('p', { class: 'muted' }, os.note && !os.same && !os.different_count ? `OS packages: ${os.note}.`
          : `OS packages (shown, not changed): ${os.same} same, ${os.different_count} different version, ${os.missing_count} missing, ${os.extra_count} extra.${os.note ? ' ' + os.note + '.' : ''}`) : null,
        done ? h('div', { class: 'btn-row' }, h('button', { class: 'btn', type: 'button', onclick: () => panel.classList.add('hidden') }, 'Close'))
          : h('div', { class: 'stack' },
            h('div', { class: 'btn-row' }, h('label', { class: 'check' }, pk, ' Package versions'), h('label', { class: 'check' }, ce, ' Certificates'),
              h('label', { class: 'check' }, inv, ' Location and contact'), h('label', { class: 'check' }, down, ' Also replace newer versions')),
            h('p', { class: 'muted' }, 'Versions install through a one-device deployment (approvals and freezes apply). Certificates are renewed with a CSR made on this device for the same names; sign it as for any renewal.'),
            h('div', { class: 'btn-row' }, h('button', { class: 'btn primary', type: 'button', onclick: run }, 'Restore'),
              h('button', { class: 'btn', type: 'button', onclick: () => panel.classList.add('hidden') }, 'Cancel'))));
    };
    render(plan, false);
    panel.classList.remove('hidden');
    panel.scrollIntoView({ block: 'nearest' });
  }

  async function refresh(d) {
    dev = d;
    const li = d.lifecycle_info;
    replace(intro, li && li.replaces && li.snapshot ? h('div', { class: 'callout mb fleet-only need-operator' },
      h('div', {}, 'This device replaces ', h('a', { href: '#/devices/' + li.replaces }, li.replaces), '.'),
      h('div', { class: 'muted' }, 'A restore gives it the old device\'s exact versions, certificates and location.'),
      h('div', { class: 'btn-row mt' }, h('button', { class: 'btn small', onclick: () => openPlan(li.snapshot, 'the device it replaced') }, 'Review restore…'))) : null);
    await load();
  }
  return { el, refresh, openPlan };
}
