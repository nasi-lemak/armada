// Armada dashboard: Vulnerabilities: Linux devices' OS packages matched against OSV data.
'use strict';

// ---------- vulnerabilities ----------

function sevBadge(sev, score) {
  const b = badge(sev || 'unknown');
  if (score) b.lastChild.textContent = `${sev} ${Number(score).toFixed(1)}`;
  return b;
}
const vulnText = f => f.summary || (f.aliases || []).join(', ');
const fixedCell = f => f.fixed ? h('span', { class: 'mono' }, f.fixed) : h('span', { class: 'muted' }, 'no fix yet');
const sevCounts = by => ['critical', 'high', 'medium', 'low', 'unknown'].filter(s => by[s]).map(s => `${by[s]} ${s}`).join(' · ');

async function viewVulns(root) {
  const sev = h('select', { 'aria-label': 'Severity' }, [['', 'All severities'], ['critical', 'Critical'], ['high', 'High or worse'],
    ['medium', 'Medium or worse'], ['low', 'Low or worse']].map(([v, l]) => h('option', { value: v }, l)));
  const fixable = h('input', { type: 'checkbox' });
  const search = h('input', { type: 'search', placeholder: 'Search ID, CVE, package…', 'aria-label': 'Search vulnerabilities' });
  const count = h('span', {});
  const tiles = h('div', { class: 'grid cols-4 mb' });
  const notes = h('div', {});
  const list = h('div', { class: 'card flush' });
  const data = h('div', {});
  let fv = null;
  let names = {};

  const importIn = h('input', { type: 'file', accept: '.zip,.json', multiple: true, 'aria-label': 'OSV files' });
  const importOut = h('div', { role: 'status' });
  const doImport = async e => {
    e.preventDefault();
    if (!importIn.files.length) return toast('Choose a zip or JSON file of OSV records first.', true);
    for (const f of importIn.files) {
      replace(importOut, h('p', { class: 'muted' }, `Importing ${f.name}…`));
      const r = await guard(() => api('POST', '/api/v1/vulnerabilities/import?file=' + encodeURIComponent(f.name), f));
      if (!r) { replace(importOut); return; }
      replace(importOut, h('p', {}, `${r.file}: ${r.records} record${r.records === 1 ? '' : 's'} (${r.added} new, ${r.updated} updated` +
        (r.withdrawn ? `, ${r.withdrawn} withdrawn removed` : '') + (r.skipped ? `, ${r.skipped} for other ecosystems skipped` : '') + ').'));
    }
    importIn.value = '';
    refresh();
  };

  append(root, pageHead('Vulnerabilities', count), tiles, notes,
    h('div', { class: 'toolbar' }, search, sev, h('label', { class: 'check' }, fixable, ' Fix published')),
    list, h('div', { class: 'spacer' }), data);

  // Automatic updates: how each distribution's stands. Accounts limited to
  // some devices only learn that they are on.
  function feedsBlock(up) {
    if (!up.enabled) return null;
    const updateNow = async () => {
      if (await guard(() => api('POST', '/api/v1/vulnerabilities/update'), 'Checking for new vulnerability data…')) setTimeout(() => guard(refresh), 1500);
    };
    const feeds = up.feeds || [];
    return h('div', { class: 'mb' },
      h('p', {}, 'Updated automatically' + (up.every_hours ? ` every ${up.every_hours === 24 ? 'day' : up.every_hours + ' hours'} from ${up.source}` : '') + (up.running ? '. An update is running.' : '.')),
      feeds.length ? table(['Distribution', 'Last updated', 'Problem'], feeds.map(f => h('tr', {},
        h('td', {}, f.name), h('td', {}, f.ok_at ? ago(f.ok_at) : 'never'),
        h('td', {}, f.error ? h('span', {}, badge('failed'), ' ', f.error) : h('span', { class: 'muted' }, 'none'))))) : null,
      up.source ? h('p', { class: 'need-admin' }, h('button', { class: 'btn', type: 'button', disabled: up.running || !feeds.length, onclick: updateNow }, 'Check for updates now')) : null);
  }

  function render() {
    const q = search.value.trim().toLowerCase();
    const shown = fv.vulns.filter(v => !q || [v.id, v.package, v.summary, ...(v.aliases || [])].some(x => (x || '').toLowerCase().includes(q)));
    replace(list, table(['Vulnerability', 'Severity', 'Package', 'Fixed in', 'Devices'], shown.map(v => h('tr', {},
      h('td', {}, h('div', { class: 'mono' }, v.id), h('div', { class: 'muted' }, vulnText(v))),
      h('td', {}, sevBadge(v.severity, v.score)),
      h('td', {}, h('div', { class: 'mono' }, v.package), h('div', { class: 'muted' }, (v.ecosystems || []).join(', '))),
      h('td', {}, fixedCell(v)),
      h('td', {}, h('details', {}, h('summary', {}, `${v.devices} device${v.devices === 1 ? '' : 's'}`),
        h('ul', { class: 'plain' }, (v.device_ids || []).map(id => h('li', {}, h('a', { href: '#/devices/' + id }, names[id] || id)))),
        v.devices > (v.device_ids || []).length ? h('div', { class: 'muted' }, `and ${v.devices - v.device_ids.length} more`) : null)))),
      fv.devices ? (fv.database.records ? 'No known vulnerabilities match.' : 'Nothing to match against until there is vulnerability data.')
        : 'No device has reported its packages yet. Linux agents from this release do.'));
  }

  async function refresh() {
    const p = new URLSearchParams();
    if (sev.value) p.set('severity', sev.value);
    if (fixable.checked) p.set('fixable', '1');
    p.set('limit', '500');
    const [res, devs] = await Promise.all([api('GET', '/api/v1/vulnerabilities?' + p), api('GET', '/api/v1/devices')]);
    fv = res;
    names = Object.fromEntries((devs || []).map(d => [d.id, d.name]));
    const db = fv.database, up = db.updates || {};
    replace(count, `${fv.devices} device${fv.devices === 1 ? '' : 's'} reporting packages` + (db.current_at ? ` · data ${up.enabled ? 'checked' : 'imported'} ${ago(db.current_at)}` : ''));
    const tile = (label, value, hint, bad) => h('div', { class: 'card stat' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value),
      h('div', { class: 'hint' + (bad ? ' bad' : '') }, hint));
    replace(tiles,
      tile('Devices affected', fv.devices_affected, `of ${fv.devices} reporting packages`, fv.devices_affected > 0),
      tile('Critical', fv.by_severity.critical || 0, 'distinct vulnerabilities', (fv.by_severity.critical || 0) > 0),
      tile('High', fv.by_severity.high || 0, 'distinct vulnerabilities', false),
      tile('Fix published', fv.fixable, 'update the package to fix', false));
    const n = [];
    const failing = (up.feeds || []).filter(f => f.error);
    if (failing.length) n.push(h('div', { class: 'callout mb' }, `Updating the vulnerability data for ${failing.map(f => f.name).join(', ')} failed; it is tried again every hour. See below for why.`));
    if (!db.records && up.enabled) {
      if (!failing.length) n.push(h('div', { class: 'callout mb' }, up.running ? 'Downloading the vulnerability data for the first time. This can take some minutes.'
        : 'The vulnerability data is downloaded once a device reports the packages of a distribution it exists for.'));
    } else if (!db.records) n.push(h('div', { class: 'callout mb' }, 'No vulnerability data is imported, so nothing is matched. Download the OSV data for your distributions (for example ',
      h('span', { class: 'mono' }, 'Debian/all.zip'), ' from osv-vulnerabilities.storage.googleapis.com) and import it below or with ',
      h('span', { class: 'mono' }, 'armadactl vulns import'), ', or start the server with ', h('span', { class: 'mono' }, '-vuln-updates'), ' to have it done for you.'));
    else if (db.current_at && Date.now() - Date.parse(db.current_at) > 30 * 86400e3) n.push(h('div', { class: 'callout mb' }, up.enabled
      ? `The vulnerability data was last updated ${ago(db.current_at)}: newer advisories are missing.`
      : `The vulnerability data was imported ${ago(db.current_at)}: newer advisories are missing. Import a fresh copy.`));
    if ((fv.uncovered || []).length) n.push(h('div', { class: 'callout mb' }, `No records imported for ${fv.uncovered.join(', ')}: devices on ${fv.uncovered.length === 1 ? 'that release' : 'those releases'} aren't checked.`));
    replace(notes, ...n);
    const ecos = Object.entries(db.ecosystems || {}).sort();
    replace(data, h('section', { class: 'card', 'aria-label': 'Vulnerability data' }, h('h2', {}, 'Vulnerability data'),
      db.records ? h('p', {}, `${db.records} record${db.records === 1 ? '' : 's'}: ` + ecos.map(([e, c]) => `${e} (${c})`).join(', ') + '.') : h('p', { class: 'muted' }, 'None imported yet.'),
      (db.imports || []).length ? h('p', { class: 'muted' }, `Last import: ${db.imports[0].file} by ${db.imports[0].actor}, ${ago(db.imports[0].at)}.`) : null,
      feedsBlock(up),
      h('form', { class: 'stack need-admin', onsubmit: doImport },
        h('p', { class: 'muted' }, 'Import OSV records: the zip osv.dev publishes per distribution (Debian, Ubuntu, Alpine, AlmaLinux, Rocky Linux), or JSON. Newer records replace older copies; withdrawn ones are removed.'),
        h('div', { class: 'inline' }, importIn, h('button', { class: 'btn primary', type: 'submit' }, 'Import'))),
      importOut));
    render();
  }
  search.addEventListener('input', () => fv && render());
  sev.addEventListener('change', () => guard(refresh));
  fixable.addEventListener('change', () => guard(refresh));
  await guard(refresh);
  return refresh;
}

const shortList = (names, n) => names.length <= n ? names.join(', ') : `${names.slice(0, n).join(', ')} and ${names.length - n} more`;

// What a security update can be limited to.
const FIX_SEVERITIES = [['', 'All severities'], ['critical', 'Critical only'], ['high', 'High or worse'], ['medium', 'Medium or worse']];
const fixSeverity = label => h('select', { 'aria-label': label }, FIX_SEVERITIES.map(([v, l]) => h('option', { value: v }, l)));

// The device page's card: this device's findings, and installing the fixes.
function vulnsCard(id, changed) {
  const el = h('section', { class: 'card flush hidden', 'aria-label': 'Vulnerabilities', 'data-section': 'vulns' });
  let shown = false;
  const sev = fixSeverity('Fixes to install');
  const fixForm = h('form', { class: 'inline pad need-operator', onsubmit: async e => {
    e.preventDefault();
    if (!confirm(`Install security updates (${sev.selectedOptions[0].textContent.toLowerCase()}) on this device now?\n\nIts package manager updates the affected packages; services that use them may restart. The device itself isn't restarted.`)) return;
    const a = await guard(() => api('POST', `/api/v1/devices/${encodeURIComponent(id)}/actions`, { type: 'os-update', args: sev.value ? ['severity=' + sev.value] : [] }));
    if (!a) return;
    toast(`Updating ${a.args.length} package${a.args.length === 1 ? '' : 's'}: the result appears under Actions`);
    changed();
  } }, sev, h('button', { class: 'btn primary', type: 'submit' }, 'Install fixes'));
  async function refresh(d) {
    const os = ((d && d.info.os) || '').toLowerCase();
    const on = d && !d.parent_id && (os === 'linux' || os === '');
    el.classList.toggle('hidden', !on);
    if (!on) return;
    const r = await api('GET', `/api/v1/devices/${encodeURIComponent(id)}/vulnerabilities`);
    if (!r.scanned_at && !shown) { el.classList.add('hidden'); return; } // nothing reported (older agent, or turned off)
    shown = true;
    const by = {};
    for (const f of r.findings) by[f.severity] = (by[f.severity] || 0) + 1;
    const fixable = r.findings.filter(f => f.fixed).length;
    const top = r.findings.slice(0, 15);
    replace(el, h('h2', {}, 'Vulnerabilities'),
      h('p', { class: 'muted pad' }, `${r.ecosystem || 'Unknown release'} · ${r.packages} packages · reported ${ago(r.scanned_at)}`),
      r.note ? h('p', { class: 'pad callout' }, r.note.charAt(0).toUpperCase() + r.note.slice(1) + '.') : null,
      r.findings.length ? h('p', { class: 'pad' }, h('strong', {}, `${r.findings.length} known`), ` · ${sevCounts(by)} · ${fixable} fixable by updating`) : null,
      !fixable ? null : d.info.os_updates ? fixForm : h('p', { class: 'pad muted need-operator' }, 'To install fixes from here, set ', h('span', { class: 'mono' }, 'allow_os_updates'), ' in this device\'s agent config.'),
      r.findings.length ? table(['Vulnerability', 'Severity', 'Package', 'Fixed in'], top.map(f => h('tr', {},
        h('td', {}, h('div', { class: 'mono' }, f.id), h('div', { class: 'muted' }, vulnText(f))),
        h('td', {}, sevBadge(f.severity, f.score)),
        h('td', {}, h('div', { class: 'mono' }, f.package), h('div', { class: 'muted mono' }, f.installed)),
        h('td', {}, fixedCell(f))))) : (r.note ? null : h('p', { class: 'pad' }, 'No known vulnerabilities.')),
      r.findings.length > top.length ? h('p', { class: 'muted pad' }, `… and ${r.findings.length - top.length} more: armadactl vulns --device ${id}`) : null);
  }
  return { el, refresh };
}
