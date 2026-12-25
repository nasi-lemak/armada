'use strict';
// Site caches: agents that keep release files for the devices near them,
// so each file crosses a site's internet link once.

function cachesCard() {
  const el = h('section', { class: 'card', 'aria-label': 'Site caches', 'data-section': 'caches' });
  const body = h('div', {});
  const nameIn = h('input', { required: true, placeholder: 'e.g. Orchard store', 'aria-label': 'Cache name', maxlength: 100 });
  const devIn = h('input', { required: true, placeholder: 'dev_…', 'aria-label': 'Device ID of the cache' });
  const urlIn = h('input', { required: true, placeholder: 'http://10.0.4.2:8089', 'aria-label': 'Cache URL' });
  const servesIn = h('input', { required: true, placeholder: 'site=orchard', 'aria-label': 'Devices it serves (labels)' });
  const form = h('form', { class: 'stack hidden mt', onsubmit: async e => {
    e.preventDefault();
    const serves = {};
    for (const part of servesIn.value.split(',').map(s => s.trim()).filter(Boolean)) {
      const i = part.indexOf('=');
      if (i < 1) return toast('Devices it serves: labels like site=orchard', true);
      serves[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    }
    const c = await guard(() => api('POST', '/api/v1/artifact-caches',
      { name: nameIn.value.trim(), device_id: devIn.value.trim(), url: urlIn.value.trim(), serves }));
    if (!c) return;
    toast(`Site cache ${c.name} added`);
    form.reset(); form.classList.add('hidden');
    refresh();
  } },
  h('div', { class: 'form-grid' },
    h('label', {}, 'Name', nameIn), h('label', {}, 'Device running it', devIn),
    h('label', {}, 'URL devices reach it on', urlIn), h('label', {}, 'Serves devices with labels', servesIn)),
  h('p', { class: 'muted' }, 'On that device, add "artifact_cache": {"listen": ":8089"} to the agent\'s config and restart it.'),
  h('div', { class: 'btn-row' }, h('button', { class: 'btn primary', type: 'submit' }, 'Add site cache'),
    h('button', { class: 'btn', type: 'button', onclick: () => form.classList.add('hidden') }, 'Cancel')));
  append(el, h('h2', {}, 'Site caches'),
    h('p', { class: 'muted' }, 'An agent at a site can keep release files for the devices around it, so each file crosses the site\'s internet link once. Devices check every file as usual and fall back to the server.'),
    body,
    h('div', { class: 'btn-row need-admin mt' }, h('button', { class: 'btn', onclick: () => { form.classList.remove('hidden'); nameIn.focus(); } }, 'Add site cache…')),
    form);

  function stats(c) {
    const r = c.report;
    if (!r) return h('span', { class: 'muted' }, 'No report yet: the agent needs artifact_cache in its config.');
    return h('div', {},
      h('div', {}, `${r.files} ${r.files === 1 ? 'file' : 'files'}, ${bytes(r.bytes)} of ${bytes(r.max_bytes)}`),
      h('div', { class: 'muted' }, `${r.hits} served from the cache · ${r.fills} fetched from the server` + (r.errors ? ` · ${r.errors} failed` : '')),
      r.last_error ? h('div', { class: 'muted' }, 'Last error: ' + r.last_error) : null,
      c.report_at ? h('div', { class: 'muted' }, 'reported ' + ago(c.report_at)) : null);
  }

  async function refresh() {
    const list = await api('GET', '/api/v1/artifact-caches');
    replace(body, list.length ? table(['Cache', 'Serves', 'Files', ''],
      list.map(c => h('tr', {},
        h('td', {}, h('strong', {}, c.name), h('div', {}, h('a', { href: '#/devices/' + c.device_id }, c.device_name), ' ',
          badge(c.online ? 'online' : 'offline')), h('div', { class: 'muted mono' }, c.url)),
        h('td', {}, h('span', { class: 'mono' }, Object.entries(c.serves).map(([k, v]) => k + '=' + v).join(', ')),
          h('div', { class: 'muted' }, `${c.devices} ${c.devices === 1 ? 'device' : 'devices'}`)),
        h('td', {}, stats(c)),
        h('td', {}, h('div', { class: 'btn-row need-admin' }, h('button', { class: 'btn small danger', onclick: async () => {
          if (!confirm(`Remove the site cache ${c.name}? Its devices download from the server again.`)) return;
          if (await guard(() => api('DELETE', '/api/v1/artifact-caches/' + c.id), 'Site cache removed') !== undefined) refresh();
        } }, 'Remove')))))) : h('p', { class: 'muted' }, 'No site caches.'));
  }
  return { el, refresh };
}
