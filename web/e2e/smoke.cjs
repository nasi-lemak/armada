// Dashboard smoke test: signs in, opens every page as an admin and as a
// client account, and fails on any JavaScript error or a page that doesn't
// render. Usage: node smoke.cjs http://localhost:8080 <admin-token>
// ARMADA_PLAYWRIGHT can name an installed Playwright module to use instead
// of the one in node_modules (e.g. a system-wide install with its browser).
'use strict';
const { chromium } = require(process.env.ARMADA_PLAYWRIGHT || 'playwright');
const a11y = require('./a11y.cjs');

const base = (process.argv[2] || 'http://localhost:8080').replace(/\/$/, '');
const adminToken = process.argv[3] || process.env.ARMADA_ADMIN_TOKEN;
const failures = [];
const fail = msg => { failures.push(msg); console.error('FAIL', msg); };
// why turns a rejected wait into a short reason, so a failure in CI says what went wrong.
const why = e => ': ' + String(e && e.message || e).split('\n')[0];

async function api(method, path, body, token = adminToken) {
  const res = await fetch(base + path, {
    method, headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${path}: ${res.status} ${text}`);
  return text ? JSON.parse(text) : null;
}

// Release trust documents, signed the way armadactl does (canonical JSON:
// sorted keys, no spaces), with Node's own Ed25519: a check that the
// format isn't tied to Go.
const crypto = require('crypto');
function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
function trustKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
  return { privateKey, key: { id: crypto.createHash('sha256').update(raw).digest('hex').slice(0, 32), public: raw.toString('base64') } };
}
function trustSign(type, doc, ...keys) {
  const msg = Buffer.from('armada-trust-v1\n' + type + '\n' + canonical(doc));
  return { signed: doc, signatures: keys.map(k => ({ keyid: k.key.id, sig: crypto.sign(null, msg, k.privateKey).toString('base64') })) };
}

// deviceKeys are the seeded devices' keys, for steps that check in as them.
const deviceKeys = {};

async function seed() {
  // Two customers' devices, enrolled and checked in through the agent API.
  const ids = {}, keys = deviceKeys;
  for (const customer of ['acme', 'globex', 'stock']) {
    // Stock devices enroll through a spare token.
    const tok = await api('POST', '/api/v1/tokens', customer === 'stock' ? { lifecycle: 'spare', description: 'warehouse' } : { labels: { customer } });
    const res = await fetch(base + '/api/v1/agent/enroll', { method: 'POST', body: JSON.stringify({
      token: tok.token, name: customer + '-kiosk', info: { os: 'linux', arch: 'arm64', hostname: customer, serial: 'SN-' + customer.toUpperCase() } }) });
    const er = await res.json();
    await fetch(base + '/api/v1/agent/heartbeat', { method: 'POST', headers: { Authorization: 'Bearer ' + er.device_key },
      body: JSON.stringify({ info: { os: 'linux', arch: 'arm64', serial: 'SN-' + customer.toUpperCase() }, packages: { myapp: '1.0.0' }, health: [], config: [] }) });
    ids[customer] = er.device_id;
    keys[customer] = er.device_key;
  }
  await api('POST', '/api/v1/users', { email: 'it@acme.example', role: 'operator', scope: { labels: { customer: 'acme' } }, password: 'smoke-test-password' });
  // Package inventories, as Linux agents send them.
  for (const [customer, software] of [
    ['acme', { ecosystem: 'Debian:12', format: 'dpkg', os: 'Debian GNU/Linux 12 (bookworm)', packages: [
      { name: 'openssh-server', version: '1:9.2p1-2+deb12u2', source: 'openssh', arch: 'arm64' }, { name: 'bash', version: '5.2.15-2+b2', arch: 'arm64' }] }],
    ['globex', { ecosystem: 'Alpine:v3.19', format: 'apk', packages: [{ name: 'musl', version: '1.2.4-r2', arch: 'x86_64' }] }]]) {
    const r = await fetch(base + '/api/v1/agent/heartbeat', { method: 'POST', headers: { Authorization: 'Bearer ' + keys[customer] },
      body: JSON.stringify({ info: { os: 'linux' }, software_hash: 'smoke', software }) });
    if (!r.ok || !(await r.json()).software_hash) throw new Error('inventory heartbeat: ' + r.status);
  }
  await api('POST', '/api/v1/users', { email: 'l1@vendor.example', role: 'operator', password: 'smoke-test-password' });

  // acme's broker reports a Mosquitto certificate expiring in 20 days.
  const day = 24 * 3600e3;
  await fetch(base + '/api/v1/agent/heartbeat', { method: 'POST', headers: { Authorization: 'Bearer ' + keys.acme },
    body: JSON.stringify({ info: { os: 'linux', arch: 'arm64', serial: 'SN-ACME' }, packages: { myapp: '1.0.0' }, certs: [{ target: 'mosquitto', info: {
      subject: 'CN=broker.acme.example,O=Acme', common_name: 'broker.acme.example', subject_fields: { common_name: 'broker.acme.example', organization: 'Acme' },
      dns_names: ['broker.acme.example'], issuer: 'CN=Acme Issuing CA', serial: '1F', key_type: 'ecdsa-p256', fingerprint: 'ab12', key_matches: true,
      not_before: new Date(Date.now() - 345 * day).toISOString(), not_after: new Date(Date.now() + 20 * day).toISOString() } }] }) });

  // globex's kiosk file was edited on the device: configuration drift. Report-only, so it stays.
  const prof = await api('POST', '/api/v1/config-profiles', { name: 'Kiosk settings', kind: 'files', target: 'kiosk', enabled: true, on_drift: 'report',
    selector: { labels: { customer: 'globex' } }, files: [{ name: 'kiosk.conf', content: 'url = https://shop.example\n' }] });
  const hb = async config => (await fetch(base + '/api/v1/agent/heartbeat', { method: 'POST', headers: { Authorization: 'Bearer ' + keys.globex },
    body: JSON.stringify({ info: { os: 'linux', arch: 'arm64', serial: 'SN-GLOBEX' }, packages: { myapp: '1.0.0' }, config }) })).json();
  const want = (await hb([])).config.items[0];
  await hb([{ key: want.key, hash: want.hash, status: 'drifted', message: 'changed on the device: kiosk.conf', profile_id: prof.id }]);

  // globex is in maintenance; acme has a firing alert to acknowledge.
  await api('POST', '/api/v1/maintenance', { name: 'Smoke maintenance', selector: { device_ids: [ids.globex] },
    ends_at: new Date(Date.now() + 3600e3).toISOString(), note: 'replacing the screen' });
  const ch = await api('POST', '/api/v1/channels', { name: 'smoke', type: 'webhook', webhook: { url: 'https://hooks.example.invalid/x' } });
  await api('POST', '/api/v1/alert-rules', { name: 'Disk', enabled: true, condition: 'health', min_severity: 'warning', channels: [ch.id] });
  await fetch(base + '/api/v1/agent/heartbeat', { method: 'POST', headers: { Authorization: 'Bearer ' + keys.acme },
    body: JSON.stringify({ info: { os: 'linux', arch: 'arm64', serial: 'SN-ACME', os_updates: true }, packages: { myapp: '1.0.0' },
      health: [{ name: 'disk /', kind: 'storage', status: 'critical', message: '99% full' }] }) });
  // Planned servicing, due today on the kiosks of both customers.
  await api('POST', '/api/v1/service-plans', { name: 'Clean the fans', enabled: true, every: 6, unit: 'months', first_due: new Date().toISOString().slice(0, 10),
    instructions: 'Power off first.', checklist: ['Fans clean', 'Vents clear'], selector: { labels: { customer: '*' } } });
  for (let i = 0; i < 40; i++) { // the engine evaluates alerts every 10 seconds
    if ((await api('GET', '/api/v1/alerts?status=firing')).length) return ids;
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error('no alert fired');
}

// unfold opens one of the device page's cards that open on demand.
async function unfold(page, key) {
  const card = `#view details[data-section="${key}"]`;
  if (await page.$(card + ':not([open])')) await page.click(card + ' > summary');
}

async function visit(page, who, hash, expectHeading) {
  await page.goto(base + '/' + hash);
  await page.waitForTimeout(700);
  const h1 = await page.textContent('#view h1').catch(() => '');
  if (expectHeading && !h1.includes(expectHeading)) fail(`${who} ${hash}: heading "${h1}", expected "${expectHeading}"`);
  for (const p of await a11y.check(page, `${who} ${hash}`)) fail('accessibility: ' + p);
  return h1;
}

(async () => {
  if (!adminToken) throw new Error('admin token required');
  const ids = await seed();
  const browser = await chromium.launch();
  let serverDown = false; // while a test cuts the page off from the server
  const watch = (page, who) => {
    page.on('pageerror', e => fail(`${who}: page error: ${e.message}`));
    page.on('console', m => { if (m.type() === 'error' && !(serverDown && /ERR_FAILED/.test(m.text())) && !/status of 40[1349]/.test(m.text())) fail(`${who}: console error: ${m.text()}`); });
  };

  // Admin, signed in with the admin token.
  const admin = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  admin.setDefaultTimeout(10000); // a missing control fails soon, and says which
  watch(admin, 'admin');
  await admin.goto(base + '/');
  await admin.waitForSelector('#login-form');
  for (const p of await a11y.check(admin, 'sign-in page')) fail('accessibility: ' + p);
  await admin.click('#login-switch');
  await admin.fill('#login-token', adminToken);
  await admin.click('#login-form button[type=submit]');
  await admin.waitForSelector('#app:not(.hidden)', { timeout: 10000 });
  const pages = [['#/', 'Fleet overview'], ['#/devices', 'Devices'], ['#/devices/' + ids.acme, 'acme-kiosk'],
    ['#/deployments', 'Deployments'], ['#/releases', 'Releases'], ['#/monitoring', 'Monitoring'], ['#/config', 'Configuration'],
    ['#/apps', 'Apps'], ['#/enroll', 'Enrollment'], ['#/activity', 'Activity'], ['#/certificates', 'Certificates'], ['#/servicing', 'Servicing'], ['#/vulnerabilities', 'Vulnerabilities'], ['#/reports', 'Reports'], ['#/users', 'Users'], ['#/sites', 'Sites'], ['#/setup', 'Setup check'], ['#/account', 'My account'],
    ['#/schedules', 'Scheduled actions'], ['#/webhooks', 'Event webhooks'], ['#/api', 'API reference'], ['#/labels?ids=' + ids.acme, 'Print labels'],
    ['#/runbooks', 'Runbooks'], ['#/runbooks/device_offline', 'Device offline']];
  for (const [hash, heading] of pages) {
    await visit(admin, 'admin', hash, heading);
    if (hash === '#/') {
      // The smoke server has no backups: the setup check says so on the overview.
      await admin.waitForSelector('#view a[href="#/setup"]', { timeout: 5000 }).catch(e => fail('overview: no setup check notice' + why(e)));
      // What needs attention: the acme certificate expiring in 18 days, with a next step.
      await admin.waitForSelector('#view [data-section="actions"] li[data-kind="certificates"] a[href="#/certificates"]', { timeout: 5000 })
        .catch(e => fail('overview: the action list does not show the expiring certificate' + why(e)));
      const actions = await admin.textContent('#view [data-section="actions"]').catch(() => '');
      if (!actions.includes('Next:') || !actions.includes('warning')) fail(`overview action list: ${actions.slice(0, 300)}`);
    }
    if (hash === '#/setup') {
      const backups = await admin.textContent('#view tr[data-check="backups"]').catch(() => '');
      if (!backups.includes('Fix now') || !backups.includes('Automatic backups are off')) fail(`setup check backups row: ${backups}`);
      const first = await admin.textContent('#view tbody tr td').catch(() => '');
      if (!first.includes('Fix now')) fail(`setup check isn't sorted worst first: ${first}`);
    }
    if (hash === '#/users') {
      const users = await admin.$$eval('#view table tbody tr', r => r.map(x => x.textContent)).catch(() => []);
      if (!users.some(u => u.includes('it@acme.example'))) fail('admin: users page does not list the client account');
      // Narrow a user to some permissions in the access editor.
      const l1 = admin.locator('#view tr:has-text("l1@vendor.example")').first();
      await l1.getByRole('button', { name: 'Access', exact: true }).click();
      const editor = admin.locator('#view tr:not(.hidden) .access-editor');
      await editor.locator('input[aria-label="Permissions"]').fill('actions logs');
      await editor.locator('button:has-text("Save access")').click();
      await admin.waitForSelector('#view tr:has-text("l1@vendor.example"):has-text("only actions, logs")', { timeout: 5000 })
        .catch(e => fail('the access editor did not save permissions' + why(e)));
      const l1User = (await api('GET', '/api/v1/users')).find(u => u.email === 'l1@vendor.example');
      if (!l1User || JSON.stringify(l1User.grants) !== JSON.stringify([{ role: 'operator', scope: {}, permissions: ['actions', 'logs'] }])) fail(`saved grants: ${JSON.stringify(l1User && l1User.grants)}`);
      // Offboarding preview lists the customer's devices and changes nothing.
      await admin.click('#view details[data-section="user-offboarding"] > summary');
      await admin.fill('input[aria-label="Customer labels"]', 'customer=acme');
      await admin.click('button:has-text("Preview")');
      await admin.waitForTimeout(500);
      const plan = await admin.textContent('.card:has(h2:has-text("Customer offboarding"))').catch(() => '');
      if (!plan.includes('acme-kiosk') || !plan.includes('Offboard customer=acme')) fail(`offboarding preview: ${plan.slice(0, 300)}`);
    }
    if (hash === '#/devices') {
      const rows = await admin.$$eval('#view table tbody tr', r => r.map(x => x.textContent)).catch(() => []);
      if (rows.length !== 3) fail(`admin sees ${rows.length} devices, expected 3`);
      if (!rows.some(r => r.includes('stock-kiosk') && r.includes('spare'))) fail('device list does not mark the spare');
      if (!rows.some(r => r.includes('globex') && r.includes('maintenance'))) fail('device list does not mark the device in maintenance');
      // Grouping, columns and saved views: the address holds the grouping,
      // the browser the columns and views.
      await admin.selectOption('select[aria-label="Group rows by"]', 'label:customer');
      await admin.waitForTimeout(200);
      const grouped = await admin.textContent('#view table');
      if (!(await admin.evaluate(() => location.hash)).includes('by=label') || !/acme/.test(grouped)) fail('grouping devices by customer: ' + grouped.slice(0, 200));
      await admin.selectOption('select[aria-label="Group rows by"]', '');
      await admin.click('#view summary:has-text("Display")');
      const heads = () => admin.$$eval('#view thead th', t => t.map(x => x.textContent.trim()));
      const before = await heads();
      await admin.click('#view .menu label:has-text("Platform")');
      const after = await heads();
      if (before.length !== after.length + 1 || after.some(x => x.startsWith('Platform'))) fail(`hiding a column: ${before} -> ${after}`);
      for (const p of await a11y.check(admin, 'admin device list display menu')) fail('accessibility: ' + p);
      await admin.reload();
      await admin.waitForSelector('#view tbody tr', { timeout: 5000 });
      if ((await heads()).some(x => x.startsWith('Platform'))) fail('the hidden column came back after a reload');
      await admin.click('#view summary:has-text("Display")');
      await admin.click('#view .menu label:has-text("Platform")');
      // On a phone each row is a card, with nothing cut off sideways.
      await admin.setViewportSize({ width: 390, height: 844 });
      const wide = await admin.evaluate(() => document.documentElement.scrollWidth - innerWidth);
      if (wide > 0) fail(`the device list is ${wide} px too wide for a phone`);
      await admin.setViewportSize({ width: 1280, height: 900 });
      // Filters come from the URL (shareable links).
      await admin.goto(base + '/#/devices?q=globex');
      await admin.waitForTimeout(600);
      const filtered = await admin.$$eval('#view table tbody tr', r => r.length).catch(() => 0);
      if (filtered !== 1 || (await admin.inputValue('input[aria-label="Search devices"]')) !== 'globex') fail(`URL filter: ${filtered} rows`);
    }
    if (hash === '#/devices/' + ids.acme) {
      // The device's own "needs attention": its critical disk, the alert
      // about it and the certificate expiring in 20 days, most urgent first.
      await admin.waitForSelector('[data-section="device-attention"] [data-kind="health"]', { timeout: 5000 })
        .catch(e => fail('device page: no needs-attention card' + why(e)));
      const kinds = await admin.$$eval('[data-section="device-attention"] .attn-item', els => els.map(e => e.dataset.kind));
      const text = await admin.textContent('[data-section="device-attention"]');
      if (kinds[0] === 'certificates' || !kinds.includes('alerts') || !kinds.includes('certificates') || !text.includes('disk /: 99% full'))
        fail(`device page attention: ${kinds.join(', ')} / ${text.slice(0, 300)}`);
    }
    if (hash === '#/certificates') {
      const rows = await admin.$$eval('#view table tbody tr', r => r.map(x => x.textContent)).catch(() => []);
      if (rows.length !== 1 || !rows[0].includes('mosquitto') || !rows[0].includes('broker.acme.example') || !/1[89] days/.test(rows[0])) fail(`certificates page: ${JSON.stringify(rows)}`);
      admin.once('dialog', d => d.accept());
      await admin.click('#view tbody input[type=checkbox]');
      await admin.click('.bulk-bar button:has-text("Request CSRs")');
      await admin.waitForSelector('#view :text("making CSR")', { timeout: 5000 }).catch(e => fail('requesting a CSR did not start a renewal' + why(e)));
      // Automatic renewal: set one up from the form and run it.
      await admin.click('#view button:has-text("New renewal policy")');
      await admin.click('#view button:has-text("Add renewal policy")');
      await admin.waitForSelector('#view td:has-text("Renew certificates")', { timeout: 5000 }).catch(e => fail('renewal policy not listed' + why(e)));
      await admin.click('#view tr:has-text("Renew certificates") button:has-text("Edit")');
      await admin.fill('#view input[aria-label="Days before expiry"]', '21');
      await admin.click('#view button:has-text("Save changes")');
      await admin.waitForSelector('#view tr:has-text("Renew certificates"):has-text("21 days before expiry")', { timeout: 5000 }).catch(e => fail('editing a renewal policy' + why(e)));
      await admin.click('#view button:has-text("Check now")');
      await admin.waitForSelector('#toast:has-text("Checked:")', { timeout: 5000 }).catch(e => fail('running the renewal policy failed' + why(e)));
    }
    if (hash === '#/servicing') {
      const due = '#view [data-section="service-due"] tbody tr';
      const rows = await admin.$$eval(due, r => r.map(x => x.textContent)).catch(() => []);
      if (rows.length !== 2 || !rows.every(r => r.includes('Clean the fans') && r.includes('due soon') && r.includes('today'))) fail(`servicing page: ${JSON.stringify(rows)}`);
      // Record it on globex: the checklist must be answered.
      await admin.check(`${due}:has-text("globex-kiosk") input[type=checkbox]`);
      await admin.click('.bulk-bar button:has-text("Record as done")');
      const form = admin.locator('#view [data-section="service-form"]');
      if (!(await form.textContent()).includes('Power off first.')) fail('the record form lacks the instructions');
      for (const p of await a11y.check(admin, 'admin service form')) fail('accessibility: ' + p);
      if (process.env.ARMADA_SHOTS) await admin.screenshot({ path: process.env.ARMADA_SHOTS + '/servicing.png', fullPage: true });
      await form.locator('select[aria-label="Result: Vents clear"]').selectOption('problem');
      await form.locator('input[aria-label="Note: Vents clear"]').fill('blocked by a poster');
      await form.locator('button[type=submit]').click();
      if (!await form.isVisible()) fail('a checklist item without a result was accepted');
      await form.locator('button:has-text("Mark the rest OK")').click();
      await form.locator('button[type=submit]').click();
      await admin.waitForFunction(sel => document.querySelectorAll(sel).length === 1, due, { timeout: 5000 }).catch(e => fail('the recorded service is still due' + why(e)));
      const recs = (await api('GET', `/api/v1/devices/${ids.globex}/servicing`)).records;
      if (recs.length !== 1 || recs[0].problems !== 1 || recs[0].results[0].result !== 'ok' || recs[0].results[1].note !== 'blocked by a poster') fail(`service record: ${JSON.stringify(recs)}`);
      // Postpone acme's.
      const later = new Date(Date.now() + 40 * 24 * 3600e3).toISOString().slice(0, 10);
      await admin.check(`${due}:has-text("acme-kiosk") input[type=checkbox]`);
      await admin.click('.bulk-bar button:has-text("Postpone")');
      await admin.fill('input[aria-label="New date"]', later);
      await admin.fill('input[aria-label="Service note"]', 'store closed');
      await form.locator('button[type=submit]').click();
      await admin.waitForSelector('#view [data-section="service-due"]:has-text("Nothing is due.")', { timeout: 5000 }).catch(e => fail('the postponed service is still due' + why(e)));
      await admin.selectOption('select[aria-label="Show"]', 'all');
      await admin.waitForSelector(`${due}:has-text("acme-kiosk"):has-text("postponed")`, { timeout: 5000 }).catch(e => fail('the postponed service is not listed' + why(e)));
      // Add a plan from the form, and change it.
      const pf = admin.locator('#view [data-section="service-plan-form"]');
      await pf.locator('input[aria-label="Plan name"]').fill('Check the seals');
      await pf.locator('input[aria-label="Every"]').fill('1');
      await pf.locator('select[aria-label="Interval unit"]').selectOption('years');
      await pf.locator('input[aria-label="Plan devices"]').fill('customer=globex');
      await pf.locator('button[type=submit]').click();
      const planRow = '#view [data-section="service-plans"] tr:has-text("Check the seals")';
      await admin.waitForSelector(`${planRow}:has-text("every year")`, { timeout: 5000 }).catch(e => fail('the new plan is not listed' + why(e)));
      await admin.click(`${planRow} button:has-text("Edit")`);
      if ((await pf.locator('input[aria-label="Plan devices"]').inputValue()) !== 'customer=globex') fail('editing a plan lost its devices');
      await pf.locator('input[aria-label="Every"]').fill('2');
      await pf.locator('button[type=submit]').click();
      await admin.waitForSelector(`${planRow}:has-text("every 2 years")`, { timeout: 5000 }).catch(e => fail('the plan was not changed' + why(e)));
    }
    if (hash === '#/enroll') {
      const toks = await admin.$$eval('#view table tbody tr', r => r.map(x => x.textContent)).catch(() => []);
      if (!toks.some(t => t.includes('warehouse') && t.includes('spare'))) fail('enrollment page does not show the spare token');
    }
    if (hash === '#/reports') {
      await admin.waitForTimeout(500);
      const text = await admin.textContent('#view');
      if (!text.includes('Whole fleet') || !text.includes('Availability') || !text.includes('globex-kiosk')) fail('admin report does not cover the fleet');
    }
    if (hash === '#/monitoring') {
      // Each tab has its own address, and lists before it asks.
      await visit(admin, 'admin', '#/monitoring/maintenance', 'Monitoring');
      const text = await admin.textContent('#view .tab:not(.hidden)');
      if (!text.includes('Smoke maintenance')) fail('monitoring page does not list the maintenance');
      await visit(admin, 'admin', '#/monitoring/rules', 'Monitoring');
      if (await admin.isVisible('select[aria-label="Condition"]')) fail('the alert rule form is open before anyone asked for it');
      // Editing a rule starts from what it is, and keeps what isn't changed.
      const ruleRow = '#view tr:has-text("Disk")';
      await admin.click(ruleRow + ' button:has-text("Edit")').catch(e => fail('no Edit on the alert rule: ' + e.message));
      const was = (await api('GET', '/api/v1/alert-rules'))[0];
      if ((await admin.inputValue('input[aria-label="Rule name"]')) !== was.name || (await admin.inputValue('select[aria-label="Condition"]')) !== was.condition) fail('the edit form does not hold the rule');
      await admin.fill('input[aria-label="Repeat minutes"]', '45');
      await admin.click('#view button:has-text("Save changes")');
      await admin.waitForSelector('#toast:has-text("Saved")', { timeout: 5000 }).catch(e => fail('the rule was not saved' + why(e)));
      const same = ({ repeat_minutes, updated_at, ...rest }) => JSON.stringify(rest);
      const now = (await api('GET', '/api/v1/alert-rules')).find(r => r.id === was.id);
      if (now.repeat_minutes !== 45 || same(now) !== same(was))
        fail(`editing a rule changed more than asked: ${JSON.stringify(was)} -> ${JSON.stringify(now)}`);
      await admin.click('#view button:has-text("New alert rule")');
      // A forecast rule asks how far ahead to look, and which kinds.
      await admin.selectOption('select[aria-label="Condition"]', 'forecast');
      if (!await admin.isVisible('input[aria-label="Days ahead"]') || !await admin.isVisible('input[aria-label="Check kinds"]')) fail('forecast rule lacks its fields');
      // A servicing rule: 0 days ahead (only what is overdue) by default.
      await admin.selectOption('select[aria-label="Condition"]', 'service_due');
      if ((await admin.inputValue('input[aria-label="Days ahead"]')) !== '0' || await admin.isVisible('input[aria-label="Check kinds"]')) fail('servicing rule fields');
      // A vulnerability rule offers critical, or high too.
      await admin.selectOption('select[aria-label="Condition"]', 'vulnerability');
      const sevs = await admin.$$eval('select[aria-label="Minimum severity"] option', o => o.map(x => x.textContent).join());
      if (!await admin.isVisible('select[aria-label="Minimum severity"]') || sevs !== 'critical,high') fail('vulnerability rule fields: ' + sevs);
      await admin.selectOption('select[aria-label="Condition"]', 'health');
      if ((await admin.$$eval('select[aria-label="Minimum severity"] option', o => o.map(x => x.textContent).join())) !== 'critical,warning') fail('health rule severities');
      for (const p of await a11y.check(admin, 'admin alert rule form')) fail('accessibility: ' + p);
      // A channel's secrets survive an edit that doesn't touch them.
      await visit(admin, 'admin', '#/monitoring/channels', 'Monitoring');
      const chWas = (await api('GET', '/api/v1/channels'))[0];
      await admin.click(`#view .tab:not(.hidden) tr:has-text("${chWas.name}") button:has-text("Edit")`).catch(e => fail('no Edit on the channel: ' + e.message));
      if ((await admin.inputValue('input[aria-label="URL"]')) !== chWas.webhook.url) fail('the edit form does not hold the channel');
      await admin.click('#view button:has-text("Save changes")');
      await admin.waitForSelector('#toast:has-text("Saved")', { timeout: 5000 }).catch(e => fail('the channel was not saved' + why(e)));
      await visit(admin, 'admin', '#/monitoring', 'Monitoring');
      admin.once('dialog', d => d.accept('looking into it'));
      await admin.click('#view button:has-text("Acknowledge")').catch(e => fail('no Acknowledge button: ' + e.message));
      await admin.waitForSelector('#view :text("acked by")', { timeout: 5000 }).catch(e => fail('acknowledgement not shown' + why(e)));
      await visit(admin, 'admin', '#/monitoring/channels', 'Monitoring');
      // The alert's notification can't reach hooks.example.invalid: it is
      // retried, shown under Notification delivery, and can be retried now.
      await admin.waitForSelector('#view tr:has-text("smoke"):has-text("retrying")', { timeout: 30000 })
        .catch(e => fail('failed notification not shown as retrying' + why(e)));
      await admin.click('#view tr:has-text("smoke") button:has-text("Retry now")').catch(e => fail('no Retry now button: ' + e.message));
      await admin.waitForSelector(':text("Sending again")', { timeout: 5000 }).catch(e => fail('retry not confirmed' + why(e)));
      await visit(admin, 'admin', '#/monitoring', 'Monitoring');
      // Incidents: a real site outage needs devices silent for minutes, so
      // this response is stubbed; the card is rendered (and checked for
      // accessibility) from it, and Acknowledge all goes to the real
      // server, which skips alerts it doesn't know.
      const started = new Date(Date.now() - 600e3).toISOString();
      await admin.route('**/api/v1/incidents', r => r.fulfill({ json: [{ key: 'rul_x/site=sg', title: 'Site down', condition: 'site_outage',
        rule_name: 'Site down', severity: 'critical', summary: '3 of 4 devices at site=sg are offline', root_alert_id: 'alr_root', alerts: 4, acked: 0,
        devices: 3, device_names: ['sg-1', 'sg-2', 'sg-3'], device_ids: ['dev_1', 'dev_2', 'dev_3'], customers: ['acme'], started_at: started, updated_at: started, alert_ids: ['alr_root', 'alr_a', 'alr_b', 'alr_c'] }] }));
      await admin.reload(); // the same address: goto would not fetch again
      await admin.waitForSelector('#incidents:has-text("3 of 4 devices at site=sg"):has-text("sg-1, sg-2, sg-3")', { timeout: 5000 })
        .catch(e => fail('incident not shown' + why(e)));
      for (const p of await a11y.check(admin, 'admin #/monitoring with an incident')) fail('accessibility: ' + p);
      admin.once('dialog', d => d.accept('ISP ticket'));
      await admin.click('#incidents button:has-text("Acknowledge all")').catch(e => fail('no Acknowledge all button: ' + e.message));
      await admin.waitForSelector(':text("Acknowledged 0; 4 skipped (alert not found)")', { timeout: 5000 })
        .catch(e => fail('bulk acknowledgement result not shown' + why(e)));
      await admin.unroute('**/api/v1/incidents');
    }
  }

  // An incident's own page, from its card: notes, one of them shared.
  await visit(admin, 'admin', '#/monitoring', 'Monitoring');
  await admin.click('#incidents .incident-title').catch(e => fail('no link to the incident: ' + e.message));
  await admin.waitForSelector('#view h2:has-text("What changed in the day before")').catch(e => fail('incident page' + why(e)));
  const incidentHash = await admin.evaluate(() => location.hash);
  if (!/^#\/incidents\/alr_/.test(incidentHash)) fail('incident address: ' + incidentHash);
  for (const [text, shared] of [['The log rotation is off <b>', false], ['We are clearing the disk', true]]) {
    await admin.fill('#view textarea[aria-label="Note"]', text);
    if (shared) await admin.check('#view label:has-text("Show it to the customer too") input');
    await admin.click('#view button:has-text("Add note")');
    await admin.waitForSelector(`#view .note-text:text-is("${text}")`, { timeout: 5000 }).catch(e => fail('note not shown' + why(e)));
  }
  if (await admin.isChecked('#view label:has-text("Show it to the customer too") input')) fail('sharing stays ticked for the next note');
  for (const p of await a11y.check(admin, 'admin incident page')) fail('accessibility: ' + p);
  if (process.env.ARMADA_SHOTS) await admin.screenshot({ path: process.env.ARMADA_SHOTS + '/incident.png', fullPage: true });
  await admin.reload();
  await admin.waitForSelector('#view .note-list li:has-text("the customer sees this")').catch(e => fail('incident page after a reload' + why(e)));
  await admin.goBack();
  await admin.waitForSelector('#incidents .incident-title').catch(e => fail('Back from an incident' + why(e)));

  // Quick search: Ctrl+K, type, Enter.
  await visit(admin, 'admin', '#/', 'Fleet overview');
  await admin.keyboard.press('Control+k');
  await admin.fill('.palette input', 'globex');
  await admin.waitForSelector('.palette-item.active:has-text("globex-kiosk")', { timeout: 5000 }).catch(e => fail('search found nothing' + why(e)));
  await admin.keyboard.press('Enter');
  await admin.waitForTimeout(700);
  if (!(await admin.textContent('#view h1')).includes('globex-kiosk')) fail('search result did not open the device');

  // Inventory: the admin records an asset tag on the device page.
  await visit(admin, 'admin', '#/devices/' + ids.acme, 'acme-kiosk');
  if (await admin.isVisible('input[aria-label="Asset tag"]')) fail('the inventory form is open before anyone asked for it');
  await unfold(admin, 'settings');
  for (const p of await a11y.check(admin, 'admin device page, settings open')) fail('accessibility: ' + p);
  await admin.fill('input[aria-label="Asset tag"]', 'ACME-00417');
  await admin.click('#view button:has-text("Save inventory")');
  await admin.waitForTimeout(800);
  const inv = (await api('GET', '/api/v1/devices/' + ids.acme)).device.inventory;
  if (!inv || inv.asset_tag !== 'ACME-00417') fail(`inventory not saved: ${JSON.stringify(inv)}`);

  // Remote support: a tunnel opened through the API (as armadactl does)
  // shows on the device page, and Close there closes it.
  const tun = await api('POST', `/api/v1/devices/${ids.acme}/tunnels`, { target: '127.0.0.1:22', reason: 'smoke ticket 42' });
  await visit(admin, 'admin', '#/devices', 'Devices'); // already on the device page: leave so it renders afresh
  await visit(admin, 'admin', '#/devices/' + ids.acme, 'acme-kiosk');
  await admin.waitForSelector('[data-section="tunnels"] td:has-text("smoke ticket 42")', { timeout: 5000 })
    .catch(e => fail('tunnels card does not list the tunnel' + why(e)));
  if (!(await admin.textContent('[data-section="tunnels"]')).includes('armadactl tunnel ' + ids.acme)) fail('tunnels card does not show the armadactl command');
  await admin.click('[data-section="tunnels"] button:has-text("Close")');
  await admin.waitForTimeout(800);
  const closedTun = await api('GET', '/api/v1/tunnels/' + tun.id);
  if (closedTun.status !== 'closed' || !closedTun.message.includes('closed by')) fail(`tunnel not closed from the dashboard: ${JSON.stringify(closedTun)}`);

  // Vulnerabilities: import OSV records from the page; the fleet list and
  // the device card show the match.
  await visit(admin, 'admin', '#/vulnerabilities', 'Vulnerabilities');
  if (!(await admin.textContent('#view')).includes('No vulnerability data is imported')) fail('vulnerabilities page does not say nothing is imported');
  const osv = [{ id: 'DEBIAN-CVE-2024-6387', modified: '2024-07-10T00:00:00Z', summary: 'regreSSHion', aliases: ['CVE-2024-6387'],
    severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
    affected: [{ package: { ecosystem: 'Debian:12', name: 'openssh' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1:9.2p1-2+deb12u3' }] }] }] }];
  await admin.setInputFiles('#view input[type=file]', { name: 'debian.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(osv)) });
  await admin.click('#view button:has-text("Import")');
  await admin.waitForSelector('#view td:has-text("DEBIAN-CVE-2024-6387")', { timeout: 5000 }).catch(e => fail('imported vulnerability not listed' + why(e)));
  const vulnPage = await admin.textContent('#view');
  for (const want of ['debian.json: 1 record', 'critical 9.8', '1:9.2p1-2+deb12u3', 'No records imported for Alpine:v3.19']) {
    if (!vulnPage.includes(want)) fail(`vulnerabilities page lacks "${want}"`);
  }
  for (const p of await a11y.check(admin, 'admin #/vulnerabilities after import')) fail('accessibility: ' + p);
  // Automatic updates: this server has them off (it mustn't download in a
  // test), so how they stand and the answer to the button are stubbed.
  await admin.route('**/api/v1/vulnerabilities?*', async route => {
    const res = await route.fetch();
    const body = await res.json();
    body.database.updates = { enabled: true, source: 'https://osv.example.com', every_hours: 24, feeds: [
      { name: 'Alpine', tried_at: new Date().toISOString(), error: 'https://osv.example.com/Alpine/modified_id.csv: the server answered 503 Service Unavailable' },
      { name: 'Debian', tried_at: new Date().toISOString(), ok_at: new Date(Date.now() - 7200e3).toISOString() }] };
    await route.fulfill({ response: res, json: body });
  });
  await visit(admin, 'admin', '#/devices', 'Devices');
  await visit(admin, 'admin', '#/vulnerabilities', 'Vulnerabilities');
  await admin.waitForSelector('#view tr:has-text("Alpine"):has-text("503")', { timeout: 5000 }).catch(e => fail('failing update not shown' + why(e)));
  const updPage = await admin.textContent('#view');
  for (const want of ['Updated automatically every day from https://osv.example.com', 'vulnerability data for Alpine failed', '2h ago']) {
    if (!updPage.includes(want)) fail(`vulnerabilities page with updates lacks "${want}"`);
  }
  for (const p of await a11y.check(admin, 'admin #/vulnerabilities with updates')) fail('accessibility: ' + p);
  if (process.env.ARMADA_SHOTS) await admin.screenshot({ path: process.env.ARMADA_SHOTS + '/vulnerability-updates.png', fullPage: true });
  let updatePosts = 0;
  await admin.route('**/api/v1/vulnerabilities/update', route => { updatePosts++; return route.fulfill({ status: 202, json: {} }); });
  await admin.click('#view button:has-text("Check for updates now")');
  await admin.waitForSelector(':text("Checking for new vulnerability data")', { timeout: 5000 }).catch(e => fail('update by hand not confirmed' + why(e)));
  if (updatePosts !== 1) fail(`${updatePosts} requests to update, want 1`);
  await admin.waitForTimeout(1700); // the page reloads its data
  await admin.unroute('**/api/v1/vulnerabilities/update');
  await admin.unroute('**/api/v1/vulnerabilities?*');
  await visit(admin, 'admin', '#/devices/' + ids.acme, 'acme-kiosk');
  await admin.waitForSelector('[data-section="vulns"] td:has-text("DEBIAN-CVE-2024-6387")', { timeout: 5000 })
    .catch(e => fail('device vulnerabilities card does not list the finding' + why(e)));
  // This device lets the server install the fix: the action names the
  // installed package, not the source package the record is about.
  await admin.selectOption('select[aria-label="Fixes to install"]', 'high');
  if (process.env.ARMADA_SHOTS) await (await admin.$('[data-section="vulns"]')).screenshot({ path: process.env.ARMADA_SHOTS + '/vulnerability-fix.png' });
  admin.once('dialog', d => d.accept());
  await admin.click('[data-section="vulns"] button:has-text("Install fixes")');
  await admin.waitForSelector('#view tr:has-text("os-update"):has-text("openssh-server")', { timeout: 5000 }).catch(e => fail('security update not queued' + why(e)));

  // Asset label: the device page's Print label opens a QR label with its
  // asset tag and serial.
  await admin.click('#view a:has-text("Print label")');
  await admin.waitForSelector('.asset-label svg path', { timeout: 5000 }).catch(e => fail('asset label did not render' + why(e)));
  const labelText = await admin.textContent('.asset-label');
  if (!labelText.includes('ACME-00417') || !labelText.includes('SN-ACME')) fail(`asset label text: ${labelText}`);
  await visit(admin, 'admin', '#/devices/' + ids.acme, 'acme-kiosk');

  // Device timeline: enrollment shows as lifecycle, and the kind
  // filter narrows the feed.
  await admin.waitForSelector('.timeline .tl-item', { timeout: 5000 }).catch(e => fail('device timeline is empty' + why(e)));
  const tlText = await admin.textContent('.timeline');
  if (!tlText.includes('acme-kiosk enrolled')) fail('timeline does not show the enrollment');
  await admin.selectOption('.timeline select', 'lifecycle');
  await admin.waitForTimeout(600);
  const tlKinds = await admin.$$eval('.timeline .tl-item .type', els => els.map(e => e.textContent.split(' · ')[0]));
  if (!tlKinds.length || tlKinds.some(k => k !== 'Lifecycle')) fail(`timeline filter: ${tlKinds.join(', ')}`);

  // Activity: filtering by type from the address shows only those entries,
  // with device names, and the search box narrows them further.
  await visit(admin, 'admin', '#/activity?type=device.enrolled', 'Activity');
  await admin.waitForTimeout(500);
  const kinds = await admin.$$eval('.feed .type', els => els.map(e => e.textContent));
  if (!kinds.length || kinds.some(k => !k.startsWith('device.enrolled'))) fail(`activity type filter: ${kinds.join(' | ')}`);
  if (!kinds.some(k => k.includes('acme-kiosk'))) fail('activity entries do not name their device');
  await admin.fill('input[aria-label="Search activity"]', 'globex');
  await admin.waitForTimeout(800);
  const narrowed = await admin.$$eval('.feed li', els => els.length);
  if (narrowed < 1 || narrowed >= kinds.length) fail(`activity search: ${narrowed} of ${kinds.length}`);
  if (!admin.url().includes('q=globex')) fail('activity filters are not kept in the address');

  // The tamper check line shows the newest signed checkpoint.
  await api('POST', '/api/v1/events/checkpoints');
  await api('POST', '/api/v1/events/integrity');
  await visit(admin, 'admin', '#/activity', 'Activity');
  await admin.waitForSelector('.integrity .badge.ok');
  const integrity = await admin.textContent('.integrity');
  if (!/Signed checkpoint \d+/.test(integrity)) fail(`tamper check line: ${integrity}`);

  // Import: preview, then apply, a CSV that renames an enrolled device by
  // serial and pre-registers a new serial.
  await visit(admin, 'admin', '#/enroll', 'Enrollment');
  const serial = (await api('GET', '/api/v1/devices/' + ids.globex)).device.info.serial;
  if (serial) {
    await admin.fill('textarea[aria-label="CSV"]', `serial,location,labels\n${serial},Lobby,floor=1\nSMOKE-NEW-1,Warehouse,site=sg\n`);
    await admin.click('#view button:has-text("Preview")');
    await admin.waitForSelector('#view .callout:has-text("Preview")', { timeout: 5000 }).catch(e => fail('import preview did not show' + why(e)));
    await admin.click('#view button:has-text("Apply")');
    await admin.waitForSelector('#view .callout:has-text("Imported")', { timeout: 5000 }).catch(e => fail('import did not apply' + why(e)));
    const g = (await api('GET', '/api/v1/devices/' + ids.globex)).device;
    if (!g.inventory || g.inventory.location !== 'Lobby' || g.labels.floor !== '1') fail(`import did not update the device: ${JSON.stringify(g.inventory)}`);
    await admin.waitForSelector('#view td:has-text("SMOKE-NEW-1")', { timeout: 5000 }).catch(e => fail('pre-registered serial not listed' + why(e)));
  } else {
    fail('smoke devices report no serial number');
  }

  // Quick search (Ctrl+K) finds a device and opens it.
  await admin.goto(base + '/#/');
  await admin.waitForTimeout(500);
  await admin.keyboard.press('Control+k');
  await admin.fill('.palette input', 'acme-kiosk');
  await admin.waitForTimeout(700);
  const hits = await admin.$$eval('.palette-item', r => r.map(x => x.textContent)).catch(() => []);
  if (!hits.some(x => x.includes('acme-kiosk'))) fail(`quick search found ${JSON.stringify(hits)}`);
  await admin.keyboard.press('Enter');
  await admin.waitForTimeout(700);
  if (!(await admin.evaluate(() => location.hash)).startsWith('#/devices/')) fail('quick search did not open the device');

  // Client account: only its customer's devices, no fleet pages.
  const client = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  client.setDefaultTimeout(10000);
  watch(client, 'client');
  await client.goto(base + '/');
  await client.fill('#login-email', 'it@acme.example');
  await client.fill('#login-password', 'smoke-test-password');
  await client.click('#login-form button[type=submit]');
  await client.waitForSelector('#app:not(.hidden)', { timeout: 10000 });
  const clientSignedIn = Date.now();
  // The session is an HttpOnly cookie: no session token where page script
  // can read it, and a change without the CSRF token is refused.
  const stored = await client.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  if (stored.includes('st_')) fail('a session token is in browser storage');
  const sess = (await client.context().cookies()).find(c => c.name === 'armada_session');
  if (!sess || !sess.httpOnly || sess.sameSite !== 'Strict') fail(`session cookie: ${JSON.stringify(sess)}`);
  if (await client.evaluate(() => document.cookie.includes('armada_session'))) fail('page script can read the session cookie');
  const forged = await client.evaluate(() => fetch('/api/v1/me/tokens', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"name":"forged"}' }).then(r => r.status));
  if (forged !== 403) fail(`a change without the CSRF token got ${forged}`);
  await client.reload();
  await client.waitForSelector('#app:not(.hidden)', { timeout: 10000 }).catch(e => fail('reloading the page signed the client out' + why(e)));
  await visit(client, 'client', '#/account', 'account');
  await client.waitForSelector('#view td:has-text("this browser")', { timeout: 5000 }).catch(e => fail('the account page does not list this session' + why(e)));
  // Step-up: the smoke server wants a confirmation within 3 seconds for
  // sensitive operations, so by now creating an API token asks for the
  // password, then goes ahead.
  await client.waitForTimeout(Math.max(0, 3500 - (Date.now() - clientSignedIn)));
  await client.fill('input[aria-label="Token name"]', 'smoke-script');
  await client.click('#view form:has(input[aria-label="Token name"]) button[type=submit]');
  await client.waitForSelector('dialog.stepup[open]', { timeout: 5000 }).catch(e => fail('no step-up dialog for a stale session' + why(e)));
  for (const p of await a11y.check(client, 'client step-up dialog')) fail('accessibility: ' + p);
  await client.fill('dialog.stepup input[type=password]', 'smoke-test-password');
  await client.click('dialog.stepup button:has-text("Confirm")');
  await client.waitForSelector('#view .callout:has-text("ut_")', { timeout: 5000 }).catch(e => fail('the token was not created after confirming' + why(e)));
  if (await client.$('dialog.stepup')) fail('the step-up dialog stayed open');
  const nav = await client.$$eval('#nav a', as => as.filter(a => getComputedStyle(a).display !== 'none').map(a => a.textContent.trim()));
  for (const hidden of ['Deployments', 'Releases', 'Config', 'Users']) if (nav.includes(hidden)) fail(`client sees ${hidden} in the navigation`);
  await visit(client, 'client', '#/devices', 'Devices');
  const devs = await client.$$eval('#view table tbody tr', r => r.map(x => x.textContent));
  if (devs.length !== 1 || !devs[0].includes('acme-kiosk')) fail(`client sees devices: ${JSON.stringify(devs)}`);
  // Client puts its own device into maintenance from the device page.
  await visit(client, 'client', '#/devices/' + ids.acme, 'acme-kiosk');
  await client.click('#view button:has-text("Start maintenance")');
  await client.waitForSelector('#view button:has-text("End maintenance")', { timeout: 5000 }).catch(e => fail('client could not start maintenance' + why(e)));
  // ...and records other work, and its purchase, there.
  await client.click('#view button:has-text("Record other work")');
  await client.fill('input[aria-label="What was done"]', 'Replaced the power supply');
  await client.click('#view [data-section="service-form"] button[type=submit]');
  const svc = '#view [data-section="device-servicing"]';
  await client.waitForSelector(`${svc} li:has-text("Replaced the power supply")`, { timeout: 5000 }).catch(e => fail('client could not record work' + why(e)));
  if (await client.isVisible(`${svc} button:has-text("Postpone")`)) fail('client can postpone the vendor\'s servicing');
  if (!(await client.textContent(svc)).includes('Clean the fans')) fail('client does not see the vendor\'s servicing of its device');
  if (process.env.ARMADA_SHOTS) await client.locator(svc).screenshot({ path: process.env.ARMADA_SHOTS + '/device-servicing.png' });
  const until = new Date(Date.now() + 20 * 24 * 3600e3).toISOString().slice(0, 10);
  await unfold(client, 'settings');
  await client.fill('input[aria-label="Warranty until"]', until);
  await client.click('button:has-text("Save inventory")');
  await client.waitForSelector('#view dt:has-text("Warranty until")', { timeout: 5000 }).catch(e => fail('the warranty date was not saved' + why(e)));
  await visit(client, 'client', '#/servicing', 'Servicing');
  const clientSvc = await client.textContent('#view');
  if (!clientSvc.includes('1 device under a service plan') || clientSvc.includes('globex') || clientSvc.includes('Check the seals') || !clientSvc.includes('ends in 20 days')) fail('client servicing page: ' + clientSvc.slice(0, 600));
  await visit(client, 'client', '#/certificates', 'Certificates');
  const clientCerts = await client.$$eval('#view table tbody tr', r => r.map(x => x.textContent)).catch(() => []);
  if (clientCerts.length !== 1 || !clientCerts[0].includes('acme-kiosk')) fail(`client certificates: ${JSON.stringify(clientCerts)}`);
  await visit(client, 'client', '#/vulnerabilities', 'Vulnerabilities');
  const clientVulns = await client.textContent('#view');
  if (!clientVulns.includes('DEBIAN-CVE-2024-6387') || clientVulns.includes('Alpine:v3.19') || !clientVulns.includes('1 device reporting')) fail('client vulnerabilities page is not limited to the client: ' + clientVulns.slice(0, 600));
  if (await client.$('#view input[type=file]:visible')) fail('client sees the vulnerability import form');
  await visit(client, 'client', '#/reports', 'Reports');
  await client.waitForTimeout(500);
  const clientReport = await client.textContent('#view');
  if (!clientReport.includes('customer=acme') || clientReport.includes('globex')) fail('client report is not limited to the client');
  await visit(client, 'client', '#/monitoring', 'Monitoring');
  if ((await client.textContent('#view')).includes('Smoke maintenance')) fail('client sees vendor maintenance');
  // The same incident, as the customer sees it.
  await visit(client, 'client', incidentHash, '');
  await client.waitForSelector('#view .note-text').catch(e => fail('client incident page' + why(e)));
  const clientIncident = await client.textContent('#view');
  if (!clientIncident.includes('We are clearing the disk') || clientIncident.includes('log rotation') || clientIncident.includes('Show it to the customer') && await client.isVisible('#view label:has-text("Show it to the customer too")')) fail('client incident notes: ' + clientIncident.slice(0, 600));
  if (await client.isVisible('#scopebar label:has-text("Customer")')) fail('an account with one customer is offered a choice of customers');
  if (await client.$('#view a[href^="#/deployments/"]')) fail('client is offered a rollout it can\'t open');
  await visit(client, 'client', '#/deployments');
  const refused = await client.textContent('#view');
  if (!refused.includes('Not for your account') || /myapp|New deployment/.test(refused)) fail(`client reached a fleet page: ${refused.slice(0, 300)}`);
  await visit(client, 'client', '#/');
  // The client's overview lists only its own problems.
  await client.waitForSelector('#view [data-section="actions"] li', { timeout: 5000 }).catch(e => fail('client overview: no action list' + why(e)));
  const clientActions = await client.textContent('#view [data-section="actions"]').catch(() => '');
  if (clientActions.includes('globex') || clientActions.includes('approval') || clientActions.includes('freeze')) fail(`client action list shows other customers or fleet matters: ${clientActions.slice(0, 300)}`);

  // RMA: the admin swaps acme's kiosk for the spare from the device page.
  await api('PATCH', '/api/v1/devices/' + ids.acme, { inventory: { location: 'Front desk', asset_tag: 'A-1' } });
  await visit(admin, 'admin', '#/devices/' + ids.acme, 'acme-kiosk');
  await unfold(admin, 'lifecycle');
  await admin.click('#view button:has-text("Replace…")');
  const replSel = '#view select[aria-label="Replacement device"]';
  await admin.waitForSelector(`${replSel} option[value="${ids.stock}"]`, { state: 'attached', timeout: 5000 });
  await admin.selectOption(replSel, ids.stock);
  await Promise.all([
    admin.waitForURL(u => new URL(u).hash === '#/devices/' + ids.stock, { timeout: 5000 }),
    admin.click('#view form button.primary:has-text("Replace")'),
  ]).catch(e => fail('replace did not open the replacement' + why(e)));
  await admin.waitForTimeout(700);
  if (!(await admin.textContent('#view h1')).includes('acme-kiosk')) fail('replacement did not take over the name');
  // The replacement offers to restore what the old kiosk had: the plan,
  // then the restore of the parts ticked.
  await admin.click('#view [data-section="snapshots"] button:has-text("Review restore…")')
    .catch(e => fail('replacement offers no restore' + why(e)));
  await admin.waitForSelector('#view [data-section="restore-plan"] li', { timeout: 5000 }).catch(e => fail('restore plan not shown' + why(e)));
  const planText = await admin.textContent('#view [data-section="restore-plan"]');
  for (const want of ['Restore plan', 'location', 'Front desk', 'will copy', 'asset tag', 'myapp', 'same']) {
    if (!planText.includes(want)) fail(`restore plan lacks "${want}": ${planText.slice(0, 500)}`);
  }
  for (const p of await a11y.check(admin, 'admin restore plan')) fail('accessibility: ' + p);
  if (process.env.ARMADA_SHOTS) await admin.locator('#view [data-section="snapshots"]').screenshot({ path: process.env.ARMADA_SHOTS + '/restore-plan.png' });
  await admin.click('#view [data-section="restore-plan"] button.primary:has-text("Restore")');
  await admin.waitForSelector('#view [data-section="restore-plan"] h3:has-text("Restore started")', { timeout: 5000 })
    .catch(e => fail('restore did not run' + why(e)));
  const restored = await api('GET', '/api/v1/devices/' + ids.stock);
  if (!restored.device.inventory || restored.device.inventory.location !== 'Front desk' || restored.device.inventory.asset_tag) {
    fail('restore did not copy the location (and only the location): ' + JSON.stringify(restored.device.inventory));
  }
  await visit(client, 'client', '#/devices', 'Devices');
  const after = await client.$$eval('#view table tbody tr', r => r.map(x => x.textContent + ' ' + x.querySelector('a').getAttribute('href')));
  if (after.length !== 1 || !after[0].includes(ids.stock)) fail(`client devices after the swap: ${JSON.stringify(after)}`);

  // Bulk: the admin selects every device, adds a label, then restarts the agents.
  await visit(admin, 'admin', '#/devices', 'Devices');
  admin.on('dialog', d => d.accept());
  await admin.click('input[aria-label="Select all shown"]');
  await admin.selectOption('select[aria-label="Bulk operation"]', 'set_labels');
  await admin.fill('input[aria-label="Bulk operation value"]', 'floor=2');
  await admin.click('.bulk-bar button:has-text("Apply")');
  await admin.waitForTimeout(1500);
  const fleet = await api('GET', '/api/v1/devices');
  const labelled = fleet.filter(d => d.labels.floor === '2').length;
  if (labelled !== fleet.length) fail(`bulk label reached ${labelled} of ${fleet.length} devices`);
  await admin.click('input[aria-label="Select all shown"]');
  await admin.selectOption('select[aria-label="Bulk operation"]', 'restart-agent');
  // Wait on the URL, not a script polled in the page: the confirm dialog
  // blocks the page while it is open, and a poll caught by it can fail.
  await Promise.all([
    admin.waitForURL(u => new URL(u).hash.startsWith('#/bulk/'), { timeout: 5000 }),
    admin.click('.bulk-bar button:has-text("Apply")'),
  ]).catch(e => fail('bulk run did not open its progress page' + why(e)));
  await admin.waitForTimeout(800);
  if (!(await admin.textContent('#view h1')).includes('restart-agent')) fail('bulk progress page heading');
  const rows = (await admin.$$('#view table tbody tr')).length;
  if (rows !== fleet.length) fail(`bulk progress page lists ${rows} devices, expected ${fleet.length}`);

  // Device groups: save acme's devices as a group, then filter the device list by it.
  await visit(admin, 'admin', '#/groups', 'Device groups');
  await admin.click('#view button:has-text("New group")');
  await admin.fill('#view input[aria-label="Name"]', 'Smoke acme kiosks');
  await admin.fill('#view input[aria-label="Labels"]', 'customer=acme');
  for (const p of await a11y.check(admin, 'admin #/groups form')) fail('accessibility: ' + p);
  await admin.click('#view form button:has-text("Save")');
  await admin.waitForSelector('#view tr:has-text("Smoke acme kiosks") a[href^="#/devices?group="]', { timeout: 5000 }).catch(e => fail('group not listed' + why(e)));
  const acmeCount = (await api('GET', '/api/v1/devices?label=customer=acme')).length;
  const groupLink = await admin.textContent('#view tr:has-text("Smoke acme kiosks") a[href^="#/devices?group="]');
  if (!groupLink.startsWith(acmeCount + ' device')) fail(`group lists "${groupLink}", expected ${acmeCount} devices`);
  await admin.click('#view tr:has-text("Smoke acme kiosks") a[href^="#/devices?group="]');
  await admin.waitForTimeout(800);
  const grouped = await admin.$eval('#view table', t => t.querySelectorAll('tbody tr.clickable').length); // the device list, not recent bulk operations
  if (grouped !== acmeCount) fail(`devices filtered by group: ${grouped} rows, expected ${acmeCount}`);
  for (const p of await a11y.check(admin, 'admin #/devices?group=')) fail('accessibility: ' + p);

  // Configuration drift: globex's edited file is listed on the Config page.
  await visit(admin, 'admin', '#/config', 'Configuration');
  const driftRows = await admin.$$eval('section[aria-labelledby="drift-h"] tbody tr', rows => rows.map(r => r.textContent));
  if (driftRows.length !== 1 || !driftRows[0].includes('globex-kiosk') || !driftRows[0].includes('changed on device') || !driftRows[0].includes('left as is')) {
    fail(`drift table: ${driftRows.join(' | ')}`);
  }
  const driftSummary = await admin.textContent('section[aria-labelledby="drift-h"] p');
  if (!driftSummary.includes('0 of 1 device')) fail(`drift summary: ${driftSummary}`);
  // Its history: the version it was created as, with its content shown.
  await admin.click('#view tr:has-text("Kiosk settings") button:has-text("History")');
  await admin.waitForSelector('section[aria-labelledby="history-h"] pre.diff', { timeout: 5000 }).catch(e => fail('profile history not shown' + why(e)));
  const hist = await admin.textContent('section[aria-labelledby="history-h"]');
  if (!hist.includes('created') || !hist.includes('+url = https://shop.example')) fail(`profile history: ${hist.slice(0, 300)}`);
  for (const p of await a11y.check(admin, 'admin #/config history')) fail('accessibility: ' + p);
  // Changing a profile: nothing is saved before its review says who changes and how.
  await admin.click('#view tr:has-text("Kiosk settings") button:has-text("Edit")');
  const wasContent = await admin.inputValue('#view textarea[aria-label="Content"]');
  await admin.fill('#view textarea[aria-label="Content"]', wasContent + 'volume = 5\n');
  await admin.click('#view button:text-is("Review")');
  await admin.waitForSelector('#config-review-h', { timeout: 5000 }).catch(e => fail('no configuration review' + why(e)));
  const cfgReview = await admin.textContent('section[aria-labelledby="config-review-h"]');
  if (!cfgReview.includes('+volume = 5') || !/Save and change \d+ device/.test(cfgReview)) fail(`configuration review: ${cfgReview.slice(0, 400)}`);
  for (const p of await a11y.check(admin, 'admin #/config review')) fail('accessibility: ' + p);
  const kioskProfile = async () => (await api('GET', '/api/v1/config-profiles')).find(p => p.name === 'Kiosk settings');
  if ((await kioskProfile()).files[0].content !== wasContent) fail('a profile was saved before its review');
  await admin.fill('#view textarea[aria-label="Content"]', wasContent + 'volume = 6\n');
  if (await admin.isVisible('#view button:has-text("Save and change")')) fail('a changed profile can be saved without a new review');
  await admin.click('#view button:text-is("Review")');
  await admin.click('#view button:has-text("Save and change")', { timeout: 5000 }).catch(e => fail('no save after the review' + why(e)));
  await admin.waitForFunction(() => !document.querySelector('#config-review-h')?.offsetParent, null, { timeout: 5000 }).catch(e => fail('the profile did not save' + why(e)));
  if (!(await kioskProfile()).files[0].content.includes('volume = 6')) fail('the reviewed profile was not saved');
  // A change that was stopped at its trial says why, and offers both ways out.
  await admin.route('**/api/v1/config-profiles', async route => {
    const res = await route.fetch();
    const ps = await res.json();
    ps.find(p => p.name === 'Kiosk settings').trial = { state: 'held', reason: "globex-kiosk couldn't apply it (reload: exit status 1)", device_ids: [ids.globex], minutes: 15, previous: { name: 'Kiosk settings' } };
    await route.fulfill({ response: res, json: ps });
  });
  await admin.reload();
  await admin.waitForSelector('#view .trial-state', { timeout: 5000 }).catch(e => fail('no configuration trial shown' + why(e)));
  const trialText = await admin.textContent('#view .trial-state').catch(() => '');
  for (const want of ['stopped', 'reload: exit status 1', 'Tried on globex-kiosk', 'Go back', 'Give it to everyone now']) if (!trialText.includes(want)) fail(`configuration trial lacks "${want}": ${trialText}`);
  for (const p of await a11y.check(admin, 'admin #/config trial')) fail('accessibility: ' + p);
  await admin.unroute('**/api/v1/config-profiles');

  // Support bundle: one zip for the device (acme's has no live connection, so no logs are asked for).
  await visit(admin, 'admin', '#/devices/' + ids.acme, 'acme-kiosk');
  const [bundle] = await Promise.all([
    admin.waitForEvent('download', { timeout: 8000 }).catch(() => null),
    admin.click('#view button:has-text("Support bundle")'),
  ]);
  if (!bundle) fail('support bundle did not download');
  else if (!/^armada-acme-kiosk-.*\.zip$/.test(bundle.suggestedFilename())) fail(`support bundle name: ${bundle.suggestedFilename()}`);

  // Scheduled actions: create a nightly reboot for acme, then run it now.
  await visit(admin, 'admin', '#/schedules', 'Scheduled actions');
  // Security updates every week: the severity goes along, and comes back
  // when it is edited.
  await admin.click('button:has-text("New scheduled action")');
  await admin.fill('#view input[aria-label="Name"]', 'Patch night');
  await admin.selectOption('select[aria-label="Action"]', 'os-update');
  await admin.selectOption('select[aria-label="Vulnerabilities to fix"]', 'high');
  await admin.fill('input[aria-label="Device labels"]', 'customer=acme');
  await admin.click('#view form button:has-text("Save")');
  await admin.waitForSelector('#view tr:has-text("Patch night"):has-text("severity=high")', { timeout: 5000 }).catch(e => fail('scheduled security updates not listed' + why(e)));
  await admin.click('#view tr:has-text("Patch night") button:has-text("Edit")');
  if (await admin.inputValue('select[aria-label="Vulnerabilities to fix"]') !== 'high') fail('editing scheduled security updates loses the severity');
  await admin.click('#view form button:has-text("Cancel")');
  await admin.click('#view button:has-text("New scheduled action")');
  await admin.fill('input[aria-label="Name"]', 'Smoke nightly reboot');
  await admin.fill('input[aria-label="Device labels"]', 'customer=acme');
  await admin.fill('input[aria-label="Time zone"]', 'Asia/Singapore');
  await admin.waitForFunction(() => /1 device if it ran now/.test(document.querySelector('#view form .reach')?.textContent), null, { timeout: 5000 }).catch(e => fail('a scheduled action does not say which devices match' + why(e)));
  await admin.click('#view form button:has-text("Save")');
  await admin.waitForSelector('#view td:has-text("Smoke nightly reboot")', { timeout: 5000 }).catch(e => fail('scheduled action not listed' + why(e)));
  await admin.click('#view tr:has-text("Smoke nightly reboot") button:has-text("Run now")');
  await admin.waitForSelector('#view tr:has-text("Smoke nightly reboot") a[href^="#/bulk/"]', { timeout: 5000 }).catch(e => fail('run now did not record a run' + why(e)));
  const sched = (await api('GET', '/api/v1/scheduled-actions')).find(x => x.name === 'Smoke nightly reboot');
  if (!sched || !sched.next_run_at || !sched.last_run || sched.last_run.applied < 1) fail(`scheduled action: ${JSON.stringify(sched)}`);

  // Event webhooks: add one; its signing secret is shown once.
  await visit(admin, 'admin', '#/webhooks', 'Event webhooks');
  await admin.fill('input[aria-label="Webhook name"]', 'Smoke SIEM');
  await admin.fill('input[aria-label="Webhook URL"]', 'https://hooks.example.invalid/armada');
  await admin.fill('input[aria-label="Event types"]', 'device.* alert.*');
  await admin.click('#view button:has-text("Add webhook")');
  await admin.waitForSelector('#view .secret', { timeout: 5000 }).catch(e => fail('webhook secret not shown' + why(e)));
  if (!(await admin.textContent('#view .secret')).startsWith('whsec_')) fail('webhook secret format');
  await admin.waitForSelector('#view td:has-text("Smoke SIEM")', { timeout: 5000 }).catch(e => fail('webhook not listed' + why(e)));
  // Edited in place: the rest of it, and its secret, stay as they are.
  await admin.click('#view tr:has-text("Smoke SIEM") button:has-text("Edit")');
  await admin.fill('input[aria-label="Event types"]', 'device.*');
  await admin.click('#view button:has-text("Save changes")');
  await admin.waitForSelector('#view tr:has-text("Smoke SIEM") .mono:text-is("device.*")', { timeout: 5000 }).catch(e => fail('editing a webhook' + why(e)));
  // A device event is queued for it (the .invalid host never answers);
  // its deliveries show the retry state.
  await api('POST', `/api/v1/devices/${ids.acme}/rotate-key`);
  await admin.click('#view tr:has-text("Smoke SIEM") button:has-text("Deliveries")');
  await admin.waitForSelector('#view h2:has-text("Deliveries to Smoke SIEM")', { timeout: 5000 }).catch(e => fail('webhook deliveries not shown' + why(e)));
  await admin.waitForSelector('#view td:has-text("device.key_rotation_requested")', { timeout: 5000 }).catch(e => fail('queued webhook delivery not listed' + why(e)));

  // What isn't there says so; a server that goes away leaves a page that says
  // how old it is, and catches up by itself.
  for (const [hash, want] of [['#/deployments/dep_nope', 'Deployment not found'], ['#/devices/dev_nope', 'Device not found'], ['#/nosuchpage', 'No such page']]) {
    await admin.goto(base + '/' + hash);
    await admin.waitForSelector(`#view .empty:has-text("${want}") a`, { timeout: 5000 }).catch(e => fail(`${hash}: does not say "${want}"` + why(e)));
  }
  for (const p of await a11y.check(admin, 'admin no such page')) fail('accessibility: ' + p);
  await admin.goto(base + '/#/devices');
  await admin.waitForSelector('#view td:has-text("acme-kiosk")', { timeout: 5000 }).catch(e => fail('device list' + why(e)));
  if (!await admin.isHidden('#page-state')) fail('a page that is up to date says it is not');
  serverDown = true;
  await admin.route('**/api/v1/**', r => r.abort());
  await admin.evaluate(() => refreshPage());
  await admin.waitForSelector('#page-state:has-text("Not up to date"):has-text("The server can\'t be reached")', { timeout: 5000 }).catch(e => fail('an unreachable server goes unnoticed' + why(e)));
  if (!await admin.isVisible('#view td:has-text("acme-kiosk")')) fail('the devices disappear while the server is unreachable');
  for (const p of await a11y.check(admin, 'admin server unreachable')) fail('accessibility: ' + p);
  await admin.goto(base + '/#/releases');
  await admin.waitForSelector('#page-state:has-text("This page didn\'t load")', { timeout: 5000 }).catch(e => fail('a page that did not load does not say so' + why(e)));
  await admin.unroute('**/api/v1/**');
  serverDown = false;
  await admin.click('#page-state button:has-text("Try again")');
  await admin.waitForSelector('#view .card.flush table, #view .card.flush .empty', { timeout: 5000 }).catch(e => fail('Try again did not load the page' + why(e)));
  if (!await admin.isHidden('#page-state')) fail('the page still says it did not load');

  // API reference: generated from the server's routes, filterable.
  await visit(admin, 'admin', '#/api', 'API reference');
  const endpoints = await admin.$$eval('#view tbody tr', rows => rows.length);
  if (endpoints < 80) fail(`API reference lists ${endpoints} endpoints`);
  await admin.fill('input[aria-label="Filter endpoints"]', 'timeline');
  const filtered = await admin.$$eval('#view tbody tr', rows => rows.map(r => r.textContent));
  if (filtered.length !== 1 || !filtered[0].includes('/api/v1/devices/{id}/timeline')) fail(`API filter: ${filtered.join(' | ')}`);

  // Customer/project picker: choosing acme narrows every page, and stays
  // in the address; the overview shows what needs attention.
  await visit(admin, 'admin', '#/', 'Fleet overview');
  await admin.waitForSelector('#scopebar select[aria-label="Customer"]', { timeout: 5000 }).catch(e => fail('customer picker missing' + why(e)));
  await admin.selectOption('#scopebar select[aria-label="Customer"]', 'acme');
  await admin.waitForSelector('#view h1:has-text("acme")', { timeout: 5000 }).catch(e => fail('overview did not switch to acme' + why(e)));
  if (!admin.url().includes('customer=acme')) fail('picker choice is not in the address');
  await admin.waitForSelector('.insight[data-insight="connectivity"]', { timeout: 5000 }).catch(e => fail('needs-attention section missing' + why(e)));
  await admin.waitForSelector('.insight[data-insight="forecasts"]:has-text("Nothing heading for a limit")', { timeout: 5000 })
    .catch(e => fail('forecasts card missing' + why(e)));
  // Forecasts need days of history, so this response is stubbed; the card
  // is rendered (and checked for accessibility) from it.
  await admin.route('**/api/v1/forecasts', r => r.fulfill({ json: { checked_at: new Date().toISOString(), forecasts: [
    { device_id: ids.globex, device_name: 'acme-nvr', check: 'disk-space /var', kind: 'disk_space', unit: '%', what: 'disk full', current: 88.5,
      limit: 100, rate_per_day: 2.1, days: 5.4, at: new Date(Date.now() + 5.4 * 864e5).toISOString(), basis_days: 13.8, severity: 'critical', summary: '' },
    { device_id: ids.globex, device_name: 'acme-nvr', check: 'storage /dev/nvme0n1', kind: 'storage', unit: '% life used', what: 'storage worn out',
      current: 91, limit: 100, rate_per_day: 0.06, days: 150, at: new Date(Date.now() + 150 * 864e5).toISOString(), basis_days: 88, severity: 'warning', summary: '' }] } }));
  await admin.reload();
  await admin.waitForSelector('.insight[data-insight="forecasts"]:has-text("disk full in 5 days"):has-text("2 forecasts")', { timeout: 5000 })
    .catch(e => fail('forecast not shown' + why(e)));
  const fcText = await admin.textContent('.insight[data-insight="forecasts"]');
  // Each line names its device (the second line too).
  if ((await admin.locator('.insight[data-insight="forecasts"] li a:has-text("acme-nvr")').count()) !== 2) fail('a forecast line lacks its device');
  for (const want of ['88.5% now, rising 2.1% a day', 'based on 14 days', 'storage worn out in 150 days']) {
    if (!fcText.includes(want)) fail(`forecast card lacks "${want}": ${fcText.slice(0, 300)}`);
  }
  for (const p of await a11y.check(admin, 'admin overview with forecasts')) fail('accessibility: ' + p);
  if (process.env.ARMADA_SHOTS) await admin.locator('.insight[data-insight="forecasts"]').screenshot({ path: process.env.ARMADA_SHOTS + '/forecasts.png' });
  await admin.unroute('**/api/v1/forecasts');
  // A newer myapp: acme's devices are behind; Update these fills in a rollout to them.
  const form = new FormData();
  form.append('package', 'myapp');
  form.append('version', '1.1.0');
  form.append('file', new Blob(['smoke myapp 1.1.0']), 'myapp.bin');
  const up = await fetch(base + '/api/v1/releases', { method: 'POST', headers: { Authorization: 'Bearer ' + adminToken }, body: form });
  if (up.status !== 201) fail(`release upload: ${up.status}`);
  await admin.reload();
  await admin.waitForSelector('.insight[data-insight="software"] a:has-text("Update these")', { timeout: 8000 }).catch(e => fail('no Update these button' + why(e)));
  await Promise.all([
    admin.waitForURL(u => new URL(u).hash.startsWith('#/deployments?'), { timeout: 5000 }),
    admin.click('.insight[data-insight="software"] a:has-text("Update these")'),
  ]).catch(e => fail('Update these did not open the rollout form' + why(e)));
  await admin.waitForSelector('#view .chips .chip:has-text("acme")', { timeout: 5000 }).catch(e => fail('Update these: devices not filled in' + why(e)));
  await admin.click('#view button:text-is("Review")');
  await admin.click('#view button:has-text("Start rollout to")', { timeout: 5000 }).catch(e => fail('Update these: no start' + why(e)));
  await admin.waitForFunction(() => /^#\/deployments\/dep_/.test(location.hash), null, { timeout: 5000 }).catch(e => fail('Update these did not start a rollout' + why(e)));
  const catchUp = (await api('GET', '/api/v1/deployments')).find(d => d.name.startsWith('Catch up myapp 1.1.0'));
  if (!catchUp || !catchUp.selector.device_ids || catchUp.selector.device_ids.length < 1) fail(`catch-up rollout: ${JSON.stringify(catchUp)}`);
  // Its page shows the evidence each stage needs before it can advance.
  await admin.waitForSelector('#view ul.gates li', { timeout: 5000 }).catch(e => fail('no rollout gates on the deployment page' + why(e)));
  const gates = await admin.$$eval('#view ul.gates li', lis => lis.map(li => li.textContent));
  if (!gates.some(g => g.includes('Verified successes'))) fail(`rollout gates: ${gates.join(' | ')}`);
  for (const p of await a11y.check(admin, 'admin deployment page')) fail('accessibility: ' + p);
  // Rollout preview: globex is in maintenance, so it would get 1.1.0 later; nothing is created.
  const before = (await api('GET', '/api/v1/deployments')).length;
  await admin.goto(base + '/#/deployments');
  await admin.waitForTimeout(600);
  await admin.click('#view button:has-text("New deployment")');
  await admin.waitForSelector('#view select[aria-label="Release"] option', { state: 'attached', timeout: 5000 });
  const relOption = await admin.$eval('#view select[aria-label="Release"]', sel => [...sel.options].find(o => o.textContent.startsWith('myapp 1.1.0')).value);
  await admin.selectOption('#view select[aria-label="Release"]', relOption);
  await admin.fill('#view input[aria-label="Labels"]', 'customer=globex');
  await admin.waitForSelector('#view .reach:has-text("1 device matches")', { timeout: 5000 }).catch(e => fail('the number of matching devices is not shown' + why(e)));
  if (await admin.isVisible('#view button:has-text("Start rollout")')) fail('a rollout can be started before its review');
  await admin.click('#view button:text-is("Review")');
  await admin.waitForSelector('#preview-h', { timeout: 5000 }).catch(e => fail('no rollout preview' + why(e)));
  const previewRows = await admin.$$eval('section[aria-labelledby="preview-h"] tbody tr', rows => rows.map(r => r.textContent));
  if (previewRows.length !== 1 || !previewRows[0].includes('globex-kiosk') || !previewRows[0].includes('later') || !previewRows[0].includes('in maintenance')) {
    fail(`rollout preview: ${previewRows.join(' | ')}`);
  }
  for (const p of await a11y.check(admin, 'admin #/deployments preview')) fail('accessibility: ' + p);
  if ((await api('GET', '/api/v1/deployments')).length !== before) fail('preview created a deployment');
  // A change puts the start out of reach until it is reviewed again.
  await admin.fill('#view input[aria-label="Labels"]', '');
  await admin.waitForSelector('#view .reach:has-text("The whole fleet")', { timeout: 5000 }).catch(e => fail('an empty target is not called the whole fleet' + why(e)));
  if (await admin.isVisible('#view button:has-text("Start rollout")')) fail('a changed rollout can be started without a review');
  // A device chosen by name, everyone at once: started from the review.
  await admin.fill('#view input[aria-label="Add a device"]', 'globex-kiosk');
  await admin.keyboard.press('Enter');
  await admin.waitForSelector('#view .chips .chip:has-text("globex-kiosk")', { timeout: 5000 }).catch(e => fail('device not chosen' + why(e)));
  await admin.selectOption('#view select[aria-label="Pace"]', '100');
  await admin.click('#view button:text-is("Review")');
  await admin.click('#view button:has-text("Start rollout to 1 device")', { timeout: 5000 }).catch(e => fail('no start after the review' + why(e)));
  await admin.waitForFunction(() => /^#\/deployments\/dep_/.test(location.hash), null, { timeout: 5000 }).catch(e => fail('the rollout did not start' + why(e)));
  const startedID = await admin.evaluate(() => location.hash.split('/').pop());
  const startedDep = (await api('GET', '/api/v1/deployments/' + startedID)).deployment;
  if (JSON.stringify(startedDep.selector.device_ids) !== JSON.stringify([ids.globex]) || startedDep.strategy.stages.join() !== '100' || startedDep.strategy.observe_seconds !== 300) fail(`started rollout: ${JSON.stringify(startedDep)}`);
  await api('POST', `/api/v1/deployments/${startedID}/abort`);
  await admin.goto(base + '/#/deployments');
  await admin.waitForTimeout(600);
  // Freeze every rollout from the Deployments page, see it on a rollout, lift it.
  await admin.click('#view button:has-text("Freeze…")');
  await admin.fill('#view input[aria-label="Freeze reason"]', 'smoke test freeze');
  await admin.click('#view form button[type="submit"]:has-text("Freeze")');
  await admin.waitForSelector('#view .banner:has-text("All rollouts frozen")', { timeout: 5000 }).catch(e => fail('no freeze banner' + why(e)));
  for (const p of await a11y.check(admin, 'admin #/deployments frozen')) fail('accessibility: ' + p);
  if ((await api('GET', '/api/v1/freezes')).freezes.filter(f => f.active).length !== 1) fail('the freeze was not created');
  await admin.goto(base + '/#/deployments/' + catchUp.id);
  await admin.waitForSelector('#view .banner:has-text("All rollouts are frozen")', { timeout: 5000 }).catch(e => fail('deployment page does not show the freeze' + why(e)));
  await admin.goto(base + '/#/deployments');
  await admin.click('#view .banner button:has-text("Lift")');
  await admin.waitForSelector('#view .banner', { state: 'detached', timeout: 5000 }).catch(e => fail('freeze banner stayed after lifting' + why(e)));
  if ((await api('GET', '/api/v1/freezes')).freezes.some(f => f.active)) fail('the freeze was not lifted');
  await admin.goto(base + '/?customer=acme#/devices');
  await admin.waitForTimeout(1200);
  const pickedRows = await admin.$$eval('#view table tbody tr', rows => rows.map(r => r.textContent));
  if (!pickedRows.length || pickedRows.some(r => r.includes('globex'))) fail(`picker did not narrow the device list: ${pickedRows.length} rows`);
  await admin.click('#scopebar button:has-text("Show all")');
  await admin.waitForTimeout(800);
  if (admin.url().includes('customer=')) fail('Show all did not clear the picker');

  // Transfer: the admin moves globex's kiosk to acme from the device page;
  // acme's account then sees it, but not globex's history on it.
  await visit(admin, 'admin', '#/devices/' + ids.globex, 'globex-kiosk');
  await unfold(admin, 'lifecycle');
  await admin.click('#view button:has-text("Move to another customer…")');
  await admin.fill('#view input[aria-label="New customer"]', 'acme');
  await admin.fill('#view input[aria-label="Reason for the move"]', 'kiosk sold to Acme');
  await admin.click('#view form button.primary:has-text("Move device")');
  await admin.waitForSelector('#view .card:has-text("Customer") strong:has-text("acme")', { timeout: 5000 }).catch(e => fail('device page does not show the new customer' + why(e)));
  const moved = (await api('GET', '/api/v1/events?type=device.transferred'))[0];
  if (!moved || !moved.message.includes('customer=globex to customer=acme: kiosk sold to Acme')) fail(`transfer event: ${JSON.stringify(moved)}`);
  await visit(client, 'client', '#/devices', 'Devices');
  // A hash-only navigation keeps the previous render until the list
  // arrives; wait for it (the page refreshes every 10 seconds at most).
  await client.waitForSelector('#view table tbody tr:has-text("globex-kiosk")', { timeout: 15000 }).catch(async e => {
    const rows = await client.$$eval('#view table tbody tr', r => r.map(x => x.textContent));
    fail(`client does not see the transferred device: ${JSON.stringify(rows)}` + why(e));
  });
  const allEvents = await api('GET', '/api/v1/events?device_id=' + ids.globex);
  if (!allEvents.some(e => new Date(e.time) < new Date(moved.time))) fail('the transferred device has no earlier history to hide');
  const clientEvents = await client.evaluate(async id => (await (await fetch('/api/v1/events?device_id=' + id)).json()), ids.globex);
  if (!Array.isArray(clientEvents) || clientEvents.some(e => e.type !== 'device.transferred' && new Date(e.time) < new Date(moved.time))) fail(`client sees history from before the transfer: ${JSON.stringify(clientEvents).slice(0, 300)}`);

  // Release signing: a root made outside Go delegates the server key; the
  // releases page shows it and a new release gets a signed manifest.
  const root = trustKey();
  await api('PUT', '/api/v1/trust/root', trustSign('root', { type: 'root', version: 1, keys: [root.key], threshold: 1, created: new Date().toISOString() }, root))
    .catch(e => fail('release root from Node: ' + e.message));
  const st = await api('GET', '/api/v1/trust');
  await api('PUT', '/api/v1/trust/delegations', trustSign('delegations', { type: 'delegations', version: 1,
    expires: new Date(Date.now() + 90 * 86400e3).toISOString(), keys: [{ name: 'server', key: { id: st.server_key_id, public: st.server_key_public } }] }, root))
    .catch(e => fail('delegations from Node: ' + e.message));
  const signedForm = new FormData();
  signedForm.append('package', 'myapp');
  signedForm.append('version', '1.2.0');
  signedForm.append('security_version', '1');
  signedForm.append('file', new Blob(['smoke myapp 1.2.0']), 'myapp.bin');
  const signedUp = await fetch(base + '/api/v1/releases', { method: 'POST', headers: { Authorization: 'Bearer ' + adminToken }, body: signedForm });
  if (signedUp.status !== 201) fail(`signed release upload: ${signedUp.status}`);
  await visit(admin, 'admin', '#/releases', 'Releases');
  await admin.waitForSelector('#view .card:has-text("Release root version 1")', { timeout: 5000 }).catch(e => fail('releases page does not show the release root' + why(e)));
  const relText = await admin.textContent('#view');
  if (!relText.includes('manifest signed by server') || !relText.includes('security version 1')) fail('releases list does not show the signed manifest');
  if (!relText.includes(root.key.id) && !relText.includes(st.server_key_id)) fail('release keys table missing');

  // Site caches: the admin registers a device as its site's cache from the
  // releases page, sees it listed, and removes it. (A cache can't be told to
  // serve another customer's devices: that is refused, with a message.)
  const cacheCard = '#view [data-section="caches"]';
  await admin.click(cacheCard + ' button:has-text("Add site cache…")').catch(e => fail('no "Add site cache" button' + why(e)));
  await admin.fill(cacheCard + ' input[aria-label="Cache name"]', 'Globex HQ');
  await admin.fill(cacheCard + ' input[aria-label="Device ID of the cache"]', ids.globex);
  await admin.fill(cacheCard + ' input[aria-label="Cache URL"]', 'http://10.9.0.2:8089');
  await admin.fill(cacheCard + ' input[aria-label="Devices it serves (labels)"]', 'customer=nobody-else');
  await admin.click(cacheCard + ' button:has-text("Add site cache")[type="submit"]');
  await admin.waitForSelector('#toast:has-text("can only serve that customer")', { timeout: 5000 }).catch(e => fail('cross-customer cache not refused' + why(e)));
  for (const p of await a11y.check(admin, 'admin site cache refused')) fail('accessibility: ' + p);
  await admin.fill(cacheCard + ' input[aria-label="Devices it serves (labels)"]', 'site=hq');
  await admin.click(cacheCard + ' button:has-text("Add site cache")[type="submit"]');
  await admin.waitForSelector(cacheCard + ' td:has-text("Globex HQ")', { timeout: 5000 }).catch(e => fail('site cache not listed after adding' + why(e)));
  const cacheText = await admin.textContent(cacheCard);
  for (const want of ['http://10.9.0.2:8089', 'site=hq', 'No report yet']) {
    if (!cacheText.includes(want)) fail(`site cache row lacks "${want}": ${cacheText.slice(0, 400)}`);
  }
  for (const p of await a11y.check(admin, 'admin site caches')) fail('accessibility: ' + p);
  await admin.click(cacheCard + ' button:has-text("Remove")');
  await admin.waitForSelector(cacheCard + ' p:has-text("No site caches.")', { timeout: 5000 }).catch(e => fail('site cache not removed' + why(e)));

  // Device identity: the kiosk's key checks in from other hardware; the
  // device page warns, and the admin clears it (with a new key).
  const otherHw = await fetch(base + '/api/v1/agent/heartbeat', { method: 'POST', headers: { Authorization: 'Bearer ' + deviceKeys.globex },
    body: JSON.stringify({ info: { os: 'linux', arch: 'arm64', serial: 'SN-SOMEONE-ELSE' }, packages: { myapp: '1.0.0' } }) });
  if (otherHw.status !== 200) fail(`heartbeat from other hardware: ${otherHw.status}`);
  await visit(admin, 'admin', '#/devices/' + ids.globex, 'globex-kiosk');
  await admin.waitForSelector('#view .banner:has-text("Identity in question")', { timeout: 5000 }).catch(e => fail('device page does not warn about the identity' + why(e)));
  await admin.click('#view button:has-text("Clear the alert…")');
  await admin.fill('#view input[aria-label="What you found"]', 'mainboard swapped under RMA 4471');
  await admin.click('#view form button.primary:has-text("Clear alert")');
  await admin.waitForSelector('#view .banner:has-text("Identity in question")', { state: 'hidden', timeout: 5000 }).catch(e => fail('identity banner still shown after clearing' + why(e)));
  const cleared = (await api('GET', '/api/v1/events?type=device.identity_cleared'))[0];
  if (!cleared || !cleared.message.includes('mainboard swapped under RMA 4471') || !cleared.message.includes('new key')) fail(`identity cleared event: ${JSON.stringify(cleared)}`);

  // Hardware key: the kiosk binds itself to one, then can't use it (its board
  // was replaced); the page says so and an admin unbinds it.
  const crypto = require('crypto');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pub = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const asKiosk = async (method, path, body) => {
    const r = await fetch(base + '/api/v1/agent/' + path, { method, headers: { Authorization: 'Bearer ' + deviceKeys.globex }, body: body && JSON.stringify(body) });
    return { status: r.status, body: await r.json().catch(() => ({})) };
  };
  const challenge = (await asKiosk('GET', 'session')).body.challenge;
  const bound = await asKiosk('PUT', 'hardware-key', { kind: 'tpm', detail: 'IFX', public_key: pub, challenge,
    signature: crypto.sign('sha256', Buffer.from(`armada-device-bind-v1\n${ids.globex}\n${challenge}\n${pub}\n`), privateKey).toString('base64') });
  if (bound.status !== 200) fail(`bind a hardware key: ${bound.status} ${JSON.stringify(bound.body)}`);
  const hwBox = '#view [data-section="hardware-key"]';
  await visit(admin, 'admin', '#/devices', 'Devices');
  await visit(admin, 'admin', '#/devices/' + ids.globex, 'globex-kiosk');
  await unfold(admin, 'key');
  await admin.waitForSelector(hwBox + ' :text("TPM (IFX)")', { timeout: 5000 }).catch(e => fail('device page does not show the hardware key' + why(e)));
  for (const p of await a11y.check(admin, 'admin device with a hardware key')) fail('accessibility: ' + p);
  await asKiosk('POST', 'session', { challenge, failure: 'the TPM was cleared' });
  await visit(admin, 'admin', '#/devices', 'Devices');
  await visit(admin, 'admin', '#/devices/' + ids.globex, 'globex-kiosk');
  await admin.waitForSelector('#view .banner:has-text("the TPM was cleared")', { timeout: 5000 }).catch(e => fail('device page does not say why the device was refused' + why(e)));
  await unfold(admin, 'key');
  await admin.click(hwBox + ' button:has-text("Unbind hardware key…")');
  await admin.fill(hwBox + ' input[aria-label="Why unbind it"]', 'board swapped under RMA 4472');
  await admin.click(hwBox + ' button.danger:has-text("Unbind")');
  await admin.waitForSelector(hwBox + ' :text("Not bound to the device")', { timeout: 5000 }).catch(e => fail('device still shown as bound' + why(e)));
  await admin.waitForSelector('#view .banner:has-text("Identity in question")', { state: 'hidden', timeout: 5000 }).catch(e => fail('identity banner still shown after unbinding' + why(e)));
  const unbound = (await api('GET', '/api/v1/events?type=device.hardware_key_reset'))[0];
  if (!unbound || !unbound.message.includes('RMA 4472')) fail(`hardware key reset event: ${JSON.stringify(unbound)}`);

  await browser.close();
  if (failures.length) {
    console.error(`${failures.length} failure(s)`);
    process.exit(1);
  }
  console.log(`dashboard smoke test passed (${pages.length} admin pages, client account)`);
})().catch(e => { console.error(e); process.exit(1); });
