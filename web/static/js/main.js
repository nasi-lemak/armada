// Armada dashboard: Routing and startup. Loaded last: the route table refers to every page, and startup runs as soon as this file loads.
'use strict';

// ---------- routing ----------

let refreshTimer = null;
let currentRefresh = null;

const routes = [
  [/^#?\/?$/, 'overview', viewOverview],
  [/^#\/devices(?:\?(.*))?$/, 'devices', viewDevices],
  [/^#\/devices\/([\w-]+)$/, 'devices', viewDevice],
  [/^#\/bulk\/([\w-]+)$/, 'devices', viewBulk, 'operator'],
  [/^#\/schedules$/, 'devices', viewSchedules, 'operator'],
  [/^#\/groups$/, 'devices', viewDeviceGroups, 'fleet'],
  [/^#\/labels\?(.*)$/, 'devices', viewLabels],
  [/^#\/webhooks$/, 'activity', viewWebhooks, 'operator'],
  [/^#\/api$/, 'account', viewAPIDocs],
  [/^#\/runbooks(?:\/([\w-]+))?$/, 'monitoring', viewRunbooks],
  [/^#\/deployments(?:\?(.*))?$/, 'deployments', viewDeployments, 'fleet'],
  [/^#\/deployments\/([\w-]+)$/, 'deployments', viewDeployment, 'fleet'],
  [/^#\/releases$/, 'releases', viewReleases, 'fleet'],
  [/^#\/enroll$/, 'enroll', viewEnroll, 'operator'],
  [/^#\/apps$/, 'apps', viewApps, 'fleet'],
  [/^#\/incidents\/([\w-]+)$/, 'monitoring', viewIncident],
  [/^#\/monitoring(?:\/(\w+))?$/, 'monitoring', viewMonitoring],
  [/^#\/config$/, 'config', viewConfig, 'fleet'],
  [/^#\/activity(?:\?(.*))?$/, 'activity', viewActivity],
  [/^#\/reports$/, 'reports', viewReports],
  [/^#\/certificates$/, 'certificates', viewCertificates],
  [/^#\/servicing$/, 'servicing', viewServicing],
  [/^#\/vulnerabilities$/, 'vulns', viewVulns],
  [/^#\/users$/, 'users', viewUsers, 'admin'],
  [/^#\/sites$/, 'sites', viewSites, 'admin'],
  [/^#\/setup$/, 'setup', viewSetup, 'admin'],
  [/^#\/account$/, 'account', viewAccount],
];
// pageLink is a link to a page of the dashboard, or only its text for
// someone whose account can't open that page.
const pageLink = (href, text, attrs) => routes.some(([re, , , need]) => re.test(href) && !allowed(need)) ? (attrs ? null : text) : h('a', { ...attrs, href }, text);
const allowed = need => !need || (need === 'fleet' ? fleetWide() : atLeast(need));

// pageState is the line above a page that says it didn't load, or no longer
// shows how things are now. Without arguments it goes away.
function pageState(bad, title, text, ...actions) {
  const el = $('#page-state');
  el.className = 'page-state' + (title ? bad ? ' bad' : '' : ' hidden');
  // Said again every ten seconds, a screen reader would never stop.
  if (el.dataset.said === (title || '') + (text || '')) return;
  el.dataset.said = (title || '') + (text || '');
  replace(el, title ? [h('div', {}, h('strong', {}, title), ' ', text), h('div', { class: 'btn-row' }, actions)] : null);
}
// sentence makes an error message one.
const sentence = s => s ? s[0].toUpperCase() + s.slice(1).replace(/\.$/, '') + '.' : '';
const clock = t => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

let routeSeq = 0, currentAsOf = 0;
// refreshPage brings the page up to date. When that fails, what is on the
// screen is old, and the page says how old.
async function refreshPage() {
  const seq = routeSeq, refresh = currentRefresh;
  if (!refresh) return;
  let failed = null;
  try { await refresh(); } catch (e) { failed = e; }
  if (seq !== routeSeq || (failed instanceof APIError && failed.status === 401)) return;
  if (!failed && !api.down) { currentAsOf = Date.now(); return pageState(); }
  const why = sentence(failed ? failed.message : 'The server can\'t be reached');
  if (!currentAsOf) return pageState(true, 'This page didn\'t load.', why, h('button', { class: 'btn small', onclick: route }, 'Try again'));
  pageState(true, 'Not up to date.', `${why} This is how things were at ${clock(currentAsOf)}. Armada keeps trying.`,
    h('button', { class: 'btn small', onclick: refreshPage }, 'Try now'));
}

// nowhere replaces a page that isn't there.
function nowhere(root, title, text, href, back) {
  replace(root, h('div', { class: 'empty' }, h('h1', {}, title), h('p', {}, text), h('a', { class: 'btn', href }, back)));
}

async function route() {
  if (!signedInNow()) return showLogin();
  const seq = ++routeSeq;
  clearInterval(refreshTimer);
  currentRefresh = null;
  currentAsOf = 0; // nothing shown yet
  pageState();
  if (!me) {
    try { await loadMe(); } catch (e) {
      if (seq === routeSeq && !(e instanceof APIError && e.status === 401)) pageState(true, 'Armada didn\'t load.', sentence(e.message), h('button', { class: 'btn small', onclick: route }, 'Try again'));
      return;
    }
  }
  if (!groupings) await loadGroupings();
  if (seq !== routeSeq) return; // another page was opened meanwhile
  const hash = location.hash || '#/';
  const root = $('#view');
  const found = routes.map(([re, ...r]) => [hash.match(re), ...r]).find(([m]) => m);
  if (!found || !allowed(found[3])) {
    layoutNav();
    return nowhere(root, found ? 'Not for your account' : 'No such page', found ? 'Your account can\'t open this page. An administrator can change what it may do.' : 'There is no page at this address. It may have moved, or the link is incomplete.', '#/', 'Go to the overview');
  }
  const [m, nav, open] = found;
  if (me.two_factor_setup_required && nav !== 'account') { location.hash = '#/account'; return; }
  document.querySelectorAll('#nav a, #nav-more a').forEach(a => a.classList.toggle('active', a.dataset.route === nav));
  layoutNav();
  root.replaceChildren();
  root.classList.toggle('fleet-page', found[3] === 'fleet');
  root.classList.remove('device-readonly', 'device-viewonly');
  const errors = pageErrors = [];
  let refresh = null;
  try { refresh = await open(root, ...m.slice(1)); } catch (e) { errors.push(e); }
  if (seq !== routeSeq) return;
  pageErrors = null;
  if (errors.some(e => e instanceof APIError && e.status === 401)) return;
  const gone = errors.find(e => e instanceof APIError && e.status === 404);
  if (gone && m.slice(1).some(Boolean)) {
    return nowhere(root, 'Nothing here', `${sentence(gone.message)} It may have been removed, or your account doesn't see it.`, '#/' + nav, 'Back to the list');
  }
  if (errors.length) pageState(true, errors[0].status === 0 ? 'This page didn\'t load.' : 'Part of this page didn\'t load.', sentence(errors[0].message), h('button', { class: 'btn small', onclick: route }, 'Try again'));
  else currentAsOf = Date.now();
  if (typeof refresh === 'function') {
    currentRefresh = refresh;
    // A page that never loaded starts over once the server is back.
    refreshTimer = setInterval(() => { if (!document.hidden) (errors.length && api.down ? route : refreshPage)(); }, 10000);
  }
}

window.addEventListener('hashchange', route);
document.addEventListener('visibilitychange', () => { if (!document.hidden && currentRefresh) refreshPage(); });

if (location.hash.startsWith('#/sso')) {
  finishSSO();
} else if (token) {
  $('#app').classList.remove('hidden');
  route();
} else {
  // Still signed in with the session cookie?
  fetch('/api/v1/me').then(r => r.ok ? r.json() : null).catch(() => 'down').then(m => {
    if (m === 'down') return showLogin('Could not reach the server.');
    if (!m || !m.csrf_token) return showLogin();
    csrf = m.csrf_token;
    $('#app').classList.remove('hidden');
    route();
  });
}
