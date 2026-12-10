// Armada dashboard: Runbooks: what to do about each kind of alert, by support tier.
'use strict';

// markdownNodes renders the small Markdown subset runbooks use (headings,
// paragraphs, lists, **bold**, `code`, links) as DOM nodes, never HTML.
function markdownNodes(md) {
  const inline = text => {
    const out = [];
    const re = /\*\*([^*]+)\*\*|`([^`]+)`|\[([^\]]+)\]\(([^)\s]+)\)/g;
    let last = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > last) out.push(text.slice(last, m.index));
      if (m[1] !== undefined) out.push(h('strong', {}, m[1]));
      else if (m[2] !== undefined) out.push(h('code', {}, m[2]));
      else {
        const href = m[4];
        const safe = /^(https?:\/\/|#\/)/.test(href);
        out.push(safe ? h('a', { href, target: href.startsWith('#') ? undefined : '_blank', rel: 'noopener' }, m[3]) : m[3]);
      }
      last = re.lastIndex;
    }
    if (last < text.length) out.push(text.slice(last));
    return out;
  };
  const nodes = [];
  let para = [], list = null;
  const flushPara = () => { if (para.length) nodes.push(h('p', {}, inline(para.join(' ')))); para = []; };
  const flushList = () => { if (list) nodes.push(list.el); list = null; };
  for (const raw of md.split('\n')) {
    const line = raw.replace(/\s+$/, '');
    let m;
    if (!line.trim()) { flushPara(); flushList(); continue; }
    if ((m = line.match(/^(#{1,3}) (.*)$/))) {
      flushPara(); flushList();
      // The page title is the h1, so sections (##) are h2s.
      nodes.push(h('h' + Math.max(2, m[1].length), {}, inline(m[2])));
      continue;
    }
    if ((m = line.match(/^(\s*)([-*]|\d+\.) (.*)$/))) {
      flushPara();
      const ordered = /\d/.test(m[2]);
      if (!list || list.ordered !== ordered) { flushList(); list = { ordered, el: h(ordered ? 'ol' : 'ul', {}) }; }
      list.el.append(h('li', {}, inline(m[3])));
      continue;
    }
    if (list && /^\s+\S/.test(raw)) { // a list item continued on the next line
      const li = list.el.lastChild;
      li.append(' ', ...inline(line.trim()));
      continue;
    }
    flushList();
    para.push(line.trim());
  }
  flushPara(); flushList();
  return nodes;
}

async function viewRunbooks(root, name) {
  if (name) {
    const rb = await guard(() => api('GET', '/api/v1/runbooks/' + encodeURIComponent(name)));
    if (!rb) return;
    const body = rb.markdown.replace(/^# .*\n/, '');
    append(root, h('div', { class: 'crumb' }, h('a', { href: '#/runbooks' }, 'Runbooks'), ' / ', rb.name),
      pageHead(rb.title, 'What to do, by support tier: L0 is what Armada already did, L1 first checks, L2 fixes, L3 when to bring in engineering.'),
      h('div', { class: 'card runbook' }, markdownNodes(body)));
    return;
  }
  const list = await guard(() => api('GET', '/api/v1/runbooks'));
  if (!list) return;
  append(root, pageHead('Runbooks', 'What to do about each kind of alert, by support tier. Alert notifications link here; an alert rule can link to your own page instead.'),
    h('div', { class: 'card flush' }, table(['Alert', ''], list.map(rb => h('tr', {},
      h('td', {}, h('a', { href: '#/runbooks/' + rb.name }, rb.title)), h('td', { class: 'muted mono' }, rb.name))))));
}
