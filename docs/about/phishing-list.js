/* The names on the page about Phishing Monitor. They are written again for each word, and what is kept follows match.js, the file the monitor itself uses. Nothing is looked up. */
// names nobody is looking for, and the ways an imitation is made. A number is a place on the list
const OTHERS = ['garden-chairs', 'the-old-bakery', 'tuesday-chess', 'violin-repairs', 'www.blue-kettle', 'paper-boats', 'northern-kites', 'mail.river-stones', 'small-museum', 'two-bicycles', 'lemon-orchard'];
const put = (w, i, c, take = 1) => w.slice(0, i) + c + w.slice(i + take);
const digit = (w) => { for (const p of ['o0', 'l1', 'i1', 'e3', 'a4', 's5', 'b8', 'g9']) { const i = w.indexOf(p[0], 1); if (i > 0) return put(w, i, p[1]); } return w + w.slice(-1); };
const shorter = (w) => { const twin = w.search(/(.)\1/); return put(w, twin < 0 ? Math.floor(w.length / 2) : twin, ''); };
const twice = (w) => { for (const [a, b] of [['m', 'rn'], ['w', 'vv'], ['d', 'cl']]) if (w.includes(a)) return put(w, w.indexOf(a), b); const i = Math.max(1, Math.floor(w.length / 2) - 1); return put(w, i, (w[i + 1] || 'x') + w[i], 2); };
const FORMS = { 2: (w) => w + '-login', 4: digit, 7: (w) => 'my-' + w + '-account', 9: twice, 11: (w) => w + 'gifts', 13: (w) => shorter(w) + '-secure', 16: (w) => w + '.parcel-check' };
// eighteen names, and what the monitor says about each when it asks for this much likeness
function listFor(word, least) {
  let other = 0; const rows = [];
  for (let n = 1; n <= 18; n++) {
    const made = word && FORMS[n], name = (made ? made(word) : OTHERS[other++ % OTHERS.length]) + '.example', m = word ? Match.compare(name, word) : { score: 0, type: 'similar' };
    const kept = !!word && (m.type !== 'similar' || m.score >= least), low = kept && Match.level(m.score) === 'low';
    let html = kept ? Match.marked(name, word, m.score) : esc(name);
    if (low) { const part = Match.parts(name).find((p) => Match.alike(p, word) === m.score); html = esc(name).replace(esc(part), (x) => `<mark>${x}</mark>`); }
    rows.push({ n, name, html, kept, made: !!made, type: m.type, score: Math.round(m.score * 100) });
  }
  return rows;
}
if (typeof document !== 'undefined') {
  const $ = (q) => document.querySelector(q), table = $('.names'), word = $('#word'), share = $('#share'), say = (k) => table.getAttribute('data-' + k), rtl = document.documentElement.dir === 'rtl';
  const at = (p) => (rtl ? 100 - p : p) + '%', NS = 'http://www.w3.org/2000/svg';
  const cell = (cls, text) => { const td = document.createElement('td'); td.className = cls; td.textContent = text; return td; };
  const part = (tag, attrs) => { const x = document.createElementNS(NS, tag); for (const k in attrs) x.setAttribute(k, attrs[k]); return x; };
  const axis = (r, least) => {
    const td = cell('ax', ''), svg = part('svg', { 'aria-hidden': 'true' });
    svg.append(part('rect', { x: rtl ? '0' : '60%', width: '40%', height: '100%' }), part('line', { x1: at(least), x2: at(least), y1: '0', y2: '100%', class: 'least' }), part('circle', { cx: at(r.score), cy: '50%', r: '5' }));
    td.append(svg); return td;
  };
  const ages = say('ages').split('|');
  const write = () => {
    const w = word.value.trim().toLowerCase(), good = /^[a-z0-9][a-z0-9-]*$/.test(w), least = Math.round(share.value * 100), rows = listFor(good ? w : '', +share.value), missed = rows[8];
    $('.wrong').hidden = good || !w; $('.share b').textContent = least + '%';
    $('.names tbody').replaceChildren(...rows.map((r) => {
      const tr = document.createElement('tr'), td = cell('n', ''); td.innerHTML = r.html; tr.className = (r.kept ? 'hit' : '') + (r.made ? '' : ' other');   // every name went through esc()
      tr.append(td, cell('from', ages[r.n - 1]), axis(r, least), cell('what', r.kept && r.type !== 'similar' ? say('holds') : r.score + '%')); return tr;
    }));
    $('.total b').textContent = rows.filter((r) => r.kept).length;
    $('.missed').hidden = !good || missed.kept; $('.let').hidden = !good || !missed.kept || missed.score >= 75;
    document.querySelectorAll('.missed code').forEach((c) => { c.textContent = missed.name; }); $('.missed b').textContent = missed.score + '%'; $('.missed .try').hidden = missed.score < 60;
  };
  word.addEventListener('input', write); share.addEventListener('input', write); write();
}
