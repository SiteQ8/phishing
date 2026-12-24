// The reader of the certificate logs, against a small log that lives in this file
const test = require('node:test');
const assert = require('node:assert');
const { page } = require('./page.js');

const FILE = 256, HOST = 'https://tuscolo.example/', DAY = 24 * 60 * 60 * 1000;
const part = (name, from, to, url = HOST, state = { usable: {} }) => ({ description: `Example ${name}`, monitoring_url: url, state,
  temporal_interval: { start_inclusive: new Date(Date.now() + from * DAY).toISOString(), end_exclusive: new Date(Date.now() + to * DAY).toISOString() } });
const bytes = (...parts) => Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));

// DER, as far as a certificate needs it
const der = (kind, ...inside) => { const body = bytes(...inside), n = body.length;
  return bytes([kind, ...(n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255])], body); };
const called = (id, text) => der(0x31, der(0x30, der(0x06, Buffer.from(id, 'hex')), der(0x0c, Buffer.from(text))));
const inner = (serial) => der(0x30, der(0xa0, der(0x02, [2])), der(0x02, [serial]), der(0x30, der(0x06, [1])), der(0x30, called('55040a', 'Example CA'), called('550403', 'R1')),
  der(0x30, der(0x17, Buffer.from('261223090000Z')), der(0x18, Buffer.from('20270323090000Z'))), der(0x30), der(0x30));
const sized = (width, body) => { const n = Buffer.alloc(4); n.writeUInt32BE(body.length); return bytes(n.subarray(4 - width), body); };
const entry = (serial, early) => bytes(Buffer.alloc(8), [0, early ? 1 : 0], early ? Buffer.alloc(32) : [], sized(3, early ? inner(serial) : der(0x30, inner(serial), der(0x30), der(0x03, [0]))), sized(2, Buffer.alloc(3)), early ? sized(3, Buffer.alloc(40)) : [], sized(2, Buffer.alloc(64)));

// a log of `size` certificates, whose number i carries the name n<i>.example
function log(size, { list = [part('Tuscolo2027h1', -30, 150)], down = () => false } = {}) {
  const it = { size, asked: [] };
  it.fetch = async (url) => {
    it.asked.push(url.replace(HOST, ''));
    const say = (body) => ({ ok: true, status: 200, text: async () => body, json: async () => JSON.parse(body), arrayBuffer: async () => new Uint8Array(Buffer.concat(body)).buffer });
    if (down(url)) return { ok: false, status: 503 };
    if (url.includes('log_list')) return say(JSON.stringify({ operators: [{ name: 'Example', tiled_logs: list }] }));
    if (url.endsWith('checkpoint')) return say(`tuscolo.example\n${it.size}\nhash\n`);
    const [, kind, number, , count = FILE] = url.match(/tile\/(names|data)\/([x\d/]+)(\.p\/(\d+))?$/);
    const first = Number(number.replace(/[x/]/g, '')) * FILE;
    if (kind === 'data') return say(Array.from({ length: Number(count) }, (_, i) => entry((first + i) % 100 + 1, i % 2)));
    return say(Array.from({ length: Number(count) }, (_, i) => JSON.stringify({ Timestamp: first + i, DNS: it.names?.[first + i] || [`n${first + i}.example`] })).join('\n') + '\n');
  };
  return it;
}
// the reader with a clock that a test moves
function reader(it, seen = {}) {
  let wait = [];
  const { CertificateLogs } = page({ fetch: it.fetch, setTimeout: (go) => { wait.push(go); } });
  const found = [], states = [], missed = [];
  const logs = new CertificateLogs({ found: (c) => found.push(c), state: (s) => states.push(s), missed: (...at) => missed.push(at) });
  const settle = async () => { for (let i = 0; i < 400; i++) await null; await new Promise(setImmediate); };
  return { logs, found, states, missed, async start() { logs.start(); for (let i = 0; i < 6; i++) await settle(); }, async later() { const now = wait; wait = []; now.forEach((go) => go()); for (let i = 0; i < 6; i++) await settle(); } };
}

test('it begins with the last full file and goes on with what is added', async () => {
  const it = log(1000), r = reader(it);
  await r.start();
  assert.strictEqual(r.found.length, 256);
  assert.deepStrictEqual([r.found[0].names[0], r.found[0].index, r.found[0].time], ['n512.example', 512, 512]);
  it.size = 1300;
  await r.later();
  assert.strictEqual(r.found[r.found.length - 1].index, 1279);
  assert.strictEqual(r.found.length, 768);
  assert.ok(it.asked.includes('tile/names/004'));
  assert.ok(r.states.every((s) => s === 'reading'));
  r.logs.stop();
});

test('a file of a large log has its number cut in threes', async () => {
  const it = log(1234567 * 256 + 256), r = reader(it);
  await r.start();
  assert.ok(it.asked.includes('tile/names/x001/x234/567'), it.asked.join(' '));
  r.logs.stop();
});

test('what a quiet log holds is read before the file is full, and only once', async () => {
  const it = log(520), r = reader(it);
  await r.start();
  assert.strictEqual(r.found.length, 256);
  r.logs.run.logs[0].read -= 61000;
  await r.later();
  assert.ok(it.asked.includes('tile/names/002.p/8'));
  assert.strictEqual(r.found.length, 264);
  it.size = 800;
  await r.later();
  assert.strictEqual(r.found.length, 256 + 256);
  assert.strictEqual(new Set(r.found.map((c) => c.index)).size, 512);
  r.logs.stop();
});

test('a certificate that is logged twice is found once', async () => {
  const it = log(512), r = reader(it);
  it.names = { 300: ['twice.example', 'www.twice.example'], 301: ['twice.example', 'www.twice.example'] };
  await r.start();
  assert.strictEqual(r.found.length, 255);
  r.logs.stop();
});

test('two logs are read, in the parts that receive new certificates, and another stands in for one that has closed', async () => {
  const it = log(512, { list: [part('Tuscolo2026h1', -300, -10), part('Other2027h1', -30, 150), part('Tuscolo2027h1', -30, 150), part('Tuscolo2027h2', 150, 330), part('Tuscolo2028h1', 330, 510), part('Gouda2027h1', -30, 150), part('Eszigno2027h1', -30, 150, HOST, { retired: {} }), part('Third2027h1', -30, 150)] });
  const r = reader(it);
  await r.start();
  assert.deepStrictEqual(Array.from(r.logs.run.logs, (l) => l.name), ['Example Gouda2027h1', 'Example Tuscolo2027h1', 'Example Tuscolo2027h2']);
  r.logs.stop();
});

test('a log that keeps its names to itself is passed over', async () => {
  const it = log(512, { list: [part('Tuscolo2027h1', -30, 150, 'https://closed.example/'), part('Other2027h1', -30, 150)], down: (url) => url.includes('closed') && url.includes('names') });
  const r = reader(it);
  await r.start();
  assert.deepStrictEqual(Array.from(r.logs.run.logs, (l) => l.name), ['Example Other2027h1']);
  r.logs.stop();
});

test('a part that did not answer at first is read when it does', async () => {
  let busy = true;
  const list = [part('Tuscolo2027h1', -30, 150, 'https://tuscolo.example/a/'), part('Tuscolo2027h2', 150, 330, 'https://tuscolo.example/b/')];
  const it = log(1000, { list, down: (url) => busy && url.includes('/b/') }), r = reader(it);
  await r.start();
  assert.strictEqual(r.found.length, 256);
  assert.ok(!it.asked.some((url) => url.startsWith('b/tile')));
  busy = false;
  await r.later();
  assert.ok(it.asked.includes('b/tile/names/002'));
  assert.strictEqual(r.states[r.states.length - 1], 'reading');
  r.logs.stop();
});

test('a log that does not answer is said to be silent, and is asked again', async () => {
  let off = true;
  const it = log(512, { down: () => off }), r = reader(it);
  await r.start();
  assert.deepStrictEqual(r.states, ['silent']);
  off = false;
  await r.later();
  assert.strictEqual(r.states[r.states.length - 1], 'reading');
  off = true;
  await r.later();
  assert.strictEqual(r.states[r.states.length - 1], 'silent');
  r.logs.stop();
});

test('after a long sleep it starts again from the end and says what it left out', async () => {
  const it = log(512), r = reader(it);
  await r.start();
  it.size = 256 * 2000;
  await r.later();
  assert.strictEqual(r.missed.length, 1);
  assert.strictEqual(r.found[r.found.length - 1].index, 256 * 2000 - 1);
  assert.strictEqual(r.found.length, 512);
  r.logs.stop();
});

test('the issuer and the dates are read from the full file, for both kinds of entry', async () => {
  const it = log(1024 + 40), r = reader(it);
  await r.start();
  const [own] = r.logs.run.logs;
  for (const index of [770, 771]) {
    assert.deepStrictEqual({ ...await r.logs.details({ log: own, index }) }, { issuer: 'Example CA, R1', serial: (index % 100 + 1).toString(16).padStart(2, '0'), from: '2026-12-23T09:00:00Z', until: '2027-03-23T09:00:00Z' });
  }
  await r.logs.details({ log: own, index: 1030 });
  assert.ok(it.asked.includes('tile/data/004.p/40'));
  r.logs.stop();
});
