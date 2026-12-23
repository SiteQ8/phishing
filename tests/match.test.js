// Asks the page's own code which names it keeps. Run with: node --test
const test = require('node:test');
const assert = require('node:assert');
const { read, page } = require('./page.js');

const { Monitor, Match } = page();
const monitor = (words, similarityThreshold = 0.75) =>
  Object.assign(Object.create(Monitor.prototype), { monitoredDomains: words, appSettings: { similarityThreshold } });
const judge = (name, ...words) => {
  const m = monitor(words).isDomainMatch(name);
  return m.match ? `${m.type} ${m.keyword} ${Math.round(m.score * 100)}` : 'no';
};
const day = 24 * 60 * 60 * 1000;

test('a changed letter in a short word is seen, whatever the ending', () => {
  for (const name of ['ham0or.example', 'ham0or.com.zz', 'www.ham0or.example', 'ham0or.account-update.example', 'ham0or-secure.example', 'secure-ham0or.example', 'hamor.example']) {
    assert.strictEqual(judge(name, 'hamoor'), 'similar hamoor 83', name);
  }
  assert.strictEqual(judge('sodu.example', 'sadu'), 'similar sadu 75');
});

test('a name that holds the word is still counted as holding it', () => {
  assert.strictEqual(judge('hamoor.example', 'hamoor'), 'substring hamoor 90');
  assert.strictEqual(judge('secure-hamoor-login.example', 'hamoor'), 'substring hamoor 90');
});

test('other names stay out', () => {
  for (const name of ['shop.example', 'mail.shop.example', 'harbour.example', 'hammock.shop.example', 'com.zz']) assert.strictEqual(judge(name, 'hamoor'), 'no', name);
  assert.strictEqual(monitor(['hamoor'], 0.9).isDomainMatch('ham0or.example').match, false);
});

test('the closest of several words is the one named', () => {
  assert.strictEqual(judge('bluedhow1.example', 'bluedhow', 'hamoor'), 'substring bluedhow 90');
  assert.strictEqual(judge('blu3dhow.example', 'hamoor', 'bluedhow'), 'similar bluedhow 88');
});

test('the registered domain is found under a name', () => {
  assert.strictEqual(Match.domain('login.hamoor.example'), 'hamoor.example');
  assert.strictEqual(Match.domain('www.login.hamoor.com.kw'), 'hamoor.com.kw');
  assert.strictEqual(Match.domain('hamoor.kw'), 'hamoor.kw');
});

test('the page says what it is doing', () => {
  const m = Object.assign(monitor(['mybrand']), { appSettings: { autoAlerts: true }, emailSettings: {}, logsState: '' });
  const say = () => Object.values(m.sources()).map(([, words]) => words).join(', ');
  assert.strictEqual(say(), 'connecting, off');
  m.logsState = 'silent';
  assert.strictEqual(say(), 'no answer, trying again, off');
  Object.assign(m, { logsState: 'reading', emailSettings: { serviceId: 's', templateId: 't', publicKey: 'k', alertEmail: 'me@hamoor.example' } });
  assert.strictEqual(say(), 'reading, on');
  m.paused = true;
  assert.strictEqual(say(), 'paused, on');
  m.monitoredDomains = [];
  assert.strictEqual(say(), 'waiting for a word, on');
});

// a monitor that writes down what it would show
const quiet = (words, over = {}) => {
  const said = [], m = Object.assign(monitor(words), {
    threatHistory: [], stats: { found: 0, fresh: 0, alertsSent: 0 }, read: { count: 0, last: 0 }, waiting: new Map(), emailSettings: {}, emailTimes: [], asking: true,
    save() {}, updateThreatsDisplay() {}, logActivity: (text) => said.push(text), logs: { details: async () => ({ issuer: 'Example CA, R1', from: '2026-12-23T09:00:00Z', until: '2027-03-23T09:00:00Z', serial: '05' }) }, ...over,
  });
  m.appSettings.askDates = true;
  return { m, said };
};
const certificate = (...names) => ({ names, time: 1000, log: { name: 'Tuscolo' }, index: 7 });

test('a certificate gives one find for each domain in it, and the same name is not found twice', () => {
  const { m } = quiet(['hamoor']);
  m.judgeCertificate(certificate('hamoor-login.example', 'www.hamoor-login.example', '*.ham0or.example', 'garden.example'));
  m.judgeCertificate(certificate('hamoor-login.example'));
  m.judgeCertificate(certificate('garden.example'));
  assert.deepStrictEqual(m.threatHistory.map((t) => `${t.domain} ${t.threatLevel}`), ['ham0or.example medium', 'hamoor-login.example high']);
  assert.strictEqual(m.read.count, 3);
  assert.strictEqual(m.stats.found, 2);
});

test('a name in Arabic letters is found by an Arabic word and kept in both forms', () => {
  const { m } = quiet(['حمور']);
  m.judgeCertificate(certificate('xn----5mcdfcmk3n1az.example', 'garden.example'));
  assert.deepStrictEqual(m.threatHistory.map((t) => [t.read, t.domain, t.matchType]), [['حمور-تحديث.example', 'xn----5mcdfcmk3n1az.example', 'substring']]);
});

test('a letter of another alphabet in the word is a high risk, and an accent is not', () => {
  const { m } = quiet(['hamoor']);
  m.judgeCertificate(certificate('xn--hmoor-4ve.example')); // a Cyrillic a
  m.judgeCertificate(certificate('xn--hmoor-gra.example')); // hämoor
  assert.deepStrictEqual(m.threatHistory.map((t) => [t.read, t.threatLevel]), [['hämoor.example', 'medium'], ['hаmoor.example', 'high']]);
});

test('the issuer and the age of the domain are added after the name', async () => {
  const asked = [], young = new Date(Date.now() - 2 * day).toISOString();
  const list = { services: [[['test', 'example'], ['http://registry.example/', 'https://registry.example/rdap/']]] };
  const { Monitor } = page({ fetch: async (url) => { asked.push(url); return { ok: true, json: async () => (url.includes('iana') ? list : { events: [{ eventAction: 'expiration', eventDate: '2030-01-01T00:00:00Z' }, { eventAction: 'registration', eventDate: young }] }) }; } });
  const { m } = quiet(['hamoor']);
  Object.setPrototypeOf(m, Monitor.prototype);
  m.judgeCertificate(certificate('login.hamoor-gifts.example'));
  await m.complete(m.threatHistory[0]);
  const [threat] = m.threatHistory;
  assert.deepStrictEqual(asked, ['https://data.iana.org/rdap/dns.json', 'https://registry.example/rdap/domain/hamoor-gifts.example']);
  assert.strictEqual(await m.registration('hamoor.com.kw'), null);
  assert.strictEqual(asked.length, 2);
  assert.ok(m.isNewDomain(threat));
  assert.strictEqual(m.stats.fresh, 1);
  assert.match(m.about(threat), /^Contains hamoor\. Domain registered 2 days ago\. Certificate from Example CA\. Found at \d\d:\d\d$/);
  assert.strictEqual(m.since(new Date(Date.now() - day / 2).toISOString()), 'today');
  assert.strictEqual(m.since('2014-05-21T00:00:00Z'), 'in 2014');
});

test('a registry without an answer leaves the name as it is', async () => {
  const { Monitor } = page({ fetch: async () => { throw new Error('no answer'); } });
  const { m } = quiet(['hamoor'], { logs: { details: async () => { throw new Error('no answer'); } } });
  Object.setPrototypeOf(m, Monitor.prototype);
  m.judgeCertificate(certificate('hamoor.example'));
  await m.complete(m.threatHistory[0]);
  assert.strictEqual(m.threatHistory[0].registration, undefined);
  assert.match(m.about(m.threatHistory[0]), /^Contains hamoor\. Found at \d/);
});

test('the part that earned the name its place is marked', () => {
  const show = (name) => Match.marked(name, 'hamoor', Match.compare(name, 'hamoor').score);
  assert.strictEqual(show('my-hamoorlogin.example'), 'my-<mark>hamoor</mark>login.example');
  assert.strictEqual(show('www.ham0or-secure.example'), 'www.<mark>ham0or</mark>-secure.example');
  assert.strictEqual(show('hammock.example'), 'hammock.example');
  assert.strictEqual(show('<b>hamoor</b>.example'), '&lt;b&gt;<mark>hamoor</mark>&lt;/b&gt;.example');
});

test('nothing of the mail service is loaded before there is an email to send', async () => {
  assert.doesNotMatch(read('index.html'), /<script[^>]+src="https?:/);
  const asked = [], sent = [];
  const document = { head: { appendChild: (script) => { asked.push(script.src); setImmediate(script.onload); } }, createElement: () => ({}) };
  const { Monitor } = page({ document, window: { location: { href: '' } }, emailjs: { init: (key) => sent.push(key), send: async (service) => sent.push(service) } });
  const { m, said } = quiet(['hamoor']);
  Object.setPrototypeOf(m, Monitor.prototype);
  const threat = { domain: 'hamoor-login.example', matchedKeyword: 'hamoor', threatLevel: 'high', similarity: 0.9 };
  await m.sendAlert(threat);
  assert.deepStrictEqual(asked, []);
  m.emailSettings = { serviceId: 'service', templateId: 'template', publicKey: 'key', alertEmail: 'me@hamoor.example' };
  await m.sendAlert(threat);
  await m.sendAlert(threat);
  assert.deepStrictEqual(asked, ['https://cdn.emailjs.com/dist/email.min.js']);
  assert.deepStrictEqual(sent, ['key', 'service', 'key', 'service']);
  assert.strictEqual(m.stats.alertsSent, 2);
  for (let i = 0; i < 12; i++) await m.sendAlert(threat);
  assert.strictEqual(m.stats.alertsSent, 10);
  assert.match(said[said.length - 1], /only on the list/);
});
