// Asks the page's own code which names it keeps. Run with: node tests/match.test.js
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const assert = require('node:assert');

// the class without the line that starts it on the page
const read = (file) => readFileSync(join(__dirname, '..', 'docs', file), 'utf8');
const { Monitor, Match } = vm.runInNewContext(`${read('match.js')}; ${read('app.js').split('// Initialize the application')[0]}; ({ Monitor: PhishingMonitor, Match })`);
const monitor = (words, similarityThreshold = 0.75) =>
  Object.assign(Object.create(Monitor.prototype), { monitoredDomains: words, appSettings: { similarityThreshold } });
const judge = (name, ...words) => {
  const m = monitor(words).isDomainMatch(name);
  return m.match ? `${m.type} ${m.keyword} ${Math.round(m.score * 100)}` : 'no';
};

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

test('each source says what it is doing', () => {
  const m = Object.assign(monitor(['mybrand']), { appSettings: { certstreamFiltering: true, autoAlerts: true }, emailSettings: {}, opensquatUsage: { count: 0 }, opensquatEnabled: true });
  const say = () => Object.values(m.sources()).map(([, words]) => words).join(', ');
  assert.strictEqual(say(), 'no answer yet, watching, off');
  Object.assign(m, { isConnected: true, opensquatUsage: { count: 5 } });
  assert.strictEqual(say(), 'reading, used up for today, off');
  Object.assign(m, { certstreamPaused: true, opensquatEnabled: false });
  assert.strictEqual(say(), 'paused, turned off, off');
  m.monitoredDomains = [];
  assert.strictEqual(say(), 'waiting for a word, turned off, off');
});

test('the closest of several words is the one named', () => {
  assert.strictEqual(judge('bluedhow1.example', 'bluedhow', 'hamoor'), 'substring bluedhow 90');
  assert.strictEqual(judge('blu3dhow.example', 'hamoor', 'bluedhow'), 'similar bluedhow 88');
});

test('a newly registered name is judged like the name in a certificate', () => {
  const kept = [], shown = [];
  const m = Object.assign(monitor(['hamoor']), {
    threatHistory: [], stats: { opensquatFound: 0 },
    addToOpensquatFeed: (name, word, score, level, type) => shown.push(`${name} ${type} ${Math.round(score * 100)} ${level}`),
    addThreat: (threat) => kept.push(`${threat.domain} ${threat.matchType} ${threat.threatLevel}`), updateStats() {},
  });
  m.processOpensquatResults({ domains: ['hamoorlogin.example', 'hamoor-gifts.example', 'ham0or.example', 'hammock-shop.example'] }, 'hamoor');
  // a word that runs into another was judged by its length before, 55%, and never reached the list
  assert.deepStrictEqual(kept, ['hamoorlogin.example substring high', 'hamoor-gifts.example substring high', 'ham0or.example similar medium']);
  assert.strictEqual(shown.length, 4);
  assert.strictEqual(shown[3], 'hammock-shop.example similar 57 low');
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
  const page = { head: { appendChild: (script) => { asked.push(script.src); setImmediate(script.onload); } }, createElement: () => ({}) };
  const { Monitor } = vm.runInNewContext(`${read('match.js')}; ${read('app.js').split('// Initialize the application')[0]}; ({ Monitor: PhishingMonitor })`,
    { document: page, window: { location: { href: '' } }, console, emailjs: { init: (key) => sent.push(key), send: async (service) => sent.push(service) } });
  const m = Object.assign(Object.create(Monitor.prototype), { stats: { alertsSent: 0 }, logActivity() {}, emailSettings: {} });
  const threat = { domain: 'hamoor-login.example', source: 'certstream', matchedKeyword: 'hamoor', threatLevel: 'high', similarity: 0.9, detectedAt: 0 };
  await m.sendAlert(threat);
  assert.deepStrictEqual(asked, []);
  m.emailSettings = { serviceId: 'service', templateId: 'template', publicKey: 'key', alertEmail: 'me@hamoor.example' };
  await m.sendAlert(threat);
  await m.sendAlert(threat);
  assert.deepStrictEqual(asked, ['https://cdn.emailjs.com/dist/email.min.js']);
  assert.deepStrictEqual(sent, ['key', 'service', 'key', 'service']);
  assert.strictEqual(m.stats.alertsSent, 2);
});
