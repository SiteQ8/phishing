// Asks the page's own code which names it keeps. Run with: node tests/match.test.js
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const assert = require('node:assert');

// the class without the line that starts it on the page
const code = readFileSync(join(__dirname, '..', 'docs', 'app.js'), 'utf8').split('// Initialize the application')[0];
const Monitor = vm.runInNewContext(`${code}; PhishingMonitor`);
const monitor = (words, similarityThreshold = 0.75) =>
  Object.assign(Object.create(Monitor.prototype), { monitoredDomains: words, appSettings: { similarityThreshold } });
const judge = (name, ...words) => {
  const m = monitor(words).isDomainMatch(name);
  return m.match ? `${m.type} ${m.keyword} ${Math.round(m.score * 100)}` : 'no';
};

test('a changed letter in a short word is seen, whatever the ending', () => {
  for (const name of ['paypa1.com', 'paypa1.com.kw', 'www.paypa1.com', 'paypa1.account-update.example', 'paypa1-secure.com', 'secure-paypa1.net', 'paypl.com']) {
    assert.strictEqual(judge(name, 'paypal'), 'similar paypal 83', name);
  }
  assert.strictEqual(judge('sodu.com', 'sadu'), 'similar sadu 75');
});

test('a name that holds the word is still counted as holding it', () => {
  assert.strictEqual(judge('paypal.com', 'paypal'), 'substring paypal 90');
  assert.strictEqual(judge('secure-paypal-login.com', 'paypal'), 'substring paypal 90');
});

test('other names stay out', () => {
  for (const name of ['example.com', 'mail.example.org', 'palace.com', 'payments.example.com', 'com.kw']) assert.strictEqual(judge(name, 'paypal'), 'no', name);
  assert.strictEqual(monitor(['paypal'], 0.9).isDomainMatch('paypa1.com').match, false);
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
  assert.strictEqual(judge('contoso1.com', 'contoso', 'paypal'), 'substring contoso 90');
  assert.strictEqual(judge('cont0so.com', 'paypal', 'contoso'), 'similar contoso 86');
});
