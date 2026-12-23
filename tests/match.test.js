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
    threatHistory: [], stats: { opensquatFound: 0 }, similarityThresholds: { high: 0.9, medium: 0.75, low: 0.6 },
    addToOpensquatFeed: (name, word, score, level, type) => shown.push(`${name} ${type} ${Math.round(score * 100)} ${level}`),
    addThreat: (threat) => kept.push(`${threat.domain} ${threat.matchType} ${threat.threatLevel}`), updateStats() {},
  });
  m.processOpensquatResults({ domains: ['hamoorlogin.example', 'hamoor-gifts.example', 'ham0or.example', 'hammock-shop.example'] }, 'hamoor');
  // a word that runs into another was judged by its length before, 55%, and never reached the list
  assert.deepStrictEqual(kept, ['hamoorlogin.example substring high', 'hamoor-gifts.example substring high', 'ham0or.example similar medium']);
  assert.strictEqual(shown.length, 4);
  assert.strictEqual(shown[3], 'hammock-shop.example similar 57 low');
});
