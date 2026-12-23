// The page's own code for the tests, without the line that starts it on the page
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const vm = require('node:vm');

const read = (file) => readFileSync(join(__dirname, '..', 'docs', file), 'utf8');
const app = read('app.js').split('// Initialize the application')[0];
const page = (globals = {}) => vm.runInNewContext(
  `${read('match.js')}; ${read('logs.js')}; ${app}; ({ Monitor: PhishingMonitor, Match, CertificateLogs })`,
  { console, setTimeout, TextDecoder, AbortSignal, Uint8Array, ...globals });

module.exports = { read, page };
