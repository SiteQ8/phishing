// Phishing Monitor: reads the new certificates and keeps the names that stand close to a watched word.
// logs.js brings the certificates, and match.js says how a name stands to a word.

const LEVEL = { high: 'High', medium: 'Medium', low: 'Low' };
const HOW = { exact: 'Is the same as', substring: 'Contains', similar: 'Is close to', disguised: 'Has a letter of another alphabet in' };
const MINUTE = 60 * 1000, DAY = 24 * 60 * MINUTE;
const NEW = 30 * DAY;          // a domain younger than this is called new
const EMAILS_AN_HOUR = 10;
const EXAMPLE = `
    <div class="example">
        <div class="threat-item threat-high">
            <div class="threat-domain"><mark>mybrand</mark>-login-verify.example</div>
            <div class="threat-details">Contains mybrand. Domain registered 2 days ago</div>
            <div class="level">High</div>
        </div>
    </div>
    <p class="empty">This is an example of a result. Add a word of yours to start.</p>`;

const byId = (id) => document.getElementById(id);
const pause = (ms) => new Promise((done) => setTimeout(done, ms));
const clock = (time) => new Date(time).toLocaleTimeString('en-GB', { timeStyle: 'short' });
const longDate = (time) => new Date(time).toLocaleDateString('en-GB', { dateStyle: 'long' });

class PhishingMonitor {
    constructor() {
        this.logs = new CertificateLogs({
            found: (certificate) => this.judgeCertificate(certificate),
            state: (state) => this.logsSay(state),
            missed: (from, to) => this.logActivity(`The page slept, and what was issued from ${clock(from)} to ${clock(to)} was not read`, 'warning')
        });
        this.logsState = '';            // reading, silent, or nothing yet
        this.paused = false;
        this.read = { count: 0, last: 0 };
        this.stats = { found: 0, fresh: 0, alertsSent: 0 };
        this.waiting = new Map();       // names that wait for their issuer and dates, each with the way to ask
        this.emailTimes = [];
        this.activeFilter = 'all';

        this.storageKeys = {
            monitoredDomains: 'enhanced_monitor_domains',
            emailSettings: 'enhanced_monitor_email',
            threatHistory: 'enhanced_monitor_threats',
            appSettings: 'enhanced_monitor_settings'
        };

        this.loadStoredData();
        this.setupEventListeners();
        this.updateDomainsDisplay();
        this.updateThreatsDisplay();
        this.followLogs();
        setInterval(() => this.showReading(), 1000);
    }

    loadStoredData() {
        const kept = (key, otherwise) => JSON.parse(localStorage.getItem(this.storageKeys[key])) || otherwise;
        this.monitoredDomains = kept('monitoredDomains', []);
        this.emailSettings = kept('emailSettings', {});
        this.threatHistory = kept('threatHistory', []);
        this.appSettings = { similarityThreshold: 0.75, autoAlerts: true, soundAlerts: true, askDates: true, ...kept('appSettings', {}) };
    }

    save(key) {
        try {
            localStorage.setItem(this.storageKeys[key], JSON.stringify(this[key]));
        } catch {
            this.logActivity('This browser has no room left, so what is found now is lost when you close the page', 'error');
        }
    }

    setupEventListeners() {
        byId('domain-form').addEventListener('submit', (e) => { e.preventDefault(); this.addDomain(); });
        byId('domain-input').addEventListener('input', () => this.sayAtWord(''));
        byId('pause').addEventListener('click', () => this.togglePause());

        byId('settings-btn').addEventListener('click', () => this.showModal('settings-modal'));
        byId('close-settings').addEventListener('click', () => this.hideModal('settings-modal'));
        byId('close-threat-detail').addEventListener('click', () => this.hideModal('threat-detail-modal'));
        document.querySelectorAll('.modal-backdrop').forEach((b) => b.addEventListener('click', () => this.hideModal(b.closest('.modal').id)));
        document.addEventListener('keydown', (e) => { if (e.key === 'Escape') document.querySelectorAll('.modal').forEach((m) => this.hideModal(m.id)); });
        document.querySelectorAll('.tab-btn').forEach((b) => b.addEventListener('click', () => this.switchTab(b.dataset.tab)));
        document.querySelectorAll('.filter-btn').forEach((b) => b.addEventListener('click', () => this.setThreatFilter(b.dataset.filter)));

        byId('similarity-threshold').addEventListener('input', (e) => {
            byId('threshold-value').textContent = Math.round(e.target.value * 100) + '%';
            this.appSettings.similarityThreshold = parseFloat(e.target.value);
            this.save('appSettings');
        });
        for (const [id, setting] of [['auto-alerts', 'autoAlerts'], ['sound-alerts', 'soundAlerts'], ['ask-dates', 'askDates']]) {
            byId(id).addEventListener('change', (e) => {
                this.appSettings[setting] = e.target.checked;
                this.save('appSettings');
                this.updateSources();
            });
        }

        byId('email-settings-form').addEventListener('submit', (e) => { e.preventDefault(); this.saveEmailSettings(); });
        byId('test-email').addEventListener('click', () => this.sendTestEmail());

        byId('export-data').addEventListener('click', () => this.exportData('all'));
        for (const what of ['threats', 'domains', 'logs']) byId(`export-${what}`).addEventListener('click', () => this.exportData(what));
        byId('clear-all-data').addEventListener('click', () => this.clearAllData());
    }

    // ---- The certificates ----

    // The logs are read only while there is a word on the list
    followLogs() {
        if (this.monitoredDomains.length && !this.paused) {
            this.logs.start();
        } else {
            this.logs.stop();
            this.logsState = '';
        }
        this.updateSources();
    }

    logsSay(state) {
        if (state === this.logsState) return;
        if (state === 'silent') this.logActivity('The certificate logs do not answer. The page keeps trying', 'error');
        else this.logActivity('Reading new certificates', 'success');
        this.logsState = state;
        this.updateSources();
    }

    judgeCertificate({ names, time, log, index }) {
        this.read.count++;
        this.read.last = Math.max(this.read.last, time);
        const seen = new Set(); // hamoor.example and www.hamoor.example are one find
        for (const written of names) {
            const name = written.replace(/^\*\./, '').toLowerCase();
            const domain = Match.domain(name);
            if (seen.has(domain)) continue;
            const read = CertificateLogs.read(name); // xn--ngbrx.example reads عرب.example
            const match = this.isDomainMatch(read);
            if (!match.match) continue;
            // a letter from another alphabet inside a word in Latin letters is there to deceive the eye
            if (match.type === 'similar' && /^[a-z0-9-]+$/.test(match.keyword) && /[^\p{Script=Latin}\p{N}.-]/u.test(read)) match.type = 'disguised';
            seen.add(domain);
            this.keep(name, match, { log: log.name, names: names.length }, () => this.logs.details({ log, index }), read);
        }
    }

    isDomainMatch(name) {
        let best = { match: false, score: 0, type: 'none', keyword: '' };
        for (const word of this.monitoredDomains) {
            const { score, type } = Match.compare(name, word);
            if (type === 'similar' && score < this.appSettings.similarityThreshold) continue;
            if (score > best.score) best = { match: true, score, type, keyword: word };
        }
        return best;
    }

    // ---- The names found ----

    keep(name, match, certificate, readCertificate, read = name) {
        // a certificate is renewed every few weeks, and a name you have looked at does not come back with it
        if (this.threatHistory.some((t) => t.domain === name)) return;
        const threat = {
            id: Date.now() + Math.random(),
            domain: name,
            ...(read !== name && { read }),
            detectedAt: new Date().toISOString(),
            threatLevel: match.type === 'disguised' ? 'high' : Match.level(match.score),
            similarity: match.score,
            matchedKeyword: match.keyword,
            matchType: match.type,
            certificate,
            status: 'active'
        };
        this.threatHistory.unshift(threat);
        this.threatHistory.length = Math.min(this.threatHistory.length, 1000);
        this.stats.found++;
        this.save('threatHistory');
        this.updateThreatsDisplay();
        this.logActivity(`Found ${read}, ${threat.threatLevel} risk`, 'error');
        if (this.appSettings.soundAlerts) this.playNotificationSound();
        if (this.appSettings.autoAlerts && this.emailSettings.serviceId) this.sendAlert(threat);

        this.waiting.set(threat, readCertificate);
        this.askNext();
    }

    // Who issued the certificate and when the domain was registered come after the name itself:
    // one name every two seconds, and the newest first, because it stands at the top
    async askNext() {
        if (this.asking) return;
        this.asking = true;
        while (this.waiting.size) {
            await this.complete([...this.waiting.keys()].pop());
            await pause(2000);
        }
        this.asking = false;
    }

    async complete(threat) {
        const readCertificate = this.waiting.get(threat);
        this.waiting.delete(threat);
        const [certificate, registration] = await Promise.allSettled([
            readCertificate(),
            this.appSettings.askDates ? this.registration(Match.domain(threat.domain)) : null
        ]);
        if (certificate.value) Object.assign(threat.certificate, certificate.value);
        if (registration.value) threat.registration = registration.value;
        if (this.isNewDomain(threat)) this.stats.fresh++;
        this.save('threatHistory');
        this.updateThreatsDisplay();
    }

    // Every ending has a registry, and IANA keeps the list of those that answer in public (RFC 9224).
    // Of the Arabian Gulf only .bh is on it, so a name under .kw shows no date.
    async registries() {
        if (!this.registryList) {
            const { services } = await (await fetch('https://data.iana.org/rdap/dns.json')).json();
            this.registryList = new Map(services.flatMap(([endings, addresses]) => endings.map((ending) => [ending, addresses.find((a) => a.startsWith('https:'))])));
        }
        return this.registryList;
    }

    async registration(domain) {
        const registry = (await this.registries()).get(domain.split('.').pop());
        if (!registry) return null;
        const answer = await fetch(`${registry}domain/${encodeURIComponent(domain)}`, { signal: AbortSignal.timeout(20000) });
        if (!answer.ok) return null;
        const { events = [] } = await answer.json();
        const date = events.find((e) => e.eventAction === 'registration')?.eventDate;
        return date ? { domain, date } : null;
    }

    isNewDomain({ registration }) {
        return !!registration && Date.now() - Date.parse(registration.date) < NEW;
    }

    // Today, yesterday, a number of days, and after two months the year is enough
    since(date) {
        const days = Math.floor((Date.now() - Date.parse(date)) / DAY);
        return days < 1 ? 'today' : days === 1 ? 'yesterday' : days <= 60 ? `${days} days ago` : `in ${new Date(date).getFullYear()}`;
    }

    about(threat) {
        const facts = [`${HOW[threat.matchType] || 'Matches'} ${threat.matchedKeyword}`];
        if (threat.read) facts.push(`Written as ${threat.domain}`);
        if (threat.registration) facts.push(`Domain registered ${this.since(threat.registration.date)}`);
        if (threat.certificate?.issuer) facts.push(`Certificate from ${threat.certificate.issuer.split(', ')[0]}`);
        const today = new Date(threat.detectedAt).toDateString() === new Date().toDateString();
        facts.push(today ? `Found at ${clock(threat.detectedAt)}` : `Found on ${longDate(threat.detectedAt)}`);
        return facts.join('. ');
    }

    updateThreatsDisplay() {
        const active = this.threatHistory.filter((t) => t.status === 'active');
        const shown = active.filter((t) => this.activeFilter === 'all' || (this.activeFilter === 'high' ? t.threatLevel === 'high' : this.isNewDomain(t)));
        const list = byId('threats-list');
        byId('threat-count').textContent = shown.length;
        byId('found-count').textContent = this.stats.found;
        byId('fresh-count').textContent = this.stats.fresh;
        byId('total-threats').textContent = active.length;
        byId('alerts-sent').textContent = this.stats.alertsSent;

        if (!shown.length) {
            list.innerHTML = this.threatHistory.length || this.monitoredDomains.length
                ? '<p class="empty">Nothing here yet. The page keeps looking while it is open.</p>'
                : EXAMPLE;
            return;
        }
        list.innerHTML = shown.slice(0, 20).map((threat) => `
            <div class="threat-item threat-${esc(threat.threatLevel)}" data-id="${esc(threat.id)}">
                <div class="threat-domain"><bdi>${Match.marked(threat.read || threat.domain, threat.matchedKeyword, threat.similarity)}</bdi></div>
                <div class="threat-details">${esc(this.about(threat))}</div>
                <div class="level">${LEVEL[threat.threatLevel]}</div>
                <button type="button" class="dismiss" aria-label="Dismiss ${esc(threat.domain)}">Dismiss</button>
            </div>
        `).join('');
        list.querySelectorAll('.threat-item').forEach((row) => {
            const threat = this.threatHistory.find((t) => String(t.id) === row.dataset.id);
            row.addEventListener('click', () => this.showThreatDetail(threat));
            row.querySelector('.dismiss').addEventListener('click', (e) => { e.stopPropagation(); this.dismissThreat(threat); });
        });
    }

    setThreatFilter(filter) {
        this.activeFilter = filter;
        document.querySelectorAll('.filter-btn').forEach((b) => b.classList.toggle('active', b.dataset.filter === filter));
        this.updateThreatsDisplay();
    }

    dismissThreat(threat) {
        threat.status = 'dismissed';
        this.save('threatHistory');
        this.updateThreatsDisplay();
        this.logActivity(`Dismissed ${threat.domain}`, 'info');
    }

    async showThreatDetail(threat) {
        this.opened = threat;
        this.writeDetail(threat);
        this.showModal('threat-detail-modal');
        if (!this.waiting.has(threat)) return;
        await this.complete(threat); // this one is wanted now
        if (this.opened === threat) this.writeDetail(threat);
    }

    writeDetail(threat) {
        const { certificate = {}, registration } = threat;
        const facts = [
            ['Name', threat.read || threat.domain],
            ['Written as', threat.read && threat.domain],
            ['Risk', LEVEL[threat.threatLevel]],
            ['Your word', threat.matchedKeyword],
            ['Alike', Math.round(threat.similarity * 100) + '%'],
            ['Found at', new Date(threat.detectedAt).toLocaleString('en-GB', { dateStyle: 'long', timeStyle: 'short' })],
            ['Domain', registration && `${registration.domain}, registered on ${longDate(registration.date)}`],
            ['Issued by', certificate.issuer],
            ['Valid from', certificate.from && longDate(certificate.from)],
            ['Valid until', certificate.until && longDate(certificate.until)],
            ['Other names on it', certificate.names > 1 && certificate.names - 1],
            ['Serial number', certificate.serial],
            ['Read in', certificate.log]
        ].filter(([, value]) => value);
        byId('threat-detail-content').innerHTML = `<dl class="facts">${facts.map(([term, value]) => `<dt>${term}</dt><dd>${esc(value)}</dd>`).join('')}</dl>`;
    }

    // ---- The words ----

    addDomain() {
        const input = byId('domain-input');
        const word = input.value.trim().toLowerCase();
        if (!word) return;
        if (!/^[\p{L}\p{N}][\p{L}\p{M}\p{N}-]*$/u.test(word)) {
            this.sayAtWord(word.includes('.') ? `Not added. Write ${word.split('.')[0] || 'the word'}, with no dot and no ending.` : 'Not added. Use letters, digits and hyphens.');
            return;
        }
        if (this.monitoredDomains.includes(word)) {
            this.sayAtWord(`${word} is already on the list.`);
            return;
        }
        this.monitoredDomains.push(word);
        input.value = '';
        this.sayAtWord('');
        this.logActivity(`Added ${word}`, 'success');
        this.wordsChanged();
    }

    removeDomain(word) {
        this.monitoredDomains = this.monitoredDomains.filter((w) => w !== word);
        this.logActivity(`Removed ${word}`, 'info');
        this.wordsChanged();
    }

    wordsChanged() {
        this.save('monitoredDomains');
        this.updateDomainsDisplay();
        this.updateThreatsDisplay();
        this.followLogs();
    }

    sayAtWord(text) {
        byId('domain-said').textContent = text;
    }

    updateDomainsDisplay() {
        byId('domains-count').textContent = this.monitoredDomains.length;
        byId('domains-list').innerHTML = this.monitoredDomains.map((word) => `
            <li class="domain-item">
                <span class="domain-name">${esc(word)}</span>
                <button type="button" class="remove-domain" aria-label="Remove ${esc(word)}">Remove</button>
            </li>
        `).join('');
        byId('domains-list').querySelectorAll('.remove-domain').forEach((b, i) => {
            const word = this.monitoredDomains[i];
            b.addEventListener('click', () => this.removeDomain(word));
        });
    }

    togglePause() {
        this.paused = !this.paused;
        byId('pause').textContent = this.paused ? 'Resume' : 'Pause';
        this.logActivity(this.paused ? 'Paused. What is issued now is not read' : 'Resumed', 'info');
        this.followLogs();
    }

    // ---- What the page says about itself ----

    sources() {
        const { serviceId, templateId, publicKey, alertEmail } = this.emailSettings;
        return {
            logs: !this.monitoredDomains.length ? ['off', 'waiting for a word']
                : this.paused ? ['warn', 'paused']
                : { reading: ['on', 'reading'], silent: ['warn', 'no answer, trying again'] }[this.logsState] || ['off', 'connecting'],
            email: this.appSettings.autoAlerts && serviceId && templateId && publicKey && alertEmail ? ['on', 'on'] : ['off', 'off']
        };
    }

    updateSources() {
        for (const [name, [state, text]] of Object.entries(this.sources())) {
            byId(`${name}-status`).className = state;
            byId(`${name}-status`).textContent = text;
        }
    }

    showReading() {
        byId('read-count').textContent = this.read.count.toLocaleString('en-GB');
        byId('read-last').textContent = this.read.last ? new Date(this.read.last).toLocaleTimeString('en-GB') : 'none yet';
    }

    logActivity(message, type = 'info') {
        const feed = byId('activity-feed');
        const item = document.createElement('div');
        item.className = `activity-item activity-${type}`;
        item.innerHTML = `
            <span class="activity-time">${clock(Date.now())}</span>
            <span class="activity-message">${esc(message)}</span>
        `;
        feed.prepend(item);
        while (feed.children.length > 50) feed.lastChild.remove();
    }

    playNotificationSound() {
        if (Date.now() - (this.rang || 0) < 3000) return;
        this.rang = Date.now();
        try {
            const audio = new AudioContext();
            const tone = audio.createOscillator(), volume = audio.createGain(), now = audio.currentTime;
            tone.connect(volume).connect(audio.destination);
            tone.frequency.setValueAtTime(800, now);
            tone.frequency.setValueAtTime(600, now + 0.1);
            volume.gain.setValueAtTime(0.3, now);
            volume.gain.setValueAtTime(0, now + 0.2);
            tone.start(now);
            tone.stop(now + 0.2);
        } catch {
            // a browser without sound still shows the name
        }
    }

    // ---- Settings ----

    showModal(id) {
        byId(id).classList.remove('hidden');
        if (id !== 'settings-modal') return;
        byId('similarity-threshold').value = this.appSettings.similarityThreshold;
        byId('threshold-value').textContent = Math.round(this.appSettings.similarityThreshold * 100) + '%';
        byId('auto-alerts').checked = this.appSettings.autoAlerts;
        byId('sound-alerts').checked = this.appSettings.soundAlerts;
        byId('ask-dates').checked = this.appSettings.askDates;
        for (const [id, field] of [['emailjs-service', 'serviceId'], ['emailjs-template', 'templateId'], ['emailjs-key', 'publicKey'], ['alert-email', 'alertEmail']]) {
            byId(id).value = this.emailSettings[field] || '';
        }
    }

    hideModal(id) {
        byId(id).classList.add('hidden');
    }

    switchTab(tab) {
        document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
        document.querySelectorAll('.tab-content').forEach((c) => c.classList.toggle('active', c.id === `${tab}-tab`));
    }

    saveEmailSettings() {
        this.emailSettings = {
            serviceId: byId('emailjs-service').value.trim(),
            templateId: byId('emailjs-template').value.trim(),
            publicKey: byId('emailjs-key').value.trim(),
            alertEmail: byId('alert-email').value.trim()
        };
        this.save('emailSettings');
        this.updateSources();
        this.sayAtEmail('Saved the email settings', 'success');
    }

    // The log is behind the settings, so the answer is written under the buttons too
    sayAtEmail(text, type) {
        byId('email-said').textContent = `${text}.`;
        this.logActivity(text, type);
    }

    // The script of EmailJS comes from outside, so it is fetched when the first email has to go and not before
    async emailScript() {
        this.emailReady = this.emailReady || new Promise((resolve, reject) => {
            const script = document.createElement('script');
            script.src = 'https://cdn.emailjs.com/dist/email.min.js';
            script.onload = resolve;
            script.onerror = () => reject(new Error('The EmailJS script did not load'));
            document.head.appendChild(script);
        });
        try {
            await this.emailReady;
        } catch (error) {
            this.emailReady = null;     // blocked or offline: the next email asks again
            throw error;
        }
        emailjs.init(this.emailSettings.publicKey);
    }

    async sendEmail(fields) {
        await this.emailScript();
        await emailjs.send(this.emailSettings.serviceId, this.emailSettings.templateId, {
            to_email: this.emailSettings.alertEmail,
            detection_time: new Date().toLocaleString(),
            dashboard_url: window.location.href,
            ...fields
        });
    }

    async sendAlert(threat) {
        if (!this.emailSettings.serviceId || !this.emailSettings.alertEmail) return;
        // a word that is too common would empty your EmailJS account in an hour
        this.emailTimes = this.emailTimes.filter((time) => Date.now() - time < 60 * MINUTE);
        if (this.emailTimes.length >= EMAILS_AN_HOUR) {
            this.logActivity(`${EMAILS_AN_HOUR} emails were sent in the last hour, so ${threat.domain} is only on the list`, 'warning');
            return;
        }
        this.emailTimes.push(Date.now());
        try {
            await this.sendEmail({
                threat_domain: threat.domain,
                source: 'a certificate',
                matched_keyword: threat.matchedKeyword,
                threat_level: threat.threatLevel.toUpperCase(),
                similarity_score: Math.round(threat.similarity * 100) + '%'
            });
            this.stats.alertsSent++;
            this.updateThreatsDisplay();
            this.logActivity(`Sent an email about ${threat.domain}`, 'success');
        } catch (error) {
            this.logActivity('The email was not sent', 'error');
            console.error('Email error:', error);
        }
    }

    async sendTestEmail() {
        if (!this.emailSettings.serviceId || !this.emailSettings.alertEmail) {
            this.sayAtEmail('Fill in the email settings and save them first', 'error');
            return;
        }
        try {
            await this.sendEmail({ threat_domain: 'mybrand-login-verify.example', source: 'test', matched_keyword: 'mybrand', threat_level: 'TEST', similarity_score: '90%' });
            this.sayAtEmail('The test email was sent', 'success');
        } catch (error) {
            this.sayAtEmail('The test email was not sent', 'error');
            console.error('Test email error:', error);
        }
    }

    // ---- What is kept ----

    exportData(what) {
        const logs = [...document.querySelectorAll('.activity-item')].map((item) => ({
            time: item.querySelector('.activity-time').textContent,
            message: item.querySelector('.activity-message').textContent
        }));
        const [filename, data] = {
            threats: ['names_found.json', this.threatHistory],
            domains: ['words.json', this.monitoredDomains],
            logs: ['what_happened.json', logs],
            all: ['phishing_monitor_export.json', { exportTime: new Date().toISOString(), domains: this.monitoredDomains, threats: this.threatHistory, settings: this.appSettings, certificatesRead: this.read.count }]
        }[what];
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
        link.download = filename;
        link.click();
        URL.revokeObjectURL(link.href);
        this.logActivity(`Saved ${filename}`, 'info');
    }

    clearAllData() {
        if (!confirm('Delete your words, results and settings from this browser? They cannot be brought back.')) return;
        Object.keys(localStorage).filter((key) => key.startsWith('enhanced_monitor_')).forEach((key) => localStorage.removeItem(key));
        this.waiting.clear();
        this.read = { count: 0, last: 0 };
        this.stats = { found: 0, fresh: 0, alertsSent: 0 };
        this.loadStoredData();
        this.showModal('settings-modal');
        this.updateDomainsDisplay();
        this.updateThreatsDisplay();
        this.followLogs();
        this.logActivity('Everything was deleted from this browser', 'warning');
    }
}

// Initialize the application
const monitor = new PhishingMonitor();
