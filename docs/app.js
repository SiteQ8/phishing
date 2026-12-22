// Phishing Monitor: reads two feeds and keeps the names that carry a watched word

// names and issuers come from strangers, so nothing from a feed reaches the page unescaped
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const LEVEL = { high: 'High', medium: 'Medium', low: 'Low' };
const SOURCE = { certstream: 'a certificate', opensquat: 'the newly registered names' };
const HOW = { exact: 'Is the same as', substring: 'Contains', similar: 'Is close to', opensquat: 'Is close to' };
const EXAMPLE = `
    <div class="example">
        <div class="threat-item threat-high">
            <div class="threat-domain">mybrand-login-verify.example</div>
            <div class="threat-details">Contains mybrand, from a certificate</div>
            <div class="level">High</div>
        </div>
    </div>
    <p class="empty">This is an example of a result. Add a word of yours to start.</p>`;

class PhishingMonitor {
    constructor() {
        // Application state
        this.ws = null;
        this.isConnected = false;
        this.isPaused = false;
        
        // Feed-specific state
        this.certstreamPaused = false;
        this.opensquatEnabled = true;
        this.opensquatInterval = 20; // minutes
        this.opensquatTimer = null;
        
        // Statistics
        this.stats = {
            certsProcessed: 0,
            certstreamMatched: 0,
            opensquatFound: 0,
            totalThreats: 0,
            alertsSent: 0
        };

        // Data storage
        this.storageKeys = {
            monitoredDomains: 'enhanced_monitor_domains',
            emailSettings: 'enhanced_monitor_email',
            threatHistory: 'enhanced_monitor_threats',
            appSettings: 'enhanced_monitor_settings',
            opensquatUsage: 'enhanced_monitor_opensquat_usage',
            certstreamData: 'enhanced_monitor_certstream',
            opensquatData: 'enhanced_monitor_opensquat_data'
        };

        // Configuration
        this.certstreamUrl = 'wss://certstream.calidog.io/';
        this.opensquatApi = 'https://api.domainsec.io/v1/free/keyword/';
        this.similarityThresholds = {
            high: 0.9,
            medium: 0.75,
            low: 0.6
        };

        // Active filter for threats display
        this.activeFilter = 'all';

        this.init();
    }

    init() {
        this.loadStoredData();
        this.setupEventListeners();
        this.setupEmailJS();
        this.resetDailyUsage();
        this.updateUI();
        this.followCertstream();
        this.startOpensquatMonitoring();
    }

    loadStoredData() {
        // Load monitored domains
        this.monitoredDomains = JSON.parse(
            localStorage.getItem(this.storageKeys.monitoredDomains) || '[]'
        );

        // Load email settings
        this.emailSettings = JSON.parse(
            localStorage.getItem(this.storageKeys.emailSettings) || '{}'
        );

        // Load threat history
        this.threatHistory = JSON.parse(
            localStorage.getItem(this.storageKeys.threatHistory) || '[]'
        );

        // Load app settings
        this.appSettings = JSON.parse(
            localStorage.getItem(this.storageKeys.appSettings) || 
            '{"similarityThreshold": 0.75, "autoAlerts": true, "soundAlerts": true, "certstreamFiltering": true}'
        );

        this.opensquatEnabled = this.appSettings.opensquatEnabled !== false;
        this.opensquatInterval = this.appSettings.opensquatInterval || 20;

        // Load opensquat usage
        this.opensquatUsage = JSON.parse(
            localStorage.getItem(this.storageKeys.opensquatUsage) || 
            '{"count": 0, "date": "", "lastCheck": ""}'
        );

        // Load feed data
        this.certstreamData = JSON.parse(
            localStorage.getItem(this.storageKeys.certstreamData) || '[]'
        );
        
        this.opensquatData = JSON.parse(
            localStorage.getItem(this.storageKeys.opensquatData) || '[]'
        );
    }

    saveData(key, data) {
        localStorage.setItem(key, JSON.stringify(data));
    }

    setupEventListeners() {
        // Domain form submission
        document.getElementById('domain-form').addEventListener('submit', (e) => {
            e.preventDefault();
            this.addDomain();
        });
        document.getElementById('domain-input').addEventListener('input', () => this.sayAtWord(''));

        // Settings modal
        document.getElementById('settings-btn').addEventListener('click', () => {
            this.showModal('settings-modal');
        });

        document.getElementById('close-settings').addEventListener('click', () => {
            this.hideModal('settings-modal');
        });

        // Threat detail modal
        document.getElementById('close-threat-detail').addEventListener('click', () => {
            this.hideModal('threat-detail-modal');
        });

        // Modal backdrop clicks
        document.querySelectorAll('.modal-backdrop').forEach(backdrop => {
            backdrop.addEventListener('click', (e) => {
                const modal = e.target.closest('.modal');
                this.hideModal(modal.id);
            });
        });

        // Settings tabs
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                this.switchTab(e.target.dataset.tab);
            });
        });

        // Email settings form
        document.getElementById('email-settings-form').addEventListener('submit', (e) => {
            e.preventDefault();
            this.saveEmailSettings();
        });

        // Test email button
        document.getElementById('test-email').addEventListener('click', () => {
            this.sendTestEmail();
        });

        // Feed controls
        document.getElementById('pause-certstream').addEventListener('click', () => {
            this.toggleCertstreamFeed();
        });

        document.getElementById('clear-certstream').addEventListener('click', () => {
            this.clearCertstreamFeed();
        });

        document.getElementById('refresh-opensquat').addEventListener('click', () => {
            this.manualOpensquatCheck();
        });

        document.getElementById('clear-opensquat').addEventListener('click', () => {
            this.clearOpensquatFeed();
        });

        // Threat filters
        document.querySelectorAll('.filter-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                this.setThreatFilter(e.target.dataset.filter);
            });
        });

        // Settings controls
        document.getElementById('similarity-threshold').addEventListener('input', (e) => {
            document.getElementById('threshold-value').textContent = 
                Math.round(e.target.value * 100) + '%';
            this.appSettings.similarityThreshold = parseFloat(e.target.value);
            this.saveData(this.storageKeys.appSettings, this.appSettings);
        });

        document.getElementById('opensquat-interval').addEventListener('change', (e) => {
            this.opensquatInterval = parseInt(e.target.value);
            this.appSettings.opensquatInterval = this.opensquatInterval;
            this.saveData(this.storageKeys.appSettings, this.appSettings);
            this.restartOpensquatMonitoring();
        });

        // Checkbox settings
        ['auto-alerts', 'sound-alerts', 'certstream-filtering', 'opensquat-enabled'].forEach(id => {
            document.getElementById(id).addEventListener('change', (e) => {
                const setting = id.replace(/-(\w)/g, (_, c) => c.toUpperCase());
                this.appSettings[setting] = e.target.checked;
                if (id === 'opensquat-enabled') {
                    this.opensquatEnabled = e.target.checked;
                    if (e.target.checked) {
                        this.startOpensquatMonitoring();
                    } else {
                        this.stopOpensquatMonitoring();
                    }
                }
                this.saveData(this.storageKeys.appSettings, this.appSettings);
                this.followCertstream();
            });
        });

        // Export buttons
        ['export-threats', 'export-certstream', 'export-opensquat', 'export-domains', 'export-logs'].forEach(id => {
            document.getElementById(id).addEventListener('click', () => {
                const type = id.replace('export-', '');
                this.exportData(type);
            });
        });

        document.getElementById('export-data').addEventListener('click', () => {
            this.exportData('all');
        });

        document.getElementById('clear-all-data').addEventListener('click', () => {
            this.clearAllData();
        });

        document.getElementById('reset-usage').addEventListener('click', () => {
            this.resetOpensquatUsage();
        });
    }

    setupEmailJS() {
        // the script of EmailJS comes from outside and may be blocked
        if (this.emailSettings.publicKey && window.emailjs) {
            emailjs.init(this.emailSettings.publicKey);
        }
    }

    // The feed is open only while there is a word on the list and Settings allows it
    followCertstream() {
        const wanted = this.monitoredDomains.length > 0 && this.appSettings.certstreamFiltering;
        clearTimeout(this.certstreamRetry);
        if (wanted && !this.ws) this.connectToCertstream();
        if (!wanted && this.ws) {
            this.ws.onclose = null;
            this.ws.close();
            this.ws = null;
            this.isConnected = false;
        }
        this.updateSources();
    }

    connectToCertstream() {
        if (!this.certstreamSilent) this.logActivity('Connecting to the certificate feed', 'info');
        this.ws = new WebSocket(this.certstreamUrl);

        this.ws.onopen = () => {
            this.isConnected = true;
            this.certstreamSilent = false;
            this.updateSources();
            this.logActivity('Reading new certificates', 'success');
        };

        this.ws.onmessage = (event) => {
            if (!this.certstreamPaused) this.processCertificate(JSON.parse(event.data));
        };

        this.ws.onclose = () => {
            // said once, and not again at every try
            if (this.isConnected) this.logActivity('The certificate feed closed, trying again every 5 seconds', 'error');
            else if (!this.certstreamSilent) this.logActivity('The certificate feed does not answer, trying again every 5 seconds', 'error');
            this.certstreamSilent = true;
            this.isConnected = false;
            this.ws = null;
            this.updateSources();
            this.certstreamRetry = setTimeout(() => this.followCertstream(), 5000);
        };

        this.ws.onerror = (error) => console.error('WebSocket error:', error);
    }

    processCertificate(data) {
        if (data.message_type !== 'certificate_update') return;

        const cert = data.data;
        if (!cert.leaf_cert || !cert.leaf_cert.subject) return;

        const domains = cert.leaf_cert.all_domains || [];
        this.stats.certsProcessed++;

        domains.forEach(domain => {
            const cleanDomain = domain.replace(/^\*\./, '').toLowerCase();
            const matchResult = this.isDomainMatch(cleanDomain);
            if (matchResult.match) {
                this.stats.certstreamMatched++;
                this.addToCertstreamFeed(cleanDomain, cert, matchResult);
                this.checkForThreat(cleanDomain, 'certstream', matchResult, cert);
            }
        });

        this.updateStats();
    }

    isDomainMatch(certificateDomain) {
        let bestMatch = { match: false, score: 0, type: 'none', keyword: '' };

        for (const monitoredDomain of this.monitoredDomains) {
            // 1. Exact match
            if (certificateDomain === monitoredDomain) {
                return { match: true, score: 1.0, type: 'exact', keyword: monitoredDomain };
            }
            
            // 2. Substring match
            if (certificateDomain.includes(monitoredDomain) || monitoredDomain.includes(certificateDomain)) {
                const score = 0.9;
                if (score > bestMatch.score) {
                    bestMatch = { match: true, score, type: 'substring', keyword: monitoredDomain };
                }
                continue;
            }
            
            // 3. Similarity match (typosquatting detection)
            const similarity = this.nameSimilarity(certificateDomain, monitoredDomain);
            if (similarity >= this.appSettings.similarityThreshold && similarity > bestMatch.score) {
                bestMatch = { match: true, score: similarity, type: 'similar', keyword: monitoredDomain };
            }
        }

        return bestMatch;
    }

    // What stands before the ending is compared part by part, between dots and between hyphens,
    // so that .com and a long tail do not hide one changed letter. .com.kw is one ending.
    nameSimilarity(name, word) {
        const labels = name.split('.').filter(Boolean);
        const two = labels.length > 2 && labels[labels.length - 1].length === 2
            && /^(com|co|net|org|gov|edu|ac|mil|sch|ind)$/.test(labels[labels.length - 2]);
        const parts = labels.slice(0, two ? -2 : -1).flatMap(label => [label, ...label.split('-')]);
        return Math.max(0, ...parts.map(part => this.calculateLevenshteinSimilarity(part, word)));
    }

    calculateLevenshteinSimilarity(str1, str2) {
        const matrix = [];
        const len1 = str1.length;
        const len2 = str2.length;

        for (let i = 0; i <= len2; i++) {
            matrix[i] = [i];
        }

        for (let j = 0; j <= len1; j++) {
            matrix[0][j] = j;
        }

        for (let i = 1; i <= len2; i++) {
            for (let j = 1; j <= len1; j++) {
                if (str2.charAt(i - 1) === str1.charAt(j - 1)) {
                    matrix[i][j] = matrix[i - 1][j - 1];
                } else {
                    matrix[i][j] = Math.min(
                        matrix[i - 1][j - 1] + 1,
                        matrix[i][j - 1] + 1,
                        matrix[i - 1][j] + 1
                    );
                }
            }
        }

        const maxLength = Math.max(len1, len2);
        return maxLength === 0 ? 1 : (maxLength - matrix[len2][len1]) / maxLength;
    }

    addToCertstreamFeed(domain, cert, matchResult) {
        const feed = document.getElementById('certstream-feed');
        const entry = document.createElement('div');
        
        const threatLevel = this.calculateThreatLevel(matchResult.score);
        entry.className = `threat-item threat-${threatLevel} new-item`;
        
        const now = new Date().toLocaleTimeString('en-GB', { timeStyle: 'short' });
        const issuer = cert.leaf_cert.issuer ? cert.leaf_cert.issuer.CN || 'Unknown' : 'Unknown';
        
        entry.innerHTML = `
            <div class="threat-domain">${esc(domain)}</div>
            <div class="threat-details">${HOW[matchResult.type]} ${esc(matchResult.keyword)}, issued by ${esc(issuer)}, ${now}</div>
            <div class="level">${LEVEL[threatLevel]}</div>
        `;

        entry.addEventListener('click', () => {
            this.showThreatDetail({
                domain,
                source: 'certstream',
                matchResult,
                certificate: cert,
                detectedAt: now
            });
        });

        // Remove empty state if present
        const emptyState = feed.querySelector('.empty');
        if (emptyState) {
            emptyState.remove();
        }

        feed.insertBefore(entry, feed.firstChild);

        // Store in certstream data
        this.certstreamData.unshift({
            domain,
            matchResult,
            certificate: cert,
            timestamp: Date.now(),
            threatLevel
        });

        // Limit feed to 100 entries
        while (feed.children.length > 100) {
            feed.removeChild(feed.lastChild);
        }
        
        // Limit stored data
        if (this.certstreamData.length > 100) {
            this.certstreamData = this.certstreamData.slice(0, 100);
        }
        
        this.saveData(this.storageKeys.certstreamData, this.certstreamData);
    }

    startOpensquatMonitoring() {
        this.stopOpensquatMonitoring(); // Clear any existing timer
        if (!this.opensquatEnabled || this.monitoredDomains.length === 0) return;
        
        const intervalMs = this.opensquatInterval * 60 * 1000;
        
        // The first check comes after 30 seconds
        this.opensquatFirst = setTimeout(() => {
            this.performOpensquatCheck();
        }, 30000);
        
        // Set up periodic checks
        this.opensquatTimer = setInterval(() => {
            this.performOpensquatCheck();
        }, intervalMs);

        this.updateNextCheckTime(30000);
        this.logActivity(`Looking for newly registered names every ${this.opensquatInterval} minutes`, 'info');
    }

    stopOpensquatMonitoring() {
        clearTimeout(this.opensquatFirst);
        clearInterval(this.opensquatTimer);
        this.opensquatTimer = null;
        document.getElementById('next-check').textContent = this.opensquatEnabled ? 'when you add a word' : 'turned off';
    }

    restartOpensquatMonitoring() {
        this.stopOpensquatMonitoring();
        this.startOpensquatMonitoring();
    }

    async performOpensquatCheck() {
        if (!this.opensquatEnabled || this.monitoredDomains.length === 0) return;
        
        this.resetDailyUsage(); // the page may have been open since yesterday
        if (this.opensquatUsage.count >= 5) {
            this.logActivity('The 5 checks of today are used, so newly registered names wait until tomorrow', 'warning');
            this.updateNextCheckTime();
            return;
        }

        this.logActivity('Looking for newly registered names', 'info');
        
        for (const domain of this.monitoredDomains) {
            if (this.opensquatUsage.count >= 5) break;
            
            try {
                const response = await fetch(`${this.opensquatApi}${domain}`);
                if (response.ok) {
                    const data = await response.json();
                    this.processOpensquatResults(data, domain);
                    this.incrementOpensquatUsage();
                } else {
                    this.logActivity(`No answer for ${domain}, error ${response.status}`, 'error');
                }
                
                // Add delay between requests to be respectful
                await new Promise(resolve => setTimeout(resolve, 1000));
                
            } catch (error) {
                this.logActivity(`No answer for ${domain}: ${error.message}`, 'error');
                console.error('Opensquat API error:', error);
            }
        }
        
        this.opensquatUsage.lastCheck = new Date().toISOString();
        this.saveData(this.storageKeys.opensquatUsage, this.opensquatUsage);
        this.updateOpensquatUI();
        this.updateNextCheckTime();
    }

    processOpensquatResults(data, originalDomain) {
        if (!data.domains || data.domains.length === 0) return;

        data.domains.forEach(suspiciousDomain => {
            // Check if we already have this domain
            const existingThreat = this.threatHistory.find(t => 
                t.domain === suspiciousDomain && t.source === 'opensquat'
            );
            
            if (!existingThreat) {
                this.stats.opensquatFound++;
                const similarity = this.nameSimilarity(suspiciousDomain, originalDomain);
                const threatLevel = this.calculateThreatLevel(similarity);
                
                this.addToOpensquatFeed(suspiciousDomain, originalDomain, similarity, threatLevel);
                this.checkForThreat(suspiciousDomain, 'opensquat', {
                    score: similarity,
                    keyword: originalDomain,
                    type: 'opensquat'
                });
            }
        });
        this.updateStats();
    }

    addToOpensquatFeed(domain, originalDomain, similarity, threatLevel) {
        const feed = document.getElementById('opensquat-feed');
        const entry = document.createElement('div');
        
        entry.className = `threat-item threat-${threatLevel} new-item`;
        
        const now = new Date().toLocaleTimeString('en-GB', { timeStyle: 'short' });
        
        entry.innerHTML = `
            <div class="threat-domain">${esc(domain)}</div>
            <div class="threat-details">Resembles ${esc(originalDomain)}, ${Math.round(similarity * 100)}% alike, ${now}</div>
            <div class="level">${LEVEL[threatLevel]}</div>
        `;

        entry.addEventListener('click', () => {
            this.showThreatDetail({
                domain,
                source: 'opensquat',
                originalDomain,
                similarity,
                threatLevel,
                detectedAt: now
            });
        });

        // Remove empty state if present
        const emptyState = feed.querySelector('.empty');
        if (emptyState) {
            emptyState.remove();
        }

        feed.insertBefore(entry, feed.firstChild);

        // Store in opensquat data
        this.opensquatData.unshift({
            domain,
            originalDomain,
            similarity,
            threatLevel,
            timestamp: Date.now()
        });

        // Limit stored data
        if (this.opensquatData.length > 100) {
            this.opensquatData = this.opensquatData.slice(0, 100);
        }
        
        this.saveData(this.storageKeys.opensquatData, this.opensquatData);
    }

    checkForThreat(domain, source, matchResult, certificateData = null) {
        const threatLevel = this.calculateThreatLevel(matchResult.score);
        
        if (threatLevel === 'high' || threatLevel === 'medium') {
            const threat = {
                id: Date.now() + Math.random(),
                domain: domain,
                source: source,
                detectedAt: new Date().toISOString(),
                threatLevel: threatLevel,
                similarity: matchResult.score,
                matchedKeyword: matchResult.keyword,
                matchType: matchResult.type,
                certificate: certificateData,
                status: 'active'
            };

            this.addThreat(threat);
            
            if (this.appSettings.autoAlerts && this.emailSettings.serviceId) {
                this.sendAlert(threat);
            }
        }
    }

    calculateThreatLevel(similarity) {
        if (similarity >= this.similarityThresholds.high) return 'high';
        if (similarity >= this.similarityThresholds.medium) return 'medium';
        return 'low';
    }

    addThreat(threat) {
        this.threatHistory.unshift(threat);
        this.stats.totalThreats++;
        this.saveData(this.storageKeys.threatHistory, this.threatHistory);
        this.updateThreatsDisplay();
        this.updateStats();
        this.logActivity(`Found ${threat.domain} in ${SOURCE[threat.source]}, ${threat.threatLevel} risk`, 'error');
        
        // Play sound if enabled
        if (this.appSettings.soundAlerts) {
            this.playNotificationSound();
        }
    }

    addDomain() {
        const input = document.getElementById('domain-input');
        const domain = input.value.trim().toLowerCase();
        
        if (!domain) return;
        
        // Basic domain validation
        if (!/^[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9]*$/.test(domain)) {
            this.sayAtWord(domain.includes('.') ? `Not added. Write ${domain.split('.')[0] || 'the word'}, with no dot and no ending.` : 'Not added. Use English letters, digits and hyphens.');
            return;
        }
        
        if (this.monitoredDomains.includes(domain)) {
            this.sayAtWord(`${domain} is already on the list.`);
            return;
        }

        this.monitoredDomains.push(domain);
        this.saveData(this.storageKeys.monitoredDomains, this.monitoredDomains);
        this.updateDomainsDisplay();
        this.updateThreatsDisplay();
        this.logActivity(`Added ${domain}`, 'success');
        input.value = '';
        this.sayAtWord('');

        this.followCertstream();

        // Restart opensquat monitoring if needed
        if (this.opensquatEnabled && this.monitoredDomains.length === 1) {
            this.startOpensquatMonitoring();
        }
    }

    sayAtWord(text) {
        document.getElementById('domain-said').textContent = text;
    }

    removeDomain(domain) {
        this.monitoredDomains = this.monitoredDomains.filter(d => d !== domain);
        this.saveData(this.storageKeys.monitoredDomains, this.monitoredDomains);
        this.updateDomainsDisplay();
        this.updateThreatsDisplay();
        this.logActivity(`Removed ${domain}`, 'info');
        this.followCertstream();

        // Stop opensquat monitoring if no domains left
        if (this.monitoredDomains.length === 0) {
            this.stopOpensquatMonitoring();
        }
    }

    setThreatFilter(filter) {
        this.activeFilter = filter;
        
        // Update filter buttons
        document.querySelectorAll('.filter-btn').forEach(btn => {
            btn.classList.remove('active');
        });
        document.querySelector(`[data-filter="${filter}"]`).classList.add('active');
        
        this.updateThreatsDisplay();
    }

    updateThreatsDisplay() {
        const container = document.getElementById('threats-list');
        const count = document.getElementById('threat-count');
        
        let filteredThreats = this.threatHistory.filter(t => t.status === 'active');
        
        // Apply filter
        if (this.activeFilter !== 'all') {
            if (this.activeFilter === 'high') {
                filteredThreats = filteredThreats.filter(t => t.threatLevel === 'high');
            } else {
                filteredThreats = filteredThreats.filter(t => t.source === this.activeFilter);
            }
        }
        
        count.textContent = filteredThreats.length;

        if (filteredThreats.length === 0) {
            container.innerHTML = this.threatHistory.length || this.monitoredDomains.length
                ? '<p class="empty">Nothing here yet. The page keeps looking while it is open.</p>'
                : EXAMPLE;
            return;
        }

        container.innerHTML = filteredThreats.slice(0, 20).map(threat => `
            <div class="threat-item threat-${esc(threat.threatLevel)}" data-id="${esc(threat.id)}">
                <div class="threat-domain">${esc(threat.domain)}</div>
                <div class="threat-details">${HOW[threat.matchType] || 'Matches'} ${esc(threat.matchedKeyword)}, from ${SOURCE[threat.source]}, ${new Date(threat.detectedAt).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' })}</div>
                <div class="level">${LEVEL[threat.threatLevel]}</div>
                <button type="button" class="dismiss">Dismiss</button>
            </div>
        `).join('');
        container.querySelectorAll('.threat-item').forEach(row => {
            const threat = this.threatHistory.find(t => String(t.id) === row.dataset.id);
            row.addEventListener('click', () => this.showThreatDetail(threat));
            row.querySelector('.dismiss').addEventListener('click', (e) => { e.stopPropagation(); this.dismissThreat(threat.id); });
        });
    }

    dismissThreat(threatId) {
        const threat = this.threatHistory.find(t => t.id == threatId);
        if (threat) {
            threat.status = 'dismissed';
            this.saveData(this.storageKeys.threatHistory, this.threatHistory);
            this.updateThreatsDisplay();
            this.updateStats();
            this.logActivity(`Dismissed ${threat.domain}`, 'info');
        }
    }

    showThreatDetail(threat) {
        const modal = document.getElementById('threat-detail-modal');
        const content = document.getElementById('threat-detail-content');
        
        const match = threat.matchResult || {};
        const leaf = threat.certificate?.leaf_cert;
        const day = (v) => typeof v === 'number' ? new Date(v * 1000).toLocaleDateString('en-GB', { dateStyle: 'long' }) : v;
        const facts = [
            ['Name', threat.domain],
            ['Found in', SOURCE[threat.source]],
            ['Risk', LEVEL[threat.threatLevel || this.calculateThreatLevel(match.score ?? threat.similarity ?? 0)]],
            ['Your word', threat.matchedKeyword || match.keyword || threat.originalDomain],
            ['Alike', Math.round((threat.similarity ?? match.score ?? 0) * 100) + '%'],
            ['Found at', threat.detectedAt?.includes('T') ? new Date(threat.detectedAt).toLocaleString('en-GB') : threat.detectedAt],
            ['Issued by', leaf?.issuer?.CN || leaf?.issuer?.O],
            ['Serial number', leaf?.serial_number],
            ['Valid from', day(leaf?.not_before)],
            ['Valid until', day(leaf?.not_after)]
        ].filter(f => f[1]);
        content.innerHTML = `<dl class="facts">${facts.map(f => `<dt>${f[0]}</dt><dd>${esc(f[1])}</dd>`).join('')}</dl>`;

        this.showModal('threat-detail-modal');
    }

    async manualOpensquatCheck() {
        if (!this.opensquatEnabled) this.logActivity('The search for newly registered names is turned off in Settings', 'warning');
        else if (!this.monitoredDomains.length) this.logActivity('Add a word first, so there is something to look for', 'warning');
        await this.performOpensquatCheck();
    }

    toggleCertstreamFeed() {
        this.certstreamPaused = !this.certstreamPaused;
        const btn = document.getElementById('pause-certstream');
        btn.textContent = this.certstreamPaused ? 'Resume' : 'Pause';
        this.updateSources();
        this.logActivity(this.certstreamPaused ? 'Paused the certificates' : 'Reading certificates again', 'info');
    }

    clearCertstreamFeed() {
        document.getElementById('certstream-feed').innerHTML = 
            '<p class="empty">Certificates that carry one of your words appear here as they are issued.</p>';
        this.certstreamData = [];
        this.saveData(this.storageKeys.certstreamData, this.certstreamData);
        this.logActivity('Cleared the certificates', 'info');
    }

    clearOpensquatFeed() {
        document.getElementById('opensquat-feed').innerHTML = 
            '<p class="empty">Names registered in the last days that resemble your words appear here.</p>';
        this.opensquatData = [];
        this.saveData(this.storageKeys.opensquatData, this.opensquatData);
        this.logActivity('Cleared the newly registered names', 'info');
    }

    incrementOpensquatUsage() {
        this.opensquatUsage.count++;
        this.opensquatUsage.date = new Date().toDateString();
        this.saveData(this.storageKeys.opensquatUsage, this.opensquatUsage);
        this.updateOpensquatUI();
    }

    resetDailyUsage() {
        const today = new Date().toDateString();
        if (this.opensquatUsage.date !== today) {
            this.opensquatUsage.count = 0;
            this.opensquatUsage.date = today;
            this.saveData(this.storageKeys.opensquatUsage, this.opensquatUsage);
        }
    }

    resetOpensquatUsage() {
        this.opensquatUsage.count = 0;
        this.opensquatUsage.date = new Date().toDateString();
        this.saveData(this.storageKeys.opensquatUsage, this.opensquatUsage);
        this.updateOpensquatUI();
        this.logActivity('The counter of checks is back to zero', 'info');
    }

    updateOpensquatUI() {
        document.getElementById('opensquat-usage').textContent = `${this.opensquatUsage.count} of 5`;
        document.getElementById('opensquat-last-check').textContent = 
            this.opensquatUsage.lastCheck ? 
            new Date(this.opensquatUsage.lastCheck).toLocaleTimeString('en-GB', { timeStyle: 'short' }) : 'never';
        document.getElementById('current-usage').textContent = `${this.opensquatUsage.count} of 5`;
        this.updateSources();
    }

    updateNextCheckTime(wait = this.opensquatInterval * 60 * 1000) {
        const nextCheck = new Date(Date.now() + wait);
        document.getElementById('next-check').textContent = nextCheck.toLocaleTimeString('en-GB', { timeStyle: 'short' });
    }

    updateDomainsDisplay() {
        const container = document.getElementById('domains-list');
        const count = document.getElementById('domains-count');
        
        count.textContent = this.monitoredDomains.length;
        
        container.innerHTML = this.monitoredDomains.map(domain => `
            <li class="domain-item">
                <span class="domain-name">${esc(domain)}</span>
                <button type="button" class="remove-domain" aria-label="Remove ${esc(domain)}">Remove</button>
            </li>
        `).join('');
        container.querySelectorAll('.remove-domain').forEach((btn, i) => {
            const domain = this.monitoredDomains[i];
            btn.addEventListener('click', () => this.removeDomain(domain));
        });
    }

    updateStats() {
        document.getElementById('certstream-processed').textContent = this.stats.certsProcessed;
        document.getElementById('certstream-matched').textContent = this.stats.certstreamMatched;
        document.getElementById('certstream-stats').textContent = this.stats.certstreamMatched;
        document.getElementById('opensquat-stats').textContent = this.stats.opensquatFound;
        document.getElementById('opensquat-found').textContent = this.stats.opensquatFound;
        document.getElementById('total-threats').textContent = this.threatHistory.filter(t => t.status === 'active').length;
        document.getElementById('alerts-sent').textContent = this.stats.alertsSent;
    }

    // What the two sources and the email alerts are doing, in the words of the page
    sources() {
        const words = this.monitoredDomains.length > 0, turnedOff = ['off', 'turned off'], waiting = ['off', 'waiting for a word'];
        const { serviceId, templateId, publicKey, alertEmail } = this.emailSettings;
        return {
            certstream: !this.appSettings.certstreamFiltering ? turnedOff : !words ? waiting
                : this.certstreamPaused ? ['warn', 'paused'] : this.isConnected ? ['on', 'reading'] : ['off', 'no answer yet'],
            opensquat: !this.opensquatEnabled ? turnedOff : !words ? waiting
                : this.opensquatUsage.count >= 5 ? ['warn', 'used up for today'] : ['on', 'watching'],
            email: this.appSettings.autoAlerts && serviceId && templateId && publicKey && alertEmail ? ['on', 'on'] : ['off', 'off']
        };
    }

    updateSources() {
        for (const [name, [state, text]] of Object.entries(this.sources())) {
            const indicator = document.getElementById(`${name}-status`);
            indicator.className = state;
            indicator.textContent = text;
        }
    }

    logActivity(message, type = 'info') {
        const feed = document.getElementById('activity-feed');
        const item = document.createElement('div');
        item.className = `activity-item activity-${type}`;
        
        const time = new Date().toLocaleTimeString('en-GB', { timeStyle: 'short' });
        item.innerHTML = `
            <span class="activity-time">${time}</span>
            <span class="activity-message">${esc(message)}</span>
        `;
        
        feed.insertBefore(item, feed.firstChild);
        
        // Limit to 50 items
        while (feed.children.length > 50) {
            feed.removeChild(feed.lastChild);
        }
    }

    showModal(modalId) {
        document.getElementById(modalId).classList.remove('hidden');
        if (modalId === 'settings-modal') {
            this.loadEmailSettings();
            this.loadAppSettings();
        }
    }

    hideModal(modalId) {
        document.getElementById(modalId).classList.add('hidden');
    }

    switchTab(tabName) {
        document.querySelectorAll('.tab-btn').forEach(btn => {
            btn.classList.remove('active');
        });
        document.querySelector(`[data-tab="${tabName}"]`).classList.add('active');
        
        document.querySelectorAll('.tab-content').forEach(content => {
            content.classList.remove('active');
        });
        document.getElementById(`${tabName}-tab`).classList.add('active');
    }

    saveEmailSettings() {
        this.emailSettings = {
            serviceId: document.getElementById('emailjs-service').value,
            templateId: document.getElementById('emailjs-template').value,
            publicKey: document.getElementById('emailjs-key').value,
            alertEmail: document.getElementById('alert-email').value
        };

        this.saveData(this.storageKeys.emailSettings, this.emailSettings);
        this.setupEmailJS();
        this.updateSources();
        this.sayAtEmail('Saved the email settings', 'success');
    }

    // The log is behind the settings, so the answer is written under the buttons too
    sayAtEmail(text, type) {
        document.getElementById('email-said').textContent = `${text}.`;
        this.logActivity(text, type);
    }

    loadEmailSettings() {
        if (this.emailSettings.serviceId) {
            document.getElementById('emailjs-service').value = this.emailSettings.serviceId;
        }
        if (this.emailSettings.templateId) {
            document.getElementById('emailjs-template').value = this.emailSettings.templateId;
        }
        if (this.emailSettings.publicKey) {
            document.getElementById('emailjs-key').value = this.emailSettings.publicKey;
        }
        if (this.emailSettings.alertEmail) {
            document.getElementById('alert-email').value = this.emailSettings.alertEmail;
        }
    }

    loadAppSettings() {
        document.getElementById('similarity-threshold').value = this.appSettings.similarityThreshold;
        document.getElementById('threshold-value').textContent = 
            Math.round(this.appSettings.similarityThreshold * 100) + '%';
        document.getElementById('auto-alerts').checked = this.appSettings.autoAlerts;
        document.getElementById('sound-alerts').checked = this.appSettings.soundAlerts;
        document.getElementById('certstream-filtering').checked = this.appSettings.certstreamFiltering;
        document.getElementById('opensquat-enabled').checked = this.opensquatEnabled;
        document.getElementById('opensquat-interval').value = this.opensquatInterval;
    }

    async sendAlert(threat) {
        if (!this.emailSettings.serviceId || !this.emailSettings.alertEmail) return;

        try {
            const templateParams = {
                to_email: this.emailSettings.alertEmail,
                threat_domain: threat.domain,
                source: threat.source,
                matched_keyword: threat.matchedKeyword,
                threat_level: threat.threatLevel.toUpperCase(),
                similarity_score: Math.round(threat.similarity * 100) + '%',
                detection_time: new Date(threat.detectedAt).toLocaleString(),
                dashboard_url: window.location.href
            };

            await emailjs.send(
                this.emailSettings.serviceId,
                this.emailSettings.templateId,
                templateParams
            );

            this.stats.alertsSent++;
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
            const templateParams = {
                to_email: this.emailSettings.alertEmail,
                threat_domain: 'mybrand-login-verify.example',
                source: 'test',
                matched_keyword: 'mybrand',
                threat_level: 'TEST',
                similarity_score: '95%',
                detection_time: new Date().toLocaleString(),
                dashboard_url: window.location.href
            };

            await emailjs.send(
                this.emailSettings.serviceId,
                this.emailSettings.templateId,
                templateParams
            );

            this.sayAtEmail('The test email was sent', 'success');
        } catch (error) {
            this.sayAtEmail('The test email was not sent', 'error');
            console.error('Test email error:', error);
        }
    }

    exportData(type) {
        let data, filename;
        
        switch (type) {
            case 'threats':
                data = this.threatHistory;
                filename = 'all_threats_export.json';
                break;
            case 'certstream':
                data = this.certstreamData;
                filename = 'certstream_data.json';
                break;
            case 'opensquat':
                data = this.opensquatData;
                filename = 'opensquat_data.json';
                break;
            case 'domains':
                data = this.monitoredDomains;
                filename = 'monitored_domains.json';
                break;
            case 'logs':
                data = Array.from(document.querySelectorAll('.activity-item')).map(item => ({
                    time: item.querySelector('.activity-time').textContent,
                    message: item.querySelector('.activity-message').textContent,
                    type: Array.from(item.classList).find(c => c.startsWith('activity-'))
                }));
                filename = 'activity_logs.json';
                break;
            case 'all':
                data = {
                    threats: this.threatHistory,
                    certstream: this.certstreamData,
                    opensquat: this.opensquatData,
                    domains: this.monitoredDomains,
                    stats: this.stats,
                    settings: this.appSettings,
                    usage: this.opensquatUsage,
                    exportTime: new Date().toISOString()
                };
                filename = 'phishing_monitor_export.json';
                break;
        }
        
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
        
        this.logActivity(`Saved ${filename}`, 'info');
    }

    clearAllData() {
        if (confirm('Delete your words, results and settings from this browser? They cannot be brought back.')) {
            Object.values(this.storageKeys).forEach(key => {
                localStorage.removeItem(key);
            });
            
            this.monitoredDomains = [];
            this.threatHistory = [];
            this.certstreamData = [];
            this.opensquatData = [];
            this.stats = { certsProcessed: 0, certstreamMatched: 0, opensquatFound: 0, totalThreats: 0, alertsSent: 0 };
            document.getElementById('email-settings-form').reset();
            this.loadStoredData();
            this.loadAppSettings();
            this.stopOpensquatMonitoring();
            this.followCertstream();
            
            this.updateUI();
            this.clearCertstreamFeed();
            this.clearOpensquatFeed();
            this.logActivity('Everything was deleted from this browser', 'warning');
        }
    }

    playNotificationSound() {
        try {
            const audioContext = new (window.AudioContext || window.webkitAudioContext)();
            const oscillator = audioContext.createOscillator();
            const gainNode = audioContext.createGain();
            
            oscillator.connect(gainNode);
            gainNode.connect(audioContext.destination);
            
            oscillator.frequency.setValueAtTime(800, audioContext.currentTime);
            oscillator.frequency.setValueAtTime(600, audioContext.currentTime + 0.1);
            
            gainNode.gain.setValueAtTime(0.3, audioContext.currentTime);
            gainNode.gain.setValueAtTime(0, audioContext.currentTime + 0.2);
            
            oscillator.start(audioContext.currentTime);
            oscillator.stop(audioContext.currentTime + 0.2);
        } catch (error) {
            console.log('Audio notification not available');
        }
    }

    updateUI() {
        this.updateDomainsDisplay();
        this.updateThreatsDisplay();
        this.updateStats();
        this.updateOpensquatUI();
    }
}

// Initialize the application
const monitor = new PhishingMonitor();

// Global functions for event handlers
window.monitor = monitor;
