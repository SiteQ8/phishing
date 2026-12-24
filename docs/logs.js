// New certificates, read by this page from the public logs themselves.
//
// Whoever issues a certificate writes it into public logs. Most of them do not let a page in a browser in.
// A few do, and publish the names alone as well, 256 certificates to a file of about 6 KB:
// https://github.com/FiloSottile/sunlight/blob/main/names-tiles.md

const CertificateLogs = (() => {
const LOG_LIST = 'https://www.gstatic.com/ct/log_list/v3/log_list.json';
const FIRST = ['Gouda', 'Eszigno', 'Tuscolo', 'Trastevere']; // the last two refuse most of what a page asks, so they stand in reserve
const READ = 2;              // logs read at a time. The first two hold 84 of every hundred new certificates
const FILE = 256;            // certificates in one file
const MINUTE = 60 * 1000;
const DAY = 24 * 60 * MINUTE;

const pause = (ms) => new Promise((done) => setTimeout(done, ms));

async function ask(url) {
    const answer = await fetch(url, { cache: 'no-store', signal: AbortSignal.timeout(20000) });
    if (!answer.ok) throw new Error(`${url} answered ${answer.status}`);
    return answer;
}

// A log is kept in parts, each for the certificates that end in one half of a year. One issued today
// ends within 200 days, the most that is allowed, so several parts can receive it.
function takesNew({ state = {}, temporal_interval: ends }, now) {
    return ('usable' in state || 'qualified' in state)
        && Date.parse(ends.end_exclusive) > now && Date.parse(ends.start_inclusive) < now + 200 * DAY;
}

// File 1234567 stands at x001/x234/567. A file that is not full yet carries its count at the end.
function fileAt(number, count) {
    const digits = String(number);
    const groups = digits.padStart(Math.ceil(digits.length / 3) * 3, '0').match(/.../g);
    return groups.map((g, i) => (i < groups.length - 1 ? `x${g}` : g)).join('/') + (count < FILE ? `.p/${count}` : '');
}

// The full file holds one certificate after another. For each: its time, its kind, the certificate and the chain behind it.
function certificateIn(file, which) {
    let at = 0;
    const number = (bytes) => { let n = 0; while (bytes--) n = n * 256 + file[at++]; return n; };
    const block = (bytes) => { const length = number(bytes); at += length; return file.subarray(at - length, at); };
    for (let i = 0; ; i++) {
        at += 8;
        const early = number(2) === 1; // written before the certificate was issued
        if (early) at += 32;
        const certificate = block(3);
        block(2);
        if (early) block(3);
        block(2);
        if (i === which) return certificate;
    }
}

// The few fields of a certificate that the page shows. A value is its kind, its length and its contents (DER, RFC 5280).
function readCertificate(der) {
    const value = (at) => {
        let from = at + 2, length = der[at + 1];
        if (length > 127) { // a long one is written in the bytes that follow
            const bytes = length & 127;
            length = 0;
            for (let i = 0; i < bytes; i++) length = length * 256 + der[from++];
        }
        return { kind: der[at], from, to: from + length };
    };
    const inside = (v) => { const all = []; for (let at = v.from; at < v.to; at = all[all.length - 1].to) all.push(value(at)); return all; };
    const hex = (v) => [...der.subarray(v.from, v.to)].map((b) => b.toString(16).padStart(2, '0')).join('');
    const text = (v) => new TextDecoder().decode(der.subarray(v.from, v.to));
    const time = (v) => (v.kind === 0x17 ? `20${text(v)}` : text(v)).replace(/^(....)(..)(..)(..)(..)(..).*/, '$1-$2-$3T$4:$5:$6Z');

    let fields = inside(value(0));
    if (fields[0].kind === 0x30) fields = inside(fields[0]); // an issued certificate has its signature around it
    if (fields[0].kind === 0xa0) fields.shift();             // the version
    const [serial, , issuer, dates] = fields;
    const name = Object.fromEntries(inside(issuer).flatMap(inside).map((pair) => { const [id, called] = inside(pair); return [hex(id), text(called)]; }));
    const [from, until] = inside(dates).map(time);
    return { issuer: [name['55040a'], name['550403']].filter(Boolean).join(', '), serial: hex(serial), from, until };
}

// A certificate writes a name that is not in Latin letters in an xn-- form (punycode, RFC 3492).
// This gives the name as the eye reads it, and a name in Latin letters as it is.
const readName = (name) => name.split('.').map((label) => (/^xn--./i.test(label) ? decode(label.slice(4).toLowerCase()) || label : label)).join('.');

function decode(text) {
    const dash = text.lastIndexOf('-');
    const letters = dash > 0 ? [...text.slice(0, dash)] : []; // the Latin ones stand first, and then what to put between them
    let code = 128, place = 0, bias = 72;
    for (let at = dash + 1; at < text.length;) {
        let step = 0;
        for (let weight = 1, k = 36; ; k += 36) {
            const c = text.charCodeAt(at++), digit = c < 58 ? c - 22 : c - 97;
            if (!(digit >= 0 && digit < 36)) return null;
            step += digit * weight;
            const limit = Math.min(Math.max(k - bias, 1), 26);
            if (digit < limit) break;
            weight *= 36 - limit;
        }
        let rest = Math.floor(step / (place ? 2 : 700));
        const count = letters.length + 1;
        rest += Math.floor(rest / count);
        for (bias = 0; rest > 455; bias += 36) rest = Math.floor(rest / 35);
        bias += Math.floor(36 * rest / (rest + 38));
        place += step;
        code += Math.floor(place / count);
        place %= count;
        if (code > 0x10ffff) return null;
        letters.splice(place++, 0, String.fromCodePoint(code));
    }
    return letters.join('');
}

return class {
    static read = readName;

    // found({ names, time, log, index }) is called for each certificate, state() with 'reading' or 'silent',
    // and missed(from, to) when the computer slept so long that a part of the log had to be left out
    constructor({ found, state = () => {}, missed = () => {} }) {
        Object.assign(this, { found, state, missed, run: null });
    }

    async start() {
        if (this.run) return;
        const run = this.run = { logs: [], seen: new Set(), before: new Set() };
        for (let wait = 5000; this.run === run && !run.logs.length; wait = Math.min(wait * 2, 5 * MINUTE)) {
            await this.open(run).catch(() => {});
            if (this.run !== run || run.logs.length) return;
            this.state('silent');
            await pause(wait);
        }
    }

    stop() {
        this.run = null;
    }

    // The parts of two logs that receive what is issued today. When a log does not answer, the next one
    // takes its place: first the four above, then any other in the public list that lets a page read its names.
    async open(run) {
        const { operators } = await (await ask(LOG_LIST)).json();
        const logs = new Map(FIRST.map((name) => [name, []]));
        for (const part of operators.flatMap((o) => o.tiled_logs || [])) {
            if (!takesNew(part, Date.now())) continue;
            const name = part.description.split(' ').pop().split('20')[0]; // Tuscolo2027h1
            const log = { name: part.description, url: part.monitoring_url.replace(/\/*$/, '/'), read: Date.now() };
            logs.set(name, [...(logs.get(name) || []), log]);
        }
        let count = 0;
        for (const parts of logs.values()) {
            const answers = await Promise.allSettled(parts.map((log) => this.tryPart(log)));
            if (this.run !== run) return;
            if (!answers.some((a) => a.status === 'fulfilled')) continue;
            // It is read at once, before the next log is tried. A part of it that did not answer now is asked again later.
            run.logs.push(...parts);
            for (const log of parts) this.follow(log, run);
            if (++count === READ) return;
        }
    }

    // A part is good when it tells its size and gives a file of names
    async tryPart(log) {
        await this.measure(log);
        if (log.size >= FILE) await ask(`${log.url}tile/names/${fileAt(Math.floor(log.size / FILE) - 1, FILE)}`);
    }

    // How many certificates the log holds now: the second line of its signed note
    async measure(log) {
        const size = Number((await (await ask(`${log.url}checkpoint`)).text()).split('\n')[1]);
        if (!Number.isSafeInteger(size)) throw new Error(`${log.name} gave no size`);
        log.size = size;
    }

    async follow(log, run) {
        for (let failed = 0; this.run === run;) {
            let files = 0;
            try {
                files = await this.catchUp(log, run);
                failed = 0;
            } catch {
                failed++;
            }
            if (this.run !== run) return;
            log.silent = failed > 0;
            this.state(run.logs.every((l) => l.silent) ? 'silent' : 'reading');
            // a busy log is asked every ten seconds, and one with nothing new every thirty
            await pause(failed ? Math.min(10000 * 2 ** failed, 5 * MINUTE) : files ? 10000 : 30000);
        }
    }

    // Reads what the log has gained, and gives the number of full files
    async catchUp(log, run) {
        await this.measure(log);
        const full = log.size - log.size % FILE;
        log.next ??= Math.max(0, full - FILE); // reading begins with the last full file
        // a page behind other tabs wakes once a minute and reads what it missed. After a long sleep it starts again from the end
        if (full - log.next > 1000 * FILE) {
            this.missed(log.read, Date.now());
            log.next = full - FILE;
        }
        let files = 0;
        for (; log.next < full && this.run === run; files++) await this.readFile(log, FILE, run);
        // a quiet log needs hours to fill a file, so what it holds is read once a minute
        if (log.next < log.size && Date.now() - log.read > MINUTE) await this.readFile(log, log.size % FILE, run);
        return files;
    }

    async readFile(log, count, run) {
        const number = Math.floor(log.next / FILE);
        const lines = (await (await ask(`${log.url}tile/names/${fileAt(number, count)}`)).text()).trim().split('\n');
        if (lines.length !== count) throw new Error(`${log.name} gave ${lines.length} of ${count}`);
        if (this.run !== run) return;
        for (let i = log.next - number * FILE; i < count; i++) {
            const { DNS: names = [], Timestamp: time } = JSON.parse(lines[i]);
            if (names.length && this.isNew(names, run)) this.found({ names, time, log, index: number * FILE + i });
        }
        log.next = number * FILE + count;
        log.read = Date.now();
    }

    // The same certificate is in several logs, and often twice in each: before it is issued and after
    isNew(names, run) {
        const key = names.join(' ');
        if (run.seen.has(key) || run.before.has(key)) return false;
        run.seen.add(key);
        if (run.seen.size > 40000) [run.before, run.seen] = [run.seen, new Set()];
        return true;
    }

    // Who issued it and until when. That stands in the full file, which is 27 times heavier, so it is read for one name at a time.
    async details({ log, index }) {
        const number = Math.floor(index / FILE);
        const count = Math.min(FILE, log.size - number * FILE);
        const file = new Uint8Array(await (await ask(`${log.url}tile/data/${fileAt(number, count)}`)).arrayBuffer());
        return readCertificate(certificateIn(file, index % FILE));
    }
};
})();
