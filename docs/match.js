// How a name stands to your word. The monitor and the page about it both read this file, so they agree.

// names and issuers come from strangers, so nothing from a log reaches the page unescaped
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const Match = {
    compare(name, word) {
        if (name === word) return { score: 1, type: 'exact' };
        if (name.includes(word) || word.includes(name)) return { score: 0.9, type: 'substring' };
        return { score: Math.max(0, ...Match.parts(name).map(part => Match.alike(part, word))), type: 'similar' };
    },

    level(score) {
        return score >= 0.9 ? 'high' : score >= 0.75 ? 'medium' : 'low';
    },

    // The parts of the ending: .com has one, .com.kw two
    ending(labels) {
        const [before, last] = labels.slice(-2);
        return labels.length > 2 && last.length === 2 && /^(com|co|net|org|gov|edu|ac|mil|sch|ind)$/.test(before) ? 2 : 1;
    },

    // The domain that somebody registered: login.hamoor.com.kw stands on hamoor.com.kw
    domain(name) {
        const labels = name.split('.').filter(Boolean);
        return labels.slice(-Match.ending(labels) - 1).join('.');
    },

    // What stands before the ending is compared part by part, between dots and between hyphens,
    // so that .com and a long tail do not hide one changed letter
    parts(name) {
        const labels = name.split('.').filter(Boolean);
        return labels.slice(0, -Match.ending(labels)).flatMap(label => [label, ...label.split('-')]);
    },

    // The share of letters left after the fewest changes that turn one into the other (Levenshtein)
    alike(one, other) {
        let row = Array.from({ length: one.length + 1 }, (_, i) => i);
        for (let i = 1; i <= other.length; i++) {
            const next = [i];
            for (let j = 1; j <= one.length; j++) {
                next[j] = other[i - 1] === one[j - 1] ? row[j - 1] : 1 + Math.min(row[j - 1], next[j - 1], row[j]);
            }
            row = next;
        }
        const longest = Math.max(one.length, other.length);
        return longest ? (longest - row[one.length]) / longest : 1;
    },

    // The name for the page, with the part that earned its place on the list marked in it
    marked(name, word, score) {
        let part = word || '';
        if (part && !name.includes(part)) part = Match.parts(name).find(p => Match.alike(p, word) === score) || '';
        const at = part && Match.level(score) !== 'low' ? name.indexOf(part) : -1;
        return at < 0 ? esc(name) : `${esc(name.slice(0, at))}<mark>${esc(part)}</mark>${esc(name.slice(at + part.length))}`;
    }
};
