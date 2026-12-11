// The Overview's saved dashboards, checked over, and the values of the cards'
// own settings.  No DOM, so it can be tested on its own; js/widgets/overview.js
// uses it.
//
// Stored under the setting 'overview.dashboards':
//   { v, active, list: [dashboard, ...] }
// A dashboard:
//   { id, title, preset, hideRibbon, hideMessages, only,
//     cards: { cardId: { x, y, w, h } }, hidden: [cardId, ...],
//     cardSettings: { cardId: { setting: value } },
//     instances: [{ id, card }] }
// Cards that can be added more than once (multi: true) are kept in
// `instances`, each copy under an id of its own, '<card id>~<8 letters and
// digits>', which `cards` and `cardSettings` use in place of the card id.

export const maxDashboards = 20;
export const maxTitle = 60;
// Copies of cards that can be added more than once, on one dashboard and on all
export const maxInstances = 40;
export const maxAllInstances = 200;
export const storeVersion = 2;

// A device key is the phy's hash and the device's, in hex
export const keyPattern = /^[0-9A-Fa-f]{1,16}_[0-9A-Fa-f]{1,16}$/;
// A field path: registered field names joined by '/'
const pathPattern = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}(\/[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}){0,7}$/;
const instancePattern = /^([A-Za-z0-9_.-]{1,40})~[a-z0-9]{8}$/;

export const plain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
export const validKey = (k) => typeof k === 'string' && keyPattern.test(k);
export const validPath = (p) => typeof p === 'string' && p.length <= 512 && pathPattern.test(p);

// The card an instance id is a copy of, or null
export function instanceCard(id) {
    const m = typeof id === 'string' ? instancePattern.exec(id) : null;
    return m ? m[1] : null;
}

// A fresh instance id for `card`, not in `taken`
export function newInstanceId(card, taken = new Set()) {
    for (;;) {
        let tail = '';
        while (tail.length < 8)
            tail += Math.random().toString(36).slice(2);
        const id = `${card}~${tail.slice(0, 8)}`;
        if (!taken.has(id))
            return id;
    }
}

const settingTypes = new Set(['bool', 'choice', 'text', 'number', 'device', 'deviceField']);

// A card's own settings, the well-formed ones
export function cardSettingList(entry) {
    let list = [];
    try {
        list = typeof entry.settings === 'function' ? entry.settings() : entry.settings;
    } catch (err) {
        console.error(`dashboard card ${entry.id}: settings failed:`, err);
    }
    return Array.isArray(list) ? list.filter((s) => s && typeof s.id === 'string' && typeof s.title === 'string' &&
        settingTypes.has(s.type) && (s.type !== 'choice' || (Array.isArray(s.options) && s.options.length))) : [];
}

// A stored value, if it's still one the setting allows, else its default
export function settingValue(s, stored) {
    switch (s.type) {
    case 'bool':
        return typeof stored === 'boolean' ? stored : !!s.default;
    case 'text': {
        const max = Number.isInteger(s.maxLength) && s.maxLength > 0 ? Math.min(s.maxLength, 500) : maxTitle;
        return typeof stored === 'string' ? stored.slice(0, max) : String(s.default ?? '').slice(0, max);
    }
    case 'number': {
        const min = Number.isFinite(s.min) ? s.min : -Infinity;
        const max = Number.isFinite(s.max) ? s.max : Infinity;
        if (typeof stored === 'number' && Number.isFinite(stored) && stored >= min && stored <= max)
            return stored;
        return Number.isFinite(s.default) ? s.default : Math.max(min, Math.min(max, 0));
    }
    case 'device':
        return validKey(stored) ? stored : '';
    case 'deviceField':
        return validPath(stored) ? stored : '';
    default:
        return s.options.some((o) => o.id === stored) ? stored :
            s.options.some((o) => o.id === s.default) ? s.default : s.options[0].id;
    }
}

// only: cards the dashboard has no place for stay hidden, so cards added
// later (by plugins) don't turn up on it
export function fromPreset(p) {
    return { id: p.id, title: p.title, preset: p.id, hideRibbon: !!p.hideRibbon, hideMessages: !!p.hideMessages,
        only: !!p.only, cards: structuredClone(p.cards ?? {}), hidden: [], cardSettings: structuredClone(p.cardSettings ?? {}),
        instances: [] };
}

// Instances worth keeping: well formed, not repeated, within the limits.
// Copies of cards no module has registered (yet) are kept for when it does.
function checkInstances(list, left) {
    const out = [];
    for (const it of Array.isArray(list) ? list : []) {
        if (out.length >= maxInstances || left.n <= 0)
            break;
        if (!plain(it) || instanceCard(it.id) === null || instanceCard(it.id) !== it.card || out.some((o) => o.id === it.id))
            continue;
        out.push({ id: it.id, card: it.card });
        left.n--;
    }
    return out;
}

// Positions and settings, keeping only those of cards that can exist: any
// plain card id, and instances the dashboard has
function keepFor(map, instances) {
    const out = {};
    if (!plain(map))
        return out;
    for (const [id, v] of Object.entries(map)) {
        if (!plain(v) || id.length > 60 || id === '__proto__')
            continue;
        if (instanceCard(id) !== null ? instances.some((i) => i.id === id) : !id.includes('~'))
            out[id] = v;
    }
    return out;
}

// The saved dashboards, checked over, with any preset not seen before.  The
// first time, the one layout kept before there were dashboards (`oldLayout`)
// becomes the Overview.  -> { list, active, changed }
export function normalizeDashboards(saved, presets, oldLayout = null) {
    const list = [];
    const left = { n: maxAllInstances };
    for (const d of Array.isArray(saved?.list) ? saved.list : []) {
        if (!plain(d) || typeof d.id !== 'string' || !d.id || d.id.length > 40 || list.some((o) => o.id === d.id) ||
            list.length >= maxDashboards)
            continue;
        const preset = presets.some((p) => p.id === d.preset) && !list.some((o) => o.preset === d.preset) ? d.preset : null;
        const instances = checkInstances(d.instances, left);
        list.push({ id: d.id, title: String(d.title ?? '').trim().slice(0, maxTitle) || 'Dashboard', preset,
            hideRibbon: d.hideRibbon === true, hideMessages: d.hideMessages === true, only: d.only === true,
            cards: keepFor(d.cards, instances),
            hidden: Array.isArray(d.hidden) ? d.hidden.filter((h) => typeof h === 'string' && !h.includes('~')) : [],
            cardSettings: keepFor(d.cardSettings, instances),
            instances });
    }
    let changed = saved?.v !== storeVersion;
    presets.forEach((p, i) => {
        if (list.some((d) => d.preset === p.id))
            return;
        const d = fromPreset(p);
        if (list.some((o) => o.id === d.id))
            d.id = `${d.id}-${Date.now().toString(36)}`;
        if (p.id === 'overview' && !saved && plain(oldLayout)) {
            d.cards = keepFor(oldLayout.cards, []);
            d.hidden = Array.isArray(oldLayout.hidden) ? oldLayout.hidden.filter((h) => typeof h === 'string') : [];
        }
        list.splice(Math.min(i, list.length), 0, d);
        changed = true;
    });
    // The presets always have a place; the user's last ones give way
    for (let i = list.length - 1; list.length > maxDashboards && i >= 0; i--) {
        if (!list[i].preset) {
            list.splice(i, 1);
            changed = true;
        }
    }
    const active = list.some((d) => d.id === saved?.active) ? saved.active : list[0].id;
    return { list, active, changed };
}

// How many more instances fit: on dashboard `d`, and on all of them
export function instanceRoom(list, d) {
    const all = list.reduce((n, x) => n + (x.instances?.length ?? 0), 0);
    return Math.max(0, Math.min(maxInstances - (d.instances?.length ?? 0), maxAllInstances - all));
}
