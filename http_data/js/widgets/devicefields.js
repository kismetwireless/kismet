// Reading a device for the device cards on the Overview: the values in it a
// card can show, their names, the history behind a value, and readings kept
// in the page for values the server keeps no history of.  No DOM, so it can
// be tested on its own (see js/base/devicecards.js).

import { plain, validPath } from './dashstore.js';

const fieldName = /^[A-Za-z0-9_.-]{1,128}$/;
const isRrd = (v) => plain(v) && ('kismet.common.rrd.minute_vec' in v || 'kismet.common.rrd.last_time' in v);

// Days heard in the 32 days up to now, from days_seen: the newest day heard
// (days since the epoch) in the high 32 bits, one bit per day up to it in
// the low 32, bit 0 being the newest day.  Counted as active_days in
// device_rules.cc does, so a newest day ahead of now (a clock set back)
// still counts the days up to today.
export function daysHeard(raw, now) {
    if (!Number.isSafeInteger(raw) || raw < 0 || !Number.isFinite(now) || now < 0)
        return NaN;
    const newest = Math.floor(raw / 2 ** 32);
    const bits = raw % 2 ** 32;
    const today = Math.floor(now / 86400);
    let count = 0;
    for (let i = 0; i < 32; i++) {
        const day = newest - i;
        if (day <= today && day > today - 32 && Math.floor(bits / 2 ** i) % 2)
            count++;
    }
    return count;
}

// Fields that pack more than one value into a number; a card shows what
// decode(raw, now) gives under the title here, never the raw number
const packedFields = new Map([
    ['kismet.device.base.days_seen', { title: 'Days heard (last 32 days)', decode: daysHeard }],
]);

export const packedTitle = (path) => packedFields.get(path)?.title ?? null;

// The value of a path as a card shows it; now is the server's time
export function fieldValue(path, raw, now) {
    const p = packedFields.get(path);
    return p ? p.decode(raw, now) : raw;
}

// The values in a device a card can show: numbers, text and true/false, with
// the path to each and the RRD beside it (a field named <field>_rrd) if
// there is one.  Field names have dots in them; maps keyed by anything else
// (addresses, channels) are left out, since the server can't read a path
// through them.  Packed fields are decoded as of now (server seconds).
// -> [{ path, kind: 'number' | 'text' | 'bool', value, rrd }]
export function deviceValues(device, { maxDepth = 6, max = 400, now = Date.now() / 1000 } = {}) {
    const out = [];
    const walk = (obj, prefix, depth) => {
        for (const [k, v] of Object.entries(obj)) {
            if (out.length >= max)
                return;
            if (!fieldName.test(k) || !k.includes('.'))
                continue;
            const path = prefix ? `${prefix}/${k}` : k;
            if (!validPath(path) || isRrd(v))
                continue;
            if (plain(v)) {
                if (depth < maxDepth)
                    walk(v, path, depth + 1);
                continue;
            }
            const packed = packedFields.has(path);
            const kind = typeof v === 'number' && Number.isFinite(v) ? 'number' :
                packed ? null : typeof v === 'string' ? 'text' : typeof v === 'boolean' ? 'bool' : null;
            if (!kind)
                continue;
            const sibling = `${k}_rrd`;
            out.push({ path, kind, value: fieldValue(path, v, now),
                rrd: !packed && isRrd(obj[sibling]) ? (prefix ? `${prefix}/${sibling}` : sibling) : null });
        }
    };
    if (plain(device))
        walk(device, '', 0);
    return out;
}

// Names for field paths: the rows of the device panel's sections that apply
// to this device (and rows other modules added to them), then the device
// list's single-field columns.  -> Map path -> { title, group, full }
// full names a row in a group of a section with the group: 'Packets: Total'.
export function fieldNames(device, { sections = [], extraRows = [], columns = [] } = {}) {
    const names = new Map();
    const put = (path, title, group, nested) => {
        if (typeof path !== 'string' || typeof title !== 'string' || !title.trim() || names.has(path))
            return;
        const t = title.trim().slice(0, 80);
        const g = String(group ?? '').slice(0, 80);
        names.set(path, { title: t, group: g, full: nested && g ? `${g}: ${t}` : t });
    };
    const rows = (fields, group, nested = false) => {
        for (const f of Array.isArray(fields) ? fields : []) {
            if (!plain(f) || f.list !== undefined)
                continue;
            if (Array.isArray(f.fields))
                rows(f.fields, typeof f.group === 'string' ? f.group : group, typeof f.group === 'string');
            else
                put(f.field, f.title, group, nested);
        }
    };
    for (const s of Array.isArray(sections) ? sections : []) {
        let applies = false;
        try {
            applies = !!s?.match?.(device);
        } catch {
            applies = false;
        }
        if (!applies)
            continue;
        rows(s.fields, s.title);
        rows((Array.isArray(extraRows) ? extraRows : []).filter((r) => r?.section === s.id), s.title);
    }
    for (const c of Array.isArray(columns) ? columns : []) {
        if (plain(c) && Array.isArray(c.fields) && c.fields.length === 1) {
            const f = c.fields[0];
            put(Array.isArray(f) ? f[0] : f, c.title, 'Device list columns');
        }
    }
    // A packed field goes by what a card shows of it, in the group it was found in
    for (const [path, p] of packedFields)
        if (names.has(path))
            names.set(path, { title: p.title, group: names.get(path).group, full: p.title });
    return names;
}

// A readable name from the last part of a path: 'last_signal' -> 'Last signal'
export function prettyName(path) {
    if (packedFields.has(path))
        return packedFields.get(path).title;
    const last = String(path ?? '').split('/').pop().split('.').pop().replace(/_/g, ' ').trim();
    return last ? last[0].toUpperCase() + last.slice(1) : 'Value';
}

// The server's history of a value: a kismet.ui.deviceHistory entry for the
// path, else the RRD found beside it.  -> { rrd, change, counter } or null
//   change: the RRD holds how much was added in each interval (packets),
//     not readings
//   counter: the value only goes up (a meter), so its change per interval
//     is what's usually graphed
export function historyFor(path, entries = [], sibling = null) {
    // A history of the raw number would graph the packing, not the value
    if (packedFields.has(path))
        return null;
    const e = (Array.isArray(entries) ? entries : []).find((x) => plain(x) && x.field === path && validPath(x.rrd));
    if (e)
        return { rrd: e.rrd, change: e.kind === 'change', counter: !!e.counter };
    return validPath(sibling) ? { rrd: sibling, change: false, counter: false } : null;
}

// The value to start a new card on: the first deviceHistory entry the device
// has, else the first number with history, else the first number
export function suggestField(values, entries = []) {
    const paths = new Set(values.filter((v) => v.kind === 'number').map((v) => v.path));
    const known = (Array.isArray(entries) ? entries : []).find((e) => plain(e) && paths.has(e.field));
    return known?.field ?? values.find((v) => v.kind === 'number' && v.rrd)?.path ??
        values.find((v) => v.kind === 'number')?.path ?? null;
}

// Change from each value to the next, NaN where either is missing; a drop
// (a meter that was reset) is NaN too rather than a big negative bar
export function deltas(values) {
    return values.map((v, i) => {
        const prev = values[i - 1];
        if (i === 0 || !Number.isFinite(v) || !Number.isFinite(prev) || v < prev)
            return NaN;
        return v - prev;
    });
}

// A value as text for a card
export function formatValue(v) {
    if (typeof v === 'number' && Number.isFinite(v))
        return v.toLocaleString(undefined, { maximumFractionDigits: Math.abs(v) >= 100 ? 1 : 3 });
    if (typeof v === 'boolean')
        return v ? 'Yes' : 'No';
    if (typeof v === 'string')
        return v.trim().slice(0, 200) || '–';
    return '–';
}

// Spans for readings kept in the page: bins of 5 s over a minute, of a
// minute over an hour
export const sampleSpans = { minute: [12, 5], hour: [60, 60] };
export const maxSampleAge = 3600;

// Readings of a value kept while the page is open, for values the server
// keeps no history of.  add(time, value) with server seconds; series(now,
// span) gives the last reading in each bin, NaN where there was none.
export function createSamples(max = 720) {
    const times = [];
    const values = [];
    return {
        get size() { return times.length; },
        add(time, value) {
            if (!Number.isFinite(time) || !Number.isFinite(value))
                return;
            const last = times.length ? times[times.length - 1] : -Infinity;
            if (time < last)
                return;
            if (time === last) {
                values[values.length - 1] = value;
                return;
            }
            times.push(time);
            values.push(value);
            let drop = Math.max(0, times.length - max);
            while (drop < times.length && times[drop] < time - maxSampleAge)
                drop++;
            if (drop) {
                times.splice(0, drop);
                values.splice(0, drop);
            }
        },
        series(now, span = 'hour') {
            const [n, w] = sampleSpans[span] ?? sampleSpans.hour;
            const out = new Array(n).fill(NaN);
            if (!Number.isFinite(now))
                return out;
            // The last bin ends at `now`, taking it in
            for (let i = 0; i < times.length; i++) {
                const b = n - 1 - Math.floor((now - times[i]) / w);
                if (b >= 0 && b < n)
                    out[b] = values[i];
            }
            return out;
        },
    };
}
