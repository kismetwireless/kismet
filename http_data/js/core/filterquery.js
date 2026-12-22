// The device list's search box: a plain word or phrase is the server's usual
// search, and anything with an operator, quotes, a MAC address, or a sort
// becomes a device rules filter (see conf/kismet_device_rules.txt) that the
// device view evaluates.
//
//   Huawei                        plain search, as before
//   Huawei || Dell                text("Huawei") or text("Dell")
//   ssid == ONE || ssid == TWO    <ssid path> in ["ONE", "TWO"]
//   packets > 1000 && signal > -60
//   manuf ~ apple                 icontains;  name =~ /^corp-/  matches
//   last_time < 5m                age(last_time) < 5m, for time fields
//   uptime > 1d                   1d in the field's own units, for duration fields
//   00:11:22 || aa:bb             MACs: 2-6 octets anywhere in the address, in
//                                 every MAC field; ^00:11 prefix, 22:33$ suffix
//   ssid* ~ guest                 name* is the wider set of fields, if there is one
//   sort: signal desc, packets    order the list
//
// Field names are full paths, the server's short names, column ids (without a
// group prefix like wifi_) and titles, or search field ids, which match if any
// of their fields do.  A column filters on its sortField, its filterField, or
// its only field.  Columns and search fields may say what they hold with
// filterKind ('text', 'number', 'integer', 'time', 'mac', 'duration') and their wider set
// with filterWide (paths).  A duration field takes 30s, 5m, 2h, 1d and turns
// them into its own units with filterConvert(seconds), such as durationIn.us;
// a plain number is used as it is.  filterEmpty is the value (or list of
// values) a field holds when it has no data, such as 0 for an uptime nobody
// reported, and filterPresent a field that is 0 or missing when it has none;
// a comparison on the field never matches those devices, negated or not.
// filterValues are short names for a text field's values, as
// { word: [values] }, such as { truck: ['light truck', 'heavy truck'] }: an
// unquoted word compared with == or != stands for its values, and with ~ also
// matches them.  An integer field is a number whose ~ matches its decimal
// digits, as the server reads whole numbers as text (stationid ~ 23 finds
// 1234); a plain number field may be a decimal, which the server refuses.
// filterNames are
// more names for a column or search field.  A name given by several of them
// matches any of their fields; the server's short names stay as they are.
// Filter hints (registry/columns.js) name fields that are neither, for
// filters only, and are left out when the server hasn't got their phy.
// Numbers may be written in hex, as 0x1a2b.
//
// compileQuery(text, fieldContext(columns, searchFields, hints, phys)) returns
// { search } or { filter, sort }, and throws a QueryError with the position.

export class QueryError extends Error {
    constructor(message, pos) {
        super(message);
        this.pos = pos;
    }
}

// The server's short names; channel is a string in Kismet
const aliases = {
    mac: ['kismet.device.base.macaddr', 'mac'],
    name: ['kismet.device.base.commonname', 'text'],
    phy: ['kismet.device.base.phyname', 'text'],
    type: ['kismet.device.base.type', 'text'],
    simple_type: ['kismet.device.base.simple_type', 'text'],
    manuf: ['kismet.device.base.manuf', 'text'],
    crypt: ['kismet.device.base.crypt', 'text'],
    channel: ['kismet.device.base.channel', 'text'],
    frequency: ['kismet.device.base.frequency', 'number'],
    packets: ['kismet.device.base.packets.total', 'integer'],
    datasize: ['kismet.device.base.datasize', 'integer'],
    first_time: ['kismet.device.base.first_time', 'time'],
    last_time: ['kismet.device.base.last_time', 'time'],
    mod_time: ['kismet.device.base.mod_time', 'time'],
    num_alerts: ['kismet.device.base.num_alerts', 'integer'],
    signal: ['kismet.device.base.signal/kismet.common.signal.last_signal', 'number'],
    min_signal: ['kismet.device.base.signal/kismet.common.signal.min_signal', 'number'],
    max_signal: ['kismet.device.base.signal/kismet.common.signal.max_signal', 'number'],
};

// Help for the short names, shown in the search help
const aliasHelp = {
    mac: 'MAC address; 00:11:22 alone matches part of any MAC field',
    name: 'Name, or the MAC address when there is none',
    phy: 'Phy (radio type), such as IEEE802.11 or BTLE',
    type: 'Device type, such as Wi-Fi AP or Apple Watch; also matches the simple type',
    simple_type: 'The phy\'s basic device type, such as Wi-Fi or BTLE',
    manuf: 'Manufacturer',
    crypt: 'Encryption',
    channel: 'Channel',
    frequency: 'Frequency, in kHz',
    packets: 'Packets seen',
    datasize: 'Data seen, in bytes',
    first_time: 'First seen; first_time < 1h is first seen in the last hour',
    last_time: 'Last seen; last_time < 5m is seen in the last 5 minutes',
    mod_time: 'Last changed',
    num_alerts: 'Alerts that name the device',
    signal: 'Last signal, in dBm',
    min_signal: 'Weakest signal, in dBm',
    max_signal: 'Strongest signal, in dBm',
};

// filterConvert functions for duration fields, from seconds to the field's units
export const durationIn = {
    s: (s) => s,
    ms: (s) => s * 1e3,
    us: (s) => s * 1e6,
    ns: (s) => s * 1e9,
};

const durSeconds = { s: 1, m: 60, h: 3600, d: 86400 };

const aliasByPath = new Map(Object.entries(aliases).map(([n, [p]]) => [p, n]));

const pathOf = (spec) => (Array.isArray(spec) ? spec[0] : spec);
// A search field's or hint's paths: its fields, and the ones only searched
const listOf = (v) => (Array.isArray(v) ? v : []);
const pathsOf = (s) => [...listOf(s.fields), ...listOf(s.searchOnly)].map(pathOf)
    .filter((p) => typeof p === 'string' && p && !p.startsWith('#'));
// The field a column's filters use: its sort field, its filterField, or its only field
const columnPath = (c) => c.sortField ?? c.filterField ?? (c.fields?.length === 1 ? pathOf(c.fields[0]) : null);
// Short names read better in the generated filter
const out = (path) => aliasByPath.get(path) ?? path;

const aliasKind = (path) => aliases[aliasByPath.get(path)]?.[1] ?? null;

// filterValues as a Map of lower case word to its values, or null
function valueWords(fv) {
    if (fv === null || typeof fv !== 'object' || Array.isArray(fv))
        return null;
    const words = new Map();
    for (const [w, list] of Object.entries(fv)) {
        const word = w.trim().toLowerCase();
        const vals = (Array.isArray(list) ? list : [list]).filter((s) => typeof s === 'string' && s);
        if (/^[a-z0-9_]+$/.test(word) && vals.length)
            words.set(word, vals);
    }
    return words.size ? words : null;
}

// A field's filterValues, as { words }, or null
function matchOpts(s) {
    const words = valueWords(s.filterValues);
    return words ? { words } : null;
}

// Names the box knows, from the columns, search fields and filter hints
// (registry lists), and the set of phy names the server has, if known.
// Each name has its paths and the kind of each; a search field's filterKind
// may be one kind or { path: kind }, and is text when not given.  Its
// filterConvert, filterEmpty and filterPresent may likewise be one for all or
// { path: ... }; its filterValues are one for all.
export function fieldContext(columns = [], searchFields = [], hints = [], phys = null) {
    const names = new Map();
    const macFields = [];
    const addMac = (p) => macFields.includes(p) || macFields.push(p);

    for (const [n, [path, kind]] of Object.entries(aliases)) {
        names.set(n, { paths: [path], kinds: [kind], convs: [null], guards: [null], opts: [null] });
        if (kind === 'mac')
            addMac(path);
    }

    // type matches the simple type too, and sorts by the type
    const t = names.get('type');
    t.paths.push(aliases.simple_type[0]);
    t.kinds.push('text');
    t.convs.push(null);
    t.guards.push(null);
    t.opts.push(null);
    t.sortPath = aliases.type[0];

    const fixed = new Set(names.keys());

    // A name several columns or search fields give gets all of their fields
    const add = (name, entry) => {
        const n = String(name ?? '').trim().toLowerCase().replace(/\s+/g, '_');
        if (!n || !/^[a-z0-9_]+$/.test(n) || fixed.has(n))
            return;
        const e = names.get(n);
        if (!e) {
            names.set(n, { paths: [...entry.paths], kinds: [...entry.kinds], convs: [...entry.convs],
                guards: [...entry.guards], opts: [...entry.opts], wide: entry.wide?.length ? [...entry.wide] : undefined });
            return;
        }
        entry.paths.forEach((p, i) => {
            if (e.paths.includes(p))
                return;
            e.paths.push(p);
            e.kinds.push(entry.kinds[i]);
            e.convs.push(entry.convs[i]);
            e.guards.push(entry.guards[i]);
            e.opts.push(entry.opts[i]);
        });
        for (const p of entry.wide ?? [])
            if (!(e.wide ??= []).includes(p))
                e.wide.push(p);
    };

    const guard = (empty, present) =>
        (empty ?? null) === null && !present ? null : { empty: empty ?? null, present: present ?? null };

    for (const c of columns) {
        const path = columnPath(c);
        if (!path || path.startsWith('#'))
            continue;
        const kind = c.filterKind ?? aliasKind(path) ?? (/_time$/.test(path) ? 'time' : null);
        const entry = { paths: [path], kinds: [kind], convs: [c.filterConvert ?? null],
            guards: [guard(c.filterEmpty, c.filterPresent)], opts: [matchOpts(c)], wide: c.filterWide };
        if (kind === 'mac')
            addMac(path);
        // wifi_ssid in the Wi-Fi group is ssid
        const prefix = (c.group ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');
        if (prefix && c.id.startsWith(`${prefix}_`))
            add(c.id.slice(prefix.length + 1), entry);
        add(c.id, entry);
        add(c.title, entry);
        for (const n of c.filterNames ?? [])
            add(n, entry);
    }

    const fieldSet = (s, names) => {
        const paths = [...new Set(pathsOf(s))];
        const fk = s.filterKind;
        const kinds = paths.map((p) => (typeof fk === 'string' ? fk : fk?.[p]) ?? aliasKind(p) ?? 'text');
        const fc = s.filterConvert;
        const convs = paths.map((p) => (typeof fc === 'function' ? fc : fc?.[p]) ?? null);
        const fe = s.filterEmpty;
        const fp = s.filterPresent;
        const empty = (p) => (fe !== null && typeof fe === 'object' && !Array.isArray(fe) ? fe[p] : fe);
        const present = (p) => (fp !== null && typeof fp === 'object' ? fp[p] : fp);
        const guards = paths.map((p) => guard(empty(p), present(p)));
        const mo = matchOpts(s);
        const opts = paths.map(() => mo);
        if (paths.length)
            for (const n of names)
                add(n, { paths, kinds, convs, guards, opts });
    };

    for (const s of searchFields)
        fieldSet(s, [s.id, ...(s.filterNames ?? [])]);

    for (const h of hints)
        if (!h.phy || !phys || phys.has(h.phy))
            fieldSet(h, h.names ?? [h.id]);

    return { names, macFields };
}

// The names the search box knows, for the search help, named the way
// fieldContext names them: [{ category, names, kind, paths, help, values }],
// the first name the one to use.  help is the definition's own help: a hint's
// or search field's help, or a column's description or title.  values are its
// filterValues as [[word, [values]]], or null.  Categories are a
// column's group, a hint's or search field's phy, or '' for the common
// fields; title(category) may rename them.
export function fieldGuide(columns = [], searchFields = [], hints = [], phys = null, title = (c) => c) {
    const fixed = new Set(Object.keys(aliases));
    const norm = (n) => String(n ?? '').trim().toLowerCase().replace(/\s+/g, '_');
    const usable = (n) => n && /^[a-z0-9_]+$/.test(n) && !fixed.has(n);
    const guide = [];
    const push = (category, names, kind, paths, help, fv) => {
        const list = [...new Set(names.map(norm))].filter(usable);
        const words = valueWords(fv);
        if (list.length)
            guide.push({ category: category ? title(category) : '', names: list, kind: kind ?? 'text', paths, help: help ?? '',
                values: words ? [...words] : null });
    };

    for (const [n, [path, kind]] of Object.entries(aliases))
        guide.push({ category: '', names: [n], kind, paths: [path], help: aliasHelp[n] ?? '', values: null });

    for (const c of columns) {
        const path = columnPath(c);
        if (!path || path.startsWith('#'))
            continue;
        const kind = c.filterKind ?? aliasKind(path) ?? (/_time$/.test(path) ? 'time' : null);
        const prefix = (c.group ?? '').toLowerCase().replace(/[^a-z0-9]/g, '');
        const short = prefix && c.id.startsWith(`${prefix}_`) ? [c.id.slice(prefix.length + 1)] : [];
        push(c.group ?? '', [...short, c.id, c.title, ...(c.filterNames ?? [])], kind, [path],
            c.help ?? (c.description || (typeof c.title === 'string' ? c.title : '')), c.filterValues);
    }

    const kindOf = (s, p) => {
        const fk = s.filterKind;
        return (typeof fk === 'string' ? fk : fk?.[p]) ?? aliasKind(p) ?? 'text';
    };
    for (const s of searchFields) {
        const paths = [...new Set(pathsOf(s))];
        if (paths.length)
            push(s.phy ?? '', [s.id, ...(s.filterNames ?? [])], kindOf(s, paths[0]), paths, s.help ?? s.description,
                s.filterValues);
    }

    for (const h of hints) {
        if (h.phy && phys && !phys.has(h.phy))
            continue;
        const paths = (h.fields ?? []).map(pathOf).filter((p) => !p.startsWith('#'));
        if (paths.length)
            push(h.phy ?? '', h.names ?? [h.id], kindOf(h, paths[0]), paths, h.help, h.filterValues);
    }

    return guide;
}

// Tokens

const macRe = /^(\^)?((?:[0-9a-f]{2}[:-]){1,5}[0-9a-f]{2}|[0-9a-f]{2}:)(\$)?$/i;
const numRe = /^-?(\d+\.?\d*|\.\d+)$/;
const durRe = /^\d+[smhd]$/;
const wordStop = /[\s()!,"=<>~&|]/;

function lex(text) {
    const toks = [];
    let i = 0;

    while (i < text.length) {
        const c = text[i];
        const two = text.slice(i, i + 2);
        const pos = i;

        if (/\s/.test(c)) {
            i++;
        } else if (two === '||' || two === '&&' || two === '==' || two === '!=' || two === '<=' ||
                two === '>=' || two === '=~') {
            toks.push({ t: two, pos });
            i += 2;
            // =~ takes a /regex/
            if (two === '=~') {
                while (/\s/.test(text[i] ?? ''))
                    i++;
                if (text[i] === '/') {
                    const start = i;
                    let re = '';
                    i++;
                    while (i < text.length && text[i] !== '/') {
                        if (text[i] === '\\' && text[i + 1] === '/') {
                            re += '/';
                            i += 2;
                        } else {
                            re += text[i++];
                        }
                    }
                    if (i >= text.length)
                        throw new QueryError('unfinished /regex/', start);
                    i++;
                    toks.push({ t: 'regex', v: re, pos: start });
                }
            }
        } else if ('()!,<>~='.includes(c)) {
            // A single '=' means '=='
            toks.push({ t: c === '=' ? '==' : c, pos });
            i++;
        } else if (c === '"') {
            let s = '';
            i++;
            while (i < text.length && text[i] !== '"') {
                if (text[i] === '\\' && i + 1 < text.length)
                    i++;
                s += text[i++];
            }
            if (i >= text.length)
                throw new QueryError('unfinished "quote"', pos);
            i++;
            toks.push({ t: 'string', v: s, pos });
        } else if (c === '&' || c === '|') {
            throw new QueryError(`use ${c}${c}`, pos);
        } else {
            let w = '';
            while (i < text.length && !wordStop.test(text[i]))
                w += text[i++];
            if (/^sort:/i.test(w)) {
                toks.push({ t: 'sort', pos });
                i = pos + 5;
                continue;
            }
            const low = w.toLowerCase();
            if (low === 'and' || low === 'or' || low === 'not')
                toks.push({ t: low === 'and' ? '&&' : low === 'or' ? '||' : '!', pos, word: w });
            else if (/^0x[0-9a-f]+$/i.test(w))
                toks.push({ t: 'number', v: BigInt(w).toString(), pos });
            else if (macRe.test(w))
                toks.push({ t: 'mac', v: w, pos });
            else if (numRe.test(w))
                toks.push({ t: 'number', v: w, pos });
            else if (durRe.test(w))
                toks.push({ t: 'duration', v: w, pos });
            else
                toks.push({ t: 'word', v: w, pos });
        }
    }

    return toks;
}

// A box with only words in it is the plain search; and/or/not as words don't
// count, so "Bed Bath and Beyond" still searches
function isPlain(toks) {
    return toks.every((k) => k.t === 'word' || k.t === 'number' || k.t === 'duration' || k.word);
}

// Parse

const cmpOps = new Set(['==', '!=', '<', '<=', '>', '>=', '~', '=~']);

function parse(toks) {
    let i = 0;
    const peek = () => toks[i];
    const at = (t) => toks[i]?.t === t;
    const endPos = () => (toks.length ? toks[toks.length - 1].pos + 1 : 0);
    const fail = (msg) => {
        throw new QueryError(msg, peek()?.pos ?? endPos());
    };

    // Primary values can start an implied 'and'
    const starts = () => ['word', 'string', 'mac', 'number', 'duration', '(', '!'].includes(peek()?.t);

    function or() {
        const a = [and()];
        while (at('||')) {
            i++;
            a.push(and());
        }
        return a.length === 1 ? a[0] : { t: 'or', a };
    }

    function and() {
        const a = [not()];
        while (at('&&') || starts()) {
            if (at('&&'))
                i++;
            a.push(not());
        }
        return a.length === 1 ? a[0] : { t: 'and', a };
    }

    function not() {
        if (at('!')) {
            i++;
            return { t: 'not', a: not() };
        }
        return primary();
    }

    function primary() {
        const k = peek();
        if (!k)
            fail('expected a value');

        if (k.t === '(') {
            i++;
            const e = or();
            if (!at(')'))
                fail("expected ')'");
            i++;
            return e;
        }

        if (!['word', 'string', 'mac', 'number', 'duration'].includes(k.t))
            fail(`unexpected '${k.word ?? k.t}'`);
        i++;

        if (k.t === 'word' && cmpOps.has(peek()?.t)) {
            const op = peek();
            i++;
            const v = peek();
            if (!v || !['word', 'string', 'mac', 'number', 'duration', 'regex'].includes(v.t))
                fail(`expected a value after '${op.t}'`);
            if ((v.t === 'regex') !== (op.t === '=~'))
                fail(op.t === '=~' ? 'expected a /regex/ after =~' : 'a /regex/ needs =~');
            i++;
            return { t: 'cmp', field: k, op: op.t, value: v, pos: k.pos };
        }

        if (cmpOps.has(peek()?.t))
            fail(`'${k.v}' isn't a field name`);

        return { t: 'bare', value: k, pos: k.pos };
    }

    function sortKeys() {
        const keys = [];
        do {
            if (keys.length)
                i++;
            const k = peek();
            if (k?.t !== 'word')
                fail('expected a field to sort by');
            i++;
            let dir = '';
            const d = peek();
            if (d?.t === 'word' && /^(asc|desc)$/i.test(d.v)) {
                dir = d.v.toLowerCase();
                i++;
            }
            keys.push({ field: k, dir });
        } while (at(','));
        return keys;
    }

    const expr = at('sort') || !toks.length ? null : or();
    let sort = null;
    if (at('sort')) {
        i++;
        sort = sortKeys();
    }
    if (i < toks.length)
        fail(`unexpected '${peek().word ?? peek().v ?? peek().t}'`);

    return { expr, sort };
}

// Generate

const quote = (s) => `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

function resolve(ctx, tok) {
    const name = tok.v;
    if (name.includes('.') || name.includes('/')) {
        const path = name.replace(/\*$/, '');
        return { name, paths: [path], kinds: [aliasKind(path)], convs: [null], guards: [null], opts: [null] };
    }

    const low = name.toLowerCase();
    const wide = low.endsWith('*');
    const base = wide ? low.slice(0, -1) : low;

    if (wide && base === 'mac')
        return { name, paths: ctx.macFields, kinds: ctx.macFields.map(() => 'mac'),
            convs: ctx.macFields.map(() => null), guards: ctx.macFields.map(() => null),
            opts: ctx.macFields.map(() => null) };

    const e = ctx.names.get(base);
    if (!e)
        throw new QueryError(`unknown field '${name.replace(/\*$/, '')}'`, tok.pos);

    if (wide && e.wide?.length)
        return { name: `${base}*`, paths: e.wide, kinds: e.wide.map(() => e.kinds[0]),
            convs: e.wide.map(() => e.convs[0]), guards: e.wide.map(() => e.guards[0]),
            opts: e.wide.map(() => e.opts[0]) };
    return { name: base, paths: e.paths, kinds: e.kinds, convs: e.convs, guards: e.guards, opts: e.opts,
        sortPath: e.sortPath };
}

function macParts(text) {
    const m = macRe.exec(text);
    const octets = m[2].split(/[:-]/).filter(Boolean).map((o) => o.toUpperCase());
    return { octets, prefix: !!m[1], suffix: !!m[3] };
}

const macStr = (o) => o.join(':');

// Every aligned place the octets can be, as masked MACs
function macEntries(text) {
    const { octets, prefix, suffix } = macParts(text);
    const n = octets.length;
    if (n === 6)
        return [macStr(octets)];
    const first = suffix ? 6 - n : 0;
    const last = prefix ? 0 : 6 - n;
    const list = [];
    for (let p = first; p <= last; p++) {
        const v = Array(6).fill('00');
        const m = Array(6).fill('00');
        octets.forEach((o, k) => {
            v[p + k] = o;
            m[p + k] = 'FF';
        });
        list.push(`${macStr(v)}/${macStr(m)}`);
    }
    return list;
}

// A duration such as 1d in a field's units
function durationValue(name, conv, v) {
    const n = Math.round((conv ?? durationIn.s)(Number(v.v.slice(0, -1)) * durSeconds[v.v.slice(-1)]));
    if (!Number.isSafeInteger(n))
        throw new QueryError(`${v.v} is too long for ${name}`, v.pos);
    return String(n);
}

// One value as the server's literal for a field of kind k
function literal(name, k, op, v, conv) {

    if (v.t === 'regex')
        return quote(v.v);

    if (k === 'mac') {
        if (v.t !== 'mac')
            throw new QueryError(`${name} is a MAC address`, v.pos);
        const { octets, suffix } = macParts(v.v);
        if (suffix && octets.length < 6)
            return macEntries(v.v)[0];
        return macStr(octets);
    }

    if (k === 'duration') {
        if (v.t === 'duration')
            return durationValue(name, conv, v);
        if (v.t !== 'number')
            throw new QueryError(`${name} is a length of time, like 30s, 5m, 2h or 1d`, v.pos);
        return v.v;
    }

    if (k === 'number' || k === 'integer' || (k === 'time' && v.t !== 'duration')) {
        if (v.t !== 'number')
            throw new QueryError(`${name} is a number`, v.pos);
        return v.v;
    }

    if (k === 'time')
        return v.v;

    if (k === 'text' || op === '~')
        return quote(v.v);

    // Unknown kinds: numbers and MACs as they are, the rest as text
    if (v.t === 'number' || v.t === 'duration' || v.t === 'mac')
        return v.v;
    return quote(v.v);
}

const serverOp = { '~': 'icontains', '=~': 'matches' };

// The test that a field has data, or null when nothing says what no data is
function hasData(p, k, g) {
    if (!g)
        return null;
    const tests = [];
    if (g.present)
        tests.push(`${out(g.present)} != 0`);
    if (g.empty !== null) {
        const lits = (Array.isArray(g.empty) ? g.empty : [g.empty])
            .map((e) => (k === 'mac' || typeof e === 'number' ? String(e) : quote(e)));
        tests.push(lits.length === 1 ? `${out(p)} != ${lits[0]}` : `${out(p)} not in [${lits.join(', ')}]`);
    }
    return tests.join(' and ');
}

// A comparison that only matches when the field has data; parenthesized so it
// composes under or and not
function guarded(p, k, g, expr) {
    const h = hasData(p, k, g);
    return h ? `(${h} and ${expr})` : expr;
}

// The values an unquoted word stands for in a text field with filterValues
const shortValues = (opts, k, v) =>
    (opts?.words && (k === 'text' || k === null) && v.t === 'word' ? opts.words.get(v.v.toLowerCase()) ?? null : null);

// One comparison on one path of kind k
function term(name, p, k, conv, g, op, v, pos, opts = null) {
    if (['<', '<=', '>', '>='].includes(op) && (k === 'text' || k === 'mac'))
        throw new QueryError(`${name} is ${k === 'mac' ? 'a MAC address' : 'text'}; use ~ or ==`, pos);
    // Digits anywhere in a whole number, which the server reads as text
    if (op === '~' && k === 'integer') {
        if ((v.t !== 'number' && v.t !== 'string') || !/^-?\d+$/.test(v.v))
            throw new QueryError(`${name} ~ takes digits, such as ${name} ~ 123`, v.pos);
        return guarded(p, k, g, `${out(p)} icontains ${quote(v.v)}`);
    }
    if ((op === '~' || op === '=~') && (k === 'number' || k === 'integer' || k === 'time' || k === 'duration'))
        throw new QueryError(`${name} is a number; use == != < <= > >=`, pos);
    if (op === '=~' && k === 'mac')
        throw new QueryError(`${name} is a MAC address; use == or ~`, pos);

    // A part of a MAC, anywhere in it
    if (op === '~' && k === 'mac') {
        if (v.t !== 'mac')
            throw new QueryError(`${name} is a MAC address`, v.pos);
        return guarded(p, k, g, `${out(p)} in [${macEntries(v.v).join(', ')}]`);
    }

    // A short name: == and != take its values, and ~ matches them as well
    const vals = shortValues(opts, k, v);
    if (vals && (op === '==' || op === '!=' || op === '~')) {
        const list = `[${vals.map(quote).join(', ')}]`;
        if (op === '~')
            return guarded(p, k, g, `(${out(p)} icontains ${quote(v.v)} or ${out(p)} in ${list})`);
        return guarded(p, k, g, `${out(p)} ${op === '==' ? 'in' : 'not in'} ${list}`);
    }

    const lit = literal(name, k, op, v, conv);
    const age = k === 'time' && v.t === 'duration';
    return guarded(p, k, g, `${age ? `age(${out(p)})` : out(p)} ${serverOp[op] ?? op} ${lit}`);
}

// The terms for each path that can take the comparison; a name with several
// fields of different kinds skips the ones that can't
function terms(f, fn) {
    const list = [];
    let err = null;
    f.paths.forEach((p, i) => {
        try {
            list.push(fn(p, f.kinds[i], f.convs?.[i], f.guards?.[i], f.opts?.[i] ?? null));
        } catch (e) {
            if (!(e instanceof QueryError))
                throw e;
            err = err ?? e;
        }
    });
    if (!list.length)
        throw err ?? new QueryError(`${f.name} has no fields`, 0);
    return list;
}

// Any of the fields has data
const anyData = (has) => any(has.map((h) => (h.includes(' and ') ? `(${h})` : h)));

function cmp(ctx, n, f = resolve(ctx, n.field)) {
    const { op, value: v, pos } = n;

    // Not equal to any of them, and, when every field says what no data is, one
    // of them has data
    if (op === '!=' && f.paths.length > 1) {
        const none = `not ${any(terms(f, (p, k, conv, g, w) => term(f.name, p, k, conv, null, '==', v, pos, w)))}`;
        const has = f.paths.map((p, i) => hasData(p, f.kinds[i], f.guards?.[i]));
        return has.every(Boolean) ? `(${anyData(has)} and ${none})` : none;
    }
    return any(terms(f, (p, k, conv, g, w) => term(f.name, p, k, conv, g, op, v, pos, w)));
}

const any = (terms) => (terms.length === 1 ? terms[0] : `(${terms.join(' or ')})`);

function bare(ctx, v) {
    if (v.t === 'mac') {
        if (!ctx.macFields.length)
            throw new QueryError('no MAC fields to match', v.pos);
        const set = `[${macEntries(v.v).join(', ')}]`;
        return any(ctx.macFields.map((p) => `${out(p)} in ${set}`));
    }
    return `text(${quote(v.v)})`;
}

// Whether a comparison under n is on a field that says what no data is
function guardedIn(ctx, n) {
    if (n.t === 'cmp')
        return !!resolve(ctx, n.field).guards?.some(Boolean);
    if (n.t === 'not')
        return guardedIn(ctx, n.a);
    if (n.t === 'and' || n.t === 'or')
        return n.a.some((c) => guardedIn(ctx, c));
    return false;
}

// not n.  A device with no data for a field matches neither a comparison on it
// nor its negation, so the not moves down to the comparisons (and and or
// swap) and each keeps its data test outside the not.
function negate(ctx, n) {
    // 'not' takes a comparison, so only and/or need parentheses
    if (!guardedIn(ctx, n))
        return n.t === 'and' || n.t === 'or' ? `not (${gen(ctx, n)})` : `not ${gen(ctx, n)}`;

    switch (n.t) {
        case 'not':
            return gen(ctx, n.a);
        case 'and':
            return `(${n.a.map((c) => negate(ctx, c)).join(' or ')})`;
        case 'or':
            return n.a.map((c) => negate(ctx, c)).join(' and ');
        default: {
            const f = resolve(ctx, n.field);
            const has = f.paths.map((p, i) => hasData(p, f.kinds[i], f.guards?.[i]));
            if (!has.every(Boolean))
                return `not ${cmp(ctx, n)}`;
            // not (none of them equal) is any of them equal
            if (n.op === '!=' && f.paths.length > 1)
                return `(${anyData(has)} and ${cmp(ctx, { ...n, op: '==' }, { ...f, guards: null })})`;
            return `(${anyData(has)} and not ${cmp(ctx, n, { ...f, guards: null })})`;
        }
    }
}

function gen(ctx, n) {
    switch (n.t) {
        case 'cmp':
            return cmp(ctx, n);
        case 'bare':
            return bare(ctx, n.value);
        case 'not':
            return negate(ctx, n.a);
        case 'and':
            return n.a.map((c) => (c.t === 'or' ? `(${gen(ctx, c)})` : gen(ctx, c))).join(' and ');
        case 'or':
            return orTerms(ctx, n.a).join(' or ');
    }
    return '';
}

// '==' on one field, or'd together, becomes 'in [...]'
function orTerms(ctx, list) {
    const groups = new Map();
    const order = [];

    for (const c of list) {
        const f = c.t === 'cmp' && c.op === '==' ? resolve(ctx, c.field) : null;
        // age() comparisons stay as they are
        if (f && !(c.value.t === 'duration' && f.kinds.includes('time'))) {
            const key = f.paths.join('\n');
            if (!groups.has(key)) {
                groups.set(key, { f, nodes: [] });
                order.push({ key });
            }
            groups.get(key).nodes.push(c);
        } else {
            order.push({ node: c });
        }
    }

    return order.map(({ key, node }) => {
        if (node)
            return gen(ctx, node);
        const { f, nodes } = groups.get(key);
        if (nodes.length === 1)
            return gen(ctx, nodes[0]);
        return any(terms(f, (p, k, conv, g, w) => {
            const vals = [];
            let err = null;
            for (const c of nodes) {
                const short = shortValues(w, k, c.value);
                if (short) {
                    vals.push(...short.map(quote));
                    continue;
                }
                try {
                    vals.push(literal(f.name, k, '==', c.value, conv));
                } catch (e) {
                    if (!(e instanceof QueryError))
                        throw e;
                    err = err ?? e;
                }
            }
            if (!vals.length)
                throw err;
            return guarded(p, k, g, `${out(p)} in [${[...new Set(vals)].join(', ')}]`);
        }));
    });
}

function sortText(ctx, keys) {
    return keys.map(({ field, dir }) => {
        const f = resolve(ctx, field);
        const path = f.sortPath ?? (f.paths.length === 1 ? f.paths[0] : null);
        if (!path)
            throw new QueryError(`can't sort by ${f.name}, it's several fields`, field.pos);
        return dir ? `${out(path)} ${dir}` : out(path);
    }).join(', ');
}

export function compileQuery(text, ctx) {
    const src = String(text ?? '').trim();
    if (!src)
        return { search: '' };

    const toks = lex(src);
    if (isPlain(toks))
        return { search: src };

    const { expr, sort } = parse(toks);
    return {
        filter: expr ? gen(ctx, expr) : '',
        sort: sort ? sortText(ctx, sort) : '',
    };
}
