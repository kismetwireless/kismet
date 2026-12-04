// Grouping the Data sources window's available interfaces by hardware.
//
// The server gives each listed interface, and each running local source, an
// opaque hw_key: rows with the same key are one physical device that several
// capture drivers can use (one RTL-SDR as rtl433, rtladsb, rtlais...; one USB
// Wi-Fi dongle as linuxwifi and usbwifi).  Only one of them can capture from
// it at a time.  The key changes every server run and is never shown.
//
//   const { cards, siblings } = groupInterfaces(rows, sources);
//   cards     [{ id, members }]: one card per interface, or per device when
//             it's usable more than one way (id 'hw|' and its members'
//             interface|driver names, which survive a server restart)
//   siblings  Map of source uuid -> the other ways the hardware that running
//             source holds could be used

import { driverOf } from '../registry/sources.js';

const probed = 'kismet.datasource.probed';
const ds = 'kismet.datasource';
const noUuid = '00000000-0000-0000-0000-000000000000';

export function interfaceKey(intf) {
    return `${intf[`${probed}.interface`]}|${driverOf(intf)}`;
}

// The record's hardware key, or '' when it has none (older servers and
// helpers, virtual devices) or it isn't one
export function hwKey(rec, field = `${probed}.hw_key`) {
    const k = rec?.[field];
    return typeof k === 'string' && /^[0-9a-f]{1,64}$/.test(k) ? k : '';
}

export function inUseBy(intf) {
    const u = intf?.[`${probed}.in_use_uuid`];
    return typeof u === 'string' && u !== '' && u !== noUuid ? u : '';
}

const byDriver = (a, b) => driverOf(a).localeCompare(driverOf(b)) ||
    String(a[`${probed}.interface`]).localeCompare(String(b[`${probed}.interface`]), undefined, { numeric: true });

export function groupInterfaces(rows, sources) {
    const defined = new Set(sources.map((s) => `${s[`${ds}.interface`]}|${driverOf(s)}`));
    const byUuid = new Map(sources.map((s) => [s[`${ds}.uuid`], s]));
    const holders = new Map();
    for (const s of sources) {
        const k = hwKey(s, `${ds}.hw_key`);
        if (k && s[`${ds}.running`] && !s[`${ds}.remote`] && !holders.has(k))
            holders.set(k, s[`${ds}.uuid`]);
    }

    const cards = [];
    const groups = new Map();
    const seen = new Set();
    for (const r of rows) {
        if (!r || typeof r !== 'object')
            continue;
        const id = interfaceKey(r);
        if (seen.has(id))
            continue;
        seen.add(id);
        const k = hwKey(r);
        if (k) {
            if (!groups.has(k))
                groups.set(k, []);
            groups.get(k).push(r);
        } else if (!inUseBy(r) && !defined.has(id)) {
            cards.push({ id, members: [r] });
        }
    }

    const siblings = new Map();
    for (const [k, members] of groups) {
        members.sort(byDriver);
        const holder = members.map(inUseBy).find(Boolean) || holders.get(k);
        if (holder) {
            // In use: the other ways to use it go on the holding source's card
            const src = byUuid.get(holder);
            if (!src)
                continue;
            const others = members.filter((m) => driverOf(m) !== driverOf(src));
            if (others.length)
                siblings.set(holder, [...(siblings.get(holder) ?? []), ...others]);
            continue;
        }
        const free = members.filter((m) => !defined.has(interfaceKey(m)));
        if (free.length === 1)
            cards.push({ id: interfaceKey(free[0]), members: free });
        else if (free.length > 1)
            cards.push({ id: `hw|${free.map(interfaceKey).join(',')}`, members: free });
    }
    return { cards, siblings };
}
