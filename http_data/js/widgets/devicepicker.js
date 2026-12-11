// Choosing a device and one of its values, for card settings of the types
// 'device' and 'deviceField' (see kismet.ui.dashboardCards).
//
//   devicePicker({ value, id, shown, onPick(key, extra) })
//       a search over every device; extra holds <id>_name, <id>_mac and
//       <id>_phy, kept with the card to show and to find the device again
//   fieldPicker({ key, value, id, onPick(path, extra) })
//       the values the device has, named from the device panel's rows;
//       extra holds <id>_rrd, the RRD found beside the value (or '').  A
//       value the device doesn't have is swapped for a suggested one.

import { el, debounce } from '../core/dom.js';
import * as api from '../core/api.js';
import * as clock from '../core/clock.js';
import { deviceDetails, deviceDetailFields, deviceHistory } from '../registry/devices.js';
import { deviceColumns } from '../registry/columns.js';
import { validKey } from './dashstore.js';
import { deviceValues, fieldNames, prettyName, historyFor, suggestField } from './devicefields.js';

const base = 'kismet.device.base';
const searchFields = [`${base}.key`, `${base}.username`, `${base}.commonname`, `${base}.macaddr`,
    `${base}.phyname`, `${base}.type`];
const maxResults = 20;

export const deviceName = (d) => String(d?.[`${base}.username`] || d?.[`${base}.commonname`] || d?.[`${base}.macaddr`] || 'Unnamed device');

export function devicePicker({ value = '', id = 'device', shown = '', onPick }) {
    const current = el('div', { class: 'dc-picked' },
        value ? (typeof shown === 'string' && shown ? shown.slice(0, 120) : value) : el('span', { class: 'muted' }, 'No device chosen'));
    const search = el('input', { type: 'search', placeholder: 'Search by name, address or type', 'aria-label': 'Search for a device',
        maxlength: 200, oninput: debounce(300, () => find()) });
    const results = el('div', { class: 'dc-results', role: 'listbox' });
    const note = el('div', { class: 'muted dc-note', role: 'status' });
    let asked = null;
    let controller = null;

    // Newest first: Kismet's sort_dir is backwards, "asc" sorts descending
    async function find() {
        const q = search.value.trim();
        asked = q;
        controller?.abort();
        controller = new AbortController();
        note.textContent = 'Searching…';
        note.classList.remove('form-error');
        let rows;
        try {
            const r = await api.post('devices/views/all/devices.json', { fields: searchFields },
                { page: 0, length: maxResults, search: q || undefined, sort: `${base}.last_time`, sort_dir: 'asc' },
                { signal: controller.signal });
            rows = Array.isArray(r?.data) ? r.data : [];
        } catch (err) {
            if (err?.name === 'AbortError' || asked !== q)
                return;
            note.textContent = `Could not search the devices: ${err?.message ?? err}`;
            note.classList.add('form-error');
            return;
        }
        if (asked !== q || !results.isConnected && !note.isConnected)
            return;
        const valid = rows.filter((d) => validKey(d[`${base}.key`]));
        note.textContent = valid.length ? (valid.length >= maxResults ? `The ${maxResults} most recently heard; search to narrow it down.` : '') :
            (q ? 'No devices match.' : 'No devices yet.');
        results.replaceChildren(...valid.map((d) => {
            const key = d[`${base}.key`];
            const name = deviceName(d);
            return el('button', { type: 'button', class: ['dc-result', key === value ? 'active' : null], role: 'option',
                onclick: () => {
                    current.textContent = name;
                    onPick(key, { [`${id}_name`]: name.slice(0, 120),
                        [`${id}_mac`]: String(d[`${base}.macaddr`] ?? '').slice(0, 64),
                        [`${id}_phy`]: String(d[`${base}.phyname`] ?? '').slice(0, 64) });
                } },
            el('span', { class: 'dc-result-name' }, name),
            el('span', { class: 'muted dc-result-info' },
                [d[`${base}.phyname`], d[`${base}.type`], d[`${base}.macaddr`]].filter((x) => typeof x === 'string' && x).join(' · ')));
        }));
    }
    find();

    return el('div', { class: 'dc-picker' }, current, search, note, results);
}

export function fieldPicker({ key, value = '', id = 'field', onPick }) {
    const node = el('div', { class: 'dc-fields' });
    if (!validKey(key)) {
        node.append(el('span', { class: 'muted' }, 'Choose a device first.'));
        return node;
    }
    node.append(el('span', { class: 'muted' }, 'Loading the device’s values…'));
    api.get(`devices/by-key/${encodeURIComponent(key)}/device.json`).then((device) => {
        // Another device was picked, or the settings closed, while this one loaded
        if (!node.isConnected)
            return;
        const values = deviceValues(device, { now: clock.isKnown() ? clock.now() : Date.now() / 1000 });
        const names = fieldNames(device, { sections: deviceDetails.list(), extraRows: deviceDetailFields.list(),
            columns: deviceColumns.list() });
        if (!values.length) {
            node.replaceChildren(el('span', { class: 'form-error' }, 'This device has no values a card can show.'));
            return;
        }
        const history = deviceHistory.list();
        const extra = (v) => ({ [`${id}_rrd`]: v?.rrd ?? '',
            [`${id}_title`]: v ? (names.get(v.path)?.full ?? prettyName(v.path)) : '' });
        // Named values in the device panel's order, then the rest by name
        const groups = new Map();
        const named = [];
        const other = [];
        for (const v of values) {
            const n = names.get(v.path);
            (n ? named : other).push({ v, title: n?.title ?? prettyName(v.path), group: n?.group || 'Other values' });
        }
        named.sort((a, b) => [...names.keys()].indexOf(a.v.path) - [...names.keys()].indexOf(b.v.path));
        other.sort((a, b) => a.title.localeCompare(b.title));
        for (const o of [...named, ...other]) {
            if (!groups.has(o.group))
                groups.set(o.group, []);
            groups.get(o.group).push(o);
        }
        const pick = el('select', { 'aria-label': 'Value to show',
            onchange: () => {
                const v = values.find((x) => x.path === pick.value);
                if (v)
                    onPick(v.path, extra(v));
            } },
        [...groups].map(([group, list]) => el('optgroup', { label: group },
            list.map((o) => el('option', { value: o.v.path, selected: o.v.path === value, title: o.v.path },
                `${o.title}${historyFor(o.v.path, history, o.v.rrd) ? ' (with history)' : ''}`)))));
        node.replaceChildren(pick);
        if (!values.some((v) => v.path === value)) {
            const s = suggestField(values, history);
            if (s) {
                pick.value = s;
                onPick(s, extra(values.find((v) => v.path === s)));
            }
        }
    }, (err) => {
        node.replaceChildren(el('span', { class: 'form-error' }, err?.status === 404 ?
            'The server doesn’t have this device now, so its values can’t be listed.' :
            `Could not read the device: ${err?.message ?? err}`));
    });
    return node;
}
