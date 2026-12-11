// Device cards on the Overview: any number of cards, each showing one device
// by its key: a value of it, the value and its graph, the graph alone, or a
// button that opens the device.  A dashboard of utility meters, say, with
// each meter's reading and its use over the past hour.  Devices are added
// from the device panel ("Add to a dashboard") or from the add-a-card list
// while arranging a dashboard.
//
// Graphs use the server's history of the value when it keeps one
// (kismet.ui.deviceHistory, or an RRD beside the value); other numbers are
// read while the page is open and graphed from then.

import { validKey } from '../widgets/dashstore.js';
import { deviceValues, fieldNames, prettyName, historyFor, suggestField, deltas, formatValue,
    createSamples, fieldValue, packedTitle } from '../widgets/devicefields.js';
import { deviceName } from '../widgets/devicepicker.js';

const base = 'kismet.device.base';
const sig = `${base}.signal`;
const nameFields = [`${base}.username`, `${base}.commonname`, `${base}.macaddr`, `${base}.phyname`, `${base}.type`,
    `${base}.last_time`, `${base}.packets.total`];
const spanLabels = { minute: ['-60s', 'now'], hour: ['-60m', 'now'], day: ['-24h', 'now'] };
const rrdVectors = { minute: 'kismet.common.rrd.minute_vec', hour: 'kismet.common.rrd.hour_vec', day: 'kismet.common.rrd.day_vec' };
const macPattern = /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/;

const str = (v, max) => (typeof v === 'string' ? v.slice(0, max) : '');

// Readings kept in the page, by dashboard and card, while it's open
const kept = new Map();     // `${dashboard}/${instance}` -> { path, samples }

export function register(kismet) {
    const { ui, dom, rrd, format, widgets, api, censor } = kismet;
    const { el } = dom;
    const { historyGraph } = widgets;
    const { stat } = widgets.charts;

    // Server history the RRD-beside-the-value rule doesn't find
    ui.deviceHistory.add({ id: 'packets', priority: 90, field: `${base}.packets.total`, rrd: `${base}.packets.rrd`,
        kind: 'change' });
    ui.deviceHistory.add({ id: 'signal', priority: 95, field: `${sig}/kismet.common.signal.last_signal`,
        rrd: `${sig}/kismet.common.signal.signal_rrd` });

    // The card's settings and what they mean
    const showOptions = [
        { id: 'both', title: 'The value and its graph' },
        { id: 'value', title: 'The value' },
        { id: 'graph', title: 'The graph' },
        { id: 'button', title: 'A button that opens the device' },
    ];
    const cardSettings = [
        { id: 'device', title: 'Device', type: 'device' },
        { id: 'field', title: 'Value', type: 'deviceField', device: 'device' },
        { id: 'show', title: 'Show', type: 'choice', default: 'both', options: showOptions },
        { id: 'graph_as', title: 'Graph (automatic: the change per interval for meters and counters, else the reading)',
            type: 'choice', default: 'auto', options: [
            { id: 'auto', title: 'Automatic' },
            { id: 'reading', title: 'The reading' },
            { id: 'change', title: 'Change per interval' },
        ] },
        { id: 'title', title: 'Title (empty for the device name)', type: 'text', maxLength: 60 },
    ];

    // What a card's settings say to read and draw
    function plan(settings) {
        const key = settings.get('device');
        const path = settings.get('field');
        const show = settings.get('show');
        const hist = path ? historyFor(path, ui.deviceHistory.list(), settings.get('field_rrd')) : null;
        const graphAs = settings.get('graph_as');
        const graphed = show === 'both' || show === 'graph';
        return { key, path, show, hist, graphed,
            change: hist?.change ? true : graphAs === 'change' || (graphAs === 'auto' && !!hist?.counter) };
    }

    ui.dashboardCards.add({
        id: 'device', title: 'Device', priority: 900, multi: true, w: 3, h: 6, loading: ['stat', 'graph'],
        description: 'One device: a value of it, with its graph, or a button that opens the device.  Add as many as you like.',
        settings: cardSettings,
        wants(settings) {
            const p = plan(settings);
            if (!validKey(p.key))
                return { devices: [], fields: [] };
            return { devices: [p.key], fields: [...nameFields, p.path, p.graphed ? p.hist?.rrd : null].filter(Boolean) };
        },
        forget(dashboard, instance) {
            for (const k of [...kept.keys()])
                if (instance === undefined ? k.startsWith(`${dashboard}/`) : k === `${dashboard}/${instance}`)
                    kept.delete(k);
        },
        create(body, { settings, setTitle, openSettings, dashboard, instance }) {
            const p = plan(settings);
            const custom = settings.get('title').trim();
            let storedName = str(settings.get('device_name'), 120);
            const mac = str(settings.get('device_mac'), 64);
            const phy = str(settings.get('device_phy'), 64);
            const fieldTitle = packedTitle(p.path) || str(settings.get('field_title'), 80) || (p.path ? prettyName(p.path) : '');
            // A name kept from before is hidden in censor mode like the live one
            if (storedName)
                censor.learn({ [`${base}.commonname`]: storedName });
            setTitle(custom || storedName || 'Device');

            if (!validKey(p.key)) {
                body.append(el('div', { class: 'dc-empty' },
                    el('p', { class: 'muted' }, 'Choose the device this card shows.'),
                    el('button', { type: 'button', onclick: openSettings }, 'Choose a device')));
                return {};
            }

            const openIt = () => ui.openDevice(p.key);
            const status = el('span', { class: 'muted dc-status' });
            const findButton = el('button', { type: 'button', class: 'dc-find', hidden: true,
                title: 'Look for a device with the same address and phy, under its key now', onclick: () => findAgain() });
            const nameButton = el('button', { type: 'button', class: 'link-button dc-name', title: 'Open the device',
                onclick: openIt }, storedName || p.key);
            const footer = el('div', { class: 'dc-footer' }, nameButton, status, findButton);

            let value = null;
            let graph = null;
            let tabs = null;
            let packetsLink = null;
            const parts = [];
            if (p.show === 'button') {
                const info = el('span', { class: 'muted dc-button-info' }, [phy, mac].filter(Boolean).join(' · '));
                packetsLink = el('a', { class: 'dc-packets', hidden: true, download: '',
                    href: api.linkUrl(`devices/pcap/by-key/${encodeURIComponent(p.key)}/packets.pcapng`).href },
                'Download its packets');
                parts.push(el('div', { class: 'dc-button' },
                    el('button', { type: 'button', class: 'primary', onclick: openIt }, 'Open the device'), info, packetsLink));
            } else {
                if (p.show !== 'graph') {
                    value = stat(fieldTitle || 'Choose a value in the card’s settings');
                    parts.push(value.node);
                }
                if (p.graphed) {
                    tabs = spanTabs(settings, () => draw());
                    graph = historyGraph({ type: 'line', height: null });
                    if (!value)
                        parts.push(el('div', { class: 'muted dc-graph-title' }, fieldTitle || 'Choose a value in the card’s settings'));
                    parts.push(tabs.node, graph.node);
                }
            }
            body.append(el('div', { class: ['dc-card', `dc-${p.show}`] }, parts, footer));

            // Readings kept in the page, for a number with no server history
            const keepKey = `${dashboard}/${instance}`;
            let samples = null;
            if (graph && !p.hist) {
                const k = kept.get(keepKey);
                samples = k?.path === p.path ? k.samples : createSamples();
                kept.set(keepKey, { path: p.path, samples });
            }

            let last = null;
            let lastRecs;
            let now = 0;

            function draw() {
                if (!graph)
                    return;
                const span = tabs.span;
                let values = [];
                let note = '';
                if (p.hist) {
                    const r = last?.[p.hist.rrd];
                    // Counts of changes are zero when nothing happened; readings are blank
                    values = rrd.history(r, now, span, p.hist.change ? {} : { blank: NaN }).slice(0, -1);
                    if (!p.hist.change && p.change)
                        values = deltas(values);
                } else if (samples) {
                    values = samples.series(now, span === 'day' ? 'hour' : span);
                    if (p.change)
                        values = deltas(values);
                    note = 'since this page opened';
                }
                // All blank says "Nothing in this period"
                graph.draw(values.length ? values : [NaN], [spanLabels[span][0], note || spanLabels[span][1]]);
                tabs.offer(p.hist ? Object.keys(rrdVectors).filter((s) => Array.isArray(last?.[p.hist.rrd]?.[rrdVectors[s]])) :
                    ['minute', 'hour']);
            }

            // The device under its key now: same address, same phy
            async function findAgain() {
                if (!macPattern.test(mac) || !phy)
                    return;
                findButton.disabled = true;
                status.textContent = 'Looking for it…';
                try {
                    const r = await api.post('devices/views/all/devices.json', { fields: [`${base}.key`, `${base}.macaddr`, `${base}.phyname`] },
                        { page: 0, length: 50, search: mac });
                    const hit = (Array.isArray(r?.data) ? r.data : []).find((d) => validKey(d[`${base}.key`]) &&
                        String(d[`${base}.macaddr`]).toUpperCase() === mac.toUpperCase() && d[`${base}.phyname`] === phy);
                    if (hit && hit[`${base}.key`] !== p.key) {
                        settings.set({ device: hit[`${base}.key`] });
                        return;
                    }
                    status.textContent = 'Not seen on this server; no device with its address yet.';
                } catch (err) {
                    status.textContent = `Could not look for it: ${err?.message ?? err}`;
                }
                findButton.disabled = false;
            }

            return {
                update(data) {
                    const recs = data.deviceRecords;
                    now = data.now;
                    if (recs === null) {
                        status.textContent = 'This server can’t read devices by key.';
                        return;
                    }
                    const rec = recs?.get(p.key.toUpperCase());
                    const fresh = recs !== lastRecs;
                    lastRecs = recs;
                    body.firstElementChild?.classList.toggle('dc-gone', !rec);
                    if (!rec) {
                        status.textContent = 'Not seen on this server';
                        findButton.textContent = 'Find again';
                        findButton.hidden = !(macPattern.test(mac) && phy);
                        draw();
                        return;
                    }
                    findButton.hidden = true;
                    last = rec;
                    const name = deviceName(rec);
                    nameButton.textContent = name;
                    setTitle(custom || name);
                    // Kept for when the device is gone; once, so a name that keeps
                    // changing doesn't rewrite the settings every refresh
                    if (!storedName && fresh) {
                        storedName = name.slice(0, 120);
                        settings.set({ device_name: storedName }, { rebuild: false });
                    }
                    const heard = rec[`${base}.last_time`];
                    status.textContent = Number.isFinite(heard) && heard > 0 ? `heard ${format.ago(heard, now)}` : '';
                    if (packetsLink)
                        packetsLink.hidden = !(rec[`${base}.packets.total`] > 0);
                    const v = p.path && rec[p.path] !== undefined ? fieldValue(p.path, rec[p.path], now) : undefined;
                    if (value)
                        value.update(v === undefined ? '–' : formatValue(v), p.path ? fieldTitle : 'Choose a value in the card’s settings');
                    if (samples && fresh && typeof v === 'number')
                        samples.add(now, v);
                    draw();
                },
                destroy() {
                    graph?.destroy?.();
                },
            };
        },
    });

    // Minute / hour / day buttons for a card's graph, kept with the card;
    // offer(spans) hides the ones its history doesn't have
    function spanTabs(settings, onPick) {
        const spans = Object.keys(spanLabels);
        let picked = spans.includes(settings.get('span')) ? settings.get('span') : 'hour';
        let offered = spans;
        // The span shown: the one picked, or the longest there is
        const current = () => (offered.includes(picked) ? picked : offered[offered.length - 1]);
        const buttons = spans.map((s) => el('button', { type: 'button',
            onclick: () => {
                picked = s;
                settings.set({ span: s }, { rebuild: false });
                show();
                onPick(s);
            } }, s[0].toUpperCase() + s.slice(1)));
        const show = () => buttons.forEach((b, i) => {
            b.classList.toggle('active', spans[i] === current());
            b.hidden = !offered.includes(spans[i]);
        });
        show();
        return {
            node: el('div', { class: 'graph-tabs' }, buttons),
            get span() { return current(); },
            offer(list) {
                const next = spans.filter((s) => list.includes(s));
                if (next.length && next.join() !== offered.join()) {
                    offered = next;
                    show();
                }
            },
        };
    }

    // "Add to a dashboard" in the device panel, starting on the value
    // suggested for the device
    ui.deviceDetailFields.add({
        id: 'dashboard', section: 'base', priority: 25, title: 'Dashboard',
        help: 'Add a card for this device to one of the Overview\'s dashboards, showing one of its values (a meter\'s reading, say) ' +
            'and its graph.  Change what it shows from the card\'s settings while arranging the dashboard.',
        draw: (cell, _v, dev, state) => {
            const key = dev?.[`${base}.key`];
            if (!validKey(key))
                return el('span', { class: 'muted' }, '–');
            const boards = widgets.overview.dashboardList();
            const shape = JSON.stringify(boards);
            if (state.shape === shape && cell.childElementCount)
                return undefined;
            state.shape = shape;
            const pick = el('select', { 'aria-label': 'Dashboard to add the card to' },
                boards.map((b) => el('option', { value: b.id, selected: b.id === state.picked }, b.title)));
            const note = el('span', { class: 'muted', role: 'status' });
            const add = el('button', { type: 'button', onclick: () => {
                state.picked = pick.value;
                const values = deviceValues(dev, { now: kismet.clock.isKnown() ? kismet.clock.now() : Date.now() / 1000 });
                const history = ui.deviceHistory.list();
                const field = suggestField(values, history);
                const v = values.find((x) => x.path === field);
                const names = fieldNames(dev, { sections: ui.deviceDetails.list(), extraRows: ui.deviceDetailFields.list(),
                    columns: ui.deviceColumns.list() });
                const id = widgets.overview.addCard('device', {
                    device: key, device_name: deviceName(dev).slice(0, 120),
                    device_mac: str(dev[`${base}.macaddr`], 64), device_phy: str(dev[`${base}.phyname`], 64),
                    field: field ?? '', field_rrd: v?.rrd ?? '',
                    field_title: field ? (names.get(field)?.full ?? prettyName(field)) : '',
                }, pick.value);
                const title = boards.find((b) => b.id === pick.value)?.title ?? 'the dashboard';
                note.classList.toggle('form-error', !id);
                note.textContent = id ? `Added to ${title}.` :
                    'No room for another card: a dashboard holds 40 of these, and all the dashboards 200.';
            } }, 'Add a card');
            cell.replaceChildren(pick, ' ', add, ' ', note);
            return undefined;
        },
    });
}
