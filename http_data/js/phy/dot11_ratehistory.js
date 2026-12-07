// The graphs in a Wi-Fi client's "Link rates" details: the PHY rate of the
// data frames it sent (uplink) and was sent (downlink), by minute over its
// last active hour or by hour over its last active day.  Read from
// /phy/phy80211/by-key/<key>/rate_history.json when the details show it and every
// refreshSeconds after, while it's on screen.
//
//   const view = rateHistoryView(kismet, deviceKey);
//   cell.replaceChildren(view.node);
//   view.poke();        // from the details redraw: reads now if never read

import { rateSeries, rateText, droppedNotes, lastTime, hasHistory, noHistoryReason, modeName,
    legacyMode } from './dot11_rates.js';

const refreshSeconds = 10;
const rh = 'dot11.rate_history';
const spans = [['minute', 'Last active hour'], ['hour', 'Last active day']];
const directions = [
    ['uplink', 'Uplink', 'Data frames sent by the client.'],
    ['downlink', 'Downlink', 'Data frames sent to the client by its access point.'],
];

export function rateHistoryView(kismet, key) {
    const { api, dom, format, settings } = kismet;
    const { el } = dom;
    const { historyGraph, charts } = kismet.widgets;

    const pickedSpan = () => {
        const s = settings.get('dot11.rate_history.span', 'minute');
        return spans.some(([id]) => id === s) ? s : 'minute';
    };
    // The setting's watcher below redraws
    const buttons = spans.map(([id, label]) => el('button', { type: 'button', dataset: { span: id },
        onclick: () => settings.set('dot11.rate_history.span', id) }, label));
    const tabs = el('div', { class: 'graph-tabs' }, buttons);
    const message = el('p', { class: 'muted rate-history-note' }, 'Reading the rate history…');
    const blocks = directions.map(([dir, title, what]) => {
        const caption = el('div', { class: 'muted rate-history-caption' });
        const body = el('div', { class: 'rate-history-graphs' });
        const notes = el('div', { class: 'rate-history-notes' });
        const node = el('div', { class: 'rate-history-dir', dataset: { dir } },
            el('div', { class: 'rate-history-title' }, title, el('span', { class: 'muted' }, what)),
            caption, body, notes);
        return { dir, node, caption, body, notes, graphs: null, shown: null };
    });
    const node = el('div', { class: 'rate-history' }, tabs, message, ...blocks.map((b) => b.node));

    let reply;              // undefined until read; null when the device is gone
    let status = null;
    let timer = null;
    let reading = false;
    let everConnected = false;
    let failed = false;
    // A span picked in another device's panel applies here at once too
    const stopWatching = settings.watch('dot11.rate_history.span', () => render());

    // The time of each bucket, and what was sent most in it
    const pointLabel = (b) => (i) => {
        const s = b.shown;
        if (!s)
            return '';
        const t = s.start + i * s.step;
        const when = s.step >= 3600 ? `${format.clock(t)} to ${format.clock(t + s.step)}` : format.clock(t);
        const fr = s.frames[i];
        const kind = s.mode[i] === legacyMode ? 'legacy' : modeName(s.mode[i]);
        return fr ? `${when}: ${fr.toLocaleString()} frame${fr === 1 ? '' : 's'}${kind ? `, ${kind}` : ''}` :
            `${when}: no frames`;
    };
    const index = (v) => (Number.isFinite(v) ? String(v) : '-');
    const mhz = (v) => (Number.isFinite(v) ? `${v} MHz` : '-');

    function makeGraphs(b) {
        return {
            rate: historyGraph({ type: 'line', title: 'PHY rate', height: '7rem', min: 0,
                fmt: rateText, axisFmt: rateText, pointLabel: pointLabel(b) }),
            link: historyGraph({ type: 'line', title: 'MCS, spatial streams and channel width', height: '7rem', min: 0,
                fmt: index, axisFmt: index, pointLabel: pointLabel(b) }),
        };
    }

    function drop(b) {
        b.graphs?.rate.destroy();
        b.graphs?.link.destroy();
        b.graphs = null;
        b.shown = null;
    }

    function drawDirection(b, span) {
        const dir = reply[`${rh}.${b.dir}`];
        const s = rateSeries(dir, span);
        const notes = droppedNotes(dir);
        dom.replace(b.notes, ...notes.map((t) => el('p', { class: 'muted rate-history-note' }, t)));
        const last = lastTime(dir);
        if (!s || !last) {
            drop(b);
            b.caption.textContent = 'No counted frames yet.';
            b.body.replaceChildren();
            return;
        }
        // Capture time: the window ends at the newest counted frame, not now
        b.caption.textContent = `${span === 'hour' ? 'By hour, over the day' : 'By minute, over the hour'} up to its ` +
            `newest counted frame at ${format.time(last)} (capture time).`;
        if (!b.graphs) {
            b.graphs = makeGraphs(b);
            b.body.replaceChildren(b.graphs.rate.node, b.graphs.link.node);
        }
        b.shown = s;
        const labels = [format.clock(s.start), format.clock(s.end)];
        b.graphs.rate.draw([
            { label: 'Highest', color: charts.series(1), values: s.max, fill: true },
            { label: 'Mean', color: charts.series(0), values: s.mean, fill: false },
        ], labels);
        b.graphs.link.annotate({ bands: s.legacy.map((r) => ({ ...r, color: 'var(--muted)',
            label: 'Legacy rate: no MCS or spatial streams' })) });
        b.graphs.link.draw([
            { label: 'MCS', color: charts.series(0), values: s.mcs, step: true },
            { label: 'Streams', color: charts.series(1), values: s.nss, step: true },
            { label: 'Width', color: charts.series(2), values: s.width, step: true, axis: 'right', unit: 'MHz', fmt: mhz },
        ], labels);
    }

    function render() {
        const span = pickedSpan();
        for (const btn of buttons) {
            btn.classList.toggle('active', btn.dataset.span === span);
            btn.setAttribute('aria-pressed', String(btn.dataset.span === span));
        }
        const ok = hasHistory(reply);
        tabs.hidden = !ok;
        blocks.forEach((b) => {
            b.node.hidden = !ok;
            if (!ok)
                drop(b);
        });
        if (reply === undefined) {
            message.textContent = failed ? 'Could not read the rate history; trying again.' : 'Reading the rate history…';
        } else if (reply === null) {
            message.textContent = 'The server no longer has this device.';
        } else if (!ok) {
            const why = noHistoryReason(status);
            const max = Number(status?.[`${rh}.max_clients`]) || 0;
            message.textContent = why === 'off' ? 'Rate history is off on this server; dot11.rate_history.enabled=true in ' +
                'kismet_site.conf turns it on.' :
                why === 'cap' ? `No rate history for this client: the server keeps one for at most ` +
                    `${max.toLocaleString()} clients (dot11.rate_history.max_clients), and that many had one.` :
                    'No rate history for this client yet.';
        }
        message.hidden = ok;
        if (ok)
            blocks.forEach((b) => drawDirection(b, span));
    }

    async function read() {
        reading = true;
        const alive = () => node.isConnected;
        try {
            const r = await api.get(`phy/phy80211/by-key/${encodeURIComponent(key)}/rate_history.json`, { alive });
            // Only an empty reply needs the reason
            status = hasHistory(r) ? null :
                await api.get('phy/phy80211/rate_history/status.json', { alive }).catch(() => null);
            reply = r;
            failed = false;
            render();
        } catch (err) {
            // Keep what's drawn unless the device went away
            failed = true;
            if (err?.status === 404)
                reply = null;
            render();
        } finally {
            reading = false;
        }
    }

    async function refresh() {
        clearTimeout(timer);
        if (node.isConnected) {
            everConnected = true;
        } else if (everConnected) {
            blocks.forEach(drop);
            stopWatching();
            return;
        }
        const onScreen = node.checkVisibility ? node.checkVisibility() : node.offsetParent !== null;
        if (node.isConnected && onScreen && document.visibilityState !== 'hidden' && !reading)
            await read();
        timer = setTimeout(refresh, (everConnected ? refreshSeconds : 0.5) * 1000);
    }

    render();
    refresh();

    return {
        node,
        // Read at once if it hasn't been read yet, such as when its group is opened
        poke() {
            if (reply === undefined && !reading && node.isConnected)
                refresh();
        },
    };
}
