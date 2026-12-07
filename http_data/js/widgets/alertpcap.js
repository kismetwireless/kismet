// Download links for the packets the kismetdb log holds around an alert.
//
//   const st = await kismet.widgets.alertPcap.refreshStatus();  // when a view opens
//   const node = kismet.widgets.alertPcap.links(alert);         // null: nothing to offer
//   const off = kismet.widgets.alertPcap.note();                // why not, or null
//
// status() is the last /alerts/pcap/status.json, read again when it's older
// than statusSeconds; refreshStatus() reads it now (kismetdb logging can be
// turned on and off while the server runs).  Both give null when the server
// has no alert pcaps (older servers; not asked again) or before the first read.
//
// A download is fetched rather than linked, so a refusal (the alert left the
// backlog, the log rotated, the server is busy) shows next to the link instead
// of saving an error page as a .pcapng.  The file is held in memory until it is
// saved, up to the server's logging.kismetdb.alert_pcap.max_mb.  Links for one alert in
// several places share its progress and last result.

import * as api from '../core/api.js';
import { el } from '../core/dom.js';
import { icon, define, has } from '../core/icons.js';
import { size, count } from '../core/format.js';
import { parseStatus, pcapOffer, pcapPath, pcapFileName, pcapngSummary, errorText } from '../core/alertpcap.js';

const statusSeconds = 30;
const keepStates = 64;

if (!has('download'))
    define('download', '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>');

let gone = false;
let statusAt = 0;
let statusReply = null;
let statusPending = null;

async function readStatus() {
    try {
        statusReply = parseStatus(await api.get('alerts/pcap/status.json'));
    } catch (err) {
        if (err.status === 404)
            gone = true;
        statusReply = null;
    }
    statusAt = Date.now();
}

function startRead() {
    statusPending ??= readStatus().finally(() => { statusPending = null; });
    return statusPending;
}

export function status() {
    if (!gone && !statusPending && Date.now() - statusAt > statusSeconds * 1000)
        startRead();
    return gone ? null : statusReply;
}

// Read the status now, for a view that has just opened
export async function refreshStatus() {
    if (gone)
        return null;
    await startRead();
    return gone ? null : statusReply;
}

export const supported = () => !gone;

// What links(alert) would offer, { hash, devices, all } or null, for views that
// redraw only when it changes
export const offer = (alert) => pcapOffer(alert, status());

// Why there are no links, for a server that has the downloads but can't give one now
export function note(st = status()) {
    if (!st || st.available)
        return null;
    return el('span', { class: 'muted alert-pcap-off' },
        `Packet downloads are off: ${st.reasonText || 'the kismetdb log or its packet logging is off'}.`);
}

// Per alert hash: { busy: filter or null, text, kind: 'ok' | 'warn' | 'error' }
const states = new Map();
// Per alert hash: redraw functions of the links shown for it
const views = new Map();

function setState(hash, s) {
    states.delete(hash);
    states.set(hash, s);
    while (states.size > keepStates)
        states.delete(states.keys().next().value);
    const fns = views.get(hash);
    if (!fns)
        return;
    for (const fn of [...fns])
        if (!fn())
            fns.delete(fn);
    if (!fns.size)
        views.delete(hash);
}

function saveFile(name, blob) {
    const url = URL.createObjectURL(blob);
    const link = el('a', { href: url, download: name, hidden: true });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
}

// What a finished download held, and what the server left out
function doneText(sum, st, headers, seconds) {
    const parts = [];
    if (!sum.packets)
        parts.push('Saved an empty pcap: the log has no matching packets in this window.');
    else
        parts.push(`Saved ${count(sum.packets)} packet${sum.packets === 1 ? '' : 's'} (${size(sum.bytes)}).`);
    if ((st.maxPackets && sum.packets >= st.maxPackets) || (st.maxBytes && sum.bytes + 65536 > st.maxBytes))
        parts.push('It stopped at the server\'s size limit, keeping the earliest packets.');
    // the server ends the file cleanly at its time limit, so only the time taken tells
    if (st.deadlineS && seconds >= st.deadlineS - 1)
        parts.push('It stopped at the server\'s time limit; some packets may be missing.');
    if (headers.get('X-Kismet-Alert-Pcap-Partial') === '1')
        parts.push('The log starts after the window does, so its first seconds are missing.');
    if (headers.get('X-Kismet-Alert-Pcap-Window-Clamped') === '1')
        parts.push('The alert is recent, so the window ends now.');
    return parts.join('  ');
}

async function download(hash, filter) {
    if (states.get(hash)?.busy)
        return;
    setState(hash, { busy: filter, text: 'Downloading…', kind: 'ok' });
    const st = statusReply;
    // A long window can take the server a while; it gives up at deadline_s itself
    const timeout = ((st?.deadlineS ?? 600) + 30) * 1000;
    const started = Date.now();
    try {
        // A log read error answers 503 with Retry-After; asked again before showing it
        const r = await api.probe(pcapPath(hash, filter), { timeout, busyTries: 2 });
        if (!r.ok) {
            const text = await r.text().catch(() => '');
            setState(hash, { busy: null, text: errorText(r.status, text.split('\n')[0], r.headers.get('Retry-After')), kind: 'error' });
            return;
        }
        const buf = await r.arrayBuffer();
        const sum = pcapngSummary(buf);
        if (!sum.valid) {
            setState(hash, { busy: null, text: 'The server\'s reply was not a complete pcapng file; nothing was saved.', kind: 'error' });
            return;
        }
        saveFile(pcapFileName(hash, filter), new Blob([buf], { type: 'application/octet-stream' }));
        setState(hash, { busy: null, text: doneText(sum, st ?? {}, r.headers, (Date.now() - started) / 1000),
            kind: sum.packets ? 'ok' : 'warn' });
    } catch (err) {
        // probe reports its own timeout as unreachable too; the time taken tells them apart
        const timedOut = Date.now() - started >= timeout - 1000;
        const text = err?.status === 0 && !timedOut ? errorText(0) :
            'The download took too long or was cut off; try again at a quieter time.';
        setState(hash, { busy: null, text, kind: 'error' });
    }
}

// The links for an alert, or null when the server can't give a pcap for it.
// compact: shorter labels, for lists.
export function links(alert, { compact = false } = {}) {
    const st = status();
    const offer = pcapOffer(alert, st);
    if (!offer)
        return null;
    const { hash } = offer;
    const half = st.windowS;
    const button = (filter, label, title) => el('button', { type: 'button', class: 'link-button alert-pcap-link', title,
        dataset: { filter }, onclick: (e) => { e.stopPropagation(); download(hash, filter); } },
    icon('download'), el('span', {}, label));
    const buttons = [
        offer.devices ? button('devices', 'pcap', `The packets to or from this alert's devices, ${half} seconds either side of it`) : null,
        button('all', 'all traffic', `Every packet the log holds from ${half} seconds either side of this alert`),
    ].filter(Boolean);
    const msg = el('span', { class: 'alert-pcap-msg', role: 'status' });
    const node = el('span', { class: ['alert-pcap', compact && 'alert-pcap-compact'], dataset: { hash: String(hash) } },
        el('span', { class: 'alert-pcap-links' }, buttons,
            compact ? null : el('span', { class: 'muted' }, ` ±${half} s`)),
        msg);

    let shown = false;
    const draw = () => {
        if (shown && !node.isConnected)
            return false;
        shown ||= node.isConnected;
        const s = states.get(hash);
        for (const b of buttons)
            b.disabled = !!s?.busy;
        msg.className = ['alert-pcap-msg', s && `alert-pcap-${s.kind}`].filter(Boolean).join(' ');
        msg.textContent = s?.text ?? '';
        return true;
    };
    draw();
    const fns = views.get(hash) ?? new Set();
    for (const fn of [...fns])
        if (!fn())
            fns.delete(fn);
    fns.add(draw);
    views.set(hash, fns);
    return node;
}
