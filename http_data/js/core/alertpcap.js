// Pure helpers for the alert pcap downloads (no DOM; see widgets/alertpcap.js):
// which alerts can offer one, the download path and file name, what a
// downloaded pcapng holds, and the text for the server's error replies.

const a = 'kismet.alert';
const macFields = ['transmitter_mac', 'source_mac', 'dest_mac', 'other_mac'];
const macPattern = /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/;
// Later than any real alert (the server's own limit is 1e11)
const maxTime = 1e11;

const num = (v, dfl = 0) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : dfl);

// The server's /alerts/pcap/status.json, with every number checked; null for
// anything that isn't a status reply
export function parseStatus(r) {
    if (!r || typeof r !== 'object' || typeof r.available !== 'boolean')
        return null;
    return {
        available: r.available,
        reason: typeof r.reason === 'string' ? r.reason : '',
        reasonText: typeof r.reason_text === 'string' ? r.reason_text.slice(0, 300) : '',
        windowS: num(r.window_s, 10),
        maxWindowS: num(r.max_window_s, 300),
        maxPackets: num(r.max_packets),
        maxBytes: num(r.max_bytes),
        deadlineS: num(r.deadline_s, 600),
        coveredSince: num(r.covered_since),
    };
}

// The alert's addresses a "devices" download matches: set, not all zero, not broadcast
export function alertMacs(alert) {
    const out = [];
    for (const f of macFields) {
        const v = alert?.[`${a}.${f}`];
        if (typeof v !== 'string')
            continue;
        const m = v.toUpperCase();
        if (!macPattern.test(m) || m === '00:00:00:00:00:00' || m === 'FF:FF:FF:FF:FF:FF' || out.includes(m))
            continue;
        out.push(m);
    }
    return out;
}

// The alert's id in the download path; null when it has none (older servers send 0)
export function alertHash(alert) {
    const h = alert?.[`${a}.hash`];
    return Number.isInteger(h) && h > 0 && h <= 0xffffffff ? h : null;
}

// The time the download's window is centred on: the packet that raised the
// alert, or the alert's own time
export function alertCentre(alert) {
    for (const f of ['packet_timestamp', 'timestamp']) {
        const t = alert?.[`${a}.${f}`];
        if (typeof t === 'number' && Number.isFinite(t) && t > 0 && t < maxTime)
            return t;
    }
    return null;
}

// What to offer for an alert: { hash, devices, all }, or null when the server
// can't give a pcap for it (logging off, no id, or older than the log's packets).
// The links ask for the default window, so that's the one checked.
export function pcapOffer(alert, status) {
    if (!status?.available)
        return null;
    const hash = alertHash(alert);
    const centre = alertCentre(alert);
    if (hash === null || centre === null)
        return null;
    if (status.coveredSince && Math.floor(centre) + status.windowS < status.coveredSince)
        return null;
    return { hash, devices: alertMacs(alert).length > 0, all: true };
}

export function pcapPath(hash, filter) {
    return `alerts/by-id/${encodeURIComponent(String(hash))}/pcap.pcapng?filter=${filter === 'all' ? 'all' : 'devices'}`;
}

export function pcapFileName(hash, filter) {
    return `kismet-alert-${Number(hash) >>> 0}${filter === 'all' ? '-all' : ''}.pcapng`;
}

// Packets in a pcapng: { valid, packets, bytes } with bytes the captured packet
// data.  Reads only block headers; stops at the first block that doesn't fit.
export function pcapngSummary(buf) {
    const out = { valid: false, packets: 0, bytes: 0 };
    if (!(buf instanceof ArrayBuffer) || buf.byteLength < 28)
        return out;
    const v = new DataView(buf);
    if (v.getUint32(0, true) !== 0x0a0d0d0a)
        return out;
    const magic = v.getUint32(8, true);
    if (magic !== 0x1a2b3c4d && magic !== 0x4d3c2b1a)
        return out;
    let le = magic === 0x1a2b3c4d;
    let off = 0;
    while (off + 12 <= buf.byteLength) {
        const type = v.getUint32(off, le);
        if (type === 0x0a0d0d0a) {
            // each section says its own byte order
            const m = v.getUint32(off + 8, true);
            if (m !== 0x1a2b3c4d && m !== 0x4d3c2b1a)
                return out;
            le = m === 0x1a2b3c4d;
        }
        const len = v.getUint32(off + 4, le);
        if (len < 12 || len % 4 || off + len > buf.byteLength)
            return out;
        // enhanced (6) and simple (3) packet blocks; captured length at 20 and 8
        if (type === 6 && len >= 32) {
            out.packets++;
            out.bytes += v.getUint32(off + 20, le);
        } else if (type === 3 && len >= 16) {
            out.packets++;
            out.bytes += Math.min(v.getUint32(off + 8, le), len - 16);
        }
        off += len;
    }
    out.valid = off === buf.byteLength;
    return out;
}

// The text for a failed download, from the HTTP status and the server's one line
export function errorText(status, text, retryAfter) {
    const raw = typeof text === 'string' ? text.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 200) : '';
    const said = raw.replace(/\.+$/, '');
    switch (status) {
    case 0:
        return 'The Kismet server could not be reached.';
    case 400:
        return said ? `The server refused the request: ${said}` : 'The server refused the request.';
    case 401:
    case 403:
        return 'Not logged in to the Kismet server, or this login may not download packets.';
    case 404:
        return 'This alert is no longer in the server\'s alert list.';
    case 410:
        return 'The kismetdb log no longer holds packets from the time of this alert (it was rotated, or its packets expired).';
    case 429: {
        const s = /^\s*\d{1,4}\s*$/.test(retryAfter ?? '') ? Number(retryAfter) : 0;
        return `The server is busy with other pcap downloads; try again${s ? ` in ${s} seconds` : ' shortly'}.`;
    }
    case 503:
        // The server says why (logging off, a read error to retry); shown as it is
        return raw || 'No packets to download: the kismetdb log or its packet logging is off.';
    default:
        return said ? `The download failed (${status}): ${said}` : `The download failed (${status}).`;
    }
}
