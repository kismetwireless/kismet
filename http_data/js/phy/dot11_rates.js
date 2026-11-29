// Wi-Fi client link rates: text for the PHY rates in a client's rate summary
// (dot11.rate_summary) and graph series from its rate history
// (/phy/phy80211/by-key/<key>/rate_history).  No DOM, so it can be tested on
// its own.

const rh = 'dot11.rate_history';
const rs = 'dot11.rate_summary';

// The server's PHY numbers: 0 none, 1 legacy, 2 HT, 3 VHT, 4 HE, 5 EHT, 6 S1G
export const legacyMode = 1;
const modeNames = ['', 'Legacy', 'HT', 'VHT', 'HE', 'EHT', 'S1G'];
const modeTitles = ['', 'Legacy (802.11a/b/g)', 'HT (Wi-Fi 4)', 'VHT (Wi-Fi 5)', 'HE (Wi-Fi 6)', 'EHT (Wi-Fi 7)',
    'S1G (HaLow)'];

// More buckets than any reply should have; a longer one is cut
const maxBuckets = 1440;

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : NaN);
const count = (v) => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);
const validMode = (m) => Number.isInteger(m) && m > 0 && m < modeNames.length;

// A PHY's short name ('HE'), or '' for none or an unknown one
export function modeName(m) {
    return validMode(m) ? modeNames[m] : '';
}

// A PHY's name with its Wi-Fi generation ('HE (Wi-Fi 6)')
export function modeTitle(m) {
    return validMode(m) ? modeTitles[m] : '';
}

// A rate in kbps as text: '650 kbit/s', '54 Mbit/s', '1.2 Gbit/s'; '-' for
// none
export function rateText(kbps) {
    const v = num(kbps);
    if (!(v > 0))
        return '-';
    if (v < 1000)
        return `${Math.round(v)} kbit/s`;
    if (v < 1e6) {
        const m = v / 1000;
        return `${m >= 100 ? Math.round(m) : +m.toFixed(1)} Mbit/s`;
    }
    const g = v / 1e6;
    return `${+g.toFixed(g >= 10 ? 1 : 2)} Gbit/s`;
}

// What a rate was sent with: 'HE MCS 7, 2 streams, 80 MHz', or 'legacy'
export function linkParts(mode, mcs, nss, bw) {
    if (mode === legacyMode)
        return 'legacy';
    if (!validMode(mode))
        return '';
    const parts = [`${modeName(mode)} MCS ${count(mcs)}`];
    if (count(nss))
        parts.push(`${count(nss)} stream${count(nss) === 1 ? '' : 's'}`);
    if (count(bw))
        parts.push(`${count(bw)} MHz`);
    return parts.join(', ');
}

// The newest rate one way ('uplink' or 'downlink') in a rate summary, as
// '1.2 Gbit/s (HE MCS 11, 2 streams, 80 MHz)'; '' when there is none
export function summaryText(summary, dir) {
    const f = (k) => summary?.[`${rs}.${dir}_${k}`];
    const kbps = num(f('kbps'));
    if (!(kbps > 0) || !validMode(f('mode')))
        return '';
    return `${rateText(kbps)} (${linkParts(f('mode'), f('mcs'), f('nss'), f('bw_mhz'))})`;
}

// One direction's buckets over one span ('minute' or 'hour') of a rate history
// reply, as graph series: rates in kbps, gaps (NaN) where a bucket has no
// frames, MCS and streams gaps where it's legacy (which has neither), and the
// runs of legacy buckets as { from, to }.  Null when the direction has no
// buckets.
export function rateSeries(dir, span) {
    const s = dir?.[`${rh}.${span}`];
    const list = (k) => (Array.isArray(s?.[`${rh}.${k}`]) ? s[`${rh}.${k}`] : []);
    const start = num(s?.[`${rh}.start`]);
    const step = num(s?.[`${rh}.step`]);
    const frames = list('frames');
    const n = Math.min(frames.length, maxBuckets);
    if (!(start > 0) || !(step > 0) || !n)
        return null;
    const [mean, max, mode, mcs, nss, bw] = ['mean_kbps', 'max_kbps', 'mode', 'mcs', 'nss', 'bw_mhz'].map(list);
    const out = { start, step, count: n, end: start + n * step, total: 0,
        frames: [], mean: [], max: [], mode: [], mcs: [], nss: [], width: [], legacy: [] };
    for (let i = 0; i < n; i++) {
        const fr = count(frames[i]);
        const m = fr ? num(mode[i]) : 0;
        const rated = fr > 0 && validMode(m);
        const ht = rated && m !== legacyMode;
        const at = (a) => (fr > 0 && num(a[i]) > 0 ? num(a[i]) : NaN);
        out.total += fr;
        out.frames.push(fr);
        out.mode.push(rated ? m : 0);
        out.mean.push(at(mean));
        out.max.push(at(max));
        // MCS 0 is a real index; streams and width of 0 are unknown
        out.mcs.push(ht && num(mcs[i]) >= 0 ? num(mcs[i]) : NaN);
        out.nss.push(ht ? at(nss) : NaN);
        out.width.push(rated ? at(bw) : NaN);
        if (m === legacyMode) {
            const last = out.legacy[out.legacy.length - 1];
            if (last && last.to === i)
                last.to = i + 1;
            else
                out.legacy.push({ from: i, to: i + 1 });
        }
    }
    return out;
}

// The frames one direction left out, since its history started
export function dropped(dir) {
    const f = (k) => count(dir?.[`${rh}.${k}`]);
    return { late: f('late'), future: f('future'), invalid: f('invalid'), unrated: f('unrated') };
}

// Sentences about the frames left out of one direction, for under its graphs
export function droppedNotes(dir) {
    const d = dropped(dir);
    const n = (v, one, many) => `${v.toLocaleString()} ${v === 1 ? one : many}`;
    const out = [];
    if (d.late)
        out.push(`${n(d.late, 'frame was', 'frames were')} left out for a capture time before the previous ` +
            'minute.  This happens when several sensors hear the client and one\'s clock is behind another\'s.');
    if (d.future)
        out.push(`${n(d.future, 'frame was', 'frames were')} left out for a capture time more than 5 minutes ` +
            'past the server\'s clock.');
    if (d.invalid)
        out.push(`${n(d.invalid, 'frame was', 'frames were')} left out for a capture time at or before 2000, ` +
            'from a sensor whose clock isn\'t set.');
    if (d.unrated)
        out.push(`${n(d.unrated, 'frame', 'frames')} had no rate Kismet could work out (an unknown or reserved MCS, ` +
            'or several users in one frame).');
    return out;
}

// The capture time of a direction's newest counted frame, or 0
export function lastTime(dir) {
    return count(dir?.[`${rh}.last_time`]);
}

// Whether a reply holds a history at all: a known device without one is {}
export function hasHistory(reply) {
    const isMap = (v) => !!v && typeof v === 'object';
    return isMap(reply) && (isMap(reply[`${rh}.uplink`]) || isMap(reply[`${rh}.downlink`]));
}

// Why there's no history, from /phy/phy80211/rate_history/status:
// 'off', 'cap', or 'none'
export function noHistoryReason(status) {
    if (!status || typeof status !== 'object')
        return 'none';
    if (!status[`${rh}.enabled`])
        return 'off';
    if (status[`${rh}.cap_reached`])
        return 'cap';
    return 'none';
}
