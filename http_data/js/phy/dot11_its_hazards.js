// ITS hazard warnings (DENMs) as map overlay shapes: what each cause code
// means, how it's grouped and drawn, and the shapes and legend for a list of
// warnings from /phy/phy80211/its/hazards.json.  No DOM here, so it can be
// tested alone; dot11_its.js polls the server and adds the overlay.

// Cause groups in legend order, each drawn in its own color and icon
export const hazardGroups = {
    traffic: { title: 'Traffic jam', icon: 'its-hz-traffic', color: 'hsl(30 95% 50%)' },
    accident: { title: 'Accident or collision risk', icon: 'its-hz-accident', color: 'hsl(0 80% 55%)' },
    wrongway: { title: 'Wrong-way driver', icon: 'its-hz-wrongway', color: 'hsl(320 75% 55%)' },
    roadworks: { title: 'Roadworks', icon: 'its-hz-roadworks', color: 'hsl(48 95% 48%)' },
    weather: { title: 'Adverse weather', icon: 'its-hz-weather', color: 'hsl(205 80% 55%)' },
    road: { title: 'Hazard on the road', icon: 'its-hz-road', color: 'hsl(20 55% 50%)' },
    vehicle: { title: 'Stopped or slow vehicle', icon: 'its-hz-vehicle', color: 'hsl(265 55% 62%)' },
    emergency: { title: 'Emergency vehicle', icon: 'its-hz-emergency', color: 'hsl(180 70% 42%)' },
    other: { title: 'Other warning', icon: 'alert', color: 'hsl(30 10% 55%)' },
};

// ETSI TS 102 894-2 CauseCodeType (DENM v2 CauseCodeChoice uses the same
// numbers): cause -> [text, group]
const causes = {
    1: ['Traffic jam', 'traffic'],
    2: ['Accident', 'accident'],
    3: ['Roadworks', 'roadworks'],
    5: ['Road impassable', 'road'],
    6: ['Slippery road', 'weather'],
    9: ['Hazardous road surface', 'road'],
    10: ['Obstacle on the road', 'road'],
    11: ['Animal on the road', 'road'],
    12: ['People on the road', 'road'],
    14: ['Wrong-way driver', 'wrongway'],
    15: ['Rescue and recovery work', 'roadworks'],
    17: ['Extreme weather', 'weather'],
    18: ['Poor visibility', 'weather'],
    19: ['Precipitation', 'weather'],
    20: ['Violence', 'other'],
    26: ['Slow vehicle', 'vehicle'],
    27: ['Dangerous end of queue', 'traffic'],
    28: ['Public transport vehicle approaching', 'emergency'],
    91: ['Vehicle breakdown', 'vehicle'],
    92: ['After a crash', 'accident'],
    93: ['Driver or passenger problem', 'vehicle'],
    94: ['Stationary vehicle', 'vehicle'],
    95: ['Emergency vehicle approaching', 'emergency'],
    96: ['Dangerous curve', 'road'],
    97: ['Collision risk', 'accident'],
    98: ['Signal violation', 'accident'],
    99: ['Dangerous situation', 'accident'],
    100: ['Railway level crossing', 'road'],
};

// ITS-S station types (phy_80211_its.h station_type_name)
const stationTypes = ['', 'pedestrian', 'cyclist', 'moped', 'motorcycle', 'passenger car', 'bus',
    'light truck', 'heavy truck', 'trailer', 'special vehicle', 'tram', 'light VRU vehicle', 'animal',
    'agricultural vehicle', 'roadside unit'];

// The most warnings drawn, newest first; each is a marker and maybe a line
export const maxHazards = 500;

const stationKey = /^[0-9A-Fa-f]{1,16}_[0-9A-Fa-f]{1,16}$/;

// The fields read from the server, by the names the records use below
export const hazardFields = ['action_station_id', 'action_sequence', 'state', 'cause_valid', 'cause', 'subcause',
    'event_position_valid', 'event_lat', 'event_lon', 'last_time', 'end_time', 'station_key', 'station_mac',
    'station_type', 'station_position_valid', 'station_lat', 'station_lon']
    .map((f) => [`its.hazard.${f}`, f]);

// A number from the server, or null
function num(v) {
    const n = typeof v === 'number' || (typeof v === 'string' && v.trim() !== '') ? Number(v) : NaN;
    return Number.isFinite(n) ? n : null;
}

// A cause code's text and group; anything unknown is an "other" warning
export function hazardCause(valid, cause) {
    const c = num(cause);
    if (!valid || !Number.isInteger(c) || !Object.hasOwn(causes, c))
        return { text: valid && Number.isInteger(c) && c > 0 && c < 256 ? `Warning (cause ${c})` : 'Warning',
            group: 'other' };
    return { text: causes[c][0], group: causes[c][1] };
}

// [lon, lat] when the flag says there's one and it's a real place
function lonLat(valid, lat, lon) {
    const a = num(lat);
    const o = num(lon);
    if (!valid || a === null || o === null || Math.abs(a) > 90 || Math.abs(o) > 180 || (a === 0 && o === 0))
        return null;
    return [o, a];
}

// A warning record made safe to draw, or null if it isn't an active warning
export function hazardRecord(r) {
    if (!r || typeof r !== 'object' || Array.isArray(r))
        return null;
    if (r.state !== undefined && r.state !== 'active')
        return null;
    const cause = hazardCause(!!r.cause_valid, r.cause);
    const sub = num(r.subcause);
    const type = num(r.station_type);
    const key = typeof r.station_key === 'string' && stationKey.test(r.station_key) ? r.station_key : null;
    const mac = typeof r.station_mac === 'string' && /^[0-9A-Fa-f:]{17}$/.test(r.station_mac) ? r.station_mac : '';
    return {
        id: `${num(r.action_station_id) ?? 0}/${num(r.action_sequence) ?? 0}`,
        cause: cause.text,
        group: cause.group,
        subcause: r.cause_valid && sub !== null && Number.isInteger(sub) && sub > 0 && sub < 256 ? sub : null,
        event: lonLat(!!r.event_position_valid, r.event_lat, r.event_lon),
        station: lonLat(!!r.station_position_valid, r.station_lat, r.station_lon),
        stationKey: key,
        stationMac: mac,
        stationType: type !== null && Number.isInteger(type) && type > 0 && type < stationTypes.length ?
            stationTypes[type] : '',
        last: num(r.last_time) ?? 0,
        end: num(r.end_time) ?? 0,
    };
}

// The active warnings in a reply, newest first
export function hazardList(reply) {
    if (!Array.isArray(reply))
        return [];
    return reply.map(hazardRecord).filter(Boolean).sort((a, b) => b.last - a.last);
}

// "Ends in 12m", or when it ends if that has already passed by this clock
// (a replayed capture keeps its own times).  To the minute, so the drawing
// changes once a minute at most.
export function endText(end, now, fmt) {
    if (!(end > 0))
        return '';
    if (!Number.isFinite(now) || end <= now)
        return `Ends ${fmt.time(end)}`;
    const left = end - now;
    if (left < 60)
        return 'Ends in under a minute';
    return `Ends in ${left < 3600 ? `${Math.ceil(left / 60)}m` : fmt.duration(left)}`;
}

// The hover text of a warning, one line each
export function hazardLines(h, now, fmt, censorText = (s) => s) {
    const lines = [h.subcause !== null ? `${h.cause} (sub-cause ${h.subcause})` : h.cause];
    const ends = endText(h.end, now, fmt);
    if (ends)
        lines.push(ends);
    const from = [h.stationType, censorText(h.stationMac)].filter(Boolean).join(' ');
    lines.push(from ? `Sent by ${from}` : 'Sent by an ITS station');
    if (!h.event)
        lines.push('Drawn at the station: the warning has no event position');
    if (h.stationKey)
        lines.push('Click to open the station');
    return lines;
}

// Overlay shapes for the warnings: a line to the station that sent each
// (when both places are known), under a marker at the event position, or at
// the station when there's none.  open(key) opens a station.
export function hazardShapes(list, { now, fmt, censorText, open } = {}) {
    const lines = [];
    const markers = [];
    for (const h of list.slice(0, maxHazards)) {
        const at = h.event ?? h.station;
        if (!at)
            continue;
        const g = hazardGroups[h.group] ?? hazardGroups.other;
        if (h.event && h.station && (h.event[0] !== h.station[0] || h.event[1] !== h.station[1]))
            lines.push({ type: 'line', points: [h.station, h.event], color: g.color, weight: 2, dash: '4 4',
                className: 'its-hazard-link' });
        const marker = { type: 'marker', center: at, icon: g.icon, color: g.color, className: 'its-hazard',
            label: hazardLines(h, now, fmt, censorText) };
        if (h.stationKey && typeof open === 'function') {
            const key = h.stationKey;
            marker.onClick = () => open(key);
        }
        markers.push(marker);
    }
    return [...lines, ...markers];
}

// The legend: a swatch for each group being drawn, or null when none is
export function hazardLegend(list) {
    const drawn = new Set(list.slice(0, maxHazards).filter((h) => h.event || h.station).map((h) => h.group));
    if (!drawn.size)
        return null;
    const items = Object.entries(hazardGroups).filter(([id]) => drawn.has(id))
        .map(([, g]) => ({ title: g.title, color: g.color, icon: g.icon }));
    const more = list.length > maxHazards ? `  Only the ${maxHazards} newest of ${list.length} are drawn.` : '';
    return { title: 'Hazard warnings', items,
        note: 'Active warnings (DENMs) ITS stations sent, as they sent them; Kismet doesn\'t check them.  ' +
            `A dashed line joins each to the station that sent it.${more}` };
}

// What to compare to tell whether the drawing would change
export function hazardKey(list, now) {
    // The time left is shown to the minute
    const tick = Number.isFinite(now) ? Math.floor(now / 60) : 0;
    return `${tick}|${list.length}|${list.slice(0, maxHazards).map((h) => [h.id, h.group, h.cause, h.subcause, h.event,
        h.station, h.stationKey, h.stationMac, h.stationType, h.end].join(',')).join(';')}`;
}
