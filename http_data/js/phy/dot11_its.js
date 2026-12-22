// ITS-G5 (802.11p) stations on the map, at the position each station sends
// in its CAMs (the device's reported location); stations that haven't sent
// one aren't drawn.  The icon shows the kind of station: vehicle, vulnerable
// road user (pedestrian, cyclist, ...), roadside unit, or unknown.
// The hazard warnings (DENMs) stations send are a map overlay of their own,
// there while the server has active ones (dot11_its_hazards.js).

import { hazardFields, hazardList, hazardShapes, hazardLegend, hazardKey } from './dot11_its_hazards.js';

const its = 'its.device/its.device';

// The server's ITS device types and how each is drawn
const kinds = {
    'ITS Vehicle': { kind: 'vehicle', title: 'Vehicle', icon: 'its-vehicle', color: 'hsl(28 90% 50%)' },
    'ITS VRU': { kind: 'vru', title: 'Road user (VRU)', icon: 'its-vru', color: 'hsl(340 75% 55%)' },
    'ITS Roadside Unit': { kind: 'roadside', title: 'Roadside unit', icon: 'its-roadside', color: 'hsl(265 50% 60%)' },
};
const station = { kind: 'station', title: 'Unknown type', icon: 'unknown', color: 'hsl(28 35% 55%)' };

// The station kinds in legend order
export const stationKinds = [...Object.values(kinds), station];

// How a device of this type is drawn; anything else is an unknown station
export function itsKind(type) {
    return typeof type === 'string' && Object.hasOwn(kinds, type) ? kinds[type] : station;
}

// The station type to show, without the server's placeholders
export function itsTypeText(name) {
    if (typeof name !== 'string')
        return '';
    const t = name.trim();
    return t === 'unknown' || t === 'reserved' ? '' : t.slice(0, 40);
}

export function registerIts(kismet) {
    const { ui, icons, format } = kismet;

    // Seen from above, front up, so the heading turns it
    icons.define('its-vehicle', '<rect x="7" y="3" width="10" height="18" rx="3"/><path d="M8.5 8.5h7M8.5 16h7"/>');
    icons.define('its-vru', '<circle cx="12" cy="4.5" r="2"/><path d="M12 7.5v7M8 10.5h8M12 14.5l-3 6.5M12 14.5l3 6.5"/>');
    icons.define('its-roadside', '<rect x="6" y="3" width="12" height="8" rx="1"/><path d="M12 11v10M9 21h6"/>');

    // Moving vehicles point where they're going
    const moving = (d) => itsKind(d.type).kind === 'vehicle' && (d.rep_speed ?? 0) > 1 && Number.isFinite(d.rep_heading);
    ui.mapSources.add({
        id: 'its_stations', title: 'ITS stations', priority: 45, view: 'phydot11_its', rangeKind: 'ITS',
        layerIcon: 'its-vehicle',
        fields: [[`${its}.station_type_name`, 'its_type']],
        icon: (d) => itsKind(d.type).icon,
        detail: (d) => [itsTypeText(d.its_type) || d.type,
            moving(d) ? format.speed(d.rep_speed, 0) : null].filter(Boolean).join(', '),
        color: (d) => itsKind(d.type).color,
        heading: (d) => (moving(d) ? d.rep_heading : null),
        legend: { title: 'ITS stations', items: stationKinds },
    });

    registerHazards(kismet);
}

// Warning signs by cause group (dot11_its_hazards.js hazardGroups)
const sign = '<path d="M12 3l10 18H2z"/>';
const hazardIcons = {
    'its-hz-traffic': `${sign}<circle cx="8.5" cy="17" r="1" fill="currentColor"/><circle cx="12" cy="17" r="1" fill="currentColor"/><circle cx="15.5" cy="17" r="1" fill="currentColor"/>`,
    'its-hz-accident': `${sign}<path d="M9.5 11.5l5 5M14.5 11.5l-5 5"/>`,
    'its-hz-wrongway': '<circle cx="12" cy="12" r="9"/><path d="M7 12h10"/>',
    'its-hz-roadworks': `${sign}<path d="M12 10.5l2.5 7h-5z"/>`,
    'its-hz-weather': `${sign}<path d="M12 10.5v7.5M8.8 12.4l6.4 3.7M15.2 12.4l-6.4 3.7"/>`,
    'its-hz-road': `${sign}<path d="M8.5 17c1.2-2 2.3-2 3.5 0s2.3 2 3.5 0"/>`,
    'its-hz-vehicle': `${sign}<rect x="9" y="12" width="6" height="5" rx="1"/>`,
    'its-hz-emergency': '<path d="M7 20v-5a5 5 0 0 1 10 0v5zM5 20h14M12 3v3M4.5 7l2 2M19.5 7l-2 2"/>',
};

// Hazard warnings on the map: read every 30 s, and while a map draws them
// every 10 s and soon (at least 5 s apart) after the server says one changed.
// The overlay is there while the server has active warnings; a server without
// the endpoint (older than 2026-12) is never asked again.
function registerHazards(kismet) {
    const { ui, icons, api, eventbus, clock, format, censor } = kismet;
    for (const [name, svg] of Object.entries(hazardIcons))
        icons.define(name, svg);

    const id = 'its_hazards';
    const slow = 30000;
    const fast = 10000;
    const soon = 1000;
    const eventGap = 5000;
    let lastRead = 0;
    let list = [];
    let failures = 0;
    let gone = false;
    let reading = false;
    let timer = null;
    let due = 0;
    let stopEvents = null;
    let added = false;
    let drawnKey = '';
    const redraws = new Set();

    const now = () => (clock.isKnown() ? clock.now() : Date.now() / 1000);

    // The next read in ms, unless one is already due sooner
    function schedule(ms) {
        if (gone)
            return;
        const at = Date.now() + ms;
        if (timer && due <= at)
            return;
        clearTimeout(timer);
        due = at;
        timer = setTimeout(poll, ms);
    }

    function sync() {
        const any = list.length > 0;
        if (any !== added) {
            added = any;
            drawnKey = '';
            if (!any) {
                ui.mapOverlays.remove(id);
            } else {
                ui.mapOverlays.add({
                    id, title: 'Hazard warnings', priority: 46, icon: 'its-hz-accident', defaultVisible: true,
                    shapes: () => hazardShapes(list, { now: now(), fmt: format, censorText: censor.text, open: ui.openDevice }),
                    watch(redraw) {
                        redraws.add(redraw);
                        listen();
                        schedule(fast);
                        return () => {
                            redraws.delete(redraw);
                            if (!redraws.size)
                                unlisten();
                        };
                    },
                    legend: () => hazardLegend(list),
                });
            }
        }
        const key = hazardKey(list, now());
        if (key !== drawnKey) {
            drawnKey = key;
            redraws.forEach((r) => r());
        }
    }

    // While a map draws the warnings, a change reads the list again (at most
    // every 5 s) rather than following each event, so only the event name is asked for
    function listen() {
        if (gone || stopEvents)
            return;
        stopEvents = eventbus.subscribe('DOT11_ITS_HAZARD', ['its.hazard.event'],
            () => schedule(Math.max(soon, lastRead + eventGap - Date.now())));
    }

    function unlisten() {
        stopEvents?.();
        stopEvents = null;
    }

    async function poll() {
        timer = null;
        if (gone)
            return;
        if (reading || document.visibilityState === 'hidden') {
            schedule(reading ? soon : slow);
            return;
        }
        reading = true;
        lastRead = Date.now();
        try {
            list = hazardList(await api.post('phy/phy80211/its/hazards.json', { fields: hazardFields }));
            failures = 0;
        } catch (err) {
            if (err instanceof api.ApiError && err.status === 404) {
                gone = true;
                unlisten();
            }
            // Warnings not confirmed for three reads in a row aren't shown as current
            if (gone || ++failures >= 3)
                list = [];
        } finally {
            reading = false;
        }
        sync();
        schedule(redraws.size ? fast : slow);
    }

    document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible')
            schedule(soon);
    });
    poll();
}
