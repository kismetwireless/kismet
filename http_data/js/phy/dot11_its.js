// ITS-G5 (802.11p) stations on the map, at the position each station sends
// in its CAMs (the device's reported location); stations that haven't sent
// one aren't drawn.  The icon shows the kind of station: vehicle, vulnerable
// road user (pedestrian, cyclist, ...), roadside unit, or unknown.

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

// A map legend: a heading and one marker-style swatch per item ({ title, icon, color })
export function iconLegend(kismet, title, items) {
    const { el } = kismet.dom;
    return el('div', { class: 'map-legend map-legend-icons' }, el('span', { class: 'map-legend-title' }, title),
        ...items.map((it) => {
            const swatch = el('span', { class: 'map-legend-swatch' }, kismet.icons.icon(it.icon));
            swatch.style.setProperty('--marker-color', it.color);
            return el('span', { class: 'map-legend-item' }, swatch, it.title);
        }));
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
        legend: () => iconLegend(kismet, 'ITS stations', stationKinds),
    });
}
