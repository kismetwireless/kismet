// The map tab: the kinds of device that phys and plugins register in
// kismet.ui.mapSources.  Devices that report their own position (aircraft,
// vessels, drones, mesh nodes) are drawn where they say they are, with a line
// back to where Kismet was when it heard them; others (Wi-Fi access points,
// sensors) are drawn where Kismet heard them.  A list of the devices runs
// down the side, marking the ones inside the map view.
//
// Each refresh also adds to the paths the browser keeps (tracks.js), and the
// map keeps collecting them, more slowly, while it is hidden.  A device's
// path joins those with the server's location history, when it keeps one.
// The same positions build the receiver range outline (maprange.js).
//
// Plugins can draw their own shapes over the map, such as a survey area, from
// kismet.ui.mapOverlays; each overlay has a checkbox under the kinds of device.
// Kinds and overlays can describe a legend (maplegend.js), shown at the lower
// left while they're drawn; a button under the zoom buttons hides them.
//
// The map background comes from a tile server, so nothing is loaded from it
// until the user agrees to that server (see askTiles); agreeing covers that
// tile address only, and a different one is asked about again.  Without tiles
// the devices are drawn on a blank map.  The server can set a default tile
// server, and ask or deny as the default policy (httpd.map.tile_url,
// httpd.map.tiles); a browser's own settings win.

import { el } from '../core/dom.js';
import * as api from '../core/api.js';
import * as settings from '../core/settings.js';
import * as theme from '../core/theme.js';
import * as eventbus from '../core/eventbus.js';
import * as format from '../core/format.js';
import * as clock from '../core/clock.js';
import * as tracks from './tracks.js';
import { createRangeStore, destination, outlineOf, ringStep } from './maprange.js';
import { legendSpec, legendKey, renderLegend } from './maplegend.js';
import { icon } from '../core/icons.js';
import { mapSources, mapOverlays } from '../registry/ui.js';
import { openDevice } from './detailpanel.js';
import { confirm } from './dialog.js';
import { expandTool } from './panes.js';

const base = 'kismet.device.base';
const refreshMs = 2000;
const collectMs = 15000;            // while the map is hidden
const maxListed = 1000;
const maxMarkers = 5000;
const rangeLimit = 500000;          // m; further positions are taken as bad decodes
const rangeMs = 30000;              // how often the server's range is read
const rangeMoved = 2000;            // m; a receiver that strayed further is mobile
const maxOverlayShapes = 1000;      // per overlay
const maxShapePoints = 10000;

export const defaultTileUrl = 'https://tile.openstreetmap.org/{z}/{x}/{y}.png';
const defaultAttribution = '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a> contributors';

// Map ages offered in the list, in seconds; 0 is each kind's own default
export const ages = [
    { id: 0, title: 'Default for each kind' },
    { id: 300, title: '5 minutes' },
    { id: 600, title: '10 minutes' },
    { id: 1800, title: '30 minutes' },
    { id: 3600, title: '1 hour' },
    { id: 6 * 3600, title: '6 hours' },
    { id: 24 * 3600, title: '24 hours' },
];

// How long the browser keeps paths, in seconds
export const pathAges = [
    { id: 900, title: '15 minutes' },
    { id: 3600, title: '1 hour' },
    { id: 6 * 3600, title: '6 hours' },
    { id: 24 * 3600, title: '24 hours' },
];

export const pathModes = [
    { id: 'all', title: 'all devices' },
    { id: 'selected', title: 'the selected device' },
];

function pathScope() {
    const m = settings.get('map.paths', 'all');
    return pathModes.some((p) => p.id === m) ? m : 'all';
}

function showPaths() {
    return settings.get('map.showPaths', true) !== false;
}

function pathMode() {
    return showPaths() ? pathScope() : 'off';
}

function rangeChoice() {
    return String(settings.get('map.range', 'auto') ?? 'auto');
}

// Kinds whose devices say where they are can show how far away they're heard
function ranged(src) {
    return src.range !== false && !['heard', 'average'].includes(src.position);
}

export const rangeWindows = [
    { id: 'all', title: 'All time' },
    { id: 'day', title: 'Last day' },
    { id: 'altitude', title: 'By altitude' },
];

function rangeWindow() {
    const w = settings.get('map.rangeWindow', 'all');
    return rangeWindows.some((r) => r.id === w) ? w : 'all';
}

function collecting() {
    return settings.get('map.pathsCollect', true) !== false;
}

function pathAge() {
    return Number(settings.get('map.pathsAge', 3600)) || 3600;
}

const last = (set, f) => `${base}.${set}/kismet.common.location.last/kismet.common.location.${f}`;
const commonFields = [
    [`${base}.key`, 'key'], [`${base}.commonname`, 'name'], [`${base}.phyname`, 'phy'],
    [`${base}.type`, 'type'], [`${base}.last_time`, 'last_time'],
    [last('location', 'geopoint'), 'heard'], [last('location', 'fix'), 'heard_fix'],
    [last('location', 'alt'), 'heard_alt'], [last('location', 'speed'), 'heard_speed'],
    [last('location', 'heading'), 'heard_heading'], [last('location', 'time_sec'), 'heard_time'],
    [last('reported_location', 'geopoint'), 'rep'], [last('reported_location', 'fix'), 'rep_fix'],
    [last('reported_location', 'alt'), 'rep_alt'], [last('reported_location', 'speed'), 'rep_speed'],
    [last('reported_location', 'heading'), 'rep_heading'], [last('reported_location', 'time_sec'), 'rep_time'],
    [`${base}.location/kismet.common.location.avg_loc/kismet.common.location.geopoint`, 'avg'],
    [`${base}.location/kismet.common.location.avg_loc/kismet.common.location.fix`, 'avg_fix'],
    [`${base}.reported_location_cloud/kis.gps.rrd.last_sample_ts`, 'cloud_ts'],
];

// A usable [lon, lat]: missing fields and "no fix" both come back as zeros
function point(p, fix) {
    return Array.isArray(p) && (p[0] || p[1]) && (fix ?? 2) >= 2 ? p : null;
}

// Defaults from kismet_httpd.conf, for browsers without their own settings
let serverTiles = { url: '', attribution: '', tiles: 'ask' };
let serverTilesLoad = null;

export function loadServerTiles() {
    if (!serverTilesLoad) {
        serverTilesLoad = api.get('ui/map_tiles.json', { noAuthEvent: true })
            .then((j) => {
                serverTiles = {
                    url: usableTileUrl(j?.url) ? String(j.url) : '',
                    attribution: String(j?.attribution ?? ''),
                    // The server can't agree to tiles for the user
                    tiles: j?.tiles === 'deny' ? 'deny' : 'ask',
                };
            })
            // Servers before this have no such route
            .catch(() => {});
    }
    return serverTilesLoad;
}

export function serverTileDefaults() {
    return serverTiles;
}

function usableTileUrl(url) {
    url = String(url ?? '').trim();
    return url !== '' && /^https?:\/\/[^\s"'<>]+$/i.test(url) && ['{z}', '{x}', '{y}'].every((k) => url.includes(k));
}

// The tile server the settings name, if it's a plain http(s) template, else
// the server's default, else OpenStreetMap
export function tileSource() {
    const url = String(settings.get('map.tileUrl', '') || '').trim();
    if (usableTileUrl(url))
        return { url, custom: true, attribution: String(settings.get('map.tileAttribution', '') || '') };
    if (serverTiles.url)
        return { url: serverTiles.url, custom: true, server: true,
            attribution: String(settings.get('map.tileAttribution', '') || '') || serverTiles.attribution };
    return { url: defaultTileUrl, custom: false };
}

export function tileHost(url) {
    try {
        return new URL(url.replace(/\{[a-z]\}/g, 'a')).host;
    } catch {
        return url;
    }
}

// { choice: 'allow' or 'deny', url }; a choice made without "don't ask
// again" lasts until the page is reloaded, for that tile address only
let sessionChoice = null;

// 'allow', 'deny', or 'ask'.  'allow' only covers the tile address the user
// agreed to (map.tilesAccepted), or any when they chose not to be asked ('*').
export function tilePolicy() {
    return settings.get('map.tiles', serverTiles.tiles);
}

// map.tilesAccepted when the user agreed to every tile server
export const anyTiles = '*';

export function acceptedTileUrl() {
    return String(settings.get('map.tilesAccepted', '') || '');
}

// Allowed for the current tile address, by a remembered or a session choice
export function tilesAccepted(url = tileSource().url) {
    if (tilePolicy() === 'deny')
        return false;
    if (sessionChoice?.url === url)
        return sessionChoice.choice === 'allow';
    const accepted = acceptedTileUrl();
    return tilePolicy() === 'allow' && (accepted === url || accepted === anyTiles);
}

function tilesAllowed() {
    return tilesAccepted();
}

function mustAsk() {
    const { url } = tileSource();
    return tilePolicy() !== 'deny' && sessionChoice?.url !== url && !tilesAccepted(url);
}

// Servers older than 2026-10 don't keep a reported location; ADS-B and AIS
// positions are in the device location instead
let legacyCheck = null;

function legacyServer() {
    if (!legacyCheck) {
        legacyCheck = api.probe('system/tracked_fields.html')
            .then(async (r) => r.ok && !(await r.text()).includes(`${base}.reported_location`))
            .catch(() => false);
    }
    return legacyCheck;
}

let leafletLoad = null;

// Open maps, and an overlay to zoom to once a map is ready
const liveMaps = new Set();
let pendingZoom = null;

// Zoom the map to a plugin overlay's shapes (kismet.ui.mapOverlays); a map
// that isn't drawn yet zooms there when it is.  Pair with showing the map tab.
export function zoomToOverlay(id) {
    pendingZoom = id;
    for (const m of liveMaps)
        m.zoomOverlay(id);
}

// Leaflet is only loaded when the map is first shown
function loadLeaflet() {
    if (window.L)
        return Promise.resolve(window.L);
    if (!leafletLoad) {
        leafletLoad = new Promise((resolve, reject) => {
            const css = el('link', { rel: 'stylesheet', href: new URL('../../vendor/leaflet/leaflet.css', import.meta.url).href });
            const js = el('script', { src: new URL('../../vendor/leaflet/leaflet.js', import.meta.url).href });
            js.addEventListener('load', () => resolve(window.L));
            js.addEventListener('error', () => {
                leafletLoad = null;
                reject(new Error('Could not load the map library'));
            });
            document.head.append(css, js);
        });
    }
    return leafletLoad;
}

// With { sidebar: false }, just the map, as on an Overview card.  prefs
// replace the map tab's settings for this map only:
//   layer(src), overlay(ov) -> whether each kind and overlay is drawn,
//   paths: 'all' | 'selected' | 'off', range: 'off' | 'auto' | a kind's id,
//   maxAge: seconds (0 for each kind's own), collect: false to keep no paths
//   while hidden, follow: keep Kismet's location in view, viewKey: the
//   setting the view is kept in (null for none), legendKey: the setting
//   whether the legend is shown is kept in (null for none)
export function createMap(container, area = null, { sidebar = true, prefs = {} } = {}) {
    const mapEl = el('div', { class: 'map-canvas' });
    const overlay = el('div', { class: 'map-overlay', hidden: true });
    const legends = el('div', { class: 'map-legends' });
    const status = el('div', { class: 'map-status', hidden: true });

    const tilesButton = el('button', { class: 'map-tool', title: 'Load the map background',
        onclick: () => askTiles(true) }, icon('gps'), 'Blank map');
    const fitButton = el('button', { class: 'map-tool icon-only', title: 'Show all devices', onclick: () => fitAll() },
        icon('target'));
    const tools = el('div', { class: 'map-tools' }, tilesButton, fitButton);

    // Shows and hides the legends, under the zoom buttons; only there while
    // a kind or overlay on the map has a legend
    const legendSetting = prefs.legendKey === undefined ? 'map.legend' : prefs.legendKey;
    let legendLocal = true;
    const legendShown = () => (legendSetting ? settings.get(legendSetting, true) !== false : legendLocal);
    const legendToggle = el('a', { href: '#', role: 'button', class: 'map-legend-toggle',
        onclick: (e) => {
            e.preventDefault();
            if (legendSetting)
                settings.set(legendSetting, !legendShown());
            else
                legendLocal = !legendLocal;
            showLegends();
        } }, icon('list'));
    const legendControl = el('div', { class: 'leaflet-bar leaflet-control map-legend-control', hidden: true }, legendToggle);

    const search = el('input', { type: 'search', class: 'map-search', placeholder: 'Search the map',
        'aria-label': 'Search the map devices', oninput: () => render() });
    const ageSelect = el('select', { 'aria-label': 'How long devices stay on the map',
        onchange: () => { settings.set('map.maxAge', Number(ageSelect.value)); fetched.clear(); refresh(); } },
        ages.map((a) => el('option', { value: a.id, selected: a.id === settings.get('map.maxAge', 0) }, a.title)));
    const pathBox = el('input', { type: 'checkbox', checked: showPaths(),
        onchange: () => settings.set('map.showPaths', pathBox.checked) });
    const pathSelect = el('select', { 'aria-label': 'Which devices show their path', disabled: !showPaths(),
        onchange: () => settings.set('map.paths', pathSelect.value) },
        pathModes.map((m) => el('option', { value: m.id, selected: m.id === pathScope() }, m.title)));
    // Shown while the paths come only from what this page has seen
    const pathNoteText = el('p');
    const pathNote = el('details', { class: 'map-paths-note', hidden: true, open: settings.get('map.pathsNoteOpen', true),
        ontoggle: () => settings.set('map.pathsNoteOpen', pathNote.open) },
        el('summary', {}, icon('alert'), 'Paths only go back to when this page was loaded'),
        pathNoteText);
    const rangeSelect = el('select', { 'aria-label': 'Which kind of device shows the receiver range',
        onchange: () => settings.set('map.range', rangeSelect.value) });
    const rangeClear = el('button', { class: 'link-button', title: 'Forget the range collected for this kind of device',
        onclick: async () => {
            const src = rangeSource();
            if (!src || !await confirm({ title: 'Clear the receiver range?', ok: 'Clear', danger: true,
                text: serverRange ?
                    `The range Kismet recorded for ${src.title.toLowerCase()}, for every data source, is forgotten, ` +
                        'and starts again from the next positions heard.  This needs an admin login.' :
                    `The range this browser collected for ${src.title.toLowerCase()} on this server is forgotten, ` +
                        'and starts again from the next positions heard.' }))
                return;
            range.clear(src.id);
            if (serverRange && rangeKind(src)) {
                try {
                    await api.command('range/reset.cmd', { kind: rangeKind(src) });
                } catch (err) {
                    rangeInfo.textContent = `Could not clear the range: ${err.message}`;
                    return;
                }
                serverDetail = null;
                rangeAt = 0;
                loadRange();
            }
            drawRange();
        } }, 'Clear');
    const windowSelect = el('select', { 'aria-label': 'Which receiver range to show', hidden: true,
        onchange: () => settings.set('map.rangeWindow', windowSelect.value) },
        rangeWindows.map((w) => el('option', { value: w.id, selected: w.id === rangeWindow() }, w.title)));
    const rangeInfo = el('div', { class: 'map-range-info muted' });
    const inViewOnly = el('input', { type: 'checkbox', checked: settings.get('map.listInView', false),
        onchange: () => { settings.set('map.listInView', inViewOnly.checked); render(); } });
    const layerList = el('div', { class: 'map-layers' });
    const overlayList = el('div', { class: 'map-layers map-overlays', hidden: true });
    const summary = el('div', { class: 'map-summary muted' });
    const list = el('ul', { class: 'map-list' });

    const side = el('aside', { class: 'map-side' },
        search,
        layerList,
        overlayList,
        el('label', { class: 'map-age' }, 'Heard in the last ', ageSelect),
        el('div', { class: 'map-paths' }, el('label', {}, pathBox, 'Show paths for'), pathSelect),
        pathNote,
        el('div', { class: 'map-range-pick' }, el('label', {}, 'Receiver range'), rangeSelect, windowSelect, rangeClear),
        rangeInfo,
        el('label', { class: 'map-inview' }, inViewOnly, 'List only devices in view'),
        summary,
        list);

    // Without the side list, its notes on what isn't drawn go over the map
    const bareNote = el('div', { class: 'map-bare-note', hidden: true });
    const view = el('div', { class: 'map-view' }, mapEl, tools, legends, status, overlay, sidebar ? null : bareNote);
    const root = el('div', { class: ['map-pane', sidebar ? null : 'map-bare'] }, view, sidebar ? side : null);
    container.append(root);

    const paths = () => prefs.paths ?? pathMode();
    const rangePick = () => prefs.range ?? rangeChoice();
    const collects = () => prefs.collect !== false && collecting();
    const viewKey = prefs.viewKey === undefined ? 'map.view' : prefs.viewKey;
    // Following pauses for a while after the user moves the map
    const followPause = 30000;
    let heldUntil = 0;
    let followed = false;

    let L = null;
    let map = null;
    let tileLayer = null;
    let tileUrl = null;
    let markerLayer = null;
    let linkLayer = null;
    let rangeLayer = null;
    let overlayLayer = null;
    let rangeShapes = [];
    // Whether the server keeps the range: unknown until asked
    let serverRange = null;
    let rangeRings = [];
    let rangeRingKey = '';
    let selfMarker = null;
    let trail = null;
    let visible = false;
    let timer = null;
    let collectTimer = null;
    let busy = false;
    let fitted = false;
    let stopGps = null;
    let selected = null;
    let legacy = false;
    legacyServer().then((v) => { legacy = v; });
    // Whether the server keeps location history: unknown until a device
    // with a reported position turns up
    let serverHistory = null;

    // The receiver range, kept by this browser for each server
    const range = createRangeStore(`${api.root.host}${api.root.pathname}`);
    // device key -> the last position added to the range
    const rangeSeen = new Map();

    // key -> { src, dev, pos, how, heardOnly, tracked, marker, glyph, link, heardDot, path, row }
    const entries = new Map();
    const counts = new Map();
    let skipped = 0;

    function enabled(src) {
        if (prefs.layer)
            return prefs.layer(src) !== false;
        return settings.get(`map.layers.${src.id}`, src.defaultVisible) !== false;
    }

    function maxAge(src) {
        return Number(prefs.maxAge ?? settings.get('map.maxAge', 0)) || src.maxAge;
    }

    function call(src, name, dev, fallback = null) {
        try {
            return typeof src[name] === 'function' ? src[name](dev) : (src[name] ?? fallback);
        } catch (err) {
            console.error(`map source ${src.id}: ${name} failed:`, err);
            return fallback;
        }
    }

    // Expanding fills the window with the map's tab area; with no area to
    // expand (the map shown somewhere else), only the map itself does.  The
    // button lives in the tab bar, so it's only there while the map is.
    const expand = expandTool(area, 'the map', {
        isShowing: () => visible,
        setExpanded: (on) => (area ? area.setExpanded(on) : expand.show(on)),
        onChange: (on) => {
            if (!area)
                root.classList.toggle('expanded', on);
            requestAnimationFrame(() => map?.invalidateSize());
        },
    });
    const flushRange = () => range.flush();
    window.addEventListener('pagehide', flushRange);
    // A card can be resized under the map
    const sizer = new ResizeObserver(() => map?.invalidateSize());
    sizer.observe(mapEl);

    // The question about the public map server, shown over the map
    function askTiles(force = false) {
        if (!force && !mustAsk())
            return;
        const { url, custom, server } = tileSource();
        const host = tileHost(url);
        const before = acceptedTileUrl();
        // Either one remembers the choice; the second also covers later tile servers
        const remember = el('input', { type: 'checkbox', onchange: () => { if (remember.checked) any.checked = false; } });
        const any = el('input', { type: 'checkbox', onchange: () => { if (any.checked) remember.checked = false; } });
        const choose = (choice) => {
            sessionChoice = { choice, url };
            if (remember.checked || any.checked) {
                if (choice === 'allow')
                    settings.set('map.tilesAccepted', any.checked ? anyTiles : url);
                settings.set('map.tiles', choice);
            }
            overlay.hidden = true;
            overlay.replaceChildren();
            applyTiles();
        };
        overlay.replaceChildren(el('div', { class: 'map-consent', role: 'dialog', 'aria-label': 'Load the map background?' },
            el('h3', {}, 'Load the map background from the internet?'),
            el('p', {}, 'The map background comes from ',
                custom ? (server ? 'the map server set on the Kismet server, ' : 'the map server set in Settings, ') :
                    'a public map server, ',
                el('strong', {}, host), '.  Showing it needs internet access, and it can reveal your location: every ',
                'piece of map your browser fetches tells that server, along with your IP address, which part of the ',
                'world you are looking at, and the map follows the devices around you.'),
            before && before !== url && before !== anyTiles ? el('p', {}, 'This is a different map server from the one you agreed to before, ',
                el('strong', {}, tileHost(before)), '.') : null,
            el('p', { class: 'muted' }, 'Without it, devices are still drawn, on a blank map.  You can change this later in ',
                'Settings > Map.'),
            el('label', { class: 'map-consent-remember' }, remember, 'Don\'t ask me again for this server'),
            el('label', { class: 'map-consent-remember' }, any, 'Don\'t ask for any tile server'),
            el('div', { class: 'form-buttons' },
                el('button', { onclick: () => choose('deny') }, 'Use a blank map'),
                el('button', { class: 'primary', onclick: () => choose('allow') }, 'Load the map'))));
        overlay.hidden = false;
    }

    function applyTiles() {
        if (!map)
            return;
        const allowed = tilesAllowed();
        const { url, custom, attribution: customAttribution } = tileSource();
        if (tileLayer && (!allowed || url !== tileUrl)) {
            tileLayer.remove();
            tileLayer = null;
        }
        if (allowed && !tileLayer) {
            // A custom server's attribution is configured text, shown as text
            const attribution = custom ? el('span', {}, customAttribution).innerHTML : defaultAttribution;
            tileLayer = L.tileLayer(url, { maxZoom: 19, attribution }).addTo(map);
            tileUrl = url;
        }
        if (allowed && overlay.querySelector('.map-consent')) {
            overlay.hidden = true;
            overlay.replaceChildren();
        }
        root.classList.toggle('no-tiles', !allowed);
        tilesButton.hidden = allowed;
        applyTheme();
    }

    function applyTheme() {
        root.classList.toggle('dark-tiles', theme.current() === 'dark' && settings.get('map.darkTiles', true) !== false);
    }

    // Each map starts once, whether or not another map loaded Leaflet already
    let started = false;

    async function init() {
        started = true;
        try {
            L = await loadLeaflet();
        } catch (err) {
            // A later show tries again
            started = false;
            status.textContent = err.message;
            status.hidden = false;
            return;
        }
        map = L.map(mapEl, { worldCopyJump: true, zoomSnap: 0.5 });
        map.attributionControl.setPrefix('<a href="https://leafletjs.com" target="_blank" rel="noopener">Leaflet</a>');
        L.control.scale({ position: 'bottomleft' }).addTo(map);
        // Added after the zoom buttons, so it sits under them
        const LegendControl = L.Control.extend({
            onAdd: () => {
                L.DomEvent.disableClickPropagation(legendControl);
                return legendControl;
            },
        });
        new LegendControl({ position: 'topleft' }).addTo(map);
        rangeLayer = L.layerGroup().addTo(map);
        overlayLayer = L.layerGroup().addTo(map);
        linkLayer = L.layerGroup().addTo(map);
        markerLayer = L.layerGroup().addTo(map);

        const saved = viewKey ? settings.get(viewKey, null) : null;
        if (saved && Array.isArray(saved.center) && Number.isFinite(saved.zoom)) {
            map.setView(saved.center, saved.zoom);
            fitted = true;
        } else {
            map.setView([20, 0], 2);
        }
        // A map following Kismet goes to it, not out to every device
        if (prefs.follow)
            fitted = true;
        map.on('dragstart', () => { heldUntil = Date.now() + followPause; });
        map.on('moveend', () => {
            const c = map.getCenter();
            if (viewKey)
                settings.set(viewKey, { center: [c.lat, c.lng], zoom: map.getZoom() });
            render();
        });

        syncOverlays();
        if (pendingZoom)
            zoomOverlay(pendingZoom);
        legacy = await legacyServer();
        await loadServerTiles();
        applyTiles();
        askTiles();
        start();
    }

    function selfPosition(e) {
        const p = point(e['kismet.common.location.geopoint'], e['kismet.common.location.fix']);
        if (!map)
            return;
        if (!p) {
            selfMarker?.remove();
            selfMarker = null;
            return;
        }
        const ll = [p[1], p[0]];
        if (!selfMarker) {
            selfMarker = L.marker(ll, {
                icon: L.divIcon({ className: 'map-self', html: el('span', { class: 'map-self-glyph' }, icon('gps')),
                    iconSize: [26, 26], iconAnchor: [13, 24] }),
                keyboard: false, zIndexOffset: -1000,
            }).bindTooltip(el('div', {}, 'Kismet (this server\'s GPS)'), { className: 'map-tip', direction: 'top', offset: [0, -20] })
                .addTo(map);
        } else {
            selfMarker.setLatLng(ll);
        }
        if (prefs.follow && Date.now() >= heldUntil) {
            if (!followed)
                map.setView(ll, Math.max(map.getZoom(), 15));
            else if (!map.getBounds().pad(-0.2).contains(ll))
                map.panTo(ll);
            followed = true;
        }
        drawRange();
    }

    function start() {
        if (!map || !visible || timer)
            return;
        stopCollecting();
        timer = setInterval(refresh, refreshMs);
        stopGps = eventbus.subscribe('GPS_LOCATION',
            ['kismet.common.location.fix', 'kismet.common.location.geopoint'], selfPosition);
        refresh();
    }

    function stop() {
        clearInterval(timer);
        timer = null;
        stopGps?.();
        stopGps = null;
    }

    function startCollecting() {
        if (collectTimer || visible || !collects())
            return;
        collectTimer = setInterval(refresh, collectMs);
    }

    function stopCollecting() {
        clearInterval(collectTimer);
        collectTimer = null;
    }

    // Sources with an interval (a regex over every device, say) are read less often
    const fetched = new Map();      // source id -> { at, list }

    // How many devices each server view holds, so kinds with none (phys
    // nothing has been seen on) can leave the list
    let viewSizes = null;
    let viewsAt = 0;
    const missingViews = new Set();

    async function loadViews() {
        viewsAt = Date.now();
        try {
            const views = await api.get('devices/views/all_views.json');
            viewSizes = new Map((Array.isArray(views) ? views : [])
                .map((v) => [v['kismet.devices.view.id'], Number(v['kismet.devices.view.size']) || 0]));
            for (const v of missingViews) {
                if (viewSizes.has(v))
                    missingViews.delete(v);
            }
        } catch {
            viewSizes = null;
        }
        layers(mapSources.list());
    }

    // A view this server doesn't have (older, or turned off in its config)
    function missing(src) {
        return missingViews.has(src.view) || (!!viewSizes && viewSizes.size > 0 && !viewSizes.has(src.view));
    }

    async function fetchSource(src) {
        const cached = fetched.get(src.id);
        if (src.interval && cached && Date.now() - cached.at < src.interval)
            return cached.list;
        const fields = [...commonFields, ...(src.fields ?? [])];
        const body = { fields };
        if (src.regex)
            body.regex = src.regex;
        const path = `devices/views/${encodeURIComponent(src.view)}/last-time/${-Math.round(maxAge(src))}/devices.json`;
        // a list the busy server turned away is asked for again while the map still reads
        const reply = await api.post(path, body, {}, { alive: () => Boolean(timer || collectTimer) });
        const list = Array.isArray(reply) ? reply : [];
        fetched.set(src.id, { at: Date.now(), list });
        return list;
    }

    async function refresh() {
        if (busy || (visible ? !map : !collects()))
            return;
        busy = true;
        if (visible && Date.now() - viewsAt > 30000)
            loadViews();
        try {
            const sources = mapSources.list();
            // While hidden, only the kinds that leave paths are worth reading
            const wanted = sources.filter((src) => enabled(src) && !missing(src) && (visible ||
                (src.paths !== false && !['heard', 'average'].includes(src.position))));
            const results = await Promise.all(wanted.map(async (src) => {
                try {
                    return { src, list: await fetchSource(src) };
                } catch (err) {
                    // Given up when the map or tab was hidden: keep the last list
                    if (err?.stopped)
                        return { src, list: fetched.get(src.id)?.list ?? [] };
                    if (err instanceof api.ApiError && err.status === 404) {
                        missingViews.add(src.view);
                        return { src, list: [] };
                    }
                    console.error(`map source ${src.id}:`, err);
                    return { src, list: [], error: err };
                }
            }));
            tracks.prune(clock.now() - pathAge());
            if (!visible || !map) {
                for (const { src, list } of results) {
                    for (const dev of list)
                        positions(src, dev);
                }
                return;
            }
            update(sources, results);
            loadRange();
            if (selected)
                loadTrail(selected);
        } finally {
            busy = false;
        }
    }

    // Sort out where a device says it is and where Kismet heard it, add the
    // reported position to its path, and pick where the source draws it:
    // { pos: [lon, lat], how: 'reported' | 'heard' | 'average' }, or null
    function positions(src, dev) {
        let rep = point(dev.rep, dev.rep_fix);
        let heard = point(dev.heard, dev.heard_fix);
        let repTime = dev.rep_time;
        if (legacy && src.legacy) {
            rep = heard;
            heard = null;
            repTime = dev.heard_time;
            dev.rep_alt = dev.heard_alt;
            dev.rep_speed = dev.heard_speed;
            dev.rep_heading = dev.heard_heading;
        }
        dev.heard = heard;
        dev.avg = point(dev.avg, dev.avg_fix);
        if (typeof src.position === 'function') {
            const p = call(src, 'position', dev, null);
            rep = Array.isArray(p) && Number.isFinite(p[0]) && Number.isFinite(p[1]) &&
                Math.abs(p[0]) <= 180 && Math.abs(p[1]) <= 90 ? point(p) : null;
        }
        dev.rep = rep;
        if (rep && dev.key && src.paths !== false)
            tracks.record(dev.key, rep[0], rep[1], repTime || dev.last_time || clock.now());
        if (rep && dev.key && ranged(src))
            addRange(src, dev, rep, heard);

        switch (typeof src.position === 'function' ? 'reported' : src.position) {
        case 'heard':
            return heard ? { pos: heard, how: 'heard' } : null;
        case 'average':
            return dev.avg ? { pos: dev.avg, how: 'average' } : heard ? { pos: heard, how: 'heard' } : null;
        case 'reported-or-heard':
            return rep ? { pos: rep, how: 'reported' } : heard ? { pos: heard, how: 'heard' } : null;
        default:
            return rep ? { pos: rep, how: 'reported' } : null;
        }
    }

    // Each new position, paired with where Kismet was when it last heard the
    // device (if it knew); counted once, when it changes.  Not needed once the
    // server is known to keep the range itself.
    function addRange(src, dev, rep, heard) {
        if (serverRange)
            return;
        const at = `${rep[0]},${rep[1]}`;
        if (rangeSeen.get(dev.key) === at)
            return;
        if (rangeSeen.size > 50000)
            rangeSeen.clear();
        rangeSeen.set(dev.key, at);
        range.record(src.id, dev.key, heard, rep, src.rangeLimit ?? rangeLimit);
    }

    // The server's name for a kind of device: its phy, from a phy-<name> view
    function rangeKind(src) {
        if (src.rangeKind)
            return src.rangeKind;
        return typeof src.view === 'string' && src.view.startsWith('phy-') ? src.view.slice(4) : null;
    }

    // Server range records, refreshed every rangeMs while the map is shown:
    // kind -> summary, and the detail of the kind being drawn
    const serverRecs = new Map();
    let serverDetail = null;
    let rangeAt = 0;
    let rangeBusy = false;

    async function loadRange() {
        if (rangeBusy || serverRange === false || Date.now() - rangeAt < rangeMs)
            return;
        rangeBusy = true;
        rangeAt = Date.now();
        try {
            let all;
            try {
                all = await api.get('range/all_ranges.json');
            } catch (err) {
                // Older servers have no range tracker
                if (err instanceof api.ApiError && err.status === 404) {
                    serverRange = false;
                    drawRange();
                }
                return;
            }
            serverRange = true;
            serverRecs.clear();
            for (const r of Array.isArray(all?.['kismet.range.records']) ? all['kismet.range.records'] : []) {
                if (!r['kismet.range.source_uuid'])
                    serverRecs.set(r['kismet.range.kind'], r);
            }
            const src = rangeSource();
            const kind = src && rangeKind(src);
            if (kind && serverRecs.has(kind)) {
                try {
                    serverDetail = { kind, rec: await api.get(`range/by-kind/${encodeURIComponent(kind)}/range.json`) };
                } catch {
                    serverDetail = null;
                }
            } else {
                serverDetail = null;
            }
            drawRange();
        } finally {
            rangeBusy = false;
        }
    }

    function samples(src) {
        if (serverRange) {
            const r = serverRecs.get(rangeKind(src));
            return (Number(r?.['kismet.range.samples']) || 0) + (Number(r?.['kismet.range.hull_samples']) || 0);
        }
        const rec = range.get(src.id);
        return (rec?.samples ?? 0) + (rec?.hullSamples ?? 0);
    }

    // The kind picked for the range, or with 'auto', the one with the most positions
    function rangeSource() {
        const choice = rangePick();
        const sources = mapSources.list().filter(ranged);
        if (choice === 'off')
            return null;
        if (choice !== 'auto')
            return sources.find((s) => s.id === choice) ?? null;
        let best = null;
        for (const s of sources) {
            if (enabled(s) && samples(s) > 0 && (!best || samples(s) > samples(best)))
                best = s;
        }
        return best;
    }

    let rangeIds = '';

    function rangeOptions() {
        const sources = mapSources.list().filter(ranged);
        const ids = sources.map((s) => s.id).join(' ');
        if (ids !== rangeIds) {
            rangeIds = ids;
            rangeSelect.replaceChildren(
                el('option', { value: 'off' }, 'Off'),
                el('option', { value: 'auto', title: 'The kind of device with the most positions' }, 'Automatic'),
                ...sources.map((s) => el('option', { value: s.id }, s.title)));
        }
        rangeSelect.value = [...rangeSelect.options].some((o) => o.value === rangePick()) ? rangePick() : 'auto';
    }

    function clearShapes() {
        for (const sh of rangeShapes)
            sh.remove();
        rangeShapes = [];
    }

    function clearRings() {
        for (const r of rangeRings)
            r.remove();
        rangeRings = [];
        rangeRingKey = '';
    }

    // What to draw: { center, far, farBearing, samples, outlines: [{ outline, band }], server },
    // or without Kismet's location, { hull, samples, server }
    function rangePicture(src) {
        const self = selfMarker?.getLatLng();
        const selfPos = self ? [self.lng, self.lat] : null;
        if (serverRange) {
            const rec = serverDetail?.kind === rangeKind(src) ? serverDetail.rec : null;
            if (!rec)
                return null;
            const c = rec['kismet.range.center'];
            const hull = Array.isArray(rec['kismet.range.hull']) ? rec['kismet.range.hull'] : [];
            if (!Array.isArray(c) && !selfPos)
                return { hull, server: true, samples: Number(rec['kismet.range.hull_samples']) || 0 };
            // A receiver that moves has its range drawn around where it is now
            const moved = Number(rec['kismet.range.moved']) > rangeMoved;
            const center = moved && selfPos ? selfPos :
                Array.isArray(c) && (c[0] || c[1]) ? c : selfPos;
            const win = rangeWindow();
            let outlines;
            if (win === 'altitude') {
                outlines = (Array.isArray(rec['kismet.range.bands']) ? rec['kismet.range.bands'] : [])
                    .map((b, i) => ({ outline: outlineOf(b['kismet.range.band.distance']), band: i, min: b['kismet.range.band.min_alt'],
                        max: b['kismet.range.band.max_alt'] }))
                    .filter((o) => o.outline);
            } else {
                outlines = [{ outline: outlineOf(rec[win === 'day' ? 'kismet.range.day_distance' : 'kismet.range.distance']) }]
                    .filter((o) => o.outline);
            }
            return { center, outlines, server: true, samples: Number(rec['kismet.range.samples']) || 0,
                far: Number(rec['kismet.range.furthest']) || 0, farBearing: Number(rec['kismet.range.furthest_bearing']) || 0 };
        }
        const rec = range.get(src.id);
        if (!rec)
            return null;
        if (!rec.center && !selfPos)
            return { hull: rec.hull ?? [], server: false, samples: rec.hullSamples ?? 0 };
        const outline = range.outline(src.id);
        let far = 0, farBin = 0;
        rec.bins.forEach((d, i) => {
            if (d > far) {
                far = d;
                farBin = i;
            }
        });
        return { center: selfPos ?? rec.center, outlines: outline ? [{ outline }] : [], server: false,
            samples: rec.samples, far, farBearing: range.bearing(farBin) };
    }

    // The outline around where Kismet is, and rings to read it by
    function drawRange() {
        if (!map)
            return;
        rangeOptions();
        windowSelect.hidden = !serverRange;
        const src = rangeSource();
        const pic = src && rangePicture(src);
        rangeClear.hidden = !pic;
        if (pic?.hull) {
            drawHull(src, pic);
            return;
        }
        if (!pic?.center || !pic.outlines.length) {
            clearShapes();
            clearRings();
            rangeInfo.textContent = rangePick() === 'off' ? '' : pic?.samples ?
                `${pic.samples.toLocaleString()} positions so far; the outline is drawn once there are more directions.` :
                'No positions yet from devices that say where they are, heard with a GPS or a fixed source location.';
            return;
        }
        const { center } = pic;
        const ring = (o) => o.outline.dist.map((d, i) => (d > 0 ? destination(center, (i + 0.5) * o.outline.step, d) :
            [center[1], center[0]]));
        // Highest band first, so the lower ones are drawn over it
        const drawn = pic.outlines.slice().reverse();
        if (rangeShapes.length !== drawn.length)
            clearShapes();
        drawn.forEach((o, i) => {
            const cls = `map-range${o.band !== undefined ? ` map-range-band${o.band}` : ''}`;
            if (!rangeShapes[i])
                rangeShapes[i] = L.polygon(ring(o), { className: cls, weight: 1.5, interactive: false }).addTo(rangeLayer);
            else
                rangeShapes[i].setLatLngs(ring(o));
        });

        const far = Math.max(...pic.outlines.map((o) => Math.max(...o.outline.dist)));
        const step = ringStep(far, format.isImperial());
        const ringKey = `${center[0]},${center[1]},${step},${Math.floor(far / step)},${format.isImperial()}`;
        if (ringKey !== rangeRingKey) {
            clearRings();
            rangeRingKey = ringKey;
            const ll = [center[1], center[0]];
            for (let r = step; r <= far; r += step) {
                rangeRings.push(L.circle(ll, { radius: r, className: 'map-range-ring', weight: 1, fill: false, interactive: false })
                    .addTo(rangeLayer));
                rangeRings.push(L.marker(destination(center, 0, r), { interactive: false, keyboard: false,
                    icon: L.divIcon({ className: 'map-range-label', html: el('span', {}, format.distance(r)), iconSize: null }) })
                    .addTo(rangeLayer));
            }
        }
        const bands = pic.outlines.filter((o) => o.band !== undefined);
        rangeInfo.replaceChildren(
            `${src.title}: furthest ${format.distance(pic.far)}, to the ${compass(pic.farBearing)}; ${pic.samples.toLocaleString()} positions, ` +
                (pic.server ? 'recorded by Kismet.' : 'collected by this browser.'),
            ...(bands.length ? [el('span', { class: 'map-range-key' }, ...bands.map((o) =>
                el('span', {}, el('span', { class: `map-range-swatch map-range-band${o.band}` }),
                    !o.min ? `below ${format.height(o.max)}` : !o.max ? `above ${format.height(o.min)}` :
                        `${format.height(o.min)}–${format.height(o.max)}`)))] : []));
    }

    // The area devices were heard over, without Kismet's location to measure from
    function drawHull(src, pic) {
        clearRings();
        windowSelect.hidden = true;
        if (pic.hull.length < 3) {
            clearShapes();
            rangeInfo.textContent = `Kismet's location isn't known, so the area ${src.title.toLowerCase()} are heard over is ` +
                'drawn instead of the range, once there are positions from a few directions.';
            return;
        }
        const pts = pic.hull.map((p) => [p[1], p[0]]);
        if (rangeShapes.length !== 1)
            clearShapes();
        if (!rangeShapes[0])
            rangeShapes[0] = L.polygon(pts, { className: 'map-range map-range-hull', weight: 1.5, interactive: false })
                .addTo(rangeLayer);
        else
            rangeShapes[0].setLatLngs(pts);
        let across = 0;
        for (let i = 0; i < pic.hull.length; i++) {
            for (let j = i + 1; j < pic.hull.length; j++)
                across = Math.max(across, map.distance([pic.hull[i][1], pic.hull[i][0]], [pic.hull[j][1], pic.hull[j][0]]));
        }
        rangeInfo.textContent = `${src.title}: heard over an area about ${format.distance(across)} across; ` +
            `${pic.samples.toLocaleString()} positions, ${pic.server ? 'recorded by Kismet' : 'collected by this browser'}.  ` +
            'Kismet\'s location isn\'t known, so this is where they were, not how far the receiver reaches.';
    }

    function compass(deg) {
        return ['north', 'northeast', 'east', 'southeast', 'south', 'southwest', 'west', 'northwest'][Math.round(deg / 45) % 8];
    }

    // Merge a refresh into the map: move, add, and remove markers in place
    function update(sources, results) {
        const seen = new Set();
        let reporting = 0, history = 0;
        skipped = 0;
        counts.clear();
        for (const { src, list } of results) {
            let n = 0;
            for (const dev of list) {
                const key = dev.key;
                if (!key || seen.has(key))
                    continue;
                const at = positions(src, dev);
                if (dev.rep) {
                    reporting++;
                    if (!legacy && dev.cloud_ts > 0)
                        history++;
                }
                if (!at)
                    continue;
                if (seen.size >= maxMarkers) {
                    skipped++;
                    continue;
                }
                seen.add(key);
                n++;
                place(key, src, dev, at.pos, at.how);
            }
            counts.set(src.id, n);
        }
        for (const [key, e] of entries) {
            if (!seen.has(key))
                drop(key, e);
        }
        if (reporting)
            serverHistory = history > 0;
        showPathNote();
        if (selected && !entries.has(selected))
            select(null);
        if (!fitted && entries.size) {
            fitted = true;
            fitAll();
        }
        layers(sources);
        drawRange();
        render();
    }

    function place(key, src, dev, pos, how) {
        const heardOnly = how !== 'reported';
        const ll = [pos[1], pos[0]];
        let e = entries.get(key);
        if (!e) {
            const glyph = el('span', { class: 'map-marker-glyph' });
            const tip = el('div');
            const node = el('div', { class: 'map-marker' }, glyph);
            const marker = L.marker(ll, {
                icon: L.divIcon({ className: 'map-marker-box', html: node, iconSize: [26, 26], iconAnchor: [13, 13] }),
                keyboard: false,
            }).bindTooltip(tip, { className: 'map-tip', direction: 'top', offset: [0, -12] });
            marker.on('click', () => {
                select(key, false);
                entries.get(key)?.row?.scrollIntoView({ block: 'nearest' });
            });
            marker.on('dblclick', () => openDevice(key));
            marker.addTo(markerLayer);
            e = { key, marker, node, glyph, tip, iconName: null };
            entries.set(key, e);
        } else {
            e.marker.setLatLng(ll);
        }
        Object.assign(e, { src, dev, pos, how, heardOnly, tracked: !heardOnly && src.paths !== false });

        const name = call(src, 'icon', dev, 'gps') || 'gps';
        if (name !== e.iconName) {
            e.glyph.replaceChildren(icon(name));
            e.iconName = name;
        }
        const heading = heardOnly ? null : call(src, 'heading', dev, null);
        e.glyph.style.transform = Number.isFinite(heading) ? `rotate(${heading}deg)` : '';
        e.node.style.setProperty('--marker-color', call(src, 'color', dev, null) || 'var(--accent)');
        e.node.classList.toggle('heard-only', heardOnly);
        e.node.classList.toggle('selected', key === selected);
        e.tip.replaceChildren(el('strong', {}, label(e)), el('br'), detail(e));

        // The line from where Kismet heard it to where it says it is
        const showLink = !heardOnly && dev.heard && (dev.heard[0] !== pos[0] || dev.heard[1] !== pos[1]);
        if (showLink) {
            const hl = [dev.heard[1], dev.heard[0]];
            if (!e.link) {
                e.link = L.polyline([hl, ll], { className: 'map-link', weight: 1.5, dashArray: '4 5', interactive: false })
                    .addTo(linkLayer);
                e.heardDot = L.circleMarker(hl, { className: 'map-heard', radius: 3, weight: 1, interactive: false })
                    .addTo(linkLayer);
            } else {
                e.link.setLatLngs([hl, ll]);
                e.heardDot.setLatLng(hl);
            }
        } else if (e.link) {
            e.link.remove();
            e.heardDot.remove();
            e.link = e.heardDot = null;
        }
        drawPath(e);
    }

    function showPathNote() {
        pathNote.hidden = paths() === 'off' || serverHistory !== false;
        pathNoteText.textContent = (legacy ? 'This Kismet server is too old to keep the history of where devices say they were, ' :
            'This Kismet server isn\'t keeping the history of where devices say they were, ') +
            'so the paths are collected by this browser.  They only cover the time since the web UI was loaded' +
            (collecting() ? '' : ', and only while the map is shown') +
            ', and reloading the page starts them over.' +
            (legacy ? '' : '  To keep the history on the server, set tracker.devices.location_cloud=true in ' +
                'kismet_memory.conf; it takes more memory for each device.');
    }

    // The faint path every device leaves, from the browser's own collection
    function drawPath(e) {
        const runs = paths() === 'all' && e.tracked && tracks.has(e.key) ?
            tracks.segments(tracks.get(e.key)) : [];
        if (!runs.length) {
            e.path?.remove();
            e.path = null;
        } else if (!e.path) {
            e.path = L.polyline(runs, { className: 'map-path', weight: 1.5, interactive: false }).addTo(linkLayer);
        } else {
            e.path.setLatLngs(runs);
        }
        e.path?.getElement()?.style.setProperty('stroke', e.node.style.getPropertyValue('--marker-color'));
    }

    function drop(key, e) {
        e.marker.remove();
        e.link?.remove();
        e.heardDot?.remove();
        e.path?.remove();
        e.row?.remove();
        entries.delete(key);
    }

    function label(e) {
        return String(call(e.src, 'label', e.dev, null) || e.dev.name || e.key);
    }

    function detail(e) {
        const parts = [e.src.title];
        const extra = call(e.src, 'detail', e.dev, null);
        if (extra)
            parts.push(extra);
        if (e.how === 'heard')
            parts.push('where Kismet heard it');
        else if (e.how === 'average')
            parts.push('around where Kismet heard it');
        parts.push(format.ago(e.dev.last_time));
        return parts.join(' · ');
    }

    // One checkbox per kind of device, with how many are on the map
    const layerRows = new Map();
    let layerIds = '';

    function layers(sources) {
        const ids = sources.map((s) => s.id).join(' ');
        if (ids !== layerIds) {
            layerIds = ids;
            layerRows.clear();
            layerList.replaceChildren(...sources.map((src) => {
                const box = el('input', { type: 'checkbox', checked: enabled(src),
                    onchange: () => { settings.set(`map.layers.${src.id}`, box.checked); fetched.clear(); refresh(); } });
                const count = el('span', { class: 'map-layer-count muted' });
                const name = src.layerIcon ?? (typeof src.icon === 'string' ? src.icon : 'gps');
                const rowEl = el('label', { class: 'map-layer' }, box, icon(name), el('span', {}, src.title), count);
                layerRows.set(src.id, { row: rowEl, count });
                return rowEl;
            }));
        }
        for (const src of sources) {
            const { row: rowEl, count } = layerRows.get(src.id);
            count.textContent = enabled(src) ? String(counts.get(src.id) ?? 0) : '';
            rowEl.hidden = missing(src) ||
                (!!viewSizes && src.view !== 'all' && !viewSizes.get(src.view) && !counts.get(src.id));
        }

        sourceLegends = sources.filter((s) => enabled(s) && s.legend && !layerRows.get(s.id).row.hidden)
            .map((s) => legendOf(s, 'source')).filter(Boolean);
        showLegends();
    }

    let sourceLegends = [];
    let overlayLegends = [];
    // 'source:id' or 'overlay:id' -> { key, node }, redrawn only when it changes
    const legendNodes = new Map();

    // A legend description (see maplegend.js), or a node a plugin built
    function legendOf(s, kind) {
        let desc, spec;
        try {
            desc = typeof s.legend === 'function' ? s.legend() : s.legend;
            if (desc instanceof Node)
                return desc;
            spec = legendSpec(desc, s.title);
        } catch {
            return null;
        }
        const key = legendKey(spec);
        const id = `${kind}:${s.id}`;
        const kept = legendNodes.get(id);
        if (kept?.key === key)
            return kept.node;
        const node = spec ? renderLegend(spec) : null;
        legendNodes.set(id, { key, node });
        return node;
    }

    function showLegends() {
        const all = [...sourceLegends, ...overlayLegends];
        const shown = legends.children;
        if (all.length !== shown.length || all.some((n, i) => shown[i] !== n))
            legends.replaceChildren(...all);
        const on = legendShown();
        legendControl.hidden = !all.length;
        legends.hidden = !all.length || !on;
        legendToggle.title = on ? 'Hide the legend' : 'Show the legend';
        legendToggle.setAttribute('aria-label', legendToggle.title);
        legendToggle.setAttribute('aria-pressed', String(on));
    }

    // Plugin overlays: id -> { ov, group, stop, watching, unsetting, queued }
    const overlays = new Map();
    const overlayBoxes = new Map();

    function overlayOn(ov) {
        if (prefs.overlay)
            return prefs.overlay(ov) !== false;
        return settings.get(`map.overlays.${ov.id}`, ov.defaultVisible) !== false;
    }

    // Overlays come and go with the plugins that add them
    function syncOverlays() {
        if (!map)
            return;
        const list = mapOverlays.list();
        for (const [id, st] of overlays) {
            if (mapOverlays.get(id) !== st.ov)
                dropOverlay(id, st);
        }
        for (const ov of list) {
            if (overlays.has(ov.id))
                continue;
            const st = { ov, group: L.featureGroup().addTo(overlayLayer), stop: null, watching: false, queued: false };
            overlays.set(ov.id, st);
            st.unsetting = settings.watch(`map.overlays.${ov.id}`, () => applyOverlay(st));
            applyOverlay(st);
        }
        overlayRows(list);
        showOverlayLegends();
    }

    // An overlay is watched only while it is switched on.  A watch that gave
    // no stop function can't be stopped, so it is kept rather than started twice.
    function applyOverlay(st) {
        if (overlays.get(st.ov.id) !== st)
            return;
        const on = overlayOn(st.ov);
        if (on && !st.watching && typeof st.ov.watch === 'function') {
            st.watching = true;
            try {
                const stop = st.ov.watch(() => queueOverlay(st.ov.id));
                st.stop = typeof stop === 'function' ? stop : null;
            } catch (err) {
                console.error(`map overlay ${st.ov.id}: watch failed:`, err);
            }
            // The watch dropped its own overlay
            if (overlays.get(st.ov.id) !== st) {
                stopOverlay(st);
                return;
            }
        } else if (!on && st.stop) {
            stopOverlay(st);
        }
        const box = overlayBoxes.get(st.ov.id);
        if (box)
            box.checked = on;
        drawOverlay(st);
    }

    function stopOverlay(st) {
        const stop = st.stop;
        st.stop = null;
        st.watching = false;
        try {
            stop?.();
        } catch (err) {
            console.error(`map overlay ${st.ov.id}: cleanup failed:`, err);
        }
    }

    function dropOverlay(id, st) {
        st.unsetting();
        stopOverlay(st);
        st.group.remove();
        overlays.delete(id);
        legendNodes.delete(`overlay:${id}`);
    }

    // Several changes at once draw once
    function queueOverlay(id) {
        const st = overlays.get(id);
        if (!st || st.queued)
            return;
        st.queued = true;
        requestAnimationFrame(() => {
            st.queued = false;
            if (overlays.get(id) === st)
                drawOverlay(st);
        });
    }

    function drawOverlay(st) {
        st.group.clearLayers();
        if (overlayOn(st.ov)) {
            let shapes = [];
            try {
                shapes = st.ov.shapes();
            } catch (err) {
                console.error(`map overlay ${st.ov.id}: shapes failed:`, err);
            }
            for (const sh of Array.isArray(shapes) ? shapes.slice(0, maxOverlayShapes) : []) {
                const layer = overlayShape(sh);
                if (layer)
                    paintShape(layer.addTo(st.group), sh);
            }
        }
        showOverlayLegends();
    }

    function showOverlayLegends() {
        overlayLegends = [...overlays.values()].filter((o) => o.ov.legend && overlayOn(o.ov))
            .map((o) => legendOf(o.ov, 'overlay')).filter(Boolean);
        showLegends();
    }

    // [lat, lng] for Leaflet from a [lon, lat], or null if it isn't one
    function shapePoint(p) {
        return Array.isArray(p) && Number.isFinite(p[0]) && Number.isFinite(p[1]) &&
            Math.abs(p[0]) <= 180 && Math.abs(p[1]) <= 90 ? [p[1], p[0]] : null;
    }

    function shapeColor(c) {
        return typeof c === 'string' && c.length <= 64 && CSS.supports('color', c) ? c : null;
    }

    function shapeNumber(v, min, max, fallback) {
        const n = Number(v);
        return v !== undefined && v !== null && Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
    }

    function overlayShape(sh) {
        if (!sh || typeof sh !== 'object')
            return null;
        const extra = typeof sh.className === 'string' ?
            sh.className.split(/\s+/).filter((c) => /^[A-Za-z0-9_-]{1,40}$/.test(c)).slice(0, 4) : [];
        const area = ['polygon', 'rect', 'circle'].includes(sh.type);
        const label = shapeLabel(sh.label);
        const onClick = typeof sh.onClick === 'function' ? sh.onClick : null;
        const opts = {
            className: ['map-overlay-shape', ...extra].join(' '),
            weight: shapeNumber(sh.weight, 0, 20, 2),
            dashArray: typeof sh.dash === 'string' && /^[0-9. ,]{1,40}$/.test(sh.dash) ? sh.dash : null,
            fill: area && sh.fill !== false,
            fillOpacity: shapeNumber(sh.fillOpacity, 0, 1, 0.12),
            interactive: !!label || !!onClick,
        };
        let layer;
        switch (sh.type) {
        case 'polygon':
        case 'line': {
            const pts = Array.isArray(sh.points) ? sh.points.slice(0, maxShapePoints).map(shapePoint).filter(Boolean) : [];
            if (pts.length < (sh.type === 'polygon' ? 3 : 2))
                return null;
            layer = sh.type === 'polygon' ? L.polygon(pts, opts) : L.polyline(pts, opts);
            break;
        }
        case 'rect': {
            const a = shapePoint(sh.bounds?.[0]);
            const b = shapePoint(sh.bounds?.[1]);
            if (!a || !b)
                return null;
            layer = L.rectangle([a, b], opts);
            break;
        }
        case 'circle': {
            const c = shapePoint(sh.center);
            const r = Number(sh.radius);
            if (!c || !(r > 0) || r > 2e7)
                return null;
            layer = L.circle(c, { ...opts, radius: r });
            break;
        }
        case 'marker': {
            const c = shapePoint(sh.center);
            if (!c)
                return null;
            const glyph = el('span', { class: 'map-overlay-glyph' }, icon(typeof sh.icon === 'string' ? sh.icon : 'target'));
            const color = shapeColor(sh.color);
            if (color)
                glyph.style.color = color;
            layer = L.marker(c, { keyboard: false, interactive: opts.interactive,
                icon: L.divIcon({ className: opts.className, html: glyph, iconSize: [24, 24], iconAnchor: [12, 12] }) });
            break;
        }
        default:
            return null;
        }
        if (label)
            layer.bindTooltip(el('div', {}, ...label.map((l) => el('div', {}, l))),
                { className: 'map-tip', direction: 'top', sticky: sh.type !== 'marker' });
        if (onClick) {
            layer.on('click', () => {
                try {
                    onClick();
                } catch (err) {
                    console.error('map overlay shape: onClick failed:', err);
                }
            });
        }
        return layer;
    }

    // A shape's hover text as lines: one string, or a list of them
    function shapeLabel(l) {
        const lines = (Array.isArray(l) ? l.slice(0, 12) : [l])
            .filter((s) => typeof s === 'string' || typeof s === 'number').map((s) => String(s).slice(0, 200)).filter(Boolean);
        return lines.length ? lines : null;
    }

    // Colors go on as styles, so theme colors such as var(--ok) work
    function paintShape(layer, sh) {
        const path = sh.type !== 'marker' && layer.getElement?.();
        if (!path)
            return;
        const color = shapeColor(sh.color);
        if (color)
            path.style.stroke = color;
        if (layer.options.fill)
            path.style.fill = shapeColor(sh.fillColor) ?? color ?? 'var(--accent)';
    }

    function zoomOverlay(id) {
        const b = overlays.get(id)?.group.getBounds();
        if (!map || !b?.isValid())
            return;
        if (pendingZoom === id)
            pendingZoom = null;
        fitted = true;
        // A map in a hidden tab has no size yet
        requestAnimationFrame(() => {
            map.invalidateSize();
            map.fitBounds(b, { padding: [32, 32], maxZoom: 16 });
        });
    }
    // Only the map tab zooms to an overlay asked for elsewhere
    const liveMap = { zoomOverlay };
    if (sidebar)
        liveMaps.add(liveMap);

    let overlayIds = '';

    function overlayRows(list) {
        const ids = list.map((o) => o.id).join(' ');
        if (ids === overlayIds)
            return;
        overlayIds = ids;
        overlayList.hidden = !list.length;
        overlayBoxes.clear();
        overlayList.replaceChildren(...list.map((ov) => {
            // The setting's watch in syncOverlays switches the overlay
            const box = el('input', { type: 'checkbox', checked: overlayOn(ov),
                onchange: () => settings.set(`map.overlays.${ov.id}`, box.checked) });
            overlayBoxes.set(ov.id, box);
            const zoom = el('button', { type: 'button', class: 'icon-button', title: `Zoom to ${ov.title}`,
                onclick: (ev) => {
                    ev.preventDefault();
                    zoomOverlay(ov.id);
                } }, icon('target'));
            return el('label', { class: 'map-layer' }, box, icon(typeof ov.icon === 'string' ? ov.icon : 'target'),
                el('span', {}, ov.title), zoom);
        }));
    }

    // The side list, newest first, with the devices inside the view marked
    function render() {
        if (!map)
            return;
        if (!sidebar) {
            const notes = [];
            if (skipped)
                notes.push(`${skipped.toLocaleString()} more not drawn, over the limit of ${maxMarkers.toLocaleString()}`);
            if (legacy)
                notes.push('This Kismet server is older than 2026-10, so it keeps one position for each device');
            bareNote.textContent = notes.join('.  ');
            bareNote.hidden = !notes.length;
            return;
        }
        const bounds = map.getBounds();
        const q = search.value.trim().toLowerCase();
        const onlyInView = inViewOnly.checked;
        let inView = 0;
        const shown = [];

        for (const e of entries.values()) {
            const within = bounds.contains([e.pos[1], e.pos[0]]);
            if (within)
                inView++;
            const text = `${label(e)} ${e.key} ${e.dev.type ?? ''} ${detail(e)}`.toLowerCase();
            const match = !q || text.includes(q);
            e.marker.getElement()?.classList.toggle('filtered', !match);
            e.path?.getElement()?.classList.toggle('filtered', !match);
            e.within = within;
            if (match && (within || !onlyInView))
                shown.push(e);
            else
                e.row?.remove();
        }

        // In view first, then by name, so rows don't jump around as devices update
        for (const e of shown)
            e.sortLabel = label(e);
        shown.sort((a, b) => (b.within - a.within) || a.sortLabel.localeCompare(b.sortLabel) || a.key.localeCompare(b.key));
        const rows = shown.slice(0, maxListed).map(row);
        for (const e of shown.slice(maxListed))
            e.row?.remove();
        // Only touch the list when its order changed, so focus and hover survive updates
        const current = list.children;
        if (current.length !== rows.length || rows.some((r, i) => current[i] !== r))
            list.replaceChildren(...rows);

        summary.textContent = (entries.size ?
            `${entries.size} on the map, ${inView} in view${shown.length > maxListed ? `; first ${maxListed} listed` : ''}` :
            'No devices with a position yet') +
            (skipped ? `; ${skipped} more not drawn, over the limit of ${maxMarkers.toLocaleString()}` : '') +
            (legacy ? '.  This Kismet server is older than 2026-10, so it keeps one position for each device: ' +
                'aircraft and vessels are drawn where they say they are, with no line to where they were heard, ' +
                'and other devices where Kismet heard them.' : '');
    }

    function row(e) {
        if (!e.row) {
            e.rowIcon = el('span', { class: 'map-row-icon' });
            e.rowLabel = el('span', { class: 'map-row-label' });
            e.rowDetail = el('span', { class: 'map-row-detail muted' });
            e.row = el('li', { class: 'map-row', tabindex: 0,
                onclick: () => select(e.key, true),
                ondblclick: () => openDevice(e.key),
                onkeydown: (ev) => {
                    if (ev.key === 'Enter')
                        openDevice(e.key);
                },
                onmouseenter: () => e.node.classList.add('hover'),
                onmouseleave: () => e.node.classList.remove('hover') },
            e.rowIcon,
            el('span', { class: 'map-row-text' }, e.rowLabel, e.rowDetail),
            el('button', { class: 'icon-button', title: 'Device details',
                onclick: (ev) => { ev.stopPropagation(); openDevice(e.key); } }, icon('info')));
        }
        if (e.rowIconName !== e.iconName) {
            e.rowIcon.replaceChildren(icon(e.iconName));
            e.rowIconName = e.iconName;
        }
        e.rowIcon.style.color = e.node.style.getPropertyValue('--marker-color');
        e.rowLabel.textContent = label(e);
        e.rowDetail.textContent = detail(e);
        e.row.classList.toggle('in-view', e.within);
        e.row.classList.toggle('selected', e.key === selected);
        return e.row;
    }

    function select(key, pan = true) {
        const old = selected && entries.get(selected);
        old?.node.classList.remove('selected');
        old?.row?.classList.remove('selected');
        trail?.remove();
        trail = null;
        selected = key;
        const e = key && entries.get(key);
        if (!e)
            return;
        e.node.classList.add('selected');
        e.row?.classList.add('selected');
        if (pan)
            map.flyTo([e.pos[1], e.pos[0]], Math.max(map.getZoom(), 9), { duration: 0.6 });
        loadTrail(key);
    }

    // Where the selected device has said it was: the server's location
    // history, when it keeps one, joined with the browser's own path
    async function loadTrail(key) {
        if (paths() === 'off') {
            trail?.remove();
            trail = null;
            return;
        }
        let rec = null;
        if (!legacy) {
            try {
                rec = await api.post(`devices/by-key/${encodeURIComponent(key)}/device.json`, {
                    fields: [[`${base}.reported_location_cloud/kis.gps.rrd.samples_100`, 'samples']],
                });
            } catch {
                rec = null;
            }
        }
        if (selected !== key || !map)
            return;
        const e = entries.get(key);
        const local = e?.tracked ? tracks.get(key) : [];
        const since = local.length ? local[0].t : Infinity;
        // The server's history fills in before the browser started collecting
        const older = (Array.isArray(rec?.samples) ? rec.samples : [])
            .map((s) => {
                const p = s['kismet.historic.location.geopoint'];
                const t = s['kismet.historic.location.time_sec'] ?? 0;
                return point(p) && t < since ? { t, lon: p[0], lat: p[1] } : null;
            })
            .filter(Boolean)
            .sort((a, b) => a.t - b.t);
        const all = [...older, ...local];
        if (e?.tracked && !local.length)
            all.push({ t: clock.now(), lon: e.pos[0], lat: e.pos[1] });
        const runs = tracks.segments(all);
        if (!runs.length) {
            trail?.remove();
            trail = null;
            return;
        }
        if (!trail)
            trail = L.polyline(runs, { className: 'map-trail', weight: 2.5, interactive: false }).addTo(linkLayer);
        else
            trail.setLatLngs(runs);
    }

    function fitAll() {
        if (!map)
            return;
        const pts = [...entries.values()].map((e) => [e.pos[1], e.pos[0]]);
        if (selfMarker)
            pts.push(selfMarker.getLatLng());
        if (pts.length === 1)
            map.setView(pts[0], 12);
        else if (pts.length)
            map.fitBounds(pts, { padding: [32, 32], maxZoom: 14 });
    }

    const unwatch = [
        settings.watch('map.tiles', () => { applyTiles(); askTiles(); }),
        settings.watch('map.tilesAccepted', () => { applyTiles(); askTiles(); }),
        settings.watch('map.tileUrl', () => { sessionChoice = null; applyTiles(); askTiles(); }),
        settings.watch('map.tileAttribution', () => { tileLayer?.remove(); tileLayer = null; applyTiles(); }),
        settings.watch('map.darkTiles', applyTheme),
        // Legends can show lengths too
        settings.watch('units.length', () => { drawRange(); layers(mapSources.list()); showOverlayLegends(); }),
        theme.onChange(applyTheme),
        settings.watch('map.paths', () => {
            pathSelect.value = pathScope();
            for (const e of entries.values())
                drawPath(e);
            if (selected)
                loadTrail(selected);
        }),
        settings.watch('map.showPaths', () => {
            pathBox.checked = showPaths();
            pathSelect.disabled = !showPaths();
            showPathNote();
            for (const e of entries.values())
                drawPath(e);
            if (selected)
                loadTrail(selected);
        }),
        settings.watch('map.pathsCollect', () => {
            showPathNote();
            return collects() ? startCollecting() : stopCollecting();
        }),
        settings.watch('map.pathsAge', () => tracks.prune(clock.now() - pathAge())),
        mapSources.watch(() => refresh()),
        mapOverlays.watch(() => syncOverlays()),
        () => { for (const [id, st] of overlays) dropOverlay(id, st); },
        () => liveMaps.delete(liveMap),
        settings.watch('map.range', () => { rangeAt = 0; loadRange(); drawRange(); }),
        settings.watch('map.rangeWindow', () => { windowSelect.value = rangeWindow(); drawRange(); }),
        () => { window.removeEventListener('pagehide', flushRange); range.flush(); },
        () => expand.destroy(),
        () => sizer.disconnect(),
        legendSetting ? settings.watch(legendSetting, showLegends) : () => {},
    ];

    return {
        tools: [expand.button],
        show() {
            visible = true;
            if (!started)
                init();
            else {
                map?.invalidateSize();
                askTiles();
                start();
            }
        },
        hide() {
            visible = false;
            if (expand.isExpanded())
                expand.setExpanded(false);
            stop();
            startCollecting();
        },
        destroy() {
            stop();
            stopCollecting();
            for (const fn of unwatch)
                fn();
            map?.remove();
            root.remove();
        },
    };
}
