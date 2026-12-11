// The Overview tab: a grid of cards (kismet.ui.dashboardCards) summing up
// everything Kismet sees.  The cards share their data: each refresh asks the
// server once for each kind of data any card needs, and hands every card
// the same results.  Nothing is fetched while the tab is hidden.
//
// The data a card can ask for, by name in its `needs`:
//   status     /system/status: device count and memory, with their RRDs
//   packets    /packetchain/packet_stats: packet rates
//   phys       /phy/all_phys: devices and packets per phy
//   channels   /channels/channels: the frequency map with its RRDs
//   alerts     the last hour of alerts
//   sources    the data sources
//   talkers    devices heard in the last 15 seconds, with their packets per
//              second over the last minute (pps, ending at ppst)
//   devices    every device heard in the chosen time window, with the
//              fields in deviceFields (renamed short), for counting
//   cpu        /system/cpu: system and Kismet CPU load, with their RRDs
//   thermal    /system/thermal: the temperature sensors and their RRDs
//   environment  /system/environment: temperatures, fans and batteries, of
//              the server and its data sources, with their RRDs
//   environment_current  the same without the RRDs (/system/environment_current,
//              or /system/environment from servers without it)
// cpu, thermal, environment and environment_current are null on servers
// without them.
// plus `now` (server time) and `window` (seconds, or 0 for all devices).
//
// Until all of a card's data has arrived it shows a loading outline in the
// shapes it names in `loading` (see js/widgets/loading.js), and each card is
// drawn as soon as its own data is in, without waiting on slower requests.
// A refresh that is slow to come back shows a bar along the top of the card.
//
// Layout: on wide screens the cards sit on a 12-column grid, each at an
// x, y, width, and height in grid cells, packed upward so there are no
// gaps.  "Edit layout" lets the user drag cards by their title, resize them
// from the corner, hide them, and add them back; other cards move out of the
// way.  The layout is kept per browser.  Narrower screens stack the cards in
// the same order, in two columns or one, at their natural height, and are
// arranged with arrow buttons instead.
//
// Dashboards: the user can keep several layouts and pick one at the top of
// the tab.  Each has its own card positions, hidden cards, card settings,
// and whether the stats ribbon and the messages are hidden while it shows.
// The presets (Overview, Wardriving) can be reset but not deleted.
//
// Cards with multi: true can be added to a dashboard many times, each copy
// with its own settings (a card for each of several devices, say); hiding a
// copy removes it.  Cards that read devices say which with wants(), and one
// request each refresh reads every device the shown cards want:
//   deviceRecords  Map of device key -> { [field path]: value }; a device the
//              server no longer has is missing from it (null on servers
//              without /devices/multikey)

import { el } from '../core/dom.js';
import * as api from '../core/api.js';
import * as clock from '../core/clock.js';
import * as censor from '../core/censor.js';
import * as settings from '../core/settings.js';
import { icon } from '../core/icons.js';
import { dashboardCards } from '../registry/ui.js';
import { showPane, expandTool } from './panes.js';
import { dialog, confirm } from './dialog.js';
import * as loading from './loading.js';
import { getCurrent } from './environment.js';
import { devicePicker, fieldPicker } from './devicepicker.js';
import { maxDashboards, maxTitle, storeVersion, plain, validKey, validPath, instanceCard, newInstanceId,
    cardSettingList, settingValue, fromPreset, normalizeDashboards, instanceRoom } from './dashstore.js';

const base = 'kismet.device.base';
const fastSeconds = 5;
const scanSeconds = 30;
const bigScanSeconds = 120;
const bigServer = 20000;
// Bounds on what the device cards read together
const maxDeviceKeys = 200;
const maxDeviceFields = 96;     // room for 40 cards each on its own value and history

// The grid: columns, and the height of a row in pixels (cards span rows)
const columns = 12;
const rowPx = 30;
const gapPx = 10;
// Below this width the cards stack instead of using the grid
const gridMinWidth = 1000;
const minW = 2;
const minH = 3;
// Bounds on a saved position, so a damaged setting can't make a page miles long
const maxH = 60;
const maxRows = 5000;

export const windows = [
    { id: 300, title: 'the last 5 minutes' },
    { id: 3600, title: 'the last hour' },
    { id: 6 * 3600, title: 'the last 6 hours' },
    { id: 0, title: 'all the time Kismet has run' },
];

// What the device scan reads, and the short names cards use
export const deviceFields = [
    [`${base}.phyname`, 'phy'], [`${base}.type`, 'type'], [`${base}.crypt`, 'crypt'],
    [`${base}.manuf`, 'manuf'], [`${base}.first_time`, 'first'], [`${base}.last_time`, 'last'],
    [`${base}.signal/kismet.common.signal.last_signal`, 'signal'],
    [`${base}.signal/kismet.common.signal.type`, 'sigtype'],
];

const talkerFields = [
    `${base}.key`, `${base}.macaddr`, `${base}.commonname`, `${base}.phyname`, `${base}.type`,
    [`${base}.packets.rrd/kismet.common.rrd.minute_vec`, 'pps'],
    [`${base}.packets.rrd/kismet.common.rrd.last_time`, 'ppst'],
];

const sourceFields = [
    'kismet.datasource.uuid', 'kismet.datasource.name', 'kismet.datasource.running',
    'kismet.datasource.channel', 'kismet.datasource.hopping', 'kismet.datasource.hop_channels',
    'kismet.datasource.num_packets', 'kismet.datasource.num_error_packets', 'kismet.datasource.num_dropped_packets',
    'kismet.datasource.packets_rrd', 'kismet.datasource.error', 'kismet.datasource.error_reason',
];

const loaders = {
    status: () => api.get('system/status.json'),
    packets: () => api.get('packetchain/packet_stats.json'),
    phys: () => api.get('phy/all_phys.json'),
    channels: () => api.get('channels/channels.json'),
    alerts: () => api.get('alerts/last-time/-3600/alerts.json'),
    sources: () => api.post('datasource/all_sources.json', { fields: sourceFields }),
    talkers: (options) => api.post('devices/views/all/last-time/-15/devices.json', { fields: talkerFields }, {}, options),
    cpu: () => orMissing(api.get('system/cpu.json')),
    thermal: () => orMissing(api.get('system/thermal.json')),
    environment: () => orMissing(api.get('system/environment.json')),
    environment_current: () => orMissing(getCurrent()),
};

// null from servers older than the endpoint
function orMissing(p) {
    return p.catch((err) => {
        if (err?.status === 404)
            return null;
        throw err;
    });
}

// Grid layout, in cells.  An item is { id, x, y, w, h }.

const overlaps = (a, b) => a !== b && a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;

// Move every item as far up as it goes, top to bottom; `pinned` stays put
function compact(items, pinned = null) {
    const placed = pinned ? [pinned] : [];
    const order = items.filter((i) => i !== pinned).sort((a, b) => a.y - b.y || a.x - b.x);
    for (const it of order) {
        while (it.y > 0 && !placed.some((p) => overlaps({ ...it, y: it.y - 1 }, p)))
            it.y--;
        // Something pinned above it can leave it overlapping; push it below
        let hit;
        while ((hit = placed.find((p) => overlaps(it, p))))
            it.y = hit.y + hit.h;
        placed.push(it);
    }
}

// Put `item` at x, y and push whatever it lands on down out of the way
function moveTo(items, item, x, y) {
    item.x = Math.max(0, Math.min(columns - item.w, x));
    item.y = Math.max(0, y);
    pushDown(items, item);
}

function pushDown(items, item) {
    for (const other of items.filter((o) => overlaps(o, item)).sort((a, b) => a.y - b.y)) {
        other.y = item.y + item.h;
        pushDown(items, other);
    }
}

// The first spot, top to bottom and left to right, where a w × h card fits
function freeSpot(items, w, h) {
    for (let y = 0; ; y++) {
        for (let x = 0; x + w <= columns; x++) {
            const at = { x, y, w, h };
            if (!items.some((i) => overlaps(at, i)))
                return { x, y };
        }
    }
}

// The shared data a card waits for; cards that read devices wait for those
const needsOf = (entry) => [...(entry?.needs ?? []), ...(typeof entry?.wants === 'function' ? ['deviceRecords'] : [])];

function defaultSize(entry) {
    return {
        w: Math.max(minW, Math.min(columns, entry.w ?? (entry.size === 'wide' ? 6 : 3))),
        h: Math.max(minH, entry.h ?? 5),
    };
}

const presets = [
    { id: 'overview', title: 'Overview' },
    // For a phone in a car: where Kismet is, the devices around it, and two counts
    { id: 'wardriving', title: 'Wardriving', hideRibbon: true, hideMessages: true, only: true,
        cards: { active: { x: 0, y: 0, w: 6, h: 4 }, new: { x: 6, y: 0, w: 6, h: 4 }, map: { x: 0, y: 4, w: 12, h: 16 } },
        cardSettings: { active: { graph: false }, new: { graph: false } } },
];
// The saved dashboards, checked over (see js/widgets/dashstore.js)
function loadDashboards() {
    const saved = settings.get('overview.dashboards', null);
    return normalizeDashboards(saved, presets, saved ? null : settings.get('overview.layout', null));
}

function writeDashboards(boards, active) {
    settings.set('overview.dashboards', { v: storeVersion, active, list: boards.list });
}

// The overview on the page, if it's been made: other parts of the UI add
// cards through it so its copy of the dashboards stays the one saved
let live = null;

// The dashboards, for lists elsewhere: [{ id, title }]
export function dashboardList() {
    return (live?.boards ?? loadDashboards()).list.map((d) => ({ id: d.id, title: d.title }));
}

// Add a copy of a multi card to a dashboard, with its settings.  Returns the
// copy's id, or null when the card can't be added (unknown card, no room).
export function addCard(cardId, values = {}, dashboardId = null) {
    const entry = dashboardCards.get(cardId);
    if (!entry?.multi)
        return null;
    if (live)
        return live.addInstance(entry, values, dashboardId);
    const boards = loadDashboards();
    const board = boards.list.find((d) => d.id === dashboardId) ?? boards.list.find((d) => d.id === boards.active);
    if (!board || instanceRoom(boards.list, board) <= 0)
        return null;
    const id = newInstanceId(entry.id, new Set(boards.list.flatMap((d) => d.instances.map((i) => i.id))));
    board.instances.push({ id, card: entry.id });
    board.cardSettings[id] = plain(values) ? { ...values } : {};
    writeDashboards(boards, boards.active);
    return id;
}

export function createOverview(container, area = null) {
    const windowSelect = el('select', { 'aria-label': 'Which devices to count',
        onchange: () => {
            settings.set('overview.window', Number(windowSelect.value));
            scanAt = 0;
            refresh();
        } },
    windows.map((w) => el('option', { value: w.id, selected: w.id === settings.get('overview.window', 3600) }, w.title)));
    const dashSelect = el('select', { 'aria-label': 'Dashboard', onchange: () => useDashboard(dashSelect.value) });
    const status = el('span', { class: 'muted overview-status' });
    const grid = el('div', { class: 'overview-grid' });
    const placeholder = el('div', { class: 'ov-placeholder', hidden: true });
    const editBar = el('div', { class: 'overview-editbar', hidden: true });
    const root = el('div', { class: 'overview' },
        el('div', { class: 'overview-bar' }, el('label', {}, 'Dashboard ', dashSelect),
            el('label', {}, 'Count devices heard in ', windowSelect), status),
        editBar, grid);
    container.append(root);

    // Tab bar tools: arrange the cards, and fill the window with the overview
    const editButton = el('button', { class: 'icon-button tab-tool', title: 'Arrange the cards',
        onclick: () => setEditing(!editing) }, icon('edit'));
    // Escape finishes arranging first, then leaves the full window
    const expand = expandTool(area, 'the overview', {
        isShowing: () => visible,
        onEscape: () => {
            if (!editing)
                return false;
            setEditing(false);
            return true;
        },
    });
    const toolNode = el('span', { class: 'ov-tools' }, editButton, area ? expand.button : null);

    // Card id, or instance id for copies of multi cards -> the card on the page
    const cards = new Map();   // id -> { id, entry, node, handle, ready, round, loader, busy, showing, setTitle }
    const data = {};
    let visible = false;
    let timer = null;
    let busy = false;
    let scanAt = 0;
    let editing = false;
    let wide = true;

    // The dashboard shown: its card positions by id, and the cards the user hid
    const boards = loadDashboards();
    let dash = boards.list.find((d) => d.id === boards.active);
    let positions = new Map(Object.entries(dash.cards));
    let hidden = new Set(dash.hidden);
    let items = [];

    function storeDashboards() {
        writeDashboards(boards, dash.id);
    }
    if (boards.changed) {
        storeDashboards();
        settings.remove('overview.layout');
    }
    live = { boards, addInstance };

    function save() {
        dash.cards = Object.fromEntries(items.map((i) => [i.id, { x: i.x, y: i.y, w: i.w, h: i.h }]));
        dash.hidden = [...hidden];
        storeDashboards();
    }

    // The ribbon and the messages, hidden while a dashboard that hides them shows
    function chrome() {
        document.body.classList.toggle('ov-no-ribbon', visible && dash.hideRibbon);
        document.body.classList.toggle('ov-no-messages', visible && dash.hideMessages);
    }

    function showDashboards() {
        dashSelect.replaceChildren(...boards.list.map((d) => el('option', { value: d.id, selected: d === dash }, d.title)));
        chrome();
    }

    // Cards are made again for another dashboard, with its card settings
    function useDashboard(id) {
        const next = boards.list.find((d) => d.id === id);
        if (!next || next === dash)
            return;
        dash = next;
        positions = new Map(Object.entries(dash.cards));
        hidden = new Set(dash.hidden);
        for (const c of cards.values())
            destroyCard(c);
        cards.clear();
        storeDashboards();
        showDashboards();
        build();
    }

    function newDashboard() {
        if (boards.list.length >= maxDashboards)
            return;
        let title = '';
        for (let n = boards.list.length + 1; !title || boards.list.some((d) => d.title === title); n++)
            title = `Dashboard ${n}`;
        const d = { id: `d${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`, title, preset: null,
            hideRibbon: false, hideMessages: false, only: false, cards: {}, hidden: [], cardSettings: {}, instances: [] };
        boards.list.push(d);
        useDashboard(d.id);
    }

    async function deleteDashboard() {
        const gone = dash;
        if (gone.preset || !await confirm({ title: 'Delete this dashboard?', ok: 'Delete', danger: true,
            text: `The ${gone.title} dashboard and its layout are deleted.` }))
            return;
        const i = boards.list.indexOf(gone);
        if (i < 0)
            return;
        boards.list.splice(i, 1);
        useDashboard(boards.list[Math.max(0, i - 1)].id);
        // Cards drop what they kept for it
        for (const entry of dashboardCards.list())
            forgetCard(entry, gone.id);
        for (const it of gone.instances)
            forgetCard(dashboardCards.get(it.card), gone.id, it.id);
    }

    function forgetCard(entry, board, instance) {
        try {
            if (instance === undefined)
                entry?.forget?.(board);
            else
                entry?.forget?.(board, instance);
        } catch (err) {
            console.error(`dashboard card ${entry?.id}: forget failed:`, err);
        }
    }

    // A copy of a multi card, with its settings, on `dashboardId` (or the one
    // showing).  New copies on the dashboard showing open where there's room.
    function addInstance(entry, values = {}, dashboardId = null) {
        const board = boards.list.find((d) => d.id === dashboardId) ?? dash;
        if (instanceRoom(boards.list, board) <= 0)
            return null;
        const id = newInstanceId(entry.id, new Set(boards.list.flatMap((d) => d.instances.map((i) => i.id))));
        board.instances.push({ id, card: entry.id });
        board.cardSettings[id] = plain(values) ? { ...values } : {};
        if (board === dash) {
            build();
            save();
            buildEditBar();
            cards.get(id)?.node.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        } else {
            storeDashboards();
        }
        return id;
    }

    async function removeInstance(id) {
        const c = cards.get(id);
        const board = dash;
        if (!c || !await confirm({ title: 'Remove this card?', ok: 'Remove', danger: true,
            text: `The ${c.titleText()} card and its settings are removed from ${board.title}.` }))
            return;
        board.instances = board.instances.filter((i) => i.id !== id);
        delete board.cardSettings[id];
        delete board.cards[id];
        forgetCard(c.entry, board.id, id);
        if (board !== dash)
            return storeDashboards();
        items = items.filter((i) => i.id !== id);
        destroyCard(c);
        cards.delete(id);
        compact(items);
        apply();
        save();
        buildEditBar();
    }

    // The card's settings on this dashboard.  set() stores values; the card is
    // made again with them unless { rebuild: false }.
    function cardValues(entry, id, board) {
        return {
            get(key) {
                const stored = board.cardSettings[id]?.[key];
                const s = cardSettingList(entry).find((x) => x.id === key);
                return s ? settingValue(s, stored) : stored;
            },
            set(values, { rebuild = true } = {}) {
                setCardSettings(board, id, values, rebuild);
            },
        };
    }

    function setCardSettings(board, id, values, rebuild = true) {
        if (!plain(values) || !boards.list.includes(board))
            return;
        board.cardSettings[id] = { ...(plain(board.cardSettings[id]) ? board.cardSettings[id] : {}), ...values };
        storeDashboards();
        const c = cards.get(id);
        if (!rebuild || board !== dash || !c)
            return;
        destroyCard(c);
        cards.set(id, makeCard(c.entry, id));
        apply();
        if (visible)
            refresh();
    }

    // One settings window per card; changes apply at once
    const settingsOpen = new Map();     // card id -> dialog

    function openCardSettings(id) {
        const c = cards.get(id);
        if (!c)
            return;
        const open = settingsOpen.get(id);
        if (open?.node.isConnected) {
            open.raise?.();
            return;
        }
        const entry = c.entry;
        const board = dash;
        const body = el('div', { class: 'ov-card-settings' });
        const stored = () => board.cardSettings[id] ?? {};
        const set = (values) => setCardSettings(board, id, values);
        // Fields depend on the device chosen, so they're drawn again when it changes
        const fieldSlots = [];
        const drawFields = () => {
            for (const { s, slot } of fieldSlots) {
                const key = settingValue(cardSettingList(entry).find((x) => x.id === s.device) ?? { type: 'device' },
                    stored()[s.device]);
                slot.replaceChildren(fieldPicker({ key, value: settingValue(s, stored()[s.id]), id: s.id,
                    onPick: (path, extra) => set({ [s.id]: path, ...extra }) }));
            }
        };
        let group = null;
        for (const s of cardSettingList(entry)) {
            if (s.group && s.group !== group) {
                group = s.group;
                body.append(el('h4', {}, s.group));
            }
            const current = settingValue(s, stored()[s.id]);
            if (s.type === 'bool') {
                const box = el('input', { type: 'checkbox', checked: current,
                    onchange: () => set({ [s.id]: box.checked }) });
                body.append(el('label', { class: 'choice-item' }, box, s.title));
            } else if (s.type === 'choice') {
                const pick = el('select', {
                    onchange: () => set({ [s.id]: s.options.find((o) => String(o.id) === pick.value)?.id }) },
                s.options.map((o) => el('option', { value: String(o.id), selected: o.id === current }, String(o.title))));
                body.append(el('label', { class: 'field' }, s.title, pick));
            } else if (s.type === 'text' || s.type === 'number') {
                const input = el('input', { type: s.type, value: String(current), placeholder: s.placeholder ?? '',
                    maxlength: s.type === 'text' ? (s.maxLength ?? maxTitle) : null,
                    min: s.min ?? null, max: s.max ?? null,
                    onchange: () => set({ [s.id]: s.type === 'number' ? Number(input.value) : input.value.trim() }) });
                body.append(el('label', { class: 'field' }, s.title, input));
            } else if (s.type === 'device') {
                body.append(el('div', { class: 'field' }, el('span', {}, s.title), devicePicker({ value: current, id: s.id,
                    shown: stored()[`${s.id}_name`],
                    onPick: (key, extra) => {
                        set({ [s.id]: key, ...extra });
                        drawFields();
                    } })));
            } else {
                const slot = el('div');
                fieldSlots.push({ s, slot });
                body.append(el('div', { class: 'field' }, el('span', {}, s.title), slot));
            }
        }
        drawFields();
        settingsOpen.set(id, dialog({ title: `${c.titleText()} on ${board.title}`, body,
            className: 'ov-settings-dialog', onClose: () => settingsOpen.delete(id) }));
    }

    // What cards can do beyond drawing
    const actions = {
        showTab: (id) => showPane(id),
        showDevices: (viewId) => {
            settings.set('devicelist.view', viewId);
            area?.activate?.('devices');
        },
    };

    function makeCard(entry, id = entry.id) {
        const instance = id !== entry.id ? id : undefined;
        const body = el('div', { class: 'ov-card-body' });
        const main = el('div', { class: 'ov-card-main' }, body);
        const hideButton = el('button', { class: 'icon-button ov-hide', title: instance ? 'Remove this card' : 'Hide this card',
            onclick: () => hideCard(id) }, icon('close'));
        const moveButtons = [
            el('button', { class: 'icon-button ov-move', title: 'Move up', onclick: () => moveCard(id, -1) }, icon('up')),
            el('button', { class: 'icon-button ov-move', title: 'Move down', onclick: () => moveCard(id, 1) }, icon('down')),
        ];
        const gear = cardSettingList(entry).length ? el('button', { class: 'icon-button ov-settings',
            title: 'Settings for this card', onclick: () => openCardSettings(id) }, icon('gear')) : null;
        const titleText = el('span', {}, entry.title);
        const title = el('h3', { class: 'ov-card-title' }, titleText, ...moveButtons, gear, hideButton);
        const resizer = el('span', { class: 'ov-resize', title: 'Drag to resize', 'aria-hidden': 'true' });
        const node = el('section', { class: ['ov-card', entry.fill ? 'ov-fill' : null],
            dataset: instance ? { card: entry.id, instance } : { card: entry.id } }, title, main, resizer);
        // A copy names itself (its device, say); the card's title until then
        const setTitle = (text) => {
            titleText.textContent = typeof text === 'string' && text.trim() ? text.trim().slice(0, 120) : entry.title;
            titleText.title = titleText.textContent;
        };
        let handle = null;
        try {
            handle = entry.create(body, { actions, settings: cardValues(entry, id, dash), dashboard: dash.id, instance,
                setTitle, openSettings: () => openCardSettings(id) }) ?? null;
        } catch (err) {
            console.error(`dashboard card ${entry.id} failed:`, err);
        }
        title.addEventListener('pointerdown', (e) => startDrag(e, id, 'move'));
        resizer.addEventListener('pointerdown', (e) => startDrag(e, id, 'resize'));
        if (typeof entry.onClick === 'function') {
            node.classList.add('clickable');
            node.tabIndex = 0;
            // The card's own controls (buttons, links, picked bars) do their own thing
            const run = (e) => {
                const control = e.target.closest('button, a, input, select, textarea, [tabindex]');
                if (editing || (control && control !== node && node.contains(control)))
                    return;
                try {
                    entry.onClick(actions);
                } catch (err) {
                    console.error(`dashboard card ${entry.id}: onClick failed:`, err);
                }
            };
            node.addEventListener('click', run);
            node.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && e.target === node)
                    run(e);
            });
        }
        const c = { id, entry, node, handle, ready: false, round: 0, showing: false, settings: cardValues(entry, id, dash),
            titleText: () => titleText.textContent,
            loader: loading.overlay(main, entry.loading ?? 'text', { label: `Loading ${entry.title.toLowerCase()}` }),
            busy: loading.busyBar(node) };
        // Data other cards already loaded draws it straight away
        deliver(c);
        return c;
    }

    function destroyCard(c) {
        try {
            c.handle?.destroy?.();
        } catch (err) {
            console.error(`dashboard card ${c.entry.id}: destroy failed:`, err);
        }
        c.busy.destroy();
        c.node.remove();
    }

    // Cards on screen are told so, and the rest that they're not
    function syncShown() {
        const on = new Set(visible ? items.map((i) => i.id) : []);
        for (const c of cards.values()) {
            const want = on.has(c.id);
            if (want === c.showing)
                continue;
            c.showing = want;
            try {
                if (want)
                    c.handle?.show?.();
                else
                    c.handle?.hide?.();
            } catch (err) {
                console.error(`dashboard card ${c.entry.id}: ${want ? 'show' : 'hide'} failed:`, err);
            }
        }
    }

    // Draw a card once everything it needs is in
    function deliver(c) {
        if (!needsOf(c.entry).every((n) => n in data))
            return;
        data.now = clock.isKnown() ? clock.now() : Date.now() / 1000;
        try {
            c.handle?.update?.(data);
        } catch (err) {
            console.error(`dashboard card ${c.entry.id} failed to update:`, err);
        }
        if (!c.ready) {
            c.ready = true;
            c.loader.done();
        }
    }

    // Cards from the registry, placed where the user left them; new ones go
    // in the first free spot
    // The cards of the dashboard: [{ id, entry, instance }], each card once,
    // then the copies of multi cards whose module is loaded
    function dashboardEntries() {
        const list = dashboardCards.list();
        const out = list.filter((entry) => !entry.multi).map((entry) => ({ id: entry.id, entry, instance: false }));
        for (const it of dash.instances) {
            const entry = dashboardCards.get(it.card);
            if (entry?.multi)
                out.push({ id: it.id, entry, instance: true });
        }
        return out;
    }

    function build() {
        const list = dashboardEntries();
        const ids = new Set(list.map((c) => c.id));
        for (const [id, c] of cards) {
            if (!ids.has(id)) {
                destroyCard(c);
                cards.delete(id);
            }
        }
        for (const { id, entry } of list) {
            const c = cards.get(id);
            if (!c || c.entry !== entry) {
                if (c)
                    destroyCard(c);
                cards.set(id, makeCard(entry, id));
            }
        }

        const next = [];
        for (const { id, entry, instance } of list) {
            if (hidden.has(id))
                continue;
            const p = positions.get(id);
            if (!p && !instance && (dash.only || entry.defaultHidden)) {
                hidden.add(id);
                continue;
            }
            const size = defaultSize(entry);
            if (p && [p.x, p.y, p.w, p.h].every(Number.isFinite)) {
                const w = Math.max(minW, Math.min(columns, p.w));
                next.push({ id, x: Math.max(0, Math.min(columns - w, p.x)), y: Math.max(0, Math.min(maxRows, p.y)),
                    w, h: Math.max(minH, Math.min(maxH, p.h)) });
            } else {
                next.push({ id, ...size, new: true });
            }
        }
        // Known positions first, then the new cards fill in
        items = next.filter((i) => !i.new);
        compact(items);
        // A card that asks to go first is put at the top left, the rest move down
        for (const it of next.filter((i) => i.new)) {
            delete it.new;
            if (cards.get(it.id)?.entry.place === 'top') {
                // Everything moves down out of its way, then floats back up in order
                for (const o of items)
                    o.y += it.h;
                Object.assign(it, { x: 0, y: 0 });
                items.push(it);
                compact(items, it);
            } else {
                Object.assign(it, freeSpot(items, it.w, it.h));
                items.push(it);
            }
        }
        positions = new Map(items.map((i) => [i.id, i]));
        apply();
        buildEditBar();
        if (visible)
            refresh();
    }

    // Grid positions onto the cards.  Stacked layouts go by the order of the
    // cards in the page, which is only rearranged when nothing is being
    // dragged (moving a card in the page would drop the drag).
    function apply(reorder = true) {
        const order = [...items].sort((a, b) => a.y - b.y || a.x - b.x);
        const shown = new Set(order.map((i) => i.id));
        for (const [id, c] of cards) {
            if (!shown.has(id))
                c.node.remove();
        }
        order.forEach((it, n) => {
            const c = cards.get(it.id);
            if (!c)
                return;
            c.node.style.gridColumn = `${it.x + 1} / span ${it.w}`;
            c.node.style.gridRow = `${it.y + 1} / span ${it.h}`;
            c.node.style.order = String(n);
            if (reorder || c.node.parentNode !== grid)
                grid.append(c.node);
        });
        if (placeholder.parentNode !== grid)
            grid.append(placeholder);
        syncShown();
    }

    // Copies of multi cards are removed instead
    function hideCard(id) {
        if (instanceCard(id) !== null) {
            removeInstance(id);
            return;
        }
        hidden.add(id);
        items = items.filter((i) => i.id !== id);
        compact(items);
        apply();
        save();
        buildEditBar();
    }

    // Stacked layouts move a card past its neighbour in the page order by
    // trading grid spots with it; if the sizes don't fit each other's spots,
    // they trade sizes too
    function moveCard(id, dir) {
        const order = [...items].sort((a, b) => a.y - b.y || a.x - b.x);
        const n = order.findIndex((i) => i.id === id);
        const it = order[n];
        const other = order[n + dir];
        if (n < 0 || !other)
            return;
        [it.x, it.y, other.x, other.y] = [other.x, other.y, it.x, it.y];
        if (items.some((a) => items.some((c) => overlaps(a, c))))
            [it.w, it.h, other.w, other.h] = [other.w, other.h, it.w, it.h];
        compact(items);
        apply();
        save();
        cards.get(id)?.node.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }

    function showCard(id) {
        hidden.delete(id);
        const entry = cards.get(id)?.entry;
        if (!entry)
            return;
        const it = { id, ...defaultSize(entry) };
        Object.assign(it, freeSpot(items, it.w, it.h));
        items.push(it);
        apply();
        save();
        buildEditBar();
        cards.get(id).node.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }

    function buildEditBar() {
        // Hidden cards, and cards that can be added again and again while there's room
        const shownHidden = [...hidden].filter((id) => cards.has(id));
        const room = instanceRoom(boards.list, dash);
        const multis = dashboardCards.list().filter((entry) => entry.multi);
        const add = el('select', { 'aria-label': 'Add a card',
            onchange: () => {
                const v = add.value;
                if (v.startsWith('new:')) {
                    const id = addInstance(dashboardCards.get(v.slice(4)));
                    if (id)
                        openCardSettings(id);
                } else if (v) {
                    showCard(v);
                }
            } },
        el('option', { value: '' }, shownHidden.length || (room && multis.length) ? 'Add a card…' : 'All cards are showing'),
        shownHidden.map((id) =>
            el('option', { value: id, title: cards.get(id).entry.description || null }, cards.get(id).entry.title)),
        multis.map((entry) => el('option', { value: `new:${entry.id}`, disabled: !room,
            title: room ? entry.description || null : 'This dashboard has as many of these cards as it can hold' },
        `${entry.title} (add one)`)));
        add.disabled = !shownHidden.length && !(room && multis.length);
        const name = el('input', { type: 'text', class: 'ov-dash-name', maxlength: maxTitle, value: dash.title,
            'aria-label': 'Dashboard name',
            onchange: () => {
                dash.title = name.value.trim().slice(0, maxTitle) || dash.title;
                name.value = dash.title;
                storeDashboards();
                showDashboards();
            } });
        const ribbon = el('input', { type: 'checkbox', checked: dash.hideRibbon,
            onchange: () => { dash.hideRibbon = ribbon.checked; storeDashboards(); chrome(); } });
        const messages = el('input', { type: 'checkbox', checked: dash.hideMessages,
            onchange: () => { dash.hideMessages = messages.checked; storeDashboards(); chrome(); } });
        editBar.replaceChildren(
            el('div', { class: 'ov-edit-row' },
                el('label', {}, 'Name ', name),
                el('label', { class: 'choice-item' }, ribbon, 'Hide the stats ribbon'),
                el('label', { class: 'choice-item' }, messages, 'Hide the messages'),
                el('button', { onclick: newDashboard, disabled: boards.list.length >= maxDashboards }, 'New dashboard'),
                dash.preset ? null : el('button', { class: 'danger', onclick: deleteDashboard }, 'Delete dashboard')),
            el('div', { class: 'ov-edit-row' },
                el('span', { class: 'muted' }, wide ? 'Drag a card by its title to move it, or by its corner to resize it.' :
                    'Move cards with the arrows, or hide them with ×.'),
                add,
                el('button', { onclick: resetLayout }, 'Reset layout'),
                el('button', { class: 'primary', onclick: () => setEditing(false) }, 'Done')));
    }

    // Back to the preset's layout and card settings, or to every card for
    // the user's own dashboards.  Copies of multi cards stay, with their
    // settings, and are placed again.
    function resetLayout() {
        const p = presets.find((x) => x.id === dash.preset);
        const fresh = p ? fromPreset(p) : { cards: {}, cardSettings: {} };
        dash.cards = fresh.cards;
        for (const it of dash.instances)
            if (plain(dash.cardSettings[it.id]))
                fresh.cardSettings[it.id] = dash.cardSettings[it.id];
        dash.cardSettings = fresh.cardSettings;
        positions = new Map(Object.entries(dash.cards));
        hidden = new Set();
        for (const c of cards.values())
            destroyCard(c);
        cards.clear();
        build();
        save();
    }

    function setEditing(on) {
        editing = on;
        root.classList.toggle('editing', editing);
        editBar.hidden = !editing;
        editButton.classList.toggle('active', editing);
        editButton.setAttribute('aria-pressed', editing ? 'true' : 'false');
        editButton.title = editing ? 'Finish arranging (Esc)' : 'Arrange the cards';
    }

    // Dragging a card's title moves it, its corner resizes it.  The card
    // follows the pointer; the placeholder shows where it will land, and the
    // other cards move out of the way as it goes.
    function startDrag(e, id, mode) {
        if (!editing || !wide || e.button !== 0 || e.target.closest('button, select, input, a'))
            return;
        const it = items.find((i) => i.id === id);
        const c = cards.get(id);
        if (!it || !c)
            return;
        e.preventDefault();
        const target = e.currentTarget;
        target.setPointerCapture(e.pointerId);

        const g = grid.getBoundingClientRect();
        const colStep = (g.width + gapPx) / columns;
        const rowStep = rowPx + gapPx;
        const startX = e.clientX;
        const startY = e.clientY;
        const start = { ...it };
        const before = items.map((i) => ({ ...i }));
        const rect = c.node.getBoundingClientRect();

        c.node.classList.add(mode === 'move' ? 'dragging' : 'resizing');
        placeholder.hidden = false;
        const showPlaceholder = () => {
            placeholder.style.gridColumn = `${it.x + 1} / span ${it.w}`;
            placeholder.style.gridRow = `${it.y + 1} / span ${it.h}`;
        };
        showPlaceholder();

        const move = (ev) => {
            const dx = ev.clientX - startX;
            const dy = ev.clientY - startY;
            // Start over from the layout before the drag each time, so cards
            // that were pushed aside come back when the drag moves on
            items.forEach((i) => Object.assign(i, before.find((b) => b.id === i.id)));
            if (mode === 'move') {
                const x = Math.max(0, Math.min(columns - it.w, Math.round(start.x + dx / colStep)));
                const y = Math.max(0, Math.round(start.y + dy / rowStep));
                // Landing squarely on a card the same size swaps the two;
                // anywhere else pushes what's there down
                const other = items.find((o) => o !== it && o.x === x && o.y === y && o.w === it.w && o.h === it.h);
                if (other) {
                    other.x = start.x;
                    other.y = start.y;
                    it.x = x;
                    it.y = y;
                } else {
                    moveTo(items, it, x, y);
                }
                compact(items, it);
                c.node.style.transform = '';
                apply(false);
                // The card itself follows the pointer from where its cell is now
                const cell = { left: g.left + it.x * colStep, top: g.top + it.y * rowStep };
                c.node.style.transform = `translate(${rect.left + dx - cell.left}px, ${rect.top + dy - cell.top}px)`;
            } else {
                it.w = Math.max(minW, Math.min(columns - it.x, Math.round(start.w + dx / colStep)));
                it.h = Math.max(minH, Math.min(maxH, Math.round(start.h + dy / rowStep)));
                pushDown(items, it);
                compact(items, it);
                apply(false);
            }
            showPlaceholder();
        };
        const up = () => {
            target.removeEventListener('pointermove', move);
            target.removeEventListener('pointerup', up);
            target.removeEventListener('pointercancel', up);
            c.node.classList.remove('dragging', 'resizing');
            c.node.style.transform = '';
            placeholder.hidden = true;
            compact(items);
            apply();
            save();
        };
        target.addEventListener('pointermove', move);
        target.addEventListener('pointerup', up);
        target.addEventListener('pointercancel', up);
    }

    // The grid on wide screens; stacked, at natural heights, on narrow ones
    const resize = new ResizeObserver(() => {
        const w = root.clientWidth;
        const nowWide = w >= gridMinWidth;
        root.classList.toggle('stacked', !nowWide);
        root.classList.toggle('two-up', !nowWide && w >= 640);
        if (nowWide !== wide) {
            wide = nowWide;
            buildEditBar();
        }
    });
    resize.observe(root);

    function needed() {
        const set = new Set();
        for (const it of items)
            for (const n of needsOf(cards.get(it.id)?.entry))
                set.add(n);
        return set;
    }

    async function scanDevices(options) {
        const w = Number(settings.get('overview.window', 3600));
        const path = w ? `devices/views/all/last-time/${-w}/devices.json` : 'devices/views/all/devices.json';
        const list = await api.post(path, { fields: deviceFields }, {}, options);
        data.window = w;
        return Array.isArray(list) ? list : [];
    }

    // Every device the shown cards want, in one request, with the fields they
    // want renamed short on the way and back
    async function readDevices(shown, options) {
        const keys = new Set();
        const paths = new Set();
        for (const c of shown) {
            if (typeof c.entry.wants !== 'function')
                continue;
            let w = null;
            try {
                w = c.entry.wants(c.settings);
            } catch (err) {
                console.error(`dashboard card ${c.entry.id}: wants failed:`, err);
            }
            for (const k of Array.isArray(w?.devices) ? w.devices : [])
                if (validKey(k) && keys.size < maxDeviceKeys)
                    keys.add(k.toUpperCase());
            for (const p of Array.isArray(w?.fields) ? w.fields : [])
                if (validPath(p) && paths.size < maxDeviceFields)
                    paths.add(p);
        }
        const out = new Map();
        if (!keys.size)
            return out;
        const order = [...paths];
        const fields = [[`${base}.key`, 'key'], ...order.map((p, i) => [p, `f${i}`])];
        const reply = await orMissing(api.post('devices/multikey/as-object/devices.json',
            { devices: [...keys], fields }, {}, options));
        if (reply === null)
            return null;
        for (const [k, rec] of Object.entries(plain(reply) ? reply : {})) {
            if (!plain(rec))
                continue;
            const r = {};
            order.forEach((p, i) => {
                if (!(`f${i}` in rec))
                    return;
                r[p] = rec[`f${i}`];
                // Censor mode learns names by their field names, which the short ones hide
                if (r[p] === null || typeof r[p] !== 'object')
                    censor.learn({ [p.split('/').pop()]: r[p] });
            });
            out.set(String(typeof rec.key === 'string' ? rec.key : k).toUpperCase(), r);
        }
        return out;
    }

    let round = 0;

    async function refresh() {
        if (busy || !visible || document.visibilityState === 'hidden')
            return;
        busy = true;
        const thisRound = ++round;
        try {
            const want = needed();
            const shown = items.map((it) => cards.get(it.id)).filter(Boolean);
            const fetch = new Map();
            for (const name of want) {
                if (loaders[name])
                    fetch.set(name, loaders[name]);
            }
            if (want.has('deviceRecords'))
                fetch.set('deviceRecords', (options) => readDevices(shown, options));
            // The device scan is the expensive one; it runs less often, and
            // less still on servers with many devices
            if (want.has('devices')) {
                const count = data.status?.['kismet.system.devices.count'] ?? 0;
                const every = (count > bigServer ? bigScanSeconds : scanSeconds) * 1000;
                if (!scanAt || Date.now() - scanAt >= every) {
                    scanAt = Date.now();
                    fetch.set('devices', scanDevices);
                }
            }

            const pending = new Set(fetch.keys());
            const waitsOn = (c) => needsOf(c.entry).some((n) => pending.has(n));
            const refreshing = shown.filter((c) => c.ready && waitsOn(c));
            refreshing.forEach((c) => c.busy.start());

            // Each card is drawn once none of its data is still on the way
            const settle = (name) => {
                pending.delete(name);
                for (const c of shown) {
                    if (c.round === thisRound || !needsOf(c.entry).includes(name) || waitsOn(c))
                        continue;
                    c.round = thisRound;
                    if (refreshing.includes(c))
                        c.busy.stop();
                    deliver(c);
                }
            };

            const failures = [];
            // A list the busy server turned away is asked for again until the overview is hidden
            const options = { alive: () => visible };
            await Promise.allSettled([...fetch].map(([name, load]) => load(options).then((v) => {
                data[name] = v;
                for (const c of shown)
                    if (!c.ready && needsOf(c.entry).includes(name))
                        c.loader.retry();
                settle(name);
            }, (err) => {
                // Stopped by hiding the overview: keep what's shown, scan again when it's back
                if (err?.stopped) {
                    if (name === 'devices')
                        scanAt = 0;
                    settle(name);
                    return;
                }
                failures.push(err);
                for (const c of shown)
                    if (!c.ready && needsOf(c.entry).includes(name))
                        c.loader.error(err?.message ?? String(err));
                settle(name);
            })));
            status.textContent = failures.length ?
                `Some data could not be loaded: ${failures[0]?.message ?? failures[0]}` : '';

            // Cards whose data wasn't due this time still move on with the clock
            for (const c of shown) {
                if (c.round !== thisRound) {
                    c.round = thisRound;
                    deliver(c);
                }
            }
        } finally {
            busy = false;
        }
    }

    const stopWatch = dashboardCards.watch(build);
    showDashboards();
    build();

    return {
        tools: [toolNode],
        show() {
            visible = true;
            chrome();
            syncShown();
            refresh();
            clearInterval(timer);
            timer = setInterval(refresh, fastSeconds * 1000);
        },
        hide() {
            visible = false;
            setEditing(false);
            clearInterval(timer);
            timer = null;
            chrome();
            syncShown();
        },
        destroy() {
            if (live?.boards === boards)
                live = null;
            clearInterval(timer);
            visible = false;
            chrome();
            stopWatch();
            resize.disconnect();
            expand.destroy();
            for (const c of cards.values())
                destroyCard(c);
            root.remove();
        },
    };
}
