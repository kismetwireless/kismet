// Registries for the parts of the page around the device list.

import { createRegistry } from './registry.js';

// Main menu entries.
//   id, title, icon (optional name from js/core/icons.js), priority, onClick(),
//   section: 'about', 'windows' (the default), or 'settings'
// The sections are shown in that order, divided by lines.  Windows (feature
// windows such as GPS) are listed alphabetically; the others by priority.
export const menuSections = ['about', 'windows', 'settings'];
export const menuItems = createRegistry('menuItems', {
    required: ['title', 'onClick'],
    defaults: { section: 'windows' },
});

// Stats in the ribbon across the top of the page.
//   id, title, priority, description,
//   create(el) -> optional cleanup function.  Fill `el` and keep it updated,
//   usually by subscribing to the eventbus.
export const ribbonStats = createRegistry('ribbonStats', {
    required: ['title', 'create'],
    defaults: { description: '', defaultVisible: true },
});

// Tabs in the page's tabbed areas: 'main' (the device list, SSIDs, alerts)
// or 'bottom' (messages).
//   id, title, area, priority,
//   create(el) -> optional { show(), hide(), destroy() }.  show/hide are called
//   as the user switches tabs, so a hidden tab can stop its updates.
// For a table over a Kismet list, kismet.ui.addTable makes the tab for you.
export const panes = createRegistry('panes', {
    required: ['title', 'create'],
    defaults: { area: 'bottom' },
});

// Kinds of device drawn on the map tab, each with a checkbox in the map's
// list.  Phys and plugins add one for each kind of device that has a place
// on the map.  Each is read from a device view, optionally narrowed by a
// Kismet regex, every couple of seconds while the map is showing (and every
// 15 s while it's hidden, to keep paths going).  A device claimed by more
// than one kind is drawn by the one with the lowest priority.
//
// What to read:
//   view: device view id (default 'all'), regex: optional [[field, regex], ...],
//   fields: extra [path, name] pairs the functions below read from dev,
//   maxAge: seconds a device stays on the map after it's last heard,
//   interval: optional ms between reads, for kinds that are slow to query
// Where to draw it:
//   position: 'reported' (default): where the device says it is,
//     'heard': where Kismet last heard it, 'average': the middle of where
//     Kismet has heard it (a fixed device's best guess), 'reported-or-heard':
//     reported, or heard when it reports nothing; or fn(dev) -> [lon, lat] or
//     null, treated as a reported position
//   paths: draw the path a reported position leaves (default true)
//   legacy: on servers older than 2026-10, the device location is the position
//     the device reported (ADS-B, AIS)
// How it looks:
//   id, title, priority, defaultVisible, icon (icon name, or fn(dev) -> name),
//   layerIcon: icon for the checkbox when icon is a function,
//   label(dev), detail(dev) -> short text, color(dev) -> CSS color,
//   heading(dev) -> degrees to point the icon, or null,
//   legend: optional legend shown on the map while the kind is drawn: an
//     object, or a function returning one (called on each redraw, so its
//     labels can follow the units settings):
//       title: defaults to the kind's title, note: hover text,
//       bar: { colors: [CSS color, ...] low to high, as a gradient,
//              labels: [text, ...] spread evenly under it },
//       items: [{ title, color, icon }, ...], a swatch each: a marker with
//         the icon in that color, or a dot of the color without an icon
//     The function may also return a DOM node of its own, shown as it is.
//     The map draws the description the same way for every kind, and the
//     user can hide all legends with the button under the zoom buttons.
// dev has key, name, phy, type, last_time, rep, heard and avg ([lon, lat] or
// null), rep_alt, rep_speed, rep_heading, plus the kind's own fields.
export const mapSources = createRegistry('mapSources', {
    required: ['title'],
    defaults: { view: 'all', icon: 'gps', maxAge: 600, position: 'reported', paths: true, defaultVisible: true },
});

// Shapes drawn over the map tab, above the background and under the devices,
// each overlay with a checkbox in the map's list.  Plugins add one for an
// area or route of their own, such as a survey boundary.
//   id, title, priority, defaultVisible, icon (for the checkbox),
//   shapes() -> [shape, ...], called whenever the overlay is drawn,
//   watch(redraw) -> optional cleanup function; call redraw() when the shapes
//     change.  Each map calls it while the overlay is switched on and the
//     cleanup when it is switched off or the map closes, so it may be called
//     again later; return the cleanup so polling stops while it is off,
//   legend: optional legend shown on the map while the overlay is drawn,
//     as for mapSources above
// A shape is one of
//   { type: 'polygon', points: [[lon, lat], ...] }
//   { type: 'line', points: [[lon, lat], ...] }
//   { type: 'rect', bounds: [[lon, lat], [lon, lat]] }  (opposite corners)
//   { type: 'circle', center: [lon, lat], radius: meters }
//   { type: 'marker', center: [lon, lat], icon: icon name }
// with any of color and fillColor (CSS colors, including var(--ok) and the
// other theme colors), weight (line px), dash (as '4 4'), fill (polygons,
// rects and circles are filled unless false), fillOpacity, label (text shown
// on hover: a string, or a list of up to 12 strings shown one per line, each
// cut at 200 characters), onClick()
// (called when the shape is clicked, e.g. to open a device with
// kismet.ui.openDevice(key)), and className (extra classes, letters, digits,
// - and _).
export const mapOverlays = createRegistry('mapOverlays', {
    required: ['title', 'shapes'],
    defaults: { icon: 'target', defaultVisible: true },
});

// Cards on the Overview tab.
//   id, title, priority,
//   description: optional; shown on the card's entry in the add-a-card list,
//   w, h: the card's starting size on the 12-column grid, in columns and
//     rows of 40 px (3 × 5 if not given; size: 'wide' starts it 6 wide),
//   place: 'top' puts the card at the top left when it's first shown, even
//     in a layout the user has already arranged; otherwise it takes the
//     first free spot,
//   defaultHidden: true leaves the card out of a dashboard until the user
//     adds it,
//   fill: true for a card whose content fills whatever height it has (a
//     map); stacked on a phone, it gets a height of its own,
//   needs: the shared data it reads ('status', 'packets', 'phys', 'channels',
//     'alerts', 'sources', 'talkers', 'devices'; see js/widgets/overview.js),
//   loading: the outline shown until that data arrives, as shapes from
//     kismet.widgets.loading ('stat', 'tabs', 'graph', 'histogram', 'bars',
//     'list', 'table', 'donut', 'text'), one or a list stacked top to
//     bottom, each a name or { kind, rows }; 'text' if not given,
//   settings: optional; the card's own settings, kept for each dashboard, as
//     a list or a function returning one (for choices that come and go):
//     { id, title, type, default, group: optional heading they're listed under }
//     where type is
//       'bool', 'choice' (with options: [{ id, title }]),
//       'text' (maxLength, 60 if not given; placeholder), 'number' (min, max),
//       'device': a device, chosen by searching; the value is its key, and
//         <id>_name, <id>_mac and <id>_phy are kept with it,
//       'deviceField': a value of the device chosen in the 'device' setting
//         named by `device`; the value is its path, and <id>_rrd (the RRD
//         beside it, or '') and <id>_title (its name) are kept with it.
//     Arranging the cards gives the card a settings button; the card is
//     made again when one changes.
//   multi: true for a card that can be added many times to a dashboard,
//     each copy with its own settings (a card per device, say).  Copies are
//     added from the add-a-card list or with kismet.widgets.overview.addCard(),
//     and removed instead of hidden; at most 40 on a dashboard, 200 in all.
//   wants(settings): optional; the devices and fields the card reads, as
//     { devices: [key, ...], fields: [path, ...] }.  The shown cards' wants are
//     read in one request each refresh, into data.deviceRecords: a Map of
//     device key (upper case) -> { [path]: value }, without the devices the
//     server no longer has; null on servers without /devices/multikey.
//   create(body, { actions, settings, dashboard, instance, setTitle, openSettings })
//       -> { update(data), show(), hide(), destroy() }
//     update() is first called once all of `needs` has arrived; show() and
//     hide() (optional) as the card comes on and off screen
//     actions.showTab(id) (a pane id, or the id given to kismet.ui.addTable),
//     actions.showDevices(viewId)
//     settings.get(id): the card's value of one of its settings (validated
//       for the setting's type; other values kept with the card come back
//       as stored, so check them)
//     settings.set({ id: value, ... }, { rebuild }): keep values; the card is
//       made again with them unless rebuild is false
//     dashboard: the id of the dashboard the card is on, for state of its own
//     instance: for a multi card, this copy's id; undefined otherwise
//     setTitle(text): the card's title (its own title if empty)
//     openSettings(): open the card's settings
//   forget(dashboard, instance): optional; a dashboard was deleted, or (with
//     an instance) a copy of a multi card removed, so drop what the card
//     kept for it
//   onClick(actions): optional; clicking anywhere on the card (except its
//     own buttons and links, and while arranging) calls it
export const dashboardCards = createRegistry('dashboardCards', {
    required: ['title', 'create'],
    defaults: { size: 'small', needs: [] },
});

// Sections of the settings dialog.
//   id, title, priority, create(el) -> optional cleanup function,
//   parent: optional id of the section this one is listed under
// Settings take effect as they change; there is no save button.
export const settingsPanes = createRegistry('settingsPanes', {
    required: ['title', 'create'],
});

// Color schemes, listed in Settings > Appearance.
//   id, title, priority,
//   dark: { ...colors }, light: { ...colors }   one or both versions
// The colors (all optional except bg, surface, text, and accent):
//   bg, surface, surface-2, border     page, panels, raised parts, lines
//   text, muted                        text, and quieter text
//   accent, accent-text                the highlight color, and text on it
//   ok, warn, error                    status colors
//   accent-soft, row-alt, row-hover    worked out from the others if left out
//   shadow                             a CSS box-shadow for dialogs
//   highlight-mix                      how strongly row highlights tint rows, e.g. '30%'
// The default scheme, 'kismet', comes from css/themes.css instead.
export const colorSchemes = createRegistry('colorSchemes', {
    required: ['title'],
});
