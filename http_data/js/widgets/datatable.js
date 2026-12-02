// A live, scrolling table over a long server-side list: the device list,
// SSIDs, alerts, or a plugin's own.
//
// The server filters, sorts, and pages the rows, and sends only the fields
// the visible columns need.  The table scrolls through the whole list, but
// only the rows on screen are in the page: every row has the same height, so
// empty space above and below stands in for the rest, and the scrollbar covers
// every row.  Pages load as the user scrolls, with the next one fetched ahead
// of time, and only the pages on screen are refreshed.  Users can move,
// resize, and choose columns, and turn row highlights on and off.
//
//   createDataTable(el, {
//       id: 'ssids',                   // where its column choices are saved
//       endpoint: 'phy/phy80211/ssids/views/ssids.json',
//       columns,                       // a registry of columns (see js/registry/columns.js)
//       highlights,                    // optional registry of row highlights
//       editHighlights: () => ...,     // optional; the Highlights button opens this instead
//       icons,                         // optional registry of row icons (adds an icon column)
//       rowKey: (row) => row['dot11.ssidgroup.hash'],
//       onRowClick: (row) => openSsid(row),
//       defaultSort: { column: 'last_time', dir: 'desc' },
//       noun: 'SSIDs',
//       query,                         // optional; the search box's filters (below)
//       pausable: true,                // optional; a button to stop the updates
//       countIn: () => ...,            // optional; a wider list to count the search's matches in too
//   });
//
// endpoint is any Kismet list that pages like the device views (page,
// length, sort, sort_dir, search, and a fields list; answering with data,
// last_page, last_row, total_row), or a function giving the path, for a list
// that changes (the device view).
//
// query(text) turns the search box into { search } or, for the device views,
// a device rules { filter, sort } (see js/core/filterquery.js); it throws an
// error with a pos for text it can't use.
//
// countIn() gives { endpoint, label, open } for a list the search's matches
// are counted in as well (all devices, while the device list shows a smaller
// view), or null for none; open() switches to that list.  Searching a whole
// list costs the server about as much as the search itself (about 45 ms for
// 20,000 devices), so the count is fetched again only every countSeconds, or
// when the search or the list changes.

import { el, debounce } from '../core/dom.js';
import * as shortener from '../core/shorten.js';
import { icon } from '../core/icons.js';
import * as api from '../core/api.js';
import * as settings from '../core/settings.js';
import { fieldName } from '../registry/columns.js';
import { makeDraggable, makeResizable, moveColumn, defaultColumns, chooseColumns, columnVariant } from './columnedit.js';
import { createRowSource } from './rowsource.js';
import * as loading from './loading.js';
import { chooseHighlights, highlightSetting } from './highlightedit.js';

const pageSize = 50;
// Rows drawn beyond the edges of the screen, so short scrolls don't show gaps
const overscan = 8;
// Fitting columns to their contents: no column grows past this for its
// contents (headings always fit), and columns with no set width (the name)
// never shrink below the second
const maxFitEm = 28;
const minFlexEm = 8;

// The saved layout for a table: { columns: [ids in order], widths: { id: px },
// highlights: { id: { enabled, color } }, variants: { id: variant id } }.
// Until the user picks columns, the defaults are used.
function savedLayout(id, columns) {
    const chosen = settings.get(`${id}.columns`, null);
    return {
        columns: Array.isArray(chosen) ? chosen : defaultColumns(columns),
        widths: settings.get(`${id}.widths`, {}),
        highlights: settings.get(`${id}.highlights`, {}),
        variants: settings.get(`${id}.variants`, {}),
    };
}

// A layout that's just the defaults isn't saved, so columns that modules add
// later still show up for the user
function saveLayout(id, columns, layout) {
    settings.set(`${id}.highlights`, layout.highlights);
    settings.set(`${id}.widths`, layout.widths);
    settings.set(`${id}.variants`, layout.variants);
    if (layout.columns.join() === defaultColumns(columns).join())
        settings.remove(`${id}.columns`);
    else
        settings.set(`${id}.columns`, layout.columns);
}

export function createDataTable(container, {
    id,
    endpoint,
    columns,
    highlights = null,
    editHighlights = null,
    icons = null,
    rowKey = () => null,
    onRowClick = null,
    alwaysFields = [],
    searchFields = null,
    defaultSort = null,
    noun = 'rows',
    emptyText = null,
    toolbar = null,
    refreshSeconds = 2,
    watch = [],
    query = null,
    searchHelp = null,
    pausable = false,
    countIn = null,
    countSeconds = 10,
}) {
    const firstSortable = columns.list().find((c) => c.sortField);
    const state = {
        sort: settings.get(`${id}.sort`, defaultSort ?? { column: firstSortable?.id, dir: 'desc' }),
        search: '',
        // { filter, sort } from query, instead of search
        filter: null,
        unfiltered: 0,
        // The search box's error came from the server, and clears once it takes the search
        serverQueryError: false,
        // { key, err } for the search the server refused (see refuse)
        refused: null,
        timer: null,
        rowHeight: 0,
        lastScroll: 0,
        direction: 1,
        drawn: '',
        error: null,
        // Width each column needs to show its heading and contents, in px.
        // It only grows, as wider contents turn up, and is saved in the
        // browser, so columns keep their width across refreshes and visits.
        natural: new Map(Object.entries(settings.get(`${id}.fitWidths`, {}))),
        layout: savedLayout(id, columns),
        editing: false,
        snapshot: null,
        paused: false,
        // The search's matches in countIn's list, for the search key
        other: { key: null, count: null, at: 0, busy: false },
        info: [0, 0],
    };

    // An empty box (deleted, or cleared with its clear button, which only
    // sends 'search') turns searching off at once; typing waits for a pause
    function applySearch() {
        const term = searchInput.value.trim();
        let next = { search: term, filter: null };

        if (query) {
            try {
                const q = query(term);
                next = q.search !== undefined ? { search: q.search, filter: null } : { search: '', filter: q };
            } catch (err) {
                if (typeof err.pos !== 'number')
                    throw err;
                // Keep the last good list while the text is wrong
                showQueryError(err.pos >= 0 ? `${err.message} (at ${err.pos + 1})` : err.message);
                return;
            }
            showQueryError(null);
            searchInput.title = next.filter ?
                [next.filter.filter && `Filter: ${next.filter.filter}`, next.filter.sort && `Sort: ${next.filter.sort}`]
                    .filter(Boolean).join('\n') : queryHelp;
        }

        if (next.search === state.search && JSON.stringify(next.filter) === JSON.stringify(state.filter)) {
            // Enter asks again for a search the server refused
            if (refusedNow()) {
                state.refused = null;
                restart(true);
            }
            return;
        }
        const resort = (next.filter?.sort ?? '') !== (state.filter?.sort ?? '');
        state.search = next.search;
        state.filter = next.filter;
        // The server's error was about the last search
        if (state.serverQueryError) {
            state.serverQueryError = false;
            showQueryError(null);
        }
        if (resort)
            buildHeader();
        restart(true);
    }
    const typedSearch = debounce(300, applySearch);
    const queryHelp = 'Search, or filter: packets > 100 || ssid ~ guest, 00:11:22, sort: signal desc';
    const searchInput = el('input', { type: 'search', class: 'search', placeholder: query ? 'Search or filter' : 'Search',
        title: query ? queryHelp : '',
        oninput: () => (searchInput.value.trim() === '' ? applySearch() : typedSearch()),
        onsearch: applySearch,
        // Firefox has no search event
        onkeydown: (e) => (e.key === 'Enter' ? applySearch() : null) });
    const queryError = el('span', { class: 'search-error', hidden: true, role: 'alert' });

    function showQueryError(text) {
        queryError.textContent = text ?? '';
        queryError.hidden = !text;
        searchInput.toggleAttribute('aria-invalid', !!text);
    }

    const countInfo = el('span', { class: 'count-info' });
    const otherInfo = el('button', { class: 'link-button count-other', hidden: true,
        onclick: () => (searching() ? countIn?.() : null)?.open?.() });

    const helpButton = query && searchHelp ? el('button', { class: 'icon-button', title: 'Search and filter help',
        'aria-label': 'Search and filter help', onclick: () => searchHelp() }, icon('help')) : null;

    // Paused, the rows on screen stay as they are; scrolling still loads more
    const pauseButton = pausable ? el('button', { class: 'icon-button pause-button', title: 'Pause updates',
        'aria-pressed': 'false', onclick: () => setPaused(!state.paused) }, icon('pause')) : null;
    function setPaused(on) {
        state.paused = on;
        pauseButton.replaceChildren(icon(on ? 'play' : 'pause'));
        pauseButton.title = on ? 'Resume updates' : 'Pause updates';
        pauseButton.setAttribute('aria-pressed', String(on));
        pauseButton.classList.toggle('paused', on);
        if (!on && onScreen())
            rows.refresh();
        draw(true);
    }
    const editButton = el('button', { class: 'icon-button', title: 'Edit columns', onclick: () => setEditing(true) }, icon('edit'));

    const toolbarEl = el('div', { class: 'table-toolbar' });

    // Shown instead of the toolbar while editing columns
    const editBar = el('div', { class: 'table-toolbar edit-bar', hidden: true },
        icon('edit'),
        el('span', {}, 'Drag headings to move columns, drag their edges to resize.'),
        el('div', { class: 'spacer' }),
        el('button', { onclick: () => chooseColumns(columns, state.layout.columns, (ids, variants) => {
            state.layout.columns = ids;
            state.layout.variants = variants;
            layoutChanged();
        }, state.layout.variants) }, icon('columns'), ' Choose columns'),
        highlights ? el('button', { onclick: () => (editHighlights ? editHighlights() :
            chooseHighlights(highlights, state.layout.highlights, (h) => {
                state.layout.highlights = h;
                layoutChanged();
            })) }, icon('highlight'), ' Highlights') : null,
        el('button', { title: 'Default columns, widths, and highlights', onclick: () => {
            state.layout = { columns: defaultColumns(columns), widths: {}, highlights: {}, variants: {} };
            // Widths fitted to earlier contents only grow; start them over
            state.natural.clear();
            saveFit();
            layoutChanged();
        } }, 'Defaults'),
        el('button', { onclick: () => setEditing(false, false) }, 'Cancel'),
        el('button', { class: 'primary', onclick: () => setEditing(false, true) }, 'Done'));

    const colgroup = el('colgroup');
    const thead = el('thead');
    const tbody = el('tbody');
    const table = el('table', { class: 'data-table' }, colgroup, thead, tbody);
    const holder = el('div', { class: 'table-holder' }, table);
    const message = el('div', { class: 'table-message', hidden: true });
    // Runs across the top of the table while rows on screen are loading
    const loadingBar = el('div', { class: 'loading-bar', hidden: true, role: 'progressbar', 'aria-label': `Loading ${noun}` });

    const area = el('div', { class: 'table-area' }, loadingBar, holder, message);
    container.append(toolbarEl, editBar, area);
    // An outline of rows under the header until the first page is in
    let outline = null;

    const rows = createRowSource({ pageSize, load: loadPage, onChange: (err) => {
        state.error = err ?? null;
        draw();
    } });

    let shownColumns = [];
    const iconCol = icons ? 1 : 0;
    // The row each drawn <tr> shows, for tooltips
    const rowData = new WeakMap();

    function setEditing(on, keep = true) {
        if (on) {
            state.snapshot = JSON.stringify(state.layout);
        } else if (keep) {
            saveLayout(id, columns, state.layout);
        } else if (state.snapshot) {
            state.layout = JSON.parse(state.snapshot);
        }
        state.editing = on;
        toolbarEl.hidden = on;
        editBar.hidden = !on;
        table.classList.toggle('editing', on);
        layoutChanged();
    }

    // Redraw for a new layout, and refetch if the columns or highlights
    // changed the fields we need
    function layoutChanged() {
        const before = JSON.stringify([shownColumns.map((c) => c.id), wantedFields()]);
        buildHeader();
        if (JSON.stringify([shownColumns.map((c) => c.id), wantedFields()]) !== before)
            restart(false);
        else
            draw(true);
    }

    // The highlights in use, with their settings, in priority order
    function activeHighlights() {
        if (!highlights)
            return [];
        return highlights.list()
            .map((h) => ({ h, s: highlightSetting(h, state.layout.highlights) }))
            .filter((x) => x.s.enabled);
    }

    function sortBy(c) {
        if (state.sort.column === c.id)
            state.sort.dir = state.sort.dir === 'asc' ? 'desc' : 'asc';
        else
            state.sort = { column: c.id, dir: 'desc' };
        settings.set(`${id}.sort`, state.sort);
        buildHeader();
        restart(true);
    }

    let colEls = new Map();      // column id -> <col>

    function buildHeader() {
        shownColumns = state.layout.columns.map((cid) => columns.get(cid)).filter(Boolean);

        const cols = icons ? [el('col', { class: 'col-icon' })] : [];
        const cells = icons ? [el('th', { class: 'col-icon' })] : [];
        const labels = new Map();
        colEls = new Map();

        for (const c of shownColumns) {
            const col = el('col');
            cols.push(col);
            colEls.set(c.id, col);

            // A sort: in the search box replaces the column's
            const sorted = state.sort.column === c.id && !state.filter?.sort;
            const th = el('th', {
                class: [c.sortField && !state.editing && 'sortable', sorted && 'sorted', `align-${c.align}`],
                title: c.description || c.title,
            }, el('span', { class: 'th-label' }, c.title, sorted ? icon(state.sort.dir === 'asc' ? 'up' : 'down') : null));
            labels.set(c.id, th.firstChild);

            if (c.variants?.length && !state.editing)
                th.firstChild.append(el('button', { class: 'icon-button th-variant', title: `How to show ${c.title}`,
                    'aria-haspopup': 'menu', onclick: (e) => {
                        e.stopPropagation();
                        variantMenu(c, e.currentTarget);
                    } }, icon('more')));

            if (c.sortField)
                th.addEventListener('click', () => {
                    if (!state.editing)
                        sortBy(c);
                });

            if (state.editing)
                makeDraggable(th, c.id, (from, to, before) => {
                    state.layout.columns = moveColumn(state.layout.columns, from, to, before);
                    layoutChanged();
                });

            // Resizing works any time; outside of editing it's saved straight away
            makeResizable(th, col, (px) => {
                const widths = { ...state.layout.widths };
                if (px === null)
                    delete widths[c.id];
                else
                    widths[c.id] = px;
                state.layout.widths = widths;
                if (!state.editing)
                    saveLayout(id, columns, state.layout);
                buildHeader();
            });

            cells.push(th);
        }

        colgroup.replaceChildren(...cols);
        thead.replaceChildren(el('tr', {}, cells));

        // Every heading fits in full
        const pad = emPx() * 1.2 + 8;
        for (const [cid, label] of labels)
            grow(cid, label.scrollWidth + pad, Infinity);
        applyWidths();
    }

    // The menu of a column's variants, under its heading
    const menu = el('div', { class: 'menu-list variant-menu', role: 'menu', popover: 'auto', hidden: true });
    document.body.append(menu);
    function variantMenu(c, button) {
        const current = columnVariant(c, state.layout.variants);
        menu.replaceChildren(...c.variants.map((v) => el('button', { class: ['menu-item', v === current && 'checked'],
            role: 'menuitemradio', 'aria-checked': String(v === current), onclick: () => {
                closeMenu();
                state.layout.variants = { ...state.layout.variants, [c.id]: v.id };
                saveLayout(id, columns, state.layout);
                draw(true);
            } }, v.title)));
        menu.hidden = false;
        const r = button.getBoundingClientRect();
        Object.assign(menu.style, { left: `${Math.round(r.left)}px`, top: `${Math.round(r.bottom + 4)}px` });
        if (typeof menu.showPopover === 'function')
            menu.showPopover();
        // Kept on screen for a heading near the right edge
        const w = menu.getBoundingClientRect().width;
        menu.style.left = `${Math.max(4, Math.min(r.left, innerWidth - w - 4))}px`;
        menu.querySelector('button')?.focus();
    }
    function closeMenu() {
        if (menu.matches?.(':popover-open'))
            menu.hidePopover();
        menu.hidden = true;
    }
    menu.addEventListener('toggle', (e) => {
        if (e.newState === 'closed')
            menu.hidden = true;
    });
    document.addEventListener('click', (e) => {
        if (!menu.hidden && !menu.contains(e.target))
            closeMenu();
    });

    function emPx() {
        return parseFloat(getComputedStyle(table).fontSize) || 14;
    }

    // The width of one '0' in the table's font, measured once per font size
    let chCache = { em: 0, px: 0 };
    function chPx() {
        const em = emPx();
        if (chCache.em !== em) {
            const probe = el('span', { style: 'position: absolute; visibility: hidden; width: 10ch' });
            table.append(probe);
            const w = probe.getBoundingClientRect().width / 10;
            probe.remove();
            // Nothing to measure until the table is laid out
            if (!w)
                return em / 2;
            chCache = { em, px: w };
        }
        return chCache.px;
    }

    // A column's declared width ('8em', '120px', '64ch') in px; 0 for 'fit'
    function declaredPx(width) {
        const m = /^([\d.]+)(em|rem|px|ch)?$/.exec(String(width ?? ''));
        if (!m)
            return 0;
        const n = parseFloat(m[1]);
        if (m[2] === 'px')
            return n;
        if (m[2] === 'rem')
            return n * parseFloat(getComputedStyle(document.documentElement).fontSize);
        if (m[2] === 'ch')
            return n * chPx();
        return n * emPx();
    }

    const saveFit = debounce(1000, () => settings.set(`${id}.fitWidths`, Object.fromEntries(state.natural)));

    // Note that a column needs at least px; true if that's more than before
    function grow(cid, px, cap = maxFitEm * emPx()) {
        px = Math.ceil(Math.min(px, cap));
        if (!px || px <= (state.natural.get(cid) ?? 0))
            return false;
        state.natural.set(cid, px);
        saveFit();
        return true;
    }

    // Size the columns: widths the user set stay as set; the rest get the
    // larger of their own width and what their heading and contents need.
    // The table fills the space when that fits, and is wider than the space
    // (and scrolls sideways) when it doesn't, so columns never squeeze.
    function applyWidths() {
        let total = icons ? 2.6 * emPx() : 0;
        let flexible = null;
        for (const c of shownColumns) {
            const col = colEls.get(c.id);
            const user = state.layout.widths[c.id];
            const need = Math.max(declaredPx(c.width), state.natural.get(c.id) ?? 0);
            if (user) {
                col.style.width = `${user}px`;
                total += user;
            } else if (!c.width && !flexible) {
                // The first column with no set width (usually the name)
                // takes whatever room is left
                flexible = c;
                col.style.width = '';
                total += Math.max(need, c.minWidth ? declaredPx(c.minWidth) : minFlexEm * emPx());
            } else {
                const w = c.width ? need : Math.max(need, minFlexEm * emPx());
                col.style.width = `${w}px`;
                total += w;
            }
        }
        table.style.minWidth = `${Math.ceil(total)}px`;
    }

    // Shorten the text in columns that ask for it, where it doesn't fit
    // (Settings > Appearance); the full text is in the cell's tooltip
    function shortenCells() {
        const how = shortener.mode();
        shownColumns.forEach((c, i) => {
            if (!c.shorten)
                return;
            const tds = [];
            for (const tr of tbody.rows) {
                const td = tr.cells[i + iconCol];
                // Only cells holding plain text; other content is left alone
                if (td && rowData.has(tr) && td.childElementCount === 0)
                    tds.push(td);
            }
            shortener.fitTexts(tds, tds.map((td) => shortener.fullText(td) ?? td.textContent), how);
        });
    }

    // Widen columns whose contents on screen don't fit.  Runs right after
    // rows are drawn, before the browser shows them, so a wider value never
    // appears squeezed and then jumps.
    function fitContents() {
        // Placeholder rows have nothing to measure
        if (!tbody.querySelector('tr:not(.spacer):not(.placeholder)'))
            return;

        // Widening one column can squeeze the one with no set width, so look
        // again until nothing changes (widths only grow, so this ends quickly)
        for (let pass = 0; pass < 4; pass++) {
            let changed = false;
            for (const tr of tbody.rows) {
                if (tr.classList.contains('spacer') || tr.classList.contains('placeholder'))
                    continue;
                shownColumns.forEach((c, i) => {
                    // Columns that shorten their text keep their width
                    if (state.layout.widths[c.id] || c.shorten)
                        return;
                    const td = tr.cells[i + iconCol];
                    if (td && td.scrollWidth > td.clientWidth)
                        changed = grow(c.id, td.scrollWidth + 1) || changed;
                });
            }
            if (!changed)
                break;
            applyWidths();
        }
    }

    const listOf = (r) => (r ? (Array.isArray(r) ? r : r.list()) : []);

    // Fields to ask the server for: only what the visible columns, the icons,
    // and the enabled highlights need, plus any always wanted (for searching)
    function wantedFields() {
        const all = new Map();
        const add = (spec) => all.set(fieldName(spec), spec);
        alwaysFields.forEach(add);
        listOf(searchFields).forEach((f) => (typeof f === 'object' ? f.fields ?? [] : [f]).forEach(add));
        shownColumns.forEach((c) => c.fields.forEach(add));
        listOf(icons).forEach((i) => i.fields.forEach(add));
        activeHighlights().forEach(({ h }) => h.fields.forEach(add));
        return [...all.values()];
    }

    // The request body: the fields, and while searching the search fields'
    // searchOnly paths, within the server's limits (32 paths of 1-512 bytes)
    function requestBody() {
        const body = { fields: wantedFields() };
        if (!searching())
            return body;
        const paths = new Set();
        for (const f of listOf(searchFields))
            for (const p of Array.isArray(f?.searchOnly) ? f.searchOnly : [])
                if (typeof p === 'string' && /^[\x21-\x7e]{1,512}$/.test(p) && paths.size < 32)
                    paths.add(p);
        if (paths.size)
            body.search_fields = [...paths];
        return body;
    }

    // Row height, measured from a real row: rows are sized in em, so the
    // height follows the font size and is usually fractional
    function measureRowHeight() {
        const probe = el('tr', {}, el('td', {}, icon('device')));
        tbody.append(probe);
        const h = probe.getBoundingClientRect().height;
        probe.remove();
        if (h > 0)
            state.rowHeight = h;
    }

    function makeRow(row, index, active, iconList) {
        row.key = rowKey(row);
        const cells = [];

        if (icons) {
            let iconNode = null;
            for (const i of iconList) {
                try {
                    iconNode = i.match(row);
                } catch (err) {
                    console.error(`${id} icon ${i.id} failed:`, err);
                }
                if (iconNode)
                    break;
            }
            cells.push(el('td', { class: 'col-icon' }, iconNode ?? icon('unknown')));
        }

        for (const c of shownColumns) {
            let content;
            try {
                content = (columnVariant(c, state.layout.variants)?.render ?? c.render)(row);
            } catch (err) {
                console.error(`${id} column ${c.id} failed:`, err);
                content = '!';
            }
            cells.push(el('td', { class: `align-${c.align}` }, content));
        }

        const tr = el('tr', { class: [index % 2 && 'alt', onRowClick && 'clickable'],
            dataset: row.key !== null && row.key !== undefined ? { key: row.key } : null,
            onclick: onRowClick ? (e) => {
                if (!e.target.closest('a, button'))
                    onRowClick(row);
            } : null }, cells);

        for (const { h, s } of active) {
            try {
                if (h.match(row)) {
                    tr.classList.add('highlighted');
                    tr.style.setProperty('--highlight', h.color ? h.color(row) : s.color);
                    break;
                }
            } catch (err) {
                console.error(`${id} highlight ${h.id} failed:`, err);
            }
        }

        rowData.set(tr, row);
        return tr;
    }

    // A row that hasn't loaded yet
    function placeholderRow(index) {
        return el('tr', { class: ['placeholder', index % 2 && 'alt'] },
            el('td', { colspan: shownColumns.length + iconCol }, el('span', { class: 'sk placeholder-bar' })));
    }

    function spacer(height) {
        return el('tr', { class: 'spacer', 'aria-hidden': 'true' },
            el('td', { colspan: shownColumns.length + iconCol, style: { height: `${height}px` } }));
    }

    // The rows on screen: [first, last], by index into the whole list
    function visibleRange() {
        const h = state.rowHeight || 30;
        const headerHeight = thead.getBoundingClientRect().height;
        const first = Math.max(0, Math.floor(holder.scrollTop / h));
        const count = Math.ceil(Math.max(0, holder.clientHeight - headerHeight) / h);
        return [first, first + count];
    }

    // A table in a tab that isn't showing has nothing to draw or load
    const onScreen = () => (holder.checkVisibility ? holder.checkVisibility() : holder.offsetParent !== null);

    // Draw the rows on screen and ask for any that aren't loaded.  Cheap to
    // call often: it does nothing if the same rows are already drawn.
    function draw(force = false) {
        if (!onScreen())
            return;
        if (!state.rowHeight)
            measureRowHeight();

        const total = rows.total ?? 0;
        const [first, last] = visibleRange();
        const start = Math.max(0, first - overscan);
        const end = Math.min(total, last + 1 + overscan);

        rows.want(first, last, 1, state.direction);

        const key = `${start}:${end}:${total}:${rows.version}`;
        if (force || key !== state.drawn) {
            state.drawn = key;

            const active = activeHighlights();
            const iconList = listOf(icons);

            const out = [];
            if (start > 0)
                out.push(spacer(start * state.rowHeight));
            for (let i = start; i < end; i++) {
                const row = rows.row(i);
                out.push(row ? makeRow(row, i, active, iconList) : placeholderRow(i));
            }
            if (end < total)
                out.push(spacer((total - end) * state.rowHeight));
            tbody.replaceChildren(...out);
            fitContents();
            shortenCells();
            refreshTip();
        }

        // Preloads ahead of the user stay quiet; the bar is only for rows they're waiting on
        loadingBar.hidden = !rows.waiting(first, last) || (state.error !== null && rows.total === null);
        showOutline();
        updateInfo(first, last);
    }

    function showOutline() {
        // A search the server refused has nothing coming; the message says why
        if (rows.total !== null || refusedNow()) {
            outline?.done();
            outline = null;
            return;
        }
        const cells = [...thead.querySelectorAll('th')];
        if (!outline)
            outline = loading.overlay(area, { kind: 'table', rows: 12, columns: Math.max(1, cells.length) },
                { label: `Loading ${noun}`, className: 'sk-table-layer' });
        outline.node.style.top = `${thead.offsetHeight}px`;
        // Line the outline up under the real columns
        if (cells.length) {
            const template = cells.map((c) => `${c.offsetWidth}px`).join(' ');
            for (const row of outline.node.querySelectorAll('.sk-table-row'))
                if (row.childElementCount === cells.length)
                    row.style.gridTemplateColumns = template;
        }
        if (state.error)
            outline.error(state.error.message);
        else
            outline.retry();
    }

    const searching = () => !!(state.search || state.filter?.filter);

    // A search or filter the server refused (400: too long, too slow, a bad
    // filter) isn't asked for again until it changes or Enter is pressed, so
    // a slow search doesn't run over and over
    const queryKey = () => JSON.stringify([typeof endpoint === 'function' ? endpoint() : endpoint,
        state.search, state.filter?.filter ?? '', state.filter?.sort ?? '']);
    const refusedNow = () => state.refused !== null && state.refused.key === queryKey();

    function refuse(why, text) {
        const err = new api.ApiError(400, text);
        state.refused = { key: queryKey(), err };
        state.serverQueryError = true;
        showQueryError(why);
        return err;
    }

    const searchKey = (target) => JSON.stringify([target.endpoint, state.search, state.filter?.filter ?? '']);

    // The matches in countIn's list, when it has one and the count is for
    // the current search
    function otherCount() {
        const target = searching() ? countIn?.() : null;
        return target && state.other.count !== null && state.other.key === searchKey(target) ?
            { target, count: state.other.count } : null;
    }

    async function countOther() {
        const target = searching() ? countIn?.() : null;
        if (!target || state.other.busy || refusedNow())
            return;
        const key = searchKey(target);
        if (key === state.other.key && Date.now() - state.other.at < countSeconds * 1000)
            return;
        state.other.busy = true;
        let count = null;
        try {
            // Only the count: one row, unsorted
            const result = await api.post(target.endpoint, requestBody(), {
                page: 0, length: 1,
                search: state.search || undefined,
                filter: state.filter?.filter || undefined,
            });
            count = result.last_row ?? 0;
        } catch {
            count = null;
        }
        state.other = { key, count, at: Date.now(), busy: false };
        updateInfo(...state.info);
        // The search changed while this one ran
        const now = searching() ? countIn?.() : null;
        if (now && searchKey(now) !== key)
            countOther();
    }

    function updateInfo(first, last) {
        state.info = [first, last];
        const total = rows.total;
        const other = otherCount();
        otherInfo.hidden = !other || total === null;
        if (other) {
            otherInfo.textContent = `${other.count.toLocaleString()} in ${other.target.label}`;
            otherInfo.title = other.target.open ? `Show the matches in ${other.target.label}` : '';
            otherInfo.disabled = !other.target.open;
        }
        if (total === null) {
            countInfo.textContent = '';
        } else if (total === 0) {
            countInfo.textContent = searching() ? `0 of ${state.unfiltered.toLocaleString()} ${noun}` : `0 ${noun}`;
        } else {
            const shown = `${(first + 1).toLocaleString()}-${Math.min(total, last + 1).toLocaleString()}`;
            countInfo.textContent = searching() ?
                `${shown} of ${total.toLocaleString()} matching (${state.unfiltered.toLocaleString()} ${noun})` :
                `${shown} of ${total.toLocaleString()} ${noun}`;
        }
        if (state.paused)
            countInfo.textContent += ' (paused)';

        let text = '';
        if (refusedNow())
            text = state.refused.err.message;
        else if (state.error && rows.total === null)
            text = `Could not load ${noun}: ${state.error.message}`;
        else if (total === 0)
            text = searching() ? `No ${noun} match the search` +
                (other?.count ? `; ${other.count.toLocaleString()} in ${other.target.label}` : '') :
                (emptyText ?? `No ${noun} yet`);
        message.textContent = text;
        message.hidden = text === '';
    }

    async function loadPage(page, size, signal) {
        if (refusedNow())
            throw state.refused.err;
        countOther();
        const sortColumn = columns.get(state.sort.column);
        const vars = {
            page,
            length: size,
            search: state.search || undefined,
            sort: sortColumn?.sortField,
            // Kismet's sort_dir is backwards on every list: "desc" sorts ascending
            sort_dir: sortColumn?.sortField ? (state.sort.dir === 'asc' ? 'desc' : 'asc') : undefined,
            filter: state.filter?.filter || undefined,
            filter_sort: state.filter?.sort || undefined,
        };
        const path = typeof endpoint === 'function' ? endpoint() : endpoint;
        let result;
        try {
            result = await api.post(path, requestBody(), vars, { signal });
        } catch (err) {
            // The server's own check of a filter
            let j = null;
            if (state.filter && err instanceof api.ApiError && err.status === 400) {
                try {
                    j = JSON.parse(err.message);
                } catch {
                    j = null;
                }
            }
            if (j?.error) {
                const what = j.in === 'sort' ? 'sort' : 'filter';
                throw refuse(`${j.in === 'sort' ? 'Sort' : 'Filter'}: ${j.error}`, `The ${what} didn't work: ${j.error}`);
            }
            // A search the server turned away: too long, or too slow
            if (state.search && err instanceof api.ApiError && err.status === 400) {
                const why = err.message.replace(/^Invalid (request|search): /, '');
                const again = /took longer/.test(why) ? '; press Enter in the search box to try again' : '';
                throw refuse(`Search: ${why}`, `The search didn't work: ${why}${again}`);
            }
            throw err;
        }
        // The server took the search this time
        if (state.serverQueryError) {
            state.serverQueryError = false;
            showQueryError(null);
        }
        state.unfiltered = result.total_row ?? 0;
        return { rows: result.data ?? [], total: result.last_row ?? 0 };
    }

    // Start the list over: for a new sort, search, or list (back to the
    // top), or new fields (stay where we are)
    function restart(toTop) {
        rows.reset();
        if (toTop)
            holder.scrollTop = 0;
        draw(true);
    }

    // A column's tooltip, worked out while the pointer is over one of its
    // cells, and again when the rows are redrawn under it
    const tip = el('div', { class: 'cell-tip', role: 'tooltip', hidden: true });
    document.body.append(tip);
    const pointer = { x: 0, y: 0, cell: null, timer: null };

    function tooltipFor(td) {
        const tr = td?.parentElement;
        const row = tr && rowData.get(tr);
        const c = row && shownColumns[td.cellIndex - iconCol];
        if (!c)
            return null;
        const fn = columnVariant(c, state.layout.variants)?.tooltip ?? c.tooltip;
        if (!fn) {
            // Shortened text shows in full
            const whole = c.shorten ? shortener.fullText(td) : null;
            return whole !== null && whole !== td.textContent ? whole : null;
        }
        try {
            return fn(row);
        } catch (err) {
            console.error(`${id} column ${c.id} tooltip failed:`, err);
            return null;
        }
    }

    function hideTip() {
        clearTimeout(pointer.timer);
        pointer.cell = null;
        tip.hidden = true;
    }

    function showTip() {
        const content = tooltipFor(pointer.cell);
        if (content === null || content === undefined || content === '') {
            tip.hidden = true;
            return;
        }
        tip.replaceChildren(content);
        tip.hidden = false;
        const r = tip.getBoundingClientRect();
        tip.style.left = `${Math.max(4, Math.min(pointer.x + 12, innerWidth - r.width - 4))}px`;
        tip.style.top = `${pointer.y + 18 + r.height > innerHeight ? pointer.y - r.height - 8 : pointer.y + 18}px`;
    }

    tbody.addEventListener('pointermove', (e) => {
        if (e.pointerType !== 'mouse')
            return;
        pointer.x = e.clientX;
        pointer.y = e.clientY;
        const td = e.target.closest('td');
        if (td === pointer.cell) {
            if (!tip.hidden)
                showTip();
            return;
        }
        hideTip();
        if (!td || state.editing)
            return;
        pointer.cell = td;
        pointer.timer = setTimeout(showTip, 400);
    });
    tbody.addEventListener('pointerleave', hideTip);

    // Rows were redrawn: follow the cell now under the pointer
    function refreshTip() {
        if (!pointer.cell)
            return;
        const td = document.elementFromPoint(pointer.x, pointer.y)?.closest('td');
        if (!td || !tbody.contains(td)) {
            hideTip();
            return;
        }
        pointer.cell = td;
        if (!tip.hidden)
            showTip();
    }

    holder.addEventListener('scroll', () => {
        const top = holder.scrollTop;
        state.direction = top >= state.lastScroll ? 1 : -1;
        state.lastScroll = top;
        requestAnimationFrame(() => draw());
    }, { passive: true });

    // Keep what's on screen current, while it's on screen
    function tick() {
        if (document.visibilityState !== 'hidden' && onScreen() && !state.paused) {
            rows.refresh();
            draw();
        }
        state.timer = setTimeout(tick, refreshSeconds * 1000);
    }

    // Fetch what's on screen now, as after a change the user made, unless paused
    function refresh() {
        if (!state.paused) {
            rows.refresh();
            draw();
        }
    }

    // Toolbar: the owner's controls, the search, the count, the edit button
    const handle = { restart, refresh, draw, element: container };
    // append() writes a null (no pause button) as the text "null"
    toolbarEl.append(...[...[toolbar?.(handle)].flat(),
        el('label', { class: 'search-box' }, icon('search'), searchInput),
        helpButton,
        pauseButton,
        queryError,
        el('div', { class: 'spacer' }),
        countInfo,
        otherInfo,
        editButton].filter(Boolean));

    buildHeader();
    columns.watch(() => {
        // Columns from modules that loaded late; the defaults may have changed
        if (!state.editing)
            state.layout = savedLayout(id, columns);
        buildHeader();
        restart(false);
    });
    for (const r of [icons, highlights, searchFields?.watch ? searchFields : null, ...watch].filter(Boolean))
        r.watch(() => restart(false));
    for (const key of [`${id}.columns`, `${id}.highlights`]) {
        settings.watch(key, () => {
            if (!state.editing) {
                state.layout = savedLayout(id, columns);
                layoutChanged();
            }
        });
    }

    // The user picked another way to shorten text
    const unwatchShorten = shortener.watch(() => {
        if (!container.isConnected) {
            unwatchShorten();
            return;
        }
        draw(true);
    });

    // More or fewer rows fit when the space changes size or the font does;
    // a table in a tab that's just been shown also starts here
    new ResizeObserver(debounce(100, () => {
        state.rowHeight = 0;
        buildHeader();
        draw(true);
    })).observe(holder);

    tick();
    return handle;
}
