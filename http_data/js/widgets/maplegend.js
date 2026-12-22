// Map legends: what a map source's or overlay's legend() describes, checked
// and drawn the same way for every kind.  A description is
//   { title, note, bar: { colors, labels }, items: [{ title, color, icon }] }
// (see mapSources in registry/ui.js), or a node a plugin built itself.
// legendSpec() is the checking, without the DOM, so it can be tested alone.

import { el } from '../core/dom.js';
import { icon } from '../core/icons.js';

const maxTitle = 60;
const maxNote = 400;
const maxLabel = 24;
const maxLabels = 6;
const maxColors = 12;
const maxItems = 16;
const iconName = /^[A-Za-z0-9_-]{1,40}$/;

function text(v, max) {
    return typeof v === 'string' || typeof v === 'number' ? String(v).trim().slice(0, max) : '';
}

function color(c) {
    return typeof c === 'string' && c.length <= 64 && !!globalThis.CSS?.supports?.('color', c) ? c : null;
}

// A description made safe to draw, or null if it has nothing to show;
// fallbackTitle (the layer's own title) is used when it has none
export function legendSpec(desc, fallbackTitle = '') {
    if (!desc || typeof desc !== 'object' || Array.isArray(desc))
        return null;
    const spec = { title: text(desc.title, maxTitle) || text(fallbackTitle, maxTitle), note: text(desc.note, maxNote),
        bar: null, items: [] };
    const bar = desc.bar;
    if (bar && typeof bar === 'object' && Array.isArray(bar.colors)) {
        const colors = bar.colors.slice(0, maxColors).map(color).filter(Boolean);
        const labels = Array.isArray(bar.labels) ? bar.labels.slice(0, maxLabels).map((l) => text(l, maxLabel)) : [];
        if (colors.length)
            spec.bar = { colors: colors.length === 1 ? [colors[0], colors[0]] : colors, labels };
    }
    if (Array.isArray(desc.items)) {
        for (const it of desc.items.slice(0, maxItems)) {
            const title = it && typeof it === 'object' ? text(it.title, maxTitle) : '';
            if (!title)
                continue;
            spec.items.push({ title, color: color(it.color), icon: typeof it.icon === 'string' && iconName.test(it.icon) ? it.icon : null });
        }
    }
    return spec.bar || spec.items.length ? spec : null;
}

// What to compare to tell whether a legend changed since it was drawn
export function legendKey(spec) {
    return spec ? JSON.stringify(spec) : '';
}

// The legend's node.  A bar alone has its title beside it; anything with
// swatches has the title above, and the swatches two to a row.
export function renderLegend(spec) {
    const barOnly = spec.bar && !spec.items.length;
    const parts = [el('span', { class: barOnly ? null : 'map-legend-title' }, spec.title)];
    if (spec.bar) {
        parts.push(el('span', { class: 'map-legend-bar',
            style: { background: `linear-gradient(to right, ${spec.bar.colors.join(', ')})` } }));
        if (spec.bar.labels.length)
            parts.push(el('span', { class: 'map-legend-scale' }, ...spec.bar.labels.map((l) => el('span', {}, l))));
    }
    for (const it of spec.items) {
        const swatch = el('span', { class: ['map-legend-swatch', it.icon ? null : 'dot'] }, it.icon ? icon(it.icon) : null);
        if (it.color)
            swatch.style.setProperty('--marker-color', it.color);
        parts.push(el('span', { class: 'map-legend-item' }, swatch, el('span', { class: 'map-legend-label', title: it.title }, it.title)));
    }
    return el('div', { class: ['map-legend', barOnly ? null : 'map-legend-icons'], title: spec.note || null }, ...parts);
}
