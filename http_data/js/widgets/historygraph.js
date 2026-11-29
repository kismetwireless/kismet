// A labelled bar or line graph, for history in the device panel (packets
// per second, signal over time, packets per frequency).
//
//   const g = historyGraph({ type: 'bar', unit: 'packets/s' });
//   cell.append(g.node);
//   g.draw(values, labels);       // labels: [left, right] or one per value
//
// It's a canvas in the theme's colors.  Keep the graph and call draw() again
// with new values; it doesn't build anything new.
//
// minBar: true draws a sliver for bars with no value (a second with no
// packets), so quiet times read as a baseline rather than gaps.
// joinGaps: true carries a line graph straight across missing values (NaN)
// between readings, for values like signal that are only heard now and then.
// fill: true shades a line graph from the line down to the bottom of the
// plot, following the line across joined gaps.
//
// A line graph can also draw several lines, with a legend: pass
// [{ label, color, values }, ...] instead of values.  Colors are CSS values,
// such as charts.series(i).  A line with axis: 'right' is scaled on its own,
// against an axis on the right (labelled with its unit), for two measures
// with different units on one graph; fmt on a line formats its readout (and
// a right line's axis labels), fill on a line overrides the graph's, and
// step: true on a line holds each value across its slot, for settings that
// change in steps (an MCS index) rather than readings.
//
// type: 'mirror' draws two bar series back to back, the first above the
// axis and the second below it, such as packets sent and received:
// draw([{ label, color, values }, { label, color, values }], labels).
//
// pointLabel: (i) => text turns on a readout: pointing at the graph marks
// that value and shows its label (a time) with the value of each line.
// fmt formats the values in it.  axisFmt formats the left axis labels (a
// mirror's lower half gets the size of its values), for values with scaled
// units such as bytes.
//
// annotate({ marks, bands }) adds to the next draw():
//   marks [{ pos, color, label }]       events, as lines across the graph.  pos
//       counts values from the left edge: 0 is the start of the first value,
//       values.length the end of the last
//   bands [{ from, to, color, label }]  shading behind values from to to-1,
//       for times something was wrong
// The readout lists the marks and bands at the value pointed at.

import { el, fitCanvas } from '../core/dom.js';
import { themeColor, onChange } from '../core/theme.js';

export function historyGraph({ type = 'bar', unit = '', height = '7rem', min = null, title = '', minBar = false,
    joinGaps = false, fill = false, pointLabel = null, fmt = null, axisFmt = null } = {}) {
    const canvas = el('canvas', { class: ['history-graph-canvas', pointLabel && 'pointable'] });
    const legend = el('div', { class: 'graph-legend', hidden: true });
    const tip = el('div', { class: 'graph-tip', hidden: true });
    const node = el('figure', { class: 'history-graph', style: { height } },
        title ? el('figcaption', {}, title) : null, canvas, legend, tip);
    let values = [];
    let labels = [];
    let lines = null;
    let legendKey = '';
    let marks = [];
    let bands = [];
    let hover = null;
    let hoverX = 0;
    let layout = null;
    const show = fmt ?? ((v) => !Number.isFinite(v) ? '-' :
        `${Math.abs(v) >= 100 ? Math.round(v).toLocaleString() : +v.toFixed(1)}${unit ? ' ' + unit : ''}`);

    // Canvas needs a resolved color, not var() or color-mix()
    const probe = el('span', { hidden: true });
    function resolve(css) {
        node.append(probe);
        probe.style.color = css;
        const c = getComputedStyle(probe).color;
        probe.remove();
        return c;
    }

    function showLegend() {
        const key = lines ? lines.map((l) => `${l.label}\u0000${l.color}`).join('\u0001') : '';
        if (key === legendKey)
            return;
        legendKey = key;
        legend.hidden = !lines;
        // The legend goes under the plot, which keeps the graph's height; a
        // graph filling its space (no height) shrinks the plot to fit it
        const fixed = lines && height;
        node.style.height = fixed ? 'auto' : (height ?? '');
        canvas.style.height = fixed ? height : '';
        canvas.style.flex = fixed ? 'none' : '';
        legend.replaceChildren(...(lines ?? []).map((l) =>
            el('span', { class: 'graph-legend-item' }, el('span', { class: 'graph-swatch', style: { background: l.color } }), l.label)));
    }

    function draw(newValues = values, newLabels = labels) {
        labels = newLabels;
        // Several lines (or the two halves of a mirror): scale over all of
        // them, draw each in its color
        lines = (type === 'line' || type === 'mirror') && newValues.length &&
            Array.isArray(newValues[0]?.values) ? newValues : null;
        values = newValues;
        showLegend();
        const mirror = type === 'mirror' && lines;
        const isRight = (l) => type === 'line' && l.axis === 'right';
        const rightLines = lines ? lines.filter(isRight) : [];
        const all = mirror ? [...lines[0].values, ...(lines[1]?.values ?? []).map((v) => -v)] :
            lines ? lines.filter((l) => !isRight(l)).flatMap((l) => l.values) : values;
        const count = lines ? Math.max(...lines.map((l) => l.values.length)) : values.length;

        const { w, h, ratio } = fitCanvas(canvas);

        const ctx = canvas.getContext('2d');
        ctx.clearRect(0, 0, w, h);
        layout = null;
        if (!count)
            return;

        const font = 11 * ratio;
        ctx.font = `${font}px system-ui, sans-serif`;
        const text = themeColor('--muted') || '#888';
        const grid = themeColor('--border') || '#444';
        const color = themeColor('--accent') || '#4a8';

        // Line graphs (signal levels) are scaled between their own min and
        // max; bars start from zero
        const finite = all.filter((v) => Number.isFinite(v));
        const rightFinite = rightLines.flatMap((l) => l.values).filter((v) => Number.isFinite(v));
        if (!finite.length && !rightFinite.length) {
            ctx.fillStyle = themeColor('--muted') || '#888';
            ctx.font = `${12 * (window.devicePixelRatio || 1)}px system-ui, sans-serif`;
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText('Nothing in this period', w / 2, h / 2);
            return;
        }
        const range = (vals) => {
            // A mirror is scaled the same both ways, so the halves compare at a glance
            const reach = Math.max(1, ...vals.map(Math.abs));
            let hi = type === 'mirror' ? reach : Math.max(...vals, type === 'bar' ? 1 : -Infinity);
            let lo = type === 'bar' ? 0 : type === 'mirror' ? -reach : Math.min(...vals);
            if (min !== null)
                lo = Math.min(lo, min);
            if (hi === lo) {
                hi += 1;
                // A flat line sits in the middle, unless it's at the lowest it can be
                if (type !== 'bar' && lo > (min ?? -Infinity))
                    lo -= 1;
            }
            return [hi, lo];
        };
        const [top, bottom] = range(finite.length ? finite : rightFinite);
        const [rTop, rBottom] = rightFinite.length ? range(rightFinite) : [top, bottom];

        // A mirror's lower half counts down from the axis; label it as a count
        const axisText = (v) => (axisFmt ? axisFmt(type === 'mirror' ? Math.abs(v) : v) :
            `${Math.round(type === 'mirror' ? Math.abs(v) : v)}${unit ? ' ' + unit : ''}`);
        const rightUnit = rightLines.find((l) => l.unit)?.unit ?? '';
        // A right line's own fmt keeps small values (doses) from rounding to 0
        const rightFmt = rightLines.find((l) => l.fmt)?.fmt;
        const rightText = (v) => (rightFmt ? rightFmt(v) : `${Math.round(v)}${rightUnit ? ' ' + rightUnit : ''}`);
        const left = Math.max(ctx.measureText(axisText(top)).width, ctx.measureText(axisText(bottom)).width) + 8 * ratio;
        const right = rightLines.length ?
            Math.max(ctx.measureText(rightText(rTop)).width, ctx.measureText(rightText(rBottom)).width) + 8 * ratio : 4 * ratio;
        const bottomPad = labels.length ? font + 6 * ratio : 2 * ratio;
        const plotW = w - left - right;
        const plotH = h - bottomPad - font / 2;
        const scaleY = (hi, lo) => (v) => font / 2 + plotH - ((v - lo) / (hi - lo)) * plotH;
        const y = scaleY(top, bottom);
        const yRight = scaleY(rTop, rBottom);
        const yOf = (l) => (isRight(l) ? yRight : y);

        // Axis labels and lines at the top and bottom of the range; a right
        // axis shares the lines
        ctx.fillStyle = text;
        ctx.strokeStyle = grid;
        ctx.lineWidth = ratio;
        ctx.textBaseline = 'middle';
        for (const v of type === 'mirror' ? [top, 0, bottom] : [top, bottom]) {
            ctx.textAlign = 'right';
            if (v !== 0 && finite.length)
                ctx.fillText(axisText(v), left - 4 * ratio, y(v));
            ctx.beginPath();
            ctx.moveTo(left, Math.round(y(v)) + 0.5);
            ctx.lineTo(rightLines.length ? w - right : w, Math.round(y(v)) + 0.5);
            ctx.stroke();
        }
        if (rightLines.length) {
            ctx.textAlign = 'left';
            for (const v of [rTop, rBottom])
                ctx.fillText(rightText(v), w - right + 4 * ratio, yRight(v));
        }

        const step = plotW / count;
        const px = (i) => left + i * step + step / 2;
        layout = { left, step, count, ratio };

        for (const b of bands) {
            const from = Math.max(0, b.from);
            const to = Math.min(count, b.to);
            if (to <= from)
                continue;
            ctx.fillStyle = resolve(b.color) || text;
            ctx.globalAlpha = 0.16;
            ctx.fillRect(left + from * step, font / 2, (to - from) * step, plotH);
            ctx.globalAlpha = 1;
        }
        ctx.fillStyle = color;
        ctx.strokeStyle = color;

        if (mirror) {
            // Bars up from the axis for the first series, down for the second
            const sliver = 1.5 * ratio;
            const zero = y(0);
            lines.slice(0, 2).forEach((l, half) => {
                ctx.fillStyle = resolve(l.color) || color;
                l.values.forEach((v, i) => {
                    if (!Number.isFinite(v))
                        return;
                    const edge = half === 0 ? Math.min(y(v), minBar ? zero - sliver : zero) :
                        Math.max(y(-v), minBar ? zero + sliver : zero);
                    ctx.fillRect(left + i * step + step * 0.1, Math.min(zero, edge), Math.max(ratio, step * 0.8), Math.abs(edge - zero));
                });
            });
        } else if (type === 'bar') {
            const sliver = 1.5 * ratio;
            values.forEach((v, i) => {
                if (!Number.isFinite(v))
                    return;
                let barTop = y(v);
                if (minBar)
                    barTop = Math.min(barTop, y(bottom) - sliver);
                ctx.fillRect(left + i * step + step * 0.1, barTop, Math.max(ratio, step * 0.8), y(bottom) - barTop);
            });
        } else {
            // The line's pieces: one between readings with joinGaps, else one per
            // run of neighbouring readings
            // A stepped line holds each value across its whole slot
            const segments = (vals, y, steps) => {
                const out = [];
                let cur = null;
                vals.forEach((v, i) => {
                    if (!Number.isFinite(v)) {
                        if (!joinGaps)
                            cur = null;
                        return;
                    }
                    if (!cur)
                        out.push(cur = []);
                    if (steps)
                        cur.push([px(i) - step / 2, y(v)], [px(i) + step / 2, y(v)]);
                    else
                        cur.push([px(i), y(v)]);
                });
                return out;
            };

            const drawLine = (vals, y, shade = fill, steps = false) => {
                const segs = segments(vals, y, steps);
                if (shade) {
                    const floor = y(bottom);
                    ctx.globalAlpha = 0.2;
                    for (const seg of segs.filter((g) => g.length > 1)) {
                        ctx.beginPath();
                        ctx.moveTo(seg[0][0], floor);
                        for (const [x, yy] of seg)
                            ctx.lineTo(x, yy);
                        ctx.lineTo(seg[seg.length - 1][0], floor);
                        ctx.closePath();
                        ctx.fill();
                    }
                    ctx.globalAlpha = 1;
                }
                ctx.lineWidth = 1.5 * ratio;
                for (const seg of segs) {
                    if (seg.length === 1) {
                        // A reading with no neighbour to join to would otherwise not show at all
                        ctx.beginPath();
                        ctx.arc(seg[0][0], seg[0][1], 2 * ratio, 0, Math.PI * 2);
                        ctx.fill();
                        continue;
                    }
                    ctx.beginPath();
                    seg.forEach(([x, yy], i) => (i ? ctx.lineTo(x, yy) : ctx.moveTo(x, yy)));
                    ctx.stroke();
                }
            };

            if (lines) {
                for (const l of lines) {
                    const c = resolve(l.color) || color;
                    ctx.strokeStyle = c;
                    ctx.fillStyle = c;
                    drawLine(l.values, yOf(l), l.fill ?? fill, l.step);
                }
            } else {
                drawLine(values, y);
            }
        }

        const plotTop = font / 2;
        const plotBottom = font / 2 + plotH;
        for (const m of marks) {
            if (!(m.pos >= 0 && m.pos <= count))
                continue;
            const x = Math.round(left + m.pos * step) + 0.5;
            const c = resolve(m.color) || text;
            ctx.strokeStyle = c;
            ctx.fillStyle = c;
            ctx.globalAlpha = 0.6;
            ctx.lineWidth = ratio;
            ctx.setLineDash([3 * ratio, 3 * ratio]);
            ctx.beginPath();
            ctx.moveTo(x, plotTop);
            ctx.lineTo(x, plotBottom);
            ctx.stroke();
            ctx.setLineDash([]);
            ctx.globalAlpha = 1;
            ctx.beginPath();
            ctx.moveTo(x - 4 * ratio, plotTop);
            ctx.lineTo(x + 4 * ratio, plotTop);
            ctx.lineTo(x, plotTop + 6 * ratio);
            ctx.closePath();
            ctx.fill();
        }

        if (hover !== null && hover < count) {
            const x = Math.round(px(hover)) + 0.5;
            ctx.strokeStyle = text;
            ctx.lineWidth = ratio;
            ctx.beginPath();
            ctx.moveTo(x, plotTop);
            ctx.lineTo(x, plotBottom);
            ctx.stroke();
            if (type === 'line') {
                for (const l of lines ?? [{ color: 'var(--accent)', values }]) {
                    const v = l.values[hover];
                    if (!Number.isFinite(v))
                        continue;
                    ctx.fillStyle = resolve(l.color) || color;
                    ctx.beginPath();
                    ctx.arc(x, yOf(l)(v), 3 * ratio, 0, Math.PI * 2);
                    ctx.fill();
                }
            }
        }

        if (hover !== null && hover < count)
            showTip(hover, hoverX);

        // Labels under the graph: either [left, right] or one per value
        ctx.fillStyle = text;
        ctx.textBaseline = 'bottom';
        if (labels.length === 2 && count !== 2) {
            ctx.textAlign = 'left';
            ctx.fillText(labels[0], left, h);
            ctx.textAlign = 'right';
            ctx.fillText(labels[1], w, h);
        } else if (labels.length === count) {
            ctx.textAlign = 'center';
            // Skip labels that would overlap
            let lastRight = -Infinity;
            labels.forEach((label, i) => {
                const cx = left + i * step + step / 2;
                const half = ctx.measureText(label).width / 2;
                if (cx - half > lastRight + 4 * ratio) {
                    ctx.fillText(label, cx, h);
                    lastRight = cx + half;
                }
            });
        }
    }

    function showTip(i, x) {
        const rows = (lines ?? [{ label: unit || 'Value', color: 'var(--accent)', values }]).map((l) =>
            el('div', { class: 'graph-tip-row' }, el('span', { class: 'graph-swatch', style: { background: l.color } }),
                el('span', {}, l.label), el('b', {}, (l.fmt ?? show)(l.values[i]))));
        const here = [...bands.filter((b) => i >= b.from && i < b.to), ...marks.filter((m) => m.pos >= i && m.pos < i + 1)].map((m) =>
            el('div', { class: 'graph-tip-mark' }, el('span', { class: 'graph-swatch', style: { background: m.color } }), m.label));
        tip.replaceChildren(el('div', { class: 'graph-tip-head' }, pointLabel(i)), ...rows, ...here);
        tip.hidden = false;
        const room = node.clientWidth;
        const tw = tip.offsetWidth;
        tip.style.left = `${x + 12 + tw <= room ? x + 12 : Math.max(0, x - 12 - tw)}px`;
        tip.style.top = `${canvas.offsetTop}px`;
    }

    function point(e) {
        if (!pointLabel || !layout)
            return;
        const x = e.clientX - canvas.getBoundingClientRect().left;
        const i = Math.floor((x * layout.ratio - layout.left) / layout.step);
        if (i < 0 || i >= layout.count) {
            leave();
            return;
        }
        hoverX = x;
        if (i !== hover) {
            hover = i;
            draw();
        } else {
            showTip(i, x);
        }
    }

    function leave() {
        tip.hidden = true;
        if (hover !== null) {
            hover = null;
            draw();
        }
    }

    canvas.addEventListener('pointermove', point);
    canvas.addEventListener('pointerdown', point);
    canvas.addEventListener('pointerleave', leave);

    const stop = onChange(() => draw());
    const resize = new ResizeObserver(() => draw());
    resize.observe(canvas);

    return {
        node,
        draw,
        annotate({ marks: m = [], bands: b = [] } = {}) {
            marks = m;
            bands = b;
        },
        destroy() {
            stop();
            resize.disconnect();
        },
    };
}
