// The page's charts. The coverage timeline is SVG; the small ones are plain elements, sized
// and filled by the stylesheet.

import { DAY, HOUR, duration, h, s, shortId, tip, utc } from "./format.js";

const LABEL_WIDTH = 260;
const ROW_HEIGHT = 20;
const BAR_HEIGHT = 12;
const AXIS_HEIGHT = 64;
/** Room to the right of the plot for the "now" label. */
const RIGHT_MARGIN = 34;
/** How far below a row's top its text sits. */
const BASELINE = 15;
/** How wide a character of the timeline's text is: the font's advance at the size it is set in. */
const CHAR = 6.4;
/** The notch cut in the foot of a bar where one file's block ends and the next begins. */
const NOTCH = { width: 2, height: 5 };

/**
 * The two ways a log's row is laid out. Given the room, its name sits to the left of its bar.
 * On a screen too narrow for that the name gets a line to itself above the bar, and both get
 * the full width. `label` is the room kept for names at the left, `row` the height of a row,
 * `bar` how far below a row's top its bar sits, and `plot` the narrowest the bars are drawn.
 */
const BESIDE = { label: LABEL_WIDTH, row: ROW_HEIGHT, bar: 4, plot: 400 };
const STACKED = { label: 0, row: 38, bar: 21, plot: 240 };
/** The width under which names no longer fit beside the narrowest bars. */
const STACK_BELOW = BESIDE.label + BESIDE.plot + RIGHT_MARGIN;

/** Spacings to choose axis ticks from, smallest first. */
const TICK_STEPS = [6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY, 14 * DAY, 30 * DAY];

/**
 * The coverage timeline: one row per CT log, one block per stretch of time a file added.
 * Pointing at a block lights up everything its file added, in every log.
 *
 * @param {object} options
 * @param {object} options.overview
 * @param {{title: string | null, logs: object[]}[]} options.groups rows, in display order
 * @param {number} options.start left edge of the time axis, in ms
 * @param {number} options.end right edge of the time axis, in ms
 * @param {number} options.width how wide to draw, in px
 * @param {{file: number, logId: string} | null} options.selected the file whose blocks to
 *   highlight, and the log in whose row it was picked
 * @param {string | null} options.marked the ID of a log whose row to set apart
 * @param {(log: object, segment: [number, number, number]) => void} options.onSelect
 */
export function coverageChart({ overview, groups, start, end, width, selected, marked, onSelect }) {
  const layout = width < STACK_BELOW ? STACKED : BESIDE;
  const plotWidth = Math.max(width - layout.label - RIGHT_MARGIN, layout.plot);
  const fullWidth = layout.label + plotWidth + RIGHT_MARGIN;
  const now = overview.now_ms;
  const x = (t) => layout.label + ((Math.min(Math.max(t, start), end) - start) / (end - start)) * plotWidth;

  const titles = groups.filter((group) => group.title !== null).length;
  const logs = groups.reduce((n, group) => n + group.logs.length, 0);
  const height = AXIS_HEIGHT + titles * ROW_HEIGHT + logs * layout.row + 6;
  const svg = s("svg", {
    class: `coverage${selected ? " has-selection" : ""}`,
    width: fullWidth,
    height,
    role: "img",
    "aria-label": "Coverage of each CT log over time, by file",
  });
  // The first file's block is shaded with a dither, as a terminal would shade it.
  svg.append(
    s(
      "defs",
      {},
      s(
        "pattern",
        { id: "coverage-dither", width: 4, height: 4, patternUnits: "userSpaceOnUse" },
        s("rect", { width: 2, height: 2 }),
        s("rect", { x: 2, y: 2, width: 2, height: 2 }),
      ),
    ),
    axis(start, end, x, height, plotWidth),
  );

  /** Every block by the file that added it, to light them up together. */
  const blocks = new Map();
  const context = {
    overview,
    start,
    end,
    x,
    selected,
    marked,
    onSelect,
    blocks,
    layout,
    right: layout.label + plotWidth,
  };
  let y = AXIS_HEIGHT;
  for (const group of groups) {
    if (group.title !== null) {
      svg.append(s("text", { class: "group", x: 0, y: y + BASELINE }, group.title));
      y += ROW_HEIGHT;
    }
    for (const log of group.logs) {
      svg.append(logRow(log, y, context));
      y += layout.row;
    }
  }

  const light = (event, on) => {
    for (const block of blocks.get(event.target.dataset?.file) ?? []) block.classList.toggle("lit", on);
  };
  svg.addEventListener("pointerover", (event) => light(event, true));
  svg.addEventListener("pointerout", (event) => light(event, false));

  // Drawn last so the lines sit on top of the blocks. The two are usually close together, so
  // their labels sit on opposite sides.
  svg.append(
    marker(x(overview.manifest.generated_at_ms), height, fullWidth, "manifest written", "end"),
    marker(x(now), height, fullWidth, "now", "start"),
  );
  // How far the selected file reaches: the newest SCT timestamp it covers in any log. Its
  // blocks end at this line, or short of it by their log's merge delay.
  const reach = selected && overview.files[selected.file].head?.watermark_ms;
  if (reach && reach > start) {
    const label = `${fileNumber(overview, selected.file)} reaches here`;
    svg.append(marker(x(reach), height, fullWidth, label, "end", 33));
  }
  return svg;
}

/** `file 56 of 82`: a file's place in the manifest. */
function fileNumber(overview, index) {
  return `file ${index + 1} of ${overview.files.length}`;
}

function axis(start, end, x, height, plotWidth) {
  // As many ticks as there is room to label, and no more than fifteen. A tick within a day
  // is labelled with its hour too, which takes more room.
  const fits = (step) => (end - start) / step <= Math.min(15, plotWidth / (step < DAY ? 64 : 40));
  const step = TICK_STEPS.find(fits) ?? TICK_STEPS.at(-1);
  const group = s("g", { class: "axis" });
  for (let t = Math.ceil(start / step) * step; t <= end; t += step) {
    const iso = new Date(t).toISOString();
    const label = step < DAY ? `${iso.slice(5, 10)} ${iso.slice(11, 13)}h` : iso.slice(5, 10);
    group.append(
      s("line", { x1: x(t), x2: x(t), y1: AXIS_HEIGHT - 6, y2: height }),
      s("text", { x: x(t), y: AXIS_HEIGHT - 10, "text-anchor": "middle" }, label),
    );
  }
  return group;
}

/**
 * A line down the timeline at `at`, labelled to the side of it that `anchor` names: "end" for
 * the left and "start" for the right. A label with no room on that side goes on the other.
 */
function marker(at, height, fullWidth, label, anchor, labelY = 13) {
  const room = label.length * CHAR + 6;
  const side = anchor === "end" ? (at < room ? "start" : "end") : at + room > fullWidth ? "end" : "start";
  return s(
    "g",
    { class: "marker" },
    s("line", { x1: at, x2: at, y1: 2, y2: height }),
    s("text", { class: "halo", x: side === "end" ? at - 4 : at + 4, y: labelY, "text-anchor": side }, label),
  );
}

function logRow(log, y, { overview, start, end, x, selected, marked, onSelect, blocks, layout, right }) {
  const name = log.name ?? shortId(log.id);
  const suffix = log.status === "current" ? "" : ` (${log.status})`;
  const shown = clip(name, 38 - suffix.length) + suffix;
  const isMarked = log.id === marked;
  const bar = y + layout.bar;
  const label = s(
    "a",
    { href: `#log/${log.id}` },
    // A marked row's name is set in reverse, and stands clear of the edge of its ground.
    s("text", { x: isMarked ? 4 : 0, y: y + BASELINE }, shown),
  );
  tip(label, `${name}\n${log.operator ?? "unknown operator"}\ncovered to ${utc(log.high_ms)}`);
  const row = s(
    "g",
    { id: `coverage-row-${log.id}`, class: `row${isMarked ? " marked" : ""}` },
    // Gives the whole row something to be pointed at, so that it can be followed across.
    s("rect", { class: "band", x: 0, y, width: right, height: layout.row }),
    isMarked &&
      s("rect", {
        class: "ground",
        x: 0,
        y: y + 1,
        // As wide as the room kept for names, or as the name itself where none is kept.
        width: layout.label ? layout.label - 8 : shown.length * CHAR + 8,
        height: ROW_HEIGHT - 2,
      }),
    label,
  );

  // Drawn after the blocks, so that no block covers them.
  const notches = [];
  const labels = [];
  log.segments.forEach((segment, position) => {
    const [file, from, to] = segment;
    if (to <= start) return;
    // On whole pixels, so that a bar's blocks meet without a seam and its notches are crisp.
    const left = Math.round(x(from));
    const right = Math.round(x(to));
    const filename = `${fileNumber(overview, file)}: ${overview.files[file].filename}`;
    const described =
      position === 0
        ? `${filename}\ncovers ${from === 0 ? "everything" : `from ${utc(from)}`} up to ${utc(to)}`
        : `${filename}\nadds ${utc(from)} to ${utc(to)} (${duration(to - from)})`;
    const picked = file === selected?.file;
    const block = s("rect", {
      class: `block ${position === 0 ? "first" : "later"}${picked ? " picked" : ""}`,
      "data-file": file,
      x: left,
      y: bar,
      width: Math.max(right - left, 1),
      height: BAR_HEIGHT,
      onclick: () => onSelect(log, segment),
    });
    // The bar runs on into the next file's block, so the join is marked. A block too narrow
    // to hold a notch goes without.
    if (position < log.segments.length - 1 && right - left > NOTCH.width + 1) {
      notches.push(
        s("rect", {
          class: "notch",
          x: right - NOTCH.width / 2,
          y: bar + BAR_HEIGHT - NOTCH.height,
          ...NOTCH,
        }),
      );
    }
    blocks.set(String(file), [...(blocks.get(String(file)) ?? []), block]);
    // Touching a block picks it, and what was picked is described beneath the timeline.
    row.append(tip(block, described, { touch: false }));
    // Name the file beside the block it was picked by, on whichever side has the room.
    if (picked && log.id === selected.logId) {
      const roomy = left - layout.label > 120;
      labels.push(
        s(
          "text",
          {
            class: "halo picked-label",
            x: roomy ? left - 5 : right + 5,
            y: bar + BASELINE - 4,
            "text-anchor": roomy ? "end" : "start",
          },
          fileNumber(overview, file),
        ),
      );
    }
  });

  // The stretch no file covers yet: from this log's upper bound to the present.
  const covered = x(log.high_ms);
  if (x(end) - covered >= 1) {
    const middle = bar + BAR_HEIGHT / 2;
    row.append(
      s("line", { class: "uncovered", x1: covered + 2, x2: x(end), y1: middle, y2: middle }),
      tip(
        s("rect", { class: "hit", x: covered, y: bar - 4, width: x(end) - covered, height: BAR_HEIGHT + 8 }),
        `not covered\nSCTs after ${utc(log.high_ms)}\nthe last ${duration(end - log.high_ms)}`,
      ),
    );
  }
  if (log.high_ms <= start) {
    // Nothing of this log's coverage falls inside the window. Say where it stopped, with a
    // halo so the words stay legible over the dots.
    row.append(
      s(
        "text",
        { class: "halo", x: layout.label + 10, y: bar + BASELINE - 4 },
        `coverage ends ${utc(log.high_ms)}, ${duration(end - log.high_ms)} ago`,
      ),
    );
  }
  row.append(...notches, ...labels);
  return row;
}

function clip(text, length) {
  return text.length <= length ? text : `${text.slice(0, length - 1)}…`;
}

/** What the shapes in the timeline stand for. */
export function coverageLegend() {
  const swatch = (kind) => h("i", { class: `swatch ${kind}`, "aria-hidden": "true" });
  return h(
    "p",
    { class: "legend" },
    h("span", {}, swatch("first"), " covered by the first file to include the log, usually the full filter"),
    h("span", {}, swatch("later"), " added by later files, with a notch where each file's block ends"),
    h("span", {}, swatch("uncovered"), " not covered yet"),
  );
}

// ---------------------------------------------------------------------------------------
// Small charts

/** How a part of a split is filled, by its place in a fixed order: `fill-0` to `fill-4`. */
const FILLS = 5;
const fill = (part) => `fill-${Math.min(part.slot, FILLS - 1)}`;

/**
 * One whole split into parts: a bar, and beneath it each part's name and figure.
 *
 * @param {{label: string, value: number, shown?: string, slot: number, hint?: string, pressed?: boolean, onPick?: () => void}[]} parts
 *   `slot` picks the fill, and belongs to what the part stands for rather than to its place
 *   in this list. A part with `onPick` can be selected, and `pressed` says that it is.
 */
export function splitBar(parts) {
  const total = parts.reduce((sum, part) => sum + part.value, 0);
  const share = (part) => `${((100 * part.value) / total).toFixed(1)}%`;
  const key = (part) => [
    h("i", { class: `swatch ${fill(part)}`, "aria-hidden": "true" }),
    ` ${part.label} `,
    h("b", {}, part.shown ?? part.value),
  ];
  return h(
    "div",
    { class: "split" },
    h(
      "div",
      { class: "split-bar", "aria-hidden": "true" },
      parts.map((part) =>
        tip(
          h("i", {
            class: `${fill(part)}${part.pressed ? " pressed" : ""}${part.onPick ? " pick" : ""}`,
            style: `flex: ${part.value} 0 1px`,
            onclick: part.onPick,
          }),
          `${part.label}\n${part.shown ?? part.value} (${share(part)})${part.hint ? `\n${part.hint}` : ""}`,
        ),
      ),
    ),
    h(
      "ul",
      {},
      parts.map((part) =>
        h(
          "li",
          {},
          part.onPick
            ? h(
                "button",
                { type: "button", "aria-pressed": String(Boolean(part.pressed)), onclick: part.onPick },
                key(part),
              )
            : key(part),
        ),
      ),
    ),
  );
}

/**
 * Ranked horizontal bars, each made of one or more parts.
 *
 * @param {{label: string, parts: {value: number, slot: number}[], hint?: string, pressed?: boolean, onPick?: () => void}[]} rows
 */
export function rankBars(rows) {
  const sum = (row) => row.parts.reduce((total, part) => total + part.value, 0);
  const max = Math.max(...rows.map(sum));
  return h(
    "ol",
    { class: "rank" },
    rows.map((row) => {
      const name = row.onPick
        ? h(
            "button",
            { type: "button", "aria-pressed": String(Boolean(row.pressed)), onclick: row.onPick },
            row.label,
          )
        : h("span", {}, row.label);
      const bar = h(
        "span",
        { class: "rank-bar", style: `width: ${(100 * sum(row)) / max}%` },
        row.parts
          .filter((part) => part.value > 0)
          .map((part) => h("i", { class: fill(part), style: `flex: ${part.value}` })),
      );
      const item = h("li", {}, name, h("span", {}, bar), h("span", { class: "n" }, sum(row)));
      return row.hint ? tip(item, `${row.label}\n${row.hint}`) : item;
    }),
  );
}

/** The smallest round figure at or above `value`, to top an axis with. */
function ceiling(value) {
  const magnitude = 10 ** Math.floor(Math.log10(value));
  return [1, 1.5, 2, 2.5, 3, 4, 5, 7.5, 10].find((step) => step * magnitude >= value) * magnitude;
}

/**
 * A column per item, on one scale from zero.
 *
 * @param {object} options
 * @param {any[]} options.items in display order
 * @param {(item: any) => number} options.value
 * @param {(value: number) => string} options.format how to write a value, on the axis and over a peak
 * @param {(item: any) => string} options.hint what to say about a column when pointed at
 * @param {(item: any, index: number) => string | null} options.tick the label beneath a column, if it has one
 * @param {(item: any) => string} [options.peak] names a column over its top. Only the tallest few get one.
 * @param {(item: any) => boolean} [options.marked] columns to set apart
 * @param {(item: any) => void} [options.onPick]
 */
export function columnChart({ items, value, format, hint, tick, peak, marked, onPick }) {
  const top = ceiling(Math.max(...items.map(value), 1));
  const peaks = new Set(peak ? [...items].sort((a, b) => value(b) - value(a)).slice(0, 3) : []);
  return h(
    "div",
    { class: "columns" },
    h(
      "div",
      { class: "columns-scale" },
      h("span", {}, format(top)),
      h("span", {}, format(top / 2)),
      h("span", {}, "0"),
    ),
    h(
      "div",
      { class: "columns-plot" },
      items.map((item) =>
        tip(
          h(
            "div",
            {
              class: `column${marked?.(item) ? " marked" : ""}${onPick ? " pick" : ""}`,
              style: `--share: ${(value(item) / top).toFixed(4)}`,
              onclick: onPick && (() => onPick(item)),
            },
            h("i"),
            peaks.has(item) && h("b", {}, `${peak(item)} · ${format(value(item))}`),
          ),
          hint(item),
        ),
      ),
    ),
    h(
      "div",
      { class: "columns-ticks" },
      items.map((item, index) => {
        const label = tick(item, index);
        return label === null
          ? null
          : h("span", { style: `left: ${((index + 0.5) / items.length) * 100}%` }, label);
      }),
    ),
  );
}
