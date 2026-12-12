// Small helpers for building DOM and formatting values. Nothing here knows about mirrors.

const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Creates an element. `props` are set as properties when the element has one of that name
 * (`onclick`, `value`, `hidden`, ...) and as attributes otherwise. Children may be nodes,
 * strings, numbers, arrays of those, or null/false to skip.
 */
export function h(tag, props = {}, ...children) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props ?? {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name in element) element[name] = value;
    else element.setAttribute(name, value);
  }
  element.append(...present(children));
  return element;
}

/** Children as a flat list, without the nulls and falses that stand for "nothing here". */
function present(children) {
  return children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false);
}

/** Creates an SVG element. Attributes only; `on*` entries become event listeners. */
export function s(tag, attrs = {}, ...children) {
  const element = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attrs ?? {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name.startsWith("on")) element.addEventListener(name.slice(2), value);
    else element.setAttribute(name, value);
  }
  element.append(...present(children));
  return element;
}

/**
 * Small pictures in a box of twenty units. Most are drawn with a round pen, the way the tick
 * in upki's logo is: each is the path the pen follows. A `solid` one is a shape to fill.
 */
const ICONS = {
  tick: { d: "M4.5 10.5l3.6 3.6 7.4-8" },
  bang: { d: "M10 4.4v7.2M10 15.5v.1" },
  cross: { d: "M5.6 5.6l8.8 8.8M14.4 5.6l-8.8 8.8" },
  query: { d: "M6.9 7.5a3.1 3.1 0 1 1 4.8 2.6c-1.1.7-1.7 1.3-1.7 2.3M10 15.5v.1" },
  up: { d: "M10 4.5l6.5 10h-13z", solid: true },
  down: { d: "M10 15.5l6.5-10h-13z", solid: true },
};

/**
 * One of those pictures, in the colour of the text it sits in and `size` pixels square. A
 * screen reader passes over it.
 */
export function icon(name, size = 10) {
  const { d, solid } = ICONS[name];
  return s(
    "svg",
    {
      class: solid ? "icon solid" : "icon",
      viewBox: "0 0 20 20",
      width: size,
      height: size,
      "aria-hidden": "true",
    },
    s("path", { d }),
  );
}

/** A round seal with one of those pictures on it, as upki's pages mark what is done. */
export function seal(name) {
  return h("span", { class: "seal" }, icon(name, 24));
}

const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;

/** The latest time a browser can represent as a date, in ms. */
export const LAST_DATE = 8.64e15;

/** `2026-11-27 00:08 UTC` */
export function utc(ms) {
  if (ms === null || ms === undefined) return "unknown";
  // Coverage bounds are arbitrary integers and need not be dates a browser can represent.
  if (ms > LAST_DATE) return "end of time";
  return `${new Date(ms).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** `2026-11-27`, or nothing for a time that is unknown or no date. */
export function utcDate(ms) {
  if (ms === null || ms === undefined || ms > LAST_DATE) return "";
  return new Date(ms).toISOString().slice(0, 10);
}

/** A `<time>` showing UTC, which says the viewer's local time when pointed at. */
export function time(ms) {
  if (ms === null || ms === undefined || ms > LAST_DATE) return utc(ms);
  const date = new Date(ms);
  return tip(h("time", { dateTime: date.toISOString() }, utc(ms)), () => `Local time\n${date}`, {
    linger: true,
  });
}

/** `45 s`, `36 min`, `12.8 h`, `41 d`, `2.1 y` for a span of milliseconds. */
export function duration(ms) {
  const abs = Math.abs(ms);
  if (abs < MINUTE) return `${Math.round(abs / 1000)} s`;
  if (abs < HOUR) return `${Math.round(abs / MINUTE)} min`;
  if (abs < 2 * DAY) return `${(abs / HOUR).toFixed(1)} h`;
  if (abs < 730 * DAY) return `${(abs / DAY).toFixed(abs < 10 * DAY ? 1 : 0)} d`;
  return `${(abs / (365.25 * DAY)).toFixed(1)} y`;
}

/** `12.8 h ago`, or `in 3 min` for a time in the future. */
export function ago(ms) {
  return ms >= 0 ? `${duration(ms)} ago` : `in ${duration(ms)}`;
}

/**
 * The mirror's state, in a few words. When it last synced is said as the manifest has it,
 * and never as "up to date": whether its source has published since is not something a
 * mirror can show.
 */
const HEADLINE = {
  synced: (age) => `Synced ${age}`,
  lapsed: (age) => `Last synced ${age}`,
  partial: () => "Partly unreadable",
  unreadable: () => "Unreadable",
  failed: () => "Unavailable",
};

/** The status section's first line: the mirror's state, under a seal. */
export function statusPlate(status, ageMs) {
  return h(
    "p",
    { class: `headline ${status}` },
    seal(status === "synced" ? "tick" : "bang"),
    h("strong", {}, HEADLINE[status](ageMs == null ? "" : ago(Math.max(0, ageMs)))),
  );
}

/** `203 kB`, `22.6 MB` */
export function bytes(count) {
  if (count < 1000) return `${count} B`;
  if (count < 1e6) return `${(count / 1e3).toFixed(count < 1e4 ? 1 : 0)} kB`;
  if (count < 1e9) return `${(count / 1e6).toFixed(1)} MB`;
  return `${(count / 1e9).toFixed(2)} GB`;
}

/** `408K`, `14M`: a count in as few characters as an axis has room for. */
export function compact(n) {
  return n.toLocaleString("en", { notation: "compact", maximumFractionDigits: 1 });
}

export function count(n, singular) {
  return `${n.toLocaleString("en")} ${singular}${n === 1 ? "" : "s"}`;
}

/** The first bytes of a hex identifier, enough to recognize it by. */
export function shortId(hex) {
  return `${hex.slice(0, 12)}…`;
}

/** Hex to standard base64, the form CT tooling prints log IDs in. */
export function hexToBase64(hex) {
  const bytes = hex.match(/../g).map((byte) => parseInt(byte, 16));
  return btoa(String.fromCharCode(...bytes));
}

/** Tallies `items` by `key(item)`, most common first. */
export function tally(items, key) {
  const counts = new Map();
  for (const item of items) {
    const k = key(item);
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return [...counts].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])));
}

const collator = new Intl.Collator("en", { sensitivity: "base", numeric: true });

/** Compares for sorting with nulls last, numbers numerically and text case-insensitively. */
export function compare(a, b) {
  if (a === b) return 0;
  if (a === null || a === undefined) return 1;
  if (b === null || b === undefined) return -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  return collator.compare(String(a), String(b));
}

/**
 * A table whose columns sort when their headers are clicked.
 *
 * @param {object} options
 * @param {{key: string, title: string, value?: (row: any) => any, cell: (row: any) => any, hint?: string, numeric?: boolean, wrap?: boolean}[]} options.columns
 *   `value` gives the sort key; a column without one does not sort. A `numeric` column is
 *   set flush right. Cells keep to one line, except in a column that says it may `wrap`.
 * @param {any[]} options.rows
 * @param {{key: string, descending: boolean}} options.sort mutated when a header is clicked
 * @param {() => void} options.onSort called after `sort` changes
 * @param {(row: any) => Node | null} [options.detail] an extra full-width row beneath a row
 * @param {(rows: any[]) => any[]} [options.visibleRows] selects a page after sorting
 * @param {(row: any) => object} [options.rowProps]
 */
export function table({ columns, rows, sort, onSort, detail, rowProps, visibleRows }) {
  const sorter = columns.find((column) => column.key === sort.key && column.value);
  const sorted = sorter
    ? [...rows].sort((a, b) => compare(sorter.value(a), sorter.value(b)) * (sort.descending ? -1 : 1))
    : rows;

  const align = (column) => (column.numeric ? "n" : null);
  const cellClass = (column) => (column.wrap ? "may-wrap" : align(column));
  // A hint shows when its heading is pointed at, and is read out with it.
  const hinted = (column, th) => {
    if (!column.hint) return th;
    th.setAttribute("aria-description", column.hint);
    return tip(th, `${column.title}\n${column.hint}`);
  };
  // A table squeezed for room wraps its headings, and one of several short words would end up
  // a word to a line. Each is kept wide enough to need two lines at most with the sort marker
  // on, plus the two characters of padding its cell ends in.
  const room = (column) => `min-width: ${twoLines(`${column.title}\u00a0^`) + 2}ch`;
  const header = columns.map((column) => {
    if (!column.value) {
      return hinted(
        column,
        h("th", { scope: "col", class: align(column), style: room(column) }, column.title),
      );
    }
    const active = column.key === sort.key;
    const direction = active ? (sort.descending ? "descending" : "ascending") : "none";
    const onclick = () => {
      sort.descending = active ? !sort.descending : false;
      sort.key = column.key;
      onSort();
    };
    // Joined to the title by a space that does not break, so that it never wraps alone.
    const marker = active && ["\u00a0", icon(sort.descending ? "down" : "up")];
    return hinted(
      column,
      h(
        "th",
        { scope: "col", "aria-sort": direction, class: align(column), style: room(column) },
        h("button", { type: "button", onclick }, column.title, marker),
      ),
    );
  });

  const body = (visibleRows ? visibleRows(sorted) : sorted).flatMap((row) => {
    const extra = detail?.(row);
    return [
      h(
        "tr",
        { ...rowProps?.(row), class: extra ? "open" : null },
        columns.map((column) => h("td", { class: cellClass(column) }, column.cell(row))),
      ),
      // What a row opens is held in a panel, which the stylesheet keeps the width of the page
      // rather than of the table: a table too wide for the page scrolls sideways, and what
      // was opened should not have to be scrolled to be read.
      extra &&
        h(
          "tr",
          { class: "detail" },
          h("td", { colSpan: columns.length }, h("div", { class: "panel" }, extra)),
        ),
    ];
  });

  return h("table", {}, h("thead", {}, h("tr", {}, header)), h("tbody", {}, body));
}

/** How many characters wide `text` must be allowed to run for its words to fit on two lines. */
function twoLines(text) {
  const words = text.split(" ");
  return Math.min(
    ...words.map((_, cut) =>
      Math.max(words.slice(0, cut).join(" ").length, words.slice(cut).join(" ").length),
    ),
  );
}

/** A box that scrolls sideways, for a table that may be wider than the page has room for. */
export function scroller(...children) {
  return h("div", { class: "scroll" }, children);
}

/** A definition list from `[term, description]` pairs. Pairs with a null description are skipped. */
export function dl(pairs) {
  return h(
    "dl",
    {},
    pairs
      .filter(([, description]) => description !== null && description !== undefined)
      .map(([term, description]) => [h("dt", {}, term), h("dd", {}, description)]),
  );
}

/** A row of headline figures from `[label, figure, note]` triples. Triples with a null figure are skipped. */
export function tiles(triples) {
  return h(
    "div",
    { class: "tiles" },
    triples
      .filter(([, figure]) => figure !== null && figure !== undefined)
      .map(([label, figure, note]) =>
        h(
          "div",
          { class: "tile" },
          h("span", { class: "tile-label" }, label),
          h("b", {}, figure),
          note && h("span", {}, note),
        ),
      ),
  );
}

/** How long a pointer stays before a lingering tip shows, in milliseconds. */
const LINGER = 500;

let tipBox = null;
/** Where the pointer last was, and whether tips are waiting for it to move from there. */
let pointerAt = null;
let hushed = false;
/** Whether the tip showing was asked for by touch, which has no way to stop pointing. */
let touched = false;

function hideTip() {
  touched = false;
  if (tipBox) tipBox.hidden = true;
}

/**
 * Hides the tip, and shows no other until the pointer moves. For when the page is about to
 * move under a pointer that is standing still: what lands beneath it was not pointed at.
 */
export function hushTips() {
  hushed = true;
  hideTip();
}

function setUpTips() {
  tipBox = document.body.appendChild(h("div", { class: "tip", role: "tooltip", hidden: true }));
  // Whatever the pointer was over may be redrawn from under it, and then never be left.
  document.addEventListener("pointerdown", hideTip);
  // Browsers report a move when only the page has moved, so a real one is told by where it is.
  // Heard on the way down, so that whatever was pointed at already knows.
  document.addEventListener(
    "pointermove",
    (event) => {
      if (pointerAt && (event.clientX !== pointerAt.x || event.clientY !== pointerAt.y)) hushed = false;
      pointerAt = { x: event.clientX, y: event.clientY };
    },
    true,
  );
  // A tip shown by touch stays until the next touch, or until the page moves from under it.
  document.addEventListener(
    "scroll",
    () => {
      if (touched) hideTip();
    },
    { capture: true, passive: true },
  );
}

/**
 * Shows `text` in a box beside the pointer while it is over `element`. The first line is set
 * apart as a title. `text` may be a function, called when the box is about to show.
 *
 * A finger cannot point without touching, so a touch shows the box once it ends as a tap,
 * alongside whatever else the tap does. Pass `touch: false` where what the tap does already
 * says as much.
 *
 * Pass `linger: true` for a hint that is an aside to what it sits on, like the local time
 * behind a date: the box then waits for the pointer to stay, as a browser's own tooltip
 * does, and a pointer crossing a table of dates raises nothing.
 */
export function tip(element, text, { touch = true, linger = false } = {}) {
  if (!tipBox) setUpTips();
  /** Whether the pointer came over the element while tips were hushed, and is owed one. */
  let owed = false;
  /** Where the pointer last was while the box waited to show, and the wait itself. */
  let last = null;
  let waiting = null;
  const cancel = () => {
    clearTimeout(waiting);
    waiting = null;
  };
  const move = (event) => {
    const { offsetWidth: width, offsetHeight: height } = tipBox;
    const x = Math.max(8, Math.min(event.clientX + 14, innerWidth - width - 8));
    const below = event.clientY + 20;
    const y = below + height > innerHeight ? event.clientY - height - 12 : below;
    tipBox.style.transform = `translate(${x}px, ${y}px)`;
  };
  const show = (event) => {
    const [title, ...rest] = (typeof text === "function" ? text() : text).split("\n");
    tipBox.replaceChildren(h("b", {}, title), rest.join("\n"));
    tipBox.hidden = false;
    move(event);
  };
  /** Shows the box for a pointer that has come over the element: now, or once it has stayed. */
  const point = (event) => {
    if (!linger) return show(event);
    last = event;
    cancel();
    waiting = setTimeout(() => {
      waiting = null;
      // Not if the page has moved under the pointer meanwhile, or redrawn what it was over.
      if (!hushed && element.isConnected) show(last);
    }, LINGER);
  };
  const byTouch = (event) => event.pointerType === "touch";
  element.addEventListener("pointerenter", (event) => {
    if (byTouch(event)) return;
    owed = hushed;
    if (!hushed) point(event);
  });
  element.addEventListener("pointermove", (event) => {
    if (byTouch(event)) return;
    if (owed) {
      // Still hushed if this move was the page's and not the pointer's.
      if (hushed) return;
      owed = false;
      point(event);
    } else if (waiting) last = event;
    else if (!tipBox.hidden) move(event);
  });
  element.addEventListener("pointerleave", (event) => {
    owed = false;
    cancel();
    if (!byTouch(event)) hideTip();
  });
  // A touch that turns into a scroll is cancelled rather than lifted, and shows nothing.
  if (touch) {
    element.addEventListener("pointerup", (event) => {
      if (!byTouch(event)) return;
      show(event);
      touched = true;
    });
  }
  return element;
}

/** Replaces the children of the element with the given ID. */
export function fill(id, ...children) {
  const element = document.getElementById(id);
  element.replaceChildren(...present(children));
  return element;
}
