// The landing page for a upki revocation mirror.
//
// What the page knows comes from the mirror that index.html points it at and from whatever
// optional extra data the site keeps beside these scripts, with Google's CT log list fetched
// from Google only where the site keeps no copy. The core (src/, loaded by core.js) parses and
// computes; mirror.js fetches; this file renders the core's answers and wires up the page's
// interactions.

import { columnChart, coverageChart, coverageLegend, rankBars, splitBar } from "./charts.js";
import { loadCore } from "./core.js";
import {
  DAY,
  HOUR,
  LAST_DATE,
  ago,
  bytes,
  compact,
  compare,
  count,
  dl,
  duration,
  fill,
  h,
  hexToBase64,
  hushTips,
  scroller,
  seal,
  shortId,
  statusPlate,
  table,
  tally,
  tiles,
  time,
  tip,
  utc,
  utcDate,
} from "./format.js";
import { IntermediatePage } from "./intermediates.js";
import { IntermediateMirror, Mirror } from "./mirror.js";

const state = {
  /** @type {Mirror} */
  mirror: null,
  /** The core's latest overview of the mirror. */
  overview: null,
  /** Whether the pass over every file's head has finished, successfully or not. */
  headsRead: false,
  /**
   * `marked` is the ID of the log a `#coverage/<log id>` link asked to be shown, if any. A
   * phone starts with fewer days in the timeline, so that a block is wide enough to touch.
   */
  coverage: {
    window: matchMedia("(max-width: 640px)").matches ? "7" : "14",
    order: "operator",
    show: "all",
    selection: null,
    marked: null,
  },
  logs: {
    sort: { key: "operator", descending: false },
    text: "",
    status: "all",
    kind: "all",
    state: "all",
    open: new Set(),
  },
  files: {
    sort: { key: "index", descending: true },
    /** The filenames of the files whose details are showing. */
    open: new Set(),
    /**
     * What each file's per-issuer index says, for the files read that far, by filename:
     * `{loaded, issuers, encoded_serials, inverted_issuers, inverted_serials}`, or `{error}`.
     */
    indexes: new Map(),
    /**
     * How the issuers of a file differ from the previous file's, by filename:
     * `{previous, added, removed}`, or `{loading}`, or `{error}`.
     */
    changes: new Map(),
    /** Each file someone downloaded to inspect, by filename: the inspection, `{loading, received}`, or `{error}`. */
    inspections: new Map(),
    /** How each inspected file's issuer and rank tables are sorted and filtered, by filename. */
    issuerViews: new Map(),
    /** The progress of reading every file's per-issuer index, once asked for: `{running, done}`. */
    counting: null,
  },
  intermediates: null,
  check: { parsed: null, run: null, submission: 0 },
  /** The `<details>` a reader has unfolded, by a key for each: see `disclosure`. */
  unfolded: new Set(),
};

async function main() {
  // Where the mirror is comes from index.html, as whoever installed the page wrote it there.
  // Nothing a visitor supplies can point the page elsewhere: what it says about "this mirror"
  // must be the site's own claim, not something a crafted link can change.
  const setting = document.querySelector('meta[name="upki-mirror"]')?.content || "./";
  const base = new URL(setting.endsWith("/") ? setting : `${setting}/`, document.baseURI);
  fill("mirror-url", String(base));
  const onIntermediates = () => location.hash.split("/")[0] === "#intermediates";
  let page;
  let revocationLoad;
  let available = false;
  let active = null;

  function selectDataset() {
    const dataset = onIntermediates() ? "intermediates" : "revocation";
    if (active === dataset) return;
    active = dataset;
    const title = onIntermediates() ? "Intermediates mirror" : "Revocation mirror";
    document.title = "upki " + title;
    fill("dataset-title", title);
    for (const element of document.querySelectorAll("[data-dataset]")) {
      element.hidden = element.dataset.dataset !== dataset;
    }
    document.getElementById("dataset-nav").hidden = !available && !onIntermediates();
    for (const link of document.querySelectorAll("#dataset-nav a")) {
      if (link.hash === "#" + dataset) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    if (!onIntermediates() && state.overview) renderCoverage();
  }

  async function route() {
    const hash = location.hash;
    selectDataset();
    if (hash === "#intermediates" || hash === "#revocation") window.scrollTo(0, 0);
    if (onIntermediates()) {
      if (!page) return;
      await page.show(hash);
    } else if (state.mirror) {
      await (revocationLoad ??= loadRevocation());
      if (location.hash !== hash || !state.overview) return;
      followHash();
    }
    if (hash && location.hash === hash) document.getElementById(hash.slice(1))?.scrollIntoView();
  }
  selectDataset();
  try {
    const core = await loadCore(new URL("upki_web.wasm", import.meta.url));
    fill("version", ` ${core("version")}`);
    state.mirror = new Mirror(core, base, new URL("extra/", import.meta.url));
    const setting = document.querySelector('meta[name="upki-intermediates"]')?.content;
    if (setting) {
      const url = new URL(setting.endsWith("/") ? setting : setting + "/", document.baseURI);
      fill("intermediate-url", url.href);
      state.intermediates = new IntermediateMirror(core, url, state.mirror.extra);
      page = new IntermediatePage(state.intermediates, newestEnrollment);
      renderUse("intermediates", url, "intermediate-use");
      // Probe only the manifest. The larger catalog is needed when browsing or checking a leaf.
      state.intermediates
        .loadManifest()
        .then((manifest) => {
          available = !!manifest;
          document.getElementById("dataset-nav").hidden = !available && !onIntermediates();
        })
        .catch(() => {
          // A failed request is worth showing on its own tab.
          available = true;
          document.getElementById("dataset-nav").hidden = false;
        });
    } else {
      fill(
        "intermediate-status",
        statusPlate("failed"),
        h("p", {}, "This site has no intermediate mirror configured."),
      );
    }
  } catch (error) {
    renderFailure(error);
    fill("intermediate-status", statusPlate("failed"), h("p", { role: "alert" }, error.message));
    fill("load-status", "");
  }

  // The timeline is drawn to fit, so it is drawn again when what it must fit changes.
  let resized = null;
  window.addEventListener("resize", () => {
    clearTimeout(resized);
    resized = setTimeout(() => {
      if (state.overview && !onIntermediates()) renderCoverage();
    }, 150);
  });
  window.addEventListener("hashchange", route);
  // Following a link to the item already named in the URL changes nothing, so no
  // `hashchange` fires. Reopen it anyway: it may have been closed since.
  document.addEventListener("click", (event) => {
    const link = event.target.closest?.(
      "a[href^='#log/'], a[href^='#file/'], a[href^='#coverage/'], a[href^='#intermediates/bundle/']",
    );
    if (link?.getAttribute("href") === location.hash) route();
  });
  route();
}

function loadRevocationManifest() {
  return (state.revocationManifest ??= state.mirror.loadManifest().catch((error) => {
    state.revocationManifest = null;
    throw error;
  }));
}

async function newestEnrollment(issuer) {
  await loadRevocationManifest();
  const filename = state.mirror.files.at(-1)?.filename;
  if (!filename) throw new Error("the revocation mirror lists no files");
  await state.mirror.loadIssuers(filename);
  return { filename, ...state.mirror.core("issuer_enrolled", { filename, issuer }) };
}

async function loadRevocation() {
  const status = (text) => fill("load-status", text);
  try {
    await loadRevocationManifest();
    if (state.mirror.files.length === 0) throw new Error("manifest.json lists no files");
    refresh();
    const logList = state.mirror.loadLogList();
    state.mirror.loadIssuerNames().then(renderSources);
    await state.mirror.loadHeads((done, total) => status(`Reading coverage: ${done} of ${total} files…`));
    state.headsRead = true;
    refresh();
    status("Looking up CT log names…");
    await logList;
    refresh();
    status("");
    setUpCheck();
  } catch (error) {
    status("");
    renderFailure(error);
  }
}

/** Recomputes the overview from whatever has loaded and redraws everything derived from it. */
function refresh() {
  state.overview = state.mirror.overview();
  renderStatus();
  renderUse("revocation", state.mirror.base, "use-body");
  renderCoverageControls();
  renderCoverage();
  renderLogsBreakdown();
  renderLogsLegend();
  renderLogsControls();
  renderLogs();
  renderFiles();
  renderSources();
}

// ---------------------------------------------------------------------------------------
// Shared pieces

const logsById = () => new Map(state.overview.logs.map((log) => [log.id, log]));

/**
 * Describes how many serials a file encodes, given the counts from its per-issuer index. For
 * an inverted issuer a file lists the serials that are not revoked, so those are counted
 * apart. Counts summed over several files come without `inverted_issuers`, because one issuer
 * can be inverted in more than one file.
 */
function serialCounts({ encoded_serials, inverted_serials, inverted_issuers }, delta = false) {
  const number = (n) => `about ${n.toLocaleString("en")}`;
  const revoked = number(encoded_serials - inverted_serials);
  const whose =
    inverted_issuers === undefined ? "inverted issuers" : count(inverted_issuers, "inverted issuer");
  return (
    (delta ? `${revoked} new revocations since the file before it` : `${revoked} revoked serials`) +
    (inverted_serials > 0 || inverted_issuers > 0
      ? `, and ${number(inverted_serials)} unrevoked serials for ${whose}`
      : "")
  );
}

/** A size in the unit that suits it, with the exact count of bytes for whoever points at it. */
function size(count) {
  return tip(h("span", {}, bytes(count)), `${bytes(count)}\n${count.toLocaleString("en")} bytes`, {
    linger: true,
  });
}

/**
 * A link to an address that arrived as data. Only a web address becomes a link: anything
 * else, a `javascript:` address included, stays the text it is. `text` gives what the link
 * says, from the parsed address.
 */
function webLink(address, text = () => address) {
  let url;
  try {
    url = new URL(address);
  } catch {
    return address;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return address;
  return h("a", { href: url.href, rel: "noreferrer" }, text(url));
}

function logName(log) {
  return log.name ?? shortId(log.id);
}

/** A link to a log's row, which says the log's ID when pointed at. A touch just follows it. */
function logLink(log) {
  const link = h("a", { href: `#log/${log.id}` }, logName(log));
  return tip(link, `${logName(log)}\nLog ID ${log.id}`, { touch: false, linger: true });
}

function fileLink(index) {
  const file = state.overview.files[index];
  return h("a", { href: `#file/${file.filename}` }, file.filename);
}

/** Opens whatever a `#log/<id>`, `#file/<name>` or `#coverage/<log id>` link points at. */
function followHash() {
  // A mangled address points at nothing: decoding throws on a stray "%".
  let hash = "";
  try {
    hash = decodeURIComponent(location.hash.slice(1));
  } catch {
    // Nothing to follow.
  }
  const [kind, target] = hash.split("/");
  const view = state.coverage;
  const logs = logsById();
  if (kind === "coverage" && logs.has(target)) {
    // The log is shown whatever the timeline was set to leave out.
    if (!inTimeline(logs.get(target))) {
      view.show = "all";
      renderCoverageControls();
    }
    view.marked = target;
    renderCoverage();
    arrive(`coverage-row-${target}`, "center");
    return;
  }
  // A log stays marked in the timeline only for as long as the URL names it there.
  if (view.marked !== null) {
    view.marked = null;
    renderCoverage();
  }
  if (kind === "log" && logs.has(target)) {
    state.logs.open.add(target);
    Object.assign(state.logs, { text: "", status: "all", kind: "all", state: "all" });
    renderLogsBreakdown();
    renderLogsControls();
    renderLogs();
    arrive(`log-${target}`);
  } else if (kind === "file" && state.overview.files.some((file) => file.filename === target)) {
    openFile(target);
    renderFiles();
    arrive(`file-${target}`);
  }
}

/** Brings a row into view and flashes it for a moment, so that the eye finds it. */
function arrive(id, block = "start") {
  const row = document.getElementById(id);
  // Whatever lands under the pointer should not speak up over the row arrived at.
  hushTips();
  row?.scrollIntoView({ block });
  row?.classList.add("arrived");
}

/** A button that closes every row opened in a table. `open` holds what is open. */
function collapseAll(open, redraw) {
  return h(
    "button",
    {
      type: "button",
      class: "quiet",
      disabled: open.size === 0,
      onclick: () => {
        open.clear();
        redraw();
      },
    },
    "Collapse all",
  );
}

/**
 * A `<details>` that is drawn again as it was left. Most of this page is redrawn whenever
 * something on it changes, and what a reader unfolded should not fold itself back up.
 */
function disclosure(key, props, summary, ...children) {
  const { unfolded } = state;
  return h(
    "details",
    {
      ...props,
      open: unfolded.has(key),
      ontoggle: (event) => (event.target.open ? unfolded.add(key) : unfolded.delete(key)),
    },
    h("summary", {}, summary),
    children,
  );
}

/** What to say where coverage would be shown, when there is none to show. */
function noCoverage() {
  return state.headsRead
    ? "Coverage could not be read from this mirror's files."
    : "Coverage has not been read yet.";
}

/** A `<select>` bound to `object[key]`. */
function select(label, object, key, options, onchange) {
  const control = h(
    "select",
    {
      onchange: (event) => {
        object[key] = event.target.value;
        onchange();
      },
    },
    options.map(([value, text]) => h("option", { value, selected: object[key] === value }, text)),
  );
  return h("label", {}, `${label} `, control);
}

// ---------------------------------------------------------------------------------------
// Status

/**
 * Says that the mirror could not be loaded. Without a manifest there is no mirror to describe,
 * so the sections that would describe one are put away: see `.no-mirror` in the stylesheet.
 */
function renderFailure(error) {
  document.body.classList.add("no-mirror");
  fill(
    "status-body",
    statusPlate("failed"),
    h("p", { role: "alert" }, `This mirror could not be loaded: ${sentence(error.message)}`),
  );
}

function renderStatus() {
  const { manifest, freshness, logs, files } = state.overview;
  const newest = files.findLast((file) => file.head);

  // Reading a file's coverage can fail, most plainly when a mirror lists a file it does not
  // have or serves files in a format this page does not read. Say so, rather than pass off
  // what could be read as the whole mirror, or leave the page looking unloaded.
  const unread = state.headsRead ? files.filter((file) => !file.head) : [];
  const status =
    unread.length === 0 ? freshness.status : unread.length === files.length ? "unreadable" : "partial";
  // What there is to add to that. A mirror that synced lately adds nothing, unless its files
  // are old all the same.
  const cadence = `Files normally arrive every ${duration(freshness.median_step_ms ?? 12 * HOUR)}`;
  let more = null;
  if (unread.length > 0) {
    const [first] = unread;
    const reason = first.head_error ?? state.mirror.headFailures.get(first.filename) ?? "unknown error";
    more = [
      status === "partial" &&
        `Coverage could not be read from ${unread.length} of ${count(files.length, "file")}, so the rest of this page is incomplete. `,
      `Reading ${first.filename} failed: ${reason}.`,
    ];
  } else if (status === "lapsed") {
    more = `${cadence}, so there are probably newer ones this mirror lacks.`;
  } else if (freshness.source_quiet) {
    more = `${cadence}, but there was nothing newer to sync.`;
  }

  const operators = new Set(logs.map((log) => log.operator).filter(Boolean));

  fill(
    "status-body",
    statusPlate(status, manifest.age_ms),
    more && h("p", {}, more),
    tiles([
      [
        "Newest coverage",
        freshness.watermark_ms === null ? null : ago(freshness.watermark_age_ms),
        freshness.watermark_ms !== null && [
          time(freshness.watermark_ms),
          newest && [" in ", fileLink(newest.index)],
        ],
      ],
      [
        h("a", { href: "#files" }, "Clubcard files"),
        manifest.files.toLocaleString("en"),
        `${bytes(manifest.total_bytes)} total`,
      ],
      [
        h("a", { href: "#logs" }, "CT logs covered"),
        logs.length === 0 ? null : logs.length,
        `from ${count(operators.size, "operator")}`,
      ],
      ["Issuers enrolled", newest ? newest.head.issuers.toLocaleString("en") : null, "in the newest file"],
    ]),
    dl([
      [
        "Manifest",
        [
          h("a", { href: state.mirror.url("manifest.json").href }, "manifest.json"),
          ", written ",
          time(manifest.generated_at_ms),
          ` (${ago(manifest.age_ms)})`,
        ],
      ],
    ]),
  );
}

// ---------------------------------------------------------------------------------------
// Coverage timeline

const WINDOWS = [
  ["3", "3 days"],
  ["7", "7 days"],
  ["14", "14 days"],
  ["30", "30 days"],
  ["full", "since the full filter"],
];

function renderCoverageControls() {
  const view = state.coverage;
  const redraw = renderCoverage;
  const windows = WINDOWS.map(([value, text]) =>
    h(
      "label",
      {},
      h("input", {
        type: "radio",
        name: "coverage-window",
        value,
        checked: view.window === value,
        onchange: () => {
          view.window = value;
          redraw();
        },
      }),
      ` ${text} `,
    ),
  );
  fill(
    "coverage-controls",
    h(
      "div",
      { class: "choice", role: "radiogroup", "aria-labelledby": "coverage-window" },
      h("span", { id: "coverage-window" }, "Show the last"),
      windows,
    ),
    h(
      "p",
      {},
      select(
        "Order by",
        view,
        "order",
        [
          ["operator", "operator"],
          ["behind", "furthest behind first"],
          ["name", "name"],
        ],
        redraw,
      ),
      " ",
      select(
        "Logs",
        view,
        "show",
        [
          ["all", "all"],
          ["current", "current only"],
          ["behind", "behind only"],
        ],
        redraw,
      ),
    ),
  );
}

/** Whether the timeline, as it is set, has a row for a log. */
function inTimeline(log) {
  const { show } = state.coverage;
  return show === "all" || (show === "current") === (log.status === "current");
}

function renderCoverage() {
  const { overview } = state;
  const view = state.coverage;
  if (overview.logs.length === 0) {
    fill("coverage-chart", h("p", {}, noCoverage()));
    return;
  }

  const shown = overview.logs.filter(inTimeline);
  const byName = (a, b) => compare(logName(a), logName(b));
  let groups;
  if (view.order === "operator") {
    const operators = [...new Set(shown.map((log) => log.operator ?? null))].sort(compare);
    groups = operators.map((operator) => ({
      title: operator ?? "Unknown operator",
      logs: shown.filter((log) => (log.operator ?? null) === operator).sort(byName),
    }));
  } else {
    const order = view.order === "behind" ? (a, b) => b.behind_ms - a.behind_ms || byName(a, b) : byName;
    groups = [{ title: null, logs: [...shown].sort(order) }];
  }

  // The timeline ends now, or at the newest coverage where this clock is behind it. A bound
  // is whatever a file says it is, so one too large to be a date is not followed.
  const reach = overview.freshness.watermark_ms ?? 0;
  const end = reach > LAST_DATE ? overview.now_ms : Math.max(overview.now_ms, reach);
  const start =
    view.window === "full"
      ? (overview.freshness.base_watermark_ms ?? end) - 2 * DAY
      : end - Number(view.window) * DAY;

  fill(
    "coverage-chart",
    coverageLegend(),
    coverageChart({
      overview,
      groups,
      start,
      end,
      width: document.getElementById("coverage-chart").clientWidth || 1190,
      selected: view.selection && { file: view.selection.segment[0], logId: view.selection.log.id },
      marked: view.marked,
      onSelect: (log, segment) => {
        view.selection = { log, segment };
        renderCoverage();
      },
    }),
  );
  renderCoverageSelection();
}

/** Describes the block someone clicked in the timeline. */
function renderCoverageSelection() {
  const selection = state.coverage.selection;
  if (!selection) {
    fill("coverage-selection", h("p", {}, "Select a block to see which file added it."));
    return;
  }
  const { files } = state.overview;
  const { log, segment } = selection;
  const [index, from, to] = segment;
  const first = log.segments[0] === segment;
  // What the lit blocks and the line mean is said once, in the section's "How to read this".
  fill(
    "coverage-selection",
    h(
      "p",
      { class: "actions" },
      h(
        "span",
        {},
        `File ${index + 1} of ${files.length}, `,
        fileLink(index),
        first
          ? [
              ", was the first to cover ",
              logLink(log),
              ", ",
              from === 0 ? "from the beginning" : ["from ", time(from)],
              " up to ",
              time(to),
              ".",
            ]
          : [
              ", extended coverage of ",
              logLink(log),
              " from ",
              time(from),
              " to ",
              time(to),
              ` (${duration(to - from)}).`,
            ],
      ),
      h(
        "button",
        {
          type: "button",
          class: "quiet",
          onclick: () => {
            state.coverage.selection = null;
            renderCoverage();
          },
        },
        "Clear",
      ),
    ),
  );
}

// ---------------------------------------------------------------------------------------
// CT logs

const KIND = { tiled: "tiled", rfc6962: "RFC 6962" };

/**
 * How this mirror's coverage of a log is doing. This is about the mirror's files, not about
 * the log's own state in the CT log list.
 */
const COVERAGE_STATUS = {
  current: "covered as far as the log's merge delay allows",
  lagging: "well behind the newest file, though recent files still extend it",
  stalled: "well behind the newest file, and recent files have not extended it",
  ended:
    "no longer extended, and not expected to be: the CT log list has the log as read-only, retired or rejected",
  dropped: "not covered by the newest file",
};

/**
 * The order each division's parts are drawn in. A part's place decides its fill, so a status
 * looks the same in every bar it appears in.
 */
const PARTS = {
  status: Object.keys(COVERAGE_STATUS),
  kind: ["tiled", "rfc6962", "unknown"],
  state: ["usable", "qualified", "readonly", "retired", "rejected", "pending", "no state listed"],
};
/** What a log falls under in each division. */
const PART_OF = {
  status: (log) => log.status,
  kind: (log) => log.kind ?? "unknown",
  state: (log) => log.state ?? "no state listed",
};

/** How the covered logs divide, by status, type, state and operator. Picking a part filters the table. */
function renderLogsBreakdown() {
  const { logs } = state.overview;
  const view = state.logs;
  if (logs.length === 0) return fill("logs-breakdown");
  const redraw = () => {
    renderLogsBreakdown();
    renderLogsControls();
    renderLogs();
  };

  const division = (title, key, names, hints = {}) => {
    const counts = new Map(tally(logs, PART_OF[key]));
    // The CT log list may come to use a state this page has not heard of. It goes last.
    const order = [...PARTS[key], ...[...counts.keys()].filter((part) => !PARTS[key].includes(part))];
    const parts = order
      .map((part, slot) => ({
        label: names[part] ?? part,
        value: counts.get(part) ?? 0,
        slot,
        hint: hints[part],
        pressed: view[key] === part,
        onPick: () => {
          view[key] = view[key] === part ? "all" : part;
          redraw();
        },
      }))
      .filter((part) => part.value > 0);
    return h("div", {}, h("h3", {}, title), splitBar(parts));
  };

  const operators = tally(logs, (log) => log.operator ?? null).map(([operator]) => {
    const theirs = logs.filter((log) => (log.operator ?? null) === operator);
    return {
      label: operator ?? "Unknown operator",
      parts: PARTS.status.map((status, slot) => ({
        value: theirs.filter((log) => log.status === status).length,
        slot,
      })),
      hint: tally(theirs, (log) => log.status)
        .map(([status, n]) => `${n} ${status}`)
        .join(", "),
      pressed: operator !== null && view.text === operator,
      onPick:
        operator !== null &&
        (() => {
          view.text = view.text === operator ? "" : operator;
          redraw();
        }),
    };
  });

  fill(
    "logs-breakdown",
    h(
      "div",
      {},
      division("Coverage status", "status", {}, COVERAGE_STATUS),
      division("Type", "kind", KIND),
      division("State", "state", {}),
    ),
    h("div", {}, h("h3", {}, "Operator"), rankBars(operators)),
  );
}

/** What each coverage status means, and why some logs trail the rest. */
function renderLogsLegend() {
  const { logs } = state.overview;
  const tiled = logs.filter((log) => log.kind === "tiled");
  const current = tiled.filter((log) => log.status === "current").length;
  // The latest expiry any RFC 6962 log covered here accepts certificates up to, where each says.
  const legacy = logs.filter((log) => log.kind === "rfc6962");
  const lastExpiry =
    legacy.length > 0 &&
    legacy.every((log) => log.temporal) &&
    utcDate(Math.max(...legacy.map((log) => log.temporal.end_ms)));
  fill(
    "logs-legend",
    h("p", {}, "Coverage status says how recent this mirror's revocation data for a log is."),
    dl(Object.entries(COVERAGE_STATUS)),
    h(
      "p",
      {},
      "Lagging starts upstream of this mirror. Mozilla's CRLite pipeline builds the clubcard files, and its reads of some RFC 6962 logs are rate limited. ",
      "CT is moving from RFC 6962 logs to tiled logs, which the pipeline keeps up with",
      tiled.length > 0 &&
        `: ${tiled.length} of the ${count(logs.length, "log")} covered here are already tiled, and ` +
          `${current === tiled.length ? `all ${current}` : `${current} of those`} are current`,
      lastExpiry
        ? `. No RFC 6962 log here takes certificates expiring after ${lastExpiry}, so lag issues should be resolved shortly.`
        : ". RFC 6962 logs are being retired, so lag issues should be resolved shortly.",
    ),
  );
}

function renderLogsControls() {
  const view = state.logs;
  const present = new Set(state.overview.logs.map((log) => log.status));
  const statuses = [
    ["all", "any status"],
    ...Object.keys(COVERAGE_STATUS)
      .filter((status) => present.has(status))
      .map((status) => [status, status]),
  ];
  fill(
    "logs-controls",
    h(
      "p",
      {},
      h(
        "label",
        {},
        "Find ",
        h("input", {
          type: "search",
          placeholder: "name, operator or log ID",
          value: view.text,
          oninput: (event) => {
            view.text = event.target.value;
            renderLogsBreakdown();
            renderLogs();
          },
        }),
      ),
      " ",
      select("Coverage status", view, "status", statuses, () => {
        renderLogsBreakdown();
        renderLogs();
      }),
    ),
  );
}

function renderLogs() {
  const { overview } = state;
  const view = state.logs;
  if (overview.logs.length === 0) {
    fill("logs-body", h("p", {}, noCoverage()));
    return;
  }

  const needle = view.text.trim().toLowerCase();
  const rows = overview.logs.filter((log) => {
    if (["status", "kind", "state"].some((key) => view[key] !== "all" && PART_OF[key](log) !== view[key])) {
      return false;
    }
    if (!needle) return true;
    return [log.name, log.operator, log.id, hexToBase64(log.id).toLowerCase()].some((field) =>
      field?.toLowerCase().includes(needle),
    );
  });

  const toggle = (log) => {
    if (!view.open.delete(log.id)) view.open.add(log.id);
    renderLogs();
  };
  const columns = [
    {
      key: "name",
      title: "Log",
      value: logName,
      cell: (log) =>
        h(
          "button",
          { type: "button", "aria-expanded": String(view.open.has(log.id)), onclick: () => toggle(log) },
          logName(log),
        ),
    },
    { key: "operator", title: "Operator", value: (log) => log.operator, cell: (log) => log.operator ?? "" },
    { key: "kind", title: "Type", value: (log) => log.kind, cell: (log) => KIND[log.kind] ?? "" },
    {
      key: "state",
      title: "State",
      hint: "The log's state in Google's CT log list, which Chrome's CT policy goes by",
      value: (log) => log.state,
      cell: (log) => log.state ?? "",
    },
    {
      key: "temporal",
      title: "Accepts certificates expiring",
      value: (log) => log.temporal?.start_ms ?? null,
      cell: (log) =>
        log.temporal ? `${utcDate(log.temporal.start_ms)} to ${utcDate(log.temporal.end_ms)}` : "",
    },
    {
      key: "mmd",
      title: "Merge delay",
      numeric: true,
      value: (log) => log.mmd_s,
      cell: (log) => (log.mmd_s === null ? "" : duration(log.mmd_s * 1000)),
    },
    { key: "high", title: "Covered up to", value: (log) => log.high_ms, cell: (log) => time(log.high_ms) },
    {
      key: "behind",
      title: "Behind newest file",
      numeric: true,
      hint: "How far this log's coverage trails the newest SCT timestamp any log is covered to",
      value: (log) => log.behind_ms,
      cell: (log) => duration(log.behind_ms),
    },
    {
      key: "status",
      title: "Coverage status",
      hint: Object.entries(COVERAGE_STATUS)
        .map(([status, meaning]) => `${status}: ${meaning}`)
        .join("\n"),
      value: (log) => log.status,
      cell: (log) => h("span", { class: `status ${log.status}` }, log.status),
    },
    {
      key: "files",
      title: "Files",
      numeric: true,
      hint: "How many files cover this log",
      value: (log) => log.files,
      cell: (log) => log.files,
    },
  ];

  fill(
    "logs-body",
    h(
      "p",
      {},
      `${rows.length} of ${count(overview.logs.length, "log")}. Select a log's name for its details.`,
      h("br"),
      collapseAll(view.open, renderLogs),
    ),
    scroller(
      table({
        columns,
        rows,
        sort: view.sort,
        onSort: renderLogs,
        rowProps: (log) => ({ id: `log-${log.id}` }),
        detail: (log) => (view.open.has(log.id) ? logDetail(log) : null),
      }),
    ),
  );
}

function logDetail(log) {
  const { files } = state.overview;
  const history = log.segments
    .map(([index, from, to], position) =>
      h(
        "tr",
        {},
        h("td", {}, fileLink(index)),
        h("td", {}, position === 0 && from === 0 ? "the beginning" : time(from)),
        h("td", {}, time(to)),
        h("td", {}, position === 0 ? "" : duration(to - from)),
      ),
    )
    .reverse();

  return [
    dl([
      ["Log ID (hex)", h("code", {}, log.id)],
      ["Log ID (base64)", h("code", {}, hexToBase64(log.id))],
      ["URL", log.url ? webLink(log.url) : null],
      [
        "State",
        log.state ? [log.state, log.state_since_ms ? [" since ", time(log.state_since_ms)] : ""] : null,
      ],
      ["CT log list", !log.listed && state.overview.log_list ? "does not mention this log" : null],
      ["Coverage status", `${log.status}: ${COVERAGE_STATUS[log.status]}`],
      [
        "Covered from",
        [
          log.low_ms === 0 ? "the beginning" : time(log.low_ms),
          log.low_varies ? " (files disagree about this)" : "",
        ],
      ],
      [
        "Covered up to",
        [
          time(log.high_ms),
          `, ${duration(log.behind_ms)} behind the newest file (${duration(log.expected_behind_ms)} is expected from its merge delay)`,
        ],
      ],
      [
        "Covered by",
        [
          `${count(log.files, "file")}, first `,
          fileLink(log.first_file),
          ", last extended by ",
          fileLink(log.last_advanced_file),
          log.regressed ? ". Some file covers less than an earlier one did." : "",
        ],
      ],
    ]),
    disclosure(
      `log-history/${log.id}`,
      {},
      `Coverage added by each file (${log.segments.length} of ${files.length} files added some)`,
      scroller(
        h(
          "table",
          {},
          h(
            "thead",
            {},
            h(
              "tr",
              {},
              ["File", "From", "To", "Added"].map((title) => h("th", { scope: "col" }, title)),
            ),
          ),
          h("tbody", {}, history),
        ),
      ),
    ),
    h("p", {}, h("a", { href: `#coverage/${log.id}` }, "See it in the timeline")),
  ];
}

// ---------------------------------------------------------------------------------------
// Clubcard files

function renderFiles() {
  const { overview } = state;
  const view = state.files;
  const { files } = overview;

  const serials = (file) => view.indexes.get(file.filename)?.encoded_serials ?? null;
  const counted = files.filter((file) => serials(file) !== null);
  const sum = (key) => counted.reduce((sum, file) => sum + view.indexes.get(file.filename)[key], 0);
  const counting = view.counting;
  const toRead = files.reduce((sum, file) => sum + (file.head?.index_end ?? 0), 0);
  const countButton = h(
    "button",
    { type: "button", disabled: counting?.running || counted.length === files.length, onclick: countSerials },
    `Count the serials in all ${count(files.length, "file")}` +
      (toRead > 0 ? ` (reads ${bytes(toRead)})` : ""),
  );
  const countStatus = counting?.running
    ? `Read ${counting.done} of ${files.length}…`
    : counted.length === files.length
      ? `Across all ${count(files.length, "file")}: ${serialCounts({
          encoded_serials: sum("encoded_serials"),
          inverted_serials: sum("inverted_serials"),
        })}.`
      : "Reads the per-issuer index at the front of each file, which gives its serial count and its issuers without downloading the filters.";
  fill(
    "files-actions",
    h("p", {}, countButton, h("br"), countStatus),
    disclosure(
      "serials-help",
      { class: "help" },
      "How to read this",
      h(
        "p",
        {},
        "A clubcard file does not say how many serials it holds. These counts are worked out from the size of each issuer's filter, ",
        "which the clubcard builder makes 2% larger than the number of serials it encodes. For most issuers those are the revoked serials. ",
        "Where most of an issuer's certificates are revoked, encoding the unrevoked ones takes less room, and the file does that instead. ",
        "Such an issuer's block is marked as inverted, and its revocations are not present in these estimated serial counts.",
      ),
    ),
  );

  // Sizes come with the manifest. Once every file's serials have been counted, those are
  // what the chart shows instead.
  const deltas = files.filter((file) => file.kind === "delta");
  const day = (file) => (file.head ? utcDate(file.head.watermark_ms).slice(5) : "");
  const bySerials = deltas.every((file) => serials(file) !== null);
  fill(
    "files-chart",
    deltas.length > 1 && [
      h("h3", {}, bySerials ? "Est. serials in each delta file" : "Size of each delta file"),
      columnChart({
        items: deltas,
        value: bySerials ? serials : (file) => file.size,
        format: bySerials ? compact : bytes,
        hint: (file) =>
          `${file.filename}\n${bytes(file.size)}` +
          (serials(file) === null ? "" : `, about ${serials(file).toLocaleString("en")} serials`) +
          (file.head ? `\ncovers up to ${utc(file.head.watermark_ms)}` : ""),
        tick: (file, index) => (index % 14 === 0 ? day(file) : null),
        peak: day,
        marked: (file) => view.open.has(file.filename),
        onPick: (file) => {
          // Setting the hash to what it already is changes nothing, so follow it by hand.
          if (location.hash === `#file/${file.filename}`) followHash();
          else location.hash = `file/${file.filename}`;
        },
      }),
    ],
  );

  const toggle = (file) => {
    if (!view.open.delete(file.filename)) openFile(file.filename);
    renderFiles();
  };
  // How a count changed from the previous file: what came and what went, or only the net
  // difference where that is all that is known.
  const turnover = (added, removed) =>
    added + removed === 0
      ? ""
      : ` (${[added && `+${added}`, removed && `−${removed}`].filter(Boolean).join(" ")})`;
  const net = (n) => (n ? ` (${n > 0 ? "+" : "−"}${Math.abs(n)})` : "");
  const columns = [
    { key: "index", title: "#", numeric: true, value: (file) => file.index, cell: (file) => file.index + 1 },
    {
      key: "filename",
      title: "File",
      value: (file) => file.filename,
      cell: (file) =>
        h(
          "button",
          {
            type: "button",
            "aria-expanded": String(view.open.has(file.filename)),
            onclick: () => toggle(file),
          },
          file.filename,
        ),
    },
    { key: "kind", title: "Kind", value: (file) => file.kind, cell: (file) => file.kind },
    {
      key: "size",
      title: "Size",
      numeric: true,
      value: (file) => file.size,
      cell: (file) => bytes(file.size),
    },
    {
      key: "watermark",
      title: "Covers up to",
      hint: "The newest SCT timestamp this file covers in any log, which is roughly when it was built",
      value: (file) => file.head?.watermark_ms ?? null,
      cell: (file) =>
        file.head
          ? time(file.head.watermark_ms)
          : (file.head_error ?? state.mirror.headFailures.get(file.filename) ?? ""),
    },
    {
      key: "step",
      title: "Adds",
      numeric: true,
      hint: "How far this file's coverage reaches beyond the previous file's",
      value: (file) => file.head?.step_ms ?? null,
      cell: (file) =>
        file.head?.step_ms === null || !file.head
          ? ""
          : duration(file.head.step_ms) + (file.head.step_gap ? " (long)" : ""),
    },
    {
      key: "logs",
      title: "Logs",
      numeric: true,
      hint: "How many CT logs the file covers, and how many it added and dropped relative to the previous file. Select the file to see which.",
      value: (file) => file.head?.logs ?? null,
      cell: (file) =>
        file.head
          ? file.head.logs + turnover(file.head.logs_added.length, file.head.logs_removed.length)
          : "",
    },
    {
      key: "issuers",
      title: "Issuers",
      numeric: true,
      hint: "How many issuers are enrolled in the file, meaning it has data for them, and the change from the previous file. Select the file to see which are newly enrolled and which no longer are.",
      value: (file) => file.head?.issuers ?? null,
      cell: (file) => {
        if (!file.head) return "";
        const changes = view.changes.get(file.filename);
        return (
          file.head.issuers.toLocaleString("en") +
          (changes?.added
            ? turnover(changes.added.length, changes.removed.length)
            : net(file.head.issuers_delta))
        );
      },
    },
    {
      key: "serials",
      title: "Est. serials",
      numeric: true,
      hint: "An estimate of how many serials the file encodes: revoked serials (for a delta, the new revocations since the file before it), plus the unrevoked serials of any issuer whose block is marked as inverted. Known once the file's per-issuer index has been read.",
      value: serials,
      cell: (file) =>
        serials(file)?.toLocaleString("en") ??
        (view.indexes.get(file.filename)?.error ? "could not be read" : ""),
    },
  ];

  fill(
    "files-body",
    h(
      "p",
      {},
      `${count(files.length, "file")}. Select a file's name for its details.`,
      h("br"),
      collapseAll(view.open, renderFiles),
    ),
    scroller(
      table({
        columns,
        rows: files,
        sort: view.sort,
        onSort: renderFiles,
        rowProps: (file) => ({ id: `file-${file.filename}` }),
        detail: (file) => (view.open.has(file.filename) ? fileDetail(file) : null),
      }),
    ),
  );
}

/** Reads a file's per-issuer index, once, and keeps what it says about the file. */
async function readIndex(file) {
  const { indexes } = state.files;
  try {
    indexes.set(file.filename, await state.mirror.loadIssuers(file.filename));
  } catch (error) {
    indexes.set(file.filename, { error: error.message });
    throw error;
  }
}

/** Reads every file's per-issuer index, which fills in the table's serial and issuer columns. */
async function countSerials() {
  const view = state.files;
  const { files } = state.overview;
  const counting = { running: true, done: 0 };
  view.counting = counting;
  renderFiles();

  const queue = [...files];
  const worker = async () => {
    for (let file = queue.shift(); file; file = queue.shift()) {
      // A failure is recorded against the file, and shows in its row.
      await readIndex(file).catch(() => {});
      counting.done++;
      renderFiles();
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
  await state.mirror.loadIssuerNames();

  // With every index read, each file can be compared with the one before it.
  for (const file of files.slice(1)) {
    if (view.changes.get(file.filename)?.added) continue;
    try {
      view.changes.set(file.filename, state.mirror.core("issuer_changes", { filename: file.filename }));
    } catch {
      // One of the two indexes could not be read, which the serials column already says.
    }
  }
  counting.running = false;
  renderFiles();
}

/** Shows a file's details, and starts reading what they need beyond the file's head. */
function openFile(filename) {
  const view = state.files;
  view.open.add(filename);
  const file = state.overview.files.find((file) => file.filename === filename);
  if (!view.indexes.get(filename)?.loaded || (file.index > 0 && !view.changes.get(filename)?.added)) {
    loadIndexes(file);
  }
}

/**
 * Reads the per-issuer index of a file, and of the file before it if there is one, and
 * compares the two.
 */
async function loadIndexes(file) {
  const view = state.files;
  const previous = state.overview.files[file.index - 1];
  if (previous) view.changes.set(file.filename, { loading: true });
  try {
    // The names are waited for too, so that the issuers come back from the core named.
    await Promise.all([readIndex(file), previous && readIndex(previous), state.mirror.loadIssuerNames()]);
    if (previous) {
      view.changes.set(file.filename, state.mirror.core("issuer_changes", { filename: file.filename }));
    }
  } catch (error) {
    if (previous) view.changes.set(file.filename, { error: error.message });
  }
  renderFiles();
}

function fileDetail(file) {
  const view = state.files;
  const inspection = view.inspections.get(file.filename);
  const index = view.indexes.get(file.filename);
  const delta = file.kind === "delta";

  const serials = !index
    ? "reading the per-issuer index…"
    : index.error
      ? `could not be read: ${index.error}`
      : serialCounts(index, delta);

  return [
    h(
      "h3",
      {},
      delta ? "Clubcard delta " : "Clubcard ",
      tip(
        h("a", { href: state.mirror.url(file.filename).href, download: file.filename }, file.filename),
        "Download this file",
        { touch: false, linger: true },
      ),
    ),
    dl([
      ["Manifest entry", `${file.index + 1} of ${state.overview.files.length} in manifest.json`],
      ["Size", size(file.size)],
      ["SHA-256 in the manifest", h("code", {}, file.hash)],
      ["Covers up to", file.head ? time(file.head.watermark_ms) : null],
      ["Could not read coverage", file.head_error ?? state.mirror.headFailures.get(file.filename) ?? null],
      ["Serials encoded", serials],
    ]),
    file.index > 0 && fileChanges(file),
    inspection?.loading
      ? h("p", { id: `inspecting-${file.filename}` }, downloading(file, inspection))
      : inspection
        ? inspectionView(file, inspection)
        : h(
            "p",
            {},
            h(
              "button",
              { type: "button", onclick: () => inspectFile(file) },
              `Download and inspect (${bytes(file.size)})`,
            ),
          ),
  ];
}

function issuerKeyLink(key) {
  const code = h("code", {}, key);
  return state.intermediates?.manifest
    ? h(
        "a",
        { href: `#intermediates/key/${key}`, title: "Look up this key in the intermediate preload" },
        code,
      )
    : code;
}

/** Which CT logs and issuers a file has that the file before it lacked, and the reverse. */
function fileChanges(file) {
  const previous = state.overview.files[file.index - 1];
  const list = (items) =>
    items.length === 0
      ? "none"
      : h(
          "ul",
          {},
          items.map((item) => h("li", {}, item)),
        );

  const byId = logsById();
  const logs = (ids) => list(ids.map((id) => (byId.has(id) ? logLink(byId.get(id)) : h("code", {}, id))));

  const changes = state.files.changes.get(file.filename);
  const issuers = (found) =>
    !changes || changes.loading
      ? "reading the per-issuer index of both files…"
      : changes.error
        ? `could not be read: ${changes.error}`
        : list(found.map(({ issuer, subject }) => [subject && [subject, h("br")], issuerKeyLink(issuer)]));

  return [
    h("h4", {}, "Changes from the previous file, ", fileLink(previous.index)),
    dl([
      ["CT logs added since the previous file", file.head ? logs(file.head.logs_added) : null],
      ["CT logs removed since the previous file", file.head ? logs(file.head.logs_removed) : null],
      ["Issuers newly enrolled since the previous file (SPKI SHA-256)", issuers(changes?.added)],
      ["Issuers no longer enrolled since the previous file (SPKI SHA-256)", issuers(changes?.removed)],
    ]),
    disclosure(
      `changes-help/${file.filename}`,
      { class: "help" },
      "How to read this",
      h(
        "p",
        {},
        "An issuer is enrolled in a clubcard file when the file can answer for its certificates. ",
        "Issuers with no revocations in a delta stay enrolled, with nothing encoded, so that their certificates still check as not revoked. ",
        "An issuer leaves once it has no unexpired certificates left, or its own CA certificate expires or is revoked.",
      ),
    ),
  ];
}

const downloading = (file, { received }) => `Downloading… ${bytes(received)} of ${bytes(file.size)}`;

async function inspectFile(file) {
  const { mirror } = state;
  const view = state.files;
  const progress = { loading: true, received: 0 };
  view.inspections.set(file.filename, progress);
  renderFiles();
  try {
    const data = await mirror.fetchFile(file.filename, {
      onProgress: (received) => {
        progress.received = received;
        // Written in place, because redrawing the table for every chunk would be wasteful.
        // The line may have been redrawn since, so it is looked up each time.
        const line = document.getElementById(`inspecting-${file.filename}`);
        if (line) line.textContent = downloading(file, progress);
      },
    });
    await mirror.loadIssuerNames();
    view.inspections.set(file.filename, mirror.core("inspect_file", { filename: file.filename }, data));
  } catch (error) {
    view.inspections.set(file.filename, { error: error.message });
  }
  renderFiles();
}

/** What an issuer's rank is, for whoever points at the heading of a column of them. */
const RANK_HINT =
  "How many of the approximate filter's bit columns the issuer's block reads. A higher rank means a smaller share of the issuer's certificates is revoked (unrevoked, for an inverted issuer).";

function inspectionView(file, inspection) {
  if (inspection.error) return h("p", {}, `This file could not be inspected: ${inspection.error}`);
  const views = state.files.issuerViews;
  if (!views.has(file.filename)) {
    views.set(file.filename, {
      sort: { key: "bits", descending: true },
      ranks: { key: "rank", descending: false },
      text: "",
      all: false,
    });
  }
  const view = views.get(file.filename);
  // Worth a line only when the bytes inspected are not the ones the manifest describes.
  const mismatch =
    inspection.hash_ok && inspection.size_ok
      ? null
      : `The downloaded file does not match the manifest: its SHA-256 is ${inspection.sha256} and it is ${bytes(inspection.size)} (${inspection.size.toLocaleString("en")} bytes).`;

  // Issuers have names only on a mirror that publishes them.
  const named = inspection.issuer_blocks.some((block) => block.subject);
  const needle = view.text.trim().toLowerCase();
  const matching = inspection.issuer_blocks.filter(
    (block) => block.issuer.includes(needle) || block.subject?.toLowerCase().includes(needle),
  );
  const limit = 25;
  const redraw = renderFiles;
  const showAll = () =>
    h(
      "label",
      {},
      h("input", {
        type: "checkbox",
        checked: view.all,
        onchange: (event) => {
          view.all = event.target.checked;
          redraw();
        },
      }),
      ` Show all ${matching.length.toLocaleString("en")} (otherwise the first ${limit})`,
    );
  const issuerTable = table({
    columns: [
      named && {
        key: "subject",
        title: "Issuer Subject Distinguished Name",
        wrap: true,
        value: (block) => block.subject,
        cell: (block) => block.subject ?? "",
      },
      {
        key: "issuer",
        title: "Issuer SPKI SHA-256",
        value: (block) => block.issuer,
        cell: (block) => issuerKeyLink(block.issuer),
      },
      {
        key: "serials",
        title: "Est. serials encoded",
        numeric: true,
        hint: "Estimated from the size of the issuer's filter. These are its revoked serials, or its unrevoked serials if its block is marked as inverted: its revocations are then not present in the count.",
        value: (block) => block.encoded_serials,
        cell: (block) =>
          block.encoded_serials.toLocaleString("en") + (block.inverted ? " unrevoked (inverted)" : ""),
      },
      {
        key: "rank",
        title: "Rank",
        numeric: true,
        hint: RANK_HINT,
        value: (block) => block.rank,
        cell: (block) => block.rank,
      },
      {
        key: "exceptions",
        title: "Exceptions",
        numeric: true,
        hint: "Serials the exact filter failed to encode. The file stores them verbatim in the issuer index and checks them by comparison.",
        value: (block) => block.exceptions,
        cell: (block) => block.exceptions,
      },
      {
        key: "bits",
        title: "Filter bits",
        numeric: true,
        hint: "How many bits of the approximate and exact filters encode this issuer's serials.",
        value: (block) => block.bits,
        cell: (block) => block.bits.toLocaleString("en"),
      },
    ].filter(Boolean),
    rows: matching,
    sort: view.sort,
    onSort: redraw,
  });
  // The table sorts all matching rows; show only the head of it unless asked for everything.
  if (!view.all) {
    const body = issuerTable.tBodies[0];
    while (body.rows.length > limit) body.deleteRow(limit);
  }

  return [
    mismatch && h("p", {}, mismatch),
    h("h4", {}, "Contents"),
    dl([
      ["Format", `clubcard version ${inspection.version}`],
      ["CT logs covered", inspection.logs],
      ["Issuers", inspection.issuers.toLocaleString("en")],
      ["Serials stored verbatim as exceptions", inspection.exceptions],
      [
        "Approximate filter",
        `${count(inspection.approximate_columns.length, "column")} of ` +
          `${inspection.approximate_columns.map((words) => (words * 64).toLocaleString("en")).join(", ")} bits`,
      ],
      ["Exact filter", `${(inspection.exact_words * 64).toLocaleString("en")} bits`],
    ]),
    h("h4", {}, "Size breakdown"),
    splitBar(
      inspection.sections.map((section, slot) => ({
        label: section.name,
        value: section.bytes,
        shown: bytes(section.bytes),
        slot,
      })),
      "piece",
    ),
    scroller(
      h(
        "table",
        {},
        h(
          "thead",
          {},
          h(
            "tr",
            {},
            ["Section", "Size", "Share"].map((title) => h("th", { scope: "col" }, title)),
          ),
        ),
        h(
          "tbody",
          {},
          inspection.sections.map((section) =>
            h(
              "tr",
              {},
              h("td", {}, section.name),
              h("td", {}, size(section.bytes)),
              h("td", {}, `${((100 * section.bytes) / inspection.size).toFixed(1)}%`),
            ),
          ),
        ),
      ),
    ),
    h("h4", {}, "Issuers by approximate filter rank"),
    table({
      columns: [
        {
          key: "rank",
          title: "Rank",
          numeric: true,
          hint: RANK_HINT,
          value: ([rank]) => rank,
          cell: ([rank]) => rank,
        },
        {
          key: "issuers",
          title: "Issuers",
          numeric: true,
          value: ([, issuers]) => issuers,
          cell: ([, issuers]) => issuers,
        },
      ],
      rows: inspection.ranks,
      sort: view.ranks,
      onSort: redraw,
    }),
    disclosure(
      `rank-help/${file.filename}`,
      { class: "help" },
      "How to read this",
      h(
        "p",
        {},
        "The approximate filter is a series of bit columns, and an issuer's rank is how many of them its block reads. ",
        "A block encodes a set of the issuer's serials: the revoked ones, or the unrevoked ones for an inverted issuer. ",
        "The sparser that set, the higher the rank: at rank r roughly one serial in 2",
        h("sup", {}, "r"),
        " is in the set, and a serial outside it passes the approximate filter with probability about 2",
        h("sup", {}, "-r"),
        ", leaving the exact filter to settle it. A rank 0 block reads no columns: the issuer has nothing to encode, ",
        "or about as many serials in the set as out of it, and the exact filter answers alone. ",
        "In short: a higher rank means a smaller share of the issuer's certificates is revoked (unrevoked, for an inverted issuer), ",
        "and slightly more work to check one.",
      ),
    ),
    h("h4", {}, "Issuers"),
    h(
      "p",
      {},
      h(
        "label",
        {},
        named ? "Find by subject or SPKI hash " : "Find by SPKI hash ",
        h("input", {
          type: "search",
          placeholder: named ? "name or hex" : "hex",
          value: view.text,
          onchange: (event) => {
            view.text = event.target.value;
            redraw();
          },
        }),
      ),
      " ",
      showAll(),
    ),
    scroller(issuerTable),
    // Whoever reads to the foot of the first few finds there that there are more, and how to
    // see them.
    matching.length > limit && h("p", {}, showAll()),
  ];
}

// ---------------------------------------------------------------------------------------
// Check certificate revocation

function setUpCheck() {
  const form = document.getElementById("check-form");
  const input = document.getElementById("check-pem");

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    checkChain(input.value);
  });

  // The site may keep certificates to try this with. They are asked for last of all, and a
  // button for one only fills it in: the check, which downloads files, stays a step of its own.
  state.mirror.loadExamples().then(() => {
    const { examples } = state.mirror;
    const buttons = Object.keys(examples).map((kind) =>
      h(
        "button",
        {
          type: "button",
          class: "quiet",
          onclick: () => {
            input.value = examples[kind];
            // What was checked before is not what the box now holds.
            clearCheck();
          },
        },
        VERDICT_TITLE[kind][1],
      ),
    );
    fill("check-examples", buttons.length > 0 && ["Or load an example:", buttons]);
  });
}

/** Forgets the last check and takes down what it showed. */
function clearCheck() {
  const view = state.check;
  view.submission++;
  view.run?.controller.abort();
  view.run = null;
  view.parsed = null;
  renderChain();
  renderCheckResult();
}

/** Reads the supplied certificates, shows what the check will consult, and runs it. */
async function checkChain(pem) {
  clearCheck();
  const view = state.check;
  const submission = view.submission;
  const encoded = new TextEncoder().encode(pem);
  const parse = () => state.mirror.core("parse_chain", {}, encoded);
  try {
    let parsed = parse();
    const chain = parsed.chain;
    if (
      state.intermediates &&
      !chain.certificates[0].ca &&
      chain.issuer_index === null &&
      !chain.preloaded_issuer
    ) {
      fill(
        "check-result",
        h("p", { role: "status" }, "Looking for the signing key in the mirror’s intermediate catalog…"),
      );
      try {
        if (await state.intermediates.loadCatalog()) parsed = parse();
      } catch (error) {
        parsed.chain.input_error += `. Intermediate catalog unavailable: ${error.message}`;
      }
      if (submission !== view.submission) return;
    }
    view.parsed = parsed;
  } catch (error) {
    view.parsed = { error: error.message };
  }
  renderChain();
  renderCheckResult();
  if (view.parsed.plan?.files.length > 0) runCheck();
}

const MISS = {
  log_not_covered: () => "this mirror does not cover the log",
  too_new: (miss) => ["newer than the log's coverage, which ends ", time(miss.high_ms)],
  too_old: (miss) => ["older than the log's coverage, which begins ", time(miss.low_ms)],
};

function renderChain() {
  const { parsed } = state.check;
  // What could not be read at all has nothing to show here: the result says why.
  if (!parsed || parsed.error) return fill("check-chain");

  const { chain, plan } = parsed;
  const now = Date.now();
  const role = (index) =>
    index === chain.issuer_index
      ? "Issuer Certificate"
      : index > 0
        ? "Additional Certificate (Unused)"
        : chain.certificates[0].ca
          ? "CA Certificate"
          : "Leaf Certificate";
  const certificates = chain.certificates.map((certificate, index) => [
    h("h4", {}, role(index)),
    dl([
      ["Subject Distinguished Name", certificate.subject || "(empty)"],
      [
        "Subject Alternative Names (DNS)",
        certificate.dns_names.length
          ? certificate.dns_names.slice(0, 12).join(", ") + (certificate.dns_names.length > 12 ? ", …" : "")
          : null,
      ],
      ["Issuer Distinguished Name", certificate.issuer],
      ["Serial Number (hex)", h("code", {}, certificate.serial)],
      [
        "Not Before",
        [time(certificate.not_before_ms), certificate.not_before_ms > now ? " (not yet valid)" : ""],
      ],
      ["Not After", [time(certificate.not_after_ms), certificate.not_after_ms < now ? " (expired)" : ""]],
      // Where the CA would list the certificate being checked, for anyone who wants to compare.
      // An issuer certificate names its own issuer's list, which has no bearing on the check.
      [
        "CRL Distribution Points",
        index === 0 && certificate.crl_urls.length > 0
          ? certificate.crl_urls.map((url, at) => [at > 0 && h("br"), webLink(url)])
          : null,
      ],
      ["Certificate SHA-256 Fingerprint (DER)", h("code", {}, certificate.sha256)],
      [
        "SubjectPublicKeyInfo SHA-256 (DER)",
        index === chain.issuer_index ? issuerKeyLink(certificate.spki_sha256) : null,
      ],
    ]),
  ]);
  const issuer = chain.preloaded_issuer;
  if (issuer) {
    certificates.push([
      h("h4", {}, "Issuer"),
      dl([
        ["Subject Distinguished Name", issuer.subject],
        ["SubjectPublicKeyInfo SHA-256 (DER)", issuerKeyLink(issuer.spki_sha256)],
      ]),
      h("p", {}, "The preloaded public key verified the leaf certificate’s signature."),
    ]);
  }

  if (!chain.input) return fill("check-chain", h("h3", {}, "Certificate inputs"), certificates);

  const byId = logsById();
  const scts = plan.scts.map((sct, index) => {
    const log = byId.get(sct.log_id);
    return h(
      "tr",
      {},
      h("td", {}, index + 1),
      h(
        "td",
        {},
        log
          ? logLink(log)
          : tip(h("code", {}, shortId(sct.log_id)), `Log ID\n${sct.log_id}`, { linger: true }),
      ),
      h("td", {}, log?.operator ?? ""),
      h("td", {}, time(sct.timestamp_ms)),
      h(
        "td",
        {},
        sct.miss ? ["none: ", MISS[sct.miss.reason](sct.miss)] : count(sct.files.length, "clubcard file"),
      ),
    );
  });

  // One file can cover several of the SCTs, so the files are counted once each: fewer, often,
  // than the table's rows add up to. Which of them get queried is for the result to say.
  const covering = plan.files.length;
  const planned =
    covering > 0
      ? `This mirror holds ${covering === 1 ? "1 clubcard file" : `${covering} distinct clubcard files`} ` +
        `(${bytes(plan.total_bytes)}) that ${covering === 1 ? "covers" : "cover"} at least one of this certificate's SCTs.`
      : `None of this mirror's ${count(state.overview.files.length, "clubcard file")} covers any of these SCTs.`;

  fill(
    "check-chain",
    h("h3", {}, "Certificate inputs"),
    certificates,
    h("h4", {}, "Derived UPKI Revocation Check Inputs"),
    dl([
      ["Leaf Serial Number (hex)", h("code", {}, chain.input.serial)],
      ["Issuer SubjectPublicKeyInfo SHA-256", h("code", {}, chain.input.issuer_spki_hash)],
    ]),
    scts.length > 0 && [
      h("h4", { id: "check-scts" }, "Leaf Certificate SCTs"),
      // Said in a paragraph rather than a caption, which would scroll sideways with the table.
      h(
        "p",
        { id: "check-scts-note", class: "caption" },
        "Each SCT's log ID and timestamp decide which clubcard files cover the certificate.",
      ),
      scroller(
        h(
          "table",
          { "aria-labelledby": "check-scts", "aria-describedby": "check-scts-note" },
          h(
            "thead",
            {},
            h(
              "tr",
              {},
              ["#", "CT log", "Operator", "SCT timestamp", "Covering clubcard files"].map((title) =>
                h("th", { scope: "col" }, title),
              ),
            ),
          ),
          h("tbody", {}, scts),
        ),
      ),
    ],
    plan.files_unknown > 0 &&
      h(
        "p",
        {},
        `The coverage of ${count(plan.files_unknown, "clubcard file")} could not be read, so some covering files may be missing.`,
      ),
    h("p", {}, planned),
  );
}

/** Downloads each covering file in turn and asks it about the certificate. */
async function runCheck() {
  const { mirror, overview } = state;
  const { chain, plan } = state.check.parsed;
  const run = {
    controller: new AbortController(),
    answers: [],
    verdict: null,
    error: null,
    total: plan.files.length,
  };
  state.check.run = run;
  renderCheckResult();

  try {
    for (const index of plan.files) {
      const file = overview.files[index];
      const data = await mirror.fetchFile(file.filename, { signal: run.controller.signal });
      // A file already downloaded arrives without touching the network, so an abandoned run
      // would not otherwise notice that another check has taken its place.
      if (state.check.run !== run) return;
      const answer = mirror.core("query_filter", { filename: file.filename, input: chain.input }, data);
      run.answers.push({ file, ...answer });
      renderCheckResult();
      // A revocation in any file is final, so the remaining files cannot change the result.
      if (answer.status === "revoked") break;
    }
    run.verdict = mirror.core("aggregate", { statuses: run.answers.map((answer) => answer.status) }).verdict;
  } catch (error) {
    if (run.controller.signal.aborted) return;
    run.error = error.message;
  }
  renderCheckResult();
}

const ANSWER = {
  revoked: "revoked",
  not_revoked: "not revoked",
  not_enrolled: "issuer not enrolled",
  not_covered: "not covered",
};

function renderCheckResult() {
  const { run, parsed } = state.check;
  const { overview } = state;
  if (!parsed) return fill("check-result");
  const result = (...outcome) => fill("check-result", h("h3", {}, "Result"), outcome);

  // What was pasted could not be read, or is nothing a check can speak to.
  const refusal = parsed.error ?? parsed.chain.input_error;
  if (refusal) return result(verdict("unchecked", sentence(refusal)));
  // With no covering file there is nothing to run: the answer is already known.
  if (parsed.plan.files.length === 0) return result(verdict("not_covered", VERDICT.not_covered()));
  if (!run) return fill("check-result");

  const rows = run.answers.map((answer) =>
    h(
      "tr",
      {},
      h("td", {}, fileLink(answer.file.index)),
      h("td", {}, answer.file.head ? time(answer.file.head.watermark_ms) : ""),
      h("td", {}, h("span", { class: `answer ${answer.status}` }, ANSWER[answer.status])),
    ),
  );
  // What the files said: in a word where they agree, and otherwise how many said each thing.
  const said = tally(run.answers, (answer) => ANSWER[answer.status]);
  const summary = said.length === 1 ? said[0][0] : said.map(([text, n]) => `${n} ${text}`).join(", ");
  const answers = h(
    "details",
    { open: run.answers.length <= 12 },
    h(
      "summary",
      {},
      `Clubcard results from checking ${count(run.answers.length, "covering file")}: ${summary}`,
    ),
    scroller(
      h(
        "table",
        {},
        h(
          "thead",
          {},
          h(
            "tr",
            {},
            ["Clubcard file", "Covers up to", "Result"].map((title) => h("th", { scope: "col" }, title)),
          ),
        ),
        h("tbody", {}, rows),
      ),
    ),
  );

  let outcome;
  if (run.error) {
    outcome = verdict("failed", sentence(run.error));
  } else if (run.verdict === null) {
    outcome = h(
      "p",
      {},
      h("progress", { max: run.total, value: run.answers.length }),
      ` Checking… ${run.answers.length} of ${run.total} clubcard files queried.`,
    );
  } else {
    const revokedIn = run.answers.find((answer) => answer.status === "revoked");
    const skipped = run.total - run.answers.length;
    outcome = verdict(
      run.verdict,
      VERDICT[run.verdict]({ run, revokedIn, overview }),
      skipped > 0 &&
        ` The remaining ${count(skipped, "clubcard file")} could not change that and ${skipped === 1 ? "was" : "were"} not queried.`,
    );
  }
  result(outcome, run.answers.length > 0 && answers);
}

/** What each way a check can come out is called, and the mark it is given. */
const VERDICT_TITLE = {
  revoked: ["cross", "Revoked"],
  not_revoked: ["tick", "Not revoked"],
  not_enrolled: ["query", "Unknown"],
  not_covered: ["query", "Not covered"],
  inconsistent: ["bang", "Error"],
  failed: ["bang", "Check failed"],
  unchecked: ["bang", "Cannot be checked"],
};

/** A check's outcome: what it is called, under a seal as the mirror's state is, and what is said of it. */
function verdict(kind, ...said) {
  const [mark, title] = VERDICT_TITLE[kind];
  return [
    h("p", { class: `verdict ${kind}` }, seal(mark), h("strong", {}, title)),
    h("p", { class: "said" }, said),
  ];
}

/** A message from elsewhere as a sentence, whether or not it came with its full stop. */
function sentence(message) {
  return `${message.replace(/\.$/, "")}.`;
}

const VERDICT = {
  revoked: ({ revokedIn }) => [fileLink(revokedIn.file.index), " lists this certificate as revoked."],
  not_revoked: ({ run, overview }) => {
    const covering = run.answers.filter((answer) => answer.status === "not_revoked").length;
    return [
      `${count(covering, "clubcard file")} ${covering === 1 ? "covers" : "cover"} this certificate and none lists it as revoked, as of `,
      time(overview.freshness.watermark_ms),
      ".",
    ];
  },
  not_enrolled: () =>
    "Clubcard files cover this certificate's SCTs, but none has data for its issuer. This says nothing about whether it is revoked.",
  not_covered: () =>
    "None of this mirror's clubcard files covers this certificate. That says nothing about whether it is revoked.",
  inconsistent: () =>
    "Every clubcard file selected for this certificate turned out not to cover it, which should not happen.",
};

// ---------------------------------------------------------------------------------------
// Use this mirror, and where this page's data came from

const UPSTREAM = "https://github.com/rustls/upki";

function renderUse(dataset, base, target) {
  const config = `[${dataset}]\nfetch-url = "${base}"\n`;
  fill(
    target,
    h(
      "p",
      {},
      "upki is typically installed with your distribution's package manager: see the upki project's ",
      h("a", { href: `${UPSTREAM}#packaging` }, "packaging status"),
      ".",
    ),
    h(
      "p",
      {},
      "Point upki at this mirror by setting ",
      h("code", {}, "fetch-url"),
      " in its configuration file:",
    ),
    dataset === "intermediates" &&
      h("p", {}, "Intermediate preloading is opt-in and requires upki 1.0.5 or later."),
    h(
      "div",
      { class: "snippet" },
      h("pre", {}, h("code", {}, config)),
      // Clipboard access exists only in secure contexts, which a mirror on plain HTTP is not.
      navigator.clipboard &&
        h(
          "button",
          {
            type: "button",
            class: "quiet",
            onclick: (event) =>
              navigator.clipboard.writeText(config).then(() => (event.target.textContent = "Copied")),
          },
          "Copy",
        ),
    ),
    h(
      "p",
      {},
      h("code", {}, "upki show-config-path"),
      " prints where that file lives and ",
      h("code", {}, "upki show-config"),
      " prints the configuration in use.",
    ),
    h(
      "p",
      {},
      "Installing upki typically sets up a ",
      h("a", { href: `${UPSTREAM}/tree/main/admin/systemd` }, "systemd timer"),
      " that runs ",
      h("code", {}, "upki fetch"),
      ` every couple of hours. Each run syncs this mirror's contents to the local ${dataset} cache.`,
    ),
  );
}

function renderSources() {
  const loaded = state.overview.log_list;
  const { origin, url, modified_ms, error } = state.mirror.logList;
  let logs;
  if (loaded) {
    logs = [
      `version ${loaded.version ?? "unknown"}, dated `,
      time(loaded.timestamp_ms),
      `, with ${count(loaded.logs, "log")}, read from `,
      origin === "site"
        ? ["this mirror's own copy", modified_ms !== null && [" (last modified ", time(modified_ms), ")"]]
        : `${new URL(url).host} just now`,
      ".",
    ];
  } else {
    logs = error ? `which could not be loaded (${error}).` : "which has not been loaded yet.";
  }

  const { names, error: namesError } = state.mirror.issuerNames;
  let issuers;
  if (names) {
    // The mirror says where its names came from.
    const source = webLink(names.source, (url) => url.host);
    issuers = [
      `Names for ${count(names.issuers, "issuer")} come from `,
      source,
      ", read from this mirror's own copy (fetched ",
      time(names.generated_at_ms),
      "). Any other issuer is shown by its SPKI hash alone.",
    ];
  } else {
    issuers = namesError
      ? `This mirror's issuer names could not be read (${namesError}), so issuers are shown by SPKI hash alone.`
      : "This mirror does not publish issuer names, so issuers are shown by SPKI hash alone.";
  }

  fill(
    "sources",
    h(
      "p",
      {},
      "Log names, operators and states come from ",
      h(
        "a",
        { href: "https://googlechrome.github.io/CertificateTransparency/log_lists.html" },
        "Google's CT log list",
      ),
      ", ",
      logs,
    ),
    h("p", {}, issuers),
  );
}

main();
