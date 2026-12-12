import {
  bytes,
  count,
  dl,
  fill,
  h,
  scroller,
  shortId,
  statusPlate,
  table,
  tiles,
  time,
  utcDate,
} from "./format.js";

const link = (kind, id, label) => h("a", { href: `#intermediates/${kind}/${id}` }, label);
const bundleName = (fingerprint) => fingerprint.slice(0, 2) + ".pem";

/** The intermediate dataset has its own manifest, setup instructions and inspection tools. */
export class IntermediatePage {
  constructor(mirror, newestEnrollment) {
    this.mirror = mirror;
    this.newestEnrollment = newestEnrollment;
    this.rows = null;
    this.catalogView = { page: 0, sort: { key: "subject", descending: false } };
    this.bundleView = { page: 0, sort: { key: "filename", descending: false } };
    this.openBundle = null;
    this.search = document.getElementById("catalog-search");
    this.search.addEventListener("input", () => {
      this.catalogView.page = 0;
      this.results();
    });
  }

  async show(hash) {
    let manifest;
    try {
      manifest = await this.mirror.loadManifest();
      if (!manifest) throw new Error("This mirror does not publish an intermediate manifest.");
    } catch (error) {
      fill("intermediate-status", statusPlate("failed"), h("p", { role: "alert" }, error.message));
      return;
    }
    if (hash !== location.hash) return;
    this.status(manifest);
    const [, kind, id] = hash.split("/");
    const bundle = kind === "bundle" && manifest.files.find((file) => file.filename === id);
    if (!this.rows) this.bundles();
    fill("intermediate-detail");
    if (!this.rows) fill("catalog-results", "Loading the certificate catalog…");
    let catalog;
    try {
      catalog = await this.mirror.loadCatalog();
      if (hash !== location.hash) return;
      if (catalog && !this.rows) {
        this.rows = Object.entries(catalog.certificates);
        this.byBundle = new Map();
        for (const row of this.rows) {
          const name = bundleName(row[0]);
          if (!this.byBundle.has(name)) this.byBundle.set(name, []);
          this.byBundle.get(name).push(row);
        }
      }
      if (!catalog)
        fill(
          "catalog-results",
          "This mirror has no certificate catalog. Select a PEM bundle to inspect its certificates.",
        );
    } catch (error) {
      if (hash !== location.hash) return;
      fill(
        "catalog-results",
        `Catalog unavailable: ${error.message}. Select a PEM bundle to inspect it directly.`,
      );
    }
    if (this.rows) {
      this.status(manifest);
      document.getElementById("catalog-controls").hidden = false;
      this.results();
    }

    if (bundle) this.openBundle = id;
    this.bundles(bundle);
    if (kind === "bundle" && !bundle) {
      const error = h("p", { role: "alert" }, "This manifest has no such PEM bundle.");
      document.getElementById("intermediate-bundles").prepend(error);
      error.scrollIntoView({ block: "center" });
    }
    if (!id || !["cert", "key"].includes(kind)) return;
    const detail = document.getElementById("intermediate-detail");
    try {
      const { content, key } = await this.selection(kind, id);
      if (hash !== location.hash) return;
      detail.replaceChildren(...content);
      detail.scrollIntoView({ block: "start" });
      if (key) this.enrollment(detail, key);
    } catch (error) {
      if (hash !== location.hash) return;
      fill("intermediate-detail", h("p", { role: "alert" }, error.message));
      detail.scrollIntoView({ block: "start" });
    }
  }

  async selection(kind, id) {
    if (!/^[a-f0-9]{64}$/.test(id)) throw new Error("Expected a SHA-256 identifier in hex.");
    if (kind === "key") {
      const rows = this.rows?.filter(([, cert]) => cert.spki_sha256 === id);
      const content = [h("h3", {}, "Issuer key"), h("code", {}, id)];
      if (rows) {
        content.push(h("p", {}, count(rows.length, "preloaded certificate")));
        if (rows.length) content.push(certificateTable(rows));
      } else {
        content.push(h("p", {}, "A catalog is needed to look up this key across all bundles."));
      }
      return { key: id, content };
    }

    const records = this.mirror.catalog?.certificates ?? (await this.mirror.inspectBundle(bundleName(id)));
    const cert = records[id];
    if (!cert) throw new Error("This certificate is absent from the intermediate preload.");
    const key = cert.spki_sha256;
    return {
      key,
      content: [
        h("h3", {}, cert.subject),
        dl([
          ["Issuer distinguished name", cert.issuer],
          ["Not before", time(cert.not_before * 1000)],
          ["Not after", time(cert.not_after * 1000)],
          ["Certificate SHA-256 (DER)", h("code", {}, id)],
          ["SubjectPublicKeyInfo SHA-256 (DER)", link("key", key, h("code", {}, key))],
          ["PEM bundle", link("bundle", bundleName(id), bundleName(id))],
        ]),
      ],
    };
  }

  async enrollment(detail, key) {
    const line = h("p", {}, "Reading issuer enrollment from the newest clubcard…");
    detail.append(line);
    try {
      const { filename, enrolled } = await this.newestEnrollment(key);
      line.replaceChildren(
        enrolled ? "Issuer key enrolled in " : "Issuer key absent from ",
        h("a", { href: `#file/${filename}` }, filename),
        " (newest clubcard).",
      );
    } catch (error) {
      line.textContent = `Issuer enrollment unavailable: ${error.message}`;
    }
  }

  status(manifest) {
    const age = Date.now() - manifest.generated_at_ms;
    const total = manifest.files.reduce((n, f) => n + f.size, 0);
    fill(
      "intermediate-status",
      statusPlate(age <= manifest.sync_interval_ms ? "synced" : "lapsed", age),
      tiles([
        [
          h("a", { href: "#intermediates/bundles" }, "PEM bundles"),
          manifest.files.length,
          bytes(total) + " total",
        ],
        [
          h("a", { href: "#intermediates/certificates" }, "Preloaded certificates"),
          this.rows?.length.toLocaleString("en"),
        ],
        ["Distinct public keys", this.mirror.catalog?.keys.toLocaleString("en")],
      ]),
      dl([
        [
          "Manifest",
          [
            h("a", { href: new URL("manifest.json", this.mirror.base) }, "manifest.json"),
            ", written ",
            time(manifest.generated_at_ms),
          ],
        ],
      ]),
    );
  }

  results() {
    const query = this.search.value.trim().toLowerCase();
    const rows = query
      ? this.rows.filter(([fp, cert]) =>
          [fp, cert.spki_sha256, cert.subject, cert.issuer, bundleName(fp)].some((value) =>
            value.toLowerCase().includes(query),
          ),
        )
      : this.rows;
    const total = count(this.rows.length, "preloaded certificate");
    const matches = rows.length === 1 ? "match" : "matches";
    fill(
      "catalog-results",
      pagedTable({
        rows,
        columns: certificateColumns,
        view: this.catalogView,
        pageSize: 40,
        range: (first, last) => {
          if (!query) return rows.length ? `${first}–${last} of ${total}` : total;
          if (!rows.length) return `No matches among ${total}`;
          return `${first}–${last} of ${rows.length.toLocaleString("en")} ${matches} among ${total}`;
        },
      }),
    );
  }

  bundles(reveal) {
    const columns = [
      {
        key: "filename",
        title: "Bundle filename",
        value: (file) => parseInt(file.filename, 16),
        cell: (file) =>
          h(
            "button",
            {
              type: "button",
              "aria-expanded": String(this.openBundle === file.filename),
              onclick: () => {
                this.openBundle = this.openBundle === file.filename ? null : file.filename;
                this.bundles();
                document
                  .getElementById(`intermediates/bundle/${file.filename}`)
                  .querySelector("button")
                  .focus({ preventScroll: true });
              },
            },
            file.filename,
          ),
      },
      {
        key: "size",
        title: "Size",
        numeric: true,
        value: (file) => file.size,
        cell: (file) => bytes(file.size),
      },
    ];
    if (this.byBundle) {
      const number = (file) => this.byBundle.get(file.filename)?.length ?? 0;
      columns.push({
        key: "certificates",
        title: "Certificates",
        numeric: true,
        value: number,
        cell: number,
      });
    }
    const files = this.mirror.manifest.files;
    fill(
      "intermediate-bundles",
      pagedTable({
        columns,
        rows: files,
        view: this.bundleView,
        pageSize: 12,
        reveal,
        range: (first, last) =>
          files.length ? `${first}–${last} of ${count(files.length, "bundle")}` : "0 bundles",
        rowProps: (file) => ({ id: `intermediates/bundle/${file.filename}` }),
        detail: (file) => file.filename === this.openBundle && this.bundleDetail(file),
      }),
    );
  }

  bundleDetail(file) {
    const contents = h("div");
    const show = (rows) =>
      contents.replaceChildren(
        h("h3", {}, count(rows.length, "certificate")),
        ...(rows.length ? [certificateTable(rows)] : []),
      );
    if (this.byBundle) {
      show(this.byBundle.get(file.filename) ?? []);
    } else {
      contents.textContent = "Reading certificates from the PEM bundle…";
      this.mirror.inspectBundle(file.filename).then(
        (records) => show(Object.entries(records)),
        (error) => contents.replaceChildren(h("p", { role: "alert" }, error.message)),
      );
    }
    return h(
      "div",
      {},
      dl([
        ["File", h("a", { href: new URL(file.filename, this.mirror.base) }, "Download PEM bundle")],
        ["Bundle SHA-256", h("code", {}, file.hash)],
      ]),
      contents,
    );
  }
}

const certificateColumns = [
  {
    key: "subject",
    title: "Subject DN",
    wrap: true,
    hint: "Subject distinguished name of the preloaded certificate",
    value: ([, cert]) => cert.subject,
    cell: ([fp, cert]) => link("cert", fp, cert.subject || shortId(fp)),
  },
  {
    key: "issuer",
    title: "Issuer DN",
    wrap: true,
    hint: "Issuer distinguished name recorded in the preloaded certificate",
    value: ([, cert]) => cert.issuer,
    cell: ([, cert]) => cert.issuer,
  },
  {
    key: "expires",
    title: "Expires (UTC)",
    value: ([, cert]) => cert.not_after,
    cell: ([, cert]) => utcDate(cert.not_after * 1000),
  },
  {
    key: "bundle",
    title: "Bundle filename",
    value: ([fp]) => parseInt(fp.slice(0, 2), 16),
    cell: ([fp]) => link("bundle", bundleName(fp), bundleName(fp)),
  },
];

/** The shorter table inside a selected bundle or issuer key. */
function certificateTable(rows) {
  const element = scroller();
  const sort = { key: "subject", descending: false };
  const draw = () =>
    element.replaceChildren(table({ columns: certificateColumns, rows, sort, onSort: draw }));
  draw();
  return element;
}

/** A page of the sorted table. A linked row can request the page that contains it. */
function pagedTable({ rows, view, pageSize, range, reveal, ...options }) {
  const summary = h("span", { role: "status" });
  const controls = h("div", { class: "controls" }, summary);
  const element = scroller();
  const button = (label, step) =>
    h(
      "button",
      {
        type: "button",
        class: "quiet",
        onclick: () => {
          view.page += step;
          draw();
        },
      },
      label,
    );
  const previous = button("Previous", -1);
  const next = button("Next", 1);
  if (rows.length > pageSize) controls.append(previous, next);

  function draw(target) {
    const visibleRows = (sorted) => {
      if (target) view.page = Math.floor(sorted.indexOf(target) / pageSize);
      const start = view.page * pageSize;
      const end = Math.min(start + pageSize, rows.length);
      summary.textContent = range(start + 1, end);
      previous.disabled = start === 0;
      next.disabled = end === rows.length;
      return sorted.slice(start, end);
    };
    const onSort = () => {
      view.page = 0;
      draw();
      element
        .querySelector('th[aria-sort="ascending"] button, th[aria-sort="descending"] button')
        .focus({ preventScroll: true });
    };
    element.replaceChildren(table({ ...options, rows, sort: view.sort, onSort, visibleRows }));
  }
  draw(reveal);
  return [controls, element];
}
