// Fetches a mirror's files and feeds them to the core.
//
// Data arrives in four tiers so the page shows something early and downloads little:
//
// 1. manifest.json (a few KB) lists the files.
// 2. The first few KB of each file hold its coverage table. One range request per file is
//    enough to describe the whole mirror.
// 3. The front of a file as far as its per-issuer index runs, some tens of KB, says which
//    issuers it has data for. It is read when someone opens a file or counts the serials.
// 4. Whole files (tens of MB in total) are fetched only when someone inspects a file or
//    checks a certificate.

/** How much of each file to request for its head. Coverage of ~85 logs needs about 4 KB. */
const HEAD_BYTES = 8192;
const HEAD_CONCURRENCY = 6;

/**
 * Google's CT log list, which gives logs their names, operators and states. The site's own
 * copy is preferred, so that a mirror can serve the whole page without sending its visitors
 * to a third party.
 */
const LOG_LIST = {
  site: "ct-log-list.json",
  live: "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json",
};

/**
 * Names for the issuers that filter files identify only by a hash. They are worked out from
 * some 20 MB of CA certificates, which is no job for a page, so they come from the site or
 * not at all. They are also what lets a certificate be checked without its issuer's: the core
 * finds the issuer's key by the name the certificate gives.
 */
const ISSUER_NAMES = "issuers.json";

/**
 * Certificates to try the check with, by the verdict each is an example of: a certificate and
 * its issuer, as PEM. The site keeps one only while its mirror gives that verdict for it, so
 * a site may have both, one or neither.
 */
const EXAMPLES = { revoked: "example-revoked.pem", not_revoked: "example-not-revoked.pem" };

export class Mirror {
  /**
   * @param {(op: string, params?: object, blob?: Uint8Array) => any} core
   * @param {URL} base the mirror directory, ending in a slash
   * @param {URL} extra where the site keeps extra data for this page, ending in a slash. None
   *   of it is mirror data and all of it is optional: the `upki-web-extra` tool writes it, for
   *   the sites that choose to run that (see extra/src/main.rs).
   */
  constructor(core, base, extra) {
    this.core = core;
    this.base = base;
    this.extra = extra;
    /** The manifest's entries, in manifest order. */
    this.files = [];
    /** Whole files downloaded so far, by filename. */
    this.cache = new Map();
    /**
     * Where the CT log list was found: `{origin: "site" | "live" | null, url, modified_ms, error}`.
     * `modified_ms` is when the site's copy last changed, if that is where it was found and the
     * site's server says.
     */
    this.logList = { origin: null, url: null, modified_ms: null, error: null };
    /**
     * The mirror's issuer names: `{names: {issuers, generated_at_ms, source} | null, error}`.
     * Both are null for a mirror that publishes none.
     */
    this.issuerNames = { names: null, error: null };
    /** Settles once the mirror's issuer names have been read, or found to be absent. */
    this.issuerNamesReady = null;
    /** The site's example certificates as PEM text, by the verdict each is an example of. */
    this.examples = {};
    /** Why a file's head could not be fetched or read, by filename. */
    this.headFailures = new Map();
    /** Reads of files' per-issuer indexes, under way or done, by filename. */
    this.issuerLoads = new Map();
  }

  url(filename) {
    return new URL(filename, this.base);
  }

  async loadManifest() {
    const response = await fetch(this.url("manifest.json"), { cache: "no-cache" });
    if (!response.ok) {
      throw new Error(`no manifest.json at ${this.base} (HTTP ${response.status})`);
    }
    const bytes = new Uint8Array(await response.arrayBuffer());
    this.core("load_manifest", {}, bytes);
    this.files = JSON.parse(new TextDecoder().decode(bytes)).files;
    this.cache.clear();
    this.headFailures.clear();
    this.issuerLoads.clear();
  }

  /**
   * Reads the head of every file. A failure is kept against its file and shows in the page,
   * rather than rejecting.
   * @param {(done: number, total: number) => void} onProgress
   */
  async loadHeads(onProgress) {
    let next = 0;
    let done = 0;
    const worker = async () => {
      while (next < this.files.length) {
        const file = this.files[next++];
        try {
          await this.loadHead(file);
        } catch (error) {
          this.headFailures.set(file.filename, error.message);
        }
        onProgress(++done, this.files.length);
      }
    };
    await Promise.all(Array.from({ length: HEAD_CONCURRENCY }, worker));
  }

  async loadHead(file) {
    // The first request nearly always suffices. If the coverage table is longer, the core
    // says exactly how much it needs, so a second request settles it.
    let length = HEAD_BYTES;
    for (let attempt = 0; attempt < 3; attempt++) {
      const { bytes, complete } = await this.fetchPrefix(file.filename, length);
      const result = this.core("add_head", { filename: file.filename, complete }, bytes);
      if (result.loaded) return;
      length = result.needed;
    }
    throw new Error("the host kept returning less of the file than was asked for");
  }

  /** Fetches the first `length` bytes of a file, and whether that was all of it. */
  async fetchPrefix(filename, length) {
    const response = await fetch(this.url(filename), { headers: { Range: `bytes=0-${length - 1}` } });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);

    if (response.status === 206) {
      const bytes = new Uint8Array(await response.arrayBuffer());
      const total = /\/(\d+)$/.exec(response.headers.get("Content-Range") ?? "")?.[1];
      return { bytes, complete: total ? bytes.length >= Number(total) : bytes.length < length };
    }

    // The host ignored the range and is sending the whole file. Take what is needed from the
    // front of the stream and abandon the rest.
    const reader = response.body.getReader();
    const chunks = [];
    let received = 0;
    let complete = false;
    while (received < length) {
      const { done, value } = await reader.read();
      if (done) {
        complete = true;
        break;
      }
      chunks.push(value);
      received += value.length;
    }
    await reader.cancel();
    return { bytes: concat(chunks, received).subarray(0, length), complete: complete && received <= length };
  }

  /**
   * Reads a file's per-issuer index into the core, once however often it is asked.
   * @param {string} filename
   * @returns {Promise<{issuers: number, encoded_serials: number, inverted_issuers: number, inverted_serials: number}>}
   *   how many issuers the file has data for, and an estimate of the serials it encodes
   */
  loadIssuers(filename) {
    let load = this.issuerLoads.get(filename);
    if (!load) {
      load = this.readIssuers(filename);
      this.issuerLoads.set(filename, load);
      // A failed read is forgotten, so that asking again tries again.
      load.catch(() => this.issuerLoads.delete(filename));
    }
    return load;
  }

  async readIssuers(filename) {
    // Offered nothing, the core says how much of the file its per-issuer index should take,
    // going by the file's head. Only an issuer with exceptions makes it ask again for more.
    let prefix = { bytes: new Uint8Array(), complete: false };
    for (let attempt = 0; attempt < 5; attempt++) {
      const result = this.core("add_issuers", { filename, complete: prefix.complete }, prefix.bytes);
      if (result.loaded) return result;
      prefix = await this.fetchPrefix(filename, result.needed);
    }
    throw new Error("the host kept returning less of the file than was asked for");
  }

  /** Loads the CT log list from wherever it can be found. Never rejects: logs just stay unnamed. */
  async loadLogList() {
    const attempts = [
      ["site", new URL(LOG_LIST.site, this.extra)],
      ["live", LOG_LIST.live],
    ];
    let error = null;
    for (const [origin, url] of attempts) {
      try {
        const response = await fetch(url);
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        this.core("set_log_list", {}, new Uint8Array(await response.arrayBuffer()));
        // When the site last replaced its copy, where its server says. NaN if it does not.
        const modified = Date.parse(response.headers.get("Last-Modified") ?? "");
        this.logList = {
          origin,
          url: String(url),
          modified_ms: origin === "site" && !Number.isNaN(modified) ? modified : null,
          error: null,
        };
        return;
      } catch (cause) {
        error = `${url}: ${cause.message}`;
      }
    }
    this.logList = { origin: null, url: null, modified_ms: null, error };
  }

  /**
   * Loads the mirror's issuer names, if it publishes any. Never rejects: issuers just stay
   * unnamed. Whatever the core reports about issuers after this settles carries their names.
   */
  loadIssuerNames() {
    this.issuerNamesReady ??= (async () => {
      try {
        const response = await fetch(new URL(ISSUER_NAMES, this.extra));
        // Most sites have no such file, which is not worth reporting.
        if (response.status === 404) return;
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const names = this.core("set_issuer_names", {}, new Uint8Array(await response.arrayBuffer()));
        this.issuerNames = { names, error: null };
      } catch (cause) {
        this.issuerNames = { names: null, error: cause.message };
      }
    })();
    return this.issuerNamesReady;
  }

  /**
   * Loads the site's example certificates, if it keeps any. Never rejects: an example that is
   * absent or unreadable is one the page does not offer.
   */
  async loadExamples() {
    const load = async (file) => {
      const response = await fetch(new URL(file, this.extra));
      if (!response.ok) return null;
      const pem = await response.text();
      // A host may answer for a missing file with a page of its own. An example is only what
      // the core can draw check inputs from.
      const { chain } = this.core("parse_chain", {}, new TextEncoder().encode(pem));
      return chain.input ? pem : null;
    };
    const examples = {};
    for (const [verdict, file] of Object.entries(EXAMPLES)) {
      const pem = await load(file).catch(() => null);
      if (pem !== null) examples[verdict] = pem;
    }
    this.examples = examples;
  }

  overview() {
    return this.core("overview", { now_ms: Date.now() });
  }

  /**
   * Downloads a whole file, once.
   * @param {string} filename
   * @param {{signal?: AbortSignal, onProgress?: (received: number) => void}} options
   * @returns {Promise<Uint8Array>}
   */
  async fetchFile(filename, { signal, onProgress } = {}) {
    const cached = this.cache.get(filename);
    if (cached) return cached;

    const response = await fetch(this.url(filename), { signal });
    if (!response.ok) throw new Error(`${filename}: HTTP ${response.status}`);
    const reader = response.body.getReader();
    const chunks = [];
    let received = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      received += value.length;
      onProgress?.(received);
    }
    const bytes = concat(chunks, received);
    this.cache.set(filename, bytes);
    return bytes;
  }
}

function concat(chunks, length) {
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return bytes;
}

/** The intermediate manifest is independent of the clubcard manifest. Its optional catalog
 * is loaded on demand and describes all issuers, so checking a leaf never requests its issuer. */
export class IntermediateMirror {
  constructor(core, base, extra) {
    this.core = core;
    this.base = base;
    this.extra = extra;
    this.manifest = null;
    this.catalog = null;
    this.bundleLoads = new Map();
  }

  loadManifest() {
    return (this.manifestLoad ??= this.readManifest().catch((error) => {
      this.manifestLoad = null;
      throw error;
    }));
  }

  async readManifest() {
    const url = new URL("manifest.json", this.base);
    const response = await fetch(url, { cache: "no-cache" });
    if (response.status === 404 || response.status === 410) return null;
    if (!response.ok) throw new Error(`Could not read ${url} (HTTP ${response.status})`);
    this.manifest = this.core("load_intermediate_manifest", {}, new Uint8Array(await response.arrayBuffer()));
    return this.manifest;
  }

  inspectBundle(filename) {
    if (!this.bundleLoads.has(filename)) {
      this.bundleLoads.set(
        filename,
        this.readBundle(filename).catch((error) => {
          this.bundleLoads.delete(filename);
          throw error;
        }),
      );
    }
    return this.bundleLoads.get(filename);
  }

  async readBundle(filename) {
    if (!this.manifest?.files.some((file) => file.filename === filename))
      throw new Error("Unknown PEM bundle");
    const response = await fetch(new URL(filename, this.base), { cache: "no-cache" });
    if (!response.ok) throw new Error(`Could not read ${filename} (HTTP ${response.status})`);
    return this.core("inspect_bundle", { filename }, new Uint8Array(await response.arrayBuffer()));
  }

  loadCatalog() {
    return (this.catalogLoad ??= this.readCatalog().catch((error) => {
      this.catalogLoad = null;
      throw error;
    }));
  }

  async readCatalog() {
    if (!(await this.loadManifest())) return null;
    const url = new URL("intermediates.json", this.extra);
    const response = await fetch(url, { cache: "no-cache" });
    if (response.status === 404 || response.status === 410) return null;
    if (!response.ok) throw new Error(`Could not read ${url} (HTTP ${response.status})`);
    this.catalog = this.core("set_intermediate_catalog", {}, new Uint8Array(await response.arrayBuffer()));
    return this.catalog;
  }
}
