// Exercises the built WebAssembly core through the page's own loader and fetch layer,
// against a running `scripts/serve.py`. Everything short of drawing the page.
//
//     node scripts/smoke.mjs [http://127.0.0.1:8080/]

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { loadCore } from "../site/upki-web/core.js";
import { IntermediateMirror, Mirror } from "../site/upki-web/mirror.js";

// The site as scripts/serve.py lays it out, which is how a deployment does.
const site = new URL(process.argv[2] ?? "http://127.0.0.1:8080/");
const core = await loadCore(new URL("upki-web/upki_web.wasm", site));
const mirror = new Mirror(core, new URL("revocation/", site), new URL("upki-web/extra/", site));

// The page says which upki-web it is and where that lives, as the package declares both.
const cargo = readFileSync(new URL("../Cargo.toml", import.meta.url), "utf8");
const declared = (key) => new RegExp(`^${key} = "(.*)"$`, "m").exec(cargo)[1];
assert.equal(core("version"), declared("version"), "the core reports the version in Cargo.toml");
const page = readFileSync(new URL("../site/index.html", import.meta.url), "utf8");
assert.ok(
  page.includes(`href="${declared("repository")}"`),
  "the page links to the repository in Cargo.toml",
);

await mirror.loadManifest();
assert.ok(mirror.files.length > 0, "the manifest lists files");
assert.equal(mirror.overview().freshness.watermark_ms, null, "no coverage is known before heads load");

await Promise.all([mirror.loadHeads(() => {}), mirror.loadLogList(), mirror.loadIssuerNames()]);
const overview = mirror.overview();
assert.deepEqual([...mirror.headFailures], [], "every head was fetched");
assert.equal(overview.manifest.heads_loaded, mirror.files.length, "every head was parsed");
assert.ok(overview.logs.length > 0, "logs are covered");
console.log(
  `${overview.manifest.files} files, ${overview.logs.length} logs, ${overview.freshness.status}, ` +
    `log list from ${mirror.logList.origin ?? "nowhere"}`,
);

// Issuer names are optional: a site publishes them or it does not.
const { names, error: namesError } = mirror.issuerNames;
assert.equal(namesError, null);
console.log(names ? `${names.issuers} issuer names from the site` : "no issuer names on this site");

const intermediates = new IntermediateMirror(core, new URL("intermediates/", site), mirror.extra);
const catalog = await intermediates.loadCatalog();

if (intermediates.manifest?.files.length) {
  const { filename } = intermediates.manifest.files[0];
  const bundle = await intermediates.inspectBundle(filename);
  for (const [fingerprint, cert] of Object.entries(bundle)) {
    assert.equal(fingerprint.slice(0, 2) + ".pem", filename);
    if (catalog) assert.deepEqual(catalog.certificates[fingerprint], cert);
  }
  console.log(
    `${intermediates.manifest.files.length} PEM bundles, ${catalog ? Object.keys(catalog.certificates).length + " cataloged certificates" : "no catalog"}`,
  );
}

// Example certificates are optional as well. Where the site keeps them, the mirror gives each
// the verdict it is an example of, by the steps the page's check takes.
await mirror.loadExamples();
for (const [wanted, pem] of Object.entries(mirror.examples)) {
  const { chain, plan } = core("parse_chain", {}, new TextEncoder().encode(pem));
  const statuses = [];
  for (const index of plan.files) {
    const { filename } = mirror.files[index];
    const bytes = await mirror.fetchFile(filename);
    statuses.push(core("query_filter", { filename, input: chain.input }, bytes).status);
    // A revocation in any file is final, as on the page.
    if (statuses.at(-1) === "revoked") break;
  }
  const { verdict } = core("aggregate", { statuses });
  assert.equal(verdict, wanted, `the mirror answers for the site's ${wanted} example as labelled`);

  // A leaf-only check needs an actual signing key in the preload.
  const leaf = pem.slice(0, pem.indexOf("-----END CERTIFICATE-----") + 25);
  const alone = core("parse_chain", {}, new TextEncoder().encode(leaf)).chain;
  const found = Object.values(catalog?.certificates ?? {}).some(
    (cert) =>
      cert.spki_sha256 === chain.input.issuer_spki_hash && cert.subject === chain.certificates[0].issuer,
  );
  assert.deepEqual(alone.input, found ? chain.input : null);
  assert.equal(alone.preloaded_issuer?.spki_sha256, found ? chain.input.issuer_spki_hash : undefined);
}
const examples = Object.keys(mirror.examples);
console.log(
  examples.length > 0
    ? `examples the mirror answers for as labelled: ${examples.join(", ")}`
    : "no example certificates on this site",
);

// Errors from the core arrive as exceptions, and leave it usable.
assert.throws(() => core("no_such_operation"), /unknown operation/);
assert.throws(() => core("parse_chain", {}, new TextEncoder().encode("not PEM")), /no certificates/);

// Opening a file compares its issuers with the previous file's, reading only the front of each.
const [older, newer] = overview.files.slice(-2);
await Promise.all([mirror.loadIssuers(older.filename), mirror.loadIssuers(newer.filename)]);
const changes = core("issuer_changes", { filename: newer.filename });
assert.equal(changes.previous, older.filename);
assert.equal(
  changes.added.length - changes.removed.length,
  newer.head.issuers - older.head.issuers,
  "the issuers that came and went account for the change in their number",
);
console.log(
  `${newer.filename}: ${changes.added.length} issuers newly enrolled, ${changes.removed.length} no longer`,
);

const smallest = overview.files.reduce((a, b) => (a.size <= b.size ? a : b));
const inspection = core(
  "inspect_file",
  { filename: smallest.filename },
  await mirror.fetchFile(smallest.filename),
);
assert.ok(inspection.hash_ok && inspection.size_ok, "a downloaded file matches the manifest");
assert.equal(
  inspection.sections.reduce((sum, section) => sum + section.bytes, 0),
  smallest.size,
  "the sections account for the whole file",
);
// With names the core attaches them to the issuers it reports, and without it reports hashes.
assert.equal(
  inspection.issuer_blocks.some((block) => block.subject !== null),
  names !== null,
  "issuers are named exactly when the site names them",
);

// The front of a file says as much about its serials as the whole of it does.
const index = await mirror.loadIssuers(smallest.filename);
const serials = (blocks) => blocks.reduce((sum, block) => sum + block.encoded_serials, 0);
assert.equal(index.issuers, inspection.issuers);
assert.equal(index.encoded_serials, serials(inspection.issuer_blocks), "both serial counts agree");
assert.equal(index.inverted_serials, serials(inspection.issuer_blocks.filter((block) => block.inverted)));
console.log(`${smallest.filename}: ${index.issuers} issuers, about ${index.encoded_serials} serials`);
