// Finds certificates to paste into the page's "Check certificate revocation" form.
//
//     node scripts/sample_certs.mjs [not-revoked | revoked] [--mirror DIR]
//
// Fetches the certificate and its issuer from websites kept for testing how clients treat
// certificates, runs the page's own check on each against a mirror directory, and prints the
// first of each kind that the mirror answers as wanted. The PEM goes to standard output and
// everything else to standard error, so one sample can go straight to the clipboard:
//
//     node scripts/sample_certs.mjs revoked | wl-copy
//
// Samples are looked up on every run because none stays good for long. Some of these
// certificates are replaced every few days, and a new one comes out as "not covered" or "not
// revoked" until the mirror's files catch up with it. That is also why each is checked here
// first: the answer depends on the mirror's files as much as on the certificate.

import { readFile } from "node:fs/promises";
import path from "node:path";
import tls from "node:tls";
import { parseArgs } from "node:util";

import { instantiateCore } from "../site/upki-web/core.js";

const USAGE = "usage: sample_certs.mjs [not-revoked | revoked] [--mirror DIR]";

/** Websites to try for each kind of sample, most preferred first. */
const SITES = {
  "not-revoked": [
    "valid.x1.test-certs.letsencrypt.org",
    "valid.x2.test-certs.letsencrypt.org",
    "test-dv-rsa.ssl.com",
    "valid.r6.roots.globalsign.com",
    "good.gtsr1.demosite.pki.goog",
  ],
  revoked: [
    "revoked.x1.test-certs.letsencrypt.org",
    "revoked.x2.test-certs.letsencrypt.org",
    // Also from Let's Encrypt, but valid for 90 days where its own test sites' are for a week.
    "revoked.badssl.com",
    "revoked-rsa-dv.ssl.com",
    "revoked.r6.roots.globalsign.com",
    "revoked.gtsr1.demosite.pki.goog",
  ],
};

/** The verdict a mirror must give a certificate for it to serve as each kind of sample. */
const WANTED = { "not-revoked": "not_revoked", revoked: "revoked" };

/** How much of a file to offer as its head at first, like the page's range request. */
const HEAD_BYTES = 8192;

/**
 * Loads a mirror directory into the page's core.
 * @returns {Promise<(pem: string) => {chain: object, plan: object, verdict: string | null, consulted: number}>}
 *   a function that checks a certificate and its issuer against that mirror
 */
async function openMirror(dir) {
  const core = await instantiateCore(
    await readFile(new URL("../site/upki-web/upki_web.wasm", import.meta.url)),
  );
  const manifest = await readFile(path.join(dir, "manifest.json"));
  core("load_manifest", {}, manifest);

  // In manifest order, which is how a check plan refers to files.
  const files = [];
  for (const { filename } of JSON.parse(manifest.toString()).files) {
    const bytes = await readFile(path.join(dir, filename));
    try {
      let length = HEAD_BYTES;
      for (;;) {
        const complete = length >= bytes.length;
        const result = core("add_head", { filename, complete }, bytes.subarray(0, length));
        if (result.loaded) break;
        length = result.needed;
      }
    } catch (error) {
      throw new Error(`${path.join(dir, filename)}: ${error.message}`);
    }
    files.push({ filename, bytes });
  }

  return function check(pem) {
    const { chain, plan } = core("parse_chain", {}, new TextEncoder().encode(pem));
    if (!chain.input) return { chain, plan, verdict: null, consulted: 0 };

    const statuses = [];
    for (const index of plan.files) {
      const { filename, bytes } = files[index];
      const { status } = core("query_filter", { filename, input: chain.input }, bytes);
      statuses.push(status);
      // A revocation in any file is final, as on the page.
      if (status === "revoked") break;
    }
    const { verdict } = core("aggregate", { statuses });
    return { chain, plan, verdict, consulted: statuses.length };
  };
}

/** Fetches the certificate a website serves, followed by the one that issued it, as PEM. */
function fetchChain(host) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host, servername: host, port: 443, timeout: 10_000 }, () => {
      const certificate = socket.getPeerX509Certificate();
      const issuer = certificate.issuerCertificate;
      socket.destroy();
      if (issuer) resolve(`${certificate}${issuer}`);
      else reject(new Error("the site sent no issuer certificate"));
    });
    socket.once("timeout", () => socket.destroy(new Error("no answer within 10 seconds")));
    socket.once("error", reject);
  });
}

/** Why a certificate will not do as a sample, given the result of checking it. */
function shortfall({ chain, plan, verdict }) {
  if (verdict === null) return `it cannot be checked: ${chain.input_error}`;
  const answer = `the mirror answers "${verdict.replace("_", " ")}"`;
  if (verdict !== "not_covered") return answer;
  const reasons = new Set(plan.scts.map((sct) => sct.miss?.reason));
  if (reasons.has("too_new")) return `${answer}: the certificate is newer than the mirror's coverage`;
  if (reasons.has("log_not_covered")) return `${answer}: the mirror does not cover the certificate's logs`;
  return answer;
}

/** Tries the sites for one kind of sample in turn, and prints the first that the mirror agrees with. */
async function findSample(kind, check) {
  for (const host of SITES[kind]) {
    let pem;
    try {
      pem = await fetchChain(host);
    } catch (error) {
      console.error(`Skipping ${host}: could not fetch its certificate: ${error.message}`);
      continue;
    }
    const result = check(pem);
    if (result.verdict !== WANTED[kind]) {
      console.error(`Skipping ${host}: ${shortfall(result)}`);
      continue;
    }

    const [certificate] = result.chain.certificates;
    const date = (ms) => new Date(ms).toISOString().slice(0, 10);
    const heading = kind === "revoked" ? "Revoked" : "Not revoked";
    console.error(`${heading}: ${host}`);
    console.error(`  Issuer: ${certificate.issuer}`);
    console.error(`  Valid: ${date(certificate.not_before_ms)} to ${date(certificate.not_after_ms)}`);
    console.error(`  Files consulted: ${result.consulted} of the ${result.plan.files.length} that cover it`);
    process.stdout.write(pem);
    return true;
  }
  console.error(`No ${kind} sample: none of the ${SITES[kind].length} sites tried gave one.`);
  return false;
}

async function main() {
  let args;
  try {
    args = parseArgs({
      options: { mirror: { type: "string", default: "mirror" }, help: { type: "boolean", short: "h" } },
      allowPositionals: true,
    });
  } catch (error) {
    throw new Error(`${error.message}\n${USAGE}`);
  }
  const { values, positionals } = args;
  if (values.help) return console.log(USAGE);
  const kinds = positionals.length > 0 ? positionals : Object.keys(SITES);
  const unknown = kinds.find((kind) => !(kind in SITES));
  if (unknown !== undefined)
    throw new Error(`there is no ${JSON.stringify(unknown)} kind of sample\n${USAGE}`);

  const check = await openMirror(values.mirror);
  for (const [index, kind] of kinds.entries()) {
    if (index > 0) console.error();
    if (!(await findSample(kind, check))) process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
