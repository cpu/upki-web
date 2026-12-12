# upki-web

> [!WARNING]
> This is fully unreviewed LLM slop. Use at your own risk.

A landing page for an [upki](https://github.com/rustls/upki) data mirror. Revocation opens by
default, with CT log coverage, clubcard inspection and a certificate checker. On a mirror
that also publishes intermediate CA certificates, the Intermediates tab shows the last sync,
client configuration and PEM bundles. A searchable catalog links each certificate and issuer
key to the newest clubcard's enrollment.

## Try it

```console
nix develop
just dev
```

`just dev` builds the WebAssembly core, fetches the datasets if there is no local revocation mirror, and
serves the page at <http://127.0.0.1:8080/>. Without Nix you need Rust 1.88 with the
`wasm32-unknown-unknown` target, `clang` with its WebAssembly target, `llvm-ar`, `wasm-opt`, `just` and Python 3, plus Node.js and prettier
for the checks.

| Recipe | Does |
| --- | --- |
| `just check` | format check, clippy, tests and a release build |
| `just smoke` | runs the built core through the page's loader and fetch code, in Node |
| `just fetch-mirror [--url URL]` | updates the clubcards in `./mirror` and the optional PEM bundles in `./intermediates` from upki.revoked.ca by default |
| `just install DIR [MIRROR [INTERMEDIATES]]` | installs the page into a web root |

Run `just fetch-mirror` to add intermediates to an existing development checkout. Use
`--intermediates-url URL` when the PEM mirror lives somewhere other than the sibling
`intermediates/` directory.

## Deploying

The page is static files, and nothing runs beside it:

```
index.html
upki-web/                app.js charts.js core.js format.js intermediates.js mirror.js style.css
  fonts/                 Ubuntu, Ubuntu Sans and their licence
  upki_web.wasm
  extra/                 optional, written by upki-web-extra
revocation/              revocation manifest.json and clubcard files
intermediates/           optional intermediate manifest.json and PEM bundles
```

`index.html` says where the mirror is, relative to itself:

```html
<meta name="upki-mirror" content="revocation/" />
<meta name="upki-intermediates" content="intermediates/" />
```

`just install DIR [MIRROR [INTERMEDIATES]]` builds the files into `DIR` with that setting (`./` for a page
inside the mirror directory). `nix build .#site` builds them as a package, and
`site.override { mirror = "..."; intermediates = "..."; }` sets the directories independently.
An empty intermediates setting disables discovery. Otherwise the page probes its manifest and
shows the second tab when the dataset is present.

The page runs under this Content-Security-Policy. The Google address is needed only by a
site that does not serve its own CT log list (see below):

```
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src data:; connect-src 'self' https://www.gstatic.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

## Extra data

Clubcard files name CT logs and issuers only by hash. The page takes names from the site if
it has them, and example certificates for its check:

| | From the site | Otherwise |
| --- | --- | --- |
| CT log names, operators and states | `upki-web/extra/ct-log-list.json` | fetched from Google by each visitor |
| Issuer names | `upki-web/extra/issuers.json` | issuers are shown by SPKI hash |
| Preloaded certificate metadata and public keys | `upki-web/extra/intermediates.json` | inspect individual PEM bundles and supply the issuer for a revocation check |
| A revoked example and one that is not | `upki-web/extra/example-revoked.pem`, `example-not-revoked.pem` | no example is offered |

`upki-web-extra` (in `extra/`, or `nix build .#upki-web-extra`) writes them all, and is meant
to run from a timer:

```console
upki-web-extra /srv/upki/revocation /srv/upki/upki-web/extra
```

With that invocation the tool discovers `/srv/upki/intermediates/manifest.json`. Use
`--intermediates-dir DIR` for a different layout. It reads the bundles in the manifest,
checks their sizes and SHA-256 hashes and writes the catalog atomically. A refreshed
manifest with identical bundle hashes can reuse the same catalog.

Issuer display names come first from the preload, then from previously published names.
The tool fetches CCADB's broader CA report when covered issuer keys still need names.
It also refreshes Google's CT log list (about 120 kB). For the examples
it asks CAs' test websites for the certificates they serve and runs the page's check on each
against the mirror's files. An example file exists only while the mirror gives the answer it
is an example of. The tool reads the mirror's files and writes none of them.

## How it works

The revocation tab reads its data in stages:

1. `manifest.json`.
2. The first 8 kB of each file, by range request. That is its coverage table, and describes
   the whole mirror in under 1 MB.
3. The front of a file as far as its per-issuer index (about 57 kB), when someone opens a
   file or counts serials.
4. Whole files, only to inspect one or check a certificate.

Opening Intermediates reads its manifest and the optional catalog. Inspecting a bundle
without a matching catalog downloads and checks that bundle. A certificate's SHA-256
fingerprint identifies its DER encoding and its first byte identifies the PEM bundle.
Several certificates can have the same SPKI hash. That hash links the certificates to the
issuer index in a clubcard. Enrollment describes certificates issued under that key.

The checker verifies the leaf signature with a supplied issuer or a public key from the
catalog. The catalog download is the same for every leaf. Subjects, serials and pasted PEM
stay in the browser. If no signing key can be established, the checker asks for the issuer
certificate. Path building, trust anchors, time and hostname validation belong to the TLS
verifier.

Parsing and nearly every decision are in Rust (`src/`), compiled to WebAssembly and tested
with `cargo test`. The JavaScript (`site/`) fetches bytes and renders answers. The boundary is
four exported functions and one import: `core.js` is all the glue, and `src/session.rs` lists
the operations. Filter queries use `clubcard-crlite` and check inputs come from
`rustls-webpki`, as in upki, which does not itself build for WebAssembly yet.

The page says when the mirror last synced, which is the time upki's mirror tool writes into
`manifest.json` after copying everything its source lists. It never calls a mirror up to
date: a mirror's own files cannot show whether its source has published since.

The look is that of upki's own pages: one stylesheet and two fonts,
[Ubuntu and Ubuntu Sans](https://design.ubuntu.com/font), served from the site, with no
framework and no build step. It is light or dark as the visitor's system asks, works on
phones, and needs Chrome 111, Firefox 121 or Safari 16.4.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

The fonts in `site/upki-web/fonts/` are under a different licence, the
[Ubuntu Font Licence 1.0](site/upki-web/fonts/UFL.txt), a copy of which is installed with them.
