# upki-web

> [!WARNING]
> This is fully unreviewed LLM slop. Use at your own risk.

A landing page for a [upki](https://github.com/rustls/upki) revocation mirror. Served from
the mirror's own site, it shows when the mirror last synced, how to use it, which CT logs it
covers and how far, what each clubcard file holds, and whether a given certificate is revoked.

## Try it

```console
nix develop
just dev
```

`just dev` builds the WebAssembly core, copies a mirror into `./mirror` if there is none, and
serves the page at <http://127.0.0.1:8080/>. Without Nix you need Rust 1.88 with the
`wasm32-unknown-unknown` target, `wasm-opt`, `just` and Python 3, plus Node.js and prettier
for the checks.

| Recipe | Does |
| --- | --- |
| `just check` | format check, clippy, tests and a release build |
| `just smoke` | runs the built core through the page's loader and fetch code, in Node |
| `just fetch-mirror [--url URL]` | brings `./mirror` up to date, from <https://upki.revoked.ca/revocation/> unless told otherwise |
| `just install DIR [MIRROR]` | installs the page into a web root |

## Deploying

The page is static files, and nothing runs beside it:

```
index.html
upki-web/                app.js charts.js core.js format.js mirror.js style.css
  fonts/                 Ubuntu, Ubuntu Sans and their licence
  upki_web.wasm
  extra/                 optional, written by upki-web-extra
revocation/              the mirror: manifest.json and the clubcard files
```

`index.html` says where the mirror is, relative to itself:

```html
<meta name="upki-mirror" content="revocation/" />
```

`just install DIR [MIRROR]` builds the files into `DIR` with that setting (`./` for a page
inside the mirror directory). `nix build .#site` builds them as a package, and
`site.override { mirror = "..."; }` changes the setting.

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
| Issuer names | `upki-web/extra/issuers.json` | issuers are shown by hash, and a check needs the issuer's certificate |
| A revoked example and one that is not | `upki-web/extra/example-revoked.pem`, `example-not-revoked.pem` | no example is offered |

`upki-web-extra` (in `extra/`, or `nix build .#upki-web-extra`) writes them all, and is meant
to run from a timer:

```console
upki-web-extra /srv/upki/revocation /srv/upki/upki-web/extra
```

It fetches Google's CT log list on every run (120 kB), and CCADB's 21 MB report of CA
certificates only when the mirror covers an issuer it has no name for yet. For the examples
it asks CAs' test websites for the certificates they serve and runs the page's check on each
against the mirror's files. An example file exists only while the mirror gives the answer it
is an example of. The tool reads the mirror's files and writes none of them.

## How it works

The page downloads as little as it can:

1. `manifest.json`.
2. The first 8 kB of each file, by range request. That is its coverage table, and describes
   the whole mirror in under 1 MB.
3. The front of a file as far as its per-issuer index (about 57 kB), when someone opens a
   file or counts serials.
4. Whole files, only to inspect one or check a certificate.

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
