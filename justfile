set shell := ["bash", "-euo", "pipefail", "-c"]

wasm := "target/wasm32-unknown-unknown/release/upki_web.wasm"
# The WebAssembly features rustc's wasm32-unknown-unknown target enables by default.
wasm_features := "--enable-bulk-memory --enable-bulk-memory-opt --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int --enable-reference-types --enable-multivalue"

default:
    @just --list

# Compile the core to site/upki-web/upki_web.wasm, with paths under the builder's home written as ~
build:
    CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang}" AR_wasm32_unknown_unknown="${AR_wasm32_unknown_unknown:-llvm-ar}" RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${HOME:-/nonexistent}=~" cargo build --release --target wasm32-unknown-unknown
    wasm-opt -Os {{wasm_features}} --strip-debug --strip-producers {{wasm}} -o site/upki-web/upki_web.wasm
    @ls -l site/upki-web/upki_web.wasm >&2

# Format, lint, test, and build
check:
    cargo fmt --all --check
    prettier --check site scripts/*.mjs
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    just build

# Format the Rust and the page's scripts
fmt:
    cargo fmt --all
    prettier --write site scripts/*.mjs

# Run the built core through the page's loader and fetch layer, against ./mirror
smoke port="8089": build
    #!/usr/bin/env bash
    set -euo pipefail
    test -f mirror/manifest.json || just fetch-mirror
    python3 scripts/serve.py --port {{port}} >/dev/null 2>&1 &
    trap 'kill $!' EXIT
    sleep 1
    node scripts/smoke.mjs http://127.0.0.1:{{port}}/

# Bring ./mirror up to date with a mirror to develop against: `--url URL` for one other than the default
fetch-mirror *args:
    python3 scripts/fetch_mirror.py --out mirror --intermediates-out intermediates {{args}}
    # The extra data is optional, so a source of it being down does not fail the copy.
    -just extra

# Fetch the optional extra data the page can use (CT log names, issuer names, example certificates) for ./mirror
extra:
    cargo run --quiet --package upki-web-extra -- mirror site/upki-web/extra

# Serve the page at http://127.0.0.1:8080/, with ./mirror under /revocation/
dev port="8080": build
    @test -f mirror/manifest.json || just fetch-mirror
    python3 scripts/serve.py --port {{port}}

# Install the page into a web root, whose mirror directory is at `mirror` relative to it
install dir mirror="revocation/" intermediates="intermediates/": build
    mkdir -p {{quote(dir)}}/upki-web
    sed \
        -e "s|<meta name=\"upki-mirror\" content=\"[^\"]*\"|<meta name=\"upki-mirror\" content=\"$(printf '%s' {{quote(mirror)}} | sed 's/[&|\\]/\\&/g')\"|" \
        -e "s|<meta name=\"upki-intermediates\" content=\"[^\"]*\"|<meta name=\"upki-intermediates\" content=\"$(printf '%s' {{quote(intermediates)}} | sed 's/[&|\\]/\\&/g')\"|" site/index.html > {{quote(dir)}}/index.html
    grep -qF 'name="upki-mirror" content="'{{quote(mirror)}}'"' {{quote(dir)}}/index.html
    cp site/upki-web/*.js site/upki-web/*.css site/upki-web/upki_web.wasm {{quote(dir)}}/upki-web/
    cp -r site/upki-web/fonts {{quote(dir)}}/upki-web/
