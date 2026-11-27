#!/usr/bin/env python3
"""Copies a upki revocation mirror into a local directory, for developing against.

Downloads manifest.json and every file it lists, checking each against the manifest's SHA-256.
Run it again whenever the copy should be brought up to date: files already present and intact
are kept, and files the manifest no longer lists are removed.
"""

import argparse
import hashlib
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DEFAULT_MIRROR = "https://upki.revoked.ca/revocation/"


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "upki-web-dev"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def sync_file(base: str, out: Path, entry: dict) -> str:
    path = out / entry["filename"]
    if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == entry["hash"]:
        return "kept"
    data = fetch(base + entry["filename"])
    if hashlib.sha256(data).hexdigest() != entry["hash"]:
        raise ValueError(f"{entry['filename']}: SHA-256 does not match the manifest")
    path.write_bytes(data)
    return "fetched"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=DEFAULT_MIRROR, help="mirror to copy (default: %(default)s)")
    parser.add_argument("--out", default="mirror", type=Path, help="directory to copy it into")
    args = parser.parse_args()

    base = args.url if args.url.endswith("/") else args.url + "/"
    args.out.mkdir(parents=True, exist_ok=True)

    manifest_bytes = fetch(base + "manifest.json")
    files = json.loads(manifest_bytes)["files"]
    for entry in files:
        # The names come from the network and are about to become paths.
        if Path(entry["filename"]).name != entry["filename"] or entry["filename"] in (".", ".."):
            raise ValueError(f"refusing manifest filename {entry['filename']!r}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda entry: sync_file(base, args.out, entry), files))
    # Written last, so an interrupted run never leaves a manifest naming files that are absent.
    (args.out / "manifest.json").write_bytes(manifest_bytes)

    listed = {entry["filename"] for entry in files}
    stale = [p for p in args.out.iterdir() if p.suffix in (".filter", ".delta") and p.name not in listed]
    for path in stale:
        path.unlink()

    total = sum(entry["size"] for entry in files)
    print(
        f"{args.out}: {len(files)} files, {total / 1e6:.1f} MB "
        f"({results.count('fetched')} fetched, {results.count('kept')} kept, {len(stale)} removed)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
