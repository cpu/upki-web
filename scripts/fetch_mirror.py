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
import urllib.error
import urllib.request
from urllib.parse import urljoin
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


def sync(base: str, out: Path, suffixes: tuple[str, ...]) -> None:
    base = base.rstrip("/") + "/"
    manifest_bytes = fetch(base + "manifest.json")
    out.mkdir(parents=True, exist_ok=True)
    files = json.loads(manifest_bytes)["files"]
    for entry in files:
        # The names come from the network and are about to become paths.
        if Path(entry["filename"]).name != entry["filename"] or entry["filename"] in (".", ".."):
            raise ValueError(f"refusing manifest filename {entry['filename']!r}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda entry: sync_file(base, out, entry), files))
    # Written last, so an interrupted run never leaves a manifest naming files that are absent.
    (out / "manifest.json").write_bytes(manifest_bytes)

    listed = {entry["filename"] for entry in files}
    stale = [p for p in out.iterdir() if p.suffix in suffixes and p.name not in listed]
    for path in stale:
        path.unlink()

    total = sum(entry["size"] for entry in files)
    print(
        f"{out}: {len(files)} files, {total / 1e6:.1f} MB "
        f"({results.count('fetched')} fetched, {results.count('kept')} kept, {len(stale)} removed)"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=DEFAULT_MIRROR, help="revocation mirror to copy")
    parser.add_argument("--out", default="mirror", type=Path, help="revocation output directory")
    parser.add_argument("--intermediates-url", help="PEM mirror (default: sibling of revocation/)")
    parser.add_argument("--intermediates-out", type=Path, help="also copy the intermediate mirror here")
    args = parser.parse_args()
    sync(args.url, args.out, (".filter", ".delta"))
    if args.intermediates_out:
        url = args.intermediates_url or urljoin(args.url.rstrip("/") + "/", "../intermediates/")
        try:
            sync(url, args.intermediates_out, (".pem",))
        except urllib.error.HTTPError as error:
            if error.code not in (404, 410) or error.url != url.rstrip("/") + "/manifest.json" or args.intermediates_url:
                raise
            (args.intermediates_out / "manifest.json").unlink(missing_ok=True)
            print(f"No intermediate manifest at {url}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
