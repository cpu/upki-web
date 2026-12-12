#!/usr/bin/env python3
"""Serves the landing page and a mirror directory the way a site would.

The site directory is the root, so index.html and the page's scripts are where a deployment
has them, and the mirror directory appears under /revocation/, where index.html says to look
for it. Nothing is cached, so a reload always shows the current sources.
"""

import argparse
import re
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


# Where the mirror directory appears. It matches the `upki-mirror` setting in site/index.html.
MIRROR_PREFIX = "/revocation/"


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, site: Path, mirror: Path, intermediates: Path, ranges: bool, **kwargs):
        self.site = site
        self.datasets = {MIRROR_PREFIX: mirror, "/intermediates/": intermediates}
        self.ranges = ranges
        super().__init__(*args, directory=str(site), **kwargs)

    def translate_path(self, path: str) -> str:
        for prefix, directory in self.datasets.items():
            if path.startswith(prefix):
                self.directory = str(directory)
                return super().translate_path("/" + path[len(prefix) :])
        self.directory = str(self.site)
        return super().translate_path(path)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_GET(self) -> None:
        # The page reads the head of each filter file with a single `bytes=0-N` range, which
        # http.server does not implement.
        match = re.fullmatch(r"bytes=(\d+)-(\d*)", self.headers.get("Range", ""))
        path = Path(self.translate_path(self.path))
        if not (self.ranges and match and path.is_file()):
            return super().do_GET()

        size = path.stat().st_size
        start = int(match[1])
        end = min(int(match[2]) if match[2] else size - 1, size - 1)
        if start > end:
            self.send_response(416)
            self.send_header("Content-Range", f"bytes */{size}")
            self.end_headers()
            return

        self.send_response(206)
        self.send_header("Content-Type", self.guess_type(str(path)))
        self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Content-Length", str(end - start + 1))
        self.end_headers()
        with path.open("rb") as file:
            file.seek(start)
            self.wfile.write(file.read(end - start + 1))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--site", default="site", type=Path, help="the landing page's files")
    parser.add_argument("--mirror", default="mirror", type=Path, help="a mirror directory")
    parser.add_argument("--intermediates", default="intermediates", type=Path, help="intermediate PEM mirror")
    parser.add_argument("--port", default=8080, type=int)
    parser.add_argument(
        "--no-ranges",
        action="store_true",
        help="ignore Range headers, like a host that does not support them",
    )
    args = parser.parse_args()

    if not (args.mirror / "manifest.json").is_file():
        print(f"{args.mirror} has no manifest.json, so it is not a mirror directory", file=sys.stderr)
        return 1

    handler = partial(Handler, site=args.site, mirror=args.mirror, intermediates=args.intermediates, ranges=not args.no_ranges)
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler) as server:
        print(f"serving {args.site} at http://127.0.0.1:{args.port}/, with {args.mirror} under {MIRROR_PREFIX}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
