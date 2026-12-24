"""Build Hypothesis UTF-8 charmap cache in a short-lived process before xdist workers start."""

from __future__ import annotations

import sys

from hypothesis.internal.charmap import charmap_file, intervals_from_codec


def main() -> None:
    intervals_from_codec("utf-8")
    if not charmap_file("codec-v2-utf-8").is_file():
        print("Hypothesis UTF-8 cache unavailable; workers will build it locally", file=sys.stderr)


if __name__ == "__main__":
    main()
