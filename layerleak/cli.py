"""Command-line entry point for LayerLeak."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .report import sarif_report, text_report
from .scanner import scan_image


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="layerleak",
        description="Find secrets left in Docker/OCI image layers — including files "
                    "that were 'deleted' in a later layer but still live in an earlier one.",
    )
    p.add_argument("image", help="path to a `docker save` image tarball (.tar)")
    p.add_argument("-f", "--format", choices=["text", "sarif"], default="text",
                   help="output format (default: text)")
    p.add_argument("-o", "--output", help="write report to this file instead of stdout")
    p.add_argument("--fail-on", choices=["any", "deleted", "never"], default="deleted",
                   help="exit non-zero when: any finding / only recoverable-deleted "
                        "secrets (default) / never")
    p.add_argument("--version", action="version", version=f"layerleak {__version__}")
    args = p.parse_args(argv)

    try:
        scan = scan_image(args.image)
    except (FileNotFoundError, ValueError) as e:
        print(f"layerleak: error: {e}", file=sys.stderr)
        return 2

    out = sarif_report(scan) if args.format == "sarif" else text_report(scan)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    else:
        try:
            print(out)
        except UnicodeEncodeError:  # Windows consoles
            sys.stdout.buffer.write(out.encode("utf-8", "replace") + b"\n")

    if args.fail_on == "never":
        return 0
    if args.fail_on == "deleted":
        return 1 if scan.deleted_secret_count else 0
    return 1 if scan.results else 0


if __name__ == "__main__":
    raise SystemExit(main())
