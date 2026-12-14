"""Command line interface: ``alvand`` / ``python -m alvand_engine``.

Usage:

    alvand scan <file>        scan one file, print the standard JSON report
    alvand hash <file>        print the SHA-256 of one file
    alvand version            print the engine version

Exit codes: 0 = scan completed, 1 = scan failed, 2 = usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import Config
from .errors import AlvandError
from .rust_bridge import inspect_file
from .scanner import Scanner


def _cmd_scan(args: argparse.Namespace) -> int:
    config = Config(db_path=args.db)
    report = Scanner(config).scan(args.path)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "COMPLETED" else 1


def _cmd_hash(args: argparse.Namespace) -> int:
    try:
        info = inspect_file(Path(args.path))
    except AlvandError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(info["sha256"])
    return 0


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"alvand-engine {__version__}")
    return 0


def _cmd_collect(args: argparse.Namespace) -> int:
    from alvand_engine.intel import base as intel_base
    from alvand_engine.intel import feodo, malwarebazaar, threatfox, urlhaus

    sources = {
        "feodo-tracker": feodo,
        "malwarebazaar": malwarebazaar,
        "urlhaus": urlhaus,
        "threatfox": threatfox,
    }
    if not args.db:
        print("error: --db is required for collect", file=sys.stderr)
        return 2
    module = sources.get(args.source)
    if module is None:
        print(f"error: unknown source {args.source!r}; "
              f"known: {sorted(sources)}", file=sys.stderr)
        return 2
    from alvand_engine.intel.base import run_collector

    report = run_collector(module, args.db)
    print(json.dumps(report.to_dict(), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="alvand",
        description="ALVAND Security Engine command line interface",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan one file and print the JSON report")
    scan.add_argument("path", help="file to scan")
    scan.add_argument(
        "--db", help="local intelligence database path (optional)", default=None
    )
    scan.set_defaults(func=_cmd_scan)

    hsh = sub.add_parser("hash", help="print the SHA-256 of a file")
    hsh.add_argument("path", help="file to hash")
    hsh.set_defaults(func=_cmd_hash)

    ver = sub.add_parser("version", help="print engine version")
    ver.set_defaults(func=_cmd_version)

    col = sub.add_parser(
        "collect", help="run a threat-intelligence collector into the local DB"
    )
    col.add_argument(
        "--source", required=True,
        help="feodo-tracker | malwarebazaar | urlhaus | threatfox",
    )
    col.add_argument("--db", default=None, help="local intelligence database")
    col.set_defaults(func=_cmd_collect)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
