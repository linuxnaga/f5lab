"""realityreplay compile capture.har -o ./mock_out"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import ValidationError

from . import __version__
from .compiler import PORT, expectation, write_bundle, zip_bundle
from .models import CaptureError, ReplayMode, ReplaySession
from .parsers import parse_file
from .sanitizer import RULES, SanitizeOptions, sanitize


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="realityreplay", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    reading = argparse.ArgumentParser(add_help=False)
    reading.add_argument("capture", type=Path, help=".har, tshark -T json, .pcap, .pcapng, or a session.json to rebuild")
    reading.add_argument("--host", action="append", default=[], metavar="NAME", help="keep only calls to this host (repeatable)")
    reading.add_argument("--keylog", type=Path, help="TLS key log file, for decrypting a .pcap")

    build = commands.add_parser("compile", parents=[reading], help="turn a capture into a replay server")
    build.add_argument("-o", "--output", type=Path, default=Path("mock_out"), help="folder, or a .zip file (default: %(default)s)")
    build.add_argument("--mode", choices=[m.value for m in ReplayMode], default=None, help="default: per_endpoint")
    build.add_argument("--port", type=int, default=PORT, help="the replay server's default port (default: %(default)s)")
    build.add_argument("--keep", action="append", default=[], choices=list(RULES), help="do not scrub this (repeatable)")
    build.add_argument("--scrub-host", action="append", default=[], metavar="NAME", help="also scrub this host name")
    build.add_argument("--scrub", action="append", default=[], metavar="REGEX", help="also scrub what this matches")
    build.add_argument("--no-sanitize", action="store_true", help="leave every secret in")

    commands.add_parser("inspect", parents=[reading], help="show what a capture holds, without writing anything")
    studio = commands.add_parser("studio", help="open the web UI on this computer")
    studio.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv)

    try:
        if args.command == "studio":
            import uvicorn

            uvicorn.run("realityreplay.server:app", host="127.0.0.1", port=args.port)
            return 0
        session = _read(args)
        return _inspect(session) if args.command == "inspect" else _compile(session, args)
    except ValidationError as exc:
        print(f"error: {exc.errors()[0]['msg'].removeprefix('Value error, ')}", file=sys.stderr)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
    except OSError as exc:
        print(f"error: cannot write {exc.filename}: {exc.strerror}", file=sys.stderr)
    return 1


def _read(args: argparse.Namespace) -> ReplaySession:
    if args.keylog and not args.keylog.is_file():
        raise CaptureError(f"There is no key log file at {args.keylog}.")
    session = parse_file(args.capture, args.keylog)
    if args.host:
        wanted = {h.lower() for h in args.host}
        hosts = {urlsplit(e.request.url).hostname or "" for e in session.exchanges}
        session.exchanges = [e for e in session.exchanges if (urlsplit(e.request.url).hostname or "") in wanted]
        if not session.exchanges:
            raise CaptureError(f"No call went to {', '.join(args.host)}. The capture has: {', '.join(sorted(hosts))}")
        session.renumber()
    return session


def _table(session: ReplaySession) -> None:
    for n, item in enumerate(session.exchanges, 1):
        rule = item.matcher
        query = "?" + "&".join(f"{k}={v}" for k, v in rule.query.items()) if rule.query else ""
        line = f"{n:>3}  {rule.method:<6} {rule.path}{query}  #{rule.sequence}  {expectation(item)}"
        if item.wire.retransmits:
            line += f"  [{item.wire.retransmits} retransmitted]"
        print("".join(c if c.isprintable() else "?" for c in line))  # nothing in a capture may drive the terminal
    for warning in session.warnings:
        print(f"note: {warning}", file=sys.stderr)


def _inspect(session: ReplaySession) -> int:
    _table(session)
    _report(sanitize(session, SanitizeOptions())[1], "Would scrub")
    return 0


def _compile(session: ReplaySession, args: argparse.Namespace) -> int:
    if args.mode:
        session.mode = ReplayMode(args.mode)
    options = SanitizeOptions(rules=[] if args.no_sanitize else [r for r in RULES if r not in args.keep],
                              hostnames=args.scrub_host, patterns=args.scrub)
    session, found = sanitize(session, options)
    _table(session)
    _report(found, "Scrubbed")
    if args.output.suffix.lower() == ".zip":
        data = zip_bundle(session, args.port)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(data)
        print(f"\nWrote {args.output}")
    else:
        write_bundle(session, args.output, args.port)
        print(f"\nWrote {args.output}. Start it with:\n  python {args.output / 'replay_server.py'}")
    return 0


def _report(found: dict[str, dict], verb: str) -> None:
    if found:
        print(f"{verb}: " + ", ".join(f"{info['count']} {rule.replace('_', ' ')}" for rule, info in found.items()))


if __name__ == "__main__":
    sys.exit(main())
