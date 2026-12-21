"""protodiff run | list | validate"""

from __future__ import annotations

import argparse
import asyncio
import re
import socket
import sys
from pathlib import Path

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from . import __version__
from .corpus import CorpusError, load_corpus
from .engine import run
from .models import CATEGORY_LABELS, Probe, ProbeResult, Severity, Target
from .normalizer import Normalizer
from .reporter import write

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_UNREACHABLE = 0, 1, 2, 3
STYLE = {"MATCH": "green", "INFO": "cyan", "WARN": "yellow", "BREAKING": "bold red", "SKIP": "dim"}
CAT_ALIASES = {"http": "http_framing", "framing": "http_framing", "http_framing": "http_framing", "routing": "routing", "uri": "routing", "path": "routing", "methods": "methods", "connection": "methods", "tls": "tls", "alpn": "tls"}


def default_corpus() -> Path:
    here = Path(__file__).resolve().parent.parent / "corpus"
    return here if here.is_dir() else Path("corpus")


def parse_addr(text: str, default_port: int) -> tuple[str, int, bool]:
    """host:port, [v6]:port, http://host[:port] or https://host[:port] -> (host, port, tls)."""
    m = re.fullmatch(r"(?:(https?)://)?(\[[0-9A-Fa-f:.]+\]|[^\s:/\[\]]+)(?::(\d{1,5}))?/?", text.strip())
    if not m:
        raise argparse.ArgumentTypeError(f"not an address: {text!r} (use host:port or http(s)://host:port)")
    scheme, host, port = m.groups()
    tls = scheme == "https"
    p = int(port) if port else (443 if tls else 80 if scheme == "http" else default_port)
    if not 0 < p < 65536:
        raise argparse.ArgumentTypeError(f"bad port in {text!r}")
    return host.strip("[]"), p, tls


def make_target(label: str, addr: str, tls_addr: str | None, host_header: str | None, sni: str | None) -> Target:
    host, port, tls = parse_addr(addr, 80)
    th, tp = (host, port) if tls else (None, None)
    if tls_addr:
        th, tp, _ = parse_addr(tls_addr, 443)
    return Target(label=label, host=host, port=port, tls=tls, tls_host=th, tls_port=tp, host_header=host_header, sni=sni)


def reachable(t: Target, timeout: float) -> str | None:
    for host, port in [(t.host, t.port)] + ([(t.tls_host, t.tls_port)] if t.tls_host and (t.tls_host, t.tls_port) != (t.host, t.port) else []):
        try:
            socket.create_connection((host, port), timeout=timeout).close()
        except OSError as e:
            return f"{t.label} at {host}:{port} cannot be reached: {e.strerror or e}"
    return None


def select(probes: list[Probe], categories: list[str] | None, ids: list[str] | None, exclude: list[str] | None) -> list[Probe]:
    out = probes
    if categories:
        cats = {CAT_ALIASES.get(c.lower(), c.lower()) for c in categories}
        out = [p for p in out if p.category in cats]
    if ids:
        pats = [re.compile(re.escape(i).replace(r"\*", ".*"), re.I) for i in ids]
        out = [p for p in out if any(x.fullmatch(p.id) for x in pats)]
    if exclude:
        pats = [re.compile(re.escape(i).replace(r"\*", ".*"), re.I) for i in exclude]
        out = [p for p in out if not any(x.fullmatch(p.id) for x in pats)]
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="protodiff", description="Fire the same RFC edge-case probes at two versions of a proxy and diff the behaviour.")
    p.add_argument("--version", action="version", version=f"protodiff {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="probe both targets and write the Diff Matrix")
    r.add_argument("--target-a", required=True, help="baseline: host:port, http://host:port or https://host:port")
    r.add_argument("--target-b", required=True, help="upgraded: same forms")
    r.add_argument("--tls-a", help="host:port for TLS probes on A (default: target A when it is https)")
    r.add_argument("--tls-b", help="host:port for TLS probes on B")
    r.add_argument("--label-a", default="Target A (baseline)")
    r.add_argument("--label-b", default="Target B (upgraded)")
    r.add_argument("--host-header", help="Host header value for {{host}} (default: the target's host:port)")
    r.add_argument("--sni", help="server name for TLS (default: the host header's name, else the TLS host)")
    r.add_argument("--corpus", type=Path, action="append", help="probe file or folder; repeat for more (default: the bundled corpus)")
    r.add_argument("--category", action="append", help="only these categories: http_framing, routing, methods, tls")
    r.add_argument("--probe", action="append", help="only these probe ids (* is a wildcard)")
    r.add_argument("--exclude", action="append", help="leave out these probe ids (* is a wildcard)")
    r.add_argument("--concurrency", type=int, default=4, help="probes in flight at once (default 4; each probe opens one connection to A and one to B)")
    r.add_argument("--rps", type=float, default=10.0, help="most connections opened per second, both targets together (default 10; 0 for no limit)")
    r.add_argument("--timeout", type=float, default=5.0, help="seconds to wait for an answer (default 5; a probe can set less)")
    r.add_argument("--ignore-header", action="append", default=[], help="also ignore this response header; repeat for more")
    r.add_argument("--ignore-regex", action="append", default=[], help="ignore response headers whose name matches this regex")
    r.add_argument("--body-mask", action="append", default=[], help="regex: matches in response bodies are masked before comparing")
    r.add_argument("--no-default-ignores", action="store_true", help="compare Date, ETag, Set-Cookie values and the other dynamic headers too")
    r.add_argument("--header-case", choices=["insensitive", "strict"], default="insensitive", help="strict reports header name casing changes")
    r.add_argument("--out", type=Path, default=Path("protodiff_report.html"), help="HTML report (default protodiff_report.html)")
    r.add_argument("--json", type=Path, help="also write the full results as JSON")
    r.add_argument("--markdown", type=Path, help="also write the CAB summary as Markdown")
    r.add_argument("--fail-on", choices=["breaking", "warn", "info", "none"], default="breaking", help="exit 1 when a difference this serious or worse is found (default breaking)")
    r.add_argument("--quiet", action="store_true", help="no progress bar or table")

    ls = sub.add_parser("list", help="list the probes in the corpus")
    ls.add_argument("--corpus", type=Path, action="append")
    ls.add_argument("--category", action="append")

    v = sub.add_parser("validate", help="check the corpus files and exit")
    v.add_argument("--corpus", type=Path, action="append")
    return p


def _table(console: Console, results: list[ProbeResult], limit: int = 40) -> None:
    rows = sorted((r for r in results if r.severity in (Severity.BREAKING, Severity.WARN)), key=lambda r: (r.severity != Severity.BREAKING, r.probe.id))
    if not rows:
        return
    t = Table(title="Differences to review", show_lines=False, header_style="bold")
    for c in ("Severity", "Probe", "Category", "A", "B", "Difference"):
        t.add_column(c, overflow="fold")
    for r in rows[:limit]:
        t.add_row(f"[{STYLE[r.severity.value]}]{r.severity.value}[/]", r.probe.id, CATEGORY_LABELS[r.probe.category], r.a.summary(), r.b.summary(), r.summary)
    console.print(t)
    if len(rows) > limit:
        console.print(f"[dim]… and {len(rows) - limit} more in the report[/]")


def cmd_run(args: argparse.Namespace, console: Console) -> int:
    try:
        probes = select(load_corpus(args.corpus or [default_corpus()]), args.category, args.probe, args.exclude)
    except CorpusError as e:
        console.print(f"[red]Corpus error:[/] {e}")
        return EXIT_USAGE
    if not probes:
        console.print("[red]No probe left after the filters.[/]")
        return EXIT_USAGE
    try:
        a = make_target(args.label_a, args.target_a, args.tls_a, args.host_header, args.sni)
        b = make_target(args.label_b, args.target_b, args.tls_b, args.host_header, args.sni)
        norm = Normalizer(ignore_headers=args.ignore_header, ignore_regex=args.ignore_regex, body_masks=args.body_mask, header_case=args.header_case, use_defaults=not args.no_default_ignores)
    except (argparse.ArgumentTypeError, re.error, ValueError) as e:
        console.print(f"[red]{e}[/]")
        return EXIT_USAGE
    if args.concurrency < 1 or args.rps < 0 or args.timeout <= 0:
        console.print("[red]--concurrency must be 1 or more, --rps 0 or more and --timeout above 0.[/]")
        return EXIT_USAGE
    for t in (a, b):
        why = reachable(t, min(args.timeout, 3))
        if why:
            console.print(f"[red]{why}[/]")
            return EXIT_UNREACHABLE
    if not a.tls_host or not b.tls_host:
        n = sum(p.transport == "tls" for p in probes)
        if n:
            console.print(f"[yellow]{n} TLS probes are skipped: give --tls-a and --tls-b, or https:// targets.[/]")
    if not args.quiet:
        console.print(f"[bold]ProtoDiff {__version__}[/]  {len(probes)} probes  A [cyan]{a.label}[/] {a.host}:{a.port}  →  B [magenta]{b.label}[/] {b.host}:{b.port}")
    progress = Progress(SpinnerColumn(), TextColumn("{task.description}"), BarColumn(), MofNCompleteColumn(), TimeElapsedColumn(), console=console, disable=args.quiet, transient=True)
    counts = {s.value: 0 for s in Severity}
    with progress:
        task = progress.add_task("probing", total=len(probes))

        def done(r: ProbeResult) -> None:
            counts[r.severity.value] += 1
            progress.update(task, advance=1, description=f"[red]{counts['BREAKING']} breaking[/] [yellow]{counts['WARN']} warn[/] [cyan]{counts['INFO']} info[/] [green]{counts['MATCH']} match[/]")

        report = run(probes, a, b, norm, concurrency=args.concurrency, rps=args.rps, timeout=args.timeout, on_result=done)
    written = write(report, args.out, args.json, args.markdown)
    if not args.quiet:
        _table(console, report.results)
        c = report.counts
        console.print(f"[bold]Upgrade risk {report.risk_score}/100 ({report.risk_label})[/]  [red]{c['BREAKING']} breaking[/]  [yellow]{c['WARN']} warn[/]  [cyan]{c['INFO']} info[/]  [green]{c['MATCH']} match[/]" + (f"  [dim]{c['SKIP']} skipped[/]" if c["SKIP"] else "") + f"  in {report.settings['duration_s']} s")
        for w in written:
            console.print(f"Wrote [underline]{w}[/]")
    threshold = {"breaking": 3, "warn": 2, "info": 1, "none": 99}[args.fail_on]
    worst = max((r.severity.rank for r in report.results), default=0)
    return EXIT_FAIL if worst >= threshold else EXIT_OK


def cmd_list(args: argparse.Namespace, console: Console) -> int:
    try:
        probes = select(load_corpus(args.corpus or [default_corpus()]), args.category, None, None)
    except CorpusError as e:
        console.print(f"[red]Corpus error:[/] {e}")
        return EXIT_USAGE
    t = Table(header_style="bold")
    for c in ("Id", "Category", "Weight", "Transport", "RFC", "Title"):
        t.add_column(c, overflow="fold")
    for p in probes:
        t.add_row(p.id, CATEGORY_LABELS[p.category], p.risk_weight, p.transport, p.rfc_ref, p.title)
    console.print(t)
    console.print(f"{len(probes)} probes")
    return EXIT_OK


def cmd_validate(args: argparse.Namespace, console: Console) -> int:
    try:
        probes = load_corpus(args.corpus or [default_corpus()])
    except CorpusError as e:
        console.print(f"[red]Corpus error:[/] {e}")
        return EXIT_USAGE
    by = {k: sum(p.category == k for p in probes) for k in CATEGORY_LABELS}
    console.print(f"[green]OK[/] {len(probes)} probes: " + ", ".join(f"{n} {CATEGORY_LABELS[k]}" for k, n in by.items()))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(stderr=False, highlight=False)
    try:
        return {"run": cmd_run, "list": cmd_list, "validate": cmd_validate}[args.cmd](args, console)
    except KeyboardInterrupt:
        console.print("[yellow]Stopped.[/]")
        return 130
    except asyncio.CancelledError:
        return 130


if __name__ == "__main__":
    sys.exit(main())
