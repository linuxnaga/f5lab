"""ProtoDiff runs started from the toolkit's ProtoDiff tab.

The probes are sent from this backend: a browser page cannot open raw sockets or make its own TLS
handshakes. Runs are kept in memory (the last few) and go when the backend restarts; each can be
downloaded as the same HTML Diff Matrix, JSON or Markdown that the command-line tool writes.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import sys
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

def _find_protodiff() -> None:
    """Use an installed ProtoDiff, else the copy next to the backend in this repository. A folder that is
    only named protodiff (the project folder, seen from the repository root) is not the package."""
    try:
        import protodiff.engine  # noqa: F401

        return
    except ImportError:
        pass
    for name in [m for m in sys.modules if m == "protodiff" or m.startswith("protodiff.")]:
        del sys.modules[name]
    for where in (Path(__file__).resolve().parents[2] / "protodiff", Path("/opt/protodiff")):
        if (where / "protodiff" / "engine.py").exists():
            sys.path.insert(0, str(where))
            return


_find_protodiff()

from protodiff import __version__ as PROTODIFF_VERSION  # noqa: E402
from protodiff.corpus import CorpusError, load_corpus  # noqa: E402
from protodiff.engine import build_report, run_probes  # noqa: E402
from protodiff.models import CATEGORY_LABELS, AddressError, Probe, ProbeResult, RunReport, Target, parse_addr  # noqa: E402
from protodiff.normalizer import Normalizer  # noqa: E402

CORPUS = Path(sys.modules["protodiff"].__file__).resolve().parents[1] / "corpus"
KEEP = 12  # finished runs kept in memory
MAX_RUNNING = 2  # runs at the same time on this server

_corpus: list[Probe] | None = None


def corpus() -> list[Probe]:
    global _corpus
    if _corpus is None:
        _corpus = load_corpus([CORPUS])
    return _corpus


class RunError(Exception):
    """Something the person can fix: an address that does not parse or cannot be reached, no probes chosen."""


@dataclass
class Run:
    id: str
    owner: str
    a: Target
    b: Target
    probes: list[Probe]
    norm: Normalizer
    concurrency: int
    rps: float
    timeout: float
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    status: Literal["running", "done", "stopped", "failed"] = "running"
    results: list[ProbeResult] = field(default_factory=list)
    report: RunReport | None = None
    error: str = ""
    task: asyncio.Task[None] | None = None
    t0: float = field(default_factory=time.monotonic)

    def summary(self) -> dict[str, Any]:
        counts = {s: 0 for s in ("BREAKING", "WARN", "INFO", "MATCH", "SKIP")}
        for r in self.results:
            counts[r.severity.value] += 1
        return {
            "id": self.id, "owner": self.owner, "created": self.created, "status": self.status, "error": self.error,
            "label_a": self.a.label, "label_b": self.b.label, "total": len(self.probes), "done": len(self.results), "counts": counts,
            "risk_score": self.report.risk_score if self.report else None, "risk_label": self.report.risk_label if self.report else None,
            "seconds": round((self.report and self.report.settings.get("duration_s")) or (time.monotonic() - self.t0), 1),
        }


RUNS: "OrderedDict[str, Run]" = OrderedDict()


def _addr(text: str, default_port: int) -> tuple[str, int, bool]:
    try:
        return parse_addr(text, default_port)
    except AddressError as e:
        raise RunError(str(e)) from None


def target(label: str, address: str, tls_address: str | None, host_header: str | None, sni: str | None) -> Target:
    host, port, tls = _addr(address, 80)
    th, tp = (host, port) if tls else (None, None)
    if tls_address:
        th, tp, _ = _addr(tls_address, 443)
    return Target(label=label, host=host, port=port, tls=tls, tls_host=th, tls_port=tp, host_header=host_header or None, sni=sni or None)


async def _reachable(t: Target, timeout: float) -> None:
    pairs = [(t.host, t.port)] + ([(t.tls_host, t.tls_port)] if t.tls_host and (t.tls_host, t.tls_port) != (t.host, t.port) else [])
    for host, port in pairs:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
            w.close()
        except (OSError, asyncio.TimeoutError) as e:
            why = "no answer" if isinstance(e, asyncio.TimeoutError) else (e.strerror or str(e) or type(e).__name__)
            raise RunError(f"{t.label}: {host}:{port} cannot be reached from this server ({why}).") from None


def select(categories: list[str], probe_ids: list[str]) -> list[Probe]:
    allp = corpus()
    if probe_ids:
        want = set(probe_ids)
        unknown = want - {p.id for p in allp}
        if unknown:
            raise RunError(f"unknown probe ids: {', '.join(sorted(unknown)[:5])}")
        return [p for p in allp if p.id in want]
    if categories:
        bad = set(categories) - set(CATEGORY_LABELS)
        if bad:
            raise RunError(f"unknown categories: {', '.join(sorted(bad))}")
        return [p for p in allp if p.category in categories]
    return list(allp)


async def start(owner: str, a: Target, b: Target, probes: list[Probe], norm: Normalizer, *, concurrency: int, rps: float, timeout: float) -> Run:
    if not probes:
        raise RunError("choose at least one probe")
    if sum(r.status == "running" for r in RUNS.values()) >= MAX_RUNNING:
        raise RunError(f"{MAX_RUNNING} runs are going on this server already. Wait for one to finish, or stop it.")
    for t in (a, b):
        await _reachable(t, min(timeout, 3))
    run = Run(id=secrets.token_urlsafe(9), owner=owner, a=a, b=b, probes=probes, norm=norm, concurrency=concurrency, rps=rps, timeout=timeout)
    RUNS[run.id] = run
    _trim()
    run.task = asyncio.create_task(_go(run))
    return run


async def _go(run: Run) -> None:
    started = datetime.now(timezone.utc)
    try:
        await run_probes(run.probes, run.a, run.b, run.norm, concurrency=run.concurrency, rps=run.rps, timeout=run.timeout, on_result=run.results.append)
        run.status = "done"
    except asyncio.CancelledError:
        run.status = "stopped"
    except Exception as e:  # noqa: BLE001 - the run fails, the backend carries on
        run.status, run.error = "failed", f"{type(e).__name__}: {e}"
    order = {p.id: i for i, p in enumerate(run.probes)}
    results = sorted(run.results, key=lambda r: order.get(r.probe.id, 0))
    run.report = build_report(results, run.a, run.b, run.norm, started, time.monotonic() - run.t0, concurrency=run.concurrency, rps=run.rps, timeout=run.timeout)


def stop(run: Run) -> None:
    if run.task and not run.task.done():
        run.task.cancel()


def _trim() -> None:
    while len(RUNS) > KEEP:
        oldest = next((k for k, r in RUNS.items() if r.status != "running"), None)
        if oldest is None:
            return
        del RUNS[oldest]


def corpus_info() -> dict[str, Any]:
    try:
        probes = corpus()
    except CorpusError:
        # The details (file names, line) go to the server log, not to the page.
        logging.getLogger(__name__).exception("ProtoDiff's probe corpus could not be loaded")
        return {"version": PROTODIFF_VERSION, "error": "The probe corpus on the server could not be loaded. The backend log has the details.", "probes": [], "categories": CATEGORY_LABELS}
    return {
        "version": PROTODIFF_VERSION,
        "categories": CATEGORY_LABELS,
        "probes": [{"id": p.id, "category": p.category, "title": p.title, "rfc_ref": p.rfc_ref, "risk_weight": p.risk_weight, "transport": p.transport, "notes": p.notes or ""} for p in probes],
        "limits": {"concurrency": 16, "rps": 100, "timeout": 15},
        # In a container, 127.0.0.1 is the container itself: the page says so next to the addresses.
        "in_container": Path("/.dockerenv").exists() or Path("/run/.containerenv").exists(),
    }
