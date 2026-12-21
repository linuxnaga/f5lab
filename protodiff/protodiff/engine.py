"""Running the corpus against both targets: each probe goes to A and B at the same moment."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from datetime import datetime, timezone

from . import __version__
from .corpus import printable, render
from .differ import classify, risk
from .models import Probe, ProbeResult, RunReport, Snapshot, Target
from .normalizer import Normalizer
from .prober import RateLimiter, probe_target


async def run_probes(probes: list[Probe], a: Target, b: Target, norm: Normalizer, *, concurrency: int = 4, rps: float = 0.0, timeout: float = 5.0, on_result: Callable[[ProbeResult], None] | None = None) -> list[ProbeResult]:
    sem = asyncio.Semaphore(max(1, concurrency))
    limiter = RateLimiter(rps)
    results: list[ProbeResult | None] = [None] * len(probes)

    async def one(i: int, p: Probe) -> None:
        async with sem:
            try:
                first, second = render(p, a)
                sent = printable(first + second) if (first or second) else _tls_sent(p, a)
                sa, sb = await asyncio.gather(probe_target(p, a, timeout, limiter), probe_target(p, b, timeout, limiter))
            except Exception as e:  # noqa: BLE001 - a broken probe is reported, the scan goes on
                sent = ""
                sa = Snapshot(target=a.label, outcome="error", error=f"{type(e).__name__}: {e}")
                sb = Snapshot(target=b.label, outcome="error", error=f"{type(e).__name__}: {e}")
            r = classify(p, sent, sa, sb, norm)
            results[i] = r
            if on_result:
                on_result(r)

    await asyncio.gather(*(one(i, p) for i, p in enumerate(probes)))
    return [r for r in results if r is not None]


def _tls_sent(p: Probe, t: Target) -> str:
    spec = p.tls
    if not spec:
        return "TLS ClientHello with this machine's defaults"
    sni = {"default": t.server_name, "none": "(no SNI)", "mismatch": "protodiff-mismatch.invalid"}.get(spec.sni, spec.sni)
    parts = [f"TLS ClientHello to {t.tls_host or t.host}:{t.tls_port or t.port}", f"SNI: {sni}"]
    if spec.min_version or spec.max_version:
        parts.append(f"versions: {spec.min_version or 'default'} to {spec.max_version or 'default'}")
    if spec.ciphers:
        parts.append(f"ciphers offered (TLS 1.2): {spec.ciphers}")
    if spec.alpn:
        parts.append(f"ALPN: {', '.join(spec.alpn)}")
    return "\n".join(parts)


async def run_async(probes: list[Probe], a: Target, b: Target, norm: Normalizer, *, concurrency: int = 4, rps: float = 0.0, timeout: float = 5.0, on_result: Callable[[ProbeResult], None] | None = None) -> RunReport:
    """The whole run as a report, for callers that already have an event loop (the toolkit's backend)."""
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    results = await run_probes(probes, a, b, norm, concurrency=concurrency, rps=rps, timeout=timeout, on_result=on_result)
    return build_report(results, a, b, norm, started, time.monotonic() - t0, concurrency=concurrency, rps=rps, timeout=timeout)


def build_report(results: list[ProbeResult], a: Target, b: Target, norm: Normalizer, started: datetime, seconds: float, *, concurrency: int, rps: float, timeout: float) -> RunReport:
    score, label, counts = risk(results)
    return RunReport(tool_version=__version__, started_at=started.isoformat(timespec="seconds"), finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"), target_a=a, target_b=b, settings={"concurrency": concurrency, "rps": rps, "timeout": timeout, "duration_s": round(seconds, 2), **norm.describe()}, results=results, counts=counts, risk_score=score, risk_label=label)


def run(probes: list[Probe], a: Target, b: Target, norm: Normalizer, *, concurrency: int = 4, rps: float = 0.0, timeout: float = 5.0, on_result: Callable[[ProbeResult], None] | None = None) -> RunReport:
    return asyncio.run(run_async(probes, a, b, norm, concurrency=concurrency, rps=rps, timeout=timeout, on_result=on_result))
