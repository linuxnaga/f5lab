"""How good are the AI labs? Generates a sample, judges each in the simulation and reports quality and cost.

This spends real money on your AI account. Run it from the backend folder:

    .venv/bin/python ai_quality.py --provider claude --count 10 --max-cost 5

It shows what it will do and asks first (--yes skips that). Every answer is capped in length, and a request that could
pass --max-cost is not sent. --save keeps the labs that pass in your own catalog, so that they are free from then on.
Prices are known for Claude's current models; for other providers give --price-in and --price-out, in dollars per
million tokens, from the provider's price list. Ollama costs nothing.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from models.lab_spec import GenerationRequest, Module
from services import llm
from services.ai_generator import GenerationFailed, generate_lab
from services.llm import LLMError, LLMProvider, Message, Usage
from services.scenario_catalog import CATALOG, CatalogEntry

OUTPUT_CAP = 32_000


@dataclass(frozen=True)
class Price:
    """Dollars per million tokens."""

    input: float
    output: float
    cache_read: float
    cache_write: float

    def cost(self, u: Usage) -> float:
        return (u.input * self.input + u.output * self.output + u.cache_read * self.cache_read + u.cache_write * self.cache_write) / 1_000_000


# Anthropic's list prices, as of November 2026. A cache write costs 1.25 times the input.
CLAUDE = {"claude-opus-5-5": Price(4, 20, 0.20, 5), "claude-sonnet-5-5": Price(2, 10, 0.10, 2.5), "claude-fable-5-2": Price(8, 40, 0.20, 10)}


def price_for(provider: str, model: str, given_in: float | None, given_out: float | None) -> Price:
    if given_in is not None and given_out is not None:
        return Price(given_in, given_out, given_in, given_in * 1.25)
    if provider == "ollama":
        return Price(0, 0, 0, 0)
    if provider == "claude" and model in CLAUDE:
        return CLAUDE[model]
    raise SystemExit(f"I do not know the price of {model}. Give --price-in and --price-out (dollars per million tokens), so that the spending limit works.")


class BudgetReached(LLMError):
    pass


class Metered(LLMProvider):
    """Sends nothing that could take the total past the limit, counting the longest answer allowed."""

    def __init__(self, inner: LLMProvider, price: Price, limit: float) -> None:
        self.inner, self.price, self.limit, self.name, self.model = inner, price, limit, inner.name, inner.model
        self.unseen = 0.0  # requests that were cut off here and may still be billed
        inner.max_output = min(inner.max_output or OUTPUT_CAP, OUTPUT_CAP)

    @property
    def spent(self) -> float:
        return self.price.cost(self.inner.usage) + self.unseen

    async def complete(self, messages: list[Message]) -> str:
        # Three characters a token is on the high side for JSON and English, and the dearest input price is assumed.
        worst = (sum(len(m["content"]) for m in messages) / 3 * max(self.price.input, self.price.cache_write) + (self.inner.max_output or OUTPUT_CAP) * self.price.output) / 1_000_000
        if self.spent + worst > self.limit:
            raise BudgetReached(f"the next request could cost ${worst:.2f}, and ${self.limit - self.spent:.2f} is left of ${self.limit:.2f}")
        calls = self.inner.usage.calls
        try:
            return await self.inner.complete(messages)
        finally:
            if self.inner.usage.calls == calls:  # a timeout or an error: assume the worst
                self.unseen += worst


def sample(module: str | None, count: int, seed: int) -> list[CatalogEntry]:
    pool = [e for e in CATALOG if not e.offline and (module is None or e.module.value == module)]
    return random.Random(seed).sample(pool, min(count, len(pool)))  # noqa: S311  (a repeatable sample, not secrecy)


async def one(entry: CatalogEntry, provider: Metered) -> dict[str, Any]:
    before, start = provider.spent, time.monotonic()
    row: dict[str, Any] = {"key": entry.key, "module": entry.module.value, "result": "failed", "attempts": 0}
    try:
        r = await generate_lab(GenerationRequest(scenario_key=entry.key, provider=provider.name), provider)  # type: ignore[arg-type]
        row |= {"result": {"yes": "verified", "unknown": "not checked", "wrong": "wrong"}[r.verified], "attempts": len(r.attempts), "note": r.verify_note}
        row["_spec"] = r.spec
    except GenerationFailed as exc:
        row |= {"attempts": len(exc.attempts), "note": exc.attempts[-1].errors[0][:300] if exc.attempts and exc.attempts[-1].errors else ""}
    row |= {"cost": round(provider.spent - before, 4), "seconds": round(time.monotonic() - start)}
    return row


async def run(entries: list[CatalogEntry], provider: Metered, report: Path, keep: bool = False) -> dict[str, Any]:
    from services.own_catalog import catalog

    rows: list[dict[str, Any]] = []
    stopped = ""
    for i, e in enumerate(entries, 1):
        print(f"[{i}/{len(entries)}] {e.key} ...", end=" ", flush=True)
        try:
            row = await one(e, provider)
        except LLMError as exc:
            stopped = str(exc)
            print("stopped")
            break
        spec = row.pop("_spec", None)
        if keep and spec is not None and row["result"] == "verified":
            row["saved_as"] = catalog.keep(spec, provider.name, e.key)["key"]
        rows.append(row)
        print(f"{row['result']}, {row['attempts']} tries, ${row['cost']:.3f}")
        report.write_text(json.dumps(summary(rows, provider, stopped), indent=2), encoding="utf-8")
    out = summary(rows, provider, stopped)
    report.write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


def summary(rows: list[dict[str, Any]], provider: Metered, stopped: str) -> dict[str, Any]:
    n = len(rows)
    count = {k: sum(r["result"] == k for r in rows) for k in ("verified", "not checked", "wrong", "failed")}
    good = count["verified"]
    return {
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "provider": provider.name, "model": provider.model, "labs": n, **count,
        "first_try": sum(r["result"] == "verified" and r["attempts"] == 1 for r in rows), "average_attempts": round(sum(r["attempts"] for r in rows) / n, 2) if n else None,
        "cost": round(provider.spent, 4), "cost_per_verified_lab": round(provider.spent / good, 4) if good else None, "tokens": asdict(provider.inner.usage), "stopped": stopped, "rows": rows,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Generate a sample of AI labs and report how many are good, and what they cost.")
    p.add_argument("--provider", choices=list(llm.LABELS), default=None)
    p.add_argument("--count", type=int, default=10)
    p.add_argument("--module", choices=[m.value for m in Module])
    p.add_argument("--max-cost", type=float, required=True, help="dollars; nothing that could pass this is sent")
    p.add_argument("--price-in", type=float)
    p.add_argument("--price-out", type=float)
    p.add_argument("--seed", type=int, default=1, help="the same seed picks the same labs")
    p.add_argument("--report", type=Path, default=Path("ai-quality-report.json"))
    p.add_argument("--save", action="store_true", help="keep verified labs in your own catalog")
    p.add_argument("--yes", action="store_true", help="do not ask first")
    a = p.parse_args(argv)
    try:
        inner = llm.make(a.provider)
    except LLMError as exc:
        raise SystemExit(str(exc)) from None
    provider = Metered(inner, price_for(inner.name, inner.model, a.price_in, a.price_out), a.max_cost)
    entries = sample(a.module, a.count, a.seed)
    print(f"{len(entries)} labs from {llm.LABELS[inner.name]} ({inner.model}), up to 3 tries each, at most ${a.max_cost:.2f}.")
    if not a.yes and (not sys.stdin.isatty() or input("This is billed to your account. Go on? [y/N] ").strip().lower() not in ("y", "yes")):
        print("Nothing was sent.")
        return 1
    out = asyncio.run(run(entries, provider, a.report, a.save))
    print(f"\n{out['verified']} of {out['labs']} verified ({out['first_try']} at the first try), {out['not checked']} could not be checked, {out['wrong']} wrong, {out['failed']} failed. "
          f"Spent ${out['cost']:.2f}" + (f", ${out['cost_per_verified_lab']:.2f} per verified lab" if out["cost_per_verified_lab"] is not None else "") + f". Report: {a.report}")
    if out["stopped"]:
        print(f"Stopped early: {out['stopped']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
