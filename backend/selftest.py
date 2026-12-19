"""Check labs on a real hypervisor: does each one break and fix the way it should?

For every lab: deploy it, see that its checks fail, make the official fix, see that they pass, tear it down.
One lab takes 15 to 30 minutes, so run many overnight. Run it from the backend folder:

    LABFORGE_SELFTEST_PASSWORD=... .venv/bin/python selftest.py --kind containerlab --host clab.lab --username me
    .venv/bin/python selftest.py --kind containerlab --local --only pool-port,ha-sync-lockdown
    .venv/bin/python selftest.py --list

The report is written after every lab. Run the same command with --resume to skip the labs that passed.
Passwords come from the environment, never from the command line: LABFORGE_SELFTEST_PASSWORD (hypervisor)
and LABFORGE_SELFTEST_BIGIP_PASSWORD (BIG-IP admin, when it is not the default).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from adapters import get_adapter
from adapters.base import HypervisorAdapter
from models.deployment import DeploymentState, HypervisorConnection
from models.lab_spec import CanonicalLabSpec, Module, VerificationCheck
from services.scenario_library import SCENARIOS, Scenario
from services.validators import validate_candidate

Say = Callable[[str], None]


def choose(module: str | None, only: list[str], passed: set[str]) -> list[Scenario]:
    unknown = set(only) - {s.key for s in SCENARIOS}
    if unknown:
        raise SystemExit(f"unknown labs: {', '.join(sorted(unknown))}")
    return [s for s in SCENARIOS if (not only or s.key in only) and (module is None or s.module.value == module) and s.key not in passed]


async def until(adapter: HypervisorAdapter, state: DeploymentState, checks: list[VerificationCheck], want: bool, seconds: float, every: float = 10) -> tuple[bool, list[dict[str, Any]]]:
    """Verify until the result is what it should be: monitors and failover need a moment."""
    end = time.monotonic() + seconds
    while True:
        report = await adapter.verify_solution(state, checks)
        if report.passed == want or time.monotonic() >= end:
            return report.passed == want, [r.model_dump(include={"target", "expected_value", "actual_value", "passed"}) for r in report.results]
        await asyncio.sleep(every)


async def one(scenario: Scenario, adapter: HypervisorAdapter, tmos: str, say: Say, keep_failed: bool = False, settle: float = 180, every: float = 10) -> dict[str, Any]:
    started = time.monotonic()
    result: dict[str, Any] = {"key": scenario.key, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "result": "error"}
    spec, errors = validate_candidate(scenario.build(f"test-{scenario.key}"[:48].rstrip("-"), tmos))
    if spec is None:
        return result | {"detail": errors[0]}
    if reason := adapter.refuses(spec):
        return result | {"result": "skipped", "detail": reason}
    state: DeploymentState | None = None
    try:
        say("deploying")
        state = await adapter.provision(spec)
        await adapter.onboard(state, spec)
        await adapter.apply_backend_fault(state, spec)
        say("checking that it is broken")
        ok, result["broken"] = await until(adapter, state, spec.verification_checks, False, settle, every)
        if not ok:
            return result | {"result": "not broken", "detail": "every check passes before the fix: the fault does not show"}
        say("making the official fix")
        await adapter.apply_fix(state, spec)
        ok, result["fixed"] = await until(adapter, state, spec.verification_checks, True, settle, every)
        result["result"] = "passed" if ok else "not fixed"
        if not ok:
            result["detail"] = "checks still fail after the official fix"
    except Exception as exc:  # one bad lab must not end the night's run
        result["detail"] = f"{type(exc).__name__}: {exc}"[:600]
    finally:
        if state is not None and not (keep_failed and result["result"] != "passed"):
            say("tearing down")
            try:
                if not await adapter.destroy(state):
                    result["teardown"] = "failed: remove the lab by hand"
            except Exception as exc:
                result["teardown"] = f"failed: {type(exc).__name__}: {exc}"[:300]
        result["minutes"] = round((time.monotonic() - started) / 60, 1)
    return result


async def run(scenarios: list[Scenario], make_adapter: Callable[[], HypervisorAdapter], tmos: str, report: Path, keep_failed: bool = False,
              old: dict[str, Any] | None = None, check: Callable[..., Awaitable[dict[str, Any]]] = one) -> dict[str, Any]:
    results = dict(old or {})
    for i, s in enumerate(scenarios, 1):
        def say(what: str, n: int = i, key: str = s.key) -> None:
            print(f"[{n}/{len(scenarios)}] {key}: {what}", flush=True)

        results[s.key] = await check(s, make_adapter(), tmos, say, keep_failed)
        report.write_text(json.dumps({"tmos": tmos, "results": results}, indent=2), encoding="utf-8")
        say(f"{results[s.key]['result'].upper()} {results[s.key].get('detail', '')}".strip())
        if "teardown" in results[s.key]:
            print("Stopping: a lab was not removed, and the next one uses the same addresses.", flush=True)
            break
    return results


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Deploy, break, fix and tear down labs to see that each works.")
    p.add_argument("--kind", choices=["containerlab", "eveng", "proxmox", "aws"], default="containerlab")
    p.add_argument("--local", action="store_true", help="Containerlab on this computer")
    for name in ("host", "username", "bigip-image", "linux-image", "node", "storage", "region"):
        p.add_argument(f"--{name}")
    p.add_argument("--port", type=int)
    p.add_argument("--ssh-key", type=Path, help="file with the SSH private key")
    p.add_argument("--module", choices=[m.value for m in Module])
    p.add_argument("--only", default="", help="labs to run, separated by commas")
    p.add_argument("--tmos", default="17.5.1")
    p.add_argument("--report", type=Path, default=Path("selftest-report.json"))
    p.add_argument("--resume", action="store_true", help="skip labs that passed in the report")
    p.add_argument("--keep-failed", action="store_true", help="leave a failing lab running to look at it, and stop there")
    p.add_argument("--list", action="store_true", help="only list the labs")
    a = p.parse_args(argv)
    old = json.loads(a.report.read_text(encoding="utf-8"))["results"] if a.resume and a.report.exists() else {}
    todo = choose(a.module, [k.strip() for k in a.only.split(",") if k.strip()], {k for k, r in old.items() if r["result"] == "passed"})
    if a.list:
        print("\n".join(f"{s.key:28}{s.module.value:9}{s.difficulty.value}" for s in todo))
        return 0
    conn = HypervisorConnection(
        kind=a.kind, local=a.local, host=a.host, port=a.port, username=a.username, bigip_image=a.bigip_image, linux_image=a.linux_image, node=a.node, storage=a.storage, region=a.region,
        password=os.getenv("LABFORGE_SELFTEST_PASSWORD"), ssh_private_key=a.ssh_key.read_text(encoding="utf-8") if a.ssh_key else None,
        **({"bigip_password": pw} if (pw := os.getenv("LABFORGE_SELFTEST_BIGIP_PASSWORD")) else {}),
    )

    async def work() -> dict[str, Any]:
        checks = (await get_adapter(conn).preflight_check()).checks
        bad = [c for c in checks if not c.ok]
        for c in bad:
            print(f"preflight: {c.name}: {c.detail}")
        if bad:
            raise SystemExit("Preflight found problems: fix them first.")

        async def check(s: Scenario, adapter: HypervisorAdapter, tmos: str, say: Say, keep: bool) -> dict[str, Any]:
            r = await one(s, adapter, tmos, say, keep)
            if keep and r["result"] not in ("passed", "skipped"):
                r["teardown"] = "kept running, as asked"
            return r

        return await run(todo, lambda: get_adapter(conn, lambda line: None), a.tmos, a.report, a.keep_failed, old, check)

    results = asyncio.run(work())
    count = {k: sum(r["result"] == k for r in results.values()) for k in ("passed", "not broken", "not fixed", "error", "skipped")}
    print("\n" + ", ".join(f"{v} {k}" for k, v in count.items() if v) + f". Report: {a.report}")
    return 0 if not (count["not broken"] or count["not fixed"] or count["error"]) else 1


if __name__ == "__main__":
    sys.exit(main())
