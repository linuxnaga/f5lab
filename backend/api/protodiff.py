"""The ProtoDiff tab: send RFC edge-case probes to two versions of a proxy and compare the answers.

Only someone who may deploy labs may start a run (a teacher, or anyone while logins are off), because
a run opens connections from this server to the addresses given. Every request that changes something
must come from an allowed page, logins or not. A run's load is capped here, whatever the page sends.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from services import learners
from services import protodiff_runs as pd


async def _from_our_page(request: Request) -> None:
    if request.method not in ("GET", "HEAD") and not learners.origin_ok(request.headers.get("origin")):
        raise HTTPException(status_code=403, detail="this page may not use the ProtoDiff runner")


router = APIRouter(prefix="/api/protodiff", dependencies=[Depends(learners.set_learner), Depends(_from_our_page)])


class Side(BaseModel):
    label: str = Field("", max_length=80)
    address: str = Field(min_length=1, max_length=300)
    tls_address: str = Field("", max_length=300)


class StartRun(BaseModel):
    a: Side
    b: Side
    host_header: str = Field("", max_length=255)
    sni: str = Field("", max_length=255)
    categories: list[str] = Field(default_factory=list, max_length=10)
    probes: list[str] = Field(default_factory=list, max_length=2000)
    concurrency: int = Field(4, ge=1, le=16)
    rps: float = Field(10, ge=0, le=100)
    timeout: float = Field(5, ge=1, le=15)
    header_case: Literal["insensitive", "strict"] = "insensitive"
    ignore_headers: list[str] = Field(default_factory=list, max_length=50)
    ignore_regex: list[str] = Field(default_factory=list, max_length=20)
    body_masks: list[str] = Field(default_factory=list, max_length=20)


def _run(run_id: str) -> pd.Run:
    run = pd.RUNS.get(run_id)
    if run is None or learners.hidden(run.owner):
        raise HTTPException(status_code=404, detail="no such run (runs are kept in memory until the backend restarts)")
    return run


@router.get("/probes")
async def probes() -> dict[str, Any]:
    return pd.corpus_info()


@router.get("/runs")
async def runs() -> list[dict[str, Any]]:
    return [r.summary() for r in reversed(pd.RUNS.values()) if not learners.hidden(r.owner)]


@router.post("/runs", dependencies=[Depends(learners.deployer)])
async def start(body: StartRun) -> dict[str, Any]:
    for rx in body.ignore_regex + body.body_masks:
        try:
            re.compile(rx)
        except re.error as e:
            raise HTTPException(status_code=422, detail=f"not a valid regular expression: {rx!r} ({e})") from None
    hh, sni = body.host_header.strip(), body.sni.strip()
    if any(c in hh + sni for c in "\r\n\x00"):
        raise HTTPException(status_code=422, detail="the host header and SNI must be on one line")
    try:
        a = pd.target(body.a.label.strip() or "Target A (before)", body.a.address, body.a.tls_address.strip() or None, hh, sni)
        b = pd.target(body.b.label.strip() or "Target B (after)", body.b.address, body.b.tls_address.strip() or None, hh, sni)
        chosen = pd.select(body.categories, body.probes)
        norm = pd.Normalizer(ignore_headers=body.ignore_headers, ignore_regex=body.ignore_regex, body_masks=body.body_masks, header_case=body.header_case)
        run = await pd.start(learners.current.get(), a, b, chosen, norm, concurrency=body.concurrency, rps=body.rps, timeout=body.timeout)
    except pd.RunError as e:
        raise HTTPException(status_code=400, detail=str(e)) from None
    return run.summary()


@router.get("/runs/{run_id}")
async def progress(run_id: str, since: int = Query(0, ge=0)) -> dict[str, Any]:
    run = _run(run_id)
    out = run.summary()
    out["targets"] = {"a": run.a.model_dump(), "b": run.b.model_dump()}
    out["results"] = [r.model_dump(mode="json") for r in run.results[since:]]
    out["since"] = since
    if run.report and run.status != "running":
        out["report"] = {"risk_score": run.report.risk_score, "risk_label": run.report.risk_label, "counts": run.report.counts, "settings": run.report.settings}
    return out


@router.post("/runs/{run_id}/stop", dependencies=[Depends(learners.deployer)])
async def stop(run_id: str) -> dict[str, Any]:
    run = _run(run_id)
    pd.stop(run)
    return run.summary()


@router.get("/runs/{run_id}/report.{fmt}")
async def report(run_id: str, fmt: Literal["html", "json", "md"]) -> Response:
    from protodiff.reporter import html, markdown, to_json

    run = _run(run_id)
    if run.report is None:
        raise HTTPException(status_code=409, detail="the run is still going")
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", f"protodiff-{run.a.label}-vs-{run.b.label}").strip("-")[:80] or "protodiff"
    # Always a download: the report is never shown as a page of this server.
    disp = {"Content-Disposition": f'attachment; filename="{name}.{fmt}"', "X-Content-Type-Options": "nosniff"}
    if fmt == "html":
        return HTMLResponse(html(run.report), headers=disp)
    if fmt == "json":
        return Response(to_json(run.report), media_type="application/json", headers=disp)
    return PlainTextResponse(markdown(run.report), media_type="text/markdown", headers=disp)
