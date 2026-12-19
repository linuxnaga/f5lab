"""REST and WebSocket routes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import asyncssh
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket
from fastapi.responses import Response
from pydantic import BaseModel, Field

from adapters import get_adapter
from adapters.bundle import build_bundle_bytes
from adapters.containerlab import render_clab_yaml
from adapters.terraform import build_tfvars
from models.deployment import DeploymentStatus, DeployRequest, PreflightItem, PreflightRequest, PreflightResult, VerificationReport
from models.lab_spec import Difficulty, GenerationRequest, Module
from services import accounts, ask, exams, learners, llm, orchestrator, snapshots
from services.ai_generator import GenerationFailed, generate_lab
from services.console import bridge, build_terminal
from services.lab_store import LabRecord, store
from services.own_catalog import catalog
from services.remote import data_dir
from services.scoring import score
from services.ai_generator import llm_available
from services.scenario_catalog import public_catalog
from services.scenario_library import SCENARIO_INDEX, SCENARIOS

router = APIRouter(prefix="/api", dependencies=[Depends(learners.set_learner)])
ws_router = APIRouter()

TMOS_VERSIONS = ["17.5.1", "17.1.2", "16.1.5", "15.1.10"]
PRESETS = [
    {"label": "SSL Handshake Failure", "module": "LTM", "prompt": "Clients fail the TLS handshake on the HTTPS virtual server after a cipher hardening change."},
    {"label": "Pool Member Flapping", "module": "LTM", "prompt": "Pool members flap up and down because health monitor timing does not tolerate latency to the backend."},
    {"label": "Asymmetric Routing", "module": "LTM", "prompt": "Virtual server hangs because SNAT is disabled and return traffic bypasses the BIG-IP (asymmetric routing)."},
    {"label": "Monitor Send String", "module": "LTM", "prompt": "Custom HTTP monitor send string is malformed so a healthy pool is marked down."},
    {"label": "iRule TCL Error", "module": "LTM", "prompt": "An iRule triggers a runtime TCL error that resets every HTTP request."},
    {"label": "DNS Listener", "module": "DNS", "prompt": "DNS virtual server returns no answers because the resolver pool is unavailable."},
    {"label": "Overly Strict WAF", "module": "ASM_WAF", "prompt": "A new WAF policy blocks legitimate browser traffic with a 403 blocking page."},
]


def _record(lab_id: str) -> LabRecord:
    record = store.get(lab_id)
    if record is None or learners.hidden(record.learner):
        raise HTTPException(status_code=404, detail=f"lab {lab_id} not found")
    return record


def _not_in_exam(record: LabRecord, what: str) -> None:
    if exams.running(record):
        raise HTTPException(status_code=409, detail=f"{what} until the exam is over")


def _lab_payload(record: LabRecord) -> dict[str, Any]:
    guide = record.spec.troubleshooting_guide
    exam = exams.running(record)
    return {
        "spec": record.spec.public_view(),
        "provider": record.provider,
        "verified": record.verified,
        "verify_note": record.verify_note,
        "hints": guide.progressive_hints[: record.hints_revealed],
        "solution": (
            {
                "root_cause_explanation": guide.root_cause_explanation,
                "remediation_steps": guide.remediation_steps,
                "fixed_as3_json": guide.fixed_as3_json,
            }
            if (record.solution_revealed or record.solved_at) and not exam
            else None
        ),
        "started_at": record.started_at,
        "solved_at": None if exam else record.solved_at,
        "wrong_attempts": 0 if exam else record.wrong_attempts,
        "score": None if exam else score(record),
        "exam": {"id": exam.id, "ends_at": exam.ends_at.isoformat(), "answers": len(record.diagnoses), "answers_max": exams.ANSWERS} if exam else None,
        "deployment": record.deployment.model_dump(mode="json") if record.deployment else None,
        "connected": record.connection is not None,
    }


@router.get("/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "llm": {
            **llm.available(),
        },
        "llm_default": llm.default_name(),
        "ask_config": ask.enabled(),
        "login": accounts.enabled(),
    }


@router.get("/meta")
async def meta() -> dict[str, Any]:
    return {
        "modules": [m.value for m in Module],
        "difficulties": [d.value for d in Difficulty],
        "tmos_versions": TMOS_VERSIONS,
        "presets": PRESETS,
        "template_scenarios": [
            {"key": s.key, "module": s.module.value, "difficulty": s.difficulty.value} for s in SCENARIOS
        ],
    }


@router.get("/scenarios")
async def scenarios() -> dict[str, Any]:
    return {"llm_available": llm_available(), "scenarios": catalog.public() + public_catalog()}


@router.post("/labs/generate")
async def generate(request: GenerationRequest) -> dict[str, Any]:
    try:
        saved = catalog.build(request.scenario_key or "")
        result = saved or await generate_lab(request)
    except GenerationFailed as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc), "attempts": [a.model_dump() for a in exc.attempts]})
    except (LookupError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    key = request.scenario_key or result.spec.metadata.lab_id.rsplit("-", 1)[0]
    record = LabRecord(
        spec=result.spec, provider=result.provider, learner=learners.current.get(), scenario_key=key if request.scenario_key or key in SCENARIO_INDEX else None,
        source_key=request.scenario_key if request.scenario_key and not saved and request.scenario_key not in SCENARIO_INDEX else None, verified=result.verified, verify_note=result.verify_note,
    )
    store.save(record)
    payload = _lab_payload(record)
    payload["attempts"] = [a.model_dump() for a in result.attempts]
    return payload


@router.get("/labs")
async def list_labs(everyone: bool = False) -> list[dict[str, Any]]:
    return [
        {
            "lab_id": r.spec.metadata.lab_id,
            "title": r.spec.metadata.title,
            "module": r.spec.metadata.module.value,
            "difficulty": r.spec.metadata.difficulty.value,
            "status": r.deployment.status.value if r.deployment else "generated",
            "hypervisor": r.deployment.hypervisor.value if r.deployment else None,
            "provider": r.provider,
            "created_at": r.created_at,
            "started_at": r.started_at,
            "solved_at": None if exams.running(r) else r.solved_at,
            "score": None if exams.running(r) else score(r),
            "exam_id": r.exam_id,
            "learner": r.learner,
            "practice_only": r.spec.practice_only,
        }
        for r in store.all()
        if (everyone and learners.role.get() != "learner") or learners.mine(r.learner)
    ]


@router.get("/labs/{lab_id}")
async def get_lab(lab_id: str) -> dict[str, Any]:
    return _lab_payload(_record(lab_id))


@router.get("/labs/{lab_id}/artifacts")
async def artifacts(lab_id: str) -> dict[str, str]:
    spec = _record(lab_id).spec
    files = {
        "do.json": json.dumps(spec.f5_payloads.do_json, indent=2),
        **{f"do-{node}.json": json.dumps(do, indent=2) for node, do in spec.f5_payloads.peer_do_json.items()},
        "as3.json": json.dumps(spec.f5_payloads.as3_json, indent=2),
        "lab.clab.yml": render_clab_yaml(spec),
    }
    if len(spec.bigips()) == 1:
        files["terraform.tfvars.json"] = json.dumps(build_tfvars(spec, "common"), indent=2)
    return files


@router.get("/labs/{lab_id}/bundle")
async def download_bundle(lab_id: str) -> Response:
    record = _record(lab_id)
    _not_in_exam(record, "the bundle holds the solution, so it is not available")
    if record.spec.practice_only:
        raise HTTPException(status_code=409, detail="this lab is for practice only: its access policy cannot be deployed")
    path = record.deployment.artifacts.get("bundle") if record.deployment else None
    data = Path(path).read_bytes() if path and Path(path).exists() else build_bundle_bytes(record.spec)
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{lab_id}.zip"'},
    )


@router.post("/hypervisors/preflight", dependencies=[Depends(learners.deployer)])
async def preflight(request: PreflightRequest) -> PreflightResult:
    adapter = get_adapter(request.connection)
    result = await adapter.preflight_check()
    record = _record(request.lab_id) if request.lab_id and store.get(request.lab_id) else None
    if record and not any(c.name == "connectivity" and not c.ok for c in result.checks):
        try:
            result = PreflightResult.from_items(result.hypervisor, result.checks + await adapter.lab_checks(record.spec))
        except (OSError, RuntimeError, asyncssh.Error) as exc:
            result = PreflightResult.from_items(result.hypervisor, [*result.checks, PreflightItem(name="this_lab", ok=False, detail=f"{type(exc).__name__}: {exc}")])
    return result


@router.post("/labs/{lab_id}/deploy", dependencies=[Depends(learners.deployer)])
async def deploy(lab_id: str, request: DeployRequest) -> dict[str, Any]:
    record = _record(lab_id)
    if record.deployment and record.deployment.status in (
        DeploymentStatus.PROVISIONING,
        DeploymentStatus.CONFIGURING,
        DeploymentStatus.DESTROYING,
    ):
        raise HTTPException(status_code=409, detail=f"lab is {record.deployment.status.value}")
    if reason := get_adapter(request.connection).refuses(record.spec):
        raise HTTPException(status_code=409, detail=reason)
    try:
        orchestrator.start_deployment(record, request.connection)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return _lab_payload(record)


@router.get("/labs/{lab_id}/deployment")
async def deployment(lab_id: str) -> dict[str, Any]:
    record = _record(lab_id)
    return {
        "deployment": record.deployment.model_dump(mode="json") if record.deployment else None,
        "connected": record.connection is not None,
    }


@router.post("/labs/{lab_id}/hints/next")
async def next_hint(lab_id: str) -> dict[str, Any]:
    record = _record(lab_id)
    _not_in_exam(record, "hints are off")
    hints = record.spec.troubleshooting_guide.progressive_hints
    if record.hints_revealed < len(hints):
        record.hints_revealed += 1
        store.save(record)
    return {"hints": hints[: record.hints_revealed], "total": len(hints)}


@router.post("/labs/{lab_id}/solution")
async def reveal_solution(lab_id: str) -> dict[str, Any]:
    record = _record(lab_id)
    _not_in_exam(record, "the solution is hidden")
    if not record.solved_at:  # a solved lab shows its solution already, and looking costs nothing
        record.solution_revealed = True
        record.hints_revealed = len(record.spec.troubleshooting_guide.progressive_hints)
        store.save(record)
    return _lab_payload(record)


@router.post("/labs/{lab_id}/verify")
async def verify(lab_id: str) -> VerificationReport:
    record = _record(lab_id)
    if record.deployment is None or record.deployment.status != DeploymentStatus.READY:
        raise HTTPException(status_code=409, detail="the lab must be deployed and ready before it can be verified")
    if record.connection is not None and not get_adapter(record.connection).supports_live:
        raise HTTPException(status_code=409, detail="offline bundles are verified with verify.sh inside the bundle")
    try:
        return await orchestrator.verify(record)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


def _live(record: LabRecord) -> None:
    if record.deployment is None or record.deployment.status != DeploymentStatus.READY:
        raise HTTPException(status_code=409, detail="the lab must be deployed and ready")
    if record.connection is not None and not get_adapter(record.connection).supports_live:
        raise HTTPException(status_code=409, detail="an offline bundle runs elsewhere: copy the config from the BIG-IP there")


@router.get("/labs/{lab_id}/bigip-config")
async def bigip_config(lab_id: str) -> dict[str, str]:
    """The deployed lab BIG-IP's config and live state, for the toolkit tabs. Read-only."""
    record = _record(lab_id)
    _live(record)
    try:
        return await orchestrator.export_config(record)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"the BIG-IP did not answer: {type(exc).__name__}")


@router.get("/labs/{lab_id}/bigip-configs")
async def bigip_configs(lab_id: str) -> dict[str, list[dict[str, str]]]:
    """Every lab BIG-IP's config and live state, for the toolkit's fleet view. Read-only."""
    record = _record(lab_id)
    _live(record)
    try:
        return {"boxes": await orchestrator.export_configs(record)}
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"a BIG-IP did not answer: {type(exc).__name__}")


class SnapshotStart(BaseModel):
    interval_minutes: float = Field(default=5, ge=snapshots.MIN_MINUTES, le=snapshots.MAX_MINUTES)


def _export_for(record: LabRecord):
    return lambda: orchestrator.export_config(record)


@router.post("/labs/{lab_id}/snapshots", dependencies=[Depends(learners.deployer)])
async def snapshots_start(lab_id: str, body: SnapshotStart) -> dict[str, Any]:
    """Save the lab BIG-IP's config every few minutes, when it changed (read-only on the BIG-IP)."""
    record = _record(lab_id)
    _live(record)
    lab = record.spec.metadata.lab_id
    snapshots.start(Path(data_dir()), lab, body.interval_minutes, _export_for(record))
    return snapshots.status(Path(data_dir()), lab)


@router.post("/labs/{lab_id}/snapshots/now", dependencies=[Depends(learners.deployer)])
async def snapshots_now(lab_id: str) -> dict[str, Any]:
    record = _record(lab_id)
    _live(record)
    lab = record.spec.metadata.lab_id
    try:
        result = await snapshots.take(Path(data_dir()), lab, _export_for(record))
    except (RuntimeError, httpx.HTTPError) as exc:
        raise HTTPException(status_code=502, detail=f"the BIG-IP did not answer: {exc}")
    return {**snapshots.status(Path(data_dir()), lab), **result}


@router.post("/labs/{lab_id}/snapshots/stop", dependencies=[Depends(learners.deployer)])
async def snapshots_stop(lab_id: str) -> dict[str, Any]:
    lab = _record(lab_id).spec.metadata.lab_id
    snapshots.stop(lab)
    return snapshots.status(Path(data_dir()), lab)


@router.get("/labs/{lab_id}/snapshots")
async def snapshots_list(lab_id: str) -> dict[str, Any]:
    lab = _record(lab_id).spec.metadata.lab_id
    return snapshots.status(Path(data_dir()), lab)


@router.get("/labs/{lab_id}/snapshots/{name}")
async def snapshots_read(lab_id: str, name: str) -> Response:
    lab = _record(lab_id).spec.metadata.lab_id
    try:
        return Response(snapshots.read(Path(data_dir()), lab, name), media_type="text/plain")
    except (ValueError, FileNotFoundError):
        raise HTTPException(status_code=404, detail="no such snapshot")


@router.post("/labs/{lab_id}/teardown", dependencies=[Depends(learners.deployer)])
async def teardown(lab_id: str) -> dict[str, Any]:
    record = _record(lab_id)
    snapshots.stop(record.spec.metadata.lab_id)
    try:
        await orchestrator.teardown(record)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return _lab_payload(record)


@ws_router.websocket("/ws/labs/{lab_id}/console")
async def console(websocket: WebSocket, lab_id: str, node: str = Query(...)) -> None:
    if not learners.origin_ok(websocket.headers.get("origin")):
        await websocket.close(code=1008)  # a page from somewhere else must not reach a lab's console
        return
    await websocket.accept()
    record = store.get(lab_id)
    if accounts.enabled():
        user = accounts.accounts.who(websocket.cookies.get(accounts.COOKIE))
        allowed = user and not user.must_change and (user.role == "teacher" or (accounts.learners_may_deploy() and record is not None and record.learner == user.name))
        if not allowed:
            await websocket.send_text("\r\nLog in as a teacher to use this console.\r\n")
            await websocket.close(code=1008)
            return
    if record is None:
        await websocket.send_text("\r\nUnknown lab.\r\n")
        await websocket.close()
        return
    try:
        terminal = build_terminal(record, node)
    except LookupError as exc:
        await websocket.send_text(f"\r\n\x1b[31m{exc}\x1b[0m\r\n")
        await websocket.close()
        return
    await websocket.send_text(f"\x1b[36mConnecting to {node} ({record.deployment.console_targets.get(node)})...\x1b[0m\r\n")
    await bridge(websocket, terminal)
