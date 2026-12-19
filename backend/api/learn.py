"""Routes for learning with labs: practice without a hypervisor, review, progress, exams and own-config labs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from adapters import get_adapter
from api.routes import _lab_payload, _not_in_exam, _record
from models.deployment import DeploymentStatus, DeployRequest
from models.lab_spec import Difficulty, Module
from services import diagnosis, exams, own_config, snapshots
from services.lab_state import lab_state, render_tmsh
from services.lab_store import LabRecord, now, store
from services.remote import data_dir
from services.scoring import progress
from services.validators import validate_candidate

router = APIRouter(prefix="/api")
TMOS = r"^\d+\.\d+(\.\d+)*$"


# ---------------------------------------------------------------------- saved labs

@router.delete("/labs/{lab_id}")
async def delete_lab(lab_id: str) -> dict[str, bool]:
    record = _record(lab_id)
    _not_in_exam(record, "a lab cannot be deleted")
    up = record.deployment and record.deployment.status not in (DeploymentStatus.DESTROYED, DeploymentStatus.PENDING)
    if up and record.deployment.hypervisor.value != "bundle":
        raise HTTPException(status_code=409, detail="this lab may still be running on the hypervisor: tear it down first")
    snapshots.stop(record.spec.metadata.lab_id)
    return {"deleted": store.delete(lab_id)}


@router.post("/labs/{lab_id}/reconnect")
async def reconnect(lab_id: str, request: DeployRequest) -> dict[str, Any]:
    """Give a lab its hypervisor login back after a server restart: logins are kept in memory only."""
    record = _record(lab_id)
    if record.deployment is None or record.deployment.status == DeploymentStatus.DESTROYED:
        raise HTTPException(status_code=409, detail="this lab is not deployed")
    if request.connection.kind != record.deployment.hypervisor:
        raise HTTPException(status_code=409, detail=f"this lab runs on {record.deployment.hypervisor.value}: pick that target and fill in its login first")
    check = await get_adapter(request.connection).preflight_check()
    failed = next((c for c in check.checks if c.name == "connectivity" and not c.ok), None)
    if failed:
        raise HTTPException(status_code=409, detail=f"could not connect: {failed.detail}")
    record.connection = request.connection
    return _lab_payload(record)


@router.get("/progress")
async def get_progress() -> dict[str, Any]:
    return progress([r for r in store.all() if not exams.running(r)])


# ---------------------------------------------------------------------- practice

@router.post("/labs/{lab_id}/practice")
async def practice(lab_id: str) -> dict[str, Any]:
    """The broken lab as config files, and everything a diagnosis can name. Starts the clock."""
    record = _record(lab_id)
    if not record.started_at:
        record.started_at = now()
        store.save(record)
    spec = record.spec
    return {
        "started_at": record.started_at,
        "boxes": render_tmsh(spec, lab_state(spec, fixed=False)),
        "facts": diagnosis.facts(spec),
        "objects": diagnosis.options(spec),
        "total": None if exams.running(record) else len(diagnosis.answer(spec)),
        "found": 0 if exams.running(record) else len(record.found),
    }


class Diagnosis(BaseModel):
    object: str = Field(max_length=200)
    setting: str = Field(max_length=100)
    value: str | None = Field(default=None, max_length=200_000, description="New value as text; empty removes the setting; leave out to name the place only")


@router.post("/labs/{lab_id}/diagnose")
async def diagnose(lab_id: str, body: Diagnosis) -> dict[str, Any]:
    record = _record(lab_id)
    exam = exams.exams.get(record.exam_id)
    if exam and exam.over:
        raise HTTPException(status_code=409, detail="the exam is over")
    if exam and len(record.diagnoses) >= exams.ANSWERS:
        raise HTTPException(status_code=409, detail=f"you have used your {exams.ANSWERS} answers for this lab")
    if not exam and (record.solved_at or record.solution_revealed):
        raise HTTPException(status_code=409, detail="this lab is finished; build it again to practise once more")
    try:
        result = diagnosis.grade(record.spec, record.found, body.object, body.setting, body.value)
    except diagnosis.BadDiagnosis as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    record.started_at = record.started_at or now()
    again = result["setting_ok"] and result["found"] == record.found
    record.diagnoses.append({"object": body.object, "setting": body.setting, "right": result["setting_ok"], "at": now()})
    record.found = result["found"]
    if not result["setting_ok"]:
        record.wrong_attempts += 1
    elif result["edit"]:
        edit = result["edit"]
        record.edits = [e for e in record.edits if (e["object"], e["setting"]) != (edit["object"], edit["setting"])] + [edit]
    if result["solved"] and not record.solved_at:
        record.solved_at, record.solved_by = now(), "diagnosis"
    store.save(record)
    if exam:
        return {"recorded": True, "answers_left": exams.ANSWERS - len(record.diagnoses), "lab": _lab_payload(record)}
    return {
        "recorded": True, "object_ok": result["object_ok"], "setting_ok": result["setting_ok"], "value": result["value"], "again": again,
        "found": len(result["found"]), "total": result["total"], "solved": result["solved"], "lab": _lab_payload(record),
    }


@router.get("/labs/{lab_id}/review")
async def review(lab_id: str) -> dict[str, Any]:
    """The lab as it started, as the official fix leaves it, and the learner's own version. Only once it is finished."""
    record = _record(lab_id)
    _not_in_exam(record, "the review is not available")
    exam = exams.exams.get(record.exam_id)
    if not (record.solved_at or record.solution_revealed or (exam and exam.over)):
        raise HTTPException(status_code=409, detail="solve the lab, or reveal its solution, to see the review")
    spec = record.spec
    shots = [i["name"] for i in snapshots.status(Path(data_dir()), spec.metadata.lab_id)["items"]]
    return {
        "start": render_tmsh(spec, lab_state(spec, fixed=False)),
        "official": render_tmsh(spec, lab_state(spec, fixed=True)),
        "mine": render_tmsh(spec, diagnosis.with_edits(spec, record.edits)) if record.edits else None,
        "snapshots": [shots[0], shots[-1]] if len(shots) > 1 else [],
    }


# ---------------------------------------------------------------------- exams

class ExamRequest(BaseModel):
    module: Module | None = None
    difficulty: Difficulty | None = None
    count: int = Field(default=5, ge=1, le=20)
    minutes: int = Field(default=60, ge=5, le=480)
    tmos_version: str = Field(default="17.5.1", pattern=TMOS)


def _exam(exam_id: str) -> exams.Exam:
    exam = exams.exams.get(exam_id)
    if exam is None:
        raise HTTPException(status_code=404, detail="no such exam")
    return exam


@router.get("/exams")
async def list_exams() -> list[dict[str, Any]]:
    return [{k: v for k, v in exams.view(e, store).items() if k != "labs"} | {"count": len(e.lab_ids)} for e in exams.exams.all()]


@router.post("/exams")
async def start_exam(body: ExamRequest) -> dict[str, Any]:
    if any(not e.over for e in exams.exams.all()):
        raise HTTPException(status_code=409, detail="an exam is already running: finish it first")
    try:
        exam = exams.start(store, exams.exams, body.module, body.difficulty, body.count, body.minutes, body.tmos_version)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return exams.view(exam, store)


@router.get("/exams/{exam_id}")
async def get_exam(exam_id: str) -> dict[str, Any]:
    return exams.view(_exam(exam_id), store)


@router.post("/exams/{exam_id}/finish")
async def finish_exam(exam_id: str) -> dict[str, Any]:
    exam = _exam(exam_id)
    if not exam.over:
        exam.finished_at = now()
        exams.exams.save(exam)
    return exams.view(exam, store)


# ---------------------------------------------------------------------- a lab from your own config

class ConfigText(BaseModel):
    config: str = Field(min_length=1, max_length=own_config.MAX_CONFIG)


class OwnLab(ConfigText):
    virtual: str = Field(max_length=300)
    fault: Literal["random", "member-port", "members-disabled", "vs-disabled", "vs-vlan", "vs-port", "monitor-send", "monitor-receive", "ciphers"] = "random"
    ticket: str = Field(default="", max_length=2000)
    tmos_version: str = Field(default="17.5.1", pattern=TMOS)


@router.post("/labs/from-config/inspect")
def inspect_config(body: ConfigText) -> list[dict[str, Any]]:
    """The virtual servers a lab can be built from. The text is read here and not stored."""
    try:
        return own_config.inspect(body.config)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/labs/from-config")
def lab_from_config(body: OwnLab) -> dict[str, Any]:
    if 0 < len(body.ticket.strip()) < 20:
        raise HTTPException(status_code=422, detail="write at least 20 characters for the ticket, or leave it empty")
    try:
        candidate, notes = own_config.build(body.config, body.virtual, body.fault, body.tmos_version, body.ticket)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    spec, errors = validate_candidate(candidate)
    if spec is None:
        raise HTTPException(status_code=422, detail=f"this virtual server could not be made into a lab: {errors[0]}")
    record = LabRecord(spec=spec, provider="your config")
    store.save(record)
    return _lab_payload(record) | {"notes": notes}
