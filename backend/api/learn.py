"""Routes for learning with labs: practice without a hypervisor, review, progress, exams and own-config labs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

from adapters import get_adapter
from api.routes import _lab_payload, _not_in_exam, _record
from models.deployment import DeploymentStatus, DeployRequest
from models.lab_spec import Difficulty, Module
from services import assignments, diagnosis, exams, learners, own_config, paths, sharing, snapshots
from services.lab_console import Console
from services.lab_state import lab_state, render_tmsh
from services.lab_store import LabRecord, now, store
from services.remote import data_dir
from services.scoring import progress
from services.simulator import faithful
from services.validators import validate_candidate

router = APIRouter(prefix="/api", dependencies=[Depends(learners.set_learner)])
TMOS = r"^\d+\.\d+(\.\d+)*$"


# ---------------------------------------------------------------------- saved labs

@router.delete("/labs/{lab_id}")
async def delete_lab(lab_id: str) -> dict[str, bool]:
    record = _record(lab_id)
    _not_in_exam(record, "a lab cannot be deleted")
    if assignments.assignments.get(record.assignment_id):
        raise HTTPException(status_code=409, detail="this lab belongs to an assignment, so it stays until the teacher removes the assignment")
    up = record.deployment and record.deployment.status not in (DeploymentStatus.DESTROYED, DeploymentStatus.PENDING)
    if up and record.deployment.hypervisor.value != "bundle":
        raise HTTPException(status_code=409, detail="this lab may still be running on the hypervisor: tear it down first")
    snapshots.stop(record.spec.metadata.lab_id)
    return {"deleted": store.delete(lab_id)}


@router.post("/labs/{lab_id}/reconnect", dependencies=[Depends(learners.deployer)])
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
    return progress([r for r in store.all() if not exams.running(r) and learners.mine(r.learner)])


# ---------------------------------------------------------------------- practice

@router.post("/labs/{lab_id}/practice")
async def practice(lab_id: str) -> dict[str, Any]:
    """The broken lab as config files, and everything a diagnosis can name. Starts the clock."""
    record = _record(lab_id)
    if not record.started_at:
        record.started_at = now()
        store.save(record)
    spec = record.spec
    state = lab_state(spec, fixed=False)
    console = Console(spec, _console_state(record)) if faithful(spec) else None
    live = Console(spec, state) if console else None
    return {
        "started_at": record.started_at,
        "boxes": [{**b, "state": live.status(b["node"]) if live else ""} for b in render_tmsh(spec, state)],
        "console": {"nodes": [{"node": n, "prompt": console.prompt(n)} for n in console.nodes()]} if console else None,
        "facts": diagnosis.facts(spec),
        "objects": diagnosis.options(spec),
        "total": None if exams.running(record) else len(diagnosis.answer(spec)),
        "found": 0 if exams.running(record) else len(record.found),
    }


def _console_state(record: LabRecord) -> Any:
    """Faults already found show as fixed, so the ones that are left stand out. Never during an exam."""
    return lab_state(record.spec, fixed=False) if exams.running(record) else diagnosis.with_findings(record.spec, record.found)


class Command(BaseModel):
    node: str = Field(max_length=40)
    command: str = Field(max_length=500)


@router.post("/labs/{lab_id}/console")
async def simulated_console(lab_id: str, body: Command) -> dict[str, str]:
    """Answer one troubleshooting command from the simulation. Nothing is run anywhere."""
    record = _record(lab_id)
    if not faithful(record.spec):
        raise HTTPException(status_code=409, detail="this lab does things the simulation does not know, so it has no simulated console")
    console = Console(record.spec, _console_state(record))
    if body.node not in console.nodes():
        raise HTTPException(status_code=404, detail="no such node in this lab")
    output = console.run(body.node, body.command)
    if body.command.strip():  # for the debrief
        record.commands = [*record.commands, {"node": body.node, "command": body.command.strip(), "at": now()}][-200:]
        store.save(record)
    return {"prompt": console.prompt(body.node), "output": output}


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
    if exam is None or learners.hidden(exam.learner):
        raise HTTPException(status_code=404, detail="no such exam")
    return exam


@router.get("/exams")
async def list_exams() -> list[dict[str, Any]]:
    return [{k: v for k, v in exams.view(e, store).items() if k != "labs"} | {"count": len(e.lab_ids)} for e in exams.exams.all() if learners.mine(e.learner)]


@router.post("/exams")
async def start_exam(body: ExamRequest) -> dict[str, Any]:
    if any(not e.over and e.learner == learners.current.get() for e in exams.exams.all()):
        raise HTTPException(status_code=409, detail="an exam is already running: finish it first")
    try:
        exam = exams.start(store, exams.exams, body.module, body.difficulty, body.count, body.minutes, body.tmos_version, learners.current.get())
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
    record = LabRecord(spec=spec, provider="your config", learner=learners.current.get())
    store.save(record)
    return _lab_payload(record) | {"notes": notes}


# ---------------------------------------------------------------------- paths, learners, class

@router.get("/paths")
async def learning_paths() -> dict[str, Any]:
    return paths.view([r for r in store.all() if learners.mine(r.learner) and not exams.running(r)])


@router.get("/learners", dependencies=[Depends(learners.teacher)])
async def learner_names() -> list[str]:
    return sorted({r.learner for r in store.all() if r.learner} | {e.learner for e in exams.exams.all() if e.learner}, key=str.casefold)


@router.get("/class", dependencies=[Depends(learners.teacher)])
async def class_report() -> list[dict[str, Any]]:
    """One row per learner, for whoever teaches."""
    names = {r.learner for r in store.all()} | {e.learner for e in exams.exams.all()}
    rows = []
    for name in sorted(names, key=str.casefold):
        records = [r for r in store.all() if r.learner == name and not exams.running(r)]
        done = [exams.view(e, store) for e in exams.exams.all() if e.learner == name and e.over]
        summary = progress(records)
        last = max((r.solved_at or r.started_at or "" for r in records), default="")
        if summary["total"]["started"] or done:
            rows.append({"learner": name, **summary["total"], "modules": {k: v["average"] for k, v in summary["modules"].items()}, "last": last or None,
                         "exams": [{"percent": e["percent"], "passed": e["passed"], "module": e["module"], "started_at": e["started_at"]} for e in done]})
    return rows


# ---------------------------------------------------------------------- sharing

@router.get("/labs/{lab_id}/export")
async def export_lab(lab_id: str) -> Response:
    record = _record(lab_id)
    _not_in_exam(record, "labs cannot be shared")
    name = record.spec.metadata.lab_id
    return Response(sharing.pack(record), media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{name}.labforge.json"'})


class SharedLab(BaseModel):
    file: str = Field(min_length=2, max_length=sharing.MAX_FILE)


@router.post("/labs/import")
def import_lab(body: SharedLab) -> dict[str, Any]:
    try:
        spec, provider, notes = sharing.unpack(body.file, {r.spec.metadata.lab_id for r in store.all()})
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    record = LabRecord(spec=spec, provider=provider, learner=learners.current.get())
    store.save(record)
    return _lab_payload(record) | {"notes": notes}
