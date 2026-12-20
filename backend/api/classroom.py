"""Routes for class mode: assignments a teacher sets, and a learner's work on them."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from api.learn import TMOS
from api.routes import _lab_payload
from models.lab_spec import Difficulty, Module
from services import accounts, exams, learners
from services import assignments as tasks
from services.assignments import Assignment, AssignmentError, assignments
from services.lab_store import store

router = APIRouter(prefix="/api", dependencies=[Depends(learners.set_learner)])


def _find(assignment_id: str) -> Assignment:
    a = assignments.get(assignment_id)
    if a is None:
        raise HTTPException(status_code=404, detail="no such assignment")
    return a


def _mine(assignment_id: str) -> tuple[Assignment, str]:
    """For somebody else's assignment the answer is the same as for none."""
    a, me = _find(assignment_id), learners.current.get()
    if not me:
        raise HTTPException(status_code=409, detail="pick your name at the top of the page first, so your work is kept under it")
    if not a.meant_for(me):
        raise HTTPException(status_code=404, detail="no such assignment")
    return a, next((x for x in a.work if tasks.same(x, me)), me)


def _roster() -> list[str]:
    if accounts.enabled():
        return [u.name for u in accounts.accounts.all() if u.role == "learner"]
    return sorted({r.learner for r in store.all() if r.learner} | {e.learner for e in exams.exams.all() if e.learner}, key=str.casefold)


# ---------------------------------------------------------------------- the learner

@router.get("/assignments")
def my_assignments() -> list[dict[str, Any]]:
    me = learners.current.get()
    return [tasks.for_learner(a, me, store, exams.exams) for a in assignments.all() if a.meant_for(me)]


@router.post("/assignments/{assignment_id}/labs/{number}")
def open_assigned_lab(assignment_id: str, number: int) -> dict[str, Any]:
    a, me = _mine(assignment_id)
    try:
        return _lab_payload(tasks.open_lab(a, number, me, store, assignments))
    except AssignmentError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/assignments/{assignment_id}/exam")
def open_assigned_exam(assignment_id: str) -> dict[str, Any]:
    a, me = _mine(assignment_id)
    try:
        return exams.view(tasks.open_exam(a, me, store, assignments, exams.exams), store)
    except AssignmentError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


# ---------------------------------------------------------------------- the teacher

class NewAssignment(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    note: str = Field(default="", max_length=2000)
    kind: Literal["labs", "exam"] = "labs"
    keys: list[str] = Field(default_factory=list, max_length=20, description="Built-in labs; leave empty to have some picked")
    module: Module | None = None
    difficulty: Difficulty | None = None
    count: int = Field(default=3, ge=1, le=20)
    minutes: int = Field(default=60, ge=5, le=480)
    due_at: str = Field(max_length=40)
    learners: list[str] = Field(default_factory=list, max_length=200, description="Empty: everyone")
    tmos_version: str = Field(default="17.5.1", pattern=TMOS)


@router.get("/class/assignments", dependencies=[Depends(learners.teacher)])
def class_assignments() -> dict[str, Any]:
    roster = _roster()
    return {"learners": roster, "assignments": [tasks.for_teacher(a, roster, store, exams.exams) for a in assignments.all()]}


@router.post("/class/assignments", dependencies=[Depends(learners.teacher)])
def add_assignment(body: NewAssignment) -> dict[str, Any]:
    title = learners.clean(body.title) if len(body.title) <= 40 else " ".join("".join(c for c in body.title if c.isprintable()).split())
    if not title:
        raise HTTPException(status_code=422, detail="give the assignment a title")
    try:
        a = tasks.create(assignments, title, body.kind, body.keys, body.due_at, module=body.module, difficulty=body.difficulty, count=body.count, minutes=body.minutes, note=body.note.strip(),
                         learners=[learners.clean(x) for x in body.learners], tmos=body.tmos_version, created_by=learners.current.get())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return tasks.for_teacher(a, _roster(), store, exams.exams)


class NewDue(BaseModel):
    due_at: str = Field(max_length=40)


@router.post("/class/assignments/{assignment_id}/due", dependencies=[Depends(learners.teacher)])
def move_due(assignment_id: str, body: NewDue) -> dict[str, Any]:
    a = _find(assignment_id)
    try:
        a.due_at = tasks.due(body.due_at)
    except AssignmentError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    assignments.save(a)
    return tasks.for_teacher(a, _roster(), store, exams.exams)


@router.delete("/class/assignments/{assignment_id}", dependencies=[Depends(learners.teacher)])
def drop_assignment(assignment_id: str) -> dict[str, bool]:
    """Takes the assignment away. The labs and exams people did for it stay theirs."""
    _find(assignment_id)
    return {"deleted": assignments.delete(assignment_id)}
