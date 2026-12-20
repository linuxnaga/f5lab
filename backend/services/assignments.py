"""Class mode: a teacher sets labs or an exam with a due date, and sees who is where.

Everybody gets the same built-in labs, each their own copy. A lab is numbered, never named by its
scenario, because the scenario's key would give the answer away. Results of a running exam are shown
to nobody, not even here: without logins anyone can open the class page.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from models.lab_spec import Difficulty, Module
from services import exams
from services.lab_store import DATA_DIR, LabRecord, LabStore, now
from services.scenario_library import SCENARIO_INDEX
from services.scoring import score
from services.validators import validate_candidate


class AssignmentError(ValueError):
    pass


def same(a: str, b: str) -> bool:
    return a.casefold() == b.casefold()


@dataclass
class Assignment:
    id: str
    title: str
    kind: str  # labs or exam
    keys: list[str]
    due_at: str
    created_at: str
    note: str = ""
    minutes: int = 60
    tmos: str = "17.5.1"
    created_by: str = ""
    learners: list[str] = field(default_factory=list)  # empty: everyone
    work: dict[str, dict[str, Any]] = field(default_factory=dict)  # learner -> {"labs": {"1": lab id}} or {"exam": exam id}

    @property
    def overdue(self) -> bool:
        return datetime.now(timezone.utc) > datetime.fromisoformat(self.due_at)

    def meant_for(self, learner: str) -> bool:
        return bool(learner) and (not self.learners or any(same(learner, x) for x in self.learners) or learner in self.work)


class AssignmentStore:
    def __init__(self, root: Path = DATA_DIR) -> None:
        self.root = root / "assignments"
        self._all: dict[str, Assignment] = {}
        self.lock = threading.RLock()
        for path in self.root.glob("*.json"):
            try:
                a = Assignment(**json.loads(path.read_text(encoding="utf-8")))
                self._all[a.id] = a
            except (OSError, ValueError, TypeError):
                continue

    def save(self, a: Assignment) -> None:
        with self.lock:
            self.root.mkdir(parents=True, exist_ok=True)
            self._all[a.id] = a
            (self.root / f"{a.id}.json").write_text(json.dumps(asdict(a), indent=2), encoding="utf-8")

    def get(self, assignment_id: str | None) -> Assignment | None:
        return self._all.get(assignment_id or "")

    def all(self) -> list[Assignment]:
        return sorted(self._all.values(), key=lambda a: (a.due_at, a.created_at), reverse=True)

    def delete(self, assignment_id: str) -> bool:
        with self.lock:
            # The file name comes from the store's own list and has the shape of an id.
            known = next((k for k in self._all if k == assignment_id and re.fullmatch(r"task-[0-9a-f]{8}", k)), None)
            if known is None:
                return False
            del self._all[known]
            (self.root / f"{known}.json").unlink(missing_ok=True)
            return True


assignments = AssignmentStore()


def due(text: str) -> str:
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise AssignmentError("the due date is not a date")
    if when.tzinfo is None:
        raise AssignmentError("the due date needs a time zone")
    if when <= datetime.now(timezone.utc):
        raise AssignmentError("the due date is in the past")
    return when.astimezone(timezone.utc).isoformat(timespec="seconds")


def create(store: AssignmentStore, title: str, kind: str, keys: list[str], due_at: str, *, module: Module | None = None, difficulty: Difficulty | None = None, count: int = 0,
           minutes: int = 60, note: str = "", learners: list[str] | None = None, tmos: str = "17.5.1", created_by: str = "") -> Assignment:
    keys = list(dict.fromkeys(keys))
    if unknown := [k for k in keys if k not in SCENARIO_INDEX]:
        raise AssignmentError(f"not a built-in lab: {', '.join(unknown[:3])}")
    if kind == "exam" and (bad := [k for k in keys if k in exams.NOT_FOR_EXAMS]):
        raise AssignmentError(f"too long for an exam: {', '.join(SCENARIO_INDEX[k].key for k in bad)}")
    if not keys:
        keys = exams.pick(module, difficulty, count)
    names: list[str] = []
    for x in learners or []:
        if x and not any(same(x, y) for y in names):
            names.append(x)
    a = Assignment(id=f"task-{secrets.token_hex(4)}", title=title, kind=kind, keys=keys, due_at=due(due_at), created_at=now(), note=note, minutes=minutes, tmos=tmos, created_by=created_by, learners=names)
    store.save(a)
    return a


def open_lab(a: Assignment, number: int, learner: str, labs: LabStore, store: AssignmentStore) -> LabRecord:
    """The learner's own copy of one lab, built when it is first opened."""
    if a.kind != "labs" or not 1 <= number <= len(a.keys):
        raise AssignmentError("no such lab in this assignment")
    with store.lock:
        mine = a.work.setdefault(learner, {"labs": {}})
        if record := labs.get(mine["labs"].get(str(number), "")):
            return record
        key = a.keys[number - 1]
        spec, errors = validate_candidate(SCENARIO_INDEX[key].build(f"{a.id}-{number}-{secrets.token_hex(3)}", a.tmos))
        if spec is None:
            raise RuntimeError(f"scenario {key} is not valid: {errors[0]}")
        record = LabRecord(spec=spec, learner=learner, scenario_key=key, assignment_id=a.id)
        labs.save(record)
        mine["labs"][str(number)] = spec.metadata.lab_id
        store.save(a)
        return record


def open_exam(a: Assignment, learner: str, labs: LabStore, store: AssignmentStore, exam_store: exams.ExamStore) -> exams.Exam:
    if a.kind != "exam":
        raise AssignmentError("this assignment is not an exam")
    with store.lock:
        if exam := exam_store.get(a.work.get(learner, {}).get("exam")):
            return exam
        if a.overdue:
            raise AssignmentError("the due date has passed, so this exam can no longer be started")
        if any(not e.over and e.learner == learner for e in exam_store.all()):
            raise AssignmentError("another exam is running: finish it first")
        exam = exams.start(labs, exam_store, None, None, len(a.keys), a.minutes, a.tmos, learner, keys=a.keys)
        a.work[learner] = {"exam": exam.id}
        store.save(a)
        return exam


def _last(r: LabRecord) -> str:
    return max([r.started_at or "", r.solved_at or "", *(d.get("at", "") for d in r.diagnoses[-1:]), *(c.get("at", "") for c in r.commands[-1:])])


def standing(a: Assignment, learner: str, labs: LabStore, exam_store: exams.ExamStore) -> dict[str, Any]:
    """How far one learner is. State: new, working, done; late when finished after the due date, or not finished by it."""
    mine = next((w for name, w in a.work.items() if same(name, learner)), {})
    out: dict[str, Any] = {"learner": learner, "state": "new", "late": False, "last": None, "labs": [], "points": None, "exam": None}
    finished: list[str] = []
    if a.kind == "exam":
        if exam := exam_store.get(mine.get("exam")):
            seen = exams.view(exam, labs)
            out["state"] = "done" if exam.over else "working"
            out["exam"] = {"id": exam.id, "over": exam.over, "ends_at": seen["ends_at"], "answered": sum(1 for x in seen["labs"] if x["answers"]), "count": len(seen["labs"]), "percent": seen.get("percent"), "passed": seen.get("passed")}
            out["points"], out["last"] = seen.get("percent"), max([exam.started_at, *(_last(r) for i in exam.lab_ids if (r := labs.get(i)))])
            if exam.over:
                finished.append(exam.finished_at or exam.ends_at.isoformat())
    else:
        points = []
        for n in range(1, len(a.keys) + 1):
            r = labs.get(mine.get("labs", {}).get(str(n), ""))
            s = score(r) if r else None
            state = "new" if r is None else "solved" if r.solved_at else "shown" if r.solution_revealed else "working"
            out["labs"].append({"number": n, "lab_id": r.spec.metadata.lab_id if r else None, "state": state, "points": s["points"] if s else None, "wrong": r.wrong_attempts if r else 0, "hints": r.hints_revealed if r else 0})
            if r:
                out["state"] = "working"
                out["last"] = max(out["last"] or "", _last(r)) or None
            if s:
                points.append(s["points"])
                finished.append(r.solved_at or _last(r) or r.created_at)  # type: ignore[union-attr]
        if a.keys and len(finished) == len(a.keys):
            out["state"], out["points"] = "done", round(sum(points) / len(points))
    due_at = datetime.fromisoformat(a.due_at)
    out["late"] = max(map(datetime.fromisoformat, finished)) > due_at if out["state"] == "done" else a.overdue
    return out


@lru_cache(maxsize=512)
def _about(key: str, tmos: str) -> dict[str, Any]:
    """What the lab itself is called; the catalog's own title can say more than a learner should know."""
    spec = validate_candidate(SCENARIO_INDEX[key].build("title-only", tmos))[0] if key in SCENARIO_INDEX else None
    if spec is None:
        return {"title": "No longer built in", "module": "", "difficulty": "", "minutes": 0}
    m = spec.metadata
    return {"title": m.title, "module": m.module.value, "difficulty": m.difficulty.value, "minutes": m.estimated_minutes}


def _titles(a: Assignment) -> list[dict[str, Any]]:
    return [{"number": n} | _about(key, a.tmos) for n, key in enumerate(a.keys, 1)]


def _head(a: Assignment) -> dict[str, Any]:
    return {"id": a.id, "title": a.title, "note": a.note, "kind": a.kind, "due_at": a.due_at, "overdue": a.overdue, "minutes": a.minutes if a.kind == "exam" else None, "count": len(a.keys), "created_at": a.created_at}


def for_learner(a: Assignment, learner: str, labs: LabStore, exam_store: exams.ExamStore) -> dict[str, Any]:
    # An exam's labs are listed only once it has begun.
    s = standing(a, learner, labs, exam_store)
    return _head(a) | {"labs": [t | lab for t, lab in zip(_titles(a), s["labs"])] if a.kind == "labs" else [], "standing": {k: s[k] for k in ("state", "late", "points", "exam")}}


def for_teacher(a: Assignment, roster: list[str], labs: LabStore, exam_store: exams.ExamStore) -> dict[str, Any]:
    names: list[str] = []
    for x in [*(a.learners or roster), *a.work]:
        if x and not any(same(x, y) for y in names):
            names.append(x)
    rows = [standing(a, x, labs, exam_store) for x in sorted(names, key=str.casefold)]
    return _head(a) | {"everyone": not a.learners, "labs": _titles(a), "rows": rows, "done": sum(r["state"] == "done" for r in rows), "working": sum(r["state"] == "working" for r in rows)}
