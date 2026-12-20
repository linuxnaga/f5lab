"""Exam mode: a set of labs against the clock, with no hints and no results until the end.

Only labs from the built-in library are used, so an exam needs neither an LLM nor a hypervisor. Each lab
takes up to three answers; whether they were right is shown in the report.
"""

from __future__ import annotations

import json
import random
import secrets
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from models.lab_spec import Difficulty, Module
from services.diagnosis import MISSING, objects
from services.lab_state import lab_state
from services.lab_store import DATA_DIR, LabRecord, LabStore, now
from services.scenario_library import SCENARIO_INDEX, SCENARIOS
from services.validators import validate_candidate

ANSWERS, PASS_PERCENT = 3, 70
NOT_FOR_EXAMS = {"fix-drill", "multi-two", "multi-three"}  # need nearly every answer an exam allows


@dataclass
class Exam:
    id: str
    module: str
    minutes: int
    started_at: str
    lab_ids: list[str]
    finished_at: str | None = None
    learner: str = ""
    keys: list[str] = field(default_factory=list)

    @property
    def ends_at(self) -> datetime:
        return datetime.fromisoformat(self.started_at) + timedelta(minutes=self.minutes)

    @property
    def over(self) -> bool:
        return self.finished_at is not None or datetime.now(timezone.utc) >= self.ends_at


class ExamStore:
    def __init__(self, root: Path = DATA_DIR) -> None:
        self.root = root / "exams"
        self._exams: dict[str, Exam] = {}
        self._lock = threading.Lock()
        for path in self.root.glob("*.json"):
            try:
                exam = Exam(**json.loads(path.read_text(encoding="utf-8")))
                self._exams[exam.id] = exam
            except (OSError, ValueError, TypeError):
                continue

    def save(self, exam: Exam) -> None:
        with self._lock:
            self.root.mkdir(parents=True, exist_ok=True)
            self._exams[exam.id] = exam
            (self.root / f"{exam.id}.json").write_text(json.dumps(asdict(exam), indent=2), encoding="utf-8")

    def get(self, exam_id: str | None) -> Exam | None:
        return self._exams.get(exam_id or "")

    def all(self) -> list[Exam]:
        return sorted(self._exams.values(), key=lambda e: e.started_at, reverse=True)


exams = ExamStore()


def running(record: LabRecord) -> Exam | None:
    """The exam this lab belongs to, while it is still on."""
    exam = exams.get(record.exam_id)
    return exam if exam and not exam.over else None


def available(module: Module | None, difficulty: Difficulty | None) -> list[Any]:
    return [s for s in SCENARIOS if s.key not in NOT_FOR_EXAMS and (module is None or s.module == module) and (difficulty is None or s.difficulty == difficulty)]


def pick(module: Module | None, difficulty: Difficulty | None, count: int) -> list[str]:
    pool = available(module, difficulty)
    if len(pool) < count:
        raise ValueError(f"only {len(pool)} built-in labs match, so {count} is not possible")
    return [s.key for s in random.SystemRandom().sample(pool, count)]


def start(labs: LabStore, store: ExamStore, module: Module | None, difficulty: Difficulty | None, count: int, minutes: int, tmos: str, learner: str = "", keys: list[str] | None = None) -> Exam:
    """keys: the labs to use, in this order; otherwise they are picked at random."""
    keys = keys or pick(module, difficulty, count)
    exam = Exam(id=f"exam-{secrets.token_hex(4)}", module=module.value if module else "Mixed", minutes=minutes, started_at=now(), lab_ids=[], learner=learner)
    for i, scenario in enumerate((SCENARIO_INDEX[k] for k in keys), 1):
        # The lab id must not name the scenario: "pool-port-…" would be the answer.
        spec, errors = validate_candidate(scenario.build(f"{exam.id}-{i}", tmos))
        if spec is None:
            raise RuntimeError(f"scenario {scenario.key} is not valid: {errors[0]}")
        labs.save(LabRecord(spec=spec, started_at=exam.started_at, exam_id=exam.id, learner=learner, scenario_key=scenario.key))
        exam.lab_ids.append(spec.metadata.lab_id)
        exam.keys.append(scenario.key)
    store.save(exam)
    return exam


def view(exam: Exam, labs: LabStore) -> dict[str, Any]:
    """The exam for the browser. Results appear only when it is over."""
    items, solved = [], 0
    for lab_id in exam.lab_ids:
        r = labs.get(lab_id)
        if r is None:
            items.append({"lab_id": lab_id, "title": "Deleted lab", "answers": 0, "module": "", "difficulty": ""})
            continue
        m = r.spec.metadata
        item: dict[str, Any] = {"lab_id": lab_id, "title": m.title, "module": m.module.value, "difficulty": m.difficulty.value, "answers": len(r.diagnoses), "answers_max": ANSWERS}
        if exam.over:
            names = {oid: oid.split("/", 1)[1].rsplit("/", 1)[-1] for oid in objects(lab_state(r.spec, False))} | {MISSING: "Something is missing"}
            solved += bool(r.solved_at)
            item |= {
                "solved": bool(r.solved_at), "root_cause": r.spec.troubleshooting_guide.root_cause_explanation,
                "your_answers": [{"object": names.get(d["object"], d["object"]), "setting": d["setting"], "right": d["right"]} for d in r.diagnoses],
            }
        items.append(item)
    out = {"id": exam.id, "learner": exam.learner, "module": exam.module, "minutes": exam.minutes, "started_at": exam.started_at, "ends_at": exam.ends_at.isoformat(), "over": exam.over, "labs": items}
    if exam.over:
        percent = round(100 * solved / len(exam.lab_ids)) if exam.lab_ids else 0
        out |= {"solved": solved, "percent": percent, "passed": percent >= PASS_PERCENT, "pass_percent": PASS_PERCENT, "finished_at": exam.finished_at or exam.ends_at.isoformat()}
    return out
