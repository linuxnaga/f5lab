"""Lab persistence: specs and deployment state on disk, hypervisor credentials in memory only."""

from __future__ import annotations

import json
import os
import re
import shutil
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from models.deployment import DeploymentState, DeploymentStatus, HypervisorConnection
from models.lab_spec import CanonicalLabSpec

DATA_DIR = Path(os.getenv("LABFORGE_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))


# What a learner did with a lab, kept beside its spec.
HISTORY = ("created_at", "started_at", "solved_at", "solved_by", "wrong_attempts", "diagnoses", "found", "edits", "exam_id", "assignment_id", "learner", "scenario_key", "verified", "verify_note", "source_key", "commands", "tutor", "tutor_used", "explanations", "debrief")
IN_FLIGHT = {DeploymentStatus.PENDING, DeploymentStatus.PROVISIONING, DeploymentStatus.CONFIGURING, DeploymentStatus.DESTROYING}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class LabRecord:
    spec: CanonicalLabSpec
    provider: str = "template"
    hints_revealed: int = 0
    solution_revealed: bool = False
    deployment: DeploymentState | None = None
    created_at: str = field(default_factory=now)
    started_at: str | None = None
    solved_at: str | None = None
    solved_by: str | None = None  # "verify" on a running lab, "diagnosis" in practice
    wrong_attempts: int = 0
    diagnoses: list[dict[str, Any]] = field(default_factory=list)
    found: list[int] = field(default_factory=list)  # findings of the answer already named
    edits: list[dict[str, Any]] = field(default_factory=list)  # the learner's own changes, for the review
    exam_id: str | None = None
    assignment_id: str | None = None  # set by a teacher (class mode)
    learner: str = ""
    scenario_key: str | None = None  # the catalog entry it was built from
    source_key: str | None = None  # the AI catalog entry it was generated from
    verified: str = "yes"  # what the simulation says: yes, wrong or unknown
    verify_note: str = ""
    commands: list[dict[str, Any]] = field(default_factory=list)  # typed on the simulated console
    tutor: list[dict[str, str]] = field(default_factory=list)
    tutor_used: int = 0  # questions asked before the lab was solved: they cost points
    explanations: int = 0
    debrief: dict[str, Any] | None = None
    connection: HypervisorConnection | None = field(default=None, repr=False)


class LabStore:
    def __init__(self, root: Path = DATA_DIR) -> None:
        self.root = root / "labs"
        self.root.mkdir(parents=True, exist_ok=True)
        self._labs: dict[str, LabRecord] = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        for spec_file in self.root.glob("*/spec.json"):
            try:
                data = json.loads(spec_file.read_text(encoding="utf-8"))
                record = LabRecord(
                    spec=CanonicalLabSpec.model_validate(data["spec"]),
                    provider=data.get("provider", "template"),
                    hints_revealed=data.get("hints_revealed", 0),
                    solution_revealed=data.get("solution_revealed", False),
                    **{k: data[k] for k in HISTORY if k in data},
                )
                if "created_at" not in data:  # saved by an older version
                    record.created_at = datetime.fromtimestamp(spec_file.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")
                dep_file = spec_file.parent / "deployment.json"
                if dep_file.exists():
                    record.deployment = DeploymentState.model_validate_json(dep_file.read_text(encoding="utf-8"))
                    if record.deployment.status in IN_FLIGHT:  # nothing is working on it any more
                        record.deployment.status = DeploymentStatus.FAILED
                        record.deployment.error = "the LabForge server was restarted while this was running; reconnect and tear the lab down"
                self._labs[record.spec.metadata.lab_id] = record
            except (OSError, ValueError, KeyError):
                continue

    def save(self, record: LabRecord) -> None:
        lab_dir = self.root / record.spec.metadata.lab_id
        lab_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "spec": record.spec.model_dump(mode="json"),
            "provider": record.provider,
            "hints_revealed": record.hints_revealed,
            "solution_revealed": record.solution_revealed,
            **{k: getattr(record, k) for k in HISTORY},
        }
        with self._lock:
            self._labs[record.spec.metadata.lab_id] = record
            (lab_dir / "spec.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
            if record.deployment is not None:
                (lab_dir / "deployment.json").write_text(record.deployment.model_dump_json(indent=2), encoding="utf-8")

    def delete(self, lab_id: str) -> bool:
        """Remove a lab and its folder (spec, deployment state, snapshots)."""
        with self._lock:
            # The name comes from the store's own list and has the shape of a lab id.
            known = next((k for k in self._labs if k == lab_id and re.fullmatch(r"[a-z0-9][a-z0-9-]{2,47}", k)), None)
            if known is None:
                return False
            del self._labs[known]
            folder = next((p for p in self.root.iterdir() if p.name == known and p.is_dir() and not p.is_symlink()), None)
            if folder is not None:
                shutil.rmtree(folder)
            return True

    def get(self, lab_id: str) -> LabRecord | None:
        return self._labs.get(lab_id)

    def all(self) -> list[LabRecord]:
        return sorted(self._labs.values(), key=lambda r: (r.created_at, r.spec.metadata.lab_id), reverse=True)


store = LabStore()
