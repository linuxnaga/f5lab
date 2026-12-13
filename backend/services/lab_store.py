"""Lab persistence: specs and deployment state on disk, hypervisor credentials in memory only."""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path

from models.deployment import DeploymentState, HypervisorConnection
from models.lab_spec import CanonicalLabSpec

DATA_DIR = Path(os.getenv("LABFORGE_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))


@dataclass
class LabRecord:
    spec: CanonicalLabSpec
    provider: str = "template"
    hints_revealed: int = 0
    solution_revealed: bool = False
    deployment: DeploymentState | None = None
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
                )
                dep_file = spec_file.parent / "deployment.json"
                if dep_file.exists():
                    record.deployment = DeploymentState.model_validate_json(dep_file.read_text(encoding="utf-8"))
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
        }
        with self._lock:
            self._labs[record.spec.metadata.lab_id] = record
            (lab_dir / "spec.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
            if record.deployment is not None:
                (lab_dir / "deployment.json").write_text(record.deployment.model_dump_json(indent=2), encoding="utf-8")

    def get(self, lab_id: str) -> LabRecord | None:
        return self._labs.get(lab_id)

    def all(self) -> list[LabRecord]:
        return sorted(self._labs.values(), key=lambda r: r.spec.metadata.lab_id)


store = LabStore()
