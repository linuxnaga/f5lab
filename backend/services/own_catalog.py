"""Labs worth keeping: your own catalog of labs that passed the simulation. They need no AI and cost nothing to
build again. One JSON file each, in the LabForge data folder."""

from __future__ import annotations

import json
import re
import secrets
import threading
from pathlib import Path
from typing import Any

from models.lab_spec import CanonicalLabSpec, GenerationAttempt, GenerationResult
from services.lab_store import DATA_DIR, now
from services.simulator import judge

KEY = re.compile(r"saved-[0-9a-f]{8}")


class OwnCatalog:
    def __init__(self, root: Path = DATA_DIR) -> None:
        self.root = root / "catalog"
        self._items: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        for path in self.root.glob("saved-*.json"):
            try:
                item = json.loads(path.read_text(encoding="utf-8"))
                CanonicalLabSpec.model_validate(item["spec"])
                if KEY.fullmatch(item["key"]):
                    self._items[item["key"]] = item
            except (OSError, ValueError, KeyError, TypeError):
                continue

    def keep(self, spec: CanonicalLabSpec, source: str, source_key: str | None) -> dict[str, Any]:
        if judge(spec).state != "yes":
            raise ValueError("only labs that break and recover as designed in the simulation can be kept")
        same = next((i for i in self._items.values() if _body(i["spec"]) == _body(spec.model_dump(mode="json"))), None)
        if same:
            return same
        item = {"key": f"saved-{secrets.token_hex(4)}", "source": source, "source_key": source_key, "saved_at": now(), "spec": spec.model_dump(mode="json")}
        with self._lock:
            self.root.mkdir(parents=True, exist_ok=True)
            (self.root / f"{item['key']}.json").write_text(json.dumps(item, indent=2), encoding="utf-8")
            self._items[item["key"]] = item
        return item

    def forget(self, key: str) -> bool:
        with self._lock:
            known = next((k for k in self._items if k == key), None)  # the file name comes from our own list
            if known is None:
                return False
            del self._items[known]
            (self.root / f"{known}.json").unlink(missing_ok=True)
            return True

    def public(self) -> list[dict[str, Any]]:
        out = []
        for i in sorted(self._items.values(), key=lambda i: i["saved_at"], reverse=True):
            m = i["spec"]["metadata"]
            out.append({"key": i["key"], "module": m["module"], "difficulty": m["difficulty"], "title": m["title"], "symptom": m["symptom_description"], "estimated_minutes": m["estimated_minutes"],
                        "offline_ready": True, "saved": True, "source_key": i["source_key"]})
        return out

    def build(self, key: str) -> GenerationResult | None:
        item = self._items.get(key)
        if item is None:
            return None
        spec = CanonicalLabSpec.model_validate(item["spec"])
        spec = spec.model_copy(update={"metadata": spec.metadata.model_copy(update={"lab_id": f"{key}-{secrets.token_hex(3)}"})})
        return GenerationResult(spec=spec, provider="saved", attempts=[GenerationAttempt(attempt=1, ok=True)])


def _body(spec: dict[str, Any]) -> str:
    """A lab without its id, to see that the same one is not kept twice."""
    return json.dumps({**spec, "metadata": {**spec["metadata"], "lab_id": ""}}, sort_keys=True)


catalog = OwnCatalog()
