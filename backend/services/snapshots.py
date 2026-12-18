"""Config snapshots of a deployed lab's BIG-IP, for "Drift over time" in the toolkit.

While recording, the config is read every few minutes (the same read-only export as "Open in the
toolkit") and saved only when it changed. Files are named by UTC time, so the drift tab dates them
from the name. They live in the lab's folder under the LabForge data folder.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable

from services.remote import LAB_ID_RE, inside_data_dir

NAME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z\.conf$")
MIN_MINUTES, MAX_MINUTES = 1, 60


@dataclass
class Recording:
    interval_minutes: float
    task: asyncio.Task | None = None
    last_error: str = ""
    last_hash: str = ""
    taken: int = 0
    started: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))


_recordings: dict[str, Recording] = {}


def folder(root: Path, lab_id: str) -> Path:
    if not LAB_ID_RE.match(lab_id):
        raise ValueError(f"lab id {lab_id!r} is not a plain identifier")
    return Path(inside_data_dir(str(root / "labs" / lab_id / "snapshots")))


def _latest_hash(path: Path) -> str:
    files = sorted(path.glob("*.conf")) if path.exists() else []
    return hashlib.sha256(files[-1].read_bytes()).hexdigest() if files else ""


async def take(root: Path, lab_id: str, export: Callable[[], Awaitable[dict[str, str]]], now: datetime | None = None) -> dict[str, str | bool]:
    """Read the config once and save it if it differs from the last snapshot."""
    path = folder(root, lab_id)
    text = (await export())["config"]
    digest = hashlib.sha256(text.encode()).hexdigest()
    rec = _recordings.get(lab_id)
    last = rec.last_hash if rec and rec.last_hash else _latest_hash(path)
    if digest == last:
        return {"saved": False, "name": ""}
    path.mkdir(parents=True, exist_ok=True)
    name = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H-%M-%SZ") + ".conf"
    (path / name).write_text(text, encoding="utf-8")
    if rec:
        rec.last_hash, rec.taken = digest, rec.taken + 1
    return {"saved": True, "name": name}


def start(root: Path, lab_id: str, minutes: float, export: Callable[[], Awaitable[dict[str, str]]]) -> Recording:
    if not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise ValueError(f"interval must be between {MIN_MINUTES} and {MAX_MINUTES} minutes")
    folder(root, lab_id)
    stop(lab_id)
    rec = Recording(interval_minutes=minutes)
    _recordings[lab_id] = rec

    async def loop() -> None:
        while True:
            try:
                await take(root, lab_id, export)
                rec.last_error = ""
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # a lab that is rebooting or busy: try again next time
                rec.last_error = f"{type(exc).__name__}: {exc}"[:300]
            await asyncio.sleep(rec.interval_minutes * 60)

    rec.task = asyncio.create_task(loop())
    return rec


def stop(lab_id: str) -> bool:
    rec = _recordings.pop(lab_id, None)
    if rec and rec.task and not rec.task.done():
        rec.task.cancel()
    return rec is not None


def status(root: Path, lab_id: str) -> dict:
    path = folder(root, lab_id)
    items = [{"name": p.name, "size": p.stat().st_size} for p in sorted(path.glob("*.conf"))] if path.exists() else []
    rec = _recordings.get(lab_id)
    return {"recording": rec is not None, "interval_minutes": rec.interval_minutes if rec else None, "last_error": rec.last_error if rec else "", "items": items}


def read(root: Path, lab_id: str, name: str) -> str:
    """One snapshot's text. The file is picked from the folder's own listing, so the path read is
    always one that exists there; the requested name only selects it."""
    if not NAME_RE.match(name):
        raise ValueError("not a snapshot name")
    path = folder(root, lab_id)
    match = next((p for p in sorted(path.glob("*.conf")) if p.name == name), None) if path.exists() else None
    if match is None:
        raise FileNotFoundError(name)
    return match.read_text(encoding="utf-8")
