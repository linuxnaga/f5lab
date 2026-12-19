"""Scores and progress, worked out from what the lab record says happened."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from services.lab_store import LabRecord

HINT, WRONG, WRONG_MAX, LATE, VERY_LATE, FLOOR = 10, 5, 30, 10, 20, 10
ASKED, ASKED_MAX = 3, 15


def minutes_spent(record: LabRecord) -> float | None:
    if not record.started_at or not record.solved_at:
        return None
    spent = datetime.fromisoformat(record.solved_at) - datetime.fromisoformat(record.started_at)
    return round(max(0.0, spent.total_seconds() / 60), 1)


def score(record: LabRecord) -> dict[str, Any] | None:
    """100 points, less what help and time cost. None until the lab is solved or given up."""
    if not record.solved_at:
        return {"points": 0, "gave_up": True, "minutes": None, "lost": []} if record.solution_revealed else None
    lost = []
    if record.hints_revealed:
        lost.append({"why": f"{record.hints_revealed} hint{'s' if record.hints_revealed != 1 else ''}", "points": HINT * record.hints_revealed})
    if record.tutor_used:
        n = record.tutor_used
        lost.append({"why": f"{n} question{'s' if n != 1 else ''} to the tutor", "points": min(ASKED_MAX, ASKED * n)})
    if record.wrong_attempts:
        n = record.wrong_attempts
        lost.append({"why": f"{n} wrong attempt{'s' if n != 1 else ''}", "points": min(WRONG_MAX, WRONG * n)})
    spent, planned = minutes_spent(record), record.spec.metadata.estimated_minutes
    if spent is not None and spent > planned:
        lost.append({"why": f"over the planned {planned} minutes", "points": VERY_LATE if spent > 2 * planned else LATE})
    return {"points": max(FLOOR, 100 - sum(x["points"] for x in lost)), "gave_up": False, "minutes": spent, "lost": lost}


def _summary(records: list[LabRecord]) -> dict[str, Any]:
    scores = [(r, score(r)) for r in records]
    solved = [s for r, s in scores if r.solved_at and s]
    times = [s["minutes"] for s in solved if s["minutes"] is not None]
    return {
        "started": sum(1 for r in records if r.started_at), "solved": len(solved), "gave_up": sum(1 for _, s in scores if s and s["gave_up"]),
        "average": round(sum(s["points"] for s in solved) / len(solved)) if solved else None,
        "minutes": round(sum(times) / len(times), 1) if times else None,
    }


def progress(records: list[LabRecord]) -> dict[str, Any]:
    touched = [r for r in records if r.started_at or r.solved_at or r.solution_revealed]
    groups: dict[str, dict[str, list[LabRecord]]] = {"modules": {}, "difficulties": {}}
    for r in touched:
        groups["modules"].setdefault(r.spec.metadata.module.value, []).append(r)
        groups["difficulties"].setdefault(r.spec.metadata.difficulty.value, []).append(r)
    return {"total": _summary(touched), **{k: {name: _summary(rs) for name, rs in sorted(g.items())} for k, g in groups.items()}}
