"""Lab config snapshots: saved only when the config changed, named by time, read back safely."""
import asyncio
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from services import snapshots


def run(coro):
    return asyncio.run(coro)


def exporter(texts):
    it = iter(texts)

    async def export():
        return {"config": next(it), "state": "", "node": "bigip1"}

    return export


def test_saves_only_changes_named_by_time(tmp_path, monkeypatch):
    monkeypatch.setenv("LABFORGE_DATA_DIR", str(tmp_path))
    ex = exporter(["a\n", "a\n", "b\n"])
    t = lambda m: datetime(2026, 12, 18, 10, m, 0, tzinfo=timezone.utc)
    assert run(snapshots.take(tmp_path, "lab-one", ex, t(0))) == {"saved": True, "name": "2026-12-18T10-00-00Z.conf"}
    assert run(snapshots.take(tmp_path, "lab-one", ex, t(5)))["saved"] is False, "unchanged: nothing saved"
    assert run(snapshots.take(tmp_path, "lab-one", ex, t(10)))["name"] == "2026-12-18T10-10-00Z.conf"
    st = snapshots.status(tmp_path, "lab-one")
    assert [i["name"] for i in st["items"]] == ["2026-12-18T10-00-00Z.conf", "2026-12-18T10-10-00Z.conf"] and st["recording"] is False
    assert snapshots.read(tmp_path, "lab-one", "2026-12-18T10-10-00Z.conf") == "b\n"


def test_refuses_odd_names_and_lab_ids(tmp_path, monkeypatch):
    monkeypatch.setenv("LABFORGE_DATA_DIR", str(tmp_path))
    for bad in ["../x.conf", "2026-12-18T10-00-00Z.conf/../../a", "a.conf"]:
        with pytest.raises(ValueError):
            snapshots.read(tmp_path, "lab-one", bad)
    with pytest.raises(ValueError):
        snapshots.folder(tmp_path, "../etc")
    with pytest.raises(FileNotFoundError):
        snapshots.read(tmp_path, "lab-one", "2030-01-01T00-00-00Z.conf")


def test_recording_runs_in_the_background_and_stops(tmp_path, monkeypatch):
    monkeypatch.setenv("LABFORGE_DATA_DIR", str(tmp_path))
    calls = []

    async def export():
        calls.append(1)
        return {"config": f"config {len(calls)}\n", "state": "", "node": "bigip1"}

    async def scenario():
        with pytest.raises(ValueError):
            snapshots.start(tmp_path, "lab-two", 0.1, export)
        rec = snapshots.start(tmp_path, "lab-two", 1, export)
        await asyncio.sleep(0.05)
        assert snapshots.status(tmp_path, "lab-two")["recording"] is True and rec.taken == 1
        assert snapshots.stop("lab-two") is True
        await asyncio.sleep(0)
        assert rec.task.cancelled() or rec.task.done()
        assert snapshots.status(tmp_path, "lab-two")["recording"] is False

    run(scenario())
    assert len(calls) == 1


def test_api_needs_a_live_lab(monkeypatch, tmp_path):
    monkeypatch.setenv("LABFORGE_DATA_DIR", str(tmp_path))
    from main import app

    with TestClient(app) as client:
        lab = client.post("/api/labs/generate", json={"module": "LTM", "difficulty": "Beginner", "scenario_key": "fix-drill", "custom_scenario_prompt": "", "tmos_version": "17.5.1"}).json()
        lab_id = lab["spec"]["metadata"]["lab_id"]
        assert client.post(f"/api/labs/{lab_id}/snapshots", json={"interval_minutes": 5}).status_code == 409
        assert client.post(f"/api/labs/{lab_id}/snapshots/now").status_code == 409
        assert client.get(f"/api/labs/{lab_id}/snapshots").json() == {"recording": False, "interval_minutes": None, "last_error": "", "items": []}
        assert client.get(f"/api/labs/{lab_id}/snapshots/..%2F..%2Fsecrets.conf").status_code == 404
        assert client.get(f"/api/labs/{lab_id}/snapshots/2030-01-01T00-00-00Z.conf").status_code == 404
        assert client.post(f"/api/labs/{lab_id}/snapshots", json={"interval_minutes": 500}).status_code == 422
