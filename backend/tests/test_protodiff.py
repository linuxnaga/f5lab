"""The ProtoDiff tab's runner: probes go from this server to two mock versions of a proxy."""

import asyncio
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from main import app
from services import accounts as acc
from services import protodiff_runs as pd
from services.accounts import Accounts

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "protodiff" / "demo"))
import mock_targets  # noqa: E402

PW = "correct horse battery"


@pytest.fixture(scope="module")
def mocks():
    """v1.0 and v2.0 mock proxies, on their own event loop in a thread, without TLS."""
    loop = asyncio.new_event_loop()
    started = threading.Event()
    box = {}

    def serve():
        asyncio.set_event_loop(loop)
        box["m"] = loop.run_until_complete(mock_targets.start(ports=(0, 0), tls_ports=None))
        started.set()
        loop.run_forever()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    started.wait(10)
    yield box["m"].used
    loop.call_soon_threadsafe(box["m"].close)
    loop.call_soon_threadsafe(loop.stop)
    t.join(5)


@pytest.fixture(autouse=True)
def fresh():
    pd.RUNS.clear()
    yield
    for r in pd.RUNS.values():
        pd.stop(r)
    pd.RUNS.clear()


def body(used, **kw):
    return {"a": {"label": "v1.0", "address": f"127.0.0.1:{used['a']}"}, "b": {"label": "v2.0", "address": f"127.0.0.1:{used['b']}"}, "rps": 0, "concurrency": 8, "timeout": 3, **kw}


def wait(c, run_id, seconds=30):
    end, seen = time.time() + seconds, []
    while time.time() < end:
        r = c.get(f"/api/protodiff/runs/{run_id}", params={"since": len(seen)}).json()
        seen += r["results"]
        if r["status"] != "running":
            return r, seen
        time.sleep(0.1)
    raise AssertionError("the run did not finish")


def test_the_corpus_is_offered():
    with TestClient(app) as c:
        info = c.get("/api/protodiff/probes").json()
    assert len(info["probes"]) >= 60 and set(info["categories"]) == {"http_framing", "routing", "methods", "tls"}
    assert {"id", "category", "title", "rfc_ref", "risk_weight", "transport"} <= set(info["probes"][0])


def test_a_broken_corpus_is_logged_not_shown(monkeypatch, caplog):
    def broken():
        raise pd.CorpusError("/srv/secret/path/corpus/x.yaml probe a-1: bad")

    monkeypatch.setattr(pd, "corpus", broken)
    with TestClient(app) as c:
        info = c.get("/api/protodiff/probes").json()
    assert info["probes"] == [] and "/srv/secret" not in info["error"] and "backend log" in info["error"]
    assert "/srv/secret/path" in caplog.text


def test_a_run_finds_the_regressions_and_gives_every_download(mocks):
    with TestClient(app) as c:
        r = c.post("/api/protodiff/runs", json=body(mocks, categories=["routing"]))
        assert r.status_code == 200, r.text
        run_id = r.json()["id"]
        final, results = wait(c, run_id)
        assert final["status"] == "done" and final["done"] == final["total"] == len(results) == 21
        sev = {x["probe"]["id"]: x["severity"] for x in results}
        assert sev["uri-dup-query"] == "BREAKING" and sev["uri-double-slash"] == "BREAKING" and sev["uri-redirect-target"] == "WARN"
        assert final["report"]["risk_score"] > 0 and final["counts"]["BREAKING"] >= 6
        assert c.get("/api/protodiff/runs").json()[0]["id"] == run_id
        for fmt, kind, needle in (("html", "text/html", "Behavioral Diff Matrix"), ("json", "application/json", '"risk_score"'), ("md", "text/markdown", "uri-dup-query")):
            d = c.get(f"/api/protodiff/runs/{run_id}/report.{fmt}")
            assert d.status_code == 200 and d.headers["content-type"].startswith(kind) and needle in d.text
            assert d.headers["content-disposition"].startswith("attachment;")
        # The page reads the file name from another origin, so the header is exposed to it.
        d = c.get(f"/api/protodiff/runs/{run_id}/report.md", headers={"Origin": "http://localhost:3000"})
        assert "content-disposition" in d.headers["access-control-expose-headers"].lower()


def test_chosen_probes_stop_and_limits(mocks):
    with TestClient(app) as c:
        one = c.post("/api/protodiff/runs", json=body(mocks, probes=["m-partial-line", "uri-dup-query"])).json()
        assert one["total"] == 2
        stopped = c.post(f"/api/protodiff/runs/{one['id']}/stop").json()
        final, _ = wait(c, stopped["id"])
        assert final["status"] in ("stopped", "done")
        assert c.post("/api/protodiff/runs", json=body(mocks, concurrency=64)).status_code == 422
        assert c.post("/api/protodiff/runs", json=body(mocks, rps=1000)).status_code == 422
        assert c.post("/api/protodiff/runs", json=body(mocks, ignore_regex=["("])).status_code == 422
        assert c.post("/api/protodiff/runs", json=body(mocks, host_header="a\r\nX: b")).status_code == 422
        bad = c.post("/api/protodiff/runs", json=body(mocks, probes=["nope"]))
        assert bad.status_code == 400 and "unknown probe" in bad.json()["detail"]
        gone = c.post("/api/protodiff/runs", json={**body(mocks), "b": {"address": "127.0.0.1:1"}})
        assert gone.status_code == 400 and "cannot be reached" in gone.json()["detail"]
        assert c.post("/api/protodiff/runs", json={**body(mocks), "a": {"address": "not a host!"}}).status_code == 400
        assert c.get("/api/protodiff/runs/missing").status_code == 404


def test_other_pages_and_learners_cannot_start_runs(mocks, tmp_path, monkeypatch):
    with TestClient(app) as c:
        r = c.post("/api/protodiff/runs", json=body(mocks), headers={"Origin": "https://evil.example"})
        assert r.status_code == 403
    monkeypatch.setenv("LABFORGE_LOGIN", "true")
    monkeypatch.setattr(acc, "N", 2**4)
    monkeypatch.setattr(acc, "NOBODY", acc.make_hash("x"))
    store = Accounts(tmp_path)
    monkeypatch.setattr(acc, "accounts", store)
    monkeypatch.setattr("api.auth.accounts", store)
    store.add("Tess", "teacher", PW)
    store.add("Lee", "learner", PW)
    with TestClient(app) as nobody:
        assert nobody.get("/api/protodiff/probes").status_code == 401
    with TestClient(app) as lee:
        lee.post("/api/auth/login", json={"name": "Lee", "password": PW})
        assert lee.post("/api/protodiff/runs", json=body(mocks)).status_code == 403
        assert lee.get("/api/protodiff/probes").status_code == 200
    with TestClient(app) as tess:
        tess.post("/api/auth/login", json={"name": "Tess", "password": PW})
        run_id = tess.post("/api/protodiff/runs", json=body(mocks, probes=["uri-dup-query"])).json()["id"]
        wait(tess, run_id)
    with TestClient(app) as lee:
        lee.post("/api/auth/login", json={"name": "Lee", "password": PW})
        assert lee.get(f"/api/protodiff/runs/{run_id}").status_code == 404
        assert lee.get("/api/protodiff/runs").json() == []
