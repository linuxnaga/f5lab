"""The RealityReplay tab's page and requests, on this server."""

import io
import zipfile

from fastapi.testclient import TestClient

from main import app
from services import accounts as acc
from services.accounts import Accounts

API = "/api/realityreplay"
TAB = {"Referer": "http://localhost:3003/realityreplay"}
PW = "correct horse battery"
client = TestClient(app)


def test_the_page_is_framed_by_the_toolkit_only():
    page = client.get(f"{API}/studio", headers=TAB)
    csp = page.headers["content-security-policy"]
    assert page.status_code == 200 and f'"api": "{API}"' in page.text
    assert "frame-ancestors http://localhost:3003" in csp and "jsdelivr" not in csp + page.text
    for referer in ("", "https://evil.example/", "http://localhost:3003;x/", "http://localhost@evil.example/"):
        assert client.get(f"{API}/studio", headers={"Referer": referer}).status_code == 403


def test_from_a_sample_to_the_bundle():
    assert client.get(f"{API}/info").json()["version"]
    session = client.get(f"{API}/samples/flaky_checkout").json()["session"]
    again = client.post(f"{API}/parse", files={"file": ("bad.har", b"{")})
    assert again.status_code == 400 and "not valid JSON" in again.json()["detail"]
    work = {"session": session}
    assert "expect 502" in client.post(f"{API}/smoke", json=work).json()["commands"]
    done = client.post(f"{API}/export", json=work)
    names = [n.split("/")[1] for n in zipfile.ZipFile(io.BytesIO(done.content)).namelist()]
    assert names == ["replay_server.py", "session.json", "Dockerfile", "README_RUN.md"]


def test_other_sites_are_refused():
    for path in ("parse", "scan", "smoke", "export"):
        assert client.post(f"{API}/{path}", json={}, headers={"Origin": "https://evil.example"}).status_code == 403


def test_with_logins_on_only_a_teacher_uses_it(tmp_path, monkeypatch):
    monkeypatch.setenv("LABFORGE_LOGIN", "true")
    monkeypatch.setattr(acc, "N", 2**4)
    monkeypatch.setattr(acc, "NOBODY", acc.make_hash("x"))
    store = Accounts(tmp_path)
    monkeypatch.setattr(acc, "accounts", store)
    monkeypatch.setattr("api.auth.accounts", store)
    store.add("Tess", "teacher", PW)
    store.add("Lee", "learner", PW)
    for name, expected in (("", 401), ("Lee", 403), ("Tess", 200)):
        with TestClient(app) as someone:
            if name:
                someone.post("/api/auth/login", json={"name": name, "password": PW})
            assert someone.get(f"{API}/studio", headers=TAB).status_code == expected
            assert someone.get(f"{API}/samples/tcp_reset_storm").status_code == expected
