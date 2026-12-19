"""Logins and roles, and questions about a config."""
import json
import re
import stat

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import accounts_cli
from main import app
from services import accounts as acc
from services import ask, llm
from services.accounts import AccountError, Accounts, TooManyTries
from services.learners import origin_ok

PW = "correct horse battery"


@pytest.fixture
def people(tmp_path, monkeypatch):
    monkeypatch.setenv("LABFORGE_LOGIN", "true")
    monkeypatch.setattr(acc, "N", 2**4)  # quick hashes for tests
    monkeypatch.setattr(acc, "NOBODY", acc.make_hash("x"))
    store = Accounts(tmp_path)
    monkeypatch.setattr(acc, "accounts", store)
    monkeypatch.setattr("api.auth.accounts", store)
    store.add("Tess", "teacher", PW)
    store.add("Lee", "learner", PW)
    store.add("Max", "learner", PW)
    return store


def client(name=None):
    c = TestClient(app)
    if name:
        assert c.post("/api/auth/login", json={"name": name, "password": PW}).status_code == 200
    return c


def lab(c):
    return c.post("/api/labs/generate", json={"scenario_key": "vs-port"}).json()["spec"]["metadata"]["lab_id"]


def test_nothing_changes_while_logins_are_off():
    c = client()
    assert c.get("/api/health").json()["login"] is False and c.get("/api/labs").status_code == 200 and c.get("/api/auth/me").status_code == 404


def test_every_route_needs_a_login_except_the_few_that_must_not(people):
    c, open_, seen = client(), set(), 0
    for path, methods in app.openapi()["paths"].items():
        for m in methods:
            seen += 1
            status = c.request(m.upper(), re.sub(r"\{\w+\}", "x", path), json={}).status_code
            if status != 401:
                open_.add(f"{m.upper()} {path} {status}")
    assert seen > 50, "the list of routes is really there"
    assert open_ == {"GET /api/health 200", "GET /api/auth/me 200", "POST /api/auth/login 422", "POST /api/auth/logout 200"}


def test_learners_see_only_their_own(people):
    lee, mx, tess = client("Lee"), client("Max"), client("Tess")
    mine = lab(lee)
    assert lee.get(f"/api/labs/{mine}").status_code == 200 and tess.get(f"/api/labs/{mine}").status_code == 200
    for method, path in (("get", ""), ("post", "/practice"), ("post", "/solution"), ("delete", ""), ("get", "/export"), ("get", "/bundle"), ("get", "/review"), ("get", "/tutor")):
        assert getattr(mx, method)(f"/api/labs/{mine}{path}").status_code == 404, path
    assert mine not in {r["lab_id"] for r in mx.get("/api/labs?everyone=true").json()} and mine in {r["lab_id"] for r in tess.get("/api/labs?everyone=true").json()}
    assert mx.get("/api/labs", headers={"X-Learner": "Lee"}).json() == [], "a picked name no longer counts"
    exam = lee.post("/api/exams", json={"count": 1, "minutes": 5}).json()
    assert mx.get(f"/api/exams/{exam['id']}").status_code == 404 and mx.post(f"/api/exams/{exam['id']}/finish").status_code == 404
    lee.post(f"/api/exams/{exam['id']}/finish")


def test_what_only_teachers_may_do(people, monkeypatch):
    lee, tess = client("Lee"), client("Tess")
    mine = lab(lee)
    for m, path, body in (("get", "/api/class", None), ("get", "/api/learners", None), ("get", "/api/auth/users", None), ("post", "/api/auth/users", {"name": "X"}), ("post", f"/api/labs/{mine}/keep", None),
                          ("post", "/api/hypervisors/preflight", {"connection": {"kind": "bundle"}}), ("post", f"/api/labs/{mine}/deploy", {"connection": {"kind": "bundle"}}), ("post", f"/api/labs/{mine}/teardown", None)):
        assert lee.request(m, path, json=body).status_code == 403, path
    assert lee.get("/api/auth/me").json()["may_deploy"] is False and tess.get("/api/auth/me").json()["may_deploy"] is True
    assert tess.get("/api/class").status_code == 200 and tess.post("/api/hypervisors/preflight", json={"connection": {"kind": "bundle"}}).status_code == 200
    monkeypatch.setenv("LABFORGE_LEARNERS_DEPLOY", "true")
    assert lee.post("/api/hypervisors/preflight", json={"connection": {"kind": "bundle"}}).status_code == 200 and lee.get("/api/class").status_code == 403


def test_a_new_account_must_choose_its_own_password(people):
    tess = client("Tess")
    made = tess.post("/api/auth/users", json={"name": "  Noor  ", "role": "learner"}).json()
    assert made["name"] == "Noor" and len(made["password"]) >= 12 and tess.post("/api/auth/users", json={"name": "noor"}).status_code == 422
    noor = client()
    assert noor.post("/api/auth/login", json={"name": "NOOR", "password": made["password"]}).json()["must_change"] is True
    assert noor.get("/api/labs").status_code == 403
    assert noor.post("/api/auth/password", json={"old": made["password"], "new": "short"}).status_code == 422
    assert noor.post("/api/auth/password", json={"old": made["password"], "new": PW}).json()["must_change"] is False and noor.get("/api/labs").status_code == 200
    tess.post("/api/auth/users/reset", json={"name": "Noor"})
    assert noor.get("/api/labs").status_code == 401, "a reset ends every session"
    assert tess.post("/api/auth/users/remove", json={"name": "Tess"}).status_code == 422 and tess.post("/api/auth/users/remove", json={"name": "Noor"}).json() == {"deleted": True}


def test_cookie_logout_and_guessing(people):
    c = client()
    r = c.post("/api/auth/login", json={"name": "Lee", "password": PW})
    assert all(x in r.headers["set-cookie"] for x in ("HttpOnly", "SameSite=strict")) and PW not in r.text
    c.post("/api/auth/logout")
    assert c.get("/api/labs").status_code == 401
    wrong = [c.post("/api/auth/login", json={"name": n, "password": "nope"}) for n in ("Lee", "Nobody")]
    assert wrong[0].json() == wrong[1].json(), "the answer does not say which names exist"
    for _ in range(4):
        c.post("/api/auth/login", json={"name": "Lee", "password": "nope"})
    assert c.post("/api/auth/login", json={"name": "Lee", "password": PW}).status_code == 429
    people.set_password("Lee", PW)
    assert people.login("Lee", PW)


def test_other_web_pages_cannot_act_or_open_a_console(people, monkeypatch):
    tess = client("Tess")
    evil = {"Origin": "https://evil.example.com"}
    assert tess.post("/api/exams", json={"count": 1}, headers=evil).status_code == 403 and tess.post("/api/auth/logout", headers=evil).status_code == 403
    monkeypatch.setenv("CORS_ORIGINS", "*")
    assert not origin_ok("https://evil.example.com"), "any origin is not allowed together with logins"
    monkeypatch.setenv("CORS_ORIGINS", "https://labs.example.org")
    assert origin_ok("https://labs.example.org")
    assert origin_ok(None) and origin_ok("http://localhost:3000") and not origin_ok("http://localhost.evil.com") and not origin_ok("null")
    mine = lab(tess)
    with pytest.raises(WebSocketDisconnect):
        with tess.websocket_connect(f"/ws/labs/{mine}/console?node=bigip1", headers=evil) as ws:
            ws.receive_text()
    with client("Lee").websocket_connect(f"/ws/labs/{mine}/console?node=bigip1") as ws:
        assert "Log in as a teacher" in ws.receive_text()


def test_accounts_file_holds_no_passwords_and_survives(tmp_path, people):
    text = people.file.read_text()
    assert PW not in text and stat.S_IMODE(people.file.stat().st_mode) == 0o600
    again = Accounts(people.file.parent)
    assert again.who(again.login("tess", PW)).role == "teacher"
    with pytest.raises(AccountError, match="only teacher"):
        again.remove("Tess")
    for _ in range(5):
        with pytest.raises(AccountError):
            again.login("Max", "x")
    with pytest.raises(TooManyTries):
        again.login("Max", PW)


def test_the_first_teacher_is_made_on_the_command_line(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(accounts_cli, "Accounts", lambda: Accounts(tmp_path))
    words = iter([PW, PW, PW, "other"])
    monkeypatch.setattr("getpass.getpass", lambda _: next(words))
    assert accounts_cli.main(["add", "Tess", "--role", "teacher"]) == 0 and accounts_cli.main(["list"]) == 0
    assert "teacher  Tess" in capsys.readouterr().out
    assert accounts_cli.main(["add", "Lee"]) == 1 and "not the same" in capsys.readouterr().err


# ---------------------------------------------------------------- questions about a config
CONFIG = "ltm pool /Common/pool_1 {\n    members {\n        /Common/node_1:80 { }\n    }\n    monitor /Common/http\n}\n"


class Fake(llm.LLMProvider):
    name = "claude"

    def __init__(self, reply):
        self.reply, self.calls = reply, []

    async def complete(self, messages):
        raise AssertionError

    async def ask(self, messages, shape):
        self.calls.append(messages)
        return shape.model_validate(self.reply)


def test_questions_are_off_until_switched_on(monkeypatch):
    c, fake = client(), Fake({"answer": "The monitor decides.", "evidence": ["monitor /Common/http", "made up line"], "unsure": "Live state",
                              "commands": ["tmsh show ltm pool pool_1 members", "tmsh modify ltm pool pool_1 monitor none", "curl -X POST http://x", "tail -f /var/log/ltm; reboot", "rm -rf /", "dig @1.1.1.1 x"]})
    monkeypatch.setattr(llm, "make", lambda name=None: fake)
    body = {"question": "Why is it down?", "config": CONFIG, "findings": "- warn: x"}
    assert c.post("/api/ask-config", json=body).status_code == 409 and c.get("/api/health").json()["ask_config"] is False and fake.calls == []
    monkeypatch.setenv("LABFORGE_ASK_CONFIG", "true")
    r = c.post("/api/ask-config", json=body).json()
    assert r["evidence"] == ["monitor /Common/http"], "only real quotes"
    assert r["commands"] == ["tmsh show ltm pool pool_1 members", "dig @1.1.1.1 x"], "only commands that look"
    c.post("/api/ask-config", json={**body, "question": "And then?", "history": [{"question": "Why is it down?", "answer": r["answer"]}]})
    roles = [m["role"] for m in fake.calls[1]]
    assert roles == ["system", "user", "assistant", "user"] and json.dumps(fake.calls[1]).count("<configuration>") == 1


@pytest.mark.parametrize("secret", ["-----BEGIN RSA PRIVATE KEY-----\nMIIE", "password $M$Lw$k2Vd8PqZb3fXyT7m", "encrypted-password $6$pQ1x9bAz$Qn3gH"])
def test_a_config_with_secrets_is_not_sent(monkeypatch, secret):
    fake = Fake({})
    monkeypatch.setattr(llm, "make", lambda name=None: fake)
    monkeypatch.setenv("LABFORGE_ASK_CONFIG", "true")
    r = client().post("/api/ask-config", json={"question": "Is this fine?", "config": CONFIG + secret})
    assert r.status_code == 422 and "was not sent" in r.json()["detail"] and fake.calls == []
    ask.check("-----BEGIN RSA PRIVATE KEY-----\nREDACTED\n-----END RSA PRIVATE KEY-----\npassword $REDACTED$")
