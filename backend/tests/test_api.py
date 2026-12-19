import time

from fastapi.testclient import TestClient

from main import app


def test_generate_preview_hint_and_bundle_flow():
    with TestClient(app) as client:
        meta = client.get("/api/meta").json()
        assert "LTM" in meta["modules"] and meta["presets"]
        resp = client.post("/api/labs/generate", json={"module": "LTM", "difficulty": "Intermediate", "custom_scenario_prompt": "SSL handshake failure", "tmos_version": "17.5.1"})
        assert resp.status_code == 200, resp.text
        body = resp.json()
        lab_id = body["spec"]["metadata"]["lab_id"]
        assert body["provider"] == "template"
        assert "troubleshooting_guide" not in body["spec"]
        assert body["hints"] == []

        arts = client.get(f"/api/labs/{lab_id}/artifacts").json()
        assert set(arts) == {"do.json", "as3.json", "lab.clab.yml", "terraform.tfvars.json"}
        assert "f5_bigip-ve" in arts["lab.clab.yml"]

        hint = client.post(f"/api/labs/{lab_id}/hints/next").json()
        assert len(hint["hints"]) == 1 and hint["total"] == 3

        pre = client.post("/api/hypervisors/preflight", json={"connection": {"kind": "bundle"}}).json()
        assert pre["ok"] is True

        dep = client.post(f"/api/labs/{lab_id}/deploy", json={"connection": {"kind": "bundle"}})
        assert dep.status_code == 200
        status = None
        for _ in range(50):
            status = client.get(f"/api/labs/{lab_id}/deployment").json()["deployment"]["status"]
            if status in ("ready", "failed"):
                break
            time.sleep(0.1)
        assert status == "ready"
        zip_resp = client.get(f"/api/labs/{lab_id}/bundle")
        assert zip_resp.headers["content-type"] == "application/zip"
        assert zip_resp.content[:2] == b"PK"

        solution = client.post(f"/api/labs/{lab_id}/solution").json()["solution"]
        assert "RSA" in solution["root_cause_explanation"]

        export = client.get(f"/api/labs/{lab_id}/bigip-config")
        assert export.status_code == 409 and "offline bundle" in export.json()["detail"]
        assert client.get("/api/labs/nope/bigip-config").status_code == 404
        many = client.get(f"/api/labs/{lab_id}/bigip-configs")
        assert many.status_code == 409 and "offline bundle" in many.json()["detail"]
        assert client.get("/api/labs/nope/bigip-configs").status_code == 404

        down = client.post(f"/api/labs/{lab_id}/teardown").json()
        assert down["deployment"]["status"] == "destroyed"


def test_ai_scenario_without_llm_key_returns_400():
    with TestClient(app) as client:
        resp = client.post("/api/labs/generate", json={"scenario_key": "apm-ad-domain"})
        assert resp.status_code == 400
        assert "OPENAI_API_KEY" in resp.json()["detail"]


def test_console_rejects_unknown_lab():
    with TestClient(app) as client:
        with client.websocket_connect("/ws/labs/nope/console?node=bigip1") as ws:
            assert "Unknown lab" in ws.receive_text()


def test_console_bridges_pty_over_websocket(monkeypatch):
    import json as _json

    from api import routes
    from models.deployment import DeploymentState, HypervisorConnection, HypervisorKind
    from services.console import LocalPtyTerminal
    from services.lab_store import LabRecord, store
    from services.scenario_library import SCENARIOS
    from services.validators import validate_candidate

    spec, _ = validate_candidate(SCENARIOS[0].build("console-test-abc123", "17.5.1"))
    record = LabRecord(spec=spec)
    record.connection = HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True)
    record.deployment = DeploymentState(lab_id="console-test-abc123", hypervisor=HypervisorKind.CONTAINERLAB, console_targets={"client1": "docker:x"})
    store.save(record)
    monkeypatch.setattr(routes, "build_terminal", lambda rec, node: LocalPtyTerminal(["sh", "-c", "read line; echo got:$line"]))
    with TestClient(app) as client:
        with client.websocket_connect("/ws/labs/console-test-abc123/console?node=client1") as ws:
            assert "Connecting to client1" in ws.receive_text()
            ws.send_text(_json.dumps({"type": "resize", "cols": 100, "rows": 30}))
            ws.send_text(_json.dumps({"type": "input", "data": "hello\r"}))
            seen = ""
            for _ in range(10):
                seen += ws.receive_text()
                if "got:hello" in seen:
                    break
            assert "got:hello" in seen


def test_cors_preflight_allows_local_dev_origins():
    with TestClient(app) as client:
        for origin, expected in (
            ("http://localhost:3000", 200),
            ("http://localhost:3001", 200),
            ("http://127.0.0.1:5173", 200),
            ("http://192.168.1.20:3000", 200),
            ("https://evil.example.com", 400),
        ):
            resp = client.options(
                "/api/labs/generate",
                headers={"Origin": origin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"},
            )
            assert resp.status_code == expected, origin
