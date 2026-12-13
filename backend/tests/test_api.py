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

        down = client.post(f"/api/labs/{lab_id}/teardown").json()
        assert down["deployment"]["status"] == "destroyed"


def test_apm_without_llm_key_returns_400():
    with TestClient(app) as client:
        resp = client.post("/api/labs/generate", json={"module": "APM"})
        assert resp.status_code == 400
        assert "OPENAI_API_KEY" in resp.json()["detail"]


def test_console_rejects_unknown_lab():
    with TestClient(app) as client:
        with client.websocket_connect("/ws/labs/nope/console?node=bigip1") as ws:
            assert "Unknown lab" in ws.receive_text()
