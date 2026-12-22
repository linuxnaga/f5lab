import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient
from realityreplay.cli import main
from realityreplay.compiler import resource
from realityreplay.server import app, studio_page

HAR = str(resource("samples", "flaky_checkout.har"))


@pytest.fixture
def client():
    return TestClient(app, base_url="http://127.0.0.1:8080")


def test_studio_from_upload_to_bundle(client):
    page = client.get("/")
    assert page.status_code == 200 and "/*CONFIG*/" not in page.text and "connect-src 'self'" in page.headers["content-security-policy"]
    with open(HAR, "rb") as file:
        loaded = client.post("/api/parse", files={"file": ("flaky.har", file)}).json()
    session = loaded["session"]
    assert loaded["found"]["cookies"]["count"] and session["exchanges"][2]["status"] == 502
    session["exchanges"][2]["fault"]["kind"] = "tcp_rst_before_headers"
    del session["exchanges"][1]
    work = {"session": session, "sanitize": {"rules": ["cookies"], "patterns": ["o-88121"]}, "port": 9100}
    assert client.post("/api/scan", json=work).json()["found"]["patterns"]["count"]
    commands = client.post("/api/smoke", json=work).json()["commands"]
    assert "expect connection reset" in commands and ":9100/api/checkout" in commands
    answer = client.post("/api/export", json=work)
    archive = zipfile.ZipFile(io.BytesIO(answer.content))
    assert [n.split("/")[1] for n in archive.namelist()] == ["replay_server.py", "session.json", "Dockerfile", "README_RUN.md"]
    exported = json.loads(archive.read(archive.namelist()[1]))
    assert exported["exchanges"][1]["fault"]["kind"] == "tcp_rst_before_headers"
    assert "headers" not in exported["exchanges"][0]["request"] and "o-88121" not in json.dumps(exported)


def test_studio_errors_are_sentences(client):
    assert client.post("/api/parse", files={"file": ("x.har", b"{")}).json()["detail"].startswith("Not a pcap")
    empty = {"session": {"exchanges": []}}
    assert "nothing to export" in client.post("/api/export", json=empty).json()["detail"]
    bad = client.post("/api/scan", json={"session": {}, "sanitize": {"patterns": ["("]}})
    assert bad.status_code == 422 and "not a valid regular expression" in bad.json()["detail"][0]["msg"]
    assert client.get("/api/samples/nope").status_code == 404


def test_the_framed_page_loads_nothing_from_elsewhere():
    page = studio_page("/x/api", frame="http://localhost:3000")
    csp = page.headers["content-security-policy"]
    assert "frame-ancestors http://localhost:3000" in csp and "jsdelivr" not in csp + page.body.decode()
    assert '"api": "/x/api"' in page.body.decode()


def test_other_host_names_are_refused():
    assert TestClient(app, base_url="http://evil.example").get("/").status_code == 400


def test_compile_scrubs_unless_told_not_to(tmp_path, capsys):
    out = tmp_path / "deep" / "out"
    assert main(["compile", HAR, "-o", str(out), "--mode", "strict_sequence"]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["Dockerfile", "README_RUN.md", "replay_server.py", "session.json"]
    text = (out / "session.json").read_text()
    assert "demo-session-42" not in text and json.loads(text)["mode"] == "strict_sequence"
    assert main(["compile", HAR, "-o", str(out), "--no-sanitize"]) == 0
    assert "demo-session-42" in (out / "session.json").read_text()
    assert main(["compile", str(out / "session.json"), "-o", str(tmp_path / "again.zip")]) == 0  # an edited session builds again
    assert zipfile.is_zipfile(tmp_path / "again.zip")
    capsys.readouterr()


def test_cli_errors(tmp_path, capsys):
    assert main(["inspect", str(tmp_path / "none.har")]) == 1
    assert main(["compile", HAR, "--host", "other.test"]) == 1
    assert main(["compile", HAR, "--scrub", "(", "-o", str(tmp_path)]) == 1
    assert main(["compile", HAR, "--port", "0", "-o", str(tmp_path)]) == 1
    errors = capsys.readouterr().err.splitlines()
    assert len(errors) == 4 and all(e.startswith("error: ") for e in errors) and errors[1].endswith("The capture has: shop.example.com")
