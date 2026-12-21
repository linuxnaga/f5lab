"""The demo targets against the bundled corpus: the planted regressions are found, the report is safe."""

import asyncio
import json
import re
from pathlib import Path

import mock_targets
import pytest

from protodiff.cli import main
from protodiff.corpus import load_corpus
from protodiff.engine import run_probes
from protodiff.models import Target
from protodiff.normalizer import Normalizer
from protodiff.reporter import html, markdown
from protodiff.differ import risk
from protodiff.models import RunReport

CORPUS = Path(__file__).resolve().parents[1] / "corpus"


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("demo")

    async def go():
        m = await mock_targets.start(ports=(0, 0), tls_ports=(0, 0), cert_dir=tmp)
        try:
            u = m.used
            tls = "tls_a" in u
            a = Target(label="v1", host="127.0.0.1", port=u["a"], tls_host="127.0.0.1" if tls else None, tls_port=u.get("tls_a"), sni=mock_targets.SNI_NAME)
            b = Target(label="v2", host="127.0.0.1", port=u["b"], tls_host="127.0.0.1" if tls else None, tls_port=u.get("tls_b"), sni=mock_targets.SNI_NAME)
            results = await run_probes(load_corpus([CORPUS]), a, b, Normalizer(), concurrency=12, timeout=4)
            return a, b, results, tls
        finally:
            m.close()

    return asyncio.run(go())


def by_id(results):
    return {r.probe.id: r for r in results}


def test_planted_regressions_are_found(demo):
    _, _, results, tls = demo
    r = by_id(results)
    expect = {
        "uri-dup-query": "BREAKING", "uri-double-slash": "BREAKING", "uri-encoded-slash-lower": "BREAKING", "uri-encoded-dot-dot": "BREAKING",
        "hf-ws-before-colon": "BREAKING", "hf-obs-fold": "BREAKING", "hf-long-header-8k": "BREAKING", "hf-long-header-4k": "INFO",
        "m-keepalive-post": "WARN", "m-expect-continue": "WARN", "m-partial-line": "WARN", "uri-redirect-target": "WARN", "uri-trailing-slash": "WARN",
        "hf-baseline-get": "INFO", "m-keepalive-get": "MATCH", "hf-dup-content-length-diff": "INFO",
    }
    if tls:
        expect.update({"alpn-h2-http11": "BREAKING", "sni-mismatch": "BREAKING", "tls12-cbc-only": "BREAKING", "tls12-cipher-order": "WARN", "tls13-only": "MATCH"})
    got = {k: r[k].severity.value for k in expect}
    assert got == expect
    assert any(d.field == "header X-Upstream-Pool" and d.b == "(absent)" for d in r["m-post-json"].diffs)
    assert r["m-keepalive-post"].a.connection_action == "keep-alive" and r["m-keepalive-post"].b.connection_action == "close"
    assert [m.status_code for m in r["m-expect-continue"].a.responses] == [100, 201]
    assert r["m-partial-line"].a.outcome == "timeout" and r["m-partial-line"].b.final.status_code == 408
    assert len([m for m in r["m-pipelined"].a.responses if m.status_code >= 200]) == 2
    if tls:
        assert r["sni-mismatch"].b.tls_alert == "unrecognized_name"
        assert r["alpn-h2-http11"].a.alpn == "h2"


def test_report_cannot_be_broken_by_what_targets_send(demo):
    a, b, results, _ = demo
    evil = "</script><img src=x onerror=alert(1)><!--"
    results[0].a.raw_response = evil
    results[0].summary = evil
    a2 = a.model_copy(update={"label": evil})
    score, label, counts = risk(results)
    rep = RunReport(tool_version="t", started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:00:01", target_a=a2, target_b=b, settings={"concurrency": 1, "rps": 0, "timeout": 1, "duration_s": 1, **Normalizer().describe()}, results=results, counts=counts, risk_score=score, risk_label=label)
    page = html(rep)
    data = re.search(r'<script type="application/json" id="pd-data">(.*?)</script>', page, re.S).group(1)
    assert "<" not in data and ">" not in data
    assert json.loads(data)["target_a"]["label"] == evil
    assert "<img" not in page.split("<title>")[1].split("</title>")[0]
    assert page.count("</script>") == 3  # the CDN tag, the data and the app
    md = markdown(rep)
    assert "<img" not in md and "\\|" not in md.split("\n")[0]


def test_cli_exit_codes_and_files(tmp_path):
    async def go():
        m = await mock_targets.start(ports=(0, 0), tls_ports=None)
        try:
            u = m.used
            args = ["run", "--target-a", f"127.0.0.1:{u['a']}", "--target-b", f"127.0.0.1:{u['b']}", "--quiet", "--rps", "0", "--concurrency", "8", "--timeout", "3", "--exclude", "m-partial-line", "--exclude", "m-short-body"]
            fail = await asyncio.to_thread(main, args + ["--category", "routing", "--out", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json"), "--markdown", str(tmp_path / "r.md")])
            same = await asyncio.to_thread(main, ["run", "--target-a", f"127.0.0.1:{u['a']}", "--target-b", f"127.0.0.1:{u['a']}", "--quiet", "--rps", "0", "--probe", "m-keepalive-get", "--probe", "hf-baseline-get", "--out", str(tmp_path / "same.html")])
            none = await asyncio.to_thread(main, args + ["--probe", "uri-dup-query", "--fail-on", "none", "--out", str(tmp_path / "n.html")])
            warn = await asyncio.to_thread(main, args + ["--probe", "uri-redirect-target", "--fail-on", "warn", "--out", str(tmp_path / "w.html")])
            return fail, same, none, warn
        finally:
            m.close()

    fail, same, none, warn = asyncio.run(go())
    assert (fail, same, none, warn) == (1, 0, 0, 1)
    data = json.loads((tmp_path / "r.json").read_text())
    assert {r["probe"]["category"] for r in data["results"]} == {"routing"}
    assert "uri-dup-query" in (tmp_path / "r.md").read_text()
    assert main(["run", "--target-a", "127.0.0.1:1", "--target-b", "127.0.0.1:1", "--quiet", "--out", str(tmp_path / "x.html")]) == 3
    assert main(["run", "--target-a", "not a host!", "--target-b", "127.0.0.1:1", "--quiet"]) == 2
    assert main(["validate"]) == 0
