from protodiff.differ import classify, risk
from protodiff.models import Message, Probe, Severity, Snapshot
from protodiff.normalizer import Normalizer

N = Normalizer()
P = Probe(id="d-1", category="routing", title="t", rfc_ref="r", payload="GET / HTTP/1.1")
TLS = Probe(id="d-2", category="tls", title="t", rfc_ref="r", transport="tls", compare_fields=["tls_version", "cipher", "alpn", "tls_alert", "certificate"])


def msg(code=200, reason="OK", headers=(), body=b""):
    import hashlib

    return Message(http_version="HTTP/1.1", status_code=code, reason_phrase=reason, headers=list(headers), body_len=len(body), body_sha256=hashlib.sha256(body).hexdigest() if body else "", body_preview=body.decode())


def snap(*ms, outcome="response", conn="keep-alive", **kw):
    return Snapshot(target="x", outcome=outcome, responses=list(ms), connection_action=conn, **kw)


def sev(a, b, probe=P, norm=N):
    return classify(probe, "", a, b, norm).severity


def test_match_ignores_dynamic_headers_and_cookie_values():
    a = snap(msg(headers=[("Date", "Mon"), ("X-Request-Id", "1"), ("Set-Cookie", "s=abc; Path=/"), ("ETag", '"1"')]))
    b = snap(msg(headers=[("Date", "Tue"), ("X-Request-Id", "2"), ("Set-Cookie", "s=xyz; Path=/"), ("ETag", '"2"')]))
    assert sev(a, b) == Severity.MATCH


def test_info_for_server_banner_reason_phrase_order_and_added_header():
    assert sev(snap(msg(headers=[("Server", "v1")])), snap(msg(headers=[("Server", "v2")]))) == Severity.INFO
    assert sev(snap(msg(reason="OK")), snap(msg(reason="Okay"))) == Severity.INFO
    assert sev(snap(msg(headers=[("A", "1"), ("B", "2")])), snap(msg(headers=[("B", "2"), ("A", "1")]))) == Severity.INFO
    assert sev(snap(msg()), snap(msg(headers=[("Strict-Transport-Security", "max-age=1")]))) == Severity.INFO


def test_casing_is_reported_only_in_strict_mode():
    a, b = snap(msg(headers=[("Content-Type", "text/plain")])), snap(msg(headers=[("content-type", "text/plain")]))
    assert sev(a, b) == Severity.MATCH
    assert sev(a, b, norm=Normalizer(header_case="strict")) == Severity.INFO


def test_warn_for_drift():
    assert sev(snap(msg(headers=[("X-Pool", "web")])), snap(msg())) == Severity.WARN
    assert sev(snap(msg(301, headers=[("Location", "/new/")])), snap(msg(301, headers=[("Location", "http://h/new/")]))) == Severity.WARN
    assert sev(snap(msg(), conn="keep-alive"), snap(msg(), conn="close")) == Severity.WARN
    assert sev(snap(msg(404)), snap(msg(400))) == Severity.WARN
    assert sev(snap(msg(200)), snap(msg(301))) == Severity.WARN
    assert sev(snap(msg(body=b"a")), snap(msg(body=b"b"))) == Severity.WARN
    assert sev(snap(msg(100), msg(201)), snap(msg(201))) == Severity.WARN
    assert sev(snap(outcome="timeout", conn="timeout"), snap(msg(408))) == Severity.WARN


def test_breaking_for_served_against_refused_and_lost_answers():
    assert sev(snap(msg(200)), snap(msg(400))) == Severity.BREAKING
    assert sev(snap(msg(403)), snap(msg(200))) == Severity.BREAKING
    assert sev(snap(msg(200)), snap(outcome="reset", conn="reset")) == Severity.BREAKING
    assert sev(snap(msg(200)), snap(outcome="timeout", conn="timeout")) == Severity.BREAKING


def test_tls_rules():
    ok = lambda v="TLSv1.3", c="TLS_AES_128_GCM_SHA256", alpn=None: Snapshot(target="x", outcome="response", tls_version=v, cipher=c, alpn=alpn)  # noqa: E731
    fail = Snapshot(target="x", outcome="tls_error", tls_alert="handshake_failure")
    assert sev(ok(), ok(), TLS) == Severity.MATCH
    assert sev(ok(), fail, TLS) == Severity.BREAKING
    assert sev(fail, ok(), TLS) == Severity.WARN
    assert sev(ok(alpn="h2"), ok(alpn="http/1.1"), TLS) == Severity.BREAKING
    assert sev(ok(c="A"), ok(c="B"), TLS) == Severity.WARN
    assert sev(fail, Snapshot(target="x", outcome="tls_error", tls_alert="unrecognized_name"), TLS) == Severity.WARN
    assert sev(Snapshot(target="x", outcome="skipped", error="no TLS"), ok(), TLS) == Severity.SKIP


def test_side_by_side_marks_only_lines_that_differ():
    r = classify(P, "", snap(msg(headers=[("Server", "v1"), ("A", "1"), ("Date", "x")])), snap(msg(headers=[("Server", "v2"), ("A", "1"), ("Date", "y")])), N)
    marked = {t for t, d in r.lines_a if d}
    assert marked == {"Server: v1"}
    assert any("(ignored)" in t for t, _ in r.lines_b)


def test_risk_score_weights_and_labels():
    hi = Probe(id="r-1", category="routing", title="t", rfc_ref="r", payload="x", risk_weight="high")
    lo = Probe(id="r-2", category="routing", title="t", rfc_ref="r", payload="x", risk_weight="low")
    a, b = snap(msg(200)), snap(msg(400))
    assert risk([classify(hi, "", a, b, N), classify(lo, "", a, a, N)])[:2] == (75, "Critical")
    assert risk([classify(lo, "", a, a, N)])[:2] == (0, "None")
