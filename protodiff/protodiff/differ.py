"""Comparing two snapshots of one probe and saying how much the difference matters.

MATCH     the same once dynamic fields are taken out
INFO      cosmetic: Server banner, reason phrase wording, header order or casing, an added header
WARN      drift to review: a header dropped or changed, another status in the same class, redirect target,
          TLS version or cipher, keep-alive turned into close, a different body
BREAKING  one side serves and the other refuses (2xx/3xx against 4xx/5xx), an answer against a reset,
          timeout or close, a handshake that now fails, h2 lost in ALPN (downgrade to HTTP/1.1)
"""

from __future__ import annotations

from collections import Counter

from .models import WEIGHT, FieldDiff, Probe, ProbeResult, Severity, Snapshot
from .normalizer import INFORMATIONAL, Normalizer

NO_ANSWER = {"timeout": "no answer (timed out)", "reset": "connection reset", "closed": "closed without an answer", "refused": "connection refused", "tls_error": "TLS handshake failed", "error": "error"}
POINTS = {Severity.BREAKING: 1.0, Severity.WARN: 0.35, Severity.INFO: 0.05, Severity.MATCH: 0.0}


def _status_severity(a: int, b: int) -> tuple[Severity, str]:
    ok_a, ok_b = a < 400, b < 400
    if ok_a != ok_b:
        if {a, b} & {401, 403}:
            return Severity.BREAKING, f"{a} became {b}: access decision changed" if ok_a else f"{a} became {b}: a refused request now passes"
        return Severity.BREAKING, f"{a} became {b}: {'served before, refused now' if ok_a else 'refused before, served now'}"
    if a // 100 != b // 100:
        return Severity.WARN, f"{a} became {b}"
    return Severity.WARN, f"{a} became {b}, same class"


def _outcome(s: Snapshot) -> str:
    return "response" if s.outcome == "response" and s.responses else s.outcome


def _fmt_headers(items: list[tuple[str, str, str]]) -> str:
    return "; ".join(f"{n}: {v}" for _, n, v in items) or "(none)"


def compare(probe: Probe, a: Snapshot, b: Snapshot, norm: Normalizer) -> list[FieldDiff]:
    d: list[FieldDiff] = []
    add = lambda f, x, y, sev, note: d.append(FieldDiff(field=f, a=str(x), b=str(y), severity=sev, note=note))  # noqa: E731
    fields = set(probe.compare_fields)
    if "skipped" in (a.outcome, b.outcome):
        add("run", a.summary(), b.summary(), Severity.SKIP, "not compared: " + (a.error or b.error or "skipped"))
        return d

    # TLS handshake first: it decides whether anything else could happen.
    if probe.transport == "tls":
        ha, hb = a.tls_version is not None, b.tls_version is not None
        if ha and not hb:
            add("handshake", a.tls_version, f"failed: {b.tls_alert or b.outcome}", Severity.BREAKING, "the handshake succeeds on A and fails on B")
        elif hb and not ha:
            add("handshake", f"failed: {a.tls_alert or a.outcome}", b.tls_version, Severity.WARN, "B accepts a handshake A refused")
        elif not ha and not hb:
            if (a.tls_alert or a.outcome) != (b.tls_alert or b.outcome):
                add("tls_alert", a.tls_alert or a.outcome, b.tls_alert or b.outcome, Severity.WARN, "both refuse, with a different alert")
            return d
        else:
            if "tls_version" in fields and a.tls_version != b.tls_version:
                add("tls_version", a.tls_version, b.tls_version, Severity.WARN, "a different protocol version is negotiated")
            if "cipher" in fields and a.cipher != b.cipher:
                add("cipher", a.cipher, b.cipher, Severity.WARN, "the server picks another cipher")
            if "alpn" in fields and a.alpn != b.alpn:
                if a.alpn == "h2" and b.alpn != "h2":
                    add("alpn", a.alpn, b.alpn or "(none)", Severity.BREAKING, "HTTP/2 is no longer negotiated: clients fall back to HTTP/1.1")
                else:
                    add("alpn", a.alpn or "(none)", b.alpn or "(none)", Severity.WARN, "a different application protocol is chosen")
            if "certificate" in fields and a.certificate != b.certificate:
                add("certificate", a.certificate, b.certificate, Severity.INFO, "another certificate is presented")
        if not probe.payload:
            return d

    oa, ob = _outcome(a), _outcome(b)
    if oa != ob:
        if oa == "response":
            add("outcome", a.final.status_code if a.final else oa, NO_ANSWER.get(ob, ob), Severity.BREAKING, f"A answers, B gives {NO_ANSWER.get(ob, ob)}")
        elif ob == "response":
            add("outcome", NO_ANSWER.get(oa, oa), b.final.status_code if b.final else ob, Severity.WARN, f"B answers where A gave {NO_ANSWER.get(oa, oa)}")
        else:
            add("outcome", NO_ANSWER.get(oa, oa), NO_ANSWER.get(ob, ob), Severity.WARN, "both fail, differently")
        return d
    if oa != "response":
        return d

    ma, mb = a.final, b.final
    if ma is None or mb is None:
        return d
    status_differs = ma.status_code != mb.status_code
    if "status_code" in fields and status_differs:
        sev, note = _status_severity(ma.status_code, mb.status_code)
        add("status_code", ma.status_code, mb.status_code, sev, note)
    if "reason_phrase" in fields and not status_differs and ma.reason_phrase != mb.reason_phrase:
        add("reason_phrase", ma.reason_phrase, mb.reason_phrase, Severity.INFO, "only the wording of the reason phrase")
    if "http_version" in fields and ma.http_version != mb.http_version:
        add("http_version", ma.http_version, mb.http_version, Severity.WARN, "answers with another HTTP version")
    ia = [m.status_code for m in a.responses if m.status_code < 200]
    ib = [m.status_code for m in b.responses if m.status_code < 200]
    if ia != ib and "status_code" in fields:
        add("interim", ",".join(map(str, ia)) or "(none)", ",".join(map(str, ib)) or "(none)", Severity.WARN, "interim 1xx answers differ (100-continue handling)")
    fa, fb = [m.status_code for m in a.responses if m.status_code >= 200], [m.status_code for m in b.responses if m.status_code >= 200]
    if len(fa) != len(fb):
        add("responses", len(fa), len(fb), Severity.WARN if min(len(fa), len(fb)) else Severity.BREAKING, "a different number of answers (pipelining)")
    elif fa[1:] != fb[1:]:
        sev, note = _status_severity(fa[1], fb[1]) if len(fa) > 1 else (Severity.WARN, "")
        add("responses", ",".join(map(str, fa)), ",".join(map(str, fb)), sev, "a later pipelined answer differs: " + note)
    if "headers" in fields:
        _headers(add, norm.headers(ma), norm.headers(mb), norm)
    if "body_hash" in fields and norm.body_hash(ma) != norm.body_hash(mb):
        add("body", f"{ma.body_len} bytes", f"{mb.body_len} bytes", Severity.INFO if status_differs else Severity.WARN, "the body differs")
    if "connection_action" in fields and a.connection_action != b.connection_action:
        add("connection", a.connection_action, b.connection_action, Severity.WARN, f"the connection is {a.connection_action} on A and {b.connection_action} on B")
    return d


def _headers(add, ha: list[tuple[str, str, str]], hb: list[tuple[str, str, str]], norm: Normalizer) -> None:  # noqa: ANN001
    ka: dict[str, list[tuple[str, str]]] = {}
    kb: dict[str, list[tuple[str, str]]] = {}
    for k, n, v in ha:
        ka.setdefault(k, []).append((n, v))
    for k, n, v in hb:
        kb.setdefault(k, []).append((n, v))
    for k in list(dict.fromkeys([*ka, *kb])):
        low = k.lower()
        info = low in INFORMATIONAL
        va, vb = [v for _, v in ka.get(k, [])], [v for _, v in kb.get(k, [])]
        name = (ka.get(k) or kb.get(k))[0][0]
        if not va:
            if norm.strict and any(x.lower() == low for x in ka):
                continue  # reported below as a casing change
            add(f"header {name}", "(absent)", "; ".join(vb), Severity.INFO, f"B adds {name}")
        elif not vb:
            if norm.strict and any(x.lower() == low for x in kb):
                other = next(x for x in kb if x.lower() == low)
                add(f"header {name}", name, kb[other][0][0], Severity.INFO, "the header name is written in another case")
                continue
            add(f"header {name}", "; ".join(va), "(absent)", Severity.INFO if info else Severity.WARN, f"B drops {name}")
        elif va != vb:
            sev = Severity.INFO if info or low == "content-length" else Severity.WARN
            note = {"location": "the redirect target changed", "connection": "the Connection header changed", "content-type": "the content type changed"}.get(low, f"{name} changed")
            add(f"header {name}", "; ".join(va), "; ".join(vb), sev, note)
    if [k for k, _, _ in ha if k in kb] != [k for k, _, _ in hb if k in ka] and Counter(k for k, _, _ in ha) == Counter(k for k, _, _ in hb):
        add("header order", ", ".join(n for _, n, _ in ha), ", ".join(n for _, n, _ in hb), Severity.INFO, "the same headers in another order")


def _lines(s: Snapshot, norm: Normalizer) -> list[tuple[str, str]]:
    """(text shown, comparison key) for each line of one side, for the side-by-side view."""
    out: list[tuple[str, str]] = []
    if s.outcome == "skipped":
        return [(f"skipped: {s.error}", "skip")]
    if s.tls_version or s.tls_alert:
        for label, v in (("TLS version", s.tls_version), ("Cipher", s.cipher), ("ALPN", s.alpn), ("TLS alert", s.tls_alert), ("Certificate SHA-256", s.certificate)):
            if v:
                out.append((f"{label}: {v}", f"tls {label}: {v}"))
        out.append(("", ""))
    for m in s.responses:
        out.append((f"{m.http_version} {m.status_code} {m.reason_phrase}".rstrip(), f"status {m.http_version} {m.status_code} {m.reason_phrase}"))
        for n, v in m.headers:
            if norm.ignored(n):
                out.append((f"{n}: {v}   (ignored)", "ignored"))
            else:
                out.append((f"{n}: {v}", f"h {norm.key(n)}: {norm.value(n, v)}"))
        if m.body_len:
            out.append(("", ""))
            body = m.body_preview.splitlines()[:40]
            out += [(line, f"b {line}") for line in body]
            if m.body_len > len(m.body_preview.encode("utf-8", "replace")) or len(m.body_preview.splitlines()) > 40:
                out.append((f"… {m.body_len} bytes in all", "more"))
        out.append(("", ""))
    if s.outcome != "response":
        out.append((f"[{NO_ANSWER.get(s.outcome, s.outcome)}] {s.error or ''}".rstrip(), f"outcome {s.outcome}"))
    out.append((f"[connection: {s.connection_action}]", f"conn {s.connection_action}"))
    return out


def side_by_side(a: Snapshot, b: Snapshot, norm: Normalizer) -> tuple[list[tuple[str, bool]], list[tuple[str, bool]]]:
    la, lb = _lines(a, norm), _lines(b, norm)
    ca, cb = Counter(k for _, k in la), Counter(k for _, k in lb)
    neutral = {"", "ignored", "more", "skip"}
    mark = lambda lines, other: [(t, k not in neutral and other[k] == 0) for t, k in lines]  # noqa: E731
    return mark(la, cb), mark(lb, ca)


def classify(probe: Probe, sent: str, a: Snapshot, b: Snapshot, norm: Normalizer) -> ProbeResult:
    diffs = compare(probe, a, b, norm)
    sev = max((x.severity for x in diffs), key=lambda s: s.rank, default=Severity.MATCH)
    if diffs and all(x.severity == Severity.SKIP for x in diffs):
        sev = Severity.SKIP
    worst = [x for x in diffs if x.severity == sev]
    summary = "Same behaviour" if not diffs else worst[0].note + (f" (+{len(diffs) - 1} more)" if len(diffs) > 1 else "")
    la, lb = side_by_side(a, b, norm)
    return ProbeResult(probe=probe, sent=sent, a=a, b=b, severity=sev, diffs=diffs, summary=summary, lines_a=la, lines_b=lb)


def risk(results: list[ProbeResult]) -> tuple[int, str, dict[str, int]]:
    counts = {s.value: 0 for s in Severity}
    num = den = 0.0
    for r in results:
        counts[r.severity.value] += 1
        if r.severity == Severity.SKIP:
            continue
        w = WEIGHT[r.probe.risk_weight]
        num += w * POINTS[r.severity]
        den += w
    score = round(100 * num / den) if den else 0
    label = "None" if score == 0 else "Low" if score < 10 else "Moderate" if score < 30 else "High" if score < 60 else "Critical"
    return score, label, counts
