"""Writing the results: a self-contained HTML Diff Matrix, JSON, and a Markdown table for the CAB ticket."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

from .models import CATEGORY_LABELS, RunReport, Severity

ORDER = {Severity.BREAKING: 0, Severity.WARN: 1, Severity.INFO: 2, Severity.MATCH: 3, Severity.SKIP: 4}


def _cell(s: object) -> str:
    return str(s).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


def _addr(t) -> str:  # noqa: ANN001
    tls = f", TLS {t.tls_host}:{t.tls_port}" if t.tls_host else ""
    return f"{'https' if t.tls else 'http'}://{t.host}:{t.port}{tls}"


def markdown(r: RunReport, include_info: bool = False) -> str:
    """A short summary for a change request: the score, the counts and every probe that needs a look."""
    a, b = r.target_a, r.target_b
    c = r.counts
    rows = sorted((x for x in r.results if x.severity in (Severity.BREAKING, Severity.WARN) or (include_info and x.severity == Severity.INFO)), key=lambda x: (ORDER[x.severity], x.probe.category, x.probe.id))
    lines = [
        f"### ProtoDiff behavioral diff: {_cell(a.label)} → {_cell(b.label)}",
        "",
        f"- **Upgrade risk score:** {r.risk_score}/100 ({r.risk_label})",
        f"- **Probes:** {len(r.results)}: {c['BREAKING']} breaking, {c['WARN']} warn, {c['INFO']} info, {c['MATCH']} match" + (f", {c['SKIP']} skipped" if c.get("SKIP") else ""),
        f"- **Targets:** A `{_addr(a)}`, B `{_addr(b)}`",
        f"- **Run:** {r.started_at} with ProtoDiff {r.tool_version}",
        "",
    ]
    if rows:
        lines += ["| Severity | Probe | Category | RFC | A | B | Difference |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {x.severity.value} | `{x.probe.id}` | {CATEGORY_LABELS[x.probe.category]} | {_cell(x.probe.rfc_ref)} | {_cell(x.a.summary())} | {_cell(x.b.summary())} | {_cell(x.summary)} |" for x in rows]
    else:
        lines.append("No breaking or warning differences.")
    return "\n".join(lines) + "\n"


def to_json(r: RunReport) -> str:
    return r.model_dump_json(indent=2)


def html(r: RunReport) -> str:
    data = r.model_dump(mode="json")
    data["markdown"] = markdown(r)
    data["categories"] = CATEGORY_LABELS
    # Inside <script type="application/json">: nothing in the data can end the element or open a comment.
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    for ch, esc in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        payload = payload.replace(ch, esc)
    template = resources.files("protodiff").joinpath("report_template.html").read_text(encoding="utf-8")
    title = f"ProtoDiff: {r.target_a.label} vs {r.target_b.label}".replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return template.replace("{{TITLE}}", title).replace("{{DATA}}", payload)


def write(r: RunReport, html_path: Path | None, json_path: Path | None, md_path: Path | None) -> list[Path]:
    out = []
    for path, text in ((html_path, html), (json_path, to_json), (md_path, markdown)):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text(r), encoding="utf-8")
            out.append(path)
    return out
