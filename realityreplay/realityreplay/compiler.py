"""Write a session out as a bundle that runs on its own."""

from __future__ import annotations

import io
import json
import re
import shlex
import zipfile
from pathlib import Path
from urllib.parse import quote, urlencode

from jinja2 import Environment, StrictUndefined

from . import __version__
from .models import CaptureError, Exchange, FaultKind, ReplaySession

PORT = 9000
CURL_LIMIT_S = 5
DOCKERFILE = """\
FROM python:3.14-slim
WORKDIR /app
COPY replay_server.py session.json ./
USER nobody
EXPOSE {port}
# Inside a container 127.0.0.1 would be out of reach. Publish the port on 127.0.0.1 instead; see README_RUN.md.
ENTRYPOINT ["python", "replay_server.py", "--host", "0.0.0.0", "--port", "{port}"]
"""


def resource(kind: str, name: str) -> Path:
    """A file from templates/ or samples/: inside the installed package, or beside it in the repository."""
    here = Path(__file__).resolve().parent
    inside = here / kind / name
    return inside if inside.exists() else here.parent / kind / name


def session_json(session: ReplaySession) -> str:
    """What the replay needs. The client's own headers and body stay out: they are the likeliest to hold secrets."""
    data = session.model_dump(mode="json", exclude={"exchanges": {"__all__": {"request": {"headers", "body_b64"}}}})
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


def server_source(session: ReplaySession, port: int = PORT) -> str:
    # The output is Python, not HTML, so HTML escaping would be wrong. Only checked values go in.
    env = Environment(undefined=StrictUndefined, keep_trailing_newline=True, autoescape=False)  # noqa: S701
    template = env.from_string(resource("templates", "standalone_server.py.j2").read_text(encoding="utf-8"))
    return template.render(version=__version__, mode=session.mode.value, port=int(port))


def bundle(session: ReplaySession, port: int = PORT) -> dict[str, str]:
    if not session.exchanges:
        raise CaptureError("There is nothing to export: the timeline has no calls.")
    if not 1 <= port <= 65535:
        raise CaptureError("The port must be between 1 and 65535.")
    session.renumber()
    return {
        "replay_server.py": server_source(session, port),
        "session.json": session_json(session),
        "Dockerfile": DOCKERFILE.format(port=port),
        "README_RUN.md": _readme(session, port),
    }


def write_bundle(session: ReplaySession, folder: Path, port: int = PORT) -> list[Path]:
    files = bundle(session, port)
    folder.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, text in files.items():
        path = folder / name
        path.write_text(text, encoding="utf-8", newline="\n")
        paths.append(path)
    paths[0].chmod(0o755)
    return paths


def zip_bundle(session: ReplaySession, port: int = PORT) -> bytes:
    """The same session always gives the same bytes."""
    root = slug(session.name)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in bundle(session, port).items():
            info = zipfile.ZipInfo(f"{root}/{name}", (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if name.endswith(".py") else 0o644) << 16
            archive.writestr(info, text)
    return out.getvalue()


def slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", name).strip("-")[:60] or "replay"


# ---- checking a replay by hand ---------------------------------------------------------------------

def expectation(item: Exchange) -> str:
    """What a client should see, in words."""
    wait, fault = _duration(item.ttfb_ms), item.fault
    size = len(item.body)
    if fault.kind is FaultKind.hang_timeout:
        return f"no answer for {_duration(fault.hang_ms)}, then the connection closes"
    if fault.kind is FaultKind.rst_before_headers:
        return f"connection reset after {wait}, no response"
    if fault.kind is FaultKind.close_before_headers:
        return f"connection closed after {wait}, empty reply"
    text = f"{item.status} after {wait}"
    if fault.kind is FaultKind.none:
        if item.receive_ms:
            parts = len(item.chunks)
            text += f", body over {_duration(item.receive_ms)}" + (f" in {parts} parts" if parts > 1 else "")
        return text
    sent = size if fault.after_bytes is None else min(size, fault.after_bytes)
    return text + f", {sent} body bytes, then " + ("a connection reset" if fault.kind is FaultKind.rst_mid_body else "an early close")


def smoke_commands(session: ReplaySession, base_url: str = f"http://127.0.0.1:{PORT}") -> str:
    """One curl per recorded call, in order, each after a line saying what to expect."""
    # Not comments: an interactive zsh would try to run them.
    lines = [f"curl -sS -X POST {shlex.quote(base_url + '/__replay/reset')}"]
    for n, item in enumerate(session.renumber().exchanges, 1):
        rule = item.matcher
        method = "GET" if rule.method == "*" else rule.method
        path = re.sub(r"\*\*|\*|\{[^{}/]*\}", "any", rule.path)
        path = path if path.startswith("/") else "/" + path
        query = urlencode({k: "any" if v == "*" else v for k, v in rule.query.items()})
        url = base_url + quote(path, safe="/%:@!$&'()*+,;=~-._") + ("?" + query if query else "")
        args = ["curl", "-sS", "-g", "--path-as-is", "-o", "/dev/null"]
        args += ["--head"] if method == "HEAD" else ["-X", method] if method != "GET" else []
        for name, value in rule.headers.items():
            args += ["-H", f"{name}: {'any' if value == '*' else value}"]
        expected = expectation(item)
        if item.fault.kind is FaultKind.hang_timeout and item.fault.hang_ms > CURL_LIMIT_S * 1000:
            args += ["--max-time", str(CURL_LIMIT_S)]
            expected = f"no answer; curl gives up after {CURL_LIMIT_S} s"
        args += ["-w", "   got %{http_code}, %{size_download} bytes, %{time_total} s\\n", url]
        label = f"{n}. {method} {path} (call {rule.sequence}): expect {expected}"
        lines.append(f"echo {shlex.quote(label)}; {shlex.join(args)}")
    return "\n".join(lines) + "\n"


def _duration(ms: int) -> str:
    return f"{ms} ms" if ms < 1000 else f"{ms / 1000:.1f} s".replace(".0 s", " s")


def _readme(session: ReplaySession, port: int) -> str:
    rows = "\n".join(
        f"| {n} | `{_cell(e.matcher.method)} {_cell(e.matcher.path)}` | {e.matcher.sequence} | {expectation(e)} |"
        for n, e in enumerate(session.exchanges, 1)
    )
    return f"""\
# Replay of {_cell(session.name)}

A mock server that repeats a recorded session with its real delays, drips, resets and retries. It needs
Python 3.9 or later and nothing else.

```bash
python replay_server.py --port {port}
```

| # | Call | Nth time | What happens |
|---|---|---|---|
{rows}

## Options

- `--speed 10` divides every delay by ten, for CI.
- `--mode per_endpoint` counts calls for each endpoint on its own; after the last recorded call it repeats that one.
  `--mode strict_sequence` wants the calls in the recorded order and answers 409 to anything else.
  This bundle starts in `{session.mode.value}`.
- `--loop` starts again from the first call instead.
- `--tls` serves HTTPS and makes a self-signed `replay_cert.pem` on first use. Give it to your client,
  for example `curl --cacert replay_cert.pem https://localhost:{port}/`. Or bring your own with `--cert` and `--key`.
- `--host` is 127.0.0.1 by default, so only this computer can connect.

Between tests, put every counter back with `curl -X POST http://127.0.0.1:{port}/__replay/reset`.
`GET /__replay/status` shows how far each endpoint has got.

## Docker

```bash
docker build -t replay .
docker run --rm -p 127.0.0.1:{port}:{port} replay --speed 10
```

## Check every call

```bash
{smoke_commands(session, f"http://127.0.0.1:{port}").rstrip()}
```
"""


def _cell(text: str) -> str:
    return re.sub(r"[`|\s]+", " ", text)
