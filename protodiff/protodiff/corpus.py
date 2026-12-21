"""Loading the YAML probe corpus and turning payload templates into the exact bytes to send.

Payload tokens (case-sensitive):
  {{host}}         the Host header value for the target (host:port unless 80/443, or --host-header)
  {{hostname}}     the target host without port          {{port}}  the target port
  {{CRLF}} {{CR}} {{LF}} {{SP}} {{TAB}}                    exact control bytes
  {{hex:c3a9}}     raw bytes from hex                    {{content_length}}  length of the body sent
  {{repeat:N:text}} text N times; inside it \\r \\n \\t are control characters
With line_endings: crlf (the default) every line break in the YAML becomes CRLF. A payload without an
empty line gets one at the end, so a plain request needs no trailing blank line; a body ends exactly
where its text ends (finish a chunked body with "0{{CRLF}}{{CRLF}}"). With line_endings: raw nothing is
added or changed: write every byte yourself with the tokens above.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import ValidationError

from .models import Probe, Target

TOKEN = re.compile(r"\{\{\s*(host|hostname|port|CRLF|CR|LF|SP|TAB|content_length|hex:[0-9A-Fa-f\s]*|repeat:\d{1,6}:.*?)\s*\}\}", re.S)
CL_MARK = b"\x00\x00CL\x00\x00"
MAX_PAYLOAD = 256 * 1024


class CorpusError(Exception):
    pass


def load_corpus(paths: list[Path]) -> list[Probe]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted(x for x in p.rglob("*") if x.suffix in (".yaml", ".yml"))
        elif p.exists():
            files.append(p)
        else:
            raise CorpusError(f"{p}: no such file or folder")
    if not files:
        raise CorpusError("no .yaml files in the corpus")
    probes: list[Probe] = []
    seen: dict[str, Path] = {}
    for f in files:
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as e:
            raise CorpusError(f"{f}: not valid YAML: {e}") from e
        items = doc.get("probes") if isinstance(doc, dict) else doc
        defaults = doc.get("defaults", {}) if isinstance(doc, dict) else {}
        if not isinstance(items, list):
            raise CorpusError(f"{f}: expected a list under 'probes:'")
        for i, raw in enumerate(items):
            if not isinstance(raw, dict):
                raise CorpusError(f"{f} probe #{i + 1}: expected a mapping")
            try:
                probe = Probe.model_validate({**defaults, **raw})
            except ValidationError as e:
                where = raw.get("id", f"#{i + 1}")
                msg = "; ".join(f"{'.'.join(str(x) for x in err['loc']) or 'probe'}: {err['msg']}" for err in e.errors())
                raise CorpusError(f"{f} probe {where}: {msg}") from e
            if probe.id in seen:
                raise CorpusError(f"{f}: probe id {probe.id} is also in {seen[probe.id]}")
            seen[probe.id] = f
            try:
                render(probe, Target(label="check", host="example.test", port=80))  # templates are checked at load time
            except CorpusError as e:
                raise CorpusError(f"{f}: {e}") from e
            probes.append(probe)
    return probes


def _expand(text: str, probe: Probe, target: Target, head: bool = True) -> bytes:
    if probe.line_endings == "crlf":
        # Trailing line breaks of the YAML block are not part of the request: a head without a body ends
        # with exactly one empty line, and a body ends where its text ends. End chunked bodies with tokens.
        text = text.replace("\r\n", "\n").rstrip("\n")
        if head and "\n\n" not in text:
            text += "\n\n"
        text = text.replace("\n", "\r\n")
    out = bytearray()
    pos = 0
    for m in TOKEN.finditer(text):
        out += text[pos:m.start()].encode("utf-8")
        tok = m.group(1)
        if tok == "host":
            out += target.authority.encode("idna" if not target.authority.isascii() else "ascii")
        elif tok == "hostname":
            out += target.host.encode("ascii", "replace")
        elif tok == "port":
            out += str(target.port).encode()
        elif tok in ("CRLF", "CR", "LF", "SP", "TAB"):
            out += {"CRLF": b"\r\n", "CR": b"\r", "LF": b"\n", "SP": b" ", "TAB": b"\t"}[tok]
        elif tok == "content_length":
            out += CL_MARK
        elif tok.startswith("hex:"):
            try:
                out += bytes.fromhex("".join(tok[4:].split()))
            except ValueError as e:
                raise CorpusError(f"probe {probe.id}: bad hex token: {e}") from e
        else:
            _, n, body = tok.split(":", 2)
            piece = body.replace("\\r", "\r").replace("\\n", "\n").replace("\\t", "\t").encode("utf-8")
            if len(piece) * int(n) > MAX_PAYLOAD:
                raise CorpusError(f"probe {probe.id}: repeat makes more than {MAX_PAYLOAD // 1024} KB")
            out += piece * int(n)
        pos = m.end()
    out += text[pos:].encode("utf-8")
    left = re.search(rb"\{\{\s*[A-Za-z_][^}]{0,30}", bytes(out))
    if left:
        raise CorpusError(f"probe {probe.id}: unknown token {left.group(0).decode('latin-1')}")
    return bytes(out)


def render(probe: Probe, target: Target) -> tuple[bytes, bytes]:
    """The bytes of the first and the second part of the request."""
    if not probe.payload:
        return b"", b""
    first = _expand(probe.payload, probe, target)
    second = _expand(probe.payload_second, probe, target, head=False) if probe.payload_second else b""
    if len(first) + len(second) > MAX_PAYLOAD:
        raise CorpusError(f"probe {probe.id}: payload over {MAX_PAYLOAD // 1024} KB")
    if CL_MARK in first or CL_MARK in second:
        head, sep, body = first.partition(b"\r\n\r\n")
        if not sep:
            head, sep, body = first.partition(b"\n\n")
        n = str(len(body.replace(CL_MARK, b"")) + len(second.replace(CL_MARK, b""))).encode()
        first, second = first.replace(CL_MARK, n), second.replace(CL_MARK, n)
    return first, second


def printable(data: bytes, limit: int = 12000) -> str:
    """Bytes as text a person can read: CR and LF shown, other control and non-ASCII bytes as \\xNN."""
    out = []
    for b in data[:limit]:
        if b == 13:
            out.append("␍")
        elif b == 10:
            out.append("␊\n")
        elif b == 9:
            out.append("\t")
        elif 32 <= b < 127:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    if len(data) > limit:
        out.append(f"\n… {len(data) - limit} more bytes")
    return "".join(out)
