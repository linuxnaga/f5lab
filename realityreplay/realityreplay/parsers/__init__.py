"""Turn any supported capture into a ReplaySession."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError

from ..models import CaptureError, ReplaySession
from . import har_parser, pcap_parser, tshark_parser


def _merge_duplicates(pairs: list[tuple[str, object]]) -> dict:
    """tshark repeats a key when a packet has a field twice. Keep every value, as a list."""
    out: dict[str, object] = {}
    repeated: set[str] = set()
    for key, value in pairs:
        if key not in out:
            out[key] = value
        elif key in repeated:
            out[key].append(value)  # type: ignore[attr-defined]
        else:
            out[key] = [out[key], value]
            repeated.add(key)
    return out


def parse_bytes(data: bytes, filename: str = "capture", keylog: Path | None = None) -> ReplaySession:
    """Detect the format from the content, not the file name, and parse it."""
    name = Path(filename).stem or "capture"
    if not data.strip():
        raise CaptureError("The file is empty.")
    if pcap_parser.is_pcap(data):
        session = tshark_parser.parse(_load(pcap_parser.to_json(data, keylog)), name)
        session.source = f"{Path(filename).name} (read with tshark)"
        return session
    document = _load(data)
    if isinstance(document, dict) and "log" in document:
        session = har_parser.parse(document, name)
    elif isinstance(document, dict) and "exchanges" in document:
        try:
            return ReplaySession.model_validate(document).renumber()
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(p) for p in first["loc"])
            raise CaptureError(f"This session.json is not valid at {where}: {first['msg']}") from exc
    elif isinstance(document, list):
        session = tshark_parser.parse(document, name)
    else:
        raise CaptureError(
            "This JSON is neither a HAR file nor tshark output. Export a HAR from the browser's Network tab, "
            "or run: tshark -r capture.pcap -T json > capture.json"
        )
    session.source = Path(filename).name
    return session


def parse_file(path: Path, keylog: Path | None = None) -> ReplaySession:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise CaptureError(f"Cannot read {path}: {exc.strerror}") from exc
    return parse_bytes(data, path.name, keylog)


def _load(data: bytes) -> object:
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"  # PowerShell's > writes UTF-16
    try:
        return json.loads(data.decode(encoding, "replace"), object_pairs_hook=_merge_duplicates)
    except json.JSONDecodeError as exc:
        raise CaptureError(
            f"Not a pcap, and not valid JSON (line {exc.lineno}, column {exc.colno}: {exc.msg}). "
            "The file may be cut short. Supported: .har, tshark -T json, .pcap, .pcapng."
        ) from exc
    except RecursionError as exc:
        raise CaptureError("This JSON is nested too deeply to be a capture.") from exc
