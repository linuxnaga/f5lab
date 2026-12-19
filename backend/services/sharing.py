"""A lab as a file for somebody else. The lab itself is packed, so opening the file does not give the answer
away; it is not encrypted. A file that comes in is checked like a lab from an LLM."""

from __future__ import annotations

import base64
import binascii
import json
import secrets
import zlib

from models.lab_spec import CanonicalLabSpec
from services.lab_store import LabRecord
from services.validators import validate_candidate

FORMAT, MAX_FILE, MAX_LAB = "labforge-lab-1", 2_000_000, 8_000_000


def pack(record: LabRecord) -> str:
    raw = zlib.compress(record.spec.model_dump_json().encode(), 9)
    m = record.spec.metadata
    return json.dumps({"format": FORMAT, "title": m.title, "module": m.module.value, "difficulty": m.difficulty.value, "lab": base64.b64encode(raw).decode()}, indent=2)


def unpack(text: str, taken: set[str]) -> tuple[CanonicalLabSpec, str, list[str]]:
    """The lab, its source, and what the person importing it should know."""
    try:
        outer = json.loads(text)
        if not isinstance(outer, dict) or outer.get("format") != FORMAT or not isinstance(outer.get("lab"), str):
            raise ValueError
        inflate = zlib.decompressobj()
        raw = inflate.decompress(base64.b64decode(outer["lab"], validate=True), MAX_LAB)
        if inflate.unconsumed_tail:
            raise ValueError
        candidate = json.loads(raw)
    except (ValueError, binascii.Error, zlib.error, RecursionError):
        raise ValueError("this is not a lab file made by LabForge's Share button") from None
    spec, errors = validate_candidate(candidate)
    if spec is None:
        raise ValueError(f"this lab file is not valid: {errors[0][:300]}")
    if spec.metadata.lab_id in taken:
        new = f"{spec.metadata.lab_id[:40].rstrip('-')}-{secrets.token_hex(3)}"
        spec = spec.model_copy(update={"metadata": spec.metadata.model_copy(update={"lab_id": new})})
    notes = []
    if cmd := spec.f5_payloads.backend_fault_cmd:
        notes.append(f"If you deploy it, this lab runs a command on its backend servers: {cmd}")
    if any(isinstance(v, str) and "when " in v for v in _strings(spec.f5_payloads.as3_json)):
        notes.append("It contains an iRule, which would run on the lab's BIG-IP.")
    return spec, "shared", notes


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else []
    return [s for v in items for s in _strings(v)]
