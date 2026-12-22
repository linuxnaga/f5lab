"""HAR files: exact headers and bodies, and timings per phase.

A HAR says how long the body took to arrive, not when each piece did. The pieces are therefore made up:
their number follows the download time and their spacing varies a little, always the same way for the
same call, and always adding up to the recorded total.
"""

from __future__ import annotations

import base64
import binascii
import math
import random
from datetime import datetime
from urllib.parse import urlsplit

from ..models import CaptureError, ChunkEvent, Exchange, FaultEvent, FaultKind, Matcher, RecordedRequest
from ..models import ReplaySession, finish, path_of

# Chrome's _error text -> what the server did.
ERRORS = {
    "ERR_CONNECTION_RESET": FaultKind.rst_before_headers,
    "ERR_SOCKET_NOT_CONNECTED": FaultKind.rst_before_headers,
    "ERR_EMPTY_RESPONSE": FaultKind.close_before_headers,
    "ERR_CONNECTION_CLOSED": FaultKind.close_before_headers,
    "ERR_TIMED_OUT": FaultKind.hang_timeout,
    "ERR_CONNECTION_TIMED_OUT": FaultKind.hang_timeout,
    "ERR_CONTENT_LENGTH_MISMATCH": FaultKind.truncate_body,
    "ERR_INCOMPLETE_CHUNKED_ENCODING": FaultKind.truncate_body,
}
# The replay server writes these itself, from the framing.
FRAMING_HEADERS = {"content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection"}
DRIP_FROM_MS = 20


def parse(document: dict, name: str = "capture") -> ReplaySession:
    log = document.get("log")
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise CaptureError("This HAR has no log.entries list, so there is nothing to replay.")
    session = ReplaySession(name=name)
    skipped: dict[str, int] = {}
    for n, entry in enumerate(entries, 1):
        try:
            result = _exchange(entry, n)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            result = "that could not be read"
            session.warnings.append(f"Entry {n} was left out: {str(exc).splitlines()[0]}")
        if isinstance(result, str):
            skipped[result] = skipped.get(result, 0) + 1
        else:
            session.exchanges.append(result)
    for why, count in skipped.items():
        if why != "that could not be read":
            session.warnings.append(f"Left out {count} entr{'y' if count == 1 else 'ies'} {why}.")
    if not session.exchanges:
        raise CaptureError("No HTTP exchange in this HAR can be replayed. " + " ".join(session.warnings))
    return finish(session)


def _exchange(entry: dict, n: int) -> Exchange | str:
    request, response = entry["request"], entry.get("response") or {}
    url = str(request["url"])
    if urlsplit(url).scheme not in ("http", "https"):
        return "that are not HTTP (WebSocket, data: or extension URLs)"
    status = int(response.get("status") or 0)
    if status == 101 or entry.get("_webSocketMessages"):
        return "that are not HTTP (WebSocket, data: or extension URLs)"
    timings = {k: _ms(v) for k, v in (entry.get("timings") or {}).items() if not k.startswith("_")}
    error = str(entry.get("_error") or response.get("_error") or "")
    fault_kind = next((kind for text, kind in ERRORS.items() if error.endswith(text)), None)
    if status == 0 and fault_kind is None:
        return "with no response (blocked, cancelled or served by the browser itself)"

    notes = [f"The browser reported {error}."] if error else []
    headers = _headers(response.get("headers"))
    body = _body(response.get("content") or {}, notes)
    wait, receive = timings.get("wait", 0), timings.get("receive", 0)
    if not timings:
        wait = _ms(entry.get("time"))
    framing, declared = _framing(headers)
    encoded = any(k.lower() == "content-encoding" for k, _ in headers)
    if encoded:
        # HAR stores the body after decompression, so the recorded length and encoding no longer fit it.
        notes.append("The body is replayed uncompressed, because HAR files store it that way.")
    drop = FRAMING_HEADERS | ({"content-encoding"} if encoded else set())
    exchange = Exchange(
        id=f"x{n}",
        matcher=Matcher(method=str(request.get("method") or "GET"), path=path_of(url)),
        request=RecordedRequest(
            url=url,
            headers=_headers(request.get("headers")),
            body_b64=base64.b64encode(str((request.get("postData") or {}).get("text") or "").encode()).decode(),
        ),
        started_ms=_started(entry.get("startedDateTime"), n),
        status=status if status >= 200 else 200,
        reason=str(response.get("statusText") or ""),
        headers=[(k, v) for k, v in headers if k.lower() not in drop],
        ttfb_ms=wait,
        chunks=drip(body, receive, f"{url}#{n}"),
        framing=framing,
        close=any(k.lower() == "connection" and v.lower() == "close" for k, v in headers),
        notes=notes,
    )
    if fault_kind:
        total = _ms(entry.get("time")) or wait
        exchange.fault = FaultEvent(kind=fault_kind)
        if fault_kind is FaultKind.hang_timeout:
            exchange.fault.hang_ms = total or 30_000
        elif status == 0:
            exchange.ttfb_ms = wait or total
        else:
            if fault_kind in (FaultKind.rst_before_headers, FaultKind.close_before_headers):
                # The status line did arrive, so the connection died during the body.
                reset = fault_kind is FaultKind.rst_before_headers
                exchange.fault.kind = FaultKind.rst_mid_body if reset else FaultKind.truncate_body
            exchange.fault.after_bytes = len(body)
            if not encoded and declared is not None and declared > len(body):
                exchange.declared_length = declared
    return exchange


def drip(body: bytes, receive_ms: int, seed: str) -> list[ChunkEvent]:
    """Spread a body over its download time."""
    if not body:
        return []
    if receive_ms < DRIP_FROM_MS or len(body) == 1:
        return [ChunkEvent.of(body, receive_ms)]
    count = min(20, len(body), max(2, math.ceil(receive_ms / 100)))
    rng = random.Random(seed)
    weights = [rng.uniform(0.5, 1.5) for _ in range(count)]
    total, elapsed, sent, acc, chunks = sum(weights), 0, 0, 0.0, []
    for i, weight in enumerate(weights, 1):
        acc += weight
        at = receive_ms if i == count else round(receive_ms * acc / total)
        end = len(body) * i // count
        chunks.append(ChunkEvent.of(body[sent:end], at - elapsed))
        elapsed, sent = at, end
    return chunks


def _ms(value: object) -> int:
    """HAR uses -1 for "does not apply"."""
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0
    return round(number) if math.isfinite(number) and number > 0 else 0


def _headers(items: object) -> list[tuple[str, str]]:
    # HTTP/2 pseudo headers such as :status have no place in an HTTP/1.1 replay.
    out = []
    for item in items if isinstance(items, list) else []:
        key, value = str(item.get("name") or ""), str(item.get("value") or "")
        if key and not key.startswith(":"):
            # Chrome joins repeated headers, such as Set-Cookie, with a line break.
            out += [(key, part) for part in value.split("\n")]
    return out


def _framing(headers: list[tuple[str, str]]) -> tuple[str, int | None]:
    fields = {k.lower(): v for k, v in headers}
    length = fields.get("content-length", "").strip()
    if length.isascii() and length.isdigit():
        return "content-length", int(length)
    return ("chunked" if "chunked" in fields.get("transfer-encoding", "").lower() else "content-length"), None


def _body(content: dict, notes: list[str]) -> bytes:
    text = content.get("text")
    if text is None:
        size = _ms(content.get("size"))
        if size:
            notes.append(f"The HAR does not hold the {size}-byte body, so it is replayed empty.")
        return b""
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(str(text))
        except (binascii.Error, ValueError):
            notes.append("The Base64 body is damaged; its text is replayed as it stands.")
    return str(text).encode("utf-8", "surrogatepass")


def _started(value: object, n: int) -> int:
    try:
        return round(datetime.fromisoformat(str(value)).timestamp() * 1000)
    except (ValueError, OverflowError):
        return n  # keeps the file's order
