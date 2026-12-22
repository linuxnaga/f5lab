"""The intermediate representation every parser produces and the compiler writes to session.json."""

from __future__ import annotations

import base64
import binascii
import re
from collections import defaultdict
from enum import Enum
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_DELAY_MS = 24 * 3600 * 1000
# Query parameters that change on every call and say nothing about which call it is.
VOLATILE_QUERY = {"_", "t", "ts", "cb", "nonce", "rand", "random", "timestamp", "cachebuster"}
TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


class CaptureError(ValueError):
    """The capture cannot be used. The message is written for the person who supplied it."""


class Model(BaseModel):
    model_config = ConfigDict(extra="ignore", validate_assignment=True)


class FaultKind(str, Enum):
    none = "none"
    rst_before_headers = "tcp_rst_before_headers"
    rst_mid_body = "tcp_rst_mid_body"
    truncate_body = "truncate_body"
    hang_timeout = "hang_timeout"
    close_before_headers = "close_before_headers"


class ReplayMode(str, Enum):
    strict_sequence = "strict_sequence"
    per_endpoint = "per_endpoint"


class ChunkEvent(Model):
    """Bytes to send, and how long to wait before sending them."""

    delay_ms: int = Field(0, ge=0, le=MAX_DELAY_MS)
    data_b64: str = ""

    @field_validator("data_b64")
    @classmethod
    def _is_base64(cls, value: str) -> str:
        try:
            base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("chunk data is not valid Base64") from exc
        return value

    @property
    def data(self) -> bytes:
        return base64.b64decode(self.data_b64)

    @classmethod
    def of(cls, data: bytes, delay_ms: float = 0) -> "ChunkEvent":
        return cls(delay_ms=max(0, round(delay_ms)), data_b64=base64.b64encode(data).decode())


class FaultEvent(Model):
    """How the exchange ends when it does not end well."""

    kind: FaultKind = FaultKind.none
    # Body bytes sent before the fault. None means every recorded chunk.
    after_bytes: int | None = Field(None, ge=0)
    # Pause between the last byte and the reset or close.
    delay_ms: int = Field(0, ge=0, le=MAX_DELAY_MS)
    # How long hang_timeout holds the socket open.
    hang_ms: int = Field(30_000, ge=0, le=MAX_DELAY_MS)


class Matcher(Model):
    method: str = "GET"
    # Literal path, or a pattern: {name} and * match within a segment, ** matches anything.
    path: str = "/"
    query: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    # Which call to this endpoint this is, counted from 1.
    sequence: int = Field(1, ge=1)

    @field_validator("method")
    @classmethod
    def _method(cls, value: str) -> str:
        value = value.strip().upper()
        if not TOKEN.match(value):
            raise ValueError("method must be an HTTP token such as GET, or * for any")
        return value

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        value = value.strip().split("?", 1)[0].split("#", 1)[0]
        if re.search(r"[\s\x00-\x1f]", value):
            raise ValueError("path must not contain spaces or control characters")
        return value if value.startswith(("/", "*")) else "/" + value

    def key(self) -> tuple:
        headers = {k.lower(): v for k, v in self.headers.items()}
        return (self.method, self.path, tuple(sorted(self.query.items())), tuple(sorted(headers.items())))


class RecordedRequest(Model):
    """What the client sent. Shown in the Studio; only the URL is exported."""

    url: str = ""
    headers: list[tuple[str, str]] = Field(default_factory=list)
    body_b64: str = ""


class WireStats(Model):
    """What the packets showed. HAR files have none of this."""

    retransmits: int = 0
    out_of_order: int = 0


class Exchange(Model):
    id: str
    matcher: Matcher = Field(default_factory=Matcher)
    request: RecordedRequest = Field(default_factory=RecordedRequest)
    started_ms: int = Field(0, ge=0)
    status: int = Field(200, ge=200, le=999)
    reason: str = ""
    headers: list[tuple[str, str]] = Field(default_factory=list)
    ttfb_ms: int = Field(0, ge=0, le=MAX_DELAY_MS)
    chunks: list[ChunkEvent] = Field(default_factory=list)
    framing: Literal["content-length", "chunked", "close"] = "content-length"
    # The Content-Length the original server promised, when it did not deliver it.
    declared_length: int | None = Field(None, ge=0)
    close: bool = False
    fault: FaultEvent = Field(default_factory=FaultEvent)
    wire: WireStats = Field(default_factory=WireStats)
    notes: list[str] = Field(default_factory=list)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        return re.sub(r"[\x00-\x1f\x7f]+", " ", value).strip()

    @field_validator("headers")
    @classmethod
    def _headers(cls, value: list[tuple[str, str]]) -> list[tuple[str, str]]:
        # A line break in a value would let one header become two.
        return [(k, re.sub(r"[\r\n\x00]+", " ", v).strip()) for k, v in value if TOKEN.match(k)]

    @property
    def body(self) -> bytes:
        return b"".join(c.data for c in self.chunks)

    @property
    def receive_ms(self) -> int:
        return sum(c.delay_ms for c in self.chunks)


class ReplaySession(Model):
    format: Literal["realityreplay/1"] = "realityreplay/1"
    name: str = "capture"
    source: str = ""
    mode: ReplayMode = ReplayMode.per_endpoint
    exchanges: list[Exchange] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def renumber(self) -> "ReplaySession":
        """Number the calls to each endpoint in list order. Run after any edit."""
        seen: dict[tuple, int] = defaultdict(int)
        for exchange in self.exchanges:
            key = exchange.matcher.key()
            seen[key] += 1
            exchange.matcher.sequence = seen[key]
        return self


def path_of(url: str) -> str:
    return urlsplit(url).path or "/"


def finish(session: ReplaySession) -> ReplaySession:
    """Order the exchanges, add query rules where they tell calls apart, and number the retries."""
    session.exchanges.sort(key=lambda e: e.started_ms)
    start = session.exchanges[0].started_ms if session.exchanges else 0
    groups: dict[tuple, list[tuple[Exchange, dict[str, str]]]] = defaultdict(list)
    hosts: dict[tuple, set[str]] = defaultdict(set)
    for n, exchange in enumerate(session.exchanges, 1):
        exchange.id = f"x{n}"
        exchange.started_ms -= start
        query = dict(parse_qsl(urlsplit(exchange.request.url).query, keep_blank_values=True))
        key = (exchange.matcher.method, exchange.matcher.path)
        groups[key].append((exchange, {k: v for k, v in query.items() if k.lower() not in VOLATILE_QUERY}))
        hosts[key].add(urlsplit(exchange.request.url).netloc)
    for members in groups.values():
        first = members[0][1]
        if any(query != first for _, query in members):
            varying = {k for _, q in members for k in q if any(o.get(k) != q[k] for _, o in members)}
            for exchange, query in members:
                exchange.matcher.query = {k: v for k, v in query.items() if k in varying}
    shared = sorted(f"{m} {p}" for (m, p), names in hosts.items() if len(names) > 1)
    if shared:
        session.warnings.append(
            f"{len(shared)} endpoint(s) were called on more than one host, for example {shared[0]}. The replay "
            "cannot tell hosts apart, so those calls count as one sequence. Keep one host to avoid this."
        )
    return session.renumber()
