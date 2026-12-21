"""Data shapes shared by the corpus, the prober, the differ and the reporter."""

from __future__ import annotations

import re
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Category = Literal["http_framing", "routing", "methods", "tls"]
CATEGORY_LABELS: dict[str, str] = {"http_framing": "HTTP Framing", "routing": "Routing", "methods": "Methods", "tls": "TLS"}
RiskWeight = Literal["low", "medium", "high"]
WEIGHT: dict[str, int] = {"low": 1, "medium": 2, "high": 3}
CompareField = Literal["status_code", "reason_phrase", "http_version", "headers", "body_hash", "tls_version", "cipher", "alpn", "connection_action", "tls_alert", "certificate"]
ALL_FIELDS: tuple[str, ...] = ("status_code", "reason_phrase", "http_version", "headers", "body_hash", "tls_version", "cipher", "alpn", "connection_action", "tls_alert", "certificate")


class Severity(str, Enum):
    MATCH = "MATCH"
    INFO = "INFO"
    WARN = "WARN"
    BREAKING = "BREAKING"
    SKIP = "SKIP"  # the probe could not run (this machine's TLS library refuses the settings, or no TLS target)

    @property
    def rank(self) -> int:
        return {"SKIP": -1, "MATCH": 0, "INFO": 1, "WARN": 2, "BREAKING": 3}[self.value]


class TlsSpec(BaseModel):
    """How the TLS client is set up for a probe. Everything is optional: the defaults are a modern client."""

    model_config = ConfigDict(extra="forbid")
    min_version: Literal["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"] | None = None
    max_version: Literal["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"] | None = None
    ciphers: str | None = Field(None, description="OpenSSL cipher string for TLS 1.2 and lower, in the order offered")
    alpn: list[str] | None = None
    sni: str = Field("default", description="default (the target host), none, mismatch, or a literal server name")


class Probe(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{1,79}$")
    category: Category
    title: str
    rfc_ref: str
    risk_weight: RiskWeight = "medium"
    transport: Literal["raw_http", "tls"] = "raw_http"
    payload: str | None = Field(None, description="Raw request template; see corpus/README in the main README for tokens")
    line_endings: Literal["crlf", "raw"] = "crlf"
    send_after_ms: int = Field(0, ge=0, le=5000, description="Wait this long between the head and the second part of the payload")
    payload_second: str | None = Field(None, description="Sent after send_after_ms, for 100-continue and slow-body probes")
    timeout: float | None = Field(None, gt=0, le=30)
    tls: TlsSpec | None = None
    compare_fields: list[CompareField] = Field(default_factory=lambda: ["status_code", "reason_phrase", "headers", "body_hash", "connection_action"])
    notes: str | None = None

    @field_validator("id")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()

    @model_validator(mode="after")
    def _check(self) -> "Probe":
        if self.transport == "raw_http" and not self.payload:
            raise ValueError("a raw_http probe needs a payload")
        if self.payload_second is not None and not self.payload:
            raise ValueError("payload_second needs a payload")
        return self


class Target(BaseModel):
    """Where one side of the comparison lives."""

    label: str
    host: str
    port: int
    tls: bool = False  # raw HTTP probes go over TLS too (an https:// target)
    tls_host: str | None = None  # where TLS probes go; None means no TLS probes for this side
    tls_port: int | None = None
    host_header: str | None = None
    sni: str | None = None

    @property
    def authority(self) -> str:
        return self.host_header or (self.host if self.port in (80, 443) else f"{self.host}:{self.port}")

    @property
    def server_name(self) -> str:
        return self.sni or (self.host_header.split(":")[0] if self.host_header else self.tls_host or self.host)


class Message(BaseModel):
    """One HTTP response read off the wire."""

    http_version: str
    status_code: int
    reason_phrase: str
    headers: list[tuple[str, str]]
    body_len: int = 0
    body_sha256: str = ""
    body_preview: str = ""
    raw_head: str = ""
    body_text: str = Field("", exclude=True)  # up to 64 KB, for masking dynamic parts before comparing


class Snapshot(BaseModel):
    """Everything one target did with one probe."""

    target: str
    outcome: Literal["response", "timeout", "reset", "refused", "closed", "tls_error", "error", "skipped"]
    error: str | None = None
    responses: list[Message] = Field(default_factory=list)  # interim 1xx first, then the final one(s)
    connection_action: Literal["keep-alive", "close", "reset", "timeout", "none"] = "none"
    tls_version: str | None = None
    cipher: str | None = None
    alpn: str | None = None
    tls_alert: str | None = None
    certificate: str | None = None
    latency_ms: float = 0.0
    bytes_received: int = 0
    raw_response: str = ""

    @property
    def final(self) -> Message | None:
        finals = [m for m in self.responses if m.status_code >= 200]
        return finals[0] if finals else (self.responses[-1] if self.responses else None)

    def summary(self) -> str:
        if self.outcome == "skipped":
            return f"skipped: {self.error}"
        parts: list[str] = []
        if self.tls_version or self.tls_alert:
            parts.append(self.tls_version or f"alert {self.tls_alert}")
            if self.alpn:
                parts.append(self.alpn)
        m = self.final
        if m:
            parts.append(f"{m.status_code} {m.reason_phrase}".strip())
        elif self.outcome != "response" and not self.tls_alert:
            parts.append(self.outcome)
        if self.outcome == "tls_error" and self.tls_alert:
            pass
        parts.append(f"{self.latency_ms:.0f} ms")
        return " · ".join(parts)


class FieldDiff(BaseModel):
    field: str
    a: str
    b: str
    severity: Severity
    note: str


class ProbeResult(BaseModel):
    probe: Probe
    sent: str
    a: Snapshot
    b: Snapshot
    severity: Severity
    diffs: list[FieldDiff]
    summary: str
    lines_a: list[tuple[str, bool]] = Field(default_factory=list)  # (line, differs from the other side)
    lines_b: list[tuple[str, bool]] = Field(default_factory=list)


class RunReport(BaseModel):
    tool_version: str
    started_at: str
    finished_at: str
    target_a: Target
    target_b: Target
    settings: dict[str, object]
    results: list[ProbeResult]
    counts: dict[str, int]
    risk_score: int
    risk_label: str


class AddressError(ValueError):
    pass


def parse_addr(text: str, default_port: int) -> tuple[str, int, bool]:
    """host:port, [v6]:port, http://host[:port] or https://host[:port] -> (host, port, tls)."""
    m = re.fullmatch(r"(?:(https?)://)?(\[[0-9A-Fa-f:.]+\]|[^\s:/\[\]]+)(?::(\d{1,5}))?/?", text.strip())
    if not m:
        raise AddressError(f"not an address: {text!r} (use host:port or http(s)://host:port)")
    scheme, host, port = m.groups()
    tls = scheme == "https"
    p = int(port) if port else (443 if tls else 80 if scheme == "http" else default_port)
    if not 0 < p < 65536:
        raise AddressError(f"bad port in {text!r}")
    return host.strip("[]"), p, tls
