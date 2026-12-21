"""Taking out what changes on every request, so that only real behaviour is compared.

Dropped by default: Date, Age, Last-Modified, ETag, Expires, Server-Timing, X-Request-Id and other trace
ids, CF-Ray, and the value of each Set-Cookie (the cookie name and attributes stay). Server, Via and
X-Powered-By are kept but a change in them is only informational.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from .models import Message

DEFAULT_IGNORED = (
    "date", "age", "last-modified", "etag", "expires", "server-timing", "x-request-id", "x-correlation-id",
    "x-amzn-trace-id", "x-amzn-requestid", "x-b3-traceid", "x-b3-spanid", "traceparent", "tracestate", "x-trace-id",
    "cf-ray", "x-runtime", "x-response-time", "x-served-by", "x-cache-hits", "x-timer", "request-id",
)
INFORMATIONAL = ("server", "via", "x-powered-by", "x-aspnet-version", "x-version", "x-cache")
COOKIE_VALUE = re.compile(r"^(\s*[^=;\s]+\s*=)[^;]*")
COOKIE_EXPIRES = re.compile(r";\s*expires=[^;]*", re.I)


@dataclass
class Normalizer:
    ignore_headers: Iterable[str] = ()
    ignore_regex: Iterable[str] = ()  # matched against header names, case-insensitive
    body_masks: Iterable[str] = ()  # regexes whose matches in a body are replaced before hashing
    header_case: str = "insensitive"  # or "strict": a change in header name casing is reported
    use_defaults: bool = True
    _ignored: set[str] = field(default_factory=set, init=False)
    _rx: list[re.Pattern[str]] = field(default_factory=list, init=False)
    _masks: list[re.Pattern[str]] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        self._ignored = {h.strip().lower() for h in self.ignore_headers if h.strip()} | (set(DEFAULT_IGNORED) if self.use_defaults else set())
        self._rx = [re.compile(r, re.I) for r in self.ignore_regex]
        self._masks = [re.compile(r) for r in self.body_masks]

    @property
    def strict(self) -> bool:
        return self.header_case == "strict"

    def ignored(self, name: str) -> bool:
        low = name.strip().lower()
        return low in self._ignored or any(r.fullmatch(low) or r.fullmatch(name.strip()) for r in self._rx)

    def value(self, name: str, value: str) -> str:
        low = name.strip().lower()
        if low == "set-cookie" and self.use_defaults:
            v = COOKIE_VALUE.sub(r"\1<dynamic>", value)
            return COOKIE_EXPIRES.sub("; Expires=<dynamic>", v)
        return value.strip()

    def key(self, name: str) -> str:
        return name.strip() if self.strict else name.strip().lower()

    def headers(self, msg: Message) -> list[tuple[str, str, str]]:
        """(comparison key, name as sent, normalized value) for every header that is compared."""
        return [(self.key(n), n.strip(), self.value(n, v)) for n, v in msg.headers if not self.ignored(n)]

    def body_hash(self, msg: Message) -> str:
        if not msg.body_len:
            return ""
        if not self._masks or not msg.body_text:
            return msg.body_sha256
        text = msg.body_text
        for m in self._masks:
            text = m.sub("<masked>", text)
        return hashlib.sha256(text.encode("latin-1", "replace")).hexdigest()

    def describe(self) -> dict[str, object]:
        return {"ignored_headers": sorted(self._ignored), "ignore_regex": [r.pattern for r in self._rx], "body_masks": [r.pattern for r in self._masks], "header_case": self.header_case}
