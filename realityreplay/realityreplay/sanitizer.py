"""Take secrets and internal names out of a session before it is shared.

Placeholders are consistent: the same secret gets the same placeholder everywhere, and keeps its shape, so
that a cookie is still a cookie and a JWT still has three parts. Where a matcher held a redacted value it
becomes a wildcard, because the real client will still send the original.
"""

from __future__ import annotations

import base64
import gzip
import re
import zlib
from collections import Counter

from pydantic import BaseModel, Field, field_validator

from .models import ChunkEvent, Exchange, ReplaySession

RULES = {
    "authorization": "Authorization and Proxy-Authorization headers",
    "cookies": "Cookie and Set-Cookie values",
    "api_keys": "X-Api-Key and similar headers",
    "tokens": "Bearer tokens, JWTs and secret fields in URLs and bodies",
    "private_ips": "Internal IP addresses (RFC 1918 and fc00::/7)",
    "emails": "Email addresses",
}
AUTH = {"authorization", "proxy-authorization"}
COOKIES = {"cookie", "set-cookie"}
KEY_HEADER = re.compile(r"api[-_]?key|(auth|access|session|security|csrf|xsrf)[-_]?token|secret|^x-auth", re.I)

_SECRET = (r"(?:[\w-]{0,40}(?:password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|credential)[\w-]{0,40}"
           r"|(?:[\w-]{0,40}(?:access|refresh|id|auth|session|csrf|xsrf|bearer)[_-]?)?token)")
JSON_SECRET = re.compile(rf'("{_SECRET}"\s*:\s*")((?:[^"\\]|\\.)+)(")', re.I)
QUERY_SECRET = re.compile(rf"((?:^|[?&]){_SECRET}=)([^&#\s\"'<>]+)()", re.I)
JWT = re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*")
BEARER = re.compile(r"\b(Bearer\s+)((?=[^\s\d]{0,200}\d)[\w.~+/=-]{8,})", re.I)
EMAIL = re.compile(r"\b[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,8}(?!(?:png|jpe?g|gif|svg|webp|css|js)\b)[A-Za-z]{2,24}\b")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
IPV4 = re.compile(rf"(?<![\d.])(?:10\.{_OCTET}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.{_OCTET}\.{_OCTET}(?!\d|\.\d)")
IPV6 = re.compile(r"(?<![\w:])f[cd][0-9a-f]{2}:[0-9a-f:]{2,34}(?![\w:])", re.I)


class SanitizeOptions(BaseModel):
    rules: list[str] = Field(default_factory=lambda: list(RULES))
    hostnames: list[str] = Field(default_factory=list, max_length=200)
    patterns: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("rules")
    @classmethod
    def _known(cls, value: list[str]) -> list[str]:
        unknown = [rule for rule in value if rule not in RULES]
        if unknown:
            raise ValueError(f"unknown rule {unknown[0]!r}; the rules are {', '.join(RULES)}")
        return value

    @field_validator("hostnames")
    @classmethod
    def _trim(cls, value: list[str]) -> list[str]:
        return [host.strip().strip(".") for host in value if host.strip().strip(".")]

    @field_validator("patterns")
    @classmethod
    def _compiles(cls, value: list[str]) -> list[str]:
        value = [pattern for pattern in value if pattern.strip()]
        for pattern in value:
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"the pattern {pattern!r} is not a valid regular expression: {exc}") from exc
            if compiled.match(""):
                raise ValueError(f"the pattern {pattern!r} also matches nothing at all, so it would match everywhere")
        return value

    @classmethod
    def off(cls) -> "SanitizeOptions":
        return cls(rules=[])


class Sanitizer:
    def __init__(self, options: SanitizeOptions):
        self.on = set(options.rules)
        self.hosts = [re.compile(rf"(?<![\w.-])(?:[\w-]{{1,63}}\.){{0,8}}{re.escape(h)}(?![\w-])", re.I)
                      for h in sorted(options.hostnames, key=len, reverse=True)]
        self.custom = [re.compile(p) for p in options.patterns]
        self.seen: dict[str, dict[str, str]] = {}
        self.counts: Counter[str] = Counter()
        self.examples: dict[str, list[str]] = {}

    # ---- placeholders

    def _swap(self, rule: str, kind: str, value: str, make) -> str:
        known = self.seen.setdefault(kind, {})
        if value not in known:
            known[value] = make(len(known) + 1)
            examples = self.examples.setdefault(rule, [])
            if len(examples) < 3:
                examples.append(value[:4] + "…" if len(value) > 6 else "…")
        self.counts[rule] += 1
        return known[value]

    def _secret(self, rule: str, value: str) -> str:
        if value.startswith("eyJ") and JWT.fullmatch(value):
            return self._swap(rule, "jwt", value, _jwt)
        return self._swap(rule, "secret", value, lambda n: f"redacted-{n}")

    # ---- text

    def text(self, value: str) -> str:
        if "tokens" in self.on:
            pair = lambda m: m[1] + self._secret("tokens", m[2]) + (m[3] if m.re.groups > 2 else "")  # noqa: E731
            value = JSON_SECRET.sub(pair, value)
            value = QUERY_SECRET.sub(pair, value)
            value = BEARER.sub(pair, value)
            value = JWT.sub(lambda m: m[0] if m[0].endswith(".redacted") else self._secret("tokens", m[0]), value)
        if "emails" in self.on:
            value = EMAIL.sub(lambda m: self._swap("emails", "email", m[0].lower(), lambda n: f"user-{n}@example.com"), value)
        if "private_ips" in self.on:
            value = IPV4.sub(lambda m: self._swap("private_ips", "ip", m[0], _test_net), value)
            value = IPV6.sub(lambda m: self._swap("private_ips", "ip6", m[0].lower(), lambda n: f"2001:db8::{n:x}"), value)
        for host in self.hosts:
            value = host.sub(lambda m: self._swap("hostnames", "host", m[0].lower(), lambda n: f"host-{n}.example.test"), value)
        for pattern in self.custom:
            value = pattern.sub(lambda m: self._swap("patterns", "custom", m[0], lambda n: f"scrubbed-{n}") if m[0] else "", value)
        return value

    def header(self, name: str, value: str) -> str:
        lower = name.lower()
        if lower in AUTH:
            return self._authorization(value) if "authorization" in self.on else value
        if lower in COOKIES:
            return self._cookie(value, lower == "set-cookie") if "cookies" in self.on else value
        if KEY_HEADER.search(name) and "allow" not in lower:
            return self._secret("api_keys", value) if "api_keys" in self.on and value else value
        return self.text(value)

    def _authorization(self, value: str) -> str:
        scheme, _, secret = value.partition(" ")
        if not secret:
            return self._secret("authorization", value) if value else value
        if scheme.lower() == "basic":
            make = lambda n: base64.b64encode(f"user:redacted-{n}".encode()).decode()  # noqa: E731
            return f"{scheme} {self._swap('authorization', 'basic', secret, make)}"
        return f"{scheme} {self._secret('authorization', secret)}"

    def _cookie(self, value: str, response: bool) -> str:
        out = []
        for n, part in enumerate(value.split(";")):
            name, eq, content = part.partition("=")
            if response and n:
                out.append(self.text(part))  # Path, Domain, Expires and the like
            else:
                out.append(name + eq + (self._secret("cookies", content) if content else ""))
        return ";".join(out)

    # ---- exchanges

    def exchange(self, item: Exchange) -> None:
        item.request.url = self.text(item.request.url)
        item.request.headers = [(k, self.header(k, v)) for k, v in item.request.headers]
        item.request.body_b64 = _b64(self.text(_text(base64.b64decode(item.request.body_b64))))
        rule = item.matcher
        # {name} is already a wildcard, and stays one.
        rule.path = "/".join("{redacted}" if self.text(part) != part else part for part in rule.path.split("/"))
        rule.query = {k: "*" if self.text(f"?{k}={v}") != f"?{k}={v}" else v for k, v in rule.query.items()}
        rule.headers = {k: "*" if v != "*" and self.header(k, v) != v else v for k, v in rule.headers.items()}
        item.reason = self.text(item.reason)
        item.notes = [self.text(note) for note in item.notes]
        self._body(item)
        item.headers = [(k, self.header(k, v)) for k, v in item.headers]

    def _body(self, item: Exchange) -> None:
        body = item.body
        if not body:
            return
        coding = next((v.strip().lower() for k, v in item.headers if k.lower() == "content-encoding"), "")
        plain = _decode(body, coding)
        if plain is None:
            if self.on or self.hosts or self.custom:
                item.notes.append(f"This body is compressed with {coding} and could not be searched for secrets.")
            return
        text = _text(plain)
        clean = self.text(text)
        if clean == text:
            return
        new = clean.encode("utf-8", "surrogateescape")
        if coding in ("gzip", "x-gzip"):
            new = gzip.compress(new, mtime=0)
        elif coding == "deflate":
            new = zlib.compress(new)
        old_size, sizes = len(body), [len(c.data) for c in item.chunks]
        chunks, sent, start = [], 0, 0
        for chunk, size in zip(item.chunks, sizes):
            sent += size
            end = len(new) * sent // old_size
            chunks.append(ChunkEvent.of(new[start:end], chunk.delay_ms))
            start = end
        item.chunks = chunks
        if item.fault.after_bytes is not None:
            item.fault.after_bytes = len(new) * min(item.fault.after_bytes, old_size) // old_size
        if item.declared_length is not None:
            item.declared_length = max(0, item.declared_length + len(new) - old_size)


def sanitize(session: ReplaySession, options: SanitizeOptions) -> tuple[ReplaySession, dict[str, dict]]:
    """A cleaned copy, and what was found: {rule: {"count": n, "examples": [...]}}."""
    copy = session.model_copy(deep=True)
    worker = Sanitizer(options)
    copy.name, copy.source = worker.text(copy.name), worker.text(copy.source)
    copy.warnings = [worker.text(w) for w in copy.warnings]
    for item in copy.exchanges:
        worker.exchange(item)
    found = {rule: {"count": n, "examples": worker.examples.get(rule, [])} for rule, n in worker.counts.items()}
    return copy.renumber(), found


def _jwt(n: int) -> str:
    parts = ('{"alg":"none","typ":"JWT"}', f'{{"sub":"redacted-{n}"}}')
    return ".".join(base64.urlsafe_b64encode(p.encode()).rstrip(b"=").decode() for p in parts) + ".redacted"


def _test_net(n: int) -> str:
    """Addresses reserved for documentation (RFC 5737)."""
    nets = ("192.0.2", "198.51.100", "203.0.113")
    return f"{nets[(n - 1) // 254 % 3]}.{(n - 1) % 254 + 1}"


def _text(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")  # loses nothing, whatever the bytes are


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8", "surrogateescape")).decode()


def _decode(body: bytes, coding: str) -> bytes | None:
    if coding in ("", "identity"):
        return body
    if coding not in ("gzip", "x-gzip", "deflate"):
        return None
    for wbits in (47, -15):  # gzip or zlib by its header, then raw deflate
        try:
            return zlib.decompressobj(wbits).decompress(body, 512 * 1024 * 1024)  # a cut-off body still gives its start
        except zlib.error:
            continue
    return None
