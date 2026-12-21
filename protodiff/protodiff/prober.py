"""Sending probes over raw asyncio sockets and reading exactly what comes back.

No HTTP client library sits in between, so duplicate headers, odd casing, bare LFs and dot-segments go
out as written. Responses are parsed here, leniently, so that a strange answer is recorded, not lost.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import ssl
import time
import warnings

from .corpus import printable, render
from .models import Message, Probe, Snapshot, Target

MAX_BYTES = 2 * 1024 * 1024  # stop reading a response after this much
LINGER = 0.35  # after a complete answer, how long to watch for more data or the close
STATUS = re.compile(rb"^(HTTP/\d(?:\.\d)?)[ \t]+(\d{3})(?:[ \t]+([^\r\n]*))?$", re.I)
NO_BODY_STATUS = {204, 304}
MISMATCH_SNI = "protodiff-mismatch.invalid"
TLS_VERSIONS = {"TLSv1": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1, "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}
LOCAL_TLS_ERRORS = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE", "NO_CIPHER_MATCH", "UNSUPPORTED_PROTOCOL_LOCAL")


class Incomplete(Exception):
    """More bytes are needed to finish the message."""


def _methods(payload: bytes) -> list[str]:
    """The method of each request in the payload, in order, to know which answers have no body (HEAD)."""
    return [m.group(1).decode("latin-1").upper() for m in re.finditer(rb"(?:^|\n)([A-Za-z]+) [^\r\n]* HTTP/\d", payload)] or ["GET"]


def _headers(block: bytes) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in re.split(rb"\r?\n", block):
        if not line:
            continue
        if line[:1] in (b" ", b"\t") and out:  # obs-fold in a response: keep it visible on the previous header
            out[-1] = (out[-1][0], out[-1][1] + " " + line.strip().decode("latin-1"))
            continue
        name, sep, value = line.partition(b":")
        out.append((name.decode("latin-1"), value.strip().decode("latin-1")) if sep else (line.decode("latin-1"), ""))
    return out


def _dechunk(data: bytes, start: int) -> tuple[bytes, int]:
    body = bytearray()
    pos = start
    while True:
        eol = data.find(b"\n", pos)
        if eol < 0:
            raise Incomplete
        size_txt = data[pos:eol].split(b";")[0].strip()
        try:
            size = int(size_txt, 16)
        except ValueError:
            raise ValueError(f"bad chunk size {size_txt[:20]!r}") from None
        pos = eol + 1
        if size == 0:
            while True:  # trailer section up to the empty line
                eol = data.find(b"\n", pos)
                if eol < 0:
                    raise Incomplete
                line, pos = data[pos:eol].strip(), eol + 1
                if not line:
                    return bytes(body), pos
        if len(data) < pos + size + 1:
            raise Incomplete
        body += data[pos:pos + size]
        pos += size
        pos = data.find(b"\n", pos) + 1 if data.find(b"\n", pos) >= 0 else len(data) + 1
        if pos > len(data):
            raise Incomplete


def parse_response(data: bytes, method: str, eof: bool) -> tuple[Message, int]:
    """One response from the start of data. Raises Incomplete when more bytes are needed."""
    end = data.find(b"\r\n\r\n")
    sep = 4
    lf = data.find(b"\n\n")
    if end < 0 or 0 <= lf < end:
        end, sep = lf, 2
    if end < 0:
        if eof and data.strip():
            end, sep = len(data), 0
        else:
            raise Incomplete
    head = data[:end]
    first, _, rest = head.partition(b"\n")
    m = STATUS.match(first.rstrip(b"\r"))
    if not m:
        raise ValueError(f"not an HTTP response: {printable(first[:60])}")
    version, code, reason = m.group(1).decode().upper(), int(m.group(2)), (m.group(3) or b"").decode("latin-1").strip()
    headers = _headers(rest)
    pos = end + sep
    lower = [(k.strip().lower(), v) for k, v in headers]
    te = ",".join(v for k, v in lower if k == "transfer-encoding").lower()
    cls = [v for k, v in lower if k == "content-length"]
    if method == "HEAD" or code < 200 or code in NO_BODY_STATUS:
        body = b""
    elif "chunked" in te:
        body, pos = _dechunk(data, pos)
    elif cls:
        try:
            n = int(cls[0].split(",")[0].strip())
        except ValueError:
            n = 0
        if len(data) < pos + n:
            if eof:
                body, pos = data[pos:], len(data)
            else:
                raise Incomplete
        else:
            body, pos = data[pos:pos + n], pos + n
    elif eof:
        body, pos = data[pos:], len(data)
    else:
        raise Incomplete  # the body ends when the connection does
    msg = Message(http_version=version, status_code=code, reason_phrase=reason, headers=headers, body_len=len(body), body_sha256=hashlib.sha256(body).hexdigest() if body else "", body_preview=body[:1500].decode("utf-8", "replace"), body_text=body[:65536].decode("latin-1") if len(body) <= 65536 else "", raw_head=printable(head[:6000]))
    return msg, pos


def tls_context(probe: Probe) -> ssl.SSLContext:
    """A client context set up as the probe asks. Certificates are not checked: behaviour is compared, not trust."""
    spec = probe.tls
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if spec:
        if spec.max_version and TLS_VERSIONS[spec.max_version] <= ssl.TLSVersion.TLSv1_1:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # let this machine offer old versions at all
        with warnings.catch_warnings():  # old versions are asked for on purpose, to see that they are refused
            warnings.simplefilter("ignore", DeprecationWarning)
            if spec.min_version:
                ctx.minimum_version = TLS_VERSIONS[spec.min_version]
            if spec.max_version:
                ctx.maximum_version = TLS_VERSIONS[spec.max_version]
        if spec.ciphers:
            ctx.set_ciphers(spec.ciphers)
        if spec.alpn:
            ctx.set_alpn_protocols(spec.alpn)
    return ctx


def _sni(probe: Probe, target: Target) -> str:
    mode = probe.tls.sni if probe.tls else "default"
    return {"default": target.server_name, "none": "", "mismatch": MISMATCH_SNI}.get(mode, mode)


def _alert(e: ssl.SSLError) -> str:
    reason = (getattr(e, "reason", None) or str(e)).upper()
    for prefix in ("TLSV13_ALERT_", "TLSV1_ALERT_", "SSLV3_ALERT_", "TLSV1_"):
        if reason.startswith(prefix):
            return reason[len(prefix):].lower()
    return reason.lower()


class RateLimiter:
    """At most rps connections a second, shared by every task."""

    def __init__(self, rps: float) -> None:
        self.gap = 1.0 / rps if rps > 0 else 0.0
        self.next = 0.0
        self.lock = asyncio.Lock()

    async def wait(self) -> None:
        if not self.gap:
            return
        async with self.lock:
            now = time.monotonic()
            delay = self.next - now
            self.next = max(now, self.next) + self.gap
        if delay > 0:
            await asyncio.sleep(delay)


async def probe_target(probe: Probe, target: Target, timeout: float, limiter: RateLimiter | None = None) -> Snapshot:
    """Run one probe against one target. Never raises: every failure becomes part of the snapshot."""
    t = probe.timeout or timeout
    is_tls = probe.transport == "tls"
    if is_tls and not target.tls_host and not target.tls:
        return Snapshot(target=target.label, outcome="skipped", error="no TLS address for this target")
    try:
        ctx = tls_context(probe) if is_tls else None
    except (ssl.SSLError, ValueError) as e:
        return Snapshot(target=target.label, outcome="skipped", error=f"this machine's TLS library cannot do it: {e}")
    if not is_tls and target.tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
    host, port = (target.tls_host or target.host, target.tls_port or target.port) if is_tls else (target.host, target.port)
    first, second = render(probe, target)
    if limiter:
        await limiter.wait()
    snap = Snapshot(target=target.label, outcome="response")
    t0 = time.monotonic()
    writer: asyncio.StreamWriter | None = None
    buf = bytearray()
    try:
        try:
            kw: dict[str, object] = {}
            if ctx is not None:
                kw = {"ssl": ctx, "server_hostname": _sni(probe, target) if is_tls else (target.server_name or None), "ssl_handshake_timeout": t}
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, **kw), t)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as e:
            if not is_tls:
                raise
            snap.outcome, snap.tls_alert, snap.error = "tls_error", "closed_without_alert", str(e) or "the server closed the connection during the handshake"
            snap.latency_ms = (time.monotonic() - t0) * 1000
            return snap
        except ssl.SSLError as e:
            alert = _alert(e)
            if any(x.lower() in alert for x in LOCAL_TLS_ERRORS):
                return Snapshot(target=target.label, outcome="skipped", error=f"this machine's TLS library refused: {alert}")
            snap.outcome, snap.tls_alert, snap.error = "tls_error", alert, str(e)
            snap.latency_ms = (time.monotonic() - t0) * 1000
            return snap
        sslobj = writer.get_extra_info("ssl_object")
        if sslobj is not None:
            snap.tls_version, snap.alpn = sslobj.version(), sslobj.selected_alpn_protocol()
            c = sslobj.cipher()
            snap.cipher = c[0] if c else None
            der = sslobj.getpeercert(binary_form=True)
            snap.certificate = hashlib.sha256(der).hexdigest()[:32] if der else None
        if is_tls and not first:
            snap.latency_ms = (time.monotonic() - t0) * 1000
            snap.connection_action = "none"
            return snap
        writer.write(first)
        await writer.drain()
        if second:
            await asyncio.sleep(probe.send_after_ms / 1000)
            writer.write(second)
            await writer.drain()
        await _read(reader, buf, snap, _methods(first + second), t0, t)
    except (ConnectionResetError, BrokenPipeError) as e:
        _settle(snap, buf, "reset", str(e) or "connection reset")
    except ConnectionRefusedError as e:
        snap.outcome, snap.error, snap.connection_action = "refused", str(e) or "connection refused", "none"
    except (TimeoutError, asyncio.TimeoutError):
        _settle(snap, buf, "timeout", f"no complete answer within {t:g} s")
    except ssl.SSLError as e:
        snap.tls_alert = snap.tls_alert or _alert(e)
        _settle(snap, buf, "reset", str(e))
    except OSError as e:
        snap.outcome, snap.error = "error", f"{type(e).__name__}: {e}"
    except Exception as e:  # noqa: BLE001 - one odd answer must never stop the scan
        snap.outcome, snap.error = "error", f"{type(e).__name__}: {e}"
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except Exception:  # noqa: BLE001
                pass
    if not snap.latency_ms:
        snap.latency_ms = (time.monotonic() - t0) * 1000
    snap.bytes_received = len(buf)
    snap.raw_response = printable(bytes(buf), 16000)
    return snap


def _settle(snap: Snapshot, buf: bytearray, how: str, why: str) -> None:
    """The connection ended early (reset or timeout): keep whatever full answers came before."""
    if any(m.status_code >= 200 for m in snap.responses):
        snap.connection_action = "reset" if how == "reset" else "keep-alive"
        return
    if buf and not snap.responses:
        try:
            msg, _ = parse_response(bytes(buf), "GET", True)
            snap.responses.append(msg)
            snap.connection_action = how
            return
        except Exception:  # noqa: BLE001 - not an answer: record the failure below
            pass
    snap.outcome, snap.error, snap.connection_action = how, why, how


async def _read(reader: asyncio.StreamReader, buf: bytearray, snap: Snapshot, methods: list[str], t0: float, timeout: float) -> None:
    deadline = t0 + timeout
    pos = 0
    final_seen = 0
    eof = False
    first_byte = 0.0
    while True:
        # Take every complete answer out of the buffer.
        while pos < len(buf):
            try:
                method = methods[min(final_seen, len(methods) - 1)]
                msg, used = parse_response(bytes(buf[pos:]), method, eof)
            except Incomplete:
                break
            except ValueError as e:
                if not snap.responses:
                    snap.outcome, snap.error = "error", str(e)
                pos = len(buf)
                break
            snap.responses.append(msg)
            pos += used
            if msg.status_code >= 200:
                final_seen += 1
            while pos < len(buf) and buf[pos:pos + 1] in (b"\r", b"\n"):
                pos += 1
        if eof:
            snap.connection_action = "close"
            if not snap.responses and snap.outcome == "response":
                snap.outcome, snap.error = "closed", "the server closed the connection without an answer"
            break
        now = time.monotonic()
        if now >= deadline:
            raise TimeoutError
        wait = deadline - now
        if final_seen >= len(methods) or (final_seen and pos >= len(buf)):
            wait = min(wait, LINGER)  # done: is the connection kept, closed, or is more coming?
        try:
            chunk = await asyncio.wait_for(reader.read(65536), wait)
        except (TimeoutError, asyncio.TimeoutError):
            if final_seen:
                snap.connection_action = "keep-alive"
                break
            raise
        if not first_byte and chunk:
            first_byte = time.monotonic()
            snap.latency_ms = (first_byte - t0) * 1000
        if not chunk:
            eof = True
            continue
        buf += chunk
        if len(buf) > MAX_BYTES:
            snap.error = f"answer cut at {MAX_BYTES // 1024} KB"
            snap.connection_action = "keep-alive"
            break

