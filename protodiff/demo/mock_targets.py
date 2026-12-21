"""Two small HTTP servers that stand in for a proxy before and after an upgrade.

  127.0.0.1:9001  baseline  "v1.0"   (TLS on 9443)
  127.0.0.1:9002  upgraded  "v2.0"   (TLS on 9444)

v2.0 has the kind of quiet changes upgrades bring. It refuses duplicate query parameters, no longer
merges // in paths or decodes %2f, refuses encoded dot-segments, path parameters, fragments,
whitespace before a colon and folded headers, limits header lines to 8 KB, drops the
X-Upstream-Pool header, closes the connection after a POST, skips 100 Continue, makes redirects
absolute, answers a stalled request with 408, prefers ChaCha20, drops CBC ciphers and h2, and
insists on the right SNI.

    python demo/mock_targets.py                  # serve until Ctrl+C
    python demo/mock_targets.py --report out.html  # serve, run ProtoDiff against both, write the report, stop

TLS needs the openssl command to make a throwaway certificate in a temporary folder; without it the
TLS ports are not opened and the TLS probes are skipped.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from email.utils import formatdate
from pathlib import Path
from urllib.parse import unquote

SNI_NAME = "app.protodiff.test"
ROUTES = {"/", "/health", "/api/health", "/api/v1/health", "/echo", "/search", "/old", "/cookie", "/resource", "/api/orders", "/api/orders/1"}


@dataclass(frozen=True)
class Flavor:
    version: str
    strict: bool  # v2.0: the upgraded build

    @property
    def server(self) -> str:
        return f"MockProxy/{self.version}"


class Bad(Exception):
    def __init__(self, status: int, reason: str, why: str) -> None:
        super().__init__(why)
        self.status, self.reason, self.why = status, reason, why


def _normalize_path(raw: str, f: Flavor) -> str:
    """The path as this version routes it."""
    path = raw
    if "#" in path:
        if f.strict:
            raise Bad(400, "Bad Request", "fragment in request target")
        path = path.split("#", 1)[0]
    if ";" in path:
        path = path if f.strict else path.split(";", 1)[0]
    if "\\" in path:
        raise Bad(400, "Bad Request", "backslash in path")
    if re.search(r"%2e", path, re.I):
        if f.strict:
            raise Bad(400, "Bad Request", "encoded dot-segment refused")
    # Decode unreserved characters (and, on v1.0, encoded slashes and dots too).
    keep = "" if not f.strict else "%2F%2f"
    out = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: m.group(0) if (f.strict and m.group(0) in keep) or (f.strict and m.group(0).lower() == "%25") else ("%25" if m.group(1) == "25" else chr(int(m.group(1), 16))), path)
    if not f.strict:
        out = re.sub(r"/{2,}", "/", out)
    # RFC 3986 remove_dot_segments
    segs: list[str] = []
    for s in out.split("/")[1:] if out.startswith("/") else out.split("/"):
        if s == "..":
            if segs:
                segs.pop()
        elif s != ".":
            segs.append(s)
    trailing = out.endswith("/") and len(segs) > 0 and segs[-1] == ""
    return "/" + "/".join(segs) if not trailing else "/" + "/".join(segs)


def _date() -> str:
    return formatdate(usegmt=True)


class Conn:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, f: Flavor) -> None:
        self.r, self.w, self.f = reader, writer, f
        self.buf = b""

    async def read_head(self) -> bytes | None:
        limit = 8000 if self.f.strict else 65536
        idle = 1.0 if self.f.strict else 10.0
        while True:
            m = re.search(rb"\r?\n\r?\n", self.buf)
            if m:
                head, self.buf = self.buf[:m.start()], self.buf[m.end():]
                return head
            if len(self.buf) > 70000:
                raise Bad(431, "Request Header Fields Too Large", "header section too large")
            try:
                chunk = await asyncio.wait_for(self.r.read(65536), idle)
            except asyncio.TimeoutError:
                if self.buf.strip(b"\r\n") and self.f.strict:
                    raise Bad(408, "Request Timeout", "the request did not arrive in time") from None
                if self.buf.strip(b"\r\n"):
                    raise ConnectionAbortedError from None
                return None
            if not chunk:
                return None
            self.buf += chunk
            if self.f.strict and any(len(line) > limit for line in self.buf.split(b"\n")[:-1]):
                raise Bad(431, "Request Header Fields Too Large", "a header line is longer than 8 KB")

    async def read_exact(self, n: int) -> bytes:
        idle = 1.0 if self.f.strict else 10.0
        while len(self.buf) < n:
            try:
                chunk = await asyncio.wait_for(self.r.read(65536), idle)
            except asyncio.TimeoutError:
                if self.f.strict:
                    raise Bad(400, "Bad Request", "the body is shorter than Content-Length") from None
                raise ConnectionAbortedError from None
            if not chunk:
                raise ConnectionAbortedError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    async def read_line(self) -> bytes:
        while b"\n" not in self.buf:
            chunk = await asyncio.wait_for(self.r.read(65536), 5)
            if not chunk:
                raise ConnectionAbortedError
            self.buf += chunk
        line, _, self.buf = self.buf.partition(b"\n")
        return line.rstrip(b"\r")

    async def read_chunked(self) -> bytes:
        body = b""
        while True:
            size_line = await self.read_line()
            try:
                size = int(size_line.split(b";")[0].strip(), 16)
            except ValueError:
                raise Bad(400, "Bad Request", "bad chunk size") from None
            if size == 0:
                while await self.read_line():
                    pass
                return body
            body += await self.read_exact(size)
            await self.read_line()

    def send(self, status: int, reason: str, headers: list[tuple[str, str]], body: bytes = b"", head_only: bool = False, version: str = "HTTP/1.1") -> None:
        base = [("Date", _date()), ("Server", self.f.server), ("X-Request-Id", secrets.token_hex(8))]
        allh = base + headers
        if status not in (204, 304) and status >= 200:
            allh.append(("Content-Length", str(len(body))))
        lines = [f"{version} {status} {reason}"] + [f"{k.lower() if self.f.strict else k}: {v}" for k, v in allh]
        self.w.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (b"" if head_only else body))


def _json(o: object) -> bytes:
    return json.dumps(o, sort_keys=True, indent=1).encode()


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, f: Flavor) -> None:
    c = Conn(reader, writer, f)
    try:
        while True:
            try:
                head = await c.read_head()
                if head is None:
                    return
                keep = await serve(c, head)
            except Bad as e:
                c.send(e.status, e.reason, [("Content-Type", "application/json"), ("Connection", "close")], _json({"error": e.why}))
                await writer.drain()
                return
            await writer.drain()
            if not keep:
                return
    except (ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError, OSError):
        return
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass


async def serve(c: Conn, head: bytes) -> bool:
    f = c.f
    lines = re.split(rb"\r?\n", head.lstrip(b"\r\n"))
    parts = lines[0].decode("latin-1").split(" ")
    if len(parts) != 3 or not parts[1]:
        raise Bad(400, "Bad Request", "malformed request line")
    method, target, version = parts
    if version not in ("HTTP/1.1", "HTTP/1.0"):
        raise Bad(400, "Bad Request", "unsupported protocol version")
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", method):
        raise Bad(400, "Bad Request", "bad method token")
    if method != method.upper():
        raise Bad(400, "Bad Request", "methods are case-sensitive")
    headers: list[tuple[str, str]] = []
    for raw in lines[1:]:
        line = raw.decode("latin-1")
        if line[:1] in (" ", "\t"):
            if f.strict or not headers:
                raise Bad(400, "Bad Request", "obsolete line folding")
            headers[-1] = (headers[-1][0], headers[-1][1] + " " + line.strip())
            continue
        name, sep, value = line.partition(":")
        if not sep:
            raise Bad(400, "Bad Request", "header line without a colon")
        if name != name.rstrip():
            if f.strict:
                raise Bad(400, "Bad Request", "whitespace before the colon")
            name = name.rstrip()
        if "\x00" in value or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise Bad(400, "Bad Request", "invalid header")
        if not f.strict and len(line) > 16384:
            raise Bad(431, "Request Header Fields Too Large", "a header line is longer than 16 KB")
        headers.append((name, value.strip(" \t")))
    low = [(k.lower(), v) for k, v in headers]
    get = lambda k: [v for n, v in low if n == k]  # noqa: E731
    hosts = get("host")
    if version == "HTTP/1.1" and not hosts:
        raise Bad(400, "Bad Request", "missing Host")
    if len(hosts) > 1 and (f.strict or len(set(hosts)) > 1):
        raise Bad(400, "Bad Request", "more than one Host")
    te = ",".join(get("transfer-encoding")).lower().replace(" ", "")
    cls = get("content-length")
    if te == "identity" and not f.strict:
        te = ""  # v1.0 still treats the old identity coding as "no coding"
    if te and cls:
        raise Bad(400, "Bad Request", "Transfer-Encoding with Content-Length")
    if te and te != "chunked":
        raise Bad(501, "Not Implemented", f"transfer coding {te}")
    length = None
    if cls:
        values = {v.strip() for c in cls for v in c.split(",")}
        if len(values) != 1 or (f.strict and (len(cls) > 1 or "," in cls[0])) or not next(iter(values)).isdigit():
            raise Bad(400, "Bad Request", "conflicting Content-Length")
        length = int(next(iter(values)))
    expect = [v.lower() for v in get("expect")]
    if expect and expect != ["100-continue"]:
        raise Bad(417, "Expectation Failed", "unsupported expectation")
    if expect and not f.strict:
        c.w.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        await c.w.drain()
    body = b""
    if te == "chunked":
        body = await c.read_chunked()
    elif length:
        body = await c.read_exact(length)
    elif method in ("POST", "PUT") and length is None:
        raise Bad(411, "Length Required", "a body needs a length")

    conn_hdr = ",".join(get("connection")).lower()
    keep = "close" not in conn_hdr and (version == "HTTP/1.1" or ("keep-alive" in conn_hdr and not f.strict))
    reply_headers: list[tuple[str, str]] = []
    if version == "HTTP/1.0" and keep:
        reply_headers.append(("Connection", "keep-alive"))
    if method == "POST" and f.strict:
        keep = False  # the upgraded build closes after every POST
    if not keep:
        reply_headers.append(("Connection", "close"))

    if target == "*":
        if method == "OPTIONS":
            c.send(200, "OK", reply_headers + [("Allow", "GET, HEAD, POST, PUT, OPTIONS")])
            return keep
        raise Bad(400, "Bad Request", "asterisk form is only for OPTIONS")
    if target.startswith("http://") or target.startswith("https://"):
        target = "/" + target.split("://", 1)[1].split("/", 1)[-1] if "/" in target.split("://", 1)[1] else "/"
    if not target.startswith("/"):
        raise Bad(400, "Bad Request", "request target must start with /")
    raw_path, _, query = target.partition("?")
    path = _normalize_path(raw_path, f)
    if path.endswith("/") and path != "/":
        if f.strict:
            c.send(301, "Moved Permanently", reply_headers + [("Location", path.rstrip("/"))])
            return keep
        path = path.rstrip("/")
    params: list[tuple[str, str]] = []
    if query:
        for pair in query.split("&"):
            k, _, v = pair.partition("=")
            params.append((unquote(k), unquote(v)))
        names = [k for k, _ in params]
        if f.strict and len(names) != len(set(names)):
            raise Bad(400, "Bad Request", "duplicate query parameter")

    if path not in ROUTES:
        c.send(404, "Not Found", reply_headers + [("Content-Type", "application/json")], _json({"error": "not found", "path": path}), method == "HEAD")
        return keep
    if method == "TRACE":
        c.send(405, "Method Not Allowed", reply_headers + [("Allow", "GET, HEAD, POST, PUT, OPTIONS")])
        return keep
    if method not in ("GET", "HEAD", "POST", "PUT", "OPTIONS"):
        c.send(501, "Not Implemented", reply_headers + [("Content-Type", "application/json")], _json({"error": f"method {method}"}))
        return keep
    extra = [] if f.strict or not path.startswith("/api") else [("X-Upstream-Pool", "pool_web")]
    hdrs = reply_headers + extra
    head_only = method == "HEAD"
    if method == "OPTIONS":
        c.send(204, "No Content", hdrs + [("Allow", "GET, HEAD, POST, OPTIONS")])
    elif path == "/api/orders" and method == "POST":
        c.send(201, "Created", hdrs + [("Content-Type", "application/json"), ("Location", "/api/orders/1")], _json({"created": True, "bytes": len(body)}))
    elif path == "/api/orders/1" and method == "PUT":
        c.send(204, "No Content", hdrs)
    elif method in ("POST", "PUT"):
        c.send(405, "Method Not Allowed", hdrs + [("Allow", "GET, HEAD")])
    elif path == "/echo":
        sent = [[k.lower(), v] for k, v in headers] if f.strict else [[k, v] for k, v in headers]
        if f.strict:  # repeated headers are merged into one list, as many proxies do on the way upstream
            merged: dict[str, list[str]] = {}
            for k, v in sent:
                merged.setdefault(k, []).append(v)
            sent = [[k, ", ".join(v)] for k, v in merged.items()]
        c.send(200, "OK", hdrs + [("Content-Type", "application/json")], _json({"method": method, "path": path, "headers": sent}), head_only)
    elif path == "/search":
        c.send(200, "OK", hdrs + [("Content-Type", "application/json")], _json({"q": [v for k, v in params if k == "q"], "params": len(params)}), head_only)
    elif path == "/old":
        host = (get("host") or ["localhost"])[0]
        c.send(301, "Moved Permanently", hdrs + [("Location", f"http://{host}/new/" if f.strict else "/new/")])
    elif path == "/cookie":
        attrs = "; Path=/; HttpOnly" + ("; Secure; SameSite=Lax" if f.strict else "")
        c.send(200, "OK", hdrs + [("Set-Cookie", f"session={secrets.token_hex(12)}{attrs}"), ("Content-Type", "text/plain")], b"cookie set\n", head_only)
    elif path == "/resource":
        tag = '"v1-static"'
        if tag in get("if-none-match"):
            c.send(304, "Not Modified", hdrs + [("ETag", tag)])
        else:
            c.send(200, "OK", hdrs + [("ETag", tag), ("Last-Modified", _date()), ("Content-Type", "text/plain")], b"static resource\n", head_only)
    else:
        c.send(200, "OK", hdrs + [("Content-Type", "application/json")], _json({"status": "ok"}), head_only)
    return keep


def make_cert(folder: Path) -> tuple[Path, Path] | None:
    """A throwaway self-signed certificate for the demo, or None without openssl."""
    if not shutil.which("openssl"):
        return None
    cert, key = folder / "demo-cert.pem", folder / "demo-key.pem"
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", f"/CN={SNI_NAME}", "-addext", f"subjectAltName=DNS:{SNI_NAME},IP:127.0.0.1", "-keyout", str(key), "-out", str(cert)], capture_output=True, check=False)
    return (cert, key) if r.returncode == 0 else None


def tls_context(f: Flavor, cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
    if f.strict:
        ctx.set_ciphers("ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256")
        ctx.set_alpn_protocols(["http/1.1"])

        def need_sni(sock: ssl.SSLObject, name: str | None, _ctx: ssl.SSLContext) -> int | None:
            return None if name == SNI_NAME else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

        ctx.sni_callback = need_sni  # type: ignore[assignment]
    else:
        ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA")
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    return ctx


class TlsFront(socketserver.ThreadingTCPServer):
    """TLS offload in front of a plain mock, as a load balancer does it. Blocking OpenSSL sends its
    alerts before closing, which asyncio's TLS server does not always do."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], ctx: ssl.SSLContext, upstream: tuple[str, int]) -> None:
        self.ctx, self.upstream = ctx, upstream
        super().__init__(addr, _TlsHandler)
        self.thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return self.server_address[1]

    def close(self) -> None:
        self.shutdown()
        self.server_close()


class _TlsHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        srv: TlsFront = self.server  # type: ignore[assignment]
        self.request.settimeout(10)
        try:
            tls = srv.ctx.wrap_socket(self.request, server_side=True)
        except (ssl.SSLError, OSError):
            return  # the alert has gone out
        try:
            up = socket.create_connection(srv.upstream, timeout=10)
        except OSError:
            tls.close()
            return

        def pump(src: socket.socket, dst: socket.socket) -> None:
            try:
                while data := src.recv(65536):
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for x in (dst,):
                    try:
                        x.shutdown(socket.SHUT_WR) if x is up else x.close()
                    except OSError:
                        pass

        t = threading.Thread(target=pump, args=(up, tls), daemon=True)
        t.start()
        pump(tls, up)
        t.join(10)
        for x in (up, tls):
            try:
                x.close()
            except OSError:
                pass


class Mocks:
    """The running mock targets: asyncio servers for HTTP, threaded fronts for TLS."""

    def __init__(self, servers: list[asyncio.base_events.Server], fronts: list[TlsFront], used: dict[str, int]) -> None:
        self.servers, self.fronts, self.used = servers, fronts, used

    def close(self) -> None:
        for s in self.servers:
            s.close()
        for f in self.fronts:
            f.close()


async def start(host: str = "127.0.0.1", ports: tuple[int, int] = (9001, 9002), tls_ports: tuple[int, int] | None = (9443, 9444), cert_dir: Path | None = None) -> Mocks:
    """Start both versions. Port 0 picks a free port; Mocks.used has the ports in use."""
    flavors = (Flavor("1.0", False), Flavor("2.0", True))
    servers, fronts, used = [], [], {}
    for name, f, port in (("a", flavors[0], ports[0]), ("b", flavors[1], ports[1])):
        s = await asyncio.start_server(lambda r, w, f=f: handle(r, w, f), host, port)
        servers.append(s)
        used[name] = s.sockets[0].getsockname()[1]
    pair = make_cert(cert_dir) if tls_ports and cert_dir else None
    if pair and tls_ports:
        for name, f, port, up in (("tls_a", flavors[0], tls_ports[0], used["a"]), ("tls_b", flavors[1], tls_ports[1], used["b"])):
            front = await asyncio.to_thread(TlsFront, (host, port), tls_context(f, *pair), (host, up))
            fronts.append(front)
            used[name] = front.port
    return Mocks(servers, fronts, used)


async def _main(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory(prefix="protodiff-demo-") as tmp:
        mocks = await start(args.host, (args.port_a, args.port_b), None if args.no_tls else (args.tls_port_a, args.tls_port_b), Path(tmp))
        used = mocks.used
        tls = "tls_a" in used
        print(f"Baseline v1.0  http://{args.host}:{used['a']}" + (f"   TLS {args.host}:{used['tls_a']}" if tls else ""))
        print(f"Upgraded v2.0  http://{args.host}:{used['b']}" + (f"   TLS {args.host}:{used['tls_b']}" if tls else ""))
        if not tls and not args.no_tls:
            print("TLS ports not opened: the openssl command was not found. TLS probes will be skipped.")
        try:
            if args.report:
                sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
                from protodiff.cli import main as protodiff_main

                argv = ["run", "--target-a", f"{args.host}:{used['a']}", "--target-b", f"{args.host}:{used['b']}", "--label-a", "v1.0 baseline", "--label-b", "v2.0 upgraded", "--out", args.report, "--fail-on", "none", "--rps", "100", "--concurrency", "8"]
                if tls:
                    argv += ["--tls-a", f"{args.host}:{used['tls_a']}", "--tls-b", f"{args.host}:{used['tls_b']}", "--sni", SNI_NAME]
                return await asyncio.to_thread(protodiff_main, argv)
            print("Serving. Press Ctrl+C to stop.")
            await asyncio.Event().wait()
        finally:
            mocks.close()
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port-a", type=int, default=9001)
    p.add_argument("--port-b", type=int, default=9002)
    p.add_argument("--tls-port-a", type=int, default=9443)
    p.add_argument("--tls-port-b", type=int, default=9444)
    p.add_argument("--no-tls", action="store_true", help="do not open the TLS ports")
    p.add_argument("--report", metavar="HTML", help="run ProtoDiff against both, write this report and stop")
    args = p.parse_args()
    try:
        return asyncio.run(_main(args))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
