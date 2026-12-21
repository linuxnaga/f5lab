import asyncio

import pytest

from protodiff.models import Probe, Target
from protodiff.prober import Incomplete, parse_response, probe_target


def test_parse_content_length_chunked_head_and_eof():
    m, used = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiEXTRA", "GET", False)
    assert (m.status_code, m.body_len, used) == (200, 2, 40)
    m, _ = parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;x=1\r\nhi\r\n3\r\nyou\r\n0\r\nTrailer: 1\r\n\r\n", "GET", False)
    assert m.body_len == 5
    m, _ = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", "HEAD", False)
    assert m.body_len == 0
    with pytest.raises(Incomplete):
        parse_response(b"HTTP/1.0 200 OK\r\n\r\nbody until close", "GET", False)
    m, _ = parse_response(b"HTTP/1.0 200 OK\r\n\r\nbody until close", "GET", True)
    assert m.body_preview == "body until close"
    m, used = parse_response(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\n", "POST", False)
    assert (m.status_code, used) == (100, 25)
    with pytest.raises(ValueError):
        parse_response(b"SSH-2.0-OpenSSH\r\n\r\n", "GET", True)


def _serve(behaviour):
    async def handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.read(65536)
        await behaviour(w)

    return handler


async def _snap(behaviour, timeout=1.0, payload="GET / HTTP/1.1\nHost: {{host}}"):
    server = await asyncio.start_server(_serve(behaviour), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        p = Probe(id="t-1", category="methods", title="t", rfc_ref="r", payload=payload)
        return await probe_target(p, Target(label="t", host="127.0.0.1", port=port), timeout)
    finally:
        server.close()


def test_keepalive_close_reset_timeout_and_silent_close():
    async def keep(w):
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        await w.drain()
        await asyncio.sleep(2)

    async def close(w):
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await w.drain()
        w.close()

    async def reset(w):
        sock = w.get_extra_info("socket")
        import socket, struct  # noqa: E401
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        w.transport.abort()

    async def hang(w):
        await asyncio.sleep(3)

    async def silent(w):
        w.close()

    s = asyncio.run(_snap(keep))
    assert (s.outcome, s.connection_action, s.final.status_code) == ("response", "keep-alive", 200)
    s = asyncio.run(_snap(close))
    assert (s.outcome, s.connection_action) == ("response", "close")
    s = asyncio.run(_snap(reset))
    assert s.outcome in ("reset", "closed") and not s.responses
    s = asyncio.run(_snap(hang, timeout=0.5))
    assert (s.outcome, s.connection_action) == ("timeout", "timeout")
    s = asyncio.run(_snap(silent))
    assert s.outcome == "closed"


def test_refused_port_and_no_tls_target_are_recorded_not_raised():
    p = Probe(id="t-2", category="methods", title="t", rfc_ref="r", payload="GET / HTTP/1.1")
    s = asyncio.run(probe_target(p, Target(label="t", host="127.0.0.1", port=1), 1))
    assert s.outcome in ("refused", "error")
    tls = Probe(id="t-3", category="tls", title="t", rfc_ref="r", transport="tls")
    assert asyncio.run(probe_target(tls, Target(label="t", host="127.0.0.1", port=1), 1)).outcome == "skipped"
