"""Runs the exported server as its own process, with python -I -S so that no installed package can help it."""

import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import time

import pytest
from realityreplay.compiler import resource, smoke_commands, write_bundle, zip_bundle
from realityreplay.models import ChunkEvent, Exchange, FaultEvent, Matcher, ReplaySession
from realityreplay.parsers import parse_file


def ex(path="/a", body=b"", method="GET", query=None, headers=None, fault=None, chunks=None, **more):
    return Exchange(id="x", matcher=Matcher(method=method, path=path, query=query or {}, headers=headers or {}),
                    chunks=chunks or ([ChunkEvent.of(body)] if body else []), fault=FaultEvent(**(fault or {})), **more)


@pytest.fixture
def replay(tmp_path):
    running = []

    def start(exchanges, *args, mode="per_endpoint"):
        session = exchanges if isinstance(exchanges, ReplaySession) else ReplaySession(exchanges=exchanges, mode=mode)
        write_bundle(session, tmp_path)
        process = subprocess.Popen([sys.executable, "-I", "-S", str(tmp_path / "replay_server.py"), "--port", "0", *args],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        running.append(process)
        while "Replaying" not in (line := process.stdout.readline()):
            assert line, process.stderr.read()
        return int(line.split(" (")[0].rsplit(":", 1)[1])

    yield start
    for process in running:
        process.terminate()
        _, err = process.communicate(timeout=5)
        assert process.returncode == 0 and err == "", err


def get(port, path="/a", method="GET", headers=None, **k):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request(method, path, headers=headers or {}, **k)
    r = c.getresponse()
    return r.status, r.read()


def raw(port, data=b"GET /a HTTP/1.1\r\n\r\n"):
    """Send bytes and collect (received, how it ended, seconds)."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        began = time.monotonic()
        s.sendall(data)
        got = b""
        while True:
            try:
                part = s.recv(65536)
            except ConnectionResetError:
                return got, "RST", time.monotonic() - began
            if not part:
                return got, "FIN", time.monotonic() - began
            got += part


def test_retries_get_the_recorded_answers_in_order(replay):
    port = replay([ex(status=502), ex(fault={"kind": "tcp_rst_before_headers"}), ex(body=b"ok")])
    assert get(port) == (502, b"")
    with pytest.raises(ConnectionResetError):
        get(port)
    assert get(port) == get(port) == (200, b"ok")  # the last recorded call repeats
    assert get(port, "/__replay/reset", "POST")[0] == 200
    assert get(port)[0] == 502


def test_rst_in_the_middle_delivers_every_byte_first(replay):
    body = os.urandom(300_000)
    fault = {"kind": "tcp_rst_mid_body", "after_bytes": 200_000}
    port = replay([ex(chunks=[ChunkEvent.of(body[i:i + 50_000], 5) for i in range(0, 300_000, 50_000)], fault=fault)])
    got, end, _ = raw(port)
    head, _, sent = got.partition(b"\r\n\r\n")
    assert end == "RST" and sent == body[:200_000] and b"Content-Length: 300000" in head


@pytest.mark.parametrize("framing", ["content-length", "chunked", "close"])
def test_a_cut_off_body_is_noticed_by_the_client(replay, framing):
    port = replay([ex(body=b"0123456789", framing=framing, fault={"kind": "truncate_body", "after_bytes": 10})])
    with pytest.raises(http.client.IncompleteRead):
        get(port)
    assert raw(port)[1] == "FIN"


def test_delays_and_drips_follow_the_recording_and_speed_divides_them(replay):
    drips = [ex(ttfb_ms=300, chunks=[ChunkEvent.of(b"x", d) for d in (100, 200, 100)], framing="chunked", close=True)]
    port = replay(drips)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        began = time.monotonic()
        s.sendall(b"GET /a HTTP/1.1\r\n\r\n")
        times = []
        while s.recv(65536):
            times.append(time.monotonic() - began)
    for seen, planned in zip(times, (0.3, 0.4, 0.6, 0.7)):
        assert planned - 0.005 <= seen < planned + 0.15
    fast = replay(drips, "--speed", "10")
    assert 0.065 <= raw(fast)[2] < 0.2


def test_hang_and_empty_reply(replay):
    port = replay([ex(fault={"kind": "hang_timeout", "hang_ms": 400}), ex(ttfb_ms=50, fault={"kind": "close_before_headers"})])
    got, end, took = raw(port)
    assert (got, end) == (b"", "FIN") and 0.39 <= took < 0.7
    assert raw(port)[:2] == (b"", "FIN")


def test_strict_order(replay):
    port = replay([ex("/a", b"1"), ex("/b", b"2")], mode="strict_sequence")
    status, body = get(port, "/b")
    assert status == 409 and json.loads(body)["expected"] == "GET /a"
    assert get(port, "/a")[1] + get(port, "/b")[1] == b"12"
    assert json.loads(get(port, "/a")[1])["error"] == "sequence finished"


def test_loop_starts_again(replay):
    port = replay([ex(status=503), ex(status=200)], "--loop")
    assert [get(port)[0] for _ in range(4)] == [503, 200, 503, 200]


def test_the_most_specific_rule_answers(replay):
    port = replay([ex("/**", b"any", "*"), ex("/u/{id}", b"user"), ex("/u/me", b"me"), ex("/u/me", b"page2", query={"page": "2"}),
                   ex("/u/me", b"beta", headers={"X-Beta": "*"})])
    assert get(port, "/u/7")[1] == b"user"
    assert get(port, "/u/me?z=1")[1] == b"me"
    assert get(port, "/u/me?page=2")[1] == b"page2"
    assert get(port, "/u/me", headers={"x-beta": "1"})[1] == b"beta"
    assert get(port, "/u/7/x", "DELETE")[1] == b"any"


def test_unknown_calls_bad_requests_and_vanishing_clients_do_not_stop_it(replay):
    port = replay([ex(chunks=[ChunkEvent.of(b"x" * 100_000, 20) for _ in range(20)]), ex("/ok", b"fine")])
    assert get(port, "/nope")[0] == 404
    for junk in (b"\x16\x03\x01\x02\x00\x01\x00\r\n\r\n", b"GET /a\r\n\r\n", b"GET http://[bad/ HTTP/1.1\r\n\r\n",
                 b"POST /a HTTP/1.1\r\nContent-Length: -4\r\n\r\n", b"POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
                 b"GET /a HTTP/1.1\r\nX: " + b"y" * 300_000 + b"\r\n\r\n"):
        got, _, _ = raw(port, junk)
        assert got.startswith(b"HTTP/1.1 400") or len(junk) > 200_000  # an over-long line may be reset while still arriving
    for _ in range(5):
        s = socket.create_connection(("127.0.0.1", port))
        s.sendall(b"GET /a HTTP/1.1\r\n\r\n")
        s.close()
    time.sleep(0.2)
    assert get(port, "/ok") == (200, b"fine")


def test_request_bodies_keep_alive_head_and_continue(replay):
    port = replay([ex("/a", b"abc", "POST"), ex("/a", method="HEAD", declared_length=77), ex("/n", status=204)])
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    for body in (b"z" * 200_000, iter([b"one", b"two"])):  # the second is sent chunked
        c.request("POST", "/a", body=body)
        assert c.getresponse().read() == b"abc"
    first = c.sock
    c.request("HEAD", "/a")
    r = c.getresponse()
    assert (r.read(), r.getheader("Content-Length")) == (b"", "77")
    c.request("GET", "/n")
    assert c.getresponse().read() == b"" and c.sock is first
    got = raw(port, b"POST /a HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi")[0]
    assert got.startswith(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200")


def test_headers_cannot_be_split_by_the_session_file(replay, tmp_path):
    port = replay([ex(headers={}, reason="Fine")])
    assert port
    session = json.loads((tmp_path / "session.json").read_text())
    session["exchanges"][0]["headers"] = [["X-A", "1\r\nX-Evil: 1"]]
    source = (tmp_path / "replay_server.py").read_text()
    scope = {"__name__": "x"}
    exec(compile(source, "replay_server.py", "exec"), scope)
    assert scope["Exchange"](session["exchanges"][0], 1).headers == [("X-A", "1 X-Evil: 1")]


def test_tls_with_a_made_certificate(replay, tmp_path):
    big = os.urandom(2_000_000)
    port = replay([ex(body=b"safe"), ex(body=big), ex(body=big, fault={"kind": "tcp_rst_mid_body", "after_bytes": 1_500_000})], "--tls")
    context = ssl.create_default_context(cafile=str(tmp_path / "replay_cert.pem"))
    if os.name != "nt":
        assert (tmp_path / "replay_key.pem").stat().st_mode & 0o077 == 0

    def fetch():
        c = http.client.HTTPSConnection("localhost", port, context=context, timeout=5)
        c.request("GET", "/a")
        return c.getresponse().read()

    assert fetch() == b"safe"
    assert fetch() == big

    # Python's TLS socket can report a reset as a normal end, so decrypt in memory and watch the plain socket.
    inward, outward = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(inward, outward, server_hostname="localhost")
    got = b""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s, pytest.raises(ConnectionResetError):
        steps = [tls.do_handshake, lambda: tls.write(b"GET /a HTTP/1.1\r\n\r\n")]
        while True:
            try:
                if steps:
                    steps[0]()
                    steps.pop(0)
                else:
                    got += tls.read(65536)
                s.sendall(outward.read())
            except ssl.SSLWantReadError:
                s.sendall(outward.read())
                part = s.recv(65536)
                assert part, "the connection closed normally"
                inward.write(part)
    assert got.partition(b"\r\n\r\n")[2] == big[:1_500_000]


def test_an_unusable_session_is_refused_in_one_line(tmp_path):
    write_bundle(ReplaySession(exchanges=[ex()]), tmp_path)
    for text in ("{", "{}", '{"exchanges": [3]}', '{"exchanges": [{"fault": {"kind": "boom"}}]}'):
        (tmp_path / "session.json").write_text(text)
        done = subprocess.run([sys.executable, str(tmp_path / "replay_server.py")], capture_output=True, text=True, timeout=10)
        assert done.returncode == 1 and done.stderr.startswith("Cannot use") and done.stderr.count("\n") == 1


def test_smoke_commands_see_every_failure_of_the_sample(replay):
    session = parse_file(resource("samples", "tcp_reset_storm.json"))
    port = replay(session, "--speed", "10")
    done = subprocess.run(["bash", "-c", smoke_commands(session, f"http://127.0.0.1:{port}")], capture_output=True, text=True, timeout=30)
    got = [line.split(",")[0].strip() for line in done.stdout.splitlines() if line.startswith("   got")]
    assert got == ["got 200", "got 000", "got 200", "got 201", "got 000", "got 200"]
    errors = [line[:10] for line in done.stderr.splitlines() if line.startswith("curl: (")]
    assert errors == ["curl: (56)", "curl: (56)", "curl: (18)", "curl: (52)", "curl: (56)"]


def test_the_same_session_gives_the_same_bundle():
    session = parse_file(resource("samples", "flaky_checkout.har"))
    assert zip_bundle(session) == zip_bundle(parse_file(resource("samples", "flaky_checkout.har")))
