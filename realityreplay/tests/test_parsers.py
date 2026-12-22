import base64
import gzip
import json
import shutil

import pytest
from frames import Conversation, pcap, tshark
from realityreplay.compiler import resource
from realityreplay.models import CaptureError, FaultKind
from realityreplay.parsers import parse_bytes, parse_file, pcap_parser
from realityreplay.parsers.har_parser import drip

GET = b"GET /a HTTP/1.1\r\nHost: api.test\r\n\r\n"


def read(*conversations):
    return parse_bytes(json.dumps(tshark(conversations)).encode(), "c.json").exchanges


def ok(body=b"", length=None, extra=b""):
    return b"HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n" % (extra, len(body) if length is None else length) + body


def har(*entries):
    return json.dumps({"log": {"entries": list(entries)}}).encode()


def entry(url="https://a.test/x", status=200, text="hello", wait=100, receive=0, headers=(), **more):
    return {"startedDateTime": "2026-01-01T00:00:00Z", "time": wait + receive, "request": {"method": "GET", "url": url, "headers": []},
            "response": {"status": status, "statusText": "OK", "headers": [{"name": k, "value": v} for k, v in headers],
                         "content": {"text": text}}, "timings": {"wait": wait, "receive": receive, "ssl": -1}, **more}


# ---- tshark

def test_storm_sample_has_every_failure():
    session = parse_file(resource("samples", "tcp_reset_storm.json"))
    kinds = [e.fault.kind.value for e in session.exchanges]
    assert kinds == ["tcp_rst_mid_body", "tcp_rst_before_headers", "none", "truncate_body", "hang_timeout", "tcp_rst_mid_body"]
    assert [e.matcher.sequence for e in session.exchanges[:3]] == [1, 2, 3]
    assert session.exchanges[0].wire.retransmits == 1
    assert json.loads(session.exchanges[2].body)["items"][39]["sku"] == "SKU-0039"


def test_a_lost_segment_holds_back_what_came_after_it():
    c = Conversation(0).open().add("c", "PA", GET).add("s", "A", ok(b"aaaa", 12), wait=50)
    at = c.seq["s"]
    c.add("s", "A", b"cccc", wait=10, seq=at + 4).add("s", "A", b"bbbb", wait=200, seq=at)
    [x] = read(c)
    assert x.body == b"aaaabbbbcccc"
    assert (x.ttfb_ms, [k.delay_ms for k in x.chunks]) == (50, [0, 210])


def test_retransmitted_bytes_are_not_replayed_twice():
    c = Conversation(0).open().add("c", "PA", GET).add("s", "A", ok(b"aaaa", 8), wait=50)
    c.add("s", "A", b"aaaa", wait=300, seq=c.seq["s"] - 4).add("s", "A", b"bbbb", wait=5)
    [x] = read(c)
    assert x.body == b"aaaabbbb" and x.wire.retransmits == 1


def test_bytes_missing_from_the_capture_are_not_a_fault():
    c = Conversation(0).open().add("c", "PA", GET).add("s", "A", ok(b"aaaa", 12), wait=50)
    at = c.seq["s"]
    c.seq["s"] = at + 4
    c.add("s", "A", b"cccc", wait=10).add("c", "A")
    [x] = read(c)
    assert x.fault.kind is FaultKind.none and x.body == b"aaaa\0\0\0\0cccc"
    assert "lacks 4 bytes" in " ".join(x.notes)


def test_who_ended_the_connection_decides_the_fault():
    def end(*steps, body=b"part"):
        c = Conversation(0).open().add("c", "PA", GET)
        if body:
            c.add("s", "PA", ok(body, 100), wait=20)
        for side, flags, wait in steps:
            c.add(side, flags, wait=wait)
        return read(c)[0]

    assert end(("s", "RA", 70)).fault.model_dump() == {"kind": FaultKind.rst_mid_body, "after_bytes": 4, "delay_ms": 70, "hang_ms": 30000}
    assert end(("s", "FA", 5)).fault.kind is FaultKind.truncate_body
    assert end(("s", "FA", 5)).declared_length == 100
    # The client walked away: the server did nothing wrong.
    assert end(("c", "RA", 5)).fault.kind is FaultKind.none
    assert end(("c", "FA", 5), ("s", "RA", 1)).fault.kind is FaultKind.none
    assert end(("s", "FA", 30), body=b"").fault.kind is FaultKind.close_before_headers
    gave_up = end(("c", "FA", 4000), ("s", "RA", 1), body=b"")
    assert gave_up.fault.kind is FaultKind.hang_timeout and gave_up.fault.hang_ms == 9000


def test_keep_alive_pipelining_head_interim_and_close_delimited():
    c = Conversation(0).open().add("c", "PA", GET + b"HEAD /b HTTP/1.1\r\n\r\n")
    c.add("s", "PA", b"HTTP/1.1 100 Continue\r\n\r\n" + ok(b"one") + ok(b"", 500), wait=5)
    c.add("c", "PA", GET, wait=5).add("s", "PA", b"HTTP/1.0 200 OK\r\n\r\nto the ", wait=5).add("s", "PA", b"end", wait=40).add("s", "FA")
    a, b, d = read(c)
    assert (a.body, b.body, b.declared_length) == (b"one", b"", 500)
    assert (d.body, d.framing, d.fault.kind) == (b"to the end", "close", FaultKind.none)


def test_chunk_framing_split_anywhere_and_compressed_bodies_stay_exact():
    packed = gzip.compress(b"x" * 50, mtime=0)
    raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(packed), packed)
    c = Conversation(0).open().add("c", "PA", GET)
    for i in range(0, len(raw), 7):
        c.add("s", "A", raw[i:i + 7], wait=3)
    [x] = read(c)
    assert x.body == packed and x.framing == "chunked" and x.fault.kind is FaultKind.none
    assert ("Content-Encoding", "gzip") in x.headers


@pytest.mark.parametrize("data", [b'{"a": 1}'.hex(), b'{"a": 1}'.hex(":"), '{"a": 1}'])
def test_decrypted_tls_uses_tsharks_http_fields(data):
    request = {"tls": {}, "http": {"GET /s HTTP/1.1\\r\\n": {"http.request.method": "GET", "http.request.uri": "/s"}, "http.host": "a.test"}}
    response = {"tls": [{}, {}], "http": {"HTTP/1.1 503 x\\r\\n": {"http.response.code": "503", "http.response.phrase": "Busy"},
                "http.response.line": ["Retry-After: 2\r\n", "Content-Length: 8\r\n"], "http.content_length": "8", "http.file_data": data}}
    c = Conversation(0, server=("10.0.0.1", 443)).open().add("c", "PA", b"\x17\x03\x03..", layers=request)
    c.add("s", "PA", b"\x17\x03\x03" + b"." * 50, wait=30).add("s", "PA", b"." * 50, wait=70, layers=response)
    [x] = read(c)
    assert (x.status, x.reason, x.ttfb_ms, x.receive_ms, x.body) == (503, "Busy", 30, 70, b'{"a": 1}')
    assert x.headers == [("Retry-After", "2")] and x.request.url == "https://a.test/s"


def test_repeated_keys_iso_times_and_true_false_flags():
    c = Conversation(0).open().add("c", "PA", GET).add("s", "RA", wait=1500)
    frames = tshark([c])
    for n, f in enumerate(frames):
        layers = f["_source"]["layers"]
        ms = float(layers["frame"].pop("frame.time_relative")) * 1000
        layers["frame"]["frame.time_epoch"] = f"2026-01-01T00:00:{ms / 1000:09.6f}000Z"
        layers["tcp"]["tcp.flags_tree"] = {k: str(v == "1") for k, v in layers["tcp"]["tcp.flags_tree"].items()}
    text = json.dumps(frames).replace('"ip.src"', '"ip.ttl": "1", "ip.ttl": "2", "ip.src"')
    [x] = parse_bytes(text.encode("utf-16"), "c.json").exchanges
    assert x.fault.kind is FaultKind.rst_before_headers and x.ttfb_ms == 1500


# ---- HAR

def test_har_sample():
    session = parse_file(resource("samples", "flaky_checkout.har"))
    cart, _, bad, good, _ = session.exchanges
    assert (cart.ttfb_ms, cart.receive_ms, len(cart.chunks)) == (420, 2600, 20)
    assert (bad.status, bad.matcher.sequence, good.status, good.matcher.sequence) == (502, 1, 200, 2)


def test_har_drip_is_repeatable_and_loses_nothing():
    body = bytes(range(256)) * 9
    first = drip(body, 1234, "seed")
    assert first == drip(body, 1234, "seed") != drip(body, 1234, "other")
    assert b"".join(c.data for c in first) == body and sum(c.delay_ms for c in first) == 1234


def test_har_browser_errors_become_faults():
    def kind(error, status=0, **k):
        return parse_bytes(har(entry(status=status, _error="net::" + error, **k)), "a.har").exchanges[0].fault

    assert kind("ERR_CONNECTION_RESET").kind is FaultKind.rst_before_headers
    assert kind("ERR_CONNECTION_RESET", 200).kind is FaultKind.rst_mid_body
    assert kind("ERR_TIMED_OUT", wait=0, receive=0, time=7000).hang_ms == 7000
    assert kind("ERR_CONTENT_LENGTH_MISMATCH", 200).after_bytes == 5


def test_har_binary_missing_and_compressed_bodies():
    png = b"\x89PNG\0\xff"
    binary = entry(headers=[("Content-Encoding", "gzip"), ("Content-Length", "3"), (":status", "200")])
    binary["response"]["content"] = {"encoding": "base64", "text": base64.b64encode(png).decode()}
    missing = entry(url="https://a.test/y")
    missing["response"]["content"] = {"size": 900}
    a, b = parse_bytes(har(binary, missing), "a.har").exchanges
    assert a.body == png and a.headers == []
    assert b.body == b"" and "900-byte" in b.notes[0]


def test_query_tells_calls_apart_only_when_it_differs():
    urls = ["/s?page=1&_=11", "/s?page=2&_=12", "/s?page=1&_=13", "/t?x=1"]
    session = parse_bytes(har(*(entry(url="https://a.test" + u) for u in urls)), "a.har")
    assert [(e.matcher.query, e.matcher.sequence) for e in session.exchanges] == [
        ({"page": "1"}, 1), ({"page": "2"}, 1), ({"page": "1"}, 2), ({}, 1)]


def test_broken_har_entries_are_left_out_and_named():
    session = parse_bytes(har({"request": None}, entry(), entry(url="wss://a.test/live"), entry(status=0), "text"), "a.har")
    assert len(session.exchanges) == 1
    assert sum("Entry" in w for w in session.warnings) == 2 and any("WebSocket" in w for w in session.warnings)


# ---- anything else

@pytest.mark.parametrize("data, says", [
    (b"", "empty"), (b"  \n", "empty"), (b"GET / HTTP/1.1", "not valid JSON"), (b'{"log": {"entries": [', "cut short"),
    (b'{"a": 1}', "neither"), (b"[]", "no tshark packets"), (b"[1, null, {}]", "no tshark packets"), (b"7", "neither"),
    (b'{"log": 3}', "log.entries"), (b'{"log": {"entries": []}}', "No HTTP exchange"), (b"[" * 200000, "nested"),
    (b'{"exchanges": [{"id": "x", "chunks": [{"data_b64": "*"}]}]}', "exchanges.0.chunks.0.data_b64"),
    (b'[{"_source": {"layers": {"tcp": {"tcp.seq": [], "tcp.flags": {}}}}}]', "No HTTP exchange"),
])
def test_unusable_files_say_why(data, says):
    with pytest.raises(CaptureError, match=says):
        parse_bytes(data)


def test_pcap_without_tshark_says_what_to_do(monkeypatch):
    monkeypatch.setattr(pcap_parser, "find_tshark", lambda: None)
    with pytest.raises(CaptureError, match=r"tshark.*\.har"):
        parse_bytes(pcap([Conversation(0).open()]), "a.pcap")


def test_tshark_is_run_without_a_shell_and_its_errors_are_passed_on(monkeypatch, tmp_path):
    fake = tmp_path / "tshark"
    fake.write_text('#!/bin/sh\necho "tshark: \\"$3\\" is broken" >&2\nexit 2\n')
    fake.chmod(0o755)
    monkeypatch.setattr(pcap_parser, "find_tshark", lambda: str(fake))
    with pytest.raises(CaptureError, match='"the capture" is broken'):
        parse_bytes(pcap([Conversation(0).open()]), "$(touch x).pcap")


@pytest.mark.skipif(not shutil.which("tshark"), reason="needs tshark")
def test_real_tshark_reads_a_real_pcap():
    c = Conversation(0).open().add("c", "PA", GET).add("s", "PA", ok(b"hello", 50), wait=80).add("s", "RA", wait=40)
    [x] = parse_bytes(pcap([c]), "a.pcap").exchanges
    assert (x.body, x.ttfb_ms, x.fault.kind, x.fault.delay_ms) == (b"hello", 80, FaultKind.rst_mid_body, 40)
