import base64
import gzip
import json
import re

import pytest
from pydantic import ValidationError
from realityreplay.compiler import resource, session_json
from realityreplay.models import ChunkEvent, Exchange, FaultEvent, Matcher, ReplaySession
from realityreplay.parsers import parse_file
from realityreplay.sanitizer import SanitizeOptions, Sanitizer, sanitize

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqYW5lIn0.c2lnbmF0dXJl"


def clean(text, **options):
    return Sanitizer(SanitizeOptions(**options)).text(text)


def test_nothing_secret_leaves_with_the_samples():
    for name in ("flaky_checkout.har", "tcp_reset_storm.json"):
        session = parse_file(resource("samples", name))
        assert "demo-" in session.model_dump_json()
        out, found = sanitize(session, SanitizeOptions())
        everything = out.model_dump_json() + "".join(e.body.decode("latin-1") for e in out.exchanges)
        everything += "".join(base64.b64decode(e.request.body_b64).decode() for e in out.exchanges)
        assert not re.search(r"demo-(token|session|api|payment|access)|pat\.demo|\b10\.\d+\.\d+\.\d+", everything)
        assert found["authorization"]["count"] == 5
        assert "headers\": [[\"Host" not in session_json(out)


def test_headers_keep_their_shape():
    s = Sanitizer(SanitizeOptions())
    assert s.header("Authorization", "Bearer abc") == "Bearer redacted-1"
    assert s.header("authorization", f"Bearer {JWT}").count(".") == 2
    basic = s.header("Proxy-Authorization", "Basic dXNlcjpwYXNz")
    assert base64.b64decode(basic.split()[1]) == b"user:redacted-1"
    assert s.header("Set-Cookie", "sid=s3; Path=/; HttpOnly") == "sid=redacted-2; Path=/; HttpOnly"
    assert s.header("Cookie", "a=1; sid=s3") == "a=redacted-3; sid=redacted-2"  # the same secret, the same name
    assert s.header("X-API-Key", "k") == "redacted-4"
    assert s.header("Access-Control-Allow-Headers", "x-api-key") == "x-api-key"


def test_text_rules():
    assert clean("from 10.1.2.3 and 10.1.2.3 via 172.31.0.9, not 172.32.0.9 or 8.8.8.8 or 1.10.0.0.1") == (
        "from 192.0.2.1 and 192.0.2.1 via 192.0.2.2, not 172.32.0.9 or 8.8.8.8 or 1.10.0.0.1")
    assert clean("Jo@Corp.io logo@2x.png pkg@1.2.3") == "user-1@example.com logo@2x.png pkg@1.2.3"
    assert clean('{"refresh_token": "r\\"1", "token_type": "bearer", "next": "/x?api_key=9&page=2"}') == (
        '{"refresh_token": "redacted-1", "token_type": "bearer", "next": "/x?api_key=redacted-2&page=2"}')
    assert clean("var token=getToken(); Bearer authentication") == "var token=getToken(); Bearer authentication"
    assert clean("api.acme.com acme.com notacme.com", hostnames=["acme.com"]) == "host-1.example.test host-2.example.test notacme.com"
    assert clean("order ZX-91", patterns=[r"ZX-\d+"]) == "order scrubbed-1"


def test_a_rule_that_is_off_leaves_its_headers_alone():
    s = Sanitizer(SanitizeOptions(rules=["tokens"]))
    assert s.header("Authorization", "Bearer abc123456") == "Bearer abc123456"


def test_bad_patterns_are_refused():
    for patterns in (["("], ["a*"]):
        with pytest.raises(ValidationError, match="the pattern"):
            SanitizeOptions(patterns=patterns)


def test_redacted_matchers_still_match_the_real_client():
    items = [Exchange(id=str(n), matcher=Matcher(path=f"/users/{who}@corp.io/x", query={"token": who, "page": "1"})) for n, who in enumerate("ab")]
    out, _ = sanitize(ReplaySession(exchanges=items), SanitizeOptions())
    assert [e.matcher.path for e in out.exchanges] == ["/users/{redacted}/x"] * 2
    assert out.exchanges[0].matcher.query == {"token": "*", "page": "1"}
    assert [e.matcher.sequence for e in out.exchanges] == [1, 2]
    assert items[0].matcher.query["token"] == "a"  # the original is untouched


def test_a_secret_split_over_chunks_is_found_and_the_fault_still_fits():
    body = b'{"password": "hunter2-hunter2", "pad": "0123456789"}'
    item = Exchange(id="x", chunks=[ChunkEvent.of(body[:18], 10), ChunkEvent.of(body[18:], 20)], declared_length=100,
                    fault=FaultEvent(kind="truncate_body", after_bytes=len(body)))
    [x] = sanitize(ReplaySession(exchanges=[item]), SanitizeOptions())[0].exchanges
    assert json.loads(x.body)["password"] == "redacted-1" and [c.delay_ms for c in x.chunks] == [10, 20]
    assert x.fault.after_bytes == len(x.body) and x.declared_length - len(x.body) == 100 - len(body)


def test_compressed_and_binary_bodies():
    def run(body, coding):
        item = Exchange(id="x", headers=[("Content-Encoding", coding)], chunks=[ChunkEvent.of(body)])
        return sanitize(ReplaySession(exchanges=[item]), SanitizeOptions())[0].exchanges[0]

    assert gzip.decompress(run(gzip.compress(b"mail jo@corp.io"), "gzip").body) == b"mail user-1@example.com"
    assert "could not be searched" in run(b"\x0b\x02\x80", "br").notes[0]
    binary = bytes(range(256)) + b" 10.0.0.1 " + bytes(range(255, -1, -1))
    assert run(binary, "").body == binary.replace(b"10.0.0.1", b"192.0.2.1")
