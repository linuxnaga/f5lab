from collections import Counter
from pathlib import Path

import pytest

from protodiff.corpus import CorpusError, load_corpus, printable, render
from protodiff.models import Probe, Target

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
T = Target(label="t", host="127.0.0.1", port=9001)


def test_bundled_corpus_size_and_categories():
    probes = load_corpus([CORPUS])
    assert len(probes) >= 60
    by = Counter(p.category for p in probes)
    assert set(by) == {"http_framing", "routing", "methods", "tls"}
    assert all(n >= 10 for n in by.values()), by
    assert len({p.id for p in probes}) == len(probes)


def test_every_raw_probe_renders_to_one_request_line_first():
    for p in load_corpus([CORPUS]):
        first, second = render(p, T)
        if p.transport == "raw_http":
            assert first, p.id
            assert first.split(b" ", 1)[0].isalpha() or first.startswith(b"GET"), p.id
            assert len(first) + len(second) < 64 * 1024, p.id


def test_line_endings_and_trailing_blank_line():
    p = Probe(id="x-1", category="http_framing", title="t", rfc_ref="r", payload="GET / HTTP/1.1\nHost: {{host}}\n")
    assert render(p, T)[0] == b"GET / HTTP/1.1\r\nHost: 127.0.0.1:9001\r\n\r\n"
    body = Probe(id="x-2", category="http_framing", title="t", rfc_ref="r", payload="POST / HTTP/1.1\nContent-Length: {{content_length}}\n\nhello\n")
    assert render(body, T)[0].endswith(b"Content-Length: 5\r\n\r\nhello")
    raw = Probe(id="x-3", category="http_framing", title="t", rfc_ref="r", line_endings="raw", payload="GET / HTTP/1.1{{LF}}X: a{{TAB}}{{hex:00ff}}{{repeat:3:ab\\r\\n}}")
    assert render(raw, T)[0] == b"GET / HTTP/1.1\nX: a\t\x00\xffab\r\nab\r\nab\r\n"


def test_host_header_override_and_port_80():
    p = Probe(id="x-4", category="routing", title="t", rfc_ref="r", payload="GET / HTTP/1.1\nHost: {{host}}")
    assert b"Host: shop.example\r\n" in render(p, Target(label="t", host="10.0.0.1", port=80, host_header="shop.example"))[0]
    assert b"Host: 10.0.0.1\r\n" in render(p, Target(label="t", host="10.0.0.1", port=80))[0]


def test_bad_corpus_files_say_where(tmp_path: Path):
    cases = {
        "dup.yaml": "probes:\n  - {id: a-1, category: routing, title: t, rfc_ref: r, payload: 'GET / HTTP/1.1'}\n  - {id: a-1, category: routing, title: t, rfc_ref: r, payload: 'GET / HTTP/1.1'}\n",
        "token.yaml": "probes:\n  - {id: a-2, category: routing, title: t, rfc_ref: r, payload: 'GET /{{nope}} HTTP/1.1'}\n",
        "nopayload.yaml": "probes:\n  - {id: a-3, category: routing, title: t, rfc_ref: r}\n",
        "category.yaml": "probes:\n  - {id: a-4, category: dns, title: t, rfc_ref: r, payload: x}\n",
        "huge.yaml": "probes:\n  - {id: a-5, category: routing, title: t, rfc_ref: r, payload: '{{repeat:999999:aaaa}}'}\n",
    }
    for name, text in cases.items():
        f = tmp_path / name
        f.write_text(text)
        with pytest.raises(CorpusError) as e:
            load_corpus([f])
        assert name in str(e.value)
        f.unlink()


def test_printable_shows_control_bytes():
    assert printable(b"GET\r\n\x00\xff") == "GET␍␊\n\\x00\\xff"
