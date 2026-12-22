"""tshark -T json: rebuild each TCP stream and read HTTP out of it.

Three cases, tried in order for every TCP stream:
  1. Plain HTTP: the bytes are reassembled from tcp.payload, so headers, framing and timing are exact.
  2. Decrypted TLS, or output without tcp.payload: tshark's own HTTP fields are used.
  3. TLS without keys: only the outcome is known. A stream that the server reset becomes an exchange with a
     placeholder body; the others are left out and counted.
"""

from __future__ import annotations

import base64
import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from ..models import CaptureError, ChunkEvent, Exchange, FaultEvent, FaultKind, Matcher, RecordedRequest
from ..models import ReplaySession, WireStats, finish, path_of
from .har_parser import FRAMING_HEADERS

REQUEST = re.compile(rb"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32} \S+ HTTP/1\.[01]\r?\n")
HEX = re.compile(r"^[0-9A-Fa-f]{2}(:?[0-9A-Fa-f]{2})*$")
# Added to a hang the client gave up on, so that the replay does not close first.
HANG_MARGIN_MS = 5000
CUT = "The capture does not hold the rest of this body. It is replayed as a complete, shorter one."


# ---- reading tshark's JSON -------------------------------------------------------------------------

def _all(node: object, name: str) -> list:
    """Every value of a field, however deep tshark put it."""
    found: list = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == name:
                found += value if isinstance(value, list) else [value]
            elif isinstance(value, (dict, list)):
                found += _all(value, name)
    elif isinstance(node, list):
        for item in node:
            found += _all(item, name)
    return found


def _one(node: object, name: str, default: str = "") -> str:
    value = node.get(name) if isinstance(node, dict) else None
    if value is None:
        found = _all(node, name)
        value = found[0] if found else default
    while isinstance(value, list):
        value = value[0] if value else default
    return value if isinstance(value, str) else default


def _int(text: str, default: int = 0) -> int:
    try:
        return int(text, 0)
    except ValueError:
        return default


def _flag(tcp: dict, name: str, bit: int) -> bool:
    text = _one(tcp, f"tcp.flags.{name}").lower()
    return text in ("1", "true") if text else bool(_int(_one(tcp, "tcp.flags"), 0) & bit)


def _time(frame: dict) -> float | None:
    """Milliseconds. Newer versions write the epoch as an ISO date."""
    for name in ("frame.time_relative", "frame.time_epoch"):
        text = _one(frame, name)
        try:
            return float(text) * 1000
        except ValueError:
            try:
                return datetime.fromisoformat(text).timestamp() * 1000
            except ValueError:
                continue
    return None


def _hex(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", "")) if text and HEX.match(text) else b""


# ---- TCP -------------------------------------------------------------------------------------------

@dataclass
class Side:
    """One direction of a connection, in the order the receiver could read it."""

    data: bytearray = field(default_factory=bytearray)
    arrivals: list[tuple[int, float]] = field(default_factory=list)  # (end offset, time)
    next_seq: int | None = None
    waiting: dict[int, tuple[bytes, float]] = field(default_factory=dict)
    acked: int = 0  # how far the other side confirmed
    fin: float | None = None
    rst: float | None = None
    retransmits: list[float] = field(default_factory=list)
    out_of_order: list[float] = field(default_factory=list)
    segments: list[tuple[float, int]] = field(default_factory=list)  # (time, length), first copies only
    top: int = 0
    missing: int = 0

    def add(self, seq: int, data: bytes, at: float) -> None:
        if self.next_seq is None:
            self.next_seq = seq
        if seq > self.next_seq:
            if len(data) > len(self.waiting.get(seq, (b"",))[0]):
                self.waiting[seq] = (data, at)
            return
        self._take(seq, data, at)
        self._drain(at)

    def _take(self, seq: int, data: bytes, at: float) -> None:
        fresh = data[self.next_seq - seq:]
        if fresh:
            self.data += fresh
            self.next_seq += len(fresh)
            self.arrivals.append((len(self.data), at))

    def _drain(self, at: float) -> None:
        while self.waiting and min(self.waiting) <= self.next_seq:
            seq = min(self.waiting)
            data, _ = self.waiting.pop(seq)
            self._take(seq, data, at)  # readable only now that the gap before it is filled

    def close_gaps(self) -> None:
        """Bytes the receiver confirmed but the capture lacks were delivered: stand in for them."""
        while self.waiting:
            seq = min(self.waiting)
            if self.acked < seq:
                return  # the gap was real: the receiver never got past it
            at = self.waiting[seq][1]
            gap = seq - self.next_seq
            self.missing += gap
            self.data += bytes(gap)
            self.next_seq = seq
            self._drain(at)

    def time_of(self, offset: int) -> float:
        """When the byte at this offset became readable."""
        i = bisect_right(self.arrivals, (offset, float("inf")))
        return self.arrivals[min(i, len(self.arrivals) - 1)][1] if self.arrivals else 0.0


@dataclass
class Stream:
    number: str
    client: str = ""
    server: str = ""
    up: Side = field(default_factory=Side)
    down: Side = field(default_factory=Side)
    http: list[tuple[float, bool, dict]] = field(default_factory=list)  # (time, from client, http layer)
    tls: bool = False
    h2: bool = False
    sni: str = ""
    last: float = 0.0


def _streams(frames: list) -> list[Stream]:
    streams: dict[str, Stream] = {}
    sides: dict[str, dict[str, Side]] = {}
    last = 0.0
    usable = 0
    for item in frames:
        source = item.get("_source", item) if isinstance(item, dict) else None
        layers = source.get("layers") if isinstance(source, dict) else None
        if not isinstance(layers, dict):
            continue
        usable += 1
        tcp = layers.get("tcp")
        tcp = tcp[-1] if isinstance(tcp, list) else tcp  # a tunnel: the inner connection
        if not isinstance(tcp, dict):
            continue
        at = _time(layers.get("frame") or {})
        last = at = last if at is None else at
        ip = layers.get("ip") or layers.get("ipv6") or {}
        ip = ip[-1] if isinstance(ip, list) and ip else ip
        family = "ip" if "ip" in layers else "ipv6"
        sport, dport = _one(tcp, "tcp.srcport"), _one(tcp, "tcp.dstport")
        src, dst = f"{_one(ip, family + '.src')}|{sport}", f"{_one(ip, family + '.dst')}|{dport}"
        number = _one(tcp, "tcp.stream") or "-".join(sorted((src, dst)))
        stream = streams.setdefault(number, Stream(number))
        both = sides.setdefault(number, {})
        mine, other = both.setdefault(src, Side()), both.setdefault(dst, Side())
        stream.last = at
        syn, ack = _flag(tcp, "syn", 2), _flag(tcp, "ack", 16)
        http = layers.get("http")
        if syn:
            stream.client, stream.server = (dst, src) if ack else (src, dst)
        elif not stream.client:
            asks = bool(http) and bool(_one(http, "http.request.method"))
            answers = bool(http) and bool(_one(http, "http.response.code"))
            payload = _hex(_one(tcp, "tcp.payload")[:240].rstrip(":"))
            if asks or REQUEST.match(payload.split(b"\n")[0] + b"\n") or payload[:2] == b"\x16\x03" and payload[5:6] == b"\x01":
                stream.client, stream.server = src, dst
            elif answers or payload.startswith(b"HTTP/1."):
                stream.client, stream.server = dst, src
        seq, length = _int(_one(tcp, "tcp.seq")), _int(_one(tcp, "tcp.len"))
        payload = _hex(_one(tcp, "tcp.payload"))
        length = length or len(payload)
        if ack:
            other.acked = max(other.acked, _int(_one(tcp, "tcp.ack")))
        if syn:
            mine.next_seq = seq + 1
        elif length:
            repeat = seq + length <= mine.top
            analysis = tcp.get("tcp.analysis")
            if repeat or _all(analysis, "tcp.analysis.retransmission") or _all(analysis, "tcp.analysis.fast_retransmission"):
                mine.retransmits.append(at)
            elif _all(analysis, "tcp.analysis.out_of_order"):
                mine.out_of_order.append(at)
            if not repeat:
                mine.segments.append((at, length))
                mine.top = max(mine.top, seq + length)
            if payload:
                mine.add(seq, payload, at)
        if _flag(tcp, "fin", 1) and mine.fin is None:
            mine.fin = at
        if _flag(tcp, "reset", 4) and mine.rst is None:
            mine.rst = at
        if http:
            stream.http.append((at, src, http))  # type: ignore[arg-type]
        if "tls" in layers or "ssl" in layers:
            stream.tls = True
            stream.sni = stream.sni or _one(layers.get("tls") or {}, "tls.handshake.extensions_server_name")
        stream.h2 = stream.h2 or "http2" in layers
    if not usable:
        raise CaptureError("This JSON list holds no tshark packets. Create it with: tshark -r capture.pcap -T json")
    for number, stream in streams.items():
        both = sides[number]
        if not stream.client:
            # No handshake and nothing readable: the service usually has the lower port.
            names = sorted(both, key=lambda name: _int(name.rsplit("|", 1)[-1]))
            stream.server, stream.client = names[0], names[-1]
        stream.up, stream.down = both[stream.client], both[stream.server]
        stream.up.close_gaps()
        stream.down.close_gaps()
        stream.http = [(at, src == stream.client, layer) for at, src, layer in stream.http]  # type: ignore[comparison-overlap]
    return list(streams.values())


# ---- HTTP/1 from the reassembled bytes -------------------------------------------------------------

@dataclass
class Message:
    start: int
    first: str
    headers: list[tuple[str, str]]
    head_end: int
    pieces: list[tuple[int, bytes]]  # (offset in the stream, body bytes)
    end: int
    complete: bool
    framing: str = "content-length"
    declared: int | None = None

    def get(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name), "")


def _message(data: bytes, start: int, *, response: bool, no_body: bool = False) -> Message | None:
    """One HTTP message, complete or not. None when even its headers are incomplete or are not HTTP."""
    match = re.compile(rb"\r?\n\r?\n").search(data, start)
    if not match:
        return None
    lines = data[start:match.start()].decode("latin-1").replace("\r\n", "\n").split("\n")
    if response != lines[0].startswith("HTTP/1.") or len(lines[0].split(" ")) < 2:
        return None
    headers = [(k.strip(), v.strip()) for k, _, v in (line.partition(":") for line in lines[1:]) if k.strip()]
    msg = Message(start, lines[0], headers, match.end(), [], match.end(), True)
    length = msg.get("content-length")
    if no_body:
        return msg
    if "chunked" in msg.get("transfer-encoding").lower():
        msg.framing = "chunked"
        _dechunk(data, msg)
    elif length.isascii() and length.isdigit():
        msg.declared = int(length)
        msg.end = min(len(data), msg.head_end + msg.declared)
        msg.complete = msg.end == msg.head_end + msg.declared
        msg.pieces = [(msg.head_end, data[msg.head_end:msg.end])]
    elif response:
        msg.framing, msg.end, msg.complete = "close", len(data), False
        msg.pieces = [(msg.head_end, data[msg.head_end:])]
    return msg


def _dechunk(data: bytes, msg: Message) -> None:
    at, msg.complete = msg.head_end, False
    while True:
        line_end = data.find(b"\n", at)
        if line_end < 0:
            break
        size_text = data[at:line_end].split(b";")[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,15}", size_text):
            break
        size, at = int(size_text, 16), line_end + 1
        if size == 0:
            while (line_end := data.find(b"\n", at)) >= 0:  # trailers, then an empty line
                line, at = data[at:line_end].strip(), line_end + 1
                if not line:
                    msg.complete, msg.end = True, at
                    return
            break
        msg.pieces.append((at, data[at:at + size]))
        if at + size > len(data):
            break
        at += size
        at += 2 if data[at:at + 2] == b"\r\n" else 1 if data[at:at + 1] == b"\n" else 0
    msg.end = len(data)


def _paced(pieces: list[tuple[int, bytes]], side: Side, origin: float) -> list[ChunkEvent]:
    """Cut the body where the network did, with the wait before each part."""
    parts: list[tuple[int, bytearray]] = []
    for offset, data in pieces:
        done, i = 0, bisect_right(side.arrivals, (offset, float("inf")))
        while done < len(data) and i < len(side.arrivals):
            end, at = side.arrivals[i]
            part = data[done:end - offset]
            i += 1
            ms = max(0, round(at - origin))
            if parts and parts[-1][0] == ms:
                parts[-1][1].extend(part)
            else:
                parts.append((ms, bytearray(part)))
            done += len(part)
    chunks, clock = [], 0
    for ms, data in parts:
        chunks.append(ChunkEvent.of(bytes(data), ms - clock))
        clock = max(clock, ms)
    return chunks


def _from_bytes(stream: Stream) -> list[Exchange]:
    up, down = bytes(stream.up.data), bytes(stream.down.data)
    out: list[Exchange] = []
    asked = answered = 0
    while asked < len(up):
        req = _message(up, asked, response=False)
        if req is None:
            break
        asked = req.end
        method, _, target = req.first.partition(" ")
        target = target.rsplit(" ", 1)[0]
        sent, begun = stream.up.time_of(max(req.start, req.end - 1)), stream.up.time_of(req.start)
        res = _message(down, answered, response=True, no_body=method == "HEAD")
        interim = 0
        while res and re.match(r"HTTP/1\.\d 1\d\d", res.first):
            if res.first.split(" ")[1] == "101":
                return out  # another protocol from here on
            interim, answered = interim + 1, res.head_end
            res = _message(down, answered, response=True, no_body=method == "HEAD")
        if res and res.first.split(" ")[1] in ("204", "304"):
            res.pieces, res.end, res.complete, res.declared = [], res.head_end, True, None
        exchange = _base(stream, method, target, req.get("host"), begun)
        exchange.request.headers = req.headers
        exchange.request.body_b64 = base64.b64encode(b"".join(p for _, p in req.pieces)).decode()
        if interim:
            exchange.notes.append("The server first sent an interim 1xx answer, which is not replayed.")
        if res is None:
            _no_answer(exchange, stream, sent, partial=len(down) > answered)
            out.append(exchange)
            break
        first = stream.down.time_of(res.start)
        _, status, *reason = res.first.split(" ", 2)
        exchange.status, exchange.reason = _int(status, 200), reason[0] if reason else ""
        exchange.headers = [(k, v) for k, v in res.headers if k.lower() not in FRAMING_HEADERS]
        exchange.ttfb_ms = max(0, round(first - sent))
        exchange.chunks = _paced(res.pieces, stream.down, first)
        exchange.framing = res.framing  # type: ignore[assignment]
        exchange.close = res.get("connection").lower() == "close"
        if method == "HEAD" and res.get("content-length").isdigit():
            exchange.declared_length = int(res.get("content-length"))
        ended = stream.down.time_of(max(res.start, res.end - 1))
        if not res.complete:
            _ending(exchange, stream, res, ended)
        _wire(exchange, stream, begun, ended)
        if stream.down.missing:
            exchange.notes.append(f"The capture lacks {stream.down.missing} bytes of this connection; zeros stand in.")
        out.append(exchange)
        answered = res.end
        if not res.complete:
            break
    return out


def _base(stream: Stream, method: str, target: str, host: str, at: float) -> Exchange:
    scheme = "https" if stream.tls else "http"
    absolute = re.match(r"https?://", target, re.I)
    host = host or stream.server.replace("|", ":")
    url = target if absolute else f"{scheme}://{host}{target if target.startswith('/') else '/' + target}"
    matcher = Matcher(method=method, path=path_of(url))
    return Exchange(id="x", matcher=matcher, request=RecordedRequest(url=url), started_ms=max(0, round(at)))


def _wire(exchange: Exchange, stream: Stream, begun: float, ended: float) -> None:
    count = lambda times: sum(begun <= t <= ended for t in times)  # noqa: E731
    exchange.wire = WireStats(retransmits=count(stream.down.retransmits) + count(stream.up.retransmits),
                              out_of_order=count(stream.down.out_of_order))


def _no_answer(exchange: Exchange, stream: Stream, sent: float, partial: bool) -> None:
    """The request went out and no complete status line and headers came back."""
    down, up = stream.down, stream.up
    if partial:
        exchange.notes.append("Part of the response headers arrived before the connection ended; they are not replayed.")
    ends = [(t, who) for t, who in ((down.rst, "rst"), (down.fin, "fin"), (up.rst, "client"), (up.fin, "client"))
            if t is not None and t >= sent]
    at, who = min(ends, default=(stream.last, "open"))
    waited = max(0, round(at - sent))
    _wire(exchange, stream, sent, at)
    if who in ("rst", "fin"):
        exchange.ttfb_ms = waited
        exchange.fault = FaultEvent(kind=FaultKind.rst_before_headers if who == "rst" else FaultKind.close_before_headers)
    else:
        exchange.fault = FaultEvent(kind=FaultKind.hang_timeout, hang_ms=waited + HANG_MARGIN_MS)
        ending = "the client gave up" if who == "client" else "the capture ended"
        exchange.notes.append(f"No answer for {waited} ms, when {ending}. The replay holds {HANG_MARGIN_MS} ms longer.")


def _ending(exchange: Exchange, stream: Stream, res: Message, ended: float) -> None:
    """The body did not finish, or its end is marked only by the connection closing."""
    down, up = stream.down, stream.up
    size = sum(len(p) for _, p in res.pieces)
    never = float("inf")
    client_left = min(never if t is None else t for t in (up.rst, up.fin))
    if down.rst is not None and down.rst <= client_left:
        kind, at = FaultKind.rst_mid_body, down.rst
    elif down.fin is not None and down.fin <= client_left and res.framing != "close":
        kind, at = FaultKind.truncate_body, down.fin
    else:
        if down.fin is None:
            exchange.notes.append(CUT)
            if res.framing == "close":
                exchange.framing = "content-length"
        return
    exchange.fault = FaultEvent(kind=kind, after_bytes=size, delay_ms=max(0, round(at - ended)))
    exchange.declared_length = res.declared


# ---- HTTP from tshark's own fields -----------------------------------------------------------------

def _file_data(layer: dict) -> bytes:
    """Wireshark 4 writes hex, older versions write text. The length tells which when both would do."""
    text = _one(layer, "http.file_data")
    if not text:
        return b""
    if HEX.match(text):
        length = _int(_one(layer, "http.content_length") or _one(layer, "http.content_length_header"), -1)
        if ":" in text or length != len(text):
            return _hex(text)
    return text.encode("utf-8", "surrogatepass")


def _lines(layer: dict, name: str) -> list[tuple[str, str]]:
    pairs = (str(line).strip().partition(":") for line in _all(layer, name) if isinstance(line, str))
    return [(k.strip(), v.strip()) for k, _, v in pairs if k.strip()]


def _from_fields(stream: Stream) -> list[Exchange]:
    out: list[Exchange] = []
    pending: list[tuple[float, Exchange]] = []
    used = 0.0
    for at, from_client, layer in stream.http:
        method, code = _one(layer, "http.request.method"), _one(layer, "http.response.code")
        if from_client and method:
            target = _one(layer, "http.request.uri") or "/"
            exchange = _base(stream, method, target, _one(layer, "http.host").strip(), at)
            exchange.request.headers = _lines(layer, "http.request.line")
            exchange.request.body_b64 = base64.b64encode(_file_data(layer)).decode()
            pending.append((at, exchange))
        elif not from_client and code and _int(code) >= 200 and pending:
            sent, exchange = pending.pop(0)
            headers = _lines(layer, "http.response.line")
            exchange.status, exchange.reason = _int(code, 200), _one(layer, "http.response.phrase")
            encoded = any(k.lower() == "content-encoding" for k, _ in headers)
            drop = FRAMING_HEADERS | ({"content-encoding"} if encoded else set())
            exchange.headers = [(k, v) for k, v in headers if k.lower() not in drop]
            if any(k.lower() == "transfer-encoding" and "chunked" in v.lower() for k, v in headers):
                exchange.framing = "chunked"
            # tshark shows the response at its last packet; the packets before it carried it.
            carried = [(t, n) for t, n in stream.down.segments if max(sent, used) < t <= at] or [(at, 1)]
            exchange.ttfb_ms = max(0, round(carried[0][0] - sent))
            exchange.chunks = _spread(_file_data(layer), carried)
            _wire(exchange, stream, sent, at)
            out.append(exchange)
            used = at
    for n, (sent, exchange) in enumerate(pending):
        if n == 0:
            unread = sum(size for t, size in stream.down.segments if t > max(sent, used))
            _unread(exchange, stream, sent, max(sent, used), unread) if unread else _no_answer(exchange, stream, sent, False)
            out.append(exchange)
    return out


def _spread(body: bytes, carried: list[tuple[float, int]]) -> list[ChunkEvent]:
    """Share a body out over the packets that carried it, by their size."""
    total, start = sum(n for _, n in carried), carried[0][0]
    chunks, clock, sent, seen = [], 0, 0, 0
    for at, size in carried:
        seen += size
        end, ms = len(body) * seen // total, round(at - start)
        if end > sent:
            chunks.append(ChunkEvent.of(body[sent:end], ms - clock))
            sent, clock = end, ms
    return chunks


def _unread(exchange: Exchange, stream: Stream, sent: float, since: float, size: int) -> None:
    """The server sent encrypted bytes, but no response could be read out of them."""
    carried = [(t, n) for t, n in stream.down.segments if t > since]
    exchange.ttfb_ms = max(0, round(carried[0][0] - sent))
    exchange.headers = [("Content-Type", "application/octet-stream")]
    exchange.chunks = _spread(b"#" * size, carried)
    exchange.notes.append(
        f"The status and body could not be read. 200 and {size} placeholder bytes, as many as were seen, stand in."
    )
    last = carried[-1][0]
    if stream.down.rst is not None:
        exchange.fault = FaultEvent(kind=FaultKind.rst_mid_body, after_bytes=size,
                                    delay_ms=max(0, round(stream.down.rst - last)))
    _wire(exchange, stream, sent, last)


def _opaque(stream: Stream) -> list[Exchange]:
    """TLS without keys. Worth replaying only when the server reset it."""
    if stream.down.rst is None or not stream.up.segments:
        return []
    sent = [t for t, _ in stream.up.segments if t <= stream.down.rst]
    if not sent:
        return []
    exchange = _base(stream, "GET", "/", stream.sni, sent[-1])
    exchange.matcher = Matcher(method="*", path="/**")
    size = sum(n for t, n in stream.down.segments if t > sent[-1])
    if size:
        _unread(exchange, stream, sent[-1], sent[-1], size)
    else:
        _no_answer(exchange, stream, sent[-1], False)
    exchange.notes.append("This connection was encrypted, so its method and path are unknown: it matches every "
                          "request. Set them if you know them.")
    return [exchange]


# ---- all of it -------------------------------------------------------------------------------------

def parse(frames: list, name: str = "capture") -> ReplaySession:
    session = ReplaySession(name=name)
    ignored: Counter[str] = Counter()
    for stream in _streams(frames):
        if REQUEST.match(bytes(stream.up.data[:16384])):
            found = _from_bytes(stream)
        elif stream.http:
            found = _from_fields(stream)
        elif stream.tls and not stream.h2:
            found = _opaque(stream)
        else:
            found = []
        session.exchanges += found
        if not found:
            ignored["HTTP/2" if stream.h2 else "encrypted" if stream.tls else "not HTTP"] += 1
    if ignored["HTTP/2"]:
        session.warnings.append(f"Left out {ignored['HTTP/2']} HTTP/2 connection(s). Export those calls as a .har instead.")
    if ignored["encrypted"]:
        session.warnings.append(
            f"Left out {ignored['encrypted']} encrypted connection(s) without a reset. To see inside, give tshark the "
            "TLS keys: tshark -r capture.pcap -o tls.keylog_file:keys.log -T json"
        )
    if ignored["not HTTP"]:
        session.warnings.append(f"Left out {ignored['not HTTP']} TCP connection(s) that did not carry HTTP.")
    if not session.exchanges:
        raise CaptureError("No HTTP exchange was found in this capture. " + " ".join(session.warnings))
    return finish(session)
