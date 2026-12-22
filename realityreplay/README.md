# RealityReplay

Turns a network capture into a mock server that misbehaves the same way. WireMock and MSW replay clean
answers. RealityReplay also replays the wait before the first byte, the slow drip of a body, TCP resets,
cut-off bodies, silence, and the retry that finally worked.

The result is one Python file and one JSON file. They need Python 3.9 or later and nothing else.

## Install

Python 3.11 or later:

```bash
pip install -e .
```

## The Studio

```bash
uvicorn realityreplay.server:app --port 8080
```

(or `realityreplay studio`), then open http://127.0.0.1:8080/.

1. Drop a capture on the page, or load one of the two samples.
2. Select a call to change its delays, status, path or ending, such as a reset. Delete background noise;
   the filter and **Delete shown** remove many at once, and **Undo delete** brings them back.
3. Choose what to scrub and the replay mode. **Download replay bundle** gives a zip, and **Copy curl smoke
   test commands** gives one curl per call, each saying what to expect.

The server stores nothing: the page holds the capture until you close it. The page styles itself with
Tailwind from a CDN and looks the same without a network.

### In the F5 Toolkit

The toolkit's **RealityReplay** tab (`/realityreplay`) is this same page, served by the toolkit's backend. There it
loads nothing from other sites, and with logins on only teachers can use it.

## The command line

```bash
realityreplay inspect samples/tcp_reset_storm.json
realityreplay compile samples/flaky_checkout.har -o ./out
python out/replay_server.py --port 9000 --speed 10
```

`compile` also takes `--mode`, `--host NAME` (keep one host), `--keep RULE`, `--scrub-host NAME`,
`--scrub REGEX`, `--no-sanitize`, and `-o bundle.zip`. It accepts an exported `session.json` too, so you can
edit one by hand and build it again.

## Captures

| Format | What is exact | What is not |
|---|---|---|
| `tshark -T json` | Bytes, timing per segment, resets, closes, retransmissions | TLS needs keys, see below |
| `.pcap`, `.pcapng` | The same; needs `tshark` installed | |
| `.har` | Headers, body, first-byte wait, total download time | When each part of the body arrived |

- **HAR drips are made up within the recorded total.** A HAR has only one download time. The body is cut into
  up to 20 parts with slightly uneven gaps, the same every time. HAR bodies are stored uncompressed, so they
  are replayed that way.
- **TLS** can be read when tshark has the keys: `tshark -r c.pcap -o tls.keylog_file:keys.log -T json`, or
  `realityreplay compile c.pcap --keylog keys.log`. Without keys, only connections the server reset are kept,
  with a placeholder body and a rule that matches every request, for you to narrow down.
- **HTTP/2** in a packet capture is not read. Export those calls as a HAR.
- **A hang** that the client gave up on is replayed 5 seconds longer than it was seen, so that your client
  times out first, as it did then.
- **DNS, connect and TLS setup times** are not replayed: your client makes a real connection of its own.

## The replay server

| Option | |
|---|---|
| `--mode per_endpoint` | Each endpoint counts its own calls. After the last recorded call it repeats that one. |
| `--mode strict_sequence` | Calls must come in the recorded order. Anything else gets a 409 that says what was expected. |
| `--speed 10` | Divides every delay by ten. |
| `--loop` | Starts again after the last recorded call. |
| `--tls` | HTTPS, with a self-signed certificate made on first use (or `--cert` and `--key`). |
| `--host`, `--port` | 127.0.0.1 and 9000. |

`POST /__replay/reset` puts every counter back. `GET /__replay/status` shows where each endpoint is.
Answers the server makes up itself carry `X-RealityReplay: control`.

A call is matched by method and path, plus query parameters where the capture has calls that differ only
there. Paths may hold `{id}`, `*` (within a segment) and `**` (anything). Bodies are not compared. In
`session.json` a call can also ask for headers: `"headers": {"X-Beta": "*"}`.

### Endings

| `fault.kind` | What the client sees |
|---|---|
| `none` | A complete response |
| `tcp_rst_before_headers` | A reset instead of an answer |
| `tcp_rst_mid_body` | Headers, `after_bytes` of the body, then a reset |
| `truncate_body` | The same, but an ordinary close before the promised length |
| `hang_timeout` | Nothing for `hang_ms`, then a close |
| `close_before_headers` | A close instead of an answer ("empty reply") |

Before a reset the server waits 30 ms, whatever the speed, because a reset destroys bytes the client has
not received yet.

## Scrubbing

On by default: authorization headers, cookie values, API key headers, bearer tokens, JWTs, secret fields in
URLs and bodies, internal IP addresses and email addresses. Host names and your own patterns can be added.
The same secret always gets the same placeholder, and gzip and deflate bodies are searched too. Where a path
or query rule held a secret it becomes a wildcard, so the real client still matches.

Pattern matching cannot recognise every secret, and Brotli or Zstandard bodies are not searched. Read
`session.json` before you share it. The client's own headers and bodies are never exported.

## Tests

```bash
pip install -e ".[dev]"
python -m pytest
```

They run the exported server as its own process and watch real sockets. The one test that reads a real
`.pcap` is skipped when `tshark` is missing.
