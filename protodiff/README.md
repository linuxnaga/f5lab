# ProtoDiff

A "Protocol-Diff" engine for firmware and OS upgrades: visual regression testing for load balancers,
reverse proxies, WAFs, Kubernetes ingress controllers and API gateways.

An upgrade from version A to version B often changes how a box handles edge-case HTTP framing, header
normalization, TLS negotiation or malformed input, and the release notes rarely say so. ProtoDiff sends
the same corpus of benign RFC edge-case probes to **Target A** (current, the baseline) and **Target B**
(staging, upgraded) at the same moment. It compares what comes back on the wire and writes a **Behavioral
Diff Matrix** that rates every difference, before the maintenance window.

```
protodiff/
├── pyproject.toml
├── corpus/                      the probes, as YAML (85 of them)
│   ├── http_framing.yaml        duplicate Host / Content-Length / X-Forwarded-For, casing, obs-fold, long lines, chunked
│   ├── uri_paths.yaml           dot-segments, //, %2f / %2F / %2e%2e, duplicate query keys, ; and # in paths
│   ├── methods_connection.yaml  HEAD, OPTIONS *, unknown methods, Expect: 100-continue, keep-alive, pipelining, stalls
│   └── tls_alpn.yaml            TLS 1.2 / 1.3, cipher choice, ALPN (h2, http/1.1, unknown), missing and wrong SNI
├── protodiff/
│   ├── cli.py                   protodiff run | list | validate
│   ├── corpus.py                loading the YAML and turning templates into exact bytes
│   ├── prober.py                raw asyncio sockets and TLS handshakes, a lenient response parser
│   ├── normalizer.py            taking out Date, ETag, request ids, cookie values and other noise
│   ├── differ.py                comparing A with B and rating each difference
│   ├── engine.py                running the corpus with a concurrency cap and a rate limit
│   ├── reporter.py              HTML, JSON and Markdown output
│   ├── report_template.html     the single-file Diff Matrix
│   └── models.py                pydantic models
├── demo/mock_targets.py         a baseline v1.0 and an upgraded v2.0 with planted regressions
└── tests/                       pytest
```

## In the F5 Toolkit (no command line)

The toolkit has a **ProtoDiff** tab (`/protodiff`, under Change). Fill in the two targets, tick the probe
categories or pick probes one by one, and press **Run**.

- The matrix fills in while the probes run, with the score, the counts, filters, search, and the same
  side-by-side view as the report.
- **Report (.html)**, **Markdown**, **JSON** and **Copy CAB summary** give you the files for the change ticket.

The probes are sent from the toolkit's backend: a browser page cannot open raw connections or make its own
TLS handshakes. The tab works wherever the toolkit's backend runs (`./start.sh` or `docker compose up`).

- **Inside Docker,** `127.0.0.1` is the backend's container. Use `host.docker.internal` for a system on the
  same computer, and real addresses for the rest.
- **Who can run:** with logins on, only teachers start runs. Learners can see their own runs, and only
  pages of the toolkit may start one.
- **Load limits:** the backend caps each run at 16 probes in flight, 100 connections a second and a
  15-second timeout. At most two runs go at once.
- **Keeping runs:** runs are kept in memory until the backend restarts, so download the report to keep it.

## Install

The command-line tool below does the same from a terminal, and in CI.

Python 3.11 or later.

```bash
cd protodiff
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
protodiff --version
```

The only dependencies are `pyyaml`, `pydantic` and `rich`.

## Demo in one command

```bash
python demo/mock_targets.py --report protodiff_report.html
open protodiff_report.html        # or xdg-open, or double-click it
```

This starts two mock proxies, runs every probe against both, writes the report and stops. It takes
about five seconds. Or keep the mocks running and use the CLI as you would against real boxes:

```bash
python demo/mock_targets.py       # terminal 1: 127.0.0.1:9001 (v1.0), :9002 (v2.0), TLS on :9443 and :9444

protodiff run \
  --target-a 127.0.0.1:9001 --tls-a 127.0.0.1:9443 --label-a "v1.0 baseline" \
  --target-b 127.0.0.1:9002 --tls-b 127.0.0.1:9444 --label-b "v2.0 upgraded" \
  --sni app.protodiff.test --rps 100 --out protodiff_report.html
```

v2.0 has the kind of quiet changes an upgrade brings. ProtoDiff finds each of them:

| v2.0 change | Probes | Rated |
|---|---|---|
| Refuses duplicate query parameters with 400 | `uri-dup-query` | BREAKING |
| Stops merging `//` and decoding `%2f`; refuses `%2e%2e`, `;` path parameters and `#` | `uri-double-slash`, `uri-encoded-*`, `uri-semicolon-param`, `uri-fragment` | BREAKING |
| Refuses whitespace before a colon, folded headers, header lines over 8 KB | `hf-ws-before-colon`, `hf-obs-fold`, `hf-long-header-8k` | BREAKING |
| Drops the `X-Upstream-Pool` header on `/api` | `m-post-json` and others | WARN |
| Closes the connection after a POST instead of keeping it alive | `m-keepalive-post` | WARN |
| No `100 Continue`; absolute redirects; 301 on a trailing slash | `m-expect-continue`, `uri-redirect-target`, `uri-trailing-slash` | WARN |
| Answers a stalled request with 408 instead of waiting | `m-partial-line` | WARN |
| Drops h2 from ALPN, drops CBC ciphers, needs the right SNI | `alpn-h2-*`, `tls12-cbc-only`, `sni-*` | BREAKING |
| Prefers ChaCha20 over AES-GCM | `tls12-cipher-order` | WARN |
| New `Server` banner | most probes | INFO |

The TLS part of the demo needs the `openssl` command, which makes a throwaway certificate in a temporary
folder. Without it the TLS ports stay closed and those probes are listed as skipped.

## Running it against real targets

```bash
protodiff run --target-a https://lb-prod.example.net --target-b https://lb-staging.example.net \
  --host-header shop.example.net --label-a "BIG-IP 17.1.1" --label-b "BIG-IP 17.5.0" \
  --json results.json --markdown cab.md
```

- **Targets** can be `host:port`, `http://host[:port]` or `https://host[:port]`. With `https://`, the HTTP
  probes go over TLS and the TLS probes use the same address. Use `--tls-a` and `--tls-b` when TLS lives
  somewhere else. Without any TLS address the TLS probes are skipped.
- **`--host-header`** sets the `Host` header (`{{host}}` in the templates), and `--sni` sets the TLS server
  name. Point both targets at the same virtual server or route, or the differences will be about content.
- **Load:** `--concurrency` (default 4) caps the probes in flight, and each probe opens one connection to A
  and one to B at the same moment. `--rps` (default 10) caps new connections per second over both
  targets. `--timeout` (default 5 s) bounds each answer, and the stall probes use 2.5 s.
- **Choosing probes:** `--category routing`, `--probe 'uri-*'`, `--exclude m-partial-line`.
  `protodiff list` shows them all, and `protodiff validate` checks the corpus files.

### Noise

The normalizer leaves out headers that change on every request:

- Date, Age, Last-Modified, ETag and Expires
- Server-Timing, X-Request-Id and other trace ids, CF-Ray, X-Runtime
- the value of each Set-Cookie (the cookie name and attributes are still compared)

A different `Server`, `Via` or `X-Powered-By` shows as INFO.

| Option | Effect |
|---|---|
| `--ignore-header X-Edge-Node` | ignore one more header (repeat it for more) |
| `--ignore-regex 'x-trace-.*'` | ignore headers whose name matches |
| `--body-mask '"ts":\s*\d+'` | mask parts of bodies before comparing |
| `--header-case strict` | report header names that only changed case |
| `--no-default-ignores` | compare everything |

### Severity

| Severity | Meaning |
|---|---|
| MATCH | the same once noise is taken out |
| INFO | cosmetic: Server banner, reason phrase wording, header order or casing, a header added |
| WARN | drift to review: a header dropped or changed, another status in the same class, a redirect target, a 1xx missing, TLS version or cipher, keep-alive became close, a different body, B now answering where A hung |
| BREAKING | one side serves and the other refuses (2xx/3xx against 4xx/5xx, 403 against 200), an answer against a reset, timeout or silent close, a handshake that fails on B, h2 no longer negotiated |
| SKIP | the probe could not run: no TLS address, or this machine's TLS library will not offer what it asks for |

**Upgrade Risk Score** (0 to 100) weighs each probe by its `risk_weight` (low 1, medium 2, high 3). A
BREAKING result counts fully, WARN 0.35 and INFO 0.05. The labels are Low under 10, Moderate under 30,
High under 60, and Critical above.

### The report

`protodiff_report.html` is one file with the data inside. Attach it to a CAB ticket and it opens from disk.

- **Summary:** score, counts and a bar per category.
- **Filters:** by severity, by category, and a search over probe id, title, RFC and field.
- **Rows:** click one to see the field-by-field differences, the exact bytes sent, and A and B side by
  side, with every differing line marked. The raw bytes received are one more click away.
- **CAB export:** "Copy CAB summary" puts a Markdown table of every BREAKING and WARN probe on the
  clipboard, for Jira or ServiceNow. `--markdown cab.md` writes the same table to a file.

Tailwind is loaded from jsDelivr, pinned by version and checksum, when there is a network. The page has its
own styles, so it reads the same without one. It makes no other requests, and it puts everything a target
sent into the page as text, never as HTML.

## Writing probes

Add a `.yaml` file to `corpus/`, or point `--corpus` at your own folder. Every `.yaml` under it is
loaded, and ids must be unique.

```yaml
defaults:
  category: routing          # http_framing | routing | methods | tls
  transport: raw_http
probes:
  - id: uri-tilde-home
    title: Tilde in the first path segment
    rfc_ref: RFC 3986 §2.3
    risk_weight: medium      # low | medium | high
    payload: |
      GET /~admin/health HTTP/1.1
      Host: {{host}}
    compare_fields: [status_code, headers, body_hash, connection_action]
```

**Payload tokens:**

| Token | Becomes |
|---|---|
| `{{host}}` | the Host value |
| `{{hostname}}`, `{{port}}` | the target's address |
| `{{CRLF}}` `{{CR}}` `{{LF}}` `{{SP}}` `{{TAB}}` | exact bytes |
| `{{hex:c3a9}}` | raw bytes from hex |
| `{{repeat:4000:a}}` | the text 4000 times; inside it, `\r`, `\n` and `\t` are control characters |
| `{{content_length}}` | the length of the body sent |

**Line breaks:** with the default `line_endings: crlf`, each line break becomes CRLF.

- A payload with no empty line gets one at the end, so a plain request needs nothing more.
- A body ends exactly where its text ends. Finish a chunked body with `0{{CRLF}}{{CRLF}}`.
- With `line_endings: raw`, nothing is added: write every byte with tokens, for bare LFs or a request
  cut off mid-line.

**Other fields:**

- `payload_second` with `send_after_ms` sends a second part later, for `Expect: 100-continue` or a slow body.
- `timeout` shortens the wait for that probe.
- `notes` explains the probe in the report.

**TLS probes** use `transport: tls` and a `tls:` block:

```yaml
  - id: tls12-ecdsa-only
    category: tls
    transport: tls
    title: Only ECDSA suites offered over TLS 1.2
    rfc_ref: RFC 8422
    tls: { max_version: TLSv1.2, ciphers: "ECDHE-ECDSA-AES128-GCM-SHA256", alpn: [h2, http/1.1], sni: default }
    compare_fields: [tls_version, cipher, alpn, tls_alert, certificate]
```

`sni` is `default` (the target's name), `none`, `mismatch`, or a literal name. A TLS probe with a
`payload` also sends that request after the handshake and compares the answer.

**Compare fields:** `status_code`, `reason_phrase`, `http_version`, `headers`, `body_hash`,
`connection_action`, `tls_version`, `cipher`, `alpn`, `tls_alert` and `certificate`.

Keep probes benign. Each is one connection with one small request (two when pipelining), and none
tries an exploit or a flood.

## In CI/CD

`protodiff run` exits with:

| Code | Meaning |
|---|---|
| `0` | nothing at or above `--fail-on` |
| `1` | a difference at or above `--fail-on` (default `breaking`; `warn`, `info` and `none` also work) |
| `2` | bad arguments or a broken corpus |
| `3` | a target cannot be reached |

```yaml
# GitHub Actions: compare staging with production before the change window
- run: pip install ./protodiff
- run: >
    protodiff run --target-a https://lb-prod.internal --target-b https://lb-staging.internal
    --host-header shop.example.net --fail-on breaking --quiet
    --out protodiff_report.html --json protodiff.json --markdown protodiff.md
- if: always()
  uses: actions/upload-artifact@v7
  with: { name: protodiff-report, path: "protodiff_report.html\nprotodiff.json\nprotodiff.md" }
```

## Tests

```bash
python -m pytest -q
```

The suite covers four areas:

- **Corpus loading and templates:** loading the YAML and turning templates into exact bytes.
- **The prober:** against tiny servers that keep the connection, close it, reset it, hang or say nothing.
- **Every rating rule:** each MATCH, INFO, WARN, BREAKING and SKIP case.
- **The whole demo:** every planted regression is found, a target cannot inject markup into the
  report, and the exit codes are right.
