# Changelog

Each release on GitHub has `f5-toolkit-offline.zip` attached: the whole toolkit as static files,
for networks with no internet access (see "Offline copy" in the README).

## Unreleased

- CapacityLens tab (`/capacity`): `tmsh show` snapshots as trends, and when connections, SNAT ports, memory or
  the licensed throughput run out, as a range. With the script that collects the snapshots.
- FailureLab tab (`/failurelab`): take out a server, a box or a data center and see which applications stop and
  where the load goes. Weak points lists what can stop an application alone. The Start page offers it too.
- Gateway API Converter tab (`/gateway-api`): virtual servers, policies and simple iRules as Kubernetes Gateway
  API YAML. It keeps the order of your rules, checks that with made-up requests, and lists what it cannot convert.
- PacketDojo tab (`/dojo`): three short packet traces a day. Find the cause and the packet that proves it, with
  hints, points, a streak, and practice that gets harder. Twenty exercises from LabForge scenarios. Check says
  what is still missing when you have not picked both a cause and a packet.
- CipherLab tab (`/cipherlab`): drop a TLS version or cipher from a client SSL profile and see which of 41
  clients can no longer connect, with the tmsh commands and the way back.
- WAF Tuner tab (`/waf-tuner`): ASM violation logs grouped into likely false positives and attacks, with the
  reasons, and the narrowest exception for each false positive as declarative policy `modifications`.
- CVE Matcher tab (`/cve`): F5 advisories against each box's version, modules and settings, from NVD files you
  download. Known exploited ones first, and the version that clears most. The Start page offers it too.
- RuleTwin tab (`/ruletwin`): run an iRule in the browser on requests you make up, step through it line by
  line in both directions with every variable, and keep tests for it. Data groups, pools and virtual
  servers come from the config.
- CutoverPilot tab (`/cutover`): a maintenance window with commands, checks and a way back for each step.
  Paste the output and it says go, no-go or roll back, with the last moment to turn around. Three
  templates, plans from tmsh commands or from Change review, and a runbook and record in Markdown.
- PostmortemForge tab (`/postmortem`): a first draft of a postmortem from logs, chat, a BlastBoard incident
  or a CutoverPilot window. Every claim points at its evidence, and a list says what is still missing.
- BlastBoard: a blast-radius whiteboard for a P1, as one HTML file (`blastboard/index.html`) and as a tab
  (`/blast`). Paste output from `curl -v`, `tmsh`, `kubectl`, `traceroute`, `mtr`, `netstat` or `ss`, or
  log lines; each paste adds nodes and colours to one dependency graph, with the line behind every colour.
  Root cause candidates, notes, your own nodes and links, a triage log, redaction, and a snapshot,
  Markdown report and JSON to share. Several incidents side by side, and three samples.
- RealityReplay tab (`/realityreplay`): the RealityReplay Studio inside the toolkit, served by the backend, so
  there is no second server to start. The backend keeps nothing, and with logins on only teachers use it.
  The backend needs two more packages (`jinja2` and `python-multipart`); `start.sh` installs them.
- RealityReplay (`realityreplay/`): turns a capture (HAR, `tshark -T json`, pcap or pcapng) into a mock
  server that repeats its timing, drips, resets, cut-off bodies, hangs and retries. The exported
  `replay_server.py` needs only Python. A local Studio page to edit the calls, a privacy scrub that is on
  by default, a command line, `--speed` for CI, HTTPS and two sample captures.
- ProtoDiff tab (`/protodiff`): run ProtoDiff from the toolkit without the command line. Fill in the two
  targets, pick probes and press Run. The backend sends the probes and the matrix fills in live, with
  filters, the side-by-side view and the HTML, Markdown and JSON reports. Only teachers start runs when
  logins are on. The backend image now holds ProtoDiff (it is built from the repository root).
- ProtoDiff (`protodiff/`): a protocol-diff engine for upgrades. It sends 85 benign RFC edge-case
  probes over raw sockets and TLS to a baseline and an upgraded proxy at once, takes out dynamic
  headers, rates each difference MATCH, INFO, WARN or BREAKING with an upgrade risk score, and writes a
  single-file HTML Diff Matrix, JSON and a Markdown summary for the CAB. Exit codes for CI, and a
  demo with two mock versions.
- TraceLesson: turn a network trace (`tshark -T json`, `curl -v` or `--trace-ascii`, packet lines or a
  pcap) into an interactive lesson, as one HTML file (`tracelesson/index.html`) and as a tab. An
  animated sequence diagram, an inspector with layers and bytes, instructor notes, and checkpoints
  made from what went wrong in the trace. Exports a Classroom-only HTML file and a Markdown summary
  with a Mermaid diagram. Three sample lessons and a privacy scrub.
- ChronoPacket reads DNS answers, TCP retransmissions and the packet bytes in `tshark -T json`.
- ChronoPacket: a time-travel debugger for incidents, as one HTML file (`chronopacket/index.html`) and
  as a tab. One playhead over packets, decision logs and the config in force, with the line behind
  each event and inline diffs when the config changes. Three demo incidents, import of common packet
  and log formats, an anonymizer, and a playable HTML file or Markdown summary to share.
- Start page: a capture dropped together with logs or configs can open in ChronoPacket.
- Change review: objects without a partition, such as `security firewall global-rules` and
  `auth user admin`, keep their names in the config after the change. Firewall rules were left out
  of it before.

## 1.3.0

- Packet capture: opens pcap and pcapng files, pairs the client and server side of each connection
  (for certain when the capture has the BIG-IP trailer), and finds silent servers, resets with their
  cause, losses, slow answers and failed TLS handshakes.
- Hardening check: management access, accounts, SNMP, logging, port lockdown and TLS as a checklist
  for an audit, with fix and undo scripts. What is not in the file is never counted as passed.
- Fleet search: an address, name or certificate on every box, the virtual servers and DNS names
  behind it, and what stops if it goes away.
- iRule to policy: simple iRules as local traffic policies, with a script to swap them in and back,
  and the reason why the others stay.
- LTM to NGINX: virtual servers, pools, policies and simple iRules as an nginx.conf, with a list of
  what is not converted.
- LabForge class mode: assign labs or an exam with a due date and watch progress.
- A hosted demo of the browser tools can be built and published by hand; nothing is published by itself.
- Archives: the accounts in a UCS are read for the hardening check, without their password hashes.
- LTM viewer: the tracer follows policies that look at the whole URI.
- LabForge: labs that need an AI provider are easier to read in the catalog.

## 1.2.0

- Change review: what a list of tmsh commands does to a config, how risky it is, a checklist, and a
  script to undo it.
- Ask about a config: questions to an AI with names, addresses and secrets replaced in the browser,
  and everything shown before it is sent. Off by default.
- Nightly check: `npm run nightly` reports only what is new in a folder of configs or archives.
- One-command start: `./start.sh`, with Docker or without, and a `docker-compose.yml`.
- A guided tour with a demo config on the Start page.
- Sanitizer: also replaces names that a config uses but does not define, and certificate chain labels.
- LabForge accounts: teachers and learners with logins, off by default.
- LabForge labs with two BIG-IPs: four HA pair scenarios for Containerlab, EVE-NG and the offline
  bundle, which also open in the HA pair check and the fleet view.
- LabForge practice without a hypervisor: read the broken lab's config in the toolkit, name what is
  wrong and have it checked. Works for all built-in labs.
- LabForge scores and progress, exam mode, and a review after each lab (start, official fix, yours).
- LabForge "My labs": reopen, continue or delete saved labs; the last one comes back after a reload,
  and a deployed lab can be reconnected after a server restart.
- LabForge "Your config": a lab from one of your own virtual servers, with a fault you choose.
- LabForge practice has simulated live state and a simulated console (tmsh list and show, curl, dig,
  openssl, logs). Every built-in lab's simulation is checked against the lab's own verification.
- LabForge self-test: `backend/selftest.py` deploys, fixes and judges labs on a real hypervisor, and
  the connection test also checks what the open lab needs.
- LabForge labs with two or three faults at once, and six APM labs for practice.
- LabForge learning paths, learner names with a class report, and sharing a lab as a file.
- LabForge AI labs are simulated before a learner gets them, and mistakes go back to the model. Labs
  that could not be verified are marked.
- LabForge works with Claude and with local models through Ollama, besides OpenAI and Gemini.
- LabForge can keep verified AI labs in your own catalog, and `backend/ai_quality.py` reports how good
  AI labs are and what they cost, within a spending limit.
- LabForge AI tutor, a check of your explanation in your own words, and a debrief after the lab.
- LabForge labs from a real incident, with names and addresses replaced before anything is sent.
- LabForge catalog: 219 scenarios, 77 of them offline ready.
- Fixed the fix-drill lab: its official fix could not work, because its monitor asked for a page that
  did not exist.
- Accessibility fixes in LabForge: list roles, text contrast and keyboard scrolling.
- Dependencies: Next.js 16.5.2, google-genai 3.10.

## 1.1.0

- AS3 declaration tab: what a declaration would create, AS3 checks, the LTM checks on the result,
  and "As tmsh" into any tab. AS3 files dropped on the Start page open there.
- LabForge: "Open in the toolkit" reads a deployed lab BIG-IP's config and live state (read-only,
  `GET /api/labs/{id}/bigip-config`) into the health report and the other tabs.
- The older tool pages use the shared page code too (toast, save, drop, export menu).
- Dependabot for npm, pip and Actions; CodeQL scanning; SECURITY.md.
- AS3 "Compare": what the next deployment would create, remove or set back on a BIG-IP, from its
  running config, including changes made by hand.
- LabForge config snapshots: record a lab BIG-IP's config while someone works on it and replay
  it in Drift over time.
- "Why this matters" explanations on findings in every tab.
- SSL report "Renewals": certificates expiring soon, where they are set, and scripts to make keys and
  CSRs on the BIG-IP, swap in the signed certificates, and undo.
- Health report ticket exports: CSV for Jira, ServiceNow or plain, with stable ids.
- Fleet view: many BIG-IPs on one page, with HA pairs checked, VIP clashes, certificates renewed on
  one box only, versions, and fleet-wide CSV and ticket exports.
- Fleet view: settings that differ between boxes (iRules, profiles, monitors and more, as diffs), a
  certificate renewal plan for the whole fleet with each box's scripts, and "Save this fleet" to
  compare with another day (a summary kept in the browser, not the configs).
- LabForge: "Fleet view (N BIG-IPs)" opens every BIG-IP of a lab in the fleet view
  (`GET /api/labs/{id}/bigip-configs`, read-only).
- Hardening after CodeQL: lab spec targets, images and names are validated before they reach a
  shell or the disk; fix script and handover Markdown escaping fixed. The containerlab preflight
  checks the BIG-IP image without a shell and accepts only Docker image names.
- Dependencies: Tailwind 4.3.5, lucide-react 1.92, google-genai 3.9, pydantic 2.14, pytest 9.2 and
  others; Node's types follow Node 24.

## 1.0.0

The first tagged version.

- **Understand**: LTM viewer and connection tracer, GTM viewer and resolver, APM visualizer,
  network view with route lookup, AFM firewall viewer with flow test, WAF policy viewer, SSL
  report, iRule analyzer, NginxLens.
- **Troubleshoot**: path tracer, HA pair check, log timeline, config diff, drift over time.
- **Change**: upgrade readiness, fix commands (tmsh fix and undo scripts), tmsh to AS3
  converter, LabForge AI labs (152 scenarios, 34 offline ready, including fix-drill).
- **Share**: handover report (print, PDF, HTML, Markdown), sanitizer.
- Start page that opens any file, UCS or qkview in the right tool; health report across all
  checks; live state from tmsh show output; grouped navigation with a Cmd/Ctrl-K switcher;
  offline copy; CI with unit tests, lint, built-page freshness and the backend suite.
- Browser tests, accessibility checks and fixes, shared page code, remember on this device, DNS end
  to end, large-config speedups and this release workflow:
  - Browser tests (Playwright) for the shell, the Start page flows, every tab and the shared page
    plumbing, run in CI; accessibility checks (axe-core) on every tab, with fixes for names,
    contrast, keyboard access to scroll areas and target sizes.
  - Shared page code for the newer tool pages (`tools/shared/page.js`).
  - Remember on this device (off by default): the config shared between tabs survives a reload,
    kept only in this browser's IndexedDB, with "Forget it now".
  - DNS end to end: resolve a name the way BIG-IP DNS would and follow each answer to the LTM
    virtual server and pool behind it, with live state.
  - Large configs: LTM models are cached per page and virtual servers indexed by address, so a
    10,000 virtual server config runs through every model in seconds (`node tools/bench.mjs`);
    config boxes show only the start of files over 1 MB, so the heaviest pages draw in under 4 s.
  - A release workflow that attaches the offline copy to each GitHub release.
