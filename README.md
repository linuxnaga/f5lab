# F5 LabForge AI

LabForge uses an LLM to design realistic, solvable F5 BIG-IP troubleshooting labs and deploys them to the hypervisor you pick: Containerlab, EVE-NG, Proxmox VE, AWS, or an offline ZIP bundle. Every lab has a single hidden root cause, a problem ticket, three progressive hints, and deterministic verification checks that pass once the learner fixes the fault.

## Directory tree

```
.
├── backend/                         FastAPI service (Python 3.11+)
│   ├── main.py                      App entry point (uvicorn main:app)
│   ├── api/routes.py                REST routes + /ws/labs/{id}/console WebSocket
│   ├── models/
│   │   ├── lab_spec.py              CanonicalLabSpec and friends (Pydantic v2)
│   │   └── deployment.py            Hypervisor connection, preflight, deployment, verification models
│   ├── adapters/
│   │   ├── base.py                  HypervisorAdapter ABC, BIG-IP onboarding (DO/AS3), verify_solution
│   │   ├── containerlab.py          .clab.yml compiler, netem, local or SSH execution
│   │   ├── eveng.py                 EVE-NG REST API driver
│   │   ├── terraform.py             Proxmox / AWS via infra/terraform modules
│   │   └── bundle.py                Offline ZIP packager (clab, tfvars, DO, AS3, verify.sh, guide)
│   ├── services/
│   │   ├── ai_generator.py          Prompts, and the 3-attempt loop that validates, simulates and has mistakes repaired
│   │   ├── llm.py, llm_claude.py    OpenAI, Gemini, Ollama and Claude behind one interface
│   │   ├── tutor.py                 Tutor, reasoning check and debrief, with a guard on the answer
│   │   ├── incident.py              Replaces names and addresses in an incident
│   │   ├── own_catalog.py           AI labs you kept
│   │   ├── validators.py            jsonschema validation + addressing consistency checks
│   │   ├── scenario_library.py      77 fully built, pre-validated fault scenarios (offline provider + few-shot example)
│   │   ├── scenario_catalog.py      219-entry browsable catalog (offline templates + LLM fault briefs)
│   │   ├── ha_scenarios.py          The labs with two BIG-IPs
│   │   ├── more_labs.py, apm_labs.py  More DNS, WAF, AFM and multi-fault labs; APM labs for practice
│   │   ├── simulator.py             What a lab does on the wire, worked out from its configuration
│   │   ├── lab_console.py           The simulated console (no command is ever run)
│   │   ├── paths.py, learners.py    Learning paths; names that keep results apart
│   │   ├── sharing.py               A lab as a file, and back
│   │   ├── lab_state.py             A lab, broken or fixed, as the tmsh config of each BIG-IP (no deployment)
│   │   ├── diagnosis.py             Checks a diagnosis against what the official fix changes
│   │   ├── own_config.py            A lab from one virtual server of your own config
│   │   ├── scoring.py, exams.py     Scores, progress and exam mode
│   │   ├── assignments.py           Class mode: work with a due date, and who is where
│   │   ├── orchestrator.py          Provision → onboard → backend fault → ready; verify; teardown
│   │   ├── console.py               SSH / docker-exec PTY bridged to xterm.js
│   │   ├── lab_store.py             Disk persistence for specs and deployment state
│   │   └── remote.py                Local / asyncssh command runner
│   ├── schemas/                     Bundled AS3 and DO JSON schemas used for validation
│   └── tests/                       pytest suite
├── frontend/                        Next.js (App Router, TypeScript, Tailwind, Lucide, xterm.js)
│   └── src/
│       ├── app/                     Routes: / (Start), /health, /labs (LabForge), /apm, /ltm, /gtm, /waf, /ssl, /irule, /diff, /as3, /logs, /nginx
│       ├── components/              ToolkitShell (tabs), LabForge, ScenarioComposer, HypervisorSelector, TopologyView, ConfigViewer, LabWorkspace, WebTerminal
│       └── lib/                     API client and shared types
├── protodiff/                       ProtoDiff: diff how two versions of a proxy answer RFC edge cases (own README)
├── realityreplay/                   RealityReplay: turn a capture into a mock server with its delays, resets and retries (own README)
└── infra/terraform/
    ├── proxmox/                     bpg/proxmox module (bridges, BIG-IP clone, cloud-init Linux VMs)
    └── aws/                         VPC, subnets, ENIs, BIG-IP Marketplace AMI, Ubuntu client/backend
```

## Quick start

```bash
./start.sh            # then open http://localhost:3000
```

It uses Docker when Docker is running, and otherwise Python 3.11+ and Node 22.18+ on this computer (`--docker` and `--local` choose). Both programs listen on this computer only. If port 3000 or 8005 is in use it says so and stops; with `--local` you can choose others: `F5_PORT=3001 F5_API_PORT=8006 ./start.sh --local`. With Docker, `docker compose up --build` does the same, labs are kept in the `labforge-data` volume, and settings come from `backend/.env`. The container has no Terraform and cannot reach Containerlab on the same machine, so to deploy labs on Proxmox, AWS or local Containerlab start the backend without Docker.

New here? "Take the tour" on the Start page goes through six steps with a demo config.

By hand, for development:

```bash
# Backend
cd backend
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -r requirements-dev.txt
cp .env.example .env            # add an AI provider (optional, see "AI providers")
python -m pytest
python -m uvicorn main:app --env-file .env --port 8005

# Frontend (second terminal)
cd frontend
npm install
cp .env.example .env.local      # optional: leave NEXT_PUBLIC_API_BASE empty to use port 8005 on the same host
npm run dev                     # http://localhost:3000
```

## Tests and CI

```bash
cd frontend
npm test              # every tool's test suite (test:* scripts), with a summary
npm run build:tools   # rebuild every page in public/tools from its sources
npm run lint
npm run build         # Next.js build, which also type-checks
npm run build:offline # static copy for networks with no internet: out/f5-toolkit-offline(.zip)
npx playwright install chromium   # once, for the browser tests
npm run e2e           # browser tests and accessibility checks (after npm run build)
node tools/bench.mjs 10000        # how long each tool's model takes on a big generated config

cd ../backend
python -m pytest      # backend suite

cd ../protodiff
pip install -e ".[dev]" && python -m pytest   # ProtoDiff (see protodiff/README.md)

cd ../realityreplay
pip install -e ".[dev]" && python -m pytest   # RealityReplay (see realityreplay/README.md)
```

`npm test` and `npm run build:tools` read the `test:*` and `build:*` scripts from `frontend/package.json`, so a new tool's scripts are picked up automatically. The tool tests import TypeScript directly, which needs Node 22.18 or later (CI uses Node 24).

`.github/workflows/ci.yml` runs on every push to `main` and every pull request:

- **Frontend job**: tool tests, lint, a check that `frontend/public/tools` matches its sources (it rebuilds the pages and fails if anything changed, so commit the output of `npm run build:tools`), the Next.js build, browser tests (Playwright: the shell, every tab, the Start page flows, dropping files, exports, "remember on this device", and axe-core accessibility checks on every tab, where serious and critical problems fail the run), and the offline copy, kept for 30 days as the `f5-toolkit-offline` download on the run's summary page.
- **Backend job**: pytest on Python 3.14.
- **ProtoDiff job**: pytest on Python 3.11 and 3.14, a check of the corpus, and the demo report, kept as the `protodiff-demo-report` download.
- **RealityReplay job**: pytest on Python 3.11 and 3.14 with a real `tshark`, and a replay from the exported Dockerfile.
- **One-command start job**: builds and starts the containers, checks that a lab survives a restart and that nothing runs as root, then does the same start with `start.sh --local`.

## Security

`SECURITY.md` says how to report a problem privately and what the toolkit does with your data. Dependabot (`.github/dependabot.yml`) opens weekly update pull requests for npm, pip and GitHub Actions, and CodeQL (`.github/workflows/codeql.yml`) scans the JavaScript/TypeScript and Python code on every push, pull request and weekly. Dependabot skips TypeScript 7 until typescript-eslint supports it, and Node's types past 24, the Node version CI and releases run.

## Releases

Pushing a tag such as `v1.2.0` runs `.github/workflows/release.yml`: it tests, builds the offline copy and publishes a GitHub release with `f5-toolkit-offline-v1.2.0.zip` attached and the notes from that version's section of `CHANGELOG.md` (the workflow stops if the section is missing). To release: move the notes into a `## 1.2.0` section, merge, then `git tag v1.2.0 && git push origin v1.2.0`.

## Offline copy

For networks with no internet access, `npm run build:offline` (or the `f5-toolkit-offline` download from a CI run) gives a static copy of the whole toolkit, about 5 MB. Unzip it and serve the folder on the same machine:

```bash
python3 -m http.server 8080 --bind 127.0.0.1
```

Then open http://127.0.0.1:8080/. Any static web server works; opening `index.html` from the disk does not, because the tabs cannot talk to each other on `file://` pages. Each page in `tools/` also works on its own straight from the disk. LabForge needs its backend and does not work in this copy. The offline build is the normal app with `F5_OFFLINE=1`, which turns on Next.js static export with folder URLs (`next.config.ts`).

## Hosted demo

`npm run pages:build` makes a copy of the browser tools for GitHub Pages in `frontend/out/pages`, under `/f5lab` (`F5_BASE_PATH` changes that). It has no backend, so LabForge and the AI tab only say where to get a copy that has. Nothing is published until you run the **Hosted demo** workflow by hand (Actions, Hosted demo, Run workflow). Before the first run, choose "GitHub Actions" as the source under Settings, Pages.

## Toolkit tabs

The web app opens on a Start page and holds forty-five tools. The navigation bar has Start and the Health report, and four menus: **Understand** (fleet view, fleet search, LTM, GTM, APM, network, firewall, AS3 declaration, WAF, SSL, CVE Matcher, CapacityLens, hardening check, iRules, NginxLens), **Troubleshoot** (path tracer, DNS end to end, HA pair check, log timeline, packet capture, BlastBoard, WAF Tuner, PostmortemForge, ChronoPacket, RealityReplay, config diff, drift, ask about a config), **Change** (change review, FailureLab, CutoverPilot, CipherLab, RuleTwin, upgrade readiness, fix commands, AS3 converter, iRule to policy, LTM to NGINX, Gateway API Converter, ProtoDiff, LabForge) and **Share** (handover report, sanitizer, TraceLesson, PacketDojo). Cmd/Ctrl-K opens a tool switcher from anywhere, even inside a tool. Each stays open when you switch tabs, so consoles, deployments and pasted configs are kept until you reload.

| Route | Tool | Source |
|---|---|---|
| `/` | Start page: what each tool does, and a drop zone that opens any file (or a UCS / qkview) in the right tool | `frontend/src/components/StartPage.tsx`, `frontend/src/lib/detect.ts`, `frontend/src/lib/archive.ts` |
| `/health` | Health report | `frontend/tools/health-report/`, built into `frontend/public/tools/health-report.html` |
| `/labs` | LabForge AI | `frontend/src/components/LabForge.tsx` (needs the backend) |
| `/apm` | APM policy visualizer | `frontend/tools/apm-visualizer/`, built into `frontend/public/tools/apm-visualizer.html` |
| `/fleet` | Fleet view | `frontend/tools/fleet-view/`, built into `frontend/public/tools/fleet-view.html` |
| `/search` | Fleet search | `frontend/tools/fleet-search/`, built into `frontend/public/tools/fleet-search.html` |
| `/ltm` | LTM viewer and troubleshooter | `frontend/tools/ltm-viewer/`, built into `frontend/public/tools/ltm-viewer.html` |
| `/gtm` | GTM viewer and troubleshooter | `frontend/tools/gtm-viewer/`, built into `frontend/public/tools/gtm-viewer.html` |
| `/net` | Network view | `frontend/tools/network-view/`, built into `frontend/public/tools/network-view.html` |
| `/afm` | Firewall (AFM) viewer | `frontend/tools/firewall-viewer/`, built into `frontend/public/tools/firewall-viewer.html` |
| `/path` | Path tracer | `frontend/tools/path-tracer/`, built into `frontend/public/tools/path-tracer.html` |
| `/dns` | DNS end to end | `frontend/tools/dns-path/`, built into `frontend/public/tools/dns-path.html` |
| `/ha` | HA pair check | `frontend/tools/ha-check/`, built into `frontend/public/tools/ha-check.html` |
| `/as3view` | AS3 declaration | `frontend/tools/as3-viewer/`, built into `frontend/public/tools/as3-viewer.html` |
| `/waf` | WAF policy viewer | `frontend/tools/waf-viewer/`, built into `frontend/public/tools/waf-viewer.html` |
| `/ssl` | Certificate and SSL report | `frontend/tools/ssl-report/`, built into `frontend/public/tools/ssl-report.html` |
| `/harden` | Hardening check | `frontend/tools/harden/`, built into `frontend/public/tools/harden.html` |
| `/irule` | iRule analyzer | `frontend/tools/irule-analyzer/`, built into `frontend/public/tools/irule-analyzer.html` |
| `/diff` | Config diff | `frontend/tools/config-diff/`, built into `frontend/public/tools/config-diff.html` |
| `/review` | Change review | `frontend/tools/change-review/`, built into `frontend/public/tools/change-review.html` |
| `/ask` | Ask about a config (needs the backend) | `frontend/tools/ask-config/`, built into `frontend/public/tools/ask-config.html` |
| `/upgrade` | Upgrade readiness | `frontend/tools/upgrade-check/`, built into `frontend/public/tools/upgrade-check.html` |
| `/fix` | Fix commands | `frontend/tools/fix-script/`, built into `frontend/public/tools/fix-script.html` |
| `/sanitize` | Config sanitizer | `frontend/tools/sanitizer/`, built into `frontend/public/tools/sanitizer.html` |
| `/as3` | tmsh to AS3 converter | `frontend/tools/as3-converter/`, built into `frontend/public/tools/as3-converter.html` |
| `/policy` | iRule to policy | `frontend/tools/irule-policy/`, built into `frontend/public/tools/irule-policy.html` |
| `/to-nginx` | LTM to NGINX | `frontend/tools/nginx-converter/`, built into `frontend/public/tools/nginx-converter.html` |
| `/drift` | Drift over time | `frontend/tools/drift-timeline/`, built into `frontend/public/tools/drift-timeline.html` |
| `/report` | Handover report | `frontend/tools/handover-report/`, built into `frontend/public/tools/handover-report.html` |
| `/logs` | Log timeline | `frontend/tools/log-timeline/`, built into `frontend/public/tools/log-timeline.html` |
| `/pcap` | Packet capture | `frontend/tools/pcap-viewer/`, built into `frontend/public/tools/pcap-viewer.html` |
| `/blast` | BlastBoard | `frontend/tools/blastboard/`, built into `blastboard/index.html` (on its own) and `frontend/public/tools/blastboard.html` (as a tab) |
| `/cipherlab` | CipherLab | `frontend/tools/cipherlab/`, built into `frontend/public/tools/cipherlab.html` |
| `/waf-tuner` | WAF Tuner | `frontend/tools/waf-tuner/`, built into `frontend/public/tools/waf-tuner.html` |
| `/cve` | CVE Matcher | `frontend/tools/cve-matcher/`, built into `frontend/public/tools/cve-matcher.html` |
| `/capacity` | CapacityLens | `frontend/tools/capacity-lens/`, built into `frontend/public/tools/capacity-lens.html` |
| `/failurelab` | FailureLab | `frontend/tools/failure-lab/`, built into `frontend/public/tools/failure-lab.html` |
| `/gateway-api` | Gateway API Converter | `frontend/tools/gateway-api/`, built into `frontend/public/tools/gateway-api.html` |
| `/dojo` | PacketDojo | `frontend/tools/packet-dojo/`, built into `frontend/public/tools/packet-dojo.html` |
| `/ruletwin` | RuleTwin | `frontend/tools/ruletwin/`, built into `frontend/public/tools/ruletwin.html` |
| `/cutover` | CutoverPilot | `frontend/tools/cutoverpilot/`, built into `frontend/public/tools/cutoverpilot.html` |
| `/postmortem` | PostmortemForge | `frontend/tools/postmortem/`, built into `frontend/public/tools/postmortem.html` |
| `/replay` | ChronoPacket | `frontend/tools/chronopacket/`, built into `chronopacket/index.html` (on its own) and `frontend/public/tools/chronopacket.html` (as a tab) |
| `/realityreplay` | RealityReplay | `frontend/src/components/RealityReplay.tsx` frames the Studio page from `realityreplay/`, which the backend serves (`backend/api/realityreplay.py`) |
| `/protodiff` | ProtoDiff | `frontend/src/components/ProtoDiff.tsx`; the probes run in the backend (`backend/api/protodiff.py`) with the engine in `protodiff/` |
| `/lesson` | TraceLesson | `frontend/tools/tracelesson/`, built into `tracelesson/index.html` (on its own) and `frontend/public/tools/tracelesson.html` (as a tab) |
| `/nginx` | NginxLens | `frontend/tools/nginxlens/`, built into `frontend/public/tools/nginxlens.html` |

On the Start page you can drop files, choose them, or paste text. Each one is recognised from its content (and its name when that helps): bigip.conf and bigip_base.conf go to the LTM viewer together, bigip_gtm.conf to the GTM viewer, configs with access policies to the APM visualizer, ltm and gtm logs (rotated `.gz` too, oldest first) to the Log timeline, WAF policy JSON or XML to the WAF viewer, iRules on their own to the iRule analyzer, and nginx.conf to NginxLens. A BIG-IP config also gets buttons for the Network view, Firewall viewer, Path tracer and Fix commands when it has those parts. A dropped set of files can go to the Sanitizer or Upgrade readiness in one go, and two units (two UCS files, or two configs with `cm device` objects) to the HA pair check. One clear match opens straight away. Two full configs can go to Config diff, with names like "old" or "backup" on the Before side. Files the toolkit cannot read are listed with the reason. Detection is tested with `npm run test:start`.

**UCS and qkview archives.** Drop one on the Start page and it is unpacked in the browser (`frontend/src/lib/archive.ts`: gzip, then tar with ustar, GNU long-name and pax headers). The Start page picks out `config/bigip.conf` with any partition configs, `bigip_base.conf`, `bigip_gtm.conf`, and `var/log/ltm` and `gtm` with their rotated `.gz` parts. It also reads the certificates in the archive's file store and decodes them (expiry, subject, issuer, key, SANs) as `sys file ssl-cert` entries, so the SSL report shows real expiry dates. A saved bigip.conf does not hold those dates. The archive is listed with what was found, and "Health report for all of these" sends everything to one report. A UCS saved with a passphrase is encrypted and cannot be opened here. `npm run test:archive` checks the reader against archives made two ways, and the certificate decoder against Node's own X.509 parser, using the test certificates in `frontend/tools/start/fixtures` (no private keys).

**Health report.** One page for a whole config: the LTM, GTM, SSL, iRule and WAF checks together, with an inventory per area, counts by severity, "Fix first" (the worst errors and warnings), and every finding with a link to the tab that explains it. Problems two tools both find are listed once, under the more specific tool. It exports Markdown and has a print layout that starts each area on a new page. It shows counts, not a score.

The tabs work together. A config you open or paste in one tool is offered to the others that can read it: the APM, LTM and GTM viewers, the AS3 converter, and Config diff (as Before or After). A tool still showing a sample switches to it on its own; a tool holding your own content asks first. A "Shared" chip in the tab bar shows what is shared and stops it. You can also jump between tabs: from a Log timeline lane or finding to the pool, node or GTM object in the LTM or GTM viewer, from a virtual server in the LTM viewer to its AS3 service, from an AS3 report item to the LTM viewer, and from a changed object in Config diff to the LTM or GTM viewer, carrying that config along. The shell passes these messages between its own frames with `postMessage` (`frontend/tools/shared/bus.js` in each tool, `frontend/src/lib/hub.ts` in the shell). `npm run test:hub` runs the real bus in simulated tool frames against the hub. It checks the startup handshake, sharing and asking first, jumps, Start page delivery, and that messages from another origin or sender are ignored. Shared configs stay in the page's memory and are never stored or sent anywhere.

The health report and the APM, LTM, GTM, network, firewall, path, HA, upgrade, fix, sanitizer, WAF, SSL, iRule, Config diff, AS3 converter, Log timeline and Nginx tools run entirely in the browser, and a content security policy blocks them from making network requests. After editing the APM sources, run `npm run build:apm` and `npm run test:apm` in `frontend/`. After editing the LTM or GTM viewer, run `npm run build:ltm` and `npm run test:ltm`, or `npm run build:gtm` and `npm run test:gtm`. Both viewers reuse the APM visualizer's tmsh parser, so rebuild them too after changing that parser. Config diff includes the parser and both viewers' models, so run `npm run build:diff` and `npm run test:diff` after changing any of them. The AS3 converter includes the parser and the LTM model: run `npm run build:as3` and `npm run test:as3` after changing them. After editing the log timeline, run `npm run build:logs` and `npm run test:logs`; for the WAF viewer, `npm run build:waf` and `npm run test:waf`; for the iRule analyzer, `npm run build:irule` and `npm run test:irule`; for the SSL report, `npm run build:ssl` and `npm run test:ssl`; for the network view, `npm run build:net` and `npm run test:net`; for the firewall viewer, `npm run build:afm` and `npm run test:afm`; for the health report, `npm run build:health` and `npm run test:health`. The network view and the firewall viewer use the LTM viewer's IP helpers. The sanitizer (`build:sanitize`, `test:sanitize`), path tracer (`build:path`, `test:path`), upgrade readiness (`build:upgrade`, `test:upgrade`), HA pair check (`build:ha`, `test:ha`), fix commands (`build:fix`, `test:fix`), handover report (`build:report`, `test:report`), drift (`build:drift`, `test:drift`), DNS end to end (`build:dns`, `test:dns`) and the AS3 tab (`build:as3view`, `test:as3view`) bundle the models they use, so rebuild them after changing those. The health report bundles the LTM, network, firewall, GTM, SSL, iRule and WAF code, so rebuild it after changing any of them (`npm run build:tools` rebuilds everything). After editing NginxLens, run `npm run build:nginx`.

The LTM viewer reads `bigip.conf`, plus `bigip_base.conf` for VLANs, self IPs and routes, or `tmsh list ltm`, `tmsh list net` and `tmsh list sys file ssl-cert` output (multi-line or one-line, with or without partitions). It has three views:

- **Map**: virtual servers → iRules and policies → pools → nodes. Double-click an object to see only what connects to it.
- **Issues**: about 100 checks, such as missing pools, profiles, iRules and data groups; profiles that do not fit together (HTTP on FastL4, HTTP on port 443 without client SSL, cookie persistence without HTTP, decrypting and then sending plain text to port 443); iRule commands in the wrong event and iRules that can answer twice; pools with no usable member or no monitor; priority groups that are turned off; monitor timing and HTTP/1.1 send strings without a Host header; expired and expiring certificates, weak ciphers; duplicate listeners; SNAT automap without a floating self IP; open port lockdown and unreachable gateways.
- **Trace**: type a destination, port, client IP and optionally the Host header and path. It picks the virtual server the way BIG-IP does (most specific address, then source, then port, honouring VLANs), evaluates LTM policy Host and path rules, applies priority groups, and shows the member address and the source address after SNAT. Untick pools, members or nodes to see what happens when they fail. iRules are listed but not run.

The GTM viewer reads `bigip_gtm.conf` or `tmsh list gtm` output (multi-line or one-line, v11 and later, and older untyped pools and wide IPs). It has three views:

- **Map**: wide IPs → pools → virtual servers → servers → data centers. Double-click an object to see only what connects to it.
- **Issues**: about 50 checks, such as missing or mistyped pools, servers and data centers, members that can never come up, topology modes without records, fallback-ip with no address, CNAME loops, duplicate aliases and addresses, monitor timing, and TTLs.
- **Resolve**: type a name, a client DNS address and optionally a country or continent, and it walks through wide IP match, pool choice, and the preferred, alternate and fallback modes to the answer. Untick data centers, servers or virtual servers to see what happens when they fail. It cannot see live metrics or run iRules.

Config diff compares two BIG-IP configs, such as before and after a change window. Paste or open them (drop two files at once to fill both sides). It writes every object in one layout first, so one-line and multi-line `tmsh` output compare equal and timestamps are ignored. It then matches objects by type and name and finds renames. For each changed object it shows a line diff, with the changed part of each line marked, and the virtual servers or wide IPs that depend on it. The Issues view runs the LTM and GTM checks on both configs and lists the issues the change adds and fixes. It exports a Markdown change report and a unified diff.

The AS3 converter turns `bigip.conf` (or `tmsh list ltm` output) into an AS3 declaration. Virtual servers become Service_HTTPS, Service_HTTP, Service_TCP, Service_UDP, Service_L4 or Service_Forwarding. It also converts pools and members (priority groups, ratios, admin state), http, https, tcp, udp, icmp and dns monitors (with inherited settings), HTTP profiles, client and server SSL profiles (TLS_Server, TLS_Client and Certificate references), persistence, iRules, data groups, SNAT pools and LTM policies with path and Host rules. Persistence and `redirect80` are always set explicitly, because AS3's defaults differ from BIG-IP's. Partitions become tenants. /Common objects go into a tenant you name, either one application per virtual server or one per tenant, and objects used by several applications go into Shared. Pool and data group names inside iRules are rewritten to AS3 paths. Objects in /Common that it does not convert stay as `{"bigip": path}` references. The report lists what was converted, what was kept as a reference, what needs checking and what was left out. Test the declaration on a lab BIG-IP before deploying it.

The log timeline reads `/var/log/ltm`, `/var/log/gtm` and `daemon.log`. You can paste them or open several files at once, including rotated `.gz` files, which are unpacked in the browser. It accepts classic syslog and ISO timestamps, and lines from more than one unit. Three views:

- **Timeline**: an event histogram you can drag across to zoom, and one lane per pool member, node, pool, virtual address and GTM object showing when it was up, down or disabled, with markers for config changes and failovers.
- **Findings**: pool outages (with config changes in the 10 minutes before), flapping members, long downtime, failovers and HA warnings, iRule Tcl errors grouped by rule and event, SSL handshake failures by virtual server and client, and repeated warnings.
- **Events**: a filterable table. It exports findings as Markdown and the filtered events as CSV.

The WAF policy viewer reads F5 Advanced WAF / ASM policies exported as JSON. It accepts both the declarative format (also used by NGINX App Protect) and BIG-IP's full JSON export, and makes a best effort at classic XML exports. It shows:

- **Overview**: enforcement mode, template and learning mode, plus a hardening checklist. The checklist flags transparent mode, signature staging, signature sets that do not block, key violations left at alarm only, evasion checks that are off, wildcard entities in staging, entities with signature checks off, risky file types and methods, password-like parameters that are not masked, broad IP exceptions, trusting X-Forwarded-For, and Data Guard and brute force gaps.
- **Violations**: alarm, block and learn settings with plain descriptions, plus evasion and HTTP protocol checks.
- **Entities**: URLs, parameters, file types, cookies, headers, methods and IP exceptions, with their staging and signature-check settings.
- **Signatures**: signature sets and per-signature overrides.

For JSON policies it writes a hardened copy with only the fixes you pick applied. IP exceptions and X-Forwarded-For are left for a person to decide. It also exports the checklist as Markdown.

The SSL report reads the certificates (`tmsh list sys file ssl-cert`) and the client and server SSL profiles in a bigip.conf. It shows:

- **Certificates**: an expiry calendar (expired, the next twelve months, later) and a list sorted by days left. Each certificate shows its subject, SANs, issuer, key, whether it is self-signed, and the virtual servers it protects.
- **Profiles**: client SSL profiles with their certificates (including ones inherited from a parent), chain, TLS 1.0, 1.1 and 1.3 settings, ciphers and SNI; server SSL profiles with whether they check the server certificate.
- **Virtual servers**: the SSL profiles and certificates on each one.
- **Findings**: expired and expiring certificates (by whether they are in use), RSA keys under 2048 bits, self-signed and default.crt certificates on virtual servers, weak ciphers, SSLv3 and TLS 1.0/1.1, SNI setups with no default or several defaults, profiles without a server name, server certificates that are not checked, missing chains and certificate files.

Days are counted from today in the browser. It exports a Markdown report and the certificate list as CSV.

"Renewals" lists the certificates in use that expire within 30 to 365 days (expired ones included), where each is set (the profile holding the chain, or its parent when inherited) and which virtual servers use it, with three scripts: (1) `tmsh create sys crypto key … gen-csr` with the current name, subject alternative names and key type (RSA at least 2048 bits, or EC), so the key is made on the BIG-IP and never leaves it, and `tmsh list sys crypto csr` to print the request; (2) after the CA signs, save a UCS, `tmsh install sys crypto cert … from-local-file`, and swap the new certificate and key into each profile, changing only that cert-key-chain entry; (3) undo. New objects get a `-YYYYMM` suffix, so the old certificate and key stay for rollback. Check the commands on a lab unit for your version first. Certificates and SSL profiles in the LTM viewer have an "Open in SSL report" button.

The network view reads `net` and `sys management-ip` objects from bigip_base.conf (or `tmsh list net`). Add bigip.conf to see which virtual servers listen on each VLAN. It shows:

- **Map**: interfaces and trunks with the VLANs on each, and one card per VLAN with its tag, route domain, subnets, self IPs (floating or this unit only, with port lockdown) and the routes whose gateway is on it.
- **Route lookup**: type an address (and route domain) to see whether it is a self IP, on a connected subnet or reached by a route, with the egress VLAN, next hop and the self IP BIG-IP sends from (floating first). The longest match wins.
- **Tables**: self IPs, routes, VLANs, route domains and trunks.
- **Findings**: overlapping subnets on different VLANs, self IPs on a network or broadcast address or in the wrong route domain, duplicate addresses, VLANs with no floating self IP in an HA pair (which breaks failover for servers using BIG-IP as their gateway, and for SNAT automap), port lockdown "allow all", an interface untagged in two VLANs or the same tag twice on one interface, trunk members used on their own, disabled interfaces, single-link trunks, route gateways on no self IP subnet or equal to a self IP, duplicate routes, a missing default route, route domain problems, and a management address inside a self IP subnet.

The firewall viewer reads AFM `security firewall` policies, rule lists, address lists and port lists, and where policies are enforced or staged: global rules, route domains, virtual servers, self IPs and the management port. It shows:

- **Policies**: each policy's rules in order, with rule lists expanded in place, and where the policy applies. Rules that can never match are marked.
- **Lists**: address, port and rule lists with what uses them.
- **Test a flow**: give a source, destination, protocol and port, and it follows the packet through the global, route domain and virtual server or self IP contexts in BIG-IP's order. `accept` lets the next context check the packet, `accept-decisively` skips the rest, `drop` and `reject` stop it. Staged policies are shown as logged only. Geolocation, FQDN lists, schedules and iRules cannot be checked here and are said so.
- **Findings**: rules that never match because an earlier rule takes all their traffic first (proved with address and port ranges, so geolocation and FQDN rules are not judged), redundant rules, allow-all rules, SSH, RDP, database and other admin ports open to any source, drops without logging, disabled rules, references to lists that do not exist, unused lists, policies that are only staged or used nowhere, and enforced policies that do not end with a drop.

Both export a Markdown report, and both add a section to the health report. Self IP, route and VLAN findings move from the LTM section to the Network section there.

The sanitizer prepares a config, log or whole UCS for sharing. Everything happens in the browser:

- **Addresses** are mapped with a keyed, prefix-preserving scheme (HMAC-SHA-256 of the bits above each bit), so subnets, gateways and overlaps still line up. Private addresses stay private, public ones stay public, the last octet and network addresses' zero host bits are kept, and masks, loopback, multicast and documentation addresses are left alone.
- **Domains, emails and MACs** get consistent stand-ins (`host3.domain1.example`, `user1@…`, `02:…`).
- **Secrets are redacted**: passwords, passphrases, community strings, LDAP DNs, `$M$` and crypt hashes, PEM blocks, certificate subjects, checksums, monitor user names, iRule variables named like keys or tokens, and (optionally) descriptions.
- **Object, partition and folder names** become `vs_1`, `pool_2`, `part_1`. Built-in and generic names (external, http, clientssl) stay. References follow across every file sanitized together.
- **Self-check**: the LTM and network checks must give the same counts before and after, and no original value may be left in the output. Long random-looking strings are flagged.

A key phrase makes the replacements repeatable, so files sanitized later match. Without one, the key is random and forgotten when the page closes. The replacement list (CSV) turns the output back into the original, so it is for you only.

The path tracer follows one connection through bigip.conf and bigip_base.conf: the VLAN it arrives on, the AFM policies, the virtual server with its iRules, policies, pool and member (the LTM viewer's tracer), the way to each member with the source address it sees, and the reply. It flags clients and members on one subnet without SNAT, members on the client-side VLAN or behind a router without SNAT, unreachable members, and SNAT automap or gateways that use a self IP that does not move on failover. "All virtual servers" runs those checks on every virtual server.

The HA pair check takes both units' configs (or two UCS files from the Start page) and checks versions, host names, device trust, the config sync, failover and mirroring addresses (self IPs of their own unit, with port lockdown that allows TCP 4353 and UDP 1026), the device group and traffic groups, VLAN tags, floating self IPs (identical on both), local self IPs (different, same subnet), routes, management addresses and whether the synced configuration matches.

Upgrade readiness reports what could stop the config loading (unreadable lines, missing references, iRules BIG-IP refuses), deprecated and legacy features (v9 iRule syntax, matchclass, SPDY, AAM, iApps, external monitor scripts), crypto newer clients reject, and a version check (downgrades, big jumps, very old versions). The checklist follows the config: HA pairs get "standby first", and a UCS from the Start page passes on the license service check date (only that line). It holds no list of what each version removed; that is in F5's release notes for the target version.

Fix commands writes tmsh commands for findings the config itself spells out: monitor timeouts and send strings, priority group activation, TLS 1.0/1.1 and weak ciphers in profiles that set them, port lockdown (HA addresses keep `default`), AFM logging, rule order and redundant rules, and deleting unused objects. Each fix has an undo, and deleted or rewritten objects are saved into the undo script for `tmsh load sys config merge`. The fix script saves a UCS first. Fixes that may affect something outside the config start unticked. Nothing is sent to a BIG-IP: the scripts are for a person to read and run. To try them on a real box first, LabForge's offline-ready **fix-drill** scenario builds an application with four faults these scripts fix (a monitor send string, a monitor timeout, priority group activation and an unused monitor), with checks that pass once each fix is in; the Fix commands tab has its expected export as a sample.

**Live state.** `tmsh show` output (`tmsh show ltm virtual`, `tmsh show ltm pool members`, `tmsh show cm failover-status`, `tmsh show cm sync-status`) is read by its status blocks (`Ltm::Pool Member: …`), wherever it comes from: pasted, opened as a file, or found inside a qkview, which the Start page searches by content. With it, the health report gets a Live state section (what was down, failover and sync status, and a note when the output and the config seem to come from different systems), the path tracer skips members, pools and nodes that were down, and the handover report counts what was up. The reader is `frontend/tools/shared/state.js`.

The handover report puts one system on paper for a handover, change review or configuration review: a cover with the customer, author and date, a summary with what to fix first, your notes, a table of applications (each virtual server with its services, pool, members up, SNAT, certificate with expiry, iRules, policies and firewall policy), network and HA, certificates, firewall contexts, every finding by area, connection path problems and an upgrade section. Print it or save it as PDF from the browser, or download it as one HTML file (no scripts) or Markdown.

Drift over time takes several snapshots of one system (configs, or UCS files from the Start page) and puts them in date order. The date comes from the newest `last-modified-time` or `creation-time` in the config, or from a date in the file name, and can be changed on the page. Each step shows what changed, which issues it added and which it fixed (Config diff does the comparing), "Objects" has the history of every object that changed with the diff of each version, and "Issues" shows the error and warning counts at each snapshot and where each issue started.

DNS end to end joins BIG-IP DNS to the BIG-IPs behind it. Load `bigip_gtm.conf` and each BIG-IP's configs (and their `tmsh show` output, if you have it; files whose names start the same go together). Each GTM virtual server is matched to the LTM virtual server behind it, by its `ltm-name` or by the address and port it sends clients to (after translation), on the BIG-IP whose self IP is the GTM server's address. Where that virtual server cannot serve (its pool has no member up in the config, or the live state says it is down), the GTM resolver treats it as down, so a query gets the answer BIG-IP DNS would give if its monitors see the same. Each answer shows the BIG-IP, virtual server and pool behind it. "All wide IPs" lists every wide IP's answer now and from the GTM config alone, and the problems in the join: GTM virtual servers with nothing behind them, and ones that would be down. Topology answers need the client DNS server's address.

**Remember on this device.** Off by default. The disk button in the navigation bar turns it on: the config shared between tabs is then kept in this browser's IndexedDB and comes back after a reload. "Forget it now" deletes it, and turning the setting off deletes it too. Nothing is sent anywhere. Leave it off on shared computers.

**Accessibility.** Every tab is checked with axe-core (WCAG 2.2 A and AA rules) in the browser tests, and a keyboard-only test reaches the menus and the tool switcher. Map nodes take their names from their visible text, scroll areas can be reached with the keyboard, and dimmed text keeps enough contrast.

**Large configs.** `node tools/bench.mjs 10000` generates a config with 10,000 virtual servers (8.6 MB) and times each tool's model. The LTM model is cached per page (the health report, path tracer and handover report all reuse it) and virtual servers are indexed by address, so every model finishes in a few seconds on that config. In the pages, a file over 1 MB is shown in its config box only in part (the first 200 KB, read-only), while the tool reads all of it: a visible textarea holding megabytes made pages take minutes to draw. `PERF=1 npm run e2e -- --grep @perf` drops that config on the heaviest pages; each finishes in under 4 seconds.

The AS3 tab reads an AS3 declaration (with the AS3 wrapper or a bare ADC) and lists its tenants, applications and objects. It writes the tmsh configuration those objects would become (partitions, pools with shared or tenant nodes, monitors, client and server SSL profiles, iRules, SNAT pools, persistence, and virtual servers, including the port 80 redirect that `redirect80` adds to Service_HTTPS), and runs the LTM checks on it. AS3's own checks come on top: `use` pointers that lead nowhere, two services on one address and port, Service_HTTPS without `serverTLS`, TLS_Server without certificates, pools without members, classes this page does not read, and `bigip` references to objects that must already exist. "As tmsh" opens the result in the LTM viewer, health report or path tracer. "Compare" takes the running config of the BIG-IP the declaration goes to and shows what the next deployment would do: create what is missing, remove what is in the declared tenants but not declared (AS3 owns a tenant whole), and set back whatever differs, including changes made by hand outside AS3. Objects are compared by what they do (address, pool, profiles, members, monitor timings, iRule code) rather than line by line, since a running config also lists defaults; built-in profiles AS3 picks are compared by type. Drop a declaration and a bigip.conf together on the Start page to go straight there. A round-trip test converts every LTM sample to AS3 with the AS3 converter and back, and checks that every virtual server survives.

**LabForge and the toolkit.** On a deployed lab, "Open in the toolkit" reads the lab BIG-IP's configuration (`tmsh list` of sys, net, ltm, certificates, and security firewall and gtm where provisioned) and live state (`tmsh show` of virtual servers, pool members, failover and sync) through iControl REST, read-only, and opens them in the health report; the configuration is offered to every other tab. With the fix-drill lab, the fix commands tab can then write its script from the lab itself. "Record every 5 min" saves the lab BIG-IP's config while someone works on it, only when it changed (files in the lab's folder under the LabForge data folder, named by time); "Open in Drift over time" replays them, each dated by when it was taken. Recording stops when the lab is torn down. A lab with two or more BIG-IPs also shows "Fleet view (N BIG-IPs)": each one's config and live state, read the same way (`GET /api/labs/{id}/bigip-configs`), open in the fleet view as one box each.

**Fleet view.** Drop the UCS or qkview files of many BIG-IPs on the Start page and choose "Fleet view" (or open plain configs in the tab; files whose names start the same make one box). Each box is run through the health report, SSL report and HA details: one row per box with its host name, version, errors and warnings, the next certificate to expire, its HA group and peers (with failover and sync status from a qkview's live state), worst box first. "Across the fleet" finds HA pairs (boxes that list each other as devices) and runs the HA pair check on each, virtual server addresses used by boxes that are not one HA pair (both would answer ARP), certificates on several boxes with different expiry dates (renewed on one box only), and the spread of versions. "All findings" lists every box's findings with its host. "Open" loads a box into the toolkit, starting with its health report. Exports: the boxes as CSV, a Markdown report, and tickets for Jira or ServiceNow for the whole fleet.

"Across the fleet" also has **settings that differ between boxes**: iRules, profiles, monitors, persistence profiles, data groups and policies with the same name and different contents, each shown as a diff against the version most boxes have (on a tie, the one on the box with the fewest problems). Objects are compared in config diff's canonical layout, so formatting is not a difference; virtual servers, pools and addresses differ on purpose and are left out. **Certificate renewals** lists each certificate used by a profile that expires within the days you set, once, with every box that has it; the export menu has a text file with each box's three scripts (new key and request, install and swap, undo; see the SSL report) and the plan as CSV. For an HA pair, scripts are written for one unit: run them on the active one and sync.

**Compare with another day.** "Save this fleet" keeps a summary in this browser only: host names, versions, the titles of errors and warnings, and certificate dates, not the configs (up to ten; "Delete" removes one). Load the fleet again later and choose "Compare": "Since last time" shows boxes added or gone, version changes, new and fixed findings per box and across the fleet, and certificates renewed. Day counts and dates in titles are not counted as changes.

**Tickets.** The health report exports its errors and warnings as CSV for Jira (Summary, Description, Priority, Labels, Component, External ID) or ServiceNow incidents (short_description, description, priority, impact, urgency, category, correlation_id), or as a plain findings list. Each row has an id made from the host, area, finding and object, ignoring day counts and dates, so exporting again later gives the same ids and an import can update the tickets it made before. Cells that a spreadsheet would read as a formula are neutralised.

**Why this matters.** Findings in every tab (except NginxLens) can open a short explanation: what goes wrong for users and the BIG-IP concept behind it, for monitors, priority groups, SSL offload, SNAT and return traffic, certificates and TLS, routing and floating addresses, port lockdown, firewall rule order, iRule events and CMP, HA, config loading and AS3. They live in `frontend/tools/shared/explain.js`; `npm run test:explain` checks that each one matches findings the tools really produce, and the right ones.

**Shared page code.** All tool pages except NginxLens include `frontend/tools/shared/page.js` for the toast, saving files, dropping files and closing the export menu. The newer pages also take their config panel and keys from it; the older ones (marked `data-panel="own"`) keep their own, because several have two panels.

The iRule analyzer reads an iRule pasted on its own, or every `ltm rule` and `gtm rule` in a bigip.conf. With a bigip.conf it also checks each rule against the virtual servers that use it. Each rule gets:

- **Syntax checks with line numbers**: unbalanced braces, brackets and quotes; braces inside comments; code outside `when`; unknown events.
- **Pitfall checks**: HTTP commands in events where no request exists yet, request details read in HTTP_RESPONSE, two responses to one request, collect without release, `::` globals that turn off CMP, `static::` variables changed per connection, unbraced `if` and `expr` (slow, and open to injection), `eval` and `subst`, deprecated v9 commands and `matchclass`, repeated calls, regular expressions and logging on every request.
- **Checks against the config** (bigip.conf only): the profiles each virtual server needs for the rule, and missing pools and data groups.
- **Context**: the events in the order BIG-IP runs them, and the commands used with short descriptions.

The code view highlights the flagged lines. A reference lists common events and commands. iRules in the LTM viewer have an "Open in iRule analyzer" button.

### Notes on the newer tools

- **ProtoDiff** (the `/protodiff` tab, and `protodiff/` as a command-line tool) compares how two versions of a proxy, load balancer, WAF or gateway answer 85 benign RFC edge-case probes: HTTP framing, path normalization, methods and connections, TLS and ALPN. It rates each difference MATCH, INFO, WARN or BREAKING, gives an upgrade risk score, and writes a single-file Diff Matrix for the change ticket. In the tab you fill in the two targets, pick the probes and press Run. The backend sends the probes, because a browser cannot open raw connections, and the matrix fills in as the answers come back. With logins on, only teachers start runs. In Docker, use `host.docker.internal` for a system on the same computer. `python protodiff/demo/mock_targets.py` starts two mock versions to try it on. See `protodiff/README.md`.
- **RealityReplay** (the `/realityreplay` tab, and `realityreplay/` as a command-line tool) turns a capture of a flaky service into a mock server that fails the same way: first-byte delays, slow drips, TCP resets, cut-off bodies, hangs and retries. Load a HAR, `tshark -T json` or pcap file, edit the calls, scrub secrets, and download a bundle that runs with Python alone. Unlike the browser tools, the tab sends the capture to your own backend, which keeps nothing. With logins on, only teachers use it. If the backend has a public name of its own, add that address to `CORS_ORIGINS` as well as the toolkit's. See `realityreplay/README.md`.

- **Fleet search** finds an address, network, name or text on every box and follows it to the virtual servers and DNS names that use it. "If it goes away" says what stops, what has no spare left, and which lines to clean up. It judges from the configs: members disabled there are not counted as a spare, and it does not know whether a server is healthy now. Lines with passwords are never shown.
- **Hardening check** reads `bigip_base.conf` with `bigip.conf`. A setting that is not in the file is listed as "Not in this file", never as passed; the page has a command that writes all of them. The controls are common practice, not an official benchmark. The script makes a UCS first, puts what could lock you out last, and leaves saving to you.
- **Packet capture** reads pcap and pcapng. Captures from a BIG-IP with `tcpdump -nni 0.0:nnnp -s0` carry the virtual server, the paired connection and the cause of a reset on each packet. Without that, the client and server side are matched by what they share and marked as likely. Of requests it keeps the method, host, path and status, not cookies, queries or bodies. The BIG-IP trailer is read by its documented layout and has been tested with captures built for the tests, not yet with one from a real box.
- **BlastBoard** is a whiteboard for a P1: paste what you have and the dependency graph fills in. `blastboard/index.html` is the whole app in one file and opens straight from the disk; the tab is the same app.
  - It reads `curl -v`, `tmsh show` and `list` for virtual servers, pools and nodes, `kubectl get svc`, `pods` and `endpoints`, `traceroute`, `tracert` and `mtr`, `netstat` and `ss`, and falls back to addresses, host names and words like "refused" in log lines or JSON. One paste may hold several commands. If the guess is wrong, choose the kind yourself, before or after.
  - Pastes that name the same address, host, pod, pool or virtual server meet in one node. The newest word of each kind of command counts, and the worst of those is the colour: a virtual server that BIG-IP calls available stays red while `curl` gets a 502 from it. Click a node for its upstream and downstream and for every line that speaks for it.
  - Two links are guesses from names, drawn dotted and labelled "by name": a service to its pods, and a virtual server to its pool when only `tmsh show` was pasted. `tmsh list ltm virtual` settles the second.
  - "Root cause" lists what is broken with nothing broken behind it, by fixed rules. They are candidates, not a verdict.
  - "New incident" starts an empty board. The one you had stays in the Incidents list, next to the samples, until you delete it. All of them are kept in this browser's storage. Authorization headers, cookies, tokens and passwords are taken out when you paste. "Redact" also masks addresses and host names, on the board and in the snapshot, the report and the JSON; names such as pools and pods stay, so read the result before you share it.
- **CipherLab** simulates handshakes between your client SSL profiles and 41 clients, today and after the change you pick, and writes the tmsh commands with the way back.
  - The clients are those of Qualys SSL Labs' handshake simulation. Cipher strings are expanded with a table checked against `tmm --clientciphers` listings from 11.x to 17.x; paste your own box's listing to replace it.
  - It shows which kinds of client can break, not who visits you. Paste `tmsh show ltm profile client-ssl` to see how many real handshakes used each version, and add your own clients. Client certificates and SNI-specific profiles need a real test.
- **WAF Tuner** reads ASM / Advanced WAF log lines from a remote logging profile (key-value, ArcSight, or CSV with a header line) and groups requests that trip the same check in the same place.
  - Each group is sorted into likely false positive, needs a decision, or attack, with the reasons: how many ordinary clients trip it, BIG-IP's violation rating, signed-in users, attack payloads, scanners, threat campaigns. You can overrule it.
  - An exception covers one check in one place, never a whole policy. Where BIG-IP has no such setting, or the log does not name the parameter, it says so instead. The Exceptions view counts what would get through and warns if an attack is among it.
  - Exceptions are saved as the `modifications` list of a declarative policy (16.0 or later). They have not been imported on a BIG-IP by this project: try them on a copy of the policy first. `violation_details` in the logging profile makes the parameter certain.
- **CVE Matcher** compares each box's version, provisioned modules and settings with F5's advisories. Give it configs, archives from the Start page, `tmsh show sys version`, or lines such as `edge1 17.1.0.3 ltm,asm`.
  - It comes with 40 real advisories as a sample. For a real answer, download NVD's F5 records with the two `curl` commands on the page and open both files. They stay in this browser until you choose "Forget this data", and the page warns when they are over 30 days old.
  - NVD's ranges and F5's own are both used. A box counts as affected when either lists it, and the page says when they differ or when a range is unclear about a point release.
  - When an advisory needs a setting the config does not have, it is set apart, not dropped. That is found by looking for the words F5 uses, so read the advisory before you rule it out. Workarounds are not visible to it, and F5 stops testing versions past the end of technical support.
- **RuleTwin** runs an iRule in the browser: a Tcl 8.4 interpreter with the common iRule commands and the event order for TCP, TLS and HTTP.
  - Give it an iRule, or a config with virtual servers, pools and data groups. It suggests requests from the paths and hosts the rule looks at. Step forwards and backwards, and see the variables, the log lines and where the request went.
  - Tests say what a request must end in: a pool, a redirect, a status, a header or a log line. Save them with the rule as a file.
  - It is a model, not TMOS. A command it does not know stops the run and is named, instead of being skipped. Timing, CMP and what other modules do are not modelled, so test on a BIG-IP before you rely on a rule.
- **CapacityLens** reads `tmsh show` output taken at different times and says when something runs out: connections, SNAT ports, memory, or the licensed throughput. The Collect view has the script that takes the snapshots.
  - The trend is a line through the daily peaks that single spikes do not bend, given as a range. It looks no further ahead than three times the span of your data, and says so when it cannot tell.
  - SNAT ports are counted per SNAT address and server port, at 64,512 each unless you change it. Snapshots from a standby unit are left out.
- **FailureLab** answers "what if": take out a server, a service, a box or a data center and see which applications stop, which fail in part, and where the load goes. Give it several configs, with `bigip_gtm.conf` for DNS names, and `tmsh show` output next to them for real connection counts.
  - It follows priority groups, ratios, connection limits, HA pairs and DNS pools. A dead server that no monitor watches keeps its share, and that is reported as a failure. Weak points takes everything out once, one at a time.
- **Gateway API Converter** writes Gateway, HTTPRoute, TCPRoute, UDPRoute, Service, EndpointSlice and BackendTLSPolicy objects for Gateway API 1.7 (standard channel). Policies and simple iRules become routes.
  - BIG-IP takes the first rule that matches, a Gateway the most specific one. The converter adds matches until both agree, then sends made-up requests through both and tells you when one would go elsewhere.
  - Persistence, health monitors, priority groups, limits and iRules it cannot read are listed under "What to check". The test checks the output against the schemas of the release (`tools/gateway-api/schema.json`). It has not been applied to a cluster.
- **PacketDojo** has twenty short exercises made from LabForge scenarios: pick the cause and the packet that proves it. Three a day, the same for everybody, and practice with new addresses each time. The score stays in the browser. A trace can be saved as a `.pcap`.
- **CutoverPilot** is for the maintenance window. Each step has its commands, checks on the output (`contains:`, `not:`, `matches:`, `number:`, `count:`) and a way back.
  - In the window you run the commands yourself and paste what they print. The page says go, no-go or roll back, with the reason, and shows the last moment to turn back: the end of the window minus the time it takes to undo what is done.
  - Error lines from tmsh, bash, curl and openssl count as a no unless a check expects them. The advice follows fixed rules from your own checks and durations, so it is only as good as those.
  - A plan starts from a template, from a list of tmsh commands, or from Change review (Export, "Plan for CutoverPilot"). A runbook and a record of the window can be saved as Markdown.
- **PostmortemForge** drafts a postmortem from evidence: `/var/log/ltm` lines, chat or notes with times, a BlastBoard incident and a CutoverPilot window. It finds the last two by itself in this browser.
  - Every claim points at the lines that support it. What it drafted is marked until you keep it, and a list names what is missing: claims with no evidence, actions with no owner, gaps in the timeline, words that blame a person.
  - The drafts come from fixed rules, not from an AI. A change shortly before an outage is offered as a possible cause, never as proof.
  - Log times have no time zone in most formats; choose it before you add a log from a box that is not in yours. "Mask addresses and host names" changes the report and the files, not your draft; names such as pools and people stay, so read it before you share it.
  - Plans and postmortems are kept in this browser's storage. Tokens and passwords written as `password=…` or in headers are taken out of what you paste.
- **ChronoPacket** is a time-travel debugger for incidents: one playhead over packets, decision logs and the config in force, with the config line behind each event. `chronopacket/index.html` is the whole app in one file and opens straight from the disk; the tab is the same app.
  - It comes with three made-up incidents. Your own can be `tshark -T json`, Wireshark CSV, tcpdump or tshark text, pcap or pcapng files, or plain lines; logs with any usual time or as JSON lines; and one or more config versions (BIG-IP, NGINX, Envoy).
  - In the demo incidents the links between packet, log and config line are stated. In imported ones they are matched by shared names, addresses and rule numbers, or are only close in time, and the page says which. A match is a pointer, not proof.
  - The stand-alone file loads Tailwind and Lucide from jsDelivr, pinned by version and checksum, when there is a network. The same styles and icons are built in, so it looks the same without one. The tab and every exported file load nothing.
  - "Anonymize incident" replaces addresses, host names, sensitive headers and a pattern of your own, and counts them first. Object names and free text can still say who you are, so read the result.
  - Its styles are compiled from the installed Tailwind, so run `npm run build:tools` after updating Tailwind or lucide-react.
- **TraceLesson** turns a network trace into an interactive lesson. `tracelesson/index.html` is the whole app in one file and opens straight from the disk; the tab is the same app.
  - It reads `tshark -T json` (add `-x` for the bytes), `curl -v` and `curl --trace-ascii` (add `--trace-time` for timing), packet lines from tshark or tcpdump, CSV, and pcap or pcapng files. Three made-up lessons come with it: a TLS 1.3 mutual-auth failure, a reverse proxy's 502, and a DNS CNAME loop with a slow retry.
  - The sequence diagram names the participants from who opens connections and who answers: Client, Proxy / Load Balancer (one box, even with an address on each side), Origin Backend, DNS Resolver, Authoritative DNS. Every arrow opens in the inspector, layer by layer, with a hex and ASCII view.
  - Resets, retransmissions, duplicate ACKs, silences over 200 ms, TLS alerts, HTTP 4xx and 5xx, redirects, missing Host or Location headers and DNS errors are found by fixed rules. Each becomes a checkpoint: learners first click the arrow where the problem started (the reset behind a 502, the client certificate behind a bad_certificate alert), then choose the diagnosis. In Studio you edit, add, switch off or delete checkpoints and write a note for any step.
  - Classroom hides the steps ahead and stops at each checkpoint. "Export lesson .html" saves the Classroom view with the lesson inside; it loads nothing from the network. "Summary .md" has a Mermaid sequence diagram, the timeline and the checkpoints.
  - "Privacy scrub" uses ChronoPacket's anonymizer on addresses, host names and the Authorization, Cookie and API key headers, and leaves out the packet bytes. Free text you wrote yourself is scrubbed too, but read the result before you share it.
- **iRule to policy** converts an iRule only when every line is understood: decisions on the host, URI, method, headers and client address that end in a pool, redirect, header change or reset. The tests compare hundreds of random iRules with their policies, request by request. Try the result on a test system first: no policy from it has been loaded on a real BIG-IP yet.
- **LTM to NGINX** writes pools as upstreams, HTTP virtual servers as servers and rules as maps. Everything left out or changed is in the notes. CI checks the files with `nginx -t`; the NGINX Plus options are not checked that way.

## Scenario catalog

The composer has a **Scenario catalog** tab with 219 ready-made labs (at least 40 each for LTM, DNS, WAF, AFM and APM), filterable by difficulty and searchable. 77 of them are **offline ready**: fully built and pre-validated, so they work with no LLM key. The rest are **AI generated**: the backend sends the LLM a curated fault brief (kept server-side so the root cause never reaches the browser) and validates the result like any other generation. The catalog lives in `backend/services/scenario_catalog.py`; `GET /api/scenarios` lists it and `POST /api/labs/generate` accepts a `scenario_key`.

The **Custom prompt** tab still lets users describe their own fault.

### Labs with two BIG-IPs

Four LTM scenarios (`ha-*`) build a sync-failover pair: sync blocked by port lockdown, both units active, a standby that drifted, and a missing config sync address. Declarative Onboarding first builds a healthy pair, with both units onboarded at the same time; then a small iControl REST change on one unit makes the fault, because the same fault during onboarding would stop the pair from forming. External and internal are shared networks, so Containerlab gets a small Linux bridge for each. Pairs run on Containerlab, EVE-NG and in the offline bundle (`apply_fault.sh` sets the fault, encoded); Proxmox and AWS refuse them, because their Terraform modules build one BIG-IP. Each unit needs its own management address: on Containerlab the labs ask vrnetlab for management passthrough (`CLAB_MGMT_PASSTHROUGH`), which your BIG-IP image must support. A custom prompt that mentions HA, failover or config sync gives the LLM the pair's rules and example.

### Your own config

The **Your config** tab takes a `bigip.conf`, lists its virtual servers, and builds a lab from the one you pick with a fault you choose (or a surprise) and, if you like, your own ticket text. The virtual server, pool, monitor timing, persistence and TLS profiles are copied with their names. Addresses, ports of the members, certificates and what the monitor asks for change to what the lab has; iRules, policies and other profiles are left out, and each lab lists what differs. The config goes only to your LabForge server, which does not store it.

## Learning with labs

- **Practice without a hypervisor.** "Practice without deploying" writes the broken lab out as each BIG-IP's configuration and opens it in the health report, the HA pair check or the fleet view. You then name the object and setting at fault, and can change its value. The server compares that with what the official fix changes, so the answer never reaches the browser early. 
- **Simulated live state and console.** Practice also shows pool, virtual server, failover and sync status, and a console on the BIG-IP, the client and the servers: `tmsh list` and `show`, `curl`, `ping`, `nc`, `dig`, `openssl s_client`, and the LTM, ASM and APM logs, with `| grep`, `head`, `tail` and `wc`. The answers are worked out from the configuration; no command is run anywhere, the BIG-IP is read-only, and packet captures are not simulated. A fault you have found shows as fixed on the console, except in an exam. Every lab is checked first: the simulation must fail the lab's own verification when broken and pass it when fixed. All 77 built-in labs do. An AI-generated lab that does not gets no console, rather than a wrong one.
- **Several faults.** `multi-two` and `multi-three` put two or three faults on one HTTPS site, different in every build. The site works again only when all are found.
- **Access policies.** Six APM labs are for practice only, because AS3 cannot build an access policy from objects. They have a simulated `logon USER`, the APM log, and open in the APM visualizer.
- **Learning paths.** "Learn" puts 48 built-in labs in order and suggests the next one: the path you began, then a weak result, then something new.
- **Score.** 100 points, less 10 per hint, 5 per wrong attempt (30 at most), and 10 for going over the planned time (20 for more than twice). Showing the solution first scores nothing. The clock starts when you open practice or when a deployed lab is ready.
- **Review.** A finished lab shows the official fix, your change, and the two compared, and opens them in Config diff. A deployed lab also saves its config when it is ready and when your fix passes.
- **My labs.** Every lab is kept on the server: open, continue or delete it. The last one comes back after a reload. After a server restart a deployed lab asks for the hypervisor login again ("Reconnect"), because logins are kept in memory only.
- **Exam.** 1 to 20 built-in labs against the clock, three answers each, with hints, solutions and results off until the end. The pass mark is 70%.

- **Names and class report.** Pick a name at the top of the page and labs, scores and exams are kept under it. "Class" shows one row per learner, with a CSV. A name is not a login: anyone can pick any name, and everyone who can open the server can read the report. With no name picked you see everything.
- **Share a lab.** "Share" saves a lab as a file that a colleague imports under "My labs". The answer is packed, not encrypted. An imported lab is checked like one from an LLM, and it says so if deploying it would run a command or an iRule.

## Class mode

Under **Class**, a teacher assigns labs or an exam with a due date, to everyone or to some, and sees how far each learner is; the page reads again every five seconds. Learners find their work at the top of **Learn**. Everybody gets the same built-in labs, each their own copy, and a lab's name does not give the fault away.

Labs finished after the due date count as late. An exam can be started once, until the due date, and its results are shown when it is over. A lab that belongs to an assignment cannot be deleted for a fresh start. Removing an assignment keeps the labs people did for it. Without logins anyone can open the Class page and use any name: switch on [accounts](#accounts) when results matter.

## Checking labs on a real hypervisor

`backend/selftest.py` deploys labs one after another and judges each: its checks must fail, the official fix is made, they must pass, and the lab is torn down. One lab takes 15 to 30 minutes, so run many overnight.

```bash
cd backend
.venv/bin/python selftest.py --list
.venv/bin/python selftest.py --kind containerlab --local --only pool-port,ha-sync-lockdown
.venv/bin/python selftest.py --kind eveng --host https://eve.lab --username admin --resume   # LABFORGE_SELFTEST_PASSWORD in the environment
```

The report (`selftest-report.json`) is written after every lab, and `--resume` skips the ones that passed. `--keep-failed` leaves a failing lab running. The run stops if a lab cannot be removed, because the next one uses the same addresses.

"Test connection and this lab" in the Hypervisor panel checks what the open lab needs before you launch it: enough memory for its BIG-IPs, the DO and AS3 packages, and for a pair on Containerlab whether the image can give each unit its own management address.

## Accounts

By default LabForge has no logins: learners pick a name, and anyone who can open the server can do everything. For a shared server, switch logins on:

```bash
cd backend
.venv/bin/python accounts_cli.py add "Ada" --role teacher   # asks for a password
# set LABFORGE_LOGIN=true in .env, then restart
```

With Docker: `docker compose run --rm backend python accounts_cli.py add "Ada" --role teacher`.

- **Teachers** see every lab, the class report and the accounts, deploy labs, use consoles and change the catalog. They add people under **Class**; each gets a password that is shown once and has to be changed at the first login.
- **Learners** see only their own labs, exams and scores. They practice in the simulation. Set `LABFORGE_LEARNERS_DEPLOY=true` to let them deploy their own labs too.
- Labs made before under the same name belong to that account.

Passwords are stored as scrypt hashes in `accounts.json` in the data folder, sessions end after 12 hours or a restart, and five wrong passwords block a name for 15 minutes (a teacher's reset lifts that). Use HTTPS in front of a server that others reach over a network: without it, passwords cross that network readable.

## Ask about a config

The **Ask** tab answers questions about a config with your AI provider. It is off until `LABFORGE_ASK_CONFIG=true` is in `backend/.env`. The tab picks the virtual server you ask about with what it uses, and replaces names, addresses, domains and secrets in the browser. It shows the whole text that would be sent, and sends it only when you press **Send this**. The real names are put back into the answer in the browser. The backend refuses text that still holds private keys or BIG-IP's encrypted passwords, shows only quotes that are really in the config, and drops suggested commands that would change something. Read the preview all the same: free text such as descriptions and iRule comments can hold things no pattern catches. With Ollama nothing leaves your own machines.

## Nightly check

`npm run nightly` runs the health report's checks over a folder of configs or archives without a browser, and reports only what is new since the last run.

```bash
cd frontend
npm run -s nightly -- /backups/bigip --report /var/reports/bigip.md
```

It remembers known findings in a state file (`--state`), never the configs. `--all` lists everything again, `--cert-days 45` changes when certificates are reported, `--forget HOST` drops a BIG-IP that is gone for good, and `--quiet` prints nothing when nothing is new. The exit code is 0 when nothing is new, 2 when there are new errors and 1 when a file could not be read, so cron or a scheduler can send mail. It changes nothing on any BIG-IP and does not fetch configs itself.

## AI providers

Everything built in works without AI. For AI labs, the tutor and the rest, set up one or more providers in `backend/.env`; `LABFORGE_PROVIDER` picks the default.

| Provider | Settings | Notes |
|---|---|---|
| Claude | Sign in with `ant auth login` and set `LABFORGE_CLAUDE_SIGNED_IN=true`, or set `ANTHROPIC_API_KEY` | `ANTHROPIC_MODEL` is `claude-opus-5-5` by default. If Claude's safety checks decline a request, the API passes it to a fallback model, billed at that model's price. |
| OpenAI | `OPENAI_API_KEY`, `OPENAI_MODEL`, `OPENAI_BASE_URL` | |
| Gemini | `GEMINI_API_KEY`, `GEMINI_MODEL` | |
| Ollama | `OLLAMA_MODEL`, `OLLAMA_HOST`, `OLLAMA_NUM_CTX` | Models on your own machines: nothing leaves your network. Small models often fail at whole labs. |

**What is checked.** An AI lab is simulated broken and corrected before a learner gets it. If it does not break, or its own fix does not work, the reason goes back to the model, within its three tries. The page then says one of three things: the lab breaks and recovers as designed; it uses something the simulation does not know, so nobody has checked it; or it never worked, and may not be solvable.

**Keep the good ones.** "Keep in my catalog" saves a verified lab on your server. It then appears as "Saved by you" and is built again without AI and without cost.

**Quality report.** `backend/ai_quality.py` generates a sample of the AI scenarios and reports how many are verified, how many tries they took and what they cost. It spends real money, so it asks first and needs a limit. A request that could pass the limit, counting the longest answer allowed, is not sent.

```bash
cd backend
.venv/bin/python ai_quality.py --provider claude --count 10 --max-cost 5 --save
```

Prices are built in for Claude's current models (list prices, November 2026); for other providers give `--price-in` and `--price-out`. Treat the cost as an estimate and your provider's bill as the truth.

**AI help with a lab.** The tutor answers with a pointer or a question, based on the lab and the commands you typed. It costs 3 points a question, 15 at most. It knows the answer so that it can steer; a reply that names the faulty object with its setting, or quotes the cause, is stopped on the server. That catches plain wording, not every possible hint. "Explain it in my own words" judges your reasoning and does not change your score. "Review how I worked" looks back at your commands once the lab is over. All of it is off in exams, and each lab has a limit (40 questions, 10 explanations). With a cloud provider, the lab's configuration, your commands and what you write are sent to it; for a lab from your own config that includes the names of your objects.

**From an incident.** Paste a ticket or postmortem and get a lab with the same cause. Addresses, host names, mail addresses, links, keys, passwords, phone and ticket numbers are replaced on your server first, and you see and edit the text before it is sent. Names of people, companies and projects have no fixed form: list those yourself.

## How generation works

1. The UI sends `module`, `difficulty`, `custom_scenario_prompt` and `tmos_version` to `POST /api/labs/generate`.
2. `ai_generator.py` sends the F5 lab-designer system prompt (fault-design rules and the fixed addressing plan) plus a full example spec to OpenAI (Responses API, JSON-schema output) or Gemini (`response_json_schema`).
3. The output is validated in three layers: the `CanonicalLabSpec` Pydantic model, the bundled AS3/DO JSON schemas (`jsonschema`), and addressing consistency checks (Self-IPs, VIPs, pool members, link subnets, verification targets).
4. On failure the exact validation errors are sent back to the model to repair, up to 3 attempts.

Addressing plan enforced for every lab:

| Network | Subnet | BIG-IP | Host |
|---|---|---|---|
| Management | 172.20.20.0/24 | 172.20.20.5 | client .10, backends .20+ |
| External VLAN (1.1) | 10.1.10.0/24 | Self-IP 10.1.10.245 | client 10.1.10.10, VIP 10.1.10.100 |
| Internal VLAN (1.2) | 10.1.20.0/24 | Self-IP 10.1.20.245 | backend 10.1.20.10 |

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/scenarios` | Scenario catalog (no root causes) |
| GET | `/api/meta` | Modules, difficulties, TMOS versions, preset prompts |
| POST | `/api/labs/generate` | Generate and validate a lab (solution hidden) |
| GET | `/api/labs/{id}/artifacts` | `do.json`, `as3.json`, `lab.clab.yml`, `terraform.tfvars.json` |
| POST | `/api/hypervisors/preflight` | Connectivity, KVM, RAM and BIG-IP image checks |
| POST | `/api/labs/{id}/deploy` | Start provisioning in the background |
| GET | `/api/labs/{id}/deployment` | Status and log |
| POST | `/api/labs/{id}/hints/next` | Reveal the next hint |
| POST | `/api/labs/{id}/verify` | Run verification checks ("Check My Fix") |
| POST | `/api/labs/{id}/snapshots` | Start saving the lab BIG-IP's config every few minutes (`interval_minutes`, 1–60), when it changed; `.../snapshots/now` takes one, `.../snapshots/stop` stops |
| GET | `/api/labs/{id}/snapshots`, `/api/labs/{id}/snapshots/{name}` | Saved snapshots, and one snapshot's text |
| GET | `/api/labs/{id}/bigip-config` | The lab BIG-IP's config (`tmsh list`) and live state (`tmsh show`), read-only, for the toolkit tabs |
| POST | `/api/labs/{id}/solution` | Reveal root cause and remediation |
| POST | `/api/labs/{id}/teardown` | Destroy the lab |
| DELETE | `/api/labs/{id}` | Delete a saved lab (refused while it may still be deployed) |
| POST | `/api/labs/{id}/reconnect` | Give a deployed lab its hypervisor login back after a server restart |
| POST | `/api/labs/{id}/practice` | The broken lab as config, and the objects and settings a diagnosis can name |
| POST | `/api/labs/{id}/diagnose` | Check a diagnosis (`object`, `setting`, optional `value`) |
| GET | `/api/labs/{id}/review` | Start, official fix and your version, once the lab is finished |
| POST | `/api/labs/{id}/console` | Answer one command from the simulation (`node`, `command`) |
| GET | `/api/labs/{id}/export` | The lab as a file; `POST /api/labs/import` reads one |
| GET | `/api/paths`, `/api/learners`, `/api/class` | Learning paths, names in use, and results per learner |
| POST | `/api/labs/{id}/tutor`, `/explain`, `/debrief` | AI help with one lab (`GET .../tutor` is the conversation so far) |
| POST | `/api/labs/{id}/keep` | Save a verified lab to your own catalog; `DELETE /api/catalog/{key}` removes it |
| POST | `/api/labs/from-incident/preview`, `/api/labs/from-incident` | Show an incident with names replaced, and build a lab from it |
| POST | `/api/ask-config` | A question about a cleaned config; off without `LABFORGE_ASK_CONFIG` |
| GET, POST | `/api/auth/me`, `/login`, `/logout`, `/password`, `/users` | Logins and accounts; 404 without `LABFORGE_LOGIN` |
| GET | `/api/progress` | Scores by module and difficulty |
| GET, POST | `/api/exams`, `/api/exams/{id}`, `/api/exams/{id}/finish` | List, start, read and finish exams |
| GET | `/api/assignments` | Your assignments; `POST .../{id}/labs/{number}` and `POST .../{id}/exam` open your copy |
| GET, POST | `/api/class/assignments` | For teachers: progress on every assignment, and a new one; `POST .../{id}/due` moves the date, `DELETE .../{id}` removes it |
| POST | `/api/labs/from-config/inspect`, `/api/labs/from-config` | Virtual servers in a config, and a lab from one of them |
| GET | `/api/labs/{id}/bundle` | Download the offline ZIP |
| WS | `/ws/labs/{id}/console?node=bigip1` | Interactive terminal (JSON `input`/`resize` frames in, raw text out) |

## Troubleshooting setup

Use `python -m pip` / `python -m uvicorn` so the commands run inside the virtualenv. A bare `uvicorn` can resolve to a global install that lacks the backend's dependencies (for example `ModuleNotFoundError: No module named 'dotenv'`).

If the UI shows "API unreachable" or the browser console reports a CORS error:
- The backend accepts browser calls from localhost, 127.0.0.1 and private LAN addresses on any port. For any other origin, add it to `CORS_ORIGINS` in `backend/.env` (or set `CORS_ORIGINS=*`, which is ignored when logins are on).
- `NEXT_PUBLIC_API_BASE` is baked in when the frontend starts. After changing `frontend/.env.local`, stop `npm run dev`, delete `frontend/.next`, and start it again.

## Hypervisor notes

**Containerlab.** Needs containerlab, Docker and `/dev/kvm` on the target host, plus a vrnetlab-built BIG-IP image (default `vrnetlab/f5_bigip-ve:<tmos>`). TMOS interfaces map `1.1 → eth1`, `1.2 → eth2`. Link impairments are applied with `containerlab tools netem`. For a remote host LabForge connects over SSH, uploads the topology with SFTP, and tunnels iControl REST and the BIG-IP console through the same SSH session.

**EVE-NG.** Uses the `bigip` QEMU template and the image folder you name (default `bigip-<tmos>`). Management interfaces attach to `pnet0`, which must be bridged to a network that can reach 172.20.20.0/24. Linux node data-plane addressing is printed in the deployment log for images without cloud-init.

**Proxmox VE.** Requires Terraform on the API host, an API token, a BIG-IP VE template and a cloud-init Linux template (VM IDs), and snippets enabled on the `local` datastore. Lab bridges are created as `vmbr200+`.

**AWS.** Requires Terraform, credentials, and an AWS Marketplace subscription to the BIG-IP AMI. The module creates a dedicated VPC, routes each data subnet through the BIG-IP ENIs, and outputs public management addresses.

**BIG-IP toolchain.** Onboarding waits for `/mgmt/tm/sys/available` (falling back to `/mgmt/tm/sys/ready`), then the DO and AS3 info endpoints. If DO or AS3 is missing, set `LABFORGE_DO_RPM` / `LABFORGE_AS3_RPM` to local RPM files and LabForge installs them before posting the declarations.
