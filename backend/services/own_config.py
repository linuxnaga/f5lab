"""Builds a lab from one virtual server of your own BIG-IP configuration.

The virtual server, its pool, monitor and the profiles LabForge knows are copied, with their names. The
addresses change to the lab's own, because the lab is a separate network. Then one fault is put in. What
could not be copied is listed, so nothing is left out silently. The configuration text is not kept.
"""

from __future__ import annotations

import copy
import random
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Callable

from models.lab_spec import CLIENT_IP
from services import scenario_library as lib

MAX_CONFIG = 8 * 1024 * 1024
APP = "Own_App"
VIP = lib.VIP


# ---------------------------------------------------------------------- reading tmsh config
class _Reader:
    """tmsh's curly-brace layout as nested lists of [words, children or None]."""

    def __init__(self, text: str) -> None:
        self.s, self.p = text, 0

    def entries(self, depth: int = 0) -> list[tuple[list[str], list[Any] | None]]:
        out: list[tuple[list[str], list[Any] | None]] = []
        words: list[str] = []
        s, n = self.s, len(self.s)
        while self.p < n:
            c = s[self.p]
            if c == "\n" or c == "}":
                if words:
                    out.append((words, None))
                    words = []
                self.p += 1
                if c == "}":
                    return out
            elif c in " \t\r":
                self.p += 1
            elif c == "{":
                self.p += 1
                if depth >= MAX_DEPTH:
                    raise ValueError("the config has objects nested too deep to be a BIG-IP config")
                out.append((words, self.entries(depth + 1)))
                words = []
            elif c == '"':
                self.p += 1
                buf = []
                while self.p < n and s[self.p] != '"':
                    if s[self.p] == "\\" and self.p + 1 < n:
                        nxt = s[self.p + 1]
                        buf.append(nxt if nxt in '"\\{}[]$?' else "\\" + nxt)
                        self.p += 2
                    else:
                        buf.append(s[self.p])
                        self.p += 1
                self.p += 1
                words.append("".join(buf))
            else:
                start = self.p
                while self.p < n and s[self.p] not in " \t\r\n{}":
                    self.p += 1
                words.append(s[start:self.p])
        if words:
            out.append((words, None))
        return out


MAX_DEPTH = 40
WANTED = {
    "ltm virtual", "ltm pool", "ltm monitor http", "ltm monitor https", "ltm monitor tcp", "ltm profile client-ssl", "ltm profile server-ssl",
    "ltm profile http", "ltm persistence cookie", "ltm persistence source-addr",
}


def _full(name: str) -> str:
    return name if name.startswith("/") else f"/Common/{name}"


def read_objects(text: str) -> dict[tuple[str, str], dict[str, Any]]:
    """The objects this needs, by (kind, full name). Everything else, iRules included, is skipped."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    lines = text.replace("\r\n", "\n").split("\n")
    i = 0
    while i < len(lines):
        words = lines[i].split() if lines[i].startswith("ltm ") else []
        i += 1
        if not words or words[-1] not in ("{", "}"):
            continue
        empty = words[-2:] == ["{", "}"]
        kind, name = " ".join(words[: -3 if empty else -2]), words[-3 if empty else -2]
        if kind not in WANTED:
            continue
        # A top-level object ends at the first line that is only "}".
        start = i
        while not empty and i < len(lines) and lines[i].rstrip() != "}":
            i += 1
        body = "" if empty else "\n".join(lines[start:i])
        if len(body) > 500_000:
            continue
        obj: dict[str, Any] = {}
        for entry, kids in _Reader(body).entries():
            if entry:
                obj[entry[0]] = kids if kids is not None else " ".join(entry[1:])
        out[(kind, _full(name))] = obj
    return out


def _names(entries: Any) -> list[str]:
    return [w[0] for w, _ in entries if w] if isinstance(entries, list) else []


def _bare(path: str) -> str:
    return path.rsplit("/", 1)[-1]


# ---------------------------------------------------------------------- one virtual server as lab objects
@dataclass
class Source:
    name: str
    service: str = "Service_HTTP"
    port: int = 80
    members: int = 1
    objects: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    unsupported: str = ""
    vs: str = ""
    pool: str = ""


def _safe(name: str, taken: set[str]) -> str:
    base = re.sub(r"[^A-Za-z0-9_]", "_", _bare(name))[:40] or "object"
    if not base[0].isalpha():
        base = f"x{base}"
    out, n = base, 2
    while out in taken:
        out, n = f"{base}_{n}", n + 1
    taken.add(out)
    return out


def _int(value: Any, default: int, low: int, high: int) -> int:
    try:
        return min(high, max(low, int(str(value))))
    except ValueError:
        return default


def read_virtual(objs: dict[tuple[str, str], dict[str, Any]], name: str) -> Source:
    v = objs[("ltm virtual", name)]
    src = Source(name=name)
    dest = str(v.get("destination", ""))
    port = re.split(r"[:.]", dest)[-1]
    named = {"http": 80, "https": 443, "any": 0, "webcache": 8080, "domain": 53, "ssh": 22, "http-alt": 8080, "https-alt": 8443}
    src.port = named.get(port, int(port) if port.isdigit() else -1)
    pool_name = _full(str(v["pool"])) if v.get("pool") and v["pool"] != "none" else ""
    pool = objs.get(("ltm pool", pool_name))
    if str(v.get("ip-protocol", "tcp")) != "tcp":
        src.unsupported = "only TCP virtual servers can be used"
    elif not 0 < src.port < 65536:
        src.unsupported = "it listens on every port"
    elif pool is None:
        src.unsupported = "it has no pool in this config"
    elif not _names(pool.get("members")):
        src.unsupported = "its pool has no members"
    if src.unsupported:
        return src

    profiles = [_full(p) for p in _names(v.get("profiles"))]
    client = next((p for p in profiles if ("ltm profile client-ssl", p) in objs or _bare(p) in ("clientssl", "clientssl-secure")), None)
    server = next((p for p in profiles if ("ltm profile server-ssl", p) in objs or _bare(p) in ("serverssl", "serverssl-insecure-compatible")), None)
    http = next((p for p in profiles if ("ltm profile http", p) in objs or _bare(p) == "http"), None)
    taken: set[str] = set()
    src.service = "Service_HTTPS" if client else "Service_HTTP" if http else "Service_TCP"
    src.members = min(3, len(_names(pool["members"])))
    src.vs, src.pool = _safe(name, taken), _safe(pool_name, taken)
    note = src.notes.append
    note(f"Addresses changed to the lab's: the virtual server is {VIP}, the {'members are' if src.members > 1 else 'member is'} 10.1.20.10" + (f" to .{9 + src.members}" if src.members > 1 else "") + ".")
    if len(_names(pool["members"])) > 3:
        note(f"Three of the pool's {len(_names(pool['members']))} members are used.")
    back = 443 if server else 80
    note(f"The lab's web servers listen on {back}, so the members use that port.")

    out = src.objects
    vs: dict[str, Any] = {"class": src.service, "virtualAddresses": [VIP], "virtualPort": src.port, "pool": src.pool, "snat": "auto"}
    if client:
        tls, cert = _safe(client, taken), _safe("lab_cert", taken)
        out[tls] = {"class": "TLS_Server", "certificates": [{"certificate": cert}], "tls1_2Enabled": True}
        out[cert] = {"class": "Certificate", "certificate": {"bigip": "/Common/default.crt"}, "privateKey": {"bigip": "/Common/default.key"}}
        vs |= {"serverTLS": tls, "redirect80": False}
        note("The certificate is the BIG-IP's default one, with default ciphers.")
    if server:
        tls = _safe(server, taken)
        out[tls] = {"class": "TLS_Client", "validateCertificate": False}
        vs["clientTLS"] = tls
    if http and (h := objs.get(("ltm profile http", http))) and h.get("insert-xforwarded-for") == "enabled":
        prof = _safe(http, taken)
        out[prof] = {"class": "HTTP_Profile", "xForwardedFor": True}
        vs["profileHTTP"] = {"use": prof}
    if http:
        for p in _names(v.get("persist")):
            kind = "cookie" if ("ltm persistence cookie", _full(p)) in objs or _bare(p) == "cookie" else "source-address" if ("ltm persistence source-addr", _full(p)) in objs or _bare(p) == "source_addr" else ""
            if kind:
                vs["persistenceMethods"] = [kind]
            else:
                note(f"Persistence profile {_bare(p)} is left out.")
    if v.get("source-address-translation") in (None, []):
        note("Your virtual server has no SNAT; the lab uses SNAT automap.")
    if rules := _names(v.get("rules")):
        note(f"iRules are left out: {', '.join(_bare(r) for r in rules)}.")
    if pols := _names(v.get("policies")):
        note(f"Policies are left out: {', '.join(_bare(p) for p in pols)}.")
    known = {client, server, http}
    other = [_bare(p) for p in profiles if p not in known and _bare(p) not in ("tcp", "fastL4", "http", "websocket") and not _bare(p).startswith("tcp-")]
    if other:
        note(f"Profiles are left out: {', '.join(other)}.")

    # One monitor of your own keeps its name and timing; what it asks for changes to what the lab servers have.
    mons = [_full(w) for w in re.findall(r"/\S+|[\w.-]+", str(pool.get("monitor") or "")) if w not in ("and", "min", "of", "none") and not w.isdigit()]
    own = next(((k, m) for m in mons for k in ("http", "https", "tcp") if (f"ltm monitor {k}", m) in objs), None)
    if own and own[0] == ("https" if server else "http"):
        mon, name_ = objs[(f"ltm monitor {own[0]}", own[1])], _safe(own[1], taken)
        interval = _int(mon.get("interval"), 5, 1, 60)
        timeout = _int(mon.get("timeout"), 16, 2, 300)
        if timeout <= interval:
            timeout = 3 * interval + 1
            note(f"Monitor {_bare(own[1])}: the timeout was not longer than the interval, so it is {timeout} in the lab.")
        out[name_] = {"class": "Monitor", "monitorType": own[0], "send": "GET / HTTP/1.1\r\nHost: app.lab.local\r\nConnection: close\r\n\r\n", "receive": "200 OK", "interval": interval, "timeout": timeout}
        monitor: Any = {"use": name_}
        note(f"Monitor {_bare(own[1])} keeps its timing and asks the lab's web server for /.")
    else:
        monitor = "https" if server else "http" if http else "tcp"
    if len(mons) > 1:
        note("One of the pool's monitors is used.")
    mode = str(pool.get("load-balancing-mode", "round-robin"))
    out[src.pool] = {
        "class": "Pool", "loadBalancingMode": mode if mode in ("round-robin", "least-connections-member", "ratio-member") else "round-robin", "monitors": [monitor],
        "members": [{"servicePort": back, "serverAddresses": [f"10.1.20.{10 + i}" for i in range(src.members)], "shareNodes": True}],
    }
    out[src.vs] = vs
    return src


# ---------------------------------------------------------------------- faults
@dataclass
class Fault:
    key: str
    title: str
    difficulty: str
    minutes: int
    applies: Callable[[Source], bool]
    break_it: Callable[[Source, dict[str, Any]], None]
    symptom: Callable[[Source, str], str]
    hints: Callable[[Source], list[str]]
    cause: Callable[[Source], str]
    fix: Callable[[Source], str]
    heading: str = ""


def _monitor_of(src: Source) -> str | None:
    return next((n for n, o in src.objects.items() if o["class"] == "Monitor"), None)


def _own(src: Source, name: str) -> str:
    return f"/{lib.TENANT}/{APP}/{name}"


def _set(name_of: Callable[[Source], str], key: str, value: Any) -> Callable[[Source, dict[str, Any]], None]:
    def change(src: Source, objs: dict[str, Any]) -> None:
        objs[name_of(src)][key] = value(objs[name_of(src)].get(key)) if callable(value) else value
    return change


def _member(key: str, value: Any) -> Callable[[Source, dict[str, Any]], None]:
    def change(src: Source, objs: dict[str, Any]) -> None:
        for m in objs[src.pool]["members"]:
            m[key] = value
    return change


def _vs(src: Source) -> str:
    return src.vs


FAULTS = [
    Fault("member-port", "Pool members on the wrong port", "Beginner", 15, lambda s: True, _member("servicePort", 8081),
          lambda s, url: f"After a change window, {url} stopped answering. The server team says the servers were not touched and still work when reached directly.",
          lambda s: ["The virtual server is up, so follow the traffic to the pool. Is any member available?",
                     f"Run 'tmsh show ltm pool {_own(s, s.pool)} members', then try the member's port by hand from the BIG-IP with curl.",
                     f"Compare the port of the members of {s.pool} with the port the servers listen on."],
          lambda s: f"The members of {s.pool} point to port 8081, where no server listens. Every member is marked down and the virtual server has nowhere to send traffic.",
          lambda s: f"Set the members of {s.pool} back to the port the servers listen on.", heading="{vs} went down after a change window"),
    Fault("members-disabled", "Members left disabled after maintenance", "Beginner", 10, lambda s: True, _member("adminState", "disable"),
          lambda s, url: f"Since last night's maintenance new users cannot open {url}. The monitoring tool shows the servers as healthy.",
          lambda s: ["Healthy is not the same as allowed to take traffic. Look at the members' state, not only their health.",
                     f"Run 'tmsh show ltm pool {_own(s, s.pool)} members' and read the State and Reason lines.", "Who disabled the members, and were they enabled again?"],
          lambda s: f"Every member of {s.pool} was disabled for maintenance and never enabled. They pass their health checks but take no new connections.",
          lambda s: f"Enable the members of {s.pool} again (session user-enabled, or adminState enable in AS3).", heading="{vs} unreachable since last night's maintenance"),
    Fault("vs-disabled", "Virtual server disabled", "Beginner", 10, lambda s: True, _set(_vs, "enable", False),
          lambda s, url: f"{url} went dark for everyone at once. The pool behind it is green.",
          lambda s: ["The pool is healthy, so work from the front: does the BIG-IP accept the connection at all?",
                     f"Run 'tmsh show ltm virtual {_own(s, s.vs)}' and read Availability and State.", "Compare the State line with a virtual server that works."],
          lambda s: f"{s.vs} is disabled, so the BIG-IP accepts no connections for it, whatever the pool's health.",
          lambda s: f"Enable {s.vs}.", heading="{vs} went dark for everyone"),
    Fault("vs-vlan", "Virtual server only on the internal VLAN", "Intermediate", 25, lambda s: True, _set(_vs, "allowVlans", [{"bigip": "/Common/internal"}]),
          lambda s, url: f"Users time out on {url}. A colleague testing from the server network gets the page every time.",
          lambda s: ["Where you test from matters here. What is different about the two clients' way in?",
                     f"Run 'tcpdump -ni external host {VIP}' while a client connects: the SYN arrives and nothing answers.",
                     f"Look at the VLANs on which {s.vs} listens."],
          lambda s: f"{s.vs} is enabled only on the internal VLAN, so packets that arrive on external are not matched to it.",
          lambda s: f"Remove the VLAN restriction on {s.vs}, or add external.", heading="{vs} works for the servers but not for users"),
    Fault("vs-port", "Virtual server on the wrong port", "Beginner", 10, lambda s: True, _set(_vs, "virtualPort", lambda p: p + 1000 if p < 60000 else p - 1000),
          lambda s, url: f"The service was rebuilt from a template. Clients get 'connection refused' on {url}, while the pool is green and the address answers ping.",
          lambda s: ["Ping works, so the address is there. 'Refused' means nothing listens on that port.",
                     f"Run 'tmsh list ltm virtual {_own(s, s.vs)} destination'.", "Compare the port in the destination with the one in the URL."],
          lambda s: f"{s.vs} listens on the wrong port, so clients connect to a port nobody serves.",
          lambda s: f"Set {s.vs} back to port {s.port}.", heading="Rebuilt {vs} refuses connections"),
    Fault("monitor-send", "Monitor request never finished", "Beginner", 20, lambda s: _monitor_of(s) is not None,
          lambda s, objs: objs[_monitor_of(s)].update(send=objs[_monitor_of(s)]["send"][:-2]),
          lambda s, url: f"{url} resets every connection since the health check was tidied up. curl from the BIG-IP to any of the servers returns the page at once.",
          lambda s: ["The servers work, yet the BIG-IP thinks they do not. Look at how it asks them.",
                     f"Run 'tmsh list ltm monitor {s.objects[_monitor_of(s)]['monitorType']} {_own(s, _monitor_of(s))}' and send exactly that request with nc.",
                     "How does an HTTP/1.1 server know that the request headers have ended?"],
          lambda s: f"The send string of {_monitor_of(s)} ends with one line break. HTTP needs an empty line after the headers, so the servers keep waiting, the monitor times out and every member is marked down.",
          lambda s: f"End the send string of {_monitor_of(s)} with \\r\\n\\r\\n.", heading="{vs} down after the health check was tidied up"),
    Fault("monitor-receive", "Monitor expects text the server never sends", "Intermediate", 20, lambda s: _monitor_of(s) is not None,
          lambda s, objs: objs[_monitor_of(s)].update(receive="200 Ok"),
          lambda s, url: f"{url} is down and all members are red, but a packet capture shows the servers answering every health check with 200.",
          lambda s: ["The check gets an answer, so the BIG-IP must dislike the answer itself.",
                     f"Compare the receive string of {_monitor_of(s)} with the first line of the server's reply, letter by letter.", "Receive strings are case sensitive."],
          lambda s: f"{_monitor_of(s)} looks for '200 Ok', and the servers send '200 OK'. Receive strings are case sensitive, so every check fails.",
          lambda s: f"Set the receive string of {_monitor_of(s)} to '200 OK'.", heading="{vs} down although every health check gets an answer"),
    Fault("ciphers", "Ciphers that do not fit the certificate", "Expert", 30, lambda s: s.service == "Service_HTTPS",
          lambda s, objs: objs[objs[s.vs]["serverTLS"]].update(ciphers="ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384", tls1_3Enabled=False),
          lambda s, url: f"Since the TLS settings were hardened every browser fails on {url} with a handshake failure. The pool is green.",
          lambda s: ["The failure comes before any HTTP, between the client and the BIG-IP.",
                     f"Run 'openssl s_client -connect {VIP}:{s.port} -tls1_2' and read the alert, then look at the cipher string of the client SSL profile.",
                     "Which key type does the certificate have, and which key types do the allowed ciphers need?"],
          lambda s: "The client SSL profile allows only ECDSA ciphers, and the certificate has an RSA key. No cipher fits, so the BIG-IP refuses every handshake.",
          lambda s: "Allow ECDHE-RSA ciphers again (or use DEFAULT).", heading="TLS handshake fails on {vs} since hardening"),
]
FAULT_INDEX = {f.key: f for f in FAULTS}


def inspect(text: str) -> list[dict[str, Any]]:
    """The config's virtual servers, with the faults that fit each one or why it cannot be used."""
    objs, out = read_objects(text), []
    for kind, name in objs:
        if kind != "ltm virtual":
            continue
        src = read_virtual(objs, name)
        out.append({"name": name, "service": "" if src.unsupported else src.service.replace("Service_", ""), "port": src.port if src.port > 0 else None, "reason": src.unsupported,
                    "notes": src.notes, "faults": [] if src.unsupported else [{"key": f.key, "title": f.title, "difficulty": f.difficulty} for f in FAULTS if f.applies(src)]})
    return out


def build(text: str, virtual: str, fault_key: str, tmos: str, ticket: str = "") -> tuple[dict[str, Any], list[str]]:
    """A candidate lab spec, and the notes on what differs from the original. The fault "random" picks one."""
    objs = read_objects(text)
    if ("ltm virtual", virtual) not in objs:
        raise ValueError(f"the config has no virtual server {virtual}")
    src = read_virtual(objs, virtual)
    if src.unsupported:
        raise ValueError(f"{virtual} cannot be used: {src.unsupported}")
    fits = [f for f in FAULTS if f.applies(src)]
    fault = random.SystemRandom().choice(fits) if fault_key == "random" else next((f for f in fits if f.key == fault_key), None)
    if fault is None:
        raise ValueError("that fault does not fit this virtual server")
    broken = copy.deepcopy(src.objects)
    fault.break_it(src, broken)
    scheme = {"Service_HTTPS": "https", "Service_HTTP": "http"}.get(src.service)
    standard = {"https": 443, "http": 80}.get(scheme or "")
    url = f"{scheme}://{VIP}{'' if src.port == standard else f':{src.port}'}/" if scheme else f"{VIP}:{src.port}"
    check = lib.http_check(url) if scheme else {"type": "tcp_connect", "target": url, "expected_value": "open", "source_node": "client1", "description": f"{VIP} accepts connections on port {src.port}"}
    checks = [check]
    if not scheme:  # a full-proxy VS can accept the connection before it finds that no member is up
        checks.append({"type": "icontrol_rest", "target": f"/mgmt/tm/ltm/virtual/~{lib.TENANT}~{APP}~{src.vs}/stats", "expected_value": "status.availabilityState=available", "description": "The virtual server is available"})
    title = fault.heading.format(vs=_bare(virtual)[:60])
    spec = lib._lab(
        f"own-{secrets.token_hex(4)}", tmos, app=APP, broken=broken, fixed=src.objects, title=title, module="LTM", difficulty=fault.difficulty, minutes=fault.minutes,
        symptom=ticket.strip() or fault.symptom(src, url), hints=fault.hints(src), root_cause=fault.cause(src),
        remediation=[fault.fix(src), f"Check the result from client1 ({CLIENT_IP}): {url}"], checks=checks,
    )
    first = spec["nodes"][-1]
    for i in range(1, src.members):
        spec["nodes"].append(dict(first, id=f"backend{i + 1}", mgmt_ip=f"172.20.20.{20 + i}", data_ip=f"10.1.20.{10 + i}"))
        spec["links"].append(dict(spec["links"][1], endpoints=["bigip1:1.2", f"backend{i + 1}:eth1"]))
    return spec, src.notes
