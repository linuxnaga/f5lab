"""What a lab would do on the wire, worked out from its configuration. Nothing is deployed or run.

It follows one request the way the BIG-IP would: VLAN, virtual server, firewall, TLS, iRule, WAF, pool,
health monitors, SNAT and the server. It knows what LabForge's labs use and no more, so every lab is
checked first (`faithful`): broken it must fail its own verification checks, fixed it must pass them.
Where that does not hold, the simulation is switched off instead of showing something wrong.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from models.lab_spec import CLIENT_IP, DNS_IMAGE, CanonicalLabSpec, NodeRole, VerificationCheck
from services.lab_state import State, lab_state
from services.validators import iter_as3_objects

REFUSED, TIMEOUT, RESET, TLS_FAIL = "refused", "timeout", "reset", "tls"
ALLOWED_CODES = [400, 401, 404, 407, 417, 503]
SQLI = re.compile(r"'\s*or\s*'", re.I)
BLOCK_PAGE = "<html><body>Request Rejected. Support ID: 4471920385512046</body></html>"


@dataclass
class Reply:
    """How a request ended: an HTTP code, or why there was none."""

    code: int = 0
    fail: str = ""
    body: str = ""
    headers: list[str] = field(default_factory=list)
    log: list[str] = field(default_factory=list)  # lines the BIG-IP would write to /var/log/ltm


@dataclass
class Member:
    address: str
    port: int
    up: bool
    reason: str
    enabled: bool
    monitor: str


def _covers(cidr: str, ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def _in_list(entries: list[Any], ip: str) -> bool:
    for e in entries:
        low, dash, high = str(e).partition("-")
        try:
            if dash and ipaddress.ip_address(low) <= ipaddress.ip_address(ip) <= ipaddress.ip_address(high):
                return True
        except (ValueError, TypeError):
            continue
        if not dash and _covers(str(e), ip):
            return True
    return False


def _port_in(entries: list[Any], port: int) -> bool:
    for e in entries:
        low, dash, high = str(e).partition("-")
        if low.isdigit() and (int(low) <= port <= int(high) if dash and high.isdigit() else int(low) == port):
            return True
    return False


class Simulation:
    def __init__(self, spec: CanonicalLabSpec, state: State) -> None:
        self.spec, self.state = spec, state
        self.objs = {n: {(t, a, name): o for t, a, name, o in iter_as3_objects(u["as3"])} for n, u in state.items()}
        self.backends = {n.data_ip: n for n in spec.nodes_by_role(NodeRole.BACKEND)}
        cmd = spec.f5_payloads.backend_fault_cmd or ""
        self.paths = {"/", *re.findall(r">\s*/usr/share/nginx/html(/[^\s;&]+)", cmd)}
        self.names = {name: ip for ip, name in re.findall(r"echo '([\d.]+) ([\w.-]+)'", cmd)}

    # ------------------------------------------------------------ lookups
    def ref(self, node: str, near: tuple[str, str, str], value: Any) -> tuple[tuple[str, str, str], dict[str, Any]] | None:
        name = value.get("use") if isinstance(value, dict) else value
        if not isinstance(name, str):
            return None
        parts = name.strip("/").split("/")
        key = tuple(parts) if len(parts) == 3 else (near[0], near[1], parts[-1])
        obj = self.objs[node].get(key)  # type: ignore[arg-type]
        return (key, obj) if obj else None  # type: ignore[return-value]

    def vlan_works(self, node: str, vlan: str) -> bool:
        """The other ends send untagged frames, so a tagged interface hears nothing."""
        obj = self.state[node]["do"].get(vlan)
        return bool(obj) and not any(i.get("tagged") for i in obj.get("interfaces", []))

    def route_to(self, node: str, ip: str) -> bool:
        return any(o["class"] == "SelfIp" and _covers(o["address"], ip) and self.vlan_works(node, str(o.get("vlan", "")).rsplit("/", 1)[-1]) for o in self.state[node]["do"].values())

    # ------------------------------------------------------------ health
    def serves(self, ip: str, port: int) -> str:
        n = self.backends.get(ip)
        if n is None:
            return ""
        return {53: "dns"}.get(port, "") if n.image == DNS_IMAGE else {80: "http", 443: "https"}.get(port, "")

    def worst_delay(self, ip: str) -> int:
        node = self.backends.get(ip)
        for link in self.spec.links:
            if node and node.id in link.node_ids() and link.impairment:
                return link.impairment.delay_ms + link.impairment.jitter_ms
        return 0

    def probe(self, node: str, key: tuple[str, str, str], monitor: Any, ip: str, port: int) -> str:
        """Why one health check fails, or ''."""
        found = self.ref(node, key, monitor)
        m = found[1] if found else {"monitorType": monitor if isinstance(monitor, str) else "http"}
        kind = m.get("monitorType", "http")
        ip, port = m.get("targetAddress") or ip, int(m.get("targetPort") or port)
        if not self.route_to(node, ip):
            return "No route to host"
        speaks = self.serves(ip, port)
        if not speaks:
            return "Could not connect" if ip in self.backends else "Response timed out"
        if found and 2 * self.worst_delay(ip) > 1000 * int(m.get("timeout", 16)):
            return "Response timed out"
        if kind in ("tcp", "tcp-half-open", "icmp", "gateway-icmp"):
            return ""
        if kind == "dns":
            if speaks != "dns":
                return "Response timed out"
            answer = self.names.get(m.get("queryName", "")) if m.get("queryType", "a") == "a" else None
            if answer is None:
                return "No answer of the requested type"
            return "" if not m.get("receive") or m["receive"] in answer else "Unable to match the expected answer"
        if kind == "https" and speaks != "https":
            return "SSL handshake failed"
        if kind == "http" and speaks == "https":
            return "Unable to match the receive string"
        if speaks == "dns":
            return "Response timed out"
        send = m.get("send")
        if send is None:
            return ""
        if not send.endswith("\r\n\r\n") and re.search(r"HTTP/1\.[01]", send):
            return "No successful responses received before deadline"
        path = (send.split() + ["", "/"])[1]
        first = "HTTP/1.1 200 OK" if urlsplit(path).path in self.paths else "HTTP/1.1 404 Not Found"
        return "" if not m.get("receive") or m["receive"] in first else "Unable to match the receive string"

    def members(self, node: str, key: tuple[str, str, str]) -> list[Member]:
        pool, out = self.objs[node][key], []
        mons = pool.get("monitors", [])
        least = pool.get("minimumMonitors", 1)
        need = len(mons) if least == "all" else min(int(least), len(mons))
        for m in pool.get("members", []):
            for ip in m.get("serverAddresses", []):
                why = [self.probe(node, key, mon, ip, int(m.get("servicePort", 80))) for mon in mons]
                fails = [w for w in why if w]
                up = len(mons) - len(fails) >= need
                out.append(Member(ip, int(m.get("servicePort", 80)), up, "" if up else fails[0], m.get("adminState", "enable") == "enable" and m.get("enable") is not False, "down" if not up else "up" if mons else "unchecked"))
        return out

    def usable(self, node: str, key: tuple[str, str, str]) -> list[Member]:
        return [m for m in self.members(node, key) if m.up and m.enabled]

    def services(self, node: str) -> list[tuple[tuple[str, str, str], dict[str, Any], str, int, str]]:
        """(key, object, address, port, protocol) of every listener."""
        out = []
        for key, o in self.objs[node].items():
            if not o["class"].startswith("Service_"):
                continue
            port = o.get("virtualPort", {"Service_HTTP": 80, "Service_HTTPS": 443}.get(o["class"], 0))
            for a in o.get("virtualAddresses", []):
                out.append((key, o, a[0] if isinstance(a, list) else a, int(port), "udp" if o["class"] == "Service_UDP" else "tcp"))
        return out

    # ------------------------------------------------------------ the pair
    def _allows(self, node: str, service: str) -> bool:
        ha = next((o for n, o in self.state[node]["do"].items() if o["class"] == "SelfIp" and str(o.get("vlan", "")).endswith("ha")), None)
        allow = ha.get("allowService", "default") if ha else "none"
        return allow in ("default", "all") or (isinstance(allow, list) and (service in allow or "default" in allow))

    def failover(self) -> dict[str, str]:
        nodes = list(self.state)
        if len(nodes) < 2:
            return {nodes[0]: "ACTIVE"}
        # A unit that hears its peer lets the first one be active; one that does not takes over.
        hears = {n: self._allows(n, "udp:1026") for n in nodes}
        return {n: "ACTIVE" if i == 0 or not hears[n] else "STANDBY" for i, n in enumerate(nodes)}

    def sync(self) -> str:
        if len(self.state) < 2:
            return "Standalone"
        for n, unit in self.state.items():
            if not self._allows(n, "tcp:4353"):
                return "Disconnected"
            if next((o.get("configsyncIp") for o in unit["do"].values() if o["class"] == "ConfigSync"), None) in (None, "none"):
                return "Disconnected"
        first, *rest = self.objs.values()
        return "In Sync" if all(r == first for r in rest) else "Changes Pending"

    def active(self) -> str:
        return next(n for n, s in self.failover().items() if s == "ACTIVE")

    # ------------------------------------------------------------ firewall, iRules, WAF
    def firewall(self, node: str, key: tuple[str, str, str], vs: dict[str, Any], src: str, dst: str, port: int, proto: str) -> str:
        found = self.ref(node, key, vs.get("policyFirewallEnforced"))
        if not found:
            return "accept"
        rules: list[dict[str, Any]] = []
        for r in found[1].get("rules", []):
            inner = self.ref(node, key, r) if "use" in r else None
            rules += inner[1].get("rules", []) if inner else [r]
        for r in rules:
            if r.get("protocol", "any") not in ("any", proto):
                continue
            ok = True
            for side, ip, p in (("source", src, 40112), ("destination", dst, port)):
                want = r.get(side) or {}
                if want.get("addressLists"):
                    ok &= any(_in_list(x[1].get("addresses", []), ip) for e in want["addressLists"] if (x := self.ref(node, key, e)))
                if want.get("portLists"):
                    ok &= any(_port_in(x[1].get("ports", []), p) for e in want["portLists"] if (x := self.ref(node, key, e)))
            if ok:
                return str(r.get("action", "accept"))
        return "accept"

    @staticmethod
    def irule(code: str, src: str, path: str) -> tuple[str, int, str]:
        """What an iRule does to a request: ("", 0, "") for nothing, else (kind, code, detail)."""
        code = re.sub(r"^\s*#.*$", "", code, flags=re.M)
        known = set(re.findall(r"\bset\s+(\w+)", code)) | {"static"}
        for var in re.findall(r"\$(\w+)", code):
            if var not in known:
                return "error", 0, var
        net = re.search(r"IP::client_addr\]\s+equals\s+([\d./]+)", code)
        if re.search(r"^\s*(reject|drop)\s*$", code, re.M) and (not net or _covers(net[1], src)):
            return "reject", 0, ""
        when = re.search(r"HTTP::(?:uri|path)\]\s+(starts_with|equals)\s+\"([^\"]*)\"", code)
        hit = not when or (path.startswith(when[2]) if when[1] == "starts_with" else path == when[2])
        unless = re.search(r"not\s*\(?\s*\[HTTP::(?:uri|path)\]\s+starts_with\s+\"([^\"]*)\"|!\s*\(?\s*\[HTTP::(?:uri|path)\]\s+starts_with\s+\"([^\"]*)\"", code)
        if unless and path.startswith(unless[1] or unless[2]):
            hit = False
        if hit and (m := re.search(r"HTTP::respond\s+(\d{3})", code)):
            return "respond", int(m[1]), ""
        if hit and (m := re.search(r"HTTP::redirect\s+\"([^\"]+)\"", code)):
            return "redirect", 302, m[1]
        return "", 0, ""

    @staticmethod
    def waf(policy: dict[str, Any], src: str, path: str, query: str, status: int | None, method: str = "GET") -> str:
        """The violation that blocks a request (or, with a status, the response), or ''."""
        if policy.get("enforcementMode") != "blocking":
            return ""
        block = {v["name"] for v in policy.get("blocking-settings", {}).get("violations", []) if v.get("block")}
        if status is not None:
            codes = policy.get("general", {}).get("allowedResponseCodes", ALLOWED_CODES)
            return "VIOL_HTTP_RESPONSE_STATUS" if status >= 400 and status not in codes and "VIOL_HTTP_RESPONSE_STATUS" in block else ""
        for w in policy.get("whitelist-ips", []):
            if w.get("blockRequests") == "always" and _covers(f"{w['ipAddress']}/{w.get('ipMask', '255.255.255.255')}", src):
                return "VIOL_BLACKLISTED_IP"
        if "VIOL_METHOD" in block and any(m["name"] == method and m.get("$action") == "delete" for m in policy.get("methods", [])):
            return "VIOL_METHOD"
        if "VIOL_URL" in block and (urls := policy.get("urls")):
            listed = [u for u in urls if u.get("$action") != "delete"]
            match = next((u for u in listed if u["name"] == path), None) or next((u for u in listed if u.get("type") == "wildcard" and fnmatch.fnmatchcase(path, u["name"])), None)
            any_url = not any(u["name"] == "*" and u.get("$action") == "delete" for u in urls)
            if (match and match.get("isAllowed") is False) or (not match and not any_url):
                return "VIOL_URL"
        ext = path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else "no_ext"
        for t in policy.get("filetypes", []):
            if t["name"] not in (ext, "*"):
                continue
            if t.get("allowed") is False and "VIOL_FILETYPE" in block:
                return "VIOL_FILETYPE"
            if t.get("checkUrlLength") and len(path) > t.get("urlLength", 100) and "VIOL_URL_LENGTH" in block:
                return "VIOL_URL_LENGTH"
            if t.get("checkQueryStringLength") and len(query) > t.get("queryStringLength", 1000) and "VIOL_QUERY_STRING_LENGTH" in block:
                return "VIOL_QUERY_STRING_LENGTH"
        args = dict(parse_qsl(query, keep_blank_values=True))
        for p in policy.get("parameters", []):
            v = args.get(p["name"])
            if v is None:
                if p.get("mandatory") and "VIOL_MANDATORY_PARAMETER" in block:
                    return "VIOL_MANDATORY_PARAMETER"
                continue
            if p.get("checkMaxValueLength") and len(v) > p.get("maximumLength", 10) and "VIOL_PARAMETER_VALUE_LENGTH" in block:
                return "VIOL_PARAMETER_VALUE_LENGTH"
            if p.get("dataType") == "integer" and not re.fullmatch(r"-?\d+", v) and "VIOL_PARAMETER_DATA_TYPE" in block:
                return "VIOL_PARAMETER_DATA_TYPE"
            for o in p.get("valueMetacharOverrides", []) if p.get("checkMetachars") else []:
                if not o.get("isAllowed") and chr(int(o["metachar"], 16)) in v and "VIOL_PARAMETER_VALUE_METACHAR" in block:
                    return "VIOL_PARAMETER_VALUE_METACHAR"
        if policy.get("signature-settings", {}).get("signatureStaging") is False and SQLI.search(unquote(query)):
            return "VIOL_ATTACK_SIGNATURE"
        return ""

    # ------------------------------------------------------------ requests
    def listener(self, node: str, src: str, ip: str, port: int, proto: str) -> tuple[tuple[str, str, str], dict[str, Any]] | str:
        """The virtual server a packet reaches, or how it ends without one."""
        side = "external" if _covers("10.1.10.0/24", src) else "internal"
        if not self.vlan_works(node, side):
            return TIMEOUT
        here = [s for s in self.services(node) if s[2] == ip]
        if not here:
            return TIMEOUT  # nobody answers ARP for it
        hit = next((s for s in here if s[3] == port and s[4] == proto), None)
        if hit is None or hit[1].get("enable") is False:
            return REFUSED if proto == "tcp" else TIMEOUT
        vlans = [str(v.get("bigip") or v.get("use") if isinstance(v, dict) else v).rsplit("/", 1)[-1] for v in hit[1].get("allowVlans") or []]
        if vlans and side not in vlans:
            return TIMEOUT
        action = self.firewall(node, hit[0], hit[1], src, ip, port, proto)
        if action not in ("accept", "accept-decisively"):
            return REFUSED if action == "reject" else TIMEOUT
        return hit[0], hit[1]

    def connect(self, src: str, ip: str, port: int) -> str:
        """'' when a TCP connection opens."""
        if ip in self.backends:
            return "" if self.serves(ip, port) in ("http", "https", "dns") else REFUSED
        hit = self.listener(self.active(), src, ip, port, "tcp")
        if isinstance(hit, str):
            return hit
        key, vs = hit
        pool = self.ref(self.active(), key, vs.get("pool"))
        # With no member to use the BIG-IP resets new connections straight away.
        return RESET if pool and not self.usable(self.active(), pool[0]) else ""

    def http(self, src: str, url: str, method: str = "GET") -> Reply:
        u = urlsplit(url)
        ip, port, path = u.hostname or "", u.port or (443 if u.scheme == "https" else 80), u.path or "/"
        page = lambda: Reply(200, body="<html><body>F5 LabForge web server</body></html>") if path in self.paths else Reply(404, body="<html><body>404 Not Found</body></html>")  # noqa: E731
        if ip in self.backends:
            speaks = self.serves(ip, port)
            if speaks not in ("http", "https"):
                return Reply(fail=REFUSED)
            return page() if speaks == u.scheme else Reply(fail=TLS_FAIL) if u.scheme == "https" else Reply(400)
        node = self.active()
        hit = self.listener(node, src, ip, port, "tcp")
        if isinstance(hit, str):
            return Reply(fail=hit)
        key, vs = hit
        name = "/" + "/".join(key)
        if vs["class"] not in ("Service_HTTP", "Service_HTTPS"):
            return page() if not self.connect(src, ip, port) else Reply(fail=RESET)
        rules = [r[1].get("iRule", "") for e in vs.get("iRules") or [] if (r := self.ref(node, key, e)) and isinstance(r[1].get("iRule"), str)]
        acts = [self.irule(code, src, path) for code in rules]
        if any(a[0] == "reject" for a in acts):
            return Reply(fail=RESET)
        if vs["class"] == "Service_HTTPS":
            tls = self.ref(node, key, vs.get("serverTLS"))
            if u.scheme != "https":
                return Reply(fail=RESET)
            if tls:
                suites = [c for c in re.split(r"[:,]", tls[1].get("ciphers") or "DEFAULT") if c and c[0] not in "!-"]
                old = tls[1].get("tls1_2Enabled", True) and any("ECDSA" not in c for c in suites)  # the certificate is RSA
                if not old and not tls[1].get("tls1_3Enabled", True):
                    return Reply(fail=TLS_FAIL, log=[f"warning tmm[11021]: 01260009:4: {src}:40112 -> {ip}:{port}: Connection error: ssl_select_suite:9282: alert(40) no shared ciphers"])
        elif u.scheme == "https":
            return Reply(fail=TLS_FAIL)
        waf = self.ref(node, key, vs.get("policyWAF"))
        policy = json.loads(waf[1]["policy"]["text"])["policy"] if waf and isinstance(waf[1].get("policy"), dict) and "text" in waf[1]["policy"] else None
        if vs.get("profileAccess"):
            return Reply(302, headers=["Location: /my.policy"])
        for (kind, code, what), entry in zip(acts, vs.get("iRules") or []):
            rule = self.ref(node, key, entry)
            rname = "/" + "/".join(rule[0]) if rule else "iRule"
            if kind == "error":
                return Reply(fail=RESET, log=[f"err tmm[11021]: 01220001:3: TCL error: {rname} <HTTP_REQUEST> - can't read \"{what}\": no such variable while executing \"pool ${what}\""])
            if kind == "respond":
                return Reply(code, body="<html><body><h1>Scheduled maintenance</h1></body></html>")
            if kind == "redirect":
                return Reply(code, headers=["Location: " + what.replace("[HTTP::host]", ip).replace("[HTTP::uri]", path)])
        if policy and (v := self.waf(policy, src, path, u.query, None, method)):
            return Reply(403, body=BLOCK_PAGE, log=[f"ASM {v}"])
        pool = self.ref(node, key, vs.get("pool"))
        if not pool or not (up := self.usable(node, pool[0])):
            return Reply(fail=RESET, log=[f"err tmm[11021]: 01010028:3: No members available for pool {'/' + '/'.join(pool[0])}"] if pool else [f"warning: {name} has no pool"])
        member = up[0]
        server = self.backends[member.address]
        if vs.get("snat", "auto") == "none" and not self.owns(server.gateway):
            return Reply(fail=TIMEOUT)  # the server answers the client some other way
        speaks = self.serves(member.address, member.port)
        if bool(vs.get("clientTLS")) != (speaks == "https"):
            return Reply(fail=RESET, log=["warning tmm[11021]: 01260013:4: SSL Handshake failed for TCP " + f"10.1.20.245:40112 -> {member.address}:{member.port}"]) if vs.get("clientTLS") else Reply(400)
        out = page()
        if policy and (v := self.waf(policy, src, path, u.query, out.code)):
            return Reply(403, body=BLOCK_PAGE, log=[f"ASM {v}"])
        return out

    def owns(self, ip: str | None) -> bool:
        return bool(ip) and any(o["class"] == "SelfIp" and o["address"].split("/")[0] == ip for u in self.state.values() for o in u["do"].values())

    def dns(self, src: str, server: str, name: str, qtype: str = "a", tcp: bool = False) -> tuple[str, str]:
        """(failure, address). An empty address without a failure is an empty answer."""
        if server not in self.backends:
            node = self.active()
            hit = self.listener(node, src, server, 53, "tcp" if tcp else "udp")
            if isinstance(hit, str):
                return hit, ""
            pool = self.ref(node, hit[0], hit[1].get("pool"))
            up = self.usable(node, pool[0]) if pool else []
            if not up or (hit[1].get("snat", "auto") == "none" and not self.owns(self.backends[up[0].address].gateway)):
                return TIMEOUT, ""
            if self.serves(up[0].address, up[0].port) != "dns":
                return TIMEOUT, ""
        elif self.serves(server, 53) != "dns":
            return REFUSED, ""
        return "", self.names.get(name, "") if qtype.lower() == "a" else ""

    # ------------------------------------------------------------ APM
    def logon(self, user: str, idle: int = 0) -> tuple[str, list[str]]:
        """Walk the access policy as a user with the right password. Returns the ending and what APM logs."""
        from services.apm_labs import USERS, walk

        return walk(self.state[self.active()].get("apm", {}), self.services(self.active()), USERS.get(user.lower()), user, idle)

    # ------------------------------------------------------------ verification checks
    def icontrol(self, node: str, target: str) -> dict[str, str]:
        parts = target.strip("/").split("/")
        area, kind, rest = parts[2], parts[3], parts[4:]
        names = [p.strip("~").split("~") for p in rest if p.startswith("~")]
        if area == "cm" and kind == "device-group":
            o = self.state[node]["do"].get(names[0][-1], {})
            return {"autoSync": "enabled" if o.get("autoSync") else "disabled"}
        if not names or len(names[0]) != 3:
            return {}
        key = tuple(names[0])
        o = self.objs[node].get(key)  # type: ignore[arg-type]
        if o is None:
            return {}
        if kind == "pool" and len(names) > 1:
            ip, _, port = names[1][-1].rpartition(":")
            m = next((m for m in self.members(node, key) if m.address == ip and m.port == int(port)), None)  # type: ignore[arg-type]
            limit = next((str(x.get("connectionLimit", 0)) for x in o.get("members", []) if ip in x.get("serverAddresses", [])), "0")
            session = ("monitor-enabled" if o.get("monitors") else "user-enabled") if m and m.enabled else "user-disabled"
            return {"status.availabilityState": "available" if m.up else "offline", "connectionLimit": limit, "session": session} if m else {}
        if kind == "pool":
            return {"minActiveMembers": str(o.get("minimumMembersActive", 1))}
        if kind == "monitor":
            return {"timeout": str(o.get("timeout", 16)), "interval": str(o.get("interval", 5))}
        if kind == "profile":
            return {"insertXforwardedFor": "enabled" if o.get("xForwardedFor") else "disabled"}
        vlans = bool(o.get("allowVlans"))
        ip, port = next(((s[2], s[3]) for s in self.services(node) if s[0] == key), ("", 0))
        pool = self.ref(node, key, o.get("pool"))  # type: ignore[arg-type]
        snat = o.get("snat", "auto")
        return {
            "destination": f"/{key[0]}/{ip}:{port}", "ipProtocol": "udp" if o["class"] == "Service_UDP" else "tcp", "vlansEnabled" if vlans else "vlansDisabled": "true",
            "disabled" if o.get("enable") is False else "enabled": "true", "pool": "/" + "/".join(pool[0]) if pool else "none",
            "sourceAddressTranslation.type": "none" if snat == "none" else "automap",
            "status.availabilityState": "available" if pool and self.usable(node, pool[0]) else "offline",
        }

    def check(self, c: VerificationCheck) -> str:
        """What this check would report."""
        src = next((n.data_ip for n in self.spec.nodes if n.id == c.source_node and n.data_ip), CLIENT_IP)
        if c.type == "http_status":
            reply = self.http(src, c.target)
            return str(reply.code) if reply.code else "000"
        if c.type == "tcp_connect":
            host, _, port = c.target.rpartition(":")
            return "open" if not self.connect(src, host.strip("[]"), int(port)) else "closed"
        if c.type == "ha_state":
            if c.target == "sync":
                return "in-sync" if self.sync() == "In Sync" else self.sync()
            return "one-active" if list(self.failover().values()).count("ACTIVE") == 1 else "both active"
        if c.type == "apm_logon":
            user, _, idle = c.target.partition(" idle ")
            return self.logon(user, int(idle or 0))[0]
        node = c.source_node if c.source_node in self.state else next(iter(self.state))
        key = c.expected_value.partition("=")[0]
        return f"{key}={self.icontrol(node, c.target).get(key, '<missing>')}"

    def checks(self) -> list[tuple[VerificationCheck, str, bool]]:
        return [(c, got := self.check(c), got == c.expected_value) for c in self.spec.verification_checks]


@dataclass(frozen=True)
class Verdict:
    """yes: breaks and recovers as designed. wrong: it does not. unknown: it uses things not simulated."""

    state: str
    reasons: list[str] = field(default_factory=list)  # names the fault: for the model that wrote the lab, not the learner
    public: str = ""


# What the simulation understands. Anything else in a lab means it cannot judge it.
_SERVICE = {"class", "virtualAddresses", "virtualPort", "pool", "snat", "remark", "label", "enable", "iRules", "allowVlans", "policyFirewallEnforced", "policyWAF", "profileHTTP", "persistenceMethods",
            "serverTLS", "clientTLS", "redirect80", "profileAccess"}
KNOWN_PROPS: dict[str, set[str]] = {
    **{c: _SERVICE for c in ("Service_HTTP", "Service_HTTPS", "Service_TCP", "Service_UDP")},
    "Pool": {"class", "loadBalancingMode", "members", "monitors", "minimumMonitors", "minimumMembersActive", "remark", "label"},
    "Monitor": {"class", "monitorType", "send", "receive", "interval", "timeout", "queryName", "queryType", "answerContains", "targetAddress", "targetPort", "remark", "label"},
    "TLS_Server": {"class", "certificates", "ciphers", "tls1_0Enabled", "tls1_1Enabled", "tls1_2Enabled", "tls1_3Enabled", "remark", "label"},
    "TLS_Client": {"class", "validateCertificate", "remark", "label"}, "Certificate": {"class", "certificate", "privateKey", "remark", "label"},
    "HTTP_Profile": {"class", "xForwardedFor", "remark", "label"}, "iRule": {"class", "iRule", "remark", "label"},
    "Firewall_Address_List": {"class", "addresses", "remark", "label"}, "Firewall_Port_List": {"class", "ports", "remark", "label"},
    "Firewall_Rule_List": {"class", "rules", "remark", "label"}, "Firewall_Policy": {"class", "rules", "remark", "label"},
    "WAF_Policy": {"class", "policy", "ignoreChanges", "enforcementMode", "remark", "label"},
}
KNOWN_MEMBER = {"servicePort", "serverAddresses", "shareNodes", "adminState", "enable", "connectionLimit", "ratio", "priorityGroup", "remark"}
KNOWN_WAF = {"name", "description", "template", "applicationLanguage", "enforcementMode", "blocking-settings", "response-pages", "methods", "urls", "filetypes", "parameters", "whitelist-ips", "general",
             "signature-settings", "caseInsensitive", "type"}
RULE_WORDS = {"IP::client_addr", "IP::addr", "HTTP::uri", "HTTP::path", "HTTP::host", "HTTP::respond", "HTTP::redirect", "HTTP::header"}


def not_simulated(spec: CanonicalLabSpec) -> list[str]:
    """Things in this lab that the simulation does not know."""
    out: set[str] = set()
    for fixed in (False, True):
        for unit in lab_state(spec, fixed).values():
            for _, _, _, o in iter_as3_objects(unit["as3"]):
                cls = o["class"]
                if cls not in KNOWN_PROPS:
                    out.add(cls)
                    continue
                out |= {f"{cls}.{p}" for p in set(o) - KNOWN_PROPS[cls]}
                if cls == "Pool":
                    out |= {f"Pool.members.{p}" for m in o.get("members", []) for p in set(m) - KNOWN_MEMBER}
                if cls == "Monitor" and o.get("monitorType", "http") not in ("http", "https", "tcp", "tcp-half-open", "icmp", "gateway-icmp", "dns"):
                    out.add(f"{o['monitorType']} monitor")
                if cls == "iRule":
                    code = re.sub(r"^\s*#.*$", "", str(o.get("iRule", "")), flags=re.M)
                    words = set(re.findall(r"\b[A-Z]+::\w+", code)) - RULE_WORDS
                    flow = set(re.findall(r"\b(?:switch|foreach|while|table|class|after|catch|proc|regexp|binary|persist|node|else|elseif)\b", code))
                    if words or flow or len(re.findall(r"\bwhen\s", code)) > 2:
                        out.add("iRule logic")
                if cls == "WAF_Policy" and isinstance(o.get("policy"), dict) and "text" in o["policy"]:
                    try:
                        out |= {f"WAF {k}" for k in set(json.loads(o["policy"]["text"]).get("policy", {})) - KNOWN_WAF}
                    except (ValueError, AttributeError):
                        out.add("WAF policy")
            for name, o in unit["do"].items():
                if o["class"] in ("RouteDomain", "Tunnel", "Trunk"):
                    out.add(o["class"])
    cmd = spec.f5_payloads.backend_fault_cmd or ""
    if cmd and not re.search(r"/usr/share/nginx/html|/etc/hosts", cmd):
        out.add("the command on the backends")
    return sorted(out)


@lru_cache(maxsize=256)
def _judge(spec_json: str) -> Verdict:
    spec = CanonicalLabSpec.model_validate_json(spec_json)
    try:
        broken = Simulation(spec, lab_state(spec, False)).checks()
        fixed = Simulation(spec, lab_state(spec, True)).checks()
    except (KeyError, ValueError, TypeError, IndexError, AttributeError, StopIteration):
        return Verdict("unknown", [], "It does things the simulation does not know, so nobody has checked that it breaks and recovers as designed.")
    reasons = []
    if all(ok for *_, ok in broken):
        reasons.append("Simulation of the broken lab: every verification check already passes, so the fault does not show. " + "; ".join(f"{c.type} {c.target} gives {got}" for c, got, _ in broken))
    reasons += [f"Simulation of the corrected lab: {c.type} {c.target} still gives '{got}' where '{c.expected_value}' is expected" for c, got, ok in fixed if not ok]
    if not reasons:
        return Verdict("yes")
    if strange := not_simulated(spec):
        return Verdict("unknown", [], f"It uses things the simulation does not know ({', '.join(strange[:3])}), so nobody has checked that it breaks and recovers as designed.")
    return Verdict("wrong", reasons, "In the simulation this lab does not break and recover as designed. It may not be solvable.")


def judge(spec: CanonicalLabSpec) -> Verdict:
    return _judge(spec.model_dump_json())


def faithful(spec: CanonicalLabSpec) -> bool:
    """Whether the simulation reproduces this lab: it fails its checks broken and passes them fixed."""
    return judge(spec).state == "yes"
