"""A console for labs that are not deployed. It answers the commands people troubleshoot with, from the
simulation. No command is ever run on a computer: the text is taken apart here and answered here.
"""

from __future__ import annotations

import re
import shlex
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from models.lab_spec import CLIENT_IP, CanonicalLabSpec, NodeRole
from services.lab_state import State, render_tmsh
from services.simulator import REFUSED, RESET, TIMEOUT, TLS_FAIL, Reply, Simulation

LINE, MAX_INPUT = "-" * 72, 500
HELP_BIGIP = """Simulated commands (nothing here changes the lab; give your fix in the diagnosis below):
  tmsh list ltm virtual|pool|monitor|rule|profile|persistence [name] [property]
  tmsh list net self|vlan|route      tmsh list cm device|device-group
  tmsh list security firewall ...    tmsh list apm ...
  tmsh show ltm virtual|pool [name] [members]      tmsh show ltm node
  tmsh show cm sync-status|failover-status         tmsh show security firewall policy
  tmsh show net arp|route                          tmsh show sys version
  curl [-I] [-k] [-v] URL     ping ADDRESS     nc -zv ADDRESS PORT     dig @SERVER NAME [TYPE] [+tcp]
  openssl s_client -connect ADDRESS:PORT       tail /var/log/ltm|asm|apm
You can add | grep TEXT, | head -N, | tail -N or | wc -l."""
HELP_LINUX = """Simulated commands:
  curl [-I] [-k] [-v] URL     ping ADDRESS     nc -zv ADDRESS PORT
  dig @SERVER NAME [TYPE] [+tcp]       openssl s_client -connect ADDRESS:PORT       ip addr       ip route
You can add | grep TEXT, | head -N, | tail -N or | wc -l."""
HELP_APM = "\n  logon USER [idle SECONDS]     log on to the portal as a user, then read /var/log/apm on the BIG-IP"
NOT_HERE = {"tcpdump": "Packet captures are not simulated. curl -v, the pool members' status and /var/log/ltm show most of what you need."}


def _split_pipes(text: str) -> tuple[list[str], str]:
    """The commands between pipes, and the text outside quotes."""
    parts, bare, quote = [""], "", ""
    for ch in text:
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "\"'":
            quote = ch
        elif ch == "|":
            parts.append("")
            continue
        else:
            bare += ch
        parts[-1] += ch
    return [p.strip() for p in parts], bare


class Console:
    def __init__(self, spec: CanonicalLabSpec, state: State, at: datetime | None = None) -> None:
        self.spec, self.state, self.sim = spec, state, Simulation(spec, state)
        self.at = at or datetime.now(timezone.utc)
        self.configs = {b["node"]: b["config"] for b in render_tmsh(spec, state)}
        self.policies = {b["node"]: b["policies"] for b in render_tmsh(spec, state)}

    def nodes(self) -> list[str]:
        return [*self.state, *(n.id for n in self.spec.nodes if n.role != NodeRole.F5_BIGIP)]

    def prompt(self, node: str) -> str:
        if node not in self.state:
            return f"[root@{node} ~]#"
        if len(self.state) == 1:
            return f"[root@{node}:Active:Standalone] config #"
        return f"[root@{node}:{self.sim.failover()[node].title()}:{self.sim.sync()}] config #"

    # ------------------------------------------------------------ entry
    def run(self, node: str, text: str) -> str:
        text = text.strip()
        if not text:
            return ""
        if len(text) > MAX_INPUT:
            return "That command is too long for the simulated console."
        (head, *pipes), bare = _split_pipes(text)
        if any(c in bare for c in ";&`<>") or "$(" in bare:
            return "Only single commands are simulated, with | grep, head, tail or wc."
        try:
            args = shlex.split(head)
            if not args:
                return "syntax error near unexpected token `|'"
            out = self._command(node, args)
            for p in pipes:
                out = self._pipe(out, shlex.split(p))
        except ValueError:
            return "syntax error: a quote is not closed"
        return out

    def _pipe(self, text: str, args: list[str]) -> str:
        lines = text.split("\n") if text else []
        cmd, rest = (args[0], args[1:]) if args else ("", [])
        if cmd == "grep":
            flags = "".join(a[1:] for a in rest if a.startswith("-") and a[1:].isalpha())
            words = [a for a in rest if not (a.startswith("-") and a[1:].isalpha())]
            if not words:
                return "usage: grep TEXT"
            low = "i" in flags
            # "a\|b" and -E "a|b" look for either; anything else is plain text.
            want = [w.lower() if low else w for w in re.split(r"\\?\|", words[0]) if w]
            return "\n".join(x for x in lines if any(w in (x.lower() if low else x) for w in want) != ("v" in flags))
        n = next((int(m[1]) for a in rest if (m := re.fullmatch(r"-n?(\d{1,5})", a))), next((int(a) for a in rest if a.isdigit()), 10))
        if cmd == "head":
            return "\n".join(lines[:n])
        if cmd == "tail":
            return "\n".join(lines[-n:] if n else [])
        if cmd == "wc":
            return str(len(lines))
        if cmd in ("less", "more", "cat"):
            return text
        return f"{cmd}: only grep, head, tail and wc are simulated after a pipe"

    def _command(self, node: str, args: list[str]) -> str:
        big = node in self.state
        cmd, rest = args[0], args[1:]
        if cmd in ("tmsh", "list", "show") and big:
            return self.tmsh(node, rest if cmd == "tmsh" else args)
        if cmd in ("help", "?"):
            return (HELP_BIGIP if big else HELP_LINUX) + (HELP_APM if self.spec.practice_only and not big else "")
        if cmd in NOT_HERE:
            return NOT_HERE[cmd]
        src = self._source(node)
        if cmd == "curl":
            return self.curl(src, rest)
        if cmd == "ping":
            return self.ping(node, next((a for a in rest if not a.startswith("-") and not a.isdigit()), ""))
        if cmd in ("nc", "telnet"):
            where = [a for a in rest if not a.startswith("-")]
            return self.nc(src, where)
        if cmd == "dig":
            return self.dig(src, rest)
        if cmd == "openssl":
            return self.openssl(src, rest)
        if cmd == "hostname":
            return next((o["hostname"] for o in self.state[node]["do"].values() if o["class"] == "System"), node) if big else node
        if cmd == "ip" and not big:
            n = self.spec.node(node)
            net = "10.1.10.0/24" if n.role == NodeRole.CLIENT else "10.1.20.0/24"
            if rest[:1] and rest[0].startswith("r"):
                other = "10.1.20.0/24" if n.role == NodeRole.CLIENT else "10.1.10.0/24"
                return f"{net} dev eth1 proto kernel scope link src {n.data_ip}" + (f"\n{other} via {n.gateway} dev eth1" if n.gateway else "")
            return f"2: eth1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet {n.data_ip}/24 scope global eth1"
        if cmd == "logon" and self.spec.practice_only and not big:
            m = re.fullmatch(r"(\w{1,20})(?: idle (\d{1,6}))?", " ".join(rest))
            if not m:
                return "usage: logon USER [idle SECONDS]"
            end, _ = self.sim.logon(m[1], int(m[2] or 0))
            idle = f" After {m[2]} idle seconds: " if m[2] else " "
            return f"Logging on to https://10.1.10.100/ as {m[1]}.{idle}" + ("the webtop is open." if end == "allow" else "session expired, please log on again." if m[2] and self.sim.logon(m[1])[0] == "allow" else "access denied.")
        if big and cmd in ("tail", "cat", "less", "head", "grep", "zgrep"):
            path = next((a for a in rest if a.startswith("/")), "")
            text = {"/var/log/ltm": self.ltm_log, "/var/log/apm": self.apm_log, "/var/log/asm": self.asm_log}.get(path, lambda _: None)(node)
            if text is None:
                return f"{cmd}: {path or 'no file given'}: only /var/log/ltm, /var/log/asm and /var/log/apm are simulated"
            return self._pipe(text, [cmd, *(a for a in rest if a != path)]) if cmd != "zgrep" else text
        return f"-bash: {cmd[:40]}: not simulated. Type help for the commands that are."

    def _source(self, node: str) -> str:
        return "10.1.20.245" if node in self.state else self.spec.node(node).data_ip or CLIENT_IP

    # ------------------------------------------------------------ tmsh
    def _blocks(self, node: str) -> list[tuple[str, str, list[str]]]:
        """(kind, name, lines) of every object in the unit's configuration."""
        out: list[tuple[str, str, list[str]]] = []
        for raw in re.split(r"\n(?=[a-z]+ [a-z])", self.configs[node]):
            lines = raw.rstrip("\n").split("\n")
            words = lines[0].split()
            if len(words) > 2 and "{" in words:
                head = words[: words.index("{")]
                named = head[-1].startswith("/") or head[:2] == ["auth", "partition"]
                out.append((" ".join(head[:-1] if named else head), head[-1] if named else "", lines))
        return out

    def tmsh(self, node: str, args: list[str]) -> str:
        args = [a for a in args if a not in ("-q", "-c", "recursive", "all-properties", "one-line")]
        if len(args) == 1 and " " in args[0]:
            args = args[0].split()
        if not args:
            return "Type the whole command, for example: tmsh list ltm virtual"
        verb, rest = args[0], args[1:]
        if verb in ("modify", "create", "delete", "run", "save", "load", "edit", "mv"):
            return "The simulated BIG-IP is read-only. When you know the fix, give it in the diagnosis below."
        if verb == "list":
            return self._list(node, rest)
        if verb == "show":
            return self._show(node, rest)
        return f"Syntax Error: unexpected argument \"{verb[:40]}\""

    def _list(self, node: str, words: list[str]) -> str:
        blocks = self._blocks(node)
        kinds = {k for k, _, _ in blocks}
        kind: list[str] = []
        while words and any(k == " ".join([*kind, words[0]]) or k.startswith(" ".join([*kind, words[0]]) + " ") for k in kinds):
            kind.append(words.pop(0))
        want = " ".join(kind)
        known = {"ltm", "net", "cm", "sys", "security", "apm", "auth", "asm"}
        if not want:
            return "" if words and words[0] in known else f"Syntax Error: unexpected argument \"{(words or ['?'])[0][:40]}\""
        found = [b for b in blocks if b[0] == want or b[0].startswith(want + " ")]
        if words:
            name = words[0]
            named = [b for b in found if b[1] == name or b[1].rsplit("/", 1)[-1] == name]
            if named:
                found, words = named, words[1:]
            elif name.startswith("/") or not any(re.match(rf"    {re.escape(name)}\b", x) for _, _, ls in found for x in ls):
                return f"01020036:3: The requested {want.split()[-1]} ({name[:80]}) was not found."
        if not words:
            return "\n".join("\n".join(ls) for _, _, ls in found)
        out = []
        for _, _, ls in found:
            keep, depth, on = [], 0, False
            for x in ls[1:-1]:
                if depth == 0:
                    on = any(re.match(rf"    {re.escape(w)}(\s|$)", x) for w in words)
                if on:
                    keep.append(x)
                depth += x.count("{") - x.count("}")
            missing = [f"    {w} none" for w in words if not any(re.match(rf"    {re.escape(w)}(\s|$)", x) for x in keep)]
            out.append("\n".join([ls[0], *keep, *missing, "}"]))
        return "\n".join(out)

    def status(self, node: str) -> str:
        """The live state the toolkit reads: virtual servers, pools, failover and sync."""
        return "\n".join(self._show(node, w.split()) for w in ("ltm virtual", "ltm pool members", "cm failover-status", "cm sync-status"))

    def _show(self, node: str, words: list[str]) -> str:
        area, what, rest = (words + ["", ""])[0], (words + ["", ""])[1], [w for w in words[2:] if w != "members"]
        members, name = "members" in words, rest[0] if rest else ""
        pick = lambda key: not name or name in ("/" + "/".join(key), key[2])  # noqa: E731
        if (area, what) == ("ltm", "virtual"):
            out = []
            for key, o, ip, port, _ in self.sim.services(node):
                if pick(key):
                    pool = self.sim.ref(node, key, o.get("pool"))
                    ok = bool(pool and self.sim.usable(node, pool[0]))
                    off = o.get("enable") is False
                    why = "The virtual server has been disabled" if off else "The virtual server is available" if ok else "The children pool member(s) are down" if pool and not any(m.up for m in self.sim.members(node, pool[0])) else "The children pool member(s) might be disabled" if pool else "The children pool member(s) either don't have service checking enabled, or service check results are not available yet"
                    out.append(f"{LINE}\nLtm::Virtual Server: {'/'.join(['', *key])}\n{LINE}\nStatus\n  Availability     : {'available' if ok else 'offline' if pool else 'unknown'}\n  State            : {'disabled' if off else 'enabled'}\n  Reason           : {why}\n  Destination      : {ip}:{port}\n")
            return "\n".join(out) or f"01020036:3: The requested Virtual Server ({name[:80]}) was not found."
        if (area, what) == ("ltm", "pool"):
            out = []
            for key, o in self.sim.objs[node].items():
                if o["class"] != "Pool" or not pick(key):
                    continue
                ms = self.sim.members(node, key)
                up = [m for m in ms if m.up and m.enabled]
                text = f"{LINE}\nLtm::Pool: {'/'.join(['', *key])}\n{LINE}\nStatus\n  Availability : {'available' if any(m.up for m in ms) else 'offline'}\n  State        : enabled\n  Reason       : {'The pool is available' if up else 'The children pool member(s) are disabled' if any(m.up for m in ms) else 'The children pool member(s) are down'}\n  Current Active Members : {len(up)}\n  Available Members      : {len(up)}\n"
                for m in ms if members else []:
                    why = "Pool member is available" if m.up and m.enabled else "Pool member is available, user disabled" if m.up else f"Pool member has been marked down by a monitor. {m.reason}."
                    text += f"\n  {LINE[2:]}\n  | Ltm::Pool Member: {m.address}:{m.port}\n  {LINE[2:]}\n  | Status\n  |   Availability   : {'available' if m.up else 'offline'}\n  |   State          : {'enabled' if m.enabled else 'disabled'}\n  |   Reason         : {why}\n  |   Monitor Status : {m.monitor}\n"
                out.append(text)
            return "\n".join(out) or f"01020036:3: The requested Pool ({name[:80]}) was not found."
        if (area, what) == ("ltm", "node"):
            return "\n".join(f"{LINE}\nLtm::Node: {ip}\n{LINE}\nStatus\n  Availability   : unknown\n  State          : enabled\n  Reason         : Node address does not have service checking enabled" for ip in self.sim.backends)
        if (area, what) == ("cm", "failover-status"):
            s = self.sim.failover()[node]
            peers = "".join(f"\n  {n:10} {v.lower()}" for n, v in self.sim.failover().items()) if len(self.state) > 1 else ""
            return f"{LINE[:24]}\nCM::Failover Status\n{LINE[:24]}\nColor    {'green' if s == 'ACTIVE' else 'gray'}\nStatus   {s}\nSummary  1/1 {s.lower()}{peers}"
        if (area, what) == ("cm", "sync-status"):
            s = self.sim.sync()
            color = {"In Sync": "green", "Standalone": "green", "Changes Pending": "yellow"}.get(s, "red")
            more = {"Disconnected": "The peer cannot be reached for config sync", "Changes Pending": "The configurations of the units differ"}.get(s, "")
            return f"{LINE[:48]}\nCM::Sync Status\n{LINE[:48]}\nColor    {color}\nStatus   {s}\nSummary  {more}".rstrip()
        if (area, what) == ("net", "arp"):
            seen = [ip for ip in ([CLIENT_IP] if self.sim.vlan_works(node, "external") else [])] + [ip for ip in self.sim.backends if self.sim.route_to(node, ip)]
            lost = [ip for ip in [CLIENT_IP, *self.sim.backends] if ip not in seen]
            return f"{'Name':18}{'Address':18}{'HWaddress':20}Status\n" + "\n".join([f"{ip:18}{ip:18}02:42:0a:01:{int(ip.split('.')[2]):02x}:{int(ip.split('.')[3]):02x}   resolved" for ip in seen] + [f"{ip:18}{ip:18}{'incomplete':20}unresolved" for ip in lost])
        if (area, what) == ("net", "route"):
            import ipaddress

            return f"{'Name':20}{'Destination':20}Type       NextHop\n" + "\n".join(f"{str(ipaddress.ip_network(o['address'], strict=False)):20}{str(ipaddress.ip_network(o['address'], strict=False)):20}interface  /Common/{str(o['vlan']).rsplit('/', 1)[-1]}" for o in self.state[node]["do"].values() if o["class"] == "SelfIp")
        if area == "security" and what == "firewall":
            return self._firewall(node)
        if (area, what) == ("sys", "version"):
            return f"Sys::Version\nMain Package\n  Product     BIG-IP\n  Version     {self.spec.tmos_version}"
        return "That show command is not simulated. Type help for the ones that are."

    def _firewall(self, node: str) -> str:
        """Which rule a client's first packet to each virtual server matches."""
        out = []
        for key, o, ip, port, proto in self.sim.services(node):
            pol = self.sim.ref(node, key, o.get("policyFirewallEnforced"))
            if not pol:
                continue
            rules: list[dict] = []
            for e in pol[1].get("rules", []):
                inner = self.sim.ref(node, key, e) if "use" in e else None
                rules += inner[1].get("rules", []) if inner else [e]
            out.append(f"Security::Firewall Policy: {'/'.join(['', *pol[0]])}, enforced on {'/'.join(['', *key])} (counters after 12 client connections)\n  {'Rule':28}{'Action':10}Count")
            hit = None
            for i, r in enumerate(rules):
                alone = {**o, "policyFirewallEnforced": {"use": "x"}}
                if hit is None and self._matches(node, key, alone, r, ip, port, proto):
                    hit = i
                out.append(f"  {r.get('name', '?'):28}{r.get('action', 'accept'):10}{12 if hit == i else 0}")
        return "\n".join(out) or "No firewall policy is enforced on a virtual server."

    def _matches(self, node: str, key: tuple[str, str, str], vs: dict, rule: dict, ip: str, port: int, proto: str) -> bool:
        probe = dict(rule, action="probe")
        objs = self.sim.objs[node]
        tmp = (key[0], key[1], "probe-policy")
        objs[tmp] = {"class": "Firewall_Policy", "rules": [probe]}
        try:
            return self.sim.firewall(node, key, {**vs, "policyFirewallEnforced": {"use": "probe-policy"}}, CLIENT_IP, ip, port, proto) == "probe"
        finally:
            del objs[tmp]

    # ------------------------------------------------------------ logs
    def _stamp(self, seconds_ago: int) -> str:
        return (self.at - timedelta(seconds=seconds_ago)).strftime("%b %e %H:%M:%S")

    def ltm_log(self, node: str) -> str:
        lines: list[tuple[int, str]] = []
        for key, o in self.sim.objs[node].items():
            if o["class"] != "Pool":
                continue
            path = "/" + "/".join(key)
            for m in self.sim.members(node, key):
                if not m.up:
                    mon = next((("/" + "/".join(f[0])) if (f := self.sim.ref(node, key, x)) else f"/Common/{x}" for x in o.get("monitors", [])), "")
                    lines.append((612, f"notice mcpd[6211]: 01070638:5: Pool {path} member /{key[0]}/{m.address}:{m.port} monitor status down. [ {mon}: down; last error: {m.reason} ]  [ was up for 0hr:21mins:4sec ]"))
            if not self.sim.usable(node, key):
                lines.append((611, f"err tmm[11021]: 01010028:3: No members available for pool {path}"))
        for c in self.spec.verification_checks:
            if c.type == "http_status" and node == self.sim.active():
                lines += [(95 - i * 30, x) for i in range(2) for x in self.sim.http(CLIENT_IP, c.target).log if not x.startswith(("ASM ", "err tmm[11021]: 01010028", "warning: "))]
        if len(self.state) > 1:
            if self.sim.sync() == "Disconnected":
                lines.append((540, "notice mcpd[6211]: 0107143c:5: Connection to CMI peer " + ("10.1.30.246" if node == "bigip1" else "10.1.30.245") + " has been removed"))
            if list(self.sim.failover().values()).count("ACTIVE") > 1 and self.sim.failover()[node] == "ACTIVE":
                lines.append((530, "notice sod[7013]: 010c0019:5: Active for traffic group /Common/traffic-group-1 (network failover: no heartbeat from peer)"))
        host = self.run(node, "hostname").split(".")[0]
        return "\n".join(f"{self._stamp(t)} {host} {x}" for t, x in sorted(set(lines), key=lambda p: -p[0])) or f"{self._stamp(4000)} {host} notice mcpd[6211]: 01070727:5: Nothing unusual logged."

    def asm_log(self, node: str) -> str:
        """Requests the WAF blocked, with the violation."""
        host, out = self.run(node, "hostname").split(".")[0], []
        for i, c in enumerate(self.spec.verification_checks):
            for x in self.sim.http(CLIENT_IP, c.target).log if c.type == "http_status" and node == self.sim.active() else []:
                if x.startswith("ASM "):
                    u = urlsplit(c.target)
                    uri = (u.path or "/") + (f"?{u.query}" if u.query else "")
                    out.append(f"{self._stamp(60 + i * 20)} {host} ASM: support_id=4471920385512046 ip_client={CLIENT_IP} method=GET uri={uri} request_status=blocked violations={x[4:]}")
        return "\n".join(out)

    def apm_log(self, node: str) -> str:
        if not self.spec.practice_only:
            return ""
        from services.apm_labs import USERS

        host, out = self.run(node, "hostname").split(".")[0], []
        idle = next((int(c.target.split(" idle ")[1]) for c in self.spec.verification_checks if " idle " in c.target), 0)
        for i, user in enumerate(USERS):
            for j, x in enumerate(self.sim.logon(user, idle)[1]):
                out.append(f"{self._stamp(300 - i * 60 - j)} {host} {x}")
        return "\n".join(out)

    # ------------------------------------------------------------ clients
    def curl(self, src: str, args: list[str]) -> str:
        url = next((a for a in args if a.startswith(("http://", "https://"))), None) or next((a for a in args if re.match(r"^[\d.]+(:\d+)?(/|$)", a)), None)
        if not url:
            return "curl: give a URL, for example curl -v http://10.1.10.100/"
        url = url if "://" in url else f"http://{url}"
        flags = "".join(a[1:] for a in args if re.fullmatch(r"-[a-zA-Z]+", a))
        u = urlsplit(url)
        try:
            port = u.port or (443 if u.scheme == "https" else 80)
            host = str(u.hostname or "")
            r: Reply = self.sim.http(src, url, "HEAD" if "I" in flags else "GET")
        except ValueError:
            return "curl: (3) URL using bad/illegal format or missing URL"
        verbose, out = "v" in flags, []
        if verbose:
            out.append(f"*   Trying {host}:{port}...")
        if r.fail == REFUSED:
            return "\n".join([*out, f"curl: (7) Failed to connect to {host} port {port}: Connection refused"])
        if r.fail == TIMEOUT:
            # A connection that opens and then hangs is not the same as one that never opens.
            if verbose and not self.sim.connect(src, host, port):
                out += [f"* Connected to {host} ({host}) port {port}", f"> GET {u.path or '/'} HTTP/1.1", ">"]
                return "\n".join([*out, "curl: (28) Operation timed out after 8000 milliseconds with 0 bytes received"])
            return "\n".join([*out, f"curl: (28) Connection timed out after 8000 milliseconds connecting to {host} port {port}"])
        if verbose:
            out.append(f"* Connected to {host} ({host}) port {port}")
        if r.fail == TLS_FAIL:
            return "\n".join([*out, "* TLSv1.2 (OUT), TLS handshake, Client hello (1):", "* TLSv1.2 (IN), TLS alert, handshake failure (552):"][: len(out) + (2 if verbose else 0)] + ["curl: (35) sslv3 alert handshake failure"])
        if u.scheme == "https" and "k" not in flags and not r.fail:
            return "\n".join([*out, "curl: (60) SSL certificate problem: self-signed certificate (add -k to go on)"])
        if r.fail == RESET:
            return "\n".join([*out, "curl: (56) Recv failure: Connection reset by peer"])
        reason = {200: "OK", 302: "Found", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 503: "Service Unavailable"}.get(r.code, "")
        head = [f"HTTP/1.1 {r.code} {reason}", *r.headers]
        if verbose:
            out += [f"> GET {u.path or '/'}{'?' + u.query if u.query else ''} HTTP/1.1", f"> Host: {host}", ">", *[f"< {h}" for h in head], "<"]
        elif "I" in flags or "i" in flags:
            out += head
        return "\n".join([*out, *([r.body] if r.body and "I" not in flags else [])])

    def ping(self, node: str, ip: str) -> str:
        if not re.fullmatch(r"[\d.]{7,15}", ip):
            return "ping: give an address, for example ping 10.1.10.100"
        if node in self.state:
            ok = ip in self.sim.backends and self.sim.route_to(node, ip) or ip == CLIENT_IP and self.sim.vlan_works(node, "external") or ip.startswith("10.1.30.") and len(self.state) > 1
        else:
            unit = self.sim.active()
            side = "external" if self._source(node).startswith("10.1.10.") else "internal"
            owned = any(s[2] == ip for s in self.sim.services(unit)) or self.sim.owns(ip)
            ok = self.sim.vlan_works(unit, side) and owned or ip in self.sim.backends and side == "internal"
        if not ok:
            return f"PING {ip} ({ip}) 56(84) bytes of data.\n\n--- {ip} ping statistics ---\n3 packets transmitted, 0 received, 100% packet loss"
        return f"PING {ip} ({ip}) 56(84) bytes of data.\n" + "\n".join(f"64 bytes from {ip}: icmp_seq={i} ttl=64 time=0.{40 + i} ms" for i in (1, 2, 3)) + f"\n\n--- {ip} ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss"

    def nc(self, src: str, where: list[str]) -> str:
        if len(where) == 1 and ":" in where[0]:
            where = where[0].rsplit(":", 1)
        if len(where) < 2 or not where[1].isdigit():
            return "usage: nc -zv ADDRESS PORT"
        ip, port = where[0], int(where[1])
        end = self.sim.connect(src, ip, port)
        return {"": f"Connection to {ip} {port} port [tcp] succeeded!", REFUSED: f"nc: connect to {ip} port {port} (tcp) failed: Connection refused", RESET: f"Connection to {ip} {port} port [tcp] succeeded, then reset by peer"}.get(end, f"nc: connect to {ip} port {port} (tcp) timed out")

    def dig(self, src: str, args: list[str]) -> str:
        server = next((a[1:] for a in args if a.startswith("@")), "")
        words = [a for a in args if not a.startswith(("@", "+", "-"))]
        if not server or not words:
            return "usage: dig @SERVER NAME [TYPE] [+tcp]"
        name, qtype = words[0].rstrip("."), (words[1] if len(words) > 1 else "a").upper()
        fail, ip = self.sim.dns(src, server, name, qtype, "+tcp" in args)
        if fail:
            return f";; {'Connection' if fail == REFUSED else 'communications error'} to {server}#53{' for ' + name + ' failed: connection refused.' if fail == REFUSED else ': timed out'}\n;; no servers could be reached"
        if "+short" in args:
            return ip
        known = name in self.sim.names
        return f";; ->>HEADER<<- opcode: QUERY, status: {'NOERROR' if known else 'NXDOMAIN'}\n;; QUESTION SECTION:\n;{name}.\t\tIN\t{qtype}\n" + (f"\n;; ANSWER SECTION:\n{name}.\t0\tIN\tA\t{ip}\n" if ip else "") + f"\n;; SERVER: {server}#53({server}) ({'TCP' if '+tcp' in args else 'UDP'})"

    def openssl(self, src: str, args: list[str]) -> str:
        where = args[args.index("-connect") + 1] if "-connect" in args[:-1] else ""
        ip, _, port = where.rpartition(":")
        if args[:1] != ["s_client"] or not port.isdigit():
            return "usage: openssl s_client -connect ADDRESS:PORT"
        r = self.sim.http(src, f"https://{ip}:{port}/")
        if r.fail in (REFUSED, TIMEOUT) and self.sim.connect(src, ip, int(port)) in (REFUSED, TIMEOUT):
            return f"connect: Connection {'refused' if r.fail == REFUSED else 'timed out'}"
        if r.fail == TLS_FAIL:
            return "CONNECTED(00000003)\nerror:0A000410:SSL routines::sslv3 alert handshake failure:SSL alert number 40\n---\nno peer certificate available\n---\nNew, (NONE), Cipher is (NONE)"
        return "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN = localhost.localdomain\n   i:CN = localhost.localdomain\n   a:PKEY: rsaEncryption, 2048 (bit)\n---\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256"
