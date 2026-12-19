"""What each BIG-IP of a lab is configured to do, without deploying it.

A lab state is {node id: {"do": onboarding objects, "as3": AS3 declaration}}. It can be built as broken
(what the learner gets) or fixed (the official fix), changed with a learner's edits, and written out as
the tmsh configuration the BIG-IP would show, for the toolkit tabs.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from models.lab_spec import CanonicalLabSpec, DeviceFault
from services.validators import iter_as3_objects, iter_do_objects

State = dict[str, dict[str, Any]]
DEFAULT_PORT = {"Service_HTTP": 80, "Service_HTTPS": 443}


def _resolve_pointers(common: dict[str, Any]) -> dict[str, Any]:
    """"/Common/ha-self/address" means that object's address."""
    def look(value: Any) -> Any:
        if isinstance(value, str) and (m := re.fullmatch(r"/Common/([^/]+)/(\w+)(?:/(\d+))?", value)):
            found = common.get(m[1], {}).get(m[2]) if isinstance(common.get(m[1]), dict) else None
            if isinstance(found, list) and m[3] and int(m[3]) < len(found):
                found = found[int(m[3])]
            if isinstance(found, str):
                return found.split("/")[0] if m[2] == "address" else found
        return value

    return {name: {k: look(v) for k, v in obj.items()} if isinstance(obj, dict) else obj for name, obj in common.items()}


def as3_object(as3: dict[str, Any], tenant: str, app: str, name: str) -> dict[str, Any] | None:
    adc = as3.get("declaration", as3) if as3.get("class") == "AS3" else as3
    found = adc.get(tenant, {}).get(app, {}).get(name)
    return found if isinstance(found, dict) else None


def apply_fault(state: State, fault: DeviceFault, props: dict[str, Any]) -> None:
    _, _, _, area, kind, name = fault.path.split("/", 5)
    parts = name.strip("~").split("~")
    if area == "ltm":
        obj = as3_object(state[fault.node]["as3"], *parts) if len(parts) == 3 else None
        if obj is None:
            return
        for k, v in props.items():
            if v == "none":
                obj.pop(k, None)
            else:
                obj[k] = v.rsplit("/", 1)[-1] if k == "pool" and isinstance(v, str) else v
        return
    if area == "cm" and kind == "device":
        for k, v in props.items():
            cls = "ConfigSync" if k == "configsyncIp" else "FailoverUnicast"
            for obj in state[fault.node]["do"].values():
                if obj["class"] == cls:
                    obj["configsyncIp" if cls == "ConfigSync" else "address"] = v
        return
    # Device groups are shared by every unit; the rest belongs to one.
    for node in state if kind == "device-group" else [fault.node]:
        obj = state[node]["do"].get(parts[-1])
        if obj is not None:
            obj.update({k: {"enabled": True, "disabled": False}.get(v, v) if isinstance(v, str) else v for k, v in props.items()})


def lab_state(spec: CanonicalLabSpec, fixed: bool) -> State:
    guide, pay = spec.troubleshooting_guide, spec.f5_payloads
    first = spec.bigips()[0].id
    state: State = {}
    for node in spec.bigips():
        do = guide.fixed_do_json if fixed and guide.fixed_do_json and node.id == first else spec.do_for(node.id)
        objects = dict(iter_do_objects(do))
        state[node.id] = {"do": copy.deepcopy(_resolve_pointers(objects)), "as3": copy.deepcopy(guide.fixed_as3_json if fixed else pay.as3_json),
                          "apm": copy.deepcopy((guide.fixed_apm_objects if fixed else None) or pay.apm_objects)}
    if not fixed:
        for fault in pay.device_faults:
            apply_fault(state, fault, fault.body)
    return state


# ---------------------------------------------------------------------- tmsh

def _q(value: Any) -> str:
    text = str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")
    return f'"{text}"'


def _ref(value: Any, base: str) -> str:
    """An AS3 pointer as a full path."""
    if isinstance(value, dict):
        if "bigip" in value:
            return str(value["bigip"])
        value = value.get("use", "")
    return str(value) if str(value).startswith("/") else f"{base}/{value}" if value else ""


def _block(head: str, lines: list[str]) -> str:
    return f"{head} {{\n" + "".join(f"    {line}\n" for line in lines if line) + "}"


def _group(head: str, items: list[str], pad: str = "    ") -> str:
    return f"{head} {{\n" + "".join(f"{pad}    {i}\n" for i in items) + f"{pad}}}" if items else ""


def _allow_service(value: Any) -> str:
    if value in (None, "default"):
        return _group("allow-service", ["default"])
    if value == "all":
        return _group("allow-service", ["all"])
    return _group("allow-service", list(value)) if isinstance(value, list) else ""  # none: tmsh shows nothing


def _network(node: str, state: State) -> list[str]:
    do, out = state[node]["do"], []
    system = next((o for o in do.values() if o["class"] == "System"), {})
    hostname = system.get("hostname", f"{node}.lab.local")
    out.append(_block("sys global-settings", [f"hostname {hostname}"]))
    if len(state) > 1:
        out += _cluster(node, state)
    for name, o in do.items():
        if o["class"] == "VLAN":
            ifaces = [f"{i['name']} {{\n                tagged\n            }}" if i.get("tagged") else f"{i['name']} {{ }}" for i in o.get("interfaces", [])]
            out.append(_block(f"net vlan /Common/{name}", [_group("interfaces", ifaces), f"mtu {o['mtu']}" if o.get("mtu", 1500) != 1500 else "", f"tag {o.get('tag', 1)}"]))
    for name, o in do.items():
        if o["class"] == "SelfIp":
            vlan = str(o.get("vlan", ""))
            out.append(_block(f"net self /Common/{name}", [
                f"address {o['address']}", _allow_service(o.get("allowService", "default")),
                f"traffic-group /Common/{str(o.get('trafficGroup', 'traffic-group-local-only')).rsplit('/', 1)[-1]}",
                f"vlan {vlan if vlan.startswith('/') else '/Common/' + vlan}",
            ]))
        elif o["class"] == "Route":
            out.append(_block(f"net route /Common/{name}", [f"gw {o.get('gw', '')}", f"network {o.get('network', 'default')}"]))
    return out


def _cluster(me: str, state: State) -> list[str]:
    hosts, out = {}, []
    for node, unit in state.items():
        hosts[node] = next((o.get("hostname") for o in unit["do"].values() if o["class"] == "System"), node)
    for node, unit in state.items():
        sync = next((o.get("configsyncIp") for o in unit["do"].values() if o["class"] == "ConfigSync"), None) or "none"
        heart = next((o.get("address") for o in unit["do"].values() if o["class"] == "FailoverUnicast"), None)
        unicast = f"unicast-address {{\n        {{\n            ip {heart}\n            port 1026\n        }}\n    }}" if heart and heart != "none" else ""
        out.append(_block(f"cm device /Common/{hosts[node]}", [f"configsync-ip {sync}", f"hostname {hosts[node]}", "self-device true" if node == me else "", unicast]))
    for name, o in state[me]["do"].items():
        if o["class"] == "DeviceGroup":
            out.append(_block(f"cm device-group /Common/{name}", [
                f"auto-sync {'enabled' if o.get('autoSync') else 'disabled'}", _group("devices", [f"/Common/{m} {{ }}" for m in o.get("members", [])]),
                f"network-failover {'enabled' if o.get('networkFailover', True) else 'disabled'}", f"type {o.get('type', 'sync-failover')}",
            ]))
    out.append(_block("cm traffic-group /Common/traffic-group-1", ["unit-id 1"]))
    return out


def _monitor(path: str, o: dict[str, Any]) -> str:
    kind = o.get("monitorType", "http")
    dest = f"destination {o.get('targetAddress') or '*'}:{o.get('targetPort') or '*'}" if o.get("targetAddress") or o.get("targetPort") else ""
    lines = [f"defaults-from /Common/{kind}", dest, f"interval {o.get('interval', 5)}"]
    if kind == "dns":
        lines += [f"qname {o['queryName']}" if o.get("queryName") else "", f"qtype {o.get('queryType', 'a')}", f"recv {_q(o['receive'])}" if o.get("receive") else "",
                  f"answer-contains {o['answerContains']}" if o.get("answerContains") else ""]
    else:
        lines += [f"recv {_q(o['receive'])}" if o.get("receive") else "", f"send {_q(o['send'])}" if o.get("send") is not None else ""]
    return _block(f"ltm monitor {kind} {path}", [*lines, f"timeout {o.get('timeout', 16)}"])


def _pool(path: str, base: str, o: dict[str, Any]) -> str:
    members = []
    for m in o.get("members", []):
        for ip in m.get("serverAddresses", []):
            extra = [f"address {ip}"]
            extra += [f"{tm} {m[k]}" for k, tm in (("connectionLimit", "connection-limit"), ("priorityGroup", "priority-group"), ("ratio", "ratio")) if m.get(k)]
            state = m.get("adminState", "enable")
            if state != "enable" or m.get("enable") is False:
                extra += ["session user-disabled"] + (["state user-down"] if state == "offline" else [])
            node = "/Common" if m.get("shareNodes") else base.rsplit("/", 1)[0]
            members.append(f"{node}/{ip}:{m.get('servicePort', 80)} {{\n" + "".join(f"            {x}\n" for x in extra) + "        }")
    mons = [f"/Common/{m}" if isinstance(m, str) and "/" not in m else _ref(m, base) for m in o.get("monitors", [])]
    least = o.get("minimumMonitors", 1)
    monitor = "" if not mons else f"monitor {mons[0]}" if len(mons) == 1 else f"monitor {' and '.join(mons)}" if least == "all" else f"monitor min {least} of {{ {' '.join(mons)} }}"
    active = o.get("minimumMembersActive", 1)
    return _block(f"ltm pool {path}", [f"load-balancing-mode {o.get('loadBalancingMode', 'round-robin')}", _group("members", members), f"min-active-members {active}" if active != 1 else "", monitor])


def _tls(path: str, base: str, o: dict[str, Any], client: bool, certs: dict[str, dict[str, Any]]) -> str:
    chain = []
    for i, c in enumerate(o.get("certificates", [])):
        ob = certs.get(str(c.get("certificate")), {})
        crt, key = (x["bigip"] if isinstance(x, dict) and "bigip" in x else f"{base}/{c.get('certificate')}" for x in (ob.get("certificate"), ob.get("privateKey")))
        chain.append(f"c{i} {{\n            cert {crt}\n            key {key}\n        }}")
    off = [t for k, t in (("tls1_0Enabled", "no-tlsv1"), ("tls1_1Enabled", "no-tlsv1.1"), ("tls1_2Enabled", "no-tlsv1.2"), ("tls1_3Enabled", "no-tlsv1.3")) if o.get(k) is False]
    return _block(f"ltm profile {'client-ssl' if client else 'server-ssl'} {path}", [
        _group("cert-key-chain", chain), f"ciphers {o['ciphers']}" if o.get("ciphers") else "", f"defaults-from /Common/{'clientssl' if client else 'serverssl'}",
        f"options {{ dont-insert-empty-fragments {' '.join(off)} }}" if off else "",
    ])


def _fw_rules(rules: list[Any], base: str) -> str:
    out = []
    for r in rules:
        if "use" in r or "bigip" in r:
            path = _ref(r, base)
            out.append(f"{path.rsplit('/', 1)[-1]} {{\n            rule-list {path}\n        }}")
            continue
        lines = [f"action {r.get('action', 'accept')}"]
        if r.get("protocol", "any") != "any":
            lines.append(f"ip-protocol {r['protocol']}")
        if r.get("loggingEnabled"):
            lines.append("log yes")
        for side in ("source", "destination"):
            m = r.get(side) or {}
            inner = []
            for key, tm in (("addressLists", "address-lists"), ("portLists", "port-lists")):
                if m.get(key):
                    inner.append(f"{tm} {{\n" + "".join(f"                    {_ref(x, base)}\n" for x in m[key]) + "                }")
            if inner:
                lines.append(f"{side} {{\n" + "".join(f"                {x}\n" for x in inner) + "            }")
        out.append(f"{r['name']} {{\n" + "".join(f"            {x}\n" for x in lines) + "        }")
    return _group("rules", out)


def _virtual(path: str, base: str, tenant: str, o: dict[str, Any]) -> list[str]:
    cls, out = o["class"], []
    port = o.get("virtualPort", DEFAULT_PORT.get(cls, 0))
    proto = "udp" if cls == "Service_UDP" else "tcp"
    profiles = ["/Common/fastL4 { }"] if cls == "Service_L4" else [f"/Common/{proto} {{ }}"]
    if cls in DEFAULT_PORT:
        http = o.get("profileHTTP")
        profiles.append(f"{_ref(http, base) if http and http != 'basic' else '/Common/http'} {{ }}")
    for key, side in (("serverTLS", "clientside"), ("clientTLS", "serverside")):
        if o.get(key):
            profiles.append(f"{_ref(o[key], base)} {{\n            context {side}\n        }}")
    if o.get("profileAccess"):
        profiles += [f"{_ref(o['profileAccess'], base)} {{ }}", "/Common/rba { }"]
    if o.get("policyWAF"):
        profiles.append("/Common/websecurity { }")
    snat = o.get("snat", "auto")
    vlans = [_ref(v, "/Common") for v in o.get("allowVlans") or []]
    persist = [f"/Common/{ {'source-address': 'source_addr'}.get(p, p)} {{\n            default yes\n        }}" if isinstance(p, str) else f"{_ref(p, base)} {{\n            default yes\n        }}" for p in o.get("persistenceMethods") or []]
    addresses = [a[0] if isinstance(a, list) else a for a in o.get("virtualAddresses", [])]
    for i, ip in enumerate(addresses):
        name = path if len(addresses) == 1 else f"{path}-{i}"
        out.append(_block(f"ltm virtual {name}", [
            f"destination /{tenant}/{ip}:{port}", "disabled" if o.get("enable") is False else "",
            f"fw-enforced-policy {_ref(o['policyFirewallEnforced'], base)}" if o.get("policyFirewallEnforced") else "",
            f"ip-protocol {proto}", "mask 255.255.255.255", _group("persist", persist[:1]), f"pool {_ref(o['pool'], base)}" if o.get("pool") else "",
            _group("profiles", profiles), _group("rules", [_ref(r, base) for r in o.get("iRules") or []]),
            _group("source-address-translation", ["type none"] if snat == "none" else ["type automap"] if snat in ("auto", "self") else [f"pool {_ref(snat, base)}", "type snat"]),
            _group("vlans", vlans), "vlans-enabled" if vlans else "",
        ]))
        if cls == "Service_HTTPS" and o.get("redirect80", True):
            out.append(_block(f"ltm virtual {name}-Redirect-", [f"destination /{tenant}/{ip}:80", "ip-protocol tcp", "mask 255.255.255.255",
                                                                _group("profiles", ["/Common/http { }", "/Common/tcp { }"]), _group("rules", ["/Common/_sys_https_redirect"])]))
    return out


def render_tmsh(spec: CanonicalLabSpec, state: State) -> list[dict[str, Any]]:
    """One entry per BIG-IP: its configuration as tmsh lists it, and its WAF policies as JSON files."""
    boxes = []
    for node in state:
        out = [f"#TMSH-VERSION: {spec.tmos_version}", *_network(node, state)]
        policies, partitions, early, virtuals = [], [], [], []
        objects = list(iter_as3_objects(state[node]["as3"]))
        certs = {name: o for _, _, name, o in objects if o["class"] == "Certificate"}
        for tenant, app, name, o in objects:
            base, path, cls = f"/{tenant}/{app}", f"/{tenant}/{app}/{name}", o["class"]
            if tenant not in partitions:
                partitions.append(tenant)
            if cls.startswith("Service_"):
                virtuals += _virtual(path, base, tenant, o)
            elif cls == "Monitor":
                early.append(_monitor(path, o))
            elif cls == "Pool":
                early.append(_pool(path, base, o))
            elif cls in ("TLS_Server", "TLS_Client"):
                early.append(_tls(path, base, o, cls == "TLS_Server", certs))
            elif cls == "iRule":
                code = o.get("iRule")
                early.append(f"ltm rule {path} {{\n{code if isinstance(code, str) else '# not shown: the iRule is a link'}\n}}")
            elif cls == "HTTP_Profile":
                early.append(_block(f"ltm profile http {path}", ["defaults-from /Common/http", f"insert-xforwarded-for {'enabled' if o.get('xForwardedFor') else 'disabled'}"]))
            elif cls == "Firewall_Address_List":
                early.append(_block(f"security firewall address-list {path}", [_group("addresses", [f"{a} {{ }}" for a in o.get("addresses", [])])]))
            elif cls == "Firewall_Port_List":
                early.append(_block(f"security firewall port-list {path}", [_group("ports", [f"{p} {{ }}" for p in o.get("ports", [])])]))
            elif cls == "Firewall_Rule_List":
                early.append(_block(f"security firewall rule-list {path}", [_fw_rules(o.get("rules", []), base)]))
            elif cls == "Firewall_Policy":
                early.append(_block(f"security firewall policy {path}", [_fw_rules(o.get("rules", []), base)]))
            elif cls == "WAF_Policy":
                text = (o.get("policy") or {}).get("text") if isinstance(o.get("policy"), dict) else None
                if text:
                    policies.append({"name": f"{name}.json", "text": json.dumps(json.loads(text), indent=2)})
        if state[node].get("apm"):
            from services.apm_labs import render

            early += render(state[node]["apm"])
        out += [f"auth partition {t} {{ }}" for t in partitions] + early + virtuals
        boxes.append({"node": node, "config": "\n".join(out) + "\n", "policies": policies})
    return boxes
