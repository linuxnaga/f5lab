"""Checks a learner's diagnosis without a deployed lab.

The answer is the difference between the broken and the fixed lab, object by object. A diagnosis names
an object and a setting, and may give the new value. Nothing here reaches the browser except the list of
every object and setting, which says nothing about which one is wrong.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from models.lab_spec import DNS_IMAGE, CanonicalLabSpec, NodeRole
from services.lab_state import State, as3_object, lab_state
from services.validators import iter_as3_objects

MISSING = "missing"
# Objects of an onboarding declaration worth naming in a diagnosis, with what people call them.
DO_KINDS = {"SelfIp": "self IP", "VLAN": "VLAN", "Route": "route", "DeviceGroup": "device group", "ConfigSync": "config sync address", "FailoverUnicast": "failover address"}
DO_SETTINGS = {
    "SelfIp": ["address", "vlan", "allowService", "trafficGroup"], "VLAN": ["interfaces", "tag", "mtu"], "Route": ["gw", "network"],
    "DeviceGroup": ["autoSync", "type", "members", "networkFailover"], "ConfigSync": ["configsyncIp"], "FailoverUnicast": ["address"],
}
COSMETIC = {"class", "remark", "label", "schemaOverlay"}


class BadDiagnosis(ValueError):
    """The submitted diagnosis cannot be read (unknown object, value of the wrong kind)."""


@dataclass
class Finding:
    accept: set[tuple[str, str]] = field(default_factory=set)  # (object id, setting); "*" is any setting
    values: dict[tuple[str, str], Any] = field(default_factory=dict)


def objects(state: State) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for node, unit in state.items():
        for name, o in unit["do"].items():
            if o["class"] in DO_KINDS:
                out[f"{node}/Common/{name}"] = o
        for name, o in unit.get("apm", {}).items():
            out[f"{node}/Common/{name}"] = o
        for tenant, app, name, o in iter_as3_objects(unit["as3"]):
            out[f"{node}/{tenant}/{app}/{name}"] = o
    return out


def _names(value: Any) -> set[str]:
    """Object names a property points to."""
    if isinstance(value, str):
        return {value.rsplit("/", 1)[-1]}
    if isinstance(value, dict):
        return _names(value.get("use"))
    return set().union(*[_names(v) for v in value]) if isinstance(value, list) else set()


def answer(spec: CanonicalLabSpec) -> list[Finding]:
    broken, fixed = objects(lab_state(spec, False)), objects(lab_state(spec, True))
    changes: dict[tuple[str, str], Finding] = {}
    dropped: set[str] = set()
    for oid, b in broken.items():
        f = fixed.get(oid)
        if f is None:
            continue
        props = [p for p in sorted(set(b) | set(f)) if p not in COSMETIC and b.get(p) != f.get(p)]
        if not props:
            continue
        node, rest = oid.split("/", 1)
        # The same thing wrong on both units, or a shared object, is one finding.
        found = changes.setdefault((rest, ",".join(props)), Finding())
        for p in props:
            found.accept.add((oid, p))
            found.values[(oid, p)] = f.get(p)
            # "The VS runs this iRule" and "this iRule does it" are the same diagnosis.
            for gone in _names(b.get(p)) - _names(f.get(p)) if p in ("iRules", "clientTLS", "serverTLS", "pool", "policyWAF", "policyFirewallEnforced") else ():
                target = f"{oid.rsplit('/', 1)[0]}/{gone}"
                if target in broken:
                    found.accept.add((target, "*"))
                    dropped.add(target)
    findings = list(changes.values())
    for oid in broken.keys() - fixed.keys() - dropped:
        findings.append(Finding(accept={(oid, "*")}))
    for oid in fixed.keys() - broken.keys():
        findings.append(Finding(accept={(MISSING, fixed[oid]["class"])}))
    return findings


@lru_cache(maxsize=1)
def _known_settings() -> dict[str, list[str]]:
    """Every setting seen on each class anywhere in the library, so the list for one lab gives nothing away."""
    from services.scenario_library import SCENARIOS

    out: dict[str, set[str]] = {}
    for s in SCENARIOS:
        d = s.build("settings-scan", "17.5.1")
        for o in d["f5_payloads"].get("apm_objects", {}).values():
            out.setdefault(o["class"], set()).update(set(o) - COSMETIC)
        for as3 in (d["f5_payloads"]["as3_json"], d["troubleshooting_guide"]["fixed_as3_json"]):
            for _, _, _, o in iter_as3_objects(as3):
                out.setdefault(o["class"], set()).update(set(o) - COSMETIC)
    return {k: sorted(v) for k, v in out.items()}


def to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and set(value) == {"text"}:
        try:
            return json.dumps(json.loads(value["text"]), indent=2)
        except ValueError:
            return str(value["text"])
    return json.dumps(value, indent=2)


def from_text(text: str, like: Any) -> Any:
    """The learner's text as a value of the same kind as the current one. Empty means: take it away."""
    if text.strip() == "":
        return None
    if isinstance(like, dict) and set(like) == {"text"}:
        try:
            return {"text": json.dumps(json.loads(text))}
        except ValueError as exc:
            raise BadDiagnosis(f"the policy is not valid JSON: {exc}")
    if isinstance(like, str):
        return text
    try:
        value = json.loads(text)
    except ValueError:
        # Nothing there yet, or a list whose setting also takes one word (allowService: default).
        if like is None or (isinstance(like, list) and text.strip()[0] not in "[{"):
            return text.strip()
        raise BadDiagnosis("the new value must have the same form as the current one, which is JSON")
    if like is not None and isinstance(like, (list, dict)) and type(value) is not type(like):
        raise BadDiagnosis("the new value must have the same form as the current one")
    return value


def options(spec: CanonicalLabSpec) -> list[dict[str, Any]]:
    """Every object a diagnosis can name, with its settings and their current values."""
    broken, many = objects(lab_state(spec, False)), len(spec.bigips()) > 1
    known, out = _known_settings(), []
    for oid, o in broken.items():
        node, rest = oid.split("/", 1)
        cls = o["class"]
        names = sorted(set(DO_SETTINGS.get(cls, known.get(cls, []))) | (set(o) - COSMETIC if cls not in DO_SETTINGS else set()))
        out.append({
            "id": oid, "name": rest.rsplit("/", 1)[-1], "kind": DO_KINDS.get(cls, cls.replace("_", " ")), "node": node if many else "",
            "settings": [{"name": n, "value": to_text(o.get(n)), "set": n in o} for n in names],
        })
    classes = sorted(c for c in {*known, *(o["class"] for o in broken.values())} - set(DO_KINDS) if not c.startswith("APM_"))
    out.append({"id": MISSING, "name": "Something is missing", "kind": "an object that should exist", "node": "", "settings": [{"name": c, "value": "", "set": False} for c in classes]})
    return out


def grade(spec: CanonicalLabSpec, found_before: list[int], object_id: str, setting: str, value: str | None) -> dict[str, Any]:
    """One attempt. Says whether the object and the setting are right, how the value compares with the
    official fix, and how many findings are left. `found` is what to pass as found_before next time."""
    option = next((o for o in options(spec) if o["id"] == object_id), None)
    if option is None or setting not in {s["name"] for s in option["settings"]}:
        raise BadDiagnosis("pick an object and one of its settings")
    findings = answer(spec)
    new_value, given = None, value is not None
    current = None
    if object_id != MISSING:
        current = objects(lab_state(spec, False))[object_id].get(setting)
        if given:
            new_value = from_text(value or "", current)
            given = new_value != current
    hit = next((i for i, f in enumerate(findings) if (object_id, setting) in f.accept or (object_id, "*") in f.accept), None)
    found = sorted({*found_before, *([hit] if hit is not None else [])})
    verdict = "not_given"
    if hit is not None and given and (object_id, setting) in findings[hit].values:
        want = findings[hit].values[(object_id, setting)]
        verdict = "match" if _same(new_value, want) else "differs"
    return {
        "object_ok": hit is not None or any(object_id == o for f in findings for o, _ in f.accept),
        "setting_ok": hit is not None,
        "value": verdict,
        "found": found,
        "total": len(findings),
        "solved": len(found) == len(findings),
        "edit": {"object": object_id, "setting": setting, "value": new_value} if given and object_id != MISSING else None,
    }


def _same(a: Any, b: Any) -> bool:
    def norm(v: Any) -> Any:
        if isinstance(v, dict) and set(v) == {"text"}:
            try:
                return json.loads(v["text"])
            except ValueError:
                return v
        return v.strip() if isinstance(v, str) else v

    return norm(a) == norm(b)


def with_edits(spec: CanonicalLabSpec, edits: list[dict[str, Any]]) -> State:
    """The broken lab with the learner's changes made."""
    state = copy.deepcopy(lab_state(spec, False))
    for e in edits:
        node, rest = e["object"].split("/", 1)
        parts = rest.split("/")
        if node not in state:
            continue
        obj = state[node]["do"].get(parts[1]) or state[node].get("apm", {}).get(parts[1]) if parts[0] == "Common" and len(parts) == 2 else as3_object(state[node]["as3"], *parts) if len(parts) == 3 else None
        if obj is None:
            continue
        if e["value"] is None:
            obj.pop(e["setting"], None)
        else:
            obj[e["setting"]] = e["value"]
    return state


def with_findings(spec: CanonicalLabSpec, found: list[int]) -> State:
    """The broken lab with the findings already named put right: what the simulated console shows."""
    state, fixed = copy.deepcopy(lab_state(spec, False)), lab_state(spec, True)
    for i, f in enumerate(answer(spec)):
        if i not in found:
            continue
        for oid, setting in f.accept:
            if oid == MISSING:
                for node, unit in fixed.items():
                    for tenant, app, name, o in iter_as3_objects(unit["as3"]):
                        if o["class"] == setting and as3_object(state[node]["as3"], tenant, app, name) is None:
                            adc = state[node]["as3"]
                            adc.get("declaration", adc)[tenant][app][name] = copy.deepcopy(o)
                continue
            obj = objects(state).get(oid)
            if obj is None or (setting == "*" and f.values):
                continue
            if setting == "*":
                node, tenant, app, name = oid.split("/")
                adc = state[node]["as3"]
                del adc.get("declaration", adc)[tenant][app][name]
            elif f.values[(oid, setting)] is None:
                obj.pop(setting, None)
            else:
                obj[setting] = copy.deepcopy(f.values[(oid, setting)])
    return state


def facts(spec: CanonicalLabSpec) -> list[str]:
    """What a learner could find out on a running lab and cannot see in a config."""
    out = []
    for n in spec.nodes_by_role(NodeRole.CLIENT):
        out.append(f"{n.id} is {n.data_ip} and reaches other networks through {n.gateway}.")
    for n in spec.nodes_by_role(NodeRole.BACKEND):
        serves = "answers DNS on port 53 (UDP and TCP)" if n.image == DNS_IMAGE else "runs a web server on ports 80 and 443 that answers 200 OK"
        out.append(f"{n.id} is {n.data_ip}, {serves}, and replies to other networks through {n.gateway or 'no gateway'}.")
    if spec.f5_payloads.backend_fault_cmd:
        out.append(f"Set up on the backends: {spec.f5_payloads.backend_fault_cmd}")
    for link in spec.links:
        if link.impairment:
            i = link.impairment
            out.append(f"The link {' to '.join(link.endpoints)} adds {i.delay_ms} ms delay, {i.jitter_ms} ms jitter and {i.loss_percent}% loss.")
    if spec.practice_only:
        from services.apm_labs import DC, DOMAIN, USERS

        out.append(f"The Active Directory domain is {DOMAIN}, with its domain controller at {DC}.")
        out += [f"{u} is in {', '.join(g)} and types the right password." for u, g in USERS.items()]
    if any(o["class"] == "Certificate" for o in objects(lab_state(spec, False)).values()):
        out.append("/Common/default.crt is an RSA certificate.")
    return out
