"""Schema and consistency validation for generated labs."""

from __future__ import annotations

import ipaddress
import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator

import jsonschema
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from models.lab_spec import (
    ALLOWED_NODE_IMAGES,
    BIGIP_IMAGE_RE,
    BIGIP_EXTERNAL_SELF_IP,
    BIGIP_INTERNAL_SELF_IP,
    EXTERNAL_SUBNET,
    INTERNAL_SUBNET,
    CanonicalLabSpec,
    NodeRole,
)

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"


@lru_cache(maxsize=None)
def load_schema(name: str) -> dict[str, Any]:
    with open(SCHEMA_DIR / f"{name}.schema.json", encoding="utf-8") as fh:
        schema = json.load(fh)
    Draft202012Validator.check_schema(schema)
    return schema


def _leaf_errors(err: jsonschema.ValidationError) -> Iterator[jsonschema.ValidationError]:
    if not err.context:
        yield err
        return
    for sub in err.context:
        yield from _leaf_errors(sub)


def _format_error(prefix: str, err: jsonschema.ValidationError) -> str:
    path = "/".join(str(p) for p in err.absolute_path) or "<root>"
    # oneOf/anyOf errors are opaque: surface the most specific sub-error.
    if err.context:
        # Prefer the deepest sub-error: it is the one inside the branch that actually matched the object's class.
        leaves = list(_leaf_errors(err))
        best = max(leaves, key=lambda e: len(e.absolute_path)) if leaves else err
        sub_path = "/".join(str(p) for p in best.absolute_path) or path
        return f"{prefix} at '{sub_path}': {best.message[:300]}"
    return f"{prefix} at '{path}': {err.message}"


def schema_errors(name: str, document: dict[str, Any]) -> list[str]:
    validator = Draft202012Validator(load_schema(name))
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    return [_format_error(f"{name}_json schema error", e) for e in errors[:20]]


def validate_payload(name: str, document: dict[str, Any]) -> None:
    """Raise jsonschema.ValidationError if the payload fails its bundled schema."""
    jsonschema.validate(instance=document, schema=load_schema(name), cls=Draft202012Validator)


def _unwrap(declaration: dict[str, Any], wrapper_class: str) -> dict[str, Any]:
    if declaration.get("class") == wrapper_class and isinstance(declaration.get("declaration"), dict):
        return declaration["declaration"]
    return declaration


def iter_as3_objects(as3: dict[str, Any]) -> Iterator[tuple[str, str, str, dict[str, Any]]]:
    adc = _unwrap(as3, "AS3")
    for tenant_name, tenant in adc.items():
        if not isinstance(tenant, dict) or tenant.get("class") != "Tenant":
            continue
        for app_name, app in tenant.items():
            if not isinstance(app, dict) or app.get("class") != "Application":
                continue
            for obj_name, obj in app.items():
                if isinstance(obj, dict) and "class" in obj:
                    yield tenant_name, app_name, obj_name, obj


def iter_do_objects(do: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    device = _unwrap(do, "DO")
    common = device.get("Common", {})
    if isinstance(common, dict):
        for name, obj in common.items():
            if isinstance(obj, dict) and "class" in obj:
                yield name, obj


def _strip_ip(value: str) -> str:
    return value.split("%", 1)[0].split("/", 1)[0]


def _do_errors(spec: CanonicalLabSpec, node_id: str, do: dict[str, Any], primary: bool) -> list[str]:
    """One BIG-IP's onboarding: its self IPs, VLANs and the links that carry them."""
    errors: list[str] = []
    self_ips: dict[str, str] = {}
    vlan_ifaces: dict[str, list[str]] = {}
    for name, obj in iter_do_objects(do):
        if obj["class"] == "SelfIp" and isinstance(obj.get("address"), str):
            self_ips[_strip_ip(obj["address"])] = str(obj.get("vlan", ""))
        if obj["class"] == "VLAN":
            vlan_ifaces[name] = [i.get("name", "") for i in obj.get("interfaces", []) if isinstance(i, dict)]
    if primary:
        for expected in (BIGIP_EXTERNAL_SELF_IP, BIGIP_INTERNAL_SELF_IP):
            if expected not in self_ips:
                errors.append(f"do_json must define a SelfIp with address {expected}/24")
    for ip, vlan in self_ips.items():
        if vlan and vlan_ifaces and vlan not in vlan_ifaces:
            errors.append(f"do_json SelfIp {ip} references VLAN '{vlan}' that is not declared")
    link_ifaces = {iface for link in spec.links if (iface := link.interface_of(node_id))}
    for vlan, ifaces in vlan_ifaces.items():
        for iface in ifaces:
            if link_ifaces and iface not in link_ifaces:
                errors.append(f"do_json VLAN {vlan} uses interface {iface} that no topology link connects")
    return errors


APM_CLASSES = {
    "APM_AD_Server": {"domain", "domainController"}, "APM_Webtop": {"webtopType"}, "APM_Access_Profile": {"accessPolicy", "inactivityTimeout"},
    "APM_Access_Policy": {"startItem", "defaultEnding", "items"}, "APM_Policy_Item": {"caption", "itemType", "agent"},
}


def _apm_errors(objects: dict[str, dict[str, Any]], where: str) -> list[str]:
    errors = []
    for name, o in objects.items():
        cls = o.get("class")
        if cls not in APM_CLASSES:
            errors.append(f"{where}/{name}: class must be one of {', '.join(sorted(APM_CLASSES))}")
            continue
        if missing := APM_CLASSES[cls] - set(o):
            errors.append(f"{where}/{name} needs {', '.join(sorted(missing))}")
        for r in o.get("rules", []):
            if not isinstance(r, dict) or not isinstance(r.get("caption"), str) or objects.get(str(r.get("nextItem")), {}).get("class") != "APM_Policy_Item":
                errors.append(f"{where}/{name}: every rule needs a caption and a nextItem that is a policy item")
    return errors


def consistency_errors(spec: CanonicalLabSpec) -> list[str]:
    """Cross-check addressing between links, nodes, DO, AS3 and verification checks."""
    errors: list[str] = _apm_errors(spec.f5_payloads.apm_objects, "apm_objects") + _apm_errors(spec.troubleshooting_guide.fixed_apm_objects or {}, "fixed_apm_objects")
    ext_net = ipaddress.ip_network(EXTERNAL_SUBNET)
    int_net = ipaddress.ip_network(INTERNAL_SUBNET)

    link_subnets = {link.subnet for link in spec.links}
    for required in (EXTERNAL_SUBNET, INTERNAL_SUBNET):
        if required not in link_subnets:
            errors.append(f"links must include a link on subnet {required}")

    bigips = spec.nodes_by_role(NodeRole.F5_BIGIP)
    bigip_ids = {n.id for n in bigips}
    for link in spec.links:
        net = ipaddress.ip_network(link.subnet)
        node_ids = link.node_ids()
        if not bigip_ids.intersection(node_ids):
            errors.append(f"link {link.endpoints} does not attach to a BIG-IP")
        for node_id in node_ids:
            if node_id in bigip_ids:
                continue
            node = spec.node(node_id)
            if node.data_ip and ipaddress.ip_address(node.data_ip) not in net:
                errors.append(f"node {node_id} data_ip {node.data_ip} is not inside its link subnet {link.subnet}")

    for node in spec.nodes_by_role(NodeRole.CLIENT):
        if node.data_ip and ipaddress.ip_address(node.data_ip) not in ext_net:
            errors.append(f"client {node.id} data_ip must be inside {EXTERNAL_SUBNET}")
    backend_ips: set[str] = set()
    for node in spec.nodes_by_role(NodeRole.BACKEND):
        if node.data_ip:
            backend_ips.add(node.data_ip)
            if ipaddress.ip_address(node.data_ip) not in int_net:
                errors.append(f"backend {node.id} data_ip must be inside {INTERNAL_SUBNET}")

    # DO: VLAN interfaces and self IPs, per BIG-IP
    first, *peers = [n.id for n in bigips]
    for node_id in spec.f5_payloads.peer_do_json:
        if node_id not in peers:
            errors.append(f"peer_do_json names '{node_id}', which is not a second BIG-IP node")
    for node_id in peers:
        if node_id not in spec.f5_payloads.peer_do_json:
            errors.append(f"BIG-IP {node_id} needs its own onboarding declaration in peer_do_json")
    for fault in spec.f5_payloads.device_faults:
        if fault.node not in bigip_ids:
            errors.append(f"device fault node '{fault.node}' is not a BIG-IP node")
    owners: dict[str, str] = {}
    for node_id in [first, *peers]:
        errors += _do_errors(spec, node_id, spec.do_for(node_id), primary=node_id == first)
        for _, obj in iter_do_objects(spec.do_for(node_id)) if node_id == first or node_id in spec.f5_payloads.peer_do_json else []:
            if obj["class"] != "SelfIp" or str(obj.get("trafficGroup", "")).endswith("traffic-group-1"):
                continue
            ip = _strip_ip(str(obj.get("address", "")))
            if owners.setdefault(ip, node_id) != node_id:
                errors.append(f"self IP {ip} is on both {owners[ip]} and {node_id}")

    # AS3: virtual addresses on external subnet, pool members match backends
    found_service = False
    for tenant, app, name, obj in iter_as3_objects(spec.f5_payloads.as3_json):
        cls = obj["class"]
        if cls.startswith("Service_"):
            found_service = True
            for va in obj.get("virtualAddresses", []):
                addr = va[0] if isinstance(va, list) and va else va
                if isinstance(addr, str):
                    try:
                        ip = ipaddress.ip_address(_strip_ip(addr))
                    except ValueError:
                        errors.append(f"as3_json {tenant}/{app}/{name} virtual address '{addr}' is not an IP")
                        continue
                    if ip not in ext_net:
                        errors.append(f"as3_json {tenant}/{app}/{name} virtual address {ip} must be inside {EXTERNAL_SUBNET}")
                    if str(ip) in (BIGIP_EXTERNAL_SELF_IP, BIGIP_INTERNAL_SELF_IP):
                        errors.append(f"as3_json {tenant}/{app}/{name} virtual address must not reuse a Self-IP")
        if cls == "Pool":
            for member in obj.get("members", []):
                for addr in member.get("serverAddresses", []) if isinstance(member, dict) else []:
                    if _strip_ip(addr) not in backend_ips:
                        errors.append(
                            f"as3_json pool {tenant}/{app}/{name} member {addr} does not match any backend node data_ip {sorted(backend_ips)}"
                        )
    if not found_service:
        errors.append("as3_json must declare at least one Service_* virtual server")

    fixed = spec.troubleshooting_guide.fixed_as3_json
    if fixed == spec.f5_payloads.as3_json and not spec.f5_payloads.device_faults and spec.troubleshooting_guide.fixed_do_json in (None, spec.f5_payloads.do_json) and spec.troubleshooting_guide.fixed_apm_objects in (None, spec.f5_payloads.apm_objects):
        errors.append("troubleshooting_guide.fixed_as3_json must differ from the broken as3_json")

    # Verification checks should point at lab addresses
    lab_hosts = {BIGIP_EXTERNAL_SELF_IP, BIGIP_INTERNAL_SELF_IP} | backend_ips
    for _, _, _, obj in iter_as3_objects(spec.f5_payloads.as3_json):
        for va in obj.get("virtualAddresses", []) if obj["class"].startswith("Service_") else []:
            addr = va[0] if isinstance(va, list) and va else va
            if isinstance(addr, str):
                lab_hosts.add(_strip_ip(addr))
    for check in spec.verification_checks:
        if check.type == "http_status":
            if not check.expected_value.isdigit():
                errors.append(f"http_status check expected_value must be a status code, got '{check.expected_value}'")
            if not any(h in check.target for h in lab_hosts):
                errors.append(f"http_status check target {check.target} does not reference a lab address")
        elif check.type == "tcp_connect":
            if check.expected_value not in ("open", "closed"):
                errors.append("tcp_connect check expected_value must be 'open' or 'closed'")
            if ":" not in check.target:
                errors.append(f"tcp_connect target {check.target} must be host:port")
        elif check.type == "ha_state":
            if len(bigips) < 2:
                errors.append("ha_state checks need a lab with two BIG-IPs")
        elif check.type == "apm_logon":
            if not spec.practice_only:
                errors.append("apm_logon checks need a lab with apm_objects")
        elif check.type == "icontrol_rest":
            if not check.target.startswith("/mgmt/"):
                errors.append(f"icontrol_rest target {check.target} must start with /mgmt/")
            if "=" not in check.expected_value:
                errors.append("icontrol_rest expected_value must look like 'json.path=value'")
        if check.source_node and check.source_node not in {n.id for n in spec.nodes}:
            errors.append(f"verification check source_node '{check.source_node}' is not a topology node")
    for node in spec.nodes:
        ok = BIGIP_IMAGE_RE.match(node.image) if node.role == NodeRole.F5_BIGIP else node.image in ALLOWED_NODE_IMAGES
        if not ok:
            allowed = "vrnetlab/f5_bigip-ve:<version>" if node.role == NodeRole.F5_BIGIP else ", ".join(sorted(ALLOWED_NODE_IMAGES))
            errors.append(f"node {node.id} uses image '{node.image}'; use {allowed}")
    return errors


def validate_candidate(candidate: Any) -> tuple[CanonicalLabSpec | None, list[str]]:
    """Full validation pipeline: Pydantic model, bundled F5 JSON schemas, then addressing consistency."""
    if isinstance(candidate, str):
        try:
            candidate = json.loads(candidate)
        except json.JSONDecodeError as exc:
            return None, [f"output is not valid JSON: {exc}"]
    try:
        spec = CanonicalLabSpec.model_validate(candidate)
    except ValidationError as exc:
        return None, [
            f"CanonicalLabSpec error at '{'/'.join(str(p) for p in e['loc'])}': {e['msg']}" for e in exc.errors()[:25]
        ]
    errors = schema_errors("do", spec.f5_payloads.do_json)
    for node_id, do in spec.f5_payloads.peer_do_json.items():
        errors += [f"peer {node_id}: {e}" for e in schema_errors("do", do)]
    if spec.troubleshooting_guide.fixed_do_json is not None:
        errors += [e.replace("do_json", "fixed_do_json", 1) for e in schema_errors("do", spec.troubleshooting_guide.fixed_do_json)]
    errors += schema_errors("as3", spec.f5_payloads.as3_json)
    errors += [e.replace("as3_json", "fixed_as3_json", 1) for e in schema_errors("as3", spec.troubleshooting_guide.fixed_as3_json)]
    if not errors:
        errors = consistency_errors(spec)
    return (spec if not errors else None), errors
