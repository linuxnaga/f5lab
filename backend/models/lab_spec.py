"""Canonical lab schema shared by the AI generator, the adapters and the API."""

from __future__ import annotations

import ipaddress
import re
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MGMT_SUBNET = "172.20.20.0/24"
EXTERNAL_SUBNET = "10.1.10.0/24"
INTERNAL_SUBNET = "10.1.20.0/24"
HA_SUBNET = "10.1.30.0/24"
BIGIP_EXTERNAL_SELF_IP = "10.1.10.245"
BIGIP_INTERNAL_SELF_IP = "10.1.20.245"
CLIENT_IP = "10.1.10.10"
BACKEND_IP = "10.1.20.10"

# Device trust needs the BIG-IP login. Specs carry these markers; the real values are filled in when sent.
BIGIP_USER_PLACEHOLDER = "{{BIGIP_USERNAME}}"
BIGIP_PASSWORD_PLACEHOLDER = "{{BIGIP_PASSWORD}}"

F5_INTERFACE_RE = re.compile(r"^\d+\.\d+$")
ENDPOINT_RE = re.compile(r"^[a-z][a-z0-9_-]*:[A-Za-z0-9./_-]+$")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Module(str, Enum):
    LTM = "LTM"
    DNS = "DNS"
    ASM_WAF = "ASM_WAF"
    AFM = "AFM"
    APM = "APM"


class Difficulty(str, Enum):
    BEGINNER = "Beginner"
    INTERMEDIATE = "Intermediate"
    EXPERT = "Expert"


class NodeRole(str, Enum):
    CLIENT = "client"
    F5_BIGIP = "f5_bigip"
    BACKEND = "backend"


class LabMetadata(StrictModel):
    lab_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,47}$", description="DNS-safe lab identifier")
    title: str = Field(min_length=5, max_length=120)
    module: Module
    difficulty: Difficulty
    symptom_description: str = Field(min_length=20, description="User-facing problem ticket. Must not reveal the root cause.")
    estimated_minutes: int = Field(ge=5, le=240)


class TopologyNode(StrictModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,30}$")
    role: NodeRole
    image: str = Field(min_length=1)
    vcpu: int = Field(ge=1, le=16)
    ram_mb: int = Field(ge=256, le=65536)
    mgmt_ip: str
    data_ip: str | None = Field(default=None, description="Data-plane IP of a client/backend node")
    gateway: str | None = Field(default=None, description="Static route next hop for the remote lab subnet")

    @field_validator("mgmt_ip")
    @classmethod
    def _mgmt_in_subnet(cls, value: str) -> str:
        if ipaddress.ip_address(value) not in ipaddress.ip_network(MGMT_SUBNET):
            raise ValueError(f"mgmt_ip {value} must be inside {MGMT_SUBNET}")
        return value

    @field_validator("data_ip", "gateway")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is not None:
            ipaddress.ip_address(value)
        return value

    @model_validator(mode="after")
    def _role_constraints(self) -> "TopologyNode":
        if self.role == NodeRole.F5_BIGIP:
            if self.ram_mb < 4096:
                raise ValueError("BIG-IP VE needs at least 4096 MB RAM")
            if self.vcpu < 2:
                raise ValueError("BIG-IP VE needs at least 2 vCPU")
        elif self.data_ip is None:
            raise ValueError(f"node {self.id} ({self.role.value}) requires data_ip")
        return self


class LinkImpairment(StrictModel):
    delay_ms: int = Field(default=0, ge=0, le=5000)
    jitter_ms: int = Field(default=0, ge=0, le=1000)
    loss_percent: float = Field(default=0.0, ge=0.0, le=100.0)


class TopologyLink(StrictModel):
    endpoints: list[str] = Field(min_length=2, max_length=2)
    subnet: str
    vlan_name: str | None = Field(default=None, description="BIG-IP VLAN carried on this link")
    impairment: LinkImpairment | None = None

    @field_validator("endpoints")
    @classmethod
    def _endpoint_format(cls, value: list[str]) -> list[str]:
        for ep in value:
            if not ENDPOINT_RE.match(ep):
                raise ValueError(f"endpoint '{ep}' must look like 'node:interface'")
        return value

    @field_validator("subnet")
    @classmethod
    def _subnet(cls, value: str) -> str:
        return str(ipaddress.ip_network(value, strict=True))

    def node_ids(self) -> list[str]:
        return [ep.split(":", 1)[0] for ep in self.endpoints]

    def interface_of(self, node_id: str) -> str | None:
        for ep in self.endpoints:
            node, iface = ep.split(":", 1)
            if node == node_id:
                return iface
        return None


# Objects a device fault may change. Faults can come from an LLM: nothing that runs commands, changes
# users or touches files is in here.
DEVICE_FAULT_PATH_RE = re.compile(r"^/mgmt/tm/(net/(self|vlan|route)|cm/(device|device-group|traffic-group)|ltm/(virtual|pool))/~[A-Za-z0-9._-]+(~[A-Za-z0-9._-]+){1,2}$")


class DeviceFault(StrictModel):
    """One change made to one BIG-IP after onboarding: for faults that would make onboarding itself fail, such
    as a blocked config sync port, or that exist on one unit of a pair only."""

    node: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,30}$", description="BIG-IP node the change is made on")
    path: str = Field(description="iControl REST object, for example /mgmt/tm/net/self/~Common~ha-self")
    body: dict[str, Any] = Field(min_length=1, description="Properties as broken (sent with PATCH)")
    fixed: dict[str, Any] = Field(min_length=1, description="The same properties as they should be")

    @field_validator("path")
    @classmethod
    def _known_object(cls, value: str) -> str:
        if not DEVICE_FAULT_PATH_RE.match(value):
            raise ValueError(f"device fault path '{value}' must be a net, cm or ltm object such as /mgmt/tm/net/self/~Common~ha-self")
        return value

    @model_validator(mode="after")
    def _same_properties(self) -> "DeviceFault":
        if set(self.body) != set(self.fixed):
            raise ValueError("device fault 'body' and 'fixed' must set the same properties")
        if self.body == self.fixed:
            raise ValueError("device fault 'body' and 'fixed' are the same")
        return self


class F5Payloads(StrictModel):
    do_json: dict[str, Any] = Field(description="F5 Declarative Onboarding declaration of the first BIG-IP")
    peer_do_json: dict[str, dict[str, Any]] = Field(default_factory=dict, description="Declarative Onboarding for each further BIG-IP, by node id")
    apm_objects: dict[str, dict[str, Any]] = Field(default_factory=dict, description="Access policy objects for practice; such a lab cannot be deployed")
    device_faults: list[DeviceFault] = Field(default_factory=list, max_length=6, description="Changes made on one unit after onboarding")
    as3_json: dict[str, Any] = Field(description="F5 AS3 declaration containing the intentional fault")
    backend_fault_cmd: str | None = Field(default=None, description="Optional shell command run on backend nodes")


class TroubleshootingGuide(StrictModel):
    progressive_hints: list[str] = Field(min_length=3, max_length=3)
    root_cause_explanation: str = Field(min_length=20)
    remediation_steps: list[str] = Field(min_length=1)
    fixed_as3_json: dict[str, Any]
    fixed_do_json: dict[str, Any] | None = Field(default=None, description="Corrected onboarding declaration, when the fault is there")
    fixed_apm_objects: dict[str, dict[str, Any]] | None = Field(default=None, description="Corrected access policy objects, when the fault is there")


# Container images a lab node may use. Lab specs can come from an LLM; any other image would be
# pulled and run on the hypervisor host.
LINUX_IMAGE = "ghcr.io/srl-labs/network-multitool:latest"
DNS_IMAGE = "4km3/dnsmasq:2.90-r3"
ALLOWED_NODE_IMAGES = frozenset({LINUX_IMAGE, DNS_IMAGE})
BIGIP_IMAGE_RE = re.compile(r"^vrnetlab/f5_bigip-ve:\d+\.\d+(\.\d+)*$")
# host:port for tcp_connect: an IP address or a DNS name, nothing a shell would read.
TCP_TARGET_RE = re.compile(r"^(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<host>[A-Za-z0-9.-]+)):(?P<port>\d{1,5})$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]+(?:/[A-Za-z0-9._~!$&()*+,;=:@%/?#-]*)?$")


class VerificationCheck(StrictModel):
    type: Literal["http_status", "icontrol_rest", "tcp_connect", "ha_state", "apm_logon"]
    target: str = Field(description="URL for http_status, host:port for tcp_connect, iControl REST path for icontrol_rest, 'sync' or 'failover' for ha_state")
    expected_value: str = Field(description="Status code, 'open'/'closed', 'json.path=value' for icontrol_rest, 'in-sync'/'one-active' for ha_state")
    description: str | None = None
    source_node: str | None = Field(default=None, description="Node the check is executed from (defaults to the client)")

    @model_validator(mode="after")
    def _target_shape(self) -> "VerificationCheck":
        if self.type == "tcp_connect":
            m = TCP_TARGET_RE.match(self.target)
            if not m or not 0 < int(m["port"]) < 65536:
                raise ValueError(f"tcp_connect target '{self.target}' must be host:port, with an IP address or DNS name")
        elif self.type == "ha_state":
            if (self.target, self.expected_value) not in (("sync", "in-sync"), ("failover", "one-active")):
                raise ValueError("ha_state checks are target 'sync' with 'in-sync', or 'failover' with 'one-active'")
        elif self.type == "apm_logon":
            if not re.fullmatch(r"[a-z]{1,20}( idle \d{1,6})?", self.target) or self.expected_value not in ("allow", "deny"):
                raise ValueError("apm_logon checks are a user, optionally with 'idle <seconds>', and 'allow' or 'deny'")
        elif self.type == "http_status" and not URL_RE.match(self.target):
            raise ValueError(f"http_status target '{self.target}' must be an http(s) URL without spaces or quotes")
        elif self.type == "icontrol_rest" and not re.match(r"^/mgmt/[A-Za-z0-9._~/?&=%:-]*$", self.target):
            raise ValueError(f"icontrol_rest target '{self.target}' must be a /mgmt/ path")
        if self.source_node is not None and not re.match(r"^[a-z][a-z0-9_-]{0,30}$", self.source_node):
            raise ValueError(f"source_node '{self.source_node}' must be a node id")
        return self


class CanonicalLabSpec(StrictModel):
    metadata: LabMetadata
    tmos_version: str = Field(pattern=r"^\d+\.\d+(\.\d+)*$")
    nodes: list[TopologyNode] = Field(min_length=3)
    links: list[TopologyLink] = Field(min_length=2)
    f5_payloads: F5Payloads
    troubleshooting_guide: TroubleshootingGuide
    verification_checks: list[VerificationCheck] = Field(min_length=1)

    @model_validator(mode="after")
    def _topology_integrity(self) -> "CanonicalLabSpec":
        ids = [n.id for n in self.nodes]
        if len(ids) != len(set(ids)):
            raise ValueError("node ids must be unique")
        mgmt = [n.mgmt_ip for n in self.nodes]
        if len(mgmt) != len(set(mgmt)):
            raise ValueError("mgmt_ip values must be unique")
        roles = {n.role for n in self.nodes}
        for required in NodeRole:
            if required not in roles:
                raise ValueError(f"topology needs at least one '{required.value}' node")
        id_set = set(ids)
        by_id = {n.id: n for n in self.nodes}
        for link in self.links:
            for ep in link.endpoints:
                node_id, iface = ep.split(":", 1)
                if node_id not in id_set:
                    raise ValueError(f"link endpoint references unknown node '{node_id}'")
                if by_id[node_id].role == NodeRole.F5_BIGIP and not F5_INTERFACE_RE.match(iface):
                    raise ValueError(f"BIG-IP interface '{iface}' must use TMOS naming like 1.1")
        return self

    def nodes_by_role(self, role: NodeRole) -> list[TopologyNode]:
        return [n for n in self.nodes if n.role == role]

    @property
    def practice_only(self) -> bool:
        """Labs that cannot be deployed: AS3 cannot build an access policy from objects."""
        return bool(self.f5_payloads.apm_objects)

    def bigips(self) -> list[TopologyNode]:
        return self.nodes_by_role(NodeRole.F5_BIGIP)

    def do_for(self, node_id: str) -> dict[str, Any]:
        """The onboarding declaration of one BIG-IP."""
        return self.f5_payloads.peer_do_json.get(node_id, self.f5_payloads.do_json)

    def node(self, node_id: str) -> TopologyNode:
        for n in self.nodes:
            if n.id == node_id:
                return n
        raise KeyError(node_id)

    def public_view(self) -> dict[str, Any]:
        """Spec without the solution, safe to send to the learner."""
        data = self.model_dump(mode="json")
        guide = data.pop("troubleshooting_guide")
        data["f5_payloads"].pop("device_faults")  # these name the broken object
        data["practice_only"] = self.practice_only
        data["hint_count"] = len(guide["progressive_hints"])
        return data


class GenerationRequest(StrictModel):
    module: Module = Module.LTM
    difficulty: Difficulty = Difficulty.INTERMEDIATE
    custom_scenario_prompt: str = Field(default="", max_length=16000)
    tmos_version: str = Field(default="17.5.1", pattern=r"^\d+\.\d+(\.\d+)*$")
    provider: Literal["auto", "openai", "gemini", "claude", "ollama", "template"] = "auto"
    scenario_key: str | None = Field(default=None, description="Build this catalog scenario instead of generating a new one")


class GenerationAttempt(BaseModel):
    attempt: int
    ok: bool
    errors: list[str] = Field(default_factory=list)


class GenerationResult(BaseModel):
    spec: CanonicalLabSpec
    provider: str
    attempts: list[GenerationAttempt]
    verified: Literal["yes", "wrong", "unknown"] = "yes"
    verify_note: str = ""
