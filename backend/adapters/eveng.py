"""EVE-NG target driven through the EVE-NG REST API."""

from __future__ import annotations

import re
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from urllib.parse import quote

import httpx

from adapters.base import HypervisorAdapter
from adapters.containerlab import _linux_exec
from models.deployment import (
    DeploymentState,
    DeploymentStatus,
    HypervisorKind,
    PreflightItem,
    PreflightResult,
)
from models.lab_spec import CanonicalLabSpec, NodeRole, TopologyNode

DEFAULT_BIGIP_TEMPLATE = "bigip"
DEFAULT_LINUX_IMAGE = "linux-ubuntu-22.04-server"
MAX_MEM_USED_PERCENT = 80


def bigip_interface_index(iface: str) -> int:
    """EVE-NG BIG-IP template: index 0 is mgmt, 1.1 -> 1, 1.2 -> 2."""
    match = re.fullmatch(r"\d+\.(\d+)", iface)
    return int(match.group(1)) if match else 0


def linux_interface_index(iface: str) -> int:
    match = re.fullmatch(r"eth(\d+)", iface)
    return int(match.group(1)) if match else 0


class EveNgAdapter(HypervisorAdapter):
    kind = HypervisorKind.EVE_NG.value

    def _base_url(self) -> str:
        host = (self.conn.host or "").rstrip("/")
        if not host.startswith("http"):
            host = f"https://{host}" if self.conn.port in (None, 443) else f"http://{host}"
        if self.conn.port and f":{self.conn.port}" not in host and self.conn.port not in (80, 443):
            host = f"{host}:{self.conn.port}"
        return host

    async def _session(self) -> httpx.AsyncClient:
        client = httpx.AsyncClient(base_url=self._base_url(), verify=self.conn.verify_tls, timeout=60)
        response = await client.post(
            "/api/auth/login",
            json={"username": self.conn.username or "admin", "password": self.conn.secret("password") or "eve", "html5": "-1"},
        )
        if response.status_code != 200:
            await client.aclose()
            raise RuntimeError(f"EVE-NG login failed: HTTP {response.status_code} {response.text[:300]}")
        return client

    @asynccontextmanager
    async def _logged_in(self) -> AsyncIterator[httpx.AsyncClient]:
        client = await self._session()
        try:
            yield client
        finally:
            await client.aclose()

    @staticmethod
    def _data(response: httpx.Response) -> Any:
        if response.status_code >= 400:
            raise RuntimeError(f"EVE-NG API error {response.status_code}: {response.text[:400]}")
        body = response.json()
        if body.get("status") not in (None, "success"):
            raise RuntimeError(f"EVE-NG API error: {body.get('message')}")
        return body.get("data")

    def _bigip_image(self, spec: CanonicalLabSpec) -> str:
        return self.conn.bigip_image or f"bigip-{spec.tmos_version}"

    def _lab_url(self, lab_id: str) -> str:
        return f"/api/labs/{quote(lab_id)}.unl"

    async def preflight_check(self) -> PreflightResult:
        items: list[PreflightItem] = []
        try:
            client = await self._session()
        except (httpx.HTTPError, RuntimeError) as exc:
            return PreflightResult.from_items(HypervisorKind.EVE_NG, [PreflightItem(name="connectivity", ok=False, detail=str(exc))])
        try:
            items.append(PreflightItem(name="connectivity", ok=True, detail=f"logged in to {self._base_url()}"))
            try:
                status = self._data(await client.get("/api/status"))
                items.append(PreflightItem(name="eve_version", ok=True, detail=f"EVE-NG {status.get('version')}"))
                qemu = status.get("qemu_version")
                items.append(PreflightItem(name="kvm", ok=bool(qemu), detail=f"QEMU {qemu}" if qemu else "QEMU/KVM not reported"))
                mem_used = float(status.get("mem", 0))
                items.append(PreflightItem(name="memory", ok=mem_used < MAX_MEM_USED_PERCENT, detail=f"{mem_used:.0f}% RAM in use"))
                templates = self._data(await client.get("/api/list/templates/")) or {}
                has_template = DEFAULT_BIGIP_TEMPLATE in templates
                items.append(PreflightItem(name="bigip_template", ok=has_template, detail="bigip template available" if has_template else "bigip template missing"))
                if has_template:
                    tmpl = self._data(await client.get(f"/api/list/templates/{DEFAULT_BIGIP_TEMPLATE}")) or {}
                    images = list(((tmpl.get("options") or {}).get("image") or {}).get("list", {}).keys())
                    wanted = self.conn.bigip_image or "bigip-17.5.1"
                    items.append(PreflightItem(name="bigip_image", ok=wanted in images, detail=f"{wanted} {'found' if wanted in images else 'not found'}; available: {', '.join(images) or 'none'}"))
            except (httpx.HTTPError, RuntimeError, ValueError) as exc:
                items.append(PreflightItem(name="api", ok=False, detail=str(exc)))
            await client.get("/api/auth/logout")
        finally:
            await client.aclose()
        return PreflightResult.from_items(HypervisorKind.EVE_NG, items)

    async def lab_checks(self, spec: CanonicalLabSpec) -> list[PreflightItem]:
        items = await super().lab_checks(spec)
        if not any(not i.ok and i.name == "this_lab" for i in items):
            need = sum(n.ram_mb for n in spec.nodes)
            items.append(PreflightItem(name="memory_for_lab", ok=True, warning=True, detail=f"this lab needs {need} MB; EVE-NG reports only a percentage, so check that this much is free"))
        return items

    def _node_body(self, spec: CanonicalLabSpec, node: TopologyNode, position: int) -> dict[str, Any]:
        common = {"name": node.id, "left": 150 + position * 250, "top": 250, "ram": node.ram_mb, "cpu": node.vcpu, "delay": 0}
        if node.role == NodeRole.F5_BIGIP:
            return {**common, "type": "qemu", "template": DEFAULT_BIGIP_TEMPLATE, "image": self._bigip_image(spec), "icon": "F5.png", "ethernet": 4, "console": "telnet"}
        image = self.conn.linux_image or DEFAULT_LINUX_IMAGE
        if ":" in image or "/" in image:
            return {**common, "type": "docker", "template": "docker", "image": image, "icon": "Server.png", "ethernet": 2, "console": "telnet"}
        return {**common, "type": "qemu", "template": "linux", "image": image, "icon": "Server.png", "ethernet": 2, "console": "vnc"}

    async def provision(self, spec: CanonicalLabSpec) -> DeploymentState:
        lab_id = spec.metadata.lab_id
        state = DeploymentState(lab_id=lab_id, hypervisor=HypervisorKind.EVE_NG, status=DeploymentStatus.PROVISIONING)
        lab_url = self._lab_url(lab_id)
        async with self._logged_in() as client:
            self._data(
                await client.post(
                    "/api/labs",
                    json={
                        "path": "/",
                        "name": lab_id,
                        "version": "1",
                        "author": "F5 LabForge AI",
                        "description": spec.metadata.title,
                        "body": spec.metadata.symptom_description,
                    },
                )
            )
            self.log(f"created EVE-NG lab /{lab_id}.unl")
            networks: dict[str, int] = {}
            mgmt = self._data(await client.post(f"{lab_url}/networks", json={"type": "pnet0", "name": "mgmt", "left": 600, "top": 60}))
            networks["mgmt"] = int(mgmt["id"])
            for idx, link in enumerate(spec.links):
                if link.subnet in networks:
                    continue  # another link on a segment that already has its network
                name = link.vlan_name or f"net{idx + 1}"
                created = self._data(
                    await client.post(f"{lab_url}/networks", json={"type": "bridge", "name": name, "left": 300 + idx * 300, "top": 450})
                )
                networks[link.subnet] = int(created["id"])
                self.log(f"bridge network {name} ({link.subnet}) id={created['id']}")
            node_ids: dict[str, int] = {}
            for pos, node in enumerate(spec.nodes):
                created = self._data(await client.post(f"{lab_url}/nodes", json=self._node_body(spec, node, pos)))
                node_ids[node.id] = int(created["id"])
                self.log(f"node {node.id} id={created['id']}")
            for node in spec.nodes:
                mapping: dict[str, int] = {"0": networks["mgmt"]}
                for link in spec.links:
                    iface = link.interface_of(node.id)
                    if iface is None:
                        continue
                    index = bigip_interface_index(iface) if node.role == NodeRole.F5_BIGIP else linux_interface_index(iface)
                    mapping[str(index)] = networks[link.subnet]
                self._data(await client.put(f"{lab_url}/nodes/{node_ids[node.id]}/interfaces", json=mapping))
            self._data(await client.get(f"{lab_url}/nodes/start"))
            self.log("all nodes started")
            await client.get("/api/auth/logout")
        state.external_ids = {"lab_path": f"/{lab_id}.unl", "node_ids": node_ids, "network_ids": networks}
        setup_lines = []
        for node in spec.nodes:
            state.mgmt_ips[node.id] = node.mgmt_ip
            state.console_targets[node.id] = f"bigip:ssh:{node.mgmt_ip}" if node.role == NodeRole.F5_BIGIP else f"ssh:{node.mgmt_ip}"
            if node.role != NodeRole.F5_BIGIP:
                setup_lines.append(f"# {node.id}\n" + "\n".join(_linux_exec(spec, node)))
        state.artifacts["node_setup"] = "\n\n".join(setup_lines)
        self.log("Linux node data-plane setup (apply via console if the image has no cloud-init):\n" + state.artifacts["node_setup"])
        return state

    async def destroy(self, state: DeploymentState) -> bool:
        lab_url = self._lab_url(state.lab_id)
        async with self._logged_in() as client:
            await client.get(f"{lab_url}/nodes/stop")
            response = await client.delete(lab_url)
            ok = response.status_code in (200, 404)
            await client.get("/api/auth/logout")
        self.log(f"deleted EVE-NG lab {state.lab_id}: HTTP {response.status_code}")
        return ok
