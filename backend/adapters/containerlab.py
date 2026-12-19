"""Containerlab target: compiles the canonical spec to .clab.yml and runs containerlab locally or over SSH."""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import asyncssh
import yaml

from adapters.base import HypervisorAdapter
from models.deployment import (
    DeploymentState,
    DeploymentStatus,
    HypervisorKind,
    PreflightItem,
    PreflightResult,
)
from models.lab_spec import MGMT_SUBNET, CanonicalLabSpec, NodeRole, TopologyNode
from services.scenario_library import LINUX_IMAGE
from services.remote import CommandResult, CommandRunner, ssh_connect_kwargs

F5_KIND = "f5_bigip-ve"
LINUX_KIND = "linux"
MIN_FREE_RAM_MB = 4096


def f5_iface_to_linux(iface: str) -> str:
    """TMOS 1.1 -> eth1, 1.2 -> eth2 (slot 1). Slot N>1 continues numbering per 16 ports."""
    match = re.fullmatch(r"(\d+)\.(\d+)", iface)
    if not match:
        return iface
    slot, port = int(match.group(1)), int(match.group(2))
    return f"eth{(slot - 1) * 16 + port}"


def container_name(lab_id: str, node_id: str) -> str:
    return f"clab-{lab_id}-{node_id}"


def shared_segments(spec: CanonicalLabSpec) -> dict[str, list[str]]:
    """Subnets that join more than two interfaces, with those interfaces. Containerlab links are point to
    point, so each of these gets a small switch."""
    ends: dict[str, list[str]] = {}
    for link in spec.links:
        for ep in link.endpoints:
            if ep not in ends.setdefault(link.subnet, []):
                ends[link.subnet].append(ep)
    return {subnet: eps for subnet, eps in ends.items() if len(eps) > 2}


def _linux_exec(spec: CanonicalLabSpec, node: TopologyNode) -> list[str]:
    commands: list[str] = []
    for link in spec.links:
        iface = link.interface_of(node.id)
        if not iface or not node.data_ip:
            continue
        prefix = ipaddress.ip_network(link.subnet).prefixlen
        commands.append(f"ip link set {iface} up")
        commands.append(f"ip addr add {node.data_ip}/{prefix} dev {iface}")
        if node.gateway:
            for other in spec.links:
                if other.subnet != link.subnet:
                    commands.append(f"ip route replace {other.subnet} via {node.gateway} dev {iface}")
    return list(dict.fromkeys(commands))  # a node on a shared segment has several links with one interface


def compile_clab(spec: CanonicalLabSpec, bigip_image: str | None = None, linux_image: str | None = None) -> dict[str, Any]:
    nodes: dict[str, Any] = {}
    for node in spec.nodes:
        if node.role == NodeRole.F5_BIGIP:
            nodes[node.id] = {
                "kind": F5_KIND,
                "image": bigip_image or node.image,
                "mgmt-ipv4": node.mgmt_ip,
                "labels": {"labforge-role": node.role.value},
                "env": {"QEMU_SMP": str(node.vcpu), "QEMU_MEMORY": str(node.ram_mb)},
            }
            if len(spec.bigips()) > 1:
                # Two units with the same built-in management address cannot trust each other: give each VM its own.
                nodes[node.id]["env"]["CLAB_MGMT_PASSTHROUGH"] = "true"
        else:
            entry: dict[str, Any] = {
                "kind": LINUX_KIND,
                "image": linux_image if linux_image and node.image == LINUX_IMAGE else node.image,
                "mgmt-ipv4": node.mgmt_ip,
                "labels": {"labforge-role": node.role.value},
                "exec": _linux_exec(spec, node),
            }
            if node.data_ip:
                entry["labels"]["labforge-data-ip"] = node.data_ip
            nodes[node.id] = entry
    def clab_end(ep: str) -> str:
        node_id, iface = ep.split(":", 1)
        return f"{node_id}:{f5_iface_to_linux(iface) if spec.node(node_id).role == NodeRole.F5_BIGIP else iface}"

    links = []
    shared = shared_segments(spec)
    for link in spec.links:
        if link.subnet not in shared:
            links.append({"endpoints": [clab_end(ep) for ep in link.endpoints]})
    for i, (subnet, ends) in enumerate(shared.items(), 1):
        switch = f"switch{i}"
        while switch in nodes:
            switch += "x"
        ports = [f"eth{n}" for n in range(1, len(ends) + 1)]
        nodes[switch] = {
            "kind": LINUX_KIND, "image": linux_image or LINUX_IMAGE, "labels": {"labforge-role": "switch", "labforge-subnet": subnet},
            "exec": ["ip link add br0 type bridge", *[f"ip link set {p} master br0" for p in ports], *[f"ip link set {p} up" for p in ports], "ip link set br0 up"],
        }
        links += [{"endpoints": [clab_end(ep), f"{switch}:{port}"]} for ep, port in zip(ends, ports)]
    return {
        "name": spec.metadata.lab_id,
        "prefix": "clab",
        "mgmt": {"network": f"labforge-{spec.metadata.lab_id}", "ipv4-subnet": MGMT_SUBNET},
        "topology": {"nodes": nodes, "links": links},
    }


def render_clab_yaml(spec: CanonicalLabSpec, bigip_image: str | None = None, linux_image: str | None = None) -> str:
    header = f"# Generated by F5 LabForge AI for lab {spec.metadata.lab_id}: {spec.metadata.title}\n"
    return header + yaml.safe_dump(compile_clab(spec, bigip_image, linux_image), sort_keys=False, width=200)


def netem_commands(spec: CanonicalLabSpec) -> list[str]:
    """containerlab netem commands applied on the Linux side of impaired links."""
    commands = []
    for link in spec.links:
        if not link.impairment:
            continue
        imp = link.impairment
        for ep in link.endpoints:
            node_id, iface = ep.split(":", 1)
            if spec.node(node_id).role == NodeRole.F5_BIGIP:
                continue
            parts = [f"containerlab tools netem set -n {shlex.quote(container_name(spec.metadata.lab_id, node_id))} -i {shlex.quote(iface)}"]
            if imp.delay_ms:
                parts.append(f"--delay {imp.delay_ms}ms")
            if imp.jitter_ms:
                parts.append(f"--jitter {imp.jitter_ms}ms")
            if imp.loss_percent:
                parts.append(f"--loss {imp.loss_percent}")
            commands.append(" ".join(parts))
            break
    return commands


# A Docker image reference ([registry[:port]/]name[:tag][@sha256:digest]): nothing a shell would read.
# Every part is bounded and starts with a different character, so matching stays linear.
DOCKER_IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9._/-]{0,199}(:\d{1,5}/[a-z0-9._/-]{1,199})?(:\w[\w.-]{0,127})?(@sha256:[0-9a-f]{64})?")


class ContainerlabAdapter(HypervisorAdapter):
    kind = HypervisorKind.CONTAINERLAB.value

    def runner(self) -> CommandRunner:
        return CommandRunner(self.conn)

    async def preflight_check(self) -> PreflightResult:
        items: list[PreflightItem] = []
        try:
            async with self.runner() as run:
                items.append(PreflightItem(name="connectivity", ok=True, detail="local host" if run.local else f"SSH to {self.conn.host} OK"))
                version = await run.run("containerlab version 2>/dev/null | grep -i version | head -1")
                items.append(PreflightItem(name="containerlab", ok=version.ok and bool(version.stdout.strip()), detail=version.output() or "containerlab not found in PATH"))
                docker = await run.run("docker info --format '{{.ServerVersion}}'", sudo=True)
                items.append(PreflightItem(name="docker", ok=docker.ok, detail=f"Docker {docker.stdout.strip()}" if docker.ok else docker.output()))
                kvm = await run.run("test -c /dev/kvm && echo present || echo missing")
                items.append(PreflightItem(name="kvm", ok="present" in kvm.stdout, detail="/dev/kvm " + kvm.stdout.strip()))
                mem = await run.run("awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo")
                free_mb = int(mem.stdout.strip() or 0) if mem.ok else 0
                items.append(PreflightItem(name="memory", ok=free_mb >= MIN_FREE_RAM_MB, detail=f"{free_mb} MB available (need >= {MIN_FREE_RAM_MB} MB for BIG-IP VE)"))
                image = self.conn.bigip_image or "vrnetlab/f5_bigip-ve:17.5.1"
                if not DOCKER_IMAGE_RE.fullmatch(image):
                    items.append(PreflightItem(name="bigip_image", ok=False, detail="the BIG-IP image must be a Docker image name, such as vrnetlab/f5_bigip-ve:17.5.1"))
                else:
                    img = await run.run_argv(["docker", "image", "inspect", image, "--format", "{{.Id}}"], sudo=True)
                    items.append(PreflightItem(name="bigip_image", ok=img.ok, detail=f"{image} present" if img.ok else f"{image} not found (build it with vrnetlab)"))
        except (OSError, asyncssh.Error) as exc:
            items.append(PreflightItem(name="connectivity", ok=False, detail=f"{type(exc).__name__}: {exc}"))
        return PreflightResult.from_items(HypervisorKind.CONTAINERLAB, items)

    async def lab_checks(self, spec: CanonicalLabSpec) -> list[PreflightItem]:
        items = await super().lab_checks(spec)
        if any(not i.ok and i.name == "this_lab" for i in items):
            return items
        need = sum(n.ram_mb for n in spec.nodes)
        image = self.conn.bigip_image or spec.bigips()[0].image
        async with self.runner() as run:
            mem = await run.run("awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo")
            free = int(mem.stdout.strip() or 0) if mem.ok and mem.stdout.strip().isdigit() else 0
            items.append(PreflightItem(name="memory_for_lab", ok=free >= need, detail=f"this lab needs {need} MB ({len(spec.bigips())} BIG-IP), {free} MB available"))
            if len(spec.bigips()) > 1 and DOCKER_IMAGE_RE.fullmatch(image):
                # The image's own launch script says whether a VM can have its own management address.
                found = await run.run_argv(["docker", "run", "--rm", "--network", "none", "--entrypoint", "sh", image, "-c", "grep -l CLAB_MGMT_PASSTHROUGH /*.py"], sudo=True, timeout=60)
                ok = found.ok and bool(found.stdout.strip())
                items.append(PreflightItem(name="own_management_address", ok=ok, detail="the image can give each BIG-IP its own management address" if ok else "this image gives every BIG-IP the same management address, so a pair cannot form: build it with a vrnetlab that supports CLAB_MGMT_PASSTHROUGH"))
        return items

    async def provision(self, spec: CanonicalLabSpec) -> DeploymentState:
        lab_id = spec.metadata.lab_id
        state = DeploymentState(lab_id=lab_id, hypervisor=HypervisorKind.CONTAINERLAB, status=DeploymentStatus.PROVISIONING)
        topology = render_clab_yaml(spec, self.conn.bigip_image, self.conn.linux_image)
        async with self.runner() as run:
            workdir = await run.workdir(lab_id)
            topo_path = f"{workdir}/{lab_id}.clab.yml"
            await run.write_file(topo_path, topology)
            state.artifacts["clab_yml"] = topo_path
            self.log(f"wrote {topo_path}")
            result = await run.run(f"containerlab deploy -t {shlex.quote(topo_path)} --reconfigure", sudo=True, timeout=1800)
            self.log(result.output()[-2000:])
            if not result.ok:
                raise RuntimeError(f"containerlab deploy failed: {result.output()[-1500:]}")
            for cmd in netem_commands(spec):
                netem = await run.run(cmd, sudo=True)
                self.log(f"{cmd}: {'ok' if netem.ok else netem.output()}")
            inspect = await run.run(f"containerlab inspect -t {shlex.quote(topo_path)} --format json", sudo=True)
            if inspect.ok:
                state.external_ids["inspect"] = _parse_inspect(inspect.stdout)
        state.external_ids["topology_path"] = topo_path
        for node in spec.nodes:
            state.mgmt_ips[node.id] = node.mgmt_ip
            if node.role == NodeRole.F5_BIGIP:
                state.console_targets[node.id] = f"bigip:ssh:{node.mgmt_ip}"
            else:
                state.console_targets[node.id] = f"docker:{container_name(lab_id, node.id)}"
        return state

    async def exec_on_node(self, state: DeploymentState, node_id: str, command: str) -> CommandResult | None:
        target = state.console_targets.get(node_id, "")
        if not target.startswith("docker:"):
            return None
        container = target.split(":", 1)[1]
        async with self.runner() as run:
            return await run.run(f"docker exec {shlex.quote(container)} sh -c {shlex.quote(command)}", sudo=True, timeout=60)

    @asynccontextmanager
    async def bigip_endpoint(self, mgmt_ip: str) -> AsyncIterator[str]:
        runner = self.runner()
        if runner.local:
            yield f"https://{mgmt_ip}"
            return
        async with asyncssh.connect(**ssh_connect_kwargs(self.conn)) as ssh:
            listener = await ssh.forward_local_port("127.0.0.1", 0, mgmt_ip, 443)
            try:
                yield f"https://127.0.0.1:{listener.get_port()}"
            finally:
                listener.close()

    async def destroy(self, state: DeploymentState) -> bool:
        topo_path = state.external_ids.get("topology_path") or state.artifacts.get("clab_yml")
        async with self.runner() as run:
            if topo_path:
                result = await run.run(f"containerlab destroy -t {shlex.quote(topo_path)} --cleanup", sudo=True, timeout=600)
            else:
                result = await run.run(f"containerlab destroy --name {shlex.quote(state.lab_id)} --cleanup", sudo=True, timeout=600)
        self.log(result.output()[-1500:])
        return result.ok


def _parse_inspect(raw: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw[-2000:]
