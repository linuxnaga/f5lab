"""Terraform target for Proxmox VE and AWS using the module directories under infra/terraform."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import shlex
import shutil
from pathlib import Path
from typing import Any

import asyncssh
import httpx

from adapters.base import HypervisorAdapter
from models.deployment import (
    DeploymentState,
    DeploymentStatus,
    HypervisorConnection,
    HypervisorKind,
    PreflightItem,
    PreflightResult,
)
from models.lab_spec import CanonicalLabSpec, NodeRole
from services.remote import CommandResult
from services.validators import iter_as3_objects

REPO_ROOT = Path(__file__).resolve().parents[2]
MODULE_ROOT = Path(os.getenv("LABFORGE_TERRAFORM_DIR", REPO_ROOT / "infra" / "terraform"))
DATA_DIR = Path(os.getenv("LABFORGE_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
TERRAFORM_BIN = os.getenv("TERRAFORM_BIN", "terraform")


def _vm_setup_commands(spec: CanonicalLabSpec, node_id: str) -> list[str]:
    """Interface-agnostic commands for full VMs (the data NIC is addressed by cloud-init / user-data)."""
    node = spec.node(node_id)
    commands: list[str] = []
    own = [link.subnet for link in spec.links if link.interface_of(node_id)]
    if node.gateway:
        for link in spec.links:
            if link.subnet not in own:
                commands.append(f"ip route replace {link.subnet} via {node.gateway}")
    if node.role == NodeRole.BACKEND:
        commands.append("systemctl enable --now nginx || true")
        commands.append("mkdir -p /var/www/html && echo ok > /var/www/html/health")
    return commands


def build_tfvars(spec: CanonicalLabSpec, target: str, conn: HypervisorConnection | None = None) -> dict[str, Any]:
    """Translate the canonical spec into terraform.tfvars.json for infra/terraform/<target>. Secrets are not included."""
    bigip = spec.nodes_by_role(NodeRole.F5_BIGIP)[0]
    networks = []
    net_by_subnet: dict[str, str] = {}
    for idx, link in enumerate(spec.links):
        name = link.vlan_name or f"net{idx + 1}"
        if link.subnet in net_by_subnet:
            continue  # several servers on one segment
        networks.append({"name": name, "subnet": link.subnet})
        net_by_subnet[link.subnet] = name

    bigip_ifaces = sorted(
        ((link.interface_of(bigip.id), net_by_subnet[link.subnet]) for link in spec.links if link.interface_of(bigip.id)),
        key=lambda pair: [int(p) for p in str(pair[0]).split(".")],
    )
    self_ips: dict[str, str] = {}
    for link in spec.links:
        net = ipaddress.ip_network(link.subnet)
        self_ips[net_by_subnet[link.subnet]] = str(net.network_address + 245)

    linux_nodes = []
    for node in spec.nodes:
        if node.role == NodeRole.F5_BIGIP:
            continue
        link = next(link for link in spec.links if link.interface_of(node.id))
        linux_nodes.append(
            {
                "name": node.id,
                "role": node.role.value,
                "vcpu": node.vcpu,
                "ram_mb": node.ram_mb,
                "mgmt_ip": node.mgmt_ip,
                "data_ip": node.data_ip,
                "network": net_by_subnet[link.subnet],
                "prefix": ipaddress.ip_network(link.subnet).prefixlen,
                "setup_commands": _vm_setup_commands(spec, node.id),
            }
        )

    tfvars: dict[str, Any] = {
        "lab_id": spec.metadata.lab_id,
        "tmos_version": spec.tmos_version,
        "networks": networks,
        "bigip": {
            "name": bigip.id,
            "vcpu": bigip.vcpu,
            "ram_mb": bigip.ram_mb,
            "mgmt_ip": bigip.mgmt_ip,
            "interfaces": [name for _, name in bigip_ifaces],
        },
        "linux_nodes": linux_nodes,
    }
    if target == "aws":
        tfvars["bigip"]["self_ips"] = self_ips
        vips: dict[str, list[str]] = {}
        for _, _, _, obj in iter_as3_objects(spec.f5_payloads.as3_json):
            if not obj["class"].startswith("Service_"):
                continue
            for va in obj.get("virtualAddresses", []):
                addr = (va[0] if isinstance(va, list) else va)
                if not isinstance(addr, str):
                    continue
                ip = ipaddress.ip_address(addr.split("%")[0].split("/")[0])
                for subnet, name in net_by_subnet.items():
                    if ip in ipaddress.ip_network(subnet) and str(ip) not in vips.setdefault(name, []):
                        vips[name].append(str(ip))
        tfvars["vip_addresses"] = vips
        tfvars["region"] = (conn.region if conn and conn.region else "us-east-1")
        tfvars["bigip_ami_name_filter"] = (conn.bigip_image if conn and conn.bigip_image else f"F5 BIGIP-{spec.tmos_version}* PAYG-Good 25Mbps*")
        if conn and conn.ssh_key_name:
            tfvars["ssh_key_name"] = conn.ssh_key_name
    elif target == "proxmox":
        tfvars["proxmox_endpoint"] = _proxmox_url(conn) if conn else "https://proxmox.example:8006/"
        tfvars["proxmox_node"] = (conn.node if conn and conn.node else "pve")
        tfvars["storage"] = (conn.storage if conn and conn.storage else "local-lvm")
        tfvars["bigip_template_id"] = int(conn.bigip_image) if conn and conn.bigip_image and conn.bigip_image.isdigit() else 9000
        tfvars["linux_template_id"] = int(conn.linux_image) if conn and conn.linux_image and conn.linux_image.isdigit() else 9001
    return tfvars


def _proxmox_url(conn: HypervisorConnection) -> str:
    host = (conn.host or "").rstrip("/")
    if not host.startswith("http"):
        host = f"https://{host}:{conn.port or 8006}"
    return host + "/"


def _public_key(conn: HypervisorConnection) -> str:
    if conn.ssh_private_key is None:
        return ""
    key = asyncssh.import_private_key(conn.secret("ssh_private_key"))
    return key.export_public_key().decode().strip()


class TerraformAdapter(HypervisorAdapter):
    """target is 'proxmox' or 'aws'."""

    def __init__(self, connection: HypervisorConnection, target: str, log=None) -> None:
        super().__init__(connection, log)
        if target not in ("proxmox", "aws"):
            raise ValueError("TerraformAdapter target must be 'proxmox' or 'aws'")
        self.target = target
        self.kind = target

    @property
    def hypervisor(self) -> HypervisorKind:
        return HypervisorKind.PROXMOX if self.target == "proxmox" else HypervisorKind.AWS

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["TF_IN_AUTOMATION"] = "1"
        env["CHECKPOINT_DISABLE"] = "1"
        env["TF_VAR_bigip_admin_password"] = self.conn.secret("bigip_password") or ""
        env["TF_VAR_ssh_public_key"] = _public_key(self.conn)
        if self.target == "proxmox":
            env["TF_VAR_proxmox_api_token"] = self.conn.secret("api_token") or ""
            env["TF_VAR_proxmox_insecure"] = "false" if self.conn.verify_tls else "true"
            if self.conn.username:
                env["TF_VAR_proxmox_ssh_username"] = self.conn.username
            if self.conn.password is not None:
                env["TF_VAR_proxmox_ssh_password"] = self.conn.secret("password") or ""
        else:
            if self.conn.aws_access_key_id:
                env["AWS_ACCESS_KEY_ID"] = self.conn.aws_access_key_id
            if self.conn.aws_secret_access_key is not None:
                env["AWS_SECRET_ACCESS_KEY"] = self.conn.secret("aws_secret_access_key") or ""
            if self.conn.region:
                env["AWS_REGION"] = self.conn.region
        return env

    async def _terraform(self, workdir: Path, *args: str, timeout: float = 3600) -> CommandResult:
        proc = await asyncio.create_subprocess_exec(
            TERRAFORM_BIN,
            f"-chdir={workdir}",
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=self._env(),
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            return CommandResult(124, "", f"terraform {' '.join(args)} timed out")
        return CommandResult(proc.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace"))

    def _workspace(self, lab_id: str) -> Path:
        workdir = DATA_DIR / "labs" / lab_id / "terraform" / self.target
        if not workdir.exists():
            shutil.copytree(MODULE_ROOT / self.target, workdir)
        return workdir

    # ------------------------------------------------------------------ preflight
    async def preflight_check(self) -> PreflightResult:
        items: list[PreflightItem] = []
        tf_path = shutil.which(TERRAFORM_BIN)
        if tf_path:
            version = await self._terraform(Path("."), "version", "-json", timeout=60)
            try:
                tf_version = json.loads(version.stdout).get("terraform_version")
            except json.JSONDecodeError:
                tf_version = version.stdout.strip()
            items.append(PreflightItem(name="terraform", ok=version.ok, detail=f"Terraform {tf_version}"))
        else:
            items.append(PreflightItem(name="terraform", ok=False, detail=f"'{TERRAFORM_BIN}' not found in PATH"))
        items.append(PreflightItem(name="module", ok=(MODULE_ROOT / self.target / "main.tf").is_file(), detail=str(MODULE_ROOT / self.target)))
        if self.target == "proxmox":
            items.extend(await self._proxmox_checks())
        else:
            items.extend(self._aws_checks())
        return PreflightResult.from_items(self.hypervisor, items)

    async def _proxmox_checks(self) -> list[PreflightItem]:
        items: list[PreflightItem] = []
        token = self.conn.secret("api_token")
        if not self.conn.host or not token:
            return [PreflightItem(name="credentials", ok=False, detail="Proxmox host and API token are required")]
        headers = {"Authorization": f"PVEAPIToken={token}"}
        node = self.conn.node or "pve"
        try:
            async with httpx.AsyncClient(base_url=_proxmox_url(self.conn).rstrip("/"), headers=headers, verify=self.conn.verify_tls, timeout=20) as client:
                version = await client.get("/api2/json/version")
                version.raise_for_status()
                items.append(PreflightItem(name="connectivity", ok=True, detail=f"Proxmox VE {version.json()['data'].get('version')}"))
                status = (await client.get(f"/api2/json/nodes/{node}/status")).json().get("data", {})
                mem = status.get("memory", {})
                free_mb = int((mem.get("free", 0)) / 1024 / 1024)
                items.append(PreflightItem(name="memory", ok=free_mb >= 6144, detail=f"{free_mb} MB free on {node}"))
                cpu_flags = str(status.get("cpuinfo", {}).get("flags", ""))
                kvm_ok = "vmx" in cpu_flags or "svm" in cpu_flags or not cpu_flags
                items.append(PreflightItem(name="kvm", ok=kvm_ok, detail="hardware virtualisation available" if kvm_ok else "CPU lacks vmx/svm"))
                for label, raw in (("bigip_template", self.conn.bigip_image), ("linux_template", self.conn.linux_image)):
                    if not raw or not raw.isdigit():
                        items.append(PreflightItem(name=label, ok=False, detail=f"set the {label.replace('_', ' ')} VM ID"))
                        continue
                    cfg = await client.get(f"/api2/json/nodes/{node}/qemu/{raw}/config")
                    ok = cfg.status_code == 200
                    name = cfg.json().get("data", {}).get("name", "") if ok else ""
                    items.append(PreflightItem(name=label, ok=ok, detail=f"VM {raw} {name}".strip() if ok else f"VM {raw} not found on {node}"))
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            items.append(PreflightItem(name="connectivity", ok=False, detail=f"{type(exc).__name__}: {exc}"))
        return items

    def _aws_checks(self) -> list[PreflightItem]:
        env = self._env()
        has_creds = bool(env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY")) or bool(env.get("AWS_PROFILE"))
        items = [
            PreflightItem(name="credentials", ok=has_creds, detail="AWS credentials supplied" if has_creds else "provide an access key pair or set AWS_PROFILE on the backend"),
            PreflightItem(name="region", ok=True, detail=self.conn.region or env.get("AWS_REGION", "us-east-1")),
            PreflightItem(
                name="ssh_key",
                ok=bool(self.conn.ssh_key_name or self.conn.ssh_private_key),
                detail="EC2 key pair or SSH private key provided" if (self.conn.ssh_key_name or self.conn.ssh_private_key) else "provide an EC2 key pair name or an SSH private key",
            ),
            PreflightItem(name="bigip_image", ok=True, detail=f"AMI filter: {self.conn.bigip_image or 'F5 BIGIP-<tmos>* PAYG-Good 25Mbps*'} (resolved at apply; subscribe in AWS Marketplace first)"),
        ]
        return items

    # ------------------------------------------------------------------ lifecycle
    max_bigips = 1  # the Terraform modules describe one BIG-IP

    async def provision(self, spec: CanonicalLabSpec) -> DeploymentState:
        if reason := self.refuses(spec):
            raise RuntimeError(reason)
        lab_id = spec.metadata.lab_id
        state = DeploymentState(lab_id=lab_id, hypervisor=self.hypervisor, status=DeploymentStatus.PROVISIONING)
        workdir = self._workspace(lab_id)
        tfvars_path = workdir / "terraform.tfvars.json"
        tfvars_path.write_text(json.dumps(build_tfvars(spec, self.target, self.conn), indent=2), encoding="utf-8")
        os.chmod(tfvars_path, 0o600)
        state.artifacts["tfvars"] = str(tfvars_path)
        state.external_ids["workdir"] = str(workdir)
        for args, label in (
            (("init", "-input=false", "-no-color"), "init"),
            (("apply", "-auto-approve", "-input=false", "-no-color"), "apply"),
        ):
            self.log(f"terraform {label} in {workdir}")
            result = await self._terraform(workdir, *args)
            self.log(result.output()[-3000:])
            if not result.ok:
                raise RuntimeError(f"terraform {label} failed: {result.output()[-1500:]}")
        output = await self._terraform(workdir, "output", "-json", "-no-color")
        outputs = json.loads(output.stdout or "{}")
        mgmt = (outputs.get("mgmt_ips") or {}).get("value", {})
        state.external_ids["outputs"] = {k: v.get("value") for k, v in outputs.items()}
        for node in spec.nodes:
            state.mgmt_ips[node.id] = mgmt.get(node.id, node.mgmt_ip)
            if node.role == NodeRole.F5_BIGIP:
                state.console_targets[node.id] = f"bigip:ssh:{state.mgmt_ips[node.id]}"
            else:
                state.console_targets[node.id] = f"ssh:{state.mgmt_ips[node.id]}"
        return state

    def linux_username(self) -> str:
        return "ubuntu" if self.target == "aws" else "labforge"

    async def exec_on_node(self, state: DeploymentState, node_id: str, command: str) -> CommandResult | None:
        target = state.console_targets.get(node_id, "")
        if not target.startswith("ssh:"):
            return None
        host = target.split(":", 1)[1]
        kwargs: dict[str, Any] = {"host": host, "username": self.linux_username(), "known_hosts": None, "connect_timeout": 15}
        if self.conn.ssh_private_key is not None:
            kwargs["client_keys"] = [asyncssh.import_private_key(self.conn.secret("ssh_private_key"))]
        else:
            kwargs["password"] = self.conn.secret("bigip_password")
        try:
            async with asyncssh.connect(**kwargs) as ssh:
                result = await ssh.run(f"sudo sh -c {shlex.quote(command)}", check=False, timeout=60)
        except (OSError, asyncssh.Error) as exc:
            return CommandResult(255, "", f"{type(exc).__name__}: {exc}")
        return CommandResult(result.exit_status or 0, str(result.stdout or ""), str(result.stderr or ""))

    async def destroy(self, state: DeploymentState) -> bool:
        workdir = Path(state.external_ids.get("workdir") or self._workspace(state.lab_id))
        result = await self._terraform(workdir, "destroy", "-auto-approve", "-input=false", "-no-color")
        self.log(result.output()[-3000:])
        return result.ok
