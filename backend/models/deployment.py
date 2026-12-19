"""Hypervisor connection, preflight, deployment and verification models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, SecretStr


class HypervisorKind(str, Enum):
    CONTAINERLAB = "containerlab"
    EVE_NG = "eveng"
    PROXMOX = "proxmox"
    AWS = "aws"
    BUNDLE = "bundle"


class HypervisorConnection(BaseModel):
    """Connection details for one hypervisor. Fields that do not apply to a target are ignored."""

    kind: HypervisorKind
    host: str | None = Field(default=None, description="Hostname, IP or URL of the hypervisor / Linux host")
    port: int | None = None
    username: str | None = None
    password: SecretStr | None = None
    ssh_private_key: SecretStr | None = Field(default=None, description="PEM/OpenSSH private key text")
    api_token: SecretStr | None = Field(default=None, description="Proxmox API token 'user@realm!id=secret'")
    verify_tls: bool = False
    bigip_image: str | None = Field(default=None, description="BIG-IP image, EVE-NG image folder, Proxmox template or AMI name filter")
    linux_image: str | None = None
    node: str | None = Field(default=None, description="Proxmox node name")
    storage: str | None = Field(default=None, description="Proxmox storage pool")
    region: str | None = Field(default=None, description="AWS region")
    aws_access_key_id: str | None = None
    aws_secret_access_key: SecretStr | None = None
    ssh_key_name: str | None = Field(default=None, description="AWS EC2 key pair name")
    local: bool = Field(default=False, description="Containerlab: run on the API server itself instead of over SSH")
    bigip_username: str = "admin"
    bigip_password: SecretStr = SecretStr("F5LabForge!2026")

    def secret(self, name: str) -> str | None:
        value = getattr(self, name)
        if value is None:
            return None
        if isinstance(value, SecretStr):
            return value.get_secret_value()
        return str(value)


class PreflightItem(BaseModel):
    name: str
    ok: bool
    detail: str = ""
    warning: bool = False  # worth knowing, and no reason to stop


class PreflightResult(BaseModel):
    hypervisor: HypervisorKind
    ok: bool
    checks: list[PreflightItem]

    @classmethod
    def from_items(cls, kind: HypervisorKind, items: list[PreflightItem]) -> "PreflightResult":
        return cls(hypervisor=kind, ok=all(i.ok for i in items), checks=items)


class DeploymentStatus(str, Enum):
    PENDING = "pending"
    PROVISIONING = "provisioning"
    CONFIGURING = "configuring"
    READY = "ready"
    FAILED = "failed"
    DESTROYING = "destroying"
    DESTROYED = "destroyed"


def _now() -> datetime:
    return datetime.now(timezone.utc)


class DeploymentState(BaseModel):
    lab_id: str
    hypervisor: HypervisorKind
    status: DeploymentStatus = DeploymentStatus.PENDING
    mgmt_ips: dict[str, str] = Field(default_factory=dict)
    console_targets: dict[str, str] = Field(default_factory=dict, description="node id -> how the console reaches it")
    artifacts: dict[str, str] = Field(default_factory=dict, description="Paths of files written for this deployment")
    external_ids: dict[str, Any] = Field(default_factory=dict, description="Hypervisor-side identifiers")
    log: list[str] = Field(default_factory=list)
    error: str | None = None
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)

    def add_log(self, line: str) -> None:
        self.log.append(f"{_now().strftime('%H:%M:%S')} {line}")
        self.log = self.log[-400:]
        self.updated_at = _now()


class CheckResult(BaseModel):
    type: str
    target: str
    expected_value: str
    actual_value: str
    passed: bool
    description: str | None = None


class VerificationReport(BaseModel):
    lab_id: str
    passed: bool
    results: list[CheckResult]
    checked_at: datetime = Field(default_factory=_now)


class DeployRequest(BaseModel):
    connection: HypervisorConnection


class PreflightRequest(BaseModel):
    connection: HypervisorConnection
    lab_id: str | None = None


class ConsoleTarget(BaseModel):
    node: str
    transport: Literal["ssh", "docker"]
