"""Hypervisor adapters."""

from __future__ import annotations

from adapters.base import HypervisorAdapter, LogFn
from adapters.bundle import OfflineBundleAdapter
from adapters.containerlab import ContainerlabAdapter
from adapters.eveng import EveNgAdapter
from adapters.terraform import TerraformAdapter
from models.deployment import HypervisorConnection, HypervisorKind


def get_adapter(connection: HypervisorConnection, log: LogFn | None = None) -> HypervisorAdapter:
    if connection.kind == HypervisorKind.CONTAINERLAB:
        return ContainerlabAdapter(connection, log)
    if connection.kind == HypervisorKind.EVE_NG:
        return EveNgAdapter(connection, log)
    if connection.kind == HypervisorKind.PROXMOX:
        return TerraformAdapter(connection, "proxmox", log)
    if connection.kind == HypervisorKind.AWS:
        return TerraformAdapter(connection, "aws", log)
    if connection.kind == HypervisorKind.BUNDLE:
        return OfflineBundleAdapter(connection, log)
    raise ValueError(f"unsupported hypervisor {connection.kind}")


__all__ = [
    "HypervisorAdapter",
    "ContainerlabAdapter",
    "EveNgAdapter",
    "TerraformAdapter",
    "OfflineBundleAdapter",
    "get_adapter",
]
