"""Deployment pipeline: provision, onboard the BIG-IP, apply backend faults, verify and tear down."""

from __future__ import annotations

import asyncio
import logging

from adapters import get_adapter
from models.deployment import DeploymentState, DeploymentStatus, HypervisorConnection, VerificationReport
from models.lab_spec import NodeRole
from services.lab_store import LabRecord, store

logger = logging.getLogger("labforge.orchestrator")
_tasks: dict[str, asyncio.Task] = {}


def _logger_for(record: LabRecord):
    def log(line: str) -> None:
        logger.info("[%s] %s", record.spec.metadata.lab_id, line)
        if record.deployment is not None:
            record.deployment.add_log(line)
            store.save(record)

    return log


async def run_deployment(record: LabRecord, connection: HypervisorConnection) -> None:
    spec = record.spec
    record.connection = connection
    record.deployment = DeploymentState(lab_id=spec.metadata.lab_id, hypervisor=connection.kind, status=DeploymentStatus.PROVISIONING)
    store.save(record)
    log = _logger_for(record)
    adapter = get_adapter(connection, log)
    try:
        log(f"provisioning on {connection.kind.value}")
        state = await adapter.provision(spec)
        state.log = record.deployment.log + state.log
        record.deployment = state
        if adapter.supports_live:
            state.status = DeploymentStatus.CONFIGURING
            store.save(record)
            for bigip in spec.nodes_by_role(NodeRole.F5_BIGIP):
                mgmt_ip = state.mgmt_ips.get(bigip.id, bigip.mgmt_ip)
                log(f"onboarding {bigip.id} at {mgmt_ip}")
                await adapter.inject_f5_configs(mgmt_ip, spec.f5_payloads.do_json, spec.f5_payloads.as3_json)
            await adapter.apply_backend_fault(state, spec)
        state.status = DeploymentStatus.READY
        log("lab ready")
    except asyncio.CancelledError:
        record.deployment.status = DeploymentStatus.FAILED
        record.deployment.error = "deployment cancelled"
        store.save(record)
        raise
    except Exception as exc:  # surfaced to the UI through the deployment state
        logger.exception("deployment of %s failed", spec.metadata.lab_id)
        record.deployment.status = DeploymentStatus.FAILED
        record.deployment.error = f"{type(exc).__name__}: {exc}"
        log(f"deployment failed: {record.deployment.error}")
    finally:
        store.save(record)
        _tasks.pop(spec.metadata.lab_id, None)


def start_deployment(record: LabRecord, connection: HypervisorConnection) -> None:
    lab_id = record.spec.metadata.lab_id
    existing = _tasks.get(lab_id)
    if existing and not existing.done():
        raise RuntimeError("a deployment for this lab is already running")
    record.connection = connection
    record.deployment = DeploymentState(lab_id=lab_id, hypervisor=connection.kind, status=DeploymentStatus.PENDING)
    store.save(record)
    _tasks[lab_id] = asyncio.create_task(run_deployment(record, connection))


async def verify(record: LabRecord) -> VerificationReport:
    if record.deployment is None or record.connection is None:
        raise RuntimeError("the lab is not deployed in this server session")
    adapter = get_adapter(record.connection, _logger_for(record))
    return await adapter.verify_solution(record.deployment, record.spec.verification_checks)


async def export_config(record: LabRecord) -> dict[str, str]:
    if record.deployment is None or record.connection is None:
        raise RuntimeError("the lab is not deployed in this server session")
    adapter = get_adapter(record.connection, _logger_for(record))
    return await adapter.export_config(record.deployment)


async def export_configs(record: LabRecord) -> list[dict[str, str]]:
    if record.deployment is None or record.connection is None:
        raise RuntimeError("the lab is not deployed in this server session")
    adapter = get_adapter(record.connection, _logger_for(record))
    return await adapter.export_configs(record.deployment)


async def teardown(record: LabRecord) -> DeploymentState:
    if record.deployment is None:
        raise RuntimeError("the lab has no deployment")
    if record.connection is None:
        raise RuntimeError("hypervisor credentials are not cached in this server session; reconnect to tear down")
    task = _tasks.get(record.spec.metadata.lab_id)
    if task and not task.done():
        task.cancel()
    log = _logger_for(record)
    record.deployment.status = DeploymentStatus.DESTROYING
    store.save(record)
    adapter = get_adapter(record.connection, log)
    try:
        ok = await adapter.destroy(record.deployment)
        record.deployment.status = DeploymentStatus.DESTROYED if ok else DeploymentStatus.FAILED
        if not ok:
            record.deployment.error = "teardown reported failure; check the log"
    except Exception as exc:
        record.deployment.status = DeploymentStatus.FAILED
        record.deployment.error = f"teardown failed: {type(exc).__name__}: {exc}"
        log(record.deployment.error)
    store.save(record)
    return record.deployment
