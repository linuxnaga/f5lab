"""Hypervisor adapter contract plus the BIG-IP onboarding and verification logic shared by all targets."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shlex
import time
from abc import ABC, abstractmethod
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Callable

import httpx

from models.deployment import (
    CheckResult,
    DeploymentState,
    HypervisorConnection,
    PreflightItem,
    PreflightResult,
    VerificationReport,
)
from models.lab_spec import BIGIP_PASSWORD_PLACEHOLDER, BIGIP_USER_PLACEHOLDER, CanonicalLabSpec, NodeRole, VerificationCheck
from services.remote import CommandResult

logger = logging.getLogger("labforge.adapters")

LogFn = Callable[[str], None]

READY_TIMEOUT = float(os.getenv("BIGIP_READY_TIMEOUT_SECONDS", "1800"))
TASK_TIMEOUT = float(os.getenv("BIGIP_TASK_TIMEOUT_SECONDS", "900"))


class F5InjectionError(RuntimeError):
    pass


def flatten_icontrol(payload: Any) -> dict[str, str]:
    """Flatten iControl REST resources and nested stats into 'dotted.key' -> value."""
    flat: dict[str, str] = {}

    def walk(node: Any, prefix: str = "") -> None:
        if isinstance(node, dict):
            if "nestedStats" in node:
                walk(node["nestedStats"].get("entries", {}))
                return
            if set(node.keys()) <= {"value", "description"} and node:
                flat[prefix] = str(node.get("description", node.get("value")))
                return
            for key, value in node.items():
                if key == "entries" and isinstance(value, dict):
                    walk(value, prefix)
                    continue
                if isinstance(key, str) and key.startswith("https://localhost/"):
                    walk(value, prefix)
                    continue
                walk(value, f"{prefix}.{key}" if prefix else key)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, f"{prefix}.{idx}" if prefix else str(idx))
        else:
            flat[prefix] = "" if node is None else str(node).lower() if isinstance(node, bool) else str(node)

    walk(payload)
    return flat


class HypervisorAdapter(ABC):
    """Contract every deployment target implements."""

    kind: str = "abstract"
    supports_live: bool = True
    max_bigips: int = 2

    def refuses(self, spec: CanonicalLabSpec) -> str | None:
        """Why this target cannot run the lab, or None."""
        if spec.practice_only:
            return "this lab is for practice only: its access policy cannot be deployed"
        n = len(spec.bigips())
        if n > self.max_bigips:
            return f"this lab has {n} BIG-IPs and this target builds {self.max_bigips}: use Containerlab, EVE-NG or the offline bundle"
        return None

    def __init__(self, connection: HypervisorConnection, log: LogFn | None = None) -> None:
        self.conn = connection
        self._log = log or (lambda line: logger.info(line))

    def log(self, line: str) -> None:
        self._log(line)

    # ------------------------------------------------------------------ contract
    @abstractmethod
    async def preflight_check(self) -> PreflightResult:
        """Verify connectivity, KVM/RAM capacity and BIG-IP image availability."""

    @abstractmethod
    async def provision(self, spec: CanonicalLabSpec) -> DeploymentState:
        """Build the topology and return a state with management IPs populated."""

    @abstractmethod
    async def destroy(self, state: DeploymentState) -> bool:
        """Tear the lab down."""

    async def exec_on_node(self, state: DeploymentState, node_id: str, command: str) -> CommandResult | None:
        """Run a shell command inside a lab node. Return None when the target cannot do that."""
        return None

    # ------------------------------------------------------------------ BIG-IP onboarding
    @asynccontextmanager
    async def bigip_endpoint(self, mgmt_ip: str) -> AsyncIterator[str]:
        """Yield an https base URL that reaches the BIG-IP management interface.

        Adapters whose management network is not routable from the API server override this
        (for example with an SSH port-forward through the hypervisor host)."""
        yield f"https://{mgmt_ip}"

    def _bigip_client(self, base_url: str) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=base_url,
            auth=(self.conn.bigip_username, self.conn.secret("bigip_password") or ""),
            verify=False,
            timeout=httpx.Timeout(30.0, connect=10.0),
        )

    async def _wait_for(self, client: httpx.AsyncClient, paths: list[str], what: str, timeout: float = READY_TIMEOUT) -> str:
        deadline = time.monotonic() + timeout
        last_error = "no response"
        while time.monotonic() < deadline:
            for path in paths:
                try:
                    response = await client.get(path)
                except httpx.HTTPError as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    continue
                if response.status_code == 200:
                    if path.endswith("/sys/ready"):
                        entries = flatten_icontrol(response.json())
                        if not all(entries.get(k, "yes") == "yes" for k in ("configReady", "licenseReady", "provisionReady")):
                            last_error = f"{path} not ready: {entries}"
                            continue
                    self.log(f"{what} ready ({path})")
                    return path
                last_error = f"{path} -> HTTP {response.status_code}"
            await asyncio.sleep(10)
        raise F5InjectionError(f"timed out waiting for {what}: {last_error}")

    async def _install_rpm(self, client: httpx.AsyncClient, rpm_path: str) -> None:
        data = Path(rpm_path).read_bytes()
        name = Path(rpm_path).name
        chunk = 1024 * 1024
        for start in range(0, len(data), chunk):
            part = data[start : start + chunk]
            end = start + len(part) - 1
            response = await client.post(
                f"/mgmt/shared/file-transfer/uploads/{name}",
                content=part,
                headers={"Content-Type": "application/octet-stream", "Content-Range": f"{start}-{end}/{len(data)}"},
            )
            response.raise_for_status()
        task = await client.post(
            "/mgmt/shared/iapp/package-management-tasks",
            json={"operation": "INSTALL", "packageFilePath": f"/var/config/rest/downloads/{name}"},
        )
        task.raise_for_status()
        task_id = task.json()["id"]
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            status = (await client.get(f"/mgmt/shared/iapp/package-management-tasks/{task_id}")).json()
            if status.get("status") == "FINISHED":
                self.log(f"installed {name}")
                return
            if status.get("status") == "FAILED":
                raise F5InjectionError(f"installing {name} failed: {status.get('errorMessage')}")
            await asyncio.sleep(5)
        raise F5InjectionError(f"installing {name} timed out")

    async def _ensure_extension(self, client: httpx.AsyncClient, info_path: str, rpm_env: str, label: str) -> None:
        try:
            response = await client.get(info_path)
            if response.status_code == 200:
                self.log(f"{label} available: version {response.json().get('version', '?')}")
                return
        except httpx.HTTPError:
            pass
        rpm = os.getenv(rpm_env)
        if not rpm or not Path(rpm).is_file():
            raise F5InjectionError(
                f"{label} is not installed on the BIG-IP and {rpm_env} does not point to an RPM to install"
            )
        self.log(f"{label} missing, installing {Path(rpm).name}")
        await self._install_rpm(client, rpm)
        await self._wait_for(client, [info_path], label, timeout=300)

    async def _poll_do(self, client: httpx.AsyncClient, task_id: str | None) -> None:
        path = f"/mgmt/shared/declarative-onboarding/task/{task_id}" if task_id else "/mgmt/shared/declarative-onboarding"
        deadline = time.monotonic() + TASK_TIMEOUT
        while time.monotonic() < deadline:
            await asyncio.sleep(10)
            try:
                response = await client.get(path)
            except httpx.HTTPError as exc:
                self.log(f"DO polling: {type(exc).__name__} (BIG-IP may be restarting services)")
                continue
            if response.status_code not in (200, 202):
                continue
            body = response.json()
            result = body.get("result", body) if isinstance(body, dict) else {}
            status = str(result.get("status", "")).upper()
            if status == "OK":
                self.log("DO declaration applied")
                return
            if status == "ERROR" or result.get("code") in (400, 422, 500):
                raise F5InjectionError(f"DO failed: {result.get('message')} {result.get('errors', '')}")
        raise F5InjectionError("DO task timed out")

    async def _post_as3(self, client: httpx.AsyncClient, as3_json: dict[str, Any]) -> None:
        response = await client.post("/mgmt/shared/appsvcs/declare?async=true", json=as3_json, timeout=120)
        if response.status_code not in (200, 202):
            raise F5InjectionError(f"AS3 rejected the declaration: HTTP {response.status_code} {response.text[:800]}")
        task_id = response.json().get("id")
        deadline = time.monotonic() + TASK_TIMEOUT
        while time.monotonic() < deadline:
            await asyncio.sleep(5)
            try:
                task = await client.get(f"/mgmt/shared/appsvcs/task/{task_id}")
            except httpx.HTTPError:
                continue
            results = task.json().get("results", [])
            if not results or any(r.get("message") == "in progress" for r in results):
                continue
            failed = [r for r in results if int(r.get("code", 200)) >= 400]
            if failed:
                raise F5InjectionError(f"AS3 task failed: {json.dumps(failed)[:800]}")
            self.log("AS3 declaration applied: " + ", ".join(f"{r.get('tenant')}={r.get('message')}" for r in results))
            return
        raise F5InjectionError("AS3 task timed out")

    def _fill_login(self, value: Any) -> Any:
        """Put the lab BIG-IP's login where a declaration has the placeholders (device trust)."""
        if isinstance(value, dict):
            return {k: self._fill_login(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._fill_login(v) for v in value]
        if value == BIGIP_USER_PLACEHOLDER:
            return self.conn.bigip_username
        return (self.conn.secret("bigip_password") or "") if value == BIGIP_PASSWORD_PLACEHOLDER else value

    async def onboard(self, state: DeploymentState, spec: CanonicalLabSpec) -> None:
        """Onboard every BIG-IP, deploy the application, then make the faults that live on one unit."""
        units = [(b.id, state.mgmt_ips.get(b.id, b.mgmt_ip)) for b in spec.bigips()]
        if len(units) == 1:
            self.log(f"onboarding {units[0][0]} at {units[0][1]}")
            await self.inject_f5_configs(units[0][1], spec.f5_payloads.do_json, spec.f5_payloads.as3_json)
        else:
            # Units of a pair wait for each other while the trust forms, so both are onboarded at once.
            self.log(f"onboarding {' and '.join(u for u, _ in units)} as a pair")
            await asyncio.gather(*[self.inject_f5_configs(ip, spec.do_for(u), None) for u, ip in units])
            await self.inject_f5_configs(units[0][1], None, spec.f5_payloads.as3_json)
        for fault in spec.f5_payloads.device_faults:
            async with self.bigip_endpoint(dict(units)[fault.node]) as base_url, self._bigip_client(base_url) as client:
                response = await client.patch(fault.path, json=fault.body)
                if response.status_code != 200:
                    raise F5InjectionError(f"preparing {fault.node} failed: HTTP {response.status_code} {response.text[:400]}")
        if spec.f5_payloads.device_faults:
            self.log("scenario applied")  # without saying what was changed

    async def apply_fix(self, state: DeploymentState, spec: CanonicalLabSpec) -> None:
        """Make the official fix on a deployed lab (used by the self-test)."""
        guide, pay = spec.troubleshooting_guide, spec.f5_payloads
        ips = {b.id: state.mgmt_ips.get(b.id, b.mgmt_ip) for b in spec.bigips()}
        first = next(iter(ips.values()))
        do = guide.fixed_do_json if guide.fixed_do_json and guide.fixed_do_json != pay.do_json else None
        as3 = guide.fixed_as3_json if guide.fixed_as3_json != pay.as3_json else None
        if do is not None or as3 is not None:
            await self.inject_f5_configs(first, do, as3)
        for fault in pay.device_faults:
            async with self.bigip_endpoint(ips[fault.node]) as base_url, self._bigip_client(base_url) as client:
                (await client.patch(fault.path, json=fault.fixed)).raise_for_status()
        group = next((n for n, o in pay.do_json.get("Common", {}).items() if isinstance(o, dict) and o.get("class") == "DeviceGroup"), None)
        if pay.device_faults and group:
            async with self.bigip_endpoint(first) as base_url, self._bigip_client(base_url) as client:
                (await client.post("/mgmt/tm/cm", json={"command": "run", "utilCmdArgs": f"config-sync to-group {group}"})).raise_for_status()

    async def lab_checks(self, spec: CanonicalLabSpec) -> list[PreflightItem]:
        """What this one lab needs, beyond the target being reachable."""
        if reason := self.refuses(spec):
            return [PreflightItem(name="this_lab", ok=False, detail=reason)]
        items = []
        for env, what in (("LABFORGE_DO_RPM", "Declarative Onboarding"), ("LABFORGE_AS3_RPM", "AS3")):
            path = os.getenv(env)
            if path and not Path(path).is_file():
                items.append(PreflightItem(name=env, ok=False, detail=f"{env} points to a file that does not exist"))
            elif not path:
                items.append(PreflightItem(name=env, ok=True, warning=True, detail=f"{env} is not set: the lab works only if {what} is already installed in your BIG-IP image"))
        return items

    async def inject_f5_configs(self, mgmt_ip: str, do_json: dict | None, as3_json: dict | None) -> bool:
        """Wait for iControl REST and AS3 readiness, then POST the DO and AS3 declarations (either may be left out)."""
        async with self.bigip_endpoint(mgmt_ip) as base_url, self._bigip_client(base_url) as client:
            self.log(f"waiting for iControl REST on {mgmt_ip}")
            await self._wait_for(client, ["/mgmt/tm/sys/available", "/mgmt/tm/sys/ready"], "iControl REST")
            await self._ensure_extension(client, "/mgmt/shared/declarative-onboarding/info", "LABFORGE_DO_RPM", "Declarative Onboarding")
            await self._ensure_extension(client, "/mgmt/shared/appsvcs/info", "LABFORGE_AS3_RPM", "AS3")
            if do_json is not None:
                self.log("posting DO declaration")
                response = await client.post("/mgmt/shared/declarative-onboarding", json=self._fill_login(do_json), timeout=120)
                if response.status_code not in (200, 202):
                    raise F5InjectionError(f"DO rejected the declaration: HTTP {response.status_code} {response.text[:800]}")
                body = response.json() if response.content else {}
                await self._poll_do(client, body.get("id"))
                await self._wait_for(client, ["/mgmt/shared/appsvcs/info"], "AS3")
            if as3_json is not None:
                self.log("posting AS3 declaration")
                await self._post_as3(client, as3_json)
        return True

    async def apply_backend_fault(self, state: DeploymentState, spec: CanonicalLabSpec) -> None:
        cmd = spec.f5_payloads.backend_fault_cmd
        if not cmd:
            return
        for node in spec.nodes_by_role(NodeRole.BACKEND):
            result = await self.exec_on_node(state, node.id, cmd)
            if result is None:
                self.log(f"backend fault command must be run manually on {node.id}: {cmd}")
            else:
                self.log(f"backend fault on {node.id}: exit {result.exit_status}")

    # ------------------------------------------------------------------ verification
    async def _check_http(self, state: DeploymentState, check: VerificationCheck) -> str:
        source = check.source_node or "client1"
        cmd = f"curl -sk -o /dev/null -w '%{{http_code}}' --max-time 8 {shlex.quote(check.target)}"
        result = await self.exec_on_node(state, source, cmd)
        if result is not None:
            return result.stdout.strip()[-3:] or "000"
        try:
            async with httpx.AsyncClient(verify=False, timeout=8) as client:
                return str((await client.get(check.target)).status_code)
        except httpx.HTTPError as exc:
            return f"error: {type(exc).__name__}"

    async def _check_tcp(self, state: DeploymentState, check: VerificationCheck) -> str:
        host, _, port = check.target.rpartition(":")
        source = check.source_node or "client1"
        cmd = (
            f"(nc -z -w 5 {shlex.quote(host)} {int(port)} || timeout 5 bash -c {shlex.quote(f'</dev/tcp/{host}/{int(port)}')}) "
            ">/dev/null 2>&1 && echo open || echo closed"
        )
        result = await self.exec_on_node(state, source, cmd)
        if result is not None:
            return "open" if "open" in result.stdout else "closed"
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout=5)
            writer.close()
            return "open"
        except (OSError, asyncio.TimeoutError):
            return "closed"

    async def _check_icontrol(self, state: DeploymentState, check: VerificationCheck) -> str:
        bigips = [k for k, v in state.console_targets.items() if v.startswith("bigip:")]
        bigip_id = check.source_node if check.source_node in bigips else next(iter(bigips), None)
        mgmt_ip = state.mgmt_ips.get(bigip_id or "", next(iter(state.mgmt_ips.values()), None))
        if not mgmt_ip:
            return "error: no BIG-IP management IP"
        key, _, _ = check.expected_value.partition("=")
        try:
            async with self.bigip_endpoint(mgmt_ip) as base_url, self._bigip_client(base_url) as client:
                response = await client.get(check.target)
        except httpx.HTTPError as exc:
            return f"error: {type(exc).__name__}"
        if response.status_code != 200:
            return f"HTTP {response.status_code}"
        flat = flatten_icontrol(response.json())
        if key in flat:
            return f"{key}={flat[key]}"
        suffix = [k for k in flat if k.endswith("." + key)]
        return f"{key}={flat[suffix[0]]}" if suffix else f"{key}=<missing>"

    async def _check_ha(self, state: DeploymentState, check: VerificationCheck) -> str:
        """What every unit of the pair says about itself, as one answer."""
        path = "/mgmt/tm/cm/sync-status" if check.target == "sync" else "/mgmt/tm/cm/failover-status"
        said: dict[str, str] = {}
        for node in [k for k, v in state.console_targets.items() if v.startswith("bigip:")]:
            try:
                async with self.bigip_endpoint(state.mgmt_ips.get(node, "")) as base_url, self._bigip_client(base_url) as client:
                    flat = flatten_icontrol((await client.get(path)).json())
                said[node] = next((v for k, v in flat.items() if k == "status" or k.endswith(".status")), "unknown")
            except (httpx.HTTPError, ValueError) as exc:
                said[node] = f"error: {type(exc).__name__}"
        if check.target == "sync" and said and all(v.lower() == "in sync" for v in said.values()):
            return "in-sync"
        if check.target == "failover" and [v.upper() for v in said.values()].count("ACTIVE") == 1 and all(v.upper() in ("ACTIVE", "STANDBY") for v in said.values()):
            return "one-active"
        return ", ".join(f"{n}: {v}" for n, v in said.items()) or "no BIG-IP"

    # ------------------------------------------------------------------ export for the toolkit
    # Read-only tmsh commands. The optional ones fail on a BIG-IP without that module, which is fine.
    EXPORT_CONFIG = "cd /; list sys global-settings hostname; list sys management-ip; list net recursive; list ltm recursive; list sys file ssl-cert recursive"
    EXPORT_OPTIONAL = ("cd /; list security firewall recursive", "cd /; list gtm recursive")
    EXPORT_STATE = "cd /; show ltm virtual recursive; show ltm pool recursive members; show cm failover-status; show cm sync-status"

    async def _tmsh(self, client: httpx.AsyncClient, commands: str) -> str:
        response = await client.post("/mgmt/tm/util/bash", json={"command": "run", "utilCmdArgs": "-c " + shlex.quote("tmsh -q -c " + shlex.quote(commands))})
        response.raise_for_status()
        return str(response.json().get("commandResult", ""))

    async def export_config(self, state: DeploymentState) -> dict[str, str]:
        """The lab BIG-IP's configuration (as tmsh list prints it, like bigip.conf) and its live state
        (tmsh show), for the toolkit tabs. Only reads."""
        node = next((k for k, v in state.console_targets.items() if v.startswith("bigip:")), None) or next(iter(state.mgmt_ips), "")
        return await self._export_node(state, node)

    async def export_configs(self, state: DeploymentState) -> list[dict[str, str]]:
        """Every BIG-IP in the lab, one after another, for the toolkit's fleet view. Only reads."""
        nodes = [k for k, v in state.console_targets.items() if v.startswith("bigip:")]
        if not nodes:
            return [await self.export_config(state)]
        return [await self._export_node(state, n) for n in nodes]

    async def _export_node(self, state: DeploymentState, node: str) -> dict[str, str]:
        mgmt_ip = state.mgmt_ips.get(node, "")
        if not mgmt_ip:
            raise RuntimeError(f"the lab has no management address for {node or 'its BIG-IP'}")
        async with self.bigip_endpoint(mgmt_ip) as base_url, self._bigip_client(base_url) as client:
            version = ""
            try:
                v = await client.get("/mgmt/tm/sys/version")
                version = next((val for key, val in flatten_icontrol(v.json()).items() if key == "Version" or key.endswith(".Version")), "")
            except (httpx.HTTPError, ValueError):
                pass
            config = await self._tmsh(client, self.EXPORT_CONFIG)
            for extra in self.EXPORT_OPTIONAL:
                try:
                    text = await self._tmsh(client, extra)
                except httpx.HTTPError:
                    continue
                if text.strip() and "was not found" not in text and "not licensed" not in text.lower():
                    config += "\n" + text
            live = await self._tmsh(client, self.EXPORT_STATE)
        header = f"#TMSH-VERSION: {version}\n" if version else ""
        return {"node": node, "config": header + config, "state": live}

    async def verify_solution(self, state: DeploymentState, checks: list[VerificationCheck]) -> VerificationReport:
        results: list[CheckResult] = []
        for check in checks:
            if check.type == "http_status":
                actual = await self._check_http(state, check)
                passed = actual == check.expected_value
            elif check.type == "tcp_connect":
                actual = await self._check_tcp(state, check)
                passed = actual == check.expected_value
            elif check.type == "ha_state":
                actual = await self._check_ha(state, check)
                passed = actual == check.expected_value
            else:
                actual = await self._check_icontrol(state, check)
                passed = actual.strip().lower() == check.expected_value.strip().lower()
            results.append(
                CheckResult(
                    type=check.type,
                    target=check.target,
                    expected_value=check.expected_value,
                    actual_value=actual,
                    passed=passed,
                    description=check.description,
                )
            )
        return VerificationReport(lab_id=state.lab_id, passed=all(r.passed for r in results), results=results)
