"""Offline bundle target: packages every artifact of a lab into a downloadable ZIP."""

from __future__ import annotations

import base64
import io
import json
import os
import shlex
import zipfile
from pathlib import Path

from adapters.base import HypervisorAdapter
from adapters.containerlab import container_name, netem_commands, render_clab_yaml
from adapters.terraform import MODULE_ROOT, build_tfvars
from models.deployment import (
    DeploymentState,
    DeploymentStatus,
    HypervisorKind,
    PreflightItem,
    PreflightResult,
)
from models.lab_spec import BIGIP_PASSWORD_PLACEHOLDER, BIGIP_USER_PLACEHOLDER, CanonicalLabSpec, NodeRole

DATA_DIR = Path(os.getenv("LABFORGE_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))


def render_verify_sh(spec: CanonicalLabSpec) -> str:
    lab_id = spec.metadata.lab_id
    bigip, *peers = spec.bigips()
    lines = [
        "#!/usr/bin/env bash",
        f"# Verification checks for lab {lab_id}: {spec.metadata.title}",
        "# Exit code 0 means every check passed (the fault is fixed).",
        "# Override NODE_EXEC_<node> to run node checks another way, e.g. NODE_EXEC_client1='ssh labforge@172.20.20.10'.",
        "set -u",
        f'BIGIP_HOST="${{BIGIP_HOST:-{bigip.mgmt_ip}}}"',
        *[f'{_host_var(p.id)}="${{{_host_var(p.id)}:-{p.mgmt_ip}}}"' for p in peers],
        'BIGIP_USER="${BIGIP_USER:-admin}"',
        'BIGIP_PASS="${BIGIP_PASS:-F5LabForge!2026}"',
        "PASS=0; FAIL=0",
        "",
        "node_exec() {",
        '  local node="$1"; shift',
        '  local var="NODE_EXEC_${node}"',
        '  if [ -n "${!var:-}" ]; then ${!var} "$@"; else docker exec "clab-' + lab_id + '-${node}" "$@"; fi',
        "}",
        "",
        "report() {",
        '  if [ "$2" == "$3" ]; then echo "PASS  $1 (got $2)"; PASS=$((PASS+1)); else echo "FAIL  $1 (expected $3, got $2)"; FAIL=$((FAIL+1)); fi',
        "}",
        "",
        "icontrol() {",
        '  curl -sk -u "$BIGIP_USER:$BIGIP_PASS" "https://$BIGIP_HOST$1" | python3 -c \'',
        "import json, sys",
        "flat = {}",
        "def walk(n, p=\"\"):",
        "    if isinstance(n, dict):",
        "        if \"nestedStats\" in n: return walk(n[\"nestedStats\"].get(\"entries\", {}))",
        "        if n and set(n) <= {\"value\", \"description\"}: flat[p] = str(n.get(\"description\", n.get(\"value\"))); return",
        "        for k, v in n.items():",
        "            if k == \"entries\" or k.startswith(\"https://localhost/\"): walk(v, p)",
        "            else: walk(v, p + \".\" + k if p else k)",
        "    elif isinstance(n, list):",
        "        for i, v in enumerate(n): walk(v, p + \".\" + str(i) if p else str(i))",
        "    else: flat[p] = str(n).lower() if isinstance(n, bool) else str(n)",
        "try: walk(json.load(sys.stdin))",
        "except Exception: pass",
        "key = sys.argv[1]",
        "hits = [k for k in flat if k == key or k.endswith(\".\" + key)]",
        "print(key + \"=\" + (flat[hits[0]] if hits else \"<missing>\"))",
        "' \"$2\"",
        "}",
        "",
    ]
    if peers:
        hosts = " ".join(['"$BIGIP_HOST"', *[f'"${_host_var(p.id)}"' for p in peers]])
        lines += [
            "# What every unit says about itself: sync needs all In Sync, failover needs exactly one ACTIVE.",
            "ha_state() {",
            "  local h s all=1 active=0 ok=1 said=''",
            f"  for h in {hosts}; do",
            '    s="$(BIGIP_HOST="$h" icontrol "/mgmt/tm/cm/$1-status" status)"; s="${s#status=}"; said="$said $h:$s"',
            '    [ "$s" == "In Sync" ] || all=0',
            '    case "$s" in ACTIVE) active=$((active+1));; STANDBY) ;; *) ok=0;; esac',
            "  done",
            '  if [ "$1" == sync ] && [ $all == 1 ]; then echo in-sync; elif [ "$1" == failover ] && [ $active == 1 ] && [ $ok == 1 ]; then echo one-active; else echo "$said"; fi',
            "}",
            "",
        ]
    for check in spec.verification_checks:
        label = shlex.quote(check.description or f"{check.type} {check.target}")
        source = check.source_node or "client1"
        if check.type == "http_status":
            lines.append(
                f"report {label} \"$(node_exec {source} curl -sk -o /dev/null -w '%{{http_code}}' --max-time 8 {shlex.quote(check.target)})\" {shlex.quote(check.expected_value)}"
            )
        elif check.type == "tcp_connect":
            host, _, port = check.target.rpartition(":")
            lines.append(
                f"report {label} \"$(node_exec {source} sh -c {shlex.quote(f'nc -z -w 5 {host} {port} >/dev/null 2>&1 && echo open || echo closed')})\" {shlex.quote(check.expected_value)}"
            )
        elif check.type == "ha_state":
            lines.append(f"report {label} \"$(ha_state {check.target})\" {shlex.quote(check.expected_value)}")
        else:
            key = check.expected_value.split("=", 1)[0]
            host = f'BIGIP_HOST="${_host_var(source)}" ' if source in {p.id for p in peers} else ""
            lines.append(f"report {label} \"$({host}icontrol {shlex.quote(check.target)} {shlex.quote(key)})\" {shlex.quote(check.expected_value)}")
    lines += ["", 'echo "$PASS passed, $FAIL failed"', '[ "$FAIL" -eq 0 ]', ""]
    return "\n".join(lines)


def _host_var(node_id: str) -> str:
    return "BIGIP_HOST_" + node_id.replace("-", "_")


def _with_login(do: dict) -> str:
    """A declaration as text, with the lab's default login where device trust needs one."""
    text = json.dumps(do, indent=2)
    return text.replace(BIGIP_USER_PLACEHOLDER, "admin").replace(BIGIP_PASSWORD_PLACEHOLDER, "F5LabForge!2026")


def render_faults_sh(spec: CanonicalLabSpec) -> str:
    """The changes made on one unit after onboarding. Base64, so reading the file is not a spoiler."""
    hosts = {b.id: b.mgmt_ip for b in spec.bigips()}
    lines = [
        "#!/usr/bin/env bash",
        "# Run last, after DO on every BIG-IP and AS3 on the first one. It sets up the fault (encoded, so it is not a spoiler).",
        "set -euo pipefail",
        'BIGIP_USER="${BIGIP_USER:-admin}"; BIGIP_PASS="${BIGIP_PASS:-F5LabForge!2026}"',
    ]
    for fault in spec.f5_payloads.device_faults:
        path, body = (base64.b64encode(x.encode()).decode() for x in (fault.path, json.dumps(fault.body)))
        lines.append(
            f'curl -skf -o /dev/null -u "$BIGIP_USER:$BIGIP_PASS" -X PATCH -H "Content-Type: application/json" '
            f'-d "$(echo {body} | base64 -d)" "https://{hosts[fault.node]}$(echo {path} | base64 -d)"'
        )
    return "\n".join([*lines, 'echo "scenario applied"', ""])


def render_guide_md(spec: CanonicalLabSpec) -> str:
    md = spec.metadata
    guide = spec.troubleshooting_guide
    rows = "\n".join(
        f"| {n.id} | {n.role.value} | {n.image} | {n.mgmt_ip} | {n.data_ip or '-'} |" for n in spec.nodes
    )
    links = "\n".join(
        f"| {' <-> '.join(l.endpoints)} | {l.subnet} | {l.vlan_name or '-'} | "
        f"{f'{l.impairment.delay_ms}ms / {l.impairment.jitter_ms}ms jitter / {l.impairment.loss_percent}% loss' if l.impairment else '-'} |"
        for l in spec.links
    )
    hints = "\n\n".join(
        f"<details><summary>Hint {i} of {len(guide.progressive_hints)}</summary>\n\n{h}\n\n</details>"
        for i, h in enumerate(guide.progressive_hints, 1)
    )
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(guide.remediation_steps, 1))
    checks = "\n".join(f"- `{c.type}` {c.target} expects `{c.expected_value}`" for c in spec.verification_checks)
    first, *peers = spec.bigips()
    pair = ""
    if peers:
        names = ", ".join(f"`do-{p.id}.json` to {p.id} ({p.mgmt_ip})" for p in peers)
        pair = (
            f"- This lab is a pair. POST `do.json` to {first.id} ({first.mgmt_ip}) and {names} at the same time: the units wait for "
            f"each other. When both are done, POST `as3.json` to {first.id} only.\n"
        )
    terraform = "" if peers else "- `terraform.tfvars.json`: shared Terraform variables; `terraform/<proxmox|aws>/` holds ready-to-apply modules with their own tfvars\n"
    if spec.f5_payloads.device_faults:
        pair += "- `apply_fault.sh`: run last; it sets up the fault\n"
    return f"""# {md.title}

**Lab ID:** `{md.lab_id}` | **Module:** {md.module.value} | **Difficulty:** {md.difficulty.value} | **Estimated time:** {md.estimated_minutes} min | **TMOS:** {spec.tmos_version}

## Problem ticket

{md.symptom_description}

## Topology

| Node | Role | Image | Mgmt IP | Data IP |
|------|------|-------|---------|---------|
{rows}

| Link | Subnet | VLAN | Impairment |
|------|--------|------|------------|
{links}

## Bundle contents

- `lab.clab.yml`: Containerlab topology (`sudo containerlab deploy -t lab.clab.yml`)
- `netem.sh`: link impairments for Containerlab (run after deploy)
{terraform}- `do.json`, `as3.json`: POST to `/mgmt/shared/declarative-onboarding` then `/mgmt/shared/appsvcs/declare`
{pair}- `backend_fault.sh`: run on each backend node after deploy (if present)
- `verify.sh`: exits 0 once the fault is fixed

## Verification

{checks}

## Hints

{hints}

## Solution

<details><summary>Root cause (spoiler)</summary>

{guide.root_cause_explanation}

### Remediation

{steps}

The corrected declaration is in `solution/fixed_as3.json`.

</details>
"""


def build_bundle_bytes(spec: CanonicalLabSpec) -> bytes:
    lab_id = spec.metadata.lab_id
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        def add(name: str, content: str, mode: int = 0o644) -> None:
            info = zipfile.ZipInfo(f"{lab_id}/{name}")
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, content)

        add("lab.clab.yml", render_clab_yaml(spec))
        netem = netem_commands(spec)
        add("netem.sh", "#!/usr/bin/env bash\nset -e\n" + ("\n".join(f"sudo {c}" for c in netem) if netem else "echo 'no link impairments in this lab'") + "\n", 0o755)
        single = len(spec.bigips()) == 1  # the Terraform modules describe one BIG-IP
        if single:
            add("terraform.tfvars.json", json.dumps(build_tfvars(spec, "common"), indent=2))
        for target in ("proxmox", "aws") if single else ():
            module_dir = MODULE_ROOT / target
            for path in sorted(module_dir.rglob("*")):
                if path.is_file() and ".terraform" not in path.parts and not path.name.endswith(".tfstate"):
                    add(f"terraform/{target}/{path.relative_to(module_dir)}", path.read_text(encoding="utf-8"))
            add(f"terraform/{target}/terraform.tfvars.json", json.dumps(build_tfvars(spec, target), indent=2))
        add("do.json", _with_login(spec.f5_payloads.do_json))
        for node_id, do in spec.f5_payloads.peer_do_json.items():
            add(f"do-{node_id}.json", _with_login(do))
        if spec.f5_payloads.device_faults:
            add("apply_fault.sh", render_faults_sh(spec), 0o755)
        add("as3.json", json.dumps(spec.f5_payloads.as3_json, indent=2))
        if spec.f5_payloads.backend_fault_cmd:
            backends = [n.id for n in spec.nodes_by_role(NodeRole.BACKEND)]
            body = "\n".join(
                f"docker exec {container_name(lab_id, b)} sh -c {shlex.quote(spec.f5_payloads.backend_fault_cmd)}" for b in backends
            )
            add("backend_fault.sh", f"#!/usr/bin/env bash\n# Containerlab form; on VMs run the quoted command on each backend.\nset -e\n{body}\n", 0o755)
        add("verify.sh", render_verify_sh(spec), 0o755)
        add("TROUBLESHOOTING_GUIDE.md", render_guide_md(spec))
        add("solution/fixed_as3.json", json.dumps(spec.troubleshooting_guide.fixed_as3_json, indent=2))
        if spec.troubleshooting_guide.fixed_do_json is not None:
            add("solution/fixed_do.json", _with_login(spec.troubleshooting_guide.fixed_do_json))
        add("lab_spec.json", json.dumps(spec.model_dump(mode="json"), indent=2))
    return buffer.getvalue()


class OfflineBundleAdapter(HypervisorAdapter):
    kind = HypervisorKind.BUNDLE.value
    supports_live = False

    async def preflight_check(self) -> PreflightResult:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        writable = os.access(DATA_DIR, os.W_OK)
        return PreflightResult.from_items(
            HypervisorKind.BUNDLE,
            [PreflightItem(name="storage", ok=writable, detail=f"bundles are written to {DATA_DIR}")],
        )

    async def provision(self, spec: CanonicalLabSpec) -> DeploymentState:
        state = DeploymentState(lab_id=spec.metadata.lab_id, hypervisor=HypervisorKind.BUNDLE, status=DeploymentStatus.PROVISIONING)
        out_dir = DATA_DIR / "bundles"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{spec.metadata.lab_id}.zip"
        path.write_bytes(build_bundle_bytes(spec))
        state.artifacts["bundle"] = str(path)
        self.log(f"bundle written to {path}")
        return state

    async def inject_f5_configs(self, mgmt_ip: str, do_json: dict, as3_json: dict) -> bool:
        # Offline bundles carry do.json/as3.json for the learner to POST; nothing to inject.
        return False

    async def destroy(self, state: DeploymentState) -> bool:
        path = state.artifacts.get("bundle")
        if path and Path(path).exists():
            Path(path).unlink()
        return True
