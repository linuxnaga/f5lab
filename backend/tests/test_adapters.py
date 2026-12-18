import io
import json
import zipfile

import httpx
import pytest
import yaml

from adapters import get_adapter
from adapters.base import HypervisorAdapter, flatten_icontrol
from adapters.bundle import build_bundle_bytes, render_verify_sh
from adapters.containerlab import compile_clab, f5_iface_to_linux, netem_commands
from adapters.eveng import EveNgAdapter
from adapters.terraform import build_tfvars
from models.deployment import DeploymentState, HypervisorConnection, HypervisorKind
from services.scenario_library import SCENARIOS
from services.validators import validate_candidate


def spec_for(key):
    scenario = next(s for s in SCENARIOS if s.key == key)
    spec, errors = validate_candidate(scenario.build(f"{key}-abc123", "17.5.1"))
    assert not errors
    return spec


def test_f5_interface_mapping():
    assert f5_iface_to_linux("1.1") == "eth1"
    assert f5_iface_to_linux("1.2") == "eth2"
    assert f5_iface_to_linux("2.1") == "eth17"


def test_compile_clab_topology():
    spec = spec_for("monitor-flap")
    topo = compile_clab(spec)
    nodes = topo["topology"]["nodes"]
    assert nodes["bigip1"]["kind"] == "f5_bigip-ve"
    assert nodes["client1"]["kind"] == "linux"
    assert topo["mgmt"]["ipv4-subnet"] == "172.20.20.0/24"
    assert {"endpoints": ["client1:eth1", "bigip1:eth1"]} in topo["topology"]["links"]
    assert {"endpoints": ["bigip1:eth2", "backend1:eth1"]} in topo["topology"]["links"]
    assert "ip addr add 10.1.10.10/24 dev eth1" in nodes["client1"]["exec"]
    assert "ip route replace 10.1.20.0/24 via 10.1.10.245 dev eth1" in nodes["client1"]["exec"]
    yaml.safe_load(yaml.safe_dump(topo))
    cmds = netem_commands(spec)
    assert cmds == ["containerlab tools netem set -n clab-monitor-flap-abc123-backend1 -i eth1 --delay 900ms --jitter 700ms"]


def test_asymmetric_backend_has_no_return_route():
    topo = compile_clab(spec_for("asym-routing"))
    assert not any("route" in c for c in topo["topology"]["nodes"]["backend1"]["exec"])


def test_tfvars_for_both_targets():
    spec = spec_for("ssl-cipher")
    aws = build_tfvars(spec, "aws", HypervisorConnection(kind=HypervisorKind.AWS, region="eu-west-1"))
    assert aws["bigip"]["interfaces"] == ["external", "internal"]
    assert aws["bigip"]["self_ips"] == {"external": "10.1.10.245", "internal": "10.1.20.245"}
    assert aws["vip_addresses"] == {"external": ["10.1.10.100"]}
    assert aws["region"] == "eu-west-1"
    pve = build_tfvars(spec, "proxmox", HypervisorConnection(kind=HypervisorKind.PROXMOX, host="pve.lab", bigip_image="9100", linux_image="9200"))
    assert pve["bigip_template_id"] == 9100 and pve["linux_template_id"] == 9200
    assert pve["proxmox_endpoint"] == "https://pve.lab:8006/"
    backend = next(n for n in pve["linux_nodes"] if n["name"] == "backend1")
    assert "ip route replace 10.1.10.0/24 via 10.1.20.245" in backend["setup_commands"]
    assert "bigip_admin_password" not in json.dumps(pve)


def test_bundle_contents():
    spec = spec_for("irule-tcl")
    zf = zipfile.ZipFile(io.BytesIO(build_bundle_bytes(spec)))
    names = set(zf.namelist())
    prefix = "irule-tcl-abc123/"
    for required in ("lab.clab.yml", "terraform.tfvars.json", "do.json", "as3.json", "verify.sh", "TROUBLESHOOTING_GUIDE.md", "solution/fixed_as3.json", "terraform/aws/main.tf", "terraform/proxmox/main.tf"):
        assert prefix + required in names, required
    assert json.loads(zf.read(prefix + "as3.json")) == spec.f5_payloads.as3_json
    assert "Hint 1 of 3" in zf.read(prefix + "TROUBLESHOOTING_GUIDE.md").decode()


def test_verify_script_is_valid_bash(tmp_path):
    import shutil
    import subprocess

    script = tmp_path / "verify.sh"
    script.write_text(render_verify_sh(spec_for("monitor-send")))
    if shutil.which("bash"):
        assert subprocess.run(["bash", "-n", str(script)]).returncode == 0


def test_flatten_icontrol_stats():
    payload = {
        "kind": "tm:ltm:pool:members:membersstats",
        "entries": {
            "https://localhost/mgmt/tm/ltm/pool/~LabTenant~App~web_pool/members/~LabTenant~10.1.20.10:80/stats": {
                "nestedStats": {
                    "entries": {
                        "status.availabilityState": {"description": "offline"},
                        "serverside.curConns": {"value": 0},
                    }
                }
            }
        },
    }
    flat = flatten_icontrol(payload)
    assert flat["status.availabilityState"] == "offline"
    assert flat["serverside.curConns"] == "0"
    assert flatten_icontrol({"timeout": 16, "interval": 5})["timeout"] == "16"


def test_factory():
    assert get_adapter(HypervisorConnection(kind=HypervisorKind.PROXMOX)).kind == "proxmox"
    assert get_adapter(HypervisorConnection(kind=HypervisorKind.BUNDLE)).supports_live is False


class _Recorder:
    def __init__(self, handler):
        self.handler = handler
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return self.handler(request)


@pytest.fixture
def patch_httpx(monkeypatch):
    original = httpx.AsyncClient.__init__

    def install(handler):
        recorder = _Recorder(handler)

        def init(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(recorder)
            original(self, *args, **kwargs)

        monkeypatch.setattr(httpx.AsyncClient, "__init__", init)
        return recorder

    return install


async def test_eveng_provision_calls_api(patch_httpx):
    counter = {"id": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method in ("POST",) and request.url.path.endswith(("/networks", "/nodes")):
            counter["id"] += 1
            return httpx.Response(201, json={"status": "success", "data": {"id": counter["id"]}})
        return httpx.Response(200, json={"status": "success", "data": {}})

    recorder = patch_httpx(handler)
    adapter = EveNgAdapter(HypervisorConnection(kind=HypervisorKind.EVE_NG, host="eve.lab", username="admin", password="eve"))
    state = await adapter.provision(spec_for("pool-port"))
    paths = [(r.method, r.url.path) for r in recorder.requests]
    assert paths[0] == ("POST", "/api/auth/login")
    assert ("POST", "/api/labs") in paths
    node_bodies = [json.loads(r.content) for r in recorder.requests if r.url.path.endswith("/nodes") and r.method == "POST"]
    bigip = next(b for b in node_bodies if b["name"] == "bigip1")
    assert bigip["template"] == "bigip" and bigip["image"] == "bigip-17.5.1"
    iface_puts = [json.loads(r.content) for r in recorder.requests if r.url.path.endswith("/interfaces")]
    assert len(iface_puts) == 3
    assert ("GET", "/api/labs/pool-port-abc123.unl/nodes/start") in paths
    assert state.mgmt_ips["bigip1"] == "172.20.20.5"


async def test_inject_f5_configs_posts_do_then_as3(patch_httpx, monkeypatch):
    monkeypatch.setattr("adapters.base.asyncio.sleep", _no_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/mgmt/tm/sys/available":
            return httpx.Response(200, json={})
        if path.endswith("/info"):
            return httpx.Response(200, json={"version": "3.54.0"})
        if path == "/mgmt/shared/declarative-onboarding" and request.method == "POST":
            return httpx.Response(202, json={"id": "do-1"})
        if path == "/mgmt/shared/declarative-onboarding/task/do-1":
            return httpx.Response(200, json={"result": {"status": "OK", "code": 200}})
        if path == "/mgmt/shared/appsvcs/declare":
            return httpx.Response(202, json={"id": "as3-1"})
        if path == "/mgmt/shared/appsvcs/task/as3-1":
            return httpx.Response(200, json={"results": [{"code": 200, "message": "success", "tenant": "LabTenant"}]})
        return httpx.Response(404)

    recorder = patch_httpx(handler)
    spec = spec_for("monitor-send")
    adapter = get_adapter(HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True))
    assert await adapter.inject_f5_configs("172.20.20.5", spec.f5_payloads.do_json, spec.f5_payloads.as3_json)
    posts = [r.url.path for r in recorder.requests if r.method == "POST"]
    assert posts == ["/mgmt/shared/declarative-onboarding", "/mgmt/shared/appsvcs/declare"]
    assert recorder.requests[0].headers["authorization"].startswith("Basic ")


async def _no_sleep(_seconds):
    return None


class _ExecAdapter(HypervisorAdapter):
    def __init__(self, outputs):
        super().__init__(HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True))
        self.outputs = outputs
        self.commands = []

    async def preflight_check(self):
        raise NotImplementedError

    async def provision(self, spec):
        raise NotImplementedError

    async def destroy(self, state):
        return True

    async def exec_on_node(self, state, node_id, command):
        from services.remote import CommandResult

        self.commands.append((node_id, command))
        return CommandResult(0, self.outputs.pop(0), "")


async def test_verify_solution_runs_checks_from_client():
    spec = spec_for("pool-port")
    adapter = _ExecAdapter(["200", "open"])
    state = DeploymentState(lab_id=spec.metadata.lab_id, hypervisor=HypervisorKind.CONTAINERLAB)
    report = await adapter.verify_solution(state, spec.verification_checks)
    assert report.passed
    assert adapter.commands[0][0] == "client1" and "curl" in adapter.commands[0][1]
    broken = await _ExecAdapter(["000", "closed"]).verify_solution(state, spec.verification_checks)
    assert not broken.passed


async def test_export_config_reads_list_and_show_through_util_bash(patch_httpx):
    """The toolkit export only reads: tmsh list for the config, tmsh show for the live state."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/mgmt/tm/sys/version":
            return httpx.Response(200, json={"entries": {"https://localhost/mgmt/tm/sys/version/0": {"nestedStats": {"entries": {"Version": {"description": "17.5.1"}}}}}})
        body = json.loads(request.content)
        calls.append(body["utilCmdArgs"])
        if "show ltm" in body["utilCmdArgs"]:
            return httpx.Response(200, json={"commandResult": "Ltm::Virtual Server: vs\n  Availability : available\n"})
        if "security firewall" in body["utilCmdArgs"]:
            return httpx.Response(200, json={"commandResult": "01020036:3: The requested module (afm) was not found"})
        if "list gtm" in body["utilCmdArgs"]:
            return httpx.Response(400, json={"message": "gtm not provisioned"})
        return httpx.Response(200, json={"commandResult": "ltm virtual /Common/vs {\n    destination /Common/10.1.10.100:80\n}\n"})

    patch_httpx(handler)
    adapter = EveNgAdapter(HypervisorConnection(kind=HypervisorKind.EVE_NG, host="eve.lab", username="admin", password="eve"))
    state = DeploymentState(lab_id="x", hypervisor=HypervisorKind.EVE_NG, mgmt_ips={"bigip1": "172.20.20.5"}, console_targets={"bigip1": "bigip:172.20.20.5"})
    out = await adapter.export_config(state)
    assert out["node"] == "bigip1"
    assert out["config"].startswith("#TMSH-VERSION: 17.5.1\nltm virtual /Common/vs {")
    assert "was not found" not in out["config"], "a module that is not there adds nothing"
    assert out["state"].startswith("Ltm::Virtual Server: vs")
    assert all(c.startswith("-c ") and "tmsh -q -c" in c for c in calls)
    assert not any(w in c for c in calls for w in ("create ", "modify ", "delete ", "save ")), "only reads"


async def test_export_configs_reads_every_bigip_in_the_lab(patch_httpx):
    """The fleet view gets each lab BIG-IP, asked at its own management address; other nodes are left alone."""
    hosts = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        if request.url.path == "/mgmt/tm/sys/version":
            return httpx.Response(200, json={"entries": {}})
        if "show " in json.loads(request.content)["utilCmdArgs"]:
            return httpx.Response(200, json={"commandResult": ""})
        return httpx.Response(200, json={"commandResult": f"sys global-settings {{\n    hostname {request.url.host}\n}}\n"})

    patch_httpx(handler)
    adapter = EveNgAdapter(HypervisorConnection(kind=HypervisorKind.EVE_NG, host="eve.lab", username="admin", password="eve"))
    state = DeploymentState(lab_id="x", hypervisor=HypervisorKind.EVE_NG, mgmt_ips={"bigip1": "172.20.20.5", "client1": "172.20.20.9", "bigip2": "172.20.20.6"},
                            console_targets={"bigip1": "bigip:ssh:172.20.20.5", "client1": "ssh:172.20.20.9", "bigip2": "bigip:ssh:172.20.20.6"})
    out = await adapter.export_configs(state)
    assert [b["node"] for b in out] == ["bigip1", "bigip2"]
    assert "hostname 172.20.20.6" in out[1]["config"]
    assert "172.20.20.9" not in hosts, "only BIG-IPs are asked"
    missing = DeploymentState(lab_id="x", hypervisor=HypervisorKind.EVE_NG, mgmt_ips={}, console_targets={"bigip1": "bigip:ssh:"})
    with pytest.raises(RuntimeError, match="no management address for bigip1"):
        await adapter.export_configs(missing)
