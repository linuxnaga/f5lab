"""Lab specs can come from an LLM: what they say must not reach a shell or the file system unchecked."""
import asyncio

import pytest
from pydantic import ValidationError

from adapters.containerlab import netem_commands
from models.deployment import DeploymentState, HypervisorConnection, HypervisorKind
from models.lab_spec import VerificationCheck
from services import remote
from services.remote import CommandRunner, inside_data_dir
from services.scenario_library import SCENARIOS
from services.validators import consistency_errors, validate_candidate


def spec_dict(key="monitor-flap"):
    return next(s for s in SCENARIOS if s.key == key).build("hard-lab-001", "17.5.1")


@pytest.mark.parametrize("target", ["10.1.10.100:80'; touch /tmp/x; '", "10.1.10.100:80 && id", "$(id):80", "10.1.10.100:99999", "host"])
def test_tcp_targets_must_be_host_and_port(target):
    with pytest.raises(ValidationError):
        VerificationCheck(type="tcp_connect", target=target, expected_value="open")


def test_good_targets_pass():
    VerificationCheck(type="tcp_connect", target="10.1.10.53:53", expected_value="open")
    VerificationCheck(type="tcp_connect", target="[2001:db8::1]:443", expected_value="open")
    VerificationCheck(type="http_status", target="http://10.1.10.100/api?x=1", expected_value="200")
    VerificationCheck(type="icontrol_rest", target="/mgmt/tm/ltm/pool/~LabTenant~App~p", expected_value="a=b")


@pytest.mark.parametrize("kind,target", [("http_status", "http://10.1.10.100/'; id; '"), ("http_status", "file:///etc/passwd"), ("icontrol_rest", "/mgmt/tm/x; id")])
def test_other_targets_refuse_shell_characters(kind, target):
    with pytest.raises(ValidationError):
        VerificationCheck(type=kind, target=target, expected_value="200")


def test_source_node_must_be_a_node_id():
    with pytest.raises(ValidationError):
        VerificationCheck(type="http_status", target="http://10.1.10.100/", expected_value="200", source_node="client1; id")


def test_generated_labs_may_only_use_known_images():
    d = spec_dict()
    next(n for n in d["nodes"] if n["role"] != "f5_bigip")["image"] = "evil/miner:latest"
    spec, errors = validate_candidate(d)
    assert any("uses image 'evil/miner:latest'" in e for e in errors)
    d = spec_dict()
    next(n for n in d["nodes"] if n["role"] == "f5_bigip")["image"] = "vrnetlab/f5_bigip-ve:17.5.1; id"
    _, errors = validate_candidate(d)
    assert any("vrnetlab/f5_bigip-ve:<version>" in e for e in errors)
    spec, errors = validate_candidate(spec_dict())
    assert spec is not None and not consistency_errors(spec)


def test_netem_names_are_quoted():
    spec, _ = validate_candidate(spec_dict("monitor-flap"))
    cmds = netem_commands(spec)
    assert cmds and all(c.startswith("containerlab tools netem set -n ") for c in cmds)


def test_local_files_stay_in_the_data_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("LABFORGE_DATA_DIR", str(tmp_path))
    assert inside_data_dir(str(tmp_path / "labs" / "a" / "x.yml")).startswith(str(tmp_path.resolve()))
    with pytest.raises(ValueError):
        inside_data_dir(str(tmp_path / ".." / "outside.yml"))
    runner = CommandRunner(HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True))
    with pytest.raises(ValueError):
        asyncio.run(runner.workdir("../../etc"))
    assert asyncio.run(runner.workdir("good-lab-001")).endswith("labs/good-lab-001")
    with pytest.raises(ValueError):
        asyncio.run(runner.write_file("/etc/labforge-test.yml", "x"))


def test_tcp_check_quotes_the_host_inside_bash(monkeypatch):
    from adapters.base import HypervisorAdapter

    seen = []

    class Probe(HypervisorAdapter):
        kind = "probe"

        async def preflight_check(self): ...
        async def provision(self, spec): ...
        async def destroy(self, state): ...

        async def exec_on_node(self, state, node_id, command):
            seen.append(command)
            return remote.CommandResult(0, "open", "")

    check = VerificationCheck.model_construct(type="tcp_connect", target="10.1.10.53:53", expected_value="open", source_node="client1")
    asyncio.run(Probe(HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True))._check_tcp(DeploymentState(lab_id="x", hypervisor=HypervisorKind.CONTAINERLAB), check))
    assert "bash -c '</dev/tcp/10.1.10.53/53'" in seen[0]
