"""The simulation, its console, the self-test, paths, learners, sharing and the added labs."""
import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

import selftest
from adapters import get_adapter
from adapters.containerlab import ContainerlabAdapter
from main import app
from models.deployment import CheckResult, DeploymentState, HypervisorConnection, HypervisorKind, VerificationReport
from services import diagnosis, sharing
from services.lab_console import Console
from services.lab_state import lab_state
from services.lab_store import store
from services.paths import PATHS, suggest
from services.remote import CommandResult
from services.scenario_catalog import CATALOG, CATALOG_INDEX
from services.scenario_library import SCENARIO_INDEX, SCENARIOS
from services.simulator import Simulation, faithful
from services.validators import validate_candidate


def spec_for(key, lab_id="depth-lab-001"):
    spec, errors = validate_candidate(SCENARIO_INDEX[key].build(lab_id, "17.5.1"))
    assert spec, errors
    return spec


def console(key, fixed=False):
    spec = spec_for(key)
    return Console(spec, lab_state(spec, fixed))


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def new(client, key, learner=""):
    r = client.post("/api/labs/generate", json={"scenario_key": key}, headers={"X-Learner": learner} if learner else {})
    assert r.status_code == 200, r.text
    return r.json()["spec"]["metadata"]["lab_id"]


# ---------------------------------------------------------------- simulation
@pytest.mark.parametrize("key", [s.key for s in SCENARIOS])
def test_every_lab_fails_broken_and_passes_fixed(key):
    spec = spec_for(key)
    assert not all(ok for *_, ok in Simulation(spec, lab_state(spec, False)).checks())
    fixed = Simulation(spec, lab_state(spec, True)).checks()
    assert all(ok for *_, ok in fixed), [(c.target, got) for c, got, ok in fixed if not ok]


@pytest.mark.parametrize("key,n", [("multi-two", 2), ("multi-three", 3)])
def test_multi_fault_labs_differ_and_every_fault_matters(key, n):
    seen = set()
    for i in range(25):
        spec = spec_for(key, f"multi-{i:03}")
        findings = diagnosis.answer(spec)
        assert len(findings) == n and faithful(spec)
        seen.add(json.dumps(spec.f5_payloads.as3_json["declaration"]["LabTenant"], sort_keys=True))
        for leave in range(n):
            state = diagnosis.with_findings(spec, [j for j in range(n) if j != leave])
            assert not all(ok for *_, ok in Simulation(spec, state).checks()), "the site works only when all are fixed"
        assert all(ok for *_, ok in Simulation(spec, diagnosis.with_findings(spec, list(range(n)))).checks())
    assert len(seen) > 5


@pytest.mark.parametrize("key", [s.key for s in SCENARIOS])
def test_naming_every_finding_fixes_the_simulated_lab(key):
    spec = spec_for(key)
    state = diagnosis.with_findings(spec, list(range(len(diagnosis.answer(spec)))))
    assert all(ok for *_, ok in Simulation(spec, state).checks())


def test_a_lab_the_simulation_does_not_reproduce_is_not_simulated(client):
    lab = new(client, "pool-port")
    record = store.get(lab)
    record.spec = record.spec.model_copy(deep=True)
    record.spec.verification_checks[0].target = "http://10.1.10.100/page-nobody-made"
    assert not faithful(record.spec)
    assert client.post(f"/api/labs/{lab}/practice").json()["console"] is None
    assert client.post(f"/api/labs/{lab}/console", json={"node": "bigip1", "command": "help"}).status_code == 409


# ---------------------------------------------------------------- console
@pytest.mark.parametrize("key,node,command,expected", [
    ("pool-port", "bigip1", "tmsh show ltm pool shop_pool members", "Could not connect"),
    ("pool-port", "bigip1", "curl http://10.1.20.10:8080/", "Connection refused"),
    ("pool-port", "bigip1", "curl -I http://10.1.20.10/", "HTTP/1.1 200 OK"),
    ("member-disabled", "bigip1", "tmsh show ltm pool members", "user disabled"),
    ("vs-port", "client1", "curl http://10.1.10.100/", "Connection refused"),
    ("ltm-vs-vlan", "client1", "curl http://10.1.10.100/", "Connection timed out"),
    ("asym-routing", "client1", "curl -v http://10.1.10.100/", "0 bytes received"),
    ("ssl-cipher", "client1", "openssl s_client -connect 10.1.10.100:443", "alert number 40"),
    ("irule-tcl", "bigip1", "grep TCL /var/log/ltm", 'can\'t read "app_pool"'),
    ("ltm-maintenance-irule", "client1", "curl -I http://10.1.10.100/", "503"),
    ("waf-param-type", "bigip1", "tail /var/log/asm", "VIOL_PARAMETER_DATA_TYPE"),
    ("selfip-mask", "bigip1", "tmsh show net route", "10.1.20.245/32"),
    ("vlan-tagging", "bigip1", "tmsh show net arp", "incomplete"),
    ("dns-monitor-query", "bigip1", "dig @10.1.20.10 app.lab.local +short", "10.1.20.80"),
    ("dns-listener-tcp", "client1", "dig +tcp @10.1.10.53 app.lab.local", "refused"),
    ("ha-sync-lockdown", "bigip1", "tmsh show cm sync-status", "Disconnected"),
    ("ha-stale-standby", "bigip2", "tmsh list ltm virtual pair_vs pool", "pool none"),
    ("apm-ad-server-domain", "bigip1", "tail /var/log/apm", "Cannot find KDC"),
    ("apm-idle-timeout", "client1", "logon alice idle 300", "session expired"),
])
def test_the_console_shows_the_symptom(key, node, command, expected):
    assert expected in console(key).run(node, command)
    if command != "curl http://10.1.20.10:8080/" and "-I http://10.1.20.10/" not in command and "+short" not in command:
        assert expected not in console(key, fixed=True).run(node, command), "and not once it is fixed"


def test_console_pipes_and_properties():
    c = console("monitor-send")
    assert c.run("bigip1", "tmsh list ltm virtual | grep -i DESTINATION").strip() == "destination /LabTenant/10.1.10.100:80"
    assert c.run("bigip1", "tmsh list ltm | head -1").startswith("ltm ")
    assert c.run("bigip1", "tmsh list ltm pool web_pool | wc -l").isdigit()
    assert c.run("bigip1", "tmsh list ltm virtual nope").startswith("01020036:3:")
    assert "read-only" in c.run("bigip1", "tmsh modify ltm pool web_pool monitor http")


@pytest.mark.parametrize("command", ["id", "cat /etc/passwd", "curl file:///etc/passwd", "tail /etc/shadow", "ls; id", "echo $(id)", "echo `id`", "curl http://10.1.10.100/ > /tmp/x",
                                     "ping 8.8.8.8", "curl http://example.com/", "nc -zv 127.0.0.1 22", "tmsh", "grep", "|", "curl 'http://[", "openssl s_client -connect x", "dig @x", '"', "tail -n 99999 /var/log/ltm | grep -v", "curl http://10.1.10.100:99999/"])
def test_nothing_typed_is_run_or_breaks(command, monkeypatch):
    def never(*a, **k):
        raise AssertionError("the simulated console must not start a program or open a connection")

    for target in ("subprocess.Popen.__init__", "os.system", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec", "socket.socket.connect"):
        monkeypatch.setattr(target, never)
    for node in ("bigip1", "client1"):
        out = console("pool-port").run(node, command)
        assert isinstance(out, str) and "uid=" not in out and "root:" not in out and "200 OK" not in out


def test_found_faults_show_as_fixed_on_the_console_but_not_in_an_exam(client):
    lab = new(client, "fix-drill")
    ask = {"node": "bigip1", "command": "tmsh list ltm monitor http web_monitor timeout"}
    assert "timeout 5" in client.post(f"/api/labs/{lab}/console", json=ask).json()["output"]
    p = client.post(f"/api/labs/{lab}/practice").json()
    assert p["console"]["nodes"][0]["prompt"].startswith("[root@bigip1") and "Ltm::Pool Member" in p["boxes"][0]["state"]
    mon = next(o for o in p["objects"] if o["name"] == "web_monitor")
    client.post(f"/api/labs/{lab}/diagnose", json={"object": mon["id"], "setting": "timeout"})
    assert "timeout 16" in client.post(f"/api/labs/{lab}/console", json=ask).json()["output"]
    assert client.post(f"/api/labs/{lab}/console", json={"node": "nope", "command": "x"}).status_code == 404
    exam = client.post("/api/exams", json={"module": "LTM", "count": 1, "minutes": 5}, headers={"X-Learner": "exam-console"}).json()
    elab = exam["labs"][0]["lab_id"]
    spec = store.get(elab).spec
    before = client.post(f"/api/labs/{elab}/console", json={"node": "client1", "command": "curl -k https://10.1.10.100/"}).json()
    for f in diagnosis.answer(spec):
        oid, setting = sorted(f.accept)[0]
        if setting != "*":
            client.post(f"/api/labs/{elab}/diagnose", json={"object": oid, "setting": setting})
    assert client.post(f"/api/labs/{elab}/console", json={"node": "client1", "command": "curl -k https://10.1.10.100/"}).json() == before
    client.post(f"/api/exams/{exam['id']}/finish")


# ---------------------------------------------------------------- APM practice labs
def test_apm_labs_are_practice_only(client):
    lab = new(client, "apm-group-typo")
    body = client.get(f"/api/labs/{lab}").json()
    assert body["spec"]["practice_only"] and "fixed" not in json.dumps(body["spec"])
    assert client.get(f"/api/labs/{lab}/bundle").status_code == 409
    assert "practice only" in client.post(f"/api/labs/{lab}/deploy", json={"connection": {"kind": "bundle"}}).json()["detail"]
    for kind in HypervisorKind:
        assert get_adapter(HypervisorConnection(kind=kind, host="h")).refuses(store.get(lab).spec)


# ---------------------------------------------------------------- learners, class, paths
def test_names_keep_labs_apart_and_the_class_report_joins_them(client):
    ada, bo = {"X-Learner": "Ada%20L%C3%B6we"}, {"X-Learner": "Bo"}
    lab = new(client, "vs-port", "Ada%20L%C3%B6we")
    other = new(client, "pool-port", "Bo")
    mine = {r["lab_id"] for r in client.get("/api/labs", headers=ada).json()}
    assert lab in mine and other not in mine
    assert {lab, other} <= {r["lab_id"] for r in client.get("/api/labs").json()} and {lab, other} <= {r["lab_id"] for r in client.get("/api/labs?everyone=true", headers=ada).json()}
    assert {"Ada Löwe", "Bo"} <= set(client.get("/api/learners").json())
    crm = next(o for o in client.post(f"/api/labs/{lab}/practice", headers=ada).json()["objects"] if o["name"] == "crm_vs")
    client.post(f"/api/labs/{lab}/diagnose", json={"object": crm["id"], "setting": "virtualPort"}, headers=ada)
    assert client.get("/api/progress", headers=ada).json()["total"]["solved"] == 1 and client.get("/api/progress", headers=bo).json()["total"]["solved"] == 0
    row = next(r for r in client.get("/api/class").json() if r["learner"] == "Ada Löwe")
    assert row["solved"] == 1 and row["modules"] == {"LTM": 100}
    p = client.get("/api/paths", headers=ada).json()
    assert p["paths"][0]["done"] == 1 and p["next"]["key"] == "pool-port" and "First steps" in p["next"]["why"]
    assert client.get("/api/paths", headers=bo).json()["next"]["key"] == "vs-port"


def test_two_learners_can_sit_exams_at_once(client):
    a, b = ({"X-Learner": n} for n in ("exam-a", "exam-b"))
    first = client.post("/api/exams", json={"count": 1, "minutes": 5}, headers=a).json()
    assert client.post("/api/exams", json={"count": 1}, headers=a).status_code == 409
    second = client.post("/api/exams", json={"count": 1, "minutes": 5}, headers=b).json()
    assert [e["id"] for e in client.get("/api/exams", headers=b).json()] == [second["id"]]
    for e in (first, second):
        client.post(f"/api/exams/{e['id']}/finish")


def test_paths_use_real_built_in_labs_and_suggest_sensibly():
    keys = [k for p in PATHS for k in p["keys"]]
    assert len(keys) == len(set(keys)) and all(CATALOG_INDEX[k].offline for k in keys)
    assert {e.key for e in CATALOG if e.offline} == set(SCENARIO_INDEX)
    done = [{"title": "X", "done": 1, "steps": [{"key": "vs-port", "best": 40, "title": "t"}]}]
    assert suggest(done, {"vs-port": 40})["why"].startswith("Your best is 40")


# ---------------------------------------------------------------- sharing
def test_a_shared_lab_comes_back_the_same_without_giving_the_answer_away(client):
    lab = new(client, "irule-tcl")
    r = client.get(f"/api/labs/{lab}/export")
    assert r.headers["content-disposition"].endswith(f'{lab}.labforge.json"')
    assert "app_pol" not in r.text and "root" not in r.text.lower()
    back = client.post("/api/labs/import", json={"file": r.text}).json()
    copy_id = back["spec"]["metadata"]["lab_id"]
    assert copy_id != lab and any("iRule" in n for n in back["notes"])
    assert store.get(copy_id).spec.troubleshooting_guide == store.get(lab).spec.troubleshooting_guide
    shown = client.post("/api/labs/import", json={"file": client.get(f"/api/labs/{new(client, 'dns-port')}/export").text}).json()
    assert any("runs a command on its backend servers" in n for n in shown["notes"])


def test_bad_lab_files_are_refused(client):
    import base64
    import zlib
    spec = json.loads(spec_for("pool-port").model_dump_json())
    spec["nodes"][0]["image"] = "evil/miner:latest"
    wrap = lambda raw: json.dumps({"format": sharing.FORMAT, "lab": base64.b64encode(raw).decode()})  # noqa: E731
    bomb = zlib.compress(b"0" * (sharing.MAX_LAB + 10))
    for text in ("{}", "[]", "nope", wrap(b"x"), wrap(zlib.compress(b"{}")), wrap(zlib.compress(json.dumps(spec).encode())), wrap(bomb)):
        assert client.post("/api/labs/import", json={"file": text}).status_code == 422


# ---------------------------------------------------------------- self-test and preflight
class _Fake:
    """A hypervisor that behaves like the simulation."""

    def __init__(self, never_breaks=False, never_fixes=False, dies=False, stuck=False):
        self.calls, self.fixed, self.o = [], False, (never_breaks, never_fixes, dies, stuck)

    def refuses(self, spec):
        return "no" if spec.practice_only else None

    async def provision(self, spec):
        self.spec = spec
        self.calls.append("provision")
        return DeploymentState(lab_id=spec.metadata.lab_id, hypervisor=HypervisorKind.CONTAINERLAB)

    async def onboard(self, state, spec):
        self.calls.append("onboard")
        if self.o[2]:
            raise RuntimeError("DO task timed out")

    async def apply_backend_fault(self, state, spec): ...

    async def apply_fix(self, state, spec):
        self.calls.append("fix")
        self.fixed = not self.o[1]

    async def verify_solution(self, state, checks):
        sim = Simulation(self.spec, lab_state(self.spec, self.fixed or self.o[0]))
        rows = [CheckResult(type=c.type, target=c.target, expected_value=c.expected_value, actual_value=got, passed=ok) for c, got, ok in sim.checks()]
        return VerificationReport(lab_id="x", passed=all(r.passed for r in rows), results=rows)

    async def destroy(self, state):
        self.calls.append("destroy")
        return not self.o[3]


@pytest.mark.parametrize("fake,result", [(_Fake(), "passed"), (_Fake(never_breaks=True), "not broken"), (_Fake(never_fixes=True), "not fixed"), (_Fake(dies=True), "error")])
def test_selftest_judges_a_lab_and_always_tears_it_down(fake, result):
    r = asyncio.run(selftest.one(SCENARIO_INDEX["pool-port"], fake, "17.5.1", lambda _: None, settle=0, every=0))
    assert r["result"] == result and fake.calls[-1] == "destroy"


def test_selftest_run_reports_skips_and_stops_when_a_lab_is_left(tmp_path):
    async def check(s, a, tmos, say, keep):
        return await selftest.one(s, a, tmos, say, keep, settle=0, every=0)

    pick = [SCENARIO_INDEX[k] for k in ("apm-ad-server-domain", "vs-port", "pool-port")]
    report = tmp_path / "r.json"
    out = asyncio.run(selftest.run(pick, _Fake, "17.5.1", report, check=check))
    assert [r["result"] for r in out.values()] == ["skipped", "passed", "passed"] and json.loads(report.read_text())["results"] == out
    out = asyncio.run(selftest.run(pick, lambda: _Fake(stuck=True), "17.5.1", report, check=check))
    assert list(out) == ["apm-ad-server-domain", "vs-port"] and "by hand" in out["vs-port"]["teardown"]
    assert {s.key for s in selftest.choose("DNS", [], {"dns-port"})} == {s.key for s in SCENARIOS if s.module.value == "DNS"} - {"dns-port"}
    with pytest.raises(SystemExit):
        selftest.choose(None, ["no-such-lab"], set())


async def test_official_fix_on_a_pair_restores_the_unit_and_syncs(patch_httpx):
    sent = []

    def handler(request):
        sent.append((request.method, request.url.host, request.url.path, json.loads(request.content)))
        return httpx.Response(200, json={})

    patch_httpx(handler)
    adapter = ContainerlabAdapter(HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True), lambda _: None)
    spec = spec_for("ha-sync-lockdown")
    await adapter.apply_fix(DeploymentState(lab_id="x", hypervisor=HypervisorKind.CONTAINERLAB, mgmt_ips={n.id: n.mgmt_ip for n in spec.nodes}), spec)
    assert sent == [("PATCH", "172.20.20.6", "/mgmt/tm/net/self/~Common~ha-self", {"allowService": "default"}),
                    ("POST", "172.20.20.5", "/mgmt/tm/cm", {"command": "run", "utilCmdArgs": "config-sync to-group failoverGroup"})]


@pytest.mark.parametrize("free,passthrough,bad", [(20000, "/launch.py\n", set()), (6000, "", {"memory_for_lab", "own_management_address"})])
async def test_preflight_for_a_pair_checks_memory_and_the_image(free, passthrough, bad, monkeypatch):
    class Runner:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc): ...

        async def run(self, command, sudo=False, timeout=600):
            return CommandResult(0, str(free), "")

        async def run_argv(self, argv, sudo=False, timeout=600):
            assert argv[:6] == ["docker", "run", "--rm", "--network", "none", "--entrypoint"]
            return CommandResult(0 if passthrough else 1, passthrough, "")

    monkeypatch.delenv("LABFORGE_DO_RPM", raising=False)
    adapter = ContainerlabAdapter(HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True))
    adapter.runner = lambda: Runner()
    items = await adapter.lab_checks(spec_for("ha-both-active"))
    assert {i.name for i in items if not i.ok} == bad
    assert any(i.warning and "DO_RPM" in i.name for i in items)
    assert len(await adapter.lab_checks(spec_for("pool-port"))) == 3, "one BIG-IP needs no pair check"
