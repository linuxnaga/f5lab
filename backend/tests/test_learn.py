"""Practice, scores, exams, review, own-config labs and labs with two BIG-IPs."""
import json
import subprocess
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from adapters import get_adapter
from adapters.bundle import build_bundle_bytes, render_verify_sh
from adapters.containerlab import ContainerlabAdapter, compile_clab
from main import app
from models.deployment import DeploymentState, HypervisorConnection, HypervisorKind
from models.lab_spec import DeviceFault, GenerationRequest
from services import diagnosis, exams, own_config
from services.ai_generator import build_user_prompt
from services.lab_state import lab_state, render_tmsh
from services.lab_store import LabRecord, LabStore, now, store
from services.scenario_library import SCENARIO_INDEX, SCENARIOS
from services.scoring import score
from services.validators import validate_candidate

HA_KEYS = [s.key for s in SCENARIOS if s.key.startswith("ha-")]


def spec_for(key, lab_id="learn-lab-001"):
    spec, errors = validate_candidate(SCENARIO_INDEX[key].build(lab_id, "17.5.1"))
    assert spec, errors
    return spec


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def build_lab(client, key):
    r = client.post("/api/labs/generate", json={"scenario_key": key})
    assert r.status_code == 200, r.text
    return r.json()["spec"]["metadata"]["lab_id"]


def pick(objects, name):
    return next(o for o in objects if o["name"] == name)


# ---------------------------------------------------------------- diagnosis
@pytest.mark.parametrize("key", [s.key for s in SCENARIOS])
def test_every_lab_can_be_solved_by_its_official_fix(key):
    spec, found = spec_for(key), []
    findings = diagnosis.answer(spec)
    assert findings
    options = {o["id"]: {s["name"] for s in o["settings"]} for o in diagnosis.options(spec)}
    for f in findings:
        (oid, setting) = sorted(f.accept)[0]
        if setting == "*":
            setting = sorted(options[oid])[0]
        assert setting in options[oid], "the right answer can be picked"
        value = diagnosis.to_text(f.values[(oid, setting)]) if (oid, setting) in f.values else None
        r = diagnosis.grade(spec, found, oid, setting, value)
        assert r["setting_ok"] and r["value"] in ("match", "not_given")
        found = r["found"]
    assert r["solved"]


@pytest.mark.parametrize("key", [s.key for s in SCENARIOS])
def test_wrong_answers_are_not_accepted(key):
    spec = spec_for(key)
    right = {x for f in diagnosis.answer(spec) for x in f.accept}
    for o in diagnosis.options(spec):
        for s in o["settings"]:
            if (o["id"], s["name"]) not in right and (o["id"], "*") not in right:
                assert not diagnosis.grade(spec, [], o["id"], s["name"], None)["setting_ok"], (o["id"], s["name"])


def test_rendered_config_is_balanced_and_shows_the_fault():
    for s in SCENARIOS:
        for fixed in (False, True):
            for box in render_tmsh(spec_for(s.key), lab_state(spec_for(s.key), fixed)):
                text = box["config"]
                assert text.count("{") == text.count("}"), (s.key, fixed)
    assert "10.1.20.245/32" in render_tmsh(spec_for("selfip-mask"), lab_state(spec_for("selfip-mask"), False))[0]["config"]
    assert "10.1.20.245/24" in render_tmsh(spec_for("selfip-mask"), lab_state(spec_for("selfip-mask"), True))[0]["config"]


def test_practice_flow_scores_and_review(client):
    lab = build_lab(client, "pool-port")
    assert client.get(f"/api/labs/{lab}/review").status_code == 409, "no review before the lab is finished"
    p = client.post(f"/api/labs/{lab}/practice").json()
    assert "ltm pool /LabTenant/Shop_App/shop_pool" in p["boxes"][0]["config"] and p["total"] == 1
    assert "fixed" not in json.dumps(p).lower() and any("ports 80 and 443" in f for f in p["facts"])
    vs, pool = pick(p["objects"], "shop_vs"), pick(p["objects"], "shop_pool")

    miss = client.post(f"/api/labs/{lab}/diagnose", json={"object": vs["id"], "setting": "snat"}).json()
    assert not miss["object_ok"] and not miss["solved"] and miss["lab"]["solution"] is None
    near = client.post(f"/api/labs/{lab}/diagnose", json={"object": pool["id"], "setting": "monitors"}).json()
    assert near["object_ok"] and not near["setting_ok"]
    assert client.post(f"/api/labs/{lab}/diagnose", json={"object": "nope", "setting": "x"}).status_code == 422
    members = next(s["value"] for s in pool["settings"] if s["name"] == "members")
    assert client.post(f"/api/labs/{lab}/diagnose", json={"object": pool["id"], "setting": "members", "value": "[oops"}).status_code == 422
    client.post(f"/api/labs/{lab}/hints/next")
    hit = client.post(f"/api/labs/{lab}/diagnose", json={"object": pool["id"], "setting": "members", "value": members.replace("8080", "80")}).json()
    assert hit["solved"] and hit["value"] == "match" and "8080" in hit["lab"]["solution"]["root_cause_explanation"]
    assert hit["lab"]["score"]["points"] == 100 - 10 - 2 * 5, "one hint and two wrong attempts; bad input costs nothing"
    assert client.post(f"/api/labs/{lab}/diagnose", json={"object": pool["id"], "setting": "members"}).status_code == 409

    r = client.get(f"/api/labs/{lab}/review").json()
    assert ":8080 {" in r["start"][0]["config"] and r["mine"][0]["config"] == r["official"][0]["config"]
    row = next(x for x in client.get("/api/labs").json() if x["lab_id"] == lab)
    assert row["solved_at"] and row["score"]["points"] == 80
    prog = client.get("/api/progress").json()
    assert prog["modules"]["LTM"]["solved"] >= 1 and prog["total"]["average"]

    assert LabStore(store.root.parent).get(lab).solved_by == "diagnosis", "history survives a restart"
    assert client.delete(f"/api/labs/{lab}").json() == {"deleted": True}
    assert client.get(f"/api/labs/{lab}").status_code == 404 and not (store.root / lab).exists()


def test_giving_up_scores_nothing_and_peeking_after_solving_is_free(client):
    lab = build_lab(client, "vs-port")
    out = client.post(f"/api/labs/{lab}/solution").json()
    assert out["score"]["gave_up"] and out["score"]["points"] == 0
    other = build_lab(client, "vs-port")
    obj = pick(client.post(f"/api/labs/{other}/practice").json()["objects"], "crm_vs")
    client.post(f"/api/labs/{other}/diagnose", json={"object": obj["id"], "setting": "virtualPort"})
    assert client.post(f"/api/labs/{other}/solution").json()["score"]["points"] == 100


def test_time_over_the_plan_costs_points():
    spec = spec_for("vs-port")
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    def after(minutes):
        return score(LabRecord(spec=spec, started_at=start.isoformat(), solved_at=(start + timedelta(minutes=minutes)).isoformat()))["points"]
    plan = spec.metadata.estimated_minutes
    assert [after(plan - 1), after(plan + 1), after(plan * 2 + 1)] == [100, 90, 80]


def test_a_lab_interrupted_by_a_restart_is_marked(tmp_path):
    s = LabStore(tmp_path)
    s.save(LabRecord(spec=spec_for("vs-port"), deployment=DeploymentState(lab_id="learn-lab-001", hypervisor=HypervisorKind.CONTAINERLAB, status="configuring")))
    again = LabStore(tmp_path).get("learn-lab-001")
    assert again.deployment.status.value == "failed" and "restarted" in again.deployment.error
    assert not s.delete("../learn-lab-001") and s.delete("learn-lab-001")


def test_a_running_lab_is_not_deleted_and_reconnect_checks_the_target(client):
    lab = build_lab(client, "vs-port")
    r = store.get(lab)
    r.deployment = DeploymentState(lab_id=lab, hypervisor=HypervisorKind.CONTAINERLAB, status="ready")
    store.save(r)
    assert client.delete(f"/api/labs/{lab}").status_code == 409
    assert "containerlab" in client.post(f"/api/labs/{lab}/reconnect", json={"connection": {"kind": "eveng"}}).json()["detail"]
    r.deployment.status = "destroyed"
    assert client.delete(f"/api/labs/{lab}").status_code == 200


# ---------------------------------------------------------------- exams
def test_exam_hides_everything_until_the_end(client):
    exam = client.post("/api/exams", json={"module": "LTM", "difficulty": "Beginner", "count": 2, "minutes": 30}).json()
    assert client.post("/api/exams", json={}).status_code == 409, "one at a time"
    stored = exams.exams.get(exam["id"])
    assert len(set(stored.keys)) == 2 and not any(k in json.dumps(exam) for k in stored.keys), "ids do not name the scenario"
    first, second = exam["labs"]
    lab = first["lab_id"]
    for path in ("hints/next", "solution"):
        assert client.post(f"/api/labs/{lab}/{path}").status_code == 409
    for path in ("bundle", "review"):
        assert client.get(f"/api/labs/{lab}/{path}").status_code == 409
    assert client.delete(f"/api/labs/{lab}").status_code == 409
    p = client.post(f"/api/labs/{lab}/practice").json()
    assert p["total"] is None
    spec = store.get(lab).spec
    for f in diagnosis.answer(spec):
        oid, setting = sorted(f.accept)[0]
        if setting == "*":
            setting = next(o for o in p["objects"] if o["id"] == oid)["settings"][0]["name"]
        out = client.post(f"/api/labs/{lab}/diagnose", json={"object": oid, "setting": setting}).json()
        assert set(out) == {"recorded", "answers_left", "lab"} and out["lab"]["solved_at"] is None and out["lab"]["solution"] is None
    other = second["lab_id"]
    wrong = {"object": "missing", "setting": "iRule"}
    codes = [client.post(f"/api/labs/{other}/diagnose", json=wrong).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 409], "three answers per lab"
    running = client.get(f"/api/exams/{exam['id']}").json()
    assert "percent" not in running and "root_cause" not in json.dumps(running)
    row = next(x for x in client.get("/api/labs").json() if x["lab_id"] == lab)
    assert row["solved_at"] is None and row["score"] is None
    done = client.post(f"/api/exams/{exam['id']}/finish").json()
    assert done["percent"] == 50 and not done["passed"] and done["labs"][0]["solved"] and done["labs"][1]["your_answers"][0]["right"] is False
    assert client.post(f"/api/labs/{other}/diagnose", json=wrong).status_code == 409
    assert client.get(f"/api/labs/{other}/review").status_code == 200, "an unsolved exam lab can be reviewed afterwards"


def test_exam_ends_by_itself_and_refuses_impossible_sizes(client):
    assert client.post("/api/exams", json={"module": "APM", "count": 20}).status_code == 400
    e = exams.Exam(id="exam-old", module="LTM", minutes=5, started_at=(datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat(), lab_ids=[])
    assert e.over and not exams.Exam(id="exam-new", module="LTM", minutes=5, started_at=now(), lab_ids=[]).over


# ---------------------------------------------------------------- own config
OWN = r"""
ltm rule /Common/odd {
when HTTP_REQUEST { HTTP::respond 200 content "a } b" }
}
ltm monitor http /Common/shop-mon.v2 {
    defaults-from /Common/http
    interval 10
    recv "\"status\": \"UP\""
    send "GET /status HTTP/1.1\r\nHost: shop\r\n\r\n"
    timeout 31
}
ltm pool /Common/shop_pool {
    members {
        /Common/web1:8443 {
            address 192.0.2.11
        }
        /Common/web2:8443 {
            address 192.0.2.12
            session user-disabled
        }
    }
    monitor /Common/shop-mon.v2
}
ltm profile client-ssl /Common/shop_tls {
    cert-key-chain {
        a {
            cert /Common/shop.crt
            key /Common/shop.key
        }
    }
    defaults-from /Common/clientssl
}
ltm virtual /Common/shop_https {
    destination /Common/203.0.113.10:443
    ip-protocol tcp
    persist {
        /Common/cookie {
            default yes
        }
    }
    pool /Common/shop_pool
    profiles {
        /Common/http { }
        /Common/shop_tls {
            context clientside
        }
        /Common/tcp { }
    }
    rules {
        /Common/odd
    }
    source-address-translation {
        type automap
    }
}
ltm virtual /Common/ssh_vs {
    destination /Common/203.0.113.11:22
    pool /Common/shop_pool
    profiles {
        /Common/tcp { }
    }
}
ltm virtual /Common/any_vs {
    destination /Common/0.0.0.0:0
    ip-protocol any
}
"""


def test_own_config_lists_what_can_be_used_and_keeps_nothing(client):
    rows = {r["name"]: r for r in client.post("/api/labs/from-config/inspect", json={"config": OWN}).json()}
    https = rows["/Common/shop_https"]
    assert https["service"] == "HTTPS" and {"ciphers", "monitor-send"} <= {f["key"] for f in https["faults"]}
    assert any("iRules are left out: odd" in n for n in https["notes"])
    assert "ciphers" not in {f["key"] for f in rows["/Common/ssh_vs"]["faults"]}
    assert rows["/Common/any_vs"]["reason"] and not rows["/Common/any_vs"]["faults"]


@pytest.mark.parametrize("fault", [f.key for f in own_config.FAULTS] + ["random"])
def test_own_config_labs_are_valid_solvable_and_hold_no_addresses_of_yours(client, fault):
    r = client.post("/api/labs/from-config", json={"config": OWN, "virtual": "/Common/shop_https", "fault": fault})
    assert r.status_code == 200, r.text
    lab = r.json()["spec"]["metadata"]["lab_id"]
    assert lab.startswith("own-") and (fault == "random" or fault not in lab)
    saved = (store.root / lab / "spec.json").read_text()
    assert "203.0.113" not in saved and "192.0.2" not in saved and "status UP" not in saved
    spec = store.get(lab).spec
    assert len(spec.nodes) == 4 and len(diagnosis.answer(spec)) == 1
    assert "switch1" in compile_clab(spec)["topology"]["nodes"], "two servers share the internal network"
    assert "shop_mon_v2" in json.dumps(spec.f5_payloads.as3_json)


def test_own_config_tcp_lab_and_bad_input(client):
    ok = client.post("/api/labs/from-config", json={"config": OWN, "virtual": "/Common/ssh_vs", "fault": "vs-disabled", "ticket": "Nobody can open a terminal on the jump host."})
    assert ok.status_code == 200 and ok.json()["spec"]["metadata"]["symptom_description"].startswith("Nobody")
    for body in ({"virtual": "/Common/nope"}, {"virtual": "/Common/any_vs"}, {"virtual": "/Common/ssh_vs", "fault": "ciphers"}, {"virtual": "/Common/ssh_vs", "ticket": "short"}):
        assert client.post("/api/labs/from-config", json={"config": OWN, **body}).status_code == 422
    deep = "ltm virtual /Common/x {\n" + " a {" * 5000 + "\n}\n"
    assert client.post("/api/labs/from-config/inspect", json={"config": deep}).status_code == 422


# ---------------------------------------------------------------- two BIG-IPs
@pytest.mark.parametrize("key", HA_KEYS)
def test_pair_labs_hide_the_fault_and_build_a_shared_network(key):
    spec = spec_for(key)
    public = json.dumps(spec.public_view())
    assert "device_faults" not in public and "troubleshooting_guide" not in public
    topo = yaml.safe_load(yaml.safe_dump(compile_clab(spec)))["topology"]
    assert {"switch1", "switch2"} <= set(topo["nodes"]) and {"endpoints": ["bigip1:eth3", "bigip2:eth3"]} in topo["links"]
    assert len(topo["links"]) == 7 and len({e for l in topo["links"] for e in l["endpoints"]}) == 14, "every interface is used once"
    assert topo["nodes"]["client1"]["exec"].count("ip addr add 10.1.10.10/24 dev eth1") == 1
    assert len({o["address"] for u in lab_state(spec, False).values() for n, o in u["do"].items() if o["class"] == "SelfIp" and n != "internal-float"}) == 6


def test_pairs_are_refused_where_one_bigip_is_built():
    spec = spec_for("ha-both-active")
    conn = {k: HypervisorConnection(kind=k, host="h") for k in HypervisorKind}
    assert {k.value for k in conn if get_adapter(conn[k]).refuses(spec)} == {"proxmox", "aws"}


async def test_pair_is_onboarded_then_broken_on_one_unit(patch_httpx, monkeypatch):
    async def no_sleep(_): ...
    monkeypatch.setattr("adapters.base.asyncio.sleep", no_sleep)
    sent = []

    def handler(request):
        host, path = request.url.host, request.url.path
        if request.method in ("POST", "PATCH"):
            sent.append((request.method, host, path, json.loads(request.content)))
        if path.endswith("/declare"):
            return httpx.Response(202, json={"id": "t1"})
        if "/appsvcs/task/" in path:
            return httpx.Response(200, json={"results": [{"code": 200, "message": "success", "tenant": "LabTenant"}]})
        if "declarative-onboarding" in path and request.method == "POST":
            return httpx.Response(202, json={"id": "d1"})
        return httpx.Response(200, json={"result": {"status": "OK"}, "version": "1"})

    patch_httpx(handler)
    adapter = ContainerlabAdapter(HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True, bigip_password="s3cret-lab"), lambda line: None)
    spec = spec_for("ha-sync-lockdown")
    state = DeploymentState(lab_id="x", hypervisor=HypervisorKind.CONTAINERLAB, mgmt_ips={n.id: n.mgmt_ip for n in spec.nodes})
    await adapter.onboard(state, spec)
    do = [s for s in sent if s[2].endswith("/declarative-onboarding")]
    assert {(h, b["Common"]["mySystem"]["hostname"]) for _, h, _, b in do} == {("172.20.20.5", "bigip1.lab.local"), ("172.20.20.6", "bigip2.lab.local")}
    assert all(b["Common"]["trust"]["remotePassword"] == "s3cret-lab" for *_, b in do) and "s3cret-lab" not in spec.model_dump_json()
    assert [h for _, h, p, _ in sent if p.endswith("/declare")] == ["172.20.20.5"], "the application goes to one unit and syncs"
    assert sent[-1] == ("PATCH", "172.20.20.6", "/mgmt/tm/net/self/~Common~ha-self", {"allowService": "none"})


@pytest.mark.parametrize("sync,failover,expected", [
    (("In Sync", "In Sync"), ("ACTIVE", "STANDBY"), [True, True]),
    (("In Sync", "Disconnected"), ("ACTIVE", "ACTIVE"), [False, False]),
    (("In Sync", "In Sync"), ("STANDBY", "STANDBY"), [True, False]),
])
async def test_ha_state_asks_both_units(patch_httpx, sync, failover, expected):
    def handler(request):
        said = (sync if "sync" in request.url.path else failover)[0 if request.url.host.endswith(".5") else 1]
        return httpx.Response(200, json={"entries": {"https://localhost/mgmt/tm/cm/x/0": {"nestedStats": {"entries": {"color": {"description": "green"}, "status": {"description": said}}}}}})

    patch_httpx(handler)
    adapter = ContainerlabAdapter(HypervisorConnection(kind=HypervisorKind.CONTAINERLAB, local=True))
    state = DeploymentState(lab_id="x", hypervisor=HypervisorKind.CONTAINERLAB, mgmt_ips={"bigip1": "172.20.20.5", "bigip2": "172.20.20.6"},
                            console_targets={"bigip1": "bigip:ssh:172.20.20.5", "bigip2": "bigip:ssh:172.20.20.6"})
    checks = [c for c in spec_for("ha-both-active").verification_checks]
    report = await adapter.verify_solution(state, sorted(checks, key=lambda c: c.target, reverse=True))
    assert [r.passed for r in report.results] == expected


@pytest.mark.parametrize("key", HA_KEYS)
def test_pair_bundle_scripts_are_valid_shell_without_spoilers(key, tmp_path):
    import io
    import zipfile
    spec = spec_for(key)
    z = zipfile.ZipFile(io.BytesIO(build_bundle_bytes(spec)))
    names = {n.split("/", 1)[1] for n in z.namelist()}
    assert {"do.json", "do-bigip2.json", "apply_fault.sh"} <= names and not any(n.startswith("terraform") for n in names)
    assert "{{BIGIP" not in z.read("learn-lab-001/do-bigip2.json").decode()
    fault = z.read("learn-lab-001/apply_fault.sh").decode()
    assert "allowService" not in fault and "configsync" not in fault and "autoSync" not in fault
    for script in (fault, render_verify_sh(spec)):
        subprocess.run(["bash", "-n"], input=script.encode(), check=True)


@pytest.mark.parametrize("path", ["/mgmt/tm/util/bash", "/mgmt/tm/auth/user/~Common~x", "/mgmt/tm/net/self/../../util/bash", "/mgmt/tm/net/self/~Common~a?x=1"])
def test_device_faults_touch_only_network_cluster_and_ltm_objects(path):
    with pytest.raises(ValueError):
        DeviceFault(node="bigip1", path=path, body={"a": 1}, fixed={"a": 2})


def test_ai_prompt_explains_pairs_only_when_asked():
    assert "peer_do_json" in build_user_prompt(GenerationRequest(custom_scenario_prompt="Config sync fails in an HA pair"))
    assert "This lab is an HA pair" not in build_user_prompt(GenerationRequest(custom_scenario_prompt="Monitor timing is wrong, the shared pool fails"))
