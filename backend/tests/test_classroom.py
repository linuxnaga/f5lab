"""Class mode: assignments, whose work is whose, due dates, and what must not leak."""
import json
import re
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from main import app
from services import assignments as tasks
from services import exams
from services.assignments import AssignmentStore
from services.diagnosis import answer, options
from services.lab_store import store
from tests.test_accounts import client, people  # noqa: F401

KEYS = ["vs-port", "pool-port"]


def when(hours=24):
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()


@pytest.fixture(autouse=True)
def board(tmp_path, monkeypatch):
    s = AssignmentStore(tmp_path / "class")
    for where in ("services.assignments.assignments", "api.classroom.assignments"):
        monkeypatch.setattr(where, s)
    return s


def named(name):
    return TestClient(app, headers={"X-Learner": name} if name else {})


def give(c, **more):
    r = c.post("/api/class/assignments", json={"title": "Week 1", "keys": KEYS, "due_at": when()} | more)
    assert r.status_code == 200, r.text
    return r.json()


def late(board, aid, hours=1):
    a = board.get(aid)
    a.due_at = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    board.save(a)


def right_answers(lab_id):
    spec = store.get(lab_id).spec
    known = {o["id"]: [s["name"] for s in o["settings"]] for o in options(spec)}
    for f in answer(spec):
        yield next({"object": o, "setting": known[o][0] if s == "*" else s} for o, s in sorted(f.accept) if o in known)


def solve(c, lab_id):
    for body in right_answers(lab_id):
        r = c.post(f"/api/labs/{lab_id}/diagnose", json=body)
        assert r.status_code == 200, r.text
    return r.json()


def test_each_learner_gets_their_own_copy_and_the_same_one_again(board):
    t, ann, bob = named(""), named("Ann A"), named("Bob B")
    a = give(t)
    one = ann.post(f"/api/assignments/{a['id']}/labs/1").json()["spec"]["metadata"]["lab_id"]
    assert ann.post(f"/api/assignments/{a['id']}/labs/1").json()["spec"]["metadata"]["lab_id"] == one
    two = bob.post(f"/api/assignments/{a['id']}/labs/1").json()["spec"]["metadata"]["lab_id"]
    assert one != two and store.get(one).learner == "Ann A" and store.get(two).scenario_key == "vs-port"
    assert AssignmentStore(board.root.parent).get(a["id"]).work == board.get(a["id"]).work, "it survives a restart"


def test_nothing_a_learner_sees_names_the_fault(board):
    a = give(named(""), keys=["member-disabled", "pool-port"])
    ann = named("Ann C")
    lab = ann.post(f"/api/assignments/{a['id']}/labs/1").json()
    text = json.dumps(ann.get("/api/assignments").json()) + lab["spec"]["metadata"]["lab_id"]
    assert "member-disabled" not in text and "pool-port" not in text and lab["solution"] is None


def test_the_teacher_sees_progress_as_it_happens(board):
    t, ann = named(""), named("Ann D")
    a = give(t, learners=["Ann D", "Zoe D"])
    row = lambda: next(r for r in t.get("/api/class/assignments").json()["assignments"][0]["rows"] if r["learner"] == "Ann D")  # noqa: E731
    assert row()["state"] == "new" and [x["state"] for x in row()["labs"]] == ["new", "new"]
    lab = ann.post(f"/api/assignments/{a['id']}/labs/1").json()["spec"]["metadata"]["lab_id"]
    ann.post(f"/api/labs/{lab}/practice")
    assert row()["state"] == "working" and row()["last"]
    assert solve(ann, lab)["solved"]
    assert row()["labs"][0]["state"] == "solved" and row()["labs"][0]["points"] == 100 and row()["state"] == "working" and row()["points"] is None
    other = ann.post(f"/api/assignments/{a['id']}/labs/2").json()["spec"]["metadata"]["lab_id"]
    ann.post(f"/api/labs/{other}/solution")
    r = row()
    assert (r["state"], r["points"], r["late"], r["labs"][1]["state"]) == ("done", 50, False, "shown")
    assert t.get("/api/class/assignments").json()["assignments"][0]["done"] == 1
    mine = ann.get("/api/assignments").json()[0]
    assert mine["standing"]["state"] == "done" and mine["labs"][0]["lab_id"] == lab


def test_late_work_counts_as_late(board):
    t, ann = named(""), named("Ann E")
    a = give(t, keys=["vs-port"], learners=["Ann E", "Bea E"])
    late(board, a["id"])
    lab = ann.post(f"/api/assignments/{a['id']}/labs/1").json()["spec"]["metadata"]["lab_id"]
    solve(ann, lab)
    rows = {r["learner"]: r for r in t.get("/api/class/assignments").json()["assignments"][0]["rows"]}
    assert rows["Ann E"]["state"] == "done" and rows["Ann E"]["late"] and rows["Bea E"]["state"] == "new" and rows["Bea E"]["late"]
    moved = t.post(f"/api/class/assignments/{a['id']}/due", json={"due_at": when()}).json()
    assert not next(r for r in moved["rows"] if r["learner"] == "Ann E")["late"]


def test_an_assigned_exam_is_the_same_for_all_and_keeps_its_results_until_it_ends(board):
    t, ann, bob = named(""), named("Ann F"), named("Bob F")
    a = give(t, kind="exam", minutes=30)
    assert ann.get("/api/assignments").json()[0]["labs"] == [], "the labs are not shown before it starts"
    e1, e2 = (c.post(f"/api/assignments/{a['id']}/exam").json() for c in (ann, bob))
    assert [x["title"] for x in e1["labs"]] == [x["title"] for x in e2["labs"]] and e1["id"] != e2["id"]
    assert ann.post(f"/api/assignments/{a['id']}/exam").json()["id"] == e1["id"], "one try"
    solve(ann, e1["labs"][0]["lab_id"])
    row = next(r for r in t.get("/api/class/assignments").json()["assignments"][0]["rows"] if r["learner"] == "Ann F")
    assert row["state"] == "working" and row["exam"]["answered"] == 1 and row["exam"]["percent"] is None and row["points"] is None
    ann.post(f"/api/exams/{e1['id']}/finish")
    row = next(r for r in t.get("/api/class/assignments").json()["assignments"][0]["rows"] if r["learner"] == "Ann F")
    assert row["state"] == "done" and row["points"] == 50 and row["exam"]["passed"] is False


def test_an_exam_cannot_start_after_the_due_date_or_beside_another(board):
    t, ann = named(""), named("Ann G")
    a, b = give(t, kind="exam"), give(t, kind="exam", title="Second")
    assert ann.post(f"/api/assignments/{a['id']}/exam").status_code == 200
    assert "another exam" in ann.post(f"/api/assignments/{b['id']}/exam").json()["detail"]
    late(board, b["id"])
    r = named("Bob G").post(f"/api/assignments/{b['id']}/exam")
    assert r.status_code == 409 and "due date" in r.json()["detail"]


def test_only_the_people_it_is_for_can_see_or_open_it(board):
    a = give(named(""), learners=["Ann H"])
    assert [x["id"] for x in named("ann h").get("/api/assignments").json()] == [a["id"]], "case does not matter"
    assert named("Bob H").get("/api/assignments").json() == [] and named("Bob H").post(f"/api/assignments/{a['id']}/labs/1").status_code == 404
    r = named("").post(f"/api/assignments/{a['id']}/labs/1")
    assert r.status_code == 409 and "pick your name" in r.json()["detail"]
    assert named("Ann H").post(f"/api/assignments/{a['id']}/labs/3").status_code == 404 and named("Ann H").post(f"/api/assignments/{a['id']}/exam").status_code == 409


def test_bad_assignments_are_refused(board):
    t = named("")
    bad = lambda **m: t.post("/api/class/assignments", json={"title": "x", "keys": KEYS, "due_at": when()} | m).status_code  # noqa: E731
    assert [bad(title="  "), bad(keys=["nope"]), bad(due_at=when(-1)), bad(due_at="soon"), bad(due_at="2099-01-01T00:00:00"), bad(kind="exam", keys=["multi-two"]), bad(keys=[], module="APM", difficulty="Expert", count=20), bad(kind="quiz")] == [422] * 8
    assert board.all() == []
    assert len(give(t, keys=[], module="LTM", count=4)["labs"]) == 4


def test_an_assigned_lab_cannot_be_thrown_away_for_a_fresh_start(board):
    t, ann = named(""), named("Ann I")
    a = give(t)
    lab = ann.post(f"/api/assignments/{a['id']}/labs/1").json()["spec"]["metadata"]["lab_id"]
    assert ann.delete(f"/api/labs/{lab}").status_code == 409
    assert t.delete(f"/api/class/assignments/{a['id']}").json() == {"deleted": True} and not list(board.root.glob("*.json"))
    assert store.get(lab) is not None and ann.get("/api/assignments").json() == [] and ann.delete(f"/api/labs/{lab}").status_code == 200
    assert t.delete(f"/api/class/assignments/{a['id']}").status_code == 404 and not board.delete("../x")


def test_with_logins_the_teacher_assigns_and_learners_work(board, people):  # noqa: F811
    tess, lee = client("Tess"), client("Lee")
    assert lee.post("/api/class/assignments", json={"title": "x", "keys": KEYS, "due_at": when()}).status_code == 403 and lee.get("/api/class/assignments").status_code == 403
    a = give(tess)
    assert {r["learner"] for r in a["rows"]} == {"Lee", "Max"}, "everyone means the learners' accounts"
    assert lee.delete(f"/api/class/assignments/{a['id']}").status_code == 403 and lee.post(f"/api/class/assignments/{a['id']}/due", json={"due_at": when()}).status_code == 403
    lab = lee.post(f"/api/assignments/{a['id']}/labs/1", headers={"X-Learner": "Max"}).json()["spec"]["metadata"]["lab_id"]
    assert store.get(lab).learner == "Lee" and client("Max").get(f"/api/labs/{lab}").status_code == 404
    assert "Max" not in json.dumps(lee.get("/api/assignments").json())


def test_old_labs_without_the_new_field_still_load():
    assert "assignment_id" in __import__("services.lab_store", fromlist=["HISTORY"]).HISTORY
    assert re.fullmatch(r"task-[0-9a-f]{8}", tasks.create(AssignmentStore(tasks.assignments.root), "t", "labs", KEYS, when()).id) and exams.NOT_FOR_EXAMS
