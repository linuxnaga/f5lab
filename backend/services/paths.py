"""Learning paths: built-in labs in a sensible order, and what to do next."""

from __future__ import annotations

from typing import Any

from services.lab_store import LabRecord
from services.scenario_catalog import CATALOG_INDEX
from services.scoring import score

GOOD = 70
PATHS: list[dict[str, Any]] = [
    {"id": "first-steps", "title": "First steps", "about": "One virtual server, one pool, one thing wrong.", "keys": ["vs-port", "pool-port", "member-disabled", "ltm-vs-disabled", "ltm-vs-vlan"]},
    {"id": "monitors", "title": "Health monitors", "about": "Why a healthy server is marked down, and the other way round.", "keys": ["monitor-receive", "monitor-send", "ltm-min-monitors", "monitor-flap", "dns-monitor-query"]},
    {"id": "traffic", "title": "SNAT, TLS and iRules", "about": "The pool is green and it still does not work.", "keys": ["asym-routing", "ssl-cipher", "serverssl-plain", "irule-tcl", "irule-redirect-loop", "ltm-irule-reject"]},
    {"id": "network", "title": "VLANs and self IPs", "about": "Problems below the virtual server.", "keys": ["selfip-mask", "vlan-tagging"]},
    {"id": "dns", "title": "DNS through the BIG-IP", "about": "Listeners, TCP, monitors and the way back.", "keys": ["dns-vs-disabled", "dns-listener-port", "dns-udp-missing", "dns-alias-port", "dns-listener-tcp", "dns-no-return"]},
    {"id": "ha", "title": "HA pairs", "about": "Config sync and failover on two units.", "keys": ["ha-sync-lockdown", "ha-configsync-address", "ha-both-active", "ha-stale-standby"]},
    {"id": "waf", "title": "WAF false positives", "about": "From a support ID to the entity that blocks.", "keys": ["waf-method", "waf-disallowed-url", "waf-file-type", "waf-param-type", "waf-mandatory-param", "waf-url-allow"]},
    {"id": "afm", "title": "Firewall rules", "about": "Order, direction, lists and ranges.", "keys": ["afm-acl", "afm-rule-order", "afm-port-direction", "afm-small-mask", "afm-address-overlap", "afm-deny-range"]},
    {"id": "apm", "title": "Access policies", "about": "Follow a user through the policy. Practice only.", "keys": ["apm-branch-swapped", "apm-ad-server-domain", "apm-group-typo", "apm-auth-before-logon", "apm-open-to-all"]},
    {"id": "everything", "title": "Putting it together", "about": "Several faults at once.", "keys": ["fix-drill", "multi-two", "multi-three"]},
]


def view(records: list[LabRecord]) -> dict[str, Any]:
    best: dict[str, int] = {}
    for r in records:
        s = score(r) if r.scenario_key else None
        if s and not s["gave_up"]:
            best[r.scenario_key or ""] = max(best.get(r.scenario_key or "", 0), s["points"])
    out = []
    for p in PATHS:
        steps = [{"key": k, "title": (e := CATALOG_INDEX[k]).title, "module": e.module.value, "difficulty": e.difficulty.value, "minutes": e.minutes, "best": best.get(k)} for k in p["keys"]]
        out.append({**{k: v for k, v in p.items() if k != "keys"}, "steps": steps, "done": sum(s["best"] is not None for s in steps)})
    return {"paths": out, "next": suggest(out, best)}


def suggest(paths: list[dict[str, Any]], best: dict[str, int]) -> dict[str, Any] | None:
    """Finish the path that was begun; repeat a weak result; otherwise start the first path that is left."""
    for p in paths:
        if 0 < p["done"] < len(p["steps"]):
            step = next(s for s in p["steps"] if s["best"] is None)
            return {"key": step["key"], "title": step["title"], "why": f"Next in {p['title']}"}
    if weak := sorted((points, k) for k, points in best.items() if points < GOOD and k in CATALOG_INDEX):
        points, key = weak[0]
        return {"key": key, "title": CATALOG_INDEX[key].title, "why": f"Your best is {points} points. Try for {GOOD} or more"}
    step = next((s for p in paths for s in p["steps"] if s["best"] is None), None)
    return {"key": step["key"], "title": step["title"], "why": "A good place to start" if not best else "Start a new path"} if step else None
