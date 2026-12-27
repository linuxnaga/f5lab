"""APM labs for practice. They cannot be deployed: AS3 can only import an access policy from an exported
archive, so these are solved from the configuration, the simulated logon and the APM log.

Imported by scenario_library, which has the shared building blocks.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from services import scenario_library as lib

DOMAIN, DC = "corp.lab.local", "10.1.20.50"
SALES, VPN = f"CN=Sales,OU=Groups,DC=corp,DC=lab,DC=local", "CN=Contractors,OU=Groups,DC=corp,DC=lab,DC=local"
# The directory behind the lab. Everyone types the right password.
USERS: dict[str, list[str]] = {"alice": [SALES], "bob": [SALES], "carol": [VPN]}
APP = "Portal_App"


def _group(dn: str) -> str:
    return f'expr {{ [mcget {{session.ad.last.attr.memberOf}}] contains "{dn}" }}'


OK_AUTH = "expr { [mcget {session.ad.last.authresult}] == 1 }"
OK_QUERY = "expr { [mcget {session.ad.last.queryresult}] == 1 }"


def base_objects() -> dict[str, Any]:
    """A working portal: logon page, AD authentication, AD group check, webtop."""
    def item(caption: str, kind: str, agent: str, rules: list[tuple[str, str, str]], **extra: Any) -> dict[str, Any]:
        out = {"class": "APM_Policy_Item", "caption": caption, "itemType": kind, "agent": agent, **extra}
        if rules:
            out["rules"] = [{"caption": c, "nextItem": n, **({"expression": e} if e else {})} for c, n, e in rules]
        return out

    return {
        "corp_ad": {"class": "APM_AD_Server", "domain": DOMAIN, "domainController": DC},
        "portal_webtop": {"class": "APM_Webtop", "webtopType": "full"},
        "portal_access": {"class": "APM_Access_Profile", "accessPolicy": "portal_policy", "inactivityTimeout": 900, "maxSessionTimeout": 604800},
        "portal_policy": {"class": "APM_Access_Policy", "startItem": "portal_start", "defaultEnding": "portal_deny",
                          "items": ["portal_start", "portal_logon", "portal_auth", "portal_query", "portal_assign", "portal_allow", "portal_deny"]},
        "portal_start": item("Start", "entry", "", [("fallback", "portal_logon", "")]),
        "portal_logon": item("Logon Page", "action", "logon-page", [("fallback", "portal_auth", "")]),
        "portal_auth": item("AD Auth", "action", "aaa-active-directory", [("Successful", "portal_query", OK_AUTH), ("fallback", "portal_deny", "")], server="corp_ad", mode="auth"),
        "portal_query": item("Sales Only", "action", "aaa-active-directory", [("Sales", "portal_assign", _group(SALES)), ("fallback", "portal_deny", "")], server="corp_ad", mode="query"),
        "portal_assign": item("Webtop", "action", "resource-assign", [("fallback", "portal_allow", "")], webtop="portal_webtop"),
        "portal_allow": item("Allow", "ending", "ending-allow", []),
        "portal_deny": item("Deny", "ending", "ending-deny", []),
    }


# ---------------------------------------------------------------------- walking a policy
def _true(expression: str, session: dict[str, Any]) -> bool:
    if m := re.search(r"session\.ad\.last\.(authresult|queryresult)\}\] == 1", expression):
        return bool(session.get(m[1]))
    if m := re.search(r'session\.ad\.last\.attr\.memberOf\}\] contains "([^"]+)"', expression):
        return any(m[1] in g for g in session.get("memberOf", []))
    return False


def walk(apm: dict[str, Any], services: list[Any], groups: list[str] | None, user: str, idle: int = 0) -> tuple[str, list[str]]:
    """One user's logon. Returns allow or deny, and the lines APM logs."""
    tag, sid = "notice apmd[12190]: 01490", "/Common/portal_access:Common:4f2a91c7"
    profile = next((apm.get(str(o["profileAccess"].get("bigip", "")).rsplit("/", 1)[-1]) for _, o, *_ in services if isinstance(o.get("profileAccess"), dict)), None)
    policy = apm.get(str(profile.get("accessPolicy", ""))) if profile else None
    log = [f"{tag}500:5: {sid}: New session from client IP 10.1.10.10"]
    if not profile or not policy:
        return "deny", log
    session: dict[str, Any] = {}
    name = policy.get("startItem", "")
    for _ in range(30):
        item = apm.get(name)
        if not item:
            return "deny", [*log, f"{tag}102:5: {sid}: Access policy result: Logon_Deny"]
        agent = item.get("agent", "")
        if agent == "ending-allow":
            log.append(f"{tag}102:5: {sid}: Access policy result: {'Full' if session.get('webtop') else 'LTM+APM_Mode'}")
            limit = int(profile.get("inactivityTimeout", 900))
            if idle and limit and idle > limit:
                return "deny", [*log, f"{tag}502:5: {sid}: Session deleted due to user inactivity."]
            return "allow", log
        if agent == "ending-deny":
            return "deny", [*log, f"{tag}102:5: {sid}: Access policy result: Logon_Deny"]
        if agent == "logon-page":
            session["username"] = user
            log.append(f"{tag}010:5: {sid}: Username '{user}'")
        if agent == "aaa-active-directory":
            server = apm.get(str(item.get("server", "")), {})
            right = server.get("domain") == DOMAIN and server.get("domainController") == DC
            if item.get("mode") == "query":
                session["queryresult"] = right and groups is not None
                session["memberOf"] = groups if session["queryresult"] else []
                if session["queryresult"]:
                    log.append(f"{tag}018:5: {sid}: AD agent: Query: query with '(sAMAccountName={user})' successful, memberOf: | {' | '.join(groups or [])} |")
            elif "username" not in session:
                log.append(f"err apmd[12190]: 01490107:3: {sid}: AD module: authentication failed: empty username or password")
            elif not right:
                log.append(f"err apmd[12190]: 01490107:3: {sid}: AD module: authentication with '{user}' failed: Cannot find KDC for realm \"{str(server.get('domain', '')).upper()}\" (-1765328230)")
            elif groups is None:
                log.append(f"err apmd[12190]: 01490107:3: {sid}: AD module: authentication with '{user}' failed: Client '{user}@{DOMAIN.upper()}' not found in Kerberos database")
            else:
                session["authresult"] = True
                log.append(f"{tag}017:5: {sid}: AD agent: Auth (logon attempt:0): authenticate with '{user}' successful")
        if agent == "resource-assign" and apm.get(str(item.get("webtop", ""))):
            session["webtop"] = True
        rules = item.get("rules", [])
        rule = next((r for r in rules if r.get("expression") and _true(r["expression"], session)), None) or next((r for r in rules if not r.get("expression")), None)
        if not rule:
            return "deny", [*log, f"{tag}102:5: {sid}: Access policy result: Logon_Deny"]
        log.append(f"{tag}005:5: {sid}: Following rule '{rule['caption']}' from item '{item['caption']}' to " + (f"ending '{apm[rule['nextItem']]['caption']}'" if apm.get(rule["nextItem"], {}).get("itemType") == "ending" else f"item '{apm.get(rule['nextItem'], {}).get('caption', rule['nextItem'])}'"))
        name = rule["nextItem"]
    return "deny", log


# ---------------------------------------------------------------------- tmsh
def render(apm: dict[str, Any]) -> list[str]:
    def block(head: str, lines: list[str]) -> str:
        return f"{head} {{\n" + "".join("    " + x.replace("\n", "\n    ") + "\n" for x in lines if x) + "}"

    out = []
    for name, o in apm.items():
        cls, path = o["class"], f"/Common/{name}"
        if cls == "APM_AD_Server":
            out.append(block(f"apm aaa active-directory {path}", ["admin-name svc_apm", f"domain {o.get('domain', '')}", f"domain-controller {o.get('domainController', '')}"]))
        elif cls == "APM_Webtop":
            out.append(block(f"apm resource webtop {path}", [f"webtop-type {o.get('webtopType', 'full')}"]))
        elif cls == "APM_Access_Profile":
            out.append(block(f"apm profile access {path}", [f"access-policy /Common/{o.get('accessPolicy', '')}", f"inactivity-timeout {o.get('inactivityTimeout', 900)}", f"max-session-timeout {o.get('maxSessionTimeout', 604800)}"]))
        elif cls == "APM_Access_Policy":
            items = "items {\n" + "".join(f"    /Common/{i} {{ }}\n" for i in o.get("items", [])) + "}"
            out.append(block(f"apm policy access-policy {path}", [f"default-ending /Common/{o.get('defaultEnding', '')}", items, f"start-item /Common/{o.get('startItem', '')}"]))
        elif cls == "APM_Policy_Item":
            agent, lines = o.get("agent", ""), []
            if agent:
                body = [f"server /Common/{o['server']}", f"type {o.get('mode', 'auth')}"] if o.get("server") else [f"rules {{\n    {{\n        webtop /Common/{o['webtop']}\n    }}\n}}"] if o.get("webtop") else [f"customization-group /Common/{name}_ag"]
                out.append(block(f"apm policy agent {agent} /Common/{name}_ag", body))
                lines.append(f"agents {{\n    /Common/{name}_ag {{\n        type {agent}\n    }}\n}}")
            lines += [f"caption \"{o.get('caption', name)}\"", f"item-type {o.get('itemType', 'action')}"]
            if o.get("rules"):
                rules = []
                for r in o["rules"]:
                    expr = r.get("expression", "").replace("\\", "\\\\").replace('"', '\\"')
                    rules.append("    {\n" + f"        caption \"{r['caption']}\"\n" + (f'        expression "{expr}"\n' if expr else "") + f"        next-item /Common/{r['nextItem']}\n" + "    }\n")
                lines.append("rules {\n" + "".join(rules) + "}")
            out.append(block(f"apm policy policy-item {path}", lines))
    return out


# ---------------------------------------------------------------------- the labs
def _apm_lab(lab_id: str, tmos: str, *, change: Any, title: str, difficulty: str, minutes: int, symptom: str, hints: list[str], root_cause: str,
             remediation: list[str], target: str = "alice", expected: str = "allow") -> dict[str, Any]:
    objs = {
        "portal_vs": {"class": "Service_HTTPS", "virtualAddresses": [lib.VIP], "virtualPort": 443, "pool": "portal_pool", "snat": "auto", "redirect80": False,
                      "serverTLS": "portal_tls", "profileAccess": {"bigip": "/Common/portal_access"}},
        "portal_pool": lib.http_pool(),
        "portal_tls": {"class": "TLS_Server", "certificates": [{"certificate": "portal_cert"}]},
        "portal_cert": {"class": "Certificate", "certificate": {"bigip": "/Common/default.crt"}, "privateKey": {"bigip": "/Common/default.key"}},
    }
    good = base_objects()
    bad = copy.deepcopy(good)
    change(bad)
    spec = lib._lab(lab_id, tmos, app=APP, broken=objs, fixed=objs, title=title, module="APM", difficulty=difficulty, minutes=minutes, symptom=symptom, hints=hints,
                    root_cause=root_cause, remediation=remediation, provision={"apm": "nominal"}, ram_mb=8192,
                    checks=[{"type": "apm_logon", "target": target, "expected_value": expected, "description": f"{target.split()[0]} can{'' if expected == 'allow' else 'not'} use the portal"}])
    spec["f5_payloads"]["apm_objects"] = bad
    spec["troubleshooting_guide"]["fixed_apm_objects"] = good
    return spec


def _swap(objs: dict[str, Any]) -> None:
    ok, no = objs["portal_auth"]["rules"]
    ok["nextItem"], no["nextItem"] = no["nextItem"], ok["nextItem"]


def _auth_first(objs: dict[str, Any]) -> None:
    objs["portal_start"]["rules"][0]["nextItem"] = "portal_auth"


APPLY = "Save and choose 'Apply Access Policy': changes to a policy do nothing until it is applied."
LOG = "Read /var/log/apm for one failed logon, line by line: it names every item the session passes."


APM_SCENARIOS = [
    lib.Scenario("apm-branch-swapped", lib.Module.APM, lib.Difficulty.BEGINNER, ("branch", "wrong branch"), lambda i, t: _apm_lab(
        i, t, change=_swap, title="Right password, access denied", difficulty="Beginner", minutes=15,
        symptom="Since the access policy was edited nobody gets into the portal. Users type the right password and land on the 'access denied' page at once.",
        hints=["Is the authentication failing, or does something go wrong after it succeeds?", LOG, "Follow the branches of the AD Auth item: where does 'Successful' lead?"],
        root_cause="The two branches of AD Auth are swapped: 'Successful' leads to the Deny ending and the fallback leads on. Everyone with the right password is refused.",
        remediation=["Send the Successful branch of AD Auth to 'Sales Only' and the fallback to Deny.", APPLY])),
    lib.Scenario("apm-group-typo", lib.Module.APM, lib.Difficulty.BEGINNER, ("group", "memberof"), lambda i, t: _apm_lab(
        i, t, change=lambda o: o["portal_query"]["rules"][0].update(expression=_group(SALES.replace("OU=Groups", "OU=Group"))), title="Sales team locked out of the portal", difficulty="Beginner", minutes=20,
        symptom="Members of the Sales group log on and are told access is denied. The directory team confirms that they are in the group and their passwords work.",
        hints=["Authentication works, so look at what the policy checks next.", LOG, "Compare the group name in the branch expression with the memberOf value in the log, letter by letter."],
        root_cause="The branch expression looks for 'OU=Group', and the directory returns 'OU=Groups'. No member matches, so everyone follows the fallback to Deny.",
        remediation=["Correct the group's distinguished name in the expression of 'Sales Only'.", APPLY])),
    lib.Scenario("apm-auth-before-logon", lib.Module.APM, lib.Difficulty.INTERMEDIATE, ("logon page", "empty username"), lambda i, t: _apm_lab(
        i, t, change=_auth_first, title="Portal refuses users before they can log on", difficulty="Intermediate", minutes=25,
        symptom="Users open the portal and see 'access denied' straight away. They are never asked for a user name or password.",
        hints=["A policy runs item by item from Start. Which item should collect the credentials?", LOG, "Where does the branch out of Start lead?"],
        root_cause="Start leads directly to AD Auth, so the logon page is skipped. AD Auth runs without a user name or password and fails for everyone.",
        remediation=["Point the branch out of Start at the Logon Page.", APPLY])),
    lib.Scenario("apm-ad-server-domain", lib.Module.APM, lib.Difficulty.BEGINNER, ("kdc", "ad server", "domain"), lambda i, t: _apm_lab(
        i, t, change=lambda o: o["corp_ad"].update(domain="corp.lab.loca"), title="Every logon fails after the AD server was redefined", difficulty="Beginner", minutes=15,
        symptom="After the Active Directory server object was recreated, no user can log on to the portal. The domain controller is up and other systems use it.",
        hints=["The policy did not change; the object it uses for authentication did.", "Read the error in /var/log/apm: what can the BIG-IP not find?", "Check the domain in the AAA server object against the real one."],
        root_cause="The AAA server's domain is 'corp.lab.loca', with the last letter missing. The BIG-IP finds no Kerberos server for that realm, so authentication fails for everyone.",
        remediation=["Set the domain of corp_ad to corp.lab.local."])),
    lib.Scenario("apm-idle-timeout", lib.Module.APM, lib.Difficulty.BEGINNER, ("timeout", "logged out", "idle"), lambda i, t: _apm_lab(
        i, t, target="alice idle 300", change=lambda o: o["portal_access"].update(inactivityTimeout=60), title="Users are logged out while reading", difficulty="Beginner", minutes=15,
        symptom="Users get into the portal, but after reading a page for a few minutes they have to log on again. The agreed idle time is 15 minutes.",
        hints=["Logging on works; the session does not last. What ends a session?", "Try 'logon alice idle 300' and read the last line in /var/log/apm.", "Look at the timeouts of the access profile. They are in seconds."],
        root_cause="The access profile's inactivity timeout is 60 seconds. Somebody entered it as if it were a small number of minutes, so a session ends after one idle minute.",
        remediation=["Set the inactivity timeout of portal_access to 900 seconds."])),
    lib.Scenario("apm-open-to-all", lib.Module.APM, lib.Difficulty.INTERMEDIATE, ("contractor", "too much access"), lambda i, t: _apm_lab(
        i, t, target="carol", expected="deny", change=lambda o: o["portal_query"]["rules"][1].update(nextItem="portal_assign"), title="Contractors can open the sales portal", difficulty="Intermediate", minutes=25,
        symptom="An audit found that carol, a contractor who is not in the Sales group, can open the sales portal. The policy is meant to let in Sales only.",
        hints=["Nothing fails here: someone is allowed in who should not be. Which item decides who may pass?", "Compare 'logon alice' and 'logon carol' in /var/log/apm.", "Follow the fallback branch of 'Sales Only'."],
        root_cause="The fallback branch of 'Sales Only' leads to the webtop, the same as the Sales branch. The check runs, but its result changes nothing, so every user with a valid password gets in.",
        remediation=["Point the fallback branch of 'Sales Only' at Deny.", APPLY])),
]


APM_SCENARIOS += [
    lib.Scenario("apm-dc-address", lib.Module.APM, lib.Difficulty.BEGINNER, ("domain controller", "dc migration"), lambda i, t: _apm_lab(
        i, t, change=lambda o: o["corp_ad"].update(domainController="10.1.20.55"), title="Logons fail after the domain controller moved", difficulty="Beginner", minutes=15,
        symptom=f"The domain controller was migrated to {DC} at the weekend. Since Monday nobody can log on to the portal, while desktops log on fine.",
        hints=["The policy did not change; the server it authenticates against did.", "Read the AD error in /var/log/apm.", "Compare the domain controller in the AAA server object with the new address."],
        root_cause=f"The AAA server object still points at the old domain controller 10.1.20.55. The BIG-IP cannot reach a KDC there, so every authentication fails.",
        remediation=[f"Set the domain controller of corp_ad to {DC}."])),
    lib.Scenario("apm-wrong-group", lib.Module.APM, lib.Difficulty.INTERMEDIATE, ("copied policy", "wrong group"), lambda i, t: _apm_lab(
        i, t, change=lambda o: o["portal_query"]["rules"][0].update(expression=_group(VPN)), title="Sales locked out, contractors let in", difficulty="Intermediate", minutes=20,
        symptom="The group check was copied from the contractor VPN policy. Since then Sales users are refused and the contractor carol can open the sales portal.",
        hints=["Two users get the opposite of what they should. What decides who passes?", "Compare 'logon alice' and 'logon carol' in /var/log/apm.", "Which group does the Sales branch of 'Sales Only' test for?"],
        root_cause="The Sales branch still tests for the Contractors group it was copied from. Contractors match and get the webtop; Sales users fall through to Deny.",
        remediation=["Change the expression of the Sales branch to the Sales group's distinguished name.", APPLY])),
    lib.Scenario("apm-auth-mode-query", lib.Module.APM, lib.Difficulty.INTERMEDIATE, ("query mode", "ad auth"), lambda i, t: _apm_lab(
        i, t, change=lambda o: o["portal_auth"].update(mode="query"), title="AD lookup works, nobody gets authenticated", difficulty="Intermediate", minutes=25,
        symptom="The APM log shows successful AD lookups for every user, yet every logon ends on 'access denied' straight after the password is entered.",
        hints=["A lookup and a password check are two different things.", LOG, "Check the type of the AD Auth item: does it authenticate or only query?"],
        root_cause="The AD Auth item was switched to query mode. It looks the user up but never checks the password, so the 'Successful' branch, which tests the authentication result, never matches.",
        remediation=["Set the AD Auth item back to authentication mode.", APPLY])),
    lib.Scenario("apm-profile-policy", lib.Module.APM, lib.Difficulty.BEGINNER, ("access profile", "policy version"), lambda i, t: _apm_lab(
        i, t, change=lambda o: o["portal_access"].update(accessPolicy="portal_policy_v2"), title="Portal denies everyone after a policy rollout", difficulty="Beginner", minutes=15,
        symptom="A new version of the access policy was rolled out. Every user now gets 'access denied' at once; the log shows a new session and nothing else.",
        hints=["The session starts and no item runs. Which policy is the profile using?", "Run 'tmsh list apm profile access portal_access access-policy'.", "Does the policy the profile names exist?"],
        root_cause="The access profile points at 'portal_policy_v2', which was never created. With no policy to run, every session is denied.",
        remediation=["Point portal_access at portal_policy.", APPLY])),
    lib.Scenario("apm-auth-expression", lib.Module.APM, lib.Difficulty.INTERMEDIATE, ("expression", "authresult"), lambda i, t: _apm_lab(
        i, t, change=lambda o: o["portal_auth"]["rules"][0].update(expression=OK_AUTH.replace("== 1", "== 0")), title="Correct passwords lead to access denied", difficulty="Intermediate", minutes=20,
        symptom="Users with the right password are refused. The APM log even says their authentication was successful.",
        hints=["Authentication succeeds, so look at the branch that should follow it.", LOG, "Read the expression of the 'Successful' branch of AD Auth."],
        root_cause="The 'Successful' branch tests authresult == 0, which is the failure value. A successful logon never matches it and takes the fallback to Deny.",
        remediation=["Change the expression of the Successful branch to authresult == 1.", APPLY])),
]
