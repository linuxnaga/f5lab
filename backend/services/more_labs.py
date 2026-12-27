"""More built-in DNS, WAF and AFM labs, and labs with several faults at once.

Imported by scenario_library, which has the shared building blocks.
"""

from __future__ import annotations

import copy
import random
from typing import Any

from models.lab_spec import BACKEND_IP
from services import scenario_library as lib

B, I, E = lib.Difficulty.BEGINNER, lib.Difficulty.INTERMEDIATE, lib.Difficulty.EXPERT
REPOST = "Re-POST the corrected AS3 declaration."
DIG = f"Run 'dig @{lib.DNS_VIP} app.lab.local' from client1."


def _own(app: str, name: str) -> str:
    return f"/{lib.TENANT}/{app}/{name}"


def _vs_check(app: str, expected: str, description: str) -> dict[str, Any]:
    return {"type": "icontrol_rest", "target": f"/mgmt/tm/ltm/virtual/~{lib.TENANT}~{app}~resolver_vs", "expected_value": expected, "description": description}


# ---------------------------------------------------------------------- DNS
def _dns_no_return(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Return_App"
    spec = lib._dns_lab(
        lab_id, tmos, app=app, broken=lib._dns_objects(snat="none"), fixed=lib._dns_objects(),
        title="DNS queries go out and answers never come back", difficulty="Intermediate", minutes=30,
        symptom=f"The resolver pool is green and the DNS VIP {lib.DNS_VIP} shows hits, but every client lookup times out. The resolver's own log shows the queries arriving.",
        hints=["The query reaches the resolver. So where does the answer go?", "Run 'tcpdump -ni internal udp port 53' on the BIG-IP: which source address does the resolver see?",
               "The resolver has no route to the client network. What could make it answer the BIG-IP instead?"],
        root_cause=f"Source address translation is off, so the resolver sees the client's own address. {BACKEND_IP} has no route to the client network, and its answers are lost.",
        remediation=["Set snat to auto on resolver_vs (or give the resolver a route through the BIG-IP).", REPOST, DIG],
        checks=[_vs_check(app, "sourceAddressTranslation.type=automap", "DNS queries leave from the BIG-IP's address")],
    )
    spec["nodes"][-1]["gateway"] = None
    return spec


def _dns_vs_disabled(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Off_App"
    return lib._dns_lab(
        lab_id, tmos, app=app, broken=lib._dns_objects(enable=False), fixed=lib._dns_objects(),
        title="Name resolution gone after a failover test", difficulty="Beginner", minutes=10,
        symptom=f"Since last night's failover test no client can resolve names through {lib.DNS_VIP}. The resolver pool is green.",
        hints=["The pool is fine, so start at the listener.", f"Run 'tmsh show ltm virtual {_own(app, 'resolver_vs')}' and read its State.", "Somebody switched something off for the test. What was not switched on again?"],
        root_cause="The DNS virtual server was disabled for the test and never enabled again, so the BIG-IP ignores queries to it.",
        remediation=["Enable resolver_vs.", REPOST, DIG], checks=[_vs_check(app, "enabled=true", "The DNS listener is enabled")],
    )


def _dns_alias_port(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_AliasPort_App"
    return lib._dns_lab(
        lab_id, tmos, app=app, broken=lib._dns_objects({"targetPort": 5353}), fixed=lib._dns_objects(),
        title="Resolver red although it answers every query", difficulty="Beginner", minutes=20,
        symptom=f"The DNS VIP {lib.DNS_VIP} is down and its only member is red. 'dig @{BACKEND_IP} app.lab.local' from the BIG-IP answers immediately.",
        hints=["Real queries work, so the health check must ask something else.", "Run 'tcpdump -ni internal host 10.1.20.10 and udp' and look at the port the probes go to.", "Check the monitor's destination: does it override the member's port?"],
        root_cause="The monitor has an alias port of 5353, so it probes a port nobody listens on instead of the member's port 53.",
        remediation=["Remove the alias port from resolver_monitor.", REPOST, DIG], checks=[lib._member_available(app)],
    )


def _dns_tcp_vlan(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_TcpVlan_App"

    def objs(limited: bool) -> dict[str, Any]:
        tcp: dict[str, Any] = {"class": "Service_TCP", "virtualAddresses": [lib.DNS_VIP], "virtualPort": 53, "pool": "resolver_pool", "snat": "auto"}
        if limited:
            tcp["allowVlans"] = [{"bigip": "/Common/internal"}]
        return {**lib._dns_objects(), "resolver_tcp_vs": tcp}

    return lib._dns_lab(
        lab_id, tmos, app=app, broken=objs(True), fixed=objs(False),
        title="Zone transfers and long answers time out for clients", difficulty="Intermediate", minutes=25,
        symptom=f"Normal lookups through {lib.DNS_VIP} work. Long answers, which are retried over TCP, time out for clients but work from the server network.",
        hints=["UDP works and TCP does not, so compare the two listeners.", "Try 'dig +tcp' from client1 and from the BIG-IP.", f"Run 'tmsh list ltm virtual {_own(app, 'resolver_tcp_vs')} vlans'."],
        root_cause="The TCP listener is enabled only on the internal VLAN. Clients arrive on external, so their TCP queries match no listener.",
        remediation=["Remove the VLAN restriction from resolver_tcp_vs.", REPOST, f"Run 'dig +tcp @{lib.DNS_VIP} app.lab.local' from client1."],
        checks=[{"type": "tcp_connect", "target": f"{lib.DNS_VIP}:53", "expected_value": "open", "description": "DNS over TCP reaches the VIP", "source_node": "client1"}],
    )


# ---------------------------------------------------------------------- WAF
FIND = "Find the request by its support ID and read the violation."


def _waf_param_type(lab_id: str, tmos: str) -> dict[str, Any]:
    def param(kind: str) -> dict[str, Any]:
        return {**lib._block("VIOL_PARAMETER_DATA_TYPE"), "parameters": [{"name": "ref", "type": "explicit", "valueType": "user-input", "dataType": kind}]}

    url = f"http://{lib.VIP}/?ref=AB12"
    return lib._waf_lab(
        lab_id, tmos, app="Orders_WAF_App", broken_policy=param("integer"), fixed_policy=param("alpha-numeric"),
        title="New order references rejected", difficulty="Beginner", minutes=20,
        symptom=f"Order references changed from numbers to a form such as AB12. Since then {url} shows the 'Request Rejected' page, while old references still open.",
        hints=["Old and new references differ in one way. What would a policy dislike about the new ones?", FIND, "Which data type does the policy expect for 'ref'?"],
        root_cause="The policy defines the parameter 'ref' as an integer. The new references contain letters, which raises 'Illegal parameter data type', and that violation blocks.",
        remediation=["Set the data type of 'ref' to alpha-numeric.", REPOST, f"Request {url} from client1."], checks=[lib.http_check(url=url, description="New order references pass the WAF")],
    )


def _waf_query_length(lab_id: str, tmos: str) -> dict[str, Any]:
    def limit(n: int) -> dict[str, Any]:
        return {**lib._block("VIOL_QUERY_STRING_LENGTH"), "filetypes": [{"name": "no_ext", "type": "explicit", "allowed": True, "checkQueryStringLength": True, "queryStringLength": n}]}

    url = f"http://{lib.VIP}/?from=2026-01-01&to=2026-12-31&region=emea&sort=amount"
    return lib._waf_lab(
        lab_id, tmos, app="Filter_WAF_App", broken_policy=limit(30), fixed_policy=limit(1024),
        title="Reports with several filters are blocked", difficulty="Intermediate", minutes=25,
        symptom="Reports open with one filter. With three or four filters, users get the 'Request Rejected' page. The values themselves are ordinary dates and words.",
        hints=["Each filter works on its own, so the content is not the problem.", FIND, "What grows with every filter? Look for a length limit on the file type."],
        root_cause="The policy allows query strings of at most 30 characters for this file type. Several filters together are longer, and 'Illegal query string length' blocks.",
        remediation=["Raise the query string length of the file type.", REPOST, "Open a report with all filters from client1."], checks=[lib.http_check(url=url, description="A report with four filters opens")],
    )


def _waf_mandatory_param(lab_id: str, tmos: str) -> dict[str, Any]:
    def param(must: bool) -> dict[str, Any]:
        return {**lib._block("VIOL_MANDATORY_PARAMETER"), "parameters": [{"name": "lang", "type": "explicit", "valueType": "user-input", "mandatory": must}]}

    return lib._waf_lab(
        lab_id, tmos, app="Lang_WAF_App", broken_policy=param(True), fixed_policy=param(False),
        title="Home page blocked, language links work", difficulty="Intermediate", minutes=25,
        symptom=f"http://{lib.VIP}/ shows the 'Request Rejected' page. Links that end in ?lang=en or ?lang=de open normally.",
        hints=["What does a working link have that the home page does not?", FIND, "Can a policy insist that a parameter is there?"],
        root_cause="The parameter 'lang' is mandatory in the policy. The home page is requested without it, which raises 'Mandatory parameter is missing' and blocks.",
        remediation=["Make the parameter 'lang' optional.", REPOST, "Open the home page from client1."], checks=[lib.http_check()],
    )


def _waf_url_typo(lab_id: str, tmos: str) -> dict[str, Any]:
    def urls(name: str) -> dict[str, Any]:
        return {**lib._block("VIOL_URL"), "urls": [{"name": "*", "type": "wildcard", "protocol": "http", "method": "*", "$action": "delete"},
                                                    {"name": "/", "type": "explicit", "protocol": "http", "method": "*"}, {"name": name, "type": "wildcard", "protocol": "http", "method": "*"}]}

    url = f"http://{lib.VIP}/invoices/latest"
    return lib._waf_lab(
        lab_id, tmos, app="Billing_WAF_App", broken_policy=urls("/invoice/*"), fixed_policy=urls("/invoices/*"),
        title="Invoices blocked although they are on the list", difficulty="Beginner", minutes=15,
        symptom=f"{url} shows the 'Request Rejected' page. The security team says invoices were added to the list of allowed URLs last week.",
        hints=["The list is used, so compare it closely with what the browser asks for.", FIND, "Read the wildcard URL in the policy letter by letter."],
        root_cause="The allowed URL is '/invoice/*' and the application uses '/invoices/...'. The request matches nothing on the list, and 'Illegal URL' blocks.",
        remediation=["Change the allowed URL to '/invoices/*'.", REPOST, f"Request {url} from client1."], checks=[lib.http_check(url=url, description="Invoices pass the WAF")],
        backend_fault_cmd="mkdir -p /usr/share/nginx/html/invoices && echo ok > /usr/share/nginx/html/invoices/latest",
    )


# ---------------------------------------------------------------------- AFM
def _lists(addresses: list[str], ports: list[str] | None = None, **extra: Any) -> dict[str, Any]:
    return {"client_net": {"class": "Firewall_Address_List", "addresses": addresses}, "web_ports": {"class": "Firewall_Port_List", "ports": ports or ["80"]}, **extra}


COUNT = "Run 'tmsh show security firewall policy' while a client connects and see which rule counts."


def _afm_small_mask(lab_id: str, tmos: str) -> dict[str, Any]:
    return lib._afm_lab(
        lab_id, tmos, app="Mask_Fw_App", broken_rules=[lib.ALLOW_WEB, lib.DROP_ALL], fixed_rules=[lib.ALLOW_WEB, lib.DROP_ALL],
        lists=_lists(["10.1.10.0/29"]), fixed_lists=_lists([lib.EXTERNAL_SUBNET]), title="Only a few machines can reach the site", difficulty="Beginner", minutes=15,
        symptom=f"http://{lib.VIP}/ works from a handful of machines with low addresses and times out from every other client, although the whole client network is meant to be allowed.",
        hints=["Some clients work, so what separates them from the rest is their address.", COUNT, "How many addresses does the network in client_net contain?"],
        root_cause="client_net holds 10.1.10.0/29, which covers only .0 to .7. Clients with higher addresses match no allow rule and are dropped.",
        remediation=["Change client_net to 10.1.10.0/24.", REPOST, "Curl the VIP from client1."])


def _afm_range(lab_id: str, tmos: str) -> dict[str, Any]:
    return lib._afm_lab(
        lab_id, tmos, app="Scope_Fw_App", broken_rules=[lib.ALLOW_WEB, lib.DROP_ALL], fixed_rules=[lib.ALLOW_WEB, lib.DROP_ALL],
        lists=_lists(["10.1.10.20-10.1.10.200"]), fixed_lists=_lists(["10.1.10.10-10.1.10.200"]), title="Clients lost access when the DHCP range grew", difficulty="Beginner", minutes=15,
        symptom=f"The DHCP range now starts at 10.1.10.10 instead of 10.1.10.20. Clients with the new addresses time out on http://{lib.VIP}/.",
        hints=["The affected clients have one thing in common: new addresses.", COUNT, "Compare the range in client_net with the DHCP range."],
        root_cause="client_net still holds the old range 10.1.10.20-10.1.10.200. Clients below .20 match no allow rule and are dropped.",
        remediation=["Start the range in client_net at 10.1.10.10.", REPOST, "Curl the VIP from client1."])


def _afm_swapped(lab_id: str, tmos: str) -> dict[str, Any]:
    vip = {"web_vip": {"class": "Firewall_Address_List", "addresses": [lib.VIP]}}
    right = {"name": "allow_web", "action": "accept", "protocol": "tcp", "source": {"addressLists": [{"use": "client_net"}]}, "destination": {"addressLists": [{"use": "web_vip"}], "portLists": [{"use": "web_ports"}]}}
    wrong = {**right, "source": {"addressLists": [{"use": "web_vip"}]}, "destination": {"addressLists": [{"use": "client_net"}], "portLists": [{"use": "web_ports"}]}}
    lists = _lists([lib.EXTERNAL_SUBNET], **vip)
    return lib._afm_lab(
        lab_id, tmos, app="Swap_Fw_App", broken_rules=[wrong, lib.DROP_ALL], fixed_rules=[right, lib.DROP_ALL], lists=lists, title="Allow rule that never counts", difficulty="Intermediate", minutes=20,
        symptom=f"Clients time out on http://{lib.VIP}/. The rule that allows them has the right networks and port in it, yet its counter stays at zero.",
        hints=["A counter at zero means that no packet looks like the rule describes.", COUNT, "Write down the source and destination of a client's first packet and hold them against the rule."],
        root_cause="Source and destination are the wrong way round in allow_web: it matches traffic from the VIP to the clients. Client packets fall through to the drop rule.",
        remediation=["Swap source and destination in allow_web.", REPOST, "Curl the VIP and watch the counter of allow_web."])


def _afm_deny_port(lab_id: str, tmos: str) -> dict[str, Any]:
    deny = {"name": "deny_admin_ports", "action": "drop", "protocol": "tcp", "destination": {"portLists": [{"use": "admin_ports"}]}}
    rules = [deny, lib.ALLOW_WEB, lib.DROP_ALL]

    def lists(ports: list[str]) -> dict[str, Any]:
        return _lists([lib.EXTERNAL_SUBNET], admin_ports={"class": "Firewall_Port_List", "ports": ports})

    return lib._afm_lab(
        lab_id, tmos, app="Admin_Fw_App", broken_rules=rules, fixed_rules=rules, lists=lists(["22-443"]), fixed_lists=lists(["22", "443"]),
        title="Site down after admin ports were closed", difficulty="Intermediate", minutes=20,
        symptom=f"A rule was added to close the admin ports 22 and 443 on the VIP. Since then http://{lib.VIP}/ on port 80 times out too.",
        hints=["The rule that allows the web did not change. Which rule sees the packet first?", COUNT, "Read the entries of admin_ports carefully: is it a list or a range?"],
        root_cause="admin_ports holds the range 22-443 instead of the two ports 22 and 443. Port 80 lies inside the range, so the new rule drops web traffic before the allow rule sees it.",
        remediation=["Replace the range in admin_ports with the two ports 22 and 443.", REPOST, "Curl the VIP from client1."])


# ---------------------------------------------------------------------- several faults at once
def _multi(lab_id: str, tmos: str, count: int) -> dict[str, Any]:
    """Faults on different objects of one HTTPS application, picked by the lab id: each build differs."""
    from services.own_config import APP as OWN, FAULT_INDEX, Source

    src = Source(name="/Common/webshop_vs", service="Service_HTTPS", port=443, vs="webshop_vs", pool="webshop_pool", objects={
        "webshop_tls": {"class": "TLS_Server", "certificates": [{"certificate": "webshop_cert"}], "tls1_2Enabled": True},
        "webshop_cert": {"class": "Certificate", "certificate": {"bigip": "/Common/default.crt"}, "privateKey": {"bigip": "/Common/default.key"}},
        "webshop_monitor": {"class": "Monitor", "monitorType": "http", "send": "GET / HTTP/1.1\r\nHost: shop.lab.local\r\nConnection: close\r\n\r\n", "receive": "200 OK", "interval": 5, "timeout": 16},
        "webshop_pool": lib.http_pool(monitor={"use": "webshop_monitor"}),
        "webshop_vs": {"class": "Service_HTTPS", "virtualAddresses": [lib.VIP], "virtualPort": 443, "pool": "webshop_pool", "snat": "auto", "serverTLS": "webshop_tls", "redirect80": False},
    })
    # One choice per object, so that no fault hides another one in the same setting.
    places = [["vs-disabled", "vs-vlan", "vs-port"], ["member-port", "members-disabled"], ["monitor-send", "monitor-receive"], ["ciphers"]]
    rng = random.Random(lab_id)  # noqa: S311  (variety, not secrecy)
    faults = [FAULT_INDEX[rng.choice(p)] for p in rng.sample(places, count)]
    broken = copy.deepcopy(src.objects)
    for f in faults:
        f.break_it(src, broken)
    url = f"https://{lib.VIP}/"
    words = {2: "two", 3: "three"}[count]
    return lib._lab(
        lab_id, tmos, app=OWN, broken=broken, fixed=src.objects, title=f"Webshop down after a busy weekend: {words} faults", module="LTM",
        difficulty="Expert" if count > 2 else "Intermediate", minutes=20 * count,
        symptom=(f"Several people worked on the webshop over the weekend, and none of them wrote down what they changed. {url} is down. "
                 f"There are {words} separate faults: the site works again only when all of them are fixed."),
        hints=["Work along the path of a request: virtual server, TLS, pool, members, monitor. Note every fault and do not stop at the first.",
               "Look at: " + "; ".join(f.hints(src)[0] for f in faults), "Look closely at: " + "; ".join(f.hints(src)[-1] for f in faults)],
        root_cause=" ".join(f"{i}. {f.cause(src)}" for i, f in enumerate(faults, 1)), remediation=[f.fix(src) for f in faults] + [f"Open {url} from client1."],
        checks=[lib.http_check(url=url, description="The webshop answers over HTTPS")],
    )


MORE_SCENARIOS = [
    lib.Scenario("dns-no-return", lib.Module.DNS, I, ("snat", "answers never", "return path"), _dns_no_return),
    lib.Scenario("dns-vs-disabled", lib.Module.DNS, B, ("disabled listener", "failover test"), _dns_vs_disabled),
    lib.Scenario("dns-alias-port", lib.Module.DNS, B, ("alias port",), _dns_alias_port),
    lib.Scenario("dns-tcp-vlan", lib.Module.DNS, I, ("zone transfer", "tcp times out"), _dns_tcp_vlan),
    lib.Scenario("waf-param-type", lib.Module.ASM_WAF, B, ("data type", "integer"), _waf_param_type),
    lib.Scenario("waf-query-length", lib.Module.ASM_WAF, I, ("query string", "filters"), _waf_query_length),
    lib.Scenario("waf-mandatory-param", lib.Module.ASM_WAF, I, ("mandatory",), _waf_mandatory_param),
    lib.Scenario("waf-url-typo", lib.Module.ASM_WAF, B, ("invoices", "allowed url"), _waf_url_typo),
    lib.Scenario("afm-small-mask", lib.Module.AFM, B, ("/29", "netmask"), _afm_small_mask),
    lib.Scenario("afm-address-range", lib.Module.AFM, B, ("dhcp", "address range"), _afm_range),
    lib.Scenario("afm-swapped", lib.Module.AFM, I, ("source and destination", "never counts"), _afm_swapped),
    lib.Scenario("afm-deny-range", lib.Module.AFM, I, ("admin ports",), _afm_deny_port),
    lib.Scenario("multi-two", lib.Module.LTM, I, ("two faults",), lambda i, t: _multi(i, t, 2)),
    lib.Scenario("multi-three", lib.Module.LTM, E, ("three faults", "several faults"), lambda i, t: _multi(i, t, 3)),
]


# ---------------------------------------------------------------------- round 3
def _ltm_monitor_path(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Health_App"

    def mon(path: str) -> dict[str, Any]:
        return {"class": "Monitor", "monitorType": "http", "send": f"GET {path} HTTP/1.1\r\nHost: app.lab.local\r\nConnection: close\r\n\r\n",
                "receive": "200 OK", "interval": 5, "timeout": 16}

    broken = lib._simple_http(app, "health")
    broken["health_pool"]["monitors"] = [{"use": "health_monitor"}]
    broken["health_monitor"] = mon("/healthz")
    fixed = copy.deepcopy(broken)
    fixed["health_monitor"] = mon("/health.html")
    return lib._lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed, title="Health check copied from Kubernetes takes the pool down", module="LTM",
        difficulty="Beginner", minutes=20,
        symptom=f"The team reused the health check path from their Kubernetes deployment. Since then http://{lib.VIP}/ resets every connection, and the server is fine.",
        hints=["The server answers browsers, so look at what the monitor asks for.", f"Run the monitor's request by hand from the BIG-IP: curl -i http://{BACKEND_IP}/healthz.",
               "Compare the path in the monitor's send string with the pages the server really has."],
        root_cause="The monitor requests /healthz, which does not exist on this server. It answers 404, the receive string '200 OK' never matches, and the only member is marked down.",
        remediation=["Change the monitor's send string to request /health.html.", REPOST, "Curl the VIP from client1."],
        checks=[lib.http_check()],
        backend_fault_cmd="echo '<html><body>OK</body></html>' > /usr/share/nginx/html/health.html",
    )


def _ltm_https_redirect(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Wiki_App"
    rule = "# Security baseline: force HTTPS\nwhen HTTP_REQUEST {\n    HTTP::redirect \"https://[HTTP::host][HTTP::uri]\"\n}\n"
    broken = lib._simple_http(app, "wiki", iRules=["force_https"])
    broken["force_https"] = {"class": "iRule", "iRule": rule}
    fixed = copy.deepcopy(broken)
    del fixed["wiki_vs"]["iRules"]
    return lib._lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed, title="Wiki sends users to a site that refuses them", module="LTM",
        difficulty="Beginner", minutes=15,
        symptom=f"After the security baseline was applied, browsers opening http://{lib.VIP}/ are sent to https://{lib.VIP}/ and get 'connection refused'.",
        hints=["Follow the redirect. Does anything listen where it points?", f"Run 'curl -I http://{lib.VIP}/' from client1, then 'tmsh list ltm virtual destination'.",
               "Read the iRule attached to wiki_vs and ask whether this application has an HTTPS virtual server."],
        root_cause="A baseline iRule redirects every request to HTTPS, but the wiki has no HTTPS virtual server. Users are sent to port 443, where nothing listens.",
        remediation=["Detach force_https from wiki_vs (or build an HTTPS virtual server before redirecting).", REPOST, "Curl the VIP from client1 and expect 200."],
        checks=[lib.http_check()],
    )


def _ltm_irule_admin(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Intra2_App"

    def rule(prefix: str) -> str:
        return f"# Keep the admin area off the public VIP\nwhen HTTP_REQUEST {{\n    if {{ [HTTP::uri] starts_with \"{prefix}\" }} {{\n        HTTP::respond 403 content \"Forbidden\"\n    }}\n}}\n"

    broken = lib._simple_http(app, "intra2", iRules=["block_admin"])
    broken["block_admin"] = {"class": "iRule", "iRule": rule("/")}
    fixed = copy.deepcopy(broken)
    fixed["block_admin"]["iRule"] = rule("/admin")
    return lib._lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed, title="Rule to hide the admin area blocks the whole site", module="LTM",
        difficulty="Intermediate", minutes=20,
        symptom=f"An iRule was added to keep /admin off the public VIP. Now every page on http://{lib.VIP}/ returns 403 Forbidden.",
        hints=["The 403 comes from the BIG-IP, not the server. Which iRule answers?", f"Run 'tmsh list ltm rule /{lib.TENANT}/{app}/block_admin'.",
               "Read the URI prefix the rule compares against."],
        root_cause="The rule compares the URI with the prefix '/' instead of '/admin'. Every URI starts with '/', so every request is answered with 403.",
        remediation=["Change the prefix in block_admin to /admin.", REPOST, "Curl the VIP from client1 and expect 200."],
        checks=[lib.http_check(), lib.http_check(url=f"http://{lib.VIP}/admin/", expected="403", description="The admin area stays blocked")],
    )


def _dns_http_monitor(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Tmpl_App"
    broken = lib._dns_objects()
    broken["resolver_pool"]["monitors"] = ["http"]
    del broken["resolver_monitor"]
    fixed = lib._dns_objects()
    return lib._dns_lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed, title="Resolver pool built from the web template stays red", difficulty="Beginner", minutes=15,
        symptom=f"A new DNS pool was cloned from the standard web pool template. The resolver answers queries, but the pool is red and {lib.DNS_VIP} does not answer.",
        hints=["Which health check runs against a DNS server here?", f"Run 'tmsh list ltm pool /{lib.TENANT}/{app}/resolver_pool monitor'.", "Ask whether a resolver can answer an HTTP request."],
        root_cause="The pool kept the web template's http monitor. The resolver does not speak HTTP, so every probe times out and the member is marked down.",
        remediation=["Replace the http monitor with a dns monitor for app.lab.local.", REPOST, DIG],
        checks=[lib._member_available(app)],
    )


def _dns_member_disabled(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Patch_App"
    broken = lib._dns_objects()
    broken["resolver_pool"]["members"][0]["adminState"] = "disable"
    fixed = lib._dns_objects()
    fixed["resolver_pool"]["members"][0]["adminState"] = "enable"
    return lib._dns_lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed, title="DNS VIP silent after resolver patching", difficulty="Beginner", minutes=10,
        symptom=f"The resolver was patched last night and is healthy again; its monitor is green. Clients still get no answers from {lib.DNS_VIP}.",
        hints=["Green and usable are not the same thing on a BIG-IP.", f"Run 'tmsh show ltm pool /{lib.TENANT}/{app}/resolver_pool members field-fmt'.", "Check the member's enabled state."],
        root_cause="The resolver was disabled in the pool for patching and never re-enabled. A disabled member passes its monitor but gets no new queries.",
        remediation=["Set the member's adminState back to enable.", REPOST, DIG],
        checks=[{"type": "icontrol_rest", "target": f"/mgmt/tm/ltm/pool/~{lib.TENANT}~{app}~resolver_pool/members/~{lib.TENANT}~{BACKEND_IP}:53",
                 "expected_value": "session=monitor-enabled", "description": "Resolver member is enabled and monitored"}],
    )


def _waf_url_case(lab_id: str, tmos: str) -> dict[str, Any]:
    def urls(name: str) -> dict[str, Any]:
        return {**lib._block("VIOL_URL"), "urls": [
            {"name": "*", "type": "wildcard", "protocol": "http", "method": "*", "$action": "delete"},
            {"name": "/", "type": "explicit", "protocol": "http", "method": "*"},
            {"name": name, "type": "wildcard", "protocol": "http", "method": "*"},
        ]}

    url = f"http://{lib.VIP}/api/v2/status.json"
    return lib._waf_lab(
        lab_id, tmos, app="Api2_WAF_App", broken_policy=urls("/API/*"), fixed_policy=urls("/api/*"),
        title="API allowed in the policy, still blocked", difficulty="Intermediate", minutes=20,
        symptom=f"The policy has an allowed URL for the API, yet {url} returns the 'Request Rejected' page. The home page works.",
        hints=[FIND, "List the allowed URLs and compare them with the blocked path character by character.", "Is this policy case-sensitive?"],
        root_cause="The allowed wildcard was entered as /API/*. The policy is case-sensitive and the application uses /api/, so the path matches no allowed URL and raises 'Illegal URL'.",
        remediation=["Change the wildcard to /api/*.", REPOST, f"Request {url} from client1."],
        checks=[lib.http_check(url=url, description="API calls pass the WAF")],
        backend_fault_cmd="mkdir -p /usr/share/nginx/html/api/v2 && echo '{\"ok\": true}' > /usr/share/nginx/html/api/v2/status.json",
    )


def _afm_cloned_action(lab_id: str, tmos: str) -> dict[str, Any]:
    wrong = dict(lib.ALLOW_WEB, action="drop")
    return lib._afm_lab(
        lab_id, tmos, app="Clone_Fw_App", broken_rules=[wrong, lib.DROP_ALL], fixed_rules=[lib.ALLOW_WEB, lib.DROP_ALL],
        title="New allow rule counts hits and still blocks", difficulty="Beginner", minutes=15,
        symptom=f"An 'allow_web' rule was cloned from an existing rule. Its hit counter goes up with every attempt, and clients still time out on http://{lib.VIP}/.",
        hints=["The rule matches, so the question is what it does with a match.", "Run 'tmsh list security firewall rule-list' and read every field of allow_web.", "Check the action of allow_web."],
        root_cause="The rule was cloned from a drop rule and kept action 'drop'. It matches the web traffic exactly as intended and drops it.",
        remediation=["Set the action of allow_web to accept.", REPOST, "Curl the VIP from client1."],
    )


MORE_SCENARIOS += [
    lib.Scenario("ltm-monitor-path", lib.Module.LTM, B, ("healthz", "health path", "kubernetes"), _ltm_monitor_path),
    lib.Scenario("ltm-https-redirect", lib.Module.LTM, B, ("redirect", "https", "baseline"), _ltm_https_redirect),
    lib.Scenario("ltm-irule-admin", lib.Module.LTM, I, ("admin", "403", "starts_with"), _ltm_irule_admin),
    lib.Scenario("dns-http-monitor", lib.Module.DNS, B, ("template", "http monitor"), _dns_http_monitor),
    lib.Scenario("dns-member-disabled", lib.Module.DNS, B, ("patching", "disabled member"), _dns_member_disabled),
    lib.Scenario("waf-url-case", lib.Module.ASM_WAF, I, ("case", "uppercase", "api"), _waf_url_case),
    lib.Scenario("afm-cloned-action", lib.Module.AFM, B, ("cloned", "action", "hits but blocks"), _afm_cloned_action),
]
