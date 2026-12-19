"""Curated, pre-validated fault scenarios.

Used by the "template" provider (no LLM key needed), as few-shot reference material for
the LLM prompt, and by the test-suite. Every scenario follows the lab addressing plan
and the fault-design rules embedded in the AI generator prompt.
"""

from __future__ import annotations

import copy
import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Callable

from models.lab_spec import (
    BACKEND_IP,
    DNS_IMAGE,
    LINUX_IMAGE,
    BIGIP_EXTERNAL_SELF_IP,
    BIGIP_INTERNAL_SELF_IP,
    CLIENT_IP,
    EXTERNAL_SUBNET,
    INTERNAL_SUBNET,
    Difficulty,
    GenerationRequest,
    Module,
)

AS3_SCHEMA_VERSION = "3.54.0"
DO_SCHEMA_VERSION = "1.45.0"
VIP = "10.1.10.100"
TENANT = "LabTenant"


def bigip_image(tmos_version: str) -> str:
    return f"vrnetlab/f5_bigip-ve:{tmos_version}"


def base_nodes(tmos_version: str, ram_mb: int = 8192, backend_image: str = LINUX_IMAGE, backend_gateway: str | None = BIGIP_INTERNAL_SELF_IP) -> list[dict[str, Any]]:
    return [
        {
            "id": "client1",
            "role": "client",
            "image": LINUX_IMAGE,
            "vcpu": 1,
            "ram_mb": 512,
            "mgmt_ip": "172.20.20.10",
            "data_ip": CLIENT_IP,
            "gateway": BIGIP_EXTERNAL_SELF_IP,
        },
        {
            "id": "bigip1",
            "role": "f5_bigip",
            "image": bigip_image(tmos_version),
            "vcpu": 2,
            "ram_mb": ram_mb,
            "mgmt_ip": "172.20.20.5",
            "data_ip": None,
            "gateway": None,
        },
        {
            "id": "backend1",
            "role": "backend",
            "image": backend_image,
            "vcpu": 1,
            "ram_mb": 512,
            "mgmt_ip": "172.20.20.20",
            "data_ip": BACKEND_IP,
            "gateway": backend_gateway,
        },
    ]


def base_links(internal_impairment: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    return [
        {"endpoints": ["client1:eth1", "bigip1:1.1"], "subnet": EXTERNAL_SUBNET, "vlan_name": "external", "impairment": None},
        {"endpoints": ["bigip1:1.2", "backend1:eth1"], "subnet": INTERNAL_SUBNET, "vlan_name": "internal", "impairment": internal_impairment},
    ]


def base_do(provision: dict[str, str] | None = None) -> dict[str, Any]:
    prov = {"class": "Provision", "ltm": "nominal"}
    prov.update(provision or {})
    return {
        "schemaVersion": DO_SCHEMA_VERSION,
        "class": "Device",
        "async": True,
        "label": "F5 LabForge onboarding",
        "Common": {
            "class": "Tenant",
            "mySystem": {"class": "System", "hostname": "bigip1.lab.local", "autoPhonehome": False},
            "myDns": {"class": "DNS", "nameServers": ["8.8.8.8", "1.1.1.1"], "search": ["lab.local"]},
            "myNtp": {"class": "NTP", "servers": ["pool.ntp.org"], "timezone": "UTC"},
            "myProvisioning": prov,
            "external": {"class": "VLAN", "tag": 4094, "mtu": 1500, "interfaces": [{"name": "1.1", "tagged": False}]},
            "internal": {"class": "VLAN", "tag": 4093, "mtu": 1500, "interfaces": [{"name": "1.2", "tagged": False}]},
            "external-self": {
                "class": "SelfIp",
                "address": f"{BIGIP_EXTERNAL_SELF_IP}/24",
                "vlan": "external",
                "allowService": "none",
                "trafficGroup": "traffic-group-local-only",
            },
            "internal-self": {
                "class": "SelfIp",
                "address": f"{BIGIP_INTERNAL_SELF_IP}/24",
                "vlan": "internal",
                "allowService": "default",
                "trafficGroup": "traffic-group-local-only",
            },
        },
    }


def as3_wrap(app_name: str, objects: dict[str, Any], lab_id: str) -> dict[str, Any]:
    app = {"class": "Application"}
    app.update(objects)
    return {
        "class": "AS3",
        "action": "deploy",
        "persist": True,
        "declaration": {
            "class": "ADC",
            "schemaVersion": AS3_SCHEMA_VERSION,
            "id": lab_id,
            "label": "F5 LabForge scenario",
            TENANT: {"class": "Tenant", app_name: app},
        },
    }


def http_pool(port: int = 80, monitor: Any = "http") -> dict[str, Any]:
    return {
        "class": "Pool",
        "loadBalancingMode": "round-robin",
        "monitors": [monitor],
        "members": [{"servicePort": port, "serverAddresses": [BACKEND_IP], "shareNodes": True}],
    }


def http_check(url: str = f"http://{VIP}/", expected: str = "200", description: str = "Client reaches the application through the virtual server") -> dict[str, Any]:
    return {"type": "http_status", "target": url, "expected_value": expected, "description": description, "source_node": "client1"}


@dataclass
class Scenario:
    key: str
    module: Module
    difficulty: Difficulty
    keywords: tuple[str, ...]
    build: Callable[[str, str], dict[str, Any]] = field(repr=False)


# ---------------------------------------------------------------------------
# LTM scenarios
# ---------------------------------------------------------------------------

def _monitor_send_string(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Web_App"
    broken_monitor = {
        "class": "Monitor",
        "monitorType": "http",
        "send": "GET /health HTTP/1.1\r\nHost: app.lab.local\r\nConnection: close\r\n",
        "receive": "200 OK",
        "interval": 5,
        "timeout": 16,
    }
    fixed_monitor = dict(broken_monitor, send="GET /health HTTP/1.1\r\nHost: app.lab.local\r\nConnection: close\r\n\r\n")
    objs = {
        "web_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "web_pool", "snat": "auto"},
        "web_pool": http_pool(monitor={"use": "web_monitor"}),
        "web_monitor": broken_monitor,
    }
    fixed = copy.deepcopy(objs)
    fixed["web_monitor"] = fixed_monitor
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "Health monitor marks a healthy web pool down",
            "module": "LTM",
            "difficulty": "Beginner",
            "symptom_description": (
                f"Users report that http://{VIP}/ resets immediately after the TCP handshake. The application team "
                f"swears the web server on {BACKEND_IP} is up and answering on port 80, and curl from the BIG-IP's "
                "internal Self-IP returns a page instantly."
            ),
            "estimated_minutes": 20,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=4096),
        "links": base_links(),
        "f5_payloads": {
            "do_json": base_do(),
            "as3_json": as3_wrap(app, objs, lab_id),
            "backend_fault_cmd": "mkdir -p /usr/share/nginx/html && echo ok > /usr/share/nginx/html/health",
        },
        "troubleshooting_guide": {
            "progressive_hints": [
                "The virtual server is fine; look at why the pool behind it has no available members. Check /var/log/ltm for monitor status changes.",
                f"Run 'tmsh show ltm pool /{TENANT}/{app}/web_pool members' and then reproduce the monitor by hand from the BIG-IP: printf 'GET /health HTTP/1.1\\r\\nHost: app.lab.local\\r\\nConnection: close\\r\\n' | nc {BACKEND_IP} 80",
                f"Compare the 'send' string of /{TENANT}/{app}/web_monitor with what HTTP/1.1 requires to end the request header block.",
            ],
            "root_cause_explanation": (
                "The custom HTTP monitor's send string ends with a single CRLF. HTTP/1.1 requires an empty line (CRLF CRLF) to "
                "terminate the request headers, so nginx keeps waiting for more headers and never answers. The monitor times out, "
                "the only pool member is marked down, and with no available members the virtual server resets new connections."
            ),
            "remediation_steps": [
                "Edit web_monitor so the send string ends with \\r\\n\\r\\n.",
                "Re-POST the corrected AS3 declaration (or modify the monitor in tmsh).",
                f"Confirm with 'tmsh show ltm pool /{TENANT}/{app}/web_pool members' that 10.1.20.10:80 is up, then curl the VIP from client1.",
            ],
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": [
            http_check(),
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/pool/~{TENANT}~{app}~web_pool/members/~{TENANT}~{BACKEND_IP}:80/stats",
                "expected_value": "status.availabilityState=available",
                "description": "Pool member is marked available by the monitor",
            },
        ],
    }


def _pool_port_mismatch(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Shop_App"
    objs = {
        "shop_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "shop_pool", "snat": "auto"},
        "shop_pool": http_pool(port=8080, monitor="http"),
    }
    fixed = copy.deepcopy(objs)
    fixed["shop_pool"]["members"][0]["servicePort"] = 80
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "New shop VIP never comes up after migration",
            "module": "LTM",
            "difficulty": "Beginner",
            "symptom_description": (
                f"After migrating the shop front end to the BIG-IP, http://{VIP}/ refuses connections. The change ticket says "
                f"the backend {BACKEND_IP} was not touched and other teams can still reach it directly."
            ),
            "estimated_minutes": 15,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=4096),
        "links": base_links(),
        "f5_payloads": {"do_json": base_do(), "as3_json": as3_wrap(app, objs, lab_id), "backend_fault_cmd": None},
        "troubleshooting_guide": {
            "progressive_hints": [
                "Start from the virtual server status and walk back to the pool members. /var/log/ltm records when members go down.",
                f"From the BIG-IP bash prompt try 'curl -sv http://{BACKEND_IP}:8080/' and 'curl -sv http://{BACKEND_IP}/', then compare with 'tmsh list ltm pool /{TENANT}/{app}/shop_pool members'.",
                f"Look at the servicePort of the member in /{TENANT}/{app}/shop_pool versus the port the backend actually listens on.",
            ],
            "root_cause_explanation": (
                "The pool member was declared on port 8080 but the backend web server only listens on port 80. The HTTP monitor "
                "gets a TCP RST, the member is marked down, and the virtual server has no available pool members."
            ),
            "remediation_steps": [
                "Change the pool member servicePort from 8080 to 80.",
                "Re-POST the corrected AS3 declaration.",
                "Verify the member turns green and curl the VIP from client1.",
            ],
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": [
            http_check(),
            {"type": "tcp_connect", "target": f"{VIP}:80", "expected_value": "open", "description": "VIP accepts TCP on port 80", "source_node": "client1"},
        ],
    }


def _ssl_cipher_mismatch(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Secure_App"
    objs = {
        "secure_vs": {
            "class": "Service_HTTPS",
            "virtualAddresses": [VIP],
            "virtualPort": 443,
            "pool": "secure_pool",
            "snat": "auto",
            "serverTLS": "client_tls",
            "redirect80": False,
        },
        "secure_pool": http_pool(),
        "client_tls": {
            "class": "TLS_Server",
            "certificates": [{"certificate": "lab_cert"}],
            "ciphers": "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384",
            "tls1_2Enabled": True,
            "tls1_3Enabled": False,
        },
        "lab_cert": {
            "class": "Certificate",
            "certificate": {"bigip": "/Common/default.crt"},
            "privateKey": {"bigip": "/Common/default.key"},
        },
    }
    fixed = copy.deepcopy(objs)
    fixed["client_tls"]["ciphers"] = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DEFAULT"
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "TLS handshake fails on hardened HTTPS virtual server",
            "module": "LTM",
            "difficulty": "Intermediate",
            "symptom_description": (
                f"Since the security team 'hardened' the HTTPS service, every browser and curl to https://{VIP}/ fails with "
                "'handshake failure' (alert 40). Plain HTTP to the backend still works and the pool is green."
            ),
            "estimated_minutes": 30,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=4096),
        "links": base_links(),
        "f5_payloads": {"do_json": base_do(), "as3_json": as3_wrap(app, objs, lab_id), "backend_fault_cmd": None},
        "troubleshooting_guide": {
            "progressive_hints": [
                "The pool is healthy, so focus on the client side of the TLS conversation: capture on VLAN 1.1 (tcpdump -ni external port 443) and look at the ServerHello or alert.",
                f"From client1 run 'openssl s_client -connect {VIP}:443 -tls1_2' and on the BIG-IP run 'tmm --clientciphers \"<cipher string>\"' with the profile's cipher string.",
                f"Compare the cipher string of client-ssl profile /{TENANT}/{app}/client_tls with the key type of the certificate it serves.",
            ],
            "root_cause_explanation": (
                "The client-ssl profile only allows ECDSA cipher suites, but the certificate/key pair it presents is RSA "
                "(/Common/default.crt). No cipher suite can be negotiated with that key, so the BIG-IP answers every ClientHello "
                "with a fatal handshake_failure alert."
            ),
            "remediation_steps": [
                "Allow ECDHE-RSA suites in the TLS_Server cipher string (or issue an ECDSA certificate).",
                "Re-POST the corrected AS3 declaration.",
                f"Verify with 'curl -kI https://{VIP}/' from client1.",
            ],
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": [http_check(url=f"https://{VIP}/", description="HTTPS handshake succeeds and the app answers")],
    }


def _asymmetric_routing(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Portal_App"
    objs = {
        "portal_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "portal_pool", "snat": "none"},
        "portal_pool": http_pool(),
    }
    fixed = copy.deepcopy(objs)
    fixed["portal_vs"]["snat"] = "auto"
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "Pool is green but clients hang on the portal VIP",
            "module": "LTM",
            "difficulty": "Intermediate",
            "symptom_description": (
                f"The portal pool member {BACKEND_IP}:80 shows green, yet clients at {CLIENT_IP} hang on http://{VIP}/ until "
                "they time out. Connection tables on the BIG-IP show server-side flows that never complete."
            ),
            "estimated_minutes": 35,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=4096, backend_gateway=None),
        "links": base_links(),
        "f5_payloads": {"do_json": base_do(), "as3_json": as3_wrap(app, objs, lab_id), "backend_fault_cmd": None},
        "troubleshooting_guide": {
            "progressive_hints": [
                "Monitors come from the Self-IP, client traffic does not. Capture on both VLANs: tcpdump -ni 0.0:nnn host 10.1.20.10 and compare SYN and SYN/ACK.",
                f"On backend1 run 'ip route get {CLIENT_IP}' and on the BIG-IP 'tmsh show sys connection cs-client-addr {CLIENT_IP}'.",
                f"Look at the source address translation setting of /{TENANT}/{app}/portal_vs and the backend's route back to {EXTERNAL_SUBNET}.",
            ],
            "root_cause_explanation": (
                f"The virtual server has SNAT disabled, so the backend sees the real client address {CLIENT_IP}. The backend has "
                f"no route to {EXTERNAL_SUBNET} via the BIG-IP and returns the SYN/ACK through its default gateway on the "
                "management network. The return path bypasses the BIG-IP (asymmetric routing), so the client never completes "
                "the handshake. Monitors pass because they originate from the internal Self-IP, which is on-link."
            ),
            "remediation_steps": [
                "Enable SNAT automap on portal_vs (snat: auto), or add a route on the backend to 10.1.10.0/24 via 10.1.20.245.",
                "Re-POST the corrected AS3 declaration.",
                "Verify the client gets HTTP 200 from the VIP.",
            ],
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": [http_check()],
    }


def _irule_tcl_error(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Api_App"
    broken_rule = (
        "when CLIENT_ACCEPTED {\n"
        f"    set app_pol \"/{TENANT}/{app}/api_pool\"\n"
        "}\n"
        "when HTTP_REQUEST {\n"
        "    if { [HTTP::uri] starts_with \"/\" } {\n"
        "        HTTP::header insert X-Lab-Client [IP::client_addr]\n"
        "        pool $app_pool\n"
        "    }\n"
        "}\n"
    )
    fixed_rule = broken_rule.replace("set app_pol ", "set app_pool ")
    objs = {
        "api_vs": {
            "class": "Service_HTTP",
            "virtualAddresses": [VIP],
            "virtualPort": 80,
            "pool": "api_pool",
            "snat": "auto",
            "iRules": ["api_routing"],
        },
        "api_pool": http_pool(),
        "api_routing": {"class": "iRule", "iRule": broken_rule},
    }
    fixed = copy.deepcopy(objs)
    fixed["api_routing"]["iRule"] = fixed_rule
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "API VIP resets every HTTP request after iRule change",
            "module": "LTM",
            "difficulty": "Expert",
            "symptom_description": (
                f"After a routing iRule was attached to the API virtual server, TCP connects to {VIP}:80 succeed but every HTTP "
                "request is answered with a TCP RST. The pool is green and nothing changed on the backend."
            ),
            "estimated_minutes": 40,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=4096),
        "links": base_links(),
        "f5_payloads": {"do_json": base_do(), "as3_json": as3_wrap(app, objs, lab_id), "backend_fault_cmd": None},
        "troubleshooting_guide": {
            "progressive_hints": [
                "The reset happens after the HTTP request arrives, not at connect time. Look at /var/log/ltm for TCL errors and enable 'tmsh modify sys db tm.rstcause.log value enable'.",
                "Run 'tail -f /var/log/ltm | grep -i tcl' while curling the VIP, and 'tmsh show ltm rule ... ' to see the aborted counters.",
                f"Inspect the variable names used between the two events in /{TENANT}/{app}/api_routing.",
            ],
            "root_cause_explanation": (
                "The iRule sets the variable 'app_pol' in CLIENT_ACCEPTED but reads '$app_pool' in HTTP_REQUEST. TCL raises "
                "'can't read \"app_pool\": no such variable' at runtime, TMM aborts the rule and resets the connection. The iRule "
                "is syntactically valid so it saved without error."
            ),
            "remediation_steps": [
                "Fix the variable name in CLIENT_ACCEPTED (set app_pool ...).",
                "Re-POST the corrected AS3 declaration.",
                "Verify that HTTP requests to the VIP return 200 and /var/log/ltm shows no new TCL errors.",
            ],
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": [http_check()],
    }


def _monitor_flapping(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Flap_App"
    broken_monitor = {
        "class": "Monitor",
        "monitorType": "http",
        "send": "GET / HTTP/1.0\r\n\r\n",
        "receive": "HTTP/1.1 200",
        "interval": 1,
        "timeout": 2,
    }
    fixed_monitor = dict(broken_monitor, interval=5, timeout=16)
    objs = {
        "flap_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "web_pool", "snat": "auto"},
        "web_pool": http_pool(monitor={"use": "web_monitor"}),
        "web_monitor": broken_monitor,
    }
    fixed = copy.deepcopy(objs)
    fixed["web_monitor"] = fixed_monitor
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "Pool member keeps flapping over a slow WAN link",
            "module": "LTM",
            "difficulty": "Intermediate",
            "symptom_description": (
                f"Users see intermittent resets on http://{VIP}/. /var/log/ltm is full of pool member {BACKEND_IP}:80 going "
                "down and up every few seconds, although the server team sees no restarts."
            ),
            "estimated_minutes": 30,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=4096),
        "links": base_links({"delay_ms": 900, "jitter_ms": 700, "loss_percent": 0.0}),
        "f5_payloads": {"do_json": base_do(), "as3_json": as3_wrap(app, objs, lab_id), "backend_fault_cmd": None},
        "troubleshooting_guide": {
            "progressive_hints": [
                "Correlate the monitor log entries in /var/log/ltm with the round-trip time to the backend.",
                f"Run 'ping -c 20 {BACKEND_IP}' from the BIG-IP and compare with 'tmsh list ltm monitor http /{TENANT}/{app}/web_monitor interval timeout'.",
                f"The timing values of /{TENANT}/{app}/web_monitor do not leave room for the latency on VLAN 1.2.",
            ],
            "root_cause_explanation": (
                "The internal link has roughly 900 ms of latency with 700 ms of jitter. The monitor probes every second and "
                "marks the member down after only 2 seconds, so any slow probe flips the member down. F5's guidance is "
                "timeout = 3 x interval + 1 to tolerate missed probes."
            ),
            "remediation_steps": [
                "Set the monitor interval to 5 and the timeout to 16.",
                "Re-POST the corrected AS3 declaration.",
                "Watch /var/log/ltm for a few minutes to confirm the member stays up.",
            ],
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": [
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/monitor/http/~{TENANT}~{app}~web_monitor",
                "expected_value": "timeout=16",
                "description": "Monitor timeout follows the 3 x interval + 1 rule",
            },
            http_check(),
        ],
    }


# ---------------------------------------------------------------------------
# DNS, WAF and AFM scenarios
# ---------------------------------------------------------------------------

def _dns_listener_port(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "DNS_App"
    dns_vip = "10.1.10.53"
    objs = {
        "dns_vs": {"class": "Service_UDP", "virtualAddresses": [dns_vip], "virtualPort": 53, "pool": "dns_pool", "snat": "auto"},
        "dns_pool": {
            "class": "Pool",
            "loadBalancingMode": "round-robin",
            "monitors": [{"use": "dns_monitor"}],
            "members": [{"servicePort": 5353, "serverAddresses": [BACKEND_IP], "shareNodes": True}],
        },
        "dns_monitor": {
            "class": "Monitor",
            "monitorType": "dns",
            "queryName": "app.lab.local",
            "queryType": "a",
            "answerContains": "query-type",
            "interval": 5,
            "timeout": 16,
        },
    }
    fixed = copy.deepcopy(objs)
    fixed["dns_pool"]["members"][0]["servicePort"] = 53
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "DNS listener VIP returns no answers",
            "module": "DNS",
            "difficulty": "Beginner",
            "symptom_description": (
                f"Clients pointing at the DNS VIP {dns_vip} time out resolving app.lab.local. Querying the resolver at "
                f"{BACKEND_IP} directly from the BIG-IP works."
            ),
            "estimated_minutes": 20,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=4096, backend_image=DNS_IMAGE),
        "links": base_links(),
        "f5_payloads": {
            "do_json": base_do(),
            "as3_json": as3_wrap(app, objs, lab_id),
            "backend_fault_cmd": "grep -q app.lab.local /etc/hosts || echo '10.1.20.80 app.lab.local' >> /etc/hosts; kill -HUP 1",
        },
        "troubleshooting_guide": {
            "progressive_hints": [
                "Check the availability of the DNS pool behind the UDP virtual server and the monitor log entries in /var/log/ltm.",
                f"From the BIG-IP run 'dig @{BACKEND_IP} app.lab.local' and 'dig @{BACKEND_IP} -p 5353 app.lab.local', then 'tmsh show ltm pool /{TENANT}/{app}/dns_pool members'.",
                f"Compare the member port in /{TENANT}/{app}/dns_pool with where the resolver listens.",
            ],
            "root_cause_explanation": (
                "The DNS pool member is declared on UDP 5353 (mDNS habit) but the resolver listens on 53. The DNS monitor gets no "
                "answer, the member is down and the UDP virtual server has nowhere to send queries."
            ),
            "remediation_steps": [
                "Change the pool member servicePort to 53.",
                "Re-POST the corrected AS3 declaration.",
                f"Verify with 'dig @{dns_vip} app.lab.local' from client1.",
            ],
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": [
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/pool/~{TENANT}~{app}~dns_pool/members/~{TENANT}~{BACKEND_IP}:53/stats",
                "expected_value": "status.availabilityState=available",
                "description": "Resolver pool member on port 53 is available",
            }
        ],
    }


def _waf_method_block(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "WAF_App"

    def policy(block_get: bool) -> str:
        body: dict[str, Any] = {
            "policy": {
                "name": "lab_waf_policy",
                "description": "LabForge WAF policy",
                "template": {"name": "POLICY_TEMPLATE_RAPID_DEPLOYMENT"},
                "applicationLanguage": "utf-8",
                "enforcementMode": "blocking",
                "blocking-settings": {"violations": [{"name": "VIOL_METHOD", "alarm": True, "block": True}]},
                "response-pages": [
                    {
                        "responsePageType": "default",
                        "responseActionType": "custom",
                        "responseContent": "<html><body>Request Rejected. Support ID: <%TS.request.ID()%></body></html>",
                        "responseHeader": "HTTP/1.1 403 Forbidden\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nConnection: close",
                    }
                ],
            }
        }
        if block_get:
            body["policy"]["methods"] = [{"name": "GET", "$action": "delete"}, {"name": "HEAD", "$action": "delete"}]
        return json.dumps(body)

    objs = {
        "waf_vs": {
            "class": "Service_HTTP",
            "virtualAddresses": [VIP],
            "virtualPort": 80,
            "pool": "waf_pool",
            "snat": "auto",
            "policyWAF": {"use": "waf_policy"},
        },
        "waf_pool": http_pool(),
        "waf_policy": {"class": "WAF_Policy", "policy": {"text": policy(True)}, "ignoreChanges": False, "enforcementMode": "blocking"},
    }
    fixed = copy.deepcopy(objs)
    fixed["waf_policy"]["policy"] = {"text": policy(False)}
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "WAF blocks every page load after policy rollout",
            "module": "ASM_WAF",
            "difficulty": "Intermediate",
            "symptom_description": (
                f"Right after the new WAF policy went live, every browser request to http://{VIP}/ gets a 403 'Request Rejected' "
                "page with a support ID. API POSTs from the mobile app still work."
            ),
            "estimated_minutes": 30,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=8192),
        "links": base_links(),
        "f5_payloads": {"do_json": base_do({"asm": "nominal"}), "as3_json": as3_wrap(app, objs, lab_id), "backend_fault_cmd": None},
        "troubleshooting_guide": {
            "progressive_hints": [
                "The blocking page means ASM rejected the request. Look up the support ID in Security > Event Logs > Application > Requests or /var/log/asm.",
                "Run 'curl -si http://10.1.10.100/' and 'curl -si -X POST http://10.1.10.100/' from client1, then query the request log with the support ID.",
                "Check which HTTP methods the policy lab_waf_policy allows and which violation is raised.",
            ],
            "root_cause_explanation": (
                "The declarative WAF policy removes GET and HEAD from the allowed methods list and sets VIOL_METHOD to block. Every "
                "browser page load uses GET, so ASM raises 'Illegal method' and returns the custom 403 blocking page. POST is still "
                "allowed, which is why the mobile API keeps working."
            ),
            "remediation_steps": [
                "Remove the '$action: delete' entries for GET and HEAD from the policy methods.",
                "Re-POST the corrected AS3 declaration so the policy is re-imported.",
                "Verify that GET / returns 200 from client1.",
            ],
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": [http_check(description="GET requests pass the WAF")],
    }


def _afm_wrong_source_list(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Fw_App"

    def objects(client_net: str) -> dict[str, Any]:
        return {
            "fw_vs": {
                "class": "Service_HTTP",
                "virtualAddresses": [VIP],
                "virtualPort": 80,
                "pool": "fw_pool",
                "snat": "auto",
                "policyFirewallEnforced": {"use": "fw_policy"},
            },
            "fw_pool": http_pool(),
            "client_net": {"class": "Firewall_Address_List", "addresses": [client_net]},
            "web_ports": {"class": "Firewall_Port_List", "ports": ["80"]},
            "web_rules": {
                "class": "Firewall_Rule_List",
                "rules": [
                    {
                        "name": "allow_clients_http",
                        "action": "accept",
                        "protocol": "tcp",
                        "source": {"addressLists": [{"use": "client_net"}]},
                        "destination": {"portLists": [{"use": "web_ports"}]},
                    },
                    {"name": "drop_everything_else", "action": "drop", "protocol": "any"},
                ],
            },
            "fw_policy": {"class": "Firewall_Policy", "rules": [{"use": "web_rules"}]},
        }

    return {
        "metadata": {
            "lab_id": lab_id,
            "title": "AFM policy silently drops legitimate clients",
            "module": "AFM",
            "difficulty": "Intermediate",
            "symptom_description": (
                f"After AFM was enabled on the web VIP, clients in the branch network ({EXTERNAL_SUBNET}) time out connecting to "
                f"http://{VIP}/. No RSTs are seen and the pool is green."
            ),
            "estimated_minutes": 30,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=8192),
        "links": base_links(),
        "f5_payloads": {
            "do_json": base_do({"afm": "nominal"}),
            "as3_json": as3_wrap(app, objects("10.1.100.0/24"), lab_id),
            "backend_fault_cmd": None,
        },
        "troubleshooting_guide": {
            "progressive_hints": [
                "Silent drops on a VIP with a green pool point at a security policy. Check the AFM rule hit counters.",
                f"Run 'tmsh show security firewall policy /{TENANT}/{app}/fw_policy' and capture on VLAN 1.1 with 'tcpdump -ni external host {CLIENT_IP}'.",
                f"Inspect the addresses in /{TENANT}/{app}/client_net used by the allow rule.",
            ],
            "root_cause_explanation": (
                f"The address list used by the allow rule contains 10.1.100.0/24 instead of the real client subnet {EXTERNAL_SUBNET}. "
                "Client SYNs therefore skip the allow rule and hit the explicit drop rule, so they are discarded silently."
            ),
            "remediation_steps": [
                f"Change client_net to {EXTERNAL_SUBNET}.",
                "Re-POST the corrected AS3 declaration.",
                "Verify that the allow rule's hit counter increments and the VIP answers.",
            ],
            "fixed_as3_json": as3_wrap(app, objects(EXTERNAL_SUBNET), lab_id),
        },
        "verification_checks": [http_check()],
    }


# ---------------------------------------------------------------------------
# Additional catalog scenarios
# ---------------------------------------------------------------------------

def _lab(
    lab_id: str,
    tmos: str,
    *,
    app: str,
    broken: dict[str, Any],
    fixed: dict[str, Any],
    title: str,
    module: str,
    difficulty: str,
    symptom: str,
    minutes: int,
    hints: list[str],
    root_cause: str,
    remediation: list[str],
    checks: list[dict[str, Any]],
    provision: dict[str, str] | None = None,
    ram_mb: int = 4096,
    backend_image: str = LINUX_IMAGE,
    backend_fault_cmd: str | None = None,
    internal_impairment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "metadata": {
            "lab_id": lab_id,
            "title": title,
            "module": module,
            "difficulty": difficulty,
            "symptom_description": symptom,
            "estimated_minutes": minutes,
        },
        "tmos_version": tmos,
        "nodes": base_nodes(tmos, ram_mb=ram_mb, backend_image=backend_image),
        "links": base_links(internal_impairment),
        "f5_payloads": {
            "do_json": base_do(provision),
            "as3_json": as3_wrap(app, broken, lab_id),
            "backend_fault_cmd": backend_fault_cmd,
        },
        "troubleshooting_guide": {
            "progressive_hints": hints,
            "root_cause_explanation": root_cause,
            "remediation_steps": remediation,
            "fixed_as3_json": as3_wrap(app, fixed, lab_id),
        },
        "verification_checks": checks,
    }


def _monitor_receive_case(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Intranet_App"
    monitor = {
        "class": "Monitor",
        "monitorType": "http",
        "send": "GET / HTTP/1.1\r\nHost: intranet.lab.local\r\nConnection: close\r\n\r\n",
        "receive": "HTTP/1.1 200 Ok",
        "interval": 5,
        "timeout": 16,
    }
    broken = {
        "intranet_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "intranet_pool", "snat": "auto"},
        "intranet_pool": http_pool(monitor={"use": "intranet_monitor"}),
        "intranet_monitor": monitor,
    }
    fixed = copy.deepcopy(broken)
    fixed["intranet_monitor"]["receive"] = "HTTP/1.1 200 OK"
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Intranet pool down although the server answers 200",
        module="LTM", difficulty="Beginner", minutes=15,
        symptom=(
            f"The intranet VIP http://{VIP}/ resets every connection. A colleague already captured the monitor traffic and "
            f"swears {BACKEND_IP} returns HTTP 200 to every probe."
        ),
        hints=[
            "The server answers, so compare what the monitor receives with what it expects. /var/log/ltm shows the monitor result.",
            f"From the BIG-IP run 'curl -si -H \"Host: intranet.lab.local\" http://{BACKEND_IP}/ | head -1' and 'tmsh list ltm monitor http /{TENANT}/{app}/intranet_monitor recv'.",
            f"Look closely at the letter case of the receive string in /{TENANT}/{app}/intranet_monitor.",
        ],
        root_cause=(
            "The monitor receive string is 'HTTP/1.1 200 Ok'. BIG-IP matches receive strings case-sensitively and nginx "
            "returns 'HTTP/1.1 200 OK', so every probe is treated as a failure and the only pool member is marked down."
        ),
        remediation=[
            "Change the receive string to 'HTTP/1.1 200 OK' (or a case-insensitive regex such as '200 [Oo][Kk]').",
            "Re-POST the corrected AS3 declaration.",
            "Confirm the member is available and curl the VIP from client1.",
        ],
        checks=[
            http_check(),
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/pool/~{TENANT}~{app}~intranet_pool/members/~{TENANT}~{BACKEND_IP}:80/stats",
                "expected_value": "status.availabilityState=available",
                "description": "Pool member is marked available by the monitor",
            },
        ],
    )


def _member_disabled(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Blog_App"
    broken = {
        "blog_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "blog_pool", "snat": "auto"},
        "blog_pool": http_pool(),
    }
    broken["blog_pool"]["members"][0]["adminState"] = "disable"
    fixed = copy.deepcopy(broken)
    fixed["blog_pool"]["members"][0]["adminState"] = "enable"
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Blog stays offline after a maintenance window",
        module="LTM", difficulty="Beginner", minutes=10,
        symptom=(
            f"After last night's patching window the blog at http://{VIP}/ resets new connections. The web server on "
            f"{BACKEND_IP} was patched and rebooted fine, and its health check looks green."
        ),
        hints=[
            "The monitor is happy, so look at the state of the pool member itself rather than its health.",
            f"Run 'tmsh show ltm pool /{TENANT}/{app}/blog_pool members field-fmt' and compare availability with the enabled state.",
            f"Check the administrative state of {BACKEND_IP}:80 in /{TENANT}/{app}/blog_pool.",
        ],
        root_cause=(
            "The pool member was disabled for the maintenance window and never re-enabled. A disabled member keeps passing "
            "its monitor but receives no new connections, so the virtual server has nowhere to send traffic."
        ),
        remediation=[
            "Set the member's adminState back to enable.",
            "Re-POST the corrected AS3 declaration (or 'tmsh modify ltm pool ... members modify { ... session user-enabled }').",
            "Curl the VIP from client1.",
        ],
        checks=[http_check()],
    )


def _vs_port_mismatch(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Crm_App"
    broken = {
        "crm_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 8080, "pool": "crm_pool", "snat": "auto"},
        "crm_pool": http_pool(),
    }
    fixed = copy.deepcopy(broken)
    fixed["crm_vs"]["virtualPort"] = 80
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="CRM VIP refuses connections on day one",
        module="LTM", difficulty="Beginner", minutes=10,
        symptom=(
            f"The new CRM service should be live at http://{VIP}/. Browsers get 'connection refused' straight away, "
            "while the pool behind it shows green."
        ),
        hints=[
            "A refused connection with a green pool means the client never matches a listener. Start with what the BIG-IP is listening on.",
            f"Run 'tmsh list ltm virtual /{TENANT}/{app}/crm_vs destination' and 'curl -sv http://{VIP}/' from client1.",
            f"Compare the destination port of /{TENANT}/{app}/crm_vs with the port users connect to.",
        ],
        root_cause=(
            f"The virtual server listens on {VIP}:8080 while users connect to port 80. No listener matches, so the BIG-IP "
            "answers the SYN with a reset."
        ),
        remediation=["Set virtualPort to 80.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
        checks=[
            {"type": "tcp_connect", "target": f"{VIP}:80", "expected_value": "open", "description": "VIP accepts TCP on port 80", "source_node": "client1"},
            http_check(),
        ],
    )


def _server_ssl_to_plain_http(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Payments_App"
    broken = {
        "payments_vs": {
            "class": "Service_HTTPS",
            "virtualAddresses": [VIP],
            "virtualPort": 443,
            "pool": "payments_pool",
            "snat": "auto",
            "serverTLS": "client_side_tls",
            "clientTLS": "server_side_tls",
            "redirect80": False,
        },
        "payments_pool": http_pool(),
        "client_side_tls": {"class": "TLS_Server", "certificates": [{"certificate": "lab_cert"}]},
        "server_side_tls": {"class": "TLS_Client", "validateCertificate": False},
        "lab_cert": {"class": "Certificate", "certificate": {"bigip": "/Common/default.crt"}, "privateKey": {"bigip": "/Common/default.key"}},
    }
    fixed = copy.deepcopy(broken)
    del fixed["payments_vs"]["clientTLS"]
    del fixed["server_side_tls"]
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Payments HTTPS VIP resets after re-encryption rollout",
        module="LTM", difficulty="Intermediate", minutes=30,
        symptom=(
            f"Clients complete the TLS handshake with https://{VIP}/ but then receive a reset before any page loads. "
            f"The payments backend on {BACKEND_IP} serves plain HTTP on port 80 and its monitor is green."
        ),
        hints=[
            "The client-side handshake works, so look at the server-side connection the BIG-IP opens to the pool member.",
            f"Capture on VLAN 1.2: 'tcpdump -ni internal host {BACKEND_IP} -X' and look at what the BIG-IP sends first. Also check 'tmsh show sys connection'.",
            f"Look at which TLS profiles /{TENANT}/{app}/payments_vs applies on its server side.",
        ],
        root_cause=(
            "A server-ssl profile (AS3 clientTLS) was attached to the virtual server, so the BIG-IP opens a TLS session toward "
            "a backend that only speaks plain HTTP on port 80. The server answers the ClientHello with an HTTP 400 or closes "
            "the connection, the server-side handshake fails, and the BIG-IP resets the client."
        ),
        remediation=[
            "Remove the server-ssl profile (clientTLS) from payments_vs, or point the pool at an HTTPS listener.",
            "Re-POST the corrected AS3 declaration.",
            f"Verify with 'curl -kI https://{VIP}/' from client1.",
        ],
        checks=[http_check(url=f"https://{VIP}/", description="HTTPS request reaches the plain-HTTP backend")],
    )


def _irule_redirect_loop(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Shop_Redirect_App"
    broken_rule = (
        "when HTTP_REQUEST {\n"
        "    # Move legacy links to the new store front\n"
        "    if { [HTTP::uri] starts_with \"/\" } {\n"
        "        HTTP::redirect \"http://[HTTP::host]/store[HTTP::uri]\"\n"
        "    }\n"
        "}\n"
    )
    fixed_rule = broken_rule.replace('[HTTP::uri] starts_with "/"', '[HTTP::uri] starts_with "/legacy"')
    broken = {
        "shop_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "shop_pool", "snat": "auto", "iRules": ["legacy_redirect"]},
        "shop_pool": http_pool(),
        "legacy_redirect": {"class": "iRule", "iRule": broken_rule},
    }
    fixed = copy.deepcopy(broken)
    fixed["legacy_redirect"]["iRule"] = fixed_rule
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Browsers report too many redirects on the shop",
        module="LTM", difficulty="Expert", minutes=35,
        symptom=(
            f"Since a redirect iRule went live, browsers opening http://{VIP}/ show 'ERR_TOO_MANY_REDIRECTS' and the URL "
            "keeps growing with /store/store/store... The backend logs show no requests at all."
        ),
        hints=[
            "The backend sees nothing, so the BIG-IP answers on its own. Follow the redirect chain with curl.",
            f"Run 'curl -sI http://{VIP}/' then 'curl -sI http://{VIP}/store/' from client1, and read the Location headers.",
            f"Look at the condition in /{TENANT}/{app}/legacy_redirect: which URIs does it match, including its own target?",
        ],
        root_cause=(
            "The iRule redirects every URI that starts with '/', which includes the /store/... URI it redirects to. Every "
            "request is answered with another 302, so clients loop until the browser gives up and nothing reaches the pool."
        ),
        remediation=[
            "Restrict the redirect to legacy paths only (for example URIs starting with /legacy) or exclude /store.",
            "Re-POST the corrected AS3 declaration.",
            f"Verify that 'curl -s -o /dev/null -w %{{http_code}} http://{VIP}/' returns 200.",
        ],
        checks=[http_check(description="Home page answers 200 instead of a redirect")],
    )


def _dns_monitor_query_typo(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Resolver_App"
    dns_vip = "10.1.10.53"
    broken = {
        "resolver_vs": {"class": "Service_UDP", "virtualAddresses": [dns_vip], "virtualPort": 53, "pool": "resolver_pool", "snat": "auto"},
        "resolver_pool": {
            "class": "Pool",
            "loadBalancingMode": "round-robin",
            "monitors": [{"use": "resolver_monitor"}],
            "members": [{"servicePort": 53, "serverAddresses": [BACKEND_IP], "shareNodes": True}],
        },
        "resolver_monitor": {
            "class": "Monitor",
            "monitorType": "dns",
            "queryName": "app.lab.lcoal",
            "queryType": "a",
            "answerContains": "query-type",
            "interval": 5,
            "timeout": 16,
        },
    }
    fixed = copy.deepcopy(broken)
    fixed["resolver_monitor"]["queryName"] = "app.lab.local"
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Resolver pool marked down though DNS works",
        module="DNS", difficulty="Intermediate", minutes=20,
        symptom=(
            f"The DNS VIP {dns_vip} stopped answering. Running 'dig @{BACKEND_IP} app.lab.local' from the BIG-IP returns "
            "the right A record immediately."
        ),
        hints=[
            "The resolver works for real queries, so look at what the health monitor asks it.",
            f"Run 'tmsh list ltm monitor dns /{TENANT}/{app}/resolver_monitor' and repeat its exact query with dig against {BACKEND_IP}.",
            f"Read the query name in /{TENANT}/{app}/resolver_monitor letter by letter.",
        ],
        root_cause=(
            "The DNS monitor queries 'app.lab.lcoal' (typo) and requires an answer of the query type. The resolver returns "
            "NXDOMAIN, so every probe fails, the only member goes down and the UDP virtual server drops queries."
        ),
        remediation=["Fix the monitor queryName to app.lab.local.", "Re-POST the corrected AS3 declaration.", f"Verify with 'dig @{dns_vip} app.lab.local' from client1."],
        checks=[
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/pool/~{TENANT}~{app}~resolver_pool/members/~{TENANT}~{BACKEND_IP}:53/stats",
                "expected_value": "status.availabilityState=available",
                "description": "Resolver pool member is available",
            }
        ],
        backend_image=DNS_IMAGE,
        backend_fault_cmd="grep -q app.lab.local /etc/hosts || echo '10.1.20.80 app.lab.local' >> /etc/hosts; kill -HUP 1",
    )


def _waf_transparent(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Portal_WAF_App"

    def policy(mode: str) -> str:
        return json.dumps(
            {
                "policy": {
                    "name": "portal_waf_policy",
                    "template": {"name": "POLICY_TEMPLATE_RAPID_DEPLOYMENT"},
                    "applicationLanguage": "utf-8",
                    "enforcementMode": mode,
                    "signature-settings": {"signatureStaging": False},
                    "response-pages": [
                        {
                            "responsePageType": "default",
                            "responseActionType": "custom",
                            "responseContent": "<html><body>Request Rejected. Support ID: <%TS.request.ID()%></body></html>",
                            "responseHeader": "HTTP/1.1 403 Forbidden\r\nCache-Control: no-cache\r\nConnection: close",
                        }
                    ],
                }
            }
        )

    broken = {
        "portal_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "portal_pool", "snat": "auto", "policyWAF": {"use": "portal_waf"}},
        "portal_pool": http_pool(),
        "portal_waf": {"class": "WAF_Policy", "policy": {"text": policy("transparent")}, "ignoreChanges": False},
    }
    fixed = copy.deepcopy(broken)
    fixed["portal_waf"]["policy"] = {"text": policy("blocking")}
    attack = f"http://{VIP}/?id=1%27%20OR%20%271%27%3D%271"
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Pen test finds SQL injection passing the WAF",
        module="ASM_WAF", difficulty="Expert", minutes=35,
        symptom=(
            f"An external pen test reached the portal at http://{VIP}/ with a classic ' OR '1'='1 payload and got the normal "
            "page back. The WAF policy is attached and its event log shows the attack signature matched."
        ),
        hints=[
            "Signatures fire, so the policy sees the attack. Ask why it did not act on it.",
            "Find the request by support ID in Security > Event Logs > Application > Requests and check its enforcement action; also run 'tmsh list asm policy' for the policy.",
            "Check the enforcement mode of portal_waf_policy.",
        ],
        root_cause=(
            "The WAF policy is in transparent mode. Violations and signature matches are logged, but nothing is blocked, so "
            "the SQL injection request is forwarded to the application and the 403 blocking page is never sent."
        ),
        remediation=[
            "Set the policy enforcementMode to blocking (staging is already off for signatures).",
            "Re-POST the corrected AS3 declaration so the policy is re-imported.",
            "Repeat the attack from client1 and confirm a 403 Request Rejected page, while normal GETs still return 200.",
        ],
        checks=[
            {"type": "http_status", "target": attack, "expected_value": "403", "description": "SQL injection attempt is blocked", "source_node": "client1"},
            http_check(description="Normal browsing still works"),
        ],
        provision={"asm": "nominal"},
        ram_mb=8192,
    )


def _afm_port_list(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Fw_Port_App"

    def objects(port: str) -> dict[str, Any]:
        return {
            "web_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "web_pool", "snat": "auto", "policyFirewallEnforced": {"use": "edge_policy"}},
            "web_pool": http_pool(),
            "client_net": {"class": "Firewall_Address_List", "addresses": [EXTERNAL_SUBNET]},
            "web_ports": {"class": "Firewall_Port_List", "ports": [port]},
            "edge_rules": {
                "class": "Firewall_Rule_List",
                "rules": [
                    {
                        "name": "allow_web",
                        "action": "accept",
                        "protocol": "tcp",
                        "source": {"addressLists": [{"use": "client_net"}]},
                        "destination": {"portLists": [{"use": "web_ports"}]},
                    },
                    {"name": "deny_rest", "action": "drop", "protocol": "any"},
                ],
            },
            "edge_policy": {"class": "Firewall_Policy", "rules": [{"use": "edge_rules"}]},
        }

    return _lab(
        lab_id, tmos, app=app, broken=objects("8080"), fixed=objects("80"),
        title="Firewall change blocks the public web site",
        module="AFM", difficulty="Beginner", minutes=15,
        symptom=(
            f"A firewall standardisation change was pushed to the BIG-IP. Since then clients in {EXTERNAL_SUBNET} time out "
            f"on http://{VIP}/, and the change owner says the client subnet is explicitly allowed."
        ),
        hints=[
            "Timeouts without resets on a green pool point at a firewall drop. Check which AFM rule the traffic hits.",
            "Run 'tmsh show security firewall policy' for the enforced policy and look at the per-rule hit counters while you curl the VIP.",
            f"Inspect the ports in /{TENANT}/{app}/web_ports used by the allow rule.",
        ],
        root_cause=(
            "The allow rule's port list contains 8080 instead of 80. HTTP traffic from the client subnet matches no allow rule "
            "and falls through to the explicit drop rule, so SYNs are silently discarded."
        ),
        remediation=["Change web_ports to 80.", "Re-POST the corrected AS3 declaration.", "Confirm the allow rule's hit counter increases and the VIP answers."],
        checks=[http_check()],
        provision={"afm": "nominal"},
        ram_mb=8192,
    )


# ---------------------------------------------------------------------------
# Offline builds of former AI-only catalog scenarios
# ---------------------------------------------------------------------------

def _simple_http(app: str, prefix: str, **vs_extra: Any) -> dict[str, Any]:
    vs = {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": f"{prefix}_pool", "snat": "auto"}
    vs.update(vs_extra)
    return {f"{prefix}_vs": vs, f"{prefix}_pool": http_pool()}


def _with_remark(objs: dict[str, Any], remark: str) -> dict[str, Any]:
    fixed = copy.deepcopy(objs)
    first = next(iter(fixed))
    fixed[first]["remark"] = remark
    return fixed


def _selfip_mask(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Reip_App"
    objs = _simple_http(app, "reip")
    spec = _lab(
        lab_id, tmos, app=app, broken=objs, fixed=_with_remark(objs, "Internal Self-IP restored to /24 in DO"),
        title="Servers unreachable after re-addressing the BIG-IP",
        module="LTM", difficulty="Beginner", minutes=20,
        symptom=(
            "After the BIG-IP internal interface was re-addressed during a change, every pool member is down and the "
            f"BIG-IP cannot ping {BACKEND_IP}. The servers team confirms nothing changed on their side."
        ),
        hints=[
            "Monitors fail for every member, so start at layer 3 on the BIG-IP itself rather than at the application.",
            "Run 'tmsh list net self' and 'tmsh show net route' and look for a connected route to 10.1.20.0/24.",
            "Compare the netmask of the internal Self-IP with the server subnet.",
        ],
        root_cause=(
            "The internal Self-IP was declared as 10.1.20.245/32. With a /32 mask the BIG-IP has no connected route to "
            "10.1.20.0/24, so it cannot ARP for the servers and every monitor fails."
        ),
        remediation=[
            "Change the internal-self address in the DO declaration to 10.1.20.245/24 and re-POST DO.",
            "Confirm 'tmsh show net route' lists 10.1.20.0/24 and the pool member turns green.",
            "Curl the VIP from client1.",
        ],
        checks=[http_check()],
    )
    spec["troubleshooting_guide"]["fixed_do_json"] = copy.deepcopy(spec["f5_payloads"]["do_json"])
    spec["f5_payloads"]["do_json"]["Common"]["internal-self"]["address"] = f"{BIGIP_INTERNAL_SELF_IP}/32"
    return spec


def _vlan_tagging(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Std_App"
    objs = _simple_http(app, "std")
    spec = _lab(
        lab_id, tmos, app=app, broken=objs, fixed=_with_remark(objs, "External VLAN set back to untagged in DO"),
        title="Data plane dead after interface standardisation",
        module="LTM", difficulty="Expert", minutes=40,
        symptom=(
            "After a configuration template was pushed to the BIG-IP, the external interface shows up/up but clients "
            f"cannot reach http://{VIP}/ and the BIG-IP never learns the ARP entry for {CLIENT_IP}."
        ),
        hints=[
            "The link is up but ARP fails, so look at how frames leave and enter interface 1.1.",
            "Run 'tcpdump -ni 1.1 -e arp' on the BIG-IP and 'tmsh list net vlan external interfaces' and compare the 802.1Q headers.",
            "Check whether the external VLAN expects tagged frames on 1.1 while the client sends untagged ones.",
        ],
        root_cause=(
            "The template declared interface 1.1 as a tagged member of the external VLAN (tag 4094). The client sends "
            "untagged frames, which the BIG-IP no longer accepts on that VLAN, and the BIG-IP's own ARP replies leave "
            "with an 802.1Q tag the client ignores."
        ),
        remediation=[
            "Set tagged false for interface 1.1 in the external VLAN of the DO declaration and re-POST DO.",
            "Confirm ARP resolves with 'tmsh show net arp'.",
            "Curl the VIP from client1.",
        ],
        checks=[http_check()],
    )
    spec["troubleshooting_guide"]["fixed_do_json"] = copy.deepcopy(spec["f5_payloads"]["do_json"])
    spec["f5_payloads"]["do_json"]["Common"]["external"]["interfaces"][0]["tagged"] = True
    return spec


def _connection_limit(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Portal2_App"
    broken = _simple_http(app, "portal2")
    broken["portal2_pool"]["members"][0]["connectionLimit"] = 1
    fixed = copy.deepcopy(broken)
    fixed["portal2_pool"]["members"][0]["connectionLimit"] = 0
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Only the first user can reach the app",
        module="LTM", difficulty="Intermediate", minutes=25,
        symptom=(
            f"The first browser session to http://{VIP}/ works, but every additional user hangs or gets reset until "
            "the first one closes its browser."
        ),
        hints=[
            "The service works for exactly one user, so look for a limit on the BIG-IP rather than a fault on the server.",
            f"Run 'tmsh show ltm pool /{TENANT}/{app}/portal2_pool members' while two clients connect and compare current connections with the configured limits.",
            f"Check the connection limit on member {BACKEND_IP}:80.",
        ],
        root_cause=(
            "The pool member has a connection limit of 1. Once one connection is open the member is at capacity, so new "
            "connections have no available member and are reset or wait until the first closes."
        ),
        remediation=["Set the member connectionLimit to 0 (unlimited) or a realistic value.", "Re-POST the corrected AS3 declaration.", "Open two sessions from client1 at once."],
        checks=[
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/pool/~{TENANT}~{app}~portal2_pool/members/~{TENANT}~{BACKEND_IP}:80",
                "expected_value": "connectionLimit=0",
                "description": "Pool member is not limited to a single connection",
            },
            http_check(),
        ],
        backend_fault_cmd=None,
    )


def _xff_missing(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Audit_App"
    broken = _simple_http(app, "audit", profileHTTP={"use": "audit_http"})
    broken["audit_http"] = {"class": "HTTP_Profile", "xForwardedFor": False}
    fixed = copy.deepcopy(broken)
    fixed["audit_http"]["xForwardedFor"] = True
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Application logs show only one client IP",
        module="LTM", difficulty="Intermediate", minutes=25,
        symptom=(
            "The audit log of the app behind the VIP records every request as coming from 10.1.20.245, which breaks "
            "per-user rate limiting. The app reads the X-Forwarded-For header when it is present."
        ),
        hints=[
            "SNAT hides the client address on purpose; check whether the BIG-IP passes the original address another way.",
            f"On backend1 run 'tcpdump -A -ni eth1 port 80' while curling the VIP and look for an X-Forwarded-For header; then 'tmsh list ltm profile http /{TENANT}/{app}/audit_http'.",
            f"Look at the X-Forwarded-For setting of /{TENANT}/{app}/audit_http.",
        ],
        root_cause=(
            "SNAT automap is required for routing, so the server sees the Self-IP as the source. The HTTP profile has "
            "X-Forwarded-For insertion disabled, so the original client address never reaches the application."
        ),
        remediation=["Enable xForwardedFor in audit_http.", "Re-POST the corrected AS3 declaration.", "Confirm the header arrives on backend1."],
        checks=[
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/profile/http/~{TENANT}~{app}~audit_http",
                "expected_value": "insertXforwardedFor=enabled",
                "description": "HTTP profile inserts X-Forwarded-For",
            }
        ],
    )


def _dns_listener_vlan(lab_id: str, tmos: str) -> dict[str, Any]:
    spec = _dns_listener_port(lab_id, tmos)
    app = "DNS_App"
    app_objs = spec["f5_payloads"]["as3_json"]["declaration"][TENANT][app]
    app_objs["dns_pool"]["members"][0]["servicePort"] = 53
    app_objs["dns_vs"]["allowVlans"] = [{"bigip": "/Common/internal"}]
    fixed = copy.deepcopy(spec["f5_payloads"]["as3_json"])
    del fixed["declaration"][TENANT][app]["dns_vs"]["allowVlans"]
    spec["metadata"].update(
        title="DNS VIP answers servers but not clients",
        difficulty="Beginner",
        estimated_minutes=20,
        symptom_description=(
            "Servers on the internal VLAN can resolve names through the DNS VIP 10.1.10.53, but queries from clients "
            "on the external VLAN time out. The resolver pool is green."
        ),
    )
    spec["troubleshooting_guide"] = {
        "progressive_hints": [
            "The listener works for some sources and not others, so compare where the queries arrive.",
            f"Run 'tcpdump -ni external udp port 53' while querying from client1 and 'tmsh list ltm virtual /{TENANT}/{app}/dns_vs vlans vlans-enabled'.",
            f"Check which VLANs /{TENANT}/{app}/dns_vs is enabled on.",
        ],
        "root_cause_explanation": (
            "The DNS virtual server is enabled only on the internal VLAN. Queries from clients arrive on the external "
            "VLAN, match no listener and are dropped."
        ),
        "remediation_steps": ["Remove the VLAN restriction (or enable the external VLAN) on dns_vs.", "Re-POST the corrected AS3 declaration.", "Run 'dig @10.1.10.53 app.lab.local' from client1."],
        "fixed_as3_json": fixed,
    }
    spec["verification_checks"] = [
        {
            "type": "icontrol_rest",
            "target": f"/mgmt/tm/ltm/virtual/~{TENANT}~{app}~dns_vs",
            "expected_value": "vlansDisabled=true",
            "description": "DNS listener accepts queries on all VLANs",
        }
    ]
    return spec


def _dns_listener_tcp(lab_id: str, tmos: str) -> dict[str, Any]:
    spec = _dns_listener_port(lab_id, tmos)
    app = "DNS_App"
    app_objs = spec["f5_payloads"]["as3_json"]["declaration"][TENANT][app]
    app_objs["dns_pool"]["members"][0]["servicePort"] = 53
    fixed = copy.deepcopy(spec["f5_payloads"]["as3_json"])
    fixed["declaration"][TENANT][app]["dns_tcp_vs"] = {
        "class": "Service_TCP",
        "virtualAddresses": ["10.1.10.53"],
        "virtualPort": 53,
        "pool": "dns_pool",
        "snat": "auto",
    }
    spec["metadata"].update(
        title="Large DNS answers fail for clients",
        difficulty="Beginner",
        estimated_minutes=25,
        symptom_description=(
            "Small lookups through the DNS VIP 10.1.10.53 work, but names with many records fail: clients retry over "
            "TCP and get 'connection refused'."
        ),
    )
    spec["troubleshooting_guide"] = {
        "progressive_hints": [
            "Truncated UDP answers make resolvers retry over TCP. Check what listens for TCP on the DNS VIP.",
            "Run 'dig +tcp @10.1.10.53 app.lab.local' from client1 and 'tmsh list ltm virtual destination ip-protocol'.",
            f"Count the virtual servers in /{TENANT}/{app} that listen on 10.1.10.53:53 and their protocols.",
        ],
        "root_cause_explanation": (
            "Only a UDP listener exists on 10.1.10.53:53. DNS answers larger than the UDP limit are truncated and the "
            "client retries over TCP, but there is no TCP virtual server, so the BIG-IP resets the connection."
        ),
        "remediation_steps": ["Add a Service_TCP on 10.1.10.53:53 using the same pool.", "Re-POST the corrected AS3 declaration.", "Run 'dig +tcp @10.1.10.53 app.lab.local' from client1."],
        "fixed_as3_json": fixed,
    }
    spec["verification_checks"] = [
        {"type": "tcp_connect", "target": "10.1.10.53:53", "expected_value": "open", "description": "DNS VIP accepts TCP queries", "source_node": "client1"}
    ]
    return spec


def _waf_lab(
    lab_id: str,
    tmos: str,
    *,
    app: str,
    broken_policy: dict[str, Any],
    fixed_policy: dict[str, Any],
    title: str,
    difficulty: str,
    symptom: str,
    minutes: int,
    hints: list[str],
    root_cause: str,
    remediation: list[str],
    checks: list[dict[str, Any]],
    backend_fault_cmd: str | None = None,
) -> dict[str, Any]:
    def wrap(extra: dict[str, Any]) -> str:
        policy: dict[str, Any] = {
            "name": f"{app.lower()}_policy",
            "template": {"name": "POLICY_TEMPLATE_RAPID_DEPLOYMENT"},
            "applicationLanguage": "utf-8",
            "enforcementMode": "blocking",
            "response-pages": [
                {
                    "responsePageType": "default",
                    "responseActionType": "custom",
                    "responseContent": "<html><body>Request Rejected. Support ID: <%TS.request.ID()%></body></html>",
                    "responseHeader": "HTTP/1.1 403 Forbidden\r\nCache-Control: no-cache\r\nConnection: close",
                }
            ],
        }
        policy.update(extra)
        return json.dumps({"policy": policy})

    def objects(extra: dict[str, Any]) -> dict[str, Any]:
        objs = _simple_http(app, "waf", policyWAF={"use": "waf_policy"})
        objs["waf_policy"] = {"class": "WAF_Policy", "policy": {"text": wrap(extra)}, "ignoreChanges": False}
        return objs

    return _lab(
        lab_id, tmos, app=app, broken=objects(broken_policy), fixed=objects(fixed_policy),
        title=title, module="ASM_WAF", difficulty=difficulty, symptom=symptom, minutes=minutes,
        hints=hints, root_cause=root_cause, remediation=remediation, checks=checks,
        provision={"asm": "nominal"}, ram_mb=8192, backend_fault_cmd=backend_fault_cmd,
    )


def _block(violation: str) -> dict[str, Any]:
    return {"blocking-settings": {"violations": [{"name": violation, "alarm": True, "block": True}]}}


def _waf_url_allow(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_URL")
    urls_broken = [
        {"name": "*", "type": "wildcard", "protocol": "http", "method": "*", "$action": "delete"},
        {"name": "/", "type": "explicit", "protocol": "http", "method": "*"},
        {"name": "/api/v1/*", "type": "wildcard", "protocol": "http", "method": "*"},
    ]
    return _waf_lab(
        lab_id, tmos, app="Api_WAF_App",
        broken_policy={**base, "urls": urls_broken},
        fixed_policy={**base, "urls": urls_broken + [{"name": "/api/v2/*", "type": "wildcard", "protocol": "http", "method": "*"}]},
        title="New API path blocked by the WAF", difficulty="Beginner", minutes=25,
        symptom=f"The newly released http://{VIP}/api/v2/ endpoints return the 403 'Request Rejected' page, while /api/v1/ keeps working.",
        hints=[
            "Look the support ID up in the ASM request log and note which violation was raised.",
            "Compare the URL list of the WAF policy with the path being requested.",
            "The policy uses an explicit allow-list of URLs instead of the default '*' wildcard.",
        ],
        root_cause=(
            "The WAF policy removed the catch-all '*' URL and only allows '/' and '/api/v1/*'. Requests to /api/v2/ raise "
            "'Illegal URL' (VIOL_URL), which is set to block."
        ),
        remediation=["Add '/api/v2/*' as an allowed wildcard URL.", "Re-POST the corrected AS3 declaration.", "Request /api/v2/status from client1."],
        checks=[http_check(url=f"http://{VIP}/api/v2/status", description="New API path passes the WAF")],
        backend_fault_cmd="mkdir -p /usr/share/nginx/html/api/v1 /usr/share/nginx/html/api/v2 && echo ok > /usr/share/nginx/html/api/v1/status && echo ok > /usr/share/nginx/html/api/v2/status",
    )


def _waf_file_type(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_FILETYPE")
    return _waf_lab(
        lab_id, tmos, app="Reports_WAF_App",
        broken_policy={**base, "filetypes": [{"name": "json", "allowed": False}]},
        fixed_policy={**base, "filetypes": [{"name": "json", "allowed": True}]},
        title="Downloads of JSON reports blocked", difficulty="Beginner", minutes=20,
        symptom=f"Users downloading http://{VIP}/reports/daily.json get the 403 'Request Rejected' page; HTML pages still work.",
        hints=[
            "Find the request by support ID and read the violation name.",
            "List the file types the policy allows or disallows.",
            "Check the entry for the json extension.",
        ],
        root_cause="The policy explicitly disallows the json file type and VIOL_FILETYPE is blocking, so every .json download is rejected.",
        remediation=["Allow the json file type.", "Re-POST the corrected AS3 declaration.", "Download /reports/daily.json from client1."],
        checks=[http_check(url=f"http://{VIP}/reports/daily.json", description="JSON report downloads pass the WAF")],
        backend_fault_cmd="mkdir -p /usr/share/nginx/html/reports && echo '{\"ok\": true}' > /usr/share/nginx/html/reports/daily.json",
    )


def _waf_param_length(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_PARAMETER_VALUE_LENGTH")

    def param(length: int) -> dict[str, Any]:
        return {"parameters": [{"name": "q", "type": "explicit", "valueType": "user-input", "checkMaxValueLength": True, "maximumLength": length}]}

    return _waf_lab(
        lab_id, tmos, app="Search_WAF_App",
        broken_policy={**base, **param(20)},
        fixed_policy={**base, **param(256)},
        title="Search with long queries rejected", difficulty="Beginner", minutes=20,
        symptom=f"Searches on http://{VIP}/?q=... longer than a few words are answered with the 403 'Request Rejected' page.",
        hints=[
            "Short searches work and long ones fail, so look for a length-based violation in the ASM log.",
            "Inspect the parameter definitions of the policy.",
            "Check the maximum value length configured for parameter 'q'.",
        ],
        root_cause="Parameter 'q' is limited to 20 characters with VIOL_PARAMETER_VALUE_LENGTH blocking, so realistic search strings are rejected.",
        remediation=["Raise the maximum length of 'q' (for example to 256).", "Re-POST the corrected AS3 declaration.", "Repeat a long search from client1."],
        checks=[http_check(url=f"http://{VIP}/?q=f5%20bigip%20asm%20troubleshooting%20lab%20search", description="Long search query passes the WAF")],
    )


def _waf_response_code(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_HTTP_RESPONSE_STATUS")
    return _waf_lab(
        lab_id, tmos, app="Site_WAF_App",
        broken_policy={**base, "general": {"allowedResponseCodes": [400, 401]}},
        fixed_policy={**base, "general": {"allowedResponseCodes": [400, 401, 404, 407, 417, 503]}},
        title="Missing pages show the blocking page instead of 404", difficulty="Intermediate", minutes=25,
        symptom=f"Requests for removed pages such as http://{VIP}/old-page return the WAF 403 blocking page instead of the site's 404.",
        hints=[
            "The request itself is harmless, so the violation is about the server's response.",
            "Find the support ID and look at the response status of the logged request.",
            "Check which HTTP response codes the policy allows.",
        ],
        root_cause="The policy's allowed response codes exclude 404 and VIOL_HTTP_RESPONSE_STATUS is blocking, so every 404 from the server is replaced by the blocking page.",
        remediation=["Add 404 (and the other default codes) to the allowed response codes.", "Re-POST the corrected AS3 declaration.", "Request a missing page from client1 and expect 404."],
        checks=[http_check(url=f"http://{VIP}/old-page", expected="404", description="Missing pages return the application's 404")],
    )


def _afm_lab(lab_id: str, tmos: str, *, app: str, broken_rules: list[dict[str, Any]], fixed_rules: list[dict[str, Any]], lists: dict[str, Any] | None = None,
             fixed_lists: dict[str, Any] | None = None, title: str, difficulty: str, symptom: str, minutes: int, hints: list[str], root_cause: str,
             remediation: list[str], checks: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    def objects(rules: list[dict[str, Any]], extra: dict[str, Any]) -> dict[str, Any]:
        objs = _simple_http(app, "fw", policyFirewallEnforced={"use": "fw_policy"})
        objs.update(copy.deepcopy(extra))
        objs["fw_rules"] = {"class": "Firewall_Rule_List", "rules": rules}
        objs["fw_policy"] = {"class": "Firewall_Policy", "rules": [{"use": "fw_rules"}]}
        return objs

    base_lists = lists or {
        "client_net": {"class": "Firewall_Address_List", "addresses": [EXTERNAL_SUBNET]},
        "web_ports": {"class": "Firewall_Port_List", "ports": ["80"]},
    }
    return _lab(
        lab_id, tmos, app=app, broken=objects(broken_rules, base_lists), fixed=objects(fixed_rules, fixed_lists or base_lists),
        title=title, module="AFM", difficulty=difficulty, symptom=symptom, minutes=minutes, hints=hints,
        root_cause=root_cause, remediation=remediation, checks=checks or [http_check()],
        provision={"afm": "nominal"}, ram_mb=8192,
    )


ALLOW_WEB = {
    "name": "allow_web",
    "action": "accept",
    "protocol": "tcp",
    "source": {"addressLists": [{"use": "client_net"}]},
    "destination": {"portLists": [{"use": "web_ports"}]},
}
DROP_ALL = {"name": "drop_everything_else", "action": "drop", "protocol": "any"}


def _afm_rule_order(lab_id: str, tmos: str) -> dict[str, Any]:
    return _afm_lab(
        lab_id, tmos, app="Order_Fw_App",
        broken_rules=[DROP_ALL, ALLOW_WEB], fixed_rules=[ALLOW_WEB, DROP_ALL],
        title="Allow rule exists but traffic is still dropped", difficulty="Beginner", minutes=15,
        symptom=f"An allow rule for web clients was added to the VIP's firewall policy, yet clients still time out on http://{VIP}/.",
        hints=[
            "AFM evaluates rules top-down and stops at the first match. Check the hit counters.",
            "Run 'tmsh show security firewall policy' for the enforced policy while curling the VIP.",
            "Look at the order of the rules in fw_rules.",
        ],
        root_cause="The catch-all drop rule sits above the allow rule. Every packet matches the drop first, so the allow rule is never evaluated.",
        remediation=["Move allow_web above the drop rule.", "Re-POST the corrected AS3 declaration.", "Curl the VIP and watch allow_web's counter increase."],
    )


def _afm_protocol(lab_id: str, tmos: str) -> dict[str, Any]:
    wrong = dict(ALLOW_WEB, protocol="udp")
    return _afm_lab(
        lab_id, tmos, app="Proto_Fw_App",
        broken_rules=[wrong, DROP_ALL], fixed_rules=[ALLOW_WEB, DROP_ALL],
        title="Web VIP silently dropped behind AFM", difficulty="Beginner", minutes=15,
        symptom=f"Clients time out on http://{VIP}/ although an allow rule for port 80 from the client subnet exists; the rule shows zero hits.",
        hints=[
            "Zero hits on a rule that looks right means one of its match fields is wrong.",
            "Run 'tmsh list security firewall rule-list' and compare every match field with a client's packet.",
            "Check the protocol of allow_web.",
        ],
        root_cause="The allow rule matches UDP instead of TCP, so HTTP SYNs fall through to the drop rule.",
        remediation=["Set the allow rule protocol to tcp.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
    )


def _afm_reject(lab_id: str, tmos: str) -> dict[str, Any]:
    wrong = dict(ALLOW_WEB, action="reject")
    return _afm_lab(
        lab_id, tmos, app="Reject_Fw_App",
        broken_rules=[wrong, DROP_ALL], fixed_rules=[ALLOW_WEB, DROP_ALL],
        title="Clients get resets instead of the site", difficulty="Beginner", minutes=15,
        symptom=f"Clients connecting to http://{VIP}/ get an immediate connection reset since the firewall policy was applied.",
        hints=[
            "An immediate RST (not a timeout) from a firewall points at a reject action.",
            "Look at which rule increments when you curl the VIP.",
            "Check the action of the rule meant to permit web clients.",
        ],
        root_cause="The rule meant to permit web clients has the action 'reject' instead of 'accept', so the BIG-IP answers every SYN with a reset.",
        remediation=["Change the rule action to accept.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
        checks=[
            {"type": "tcp_connect", "target": f"{VIP}:80", "expected_value": "open", "description": "VIP accepts TCP", "source_node": "client1"},
            http_check(),
        ],
    )


def _afm_dest_address(lab_id: str, tmos: str) -> dict[str, Any]:
    def rule(addr_list: str) -> dict[str, Any]:
        return {**ALLOW_WEB, "destination": {"addressLists": [{"use": addr_list}], "portLists": [{"use": "web_ports"}]}}

    lists = {
        "client_net": {"class": "Firewall_Address_List", "addresses": [EXTERNAL_SUBNET]},
        "web_ports": {"class": "Firewall_Port_List", "ports": ["80"]},
        "web_vip": {"class": "Firewall_Address_List", "addresses": ["10.1.10.101"]},
    }
    fixed_lists = copy.deepcopy(lists)
    fixed_lists["web_vip"]["addresses"] = [VIP]
    return _afm_lab(
        lab_id, tmos, app="Dest_Fw_App",
        broken_rules=[rule("web_vip"), DROP_ALL], fixed_rules=[rule("web_vip"), DROP_ALL], lists=lists, fixed_lists=fixed_lists,
        title="Allow rule targets the wrong VIP", difficulty="Beginner", minutes=20,
        symptom=f"Traffic to the new web VIP http://{VIP}/ is dropped even though a rule allowing clients to 'the web VIP' exists.",
        hints=[
            "Check whether the allow rule ever matches the client's packets.",
            "Compare the rule's destination address list with the VIP clients connect to.",
            "Inspect the addresses in web_vip.",
        ],
        root_cause=f"The destination address list holds 10.1.10.101 instead of the VIP {VIP}, so client traffic never matches the allow rule and hits the drop rule.",
        remediation=[f"Set web_vip to {VIP}.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
    )


def _afm_port_range(lab_id: str, tmos: str) -> dict[str, Any]:
    lists = {
        "client_net": {"class": "Firewall_Address_List", "addresses": [EXTERNAL_SUBNET]},
        "web_ports": {"class": "Firewall_Port_List", "ports": ["8008", "443"]},
    }
    fixed_lists = copy.deepcopy(lists)
    fixed_lists["web_ports"]["ports"] = ["80", "443"]
    return _afm_lab(
        lab_id, tmos, app="Range_Fw_App",
        broken_rules=[ALLOW_WEB, DROP_ALL], fixed_rules=[ALLOW_WEB, DROP_ALL], lists=lists, fixed_lists=fixed_lists,
        title="Web port missing from the firewall port list", difficulty="Intermediate", minutes=20,
        symptom=f"After the web port list was 'cleaned up', clients time out on http://{VIP}/. The change owner says HTTP and HTTPS are both allowed.",
        hints=[
            "Silent drops with a green pool point at the firewall. Check the allow rule's counters.",
            "List the ports in the port list used by the allow rule.",
            "Compare the entries in web_ports with the port clients actually use.",
        ],
        root_cause="The cleanup replaced port 80 with 8008 in the port list, so HTTP traffic no longer matches the allow rule and is dropped.",
        remediation=["Put port 80 back in web_ports.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
    )


def _afm_ipv6_list(lab_id: str, tmos: str) -> dict[str, Any]:
    lists = {
        "client_net": {"class": "Firewall_Address_List", "addresses": ["2001:db8:10::/64"]},
        "web_ports": {"class": "Firewall_Port_List", "ports": ["80"]},
    }
    fixed_lists = copy.deepcopy(lists)
    fixed_lists["client_net"]["addresses"] = ["2001:db8:10::/64", EXTERNAL_SUBNET]
    return _afm_lab(
        lab_id, tmos, app="V6_Fw_App",
        broken_rules=[ALLOW_WEB, DROP_ALL], fixed_rules=[ALLOW_WEB, DROP_ALL], lists=lists, fixed_lists=fixed_lists,
        title="Firewall cleanup leaves only IPv6 clients allowed", difficulty="Expert", minutes=30,
        symptom=f"After the dual-stack migration cleanup, IPv4 clients in {EXTERNAL_SUBNET} time out on http://{VIP}/.",
        hints=[
            "Only IPv4 clients are affected, so compare the address family of the client with what the rule matches.",
            "Inspect the source address list of the allow rule.",
            "Check whether client_net still contains any IPv4 prefix.",
        ],
        root_cause=f"The cleanup left only an IPv6 prefix in the source address list. IPv4 clients from {EXTERNAL_SUBNET} no longer match the allow rule and fall through to the drop.",
        remediation=[f"Add {EXTERNAL_SUBNET} back to client_net.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
    )

# ---------------------------------------------------------------------------
# Round 2 offline labs
# ---------------------------------------------------------------------------

def _vs_disabled(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Payroll_App"
    broken = _simple_http(app, "payroll", enable=False)
    fixed = copy.deepcopy(broken)
    fixed["payroll_vs"]["enable"] = True
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Payroll VIP dead after the freeze was lifted",
        module="LTM", difficulty="Beginner", minutes=10,
        symptom=(
            f"The payroll site at http://{VIP}/ was frozen for month-end close. The freeze was lifted this morning, the "
            "pool is green, but clients still get no answer."
        ),
        hints=[
            "The pool is healthy, so look at the listener itself.",
            f"Run 'tmsh show ltm virtual /{TENANT}/{app}/payroll_vs' and read the Availability and State lines.",
            "Check whether the virtual server is administratively enabled.",
        ],
        root_cause=(
            "The virtual server was disabled for the freeze and never re-enabled. A disabled virtual server does not "
            "accept new connections even though its pool is up."
        ),
        remediation=["Set enable to true on payroll_vs.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
        checks=[http_check()],
    )


def _maintenance_irule(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Store_App"
    rule = (
        "# Maintenance window CHG-4471: show the outage page\n"
        "when HTTP_REQUEST {\n"
        "    HTTP::respond 503 content {<html><body><h1>Scheduled maintenance</h1><p>We will be back soon.</p></body></html>} "
        "\"Content-Type\" \"text/html\" \"Retry-After\" \"3600\"\n"
        "}\n"
    )
    broken = _simple_http(app, "store", iRules=["maintenance_page"])
    broken["maintenance_page"] = {"class": "iRule", "iRule": rule}
    fixed = copy.deepcopy(broken)
    del fixed["store_vs"]["iRules"]
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Store still shows the maintenance page",
        module="LTM", difficulty="Beginner", minutes=15,
        symptom=(
            f"The overnight maintenance finished hours ago and the servers are back, but every visitor to http://{VIP}/ "
            "still sees 'Scheduled maintenance' with HTTP 503."
        ),
        hints=[
            "The 503 page is not coming from the web server. Check whether the BIG-IP answers on its own.",
            f"Curl the backend {BACKEND_IP} directly from the BIG-IP, then run 'tmsh list ltm virtual /{TENANT}/{app}/store_vs rules'.",
            "Read the iRule attached to store_vs.",
        ],
        root_cause=(
            "An iRule that answers every request with HTTP::respond 503 was attached for the maintenance window and never "
            "removed, so the BIG-IP replies itself and never load balances to the pool."
        ),
        remediation=["Detach maintenance_page from store_vs.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1 and expect 200."],
        checks=[http_check()],
    )


def _min_monitors(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Docs_App"
    broken = _simple_http(app, "docs")
    broken["docs_pool"]["monitors"] = ["http", "https"]
    broken["docs_pool"]["minimumMonitors"] = "all"
    fixed = copy.deepcopy(broken)
    fixed["docs_pool"]["monitors"] = ["http"]
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Extra health check takes the docs site down",
        module="LTM", difficulty="Intermediate", minutes=25,
        symptom=(
            f"To 'be safe', an HTTPS monitor was added to the docs pool next to the HTTP one. Since then http://{VIP}/ "
            "resets every connection, although the web server is fine."
        ),
        hints=[
            "Look at each monitor's result for the member separately rather than the overall pool status.",
            f"Run 'tmsh show ltm pool /{TENANT}/{app}/docs_pool members detail' and look at the monitor rule and per-monitor state.",
            "Ask which port the https monitor probes and whether the server speaks TLS there.",
        ],
        root_cause=(
            "The pool requires all monitors to pass. The https monitor probes the member's own port 80, where the server "
            "speaks plain HTTP, so the TLS handshake fails and the member is marked down."
        ),
        remediation=["Remove the https monitor from docs_pool (or point it at a TLS port).", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
        checks=[http_check()],
    )


def _vs_vlan(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Hr_App"
    broken = _simple_http(app, "hr", allowVlans=[{"bigip": "/Common/internal"}])
    fixed = copy.deepcopy(broken)
    del fixed["hr_vs"]["allowVlans"]
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="HR portal works for servers but not users",
        module="LTM", difficulty="Beginner", minutes=15,
        symptom=(
            f"Users on {EXTERNAL_SUBNET} cannot open http://{VIP}/. A script running on the server network reaches the "
            "same VIP without problems."
        ),
        hints=[
            "The VIP works from one network and not another. Check where the client traffic arrives.",
            f"Run 'tmsh list ltm virtual /{TENANT}/{app}/hr_vs vlans vlans-enabled vlans-disabled'.",
            "Compare the VLANs the virtual server listens on with the VLAN the users sit on.",
        ],
        root_cause=(
            "hr_vs is enabled only on the internal VLAN. Client SYNs arrive on the external VLAN, match no listener and "
            "are dropped."
        ),
        remediation=["Remove the VLAN restriction (or enable external) on hr_vs.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
        checks=[http_check()],
    )


def _irule_client_reject(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Quote_App"
    rule = (
        "# Load test LT-22: keep test clients away from production\n"
        "when CLIENT_ACCEPTED {\n"
        "    if { [IP::addr [IP::client_addr] equals 10.1.10.0/24] } {\n"
        "        reject\n"
        "    }\n"
        "}\n"
    )
    broken = _simple_http(app, "quote", iRules=["block_test_clients"])
    broken["block_test_clients"] = {"class": "iRule", "iRule": rule}
    fixed = copy.deepcopy(broken)
    del fixed["quote_vs"]["iRules"]
    return _lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Whole office gets resets after a load test",
        module="LTM", difficulty="Intermediate", minutes=25,
        symptom=(
            f"Since last week's load test, every user in the office gets an immediate connection reset on http://{VIP}/. "
            "The pool is green and other VIPs work."
        ),
        hints=[
            "The reset comes straight from the BIG-IP before any HTTP is exchanged. Find out why it refuses the connection.",
            f"Enable 'tmsh modify sys db tm.rstcause.pkt value enable' and capture the reset cause, then list the rules on /{TENANT}/{app}/quote_vs.",
            "Read the address match in the iRule attached to quote_vs.",
        ],
        root_cause=(
            "An iRule added for the load test rejects every client from 10.1.10.0/24. The office clients live in that "
            "subnet, so the BIG-IP resets their connections in CLIENT_ACCEPTED."
        ),
        remediation=["Detach block_test_clients from quote_vs.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
        checks=[http_check()],
    )


DNS_VIP = "10.1.10.53"
DNS_FAULT = "grep -q app.lab.local /etc/hosts || echo '10.1.20.80 app.lab.local' >> /etc/hosts; kill -HUP 1"


def _dns_objects(monitor: dict[str, Any] | None = None, **vs_extra: Any) -> dict[str, Any]:
    vs = {"class": "Service_UDP", "virtualAddresses": [DNS_VIP], "virtualPort": 53, "pool": "resolver_pool", "snat": "auto"}
    vs.update(vs_extra)
    mon = {"class": "Monitor", "monitorType": "dns", "queryName": "app.lab.local", "queryType": "a",
           "answerContains": "query-type", "interval": 5, "timeout": 16}
    mon.update(monitor or {})
    return {
        "resolver_vs": vs,
        "resolver_pool": {
            "class": "Pool",
            "loadBalancingMode": "round-robin",
            "monitors": [{"use": "resolver_monitor"}],
            "members": [{"servicePort": 53, "serverAddresses": [BACKEND_IP], "shareNodes": True}],
        },
        "resolver_monitor": mon,
    }


def _member_available(app: str) -> dict[str, Any]:
    return {
        "type": "icontrol_rest",
        "target": f"/mgmt/tm/ltm/pool/~{TENANT}~{app}~resolver_pool/members/~{TENANT}~{BACKEND_IP}:53/stats",
        "expected_value": "status.availabilityState=available",
        "description": "Resolver pool member is available",
    }


def _dns_lab(lab_id: str, tmos: str, *, app: str, broken: dict[str, Any], fixed: dict[str, Any], checks: list[dict[str, Any]], **kw: Any) -> dict[str, Any]:
    return _lab(lab_id, tmos, app=app, broken=broken, fixed=fixed, module="DNS", checks=checks,
                backend_image=DNS_IMAGE, backend_fault_cmd=DNS_FAULT, **kw)


def _dns_monitor_receive(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Upg_App"
    broken = _dns_objects({"receive": "10.1.20.70"})
    fixed = _dns_objects({"receive": "10.1.20.80"})
    return _dns_lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Resolver marked down after upgrade", difficulty="Beginner", minutes=20,
        symptom=(
            f"After the resolver was rebuilt, the DNS VIP {DNS_VIP} stopped answering. 'dig @{BACKEND_IP} app.lab.local' "
            "from the BIG-IP returns an answer straight away."
        ),
        hints=[
            "The resolver answers, so check what the monitor considers a correct answer.",
            f"Run 'tmsh list ltm monitor dns /{TENANT}/{app}/resolver_monitor' and compare it with dig's answer section.",
            "Compare the monitor's expected address with the address app.lab.local resolves to today.",
        ],
        root_cause=(
            "The DNS monitor expects app.lab.local to resolve to 10.1.20.70, the address before the rebuild. The record "
            "now points to 10.1.20.80, so every probe fails and the only member goes down."
        ),
        remediation=["Set the monitor's expected answer (receive) to 10.1.20.80, or remove it.", "Re-POST the corrected AS3 declaration.", f"Run 'dig @{DNS_VIP} app.lab.local' from client1."],
        checks=[_member_available(app)],
    )


def _dns_vs_port(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Port_App"
    broken = _dns_objects(virtualPort=5353)
    fixed = _dns_objects()
    return _dns_lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Clients configured with the VIP never get answers", difficulty="Beginner", minutes=15,
        symptom=f"Clients pointing at the DNS VIP {DNS_VIP} time out. The resolver pool is green and the listener shows no hits.",
        hints=[
            "The pool is fine and the listener sees nothing, so check what the listener is actually listening on.",
            f"Run 'tmsh list ltm virtual /{TENANT}/{app}/resolver_vs destination' and 'tcpdump -ni external udp port 53'.",
            "Compare the listener's port with the port DNS clients use.",
        ],
        root_cause="The DNS listener was built on UDP 5353 instead of 53. Client queries to port 53 match no virtual server and are dropped.",
        remediation=["Set virtualPort to 53 on resolver_vs.", "Re-POST the corrected AS3 declaration.", f"Run 'dig @{DNS_VIP} app.lab.local' from client1."],
        checks=[{
            "type": "icontrol_rest",
            "target": f"/mgmt/tm/ltm/virtual/~{TENANT}~{app}~resolver_vs",
            "expected_value": f"destination=/{TENANT}/{DNS_VIP}:53",
            "description": "DNS listener is on port 53",
        }],
    )


def _dns_monitor_target(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Alias_App"
    broken = _dns_objects({"targetAddress": "10.1.20.11", "targetPort": 53})
    fixed = _dns_objects()
    return _dns_lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Resolver down since the old server was retired", difficulty="Beginner", minutes=20,
        symptom=(
            f"The old resolver 10.1.20.11 was switched off last night. Since then the DNS VIP {DNS_VIP} is dead, although "
            f"the new resolver {BACKEND_IP} is in the pool and answers."
        ),
        hints=[
            "Look at which address the health monitor actually probes.",
            f"Run 'tmsh list ltm monitor dns /{TENANT}/{app}/resolver_monitor destination' and 'tcpdump -ni internal udp port 53'.",
            "Check whether the monitor has an alias address that overrides the member address.",
        ],
        root_cause=(
            "The DNS monitor has an alias destination of 10.1.20.11:53, the retired server. It probes that address for every "
            "member, gets no answer and marks the new resolver down."
        ),
        remediation=["Remove the alias address and port from resolver_monitor.", "Re-POST the corrected AS3 declaration.", f"Run 'dig @{DNS_VIP} app.lab.local' from client1."],
        checks=[_member_available(app)],
    )


def _dns_udp_missing(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Proto_App"
    broken = _dns_objects()
    broken["resolver_vs"]["class"] = "Service_TCP"
    fixed = copy.deepcopy(broken)
    fixed["resolver_udp_vs"] = {"class": "Service_UDP", "virtualAddresses": [DNS_VIP], "virtualPort": 53, "pool": "resolver_pool", "snat": "auto"}
    return _dns_lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="Only 'dig +tcp' works against the DNS VIP", difficulty="Beginner", minutes=15,
        symptom=(
            f"Normal lookups against {DNS_VIP} time out, but the network team found that 'dig +tcp @{DNS_VIP} app.lab.local' "
            "works fine."
        ),
        hints=[
            "TCP works and UDP does not, so compare listeners per protocol.",
            "Run 'tmsh list ltm virtual destination ip-protocol' and look for 10.1.10.53:53.",
            "Count how many virtual servers listen on the DNS VIP and for which protocols.",
        ],
        root_cause="The DNS VIP was built as a TCP virtual server only. Ordinary DNS queries use UDP, match no listener and are dropped.",
        remediation=["Add a Service_UDP on 10.1.10.53:53 with the same pool.", "Re-POST the corrected AS3 declaration.", f"Run 'dig @{DNS_VIP} app.lab.local' from client1."],
        checks=[{
            "type": "icontrol_rest",
            "target": f"/mgmt/tm/ltm/virtual/~{TENANT}~{app}~resolver_udp_vs",
            "expected_value": "ipProtocol=udp",
            "description": "A UDP listener exists on the DNS VIP",
        }],
    )


def _dns_vip_address(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_Vip_App"
    broken = _dns_objects(virtualAddresses=["10.1.10.54"])
    fixed = _dns_objects()
    return _dns_lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="New DNS VIP never answers clients", difficulty="Beginner", minutes=15,
        symptom=(
            f"Clients use {DNS_VIP} as their resolver as written in the design document. Every lookup times out, yet the "
            "BIG-IP shows a green DNS virtual server."
        ),
        hints=[
            "The virtual server is green, so check that clients are talking to it at all.",
            "Run 'tmsh list ltm virtual destination' and compare with the resolver address in the client's /etc/resolv.conf.",
            "Compare the listener's IP address with the documented DNS VIP.",
        ],
        root_cause=f"The listener was built on 10.1.10.54 instead of {DNS_VIP}. Clients query an address nothing listens on.",
        remediation=[f"Change resolver_vs virtualAddresses to {DNS_VIP}.", "Re-POST the corrected AS3 declaration.", f"Run 'dig @{DNS_VIP} app.lab.local' from client1."],
        checks=[{
            "type": "icontrol_rest",
            "target": f"/mgmt/tm/ltm/virtual/~{TENANT}~{app}~resolver_vs",
            "expected_value": f"destination=/{TENANT}/{DNS_VIP}:53",
            "description": "DNS listener uses the documented VIP",
        }],
    )


def _dns_monitor_aaaa(lab_id: str, tmos: str) -> dict[str, Any]:
    app = "Res_V6_App"
    broken = _dns_objects({"queryType": "aaaa"})
    fixed = _dns_objects()
    return _dns_lab(
        lab_id, tmos, app=app, broken=broken, fixed=fixed,
        title="IPv6 readiness change kills the resolver pool", difficulty="Intermediate", minutes=25,
        symptom=(
            f"As part of an IPv6 readiness project the DNS health check was 'modernised'. Since then the DNS VIP "
            f"{DNS_VIP} stopped answering, though the resolver works for IPv4 lookups."
        ),
        hints=[
            "Repeat exactly the query the monitor sends and look at the answer section.",
            f"Run 'tmsh list ltm monitor dns /{TENANT}/{app}/resolver_monitor' then 'dig @{BACKEND_IP} AAAA app.lab.local'.",
            "Check the monitor's query type against the records that exist for app.lab.local.",
        ],
        root_cause=(
            "The monitor asks for an AAAA record and requires an answer of the query type. app.lab.local only has an A "
            "record, so every probe gets an empty answer and the member is marked down."
        ),
        remediation=["Set the monitor queryType back to a (or add an AAAA record).", "Re-POST the corrected AS3 declaration.", f"Run 'dig @{DNS_VIP} app.lab.local' from client1."],
        checks=[_member_available(app)],
    )


def _waf_staging(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_ATTACK_SIGNATURE")
    attack = f"http://{VIP}/?id=1%27%20OR%20%271%27%3D%271"
    return _waf_lab(
        lab_id, tmos, app="Shop_Sig_App",
        broken_policy={**base, "signature-settings": {"signatureStaging": True}},
        fixed_policy={**base, "signature-settings": {"signatureStaging": False}},
        title="New signatures never block", difficulty="Expert", minutes=40,
        symptom=(
            f"The policy is in blocking mode and the event log shows SQL injection signatures matching on http://{VIP}/, "
            "but the attacks still reach the application."
        ),
        hints=[
            "The policy is blocking and signatures match, so look at the state of the signatures themselves.",
            "Open the logged request and look for 'staging' next to the matched signatures.",
            "Check the policy's signature staging setting.",
        ],
        root_cause=(
            "Signature staging is enabled. Staged signatures only alarm and never block, so the SQL injection request is "
            "forwarded even though the policy is in blocking mode."
        ),
        remediation=["Disable signature staging (or enforce the staged signatures).", "Re-POST the corrected AS3 declaration.", "Repeat the attack from client1 and expect 403."],
        checks=[
            {"type": "http_status", "target": attack, "expected_value": "403", "description": "SQL injection attempt is blocked", "source_node": "client1"},
            http_check(description="Normal browsing still works"),
        ],
    )


def _waf_meta_char(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_PARAMETER_VALUE_METACHAR")

    def param(allowed: bool) -> dict[str, Any]:
        return {"parameters": [{
            "name": "name", "type": "explicit", "valueType": "user-input", "checkMetachars": True,
            "valueMetacharOverrides": [{"metachar": "0x27", "isAllowed": allowed}],
        }]}

    return _waf_lab(
        lab_id, tmos, app="Signup_WAF_App",
        broken_policy={**base, **param(False)}, fixed_policy={**base, **param(True)},
        title="Usernames with apostrophes rejected", difficulty="Beginner", minutes=20,
        symptom=f"Customers called O'Brien or D'Souza cannot register: http://{VIP}/?name=O%27Brien returns the blocking page.",
        hints=[
            "Only names with one particular character fail. Find the violation in the request log.",
            "Look at the parameter definition for 'name' in the policy.",
            "Check the meta character overrides of 'name' for 0x27 (the apostrophe).",
        ],
        root_cause="Parameter 'name' explicitly disallows the apostrophe meta character and VIOL_PARAMETER_VALUE_METACHAR is blocking.",
        remediation=["Allow 0x27 for parameter 'name'.", "Re-POST the corrected AS3 declaration.", "Repeat the request from client1."],
        checks=[http_check(url=f"http://{VIP}/?name=O%27Brien", description="Names with an apostrophe pass the WAF")],
    )


def _waf_ip_blocklist(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_BLACKLISTED_IP")
    entry = {"ipAddress": "10.1.10.0", "ipMask": "255.255.255.0"}
    return _waf_lab(
        lab_id, tmos, app="Office_WAF_App",
        broken_policy={**base, "whitelist-ips": [{**entry, "blockRequests": "always"}]},
        fixed_policy={**base, "whitelist-ips": [{**entry, "blockRequests": "policy-default"}]},
        title="WAF blocks the whole office", difficulty="Beginner", minutes=15,
        symptom=f"Since an analyst reacted to an alert last night, every user in the office gets the blocking page on http://{VIP}/.",
        hints=[
            "Everyone from one network is blocked for every URL. Look for an address-based violation.",
            "Open a blocked request and read the violation; then list the policy's IP address exceptions.",
            "Check the entry for 10.1.10.0/24.",
        ],
        root_cause="The office subnet 10.1.10.0/24 was added to the IP address exceptions with 'always block', so VIOL_BLACKLISTED_IP rejects every request from it.",
        remediation=["Set the entry back to policy default (or remove it).", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
        checks=[http_check(description="Office clients pass the WAF")],
    )


def _waf_disallowed_url(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_URL")

    def urls(allowed: bool) -> dict[str, Any]:
        return {"urls": [{"name": "/status.html", "type": "explicit", "protocol": "http", "method": "*", "isAllowed": allowed}]}

    return _waf_lab(
        lab_id, tmos, app="Status_WAF_App",
        broken_policy={**base, **urls(False)}, fixed_policy={**base, **urls(True)},
        title="Status page blocked after policy import", difficulty="Beginner", minutes=15,
        symptom=f"After a policy was copied from the old site, http://{VIP}/status.html returns the blocking page. Other pages work.",
        hints=[
            "Only one URL fails. Read the violation of the blocked request.",
            "List the explicit URLs in the policy.",
            "Check whether /status.html is marked as disallowed.",
        ],
        root_cause="The imported policy lists /status.html as a disallowed URL and VIOL_URL is blocking, so every request for it is rejected.",
        remediation=["Mark /status.html as allowed (or delete the entry).", "Re-POST the corrected AS3 declaration.", "Request /status.html from client1."],
        checks=[http_check(url=f"http://{VIP}/status.html", description="Status page passes the WAF")],
        backend_fault_cmd="echo '<html><body>OK</body></html>' > /usr/share/nginx/html/status.html",
    )


def _waf_url_length(lab_id: str, tmos: str) -> dict[str, Any]:
    base = _block("VIOL_URL_LENGTH")

    def ftype(length: int) -> dict[str, Any]:
        return {"filetypes": [{"name": "html", "type": "explicit", "allowed": True, "checkUrlLength": True, "urlLength": length}]}

    return _waf_lab(
        lab_id, tmos, app="Reports2_WAF_App",
        broken_policy={**base, **ftype(20)}, fixed_policy={**base, **ftype(1024)},
        title="Deep links to reports rejected", difficulty="Intermediate", minutes=25,
        symptom=f"Short pages load, but http://{VIP}/reports/2026/quarterly-summary.html returns the blocking page.",
        hints=[
            "Short URLs pass and long ones fail. Look for a length violation.",
            "Open the blocked request and note which length was exceeded.",
            "Check the URL length limit on the html file type.",
        ],
        root_cause="The html file type limits URLs to 20 bytes with VIOL_URL_LENGTH blocking, so any deep link to an .html page is rejected.",
        remediation=["Raise the html file type URL length (for example to 1024).", "Re-POST the corrected AS3 declaration.", "Open the report link from client1."],
        checks=[http_check(url=f"http://{VIP}/reports/2026/quarterly-summary.html", description="Long report URLs pass the WAF")],
        backend_fault_cmd="mkdir -p /usr/share/nginx/html/reports/2026 && echo '<html><body>Q</body></html>' > /usr/share/nginx/html/reports/2026/quarterly-summary.html",
    )


ALLOW_PING = {"name": "allow_ping", "action": "accept", "protocol": "icmp", "source": {"addressLists": [{"use": "client_net"}]}}


def _afm_icmp_only(lab_id: str, tmos: str) -> dict[str, Any]:
    return _afm_lab(
        lab_id, tmos, app="Ping_Fw_App",
        broken_rules=[ALLOW_PING, DROP_ALL], fixed_rules=[ALLOW_PING, ALLOW_WEB, DROP_ALL],
        title="Ping works but the website does not", difficulty="Beginner", minutes=15,
        symptom=f"Clients can ping {VIP} without loss, but http://{VIP}/ times out.",
        hints=[
            "ICMP passes and TCP does not, so compare what the firewall allows per protocol.",
            "Run 'tmsh show security firewall policy' hit counters while you curl the VIP.",
            "List the accept rules in fw_rules and the protocols they match.",
        ],
        root_cause="The rule list only accepts ICMP from the client subnet. HTTP traffic matches nothing but the final drop rule.",
        remediation=["Add an accept rule for TCP 80 from client_net above the drop rule.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
    )


def _afm_address_overlap(lab_id: str, tmos: str) -> dict[str, Any]:
    deny = {"name": "deny_bad_host", "action": "drop", "protocol": "any", "source": {"addressLists": [{"use": "bad_hosts"}]}}

    def lists(bad: str) -> dict[str, Any]:
        return {
            "client_net": {"class": "Firewall_Address_List", "addresses": [EXTERNAL_SUBNET]},
            "web_ports": {"class": "Firewall_Port_List", "ports": ["80"]},
            "bad_hosts": {"class": "Firewall_Address_List", "addresses": [bad]},
        }

    return _afm_lab(
        lab_id, tmos, app="Deny_Fw_App",
        broken_rules=[deny, ALLOW_WEB, DROP_ALL], fixed_rules=[deny, ALLOW_WEB, DROP_ALL],
        lists=lists("10.1.10.0/24"), fixed_lists=lists("10.1.10.66/32"),
        title="Deny list blocks legitimate users", difficulty="Intermediate", minutes=20,
        symptom=f"A rule to block one scanning host (10.1.10.66) was added. Now no client can reach http://{VIP}/.",
        hints=[
            "Watch which rule's counter increases while a legitimate client connects.",
            "Run 'tmsh show security firewall policy' and 'tmsh list security firewall address-list'.",
            "Check the prefix length in bad_hosts.",
        ],
        root_cause="The deny address list holds 10.1.10.0/24 instead of 10.1.10.66/32, so the drop rule matches the whole client subnet before the allow rule.",
        remediation=["Change bad_hosts to 10.1.10.66/32.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
    )


def _afm_port_direction(lab_id: str, tmos: str) -> dict[str, Any]:
    wrong = {
        "name": "allow_web",
        "action": "accept",
        "protocol": "tcp",
        "source": {"addressLists": [{"use": "client_net"}], "portLists": [{"use": "web_ports"}]},
    }
    return _afm_lab(
        lab_id, tmos, app="Dir_Fw_App",
        broken_rules=[wrong, DROP_ALL], fixed_rules=[ALLOW_WEB, DROP_ALL],
        title="Allow rule for port 80 shows zero hits", difficulty="Beginner", minutes=20,
        symptom=f"A new rule allows web clients on port 80, but its counter stays at zero and http://{VIP}/ times out.",
        hints=[
            "The rule never matches. Compare each match field with a real client packet.",
            "Capture a SYN with 'tcpdump -ni external tcp port 80' and note its source and destination ports.",
            "Check whether the port list sits under source or destination in allow_web.",
        ],
        root_cause="The port list is matched on the source port. Clients connect from random high ports to destination port 80, so the rule never matches and traffic hits the drop rule.",
        remediation=["Move web_ports from the source to the destination of allow_web.", "Re-POST the corrected AS3 declaration.", "Curl the VIP from client1."],
    )


def _fix_drill(lab_id: str, tmos: str) -> dict[str, Any]:
    """A lab for the toolkit's Fix commands tab: each fault is one it writes a tmsh fix for."""
    app = "Fix_App"
    monitor = {
        "class": "Monitor",
        "monitorType": "http",
        "send": "GET /health HTTP/1.1\r\nHost: app.lab.local\r\nConnection: close\r\n",
        "receive": "200",
        "interval": 5,
        "timeout": 5,
    }
    pool = {
        "class": "Pool",
        "loadBalancingMode": "round-robin",
        "monitors": [{"use": "web_monitor"}],
        "minimumMembersActive": 0,
        "members": [
            {"servicePort": 80, "serverAddresses": [BACKEND_IP], "shareNodes": True, "priorityGroup": 10},
            {"servicePort": 8080, "serverAddresses": [BACKEND_IP], "shareNodes": True, "priorityGroup": 5},
        ],
    }
    broken = {
        "fix_vs": {"class": "Service_HTTP", "virtualAddresses": [VIP], "virtualPort": 80, "pool": "web_pool", "snat": "auto"},
        "web_pool": pool,
        "web_monitor": monitor,
        "old_monitor": {"class": "Monitor", "monitorType": "http", "send": "GET / HTTP/1.0\r\n\r\n", "receive": "200", "interval": 5, "timeout": 16},
    }
    fixed = copy.deepcopy(broken)
    fixed["web_monitor"].update(send="GET /health HTTP/1.1\r\nHost: app.lab.local\r\nConnection: close\r\n\r\n", timeout=16)
    fixed["web_pool"]["minimumMembersActive"] = 1
    del fixed["old_monitor"]
    export = f"tmsh -c 'cd /{TENANT}/{app}; list ltm recursive' > /var/tmp/fix_app.conf"
    return _lab(
        lab_id,
        tmos,
        app=app,
        broken=broken,
        fixed=fixed,
        backend_fault_cmd="mkdir -p /usr/share/nginx/html && echo ok > /usr/share/nginx/html/health",
        title="Practice ground for the toolkit's fix scripts",
        module="LTM",
        difficulty="Intermediate",
        symptom=(
            f"http://{VIP}/ resets every connection although the web server on {BACKEND_IP} answers /health instantly. "
            "The same application also has a monitor that would flap on a slow link, a pool that ignores its priority "
            "groups, and a monitor nobody uses. Fix all four."
        ),
        minutes=30,
        hints=[
            f"Export the application's config with: {export}. Paste it into the toolkit's Fix commands tab (or the LTM viewer).",
            "The Fix commands tab writes a fix script and an undo script. Read both, then run the fix script in bash on the BIG-IP.",
            f"Check the result with 'tmsh show ltm pool /{TENANT}/{app}/web_pool members' and curl http://{VIP}/ from client1. Run the undo script to see the faults come back.",
        ],
        root_cause=(
            "The HTTP monitor's send string ends with a single CRLF, so the server waits for the end of the request and the "
            "probe times out: the pool has no available member and the virtual server resets. The same monitor's timeout "
            "equals its interval, so one late probe would mark the member down. The pool has priority groups but "
            "minimum-active-members is 0, so priority group activation is off. old_monitor is not used by anything."
        ),
        remediation=[
            "End the send string of web_monitor with \\r\\n\\r\\n and set its timeout to 16 (3 x interval + 1).",
            "Set min-active-members of web_pool to 1.",
            "Delete old_monitor.",
            "Or re-POST the corrected AS3 declaration, which does all of this.",
        ],
        checks=[
            http_check(),
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/monitor/http/~{TENANT}~{app}~web_monitor",
                "expected_value": "timeout=16",
                "description": "Monitor timeout follows the 3 x interval + 1 rule",
            },
            {
                "type": "icontrol_rest",
                "target": f"/mgmt/tm/ltm/pool/~{TENANT}~{app}~web_pool",
                "expected_value": "minActiveMembers=1",
                "description": "Priority group activation is on",
            },
        ],
    )


SCENARIOS: list[Scenario] = [
    Scenario("monitor-send", Module.LTM, Difficulty.BEGINNER, ("monitor", "send string", "health", "crlf"), _monitor_send_string),
    Scenario("pool-port", Module.LTM, Difficulty.BEGINNER, ("port", "member", "pool down", "migration"), _pool_port_mismatch),
    Scenario("ssl-cipher", Module.LTM, Difficulty.INTERMEDIATE, ("ssl", "tls", "cipher", "handshake", "certificate"), _ssl_cipher_mismatch),
    Scenario("asym-routing", Module.LTM, Difficulty.INTERMEDIATE, ("asymmetric", "routing", "snat", "route", "hang"), _asymmetric_routing),
    Scenario("monitor-flap", Module.LTM, Difficulty.INTERMEDIATE, ("flap", "flapping", "intermittent", "latency", "jitter"), _monitor_flapping),
    Scenario("irule-tcl", Module.LTM, Difficulty.EXPERT, ("irule", "tcl", "reset", "rst"), _irule_tcl_error),
    Scenario("dns-port", Module.DNS, Difficulty.BEGINNER, ("dns", "resolver", "udp", "53"), _dns_listener_port),
    Scenario("waf-method", Module.ASM_WAF, Difficulty.INTERMEDIATE, ("waf", "asm", "signature", "blocked", "403", "method"), _waf_method_block),
    Scenario("afm-acl", Module.AFM, Difficulty.INTERMEDIATE, ("afm", "firewall", "acl", "drop"), _afm_wrong_source_list),
    Scenario("monitor-receive", Module.LTM, Difficulty.BEGINNER, ("receive", "recv", "case"), _monitor_receive_case),
    Scenario("member-disabled", Module.LTM, Difficulty.BEGINNER, ("disabled", "maintenance", "admin state"), _member_disabled),
    Scenario("vs-port", Module.LTM, Difficulty.BEGINNER, ("refused", "listener", "virtual port", "8080"), _vs_port_mismatch),
    Scenario("fix-drill", Module.LTM, Difficulty.INTERMEDIATE, ("fix script", "toolkit", "tmsh fix", "undo"), _fix_drill),
    Scenario("serverssl-plain", Module.LTM, Difficulty.INTERMEDIATE, ("server-ssl", "serverssl", "re-encrypt", "reencrypt"), _server_ssl_to_plain_http),
    Scenario("irule-redirect-loop", Module.LTM, Difficulty.EXPERT, ("redirect", "loop", "302", "too many redirects"), _irule_redirect_loop),
    Scenario("dns-monitor-query", Module.DNS, Difficulty.INTERMEDIATE, ("query name", "nxdomain", "dns monitor", "typo"), _dns_monitor_query_typo),
    Scenario("waf-transparent", Module.ASM_WAF, Difficulty.EXPERT, ("sql injection", "sqli", "transparent", "pen test", "not blocked"), _waf_transparent),
    Scenario("afm-port-list", Module.AFM, Difficulty.BEGINNER, ("port list", "firewall change", "standardisation"), _afm_port_list),
    Scenario("selfip-mask", Module.LTM, Difficulty.BEGINNER, ("self ip", "netmask", "re-address", "/32"), _selfip_mask),
    Scenario("vlan-tagging", Module.LTM, Difficulty.EXPERT, ("tagged", "802.1q", "vlan tag", "arp"), _vlan_tagging),
    Scenario("connection-limit", Module.LTM, Difficulty.INTERMEDIATE, ("connection limit", "first user", "only one"), _connection_limit),
    Scenario("xff-missing", Module.LTM, Difficulty.INTERMEDIATE, ("x-forwarded-for", "xff", "client ip", "audit"), _xff_missing),
    Scenario("dns-listener-vlan", Module.DNS, Difficulty.BEGINNER, ("vlan", "listener", "internal only"), _dns_listener_vlan),
    Scenario("dns-listener-tcp", Module.DNS, Difficulty.BEGINNER, ("tcp", "truncated", "large answer"), _dns_listener_tcp),
    Scenario("waf-url-allow", Module.ASM_WAF, Difficulty.BEGINNER, ("url", "illegal url", "new path"), _waf_url_allow),
    Scenario("waf-file-type", Module.ASM_WAF, Difficulty.BEGINNER, ("file type", "json", "download"), _waf_file_type),
    Scenario("waf-param-length", Module.ASM_WAF, Difficulty.BEGINNER, ("parameter", "length", "search"), _waf_param_length),
    Scenario("waf-response-code", Module.ASM_WAF, Difficulty.INTERMEDIATE, ("404", "response code", "status"), _waf_response_code),
    Scenario("afm-rule-order", Module.AFM, Difficulty.BEGINNER, ("rule order", "top-down"), _afm_rule_order),
    Scenario("afm-protocol", Module.AFM, Difficulty.BEGINNER, ("protocol", "udp", "zero hits"), _afm_protocol),
    Scenario("afm-reject-vs-drop", Module.AFM, Difficulty.BEGINNER, ("reject", "reset"), _afm_reject),
    Scenario("afm-dest-address", Module.AFM, Difficulty.BEGINNER, ("destination", "wrong vip"), _afm_dest_address),
    Scenario("afm-port-range", Module.AFM, Difficulty.INTERMEDIATE, ("port range", "cleanup", "8008"), _afm_port_range),
    Scenario("afm-ipv6-list", Module.AFM, Difficulty.EXPERT, ("ipv6", "dual stack", "address family"), _afm_ipv6_list),
    Scenario("ltm-vs-disabled", Module.LTM, Difficulty.BEGINNER, ("disabled", "freeze", "virtual server"), _vs_disabled),
    Scenario("ltm-maintenance-irule", Module.LTM, Difficulty.BEGINNER, ("maintenance", "503", "outage page"), _maintenance_irule),
    Scenario("ltm-min-monitors", Module.LTM, Difficulty.INTERMEDIATE, ("https monitor", "minimum monitors", "two monitors"), _min_monitors),
    Scenario("ltm-vs-vlan", Module.LTM, Difficulty.BEGINNER, ("vlan", "servers but not users"), _vs_vlan),
    Scenario("ltm-irule-reject", Module.LTM, Difficulty.INTERMEDIATE, ("reject", "load test", "office"), _irule_client_reject),
    Scenario("dns-monitor-receive", Module.DNS, Difficulty.BEGINNER, ("expected answer", "upgrade", "receive"), _dns_monitor_receive),
    Scenario("dns-listener-port", Module.DNS, Difficulty.BEGINNER, ("5353", "listener port"), _dns_vs_port),
    Scenario("dns-monitor-target", Module.DNS, Difficulty.BEGINNER, ("alias", "retired", "old server"), _dns_monitor_target),
    Scenario("dns-udp-missing", Module.DNS, Difficulty.BEGINNER, ("dig +tcp", "udp listener"), _dns_udp_missing),
    Scenario("dns-vip-address", Module.DNS, Difficulty.BEGINNER, ("wrong vip", "10.1.10.54"), _dns_vip_address),
    Scenario("dns-monitor-aaaa", Module.DNS, Difficulty.INTERMEDIATE, ("aaaa", "ipv6 readiness"), _dns_monitor_aaaa),
    Scenario("waf-staging", Module.ASM_WAF, Difficulty.EXPERT, ("staging", "signatures never block"), _waf_staging),
    Scenario("waf-meta-char", Module.ASM_WAF, Difficulty.BEGINNER, ("apostrophe", "meta character"), _waf_meta_char),
    Scenario("waf-ip-blocklist", Module.ASM_WAF, Difficulty.BEGINNER, ("blacklisted ip", "office blocked", "ip exception"), _waf_ip_blocklist),
    Scenario("waf-disallowed-url", Module.ASM_WAF, Difficulty.BEGINNER, ("disallowed url", "status page"), _waf_disallowed_url),
    Scenario("waf-url-length", Module.ASM_WAF, Difficulty.INTERMEDIATE, ("url length", "deep link"), _waf_url_length),
    Scenario("afm-icmp-only", Module.AFM, Difficulty.BEGINNER, ("ping works", "icmp"), _afm_icmp_only),
    Scenario("afm-address-overlap", Module.AFM, Difficulty.INTERMEDIATE, ("deny list", "overlap", "prefix"), _afm_address_overlap),
    Scenario("afm-port-direction", Module.AFM, Difficulty.BEGINNER, ("source port", "zero hits", "direction"), _afm_port_direction),
]

# These use the building blocks above, so they are imported last.
from services.apm_labs import APM_SCENARIOS  # noqa: E402
from services.ha_scenarios import HA_SCENARIOS  # noqa: E402
from services.more_labs import MORE_SCENARIOS  # noqa: E402

SCENARIOS += HA_SCENARIOS + MORE_SCENARIOS + APM_SCENARIOS

SCENARIO_INDEX: dict[str, Scenario] = {s.key: s for s in SCENARIOS}


DIFFICULTY_ORDER = [Difficulty.BEGINNER, Difficulty.INTERMEDIATE, Difficulty.EXPERT]


def pick_scenario(request: GenerationRequest) -> Scenario:
    prompt = request.custom_scenario_prompt.lower()
    candidates = [s for s in SCENARIOS if s.module == request.module]
    if not candidates:
        supported = sorted({s.module.value for s in SCENARIOS})
        raise LookupError(
            f"The built-in scenario library has no {request.module.value} labs (it covers {', '.join(supported)}). "
            "Set up an AI provider (OPENAI_API_KEY, GEMINI_API_KEY, ANTHROPIC_API_KEY or OLLAMA_MODEL) to generate it."
        )

    def score(s: Scenario) -> tuple[int, int]:
        keyword_hits = sum(1 for k in s.keywords if k in prompt)
        distance = abs(DIFFICULTY_ORDER.index(s.difficulty) - DIFFICULTY_ORDER.index(request.difficulty))
        return (keyword_hits, -distance)

    return max(candidates, key=score)


def new_lab_id(key: str) -> str:
    return f"{key}-{secrets.token_hex(3)}"


def build_from_template(request: GenerationRequest) -> dict[str, Any]:
    if request.scenario_key:
        scenario = SCENARIO_INDEX.get(request.scenario_key)
        if scenario is None:
            raise LookupError(f"unknown scenario '{request.scenario_key}'")
        # A catalog pick keeps the scenario's own module and difficulty.
        return scenario.build(new_lab_id(scenario.key), request.tmos_version)
    scenario = pick_scenario(request)
    spec = scenario.build(new_lab_id(scenario.key), request.tmos_version)
    # Respect the learner's difficulty choice in the metadata even when the closest template differs.
    spec["metadata"]["difficulty"] = request.difficulty.value
    return spec


def example_spec(pair: bool = False, module: Module = Module.LTM) -> dict[str, Any]:
    """A reference spec embedded in the LLM prompt as a structural example."""
    if pair:
        return SCENARIO_INDEX["ha-sync-lockdown"].build("example-lab-001", "17.5.1")
    if module == Module.APM:
        return SCENARIO_INDEX["apm-group-typo"].build("example-lab-001", "17.5.1")
    return _monitor_send_string("example-lab-001", "17.5.1")
