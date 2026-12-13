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
LINUX_IMAGE = "ghcr.io/srl-labs/network-multitool:latest"
DNS_IMAGE = "4km3/dnsmasq:2.90-r3"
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
    Scenario("serverssl-plain", Module.LTM, Difficulty.INTERMEDIATE, ("server-ssl", "serverssl", "re-encrypt", "reencrypt"), _server_ssl_to_plain_http),
    Scenario("irule-redirect-loop", Module.LTM, Difficulty.EXPERT, ("redirect", "loop", "302", "too many redirects"), _irule_redirect_loop),
    Scenario("dns-monitor-query", Module.DNS, Difficulty.INTERMEDIATE, ("query name", "nxdomain", "dns monitor", "typo"), _dns_monitor_query_typo),
    Scenario("waf-transparent", Module.ASM_WAF, Difficulty.EXPERT, ("sql injection", "sqli", "transparent", "pen test", "not blocked"), _waf_transparent),
    Scenario("afm-port-list", Module.AFM, Difficulty.BEGINNER, ("port list", "firewall change", "standardisation"), _afm_port_list),
]

SCENARIO_INDEX: dict[str, Scenario] = {s.key: s for s in SCENARIOS}


DIFFICULTY_ORDER = [Difficulty.BEGINNER, Difficulty.INTERMEDIATE, Difficulty.EXPERT]


def pick_scenario(request: GenerationRequest) -> Scenario:
    prompt = request.custom_scenario_prompt.lower()
    candidates = [s for s in SCENARIOS if s.module == request.module]
    if not candidates:
        supported = sorted({s.module.value for s in SCENARIOS})
        raise LookupError(
            f"The built-in scenario library has no {request.module.value} labs (it covers {', '.join(supported)}). "
            "Set OPENAI_API_KEY or GEMINI_API_KEY to generate this module with an LLM."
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


def example_spec() -> dict[str, Any]:
    """A reference spec embedded in the LLM prompt as a structural example."""
    return _monitor_send_string("example-lab-001", "17.5.1")
