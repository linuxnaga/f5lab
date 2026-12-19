"""Labs with two BIG-IPs: a sync-failover pair with one thing wrong.

Both units are onboarded as a healthy pair by Declarative Onboarding. The fault is then made on one
unit with a small iControl REST change (DeviceFault), because a blocked sync port or a missing config
sync address during onboarding would stop the pair from ever forming.

Imported by scenario_library, which has the shared building blocks.
"""

from __future__ import annotations

import copy
from typing import Any

from models.lab_spec import CLIENT_IP, EXTERNAL_SUBNET, HA_SUBNET, INTERNAL_SUBNET, BIGIP_PASSWORD_PLACEHOLDER, BIGIP_USER_PLACEHOLDER
from services import scenario_library as lib

UNITS = ("bigip1", "bigip2")
HOSTS = {"bigip1": "bigip1.lab.local", "bigip2": "bigip2.lab.local"}
LAST = {"bigip1": 245, "bigip2": 246}
FLOATING_SELF = "10.1.20.244"
HA_IP = {u: f"10.1.30.{LAST[u]}" for u in UNITS}
GROUP = "failoverGroup"
APP = "Pair_App"


def ha_nodes(tmos: str) -> list[dict[str, Any]]:
    client, first, backend = lib.base_nodes(tmos, ram_mb=4096, backend_gateway=FLOATING_SELF)
    second = dict(first, id="bigip2", mgmt_ip="172.20.20.6")
    return [client, first, second, backend]


def ha_links() -> list[dict[str, Any]]:
    """External and internal are shared segments: every link on one subnet is the same network."""
    links = []
    for unit in UNITS:
        links.append({"endpoints": ["client1:eth1", f"{unit}:1.1"], "subnet": EXTERNAL_SUBNET, "vlan_name": "external", "impairment": None})
    for unit in UNITS:
        links.append({"endpoints": [f"{unit}:1.2", "backend1:eth1"], "subnet": INTERNAL_SUBNET, "vlan_name": "internal", "impairment": None})
    links.append({"endpoints": ["bigip1:1.3", "bigip2:1.3"], "subnet": HA_SUBNET, "vlan_name": "ha", "impairment": None})
    return links


def ha_do(unit: str) -> dict[str, Any]:
    do = lib.base_do()
    common, last = do["Common"], LAST[unit]
    common["mySystem"]["hostname"] = HOSTS[unit]
    common["external-self"]["address"] = f"10.1.10.{last}/24"
    common["internal-self"]["address"] = f"10.1.20.{last}/24"
    common.update({
        "internal-float": {"class": "SelfIp", "address": f"{FLOATING_SELF}/24", "vlan": "internal", "allowService": "none", "trafficGroup": "traffic-group-1"},
        "ha": {"class": "VLAN", "tag": 4092, "mtu": 1500, "interfaces": [{"name": "1.3", "tagged": False}]},
        "ha-self": {"class": "SelfIp", "address": f"{HA_IP[unit]}/24", "vlan": "ha", "allowService": "default", "trafficGroup": "traffic-group-local-only"},
        "configSync": {"class": "ConfigSync", "configsyncIp": "/Common/ha-self/address"},
        "failoverAddress": {"class": "FailoverUnicast", "address": "/Common/ha-self/address"},
        GROUP: {
            "class": "DeviceGroup", "type": "sync-failover", "members": [HOSTS[u] for u in UNITS], "owner": f"/Common/{GROUP}/members/0",
            "autoSync": True, "saveOnAutoSync": False, "networkFailover": True, "fullLoadOnSync": False, "asmSync": False,
        },
        # The lab's own BIG-IP login, filled in when the declaration is sent.
        "trust": {
            "class": "DeviceTrust", "localUsername": BIGIP_USER_PLACEHOLDER, "localPassword": BIGIP_PASSWORD_PLACEHOLDER,
            "remoteHost": "172.20.20.5", "remoteUsername": BIGIP_USER_PLACEHOLDER, "remotePassword": BIGIP_PASSWORD_PLACEHOLDER,
        },
    })
    return do


def _ha_lab(lab_id: str, tmos: str, *, faults: list[dict[str, Any]], title: str, difficulty: str, minutes: int, symptom: str,
            hints: list[str], root_cause: str, remediation: list[str], checks: list[dict[str, Any]]) -> dict[str, Any]:
    objs = {
        "pair_vs": {"class": "Service_HTTP", "virtualAddresses": [lib.VIP], "virtualPort": 80, "pool": "pair_pool", "snat": "auto"},
        "pair_pool": lib.http_pool(),
    }
    as3 = lib.as3_wrap(APP, objs, lab_id)
    return {
        "metadata": {"lab_id": lab_id, "title": title, "module": "LTM", "difficulty": difficulty, "symptom_description": symptom, "estimated_minutes": minutes},
        "tmos_version": tmos,
        "nodes": ha_nodes(tmos),
        "links": ha_links(),
        "f5_payloads": {"do_json": ha_do("bigip1"), "peer_do_json": {"bigip2": ha_do("bigip2")}, "as3_json": as3, "backend_fault_cmd": None, "device_faults": faults},
        "troubleshooting_guide": {
            "progressive_hints": hints, "root_cause_explanation": root_cause, "remediation_steps": remediation, "fixed_as3_json": copy.deepcopy(as3),
        },
        "verification_checks": checks,
    }


SYNC = {"type": "ha_state", "target": "sync", "expected_value": "in-sync", "description": "Both units report In Sync"}
ONE_ACTIVE = {"type": "ha_state", "target": "failover", "expected_value": "one-active", "description": "Exactly one unit is active"}


def _sync_lockdown(lab_id: str, tmos: str) -> dict[str, Any]:
    return _ha_lab(
        lab_id, tmos, title="Config sync broken after a security review", difficulty="Beginner", minutes=20,
        faults=[{"node": "bigip2", "path": "/mgmt/tm/net/self/~Common~ha-self", "body": {"allowService": "none"}, "fixed": {"allowService": "default"}}],
        symptom=(
            "Since last week's security review the HA pair shows Disconnected and changes made on one unit never reach the other. "
            "The units can still ping each other over the HA network, and the website is up."
        ),
        hints=[
            "Ping works, so the network between the units is fine. Config sync needs more than ping: think about which ports it uses.",
            "On each unit run 'tmsh show cm sync-status' and 'tmsh list net self ha-self allow-service', and compare the two units.",
            "Config sync uses TCP 4353 to the peer's config sync address. Check the port lockdown on bigip2's ha-self.",
        ],
        root_cause=(
            "Port lockdown on bigip2's HA self IP was set to 'allow none'. bigip2 answers ping there but drops TCP 4353, which config sync "
            "uses, and UDP 1026, which network failover uses, so bigip1 cannot reach its peer."
        ),
        remediation=[
            "On bigip2: tmsh modify net self ha-self allow-service default",
            "Wait for 'tmsh show cm sync-status' to connect, then sync from the unit with the right config: tmsh run cm config-sync to-group failoverGroup",
            "Save on both units: tmsh save sys config",
        ],
        checks=[SYNC, ONE_ACTIVE, lib.http_check()],
    )


def _both_active(lab_id: str, tmos: str) -> dict[str, Any]:
    fault = {"path": "/mgmt/tm/net/self/~Common~ha-self", "body": {"allowService": ["tcp:4353"]}, "fixed": {"allowService": "default"}}
    return _ha_lab(
        lab_id, tmos, title="Both BIG-IPs claim to be active", difficulty="Intermediate", minutes=30,
        faults=[dict(fault, node=u) for u in UNITS],
        symptom=(
            f"Users of http://{lib.VIP}/ see random stalls, and the switch keeps logging the VIP's MAC address moving between two ports. "
            "Both BIG-IPs show ACTIVE. Config sync works and the pair reports In Sync."
        ),
        hints=[
            "Each unit thinks the other is dead although config sync works. Sync and failover talk over different ports.",
            "Run 'tmsh show cm failover-status' on both units and look at the unicast addresses' status, then 'tcpdump -ni ha udp port 1026'.",
            "Look at exactly which services ha-self allows: tmsh list net self ha-self allow-service.",
        ],
        root_cause=(
            "Port lockdown on ha-self was narrowed to TCP 4353 on both units. Config sync keeps working, but network failover heartbeats on "
            "UDP 1026 are dropped, so each unit believes its peer is gone and goes active. Both then answer for the VIP."
        ),
        remediation=[
            "On both units: tmsh modify net self ha-self allow-service default   (or add udp:1026 to the custom list)",
            "Check 'tmsh show cm failover-status': one unit must go to standby.",
            "Save on both units: tmsh save sys config",
        ],
        checks=[ONE_ACTIVE, SYNC],
    )


def _stale_standby(lab_id: str, tmos: str) -> dict[str, Any]:
    vs = f"~{lib.TENANT}~{APP}~pair_vs"
    pool = f"/{lib.TENANT}/{APP}/pair_pool"
    return _ha_lab(
        lab_id, tmos, title="Application dies whenever the pair fails over", difficulty="Intermediate", minutes=30,
        faults=[
            {"node": "bigip1", "path": f"/mgmt/tm/cm/device-group/~Common~{GROUP}", "body": {"autoSync": "disabled"}, "fixed": {"autoSync": "enabled"}},
            {"node": "bigip2", "path": f"/mgmt/tm/ltm/virtual/{vs}", "body": {"pool": "none"}, "fixed": {"pool": pool}},
        ],
        symptom=(
            f"http://{lib.VIP}/ works while bigip1 is active. In the last two failover tests every connection was reset as soon as bigip2 took "
            "over, and it recovered when bigip1 came back. Nobody remembers changing the application."
        ),
        hints=[
            "The application itself is fine on one unit. Compare what the two units are configured to do, not the servers.",
            "Run 'tmsh show cm sync-status' and 'tmsh list ltm virtual /LabTenant/Pair_App/pair_vs' on both units, or open both configs in the HA pair check.",
            "Two things to find: what differs on bigip2's virtual server, and which device group setting let the units drift apart.",
        ],
        root_cause=(
            "Automatic sync is off for the device group, so the units drifted apart: on bigip2 the virtual server has no pool. When bigip2 is "
            "active it accepts connections and has nowhere to send them, so it resets them."
        ),
        remediation=[
            "From bigip1, which has the right config: tmsh run cm config-sync to-group failoverGroup",
            "Turn automatic sync back on: tmsh modify cm device-group failoverGroup auto-sync enabled",
            "Fail over on purpose (tmsh run sys failover standby on the active unit) and curl the VIP again.",
        ],
        checks=[
            {"type": "icontrol_rest", "target": f"/mgmt/tm/ltm/virtual/{vs}", "expected_value": f"pool={pool}", "source_node": "bigip2", "description": "The standby's virtual server has its pool"},
            {"type": "icontrol_rest", "target": f"/mgmt/tm/cm/device-group/~Common~{GROUP}", "expected_value": "autoSync=enabled", "source_node": "bigip1", "description": "The device group syncs by itself"},
            SYNC,
        ],
    )


def _configsync_address(lab_id: str, tmos: str) -> dict[str, Any]:
    path = f"/mgmt/tm/cm/device/~Common~{HOSTS['bigip2']}"
    return _ha_lab(
        lab_id, tmos, title="Replaced unit never syncs with its peer", difficulty="Beginner", minutes=20,
        faults=[{"node": "bigip2", "path": path, "body": {"configsyncIp": "none"}, "fixed": {"configsyncIp": HA_IP["bigip2"]}}],
        symptom=(
            "bigip2 was rebuilt after a hardware failure and added back to the pair. Failover works, but the pair stays out of sync and every "
            f"attempt to sync fails. Clients at {CLIENT_IP} notice nothing yet."
        ),
        hints=[
            "Failover works, so the units hear each other. Sync needs each device to announce an address of its own for it.",
            "Run 'tmsh list cm device configsync-ip' and compare the two devices.",
            "Which self IP should bigip2 offer for config sync? Look at what bigip1 uses.",
        ],
        root_cause=(
            "bigip2 has no config sync address (configsync-ip none). Its peer has no address to send the configuration to, so every sync fails, "
            "while network failover, which uses the unicast addresses, keeps working."
        ),
        remediation=[
            f"On bigip2: tmsh modify cm device {HOSTS['bigip2']} configsync-ip {HA_IP['bigip2']}",
            "Then sync from bigip1: tmsh run cm config-sync to-group failoverGroup",
            "Save on both units: tmsh save sys config",
        ],
        checks=[SYNC, ONE_ACTIVE],
    )


HA_SCENARIOS = [
    lib.Scenario("ha-sync-lockdown", lib.Module.LTM, lib.Difficulty.BEGINNER, ("config sync", "port lockdown", "disconnected"), _sync_lockdown),
    lib.Scenario("ha-both-active", lib.Module.LTM, lib.Difficulty.INTERMEDIATE, ("active/active", "both active", "split brain", "1026"), _both_active),
    lib.Scenario("ha-stale-standby", lib.Module.LTM, lib.Difficulty.INTERMEDIATE, ("failover", "standby", "ha pair", "auto-sync"), _stale_standby),
    lib.Scenario("ha-configsync-address", lib.Module.LTM, lib.Difficulty.BEGINNER, ("configsync-ip", "config sync address", "replaced unit"), _configsync_address),
]
