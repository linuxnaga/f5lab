/* ---------- Samples ---------- */
// One pair, written once: unit(n) gives unit 1 or 2. The problem sample changes a few lines.
const haUnit = n => String.raw`#TMSH-VERSION: 17.1.0

sys global-settings {
    hostname bigip${n}.example.com
}
sys management-ip 192.0.2.1${n}/24 { }
cm device /Common/bigip1.example.com {
    configsync-ip 10.9.9.11
    hostname bigip1.example.com
    management-ip 192.0.2.11
    mirror-ip 10.9.9.11
    ${n === 1 ? 'self-device true\n    ' : ''}unicast-address {
        {
            effective-ip 10.9.9.11
            effective-port 1026
            ip 10.9.9.11
        }
        {
            effective-ip management-ip
            effective-port 1026
            ip management-ip
        }
    }
}
cm device /Common/bigip2.example.com {
    configsync-ip 10.9.9.12
    hostname bigip2.example.com
    management-ip 192.0.2.12
    mirror-ip 10.9.9.12
    ${n === 2 ? 'self-device true\n    ' : ''}unicast-address {
        {
            effective-ip 10.9.9.12
            effective-port 1026
            ip 10.9.9.12
        }
        {
            effective-ip management-ip
            effective-port 1026
            ip management-ip
        }
    }
}
cm device-group /Common/failover_dg {
    devices {
        /Common/bigip1.example.com { }
        /Common/bigip2.example.com { }
    }
    network-failover enabled
    type sync-failover
}
cm traffic-group /Common/traffic-group-1 {
    ha-order {
        /Common/bigip1.example.com
        /Common/bigip2.example.com
    }
    mac 02:01:d7:93:35:08
    unit-id 1
}
net vlan /Common/external {
    interfaces {
        1.1 { }
    }
    tag 10
}
net vlan /Common/internal {
    interfaces {
        1.2 { }
    }
    tag 20
}
net vlan /Common/ha {
    interfaces {
        1.3 { }
    }
    tag 99
}
net self /Common/self_external {
    address 10.1.10.${n + 4}/24
    allow-service none
    traffic-group /Common/traffic-group-local-only
    vlan /Common/external
}
net self /Common/float_external {
    address 10.1.10.4/24
    allow-service none
    traffic-group /Common/traffic-group-1
    vlan /Common/external
}
net self /Common/self_internal {
    address 10.1.20.${n + 4}/24
    allow-service none
    traffic-group /Common/traffic-group-local-only
    vlan /Common/internal
}
net self /Common/float_internal {
    address 10.1.20.4/24
    allow-service none
    traffic-group /Common/traffic-group-1
    vlan /Common/internal
}
net self /Common/self_ha {
    address 10.9.9.1${n}/24
    allow-service {
        default
    }
    traffic-group /Common/traffic-group-local-only
    vlan /Common/ha
}
net route /Common/default_gw {
    gw 10.1.10.1
    network default
}
ltm pool /Common/web_pool {
    members {
        /Common/10.1.20.11:80 {
            address 10.1.20.11
        }
        /Common/10.1.20.12:80 {
            address 10.1.20.12
        }
    }
    monitor /Common/http
}
ltm virtual /Common/vs_web {
    destination /Common/10.1.10.100:80
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/web_pool
    profiles {
        /Common/http { }
        /Common/tcp { }
    }
    source-address-translation {
        type automap
    }
}
`;
const haBroken = () => {
  const b = haUnit(2)
    .replace('    tag 20\n', '    tag 21\n')                                                    // VLAN tag differs
    .replace('address 10.1.20.6/24', 'address 10.1.20.5/24')                                  // same local self IP as unit 1
    .replace('net self /Common/self_ha {\n    address 10.9.9.12/24\n    allow-service {\n        default\n    }', 'net self /Common/self_ha {\n    address 10.9.9.12/24\n    allow-service none')   // lockdown blocks sync and failover
    .replace('net route /Common/default_gw {\n    gw 10.1.10.1\n    network default\n}\n', '')   // route missing
    .replace('    address 10.1.10.4/24\n    allow-service none\n    traffic-group /Common/traffic-group-1', '    address 10.1.10.3/24\n    allow-service none\n    traffic-group /Common/traffic-group-1')  // floating differs
    .replace('        /Common/10.1.20.12:80 {\n            address 10.1.20.12\n        }\n', '')    // synced config differs
    + 'net vlan /Common/dmz {\n    interfaces {\n        1.4 { }\n    }\n    tag 30\n}\n';           // VLAN on one unit only
  return b;
};
const HA_SAMPLES = [
  { name: 'Pair with problems', note: 'lockdown, tags, floating IPs, out of sync', a: haUnit(1), b: haBroken() },
  { name: 'Healthy pair', note: 'two units that match', a: haUnit(1), b: haUnit(2) },
];
