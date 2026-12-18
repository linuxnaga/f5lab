/* ---------- Samples ---------- */
const NET_SAMPLES = [
{ name: 'HA pair with problems', note: 'overlaps, unreachable gateway, trunk misuse', text: String.raw`#TMSH-VERSION: 17.1.0

cm traffic-group /Common/traffic-group-1 {
    unit-id 1
}
cm traffic-group /Common/traffic-group-local-only { }
net interface 1.1 {
    media-active 10000SFPCR-FD
}
net interface 1.2 { }
net interface 1.3 { }
net interface 1.4 { }
net interface 1.5 {
    disabled
}
net trunk trunk_internal {
    interfaces {
        1.2
        1.4
    }
    lacp enabled
}
net trunk trunk_backup {
    interfaces {
        1.5
    }
}
net vlan /Common/external {
    interfaces {
        1.1 { }
    }
    tag 10
}
net vlan /Common/internal {
    interfaces {
        trunk_internal { }
    }
    tag 20
}
net vlan /Common/dmz {
    interfaces {
        1.1 {
            tagged
        }
    }
    tag 30
}
net vlan /Common/storage {
    interfaces {
        1.4 { }
    }
    tag 40
}
net vlan /Common/legacy {
    interfaces {
        1.3 { }
    }
    tag 50
}
net vlan /Common/lab {
    interfaces {
        1.3 { }
    }
    tag 60
}
net vlan /Common/backup {
    interfaces {
        trunk_backup { }
    }
    tag 70
}
net vlan /Common/tenant2 {
    interfaces {
        1.1 {
            tagged
        }
    }
    tag 210
}
net route-domain /Common/0 {
    id 0
    vlans {
        /Common/external
        /Common/internal
        /Common/dmz
        /Common/storage
        /Common/legacy
        /Common/lab
        /Common/backup
    }
}
net route-domain /Common/rd2 {
    id 2
    vlans {
        /Common/tenant2
    }
}
net self /Common/self_external {
    address 10.1.10.5/24
    allow-service all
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
    address 10.1.20.5/24
    allow-service {
        default
    }
    traffic-group /Common/traffic-group-local-only
    vlan /Common/internal
}
net self /Common/float_internal {
    address 10.1.20.4/24
    allow-service none
    traffic-group /Common/traffic-group-1
    vlan /Common/internal
}
net self /Common/self_dmz {
    address 10.1.30.5/24
    allow-service none
    traffic-group /Common/traffic-group-local-only
    vlan /Common/dmz
}
net self /Common/self_legacy {
    address 10.1.0.5/16
    allow-service none
    traffic-group /Common/traffic-group-local-only
    vlan /Common/legacy
}
net self /Common/self_storage {
    address 10.1.40.0/24
    allow-service none
    traffic-group /Common/traffic-group-local-only
    vlan /Common/storage
}
net self /Common/self_tenant2 {
    address 10.1.10.5%2/24
    allow-service none
    traffic-group /Common/traffic-group-local-only
    vlan /Common/tenant2
}
net route /Common/default_gw {
    gw 10.1.10.1
    network default
}
net route /Common/to_partners {
    gw 10.9.9.1
    network 172.16.0.0/16
}
net route /Common/to_lab {
    gw 10.1.20.5
    network 192.168.50.0/24
}
net route /Common/tenant2_default {
    gw 10.1.10.1%2
    network default%2
}
sys management-ip 10.1.10.250/24 { }
sys management-route /Common/default {
    gateway 10.1.10.1
    network default
}
` },
{ name: 'Healthy two-arm setup', note: 'from the LTM viewer, with virtual servers', text: LTM.SAMPLES[0].text },
];
