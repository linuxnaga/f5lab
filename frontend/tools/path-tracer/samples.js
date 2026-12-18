/* ---------- Samples ---------- */
const PATH_SAMPLES = [
{ name: 'Paths with problems', note: 'one-arm without SNAT, unreachable member, firewall', text: String.raw`#TMSH-VERSION: 17.1.0

cm traffic-group /Common/traffic-group-1 { }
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
net vlan /Common/legacy {
    interfaces {
        1.3 { }
    }
    tag 30
}
net self /Common/self_external {
    address 10.1.10.5/24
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
    address 10.1.20.5/24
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
net self /Common/self_legacy {
    address 10.1.30.5/24
    allow-service none
    traffic-group /Common/traffic-group-local-only
    vlan /Common/legacy
}
net route /Common/default_gw {
    gw 10.1.10.1
    network default
}
net route /Common/quarantine {
    network 10.1.40.0/24
    blackhole
}
net route /Common/to_apps {
    gw 10.1.20.1
    network 10.50.0.0/16
}
ltm node /Common/10.1.20.11 {
    address 10.1.20.11
}
ltm node /Common/10.1.20.12 {
    address 10.1.20.12
}
ltm node /Common/10.1.10.40 {
    address 10.1.10.40
}
ltm node /Common/10.50.3.7 {
    address 10.50.3.7
}
ltm node /Common/10.1.30.20 {
    address 10.1.30.20
}
ltm node /Common/10.1.40.9 {
    address 10.1.40.9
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
}
ltm pool /Common/onearm_pool {
    members {
        /Common/10.1.10.40:8080 {
            address 10.1.10.40
        }
    }
}
ltm pool /Common/apps_pool {
    members {
        /Common/10.50.3.7:443 {
            address 10.50.3.7
        }
    }
}
ltm pool /Common/legacy_pool {
    members {
        /Common/10.1.30.20:80 {
            address 10.1.30.20
        }
    }
}
ltm pool /Common/lost_pool {
    members {
        /Common/10.1.40.9:80 {
            address 10.1.40.9
        }
    }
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
ltm virtual /Common/vs_onearm {
    destination /Common/10.1.10.101:80
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/onearm_pool
    profiles {
        /Common/tcp { }
    }
}
ltm virtual /Common/vs_apps {
    destination /Common/10.1.10.102:443
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/apps_pool
    profiles {
        /Common/tcp { }
    }
}
ltm virtual /Common/vs_legacy {
    destination /Common/10.1.10.103:80
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/legacy_pool
    profiles {
        /Common/tcp { }
    }
    source-address-translation {
        type automap
    }
}
ltm virtual /Common/vs_lost {
    destination /Common/10.1.10.104:80
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/lost_pool
    profiles {
        /Common/tcp { }
    }
    source-address-translation {
        type automap
    }
}
ltm virtual /Common/vs_admin {
    destination /Common/10.1.10.105:22
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/web_pool
    profiles {
        /Common/tcp { }
    }
    source-address-translation {
        type automap
    }
    fw-enforced-policy /Common/admin_policy
}
security firewall policy /Common/admin_policy {
    rules {
        allow_jump_hosts {
            action accept
            log yes
            ip-protocol tcp
            source {
                addresses {
                    10.1.10.0/28 { }
                }
            }
        }
        drop_rest {
            action drop
            log yes
        }
    }
}
` },
{ name: 'Healthy two-arm setup', note: 'from the LTM viewer', text: LTM.SAMPLES[0].text },
{ name: 'Two-arm with live state', note: 'tmsh show output: a member down', text: LTM.SAMPLES[0].text, state: STATE_SAMPLE },
];
