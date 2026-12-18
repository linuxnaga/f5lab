/* ---------- Samples ---------- */
const FW_SAMPLES = [
{ name: 'Policies with problems', note: 'shadowed rules, open admin ports, no logging', text: String.raw`#TMSH-VERSION: 17.1.0

security firewall address-list /Common/admins {
    addresses {
        10.50.0.0/24 { }
        10.50.1.10-10.50.1.20 { }
    }
}
security firewall address-list /Common/web_servers {
    addresses {
        10.1.10.100 { }
        10.1.10.101 { }
    }
}
security firewall address-list /Common/internal_nets {
    addresses {
        10.0.0.0/8 { }
        172.16.0.0/12 { }
    }
    address-lists {
        /Common/admins
    }
}
security firewall address-list /Common/blocked_countries {
    geo {
        KP { }
        IR { }
    }
}
security firewall address-list /Common/old_partners {
    addresses {
        198.51.100.0/24 { }
    }
}
security firewall port-list /Common/web_ports {
    ports {
        80 { }
        443 { }
    }
}
security firewall port-list /Common/mgmt_ports {
    ports {
        22 { }
        3389 { }
    }
}
security firewall rule-list /Common/baseline {
    rules {
        block_geo {
            action drop
            log yes
            source {
                address-lists {
                    /Common/blocked_countries
                }
            }
        }
        allow_icmp {
            action accept
            ip-protocol icmp
        }
    }
}
security firewall policy /Common/global_policy {
    rules {
        baseline {
            rule-list /Common/baseline
        }
        allow_internal {
            action accept-decisively
            log yes
            source {
                address-lists {
                    /Common/internal_nets
                }
            }
        }
    }
}
security firewall policy /Common/web_policy {
    rules {
        allow_web {
            action accept
            ip-protocol tcp
            destination {
                address-lists {
                    /Common/web_servers
                }
                port-lists {
                    /Common/web_ports
                }
            }
        }
        block_bad_host {
            action drop
            ip-protocol tcp
            source {
                addresses {
                    203.0.113.66 { }
                }
            }
            destination {
                addresses {
                    10.1.10.100 { }
                }
                ports {
                    443 { }
                }
            }
        }
        allow_admin {
            action accept
            ip-protocol tcp
            destination {
                port-lists {
                    /Common/mgmt_ports
                }
            }
        }
        allow_https_again {
            action accept
            ip-protocol tcp
            destination {
                addresses {
                    10.1.10.101 { }
                }
                ports {
                    443 { }
                }
            }
        }
        temp_debug {
            action accept
            status disabled
        }
        deny_all {
            action drop
        }
    }
}
security firewall policy /Common/dns_policy {
    rules {
        allow_dns {
            action accept
            ip-protocol udp
            destination {
                ports {
                    53 { }
                }
            }
        }
        allow_all {
            action accept
        }
        reject_rest {
            action reject
            log yes
        }
    }
}
security firewall policy /Common/legacy_policy {
    rules {
        allow_partners {
            action accept
            source {
                address-lists {
                    /Common/partner_nets
                }
            }
        }
    }
}
security firewall policy /Common/new_policy {
    rules {
        drop_telnet {
            action drop
            log yes
            ip-protocol tcp
            destination {
                ports {
                    23 { }
                }
            }
        }
    }
}
security firewall global-rules {
    enforced-policy /Common/global_policy
}
security firewall management-ip-rules {
    rules {
        allow_admins_ssh {
            action accept
            ip-protocol tcp
            source {
                address-lists {
                    /Common/admins
                }
            }
            destination {
                ports {
                    22 { }
                    443 { }
                }
            }
        }
        drop_rest {
            action drop
            log yes
        }
    }
}
net route-domain /Common/0 {
    id 0
    fw-staged-policy /Common/new_policy
}
net self /Common/self_external {
    address 10.1.10.5/24
    vlan /Common/external
    fw-enforced-policy /Common/web_policy
}
ltm virtual /Common/vs_web {
    destination /Common/10.1.10.100:443
    ip-protocol tcp
    fw-enforced-policy /Common/web_policy
}
ltm virtual /Common/vs_dns {
    destination /Common/10.1.10.53:53
    ip-protocol udp
    fw-enforced-policy /Common/dns_policy
}
sys db tm.fw.defaultaction {
    value "drop"
}
` },
{ name: 'Clean policy', note: 'allow-list per virtual server, logged drop', text: String.raw`security firewall address-list /Common/app_servers {
    addresses {
        10.1.20.0/28 { }
    }
}
security firewall port-list /Common/https {
    ports {
        443 { }
    }
}
security firewall policy /Common/app_policy {
    rules {
        allow_https {
            action accept
            ip-protocol tcp
            log yes
            destination {
                address-lists {
                    /Common/app_servers
                }
                port-lists {
                    /Common/https
                }
            }
        }
        drop_rest {
            action drop
            log yes
        }
    }
}
ltm virtual /Common/vs_app {
    destination /Common/10.1.20.5:443
    ip-protocol tcp
    fw-enforced-policy /Common/app_policy
}
` },
];
