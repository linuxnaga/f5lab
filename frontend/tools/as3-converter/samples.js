/* ---------- Samples ---------- */
const AS3_SAMPLES = [
{ name: 'Web app with SSL offload', note: 'from the LTM viewer: HTTPS, policy, redirect', text: LTM.SAMPLES[0].text },
{ name: 'Partitioned app', note: 'partition, server SSL, SNAT pool, layer 4', text: String.raw`#TMSH-VERSION: 17.1.0

ltm data-group internal /App1/dg_maint_ips {
    records {
        10.0.0.0/8 { }
        192.168.50.10 {
            data "ops jump host"
        }
    }
    type ip
}
ltm monitor http /App1/http_base {
    defaults-from /Common/http
    destination *:*
    interval 10
    recv "ready"
    send "GET /ready HTTP/1.1\r\nHost: app1.example.com\r\nConnection: close\r\n\r\n"
    timeout 31
}
ltm monitor http /App1/http_app {
    defaults-from /App1/http_base
    recv "READY"
}
ltm monitor tcp /App1/tcp_ssh {
    defaults-from /Common/tcp
    destination *:*
    interval 10
    recv SSH-2.0
    timeout 31
}
ltm persistence source-addr /App1/src_persist {
    defaults-from /Common/source_addr
    timeout 1800
}
ltm pool /App1/pool_app {
    load-balancing-mode ratio-member
    members {
        /App1/10.4.20.11:8443 {
            address 10.4.20.11
            ratio 2
        }
        /App1/10.4.20.12:8443 {
            address 10.4.20.12
        }
    }
    monitor /App1/http_app
}
ltm pool /App1/pool_ssh {
    members {
        /App1/10.4.20.11:ssh {
            address 10.4.20.11
        }
    }
    monitor /App1/tcp_ssh
}
ltm profile client-ssl /App1/clientssl_app {
    cert-key-chain {
        app1_0 {
            cert /App1/app1.example.com.crt
            key /App1/app1.example.com.key
        }
    }
    ciphers ECDHE+AES-GCM:ECDHE+AES
    defaults-from /Common/clientssl
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
}
ltm profile server-ssl /App1/serverssl_app {
    defaults-from /Common/serverssl
    peer-cert-mode require
    server-name app1.example.com
}
ltm rule /App1/irule_maint {
when HTTP_REQUEST {
    if { [HTTP::path] starts_with "/admin" and not [class match [IP::client_addr] equals dg_maint_ips] } {
        HTTP::respond 403 content "Admin pages are internal only"
        return
    }
    if { [HTTP::path] starts_with "/legacy" } {
        pool pool_app member 10.4.20.12 8443
    }
}
}
ltm snatpool /App1/snat_app {
    members {
        /App1/10.4.20.50
        /App1/10.4.20.51
    }
}
ltm virtual /App1/vs_app {
    description "App1 web front end"
    destination /App1/10.4.10.10:https
    ip-protocol tcp
    mask 255.255.255.255
    persist {
        /App1/src_persist {
            default yes
        }
    }
    pool /App1/pool_app
    profiles {
        /App1/clientssl_app {
            context clientside
        }
        /App1/serverssl_app {
            context serverside
        }
        /Common/http { }
        /Common/tcp-lan-optimized {
            context serverside
        }
        /Common/tcp-wan-optimized {
            context clientside
        }
    }
    rules {
        /App1/irule_maint
    }
    source 0.0.0.0/0
    source-address-translation {
        pool /App1/snat_app
        type snat
    }
    translate-address enabled
    translate-port enabled
    vlans {
        /Common/external
    }
    vlans-enabled
}
ltm virtual /App1/vs_app_ssh {
    destination /App1/10.4.10.10:ssh
    ip-protocol tcp
    mask 255.255.255.255
    pool /App1/pool_ssh
    profiles {
        /Common/fastL4 { }
    }
    source 10.0.0.0/8
    source-address-translation {
        pool /App1/snat_app
        type snat
    }
    translate-address enabled
    translate-port enabled
}
` },
{ name: 'Broken config', note: 'from the LTM viewer: what cannot convert', text: LTM.SAMPLES[1].text },
];
