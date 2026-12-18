/* ---------- Samples ---------- */
const SAN_SAMPLES = [
{ name: 'Config with company details', note: 'public IPs, domains, users, secrets', text: String.raw`#TMSH-VERSION: 17.1.0

sys global-settings {
    hostname bigip-dc1.acmebank-demo.com
}
sys snmp {
    communities {
        /Common/ops_ro {
            community-name AcmeR3adOnly
            source 10.40.0.0/16
        }
    }
    sys-contact "netops@acmebank-demo.com"
    sys-location "Acme HQ, 5th floor"
}
auth user jsmith {
    description "John Smith, payments team"
    encrypted-password $6$pQ1x9bAz$Qn3gHkqzLrN0vYcWbE7pT2sXo8uJmAiRfD4lK6hC1eV5yZ
    partition-access {
        all-partitions {
            role admin
        }
    }
    shell tmsh
}
auth ldap /Common/system-auth {
    bind-dn "cn=svc_bigip,ou=Service Accounts,dc=acmebank-demo,dc=com"
    bind-pw $M$Lw$k2Vd8PqZb3fXyT7mN1sR6uA0==
    search-base-dn "dc=acmebank-demo,dc=com"
    servers { ldap1.acmebank-demo.com }
}
auth partition Payments { }
net vlan /Common/external {
    interfaces {
        1.1 { }
    }
    tag 100
}
net vlan /Common/pay_backend {
    interfaces {
        1.2 { }
    }
    tag 210
}
net self /Common/self_ext {
    address 81.2.69.140/28
    vlan /Common/external
    traffic-group /Common/traffic-group-local-only
}
net self /Common/float_ext {
    address 81.2.69.142/28
    vlan /Common/external
    traffic-group /Common/traffic-group-1
}
net self /Common/self_pay {
    address 10.40.12.5/22
    vlan /Common/pay_backend
    traffic-group /Common/traffic-group-local-only
}
net self /Common/float_pay {
    address 10.40.12.4/22
    vlan /Common/pay_backend
    traffic-group /Common/traffic-group-1
}
net route /Common/default {
    gw 81.2.69.129
    network default
}
net route /Common/to_mainframe {
    gw 10.40.15.254
    network 10.77.0.0/16
}
ltm monitor https /Payments/mon_paygw {
    defaults-from /Common/https
    send "GET /health HTTP/1.1\r\nHost: paygw.acmebank-demo.com\r\nConnection: close\r\n\r\n"
    recv "200 OK"
    username monitor_svc
    password Wint3r2026!
}
ltm node /Payments/paygw-01.acmebank-demo.com {
    address 10.40.13.21
}
ltm node /Payments/paygw-02.acmebank-demo.com {
    address 10.40.13.22
}
ltm pool /Payments/pool_paygw {
    members {
        /Payments/paygw-01.acmebank-demo.com:8443 {
            address 10.40.13.21
        }
        /Payments/paygw-02.acmebank-demo.com:8443 {
            address 10.40.13.22
        }
    }
    monitor /Payments/mon_paygw
}
ltm rule /Payments/irule_paygw_acl {
when CLIENT_ACCEPTED {
    # Partner office and the fraud team
    if { [IP::addr [IP::client_addr] equals 81.2.69.0/24] or [IP::addr [IP::client_addr] equals 2001:470:1f0b:9c::/64] } {
        log local0. "partner access from [IP::client_addr]"
    } else {
        HTTP::respond 403 content "Contact security@acmebank-demo.com"
    }
    set static::api_key "9f3Kx2mQ7vLp0aZ8wR5tY1uB6nC4dE3h"
}
}
ltm profile client-ssl /Payments/clientssl_paygw {
    cert /Common/pay.acmebank-demo.com.crt
    key /Common/pay.acmebank-demo.com.key
    passphrase $M$Kq$9aPq1mXrB2vN7sT0==
    defaults-from /Common/clientssl
}
ltm virtual /Payments/vs_paygw_https {
    destination /Payments/81.2.69.150:443
    ip-protocol tcp
    mask 255.255.255.255
    pool /Payments/pool_paygw
    profiles {
        /Common/http { }
        /Common/tcp { }
        /Payments/clientssl_paygw {
            context clientside
        }
    }
    rules {
        /Payments/irule_paygw_acl
    }
    source-address-translation {
        type automap
    }
    vlans {
        /Common/external
    }
    vlans-enabled
}
sys file ssl-cert /Common/pay.acmebank-demo.com.crt {
    checksum SHA1:1704:4a1f3c2b9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a
    subject "CN=pay.acmebank-demo.com,OU=Payments,O=Acme Bank Ltd,L=Leeds,ST=West Yorkshire,C=GB"
    issuer "CN=Acme Bank Issuing CA,O=Acme Bank Ltd,C=GB"
    expiration-string "Mar  1 12:00:00 2027 GMT"
}
cm device /Common/bigip-dc1.acmebank-demo.com {
    base-mac 00:94:a1:3c:5e:10
    configsync-ip 10.40.12.5
    hostname bigip-dc1.acmebank-demo.com
    management-ip 10.40.99.11
}
` },
];
