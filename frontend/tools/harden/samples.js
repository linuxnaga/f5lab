/* ---------- Samples ---------- */
const HARD_BASE = String.raw`#TMSH-VERSION: 17.1.1

sys global-settings {
    gui-setup disabled
    hostname lb01.example.net
}
sys management-ip 203.0.113.10/24 { }
sys httpd {
    auth-pam-idle-timeout 86400
    ssl-protocol "all -SSLv2 -SSLv3"
}
sys sshd { }
cli global-settings { }
sys snmp {
    allowed-addresses { 127.0.0.0/8 0.0.0.0/0 }
    communities {
        /Common/comm-public {
            community-name public
            source default
        }
        /Common/ops_rw {
            access rw
            community-name n0c-write
        }
    }
}
sys ntp {
    timezone UTC
}
sys syslog { }
auth password-policy {
    policy-enforcement disabled
}
auth source {
    type active-directory
}
auth remote-user {
    default-role admin
}
auth ldap /Common/system-auth {
    search-base-dn dc=example,dc=net
    servers { 10.20.0.10 }
}
auth user admin {
    partition-access { all-partitions { role admin } }
    shell bash
}
auth user olduser {
    partition-access { all-partitions { role admin } }
    shell tmsh
}
sys db systemauth.disablerootlogin {
    value "false"
}
net vlan /Common/external {
    interfaces { 1.1 { } }
    tag 10
}
net vlan /Common/internal {
    interfaces { 1.2 { } }
    tag 20
}
net self /Common/ext_self {
    address 198.51.100.2/24
    allow-service all
    vlan /Common/external
}
net self /Common/int_self {
    address 10.20.0.2/24
    allow-service { default }
    vlan /Common/internal
}
ltm node /Common/web1 {
    address 10.20.0.21
}
ltm pool /Common/pool_shop {
    members {
        /Common/web1:80 {
            address 10.20.0.21
        }
    }
    monitor /Common/http
}
ltm profile client-ssl /Common/shop_ssl {
    ciphers DEFAULT:RC4-SHA:DES-CBC3-SHA
    defaults-from /Common/clientssl
    options { dont-insert-empty-fragments }
}
ltm virtual /Common/vs_shop {
    destination /Common/198.51.100.20:443
    ip-protocol tcp
    mask 255.255.255.255
    persist {
        /Common/cookie {
            default yes
        }
    }
    pool /Common/pool_shop
    profiles {
        /Common/http { }
        /Common/shop_ssl {
            context clientside
        }
        /Common/tcp { }
    }
    source 0.0.0.0/0
}
`;
const HARD_GOOD = String.raw`#TMSH-VERSION: 17.1.1

sys global-settings {
    console-inactivity-timeout 900
    hostname lb02.example.net
}
sys management-ip 10.20.1.12/24 { }
sys httpd {
    allow { 10.20.1.0/255.255.255.0 }
    auth-pam-idle-timeout 900
    ssl-protocol "all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"
}
sys sshd {
    allow { 10.20.1.0/255.255.255.0 }
    banner enabled
    banner-text "Authorized use only."
    inactivity-timeout 900
}
cli global-settings {
    idle-timeout 15
}
sys snmp {
    allowed-addresses { 127.0.0.0/8 10.20.1.50 }
    communities { }
}
sys ntp {
    servers { 10.20.1.5 10.20.1.6 }
    timezone UTC
}
sys syslog {
    remote-servers {
        siem {
            host 10.20.1.60
        }
    }
}
auth password-policy {
    max-login-failures 5
    minimum-length 14
    password-memory 5
    policy-enforcement enabled
    required-lowercase 1
    required-numeric 1
    required-special 1
    required-uppercase 1
}
auth source {
    type tacacs
}
auth remote-user {
    default-role no-access
}
sys db systemauth.disablerootlogin {
    value "true"
}
net self /Common/int_self {
    address 10.20.0.3/24
    allow-service none
    vlan /Common/internal
}
`;
const HARD_SAMPLES = [
  { name: 'A box with the usual gaps', note: 'open management, default SNMP, weak TLS', text: HARD_BASE },
  { name: 'A hardened box', note: 'almost everything passes', text: HARD_GOOD },
];
