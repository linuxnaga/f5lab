/* ---------- Samples (bigip.conf and bigip_base.conf style) ---------- */
const SAMPLES = [
{ name: 'Web app with SSL offload', note: 'policy routing, priority groups, SNAT', text: String.raw`#TMSH-VERSION: 17.1.0

ltm data-group internal /Common/dg_blocked_clients {
    records {
        192.0.2.0/24 { }
    }
    type ip
}
ltm default-node-monitor {
    rule /Common/icmp
}
ltm monitor dns /Common/dns_resolver {
    defaults-from /Common/dns
    destination *:*
    interval 5
    qname www.example.com
    timeout 16
}
ltm monitor http /Common/http_api_health {
    adaptive disabled
    defaults-from /Common/http
    destination *:*
    interval 5
    recv "\"status\":\"ok\""
    send "GET /api/health HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n"
    time-until-up 0
    timeout 16
}
ltm monitor http /Common/http_web_health {
    adaptive disabled
    defaults-from /Common/http
    destination *:*
    interval 5
    recv "200 OK"
    send "GET /health HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n"
    time-until-up 0
    timeout 16
}
ltm node /Common/api1 {
    address 10.1.20.21
}
ltm node /Common/api2 {
    address 10.1.20.22
}
ltm node /Common/api_dr {
    address 10.1.30.21
}
ltm node /Common/dns1 {
    address 10.1.20.53
}
ltm node /Common/dns2 {
    address 10.1.20.54
}
ltm node /Common/web1 {
    address 10.1.20.11
}
ltm node /Common/web2 {
    address 10.1.20.12
}
ltm node /Common/web3 {
    address 10.1.20.13
}
ltm persistence cookie /Common/cookie_www {
    app-service none
    cookie-name WWWSRV
    defaults-from /Common/cookie
    method insert
}
ltm policy /Common/policy_www_routing {
    controls { forwarding }
    requires { http }
    rules {
        api {
            actions {
                0 {
                    forward
                    select
                    pool /Common/pool_api
                }
            }
            conditions {
                0 {
                    http-uri
                    path
                    starts-with
                    values { /api/ }
                }
            }
        }
        default {
            actions {
                0 {
                    forward
                    select
                    pool /Common/pool_web
                }
            }
            ordinal 1
        }
    }
    status published
    strategy /Common/first-match
}
ltm pool /Common/pool_api {
    load-balancing-mode least-connections-member
    members {
        /Common/api1:8080 {
            address 10.1.20.21
            priority-group 10
        }
        /Common/api2:8080 {
            address 10.1.20.22
            priority-group 10
        }
        /Common/api_dr:8080 {
            address 10.1.30.21
            priority-group 5
        }
    }
    min-active-members 1
    monitor /Common/http_api_health
}
ltm pool /Common/pool_dns {
    members {
        /Common/dns1:domain {
            address 10.1.20.53
        }
        /Common/dns2:domain {
            address 10.1.20.54
        }
    }
    monitor /Common/dns_resolver
}
ltm pool /Common/pool_web {
    members {
        /Common/web1:http {
            address 10.1.20.11
        }
        /Common/web2:http {
            address 10.1.20.12
        }
        /Common/web3:http {
            address 10.1.20.13
        }
    }
    monitor /Common/http_web_health
    slow-ramp-time 30
}
ltm profile client-ssl /Common/clientssl_www {
    app-service none
    cert-key-chain {
        www.example.com_0 {
            cert /Common/www.example.com.crt
            chain /Common/ca-bundle.crt
            key /Common/www.example.com.key
        }
    }
    ciphers DEFAULT
    defaults-from /Common/clientssl
    inherit-ca-certkeychain true
    inherit-certkeychain false
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
}
ltm profile http /Common/http_xff {
    app-service none
    defaults-from /Common/http
    insert-xforwarded-for enabled
    proxy-type reverse
}
ltm rule /Common/irule_block_clients {
when HTTP_REQUEST {
    # Requests from blocked networks get a 403 and nothing else.
    if { [class match [IP::client_addr] equals dg_blocked_clients] } {
        HTTP::respond 403 content "Forbidden"
        return
    }
}
}
ltm virtual /Common/vs_dns_udp {
    destination /Common/10.1.10.53:domain
    ip-protocol udp
    mask 255.255.255.255
    pool /Common/pool_dns
    profiles {
        /Common/udp { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
    vlans {
        /Common/external
    }
    vlans-enabled
}
ltm virtual /Common/vs_outbound {
    description "Lets servers reach the internet"
    destination /Common/0.0.0.0:any
    ip-forward
    mask any
    profiles {
        /Common/fastL4 { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address disabled
    translate-port disabled
    vlans {
        /Common/internal
    }
    vlans-enabled
}
ltm virtual /Common/vs_www_http {
    description "Sends plain HTTP to HTTPS"
    destination /Common/10.1.10.100:http
    ip-protocol tcp
    mask 255.255.255.255
    profiles {
        /Common/http { }
        /Common/tcp { }
    }
    rules {
        /Common/_sys_https_redirect
    }
    source 0.0.0.0/0
    translate-address enabled
    translate-port enabled
    vlans {
        /Common/external
    }
    vlans-enabled
}
ltm virtual /Common/vs_www_https {
    description "Public website"
    destination /Common/10.1.10.100:https
    ip-protocol tcp
    mask 255.255.255.255
    persist {
        /Common/cookie_www {
            default yes
        }
    }
    policies {
        /Common/policy_www_routing { }
    }
    pool /Common/pool_web
    profiles {
        /Common/clientssl_www {
            context clientside
        }
        /Common/f5-tcp-progressive { }
        /Common/http_xff { }
        /Common/oneconnect { }
    }
    rules {
        /Common/irule_block_clients
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
    vlans {
        /Common/external
    }
    vlans-enabled
}
ltm virtual-address /Common/10.1.10.100 {
    address 10.1.10.100
    arp enabled
    icmp-echo enabled
    mask 255.255.255.255
    traffic-group /Common/traffic-group-1
}
ltm virtual-address /Common/10.1.10.53 {
    address 10.1.10.53
    arp enabled
    icmp-echo enabled
    mask 255.255.255.255
    traffic-group /Common/traffic-group-1
}
net route /Common/default_gw {
    gw 10.1.10.1
    network default
}
net route /Common/dr_site {
    gw 10.1.20.1
    network 10.1.30.0/24
}
net self /Common/float_external {
    address 10.1.10.4/24
    allow-service none
    floating enabled
    traffic-group /Common/traffic-group-1
    vlan /Common/external
}
net self /Common/float_internal {
    address 10.1.20.4/24
    allow-service {
        default
    }
    floating enabled
    traffic-group /Common/traffic-group-1
    vlan /Common/internal
}
net self /Common/self_external {
    address 10.1.10.5/24
    allow-service none
    traffic-group /Common/traffic-group-local-only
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
sys file ssl-cert /Common/www.example.com.crt {
    cache-path /config/filestore/files_d/Common_d/certificate_d/:Common:www.example.com.crt_1
    certificate-key-size 2048
    expiration-date 1930089600
    expiration-string "Mar  1 00:00:00 2031 GMT"
    issuer "CN=Example Issuing CA,O=Example Inc,C=US"
    key-type rsa-private
    subject "CN=www.example.com,O=Example Inc,C=US"
}
` },
{ name: 'Broken config', note: 'about 35 planted faults', text: String.raw`#TMSH-VERSION: 16.1.3

ltm monitor http /Common/http_nohost {
    defaults-from /Common/http
    destination *:*
    interval 5
    recv "200"
    send "GET / HTTP/1.1\r\n"
    timeout 16
}
ltm monitor http /Common/http_slow {
    defaults-from /Common/http
    destination *:*
    interval 10
    recv "200 OK"
    send "GET /status HTTP/1.0\r\n\r\n"
    timeout 10
}
ltm node /Common/app_a {
    address 10.2.20.11
}
ltm node /Common/app_a_old {
    address 10.2.20.11
}
ltm node /Common/app_b {
    address 10.2.20.12
}
ltm node /Common/legacy1 {
    address 10.2.20.31
    session user-disabled
}
ltm policy /Common/Drafts/policy_api {
    controls { forwarding }
    requires { http }
    rules {
        v2 {
            actions {
                0 {
                    forward
                    select
                    pool /Common/pool_api
                }
            }
            conditions {
                0 {
                    http-uri
                    path
                    starts-with
                    values { /v2/ }
                }
            }
        }
    }
    status draft
    strategy /Common/first-match
}
ltm pool /Common/pool_api {
    members {
        /Common/10.2.20.21:443 {
            address 10.2.20.21
            priority-group 10
        }
        /Common/10.2.20.22:443 {
            address 10.2.20.22
            priority-group 5
        }
    }
    monitor /Common/https_api_missing
}
ltm pool /Common/pool_app {
    members {
        /Common/app_a:8080 {
            address 10.2.20.11
            state user-down
        }
        /Common/app_b:8080 {
            address 10.2.20.12
            session user-disabled
        }
    }
    monitor /Common/http_slow
}
ltm pool /Common/pool_empty {
    monitor /Common/tcp
}
ltm pool /Common/pool_legacy {
    members {
        /Common/legacy1:8080 {
            address 10.2.20.31
        }
        /Common/10.2.20.32:8080 {
            address 10.2.20.32
        }
    }
}
ltm pool /Common/pool_static {
    members {
        /Common/172.16.5.10:http {
            address 172.16.5.10
        }
    }
    monitor /Common/http_nohost
}
ltm persistence cookie /Common/cookie_legacy {
    defaults-from /Common/cookie
    method insert
}
ltm profile client-ssl /Common/clientssl_api {
    cert-key-chain {
        api_0 {
            cert /Common/api.example.com.crt
            key /Common/api.example.com.key
        }
    }
    defaults-from /Common/clientssl
}
ltm profile client-ssl /Common/clientssl_shop {
    cert-key-chain {
        shop_0 {
            cert /Common/shop.example.com.crt
            key /Common/shop.example.com.key
        }
    }
    ciphers DEFAULT:RC4-SHA:DES-CBC3-SHA
    defaults-from /Common/clientssl
    options { dont-insert-empty-fragments }
}
ltm profile client-ssl /Common/clientssl_test {
    cert-key-chain {
        default {
            cert /Common/default.crt
            key /Common/default.key
        }
    }
    defaults-from /Common/clientssl
}
ltm rule /Common/irule_redirects {
when RULE_INIT {
    set ::hits 0
}
when HTTP_REQUEST {
    incr ::hits
    if { [HTTP::host] equals "old.example.com" } {
        HTTP::redirect "https://www.example.com[HTTP::uri]"
    }
    if { [class match [string tolower [HTTP::uri]] starts_with dg_old_paths] } {
        HTTP::redirect "https://www.example.com/"
    }
    if { [HTTP::uri] starts_with "/archive" } {
        pool pool_archive
    }
}
}
ltm rule /Common/irule_static {
when CLIENT_ACCEPTED {
    if { [HTTP::uri] starts_with "/old" } {
        log local0. "old path from [IP::client_addr]"
    }
}
when HTTP_REQUEST {
    HTTP::header insert X-Static 1
}
}
ltm virtual /Common/vs_any_forward {
    destination /Common/0.0.0.0:any
    ip-forward
    mask any
    profiles {
        /Common/fastL4 { }
    }
    source 0.0.0.0/0
    translate-address disabled
    translate-port disabled
}
ltm virtual /Common/vs_api {
    destination /Common/10.2.10.40:https
    ip-protocol tcp
    mask 255.255.255.255
    policies {
        /Common/Drafts/policy_api { }
    }
    pool /Common/pool_api
    profiles {
        /Common/clientssl_api {
            context clientside
        }
        /Common/http { }
        /Common/tcp { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_app_https {
    destination /Common/10.2.10.20:https
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_app
    profiles {
        /Common/http { }
        /Common/tcp { }
    }
    rules {
        /Common/irule_redirects
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_app_https_copy {
    destination /Common/10.2.10.20:https
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_app
    profiles {
        /Common/tcp { }
    }
    source 0.0.0.0/0
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_blank {
    destination /Common/10.2.10.80:http
    ip-protocol tcp
    mask 255.255.255.255
    profiles {
        /Common/tcp { }
    }
    source 0.0.0.0/0
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_fast {
    destination /Common/10.2.10.90:http
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_legacy
    profiles {
        /Common/fastL4 { }
        /Common/http { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_legacy {
    destination /Common/10.2.10.50:8080
    ip-protocol tcp
    mask 255.255.255.255
    persist {
        /Common/cookie_legacy {
            default yes
        }
    }
    pool /Common/pool_legacy
    profiles {
        /Common/tcp { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_old {
    destination /Common/10.2.10.70:https
    disabled
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_app
    profiles {
        /Common/clientssl_test {
            context clientside
        }
        /Common/http { }
        /Common/tcp { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_reports {
    destination /Common/10.2.10.85:http
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_empty
    profiles {
        /Common/http { }
        /Common/tcp { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_shop {
    destination /Common/10.2.10.30:https
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_shop_v2
    profiles {
        /Common/clientssl_shop {
            context clientside
        }
        /Common/http { }
        /Common/tcp { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_static {
    destination /Common/10.2.10.60:http
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_static
    profiles {
        /Common/tcp { }
    }
    rules {
        /Common/irule_static
    }
    source 0.0.0.0/0
    translate-address enabled
    translate-port enabled
}
ltm virtual /Common/vs_syslog {
    destination /Common/10.2.10.95:514
    ip-protocol udp
    mask 255.255.255.255
    pool /Common/pool_legacy
    profiles {
        /Common/tcp { }
    }
    source 0.0.0.0/0
    source-address-translation {
        type automap
    }
    translate-address enabled
    translate-port enabled
}
net route /Common/to_partners {
    gw 192.168.99.1
    network 172.20.0.0/16
}
net self /Common/self_external {
    address 10.2.10.5/24
    allow-service all
    traffic-group /Common/traffic-group-local-only
    vlan /Common/external
}
net self /Common/self_internal {
    address 10.2.20.5/24
    allow-service {
        default
    }
    traffic-group /Common/traffic-group-local-only
    vlan /Common/internal
}
net vlan /Common/external {
    interfaces {
        1.1 { }
    }
    tag 110
}
net vlan /Common/internal {
    interfaces {
        1.2 { }
    }
    tag 120
}
sys file ssl-cert /Common/api.example.com.crt {
    certificate-key-size 2048
    expiration-date 1799193600
    expiration-string "Jan  6 00:00:00 2027 GMT"
    key-type rsa-private
    subject "CN=api.example.com"
}
sys file ssl-cert /Common/shop.example.com.crt {
    certificate-key-size 1024
    expiration-date 1772323200
    expiration-string "Mar  1 00:00:00 2026 GMT"
    key-type rsa-private
    subject "CN=shop.example.com"
}
` },
];
