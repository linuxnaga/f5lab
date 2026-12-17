/* ---------- Samples (bigip_gtm.conf style) ---------- */
const SAMPLES = [
{ name: 'Two data centers', note: 'topology, IPv6, CNAME', text: String.raw`#TMSH-VERSION: 17.1.0

gtm datacenter /Common/DC_East {
    location "Ashburn, VA"
}
gtm datacenter /Common/DC_West {
    location "San Jose, CA"
}
gtm global-settings load-balancing {
    topology-longest-match yes
}
gtm listener /Common/dns_listener {
    address 10.10.0.53
    mask 255.255.255.255
    port domain
    profiles {
        /Common/dns { }
        /Common/udp_gtm_dns { }
    }
}
gtm monitor https /Common/https_www {
    defaults-from /Common/https
    destination *:*
    interval 10
    timeout 31
    send "GET /health HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n"
    recv "200 OK"
}
gtm pool a /Common/pool_api {
    alternate-mode round-robin
    fallback-mode return-to-dns
    load-balancing-mode global-availability
    members {
        /Common/bigip_east:/Common/vs_api_443 {
            member-order 0
        }
        /Common/bigip_west:/Common/vs_api_443 {
            member-order 1
        }
    }
    monitor /Common/https
    ttl 30
}
gtm pool a /Common/pool_www_east {
    alternate-mode round-robin
    fallback-mode return-to-dns
    load-balancing-mode round-robin
    members {
        /Common/bigip_east:/Common/vs_www_443 {
            member-order 0
        }
        /Common/bigip_east:/Common/vs_www2_443 {
            member-order 1
        }
    }
    monitor /Common/https_www
    ttl 30
}
gtm pool a /Common/pool_www_west {
    alternate-mode round-robin
    fallback-mode return-to-dns
    load-balancing-mode round-robin
    members {
        /Common/bigip_west:/Common/vs_www_443 {
            member-order 0
        }
    }
    monitor /Common/https_www
    ttl 30
}
gtm pool aaaa /Common/pool_www6 {
    alternate-mode round-robin
    fallback-mode return-to-dns
    load-balancing-mode topology
    members {
        /Common/bigip_east:/Common/vs_www_v6 {
            member-order 0
        }
        /Common/bigip_west:/Common/vs_www_v6 {
            member-order 1
        }
    }
    monitor /Common/https_www
    ttl 60
}
gtm pool cname /Common/pool_cdn {
    members {
        static.example.com.cdn.example.net {
            member-order 0
            static-target yes
        }
    }
    ttl 300
}
gtm region /Common/rgn_east_clients {
    region-members {
        subnet 10.1.0.0/16 { }
        subnet 192.0.2.0/25 { }
        continent EU { }
    }
}
gtm region /Common/rgn_west_clients {
    region-members {
        subnet 10.2.0.0/16 { }
        subnet 192.0.2.128/25 { }
        continent AS { }
    }
}
gtm server /Common/bigip_east {
    addresses {
        10.10.0.10 {
            device-name bigip-east.example.com
        }
    }
    datacenter /Common/DC_East
    monitor /Common/bigip
    product bigip
    virtual-server-discovery disabled
    virtual-servers {
        /Common/vs_api_443 {
            destination 203.0.113.20:443
        }
        /Common/vs_www2_443 {
            destination 203.0.113.11:443
        }
        /Common/vs_www_443 {
            destination 203.0.113.10:443
        }
        /Common/vs_www_v6 {
            destination 2001:db8:10::10.443
        }
    }
}
gtm server /Common/bigip_west {
    addresses {
        10.20.0.10 {
            device-name bigip-west.example.com
        }
    }
    datacenter /Common/DC_West
    monitor /Common/bigip
    product bigip
    virtual-server-discovery disabled
    virtual-servers {
        /Common/vs_api_443 {
            destination 198.51.100.20:443
        }
        /Common/vs_www_443 {
            destination 198.51.100.10:443
        }
        /Common/vs_www_v6 {
            destination 2001:db8:20::10.443
        }
    }
}
gtm topology ldns: region /Common/rgn_east_clients server: pool /Common/pool_www_east {
    order 1
    score 200
}
gtm topology ldns: region /Common/rgn_west_clients server: pool /Common/pool_www_west {
    order 2
    score 200
}
gtm topology ldns: region /Common/rgn_east_clients server: datacenter /Common/DC_East {
    order 3
    score 200
}
gtm topology ldns: region /Common/rgn_west_clients server: datacenter /Common/DC_West {
    order 4
    score 200
}
gtm topology ldns: subnet 0.0.0.0/0 server: pool /Common/pool_www_east {
    order 5
    score 10
}
gtm topology ldns: subnet 0.0.0.0/0 server: pool /Common/pool_www_west {
    order 6
    score 10
}
gtm wideip a /Common/api.example.com {
    persistence enabled
    pool-lb-mode global-availability
    pools {
        /Common/pool_api {
            order 0
        }
    }
    ttl-persistence 600
}
gtm wideip a /Common/www.example.com {
    aliases {
        example.com
        www2.example.com
    }
    pool-lb-mode topology
    pools {
        /Common/pool_www_east {
            order 0
        }
        /Common/pool_www_west {
            order 1
        }
    }
}
gtm wideip aaaa /Common/www.example.com {
    pools {
        /Common/pool_www6 {
            order 0
        }
    }
}
gtm wideip cname /Common/static.example.com {
    pools {
        /Common/pool_cdn {
            order 0
        }
    }
}
` },
{ name: 'Active and standby', note: 'failover, sorry server, MX', text: String.raw`#TMSH-VERSION: 16.1.4

gtm datacenter /Common/DC_Primary {
    location "Dallas"
}
gtm datacenter /Common/DC_DR {
    location "Chicago"
}
gtm monitor http /Common/http_portal {
    defaults-from /Common/http
    destination *:*
    interval 15
    timeout 46
    send "GET /status HTTP/1.0\r\n\r\n"
    recv "portal ok"
}
gtm pool a /Common/pool_portal_dr {
    alternate-mode round-robin
    fallback-mode return-to-dns
    load-balancing-mode round-robin
    members {
        /Common/web_dr:web1 {
            member-order 0
        }
        /Common/web_dr:web2 {
            member-order 1
        }
    }
    monitor /Common/http_portal
    ttl 30
}
gtm pool a /Common/pool_portal_primary {
    alternate-mode round-robin
    fallback-mode return-to-dns
    load-balancing-mode round-robin
    members {
        /Common/web_primary:web1 {
            member-order 0
        }
        /Common/web_primary:web2 {
            member-order 1
        }
    }
    monitor /Common/http_portal
    ttl 30
}
gtm pool a /Common/pool_sorry {
    alternate-mode none
    fallback-ip 192.0.2.250
    fallback-mode fallback-ip
    load-balancing-mode global-availability
    members {
        /Common/web_dr:sorry {
            member-order 0
        }
    }
    monitor /Common/http_portal
    ttl 10
}
gtm pool a /Common/pool_vpn_dr {
    load-balancing-mode round-robin
    members {
        /Common/web_dr:vpn {
            member-order 0
        }
    }
    monitor /Common/gateway_icmp
}
gtm pool a /Common/pool_vpn_primary {
    load-balancing-mode round-robin
    members {
        /Common/web_primary:vpn {
            member-order 0
        }
    }
    monitor /Common/gateway_icmp
}
gtm pool mx /Common/pool_mail {
    members {
        mx1.example.com {
            member-order 0
            priority 10
        }
        mx2.example.com {
            member-order 1
            priority 20
        }
    }
}
gtm rule /Common/rule_log_queries {
    when DNS_REQUEST {
        log local0. "GSLB query [DNS::question name] from [IP::client_addr]"
    }
}
gtm server /Common/web_dr {
    addresses {
        172.16.20.5 { }
    }
    datacenter /Common/DC_DR
    monitor /Common/gateway_icmp
    product generic-host
    virtual-servers {
        sorry {
            destination 172.16.20.250:443
        }
        vpn {
            destination 172.16.20.40:443
        }
        web1 {
            destination 172.16.20.11:443
        }
        web2 {
            destination 172.16.20.12:443
        }
    }
}
gtm server /Common/web_primary {
    addresses {
        172.16.10.5 { }
    }
    datacenter /Common/DC_Primary
    monitor /Common/gateway_icmp
    product generic-host
    virtual-servers {
        vpn {
            destination 172.16.10.40:443
        }
        web1 {
            destination 172.16.10.11:443
        }
        web2 {
            destination 172.16.10.12:443
        }
    }
}
gtm wideip a /Common/portal.example.com {
    last-resort-pool a /Common/pool_sorry
    pool-lb-mode global-availability
    pools {
        /Common/pool_portal_primary {
            order 0
        }
        /Common/pool_portal_dr {
            order 1
        }
    }
    rules {
        /Common/rule_log_queries
    }
}
gtm wideip a /Common/vpn.example.com {
    pool-lb-mode ratio
    pools {
        /Common/pool_vpn_primary {
            order 0
            ratio 3
        }
        /Common/pool_vpn_dr {
            order 1
            ratio 1
        }
    }
}
gtm wideip mx /Common/example.com {
    pools {
        /Common/pool_mail {
            order 0
        }
    }
}
` },
{ name: 'Broken config', note: 'practice: find the faults', text: String.raw`#TMSH-VERSION: 15.1.8
# A config with common GSLB mistakes. Open the Issues view.

gtm datacenter /Common/DC_Paris {
    disabled
}
gtm datacenter /Common/DC_NewYork { }
gtm monitor http /Common/http_shop {
    defaults-from /Common/http
    destination *:80
    interval 30
    timeout 30
    send "GET / HTTP/1.0\r\n\r\n"
}
gtm monitor tcp /Common/tcp_old {
    defaults-from /Common/tcp
    interval 30
    timeout 91
}
gtm pool cname /Common/pool_a_loop {
    members {
        b.example.com {
            member-order 0
        }
    }
}
gtm pool cname /Common/pool_b_loop {
    members {
        a.example.com {
            member-order 0
        }
    }
}
gtm pool a /Common/pool_shop_paris {
    fallback-mode fallback-ip
    load-balancing-mode round-robin
    members {
        /Common/bigip_paris:/Common/vs_shop {
            member-order 0
        }
    }
    monitor /Common/http_shop
    ttl 0
}
gtm pool a /Common/pool_shop_us {
    load-balancing-mode topology
    members {
        /Common/bigip_ny:/Common/vs_shop {
            member-order 0
        }
        /Common/bigip_ny:/Common/vs_shop_new {
            member-order 1
        }
    }
    ttl 86400
}
gtm pool aaaa /Common/pool_shop6 {
    members {
        /Common/bigip_ny:/Common/vs_shop {
            member-order 0
        }
    }
    monitor /Common/https_shop
}
gtm region /Common/rgn_unused {
    region-members {
        country FR { }
    }
}
gtm rule /Common/rule_shop_maint {
    when DNS_REQUEST {
        if { [IP::client_addr] starts_with "10." } {
            pool /Common/pool_shop_maint
        }
    }
}
gtm server /Common/bigip_ny {
    addresses {
        10.50.0.10 { }
    }
    datacenter /Common/DC_NewYork
    product bigip
    virtual-server-discovery disabled
    virtual-servers {
        /Common/vs_shop {
            destination 203.0.113.80:443
        }
        /Common/vs_legacy {
            destination 203.0.113.81:443
            disabled
        }
    }
}
gtm server /Common/bigip_paris {
    addresses {
        10.50.0.10 { }
    }
    datacenter /Common/DC_Paris
    monitor /Common/bigip
    product bigip
    virtual-servers {
        /Common/vs_shop {
            destination 198.51.100.80:443
        }
    }
}
gtm server /Common/bigip_london {
    addresses {
        10.60.0.10 { }
    }
    datacenter /Common/DC_London
    monitor /Common/bigip
    product bigip
    virtual-servers {
        /Common/vs_shop {
            destination 192.0.2.80:443
        }
    }
}
gtm wideip a /Common/shop.example.com {
    aliases {
        www.shop.example.com
    }
    last-resort-pool a /Common/pool_shop_sorry
    pool-lb-mode topology
    pools {
        /Common/pool_shop_us {
            order 0
        }
        /Common/pool_shop_paris {
            order 1
        }
        /Common/pool_shop_eu1 {
            order 2
        }
    }
    rules {
        /Common/rule_shop_maint
    }
}
gtm wideip a /Common/shop-new.example.com {
    aliases {
        www.shop.example.com
    }
    pools {
        /Common/pool_shop_us {
            order 0
        }
    }
}
gtm wideip aaaa /Common/shop.example.com {
    pools {
        /Common/pool_shop6 {
            order 0
        }
    }
}
gtm wideip a /Common/legacy.example.com {
    disabled
}
gtm wideip cname /Common/a.example.com {
    pools {
        /Common/pool_a_loop {
            order 0
        }
    }
}
gtm wideip cname /Common/b.example.com {
    pools {
        /Common/pool_b_loop {
            order 0
        }
    }
}
` },
];
