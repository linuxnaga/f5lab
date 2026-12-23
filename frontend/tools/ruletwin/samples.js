/* ---------- Samples (made up) ---------- */
const TWIN_SAMPLES = [
{ name: 'Portal with a hidden bug', note: 'redirects, pools, a rate limit', source: String.raw`ltm data-group internal /Common/blocked_nets {
    records {
        198.51.100.0/24 { }
        203.0.113.66/32 { }
    }
    type ip
}
ltm data-group internal /Common/legacy_paths {
    records {
        /catalog { data /shop }
        /contact { data /support/contact }
    }
    type string
}
ltm pool /Common/pool_web {
    members {
        /Common/10.1.20.11:80 { address 10.1.20.11 }
        /Common/10.1.20.12:80 { address 10.1.20.12 }
    }
}
ltm pool /Common/pool_api {
    members {
        /Common/10.1.30.21:8080 { address 10.1.30.21 }
    }
}
ltm rule /Common/irule_portal {
when RULE_INIT {
    # Requests to /login allowed per client in 60 seconds
    set static::login_max 3
}
when HTTP_REQUEST {
    set host [string tolower [HTTP::host]]
    set path [string tolower [HTTP::path]]

    if { [class match [IP::client_addr] equals blocked_nets] } {
        log local0.warning "Blocked [IP::client_addr] on $host"
        reject
        return
    }
    set target [class lookup $path legacy_paths]
    if { $target ne "" } {
        HTTP::redirect "https://$host$target"
    }
    if { not ($host starts_with "www.") } {
        HTTP::redirect "https://www.$host[HTTP::uri]"
        return
    }
    if { $path eq "/login" && [HTTP::method] eq "POST" } {
        set n [table incr -subtable logins [IP::client_addr]]
        table timeout -subtable logins [IP::client_addr] 60
        if { $n > $static::login_max } {
            HTTP::respond 429 content "Too many attempts" Retry-After 60
            return
        }
    }
    switch -glob $path {
        "/api/*" {
            HTTP::header insert X-Forwarded-For [IP::client_addr]
            pool pool_api
        }
        default { pool pool_web }
    }
}
when HTTP_RESPONSE {
    HTTP::header remove Server
    if { [HTTP::status] >= 500 } {
        log local0.error "$host$path answered [HTTP::status] from [IP::server_addr]"
    }
}
when LB_FAILED {
    HTTP::respond 503 content "We will be back shortly" Retry-After 120
}
}
ltm virtual /Common/vs_portal {
    destination /Common/198.51.100.10:443
    pool /Common/pool_web
    profiles {
        /Common/http { }
        /Common/clientssl { context clientside }
    }
    rules { /Common/irule_portal }
}
`, tests: [
  { name: 'Home page goes to pool_web', requests: [{ url: 'https://www.shop.example/' }] },
  { name: 'API calls go to pool_api with the client address', requests: [{ url: 'https://www.shop.example/api/orders?id=7' }] },
  { name: 'The fourth login in a minute is refused', requests: [1, 2, 3, 4].map(() => ({ method: 'POST', url: 'https://www.shop.example/login', body: 'user=ana' })) },
  { name: 'An old path without www', requests: [{ url: 'https://shop.example/catalog' }], expect: [{ kind: 'redirect', status: 302, location: 'https://shop.example/shop', error: '' }] },
], open: 3 },
{ name: 'A/B test with a cookie', note: 'two requests, one connection', source: String.raw`when HTTP_REQUEST {
    # Keep a visitor in the group the cookie names, or pick one from the last digit of the address
    if { [HTTP::cookie exists ab_group] } {
        set group [HTTP::cookie value ab_group]
        set fresh 0
    } else {
        set last [getfield [IP::client_addr] "." 4]
        set group [expr { $last % 2 ? "b" : "a" }]
        set fresh 1
    }
    if { $group eq "b" } { pool pool_new } else { pool pool_old }
}
when HTTP_RESPONSE {
    if { $fresh } {
        HTTP::cookie insert name ab_group value $group path "/"
        HTTP::cookie secure ab_group enable
    }
}
`, tests: [
  { name: 'A new visitor gets a cookie', requests: [{ url: 'https://www.shop.example/', client: '203.0.113.10' }, { url: 'https://www.shop.example/cart', client: '203.0.113.10', headers: 'Cookie: ab_group=b' }] },
], open: 0 },
];
