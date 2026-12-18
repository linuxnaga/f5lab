/* ---------- Samples ---------- */
const UPG_SAMPLES = [
{ name: 'Old 12.1 config', note: 'v9 iRules, SPDY, AAM, iApps, SSLv3', target: '17.1.2', text: String.raw`#TMSH-VERSION: 12.1.3

sys global-settings {
    hostname bigip-old.example.com
}
sys provision ltm {
    level nominal
}
sys provision asm {
    level nominal
}
sys provision am {
    level nominal
}
cm device-group /Common/failover_group {
    devices {
        /Common/bigip-old.example.com { }
        /Common/bigip-old2.example.com { }
    }
    type sync-failover
}
sys httpd {
    ssl-protocol "all -SSLv2"
}
ltm pool /Common/web_pool {
    members {
        /Common/10.1.20.11:80 {
            address 10.1.20.11
        }
    }
    monitor /Common/http
}
ltm data-group internal /Common/blocked_paths {
    records {
        /admin { }
    }
    type string
}
ltm rule /Common/legacy_redirect {
when HTTP_REQUEST {
    if { [matchclass [HTTP::uri] starts_with $::blocked_paths] } {
        HTTP::respond 403
    }
    if { $http_uri starts_with "/old" } {
        HTTP::redirect "https://[HTTP::host]/new"
    }
}
}
ltm rule /Common/broken_rule {
when HTTP_REQUEST {
    if { [HTTP::uri] starts_with "/api" } {
        pool api_pool
}
}
ltm profile spdy /Common/spdy_web {
    defaults-from /Common/spdy
}
ltm profile client-ssl /Common/clientssl_old {
    cert /Common/old_site.crt
    key /Common/old_site.key
    ciphers DEFAULT:SSLv3:RC4-SHA
    defaults-from /Common/clientssl
}
sys file ssl-cert /Common/old_site.crt {
    expiration-date 1798761600
    expiration-string "Jan  1 00:00:00 2027 GMT"
    key-size 1024
    key-type rsa-public
    subject "CN=old.example.com"
}
ltm virtual /Common/vs_web {
    destination /Common/10.1.10.100:443
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/web_pool
    profiles {
        /Common/http { }
        /Common/clientssl_old {
            context clientside
        }
        /Common/spdy_web { }
        /Common/tcp { }
    }
    rules {
        /Common/legacy_redirect
    }
}
ltm virtual /Common/vs_api {
    destination /Common/10.1.10.101:443
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/api_pool
    profiles {
        /Common/tcp { }
    }
}
wam application /Common/legacy_cache {
    policy /Common/Generic_Policy
}
sys application service /Common/exchange.app/exchange {
    template /Common/f5.microsoft_exchange_2010_2013_cas.v1.5.0
}
ltm monitor external /Common/custom_check {
    run /Common/check_app.sh
}
#
# bigip.license
# Service check date :               20170512
` },
];
