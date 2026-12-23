/* ---------- Samples ---------- */
const GWAPI_SAMPLES = [
  { name: 'A shop with rules', note: 'Paths, hosts, a header, a redirect, and things that stay behind', text: `#TMSH-VERSION: 17.1.0
ltm pool /Common/pool_web { load-balancing-mode ratio-member members { /Common/10.1.0.11:8080 { address 10.1.0.11 ratio 3 } /Common/10.1.0.12:8080 { address 10.1.0.12 ratio 1 } } monitor /Common/http }
ltm pool /Common/pool_api { members { /Common/10.1.1.11:8080 { address 10.1.1.11 } /Common/10.1.1.12:8080 { address 10.1.1.12 session user-disabled state user-down } } monitor /Common/http }
ltm pool /Common/pool_api_v2 { members { /Common/10.1.1.21:8443 { address 10.1.1.21 } } monitor /Common/https }
ltm pool /Common/pool_beta { members { /Common/10.1.2.11:8080 { address 10.1.2.11 } } }
ltm pool /Common/pool_db { members { /Common/10.1.3.11:5432 { address 10.1.3.11 priority-group 10 } /Common/10.1.3.12:5432 { address 10.1.3.12 priority-group 5 } } min-active-members 1 monitor /Common/tcp }
ltm profile client-ssl /Common/shop_ssl { cert-key-chain { shop { cert /Common/shop.example.com.crt key /Common/shop.example.com.key } } defaults-from /Common/clientssl }
ltm policy /Common/by_path { requires { http } rules {
  beta { actions { 0 { forward select pool /Common/pool_beta } } conditions { 0 { http-header name X-Beta values { yes } } } ordinal 1 }
  api_v2 { actions { 0 { forward select pool /Common/pool_api_v2 } } conditions { 0 { http-host host values { api.example.com } } 1 { http-uri path starts-with values { /v2 } } } ordinal 2 }
  api { actions { 0 { forward select pool /Common/pool_api } } conditions { 0 { http-uri path starts-with values { /api } } } ordinal 3 }
  api_new { actions { 0 { forward select pool /Common/pool_api_v2 } } conditions { 0 { http-uri path starts-with values { /api/new } } } ordinal 4 }
  } strategy /Common/first-match }
ltm rule /Common/old_name {
when HTTP_REQUEST {
    if { [string tolower [HTTP::host]] eq "www.example.net" } {
        HTTP::respond 301 Location "https://shop.example.com[HTTP::uri]"
        return
    }
}
when HTTP_RESPONSE {
    HTTP::header remove Server
    HTTP::header insert Strict-Transport-Security "max-age=31536000"
}
}
ltm rule /Common/slow_down {
when HTTP_REQUEST {
    if { [table incr "hits:[IP::client_addr]"] > 100 } { HTTP::respond 429 content "Slow down" }
}
}
ltm virtual /Common/vs_shop_https { destination /Common/203.0.113.10:443 ip-protocol tcp persist { /Common/cookie { default yes } } policies { /Common/by_path { } } pool /Common/pool_web profiles { /Common/http { } /Common/tcp { } /Common/shop_ssl { context clientside } } rules { /Common/old_name /Common/slow_down } source-address-translation { type automap } }
ltm virtual /Common/vs_shop_http { destination /Common/203.0.113.10:80 ip-protocol tcp profiles { /Common/http { } /Common/tcp { } } rules { /Common/_sys_https_redirect } }
ltm virtual /Common/vs_db { destination /Common/203.0.113.20:5432 ip-protocol tcp pool /Common/pool_db profiles { /Common/tcp { } } source-address-translation { type automap } }
` },
  { name: LTM.SAMPLES[0].name, note: 'web, API and DNS virtual servers', text: LTM.SAMPLES[0].text },
];
