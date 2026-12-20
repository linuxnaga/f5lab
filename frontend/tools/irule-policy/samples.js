/* ---------- Samples ---------- */
const POLICY_SAMPLE = String.raw`#TMSH-VERSION: 17.1.1

ltm pool /Common/pool_web { }
ltm pool /Common/pool_api { }
ltm pool /Common/pool_static { }
ltm data-group internal /Common/dg_offices {
    records {
        10.0.0.0/8 { }
        192.0.2.0/24 { }
    }
    type ip
}
ltm rule /Common/route_by_path {
when HTTP_REQUEST {
    # API and static content have their own pools
    switch -glob [string tolower [HTTP::path]] {
        "/api/*" -
        "/v2/*" { pool pool_api }
        "*.css" -
        "*.js" -
        "/images/*" { pool pool_static }
        default { pool pool_web }
    }
}
}
ltm rule /Common/canonical_host {
when HTTP_REQUEST {
    set host [string tolower [HTTP::host]]
    if { $host eq "example.com" or $host eq "example.net" } {
        HTTP::respond 301 Location "https://www.example.com[HTTP::uri]"
        return
    }
    if { [HTTP::uri] starts_with "/admin" && ![class match [IP::client_addr] equals dg_offices] } {
        log local0. "admin refused for [IP::client_addr]"
        reject
    }
}
when HTTP_RESPONSE {
    HTTP::header remove Server
    HTTP::header insert Strict-Transport-Security "max-age=31536000"
}
}
ltm rule /Common/rate_limit {
when HTTP_REQUEST {
    if { [table incr -mustexist "hits:[IP::client_addr]"] > 100 } {
        HTTP::respond 429 content "Slow down"
    }
}
}
ltm virtual /Common/vs_www {
    destination /Common/203.0.113.10:443
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_web
    profiles {
        /Common/http { }
        /Common/tcp { }
        /Common/clientssl {
            context clientside
        }
    }
    rules {
        /Common/canonical_host
        /Common/route_by_path
        /Common/rate_limit
    }
}
`;
const POLICY_SAMPLES = [{ name: 'Three iRules', note: 'two can be policies, one cannot', text: POLICY_SAMPLE },
  { name: 'One pasted iRule', note: 'no config around it', text: 'when HTTP_REQUEST {\n    if { [HTTP::host] starts_with "old." } {\n        HTTP::redirect "https://new.example.com[HTTP::uri]"\n    } elseif { [HTTP::header exists X-Beta] } {\n        pool /Common/pool_beta\n    }\n}\n' }];
