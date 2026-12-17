/* ---------- Samples: before and after pairs, made by editing the LTM and GTM samples ---------- */
function edit(text, pairs) {
  for (const [a, b] of pairs) { const i = text.indexOf(a); if (i < 0 || text.indexOf(a, i + 1) >= 0) throw new Error('Sample edit does not match exactly once: ' + a.slice(0, 60)); text = text.replace(a, () => b); }
  return text;
}
const ltmBase = LTM.SAMPLES[0].text, gtmBase = GTM.SAMPLES.find(s => s.name === 'Active and standby').text;
const DIFF_SAMPLES = [
{ name: 'LTM change window', note: 'new member, renamed pool, iRule edit, SNAT off', before: ltmBase, after: edit(ltmBase, [
  ['        /Common/web3:http {\n            address 10.1.20.13\n        }\n    }\n    monitor /Common/http_web_health', '        /Common/web3:http {\n            address 10.1.20.13\n        }\n        /Common/web4:http {\n            address 10.1.20.14\n        }\n    }\n    monitor /Common/http_web_health'],
  ['ltm node /Common/web3 {\n    address 10.1.20.13\n}\n', 'ltm node /Common/web3 {\n    address 10.1.20.13\n}\nltm node /Common/web4 {\n    address 10.1.20.14\n}\n'],
  ['    interval 5\n    recv "200 OK"', '    interval 10\n    recv "200 OK"'],
  ['when HTTP_REQUEST {\n', 'when HTTP_REQUEST {\n    if { [HTTP::path] starts_with "/maintenance" } {\n        HTTP::respond 503 content "Down for maintenance"\n    }\n'],
  ['        HTTP::respond 403 content "Forbidden"\n        return\n', '        HTTP::respond 403 content "Forbidden"\n'],
  ['ltm pool /Common/pool_dns {', 'ltm pool /Common/pool_dns_v2 {'],
  ['    pool /Common/pool_dns\n', '    pool /Common/pool_dns_v2\n'],
  ['        /Common/irule_block_clients\n    }\n    source 0.0.0.0/0\n    source-address-translation {\n        type automap\n    }', '        /Common/irule_block_clients\n    }\n    source 0.0.0.0/0\n    source-address-translation {\n        type none\n    }'],
  ['net route /Common/dr_site {\n    gw 10.1.20.1\n    network 10.1.30.0/24\n}\n', ''],
  ['    expiration-date 1930089600\n    expiration-string "Mar  1 00:00:00 2031 GMT"', '    expiration-date 1961625600\n    expiration-string "Mar  1 00:00:00 2032 GMT"'],
]) },
{ name: 'GTM DR test', note: 'DR first, primary disabled, TTL 0', before: gtmBase, after: edit(gtmBase, [
  ['        /Common/pool_portal_primary {\n            order 0\n        }\n        /Common/pool_portal_dr {\n            order 1\n        }', '        /Common/pool_portal_dr {\n            order 0\n        }\n        /Common/pool_portal_primary {\n            order 1\n        }'],
  ['gtm datacenter /Common/DC_Primary {\n    location "Dallas"\n}', 'gtm datacenter /Common/DC_Primary {\n    disabled\n    location "Dallas"\n}'],
  ['    monitor /Common/http_portal\n    ttl 30\n}\ngtm pool a /Common/pool_portal_primary', '    monitor /Common/http_portal\n    ttl 0\n}\ngtm pool a /Common/pool_portal_primary'],
  ['        /Common/pool_vpn_dr {\n            order 1\n            ratio 1\n        }\n', ''],
  ['gtm pool a /Common/pool_vpn_dr {\n    load-balancing-mode round-robin\n    members {\n        /Common/web_dr:vpn {\n            member-order 0\n        }\n    }\n    monitor /Common/gateway_icmp\n}\n', ''],
]) },
{ name: 'Same config, other layout', note: 'multi-line vs one-line output', before: String.raw`#TMSH-VERSION: 17.1.0

ltm pool /Common/pool_app {
    creation-time 2026-03-02:10:14:00
    last-modified-time 2026-03-02:10:14:00
    members {
        /Common/10.3.20.11:8080 {
            address 10.3.20.11
        }
        /Common/10.3.20.12:8080 {
            address 10.3.20.12
        }
    }
    monitor /Common/http and /Common/tcp
}
ltm virtual /Common/vs_app {
    creation-time 2026-03-02:10:15:00
    destination /Common/10.3.10.10:https
    ip-protocol tcp
    last-modified-time 2026-03-02:10:15:00
    mask 255.255.255.255
    pool /Common/pool_app
    profiles {
        /Common/clientssl {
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
`, after: `ltm pool /Common/pool_app { creation-time 2026-03-02:10:14:00 last-modified-time 2026-11-20:08:00:00 members { /Common/10.3.20.11:8080 { address 10.3.20.11 } /Common/10.3.20.12:8080 { address 10.3.20.12 session user-disabled } } monitor /Common/http and /Common/tcp }
ltm virtual /Common/vs_app { creation-time 2026-03-02:10:15:00 destination /Common/10.3.10.10:https ip-protocol tcp last-modified-time 2026-11-20:08:00:00 mask 255.255.255.255 pool /Common/pool_app profiles { /Common/clientssl { context clientside } /Common/http { } /Common/tcp { } } source 0.0.0.0/0 source-address-translation { type automap } translate-address enabled translate-port enabled }
` },
];
