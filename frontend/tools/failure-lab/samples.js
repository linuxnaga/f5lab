/* ---------- Sample: two sites. East is a pair, West a single box. ---------- */
const FL_EAST = `#TMSH-VERSION: 17.1.0
sys global-settings { hostname lb-east-1.example.com }
cm device /Common/lb-east-1.example.com { hostname lb-east-1.example.com management-ip 192.0.2.101 self-device true }
cm device /Common/lb-east-2.example.com { hostname lb-east-2.example.com management-ip 192.0.2.102 }
cm device-group /Common/pair_east { devices { /Common/lb-east-1.example.com { } /Common/lb-east-2.example.com { } } type sync-failover }
cm traffic-group /Common/traffic-group-1 { }
net self /Common/self_ext { address 10.10.0.10/24 traffic-group /Common/traffic-group-local-only vlan /Common/external }
net self /Common/self_int { address 10.10.20.1/24 traffic-group /Common/traffic-group-local-only vlan /Common/internal }
ltm node /Common/web1 { address 10.10.20.11 monitor /Common/icmp }
ltm node /Common/web2 { address 10.10.20.12 monitor /Common/icmp }
ltm node /Common/web3 { address 10.10.20.13 monitor /Common/icmp }
ltm node /Common/db1 { address 10.10.20.31 }
ltm node /Common/db2 { address 10.10.20.32 }
ltm node /Common/rep1 { address 10.10.20.41 }
ltm node /Common/rep2 { address 10.10.20.42 }
ltm node /Common/wiki1 { address 10.10.20.51 }
ltm pool /Common/pool_shop { members { /Common/web1:443 { address 10.10.20.11 connection-limit 3000 } /Common/web2:443 { address 10.10.20.12 connection-limit 3000 } /Common/web3:443 { address 10.10.20.13 connection-limit 3000 } } monitor /Common/https }
ltm pool /Common/pool_api { members { /Common/web1:8443 { address 10.10.20.11 } /Common/web2:8443 { address 10.10.20.12 } } monitor /Common/https }
ltm pool /Common/pool_db { members { /Common/db1:5432 { address 10.10.20.31 priority-group 10 } /Common/db2:5432 { address 10.10.20.32 priority-group 5 } } min-active-members 1 monitor /Common/tcp }
ltm pool /Common/pool_reports { members { /Common/rep1:80 { address 10.10.20.41 } /Common/rep2:80 { address 10.10.20.42 } } }
ltm pool /Common/pool_wiki { members { /Common/wiki1:80 { address 10.10.20.51 } } monitor /Common/http }
ltm policy /Common/by_path { requires { http } rules { api { actions { 0 { forward select pool /Common/pool_api } } conditions { 0 { http-uri path starts-with values { /api } } } ordinal 1 } } strategy /Common/first-match }
ltm virtual-address /Common/203.0.113.10 { address 203.0.113.10 traffic-group /Common/traffic-group-1 }
ltm virtual /Common/vs_shop { destination /Common/203.0.113.10:443 ip-protocol tcp policies { /Common/by_path { } } pool /Common/pool_shop profiles { /Common/http { } /Common/tcp { } } }
ltm virtual /Common/vs_db { destination /Common/10.10.0.31:5432 ip-protocol tcp pool /Common/pool_db profiles { /Common/tcp { } } }
ltm virtual /Common/vs_reports { destination /Common/10.10.0.41:80 ip-protocol tcp pool /Common/pool_reports profiles { /Common/tcp { } } }
ltm virtual /Common/vs_wiki { destination /Common/10.10.0.51:80 ip-protocol tcp pool /Common/pool_wiki profiles { /Common/tcp { } } }
gtm datacenter /Common/East { }
gtm datacenter /Common/West { }
gtm server /Common/lb_east { addresses { 10.10.0.10 { device-name lb-east-1.example.com } } datacenter /Common/East monitor /Common/bigip product bigip virtual-servers { /Common/vs_shop { destination 203.0.113.10:443 } } }
gtm server /Common/lb_west { addresses { 10.20.0.10 { device-name lb-west-1.example.com } } datacenter /Common/West monitor /Common/bigip product bigip virtual-servers { /Common/vs_shop { destination 198.51.100.10:443 } /Common/vs_mail { destination 198.51.100.25:443 } } }
gtm pool a /Common/gp_shop { load-balancing-mode global-availability members { /Common/lb_east:/Common/vs_shop { member-order 0 } /Common/lb_west:/Common/vs_shop { member-order 1 } } }
gtm pool a /Common/gp_mail { members { /Common/lb_west:/Common/vs_mail { member-order 0 } } }
gtm wideip a /Common/shop.example.com { pools { /Common/gp_shop { order 0 } } }
gtm wideip a /Common/mail.example.com { pools { /Common/gp_mail { order 0 } } }
`;
const FL_WEST = `#TMSH-VERSION: 17.1.0
sys global-settings { hostname lb-west-1.example.com }
net self /Common/self_ext { address 10.20.0.10/24 traffic-group /Common/traffic-group-local-only vlan /Common/external }
net self /Common/self_int { address 10.20.20.1/24 traffic-group /Common/traffic-group-local-only vlan /Common/internal }
ltm node /Common/web1 { address 10.20.20.11 }
ltm node /Common/web2 { address 10.20.20.12 }
ltm node /Common/mail1 { address 10.20.20.25 }
ltm pool /Common/pool_shop { members { /Common/web1:443 { address 10.20.20.11 connection-limit 3000 } /Common/web2:443 { address 10.20.20.12 connection-limit 3000 } } monitor /Common/https }
ltm pool /Common/pool_mail { members { /Common/mail1:443 { address 10.20.20.25 } } monitor /Common/https }
ltm virtual /Common/vs_shop { destination /Common/198.51.100.10:443 ip-protocol tcp pool /Common/pool_shop profiles { /Common/http { } /Common/tcp { } } }
ltm virtual /Common/vs_mail { destination /Common/198.51.100.25:443 ip-protocol tcp pool /Common/pool_mail profiles { /Common/tcp { } } }
`;
const flState = (pools, vss) => Object.entries(vss).map(([n, c]) => `Ltm::Virtual Server: ${n}\n  Availability     : available\n  State            : enabled\n  Current Connections   ${c}  0  -\n`).join('') + Object.entries(pools).map(([p, m]) => `Ltm::Pool: ${p}\n${Object.entries(m).map(([k, c]) => `  | Ltm::Pool Member: ${k}\n  |   Availability   : available\n  |   State          : enabled\n  |   Current Connections   ${c}\n`).join('')}`).join('');
const FL_SAMPLES = [
  { name: 'Two sites with DNS', note: 'A pair in the east, one box in the west, with live connections', out: ['node:web1'], files: [
    { name: 'lb-east-1.conf', text: FL_EAST }, { name: 'lb-east-1-state.txt', text: flState({ pool_shop: { 'web1:443': 2100, 'web2:443': 2050, 'web3:443': 2080 }, pool_api: { 'web1:8443': 400, 'web2:8443': 390 }, pool_db: { 'db1:5432': 120, 'db2:5432': 0 }, pool_reports: { 'rep1:80': 30, 'rep2:80': 28 }, pool_wiki: { 'wiki1:80': 12 } }, { vs_shop: 7020, vs_db: 120, vs_reports: 58, vs_wiki: 12 }) },
    { name: 'lb-west-1.conf', text: FL_WEST }, { name: 'lb-west-1-state.txt', text: flState({ pool_shop: { 'web1:443': 0, 'web2:443': 0 }, pool_mail: { 'mail1:443': 300 } }, { vs_shop: 0, vs_mail: 300 }) } ] },
  { name: 'One box, config only', note: 'The west box by itself, without DNS or connections', out: ['node:web1'], files: [{ name: 'lb-west-1.conf', text: FL_WEST }] },
];
