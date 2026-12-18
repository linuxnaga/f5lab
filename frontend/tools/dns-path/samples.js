/* ---------- Samples ---------- */
// The GTM viewer's two-data-center sample, with the two BIG-IPs behind it. East's API pool is
// down in the live state, so api.example.com moves to West; www2 has no LTM virtual server.
const dnsUnit = (host, self, vip, v6) => String.raw`#TMSH-VERSION: 17.1.0
sys global-settings {
    hostname ${host}
}
net vlan /Common/external {
    interfaces {
        1.1 { }
    }
}
net self /Common/self_external {
    address ${self}/24
    vlan /Common/external
}
ltm pool /Common/pool_www {
    members {
        /Common/10.1.20.11:443 {
            address 10.1.20.11
        }
        /Common/10.1.20.12:443 {
            address 10.1.20.12
        }
    }
    monitor /Common/https
}
ltm pool /Common/pool_api {
    members {
        /Common/10.1.20.21:443 {
            address 10.1.20.21
        }
    }
    monitor /Common/https
}
ltm virtual /Common/vs_www_443 {
    destination /Common/${vip}.10:443
    ip-protocol tcp
    pool /Common/pool_www
    profiles {
        /Common/tcp { }
    }
}
ltm virtual /Common/vs_www_v6 {
    destination /Common/${v6}.443
    ip-protocol tcp
    pool /Common/pool_www
    profiles {
        /Common/tcp { }
    }
}
ltm virtual /Common/vs_api_443 {
    destination /Common/${vip}.20:443
    ip-protocol tcp
    pool /Common/pool_api
    profiles {
        /Common/tcp { }
    }
}
`;
const DNS_EAST_STATE = String.raw`
Ltm::Virtual Server: vs_api_443
Status
  Availability     : offline
  State            : enabled
  Reason           : The children pool member(s) are down
Ltm::Pool: pool_api
Status
  Availability : offline
  | Ltm::Pool Member: 10.1.20.21:443
  |   Availability   : offline
  |   Reason         : Pool member has been marked down by a monitor
`;
const DNS_SAMPLES = [
  { name: 'Two data centers', note: 'GTM, both BIG-IPs, East API down', ldns: '10.1.5.53', gtm: GTM.SAMPLES[0].text, units: [
    { name: 'bigip-east', text: dnsUnit('bigip-east.example.com', '10.10.0.10', '203.0.113', '2001:db8:10::10'), state: DNS_EAST_STATE },
    { name: 'bigip-west', text: dnsUnit('bigip-west.example.com', '10.20.0.10', '198.51.100', '2001:db8:20::10'), state: '' },
  ] },
  { name: 'GTM only', note: 'the config without the BIG-IPs behind it', gtm: GTM.SAMPLES[0].text, units: [] },
];
