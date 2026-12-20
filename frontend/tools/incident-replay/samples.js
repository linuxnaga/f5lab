/* ---------- Samples ----------
 * One bad quarter of a minute at a made-up bank: somebody disables the wrong pool member, an old
 * client fails TLS and an iRule turns a request away. The log is an hour ahead of the capture.
 */
const REPLAY_SAMPLES = (() => {
  const T0 = 1766224800, cfgA = String.raw`#TMSH-VERSION: 17.1.1

sys global-settings {
    hostname lb01.acmebank.com
}
ltm data-group internal /Common/dg_offices {
    records {
        10.0.0.0/8 { }
    }
    type ip
}
ltm monitor http /Common/mon_api {
    defaults-from /Common/http
    interval 5
    recv "200 OK"
    send "GET /health HTTP/1.0\r\n\r\n"
    timeout 16
}
ltm node /Common/api01 {
    address 10.44.20.11
}
ltm node /Common/web01 {
    address 10.44.20.21
}
ltm pool /Common/pool_payments {
    description "Acme payments, call Jane"
    members {
        /Common/api01:8080 {
            address 10.44.20.11
        }
    }
    monitor /Common/mon_api
}
ltm pool /Common/pool_web {
    members {
        /Common/web01:80 {
            address 10.44.20.21
        }
    }
    monitor /Common/http
}
ltm profile client-ssl /Common/bank_ssl {
    cert-key-chain {
        bank {
            cert /Common/acmebank.crt
            key /Common/acmebank.key
        }
    }
    ciphers ECDHE+AES-GCM
    defaults-from /Common/clientssl
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
}
ltm rule /Common/rule_payments {
when HTTP_REQUEST {
    if { [HTTP::path] starts_with "/payments" } {
        pool pool_payments
    } elseif { [HTTP::path] starts_with "/admin" && ![class match [IP::client_addr] equals dg_offices] } {
        log local0. "admin refused for [IP::client_addr]:[TCP::client_port]"
        reject
    }
}
}
ltm virtual /Common/vs_bank_http {
    destination /Common/185.12.44.10:80
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_web
    profiles {
        /Common/http { }
        /Common/tcp { }
    }
    rules {
        /Common/rule_payments
    }
    source-address-translation {
        type automap
    }
}
ltm virtual /Common/vs_bank_https {
    destination /Common/185.12.44.10:443
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_web
    profiles {
        /Common/bank_ssl {
            context clientside
        }
        /Common/http { }
        /Common/tcp { }
    }
}
net self /Common/self_int {
    address 10.44.20.5/24
    allow-service none
    vlan /Common/internal
}
`;
  const two = n => String(n).padStart(2, '0'), log = (sec, rest) => `Dec 20 11:${two(Math.floor(sec / 60))}:${two(Math.floor(sec % 60))} lb01 ${rest}`;
  const logs = [
    log(0, 'notice tmm[11234]: 01010029:5: Clock advanced by 112 ticks'),
    log(3.5, 'notice tmsh[20411]: 01420002:5: AUDIT - pid=20411 user=jane.doe folder=/Common module=(tmos)# status=[Command OK] cmd_data=modify ltm pool pool_payments members modify { api01:8080 { session user-disabled } }'),
    log(3.6, 'notice mcpd[6123]: 01070639:5: Pool /Common/pool_payments member /Common/api01:8080 session status disabled.'),
    log(8.03, 'warning tmm1[11234]: 01260013:4: SSL Handshake failed for TCP 91.198.7.31:50443 -> 185.12.44.10:443'),
    log(10.03, 'info tmm1[11234]: Rule /Common/rule_payments <HTTP_REQUEST>: admin refused for 91.198.7.77:50555'),
    log(13.2, 'notice tmsh[20411]: 01420002:5: AUDIT - pid=20411 user=jane.doe folder=/Common module=(tmos)# status=[Command OK] cmd_data=modify ltm pool pool_payments members modify { api01:8080 { session user-enabled } }'),
    log(13.3, 'notice mcpd[6123]: 01070639:5: Pool /Common/pool_payments member /Common/api01:8080 session status enabled.'),
  ].join('\n') + '\n';
  function capture() {
    const K = PCAP.makeCapture({ trailer: 'new' }), V = ['185.12.44.10', 80], req = p => `GET ${p} HTTP/1.1\r\nHost: www.acmebank.com\r\nCookie: session=SECRETCOOKIE\r\n\r\n`, ok = 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok', N = '/Common/vs_bank_http';
    const good = (n, t, path, client, server) => { const { c, s } = PCAP.proxied(K, n, client, V, ['10.44.20.5', client[1]], server, N); c.open(t); c.up(t + 0.021, req(path)); s.open(t + 0.022, 0.001); s.up(t + 0.0235, req(path)); s.down(t + 0.05, ok); c.down(t + 0.0505, ok); s.close(t + 0.1); c.close(t + 0.101); };
    good(1, 0.5, '/payments/transfer/88123', ['91.198.7.20', 50111], ['10.44.20.11', 8080]); good(2, 2, '/', ['91.198.7.21', 50122], ['10.44.20.21', 80]);
    const bad = PCAP.proxied(K, 3, ['91.198.7.20', 50333], V, null, null, N).c; bad.open(6); bad.up(6.021, req('/payments/transfer/88124')); bad.tcp(6.0215, false, 20, [], { rst: 'No pool member available' });
    const tls = PCAP.proxied(K, 4, ['91.198.7.31', 50443], ['185.12.44.10', 443], null, null, '/Common/vs_bank_https').c; tls.open(8); tls.up(8.021, K.hello({ sni: 'www.acmebank.com', max: 0x0301, ciphers: [0x2f, 0x35] })); tls.down(8.022, K.alert(70)); tls.tcp(8.023, false, 17); tls.tcp(8.04, true, 17);
    const adm = PCAP.proxied(K, 5, ['91.198.7.77', 50555], V, null, null, N).c; adm.open(10); adm.up(10.021, req('/admin/users')); adm.tcp(10.0213, false, 20, [], { rst: 'iRule execution (reject command)' });
    good(6, 15, '/payments/transfer/88125', ['91.198.7.20', 50666], ['10.44.20.11', 8080]); return K.file();
  }
  return [{ name: 'Fifteen bad seconds', note: 'capture, log and config of a made-up bank', pcap: { name: 'lb01.pcap', make: capture }, logs: [{ name: 'ltm.log', text: logs }], snaps: [{ name: 'lb01-bigip.conf', text: cfgA, t: T0 - 1800 }] }];
})();
