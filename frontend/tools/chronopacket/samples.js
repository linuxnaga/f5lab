/* ================= 1. SAMPLE_INCIDENTS =================
 * Three made-up incidents. Times are milliseconds from the first packet. `cfg` on a packet or log
 * names the config line behind it by its text (resolved to line numbers by correlateTimeline);
 * `near` narrows it to the block that starts with that text.
 */
const SAMPLE_INCIDENTS = (() => {
  const C = 0, P = 1, B = 2, T0 = Date.UTC(2026, 2, 12, 14, 3, 7);
  // One conversation: addresses and ports per leg, with sequence numbers kept for the decoded view.
  const wire = legs => {
    const out = [], seq = {};
    const add = (t, from, to, proto, flags, summary, extra = {}) => {
      const leg = legs[extra.leg || (Math.max(from, to) === B ? 'back' : 'front')], up = from < to, [a, b] = up ? [leg[0], leg[1]] : [leg[1], leg[0]], [src, sp] = a, [dst, dp] = b, k = `${extra.leg || ''}${from}${to}`, len = extra.len || 0;
      const s = seq[k] || 1, r = seq[`${extra.leg || ''}${to}${from}`] || 1; seq[k] = s + len + (flags.includes('SYN') || flags.includes('FIN') ? 1 : 0);
      const icmp = proto === 'ICMP', L4 = icmp ? { Type: extra.icmp || '3 (Destination unreachable)' } : { 'Source port': sp, 'Destination port': dp, Flags: flags.filter(f => /^(SYN|ACK|PSH|RST|FIN)$/.test(f)).join(', ') || 'ACK', 'Sequence (relative)': s - 1, 'Acknowledgment (relative)': r - 1, 'Payload length': `${len} bytes`, Window: flags.includes('RST') ? 0 : 64240 };
      const details = { 'Layer 3: IPv4': { Source: src, Destination: dst, TTL: from === C ? 57 : 64, Protocol: icmp ? 'ICMP (1)' : 'TCP (6)' }, [icmp ? 'ICMP' : 'Layer 4: TCP']: L4, ...(extra.tls ? { 'TLS': extra.tls } : {}), ...(extra.http ? { 'HTTP': extra.http } : {}) };
      const { tls, http, leg: _, len: __, icmp: ___, ...rest } = extra;
      out.push({ t, from, to, src: icmp ? src : `${src}:${sp}`, dst: icmp ? dst : `${dst}:${dp}`, proto, flags, summary, len, details, ...rest });
    };
    add.out = out; return add;
  };

  /* --- 1. A client without its certificate on a mutual-TLS virtual server --- */
  const tlsIncident = () => {
    const VIP = ['203.0.113.40', 443], a = wire({ front: [['198.51.100.23', 51514], VIP], back: [['10.14.22.5', 51514], ['10.14.30.11', 8443]], two: [['198.51.100.77', 60218], VIP] });
    const hello = (ja, rnd) => ({ Record: 'TLS 1.0 (compatibility)', Handshake: 'ClientHello (1)', 'Server name (SNI)': 'pay.acme-corp.com', 'Supported versions': 'TLS 1.3, TLS 1.2', 'Cipher suites': 'TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256', 'Key share': 'x25519', ALPN: 'h2, http/1.1', Random: rnd, Fingerprint: ja });
    const conn = (t, leg, good) => {
      const x = (dt, f, to, pr, fl, s, e = {}) => a(t + dt, f, to, pr, fl, s, { ...e, leg });
      x(0, C, P, 'TCP', ['SYN'], 'Client opens the connection'); x(0.18, P, C, 'TCP', ['SYN', 'ACK'], 'Proxy accepts'); x(11.42, C, P, 'TCP', ['ACK'], 'Handshake complete');
      x(11.9, C, P, 'TLS 1.3', ['ClientHello'], 'ClientHello, SNI pay.acme-corp.com', { len: 517, tls: hello('t13d1516h2', good ? '7f3a91c2…' : 'c05e7716…'), cfg: { match: 'server-name pay.acme-corp.com', verdict: 'allow' } });
      x(12.71, P, C, 'TLS 1.3', ['ServerHello'], 'ServerHello, TLS_AES_256_GCM_SHA384', { len: 127, tls: { Handshake: 'ServerHello (2)', Version: 'TLS 1.3', 'Cipher suite': 'TLS_AES_256_GCM_SHA384 (0x1302)', 'Key share': 'x25519' } });
      x(12.74, P, C, 'TLS 1.3', ['CertificateRequest'], 'EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify, Finished', { len: 3184, tls: { Handshake: 'CertificateRequest (13)', 'Certificate authorities': 'CN=Acme Partner Issuing CA 2', 'Signature algorithms': 'ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256', Note: 'Encrypted on the wire; shown decrypted here' }, cfg: { match: 'peer-cert-mode require', verdict: 'allow' } });
      if (good) {
        x(24.3, C, P, 'TLS 1.3', ['Certificate'], 'Certificate (CN=partner-07), CertificateVerify, Finished', { len: 2051, tls: { Handshake: 'Certificate (11)', Subject: 'CN=partner-07.acme-corp.com', Issuer: 'CN=Acme Partner Issuing CA 2', 'Certificates in message': 1 } });
        x(24.95, C, P, 'HTTP/2', ['HEADERS'], 'GET /v2/settlements', { len: 186, http: { ':method': 'GET', ':path': '/v2/settlements', ':authority': 'pay.acme-corp.com', authorization: 'Bearer eyJhbGciOiJFUzI1NiJ9.c2V0dGxl.k3Jx', 'user-agent': 'partner-sync/4.2' } });
        a(t + 25.6, P, B, 'TCP', ['SYN'], 'Proxy opens the server side', { cfg: { match: 'pool /Common/pool_settlements', near: 'ltm virtual /Common/vs_pay_mtls', verdict: 'allow' } }); a(t + 25.9, B, P, 'TCP', ['SYN', 'ACK'], 'Backend accepts');
        a(t + 26.4, P, B, 'HTTP/2', ['HEADERS'], 'GET /v2/settlements, with the client certificate subject', { len: 244, http: { ':method': 'GET', ':path': '/v2/settlements', 'x-client-cert-cn': 'partner-07.acme-corp.com' } }); a(t + 35.2, B, P, 'HTTP/2', ['HEADERS', 'DATA'], '200 OK', { len: 1422, http: { ':status': '200', 'content-type': 'application/json' } });
        x(35.8, P, C, 'HTTP/2', ['HEADERS', 'DATA'], '200 OK', { len: 1422, http: { ':status': '200', 'content-type': 'application/json' } }); x(47.1, C, P, 'TCP', ['FIN', 'ACK'], 'Client closes');
      } else {
        x(25.12, C, P, 'TLS 1.3', ['Certificate'], 'Certificate (empty), Finished', { len: 66, tls: { Handshake: 'Certificate (11)', 'Certificates in message': 0, Note: 'The client was asked for a certificate and sent an empty list' } });
        x(25.49, P, C, 'TLS 1.3', ['Alert'], 'Alert: certificate required (116)', { len: 24, error: true, tls: { Content: 'Alert (21)', Level: 'Fatal (2)', Description: 'Certificate required (116)' }, cfg: { match: 'peer-cert-mode require', verdict: 'block' } });
        x(25.53, P, C, 'TCP', ['RST', 'ACK'], 'Proxy resets the connection', { error: true, cfg: { match: 'peer-cert-mode require', verdict: 'block' } });
      }
    };
    conn(0, 'front', true); conn(88.4, 'two', false);
    const line = (t, level, tag, source, msg, extra = {}) => ({ t, level, tag, source, msg, ...extra });
    return {
      id: 'tls-mtls-reset', title: 'Intermittent TLS 1.3 reset on a mutual-auth VIP', lang: 'bigip', t0: T0, summary: 'Most partners connect. One client answers the certificate request with an empty list, and the client SSL profile requires a certificate, so the proxy sends alert 116 and resets.', packets: a.out,
      logs: [
        line(12.2, 'info', 'VIP_MATCH', 'tmm1[18873]', 'Connection 198.51.100.23:51514 -> 203.0.113.40:443 accepted by /Common/vs_pay_mtls', { cfg: { match: 'destination /Common/203.0.113.40:443', verdict: 'allow' } }),
        line(24.42, 'info', 'RULE_MATCH', 'tmm1[18873]', 'Rule /Common/irule_mtls_audit <CLIENTSSL_CLIENTCERT>: client=198.51.100.23 certs=1 verify=0', { cfg: { match: 'log local0.info "client=', verdict: 'allow' } }),
        line(25.55, 'info', 'LB_SELECTED', 'tmm1[18873]', 'Pool /Common/pool_settlements member /Common/10.14.30.11:8443 selected, SNAT 10.14.22.5', { cfg: { match: '/Common/10.14.30.11:8443', verdict: 'allow' } }),
        line(100.6, 'info', 'VIP_MATCH', 'tmm3[18873]', 'Connection 198.51.100.77:60218 -> 203.0.113.40:443 accepted by /Common/vs_pay_mtls', { cfg: { match: 'destination /Common/203.0.113.40:443', verdict: 'allow' } }),
        line(113.55, 'warning', 'RULE_MATCH', 'tmm3[18873]', 'Rule /Common/irule_mtls_audit <CLIENTSSL_CLIENTCERT>: client=198.51.100.77 certs=0 verify=0', { cfg: { match: 'if { [SSL::cert count] < 1 }', verdict: 'warn' } }),
        line(113.86, 'error', 'TLS_ALERT', 'tmm3[18873]', '01260009:4: 198.51.100.77:60218 -> 203.0.113.40:443: Connection error: peer did not return a certificate (116)', { error: true, cfg: { match: 'peer-cert-mode require', verdict: 'block' } }),
        line(113.95, 'warning', 'HANDSHAKE_FAIL', 'tmm3[18873]', '01260013:4: SSL Handshake failed for TCP 198.51.100.77:60218 -> 203.0.113.40:443', { error: true, cfg: { match: '/Common/clientssl_pay_mtls {', near: 'ltm virtual /Common/vs_pay_mtls', verdict: 'block' } }),
      ],
      configs: [{ t: 0, label: 'running config', text: String.raw`# bigip.conf, partner payments
ltm rule /Common/irule_mtls_audit {
when CLIENTSSL_CLIENTCERT {
    set n [SSL::cert count]
    log local0.info "client=[IP::client_addr] certs=$n verify=[SSL::verify_result]"
    if { [SSL::cert count] < 1 } {
        # The profile decides. This only counts the clients without a certificate.
        ISTATS::incr "ltm.virtual [virtual name] c no_client_cert" 1
    }
}
}
ltm monitor https /Common/mon_settlements {
    defaults-from /Common/https
    interval 5
    recv "200 OK"
    send "GET /health HTTP/1.1\r\nHost: pay.acme-corp.com\r\nConnection: close\r\n\r\n"
    timeout 16
}
ltm pool /Common/pool_settlements {
    load-balancing-mode least-connections-member
    members {
        /Common/10.14.30.11:8443 {
            address 10.14.30.11
        }
        /Common/10.14.30.12:8443 {
            address 10.14.30.12
        }
    }
    monitor /Common/mon_settlements
}
ltm profile client-ssl /Common/clientssl_pay_mtls {
    ca-file /Common/acme-partner-ca.crt
    cert-key-chain {
        pay {
            cert /Common/pay.acme-corp.com.crt
            chain /Common/acme-public-chain.crt
            key /Common/pay.acme-corp.com.key
        }
    }
    cipher-group /Common/f5-secure
    client-cert-ca /Common/acme-partner-ca.crt
    defaults-from /Common/clientssl
    options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }
    peer-cert-mode require
    server-name pay.acme-corp.com
    sni-default true
}
ltm virtual /Common/vs_pay_mtls {
    destination /Common/203.0.113.40:443
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_settlements
    profiles {
        /Common/clientssl_pay_mtls {
            context clientside
        }
        /Common/http { }
        /Common/http2 { }
        /Common/serverssl {
            context serverside
        }
        /Common/tcp { }
    }
    rules {
        /Common/irule_mtls_audit
    }
    source-address-translation {
        type automap
    }
}
` }],
    };
  };

  /* --- 2. A WAF rule that became too wide in a reload --- */
  const wafIncident = () => {
    const a = wire({ front: [['198.51.100.140', 49822], ['192.0.2.80', 443]], back: [['10.20.0.4', 38110], ['10.20.8.21', 9000]] }), body = '{"cart":"c-7719","note":"Please select gift wrap"}';
    const post = (t, n) => { a(t, C, P, 'HTTP/2', ['HEADERS', 'DATA'], 'POST /api/v1/checkout', { len: 412, http: { ':method': 'POST', ':path': '/api/v1/checkout', ':authority': 'shop.acme-corp.com', 'content-type': 'application/json', cookie: 'sid=9b1f0c77e2; cart=c-7719', 'x-request-id': `req-${n}`, body } }); };
    a(0, C, P, 'TCP', ['SYN'], 'Client opens the connection'); a(0.11, P, C, 'TCP', ['SYN', 'ACK'], 'Proxy accepts'); a(8.02, C, P, 'TCP', ['ACK'], 'Handshake complete'); a(8.4, C, P, 'TLS 1.3', ['ClientHello'], 'ClientHello, SNI shop.acme-corp.com', { len: 517, tls: { Handshake: 'ClientHello (1)', 'Server name (SNI)': 'shop.acme-corp.com', 'Supported versions': 'TLS 1.3', ALPN: 'h2' }, cfg: { match: 'server_name shop.acme-corp.com', verdict: 'allow' } }); a(9.1, P, C, 'TLS 1.3', ['ServerHello'], 'ServerHello to Finished', { len: 2890, tls: { Handshake: 'ServerHello (2)', 'Cipher suite': 'TLS_AES_128_GCM_SHA256 (0x1301)' } }); a(17.3, C, P, 'TLS 1.3', ['Finished'], 'Finished', { len: 74, tls: { Handshake: 'Finished (20)' } });
    post(18, 1001); a(19.2, P, B, 'HTTP/1.1', ['PSH', 'ACK'], 'POST /api/v1/checkout', { len: 530, http: { 'Request line': 'POST /api/v1/checkout HTTP/1.1', Host: 'shop.acme-corp.com', 'X-Request-Id': 'req-1001', Cookie: 'sid=9b1f0c77e2; cart=c-7719' }, cfg: { match: 'proxy_pass http://checkout', verdict: 'allow' } }); a(61.7, B, P, 'HTTP/1.1', ['PSH', 'ACK'], '201 Created', { len: 318, http: { 'Status line': 'HTTP/1.1 201 Created', 'Set-Cookie': 'order=o-55120; HttpOnly' } }); a(62.1, P, C, 'HTTP/2', ['HEADERS', 'DATA'], '201 Created', { len: 318, http: { ':status': '201' } });
    post(143.2, 1002); a(144.05, P, C, 'HTTP/2', ['HEADERS', 'DATA'], '403 Forbidden, blocked by the WAF', { len: 164, error: true, http: { ':status': '403', 'content-type': 'text/html', 'x-request-id': 'req-1002' }, cfg: { match: 'id:100213', verdict: 'block' } });
    post(212.6, 1003); a(213.3, P, C, 'HTTP/2', ['HEADERS', 'DATA'], '403 Forbidden, blocked by the WAF', { len: 164, error: true, http: { ':status': '403', 'x-request-id': 'req-1003' }, cfg: { match: 'id:100213', verdict: 'block' } }); a(240.9, C, P, 'TCP', ['FIN', 'ACK'], 'Client gives up');
    const conf = v2 => String.raw`# nginx.conf, shop edge${v2 ? ', change CHG-4471' : ''}
worker_processes auto;
load_module modules/ngx_http_modsecurity_module.so;

events { worker_connections 4096; }

http {
    upstream checkout {
        zone checkout 64k;
        server 10.20.8.21:9000 max_fails=3 fail_timeout=10s;
        server 10.20.8.22:9000 max_fails=3 fail_timeout=10s;
        keepalive 32;
    }

    server {
        listen 192.0.2.80:443 ssl;
        http2 on;
        server_name shop.acme-corp.com;
        ssl_certificate     /etc/nginx/tls/shop.crt;
        ssl_certificate_key /etc/nginx/tls/shop.key;
        ssl_protocols       TLSv1.3;

        location /api/v1/ {
            modsecurity on;
            modsecurity_rules '
                SecRuleEngine On
                SecRequestBodyAccess On
                SecAction "id:100200,phase:1,pass,nolog,setvar:tx.anomaly=0"
${v2 ? String.raw`                SecRule ARGS "@rx (?i)\b(select|union|insert)\b" \
                    "id:100213,phase:2,deny,status:403,log,msg:\'SQL keyword in argument\'"` : String.raw`                SecRule ARGS "@rx (?i)\bselect\b.+\bfrom\b" \
                    "id:100212,phase:2,deny,status:403,log,msg:\'SQL statement in argument\'"`}
                SecRule REQUEST_HEADERS:Content-Type "!@rx ^application/json" \
                    "id:100220,phase:1,deny,status:415,log,msg:\'Content type not allowed\'"
            ';
            proxy_pass http://checkout;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Request-Id $request_id;
            proxy_read_timeout ${v2 ? '15s' : '30s'};
        }
    }
}
`;
    return {
      id: 'waf-false-positive', title: 'WAF false positive after a policy reload', lang: 'nginx', t0: T0 + 3.6e6, summary: 'A checkout succeeds. The WAF policy is reloaded with a wider SQL rule. The same checkout is now refused, because its note says "Please select gift wrap".', packets: a.out,
      logs: [
        { t: 18.6, level: 'info', tag: 'WAF_PASS', source: 'modsec', msg: 'req-1001 POST /api/v1/checkout inspected, anomaly score 0, no rule matched', cfg: { match: 'id:100212', verdict: 'allow' } }, { t: 62.2, level: 'info', tag: 'ACCESS', source: 'nginx', msg: '198.51.100.140 "POST /api/v1/checkout HTTP/2.0" 201 318 rt=0.043 upstream=10.20.8.21:9000 req-1001', cfg: { match: 'server 10.20.8.21:9000', verdict: 'allow' } },
        { t: 96.1, level: 'notice', tag: 'CONFIG_RELOAD', source: 'nginx', msg: 'signal 1 (SIGHUP) received, reconfiguring' }, { t: 104.8, level: 'notice', tag: 'CONFIG_RELOAD', source: 'nginx', msg: 'new worker processes started, rules loaded: 3 (CHG-4471)', cfg: { match: 'id:100213', verdict: 'warn' } },
        { t: 143.72, level: 'error', tag: 'RULE_MATCH', source: 'modsec', error: true, msg: 'Access denied with code 403 (phase 2). Matched "select" at ARGS:json.note [id "100213"] [msg "SQL keyword in argument"] [uri "/api/v1/checkout"] req-1002', cfg: { match: 'id:100213', verdict: 'block' } }, { t: 144.1, level: 'warning', tag: 'ACCESS', source: 'nginx', error: true, msg: '198.51.100.140 "POST /api/v1/checkout HTTP/2.0" 403 164 rt=0.001 upstream=- req-1002', cfg: { match: 'modsecurity on;', verdict: 'block' } },
        { t: 213.05, level: 'error', tag: 'RULE_MATCH', source: 'modsec', error: true, msg: 'Access denied with code 403 (phase 2). Matched "select" at ARGS:json.note [id "100213"] [msg "SQL keyword in argument"] [uri "/api/v1/checkout"] req-1003', cfg: { match: 'id:100213', verdict: 'block' } },
      ],
      configs: [{ t: 0, label: 'before CHG-4471', text: conf(false) }, { t: 104.8, label: 'after CHG-4471', text: conf(true) }],
    };
  };

  /* --- 3. Replies that go around the proxy, until SNAT is turned on --- */
  const snatIncident = () => {
    const VIP = ['203.0.113.60', 80], a = wire({ front: [['10.50.9.30', 40112], VIP], back: [['10.50.9.30', 40112], ['10.50.1.15', 8080]], around: [['10.50.9.30', 40112], ['10.50.1.15', 8080]], two: [['10.50.9.30', 40190], VIP], fixed: [['10.50.1.4', 40190], ['10.50.1.15', 8080]] }), vs = { near: 'ltm virtual /Common/vs_reports' };
    a(0, C, P, 'TCP', ['SYN'], 'Client opens the connection', { cfg: { match: 'destination /Common/203.0.113.60:80', verdict: 'allow' } }); a(0.1, P, C, 'TCP', ['SYN', 'ACK'], 'Proxy accepts'); a(0.9, C, P, 'TCP', ['ACK'], 'Handshake complete'); a(1.2, C, P, 'HTTP/1.1', ['PSH', 'ACK'], 'GET /reports/q1', { len: 210, http: { 'Request line': 'GET /reports/q1 HTTP/1.1', Host: 'reports.acme-corp.com', 'X-Api-Key': 'rk_live_51Hk2pQ', Accept: 'text/html' } });
    const syn = (t, s) => a(t, P, B, 'TCP', ['SYN'], s, { cfg: { match: 'pool /Common/pool_reports', ...vs, verdict: 'block', missing: 'No source-address-translation in this virtual server, so the backend sees the client address 10.50.9.30 and answers it directly.' }, error: t > 100 }), back = t => { a(t, B, C, 'TCP', ['SYN', 'ACK'], 'Backend answers the client directly, around the proxy', { leg: 'around', error: true, cfg: { match: 'pool /Common/pool_reports', ...vs, verdict: 'block', missing: 'The reply follows the backend\'s own route to 10.50.9.30. With SNAT it would come back to the proxy.' } }); a(t + 0.4, C, B, 'TCP', ['RST'], 'Client resets: it never asked this server', { leg: 'around', error: true }); };
    syn(1.5, 'Proxy opens the server side with the client address as source'); back(1.9); syn(1001.6, 'SYN sent again (1)'); back(1002); syn(3001.9, 'SYN sent again (2)'); back(3002.3);
    a(5004.2, P, C, 'HTTP/1.1', ['PSH', 'ACK'], '504 Gateway Timeout', { len: 190, error: true, http: { 'Status line': 'HTTP/1.1 504 Gateway Timeout', Connection: 'close' }, cfg: { match: 'when LB_FAILED', verdict: 'block' } }); a(5004.4, P, C, 'TCP', ['FIN', 'ACK'], 'Proxy closes');
    a(9120, C, P, 'TCP', ['SYN'], 'Client tries again', { leg: 'two' }); a(9120.1, P, C, 'TCP', ['SYN', 'ACK'], 'Proxy accepts', { leg: 'two' }); a(9120.8, C, P, 'HTTP/1.1', ['PSH', 'ACK'], 'GET /reports/q1', { leg: 'two', len: 210, http: { 'Request line': 'GET /reports/q1 HTTP/1.1', Host: 'reports.acme-corp.com', 'X-Api-Key': 'rk_live_51Hk2pQ' } });
    a(9121.1, P, B, 'TCP', ['SYN'], 'Proxy opens the server side from its own address', { leg: 'fixed', cfg: { match: 'type automap', ...vs, verdict: 'allow' } }); a(9121.5, B, P, 'TCP', ['SYN', 'ACK'], 'Backend answers the proxy', { leg: 'fixed', cfg: { match: 'type automap', ...vs, verdict: 'allow' } }); a(9122, P, B, 'HTTP/1.1', ['PSH', 'ACK'], 'GET /reports/q1', { leg: 'fixed', len: 210 }); a(9164.3, B, P, 'HTTP/1.1', ['PSH', 'ACK'], '200 OK', { leg: 'fixed', len: 8120, http: { 'Status line': 'HTTP/1.1 200 OK', 'Content-Type': 'text/html' } }); a(9164.8, P, C, 'HTTP/1.1', ['PSH', 'ACK'], '200 OK', { leg: 'two', len: 8120, http: { 'Status line': 'HTTP/1.1 200 OK' } });
    const conf = v2 => String.raw`# bigip.conf, internal reports
net self /Common/self_servers {
    address 10.50.1.4/24
    allow-service none
    vlan /Common/servers
}
ltm pool /Common/pool_reports {
    members {
        /Common/10.50.1.15:8080 {
            address 10.50.1.15
        }
    }
    monitor /Common/tcp
}
ltm rule /Common/irule_gateway_errors {
when LB_FAILED {
    log local0.warning "no answer from [LB::server addr] for [HTTP::uri]"
    HTTP::respond 504 content "The report server did not answer." Connection close
}
}
ltm virtual /Common/vs_reports {
    destination /Common/203.0.113.60:80
    ip-protocol tcp
    mask 255.255.255.255
    pool /Common/pool_reports
    profiles {
        /Common/http { }
        /Common/tcp { }
    }
    rules {
        /Common/irule_gateway_errors
    }
${v2 ? '    source-address-translation {\n        type automap\n    }\n' : ''}}
`;
    return {
      id: 'snat-asymmetric', title: 'Pool timeout from asymmetric routing without SNAT', lang: 'bigip', t0: T0 + 7.2e6, summary: 'The client and the backend can reach each other directly. Without SNAT the backend answers the client instead of the proxy, the client resets, and the proxy gives up with a 504. A live change adds SNAT automap and the next request works.', packets: a.out,
      logs: [
        { t: 1.45, level: 'info', tag: 'LB_SELECTED', source: 'tmm[9921]', msg: 'Pool /Common/pool_reports member /Common/10.50.1.15:8080 selected, SNAT none, source 10.50.9.30', cfg: { match: '/Common/10.50.1.15:8080', verdict: 'warn' } }, { t: 1001.55, level: 'warning', tag: 'RETRANSMIT', source: 'tmm[9921]', error: true, msg: 'Server side 10.50.9.30:40112 -> 10.50.1.15:8080: no SYN-ACK, retransmit 1', cfg: { match: 'pool /Common/pool_reports', ...vs, verdict: 'block', missing: 'SNAT is not set in this virtual server.' } }, { t: 3001.85, level: 'warning', tag: 'RETRANSMIT', source: 'tmm[9921]', error: true, msg: 'Server side 10.50.9.30:40112 -> 10.50.1.15:8080: no SYN-ACK, retransmit 2', cfg: { match: 'pool /Common/pool_reports', ...vs, verdict: 'block', missing: 'SNAT is not set in this virtual server.' } },
        { t: 5004, level: 'error', tag: 'LB_FAILED', source: 'tmm[9921]', error: true, msg: 'Rule /Common/irule_gateway_errors <LB_FAILED>: no answer from 10.50.1.15 for /reports/q1', cfg: { match: 'no answer from', verdict: 'block' } }, { t: 7841, level: 'notice', tag: 'CONFIG_CHANGE', source: 'tmsh[20118]', msg: 'AUDIT - user=mona.ops cmd_data=modify ltm virtual vs_reports source-address-translation { type automap }', cfg: { match: 'type automap', ...vs, verdict: 'allow' } },
        { t: 9121.05, level: 'info', tag: 'SNAT_SELECTED', source: 'tmm[9921]', msg: 'Pool /Common/pool_reports member /Common/10.50.1.15:8080 selected, SNAT automap 10.50.1.4', cfg: { match: 'address 10.50.1.4/24', verdict: 'allow' } },
      ],
      configs: [{ t: 0, label: 'without SNAT', text: conf(false) }, { t: 7841, label: 'with SNAT automap', text: conf(true) }],
    };
  };
  return [tlsIncident(), wafIncident(), snatIncident()];
})();
